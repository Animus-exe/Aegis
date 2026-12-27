package aegis

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
)

const (
	simulationMaxBytes = 4 << 20
	simulationMaxSteps = 4096
)

// Scenarios are deliberately narrower than HTTP. No header maps, request
// logs, bearer tokens, external targets or network addresses are needed.
type simulationStep struct {
	AtMS         int64           `json:"atMs"`
	Method       string          `json:"method"`
	Path         string          `json:"path"`
	Client       int             `json:"client"`
	Session      int             `json:"session"`
	CredentialID string          `json:"credentialId"`
	Agent        string          `json:"agent"`
	Body         json.RawMessage `json:"body"`
	ContentType  string          `json:"contentType"`
	OriginStatus int             `json:"originStatus"`
	HTML         bool            `json:"html"`
}

type simulationDecision struct {
	Status            int      `json:"status"`
	Reason            string   `json:"reason"`
	ReachedOrigin     bool     `json:"reachedOrigin"`
	RetryAfterSeconds int      `json:"retryAfterSeconds,omitempty"`
	Observed          []string `json:"observed,omitempty"`
	Signals           []string `json:"signals,omitempty"`
}

type simulationComparison struct {
	Index     int                `json:"index"`
	Changed   bool               `json:"changed"`
	Current   simulationDecision `json:"current"`
	Candidate simulationDecision `json:"candidate"`
}

type simulationSummary struct {
	Requests           int `json:"requests"`
	Changed            int `json:"changed"`
	NewlyBlocked       int `json:"newlyBlocked"`
	NewlyForwarded     int `json:"newlyForwarded"`
	CurrentForwarded   int `json:"currentForwarded"`
	CandidateForwarded int `json:"candidateForwarded"`
}

type simulationReport struct {
	Summary     simulationSummary      `json:"summary"`
	Results     []simulationComparison `json:"results"`
	Limitations []string               `json:"limitations"`
}

// Suppress parser diagnostics that could contain a field name, path or value
// from a private configuration. Read only the three explicitly named inputs.
func simulationFile(name, label string) ([]byte, error) {
	invalid := fmt.Errorf("simulation requires a readable regular %s file of at most 4 MiB", label)
	info, err := os.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Size() > simulationMaxBytes {
		return nil, invalid
	}
	f, err := os.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, invalid
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		return nil, invalid
	}
	raw, err := io.ReadAll(io.LimitReader(f, simulationMaxBytes+1))
	if err != nil || len(raw) > simulationMaxBytes || int64(len(raw)) != opened.Size() {
		return nil, invalid
	}
	if !utf8.Valid(raw) || !json.Valid(raw) {
		return nil, fmt.Errorf("simulation %s must contain a single UTF-8 JSON document", label)
	}
	return raw, nil
}

func simulationRequest(raw []byte, prior int64, tokens map[string]string) (simulationStep, error) {
	s := simulationStep{Client: 1, OriginStatus: http.StatusOK, Agent: "browser"}
	keys, err := decodeObject(raw, &s)
	switch {
	case err != nil:
		return s, errors.New("expected a request object with unique, supported, non-null fields")
	case !keys["atMs"] || s.AtMS < prior || s.AtMS > (30*24*time.Hour).Milliseconds():
		return s, errors.New("atMs must increase or stay equal, between zero and 30 days")
	case !validMethod(s.Method):
		return s, errors.New("expected a supported uppercase method")
	case s.Client < 1 || s.Client > 254 || s.Session < 0 || s.Session > simulationMaxSteps:
		return s, errors.New("use client 1..254 and session 0..4096")
	case keys["credentialId"] && tokens[s.CredentialID] == "":
		return s, errors.New("credentialId must exist in at least one policy")
	case !slices.Contains([]string{"browser", "norma", "artex", "artex-assessment", "artex-framework", "artex-header"}, s.Agent):
		return s, errors.New("agent must be browser, norma, artex, artex-assessment, artex-framework or artex-header")
	case s.OriginStatus < 200 || s.OriginStatus > 599:
		return s, errors.New("originStatus must be 200..599")
	case len(s.Body) > 64<<10:
		return s, errors.New("a synthetic JSON body may contain at most 64 KiB")
	case keys["contentType"] && (s.Body == nil || s.ContentType != "application/json" && s.ContentType != "text/plain"):
		return s, errors.New("contentType requires a body and must be application/json or text/plain")
	}
	if _, _, err := canonicalTarget(s.Path); err != nil || strings.ContainsRune(s.Path, utf8.RuneError) {
		return s, errors.New("use a site-relative path with an optional query")
	}
	if s.Body != nil && !keys["contentType"] {
		s.ContentType = "application/json"
	}
	return s, nil
}

// Each policy owns a freshly parsed config, guard, clock and cookie store.
// Neither references a live process. The only shared state is the read-only
// mapping from credential IDs to random, simulation-only tokens.
type simulationPolicy struct {
	g       *guard
	now     time.Time
	cookies map[int]*http.Cookie
	origin  simulationOrigin
}

type simulationOrigin struct {
	reached bool
	status  int
	html    bool
}

func (o *simulationOrigin) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Body != nil {
		defer req.Body.Close()
	}
	o.reached = true
	h := make(http.Header)
	if o.html {
		h.Set("Content-Type", "text/html")
	}
	return &http.Response{Request: req, StatusCode: o.status, Header: h, Body: http.NoBody}, nil
}

func newSimulationPolicy(name, label string, tokens map[string]string) (*simulationPolicy, error) {
	data, err := simulationFile(name, label)
	if err != nil {
		return nil, err
	}
	c, err := validateConfig(data, false)
	if err != nil {
		return nil, fmt.Errorf("invalid %s configuration", label)
	}
	// Validate references first, then detach services before any credential
	// file loading or external work. Preserve real route grants and expiry.
	c.AI, c.Dashboard, c.Intelligence = nil, nil, nil
	c.Notifications = nil
	// Keep the real dispatcher, validation and session handling. The replay
	// discards responses, so skip artificial waits and expensive hash chains.
	if p := c.AgentCanary; p != nil && p.Decoys != nil {
		p.Decoys.MaxDripSeconds, p.Decoys.MaxDelayMs, p.Decoys.HashRounds = 0, 0, 1
	}
	for i := range c.Credentials {
		cred := &c.Credentials[i]
		if tokens[cred.ID] == "" {
			var raw [32]byte
			rand.Read(raw[:])
			tokens[cred.ID] = base64.RawURLEncoding.EncodeToString(raw[:])
		}
		cred.digest = sha256.Sum256([]byte(tokens[cred.ID]))
	}
	g, err := newGuard(c)
	if err != nil {
		return nil, fmt.Errorf("could not initialize %s simulation", label)
	}
	p := &simulationPolicy{g: g, cookies: make(map[int]*http.Cookie)}
	g.now = func() time.Time { return p.now }
	// The policy clock drives the limits. Ignore the deployment's network
	// timeout, which would otherwise turn host scheduling into policy changes.
	g.timeout = time.Minute
	g.upstream = &url.URL{Scheme: "aegis-offline", Host: "origin.invalid"}
	g.transport = &http.Transport{
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("simulation has no network transport")
		},
	}
	g.transport.RegisterProtocol(g.upstream.Scheme, &p.origin)
	return p, nil
}

// Discard every byte of the response. Only the status and selected response
// headers are used locally. A response body can contain a form or a path.
type simulationResponse struct {
	header http.Header
	status int
}

func (r *simulationResponse) Header() http.Header         { return r.header }
func (r *simulationResponse) WriteHeader(code int)        { r.status = code }
func (r *simulationResponse) Write(b []byte) (int, error) { return len(b), nil }

func simulationDelta(before, after map[string]int64) []string {
	var changed []string
	for k, count := range after {
		if count > before[k] {
			changed = append(changed, k)
		}
	}
	slices.Sort(changed)
	return changed
}

func (p *simulationPolicy) replay(ctx context.Context, at time.Time, s simulationStep, token string) (simulationDecision, error) {
	p.now = at
	p.origin = simulationOrigin{status: s.OriginStatus, html: s.HTML}
	r, err := http.NewRequestWithContext(ctx, s.Method, s.Path, bytes.NewReader(s.Body))
	if err != nil {
		return simulationDecision{}, errors.New("invalid synthetic request")
	}
	r.Host, r.RequestURI = p.g.public.Host, s.Path
	client := "192.0.2." + strconv.Itoa(s.Client)
	r.RemoteAddr = net.JoinHostPort(client, "1234")
	r.Header.Set("X-Forwarded-For", client)
	switch s.Agent {
	case "norma":
		r.Header.Set("User-Agent", "norma/0.4")
	case "artex":
		r.Header.Set("User-Agent", "artex-enrich/1.0")
	case "artex-assessment":
		r.Header.Set("User-Agent", "ARTEX-Assessment/1.0")
	case "artex-framework":
		r.Header.Set("User-Agent", "ARTEX-Worker/synthetic")
	case "artex-header":
		r.Header.Set("User-Agent", "SyntheticBrowser/1")
		r.Header.Set("X-Artex-Replay-Nonce", "synthetic")
	default:
		r.Header.Set("User-Agent", "SyntheticBrowser/1")
	}
	if s.HTML {
		r.Header.Set("Accept", "text/html")
	}
	if s.ContentType != "" {
		r.Header.Set("Content-Type", s.ContentType)
	}
	if token != "" {
		r.Header.Set(accessHeader, token)
	}
	if cookie := p.cookies[s.Session]; cookie != nil {
		r.AddCookie(cookie)
	}
	// This guard has a single caller and no background workers.
	m := &p.g.m
	rejected, observed, signals := maps.Clone(m.Rejected), maps.Clone(m.Observed), maps.Clone(m.Signals)
	rec := &simulationResponse{header: make(http.Header)}
	p.g.ServeHTTP(rec, r)
	if err := ctx.Err(); err != nil {
		return simulationDecision{}, err
	}
	if s.Session != 0 {
		for _, cookie := range (&http.Response{Header: rec.header}).Cookies() {
			if cookie.Name == visitorCookieName {
				p.cookies[s.Session] = cookie
			}
		}
	}
	d := simulationDecision{
		Status: rec.status, ReachedOrigin: p.origin.reached, Reason: "forwarded",
		Observed: simulationDelta(observed, m.Observed), Signals: simulationDelta(signals, m.Signals),
	}
	d.RetryAfterSeconds, _ = strconv.Atoi(rec.header.Get("Retry-After"))
	if !d.ReachedOrigin && d.Status == http.StatusOK && p.g.config.AgentCanary != nil && p.g.config.AgentCanary.Decoys != nil {
		// An interactive decoy or its optional crawler policy was served
		// locally. Neither is a rejection or an upstream response.
		d.Reason = "local_decoy"
	} else if !d.ReachedOrigin {
		reasons := simulationDelta(rejected, m.Rejected)
		if len(reasons) != 1 || m.UpstreamFailures != 0 {
			return simulationDecision{}, errors.New("simulation could not account for a local response")
		}
		d.Reason = reasons[0]
	}
	return d, nil
}

func (r *simulationReport) compare(current, candidate simulationDecision) {
	s := &r.Summary
	s.Requests++
	if current.ReachedOrigin {
		s.CurrentForwarded++
		if !candidate.ReachedOrigin {
			s.NewlyBlocked++
		}
	}
	if candidate.ReachedOrigin {
		s.CandidateForwarded++
		if !current.ReachedOrigin {
			s.NewlyForwarded++
		}
	}
	changed := current.Status != candidate.Status || current.ReachedOrigin != candidate.ReachedOrigin ||
		current.Reason != candidate.Reason || current.RetryAfterSeconds != candidate.RetryAfterSeconds ||
		!slices.Equal(current.Observed, candidate.Observed) || !slices.Equal(current.Signals, candidate.Signals)
	if changed {
		s.Changed++
	}
	r.Results = append(r.Results, simulationComparison{s.Requests, changed, current, candidate})
}

func simulatePolicies(ctx context.Context, args []string, out io.Writer) error {
	if len(args) != 3 {
		return errors.New("usage: aegis --simulate current.json candidate.json scenarios.json")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	tokens := make(map[string]string)
	current, err := newSimulationPolicy(args[0], "current", tokens)
	if err != nil {
		return err
	}
	candidate, err := newSimulationPolicy(args[1], "candidate", tokens)
	if err != nil {
		return err
	}
	data, err := simulationFile(args[2], "scenarios")
	if err != nil {
		return err
	}
	var plan struct {
		StartAt  string          `json:"startAt"`
		Requests json.RawMessage `json:"requests"`
	}
	if _, err := decodeObject(data, &plan); err != nil || len(plan.Requests) == 0 {
		return errors.New("expected a scenario object with startAt and 1..4096 requests")
	}
	// Count while decoding. Even a dense array of tiny elements cannot cause
	// an unbounded slice of requests to be allocated before the size check.
	steps := json.NewDecoder(bytes.NewReader(plan.Requests))
	if tok, err := steps.Token(); err != nil || tok != json.Delim('[') || !steps.More() {
		return errors.New("requests must be a nonempty array")
	}
	start, err := time.Parse(time.RFC3339Nano, plan.StartAt)
	if err != nil || !utcPattern.MatchString(plan.StartAt) || start.Year() < 1970 || start.Year() > 9998 {
		return errors.New("startAt must be a UTC timestamp ending in Z, year 1970..9998")
	}
	report := simulationReport{Limitations: []string{
		"Sequential synthetic requests only. Origin responses are supplied by the scenario.",
		"Credential IDs model scope and expiry. Secrets and token rotation are not verified.",
		"AI, shared or stored intelligence, dashboard and repository activity are excluded.",
		"No network, concurrent load, application behavior or deployment validation.",
	}}
	var prior int64
	for steps.More() {
		if err := ctx.Err(); err != nil {
			return err
		}
		var raw json.RawMessage
		if report.Summary.Requests >= simulationMaxSteps || steps.Decode(&raw) != nil {
			return errors.New("expected at most 4096 simulation requests")
		}
		step, err := simulationRequest(raw, prior, tokens)
		if err != nil {
			return fmt.Errorf("simulation request %d: %w", report.Summary.Requests+1, err)
		}
		prior = step.AtMS
		at := start.Add(time.Duration(prior) * time.Millisecond)
		a, err := current.replay(ctx, at, step, tokens[step.CredentialID])
		if err != nil {
			return err
		}
		b, err := candidate.replay(ctx, at, step, tokens[step.CredentialID])
		if err != nil {
			return err
		}
		report.compare(a, b)
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(report)
}
