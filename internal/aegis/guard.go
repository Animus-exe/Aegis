package aegis

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	accessHeader = "X-Aegis-Access-Token"
	legacyHeader = "X-Ironmask-Access-Token"
)

type guard struct {
	traffic   *trafficLog
	ipHistory *ipHistory
	*counters
	notifier         *notifier
	ai               *aiMonitor
	dashboardDigest  [32]byte
	config           *Config
	public, upstream *url.URL
	transport        *http.Transport
	limits           *limits
	access           *accessTracker
	activity         *activityTracker
	scraping         *scrapeDetector
	visitors         *visitorSigner
	agentSessions    *agentSessions
	decoys           decoyControl
	sandbox          *sandboxTimeline
	violations       *violationTracker
	now              func() time.Time
	timeout          time.Duration
	buffers          copyBuffers
}

// Reuse fixed-size response buffers. Uploads are separately bounded by policy.
type copyBuffers struct{ pool sync.Pool }

func (p *copyBuffers) Get() []byte {
	if b, ok := p.pool.Get().(*[]byte); ok {
		return *b
	}
	return make([]byte, 32<<10)
}
func (p *copyBuffers) Put(b []byte) { p.pool.Put(&b) }

func newGuard(c *Config) (*guard, error) {
	public, err := url.Parse(c.PublicOrigin)
	if err != nil {
		return nil, err
	}
	upstream, err := url.Parse(c.UpstreamOrigin)
	if err != nil {
		return nil, err
	}
	timeout := time.Duration(c.TimeoutMs) * time.Millisecond
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	// The only permitted destination is the configured origin. No environment proxy.
	transport := &http.Transport{
		Protocols:              protocols,
		DialContext:            (&net.Dialer{Timeout: min(timeout, 5*time.Second), KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout:    min(timeout, 10*time.Second),
		DisableCompression:     true,
		MaxConnsPerHost:        c.MaxConcurrent,
		MaxIdleConnsPerHost:    c.MaxConcurrent,
		IdleConnTimeout:        60 * time.Second,
		MaxResponseHeaderBytes: 64 << 10,
	}
	secrets, err := c.loadSecrets()
	if err != nil {
		return nil, err
	}
	notifications, err := c.loadNotifier()
	if err != nil {
		return nil, err
	}
	counts := newCounters(c)
	g := &guard{traffic: newTrafficLog(c.Dashboard), config: c, public: public, upstream: upstream, limits: newLimits(c),
		notifier: notifications,
		ai:       newAIMonitor(c.effectiveProvider(secrets), counts, secrets.key), dashboardDigest: secrets.dashboard,
		now: time.Now, timeout: timeout, transport: transport, counters: counts,
		access: newAccessTracker(c), activity: newActivityTracker(c), scraping: newScrapeDetector(c), violations: newViolationTracker(c)}
	g.sandbox, err = c.loadSandbox(context.Background(), g.now())
	if err != nil {
		return nil, err
	}
	if g.scraping != nil {
		g.visitors = g.scraping.visitors
	}
	if c.AgentCanary != nil || c.Dashboard != nil {
		rt, err := c.loadDecoyRuntime(context.Background(), timeout, &g.decoys.pool)
		if err != nil {
			return nil, err
		}
		g.decoys.current.Store(rt)
		if c.Dashboard != nil {
			g.decoys.analytics = new(decoyAnalytics)
		}
	}
	if c.canGuardDecoys() && (c.publicDashboard() || c.AgentCanary != nil && (c.AgentCanary.CooldownSeconds > 0 || c.AgentCanary.Decoys != nil && c.AgentCanary.Decoys.Level == "guarded")) {
		g.agentSessions = newAgentSessions(c.MaxTrackedClients)
	}
	if g.visitors == nil && (g.agentSessions != nil || c.AI != nil && c.AI.SessionCookie || g.access.usesSessions() || g.limits.probeSessions.rows != nil) {
		g.visitors = newVisitorSigner()
	}
	if c.Intelligence != nil {
		store, err := c.intelligenceBackend()
		if err != nil {
			return nil, err
		}
		g.intelligence = newIntelligenceEngine(g, store)
	}
	return g, nil
}

func (g *guard) validHost(host string) bool {
	if strings.EqualFold(host, g.public.Host) {
		return true
	}
	if g.public.Port() != "" {
		return false
	}
	port := ":80"
	if g.public.Scheme == "https" {
		port = ":443"
	}
	return strings.EqualFold(host, g.public.Host+port)
}

func (g *guard) clientIP(r *http.Request) string {
	peer, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return ""
	}
	peer = normalizeAddress(peer)
	if !slices.Contains(g.config.TrustedProxies, peer) {
		return peer
	}
	values := r.Header.Values("X-Forwarded-For")
	if len(values) != 1 {
		return ""
	}
	return normalizeAddress(strings.TrimSpace(values[0]))
}

func accessToken(h http.Header) string {
	current, legacy := h.Values(accessHeader), h.Values(legacyHeader)
	if len(current)+len(legacy) != 1 {
		return ""
	}
	if len(current) == 1 {
		return current[0]
	}
	return legacy[0]
}

func (g *requestGuard) refuse(w http.ResponseWriter, status int, reason string, retry int, route *Route) {
	if status == http.StatusTooManyRequests && g.login != 0 {
		g.loginFailure(route)
	}
	g.record(reason, true, route)
	writeRefusal(w, status, reason, retry)
}

func writeRefusal(w http.ResponseWriter, status int, reason string, retry int) {
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	h.Set("Connection", "close")
	if status == http.StatusUnauthorized {
		h.Set("WWW-Authenticate", `AegisToken realm="aegis"`)
	}
	if retry > 0 {
		h.Set("Retry-After", strconv.Itoa(retry))
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(struct {
		Error string `json:"error"`
	}{reason})
}

// Scope only the probe history. The IP used for rate limits and forwarding
// stays unchanged. Both scopes share a single bounded table.
func probeKey(client string, route *Route) string {
	if route != nil && route.ProbeScope == "route" {
		return client + "\x00" + route.ID
	}
	return client
}

func (g *requestGuard) miss(a probeAttempt, client, path string) {
	a.shield.denied(g, client, path)
	if a.address == "" {
		return // A shadow retry would have stopped before reaching the origin.
	}
	address, session := g.limits.recordMisses(a, path, g.now())
	g.signal(address)
	if session != address {
		g.signal(session)
	}
}

// Record just the first failed check for a request. The route owns the
// schema. No field names, values or request contents enter the counters.
func (g *requestGuard) contractRefusal(w http.ResponseWriter, client string, route *Route, reason string, evidence func(string) bool) bool {
	if reason == "" {
		return false
	}
	if route.Contract.Action == "reject" {
		g.violation(client, route, reason)
		if evidence("contract") {
			return true
		}
		if g.config.Mode == "enforce" && !route.MonitorOnly {
			g.refuse(w, http.StatusBadRequest, reason, 0, route)
			return true
		}
	}
	g.record(reason, false, route)
	return false
}

// Per-request context carries only keyed in-memory identities. Background
// signals without a request keep their source count unavailable.
type requestGuard struct {
	*guard
	source, login uint64
	attempt       activityAttempt
	entry         *trafficEvent
	route         *Route
}

func (g *requestGuard) record(reason string, rejected bool, route *Route) {
	if e := g.entry; e != nil {
		if e.Reason == "" || rejected {
			e.Reason = reason
		}
		action := "observed"
		if rejected {
			action = "blocked"
			e.Action = action
		}
		if reason != "route_not_found" {
			e.highlight(protectionSeverity(reason, action), reason)
		}
	}
	g.recordSource(reason, rejected, route, g.source)
}

func (g *requestGuard) signalRoute(reason string, route *Route) {
	g.watchSignal(reason)
	g.signalSource(reason, route, g.source)
}

func (g *requestGuard) signal(reason string) {
	g.signalRoute(reason, g.route)
}

func (g *requestGuard) loginFailure(route *Route) {
	t := g.config.Intelligence.thresholds()
	level, crossed, failures := g.failureTracker().failure(g.now(), route, "", g.login, g.source, t)
	if g.entry != nil {
		if failures > 0 {
			g.entry.PageFailures, g.entry.WindowSeconds = failures, t.WindowSeconds
		}
		g.entry.highlight(level, "password_guessing")
	}
	if crossed {
		// The collector already has the underlying failure count. Emit one
		// dashboard signal per crossing without recording a second trace.
		g.signalRoute("password_guessing", route)
	}
}

func (g *requestGuard) upstreamFailure() {
	g.count(&g.m.UpstreamFailures)
	if g.intelligence != nil {
		g.intelligence.collector.note(g.now(), nil, "", "upstream_failure")
	}
}

func (proxy *guard) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == proxyHealthPath {
		proxy.serveHealth(w, r)
		return
	}
	g := &requestGuard{guard: proxy}
	g.count(&g.m.Requests)
	var tracked *Route
	if g.intelligence != nil {
		// Count once per request, including pre-routing denials. Route IDs are
		// captured only after canonicalization and host validation.
		defer func() { g.intelligence.collector.noteSource(g.now(), tracked, "", "request", g.source) }()
	}
	reject := func(status int, reason string) { g.refuse(w, status, reason, 0, tracked) }
	client := g.clientIP(r)
	if g.traffic != nil {
		tw := &trafficWriter{ResponseWriter: w, start: time.Now()}
		w = tw
		g.entry = &trafficEvent{Kind: "web", Input: "proxy", Format: "proxy", Method: safeMethod(r.Method), Monitor: g.config.Mode != "enforce",
			HTTPVersion: safeHTTPVersion(r.Proto), HasQuery: strings.Contains(r.RequestURI, "?"), AddressField: "peer"}
		if peer, _, err := net.SplitHostPort(r.RemoteAddr); err == nil && slices.Contains(g.config.TrustedProxies, normalizeAddress(peer)) {
			g.entry.AddressField = "trusted_proxy"
		}
		defer g.endTraffic(tw, client)
	}
	if g.intelligence != nil {
		g.source = g.intelligence.collector.key(client)
	}
	if r.Method == http.MethodConnect {
		reject(405, "method_not_allowed")
		return
	}
	if r.Header.Get("Upgrade") != "" {
		reject(501, "unsupported_upgrade")
		return
	}
	if !g.validHost(r.Host) {
		reject(400, "invalid_host")
		return
	}
	if client == "" {
		reject(400, "invalid_client")
		return
	}
	if r.Trailer != nil || r.Header.Values("Trailer") != nil {
		reject(400, "unsupported_trailers")
		return
	}
	if len(r.TransferEncoding) != 0 && !slices.Equal(r.TransferEncoding, []string{"chunked"}) {
		reject(400, "unsupported_transfer_encoding")
		return
	}
	c := g.config
	if r.ContentLength > c.MaxBodyBytes {
		reject(413, "body_too_large")
		return
	}
	path, target, err := canonicalTarget(r.RequestURI)
	if err != nil {
		reject(400, "invalid_target")
		return
	}

	route := c.matchRoute(path)
	if g.entry != nil {
		g.entry.webTarget(c, route, path)
	}
	if tracker := g.failureTracker(); tracker != nil && c.Intelligence.loginPage(route, pathKey(path)) {
		g.login = tracker.key(pathKey(path))
	}
	if c.Dashboard != nil || g.intelligence != nil {
		tracked = route
		g.route = route
	}
	indicator, artexBlocked, family := g.classifyClient(r.Header)
	if family == "artex" && g.intelligence != nil {
		g.intelligence.collector.note(g.now(), nil, "", "artex")
	}
	if g.entry != nil && family != "unlabelled" {
		g.entry.Family = family
	}
	// Publishing database-backed responses requires an explicit per-route
	// decision, including when behavioral controls run in observe mode.
	if route != nil && route.Access == "public" && route.SecurityClass == "database" && !route.AllowPublicData {
		reject(http.StatusForbidden, "database_exposure")
		return
	}
	private := route != nil && route.Access == "private"
	var token string
	if private {
		token = accessToken(r.Header)
		if !c.authenticate(route, r.Method, token, g.now()) {
			g.challenge(r.Header, client, route)
			reject(401, "authentication_required")
			return
		}
	}
	// Private authorization stays independent of public session controls.
	var trial *sandboxTrial
	if route != nil && route.MonitorOnly && c.Mode == "enforce" {
		trial = &sandboxTrial{}
	} else if !private && g.sandbox != nil {
		trial = g.sandbox.begin(g.now())
	}
	rt := g.decoys.current.Load()
	if !private && rt != nil && g.agentControl(w, r, client, path, artexBlocked, tracked, rt, family, trial) {
		return
	}
	if indicator == "block" && !trial.wouldBlock("client_policy") {
		reject(http.StatusForbidden, "client_policy")
		return
	}
	if indicator == "observe" {
		g.record("client_policy", false, tracked)
	}
	review := c.AI.covers(route)
	reviewSession := review && (c.AI.SessionCookie || route.Scraping != nil && route.Scraping.VisitorCookie)
	var visitor string
	if reviewSession || route != nil && (route.AccessProbing.signed() || route.ProbeSessionDistinctPaths > 0 ||
		route.activity != nil && route.Scraping != nil && route.Scraping.VisitorCookie) {
		visitor = g.visitors.read(r.Header, g.now())
	}
	var probe probeAttempt
	if !private {
		// Even an isolated route must honor an existing site-wide cooldown.
		probe = probeFor(client, visitor, route)
		if rt != nil && rt.shield != nil {
			probe.shield = rt.shield
			if retry := rt.shield.tracker.retryAfter(rt.shield.attempt(client), g.now()); retry > 0 && !trial.wouldBlock("probing_cooldown") {
				g.signalRoute("decoy_probe_blocked", tracked)
				g.refuse(w, 429, "probing_cooldown", retry, tracked)
				return
			}
		}
		if retry := g.limits.probeRetry(client, probe, g.now()); retry > 0 {
			if c.Mode == "enforce" {
				if !trial.wouldBlock("probing_cooldown") {
					g.refuse(w, 429, "probing_cooldown", retry, tracked)
					return
				}
			} else {
				g.record("probing_cooldown", false, tracked)
			}
			probe.address = ""
		}
		if c.Routes != nil && route == nil {
			g.miss(probe, client, path)
			reject(404, "route_not_found")
			return
		}
	}
	access, ok := g.admitAccess(w, route, client, visitor, trial)
	if !ok {
		return
	}
	if access.address != "" && probe.address != "" && route.activity != nil &&
		!g.admitActivity(w, route, access, visitor, trial) {
		return
	}
	var reviewKey string
	if review {
		now := g.now()
		reviewKey = g.ai.identity(route, client)
		if reviewSession && visitor != "" {
			reviewKey = g.ai.scopedIdentity(route, signedScope, visitor)
		}
		if g.ai.fullScope(reviewKey) {
			if reason, retry := g.ai.admit(route, reviewKey, now); retry > 0 && !trial.wouldBlock(reason) {
				g.refuse(w, 429, reason, retry, route)
				return
			}
		}
	}
	// A shadow rule can allow the request to continue through other rules
	// and the origin. Use at most one piece of evidence for that request.
	evidence := func(kind string) bool {
		if reviewKey != "" {
			// An address alone cannot identify a visitor. Only substitute
			// a retry response for a local refusal, never for a valid read.
			if !g.ai.fullScope(reviewKey) && kind != "limit" && c.Mode == "enforce" {
				if reason, retry := g.ai.admit(route, reviewKey, g.now()); retry > 0 && !trial.wouldBlock(reason) {
					g.refuse(w, 429, reason, retry, route)
					return true
				}
			}
			g.ai.record(route, reviewKey, path, kind, g.now())
			reviewKey = ""
		}
		return false
	}
	verify := route != nil && route.Scraping.hasChallenge() && g.scraping.challengesEnabled() &&
		r.Method == http.MethodPost && target == path+"?__aegis_verify=1"
	if route != nil && !verify && !slices.Contains(route.Methods, r.Method) {
		if !private {
			g.violation(client, route, "method")
			g.miss(probe, client, path)
			if evidence("method") {
				return
			}
		}
		w.Header().Set("Allow", strings.Join(route.Methods, ", "))
		g.recordActivity(route, path, http.StatusMethodNotAllowed, trial)
		reject(405, "method_not_allowed")
		return
	}

	if g.groupCooldown(w, client, route, trial) {
		return
	}
	read, ok := g.admitRead(w, r, route, client, path, trial)
	if !ok {
		return
	}
	release, reason, retry := g.limits.acquireTrial(client, route, g.now(), c.isDenied(path), trial)
	if reason != "" {
		switch reason {
		case "protected_path":
			probe.shield.denied(g, client, path)
			if evidence("protected_path") {
				return
			}
		case "client_rate", "route_client_rate", "route_group_client_rate", "route_sustained_rate":
			evidence("limit")
		default:
			if reviewKey != "" && release == nil && aggregatePressure(reason) {
				g.ai.recordPressure(g.now(), reason)
			}
		}
		limited := tracked
		if strings.HasPrefix(reason, "route_") {
			limited = route
		}
		if release == nil {
			status := 429
			switch reason {
			case "protected_path":
				status = 403
			case "route_capacity", "route_group_capacity", "capacity":
				status = 503
			}
			g.refuse(w, status, reason, retry, limited)
			return
		}
		if trial == nil {
			g.record(reason, false, limited)
		}
	}
	defer release()
	// This form is consumed locally. It cannot reach an application route.
	// A fresh GET after success must still satisfy every normal policy.
	if verify {
		g.verifyReading(w, r, route, client, path)
		return
	}

	// Charge the request before parsing its inputs. Check headers before
	// accepting an upload, including an Expect: 100-continue exchange.
	checkBody := false
	if route != nil && route.Contract != nil {
		reason := route.Contract.checkHead(r, route, path, target)
		if g.contractRefusal(w, client, route, reason, evidence) {
			return
		}
		checkBody = reason == ""
	}
	deadline := time.Now().Add(g.timeout)
	ctx, cancel := context.WithDeadline(r.Context(), deadline)
	defer cancel()
	controller := http.NewResponseController(w)
	// Leave enough time for a small local timeout response after dispatch ends.
	_ = controller.SetWriteDeadline(deadline.Add(time.Second))
	req := r.WithContext(ctx)
	var body []byte
	if r.Body != nil && r.Body != http.NoBody {
		_ = controller.SetReadDeadline(deadline)
		// Nginx normally supplies the length. Allocate that validated size once
		// instead of repeatedly growing a buffer for larger uploads.
		var err error
		if r.ContentLength > 0 {
			body = make([]byte, r.ContentLength)
			_, err = io.ReadFull(r.Body, body)
		} else {
			body, err = io.ReadAll(http.MaxBytesReader(w, r.Body, c.MaxBodyBytes))
		}
		if err != nil {
			// Do not let net/http drain a failed or oversized upload on close.
			_ = controller.SetReadDeadline(time.Now())
			var tooLarge *http.MaxBytesError
			var timeout net.Error
			switch {
			case errors.As(err, &tooLarge):
				reject(413, "body_too_large")
			case errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.As(err, &timeout) && timeout.Timeout():
				reject(408, "upload_timeout")
			default:
				reject(400, "invalid_body")
			}
			return
		}
		_ = controller.SetReadDeadline(time.Time{})
		if len(r.Trailer) != 0 {
			reject(400, "unsupported_trailers")
			return
		}
		req.Body = io.NopCloser(bytes.NewReader(body))
		req.ContentLength = int64(len(body))
		req.TransferEncoding = nil
	}
	if checkBody {
		reason := route.Contract.checkBody(req.Method, body)
		if g.contractRefusal(w, client, route, reason, evidence) {
			return
		}
	}
	if ctx.Err() != nil {
		reject(408, "upload_timeout")
		return
	}
	// An upload may have outlived the credential that admitted it.
	if private && !c.authenticate(route, req.Method, token, g.now()) {
		reject(401, "authentication_required")
		return
	}
	// A retry never skips the ordinary admission, credential, budget or
	// contract checks. No upstream request or sleeping worker is needed.
	if read.key != "" && (route.Scraping.BurstPause || route.Scraping.BurstChallenge) {
		if (!route.Scraping.hasChallenge() || g.scraping.challengesEnabled()) && g.pauseRead(w, req, route, read, path, target, trial) {
			return
		}
	}
	g.forward(w, req, client, path, target, route, read, access, probe, reviewKey, trial, family)
}

// ReverseProxy already removed hop-by-hop fields. Strip additional client
// identity and routing overrides, including underscore aliases used by CGI.
func stripOverrides(h http.Header) {
	for field := range h {
		key := strings.ReplaceAll(strings.ToLower(field), "_", "-")
		switch key {
		case "x-real-ip", "x-client-ip", "x-cluster-client-ip", "x-envoy-external-address",
			"x-internal", "cf-connecting-ip", "cf-connecting-ipv6", "true-client-ip", "fastly-client-ip",
			"x-original-url", "x-rewrite-url", "x-original-uri", "x-http-method-override", "x-http-method",
			"x-method-override", "x-aegis-access-token", "x-ironmask-access-token",
			"forwarded", "expect", "te", "trailer", "content-length", "transfer-encoding", "proxy":
			delete(h, field)
		default:
			if strings.HasPrefix(key, "x-forwarded-") || strings.HasPrefix(key, "x-protection-") {
				delete(h, field)
			}
		}
	}
}

// The HTTP transport may populate late trailers at EOF. Return a separate
// response so they cannot change the headers accepted by the proxy.
type originTransport struct{ *http.Transport }

func (t originTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	res, err := t.Transport.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	copy := *res
	copy.Trailer = nil
	return &copy, nil
}

var quietLog = log.New(io.Discard, "", 0)

func preventResponseStorage(h http.Header) {
	h.Set("Cache-Control", "private, no-store")
	for _, key := range []string{"CDN-Cache-Control", "Cloudflare-CDN-Cache-Control", "Surrogate-Control", "X-Accel-Expires"} {
		h.Del(key)
	}
}

func (g *requestGuard) forward(w http.ResponseWriter, r *http.Request, client, path, target string, route *Route, read readAttempt, access accessAttempt, probe probeAttempt, reviewKey string, trial *sandboxTrial, family string) {
	dst, err := url.ParseRequestURI(target)
	if err != nil {
		g.refuse(w, 400, "invalid_target", 0, nil)
		return
	}
	dst.Scheme, dst.Host = g.upstream.Scheme, g.upstream.Host
	var appSession bool
	proxy := httputil.ReverseProxy{
		ErrorLog: quietLog, Transport: originTransport{g.transport}, BufferPool: &g.buffers,
		Rewrite: func(pr *httputil.ProxyRequest) {
			out := pr.Out
			out.URL, out.Host, out.RequestURI = dst, dst.Host, ""
			stripOverrides(out.Header)
			// Cookies issued before a configuration change may still arrive.
			// Keep the reserved name private even with all trackers disabled.
			stripVisitorCookie(out.Header)
			// Check the headers the app actually receives. Aegis's own
			// visitor cookie does not make an anonymous page personalized.
			if g.config.NoStoreAppSessions {
				appSession = len(out.Header.Values("Authorization")) > 0 || len(out.Header.Values("Cookie")) > 0
			}
			out.Header.Set("X-Forwarded-For", client)
			out.Header.Set("X-Forwarded-Host", g.public.Host)
			out.Header.Set("X-Forwarded-Proto", g.public.Scheme)
		},
		ModifyResponse: func(res *http.Response) error {
			if res.StatusCode == http.StatusSwitchingProtocols {
				return errors.New("unsupported origin upgrade")
			}
			if g.intelligence != nil || g.login != 0 {
				switch res.StatusCode {
				case 401, 403, 429:
					if g.login != 0 {
						g.loginFailure(route)
					} else if res.StatusCode != 429 {
						g.intelligence.collector.noteSource(g.now(), route, "origin_denied", "signal", g.source)
					}
				case 404, 405:
					if g.intelligence != nil {
						g.intelligence.collector.noteSource(g.now(), route, "origin_miss", "signal", g.source)
					}
				}
			}
			h := res.Header
			stripVisitorSetCookie(h)
			h.Del("X-Accel-Redirect")
			if route != nil && route.Access == "private" {
				preventResponseStorage(h)
				return nil
			}
			g.recordActivity(route, path, res.StatusCode, trial)
			if g.config.NoStoreAppSessions && (appSession || len(h.Values("Set-Cookie")) > 0 ||
				res.StatusCode == http.StatusUnauthorized || res.StatusCode == http.StatusForbidden) {
				preventResponseStorage(h)
			}
			if res.StatusCode == 404 || res.StatusCode == 405 {
				g.miss(probe, client, path)
				g.ai.record(route, reviewKey, path, "miss", g.now())
			} else if res.StatusCode == 401 || res.StatusCode == 403 {
				probe.shield.denied(g, client, path)
				if access.address != "" {
					triggered, full := g.access.denied(access, route.AccessProbing, path, g.now())
					if triggered {
						g.signalRoute("access_probing", route)
					}
					if full {
						g.signalRoute("access_probing_table_full", route)
					}
				}
				g.ai.record(route, reviewKey, path, "denied", g.now())
			} else {
				if access.address != "" && access.session != "" && res.StatusCode >= 200 && res.StatusCode < 300 {
					g.access.success(access, route.AccessProbing, g.now())
				}
				// Issue one visitor cookie shared by all enabled features.
				// Credit a clean response to its new session. Aggregate reading
				// evidence still belongs to the identity that sent the request.
				successKey := reviewKey
				readingCookie := read.issue && htmlPage(res)
				issueAccess := route != nil && route.AccessProbing.signed() && access.session == ""
				issueProbe := probe.threshold > 0 && probe.session == ""
				issueAI := reviewKey != "" && g.ai.cfg.SessionCookie && reviewKey[0] != signedScope
				if (readingCookie || issueAI || issueAccess || issueProbe) && res.StatusCode >= 200 && res.StatusCode < 300 {
					id := g.visitors.issue(h, g.now())
					if readingCookie {
						read.issuedTo = g.scraping.historyKey(read.namespace(route), "visit:"+id)
						g.signalRoute("scraping_cookie_issued", route)
					}
					if issueAI {
						successKey = g.ai.scopedIdentity(route, signedScope, id)
					}
					if (reviewKey != "" || readingCookie && g.config.AI.covers(route)) && g.ai.cfg.Reassess {
						g.ai.rememberBoundary(g.ai.boundaryIdentity(id, true), route, g.now())
					}
				} else if reviewKey != "" && g.ai.cfg.Reassess && res.StatusCode >= 200 && res.StatusCode < 400 {
					g.ai.rememberBoundary(g.boundaryKey(r.Header, client), route, g.now())
				}
				if kind, profile := g.recordRead(read, route, path, target, res); kind != "" && reviewKey != "" && g.ai.reviewsReading(kind, profile) {
					g.ai.record(route, reviewKey, path, kind, g.now(), profile)
				} else if successKey != "" && res.StatusCode >= 200 && res.StatusCode < 400 {
					g.ai.record(route, successKey, path, "success", g.now())
				}
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, req *http.Request, err error) {
			if errors.Is(req.Context().Err(), context.Canceled) {
				return
			}
			g.upstreamFailure()
			if errors.Is(err, context.DeadlineExceeded) || errors.Is(req.Context().Err(), context.DeadlineExceeded) {
				g.refuse(w, 504, "upstream_timeout", 0, route)
			} else {
				g.refuse(w, 502, "upstream_failed", 0, route)
			}
		},
	}
	// Once headers have gone out, ReverseProxy aborts a truncated stream.
	defer func() {
		if failure := recover(); failure != nil {
			if failure == http.ErrAbortHandler && r.Context().Err() != context.Canceled {
				g.upstreamFailure()
			}
			panic(failure)
		}
	}()
	if g.entry != nil {
		g.entry.Action = "forwarded"
		if trial != nil && trial.reason != "" {
			g.entry.Reason = trial.reason
			g.entry.highlight("low", trial.reason)
		}
	}
	trial.forwarded(g.guard, route, r.Method, family, g.source)
	g.forwarded(route)
	proxy.ServeHTTP(w, r)
}
