package main

import (
	_ "embed"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"time"
)

//go:embed dashboard.html
var dashboardHTML []byte

//go:embed dashboard.css
var dashboardCSS []byte

//go:embed dashboard.js
var dashboardJS []byte

type trafficSample struct {
	At        time.Time `json:"at"`
	Requests  int64     `json:"requests"`
	Forwarded int64     `json:"forwarded"`
	Rejected  int64     `json:"rejected"`
}

type dashboard struct {
	repository *repositoryMonitor
	g          *guard
	host       string
	started    time.Time
	mu         sync.Mutex
	last       trafficSample
	history    []trafficSample
	auth       dashboardAuth
	settings   providerManager
}

func (d *dashboard) sample(now time.Time) {
	m := d.g.snapshot()
	total := trafficSample{At: now.UTC(), Requests: m.Requests, Forwarded: m.Forwarded}
	for _, n := range m.Rejected {
		total.Rejected += n
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	delta := trafficSample{total.At, total.Requests - d.last.Requests, total.Forwarded - d.last.Forwarded, total.Rejected - d.last.Rejected}
	d.last = total
	d.history = append(d.history, delta)
	if len(d.history) > 60 {
		d.history = d.history[1:]
	}
}

func (d *dashboard) status(w http.ResponseWriter) {
	now := d.g.now().UTC()
	d.mu.Lock()
	history := slices.Clone(d.history)
	d.mu.Unlock()
	repo, events, ai := d.repository.snapshot(), d.g.events.snapshot(), d.g.ai.status(now)
	defense := assessDefense(now, repo, events, ai)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(struct {
		Intelligence     *intelligenceStatus   `json:"intelligence,omitempty"`
		Version          string                `json:"version"`
		Mode             string                `json:"mode"`
		StartedAt        time.Time             `json:"startedAt"`
		Now              time.Time             `json:"now"`
		Metrics          Metrics               `json:"metrics"`
		History          []trafficSample       `json:"history"`
		AI               aiStatus              `json:"ai"`
		ProviderSettings providerSettings      `json:"providerSettings"`
		ProtectionHealth *protectionHealth     `json:"protectionHealth,omitempty"`
		Repository       *repositoryStatus     `json:"repository,omitempty"`
		ProtectionEvents protectionEventStatus `json:"protectionEvents"`
		Site             dashboardSite         `json:"site"`
		Protection       protectionStatus      `json:"protection"`
		Defense          defenseStatus         `json:"defense"`
	}{d.g.intelligence.status(now), version, d.g.config.Mode, d.started, now, d.g.snapshot(), history, ai, d.providerSettings(ai), d.g.protectionHealth(now), repo, events, d.site(), d.g.protection(), defense})
}

// Only this dedicated loopback listener serves the embedded console.
// No CORS, query credentials, persistent policy edits or public proxy route.
func (d *dashboard) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	origins := r.Header.Values("Origin")
	fetchSite := r.Header.Get("Sec-Fetch-Site")
	if r.Host != d.host || len(origins) > 1 || len(origins) == 1 && origins[0] != d.origin(r) || fetchSite == "cross-site" || fetchSite == "same-site" {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	const feedbackPath = "/api/incidents/feedback"
	const providerPath = "/api/provider"
	const checkPath = "/api/repository/check"
	const enablePath = "/api/challenges/enable"
	const disablePath = "/api/challenges/disable"
	switchRequest := r.URL.Path == enablePath || r.URL.Path == disablePath
	method := http.MethodGet
	if switchRequest || r.URL.Path == providerPath || r.URL.Path == feedbackPath || r.URL.Path == checkPath || r.URL.Path == "/api/login" || r.URL.Path == "/api/logout" {
		method = http.MethodPost
	}
	if r.Method != method {
		h.Set("Allow", method)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	// Browser mutations always require an explicit same-origin request. This
	// also applies to bearer clients, preserving the repository API boundary.
	if method == http.MethodPost && len(origins) != 1 {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	switch r.URL.Path {
	case "/":
		h.Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(dashboardHTML)
	case "/dashboard.css":
		h.Set("Content-Type", "text/css; charset=utf-8")
		_, _ = w.Write(dashboardCSS)
	case "/dashboard.js":
		h.Set("Content-Type", "text/javascript; charset=utf-8")
		_, _ = w.Write(dashboardJS)
	case "/api/login":
		d.login(w, r)
	case "/api/session":
		d.session(w, r)
	case "/api/logout":
		d.logout(w, r)
	case "/api/status", providerPath, feedbackPath, checkPath, enablePath, disablePath:
		if code := d.authorize(r, method == http.MethodPost); code != 0 {
			if code == http.StatusUnauthorized {
				h.Set("WWW-Authenticate", `Bearer realm="Aegis dashboard"`)
			}
			w.WriteHeader(code)
			return
		}
		if method == http.MethodPost {
			if r.URL.Path == providerPath {
				d.changeProvider(w, r)
				return
			}
			if r.URL.Path == feedbackPath {
				d.submitFeedback(w, r)
				return
			}
			if r.ContentLength != 0 || len(r.TransferEncoding) > 0 {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if switchRequest {
				d.changeChallenges(w, r, r.URL.Path == enablePath)
				return
			}
			if d.repository == nil {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			if wait := d.repository.request(time.Now()); wait > 0 {
				h.Set("Retry-After", strconv.Itoa(wait))
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			w.WriteHeader(http.StatusAccepted)
			return
		}
		d.status(w)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}
