package aegis

import (
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"sync"
	"time"

	"aegis/web"
)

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
	sandbox := d.g.sandbox.report(now)
	mode := d.g.currentMode(now)
	if sandbox != nil && sandbox.Active {
		mode = "sandbox"
	}
	traffic := d.g.traffic.snapshot(now)
	if traffic != nil {
		traffic.History = d.g.ipHistory.status()
		defense.includeMonitored(now, traffic, mode == "logs-only" || mode == "monitor")
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(struct {
		Traffic          *trafficStatus        `json:"traffic,omitempty"`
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
		Notifications    *notificationStatus   `json:"notifications,omitempty"`
		Repository       *repositoryStatus     `json:"repository,omitempty"`
		ProtectionEvents protectionEventStatus `json:"protectionEvents"`
		Site             dashboardSite         `json:"site"`
		Protection       protectionStatus      `json:"protection"`
		Decoys           decoyStatus           `json:"decoys"`
		Sandbox          *sandboxReport        `json:"sandbox,omitempty"`
		Defense          defenseStatus         `json:"defense"`
	}{traffic, d.g.intelligence.status(now), version, mode, d.started, now, d.g.snapshot(), history, ai, d.providerSettings(ai), d.g.protectionHealth(now), d.g.notifier.status(), repo, events, d.site(), d.g.protection(), d.g.decoyStatus(now), sandbox, defense})
}

const timelinePath = "/api/traffic/source"
const directoryPath = "/api/traffic/sources"

var temporarySource = regexp.MustCompile(`^src-[0-9a-f]{12}$`)

// Use the authenticated POST boundary to keep identifiers out of URLs.
// An opaque source is only ever compared with other displayed labels.
func (d *dashboard) trafficQuery(w http.ResponseWriter, r *http.Request) {
	l := d.g.traffic
	if l == nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || len(r.Header.Values("Content-Type")) != 1 || len(r.Header.Values("Content-Encoding")) != 0 {
		w.WriteHeader(http.StatusUnsupportedMediaType)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 512))
	if err != nil || !json.Valid(body) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if r.URL.Path == directoryPath {
		d.sourceDirectory(w, r, body)
		return
	}
	var query timelineQuery
	if _, err := decodeObject(body, &query); err != nil || query.Source == "" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if query.ViewID != l.viewID {
		w.WriteHeader(http.StatusConflict)
		return
	}
	if l.showIPs {
		query.Source = normalizeAddress(query.Source)
	} else if !temporarySource.MatchString(query.Source) {
		query.Source = ""
	}
	if query.Source == "" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if query.History {
		if !l.showIPs || d.g.ipHistory == nil || !query.valid() {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		page, err := d.g.ipHistory.page(r.Context(), d.g.now(), query)
		if err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(page)
		return
	}
	l.mu.Lock()
	entries := l.recentLocked(d.g.now(), len(l.entries), l.retention, query.Source)
	full := l.total > uint64(len(l.entries))
	l.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(struct {
		Source      string         `json:"source"`
		Entries     []trafficEvent `json:"entries"`
		Overwritten bool           `json:"overwritten"`
	}{query.Source, entries, full})
}

func (d *dashboard) sourceDirectory(w http.ResponseWriter, r *http.Request, body []byte) {
	if !d.g.traffic.showIPs || d.g.ipHistory == nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	var q directoryQuery
	if _, err := decodeObject(body, &q); err != nil || !q.valid() {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if q.ViewID != d.g.traffic.viewID {
		w.WriteHeader(http.StatusConflict)
		return
	}
	s := d.g.ipHistory.directorySnapshot(d.g.now(), q.Snapshot)
	if s == nil {
		w.WriteHeader(http.StatusConflict)
		return
	}
	select {
	case <-r.Context().Done():
		return
	case <-time.After(750 * time.Millisecond):
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(map[string]string{"snapshot": s.summary.Snapshot})
	case <-s.ready:
		if s.err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		page := s.page(q)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(page)
	}
}

// Only this dedicated loopback listener serves the embedded console.
// No CORS, query credentials, public controls or public proxy route.
func (d *dashboard) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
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
	if switchRequest || r.URL.Path == timelinePath || r.URL.Path == directoryPath || r.URL.Path == sandboxPath || r.URL.Path == decoyPath || r.URL.Path == decoySuggestPath || r.URL.Path == providerPath || r.URL.Path == feedbackPath || r.URL.Path == checkPath || r.URL.Path == "/api/login" || r.URL.Path == "/api/logout" {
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
		_, _ = w.Write(web.HTML)
	case "/dashboard.css":
		h.Set("Content-Type", "text/css; charset=utf-8")
		_, _ = w.Write(web.CSS)
	case "/dashboard.js":
		h.Set("Content-Type", "text/javascript; charset=utf-8")
		_, _ = w.Write(web.JS)
	case "/instrument-sans.woff2":
		h.Set("Content-Type", "font/woff2")
		_, _ = w.Write(web.Font)
	case "/aegis.webp":
		h.Set("Content-Type", "image/webp")
		_, _ = w.Write(web.Artwork)
	case "/orca.svg":
		h.Set("Content-Type", "image/svg+xml")
		_, _ = w.Write(web.Orca)
	case "/api/login":
		d.login(w, r)
	case "/api/session":
		d.session(w, r)
	case "/api/logout":
		d.logout(w, r)
	case "/api/status", timelinePath, directoryPath, sandboxPath, decoyPath, decoySuggestPath, providerPath, feedbackPath, checkPath, enablePath, disablePath:
		if code := d.authorize(r, method == http.MethodPost); code != 0 {
			if code == http.StatusUnauthorized {
				h.Set("WWW-Authenticate", `Bearer realm="Aegis dashboard"`)
			}
			w.WriteHeader(code)
			return
		}
		if method == http.MethodPost {
			if r.URL.Path == timelinePath || r.URL.Path == directoryPath {
				d.trafficQuery(w, r)
				return
			}
			if r.URL.Path == sandboxPath {
				d.changeSandbox(w, r)
				return
			}
			if r.URL.Path == decoyPath {
				d.changeDecoys(w, r)
				return
			}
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
			if r.URL.Path == decoySuggestPath {
				d.suggestDecoys(w, r)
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
