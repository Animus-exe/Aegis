package aegis

import (
	"errors"
	"fmt"
	"hash/maphash"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

type TrafficConfig struct {
	ShowIPs          bool           `json:"showIPs,omitempty"`
	HistoryFile      string         `json:"historyFile,omitempty"`
	Inputs           []trafficInput `json:"inputs,omitempty"`
	TimelineCapacity int            `json:"timelineCapacity,omitempty"`
	TimelineMinutes  int            `json:"timelineMinutes,omitempty"`
}

type trafficInput struct {
	ID     string `json:"id"`
	Format string `json:"format"`
	File   string `json:"file"`
}

func (i *trafficInput) UnmarshalJSON(raw []byte) error {
	if _, err := decodeObject(raw, i); err != nil {
		return err
	}
	if !validID(i.ID) || i.ID == "proxy" || !secretPath(i.File) {
		return errors.New("use a short input ID and an absolute log file path")
	}
	switch i.Format {
	case "network", "ssh", "windows", "postgresql", "mysql", "database", "web", "caddy":
		return nil
	}
	return errors.New("expected network, ssh, windows, postgresql, mysql, database, web or caddy")
}

func (t *TrafficConfig) UnmarshalJSON(raw []byte) error {
	fields, err := decodeObject(raw, t)
	if err != nil {
		return err
	}
	if fields["timelineCapacity"] && (t.TimelineCapacity < trafficCapacity || t.TimelineCapacity > 16384) {
		return errors.New("timelineCapacity must be 512 to 16384 events")
	}
	if fields["timelineMinutes"] && (t.TimelineMinutes < 15 || t.TimelineMinutes > 1440) {
		return errors.New("timelineMinutes must be 15 to 1440 minutes")
	}
	if fields["historyFile"] && (!t.ShowIPs || !secretPath(t.HistoryFile)) {
		return errors.New("historyFile requires showIPs set to true and a private absolute file path")
	}
	if len(t.Inputs) > 16 {
		return errors.New("use at most 16 traffic inputs")
	}
	var ids []string
	for _, in := range t.Inputs {
		ids = append(ids, in.ID)
	}
	return checkList(ids, "traffic inputs")
}

const trafficCapacity = 512
const trafficRetention = 15 * time.Minute

// Fields are constrained to fixed vocabulary, numbers, configured labels
// and optional normalized IPs. Never copy a raw request or audit line here.
type trafficEvent struct {
	ID            uint64    `json:"id"`
	Port          int       `json:"port,omitempty"`
	Protocol      string    `json:"protocol,omitempty"`
	Attempts      int       `json:"attempts,omitempty"`
	PageFailures  int       `json:"pageFailures,omitempty"`
	WindowSeconds int       `json:"windowSeconds,omitempty"`
	At            time.Time `json:"at"`
	Kind          string    `json:"kind"`
	Input         string    `json:"input"`
	Format        string    `json:"format,omitempty"`
	AddressField  string    `json:"addressField,omitempty"`
	PublicPath    string    `json:"publicPath,omitempty"`
	Descendant    bool      `json:"descendant,omitempty"`
	HasQuery      bool      `json:"hasQuery,omitempty"`
	HTTPVersion   string    `json:"httpVersion,omitempty"`
	ResponseBytes *int64    `json:"responseBytes,omitempty"`
	DurationUS    *int64    `json:"durationUs,omitempty"`
	Indicator     string    `json:"indicator,omitempty"`
	AuthMethod    string    `json:"authMethod,omitempty"`
	ClientPort    int       `json:"clientPort,omitempty"`
	WindowsEvent  int       `json:"windowsEvent,omitempty"`
	LogonType     int       `json:"logonType,omitempty"`
	Command       string    `json:"command,omitempty"`
	AuditClass    string    `json:"auditClass,omitempty"`
	ResultCode    int       `json:"resultCode,omitempty"`
	Source        string    `json:"source,omitempty"`
	Route         string    `json:"route,omitempty"`
	Target        string    `json:"target,omitempty"`
	Method        string    `json:"method,omitempty"`
	Status        int       `json:"status,omitempty"`
	Action        string    `json:"action"`
	Reason        string    `json:"reason,omitempty"`
	Family        string    `json:"family,omitempty"`
	Signal        string    `json:"signal,omitempty"`
	Severity      string    `json:"severity"`
	Login         bool      `json:"login,omitempty"`
	LoginOutcome  string    `json:"loginOutcome,omitempty"`
	Monitor       bool      `json:"monitor,omitempty"`
	Rows          int64     `json:"rows,omitempty"`
	Bytes         int64     `json:"bytes,omitempty"`
}

type inputStatus struct {
	ID        string     `json:"id"`
	Format    string     `json:"format"`
	State     string     `json:"state"`
	LastEvent *time.Time `json:"lastEvent,omitempty"`
	Events    uint64     `json:"events"`
	Ignored   uint64     `json:"ignored"`
}

type trafficStatus struct {
	History          *ipHistoryStatus `json:"history,omitempty"`
	TimelineCapacity int              `json:"timelineCapacity"`
	TimelineMinutes  int              `json:"timelineMinutes"`
	ViewID           string           `json:"viewId"`
	Breakdown        trafficBreakdown `json:"breakdown"`
	ShowIPs          bool             `json:"showIPs"`
	Capacity         int              `json:"capacity"`
	Total            uint64           `json:"total"`
	Entries          []trafficEvent   `json:"entries"`
	Inputs           []inputStatus    `json:"inputs"`
}

// Build this report from exactly the same snapshot as entries. The source set
// never leaves this function. It counts only events with an available source.
type trafficBreakdown struct {
	Retained            int            `json:"retained"`
	KnownSources        int            `json:"knownSources"`
	UnknownSourceEvents int            `json:"unknownSourceEvents"`
	Flagged             int            `json:"flagged"`
	ByArea              map[string]int `json:"byArea"`
	BySeverity          map[string]int `json:"bySeverity"`
	ByInput             map[string]int `json:"byInput"`
	ByRoute             map[string]int `json:"byRoute"`
	ByTarget            map[string]int `json:"byTarget"`
	ByMethod            map[string]int `json:"byMethod"`
	ByStatus            map[int]int    `json:"byStatus"`
	ByAction            map[string]int `json:"byAction"`
	ByLogin             map[string]int `json:"byLogin"`
	ByPort              map[string]int `json:"byPort"`
	BySignal            map[string]int `json:"bySignal"`
	ByFamily            map[string]int `json:"byFamily"`
	ByReason            map[string]int `json:"byReason"`
}

func summarizeTraffic(entries []trafficEvent) trafficBreakdown {
	b := trafficBreakdown{Retained: len(entries),
		ByArea:     map[string]int{"web": 0, "server": 0, "database": 0},
		BySeverity: map[string]int{"info": 0, "low": 0, "medium": 0, "high": 0},
		ByInput:    map[string]int{}, ByRoute: map[string]int{}, ByTarget: map[string]int{},
		ByMethod: map[string]int{}, ByStatus: map[int]int{}, ByAction: map[string]int{},
		ByLogin: map[string]int{"login_failed": 0, "login_success": 0, "signin_denied": 0, "login_visit": 0},
		ByPort:  map[string]int{}, BySignal: map[string]int{}, ByFamily: map[string]int{}, ByReason: map[string]int{}}
	sources := make(map[string]struct{})
	add := func(bucket map[string]int, value string) {
		if value != "" {
			bucket[value]++
		}
	}
	for _, e := range entries {
		if e.Source != "" {
			sources[e.Source] = struct{}{}
		} else {
			b.UnknownSourceEvents++
		}
		if e.Severity != "info" {
			b.Flagged++
		}
		b.ByArea[e.Kind]++
		b.BySeverity[e.Severity]++
		b.ByInput[e.Input]++
		b.ByAction[e.Action]++
		add(b.ByRoute, e.Route)
		add(b.ByTarget, e.Target)
		add(b.ByMethod, e.Method)
		add(b.BySignal, e.Signal)
		add(b.ByFamily, e.Family)
		add(b.ByReason, e.Reason)
		add(b.ByLogin, e.LoginOutcome)
		if e.Status != 0 {
			b.ByStatus[e.Status]++
		}
		if e.Port != 0 {
			b.ByPort[fmt.Sprintf("%s/%d", e.Protocol, e.Port)]++
		}
	}
	b.KnownSources = len(sources)
	return b
}

type loginBurst struct {
	first time.Time
	count int
}

type trafficLog struct {
	mu           sync.Mutex
	seed         maphash.Seed
	showIPs      bool
	total        uint64
	entries      []trafficEvent
	retention    time.Duration
	viewID       string
	inputs       []inputStatus
	logins       clientTable[loginBurst]
	liveFailures evidenceCollector
	cursors      []logCursor // owned by the single file reader, transferred after it stops
}

func newTrafficLog(d *DashboardConfig) *trafficLog {
	if d == nil {
		return nil
	}
	l := &trafficLog{seed: maphash.MakeSeed(), logins: newClientTable[loginBurst](4096), inputs: []inputStatus{}}
	l.viewID = fmt.Sprintf("%016x", maphash.String(l.seed, "traffic-view"))
	capacity := trafficCapacity
	l.retention = trafficRetention
	l.liveFailures = evidenceCollector{seed: l.seed, failures: newClientTable[failureWindow](1024)}
	if t := d.Traffic; t != nil {
		l.showIPs = t.ShowIPs
		capacity = max(capacity, t.TimelineCapacity)
		l.retention = max(l.retention, time.Duration(t.TimelineMinutes)*time.Minute)
		for _, in := range t.Inputs {
			l.inputs = append(l.inputs, inputStatus{ID: in.ID, Format: in.Format, State: "starting"})
		}
	}
	l.entries = make([]trafficEvent, capacity)
	return l
}

func (l *trafficLog) expire(now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for idx := range l.entries {
		e := &l.entries[idx]
		if e.ID != 0 && now.Sub(e.At) >= l.retention {
			l.entries[idx] = trafficEvent{}
		}
	}
}

func (l *trafficLog) snapshot(now time.Time) *trafficStatus {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	r := &trafficStatus{ShowIPs: l.showIPs, Capacity: trafficCapacity, Total: l.total, Inputs: slices.Clone(l.inputs),
		TimelineCapacity: len(l.entries), TimelineMinutes: int(l.retention / time.Minute), ViewID: l.viewID,
		Entries: l.recentLocked(now, trafficCapacity, trafficRetention, "")}
	l.mu.Unlock()
	r.Breakdown = summarizeTraffic(r.Entries)
	return r
}

// One bounded ring backs both views. The regular dashboard poll always uses
// the small live window. Only an exact source lookup can read older entries.
func (l *trafficLog) recentLocked(now time.Time, limit int, age time.Duration, source string) []trafficEvent {
	n := min(l.total, uint64(limit))
	events := make([]trafficEvent, 0, min(n, trafficCapacity))
	for j := uint64(0); j < n; j++ {
		e := &l.entries[(l.total-1-j)%uint64(len(l.entries))]
		if e.ID != 0 && now.Sub(e.At) < age && (source == "" || e.Source == source) {
			events = append(events, *e)
		}
	}
	return events
}

func (e *trafficEvent) highlight(level, code string) {
	if priorityRank(level) > priorityRank(e.Severity) {
		e.Severity, e.Signal = level, code
	}
}

func safeMethod(method string) string {
	switch method {
	case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT", "TRACE":
		return method
	}
	return "other"
}

func safeHTTPVersion(protocol string) string {
	switch protocol {
	case "HTTP/1.0", "HTTP/1.1", "HTTP/2.0", "HTTP/3.0", "HTTP/2", "HTTP/3":
		return protocol
	}
	return ""
}

func (e *trafficEvent) webTarget(c *Config, route *Route, path string) {
	if route != nil {
		e.Route = route.ID
		e.Monitor = e.Monitor || route.MonitorOnly
	}
	key := pathKey(path)
	// Only configured public labels may be used as path evidence. A suffix
	// might contain an account, reset token, email or other private value.
	if route != nil && route.Access == "public" && len(route.Prefix) <= 160 && c.ipHistoryPath() != "" {
		e.PublicPath = route.Prefix
		e.Descendant = route.key != key
	}
	e.Login = c.Intelligence.loginPage(route, key)
	// These labels are literal constants, not arbitrary URL segments.
	for _, prefix := range []string{"/admin", "/wp-admin", "/wp-login.php", "/phpmyadmin", "/administrator", "/.env", "/.git", "/login", "/signin", "/sign-in"} {
		if covers(prefix, key) {
			e.Target = prefix
			if len(prefix) >= len(e.PublicPath) {
				e.PublicPath, e.Descendant = prefix, key != prefix
			}
			break
		}
	}
	switch e.Target {
	case "/admin", "/wp-admin", "/administrator", "/phpmyadmin":
		e.highlight("low", "admin_visit")
	case "/.env", "/.git":
		e.highlight("medium", "protected_path")
	}
}

func (g *guard) logTraffic(e trafficEvent, ip string) {
	l := g.traffic
	e.At = g.now().UTC()
	if e.Severity == "" {
		e.Severity = "info"
	}
	if ip != "" {
		if l.showIPs {
			e.Source = ip
		} else {
			e.Source = fmt.Sprintf("src-%012x", maphash.String(l.seed, ip)&0xffffffffffff)
		}
	}
	if e.Family == "artex" {
		if e.Input != "proxy" && g.intelligence != nil {
			g.intelligence.collector.note(e.At, nil, "", "artex")
		}
		e.highlight("medium", "artex_indicator")
	}
	if e.Action == "login_failed" || e.Action == "login_success" {
		e.LoginOutcome = e.Action
	}
	if e.Kind == "web" {
		if e.Login || e.Reason == "authentication_required" {
			// A successful HTTP response alone cannot prove a login.
			e.LoginOutcome = "login_visit"
			if e.Status == 401 || e.Status == 403 || e.Status == 429 {
				e.LoginOutcome = "signin_denied"
			}
		}
		if g.config.logsOnly {
			g.count(&g.m.Requests)
		}
		switch {
		case e.Login && (e.Status == 401 || e.Status == 403 || e.Status == 429):
			e.highlight("low", "signin_denied")
		case e.Status >= 500:
			e.highlight("medium", "http_error")
		case e.Status == 401 || e.Status == 403 || e.Status == 429:
			e.highlight("low", "access_refused")
		}
	}
	first, weight := e.At, 1
	if e.Action == "login_failed" {
		e.highlight("low", "login_failed")
	}
	l.mu.Lock()
	if ip != "" && (e.Kind == "server" || e.Kind == "database") && (e.Action == "login_failed" || e.Action == "login_success") {
		// Correlate failures only within one source and one configured input.
		key := fmt.Sprintf("%x", maphash.String(l.seed, e.Input+"\x00"+ip))
		b, found := l.logins.rows[key]
		t := g.config.Intelligence.thresholds()
		expired := func(b loginBurst) bool { return e.At.Sub(b.first) >= t.window() }
		if !found || expired(b) {
			b = loginBurst{first: e.At}
		}
		if e.Action == "login_failed" {
			b.count++
			e.Attempts = b.count
			e.WindowSeconds = t.WindowSeconds
			if b.count == t.PasswordFailures {
				first, weight = b.first, b.count
			}
			if b.count >= t.PasswordFailures {
				e.highlight("medium", "login_burst")
			}
			if b.count >= t.HighPasswordFailures {
				e.highlight("high", "login_burst_high")
			}
		} else {
			if b.count >= t.PasswordFailures {
				e.Attempts = b.count
				e.WindowSeconds = t.WindowSeconds
				e.highlight("high", "login_after_failures")
			}
			b = loginBurst{}
		}
		if found || b.count > 0 && l.logins.makeRoom(expired) {
			l.logins.set(key, b)
		}
	}
	if e.Kind == "database" {
		switch {
		case e.Action == "dump_completed":
			e.highlight("high", "database_dump_completed")
		case e.Action == "export" && e.Reason != "failed":
			e.highlight("high", "database_export")
		case e.Action == "export":
			e.highlight("medium", "database_export_failed")
		case (e.Action == "read" || e.Action == "statement") && e.Reason != "failed" && (e.Rows >= 10000 || e.Bytes >= 10<<20):
			e.highlight("high", "database_bulk_read")
		case e.Action == "schema":
			e.highlight("medium", "database_schema")
		case e.Reason == "failed":
			e.highlight("low", "database_error")
		}
	}
	e.ID = l.total + 1
	l.entries[l.total%uint64(len(l.entries))] = e
	l.total++
	l.mu.Unlock()
	if g.ipHistory != nil && e.Source != "" {
		g.ipHistory.record(e)
	}
	if g.intelligence != nil && e.Input != "proxy" {
		collector := &g.intelligence.collector
		collector.noteAudit(e, collector.key(ip), first, weight)
	}
}

// Keep ResponseController deadline and streaming support through Unwrap.
type trafficWriter struct {
	http.ResponseWriter
	status int
	size   int64
	start  time.Time
}

func (w *trafficWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// Some handlers, including streaming decoys, assert http.Flusher directly.
// ResponseController also consults FlushError when the transport supports it.
func (w *trafficWriter) FlushError() error {
	return http.NewResponseController(w.ResponseWriter).Flush()
}
func (w *trafficWriter) Flush() { _ = w.FlushError() }
func (w *trafficWriter) WriteHeader(code int) {
	if code >= 200 && w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}
func (w *trafficWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	n, err := w.ResponseWriter.Write(b)
	w.size += int64(n)
	return n, err
}

func (g *requestGuard) endTraffic(w *trafficWriter, client string) {
	e := g.entry
	e.Status = w.status
	size, us := w.size, time.Since(w.start).Microseconds()
	e.ResponseBytes, e.DurationUS = &size, &us
	if e.Status == 0 {
		e.Action = "incomplete"
	}
	if e.Action == "" {
		e.Action = "local"
	}
	g.logTraffic(*e, client)
}

func (g *requestGuard) watchSignal(reason string) {
	if g.entry == nil || reason == "" {
		return
	}
	switch reason {
	case "artex_assessment", "artex_enrich", "artex_framework", "artex_header", "norma_webfetch":
		if g.entry.Indicator == "" {
			g.entry.Indicator = reason
		}
	}
	if isCanaryHit(reason) || reason == "artex_canary_match" {
		g.entry.highlight("high", reason)
	} else if incidentSignal(reason) || reason == "password_guessing" {
		g.entry.highlight("medium", reason)
	}
}

func isAuditSignal(code string) bool {
	switch code {
	case "database_dump_completed", "database_export", "database_export_failed", "database_bulk_read", "login_burst", "login_burst_high", "login_after_failures":
		return true
	}
	return false
}

func auditScope(scope string) bool {
	kind, name, _ := strings.Cut(scope, "/")
	return (kind == "database" || kind == "server" || kind == "web") && validID(name)
}
