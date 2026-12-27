package aegis

import (
	"cmp"
	"hash/maphash"
	"maps"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

type sampleKey struct {
	minute              int64
	second              int64
	scope               string
	route, code, action string
}
type collectedTrace struct {
	scope string
	peak  int
	incidentTrace
	sources sourceSet
}

type evidenceBatch struct {
	rows map[sampleKey]collectedTrace
	seq  uint64
}

// The request path updates a bounded collection of aggregate counters only.
// Swapping the map lets the worker perform disk and network I/O independently.
type evidenceCollector struct {
	seed     maphash.Seed
	failures clientTable[failureWindow]
	mu       sync.Mutex
	rows     map[sampleKey]collectedTrace
	dropped  atomic.Int64
	instance string
}

func (c *evidenceCollector) note(now time.Time, route *Route, code, action string) {
	c.noteSource(now, route, code, action, 0)
}

func (c *evidenceCollector) noteSource(now time.Time, route *Route, code, action string, source uint64) {
	k := sampleKey{minute: now.Unix() / 60 * 60, code: code, action: action}
	switch code {
	case "origin_denied", "origin_miss", "protected_path", "route_not_found":
		k.second = now.Unix()
	}
	if route != nil {
		k.route = route.ID
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.addLocked(k, now, now, 1, nil, source)
}

func (c *evidenceCollector) noteAudit(e trafficEvent, source uint64, first time.Time, weight int) {
	key := sampleKey{minute: e.At.Unix() / 60 * 60, scope: e.Kind + "/" + e.Input, action: "audit"}
	if e.Action == "denied" || e.Reason == "failed" || e.Action == "login_failed" || e.Status == 403 || e.Status == 401 || e.Status == 429 {
		key.action = "audit_failure"
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.addLocked(key, e.At, e.At, 1, nil, source)
	switch {
	case isAuditSignal(e.Signal):
		key.code = e.Signal
	case e.Status == 404 || e.Status == 405:
		key.code = "origin_miss"
		key.second = e.At.Unix()
	case !e.Login && (e.Status == 401 || e.Status == 403):
		key.code = "origin_denied"
		key.second = e.At.Unix()
	default:
		return
	}
	key.route, key.action = e.Route, "signal"
	c.addLocked(key, first, e.At, weight, nil, source)
}

func (c *evidenceCollector) addLocked(k sampleKey, first, last time.Time, n int, sources sourceSet, source uint64) {
	t := c.rows[k]
	if t.Count == 0 {
		if len(c.rows) >= 8192 {
			c.dropped.Add(int64(n))
			return
		}
		t.scope = k.scope
		t.incidentTrace = incidentTrace{First: first.UTC(), Instance: c.instance, Route: k.route, Code: k.code, Action: k.action}
	}
	if first.Before(t.First) {
		t.First = first.UTC()
	}
	if last.After(t.Last) {
		t.Last = last.UTC()
	}
	t.Count += n
	t.sources.merge(sources)
	t.sources.add(source)
	c.rows[k] = t
}

func (c *evidenceCollector) take() map[sampleKey]collectedTrace {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.rows) == 0 {
		return nil
	}
	old := c.rows
	c.rows = make(map[sampleKey]collectedTrace)
	return old
}

func incidentScope(c *Config, route string) string {
	if route == "" {
		return "site"
	}
	for idx := range c.Routes {
		if r := &c.Routes[idx]; r.ID == route && r.BudgetGroup != "" {
			return "group/" + r.BudgetGroup
		}
	}
	return "route/" + route
}

func (s *defenseMemory) ingest(c *Config, policy string, rows map[sampleKey]collectedTrace, now time.Time) {
	type bucket struct {
		minute int64
		route  string
	}
	minutes := map[bucket]trafficMinute{}
	sources := map[bucket]sourceSet{}
	add := func(route string, k sampleKey, t collectedTrace) {
		n := t.Count
		key := bucket{k.minute, route}
		row := minutes[key]
		row.Start = k.minute
		switch k.action {
		case "request":
			row.Requests += n
			set := sources[key]
			set.merge(t.sources)
			sources[key] = set
		case "blocked":
			row.Refusals += n
		}
		minutes[key] = row
	}
	traces := make([]collectedTrace, 0, len(rows))
	firstDay := now.UTC().Truncate(24*time.Hour).AddDate(0, 0, 1-c.Intelligence.RetentionDays)
	for k, t := range rows {
		if t.Last.Before(now.AddDate(0, 0, -c.Intelligence.RetentionDays)) {
			if t.Action == "request" {
				s.Late += t.Count
			}
			continue
		}
		if k.action != "signal" && !t.Last.Before(firstDay) {
			s.addDay(t)
		}
		if k.action == "audit" || k.action == "audit_failure" {
			// Passive sources have their own baselines. Never add them to
			// proxy request totals, even when watching the same site.
			k.action, k.code = "request", k.action
			add(k.scope, k, t)
			if k.code == "audit_failure" {
				k.action = "blocked"
				add(k.scope, k, t)
			}
			continue
		}
		if k.action == "request" || k.action == "blocked" {
			add("", k, t)
			if k.route != "" {
				add(k.route, k, t)
			}
		}
		if t.Action != "request" && validTrace(t.incidentTrace) {
			traces = append(traces, t)
		}
	}
	slices.SortFunc(traces, func(a, b collectedTrace) int {
		return cmp.Or(a.First.Compare(b.First), cmp.Compare(a.Route, b.Route), cmp.Compare(a.Code, b.Code), cmp.Compare(a.Action, b.Action))
	})
	for _, t := range traces {
		scope := incidentScope(c, t.Route)
		if t.scope != "" {
			scope = t.scope
		}
		if t.scope == "" && t.Code == "password_guessing" && t.Route != "" {
			scope = "route/" + t.Route
		}
		s.addTrace(policy, scope, t, nil, c.Intelligence.thresholds())
	}
	for _, key := range slices.SortedFunc(maps.Keys(minutes), func(a, b bucket) int { return cmp.Or(cmp.Compare(a.minute, b.minute), cmp.Compare(a.route, b.route)) }) {
		if auditScope(key.route) {
			s.contribute(policy, "", key.route, minutes[key], now, sources[key])
		} else {
			s.contribute(policy, key.route, incidentScope(c, key.route), minutes[key], now, sources[key])
		}
	}
	s.finalize(now)
	s.order()
}
