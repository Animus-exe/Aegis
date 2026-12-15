package aegis

import (
	"cmp"
	"maps"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

type sampleKey struct {
	minute              int64
	route, code, action string
}
type evidenceBatch struct {
	rows map[sampleKey]incidentTrace
	seq  uint64
}

// The request path updates a bounded collection of aggregate counters only.
// Swapping the map lets the worker perform disk and network I/O independently.
type evidenceCollector struct {
	mu       sync.Mutex
	rows     map[sampleKey]incidentTrace
	dropped  atomic.Int64
	instance string
}

func (c *evidenceCollector) note(now time.Time, route *Route, code, action string) {
	k := sampleKey{minute: now.Unix() / 60 * 60, code: code, action: action}
	if route != nil {
		k.route = route.ID
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	t := c.rows[k]
	if t.Count == 0 {
		if len(c.rows) >= 8192 {
			c.dropped.Add(1)
			return
		}
		t = incidentTrace{First: now.UTC(), Instance: c.instance, Route: k.route, Code: code, Action: action}
	}
	if now.Before(t.First) {
		t.First = now.UTC()
	}
	if now.After(t.Last) {
		t.Last = now.UTC()
	}
	t.Count++
	c.rows[k] = t
}

func (c *evidenceCollector) take() map[sampleKey]incidentTrace {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.rows) == 0 {
		return nil
	}
	old := c.rows
	c.rows = make(map[sampleKey]incidentTrace)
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

func (s *defenseMemory) ingest(c *Config, policy string, rows map[sampleKey]incidentTrace, now time.Time) {
	type bucket struct {
		minute int64
		route  string
	}
	minutes := map[bucket]trafficMinute{}
	add := func(route string, k sampleKey, n int) {
		key := bucket{k.minute, route}
		row := minutes[key]
		row.Start = k.minute
		switch k.action {
		case "request":
			row.Requests += n
		case "blocked":
			row.Refusals += n
		}
		minutes[key] = row
	}
	traces := make([]incidentTrace, 0, len(rows))
	for k, t := range rows {
		if t.Last.Before(now.AddDate(0, 0, -c.Intelligence.RetentionDays)) {
			if t.Action == "request" {
				s.Late += t.Count
			}
			continue
		}
		if k.action == "request" || k.action == "blocked" {
			add("", k, t.Count)
			if k.route != "" {
				add(k.route, k, t.Count)
			}
		}
		if t.Action != "request" && validTrace(t) {
			traces = append(traces, t)
		}
	}
	slices.SortFunc(traces, func(a, b incidentTrace) int {
		return cmp.Or(a.First.Compare(b.First), cmp.Compare(a.Route, b.Route), cmp.Compare(a.Code, b.Code), cmp.Compare(a.Action, b.Action))
	})
	for _, t := range traces {
		s.correlate(policy, incidentScope(c, t.Route), t, nil)
	}
	for _, key := range slices.SortedFunc(maps.Keys(minutes), func(a, b bucket) int { return cmp.Or(cmp.Compare(a.minute, b.minute), cmp.Compare(a.route, b.route)) }) {
		s.contribute(policy, key.route, incidentScope(c, key.route), minutes[key], now)
	}
	s.finalize(now)
	s.order()
}
