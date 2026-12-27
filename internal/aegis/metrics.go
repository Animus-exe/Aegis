package aegis

import (
	"maps"
	"sync"
)

// Only fixed reason codes and owner-chosen route IDs are emitted.
type RouteMetrics struct {
	Forwarded int64            `json:"forwarded"`
	Observed  map[string]int64 `json:"observed"`
	Rejected  map[string]int64 `json:"rejected"`
	Signals   map[string]int64 `json:"signals,omitempty"`
}

type Metrics struct {
	Requests         int64                   `json:"requests"`
	Forwarded        int64                   `json:"forwarded"`
	Rejected         map[string]int64        `json:"rejected"`
	Observed         map[string]int64        `json:"observed"`
	Signals          map[string]int64        `json:"signals"`
	UpstreamFailures int64                   `json:"upstreamFailures"`
	RouteLimits      map[string]RouteMetrics `json:"routeLimits,omitempty"`
}

type processCounters struct {
	mu sync.Mutex
	m  Metrics
}

type counters struct {
	*processCounters
	intelligence *intelligenceEngine
	events       *protectionJournal
}

func newCounters(c *Config) *counters {
	m := Metrics{Rejected: map[string]int64{}, Observed: map[string]int64{},
		Signals: map[string]int64{}, RouteLimits: map[string]RouteMetrics{}}
	for _, r := range c.Routes {
		if c.AI.covers(&r) || c.Intelligence != nil || c.Dashboard != nil || r.Contract != nil || r.BudgetGroup != "" ||
			r.AccessProbing != nil || r.Scraping != nil || r.MaxConcurrent > 0 || r.ClientRate != nil || r.SustainedRate != nil || r.AggregateRate != nil {
			m.RouteLimits[r.ID] = RouteMetrics{Observed: map[string]int64{}, Rejected: map[string]int64{}, Signals: map[string]int64{}}
		}
	}
	counts := &counters{processCounters: &processCounters{m: m}}
	if c.Dashboard != nil || c.Notifications != nil {
		counts.events = &protectionJournal{}
	}
	return counts
}

// Caller holds c.mu. Keep route IDs out of chat summaries.
func (c *counters) totalsLocked() Metrics {
	m := c.m
	m.Rejected = maps.Clone(m.Rejected)
	m.Observed = maps.Clone(m.Observed)
	m.Signals = maps.Clone(m.Signals)
	m.RouteLimits = nil
	return m
}

func (c *counters) snapshot() Metrics {
	c.mu.Lock()
	defer c.mu.Unlock()
	m := c.totalsLocked()
	m.RouteLimits = maps.Clone(c.m.RouteLimits)
	for id, counts := range m.RouteLimits {
		m.RouteLimits[id] = RouteMetrics{counts.Forwarded, maps.Clone(counts.Observed), maps.Clone(counts.Rejected), maps.Clone(counts.Signals)}
	}
	return m
}

func (g *guard) forwarded(route *Route) {
	if g.intelligence != nil {
		g.intelligence.collector.note(g.now(), nil, "", "forwarded")
	}
	g.mu.Lock()
	g.m.Forwarded++
	if (g.config.Dashboard != nil || g.intelligence != nil) && route != nil {
		if entry, ok := g.m.RouteLimits[route.ID]; ok {
			entry.Forwarded++
			g.m.RouteLimits[route.ID] = entry
		}
	}
	g.mu.Unlock()
}

func (c *counters) count(n *int64) {
	c.mu.Lock()
	*n++
	c.mu.Unlock()
}

func (c *counters) record(reason string, rejected bool, route *Route) {
	c.recordSource(reason, rejected, route, 0)
}

func (c *counters) recordSource(reason string, rejected bool, route *Route, source uint64) {
	c.mu.Lock()
	counts := c.m.Observed
	if rejected {
		counts = c.m.Rejected
	}
	counts[reason]++
	if route != nil {
		if limits, ok := c.m.RouteLimits[route.ID]; ok {
			if rejected {
				limits.Rejected[reason]++
			} else {
				limits.Observed[reason]++
			}
		}
	}
	c.mu.Unlock()
	action := "observed"
	if rejected {
		action = "blocked"
	}
	c.events.record(reason, action, route)
	if c.intelligence != nil && protectionSeverity(reason, action) != "" {
		c.intelligence.collector.noteSource(c.intelligence.g.now(), route, reason, action, source)
	}
}

func (c *counters) signal(reason string) {
	c.signalRoute(reason, nil)
}

func (c *counters) signalRoute(reason string, route *Route) {
	c.signalSource(reason, route, 0)
}

func (c *counters) signalSource(reason string, route *Route, source uint64) {
	if reason != "" {
		c.mu.Lock()
		c.m.Signals[reason]++
		if route != nil {
			if entry, ok := c.m.RouteLimits[route.ID]; ok {
				entry.Signals[reason]++
			}
		}
		c.mu.Unlock()
		c.events.record(reason, "signal", route)
		if c.intelligence != nil && incidentSignal(reason) {
			c.intelligence.collector.noteSource(c.intelligence.g.now(), route, reason, "signal", source)
		}
	}
}

func incidentSignal(reason string) bool {
	switch reason {
	case "artex_canary_match", "decoy_probe_limit", "reconnaissance_like", "access_probing", "route_activity", "mixed_violations", "scraping_like",
		"scraping_sustained", "scraping_verified", "scraping_resumed", "ai_paced", "ai_throttled",
		"ai_suspicious", "ai_likely_abuse", "ai_challenge", "sustained_pressure":
		return true
	}
	return isCanaryHit(reason)
}
