package aegis

import (
	"maps"
	"sync"
)

// Only fixed reason codes and owner-chosen route IDs are emitted.
type RouteMetrics struct {
	Forwarded int64            `json:"forwarded,omitempty"`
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

type counters struct {
	intelligence *intelligenceEngine
	mu           sync.Mutex
	m            Metrics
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
	counts := &counters{m: m}
	if c.Dashboard != nil {
		counts.events = &protectionJournal{}
	}
	return counts
}

func (c *counters) snapshot() Metrics {
	c.mu.Lock()
	defer c.mu.Unlock()
	m := c.m
	m.Rejected = maps.Clone(m.Rejected)
	m.Observed = maps.Clone(m.Observed)
	m.Signals = maps.Clone(m.Signals)
	m.RouteLimits = maps.Clone(m.RouteLimits)
	for id, counts := range m.RouteLimits {
		m.RouteLimits[id] = RouteMetrics{counts.Forwarded, maps.Clone(counts.Observed), maps.Clone(counts.Rejected), maps.Clone(counts.Signals)}
	}
	return m
}

func (g *guard) forwarded(route *Route) {
	g.mu.Lock()
	g.m.Forwarded++
	if (g.config.Dashboard != nil || g.intelligence != nil) && route != nil {
		entry := g.m.RouteLimits[route.ID]
		entry.Forwarded++
		g.m.RouteLimits[route.ID] = entry
	}
	g.mu.Unlock()
}

func (c *counters) count(n *int64) {
	c.mu.Lock()
	*n++
	c.mu.Unlock()
}

func (c *counters) record(reason string, rejected bool, route *Route) {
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
		c.intelligence.collector.note(c.intelligence.g.now(), route, reason, action)
	}
}

func (c *counters) signal(reason string) {
	c.signalRoute(reason, nil)
}

func (c *counters) signalRoute(reason string, route *Route) {
	if reason != "" {
		c.mu.Lock()
		c.m.Signals[reason]++
		if route != nil {
			c.m.RouteLimits[route.ID].Signals[reason]++
		}
		c.mu.Unlock()
		c.events.record(reason, "signal", route)
		if c.intelligence != nil && incidentSignal(reason) {
			c.intelligence.collector.note(c.intelligence.g.now(), route, reason, "signal")
		}
	}
}

func incidentSignal(reason string) bool {
	switch reason {
	case "artex_canary_match", "decoy_probe_limit", "reconnaissance_like", "access_probing", "mixed_violations", "scraping_like",
		"scraping_sustained", "scraping_verified", "scraping_resumed", "ai_paced", "ai_throttled",
		"ai_suspicious", "ai_likely_abuse", "ai_challenge", "sustained_pressure":
		return true
	}
	return isCanaryHit(reason)
}
