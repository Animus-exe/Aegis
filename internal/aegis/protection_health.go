package aegis

import "time"

// An operator-facing summary of the AI traffic path. The call budgets are
// shared by all roles. Traffic counters cover this process's lifetime, with
// reused results included in reviews. No model, route or visitor IDs leave it.
type protectionHealth struct {
	Mode            string     `json:"mode"`
	State           string     `json:"state"`
	Reason          string     `json:"reason,omitempty"`
	Provider        string     `json:"provider"`
	PausedUntil     *time.Time `json:"pausedUntil,omitempty"`
	CallsToday      int        `json:"callsToday"`
	DailyLimit      int        `json:"dailyLimit"`
	CallsLastMinute int        `json:"callsLastMinute"`
	MinuteLimit     int        `json:"minuteLimit"`
	QueueDepth      int        `json:"queueDepth"`
	TrafficReviews  int64      `json:"trafficReviews"`
	TrafficFailures int64      `json:"trafficFailures"`
	TrafficSkipped  int64      `json:"trafficSkipped"`
	TrafficReused   int64      `json:"trafficReused"`
	ActivePacing    int        `json:"activePacing"`
	ActiveCooldowns int        `json:"activeCooldowns"`
}

func (g *guard) protectionHealth(now time.Time) *protectionHealth {
	m := g.ai
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	// Mirror aiMonitor.status under one lock with the rolling quota and
	// timeout signal. A metrics read must never advance the admission clock.
	if now.Before(m.last) {
		now = m.last
	}
	a := m.agents[trafficAgent]
	h := &protectionHealth{Mode: "observe", Provider: "unknown", QueueDepth: len(m.jobs),
		TrafficReviews: a.Completed, TrafficFailures: a.Failed, TrafficSkipped: a.Skipped, TrafficReused: a.Reused}
	if m.enforce {
		h.Mode = "enforcing"
	}
	if m.day.Equal(now.UTC().Truncate(24 * time.Hour)) {
		h.CallsToday = m.today
	}
	cutoff := now.Add(-time.Minute)
	for _, at := range m.recent {
		if at.After(cutoff) {
			h.CallsLastMinute++
		}
	}
	for _, end := range m.pacing {
		if end.After(now) {
			h.ActivePacing++
		}
	}
	for _, end := range m.cooldowns {
		if end.After(now) {
			h.ActiveCooldowns++
		}
	}
	if c := m.cfg; c != nil {
		h.DailyLimit, h.MinuteLimit = c.DailyLimit, c.MinuteLimit
		provider := c.Provider
		if c.DashboardFile != "" {
			if m.provider == nil {
				return nil
			}
			provider = m.provider.provider
		}
		switch provider {
		case "compatible", "openai", "anthropic", "deepseek":
			h.Provider = provider
		}
	}
	switch {
	case h.Provider == "unknown" || m.provider == nil || m.provider.key == "" || m.provider.endpoint == "" ||
		m.provider.model == "" || h.DailyLimit <= 0 || h.MinuteLimit <= 0:
		h.State, h.Reason = "misconfigured", "configuration"
	case m.paused.After(now):
		until := m.paused.UTC()
		h.PausedUntil = &until
		h.State, h.Reason = "paused", "unavailable"
		switch m.failure {
		case "auth":
			h.State, h.Reason = "misconfigured", "auth"
		case "quota", "invalid":
			h.Reason = m.failure
		}
	case h.CallsToday >= h.DailyLimit:
		h.State, h.Reason = "exhausted", "daily_limit"
	case h.CallsLastMinute >= h.MinuteLimit:
		h.State, h.Reason = "exhausted", "minute_limit"
	case m.timedOut:
		h.State, h.Reason = "degraded", "timeout"
	case h.QueueDepth > 0 && h.QueueDepth == cap(m.jobs):
		h.State, h.Reason = "degraded", "queue_full"
	default:
		h.State, h.Reason = m.trafficReadiness(now)
	}
	return h
}

// Caller holds m.mu. Only a fresh, usable provider answer for traffic
// demonstrates readiness. Cached answers and pre-pause successes cannot
// establish recovery. Read the bounded decision history newest first.
func (m *aiMonitor) trafficReadiness(now time.Time) (string, string) {
	for i := len(m.decisions) - 1; i >= 0; i-- {
		d := &m.decisions[i]
		if d.Reused {
			continue
		}
		if d.At.Before(m.paused) {
			break
		}
		if d.At.Before(now.Add(-defenseWindow)) {
			return "unverified", "stale_review"
		}
		switch d.Outcome {
		case "watch", "observed", "unconfirmed", "paced", "throttled", "challenge":
			return "ready", ""
		case "expired":
			return "degraded", "expired"
		default:
			return "degraded", "provider_error"
		}
	}
	if !m.paused.IsZero() {
		return "degraded", "awaiting_recovery"
	}
	return "unverified", "no_traffic_review"
}
