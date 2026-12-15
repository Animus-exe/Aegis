package aegis

import "time"

// Pass only the owner's route classification to the reviewer. The guard
// enforces database publication policy separately, without guessing from URLs.
func (e *aiEvidence) classify(route *Route) {
	if route == nil {
		return
	}
	switch route.SecurityClass {
	case "api":
		e.APIRoute = 1
	case "database":
		e.DatabaseRoute = 1
	}
}

func (e aiEvidence) classified() bool {
	return e.APIRoute == 1 || e.DatabaseRoute == 1
}

func (e aiEvidence) repeatedAccess(count, reviewed int) bool {
	if e.classified() {
		return count-reviewed >= 3
	}
	return repeatedDenials(count, reviewed)
}

func (m *aiMonitor) signalClass(route *Route, e aiEvidence) {
	switch {
	case e.APIRoute == 1:
		m.counters.signalRoute("ai_api_review", route)
	case e.DatabaseRoute == 1:
		m.counters.signalRoute("ai_database_review", route)
	}
}

const (
	sharedRatePressure  = 2
	concurrencyPressure = 3
	pressureThreshold   = 5
)

func pressureClass(reason string) int {
	switch reason {
	case "site_rate", "route_aggregate_rate", "route_group_aggregate_rate":
		return sharedRatePressure
	case "capacity", "route_capacity", "route_group_capacity":
		return concurrencyPressure
	}
	return 0
}

func aggregatePressure(reason string) bool {
	return pressureClass(reason) != 0
}

// Keep the two symptoms separate. Neither contains identities or paths.
type pressureHistory struct {
	rate, concurrency pressureSeries
}

type pressureSeries struct {
	until          time.Time
	first          [3]time.Time
	count, windows int
}

// Count a threshold once per fixed minute. A quiet or subthreshold minute
// ends the streak. The span starts at the first refusal in the oldest of
// the retained windows, not at the start of a visitor session.
func (s *pressureSeries) threshold(now time.Time) bool {
	if !now.Before(s.until) {
		if s.count < pressureThreshold || !now.Before(s.until.Add(time.Minute)) {
			s.windows = 0
			s.until = now
		}
		s.until = s.until.Add(time.Minute)
		s.count = 0
		copy(s.first[1:], s.first[:])
		s.first[0] = now
	}
	if s.count == pressureThreshold {
		return false
	}
	s.count++
	if s.count < pressureThreshold {
		return false
	}
	s.windows = min(s.windows+1, len(s.first))
	return true
}

// Keep shared load independent of client tables, even when those are full.
// At most one advisory review per minute, subject to the normal call budget.
// The admission path has no key for this window and never consults it.
const pressureKey = "\x00pressure"

func (m *aiMonitor) recordPressure(now time.Time, reasons ...string) {
	kind := sharedRatePressure
	if len(reasons) != 0 {
		kind = pressureClass(reasons[0])
		if kind == 0 {
			return
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now = advanceClock(&m.last, now)
	series, signal := &m.pressureHistory.rate, "shared_rate_pressure"
	if kind == concurrencyPressure {
		series, signal = &m.pressureHistory.concurrency, "concurrency_pressure"
	}
	if !series.threshold(now) {
		return
	}
	m.counters.signal(signal)
	if series.windows > 1 {
		m.counters.signal("sustained_pressure")
	}
	// A local alert still counts when the other class has already used
	// this minute's review or the background queue is full.
	if m.pressure != nil && m.pressure.expires.After(now) {
		return
	}
	m.pressure = &aiWindow{advisory: true, expires: now.Add(time.Minute), evidence: aiEvidence{
		WindowSeconds: 60, Requests: pressureThreshold, Capacity: pressureThreshold,
		Pressure: kind, PressureWindows: series.windows,
		PressureSpanMs: int(now.Sub(series.first[series.windows-1]).Milliseconds()),
	}}
	if m.submit(nil, pressureKey, m.pressure, now) {
		m.counters.signal("ai_pressure_review")
	}
}
