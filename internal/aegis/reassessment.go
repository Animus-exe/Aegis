package aegis

import (
	"encoding/binary"
	"hash/maphash"
	"net/http"
	"slices"
	"time"
)

// A successful response or a watch decision confers no future trust.
// On a covered public route, compare current events to the last queued
// evidence. Repeated bad inputs and rate denials merit another look, but a
// single broken link, expired login or otherwise normal API call does not.
func (r *aiWindow) changed(kind string) bool {
	e, before := &r.evidence, &r.reviewed
	if e.PriorSuccesses == 0 && e.Successes == 0 && before.ReviewNumber == 0 {
		return false
	}
	switch kind {
	case "protected_path":
		return before.ProtectedPath == 0 || e.ProtectedPath-before.ProtectedPath >= 4 && before.ReviewNumber == 1
	case "method", "contract", "limit":
		return e.Method+e.Contract+e.ClientLimit-before.Method-before.Contract-before.ClientLimit >= 2 &&
			(before.ReviewNumber == 0 || kind == "method" && before.Method == 0 || kind == "contract" && before.Contract == 0 || kind == "limit" && before.ClientLimit == 0)
	}
	return false
}

// Cross-route correlation must be enabled explicitly. It has a separate
// capacity, an independent key space and no admission path. Only recent
// covered public successes can start it. Never keep the private URL, token,
// account, request data or a mapping from visitors to network addresses.
type boundaryHistory struct {
	successes successHistory
	public    *Route
}

func (m *aiMonitor) boundaryIdentity(subject string, signed bool) string {
	var b [9]byte
	b[0] = 'a'
	if signed {
		b[0] = 's'
	}
	binary.LittleEndian.PutUint64(b[1:], maphash.String(m.seed, subject))
	return string(b[:])
}

func (g *guard) boundaryKey(h http.Header, client string) string {
	if g.visitors != nil {
		if id := g.visitors.read(h, g.now()); id != "" {
			return g.ai.boundaryIdentity(id, true)
		}
	}
	return g.ai.boundaryIdentity(client, false)
}

func (m *aiMonitor) rememberBoundary(key string, route *Route, now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.provider == nil {
		return
	}
	now = advanceClock(&m.last, now)
	h, ok := m.boundaries.rows[key]
	if !ok && !m.boundaries.makeRoom(func(old boundaryHistory) bool { return old.successes.tick+6 <= now.Unix()/30 }) {
		m.counters.signal("ai_boundary_full")
		return
	}
	h.public = route
	h.successes.advance(now)
	h.successes.buckets[h.successes.tick%6]++
	m.boundaries.set(key, h)
}

// Authentication is already decided. No provider result can alter the
// challenge or restrict other public or authenticated clients. A different
// private policy or persistent denials can reopen a prior watch decision.
func (g *guard) challenge(headers http.Header, client string, private *Route) {
	m := g.ai
	if m == nil || !m.cfg.Reassess && !m.cfg.ReviewAccess {
		return
	}
	key := g.boundaryKey(headers, client)
	signed := key[0] == 's'
	digest := maphash.String(m.seed, private.ID)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.provider == nil {
		return
	}
	now := advanceClock(&m.last, g.now())
	h := m.boundaries.rows[key]
	prior := 0
	if m.cfg.Reassess && h.public != nil {
		h.successes.advance(now)
		for _, n := range h.successes.buckets {
			prior += int(n)
		}
	}
	if prior == 0 {
		if !m.cfg.ReviewAccess {
			return
		}
		// Use a separate advisory identity. No public route is implicated
		// and a later successful visit starts an independent history.
		key = "d" + key
		h.public = nil
	}
	// Keep classes separate so unrelated denials cannot be attributed to
	// a tagged route. The class is set by policy, never by a visitor.
	key += private.SecurityClass
	row := m.rows.rows[key]
	if row == nil || !row.expires.After(now) {
		if row == nil && !m.rows.makeRoom(func(old *aiWindow) bool { return !old.expires.After(now) }) {
			m.counters.signal("ai_table_full")
			return
		}
		row = &aiWindow{advisory: true, expires: now.Add(time.Minute), evidence: aiEvidence{PriorSuccesses: prior, WindowSeconds: 60}}
		row.evidence.classify(private)
		if signed {
			row.evidence.SignedSession = 1
		}
		m.rows.set(key, row)
	}
	e := &row.evidence
	e.ProtectedPath++
	e.Requests++
	if e.DistinctPaths < len(row.paths) && !slices.Contains(row.paths[:e.DistinctPaths], digest) {
		row.paths[e.DistinctPaths] = digest
		e.DistinctPaths++
	}
	if prior == 0 {
		if e.repeatedAccess(e.ProtectedPath, row.reviewed.ProtectedPath) && m.submit(nil, key, row, now) {
			m.counters.signal("ai_access_review")
			m.signalClass(nil, *e)
		}
	} else if e.DistinctPaths > row.reviewed.DistinctPaths || e.ProtectedPath-row.reviewed.ProtectedPath >= 4 {
		if m.submit(h.public, key, row, now) {
			m.counters.signalRoute("ai_boundary_review", h.public)
			m.signalClass(nil, *e)
		}
	}
}

// A lone expired login cannot start a review. Keep repeated denials
// advisory unless independent public policy evidence also qualifies.
func repeatedDenials(count, reviewed int) bool {
	return count >= 5 && count-reviewed >= 5
}
