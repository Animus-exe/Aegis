package aegis

import (
	"math"
	"time"
)

// Only counts and relative intervals can become evidence. Raw page and
// session keys are scoped to the existing, bounded reading history.
type readingProfile struct {
	review                                                                  *challengeReview
	pages, unique, spanMs, meanGapMs, variation, rapidPct, hints, sustained int
}

func uniformReader(p readingProfile) bool {
	return p.hints == 1 && p.variation <= 10 && 100*p.unique >= 95*p.pages
}

// Diversity must persist in both halves. A burst of new hints in just
// one half cannot grant the extended grace. Hints never create identities.
func diverseReaders(reads []pageRead) bool {
	mid := len(reads) / 2
	return summarizeReads(reads[:mid], false).hints >= 4 && summarizeReads(reads[mid:], false).hints >= 4
}

func summarizeReads(reads []pageRead, sustained bool) readingProfile {
	p := readingProfile{pages: len(reads)}
	if sustained {
		p.sustained = 1
	}
	if len(reads) < 2 {
		return p
	}
	distinct := make(map[uint64]struct{}, len(reads))
	var clients [8]uint64
	gaps := len(reads) - 1
	span := reads[gaps].at.Sub(reads[0].at)
	mean := float64(span) / float64(gaps)
	rapid := 0
	var variance float64
	for i, read := range reads {
		distinct[read.page] = struct{}{}
		if p.hints < len(clients) {
			seen := false
			for _, v := range clients[:p.hints] {
				if v == read.hint {
					seen = true
					break
				}
			}
			if !seen {
				clients[p.hints] = read.hint
				p.hints++
			}
		}
		if i > 0 {
			gap := read.at.Sub(reads[i-1].at)
			if gap <= 500*time.Millisecond {
				rapid++
			}
			delta := float64(gap) - mean
			variance += delta * delta
		}
	}
	p.unique = len(distinct)
	p.spanMs = int(span.Milliseconds())
	p.meanGapMs = int(time.Duration(mean).Milliseconds())
	p.rapidPct = rapid * 100 / gaps
	if mean > 0 {
		p.variation = min(1000, int(math.Round(math.Sqrt(variance/float64(gaps))*100/mean)))
	}
	return p
}

// A pace limit allows compliant traffic through. The deadline never moves
// on a refusal. Repeated early arrivals are counted for a separate decision.
type pacing struct {
	until, next time.Time
	gap         time.Duration
	early       int
}

func startPacing(now time.Time, gap time.Duration) pacing {
	return pacing{until: now.Add(20 * time.Second), next: now.Add(gap), gap: gap}
}

func (p *pacing) wait(now time.Time) int {
	if !p.until.After(now) {
		return 0
	}
	if !p.next.After(now) {
		p.next = now.Add(p.gap)
		return 0
	}
	p.early++
	return int((min(p.next.Sub(now), p.until.Sub(now)) + time.Second - 1) / time.Second)
}

// Six half-minute buckets retain preceding success counts without keeping
// individual requests. This table cannot evict an active incident.
type successHistory struct {
	buckets [6]uint32
	tick    int64
}

func (h *successHistory) advance(now time.Time) {
	tick := now.Unix() / 30
	if tick-h.tick >= 6 {
		h.buckets = [6]uint32{}
	} else {
		for i := h.tick + 1; i <= tick; i++ {
			h.buckets[i%6] = 0
		}
	}
	h.tick = tick
}

// Both history operations run under m.mu. Only a new incident needs
// a sum. Most reads update a single bucket in an existing entry.
func (m *aiMonitor) addSuccess(key string, now time.Time) {
	h, ok := m.history.rows[key]
	if !ok {
		tick := now.Unix() / 30
		if !m.history.makeRoom(func(old successHistory) bool { return old.tick+6 <= tick }) {
			m.counters.signal("ai_history_full")
			return
		}
	}
	h.advance(now)
	h.buckets[h.tick%6]++
	if ok {
		m.history.rows[key] = h
	} else {
		m.history.set(key, h)
	}
}

func (m *aiMonitor) previous(key string, now time.Time) int {
	h, ok := m.history.rows[key]
	if !ok {
		return 0
	}
	h.advance(now)
	prior := 0
	for _, n := range h.buckets {
		prior += int(n)
	}
	return prior
}
