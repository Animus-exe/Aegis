package aegis

import (
	"math"
	"slices"
	"time"
)

// Compare complete UTC minutes only. A short grace period lets replicas
// submit the last partial batch. Late samples never rewrite learned history.
const baselineGrace = 10 * time.Second
const minBaselineMinutes = 5
const maxBaselines = 195

type trafficMinute struct {
	Start    int64 `json:"start"`
	Requests int   `json:"requests"`
	Refusals int   `json:"refusals"`
}

type trafficBaseline struct {
	local       map[int64]sourceSet
	Scope       string          `json:"scope"`
	Route       string          `json:"route"`
	Policy      string          `json:"policy"`
	Samples     int             `json:"samples"`
	Requests    float64         `json:"requestsPerMinute"`
	Variance    float64         `json:"variance"`
	RefusalRate float64         `json:"refusalRate"`
	Last        trafficMinute   `json:"last"`
	Pending     []trafficMinute `json:"pending,omitempty"`
	Deviations  int             `json:"deviations"`
}

type baselineDeviation struct {
	Actual      trafficMinute `json:"actual"`
	Expected    float64       `json:"expectedRequests"`
	RefusalRate float64       `json:"expectedRefusalRate"`
	Samples     int           `json:"samples"`
}

func (b *trafficBaseline) learn(row trafficMinute) (string, *baselineDeviation) {
	b.Last = row
	if row.Requests == 0 {
		return "", nil
	}
	n := float64(row.Requests)
	rate := math.Min(1, float64(row.Refusals)/n)
	// A volume spike or a material increase in refusal share is evidence
	// for review, never permission to block. Exclude outliers from training.
	if b.Samples >= minBaselineMinutes {
		code := ""
		if n >= max(20, b.Requests*3, b.Requests+4*math.Sqrt(b.Variance)) {
			code = "request_anomaly"
		}
		if row.Refusals >= 5 && rate >= b.RefusalRate+0.25 {
			code = "refusal_anomaly"
		}
		if code != "" {
			b.Deviations++
			return code, &baselineDeviation{row, b.Requests, b.RefusalRate, b.Samples}
		}
	}
	b.Samples++
	alpha := 1 / float64(min(60, b.Samples))
	delta := n - b.Requests
	b.Requests += alpha * delta
	b.Variance = (1 - alpha) * (b.Variance + alpha*delta*delta)
	b.RefusalRate += alpha * (rate - b.RefusalRate)
	return "", nil
}

func baselineKey(policy, route, scope string) string {
	if auditScope(scope) {
		return policy + "/" + scope
	}
	return policy + "/" + route
}

func (s *defenseMemory) contribute(policy, route, scope string, row trafficMinute, now time.Time, sources ...sourceSet) {
	// Site and route share the same request. Count late site arrivals once.
	late := func() {
		if route == "" {
			s.Late += row.Requests
		}
	}
	if row.Start <= now.Add(-time.Minute-baselineGrace).Unix() || row.Start > now.Unix()+60 {
		late()
		return
	}
	key := baselineKey(policy, route, scope)
	b := s.Baselines[key]
	if b == nil {
		if len(s.Baselines) >= maxBaselines {
			oldest := ""
			for k, x := range s.Baselines {
				if len(x.Pending) == 0 && (oldest == "" || x.Last.Start < s.Baselines[oldest].Last.Start) {
					oldest = k
				}
			}
			if oldest == "" {
				late()
				return
			}
			delete(s.Baselines, oldest)
		}
		b = &trafficBaseline{Route: route, Policy: policy, Scope: scope}
		s.Baselines[key] = b
	}
	if row.Start <= b.Last.Start {
		late()
		return
	}
	if len(sources) > 0 && len(sources[0]) > 0 {
		if b.local == nil {
			b.local = map[int64]sourceSet{}
		}
		set := b.local[row.Start]
		set.merge(sources[0])
		b.local[row.Start] = set
	}
	for idx := range b.Pending {
		if p := &b.Pending[idx]; p.Start == row.Start {
			p.Requests += row.Requests
			p.Refusals += row.Refusals
			return
		}
	}
	if len(b.Pending) >= 4 {
		late()
		return
	}
	b.Pending = append(b.Pending, row)
	slices.SortFunc(b.Pending, func(a, b trafficMinute) int { return int(a.Start - b.Start) })
}

func (s *defenseMemory) finalize(now time.Time) {
	for _, b := range s.Baselines {
		for len(b.Pending) > 0 {
			row := b.Pending[0]
			at := time.Unix(row.Start, 0).UTC().Add(time.Minute)
			if at.Add(baselineGrace).After(now) {
				break
			}
			b.Pending = b.Pending[1:]
			if code, dev := b.learn(row); dev != nil {
				// The completing worker may have contributed no traffic to this minute.
				s.addTrace(b.Policy, b.Scope, collectedTrace{incidentTrace: incidentTrace{at, at, "", b.Route, code, "signal", 1}, sources: b.local[row.Start]}, dev, IncidentThresholds{})
			}
			delete(b.local, row.Start)
		}
	}
}
