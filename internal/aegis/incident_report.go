package aegis

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"slices"
	"time"
	"unicode/utf8"
)

type intelligenceStatus struct {
	Daily     []dailyTraffic    `json:"daily"`
	Instance  string            `json:"instance"`
	Policy    string            `json:"policy"`
	Health    string            `json:"health"`
	LastSync  *time.Time        `json:"lastSync,omitempty"`
	Dropped   int64             `json:"dropped"`
	Late      int               `json:"lateRequests"`
	Active    []string          `json:"activeInstances"`
	Drift     bool              `json:"policyDrift"`
	Shared    bool              `json:"sharedChallenges"`
	Evicted   int               `json:"evicted"`
	Cases     []incidentReport  `json:"incidents"`
	Baselines []trafficBaseline `json:"baselines"`
}

func memoryReport(s *defenseMemory, c *Config, policy string, now time.Time) *intelligenceStatus {
	r := &intelligenceStatus{Daily: []dailyTraffic{}, Instance: c.Intelligence.Instance, Policy: policy, Health: "starting", Shared: c.Intelligence.ShareChallenges,
		Active: []string{}, Cases: []incidentReport{}, Baselines: []trafficBaseline{}}
	if s == nil {
		return r
	}
	r.Health = "ready"
	firstDay := now.UTC().AddDate(0, 0, 1-s.RetentionDays).Format(time.DateOnly)
	for _, d := range s.Daily {
		if d.Date >= firstDay {
			r.Daily = append(r.Daily, d)
		}
	}
	r.Evicted, r.Late = s.Evicted, s.Late
	for _, m := range s.Members {
		if !m.Stopped && now.Sub(m.Last) <= 30*time.Second {
			if !slices.Contains(r.Active, m.Instance) {
				r.Active = append(r.Active, m.Instance)
			}
			if m.Policy != policy {
				r.Drift = true
			}
		}
	}
	slices.Sort(r.Active)
	cutoff := now.AddDate(0, 0, -s.RetentionDays)
	for _, i := range s.Cases {
		if i.Last.Before(cutoff) {
			continue
		}
		// A lease only coordinates worker ownership. Never export it.
		copyCase := *i
		copyCase.Alert = nil
		// Delayed batches from another writer can arrive out of order.
		copyCase.Traces = slices.Clone(i.Traces)
		slices.SortStableFunc(copyCase.Traces, func(a, b incidentTrace) int { return a.First.Compare(b.First) })
		if i.Investigation != nil {
			a := *i.Investigation
			a.Lease = ""
			if a.State == "pending" && now.Sub(a.Started) > 30*time.Second {
				a.State = "expired"
			}
			copyCase.Investigation = &a
		}
		r.Cases = append(r.Cases, copyCase.report(now))
	}
	for _, b := range s.Baselines {
		if b.Policy != policy || len(b.Pending) == 0 && b.Last.Start < cutoff.Unix() {
			continue
		}
		row := *b
		row.Pending = nil
		r.Baselines = append(r.Baselines, row)
	}
	slices.SortFunc(r.Baselines, func(a, b trafficBaseline) int {
		return cmp.Or(cmp.Compare(a.Route, b.Route), cmp.Compare(a.Scope, b.Scope))
	})
	return r
}

func (w *intelligenceEngine) status(now time.Time) *intelligenceStatus {
	if w == nil {
		return nil
	}
	var s *defenseMemory
	snapshot := w.cache.Load()
	if snapshot != nil {
		s = snapshot.data
	}
	r := memoryReport(s, w.g.config, w.policy, now)
	if snapshot != nil {
		r.LastSync = &snapshot.synced
	}
	if w.degraded.Load() || snapshot != nil && now.Sub(snapshot.synced) > 15*time.Second {
		r.Health = "degraded"
	}
	r.Dropped = w.collector.dropped.Load()
	return r
}

type incidentFeedback struct {
	ID       string `json:"id"`
	Revision uint64 `json:"revision"`
	Verdict  string `json:"verdict"`
}

func (d *dashboard) submitFeedback(w http.ResponseWriter, r *http.Request) {
	engine := d.g.intelligence
	if engine == nil {
		w.WriteHeader(404)
		return
	}
	if len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("Content-Type") != "application/json" || len(r.Header.Values("Content-Encoding")) > 0 {
		w.WriteHeader(415)
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 512))
	if err != nil || !json.Valid(raw) || !utf8.Valid(raw) {
		w.WriteHeader(400)
		return
	}
	var f incidentFeedback
	if _, err = decodeObject(raw, &f); err != nil || !validID(f.ID) || f.Revision == 0 || !validVerdict(f.Verdict) {
		w.WriteHeader(400)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	err = engine.transact(ctx, func(s *defenseMemory, now time.Time) (bool, error) {
		return true, s.feedback(f.ID, f.Verdict, engine.collector.instance, f.Revision, now)
	})
	switch {
	case err == nil:
		w.WriteHeader(204)
	case errors.Is(err, errNoIncident):
		w.WriteHeader(404)
	case errors.Is(err, errReviewConflict):
		w.WriteHeader(409)
	default:
		w.WriteHeader(503)
	}
}

func (d *dashboard) changeChallenges(w http.ResponseWriter, r *http.Request, enable bool) {
	if !d.g.config.challengeAvailable() {
		w.WriteHeader(403)
		return
	}
	if engine := d.g.intelligence; engine != nil && d.g.config.Intelligence.ShareChallenges {
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		err := engine.transact(ctx, func(s *defenseMemory, now time.Time) (bool, error) {
			for _, m := range s.Members {
				if !m.Stopped && now.Sub(m.Last) <= 30*time.Second && m.Policy != engine.policy {
					return false, errReviewConflict
				}
			}
			s.Switch = &sharedSwitch{engine.policy, enable, engine.collector.instance, now}
			return true, nil
		})
		if errors.Is(err, errReviewConflict) {
			w.WriteHeader(409)
			return
		}
		if err != nil {
			w.WriteHeader(503)
			return
		}
	} else if !d.g.setChallenges(enable) {
		w.WriteHeader(403)
		return
	}
	w.WriteHeader(204)
}

func intelligenceCLI(ctx context.Context, args []string, out io.Writer) error {
	raw, err := os.ReadFile(args[1])
	if err != nil {
		return err
	}
	c, err := validateConfig(raw, false)
	if err != nil {
		return err
	}
	store, err := c.intelligenceBackend()
	if err != nil {
		return err
	}
	var result any
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	err = store.Update(ctx, func(raw []byte) ([]byte, error) {
		now := time.Now().UTC()
		s, err := loadMemory(raw, c, now)
		if err != nil {
			return nil, err
		}
		if args[0] == "--feedback" {
			if err := s.feedback(args[2], args[3], c.Intelligence.Instance, 0, now); err != nil {
				return nil, err
			}
		}
		report := memoryReport(s, c, policyRevision(c), now)
		result = report
		if len(args) >= 3 {
			i := slices.IndexFunc(report.Cases, func(i incidentReport) bool { return i.ID == args[2] })
			if i < 0 {
				return nil, errNoIncident
			}
			result = report.Cases[i]
		}
		if args[0] == "--feedback" {
			return marshalMemory(s)
		}
		return nil, nil
	})
	if err != nil {
		return err
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(result)
}

// Export only health and loss counters to the ordinary metrics stream.
type intelligenceMetrics struct {
	Health   string     `json:"health"`
	LastSync *time.Time `json:"lastSync,omitempty"`
	Dropped  int64      `json:"dropped"`
	Late     int        `json:"lateRequests"`
	Evicted  int        `json:"evicted"`
	Drift    bool       `json:"policyDrift"`
}

func (w *intelligenceEngine) metrics(now time.Time) *intelligenceMetrics {
	if w == nil {
		return nil
	}
	r := w.status(now)
	return &intelligenceMetrics{r.Health, r.LastSync, r.Dropped, r.Late, r.Evicted, r.Drift}
}
