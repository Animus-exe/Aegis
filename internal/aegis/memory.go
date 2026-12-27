package aegis

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"
)

type replica struct {
	Instance string    `json:"instance"`
	Policy   string    `json:"policy"`
	Sequence uint64    `json:"sequence"`
	Last     time.Time `json:"last"`
	Stopped  bool      `json:"stopped"`
}

type sharedSwitch struct {
	Policy   string    `json:"policy"`
	Enabled  bool      `json:"enabled"`
	Instance string    `json:"instance"`
	Changed  time.Time `json:"changed"`
}

type defenseMemory struct {
	Daily         []dailyTraffic              `json:"daily,omitempty"`
	Pending       []*incident                 `json:"pendingIncidents,omitempty"`
	Switch        *sharedSwitch               `json:"switch,omitempty"`
	Schema        int                         `json:"schema"`
	Site          string                      `json:"site"`
	RetentionDays int                         `json:"retentionDays"`
	Members       map[string]replica          `json:"members"`
	Cases         []*incident                 `json:"incidents"`
	Baselines     map[string]*trafficBaseline `json:"baselines"`
	Evicted       int                         `json:"evicted"`
	Late          int                         `json:"lateRequests"`
}

type memoryEnvelope struct {
	Digest   string          `json:"sha256"`
	Document json.RawMessage `json:"document"`
}

func marshalMemory(s *defenseMemory) ([]byte, error) {
	data, err := json.Marshal(s)
	if err != nil {
		return nil, err
	}
	return json.Marshal(memoryEnvelope{fmt.Sprintf("%x", sha256.Sum256(data)), data})
}

func validTrace(t incidentTrace) bool {
	if t.Count <= 0 || t.Last.Before(t.First) || !(validID(t.Instance) || t.Instance == "" && (t.Code == "request_anomaly" || t.Code == "refusal_anomaly")) || t.Route != "" && !validID(t.Route) {
		return false
	}
	switch t.Action {
	case "blocked", "observed":
		return protectionSeverity(t.Code, t.Action) != ""
	case "signal":
		return protectionSeverity(t.Code, t.Action) != "" || t.Code == "request_anomaly" || t.Code == "refusal_anomaly" || t.Code == "origin_denied" || t.Code == "origin_miss"
	}
	return false
}

func validScope(v string) bool {
	if v == "site" || auditScope(v) {
		return true
	}
	kind, name, _ := strings.Cut(v, "/")
	return (kind == "route" || kind == "group") && validID(name)
}

func (i *incident) valid() bool {
	if i.Alert != nil && !i.Alert.valid() {
		return false
	}
	if i.PeakPasswordFailures < 0 || (i.PeakPasswordFailures > 0 && i.Trigger != "password_guessing") || i.Sources < 0 || i.Sources > maxIncidentSources || i.HighPasswordFailures < 0 || i.HighPasswordFailures > 10000 ||
		(i.Trigger == "password_guessing") != (i.HighPasswordFailures >= 2) || !validID(i.ID) || !validID(i.Policy) || len(i.Policy) != 16 || !validScope(i.Scope) || !i.Evidence.valid() || i.Revision == 0 || i.Omitted < 0 || i.First.IsZero() || i.Last.Before(i.First) ||
		!validVerdict(i.Review) || len(i.Traces) == 0 || len(i.Traces) > maxTraces || i.Trigger != i.Traces[0].Code ||
		i.Codes == nil || len(i.Routes) > 64 || len(i.Instances) > 64 || len(i.Related) > 6 || len(i.Feedback) > maxFeedback {
		return false
	}
	for _, ids := range [][]string{i.Routes, i.Instances, i.Related} {
		for _, id := range ids {
			if !validID(id) {
				return false
			}
		}
	}
	n := 0
	for code, num := range i.Codes {
		if num <= 0 || protectionSeverity(code, "blocked") == "" && protectionSeverity(code, "signal") == "" && code != "request_anomaly" && code != "refusal_anomaly" && code != "origin_denied" && code != "origin_miss" {
			return false
		}
		n += num
	}
	if n != i.Evidence.Events {
		return false
	}
	for _, t := range i.Traces {
		if !validTrace(t) || t.First.Before(i.First) || t.Last.After(i.Last) || i.Codes[t.Code] < t.Count {
			return false
		}
	}
	for _, r := range i.Feedback {
		if !validVerdict(r.Verdict) || !validID(r.Instance) {
			return false
		}
	}
	if a := i.Investigation; a != nil {
		if !a.Input.valid() || !validID(a.Owner) || !slices.Contains([]string{"pending", "complete", "failed", "superseded", "deferred"}, a.State) {
			return false
		}
		if (a.State == "complete") != (a.Advice != nil) || a.Advice != nil && !validIncidentAdvice(*a.Advice) {
			return false
		}
		if a.Lease != "" && !validID(a.Lease) {
			return false
		}
	}
	return true
}

// Refuse accidental cross-site sharing, incompatible retention and partial or
// malformed documents. The checksum detects damage, not a malicious operator.
func loadMemory(raw []byte, c *Config, now time.Time) (*defenseMemory, error) {
	site := siteDigest(c)
	days := c.Intelligence.RetentionDays
	if raw == nil {
		return &defenseMemory{Schema: 1, Site: site, RetentionDays: days, Members: map[string]replica{}, Baselines: map[string]*trafficBaseline{}}, nil
	}
	var env memoryEnvelope
	var s defenseMemory
	if json.Unmarshal(raw, &env) != nil || env.Digest != fmt.Sprintf("%x", sha256.Sum256(env.Document)) {
		return nil, errBadHistory
	}
	d := json.NewDecoder(bytes.NewReader(env.Document))
	d.DisallowUnknownFields()
	if d.Decode(&s) != nil || s.Schema != 1 || !s.validDays() || len(s.Pending) > maxCases || s.Site != site || s.RetentionDays != days || len(s.Cases) > maxCases || s.Members == nil || s.Baselines == nil || len(s.Baselines) > maxBaselines || len(s.Members) > 256 {
		return nil, errBadHistory
	}
	if s.Switch != nil && (!validID(s.Switch.Policy) || !validID(s.Switch.Instance)) {
		return nil, errBadHistory
	}
	seen := map[string]bool{}
	for _, i := range slices.Concat(s.Cases, s.Pending) {
		if i == nil || !i.valid() || seen[i.ID] {
			return nil, errBadHistory
		}
		seen[i.ID] = true
	}
	for id, m := range s.Members {
		if !validID(id) || !validID(m.Instance) || !validID(m.Policy) {
			return nil, errBadHistory
		}
	}
	for k, b := range s.Baselines {
		if b == nil || !validScope(b.Scope) || b.Deviations < 0 || b.Samples < 0 || b.Variance < 0 || math.IsNaN(b.Requests) || b.Requests < 0 || b.RefusalRate < 0 || b.RefusalRate > 1 || len(b.Pending) > 4 || k != baselineKey(b.Policy, b.Route, b.Scope) || !validID(b.Policy) || b.Route != "" && !validID(b.Route) {
			return nil, errBadHistory
		}
		last := b.Last.Start
		for _, p := range b.Pending {
			if p.Start%60 != 0 || p.Start <= last || p.Requests < 0 || p.Refusals < 0 {
				return nil, errBadHistory
			}
			last = p.Start
		}
	}
	s.prune(now)
	return &s, nil
}

func (s *defenseMemory) prune(now time.Time) {
	cutoff := now.AddDate(0, 0, -s.RetentionDays)
	// The shared switch is durable configuration for the matching policy.
	// Expiring incident evidence must never silently reverse a setting.
	s.Pending = slices.DeleteFunc(s.Pending, func(i *incident) bool { return now.Sub(i.First) >= incidentGap })
	firstDay := cutoff.UTC().AddDate(0, 0, 1).Format(time.DateOnly)
	s.Daily = slices.DeleteFunc(s.Daily, func(d dailyTraffic) bool { return d.Date < firstDay })
	s.Cases = slices.DeleteFunc(s.Cases, func(i *incident) bool { return i.Last.Before(cutoff) })
	for k, b := range s.Baselines {
		b.Pending = slices.DeleteFunc(b.Pending, func(p trafficMinute) bool { return p.Start < cutoff.Unix() })
		if b.Last.Start < cutoff.Unix() {
			if len(b.Pending) == 0 {
				delete(s.Baselines, k)
			} else if b.Samples > 0 {
				*b = trafficBaseline{Policy: b.Policy, Route: b.Route, Scope: b.Scope, Pending: b.Pending}
			}
		}
	}
	for k, m := range s.Members {
		if now.Sub(m.Last) > 24*time.Hour || m.Stopped && now.Sub(m.Last) > time.Minute {
			delete(s.Members, k)
		}
	}
}

func (s *defenseMemory) order() {
	slices.SortStableFunc(s.Cases, func(a, b *incident) int { return b.Last.Compare(a.Last) })
}
