package aegis

import (
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

const (
	maxCases     = 128
	maxTraces    = 32
	maxFeedback  = 16
	incidentGap  = 10 * time.Minute
	incidentSpan = time.Hour
)

var (
	errNoIncident     = errors.New("incident unavailable")
	errReviewConflict = errors.New("incident has changed, reload before reviewing")
	errBadHistory     = errors.New("invalid defensive history or site mismatch")
)

// A trace summarizes one kind of local evidence in a time interval. Counts
// may overlap, so an incident's Events is never reported as unique requests.
type incidentTrace struct {
	First    time.Time `json:"first"`
	Last     time.Time `json:"last"`
	Instance string    `json:"instance"`
	Route    string    `json:"route,omitempty"`
	Code     string    `json:"code"`
	Action   string    `json:"action"`
	Count    int       `json:"count"`
}

type operatorReview struct {
	At       time.Time `json:"at"`
	Instance string    `json:"instance"`
	Verdict  string    `json:"verdict"`
}

type investigation struct {
	State   string           `json:"state"`
	Owner   string           `json:"owner"`
	Lease   string           `json:"lease,omitempty"`
	Started time.Time        `json:"started"`
	Input   incidentEvidence `json:"input"`
	Advice  *incidentAdvice  `json:"advice,omitempty"`
}

type incident struct {
	Alert                *incidentDelivery `json:"alert,omitempty"`
	Sources              int               `json:"sources"`
	SourcesApproximate   bool              `json:"sourcesApproximate,omitempty"`
	PeakPasswordFailures int               `json:"peakPasswordFailures,omitempty"`
	HighPasswordFailures int               `json:"highPasswordFailures,omitempty"`
	local                sourceSet
	ID                   string           `json:"id"`
	Revision             uint64           `json:"revision"`
	Policy               string           `json:"policy"`
	Scope                string           `json:"scope"`
	Trigger              string           `json:"trigger"`
	First                time.Time        `json:"first"`
	Last                 time.Time        `json:"last"`
	Routes               []string         `json:"routes"`
	Instances            []string         `json:"instances"`
	Codes                map[string]int   `json:"codes"`
	Evidence             incidentEvidence `json:"evidence"`
	Traces               []incidentTrace  `json:"traces"`
	Omitted              int              `json:"omitted"`
	Related              []string         `json:"related,omitempty"`
	Review               string           `json:"review"`
	Feedback             []operatorReview `json:"feedback,omitempty"`
	Investigation        *investigation   `json:"investigation,omitempty"`
	// Snapshot at detection time. Historical reports keep their original reference.
	Anomaly *baselineDeviation `json:"anomaly,omitempty"`
}

func validVerdict(v string) bool {
	return v == "confirmed" || v == "false_positive" || v == "unreviewed"
}

func (i *incident) open(now time.Time) bool {
	return len(i.Feedback) == 0 && now.Sub(i.Last) <= incidentGap && now.Sub(i.First) < incidentSpan
}

func (i *incident) hasCanaryHit() bool {
	for code, count := range i.Codes {
		if count > 0 && isCanaryHit(code) {
			return true
		}
	}
	return false
}

func (i *incident) priority() (string, string) {
	e := i.Evidence
	switch {
	case i.Review == "confirmed":
		return "high", "operator_confirmed"
	case i.Review == "false_positive":
		return "low", "operator_false_positive"
	case i.Codes["database_exposure"] > 0 || i.Codes["upstream_failed"] > 0 || i.Codes["upstream_timeout"] > 0:
		return "high", "critical_policy_or_origin"
	case i.Codes["artex_canary_match"] > 0:
		return "high", "corroborated"
	case i.Codes["database_dump_completed"] > 0 || i.Codes["database_export"] > 0 || i.Codes["database_bulk_read"] > 0:
		return "high", "database_data_movement"
	case i.Codes["login_after_failures"] > 0 || i.Codes["login_burst_high"] > 0:
		return "high", "unusual_logins"
	case i.Trigger == "password_guessing" && i.PeakPasswordFailures >= i.HighPasswordFailures:
		return "high", "repeated_password_failures"
	case auditScope(i.Scope) && i.Trigger != "password_guessing":
		return "medium", "review_audit_events"
	case e.PriorConfirmed > e.PriorFalsePositives:
		return "high", "previously_confirmed"
	case i.Trigger == "password_guessing":
		return "medium", "possible_password_guessing"
	case i.misses() == e.Events && e.Events < 20:
		return "low", "review_links"
	case e.Instances > 1 && (e.AccessDenials > 0 || e.Pressure > 0) || e.BaselineAlerts > 0 && e.Mitigations > 0:
		return "high", "corroborated"
	case e.PriorFalsePositives >= 2 && e.PriorConfirmed == 0:
		return "low", "prior_false_positives"
	case i.hasCanaryHit() || e.Events >= 3 || e.BaselineAlerts > 0 || e.AccessDenials > 0:
		return "medium", "review_evidence"
	default:
		return "low", "monitor"
	}
}

func (i *incident) add(t incidentTrace) {
	i.Revision++
	if t.First.Before(i.First) {
		i.First = t.First
	}
	if t.Last.After(i.Last) {
		i.Last = t.Last
	}
	if t.Route != "" && !slices.Contains(i.Routes, t.Route) {
		i.Routes = append(i.Routes, t.Route)
	}
	if t.Instance != "" && !slices.Contains(i.Instances, t.Instance) && len(i.Instances) < 64 {
		i.Instances = append(i.Instances, t.Instance)
	}
	e := &i.Evidence
	e.Events += t.Count
	e.DurationSeconds = int(i.Last.Sub(i.First) / time.Second)
	e.Routes, e.Instances = len(i.Routes), len(i.Instances)
	i.Codes[t.Code] += t.Count
	if t.Action == "blocked" {
		e.Mitigations += t.Count
	}
	switch t.Code {
	case "authentication_required", "database_exposure", "protected_path", "origin_denied", "password_guessing":
		if t.Action == "blocked" || t.Code == "origin_denied" || t.Code == "password_guessing" {
			e.AccessDenials += t.Count
		}
	case "scraping_verified", "scraping_resumed":
		e.Recoveries += t.Count
	case "request_anomaly", "refusal_anomaly":
		e.BaselineAlerts += t.Count
	case "capacity", "route_capacity", "route_group_capacity", "sustained_pressure", "site_rate", "client_rate", "route_client_rate", "route_sustained_rate", "route_aggregate_rate", "route_group_client_rate", "route_group_aggregate_rate":
		e.Pressure += t.Count
	case "scraping_like", "scraping_sustained", "scraping_pause", "scraping_cooldown", "scraping_pacing", "scraping_challenge", "scraping_challenge_invalid":
		e.Collection += t.Count
	case "method_not_allowed", "route_not_found", "contract_path", "contract_body", "contract_query", "contract_media", "invalid_target", "invalid_host", "invalid_client", "invalid_body", "body_too_large", "client_policy", "mixed_violations",
		"route_activity_pacing", "route_activity_cooldown":
		if t.Action == "blocked" {
			e.PolicyViolations += t.Count
		}
	}
	// Combine adjacent samples only within one minute; keep representative
	// early evidence and the most recent changes, with an explicit loss count.
	if n := len(i.Traces); n > 0 {
		p := &i.Traces[n-1]
		if p.Route == t.Route && p.Instance == t.Instance && p.Code == t.Code && p.Action == t.Action && p.First.Unix()/60 == t.First.Unix()/60 {
			p.Count += t.Count
			if t.Last.After(p.Last) {
				p.Last = t.Last
			}
			if t.First.Before(p.First) {
				p.First = t.First
			}
			return
		}
	}
	if len(i.Traces) >= maxTraces {
		i.Omitted += i.Traces[1].Count
		i.Traces = slices.Delete(i.Traces, 1, 2)
	}
	i.Traces = append(i.Traces, t)
}

func (s *defenseMemory) find(id string) *incident {
	for _, i := range s.Cases {
		if i.ID == id {
			return i
		}
	}
	return nil
}

// Scope is a configured route or shared budget, never a claim about one
// visitor. Sharing a time window alone does not link unrelated routes.
func (i *incident) misses() int {
	return i.Codes["route_not_found"] + i.Codes["origin_miss"]
}

// A few misses and a couple of protected paths are independent signals.
// Keep them out of incident lists, AI review and alerts until one qualifies.
func (i *incident) qualifies(t IncidentThresholds) bool {
	misses, protected, denied := i.misses(), i.Codes["protected_path"], i.Codes["origin_denied"]
	return misses >= t.Misses || protected >= t.ProtectedPaths || denied >= t.Denials ||
		i.Evidence.Events > misses+protected+denied
}

func (s *defenseMemory) correlate(policy, scope string, t incidentTrace, deviation *baselineDeviation) {
	s.addTrace(policy, scope, collectedTrace{incidentTrace: t}, deviation, IncidentThresholds{})
}

func (s *defenseMemory) addTrace(policy, scope string, row collectedTrace, deviation *baselineDeviation, thresholds IncidentThresholds) {
	t := row.incidentTrace
	password := t.Code == "password_guessing"
	matches := func(i *incident) bool {
		return i.Scope == scope && i.Policy == policy && (i.Trigger == "password_guessing") == password &&
			(!password || i.Traces[0].Route == t.Route) &&
			i.open(t.Last) && i.Last.Sub(t.First) < incidentSpan && !t.Last.Before(i.First.Add(-incidentGap)) && t.First.Sub(i.Last) <= incidentGap
	}
	for _, i := range s.Cases {
		if matches(i) {
			i.add(t)
			i.addSources(row.sources)
			i.PeakPasswordFailures = max(i.PeakPasswordFailures, row.peak)
			if deviation != nil && i.Anomaly == nil {
				i.Anomaly = deviation
			}
			return
		}
	}
	if t.Code == "scraping_verified" || t.Code == "scraping_resumed" {
		return
	}
	var i *incident
	if !password {
		for idx, candidate := range s.Pending {
			if matches(candidate) {
				s.Pending = slices.Delete(s.Pending, idx, idx+1)
				if t.Last.Sub(candidate.First) < thresholds.window() && candidate.Last.Sub(t.First) < thresholds.window() {
					i = candidate
				}
				break
			}
		}
	}
	if i == nil {
		i = &incident{ID: rand.Text(), Scope: scope, Policy: policy, Trigger: t.Code, First: t.First, Last: t.Last, Review: "unreviewed", Codes: map[string]int{}}
		if password {
			i.HighPasswordFailures = thresholds.HighPasswordFailures
		}
	}
	i.Anomaly = deviation
	i.add(t)
	i.addSources(row.sources)
	i.PeakPasswordFailures = max(i.PeakPasswordFailures, row.peak)
	if !i.qualifies(thresholds) {
		if len(s.Pending) >= maxCases {
			s.Pending = slices.Delete(s.Pending, 0, 1)
		}
		s.Pending = append(s.Pending, i)
		return
	}
	for _, old := range s.Cases {
		if old.Scope != scope || old.Last.After(t.Last) {
			continue
		}
		if len(i.Related) < 6 {
			i.Related = append(i.Related, old.ID)
		}
		// Learn only from the same trigger, route and policy. Never convert
		// operator triage into a permission or a site-wide exception.
		if old.Policy != policy || old.Trigger != i.Trigger || old.Traces[0].Route != i.Traces[0].Route {
			continue
		}
		switch old.Review {
		case "confirmed":
			i.Evidence.PriorConfirmed++
		case "false_positive":
			i.Evidence.PriorFalsePositives++
		}
	}
	s.Cases = append(s.Cases, i)
	if len(s.Cases) > maxCases {
		oldest := 0
		for idx, other := range s.Cases {
			if other.Last.Before(s.Cases[oldest].Last) {
				oldest = idx
			}
		}
		s.Cases = slices.Delete(s.Cases, oldest, oldest+1)
		s.Evicted++
	}
}

func (s *defenseMemory) feedback(id, verdict, instance string, rev uint64, now time.Time) error {
	if !validVerdict(verdict) {
		return errors.New("unknown feedback verdict")
	}
	i := s.find(id)
	if i == nil {
		return errNoIncident
	}
	if rev != 0 && rev != i.Revision {
		return errReviewConflict
	}
	if verdict == i.Review {
		return nil
	}
	i.Review = verdict
	i.Revision++
	if len(i.Feedback) == maxFeedback {
		i.Feedback = slices.Delete(i.Feedback, 0, 1)
	}
	i.Feedback = append(i.Feedback, operatorReview{now, instance, verdict})
	if a := i.Investigation; a != nil && a.State == "pending" {
		a.State = "superseded"
		a.Lease = ""
	}
	return nil
}

type incidentReport struct {
	*incident
	Severity string `json:"severity"`
	Priority string `json:"priority"`
	Reason   string `json:"reason"`
	Status   string `json:"status"`
	Summary  string `json:"summary"`
	NextStep string `json:"nextStep"`
}

func counted(n int, noun string) string {
	if n != 1 {
		if noun == "miss" {
			noun = "misses"
		} else if noun == "successful recovery" {
			noun = "successful recoveries"
		} else {
			noun += "s"
		}
	}
	return fmt.Sprintf("%d %s", n, noun)
}

func (i *incident) auditLabel() string {
	for _, pair := range [][2]string{
		{"database_dump_completed", "Database dump reported complete"},
		{"database_export", "Possible database export"},
		{"database_bulk_read", "Large database result"},
		{"login_after_failures", "Successful login after repeated failures"},
		{"login_burst_high", "Login failure spike"},
		{"login_burst", "Repeated login failures"},
		{"database_export_failed", "Failed database export"},
		{"refusal_anomaly", "Unusual failure rate"},
		{"request_anomaly", "Unusual activity volume"},
		{"origin_miss", "Missing pages"},
		{"origin_denied", "Repeated access denials"},
	} {
		if i.Codes[pair[0]] > 0 {
			return pair[1]
		}
	}
	return "Unusual activity"
}

func (i *incident) report(now time.Time) incidentReport {
	priority, reason := i.priority()
	status := "quiet"
	if i.Review != "unreviewed" {
		status = "reviewed"
	} else if i.open(now) {
		status = "open"
	}
	e := i.Evidence
	next := "Review the timeline against recent changes before adjusting policy."
	switch {
	case i.Review == "false_positive":
		next = "Replay the expected workflow in policy simulation before making an exception."
	case i.Codes["database_exposure"] > 0:
		next = "Verify the route's intended audience and application permissions."
	case i.Codes["upstream_failed"]+i.Codes["upstream_timeout"] > 0:
		next = "Check origin health and compare the timing with deploys."
	case i.Codes["database_dump_completed"]+i.Codes["database_export"]+i.Codes["database_bulk_read"]+i.Codes["database_export_failed"] > 0:
		next = "Check the database audit trail for the destination, result and volume. Compare with approved backups and exports."
	case i.Codes["login_after_failures"]+i.Codes["login_burst_high"]+i.Codes["login_burst"] > 0:
		next = "Check the login audit trail and confirm any successful sessions with the account owner."
	case i.Trigger == "password_guessing":
		next = "Check sign-in failures and rate limits in the application. Review successful logins during this period before changing access controls."
	case i.misses() > 0 && e.AccessDenials == 0:
		next = "Check for broken links or missing assets after a deployment. Compare the source count with normal traffic."
	case e.AccessDenials > 0:
		next = "Check expected gateway access, credential scope and expiry."
	case e.Pressure > 0 || e.BaselineAlerts > 0:
		next = "Compare application capacity and expected demand with the baseline."
	case e.Collection > 0:
		next = "Check shared networks and ordinary reading patterns before tightening limits."
	}
	activity := counted(e.Events, "event")
	if i.misses() > 0 {
		activity = counted(i.misses(), "miss")
	}
	origin := " from " + counted(i.Sources, "source")
	if i.Sources == 0 {
		origin = " (source count unavailable)"
	} else if i.SourcesApproximate {
		origin += " (estimated)"
	}
	summary := fmt.Sprintf("%s%s in %s. Recorded %s and %s.", activity, origin, i.Scope, counted(e.Mitigations, "local refusal"), counted(e.Recoveries, "successful recovery"))
	if auditScope(i.Scope) {
		summary = fmt.Sprintf("%s on %s. %s%s.", i.auditLabel(), i.Scope, activity, origin)
	}
	if i.Trigger == "password_guessing" {
		location := strings.TrimPrefix(i.Scope, "route/")
		if auditScope(i.Scope) && len(i.Routes) == 1 {
			location += " · " + i.Routes[0]
		}
		summary = fmt.Sprintf("Possible password guessing on %s. %s%s.", location, counted(i.Codes[i.Trigger], "failure"), origin)
	}
	return incidentReport{incident: i, Severity: priority, Priority: priority, Reason: reason, Status: status, Summary: summary, NextStep: next}
}
