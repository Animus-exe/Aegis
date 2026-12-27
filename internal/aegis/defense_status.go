package aegis

import "time"

const (
	aiDecisionCapacity = 64
	defenseWindow      = 5 * time.Minute
)

type defenseStatus struct {
	Monitored         *monitoredActivity `json:"monitored,omitempty"`
	Posture           string             `json:"posture"`
	Coverage          string             `json:"coverage"`
	High              int                `json:"high"`
	Findings          int                `json:"findings"`
	Traffic           string             `json:"traffic"`
	AccessDenials     int                `json:"accessDenials"`
	ProtectedRequests int                `json:"protectedRequests"`
	Pressure          int                `json:"pressure"`
	DatabaseExposures int                `json:"databaseExposures"`
	SustainedPressure bool               `json:"sustainedPressure"`
	AIAlerts          int                `json:"aiAlerts"`
	Mitigations       int                `json:"mitigations"`
	WindowSeconds     int                `json:"windowSeconds"`
	Truncated         bool               `json:"truncated"`
}

// Keep outcomes reported by the application and audit feeds separate from
// enforcement counters. A refused sign-in is not proof of a failed login.
type monitoredActivity struct {
	Flagged       int `json:"flagged"`
	High          int `json:"high"`
	SignInDenied  int `json:"signInDenied"`
	LoginFailed   int `json:"loginFailed"`
	DatabaseFlags int `json:"databaseFlags"`
}

func (s *defenseStatus) includeMonitored(now time.Time, t *trafficStatus, monitor bool) {
	if t == nil {
		return
	}
	start := now.Add(-defenseWindow)
	var counts monitoredActivity
	for _, e := range t.Entries {
		if (e.Input == "proxy" && !e.Monitor) || e.At.Before(start) || e.At.After(now) {
			continue
		}
		monitor = true
		switch e.LoginOutcome {
		case "signin_denied":
			counts.SignInDenied++
		case "login_failed":
			counts.LoginFailed++
		}
		if e.Severity != "info" {
			counts.Flagged++
			if e.Kind == "database" {
				counts.DatabaseFlags++
			}
			if e.Severity == "high" {
				counts.High++
			}
		}
	}
	if !monitor {
		return
	}
	s.Monitored = &counts
	if n := len(t.Entries); n > 0 && uint64(n) < t.Total && !t.Entries[n-1].At.Before(start) && n == t.Capacity {
		s.Truncated = true
	}
	if s.Traffic == "quiet" || s.Traffic == "access_attempts" {
		if counts.High > 0 {
			s.Traffic = "suspicious"
		} else if counts.Flagged > 0 && s.Traffic == "quiet" {
			s.Traffic = "flagged"
		}
	}
}

// Summarize dashboard snapshots only. A review of the site's configuration
// and evidence of recent traffic are independent of one another.
func assessDefense(now time.Time, repo *repositoryStatus, events protectionEventStatus, ai aiStatus) defenseStatus {
	s := defenseStatus{
		Posture: "unchecked", Coverage: "unchecked", Traffic: "quiet",
		WindowSeconds: int(defenseWindow / time.Second),
	}
	if repo != nil && repo.State != "pending" && repo.State != "" {
		s.High, s.Findings = repo.High, repo.Total
		s.Coverage = "partial"
		if repo.State == "complete" && len(repo.Issues) == 0 && !repo.WindowsUnverified {
			s.Coverage = "complete"
		}
		switch {
		case s.High > 0:
			s.Posture = "high_risk"
		case s.Coverage != "complete":
			s.Posture = "incomplete"
		case s.Findings > 0:
			s.Posture = "findings"
		default:
			s.Posture = "no_findings"
		}
	}

	start := now.Add(-defenseWindow)
	recent := func(at time.Time) bool {
		return !at.IsZero() && !at.Before(start) && !at.After(now)
	}
	// Both snapshots are newest first. AI history has no lifetime count,
	// so conservatively flag a full history that may omit recent reviews.
	if n := len(events.Entries); events.Total > uint64(n) && (n == 0 || recent(events.Entries[n-1].At)) {
		s.Truncated = true
	}
	if n := len(ai.Decisions); n >= aiDecisionCapacity && recent(ai.Decisions[n-1].At) {
		s.Truncated = true
	}

	var suspicious, likely bool
	for _, e := range events.Entries {
		if !recent(e.At) {
			continue
		}
		switch e.Action {
		case "blocked":
			switch e.Code {
			case "authentication_required":
				s.AccessDenials++
			case "database_exposure":
				s.DatabaseExposures++
			case "protected_path":
				s.ProtectedRequests++
			case "client_rate", "route_client_rate", "route_group_client_rate", "route_sustained_rate":
				s.Pressure++
			default:
				if aggregatePressure(e.Code) {
					s.Pressure++
				}
			}
		case "signal":
			switch e.Code {
			case "sustained_pressure":
				s.SustainedPressure = true
			case "password_guessing", "decoy_probe_limit", "reconnaissance_like", "access_probing", "route_activity", "mixed_violations", "artex_canary_match":
				suspicious = true
			default:
				suspicious = suspicious || isCanaryHit(e.Code)
			}
		}
	}
	// Count decisions, never the accompanying AI journal signals or
	// subsequent requests refused by an existing restriction.
	for _, d := range ai.Decisions {
		if !recent(d.At) {
			continue
		}
		flagged := d.Assessment == "suspicious" || d.Assessment == "likely_abuse"
		if d.Advisory && d.Outcome != "watch" {
			continue
		}
		switch d.Outcome {
		case "watch":
			// Only a single review can associate repeated denials. Site-wide
			// denial totals could represent unrelated visitors.
			e := d.Evidence
			if e.PressureWindows >= 2 && e.Capacity > 0 && flagged {
				s.SustainedPressure = true
				s.AIAlerts++
				continue
			}
			if e.ambiguousInputs() || e.watchOnly() {
				continue
			}
			repeated := e.repeatedAccess(e.ProtectedPath, 0) || e.repeatedAccess(e.OriginDenied, 0) ||
				e.classified() && e.Method+e.Contract >= 3 ||
				!d.Advisory && e.ProtectedPath >= 3 && e.DistinctPaths >= 3
			if !flagged || !repeated && (d.Advisory || !e.corroborated()) {
				continue
			}
		case "observed":
			if !flagged || !d.Evidence.corroborated() {
				continue
			}
			if d.Assessment == "likely_abuse" {
				likely = true
			}
		case "paced", "throttled":
			// These outcomes already passed the local evidence checks,
			// including for older providers without an assessment.
			s.Mitigations++
			likely = true
		default:
			continue
		}
		if flagged {
			s.AIAlerts++
		}
	}
	switch {
	case likely:
		s.Traffic = "likely_attack"
	case s.SustainedPressure:
		s.Traffic = "sustained_pressure"
	case suspicious || s.AIAlerts > 0:
		s.Traffic = "suspicious"
	case s.Pressure >= 5:
		s.Traffic = "pressure"
	case s.AccessDenials+s.ProtectedRequests+s.DatabaseExposures > 0:
		s.Traffic = "access_attempts"
	}
	return s
}
