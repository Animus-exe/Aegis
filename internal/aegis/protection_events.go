package aegis

import (
	"strings"
	"sync"
	"time"
)

const protectionEventCapacity = 256

// Protection events retain only fixed internal reason codes and configured
// route IDs. They are not access logs: no request, client or provider contents
// enter this journal. Only the dashboard and status notifications need it.
type protectionEvent struct {
	ID       uint64    `json:"id"`
	At       time.Time `json:"at"`
	Source   string    `json:"source"`
	Severity string    `json:"severity"`
	Action   string    `json:"action"`
	Code     string    `json:"code"`
	Route    string    `json:"route,omitempty"`
}

type protectionEventStatus struct {
	Entries  []protectionEvent `json:"entries"`
	Capacity int               `json:"capacity"`
	Total    uint64            `json:"total"`
}

type protectionJournal struct {
	mu    sync.Mutex
	rows  [protectionEventCapacity]protectionEvent
	total uint64
	next  int
	count int
}

// Severity describes the operator's review priority, not a claim that a
// visitor is malicious. Unknown codes never become journal content.
func protectionSeverity(code, action string) string {
	if action == "signal" {
		if isAuditSignal(code) {
			if code == "login_burst" || code == "database_export_failed" {
				return "medium"
			}
			return "high"
		}
		if isCanaryHit(code) || code == "artex_canary_match" {
			return "high"
		}
		switch code {
		case "decoy_challenge_accepted", "decoy_challenge_rejected", "decoys_enabled", "decoys_disabled", "sandbox_started", "sandbox_stopped":
			return "info"
		case "decoy_probe_limit", "decoy_probe_table_full", "decoy_probe_blocked", "agent_session_limited", "agent_table_full", "artex_framework", "artex_header":
			return "medium"
		case "password_guessing", "reconnaissance_like", "access_probing", "route_activity", "route_activity_table_full", "mixed_violations", "artex_enrich", "artex_assessment", "sustained_pressure",
			"probing_table_full", "access_probing_table_full", "scraping_table_full", "violation_table_full",
			"scraping_like", "scraping_sustained", "scraping_blocked", "scraping_paced",
			"ai_table_full", "ai_queue_full", "ai_boundary_full", "ai_history_full",
			"ai_auth", "ai_quota", "ai_unavailable", "ai_timeout", "ai_invalid", "ai_budget", "ai_paused",
			"ai_paced", "ai_throttled", "ai_likely_abuse":
			return "medium"
		case "scraping_early", "norma_webfetch", "ai_observed", "ai_expired", "ai_challenge", "ai_suspicious", "ai_access_review",
			"ai_api_review", "ai_database_review", "ai_pressure_review":
			return "low"
		case "scraping_shared", "scraping_resumed", "scraping_verified", "ai_reassessment", "ai_boundary_review",
			"ai_ambiguous", "ai_watch", "ai_unconfirmed", "challenges_enabled", "challenges_disabled":
			return "info"
		default:
			// Housekeeping signals (issued cookies, queued reviews and call
			// reservations) remain available as counters without flooding logs.
			return ""
		}
	}
	switch code {
	case "upstream_failed", "upstream_timeout", "database_exposure":
		return "high"
	case "authentication_required", "protected_path", "client_policy", "agent_cooldown", "decoy_capacity", "method_not_allowed",
		"invalid_host", "invalid_client", "invalid_target", "invalid_body", "body_too_large",
		"contract_path", "contract_query", "contract_body", "contract_media",
		"client_rate", "site_rate", "capacity", "route_capacity", "route_group_capacity", "route_client_rate",
		"route_sustained_rate", "route_aggregate_rate", "route_group_client_rate",
		"route_group_aggregate_rate", "route_group_cooldown", "probing_cooldown", "access_cooldown",
		"route_activity_pacing", "route_activity_cooldown",
		"scraping_cooldown", "scraping_pacing", "ai_cooldown", "ai_pacing":
		if action == "observed" {
			return "low"
		}
		return "medium"
	case "route_not_found", "unsupported_upgrade", "unsupported_trailers", "unsupported_transfer_encoding", "upload_timeout", "scraping_pause",
		"scraping_challenge", "scraping_challenge_invalid":
		return "low"
	default:
		return ""
	}
}

func (j *protectionJournal) record(code, action string, route *Route) {
	if j == nil {
		return
	}
	severity := protectionSeverity(code, action)
	if severity == "" {
		return
	}
	event := protectionEvent{Source: "local", Severity: severity, Action: action, Code: code}
	if strings.HasPrefix(code, "ai_") {
		event.Source = "ai"
	}
	if route != nil {
		event.Route = route.ID
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	j.total++
	event.ID = j.total
	event.At = time.Now().UTC()
	j.rows[j.next] = event
	j.next = (j.next + 1) % protectionEventCapacity
	j.count = min(j.count+1, protectionEventCapacity)
}

func (j *protectionJournal) snapshot() protectionEventStatus {
	result := protectionEventStatus{Entries: []protectionEvent{}, Capacity: protectionEventCapacity}
	if j == nil {
		return result
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	result.Total = j.total
	result.Entries = make([]protectionEvent, j.count)
	for i := range j.count {
		index := (j.next - 1 - i + protectionEventCapacity) % protectionEventCapacity
		result.Entries[i] = j.rows[index]
	}
	return result
}

type dashboardSite struct {
	Origin        string `json:"origin"`
	Routes        int    `json:"routes"`
	PrivateRoutes int    `json:"privateRoutes"`
}

func (d *dashboard) site() dashboardSite {
	site := dashboardSite{Origin: d.g.config.PublicOrigin, Routes: len(d.g.config.Routes)}
	for _, route := range d.g.config.Routes {
		if route.Access == "private" {
			site.PrivateRoutes++
		}
	}
	return site
}
