package aegis

import (
	"net/http"
	"strings"
	"sync"
	"time"

	"aegis/honey/decoys"
)

// Only fixed categories and numeric outcomes enter this in-memory window.
// The totals outlive churn in the 256-entry general protection journal.
type decoyInteraction struct {
	At       time.Time `json:"at"`
	Endpoint string    `json:"endpoint"`
	Family   string    `json:"family"`
	Method   string    `json:"method"`
	Status   int       `json:"status"`
	Outcome  string    `json:"outcome"`
	Stage    int       `json:"stage,omitempty"`
}
type decoyTotals struct {
	Hits      int64            `json:"hits"`
	Attempts  int64            `json:"attempts"`
	Solved    int64            `json:"solved"`
	Rejected  int64            `json:"rejected"`
	Limited   int64            `json:"limited"`
	MaxStage  int              `json:"maxStage"`
	Endpoints map[string]int64 `json:"endpoints"`
}

func (t *decoyTotals) add(other decoyTotals) {
	t.Hits += other.Hits
	t.Attempts += other.Attempts
	t.Solved += other.Solved
	t.Rejected += other.Rejected
	t.Limited += other.Limited
	t.MaxStage = max(t.MaxStage, other.MaxStage)
	if t.Endpoints == nil {
		t.Endpoints = make(map[string]int64)
	}
	for k, v := range other.Endpoints {
		t.Endpoints[k] += v
	}
}

type decoyMinute struct {
	minute int64
	groups [4]decoyTotals
}
type decoyAnalytics struct {
	mu      sync.Mutex
	minutes [15]decoyMinute
	recent  [48]decoyInteraction
	next    int
}

func (a *decoyAnalytics) record(now time.Time, code, family, method string, status int, signal string, stage int) {
	if !isCanaryHit(code) {
		return
	}
	group := 0
	switch family {
	case "artex":
		group = 1
	case "norma":
		group = 2
	case "other_ai":
		group = 3
	default:
		family = "unlabelled"
	}
	switch method {
	case http.MethodHead, http.MethodGet, http.MethodPost:
	default:
		method = "other"
	}
	minute := now.Unix() / 60
	a.mu.Lock()
	defer a.mu.Unlock()
	b := &a.minutes[minute%int64(len(a.minutes))]
	if b.minute != minute {
		*b = decoyMinute{minute: minute}
	}
	t := &b.groups[group]
	if t.Endpoints == nil {
		t.Endpoints = make(map[string]int64)
	}
	t.Endpoints[code]++
	t.Hits++
	t.MaxStage = max(t.MaxStage, stage)
	outcome := "served"
	switch {
	case status == 429:
		t.Limited++
		outcome = "limited"
	case status == 404:
		outcome = "reserved"
	case status >= 400:
		outcome = "refused"
	case method == http.MethodHead:
		outcome = "headers"
	case signal == "decoy_challenge_accepted":
		outcome = "solved"
		t.Solved++
	case signal == "decoy_challenge_rejected":
		outcome = "rejected"
		t.Rejected++
	case code == decoys.Verify:
		outcome = "issued"
	}
	if code == decoys.Verify && method == http.MethodPost && (outcome == "solved" || outcome == "rejected") {
		t.Attempts++
	}
	a.recent[a.next] = decoyInteraction{now.UTC(), code, family, method, status, outcome, stage}
	a.next = (a.next + 1) % len(a.recent)
}

type decoyReport struct {
	All     decoyTotals        `json:"all"`
	Agents  decoyTotals        `json:"agents"`
	ARTEX   int64              `json:"artex"`
	OtherAI int64              `json:"otherAI"`
	Norma   int64              `json:"norma"`
	Recent  []decoyInteraction `json:"recent"`
}

func (a *decoyAnalytics) snapshot(now time.Time) decoyReport {
	var report decoyReport
	if a == nil {
		return report
	}
	end := now.Unix() / 60
	start := end - int64(len(a.minutes)) + 1
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, b := range a.minutes {
		if b.minute < start || b.minute > end {
			continue
		}
		report.All.add(b.groups[0])
		report.Agents.add(b.groups[1])
		report.Agents.add(b.groups[2])
		report.Agents.add(b.groups[3])
		report.OtherAI += b.groups[3].Hits
		report.ARTEX += b.groups[1].Hits
		report.Norma += b.groups[2].Hits
	}
	report.All.add(report.Agents)
	for i := range len(a.recent) {
		e := a.recent[(a.next-1-i+len(a.recent))%len(a.recent)]
		if !e.At.IsZero() && e.At.Unix()/60 >= start && !e.At.After(now) {
			report.Recent = append(report.Recent, e)
		}
	}
	return report
}

// These explicit product labels only group decoy visits. They carry no
// authority and never change a visitor's access or cooldown.
func decoyFamily(family string, h http.Header) string {
	if family != "unlabelled" {
		return family
	}
	for _, ua := range h.Values("User-Agent") {
		for part := range strings.FieldsSeq(ua) {
			name, v, versioned := strings.Cut(strings.Trim(part, "();"), "/")
			if versioned && !productVersion.MatchString(v) {
				continue
			}
			switch strings.ToLower(name) {
			case "gptbot", "chatgpt-user", "oai-searchbot", "claudebot", "claude-user", "claude-searchbot", "perplexitybot", "perplexity-user":
				return "other_ai"
			}
		}
	}
	return family
}
