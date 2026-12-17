package aegis

import (
	"context"
	"encoding/json"
	"errors"
	"time"
)

// This is the entire incident payload. The engine retains any identifiers,
// times, relationships, route names and operator annotations locally.
type incidentEvidence struct {
	Events              int `json:"events"`
	Routes              int `json:"routes"`
	DurationSeconds     int `json:"durationSeconds"`
	AccessDenials       int `json:"accessDenials"`
	PolicyViolations    int `json:"policyViolations"`
	Pressure            int `json:"pressure"`
	Collection          int `json:"collection"`
	Mitigations         int `json:"mitigations"`
	Recoveries          int `json:"recoveries"`
	HighFindings        int `json:"highFindings"`
	PriorConfirmed      int `json:"priorConfirmed"`
	PriorFalsePositives int `json:"priorFalsePositives"`
	BaselineAlerts      int `json:"baselineAlerts"`
	Instances           int `json:"instances"`
}

type incidentAdvice struct {
	Disposition string `json:"disposition"`
	Priority    string `json:"priority"`
	NextStep    string `json:"nextStep"`
	Confidence  int    `json:"confidence"`
}

func validIncidentAdvice(a incidentAdvice) bool {
	return (a.Disposition == "uncertain" || a.Disposition == "likely_benign" || a.Disposition == "suspicious") &&
		(a.Priority == "low" || a.Priority == "medium" || a.Priority == "high") &&
		(a.NextStep == "monitor" || a.NextStep == "review_access" || a.NextStep == "review_policy" ||
			a.NextStep == "review_capacity" || a.NextStep == "review_repository") &&
		a.Confidence >= 0 && a.Confidence <= 100
}

func (e incidentEvidence) valid() bool {
	return e.Events > 0 && min(e.Routes, e.DurationSeconds, e.AccessDenials, e.PolicyViolations,
		e.Pressure, e.Collection, e.Mitigations, e.Recoveries, e.HighFindings, e.PriorConfirmed,
		e.PriorFalsePositives, e.BaselineAlerts, e.Instances) >= 0
}

const incidentReviewPrompt = `Triage a defensive incident for the site operator using only these aggregate counts.
Events can overlap. Routes and instances count participating scopes. Duration is in seconds.
Access denials and policy violations show rejected activity. Pressure and collection can reflect ordinary demand.
Mitigations and recoveries describe the local response. High findings are configuration concerns, not proof of access.
Prior confirmed incidents, false positives and baseline alerts provide context only. Zero may mean unavailable history.
Never attribute activity to a person or infer a successful compromise. Favor monitoring for ambiguous or recovering activity.
Return only a JSON object with disposition (uncertain, likely_benign or suspicious), priority (low, medium or high),
nextStep (monitor, review_access, review_policy, review_capacity or review_repository) and confidence (integer 0 to 100).
Use review_access only for accessDenials, review_policy only for policyViolations or collection, review_capacity only for pressure,
and review_repository only for highFindings. Each requires a positive count. Your advice is for human review only.`

var (
	errAgentBusy        = errors.New("AI reviewer busy")
	errAgentBudget      = errors.New("AI call budget exhausted")
	errAgentPaused      = errors.New("AI provider paused")
	errAgentDisabled    = errors.New("incident investigation disabled")
	errIncidentEvidence = errors.New("invalid incident evidence")
)

func parseIncidentResponse(data []byte, e incidentEvidence) (incidentAdvice, error) {
	raw, err := parseAIContent(data)
	if err != nil {
		return incidentAdvice{}, err
	}
	var a incidentAdvice
	seen, err := decodeObject(raw, &a)
	if err != nil || len(seen) != 4 || !validIncidentAdvice(a) {
		return incidentAdvice{}, errAIResponse
	}
	switch {
	case a.NextStep == "review_access" && e.AccessDenials == 0,
		a.NextStep == "review_policy" && e.PolicyViolations == 0 && e.Collection == 0,
		a.NextStep == "review_capacity" && e.Pressure == 0,
		a.NextStep == "review_repository" && e.HighFindings == 0:
		return incidentAdvice{}, errAIResponse
	}
	return a, nil
}

// Advisory roles select a model on a value copy. The transport, endpoint,
// credential, per-call timeout and provider protocol are shared.
func (p aiProvider) withModel(id string) *aiProvider {
	if id != "" {
		p.model = id
	}
	return &p
}

func (p *aiProvider) reviewIncident(ctx context.Context, e incidentEvidence) (incidentAdvice, error) {
	data, err := json.Marshal(e)
	if err != nil {
		return incidentAdvice{}, errIncidentEvidence
	}
	body, err := p.complete(ctx, incidentReviewPrompt, data)
	if err != nil {
		return incidentAdvice{}, err
	}
	return parseIncidentResponse(body, e)
}

// A disconnected node must not claim an investigation lease on behalf of
// other nodes. The reservation checks again before dispatch.
func (m *aiMonitor) canInvestigate() bool {
	if m == nil || !m.cfg.ReviewIncidents {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.provider != nil
}

// Called only by the incident engine's worker. It has no traffic admission
// capability and never writes its recommendations to the traffic cache.
func (m *aiMonitor) investigate(ctx context.Context, e incidentEvidence) (incidentAdvice, error) {
	if m == nil || m.cfg == nil || !m.cfg.ReviewIncidents {
		return incidentAdvice{}, errAgentDisabled
	}
	if !e.valid() {
		return incidentAdvice{}, errIncidentEvidence
	}
	if err := ctx.Err(); err != nil {
		return incidentAdvice{}, err
	}
	switch m.reserveAdvisory(incidentAgent, time.Now()) {
	case "":
	case "budget":
		return incidentAdvice{}, errAgentBudget
	case "paused":
		return incidentAdvice{}, errAgentPaused
	default:
		return incidentAdvice{}, errAgentBusy
	}
	call, cancel := context.WithTimeout(ctx, aiJobLifetime)
	defer cancel()
	a, err := m.advisory.withModel(m.cfg.IncidentModel).reviewIncident(call, e)
	if call.Err() != nil {
		a, err = incidentAdvice{}, call.Err()
	}
	if !m.finishAdvisory(incidentAgent, time.Now(), err) {
		return incidentAdvice{}, errAgentPaused
	}
	return a, err
}

const (
	trafficAgent = iota
	repositoryAgent
	incidentAgent
	agentCount
)

// Cumulative operation counters are process-local. Active is an instantaneous
// count. Untrusted model text and incident identifiers never enter this view.
type agentStatus struct {
	Role        string `json:"role"`
	Enabled     bool   `json:"enabled"`
	Model       string `json:"model"`
	Active      int    `json:"active"`
	Calls       int64  `json:"calls"`
	Completed   int64  `json:"completed"`
	Failed      int64  `json:"failed"`
	Skipped     int64  `json:"skipped"`
	Reused      int64  `json:"reused"`
	LastOutcome string `json:"lastOutcome"`
}

func configuredAgents(c *Config) [agentCount]agentStatus {
	a := [agentCount]agentStatus{{Role: "traffic"}, {Role: "repository"}, {Role: "incident"}}
	if c == nil || c.AI == nil {
		return a
	}
	a[trafficAgent].Enabled = true
	a[repositoryAgent].Enabled = c.Dashboard != nil && c.Dashboard.Repository != nil && c.Dashboard.Repository.AIReview
	a[incidentAgent].Enabled = c.AI.ReviewIncidents
	for i, model := range [...]string{c.AI.Model, c.AI.RepositoryModel, c.AI.IncidentModel} {
		if a[i].Enabled {
			a[i].Model = model
			if model == "" {
				a[i].Model = c.AI.Model
			}
		}
	}
	return a
}

// Caller holds aiMonitor.mu. Outcomes are local fixed codes.
func (a *agentStatus) skip(reason string) string {
	a.Skipped++
	a.LastOutcome = reason
	return reason
}

func (a *agentStatus) finish(outcome string, err error) {
	a.LastOutcome = outcome
	switch err {
	case nil:
		a.Completed++
	case context.Canceled:
		a.skip("canceled")
	case context.DeadlineExceeded, errAIExpired:
		a.skip("expired")
	default:
		a.Failed++
	}
}

// Repository and incident reviews share one background slot, leaving at
// least one slot for request reviews. Neither may pass queued traffic.
func (m *aiMonitor) reserveAdvisory(role int, now time.Time) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	a := m.advisoryStats(role)
	if m.provider == nil {
		return a.skip("paused")
	}
	if m.advisory != nil || len(m.running) >= aiConcurrency || len(m.jobs) != 0 {
		return a.skip("busy")
	}
	if reason := m.reserveCall(advanceClock(&m.last, now)); reason != "" {
		return a.skip(reason)
	}
	a.Calls++
	a.Active = 1
	// Only the holder of this slot uses this snapshot. A credential
	// change cannot reassign it while the review is in progress.
	m.advisory = m.provider
	m.repository = role == repositoryAgent
	m.investigating = role == incidentAgent
	return ""
}

func (m *aiMonitor) finishAdvisory(role int, now time.Time, err error) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.repository, m.investigating = false, false
	current := m.advisory == nil || m.advisory == m.provider
	m.advisory = nil
	if !current {
		err = context.Canceled
	}
	outcome := "reviewed"
	switch err {
	case nil:
		m.timedOut = false
	case context.Canceled, context.DeadlineExceeded:
		// A local shutdown or job deadline says nothing about provider health.
	default:
		outcome = m.providerFailure(advanceClock(&m.last, now), err)
		if err == errAITimeout {
			outcome = "timeout"
		}
	}
	m.advisoryStats(role).Active = 0
	m.advisoryStats(role).finish(outcome, err)
	m.notify()
	return current
}
