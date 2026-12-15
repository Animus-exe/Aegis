package aegis

import (
	"context"
	"encoding/json"
	"time"
)

const repositoryReviewPrompt = `Choose one category for the site owner to review first using only these counts of repository findings by severity.
permissions covers world-writable files and directories. dependencies covers package locks and transport.
database covers declared port bindings, authentication and TLS. staging covers public staging flags.
examples covers example configurations only. sarif covers source analysis reports. server, if present, covers server hardening reports and declared container isolation settings.
Prioritize a category containing the highest reported severity. Prefer database exposure when severities tie. These counts cannot establish live exposure or prove a compromise.
Choose a category with a nonzero total. Return only a JSON object with category (permissions, dependencies, database, staging, examples, sarif or server) and confidence (integer 0 to 100).`

// Only this fixed, comparable set of counters can enter a repository prompt.
// All fields are present, including zeroes. A report cannot add category names.
type repositoryCounts struct {
	High   int `json:"high"`
	Medium int `json:"medium"`
	Low    int `json:"low"`
}

type repositoryEvidence struct {
	Permissions  repositoryCounts `json:"permissions"`
	Dependencies repositoryCounts `json:"dependencies"`
	Database     repositoryCounts `json:"database"`
	Staging      repositoryCounts `json:"staging"`
	Examples     repositoryCounts `json:"examples"`
	SARIF        repositoryCounts `json:"sarif"`
	Server       repositoryCounts `json:"server,omitzero"`
}

type repositoryVerdict struct {
	Category   string `json:"category"`
	Confidence int    `json:"confidence"`
}

type repositoryReview struct {
	lifetime   context.Context
	State      string     `json:"state"`
	Category   string     `json:"category,omitempty"`
	Confidence *int       `json:"confidence,omitempty"`
	Advice     string     `json:"advice,omitempty"`
	ReviewedAt *time.Time `json:"reviewedAt,omitempty"`
}

func summarizeRepository(s repositoryStatus) (repositoryEvidence, bool) {
	var e repositoryEvidence
	if s.State != "complete" || len(s.Issues) != 0 || s.Total != len(s.Findings) || s.Total > repoDisplay {
		return e, false
	}
	for _, f := range s.Findings {
		var group *repositoryCounts
		switch f.Source {
		case "sarif":
			// Imported rule identifiers may resemble local ones.
			group = &e.SARIF
		case "server-sarif":
			group = &e.Server
		case "local":
			switch f.Rule {
			case "world-writable":
				group = &e.Permissions
			case "compose-privileged", "compose-unconfined":
				group = &e.Server
			case "js-lock-missing", "npm-insecure-transport", "npm-integrity-missing":
				group = &e.Dependencies
			case "db-public-binding", "db-auth-disabled", "db-tls-disabled":
				group = &e.Database
			case "staging-public-debug", "staging-public-no-auth":
				group = &e.Staging
			case "example-db-public-binding", "example-db-auth-disabled", "example-db-tls-disabled",
				"example-compose-privileged", "example-compose-unconfined",
				"example-staging-public-debug", "example-staging-public-no-auth":
				group = &e.Examples
			}
		}
		if group == nil {
			return repositoryEvidence{}, false
		}
		switch f.Severity {
		case "high":
			group.High++
		case "medium":
			group.Medium++
		case "low":
			group.Low++
		default:
			return repositoryEvidence{}, false
		}
	}
	return e, true
}

// The model picks a populated category. All guidance is local and fixed.
func (e repositoryEvidence) guidance(category string) string {
	switch {
	case category == "permissions" && e.Permissions != (repositoryCounts{}):
		return "Review ownership and remove unnecessary write access for other users."
	case category == "dependencies" && e.Dependencies != (repositoryCounts{}):
		return "Review dependency lockfiles, registry transport and integrity metadata."
	case category == "database" && e.Database != (repositoryCounts{}):
		return "Review database port bindings, authentication and connection security."
	case category == "staging" && e.Staging != (repositoryCounts{}):
		return "Review staging access controls and disable public debug mode."
	case category == "examples" && e.Examples != (repositoryCounts{}):
		return "Check example settings before copying them into a deployment."
	case category == "sarif" && e.SARIF != (repositoryCounts{}):
		return "Review the source finding at its reported location and rerun the original analysis after the change."
	case category == "server" && e.Server != (repositoryCounts{}):
		return "Check the reported server settings against the deployed configuration. Apply least privilege and repeat the hardening check."
	}
	return ""
}

func parseRepositoryResponse(data []byte, e repositoryEvidence) (repositoryVerdict, error) {
	raw, err := parseAIContent(data)
	if err != nil {
		return repositoryVerdict{}, err
	}
	var v repositoryVerdict
	seen, err := decodeObject(raw, &v)
	if err != nil || !seen["category"] || !seen["confidence"] || v.Confidence < 0 || v.Confidence > 100 || e.guidance(v.Category) == "" || !e.topSeverity(v.Category) {
		return repositoryVerdict{}, errAIResponse
	}
	return v, nil
}

func (p *aiProvider) reviewRepository(ctx context.Context, e repositoryEvidence) (repositoryVerdict, error) {
	counts, err := json.Marshal(e)
	if err != nil {
		return repositoryVerdict{}, errAIUnavailable
	}
	body, err := p.complete(ctx, repositoryReviewPrompt, counts)
	if err != nil {
		return repositoryVerdict{}, err
	}
	return parseRepositoryResponse(body, e)
}

// Owned by one scan worker. Repository verdicts never enter traffic or
// incident decisions. When both advisory roles are enabled, the incident
// worker can independently read a complete scan's high-severity count.
type repositoryReviewer struct {
	ai            *aiMonitor
	last          repositoryEvidence
	cached        *repositoryReview
	lastCall, day time.Time
	calls         int
}

func (r *repositoryReviewer) review(ctx context.Context, s repositoryStatus) *repositoryReview {
	e, ok := summarizeRepository(s)
	if !ok || r.last != e || r.cached.retired() {
		r.cached = nil
	}
	if !ok {
		return &repositoryReview{State: "incomplete"}
	}
	if s.Total == 0 {
		return &repositoryReview{State: "clear"}
	}
	if ctx.Err() != nil || r.ai == nil {
		return &repositoryReview{State: "failed"}
	}
	r.ai.mu.Lock()
	if r.ai.provider == nil {
		r.ai.mu.Unlock()
		return &repositoryReview{State: "paused"}
	}
	if r.cached != nil && !r.cached.retired() {
		r.ai.agents[repositoryAgent].Reused++
		r.ai.agents[repositoryAgent].LastOutcome = "reused"
		r.ai.mu.Unlock()
		return r.cached
	}
	r.ai.mu.Unlock()
	now := time.Now().UTC()
	day := now.Truncate(24 * time.Hour)
	if day.After(r.day) {
		r.day, r.calls = day, 0
	}
	if r.calls >= 24 || now.Sub(r.lastCall) < time.Minute {
		r.ai.mu.Lock()
		r.ai.agents[repositoryAgent].skip("budget")
		r.ai.mu.Unlock()
		return &repositoryReview{State: "budget"}
	}
	if state := r.ai.reserveRepository(now); state != "" {
		return &repositoryReview{State: state}
	}
	r.calls++
	r.lastCall = now
	p := r.ai.advisory.withModel(r.ai.cfg.RepositoryModel)
	v, err := p.reviewRepository(ctx, e)
	if ctx.Err() != nil {
		err = context.Canceled
	}
	at := time.Now().UTC()
	if !r.ai.finishRepository(at, err) {
		return &repositoryReview{State: "paused"}
	}
	if err != nil {
		return &repositoryReview{State: "failed"}
	}
	r.last = e
	r.cached = &repositoryReview{lifetime: p.lifetime, State: "reviewed", Category: v.Category, Confidence: &v.Confidence, Advice: e.guidance(v.Category), ReviewedAt: &at}
	return r.cached
}

func (r *repositoryReview) retired() bool {
	return r != nil && r.lifetime != nil && r.lifetime.Err() != nil
}
