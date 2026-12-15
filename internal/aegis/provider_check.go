package aegis

import (
	"context"
	"errors"
	"fmt"
	"io"
)

// The CLI and the private dashboard share this explicit, potentially billable check.
// Use a dedicated client and the same prompts and validators as live reviews.
// No guard, history worker, repository scan or admission state is involved.
func checkProvider(ctx context.Context, c *Config, secrets localSecrets, out io.Writer) error {
	if c == nil || c.AI == nil {
		return errors.New("AI review is disabled. Configure ai before running --check-provider")
	}
	if secrets.key == "" {
		if c.AI.DashboardFile != "" {
			return errors.New("connect a provider in the private dashboard first")
		}
		return errors.New("missing provider key. Check ai.keyFile and service account permissions")
	}
	c = c.effectiveProvider(secrets)
	p := newAIProvider(c.AI, secrets.key)
	defer p.close()
	return p.checkRoles(ctx, configuredAgents(c), out)
}

func (p *aiProvider) checkRoles(ctx context.Context, roles [agentCount]agentStatus, out io.Writer) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(out, "Checking AI roles with synthetic data. Provider charges may apply."); err != nil {
		return errors.New("could not write provider check output")
	}
	for _, id := range [...]int{trafficAgent, incidentAgent, repositoryAgent} {
		role := roles[id]
		if !role.Enabled {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		client := p.withModel(role.Model)
		var err error
		switch id {
		case trafficAgent:
			_, err = client.review(ctx, aiEvidence{
				WindowSeconds: 60, ReviewNumber: 1, Requests: 1, DistinctPaths: 1, OriginMiss: 1,
			})
		case incidentAgent:
			_, err = client.reviewIncident(ctx, incidentEvidence{
				Events: 1, Routes: 1, Instances: 1, AccessDenials: 1, Mitigations: 1,
			})
		case repositoryAgent:
			_, err = client.reviewRepository(ctx, repositoryEvidence{
				Permissions: repositoryCounts{Low: 1},
			})
		}
		if canceled := ctx.Err(); canceled != nil {
			return canceled
		}
		if err != nil {
			return providerCheckError(role.Role, err)
		}
		if _, err := fmt.Fprintln(out, role.Role, "OK"); err != nil {
			return errors.New("could not write provider check output")
		}
	}
	return nil
}

// Never include raw transport errors, model names, endpoints or response text.
func providerCheckError(role string, err error) error {
	var advice string
	switch err {
	case errAIAuth:
		advice = "Verify the API key and model permissions"
	case errAIQuota:
		advice = "Check provider billing and rate limits before retrying"
	case errAITimeout:
		advice = "Check connectivity and ai.timeoutSeconds"
	case errAIResponse:
		advice = "Check that the selected model returns the required JSON format"
	default:
		err = errAIUnavailable
		advice = "Check the endpoint, model ID and provider availability"
	}
	return fmt.Errorf("%s check failed (%w). %s", role, err, advice)
}
