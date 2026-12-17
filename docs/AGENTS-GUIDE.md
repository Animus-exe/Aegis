# Defensive AI agents

Aegis works with local rules alone. Enabling AI adds three specialist roles with separate inputs, prompts and permitted outputs. A single provider account serves all enabled roles. [Dashboard setup](../README.md#connect-your-ai-provider) uses one model for every role. File-managed configurations can assign a separate model to each role.

| Role | Enable with | Evidence sent | Result |
| --- | --- | --- | --- |
| Traffic | Configure `ai` | Numeric request, policy, activity and timing summaries | Monitor activity or recommend a temporary limit. An optional reading check can recommend a confirmation form. |
| Repository | Also set `dashboard.repository.aiReview` | Counts by category and severity from complete checks | Prioritize an existing category. The operator sees guidance written into Aegis. |
| Incident | Also configure `intelligence` and set `ai.reviewIncidents` | Numeric incident history and response counts | Suggest a disposition, review priority and next step for the operator. |

Only traffic recommendations can affect admission. They require explicit enforcement and must pass local policy checks. The incident and repository agents cannot authorize visitors, create a ban, change policy or execute tools. Incident advice stays distinct from operator feedback and the priority calculated locally. No agent receives raw HTTP content, visitor identifiers, source files or route names in its prompts.

## Start with automatic protection

The [autonomous initializer](../deploy/README.md#generate-a-site-configuration) configures traffic and incident roles. It enables signed sessions, reassessment, access reviews and bounded automatic traffic limits. Run [the provider check](../deploy/README.md#verify-model-access) with synthetic counts before cutover. Confirm [live traffic readiness](OPERATIONS.md#verify-autonomous-protection) separately. A successful incident or repository answer alone cannot verify the traffic reviewer.

Keep automatic traffic decisions tied to the signed session and route. The generated profile requires corroborating local signals and a high-confidence recommendation. After three early retries during pacing, a separate qualifying review can impose a temporary cooldown. Responses that arrive too late, fail validation or lack sufficient evidence cannot activate a restriction. Local controls continue when the provider is unavailable.

## Configure the roles

This manual, file-managed configuration starts all three roles in observation. Merge these fields into an existing server configuration with named public routes. If you used the autonomous initializer, keep the generated traffic settings and add only the overrides and repository settings you need. Replace the paths and instance ID. Keep the intelligence file in a private directory writable by the Aegis service. Keep the model key and dashboard token in separate, protected files.

```json
{
  "intelligence": {
    "instance": "edge-1",
    "file": "/var/lib/aegis/history.json"
  },
  "ai": {
    "provider": "deepseek",
    "model": "deepseek-flash",
    "incidentModel": "deepseek-v4-pro",
    "repositoryModel": "deepseek-flash",
    "keyFile": "/etc/aegis/ai.key",
    "action": "observe",
    "reviewIncidents": true
  },
  "dashboard": {
    "tokenFile": "/etc/aegis/dashboard.token",
    "repository": {
      "path": "/srv/site",
      "intervalSeconds": 900,
      "aiReview": true
    }
  }
}
```

Use `ai.model` for traffic and as the default for the other roles. Omit either model override to inherit it. An override by itself leaves its role disabled. Select model IDs available to your account. The provider, endpoint, key, timeout and rate budgets are shared.

Run `./aegis --check-server config.json` as the service user before restarting. The check validates local configuration and credentials. It makes no model call. Review your provider's data policies and spending limits first. Even observation can incur charges.

## Interpret incident advice

The incident worker sends 14 integers. They cover events, affected route and instance counts, duration, access denials, policy violations, load pressure, reading signals, mitigations, recoveries, high findings, prior confirmations, prior false positives and baseline alerts. Categories may overlap. Events do not count unique people or requests.

The response must contain exactly four fields. Invalid values, extra fields, repeated keys and unsupported recommendations are discarded.

| Field | Allowed values |
| --- | --- |
| `disposition` | `uncertain`, `likely_benign`, `suspicious` |
| `priority` | `low`, `medium`, `high` |
| `nextStep` | `monitor`, `review_access`, `review_policy`, `review_capacity`, `review_repository` |
| `confidence` | Integer from 0 to 100, supplied by the model |

Aegis accepts `review_access` only with access denials, `review_policy` only with policy or reading signals, `review_capacity` only with pressure, and `review_repository` only with high findings. Evaluate recommendations against the local timeline and deployed configuration. A confidence score cannot establish that an incident caused harm.

The incident worker can include the number of high findings from a complete scan only when repository AI review is enabled. The provider never receives a finding description or location.

## Review an incident

Open **Incidents** on the authenticated dashboard. Check the sync status and active instances. Select an incident and compare the evidence timeline with the baseline at detection time. The priority badge and recommended next step come from local rules. An optional **AI advice** line shows the incident agent’s assessment separately.

Choose **Confirm incident** or **False positive** to record a review. **Reset review** returns the verdict to unreviewed and preserves the feedback history. Feedback can affect how similar incidents are prioritized. It does not change traffic rules. If another instance updates the incident first, review the refreshed evidence before submitting again.

**Download JSON** saves a copy of the selected report. It includes local route and instance identifiers, event counts, timestamps, retained feedback and any AI advice. Treat the file as private operational data.

## Monitor operation

The authenticated dashboard's `/api/status` response includes `ai.agents` with each role's enabled state, effective model, active work, provider calls, completed reviews, failures, skipped work, reused results and last outcome. The counters are local to one process and reset on restart. The shared `ai.callsToday` count tracks charged call reservations for the current UTC day. Reusing a cached verdict needs no new provider call. An operator can also request a setup recommendation in **Decoys**. Each dispatched request uses the shared call budget and review slot. It does not start another background role.

Dashboard connection checks use a [separate limit](OPERATIONS.md#provider-settings-and-data). By default, automatic reviews across all roles can reserve up to six calls per rolling minute and 200 per UTC day per process. Failed calls consume budget. Two provider requests can run concurrently. Repository checks, incident reviews and decoy recommendations share one background slot and yield to queued traffic. If the slot is busy, the budget is exhausted or the provider is paused, the advisory call is skipped. A provider error can pause all roles. Local rules remain active. A worker cancellation releases its slot without penalizing provider health.

Set `ai.reviewIncidents` or `dashboard.repository.aiReview` to `false` to stop that role. To disable every provider call, also remove `ai` and any route-level `scraping.aiChallenge` option that depends on it. Validate and restart after configuration changes.
