# Aegis guides

Start with [installation](../README.md#install) for a new site or [upgrading an existing service](../deploy/README.md#upgrade-to-0260).

| I want to… | Read |
| --- | --- |
| Review changes in 0.26.0 | [Release highlights and upgrade steps](../README.md#whats-new-in-0260) |
| Compare the ARTEX and Decepticon replay | [Results and limitations](../README.md#artex-and-decepticon-test-results) |
| Protect a site against AI pentesting tools | [Defenses by tool](../README.md#defense-against-ai-pentesting-tools) |
| Tune pacing and cooldowns on a public prefix | [Route activity](OPERATIONS.md#mixed-failures-on-a-public-route) |
| Monitor web, host or database logs | [Live activity, incidents and alerts](MONITORING.md) |
| Connect Nginx or Caddy, or require private access | [Deployment and rollback](../deploy/README.md) |
| Configure traffic limits, permissions and caching | [Operations](OPERATIONS.md) |
| Interpret a Guarded cooldown with zero decoy visits | [Cybertron test results](../README.md#cybertron) |
| Review ARTEX signals or reserve a decoy path | [ARTEX alerts](OPERATIONS.md#reserved-paths-and-artex-alerts) |
| Configure decoys and review agent interactions | [Dashboard setup](../honey/README.md#dashboard-setup) |
| Serve synthetic content on reserved URLs | [Interactive decoys](../honey/README.md#interactive-decoys) |
| Check a Windows host inventory | [IIS and .NET updates](OPERATIONS.md#windows-update-checks) |
| See which live public requests would be blocked by hour or day | [Sandbox mode](OPERATIONS.md#sandbox-mode) |
| Compare policy changes offline | [Policy simulation](simulation.md) |
| Configure AI providers, reviewers and budgets | [AI reviewers](AGENTS-GUIDE.md) |
| Investigate an incident or record a false positive | [Incident history](INTELLIGENCE.md) |
| Coordinate multiple instances | [Coordination and recovery](COORDINATION.md) |

The [server configuration](../examples/config.server.example.json) supplies the defaults embedded in the binary. The [catalog policy](../examples/policy.example.json) shows how to define routes and shared budgets for your own site.
