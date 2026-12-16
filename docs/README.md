# Aegis guides

Start with [installation](../README.md#install) for a new site or [upgrading an existing service](../deploy/README.md#upgrade-to-0220).

| I want to… | Read |
| --- | --- |
| Connect Nginx or require private access | [Deployment and rollback](../deploy/README.md) |
| Configure traffic limits, permissions and caching | [Operations](OPERATIONS.md) |
| Review ARTEX signals or reserve a decoy path | [ARTEX alerts](OPERATIONS.md#reserved-paths-and-artex-alerts) |
| Check a Windows host inventory | [IIS and .NET updates](OPERATIONS.md#windows-update-checks) |
| Compare policy changes offline | [Policy simulation](simulation.md) |
| Configure AI providers, reviewers and budgets | [AI reviewers](AGENTS-GUIDE.md) |
| Investigate an incident or record a false positive | [Incident history](INTELLIGENCE.md) |
| Coordinate multiple instances | [Coordination and recovery](COORDINATION.md) |

The [server configuration](../examples/config.server.example.json) supplies the defaults embedded in the binary. The [catalog policy](../examples/policy.example.json) shows how to define routes and shared budgets for your own site.
