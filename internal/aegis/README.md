# Aegis implementation

The [entry point](../../main.go) calls [Main](cli.go). Run `go build .` at the repository root.

| Area | Start here |
| --- | --- |
| Startup and configuration | [CLI](cli.go), [setup](setup.go), [policy validation](policy.go) |
| Request handling | [HTTP server](server.go), [proxy](guard.go), [route contracts](contract.go) |
| Traffic controls | [Rate limits](limits.go), [shared budgets](groups.go), [access denials](access_probing.go), [reading limits](scraping.go) |
| AI reviews | [Reviewers](agents.go), [traffic decisions](ai.go), [providers](ai_provider.go) |
| Incident history | [Incidents](incidents.go), [storage](memory.go), [coordination](coordination.go) |
| Dashboard | [HTTP handlers](dashboard.go), [authentication](dashboard_auth.go), [embedded assets](../../web/) |
| Site checks | [Repository checks](repository.go), [change monitoring](repository_monitor.go) |
| Offline policy comparison | [Simulation](simulation.go), [usage guide](../../docs/simulation.md) |
