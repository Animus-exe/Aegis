# Aegis implementation

The [entry point](../../main.go) calls [Main](cli.go). Run `go build .` at the repository root.

| Area | Start here |
| --- | --- |
| Startup and configuration | [CLI](cli.go), [setup](setup.go), [policy validation](policy.go) |
| Request handling | [HTTP server](server.go), [proxy](guard.go), [route contracts](contract.go) |
| Local decoys | [Reservations](agent_canary.go), [configuration](agent_decoys.go), [live controls](decoy_control.go), [dashboard and setup advice](dashboard_decoys.go), [analytics](decoy_analytics.go), [endpoints](../../honey/README.md) |
| Sandbox mode | [Timeline and storage](sandbox.go), [dashboard controls](dashboard_sandbox.go), [operator guide](../../docs/OPERATIONS.md#sandbox-mode) |
| Traffic controls | [Rate limits](limits.go), [shared budgets](groups.go), [access denials](access_probing.go), [mixed failures](route_activity.go), [reading limits](scraping.go) |
| AI reviews | [Reviewers](agents.go), [traffic decisions](ai.go), [providers](ai_provider.go) |
| Live activity | [Inputs](traffic_inputs.go), [timeline](traffic.go), [IP history](traffic_history.go) |
| Service operations | [Reload](reload.go), [health check](proxy_health.go), [alerts](notifications.go) |
| Incident history | [Incidents](incidents.go), [storage](memory.go), [coordination](coordination.go) |
| Dashboard | [HTTP handlers](dashboard.go), [authentication](dashboard_auth.go), [embedded assets](../../web/) |
| Site checks | [Repository checks](repository.go), [change monitoring](repository_monitor.go) |
| Offline policy comparison | [Simulation](simulation.go), [usage guide](../../docs/simulation.md) |
