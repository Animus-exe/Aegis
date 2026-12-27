# Compare two policies offline

Use `--simulate` before a policy change to see which synthetic requests would reach your application. Aegis runs the same sequence through two fresh guards. Each guard has its own rate budgets, reading history, credentials and simulated origin. Neither guard opens a listener or connects to a service.

## Try a smaller client budget

Save the following complete configuration as `current.json`.

```json
{
  "mode": "enforce",
  "publicOrigin": "https://site.example",
  "upstreamOrigin": "http://127.0.0.1:8080",
  "clientRate": {"capacity": 2, "refillPerSecond": 1}
}
```

Copy it to `candidate.json` and change `capacity` to `1`. Save these three synthetic visits as `scenarios.json`.

```json
{
  "startAt": "2026-12-14T00:00:00Z",
  "requests": [
    {"atMs": 0, "method": "GET", "path": "/articles/first", "html": true},
    {"atMs": 100, "method": "GET", "path": "/articles/second", "html": true},
    {"atMs": 1000, "method": "GET", "path": "/articles/third", "html": true}
  ]
}
```

Run the comparison from a private working directory.

```sh
./aegis --simulate current.json candidate.json scenarios.json
```

The current policy forwards all three visits. The candidate returns a local `429` with reason `client_rate` on request 2. By request 3 the budget has refilled. The JSON summary shows `changed: 1`, `newlyBlocked: 1` and `newlyForwarded: 0`.

## Describe a scenario

Use synthetic data only. Keep logs, actual client addresses, cookies, payment data, passwords and bearer tokens out of the scenario. The command reads three regular UTF-8 JSON files up to 4 MiB each. Each policy is a complete Aegis configuration. The scenario contains a UTC `startAt` ending in `Z` and 1 to 4,096 requests. Aegis rejects unknown, duplicate and null fields in the scenario and request objects.

| Request field | Meaning |
| --- | --- |
| `atMs` | Required integer milliseconds from `startAt`, between zero and 30 days. Values must be nondecreasing. Equal offsets run in file order. |
| `method` | Required supported uppercase HTTP method. |
| `path` | Required site-relative request path, optionally with a query such as `/catalog?page=2`. Use the same path rules as the proxy. |
| `client` | Synthetic address number from 1 to 254. Defaults to 1. Reuse a number to share IP budgets. |
| `session` | Browser cookie store from 1 to 4,096. Omit or set to 0 to discard cookies. Use separate sessions with the same client to model shared addresses. |
| `credentialId` | Credential ID present in at least one policy. Omit for anonymous requests. Each policy checks its route grants, the credential's optional `methods` list and expiry at the simulated time. |
| `agent` | Fixed client profile. Choose `browser` (default), `norma`, `artex` (enrichment) or `artex-assessment`. Use `artex-framework` for a product label or `artex-header` for a header name. Both exercise the `artexFramework` setting offline. |
| `body` | Optional synthetic JSON value, up to 64 KiB. For an object contract, use a JSON object directly. |
| `contentType` | Defaults to `application/json` when a body is present. Use `text/plain` to check a media type mismatch. |
| `originStatus` | Integer HTTP status from 200 to 599 for the simulated origin. Defaults to 200. Use 401 or 403 to test `accessProbing` on a public prefix and 404 or 405 to test `probing`. |
| `html` | Set to `true` for an HTML request and response, including visits that should count toward reading limits. Defaults to `false`. |

For a policy with a `gateway` credential and a JSON endpoint, a sequence might include these entries.

```json
[
  {"atMs": 0, "method": "GET", "path": "/staff"},
  {"atMs": 500, "method": "GET", "path": "/staff", "credentialId": "gateway"},
  {"atMs": 800, "method": "POST", "path": "/catalog", "body": {"item": 7}}
]
```

## Check access denial limits

On a public prefix, compare a route without `accessProbing` to the same route with `"accessProbing": {"action":"throttle","distinctPaths":5,"sessionDistinctPaths":3,"windowSeconds":90,"cooldownSeconds":15}`. Use HTTPS for the public origin and global enforcement in both files. With a matching `/items` route, try this scenario.

```json
{
  "startAt": "2026-12-15T00:00:00Z",
  "requests": [
    {"atMs": 0, "method": "GET", "path": "/items", "session": 1},
    {"atMs": 1000, "method": "GET", "path": "/items/a", "session": 1, "originStatus": 403},
    {"atMs": 2000, "method": "GET", "path": "/items/a?page=2", "session": 1, "originStatus": 403},
    {"atMs": 3000, "method": "GET", "path": "/items/b", "session": 1, "originStatus": 401},
    {"atMs": 4000, "method": "GET", "path": "/items/c", "session": 1, "originStatus": 403},
    {"atMs": 5000, "method": "GET", "path": "/items", "session": 1},
    {"atMs": 5000, "method": "GET", "path": "/items", "session": 2},
    {"atMs": 19000, "method": "GET", "path": "/items", "session": 1}
  ]
}
```

The first response establishes a signed session. The two visits to `/items/a` count as one denied path. Request 5 triggers `access_probing`. Only request 6 receives a local 429 with `access_cooldown`. The second visitor on the same address and the first visitor after expiry both reach the simulated application.

## Compare mixed failures

From the source root after building `./aegis`, compare the server starter with a temporary copy that disables only the [mixed failure rule](OPERATIONS.md#mixed-failures-on-a-public-route). This fixture uses ordinary requests without a signed cookie, product label or decoy interaction.

```sh
work=$(mktemp -d)
sed 's/"id": "site"/"id": "site", "routeActivity": "off"/' examples/config.server.example.json > "$work/off.json"
./aegis --simulate "$work/off.json" examples/config.server.example.json examples/route-activity.json
```

The [22-request fixture](../examples/route-activity.json) produces 22 forwarded requests with the rule off and 18 with the starter. Request 16 records `route_activity`. Request 17 reaches the application and starts pacing. Requests 18–21 receive local 429 responses, two for pacing and two for cooldown. Request 22 reaches the simulated origin at the cooldown deadline. Expect five changed rows, four newly blocked requests and zero newly forwarded requests.

## Interpret the report

Start with `summary.newlyForwarded` to catch an unintended expansion of access. Check `newlyBlocked` for legitimate traffic that could be interrupted. These counts measure changes in forwarding. An application returning `401` and a guard refusing credentials locally can produce identical HTTP statuses but have different `reachedOrigin` values.

When `agentCanary.decoys` handles a request locally, a successful response shows `local_decoy`, status 200 and `reachedOrigin: false`. This includes the optional crawler file. The simulator skips artificial delays and reduces hash-chain work. It records endpoint signals and applies signed-session cooldowns. Include the desired `level` and `intensity` in the simulation configuration to compare Monitor, Interactive or Guarded. Guarded also models distinct-path address cooldowns. The simulation ignores saved dashboard settings.

Each row in `results` uses a one-based request index. It shows the current and candidate status, reason, forwarding decision, any retry delay in seconds, observation codes and signals. A change to any of those values contributes to `summary.changed`. The report omits request paths, bodies, headers, addresses, credentials and route names. Treat the report as operational data because decisions can still reveal policy behavior.

The command exits successfully for a completed comparison, even when outcomes differ. Invalid input fails before any report is printed. The simulation creates temporary in-memory tokens for credential IDs, so changing only the real token digest has no effect. Secret files, stored or shared intelligence, AI calls, dashboard activity and repository checks are excluded.

The clock advances without waiting. Requests run sequentially, so simultaneous load, timeouts, live client behavior and application logic are outside this comparison. The simulator can show a reading prompt or pause but does not complete a form or follow a redirect. Run `--check-server` separately for the deployment profile and secret files. A successful simulation never changes the running policy.
