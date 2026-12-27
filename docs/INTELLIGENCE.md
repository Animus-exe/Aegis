# Incident history and review

Aegis can keep a history of what the proxy saw and how it responded. The autonomous initializer enables 30 days of local history. Other profiles can opt in. One local file is enough for a single site, including a site with several proxies on the same machine. For separate machines see [shared defensive history](COORDINATION.md).

## Start collecting

Create a private directory owned by the service user. The [service unit](../deploy/aegis.service) creates `/var/lib/aegis` when it starts. For a manual installation on Linux, use the following command.

```sh
sudo install -d -o aegis -g aegis -m 0700 /var/lib/aegis
```

Merge this field into your existing configuration. Choose a different instance ID for each proxy. Use an absolute path outside your checkout and web root. Leave the file absent so Aegis can create it.

```json
{
  "intelligence": {
    "instance": "edge-1",
    "file": "/var/lib/aegis/history.json",
    "retentionDays": 30
  }
}
```

Run `--check-server` as the service user and [apply the configuration](MONITORING.md#reload-and-health). Use `--check` for local configurations. These checks validate settings and required credentials offline. Once running, confirm that storage works in **Incidents** on the [dashboard](MONITORING.md#start-with-passive-logs) or by inspecting the site report.

```sh
sudo -u aegis /opt/aegis/aegis --incidents /etc/aegis/config.json
```

The CLI reads committed data. A new store can be empty. Look for the running process under `activeInstances`. The dashboard also shows the process's last successful sync and any unsaved data loss. Neither interface requires an AI provider.

## Triage and tune incidents

The default `intelligence.thresholds` uses a 120-second window. Eight misses, four protected-path matches or five application denials can each open a case. Counts are independent. Stronger signals such as a canary hit can still open one immediately. Thresholds change reporting only. See the [example](../deploy/monitor.example.json) for all six settings.

Five 401, 403 or 429 responses for the same canonical sign-in page raise **Possible password guessing**. Twelve in one window raise it to high severity. Aegis also counts its own 429 responses on those pages. It cannot infer a failed login from a 200 response. Names such as `signin`, `login`, `sign-in`, `authenticate` and `wp-login.php` are recognized from the route ID or last path component. Override recognition with `intelligence.passwordRoutes`, an array of public route IDs. An empty array disables page-based detection. Detection uses per-process fixed windows, excludes query strings and does not inspect passwords.

The same login thresholds apply per source and input for SSH, Windows and database logons. A success after repeated failures receives high priority. Distinct users can share an IP. Check the upstream audit record for account identity. Database movement signals and large reads also receive [special handling](MONITORING.md#database-coverage).

Reports include `severity` (low, medium or high), a reason, a suggested next step and `sources`. The existing `priority` field is retained. Distinct sources count normalized IP addresses using temporary keys in memory. A zero count means source information was unavailable. Counts can be approximate across processes, restarts and the 1,024-source cap. Check `sourcesApproximate`. Counts describe addresses, which can be shared or change during a visit.

`intelligence.daily` on the dashboard status endpoint and `daily` in the CLI report show UTC totals. The last two full seven-day periods exclude today. Proxy totals count requests, forwards, rejections, observations and upstream failures. Observations can overlap other outcomes. Passive web, server and database records have separate counts. The ARTEX total counts matching records across web sources. Avoid duplicate feeds. The live counter for forwarded requests is present even at zero. [High-only alerts](MONITORING.md#high-severity-alerts) are optional.

## Follow an incident

1. **Start with the timeline.** A local `blocked` decision stopped a request. An `observed` decision recorded a rule match. A `signal` adds context, such as an application access refusal, a change in volume or recovery after a reading check. Signals and decisions can overlap on the same request.
2. **Check the scope.** Aegis groups evidence by policy and route. Routes spending the same budget share a group. Activity without a route is scoped to the site. An episode can span up to an hour with gaps of at most ten minutes. Reports link up to six earlier episodes in that scope. Shared scope alone cannot identify an individual.
3. **Compare the outcome.** Look at the refusal count, recovery count and first recorded anomaly. An application returning 401 or 403 is distinct from the proxy denying a request. A successful reading check only records that the visitor completed that step. Consult application records to establish any impact.
4. **Review the evidence.** Check the local priority reason and recommended next step. Optional [agent advice](AGENTS-GUIDE.md) appears separately. Download the JSON report if you need a record beyond the retention window.

For example, a report with repeated credential denials on a staff route and no recovery should prompt a check of the expected gateway's token scope and expiry. A deployment can also cause that pattern. Confirm the incident only after investigating.

## Record a verdict

Use **Confirm incident**, **False positive** or **Reset review** on the dashboard. A dashboard change requires the revision you viewed. If another writer changes the report, review the new evidence before trying again.

From the CLI, replace the example ID with the `id` from the site report. This command reads one incident and then records a verdict against the latest committed revision.

```sh
incident_id='ID_FROM_THE_REPORT'
sudo -u aegis /opt/aegis/aegis --incidents /etc/aegis/config.json "$incident_id"
sudo -u aegis /opt/aegis/aegis --feedback /etc/aegis/config.json "$incident_id" confirmed
```

The accepted verdicts are `confirmed`, `false_positive` and `unreviewed`. The first review seals the episode. Resetting clears its influence on future priorities and preserves the review trail. Existing reports keep the context available at detection time.

A new episode consults retained verdicts for the same policy, opening route and trigger. More confirmations than false positives raise priority. Two or more false positives with no confirmations can lower priority. Critical origin or policy failures and corroborating evidence take precedence over learned reductions. A verdict never changes access rules, budgets or cooldowns. [Simulate a policy change](simulation.md) separately.

## Understand the baseline

Aegis combines request completions and local refusals into UTC minutes per site and named route. Replicas running the same policy contribute to the same totals. Each passive web, server or database input also learns a separate event and failure rate under its own ID. Passive feeds contribute no proxy refusals. A ten-second grace period allows recent batches to arrive. Only minutes with traffic train the baseline, so a sparse route can take longer to learn. The first and last minutes of a run can be partial.

After five training minutes the following changes generate review signals.

| Signal | Threshold |
| --- | --- |
| Request volume | At least 20 requests, at least three times the learned average and at least four standard deviations above it |
| Refusal share | At least five local refusals and a refusal rate at least 25 percentage points above the learned rate |

A spike meeting both conditions records the refusal signal. Anomalous minutes are excluded from learning. Ordinary minutes update the mean, variance and refusal rate with a running average for the first 60 samples and a weight of 1/60 per new sample thereafter. A baseline is a recent reference point. It cannot account for seasonality or planned campaigns. A change of policy fingerprint starts a fresh baseline.

## Storage and limits

- History contains site and policy fingerprints, selected IDs, UTC times, fixed reason codes, counts, baselines, verdicts and any validated incident advice. Keep identifiers free of sensitive data. The collector excludes visitor addresses, request targets, headers, bodies and secrets. Files and downloads are unencrypted. Limit access to operators and protect backups.
- The worker polls every two seconds. The request path updates only in-memory counters. A lost acknowledgement retries the same batch. A crash can lose recent events. If storage fails, the dashboard shows degraded sync and local enforcement continues. The proxy retries in memory and attempts a final flush on shutdown.
- The collector holds up to 8,192 distinct minute, route, reason and action combinations plus one in-flight batch. The 30-second metrics stream and final report include sync health, `dropped` observations, `lateRequests` excluded from learning, `evicted` incidents and policy drift. A full collector drops new combinations. The coordinator caps the document at 8 MiB.
- Aegis retains at most 128 incidents, 32 timeline entries per incident and 16 operator changes per incident. The timeline keeps the opening evidence and recent entries. `omitted` counts events absent from the timeline. Summary counts include those events. Up to 195 site, route and input baselines can coexist across policies.
- Retention is 1–365 days, default 30. The worker prunes inactive incidents and baselines on updates. Active baselines carry a decaying summary of earlier minutes. The opt-in shared verification setting persists independently. Removing the configuration stops collection and leaves existing files intact.
- The site is bound to its normalized public origin and retention period. Use a fresh file or coordinator when changing either. Policy fingerprints include the Aegis version, routing and protection settings, including HTTP method limits by credential ID. Machine-local ports, upstream origin, dashboard settings, storage details, token digests and expiry times are excluded. Check credential rotation independently of policy drift.

For availability, recovery, trusted-writer requirements and multi-host deployment see [coordination](COORDINATION.md#verification-and-recovery).
