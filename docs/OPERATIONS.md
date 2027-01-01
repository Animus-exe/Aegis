# Operating Aegis

The [autonomous profile](../deploy/README.md#generate-a-site-configuration) enables traffic protection, incident advice and persistent history. The dashboard is optional. The [Linux deployment guide](../deploy/README.md) covers the service account and directories used below. Merge the configuration examples into your existing JSON. Keep each key unique.

## Verify autonomous protection

Run the [offline configuration check and provider preflight](../deploy/README.md#verify-model-access) before relying on AI. Then check the **AI monitor** on the [dashboard](#dashboard) or inspect the service journal. Every 30 seconds and at shutdown the proxy emits `aegis_metrics` JSON. With AI enabled, `protectionHealth` summarizes the traffic reviewer. With history enabled, `intelligence.health` and `intelligence.lastSync` track persistence separately.

```sh
sudo journalctl -u aegis.service -o cat -n 100 --no-pager
```

| State | What to check |
| --- | --- |
| `unverified` | No fresh traffic decision is available in the recent five-minute window. This can be normal on a quiet site. Local controls still apply. |
| `ready` | A recent, usable traffic review came directly from the provider. Check `mode` separately to see whether recommendations can take effect. |
| `degraded` | Check `reason` for a timeout, full queue, expired result or pending recovery. Inspect the next eligible review. |
| `paused` | Check `pausedUntil` and `reason` for a provider error, rejected response format or quota problem. |
| `misconfigured` | Check the service user's key file, permissions and model access. Validate and restart after correcting the configuration. |
| `exhausted` | The rolling minute or UTC day call budget has been reached. Check usage before changing a limit. |

A successful provider preflight, a cached answer or an incident review alone cannot establish `ready`. Aegis can reuse matching traffic evidence for up to five minutes, then checks the current local evidence before taking action. Check `trafficReviews` alongside `trafficReused`, `trafficFailures`, `trafficSkipped` and `queueDepth`. The first count includes reused reviews. `activePacing` and `activeCooldowns` count current AI restrictions. The dashboard decision log shows why each recommendation did or did not take effect.

### Promote or pause AI actions

1. For a new site, stage the profile with `--observe`. Verify your login flow, APIs, asset caching and normal peak traffic. Review proposed restrictions for shared-network users. Keep incident history and provider spending under observation.
2. Set **`ai.action`** to `"throttle"` in the reviewed server configuration. Keep the top-level `mode` at `"enforce"`. [Validate and restart](#apply-changes). Check that `protectionHealth.mode` is `enforcing`. Only eligible traffic evidence leads to a response.
3. To stop AI restrictions, set **`ai.action`** back to `"observe"`, validate and restart. Local enforcement continues. For dashboard-managed credentials, **Disconnect** stops AI reviews immediately. For file-managed credentials, remove `ai` and disable `dashboard.repository.aiReview` if enabled. Check for route options that require AI before restarting.

The generated profile enables a signed, 15-minute `__Host-aegis-visit` cookie. On an eligible public response, issuance disables shared caching. The proxy strips its own cookie before forwarding. The cookie grants no privileges. A valid returning session can be paced on the same route even when a later request is valid. With `allowAddressEnforcement` off, a visitor without that cookie gets an AI retry response only on an existing violation. Local IP, probe and capacity rules apply independently.

Use `ai.routeIds` to restrict public traffic review to named public routes. Private-access reviews remain advisory. Aegis enables local [reading limits](#reading-limits) by directory for new `--app-auth` profiles. A custom policy preserves its explicit route controls. For a dedicated reading route, see [reading limits](#reading-limits).

## Tune a route policy

Start with the [catalog policy](../examples/policy.example.json) and replace its routes with your own. A policy passed to `--init-autonomous --policy`, `--init-strict` or `--setup` accepts only `routes`, optional `budgetGroups` and optional `strictPublicRoutes: true`. Change site-wide settings in the generated configuration. Rebuild Aegis after editing the [embedded starter](../examples/config.server.example.json).

| Setting | Effect |
| --- | --- |
| `contract.segments` | On a prefix route, match exactly the listed trailing segments using `uint`, `slug` or `uuid`. Use `match: "exact"` without segments for a single path. |
| `contract.query` | List allowed fields. Unknown or repeated keys fail the contract. Fields are optional unless marked `required`. |
| `contract.jsonFields` | Require a flat JSON object for POST, PUT and PATCH. Omitting this list disallows bodies on contracted routes. |
| `clientRate`, `siteRate` | Default per-IP and site-wide buckets start at 90 and 400 requests and refill at 15 and 100 per second respectively. The wizard adjusts the client rate by preset. |
| `budgetGroup` | Public routes with the same group ID share its per-client and aggregate limits. Each request spends the route's `cost` in applicable route and group budgets, and one token in each site-wide budget. |
| `maxConcurrent` | Limits in-flight requests. The default site ceiling is 32. A public route or budget group can specify a lower ceiling. |

**Shared work limits.** A `budgetGroups` entry can include `"maxConcurrent": 4` alongside its rate settings. All public routes in that group share four slots per process. Each request occupies one slot through upload and response, regardless of its token cost. Choose an integer from 1 through 1024. Leave this field out to keep only site and individual route ceilings. Set a group cap below the site ceiling if other routes need room.

In enforce mode a full group returns HTTP 503 with `route_group_capacity` and `Retry-After: 1` before charging rate budgets. A full individual route takes precedence. Observe mode counts would-be refusals while the site ceiling stays in force. The group decision appears in global and per-route metrics. A shared capacity alert alone cannot trigger a penalty on a particular visitor.

The server starter throttles repeated attempts to reach distinct missing paths. The default window and cooldown are both 30 seconds with a threshold of 16 paths. Use `probing.action` set to `observe` to measure this signal first. With `probeScope` set to `route`, a public route tracks its own misses separately while still respecting site-wide cooldowns.

**Signed visitors on shared networks.** New autonomous `--app-auth` profiles also set `"probeSessionDistinctPaths": 8` on the public root. A single reader can reach that limit before the shared address reaches 16. The default server starter, existing configurations and imported policies leave it off unless the field is present.

* On a public HTTPS prefix, choose a value from 2 through `probing.distinctPaths`. Each distinct path with a public 404 or 405 counts for the address and, with a valid returning cookie, that visitor on the matched route. Query changes count once. A visitor history follows the cookie across addresses. An address cooldown still affects all readers in its scope.
* The visitor uses the same action, window and cooldown as `probing`. A local HTTP 429 carries the longest remaining delay in `Retry-After`. The address and visitor tables have separate `maxTrackedClients` capacities. Check `signals.probing_table_full` for missing history and `rejected.probing_cooldown` for refusals. Local method refusals count. Private authorization is independent.
* Enabling this feature can issue the signed 15-minute `__Host-aegis-visit` cookie on successful public responses, even in observation mode. Issuance disables shared caching. Reserve that cookie name for Aegis. The proxy removes it in both directions even after tracking is disabled. The cookie grants no permissions.

Aegis recognizes the leading User-Agent products `ARTEX-Assessment` and `artex-enrich` with a valid HTTP version token, plus the shared product `norma/0.4`. Each `clientIndicators` action accepts `block`, `observe` or `off`. By default each match affects only the current request. It cannot verify the client or grant access. Review any authorized assessment schedule before enabling a block.

| Setting | Omitted field | New autonomous or Balanced | New server starter or Strong | Cautious |
| --- | --- | --- | --- | --- |
| `artexAssessment` | observe | block | block | observe |
| `artexEnrich` | block | block | block | observe |
| `artexFramework` | observe | block | block | observe |
| `normaWebFetch` | observe | observe | block | observe |

A blocked request returns HTTP 403 with `client_policy` in enforcement mode. Private credential checks take precedence. The dashboard and counters use fixed event codes such as `artex_assessment` and omit the raw header.

### Reserved paths and ARTEX alerts

Use Aegis 0.22.0 or newer for `artexFramework` and `agentCanary`. Validate the configuration with `--check-server` before restarting the service.

The `artexFramework` setting uses selected product identifiers and the presence of two header names from [ThreatDefence’s WAF catalogue](https://github.com/ThreatDefence/agentic-attack-detections/blob/main/waf/signatures.yaml). Aegis checks whole product tokens where possible to reduce collisions. Aegis 0.23.0 also recognizes the ARTEX-Ultra product label. The dashboard distinguishes family labels (`artex_framework`) from header names (`artex_header`). It counts each signal at most once per request. Treat these as clues. Aegis neither downloads feeds at runtime nor bans reported addresses. Older configurations observe these additional matches until you set `clientIndicators.artexFramework` to `"block"`.

[Thinkst’s experiment](https://blog.thinkst.com/2026/12/ask-artex-to-shut-itself-down.html) inspired a passive local decoy option. Choose a path that your application, crawlers and integrations never use. Aegis only reacts when a client requests the path. Passive decoys serve only a local 404. Merge these fields into the existing configuration, preserving your other settings.

```json
{
  "clientIndicators": {
    "artexAssessment": "block",
    "artexEnrich": "block",
    "artexFramework": "block",
    "normaWebFetch": "observe"
  },
  "agentCanary": {
    "paths": ["/.well-known/intent"],
    "cooldownSeconds": 30
  }
}
```

For a new autonomous profile, adding `--agent-canary /.well-known/intent` to `--init-autonomous` reserves that path and sets a 30-second cooldown. Leave the flag out if the path is in use. The generator's `--observe` flag affects AI actions only.

- **Reserved paths.** Up to 32 distinct, non-root paths of at most 256 bytes each. Omit queries and trailing slashes. Aegis uses its normalized, case-insensitive path key, ignores query strings and matches no child paths. A hit returns a local 404 even in observation mode. The origin receives no request. Check for conflicts with application pages behind broad public routes.
- **Session limits.** With HTTPS and `mode: enforce`, a reserved hit or a blocked ARTEX indicator on a public request starts a 1–300 second cooldown. Omit the paths to use indicators alone. Omit the cooldown or set it to zero with paths to reserve them without session limits. Explicit cross-origin and speculative fetches do not start a limit. The shared Norma label alone never starts one.
- **Scope.** Subsequent ordinary public requests carrying the same signed `__Host-aegis-visit` cookie receive 429 with `Retry-After`. Repeat hits do not extend the timer. The limit stays in that Aegis process and grants no access. It cannot follow clients that drop the cookie. Private authorization remains independent. If the table reaches `maxTrackedClients`, look for `agent_table_full`. There is no fallback IP ban.
- **Review.** The dashboard summarizes retained signals from the last 15 minutes. `agent_canary` records the reserved hit. `artex_canary_match` appears once when a blocked ARTEX signal and a decoy hit share the same signed session in one cooldown. Neither proves client identity. These events omit raw paths, query strings, header values and cookies. Review separate proxy and application logging settings.

### Dashboard decoy controls

Open **Decoys** on a public site. Choose an unused directory, enable decoys and select **Apply changes**. Start with Monitor to record requests and return local 404s. Interactive serves generated responses. Guarded adds temporary limits on HTTPS sites in enforcement mode. Its independent address limit can affect visitors sharing a public IP. Review the [thresholds, data fields and restart behavior](../honey/README.md#dashboard-setup) before using it. Disabling a saved mount keeps the directory reserved. A client can ignore decoy URLs entirely.

**Ask AI for settings** sends one numeric summary to the connected provider, subject to the shared budget. The operator chooses the directory and approves the change. Dashboard changes are per instance. The guided installer enables persistence through `dashboard.decoyFile`. If that field is absent, settings revert to static configuration on restart. Activity counters reset on every restart.

The authenticated `GET /api/status` includes `decoys.settings`, available limits and `decoys.analytics`. Use `POST /api/decoys/suggest` with an empty body for a draft. To apply, `POST /api/decoys` as JSON with the current `revision`, `enabled`, `prefix`, `level` and `intensity`. A 409 means refresh before editing again. Both POSTs require the dashboard origin and authentication. Browser sessions also require the CSRF token. Never expose the dashboard through the public proxy.

### Interactive decoys

Use Aegis 0.23.0 or newer for `agentCanary.decoys`. Merge [this example](../honey/methods/decoys.example.json) into the policy after choosing an unused directory. Aegis keeps the entire directory local and generates synthetic content. The [endpoint and settings guide](../honey/README.md#interactive-decoys) covers the original site-root paths, verification, crawler exclusions and resource limits. The existing cooldown and ARTEX correlation settings apply to these hits. The dashboard distinguishes the five endpoint types.

For a directory that should return 404 throughout, use [`agentCanary.directories`](../honey/methods/directory.example.json) instead. The directory root and all children record `agent_canary_directory`. Exact paths, directories and interactive reservations share the 32-entry limit.

### Limit repeated access denials

Aegis can limit automated requests that reach real application routes without visiting a honeypot or identifying themselves. Enable `accessProbing` on a public prefix where the application checks permissions. Aegis counts **distinct paths** for which the application returned 401 or 403. Repeated attempts on a single login path count once, even with different queries. Missing pages, proxy refusals and private routes stay separate.

For an existing configuration, add this field to the relevant route object. Start with observation to measure the impact of expired logins and shared networks.

```json
{
  "accessProbing": {
    "action": "observe",
    "distinctPaths": 24,
    "sessionDistinctPaths": 12,
    "preserveCleanSessions": true,
    "windowSeconds": 90,
    "cooldownSeconds": 15
  }
}
```

* Each route counts denials per IP in a sliding window. Setting `sessionDistinctPaths` also counts each signed session separately. Every denial still contributes to the IP limit. Both limits apply independently of AI availability. This follows [OWASP guidance on layered rate limits](https://cheatsheetseries.owasp.org/cheatsheets/Bot_Management_and_Anti-Automation_Cheat_Sheet.html#rate-limiting-and-quotas).
* The optional session setting requires HTTPS. Even in observation mode it enables the same 15-minute visitor cookie as AI review, issued on successful 2xx responses. Issuance sets `Cache-Control: private, no-store`. Omit the setting for IP-only tracking. Other features can still issue cookies.
* Optional `preserveCleanSessions` requires `sessionDistinctPaths`. During an IP cooldown a session may continue only if Aegis has seen the signed cookie return with a successful 2xx response on that route and IP within the window, before the cooldown. A denial revokes this exception. A new cookie alone is insufficient. The exception never lifts a session cooldown or changes authentication. Missing or expired history leaves the IP limit in force.
* Check `routeLimits.<id>.signals.access_probing` and `observed.access_cooldown`. Change `action` to `throttle` with global `mode` set to `enforce` to apply the limit. The response that reaches the threshold passes through unchanged. Further requests in that scope receive HTTP 429 with `Retry-After`. Retries do not extend the delay. Check `rejected.access_cooldown` for actual refusals.
* A cooldown affects **all methods on the matching route**, including otherwise valid requests. A root prefix can cover an entire site. Use narrower routes if users need to refresh their credentials during a cooldown. These controls cannot identify a specific tool or stop ordinary-looking successful requests. Keep authorization in the application.

New `--init` and Balanced root routes throttle at 24 paths per IP in 90 seconds for 15 seconds. Strong uses 12 paths per IP. Cautious observes at 24. The autonomous `--app-auth` profile also sets the session threshold to 12 with the IP threshold at 24 and enables `preserveCleanSessions`. Other profiles leave it off. The autonomous `--observe` option applies to AI decisions only. Existing routes and supplied route policies without `accessProbing` keep this feature off.

An empty policy object defaults to observation with the same IP threshold and timing as Balanced. Valid ranges are 2–64 distinct paths, 2 through the IP threshold for sessions, 1–3600 seconds for the window and 1–600 seconds for the cooldown. Each in-memory table holds up to `maxTrackedClients` route and identity pairs. Entries store process-keyed digests and times. A full denial table skips new entries and reports `signals.access_probing_table_full`. A separate full continuity table can leave new sessions without the exception. Existing restrictions continue.

For coordinated installations, back up incident history and upgrade all readers and writers before enabling the rule. Older builds reject the new configuration field and incident codes. Keep the previous configuration and history together for rollback.

## Mixed failures on a public route

This rule runs independently of the reading detector. It uses the most specific matching public prefix with `accessProbing`. Private routes, exact routes and unmatched paths never participate. An installation with only the `/` prefix shares one route history across its public paths. Separately configured prefixes have separate histories, regardless of `probeScope`.

Aegis counts distinct paths over a sliding 30 seconds. A mixed sample needs **both** a missing or disallowed path (application 404 or 405, or a local method 405 on that route) **and** an application access denial (401 or 403). Query changes, case, equivalent encodings and a trailing slash do not add a path. A repeat refreshes its timestamp and category without advancing the response. The existing separate limits still apply to each kind of failure. Local access refusals and projected blocks do not add evidence to this rule.

| Profile | Returned signed visitor | IP address |
| --- | ---: | ---: |
| Balanced, autonomous app profile, server starter | 8 | 16 |
| Strong | 4 | 8 |

The visitor column applies only where the route already uses a signed visitor. For custom policies the IP threshold is the smaller of the two `distinctPaths` settings, with a minimum of 3. The visitor threshold is half that value rounded down, with a minimum of 2. Independent limits keep their own thresholds and timing.

1. At the threshold, Aegis records `route_activity`. An application response used as evidence has already reached the application.
2. One more distinct failure while the sample still qualifies starts pacing. The next request must wait two seconds. Early requests receive a local 429 with `Retry-After` in whole seconds and `Cache-Control: no-store`. A successful 2xx after waiting clears pacing.
3. Three early retries or another distinct qualifying failure on a paced request start a 15-second cooldown. Refused retries do not extend it. Other limits can still apply after it expires.

A valid signed visit contributes to both the lower visitor threshold and the higher IP threshold. Requests without a usable cookie share the IP budget. This rule never issues a cookie or changes caching for successful requests. A visitor who returned a valid cookie and received a 2xx on the same route and IP within the last 30 seconds can continue during shared pacing and cooldown if their session has no recent qualifying failure. Issuing a cookie alone is insufficient. A late success during cooldown cannot earn this exception. A failure revokes it. The exception applies only to this rule's IP limit.

On upgrade, omitting `routeActivity` follows both source actions. Both must throttle for enforcement. An observed source keeps this rule in observation, including when the default site probing action is used. Without `accessProbing` the rule is inactive. On an eligible route choose `"routeActivity":"observe"`, `"routeActivity":"off"` or `"routeActivity":"throttle"`. Explicit throttling requires both sources to throttle. Site monitoring, route monitoring and sandbox preview still take precedence.

Histories store process-local digests, timestamps and counters. Each IP, session and continuity table is bounded separately by `maxTrackedClients`. A history keeps at most 64 path entries. Sandbox previews use separate bounded histories. If session failures cannot be recorded, new continuity grants on that route pause for one window. See [monitoring](MONITORING.md#review-route-activity) and [reproduction](simulation.md#compare-mixed-failures).

## Reading limits

A new autonomous `--app-auth` policy sets `scraping.action` to `throttle`, uses signed visitors and sets `scraping.scope` to `section`. Very regular bursts can prompt a two-second retry after 25 distinct HTML reads. Continued collection can trigger pacing, then a 15-second short cooldown or a 30-second sustained cooldown. The pause ends after at most 12 seconds. Visitors without cookie storage share an IP history. Set the route's `scraping.action` to `observe` to measure impact without refusing reads. The CLI `--observe` option controls AI actions only.

The default `scope` is `route`. On a public prefix, `section` separates histories by normalized parent directory. For example, a reading pause under `/books/` leaves `/assets/main.css` outside that pause. All GETs in the affected directory can still be delayed, including API calls and assets. Each active directory uses a separate slot per reader in the bounded history tables. Check `signals.scraping_table_full` and use dedicated routes for sensitive or expensive operations. Site and route budgets apply across directories.

To monitor public articles such as `/articles/first-post`, add this entry to `routes` only if the whole prefix is meant for public reading. The contract **rejects** requests outside the single-slug format, including query parameters, in enforce mode. Observation here applies only to reading patterns.

```json
{
  "id": "articles",
  "prefix": "/articles",
  "access": "public",
  "methods": ["GET", "HEAD"],
  "contract": {"action": "reject", "segments": ["slug"]},
  "scraping": {"action": "observe", "graduated": true, "adaptive": true}
}
```

Aegis counts distinct pages from successful HTML or XHTML GETs with status 200. Rapid tab restores and many readers sharing one IP can resemble automated collection. In the aggregate JSON emitted every 30 seconds, check `routeLimits.articles.signals` for `scraping_like` and `scraping_sustained`. The `observed` counters show which limits would have applied.

* To pace reads before a cooldown, change `scraping.action` to `throttle` with global `mode` set to `enforce`. A cooldown can affect every GET in the selected scope. Keep assets and APIs on separate routes. Clients receiving HTTP 429 should respect `Retry-After`.
* On HTTPS, `scraping.visitorCookie` can separate readers who return a signed cookie. Others still share an IP history. Even during observation, issuance sets a 15-minute `__Host-aegis-visit` cookie and marks the response `private, no-store`. Aegis strips that cookie before forwarding. It grants no access.
* For optional anonymous verification, select `strong` in `--setup` and supply a dedicated GET/HEAD prefix when prompted. This prompt appears only for the all-public starter. With a custom policy, use a route like the one above with `scraping.burstChallenge` enabled. Forms require Strong, enforcement, reading throttling and the separate `anonymousChallenges` switch. The switch defaults to off. A completed form shows interaction only.

## Dashboard

The [guided installer](../README.md#install) enables the dashboard and creates the token. For manual setup, pass `--dashboard-token /etc/aegis/dashboard.token` to `--init-autonomous`. In interactive `--setup`, choose `yes` for traffic monitoring or `repo` to include local repository checks. For an existing configuration, add this top-level field. Omit `repository` to monitor traffic alone.

```json
{
  "dashboard": {
    "tokenFile": "/etc/aegis/dashboard.token",
    "port": 8788,
    "repository": {"path": "/srv/site", "intervalSeconds": 900}
  }
}
```

For manual setup only, generate a dedicated token once on the server.

```sh
sudo /opt/aegis/aegis --dashboard-token /etc/aegis/dashboard.token
sudo chown root:aegis /etc/aegis/dashboard.token
sudo chmod 0640 /etc/aegis/dashboard.token
```

After [applying the change](#apply-changes), forward the loopback listener from your workstation. Keep it out of public Nginx routes.

```sh
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:8788:127.0.0.1:8788 operator@your-server
```

Open [http://127.0.0.1:8788/](http://127.0.0.1:8788/) using that exact address and enter the token from the file. Cookies are shared across ports on the same host. Use a dedicated browser profile and avoid visiting other services on `127.0.0.1` in that profile. Sign out when finished.

The dashboard can [preview public traffic decisions](#sandbox-mode), [configure decoys](#dashboard-decoy-controls), [manage a provider](#provider-settings-and-data), request repository checks and switch anonymous verification on eligible routes. Restarting clears sessions, counters and the recent activity chart. A local switch returns to the configured value. The [shared switch](COORDINATION.md#optional-shared-verification-switch) restores the saved decision on successful sync.

### Sandbox mode

Aegis 0.23.0 provides a temporary sandbox in the private dashboard when `mode` is `enforce` and the instance serves public routes. It starts off. Keep application authorization in place and allow for increased origin traffic. A sandbox run **forwards real requests**, including allowed write methods. Application changes and provider calls can still occur. Use [offline simulation](simulation.md) to compare policies without involving the origin.

1. Open **Sandbox**. Choose **24 hours** or **7 days**, then **Start sandbox**. The dashboard shows the deadline in your browser’s local time. The switch affects this instance only.
2. Inspect the **Traffic timeline**. The **24 hours** view covers the current UTC hour and 23 previous hours. **7 days** covers today in UTC and six previous UTC dates. The current interval is partial. These views combine all runs in the displayed intervals. Changing the chart range leaves the deadline unchanged.
3. Select a bar to filter the counts, rules, routes and recent matches. Choose **Clear selection** for the whole range. **Export JSON** downloads the displayed intervals and up to 64 retained matches in the selection. The table shows the latest six.
4. Select **Restore enforcement** at any time. The deadline or a restart also restores enforcement. Closing the dashboard, signing out or pausing updates leaves the timer running. Rate budgets and cooldowns continue to evolve during the run and can take effect when it ends.

**What counts**

| Dashboard field | Meaning |
| --- | --- |
| Reviewed | Public requests Aegis forwarded during the sandbox window, including requests the application later denied. |
| Would block | Forwarded requests that matched at least one enforcing client, rate, session, probing, reading or AI rule. Aegis attributes each request to its first such rule. An observe-only rule adds no projected block. |
| Share | Would block divided by reviewed in the selected intervals. |
| Recent matches | UTC time, method, configured route ID, client signal and rule. A client signal is a hint about the request. It cannot verify a sender’s identity. |

Projected blocks appear in **Observed**. **Rejected** still records actual refusals. Private access, protected and unlisted paths, method restrictions, database exposure checks, input contracts and hard concurrency limits stay in force. Reserved decoys and verification submissions remain local. They do not contribute to the sandbox totals. Live traffic can change visitor behavior and subsequent decisions, so the figures are estimates.

**History and privacy**

By default the history lives in memory. The [guided installer](../deploy/README.md#save-sandbox-history) configures a private file for hourly aggregates. Aegis checkpoints changes every 30 seconds, on manual stop and at graceful shutdown. It retains up to 168 hourly totals per instance. Recent matches and the active switch always clear on restart. The sandbox omits IP addresses, raw paths, query strings, header values, cookies and bodies. Review application and proxy logs separately.

If a save fails, the dashboard warns you and continues collecting in memory. You can still restore enforcement. Keep one history file per site and instance. Aegis checks the site and file permissions at startup and refuses to overwrite unexpected changes.

## Incident review

Enable [incident history](INTELLIGENCE.md) to correlate events, track changes in traffic and keep operator reviews across restarts. In **Incidents**, inspect the timeline and the context behind the local priority. Use **Download JSON** to save the selected report. The optional [coordinator](COORDINATION.md) shares evidence and reviews between proxies. Each proxy retains its own rate budgets.

## Repository checks

Give the service read-only access to a local copy of the deployed revision outside the web root. Preview the report as the service user.

```sh
sudo -u aegis /opt/aegis/aegis --check-repo /srv/site
```

Aegis inspects file permissions, selected JavaScript dependency metadata and Compose settings. It runs no project code. To import existing SARIF reports, set `sarifFile` and `serverSarifFile` under `dashboard.repository` to distinct checkout-relative paths. Dashboard users can see relative filenames and rule IDs.

Checks run at startup and every 15 minutes by default. Use **Repository → Check now** to refresh. Only complete reports update the comparison baseline. A complete report can still contain findings. For partial or unavailable results, inspect `issues` and verify permissions, size limits and report dates. Check the deployed system separately.

### Windows update checks

Each repository check lists three independent entries under **Windows, IIS and .NET updates** and in the CLI's `windowsUpdates` array. Source filenames such as `web.config` and `.aspx` offer deployment clues. The checks do not open those files or send probes to the site.

| Advisory | Verify on each applicable host |
| --- | --- |
| [CVE-2026-142748](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748) · NemesIIS | Classic ASP.NET on .NET Framework. Verify the December 8, 2026 .NET Framework security update or a superseding fix. |
| [CVE-2026-145705](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705) · IIS2Bleed | HTTP.sys. Verify the December 8 Windows cumulative update or a superseding fix. |
| [CVE-2026-105519](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519) · IIS access restrictions | Verify the December 10 out-of-band Windows update or a superseding fix. |

[Microsoft’s deployment guidance](https://www.microsoft.com/en-us/msrc/blog/2026/12/customer-guidance-for-the-out-of-band-iis-security-update-cve-2026-105519/) explains which cumulative fixes apply, including Hotpatch considerations. The December 10 Windows update includes the December 8 Windows fixes. Install the .NET Framework update separately where applicable and verify a full server restart.

1. Use a trusted server inventory for the deployed host. Alternatively, after the normal Windows Update inventory refresh, run the [read-only exporter](../deploy/export-windows-updates.ps1) on that host. Use an existing private output directory.

   ```powershell
   .\deploy\export-windows-updates.ps1 -OutputPath C:\Reports\windows.sarif
   ```

2. Put the report in a protected, checkout-relative location outside the web root, such as `/srv/site/reports/windows.sarif`. Keep it out of version control. Set `dashboard.repository.serverSarifFile` to `reports/windows.sarif` for scheduled checks. For a one-off check, run the following command.

   ```sh
   aegis --check-repo /srv/site --server-sarif reports/windows.sarif
   ```

3. Review the per-CVE results and verify the host and report date. The exporter reads [cached Windows Update data](https://learn.microsoft.com/en-us/windows/win32/api/wuapi/nf-wuapi-iupdatesearcher-get_online) and reports only outstanding updates or pending restarts that carry a matching CVE ID. It downloads and installs nothing. An empty inventory, missing metadata or source-only report leaves the affected entries **Unverified**. Refresh the file separately from Aegis's scheduled checks.

Aegis accepts SARIF 2.1.0 server results with an exact CVE ID in `ruleId` or `properties.cve`. A finding takes precedence over an explicit `kind: pass` or `kind: notApplicable`. A true `properties.restartRequired` flags a pending restart. Suppressed and absent results supply no assurance. A pass or N/A is the reporting tool's assessment of that host. Partial checks, files older than 24 hours or more than five minutes in the future, and stale server invocation timestamps cannot establish a pass. Check each host separately.

## Provider settings and data

### Dashboard-managed credentials

Use [AI provider](../README.md#connect-your-ai-provider) on a new guided installation or [enable dashboard key management](../deploy/README.md#enable-dashboard-key-management) on an existing server. One provider, model and key serve all enabled roles.

| Provider | Suggested model | API |
| --- | --- | --- |
| OpenAI | `gpt-4.1-mini` | [Chat Completions with JSON output](https://developers.openai.com/api/docs/models/gpt-4.1-mini) |
| Claude (Anthropic) | `claude-haiku-5-5` | [Messages with a single JSON text response](https://platform.claude.com/docs/en/models/haiku-5-5/overview) |
| DeepSeek | `deepseek-flash` or `deepseek-v4-pro` | [Chat Completions](https://api-docs.deepseek.com/quick_start/pricing/) |

Choose a model available to your API account. OpenAI and Claude support editable IDs. Models must answer with the required JSON within the configured timeout. Use a dedicated key and set a spending cap with the provider. The server sends credentials only to the selected built-in HTTPS endpoint.

**Test & connect** and **Test & replace** send one synthetic request per enabled role, stopping at the first failure. Checks can incur charges outside automatic review budgets. The dashboard permits three connection attempts per rolling minute per process. Saving a verified replacement cancels pending work from the previous connection and clears recent AI decisions. Existing short restrictions expire normally and review budgets carry over.

**Disconnect** removes the active key from the server and releases AI traffic limits. Local enforcement stays active. Revoke a retired key in the provider account as well. Keep dashboard access restricted to trusted administrators.

The service stores the encrypted provider settings in a mode `0600` file under a service-owned `0700` directory. AES-256-GCM uses a key derived from the generated dashboard token and the public origin. The dashboard never returns a saved key. Protect the token separately from state backups. Access to both lets someone decrypt the settings.

Before rotating the dashboard token or changing `publicOrigin`, disconnect the provider. Reconnect after the configuration change. If you lose the token, stop the service, move the encrypted provider file to protected storage, generate a new dashboard token, validate and restart. A missing provider file starts in local-only mode. An unreadable or invalid file fails validation.

### File-managed credentials

For a new file-managed install, use `bash aegis-install.sh --file-key` or follow the [manual setup](../deploy/README.md#generate-a-site-configuration). To add a reviewer through interactive `--setup`, choose `openai observe`, `anthropic observe` or `deepseek observe`. Enter the model ID if prompted and provide a key **file path**. Supply the key separately from a protected file or secret manager.

```sh
sudo /opt/aegis/aegis --set-ai-key /etc/aegis/ai.key < /path/to/private/provider-key
sudo chown root:aegis /etc/aegis/ai.key
sudo chmod 0640 /etc/aegis/ai.key
```

Observation can incur charges. The provider receives fixed prompts and numeric summaries of events, timing and route classes. Visitor addresses, URLs, bodies and visitor credentials stay out of prompts. Setup enables repeated denial reviews (`reviewAccess`) and correlation of recent public successes with private denials (`reassess`).

Ordinary reading reviews default to off. A route with `scraping.aiChallenge` can separately send reading counts when anonymous verification is enabled, even with `ai.reviewReading` off. Enabling `dashboard.repository.aiReview` shares counts by category and severity, excluding filenames and source.

See [defensive AI agents](AGENTS-GUIDE.md) for specialist models, numeric incident evidence and the separate opt-in for advisory incident reviews.

Defaults per process are six calls per rolling minute and 200 per UTC day, shared across reviews. Failed calls count. Restarting resets the counters. Configure spending limits with your provider.

With `ai.action` set to `throttle` in enforce mode, local checks can apply pacing and temporary cooldowns. By default, address-based recommendations affect local violations only. Signed sessions can be limited individually, including valid reads. Provider failures leave local rules in effect.

## Apply changes

For compatible policy changes on 0.26.0, [validate and reload the service](MONITORING.md#reload-and-health). The supplied service unit includes `ExecReload`. Older units may need an update. A binary upgrade or a change to startup flags requires a restart.

[Compare your current and candidate policies](simulation.md) with synthetic visits first. Check newly forwarded requests for unintended access changes and newly blocked requests for interrupted workflows.

Keep a backup. Use separate regular files for each secret. The creation commands refuse to overwrite files. For rotation, provision a fresh file, update its path and validate the installed configuration before restarting.

```sh
sudo -u aegis /opt/aegis/aegis --check-server /etc/aegis/config.json &&
  sudo systemctl restart aegis
```

The offline check validates configuration and local credentials. Check repository access, history sync and traffic health separately. A restart resets active sessions, in-memory limits, AI restrictions and call counters. Preserve the last working binary and matching configuration for rollback.

## Protect application sessions from caching

New configurations generated by Aegis 0.21.0 or newer enable `"noStoreAppSessions": true`. On public routes, Aegis sets `Cache-Control: private, no-store` when it forwards an application cookie or `Authorization`, when the app sets a cookie, or when the app responds with 401 or 403. It removes `CDN-Cache-Control`, `Cloudflare-CDN-Cache-Control`, `Surrogate-Control` and `X-Accel-Expires` on these responses. Aegis still passes the app's cookies, authentication challenges and status codes through.

Add this top-level setting to an existing server configuration to opt in. Omitting it or setting it to `false` preserves previous public-route behavior. Private routes and newly issued Aegis visitor cookies always receive storage protection. A returning Aegis visitor cookie alone leaves normal public caching in place.

Any application cookie counts, including analytics or preference cookies. Check cache hit rates and origin load on cookie-heavy sites. Keep per-user authorization in the app, mark personalized responses appropriately there and purge old entries when changing cache policy. This setting only affects responses that travel through Aegis.

## Limit a gateway credential by HTTP method

The optional `methods` array on a credential limits it across every private route naming that credential. The route and credential must both allow the request method. Omit the field to retain the route's full method list.

For example, configure an exact private route in the full configuration.

```json
{
  "id": "notes",
  "prefix": "/notes",
  "match": "exact",
  "access": "private",
  "methods": ["GET", "POST"],
  "credentialIds": ["notes-reader", "notes-editor"]
}
```

Issue a separate credential for each ID. In the top-level `credentials` array add `"methods":["GET"]` to the reader's credential record and `"methods":["GET","POST"]` to the editor's record. Preserve their separate token digests and expiry times. Limit each credential to the routes that need it. An explicit list must contain unique supported uppercase methods. List `HEAD` separately if needed. Empty lists and null values fail validation.

The gateway must select a credential according to the caller's verified permissions. Method limits constrain the HTTP verb received by Aegis. Keep per-user authorization in the application, make reads free of side effects and ensure the app interprets the method consistently with the proxy. A grant outside its scope gets the usual `401 authentication_required` before body processing, even in observation mode. The route can still return `405` when the credential permits a method that the route excludes.

Before rollout, [simulate](simulation.md) allowed reads and updates for each role. Verify that unexpected writes never reach the app and that approved changes still commit. The CLI issues credentials without method limits. When rotating a credential, copy its method restrictions to the replacement **before** granting it access.

## Rotate a gateway token

Run `./aegis --credential gateway-next 7` on a trusted machine with protected output. The command prints a **secret** `token` and a `credential` object with an ID, SHA-256 digest and UTC expiry. Store the token in your gateway's secret manager. Add only the `credential` object to the deployed configuration's `credentials` array. The lifetime argument accepts 1 to 365 days.

1. Preserve any [method limits](#limit-a-gateway-credential-by-http-method) on the new credential. Add the new ID alongside the old ID in `credentialIds` on the intended private routes.
2. Validate the configuration, restart the service and verify access using the new token.
3. Switch clients, remove the old ID and credential, then validate and restart again.

Aegis also accepts the legacy `X-Ironmask-Access-Token` header. A trusted gateway should discard both incoming credential headers before inserting its own token. When making a previously public route private, purge cached public responses.
