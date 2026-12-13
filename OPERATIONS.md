# Operating Aegis

The [autonomous profile](deploy/README.md#generate-a-site-configuration) enables traffic protection, incident advice and persistent history. The dashboard is optional. The [Linux deployment guide](deploy/README.md) covers the service account and directories used below. Merge the configuration examples into your existing JSON. Keep each key unique.

## Verify autonomous protection

Run the [offline configuration check and provider preflight](deploy/README.md#verify-model-access) before relying on AI. Then check the **AI monitor** on the [dashboard](#dashboard) or inspect the service journal. Every 30 seconds and at shutdown the proxy emits `aegis_metrics` JSON. With AI enabled, `protectionHealth` summarizes the traffic reviewer. With history enabled, `intelligence.health` and `intelligence.lastSync` track persistence separately.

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

Use `ai.routeIds` to restrict public traffic review to named public routes. Private-access reviews remain advisory. The `--app-auth` profile observes bulk page collection on its broad root route. A custom policy preserves its explicit route controls. For a dedicated reading route, see [reading limits](#reading-limits).

## Tune a route policy

Start with the [catalog policy](policy.example.json) and replace its routes with your own. A policy passed to `--init-autonomous --policy`, `--init-strict` or `--setup` accepts only `routes`, optional `budgetGroups` and optional `strictPublicRoutes: true`. Change site-wide settings in the generated configuration. Rebuild Aegis after editing the [embedded starter](config.server.example.json).

| Setting | Effect |
| --- | --- |
| `contract.segments` | On a prefix route, match exactly the listed trailing segments using `uint`, `slug` or `uuid`. Use `match: "exact"` without segments for a single path. |
| `contract.query` | List allowed fields. Unknown or repeated keys fail the contract. Fields are optional unless marked `required`. |
| `contract.jsonFields` | Require a flat JSON object for POST, PUT and PATCH. Omitting this list disallows bodies on contracted routes. |
| `clientRate`, `siteRate` | Default per-IP and site-wide buckets start at 90 and 400 requests and refill at 15 and 100 per second respectively. The wizard adjusts the client rate by preset. |
| `budgetGroup` | Public routes with the same group ID share its per-client and aggregate limits. Each request spends the route's `cost` in applicable route and group budgets, and one token in each site-wide budget. |
| `maxConcurrent` | Limits in-flight requests. The default site ceiling is 32. A public route can specify a lower ceiling. |

The server starter throttles repeated attempts to reach distinct missing paths. The default window and cooldown are both 30 seconds with a threshold of 16 paths. Use `probing.action` set to `observe` to measure this signal first. With `probeScope` set to `route`, a public route tracks its own misses separately while still respecting site-wide cooldowns.

The embedded server starter blocks two User-Agent product markers under `clientIndicators`. The autonomous profile blocks `artexEnrich` and observes `normaWebFetch`. The `normaWebFetch` marker belongs to a shared SDK. If you expect those clients, set it to `observe`. A header alone cannot identify a visitor.

## Reading limits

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

* To pace reads before a cooldown, change `scraping.action` to `throttle` with global `mode` set to `enforce`. A cooldown can affect every GET on the matching route. Keep assets and APIs on separate routes. Clients receiving HTTP 429 should respect `Retry-After`.
* On HTTPS, `scraping.visitorCookie` can separate readers who return a signed cookie. Others still share an IP history. Even during observation, issuance sets a 15-minute `__Host-aegis-visit` cookie and marks the response `private, no-store`. Aegis strips that cookie before forwarding. It grants no access.
* For optional anonymous verification, select `strong` in `--setup` and supply a dedicated GET/HEAD prefix when prompted. This prompt appears only for the all-public starter. With a custom policy, use a route like the one above with `scraping.burstChallenge` enabled. Forms require Strong, enforcement, reading throttling and the separate `anonymousChallenges` switch. The switch defaults to off. A completed form shows interaction only.

## Dashboard

The [guided installer](README.md#install) enables the dashboard and creates the token. For manual setup, pass `--dashboard-token /etc/aegis/dashboard.token` to `--init-autonomous`. In interactive `--setup`, choose `yes` for traffic monitoring or `repo` to include local repository checks. For an existing configuration, add this top-level field. Omit `repository` to monitor traffic alone.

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

The dashboard can [manage a provider](#provider-settings-and-data), request repository checks and switch anonymous verification on eligible routes. Restarting clears sessions, counters and the recent activity chart. A local switch returns to the configured value. The [shared switch](COORDINATION.md#optional-shared-verification-switch) restores the saved decision on successful sync.

## Incident review

Enable [incident history](INTELLIGENCE.md) to correlate events, track changes in traffic and keep operator reviews across restarts. In **Incidents**, inspect the timeline and the context behind the local priority. Use **Download JSON** to save the selected report. The optional [coordinator](COORDINATION.md) shares evidence and reviews between proxies. Each proxy retains its own rate budgets.

## Repository checks

Give the service read-only access to a local copy of the deployed revision outside the web root. Preview the report as the service user.

```sh
sudo -u aegis /opt/aegis/aegis --check-repo /srv/site
```

Aegis inspects file permissions, selected JavaScript dependency metadata and Compose settings. It runs no project code. To import existing SARIF reports, set `sarifFile` and `serverSarifFile` under `dashboard.repository` to distinct checkout-relative paths. Dashboard users can see relative filenames and rule IDs.

Checks run at startup and every 15 minutes by default. Use **Repository → Check now** to refresh. Only complete reports update the comparison baseline. A complete report can still contain findings. For partial or unavailable results, inspect `issues` and verify permissions, size limits and report dates. Check the deployed system separately.

## Provider settings and data

### Dashboard-managed credentials

Use [AI provider](README.md#connect-your-ai-provider) on a new guided installation or [enable dashboard key management](deploy/README.md#enable-dashboard-key-management) on an existing server. One provider, model and key serve all enabled roles.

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

For a new file-managed install, use `bash aegis-install.sh --file-key` or follow the [manual setup](deploy/README.md#generate-a-site-configuration). To add a reviewer through interactive `--setup`, choose `openai observe`, `anthropic observe` or `deepseek observe`. Enter the model ID if prompted and provide a key **file path**. Supply the key separately from a protected file or secret manager.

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

[Compare your current and candidate policies](simulation.md) with synthetic visits first. Check newly forwarded requests for unintended access changes and newly blocked requests for interrupted workflows.

Keep a backup. Use separate regular files for each secret. The creation commands refuse to overwrite files. For rotation, provision a fresh file, update its path and validate the installed configuration before restarting.

```sh
sudo -u aegis /opt/aegis/aegis --check-server /etc/aegis/config.json &&
  sudo systemctl restart aegis
```

The offline check validates configuration and local credentials. Check repository access, history sync and traffic health separately. A restart resets active sessions, in-memory limits, AI restrictions and call counters. Preserve the last working binary and matching configuration for rollback.

## Rotate a gateway token

Run `./aegis --credential gateway-next 7` on a trusted machine with protected output. The command prints a **secret** `token` and a `credential` object with an ID, SHA-256 digest and UTC expiry. Store the token in your gateway's secret manager. Add only the `credential` object to the deployed configuration's `credentials` array. The lifetime argument accepts 1 to 365 days.

1. Add the new ID alongside the old ID in `credentialIds` on the intended private routes.
2. Validate the configuration, restart the service and verify access using the new token.
3. Switch clients, remove the old ID and credential, then validate and restart again.

Aegis also accepts the legacy `X-Ironmask-Access-Token` header. A trusted gateway should discard both incoming credential headers before inserting its own token. When making a previously public route private, purge cached public responses.
