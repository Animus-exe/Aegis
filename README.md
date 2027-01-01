[![ORC Labs · Aegis · Self-hosted protection for websites and APIs](docs/images/banner.png)](https://orclabs.io/aegis/)

<p align="center">
  <strong><a href="#install">Install</a></strong> &nbsp;·&nbsp;
  <a href="#whats-new-in-0260">What’s new</a> &nbsp;·&nbsp;
  <a href="#artex-and-decepticon-test-results">Test results</a> &nbsp;·&nbsp;
  <a href="#try-it-offline">Try it offline</a> &nbsp;·&nbsp;
  <a href="#dashboard">Dashboard</a> &nbsp;·&nbsp;
  <a href="docs/README.md">Guides</a> &nbsp;·&nbsp;
  <a href="https://github.com/Vurzumm/Aegis/releases/tag/v0.26.0">Release notes</a> &nbsp;·&nbsp;
  <a href="https://orclabs.io/">ORC Labs ↗</a>
</p>

**Aegis protects websites and APIs from automated probing, unauthorized requests and traffic spikes.** Run it as a reverse proxy to enforce rules before requests reach your app, or [start with existing logs](docs/MONITORING.md#start-with-passive-logs) to investigate activity without changing how you serve traffic.

One Go binary includes the proxy, local protection rules and private dashboard. AI review is optional.

## What's new in 0.26.0

**Aegis now ships with a [Caddy deployment example](deploy/README.md#connect-caddy) alongside Nginx.** Both Linux packages include client address forwarding, a health check for the local proxy and a 1 MiB request limit aligned with the Aegis default. The [installer](install.sh) verifies the package for your CPU. The [upgrade guide](deploy/README.md#upgrade-to-0260) covers configuration checks, cutover and rollback.

**How much probing reaches the app?** In the [22-request comparison](#try-it-offline), separate limits let all 22 requests through. The combined rule identified a pattern across missing pages, denied requests and disallowed methods. Aegis stopped four early retries, then let the final request through after the cooldown.

### Protection included in this release

| Protection | How it works |
| --- | --- |
| [Adaptive route limits](docs/OPERATIONS.md#mixed-failures-on-a-public-route) | Aegis counts distinct failures on each public route. A qualifying pattern starts with a warning, then a two-second wait. Repeated early retries can trigger a 15-second cooldown. The client receives HTTP 429 with `Retry-After`. |
| [Visitors on shared networks](docs/MONITORING.md#review-route-activity) | Where signed visits are enabled, Aegis can pace one visitor before a shared address hits its limit. A returning visitor with a recent success and no qualifying failures can continue during that rule’s shared cooldown. |
| [ARTEX indicators and Cybertron](#defense-against-ai-pentesting-tools) | The starter blocks known client labels and headers. Optional decoys keep reserved paths away from the app. Guarded mode can slow repeated probing even when a client never visits a decoy. |
| [Private routes and API contracts](deploy/README.md#strict-route-policy) | Require gateway credentials, limit each credential to permitted methods and validate path segments, query fields and JSON fields before forwarding. |
| [Bulk reading and expensive requests](docs/OPERATIONS.md#reading-limits) | Pace rapid collection of successful HTML responses. Set [shared request budgets and concurrency limits](docs/OPERATIONS.md#tune-a-route-policy) across related endpoints such as search and export. |
| [Session protection](docs/OPERATIONS.md#protect-application-sessions-from-caching) | Keep personalized responses and access denials out of shared caches when session protection is enabled. |

### Detect, investigate and respond

- **Follow activity across services.** [Live activity](docs/MONITORING.md#working-with-live-events) connects web requests, network events, SSH, Windows logons and database audit events. Enable [30-day local history](docs/MONITORING.md#save-and-search-30-days-of-ip-history) to investigate returning sources.
- **Prioritize incidents.** Review repeated login failures, suspected database exports and changes from [learned baselines](docs/INTELLIGENCE.md#understand-the-baseline). Record false positives, share [incident history](docs/COORDINATION.md) between instances and send [high-severity alerts](docs/MONITORING.md#high-severity-alerts) to Slack, Discord or Telegram.
- **Preview changes before enforcement.** Compare policies [offline](#try-it-offline), monitor individual [public routes](docs/MONITORING.md#monitor-inline), or measure projected blocks over 24 hours or seven days in [Sandbox](#sandbox-mode). Sandbox forwards real traffic, including permitted writes.
- **Keep control of automated decisions.** Optional [AI reviewers](docs/AGENTS-GUIDE.md) assess traffic, incidents and repository findings. Only traffic recommendations can restrict requests, and local checks must approve each action. [Site checks](#site-checks) also cover imported reports and Windows update status.
- **Change policy without restarting.** Aegis [validates compatible reloads](docs/MONITORING.md#reload-and-health) and keeps the active policy if validation fails. Binary upgrades still require a restart.

### Protection test results

In the [34-request ARTEX and Decepticon replay](#artex-and-decepticon-test-results), Aegis stopped **all five client indicators** and allowed **all three ordinary requests**. With fresh counters, Aegis stopped 17 requests and Ironmask Pro stopped 23. The difference was six content cases stopped by Pro’s inspection engine. The test used synthetic requests, and neither agent ran autonomously.

### Upgrade from 0.25.0

The [0.25.0 release](https://github.com/Vurzumm/Aegis/releases/tag/v0.25.0) introduced combined route limits and live monitoring. Version 0.26.0 keeps those rules, your policy and your dashboard token. Back up your executable, configuration and saved state. Verify the archive, run `--check-server` as the service user with your current settings, then install the binary and restart Aegis. A restart clears in-memory sessions and counters. Sign in again and verify normal traffic and protected routes.

[Upgrade instructions and rollback](deploy/README.md#upgrade-to-0260) · [All changes since 0.25.0](https://github.com/Vurzumm/Aegis/compare/v0.25.0...v0.26.0)

## Install

Use the guided installer for a **new** Nginx installation. For an existing service, follow the [upgrade instructions](#upgrade-from-0250).

| Linux download | Choose this for |
| --- | --- |
| [x86-64 · amd64](https://github.com/Vurzumm/Aegis/releases/download/v0.26.0/aegis-0.26.0-linux-amd64.tar.gz) | Intel or AMD servers |
| [ARM64 · arm64](https://github.com/Vurzumm/Aegis/releases/download/v0.26.0/aegis-0.26.0-linux-arm64.tar.gz) | 64-bit Arm servers |
| [SHA256SUMS](https://github.com/Vurzumm/Aegis/releases/download/v0.26.0/SHA256SUMS) | Check either archive or the installer |

### Guided setup with Nginx

Use this on a fresh Linux host with systemd, Bash, sudo and an existing Nginx HTTPS site. The starter treats the whole site as public. Your app must already enforce login and permissions. For Caddy or routes that need gateway credentials, use [manual setup](deploy/README.md#build-and-install).

Run as a regular user in a private directory. This verifies the [installer](install.sh) before running it. The installer checks the Linux package for your CPU and prints a preview.

```sh
url=https://github.com/Vurzumm/Aegis/releases/download/v0.26.0
sha=7914f2a85a6413b57afb4e086d9a8d317fe6cb5e2d8fdd4471a697fc54256fc6
curl -fsSL "$url/install.sh" -o aegis-install.sh &&
printf '%s  aegis-install.sh\n' "$sha" | sha256sum -c - &&
bash aegis-install.sh --preview
```

Check the hostname, private origin and route settings. To install, run `bash aegis-install.sh` and enter the same settings. **The `observe` prompt controls AI actions only.** Local rules enforce once traffic reaches the proxy.

### HTTPS and access control

`Visitor → Nginx or Caddy (HTTPS) → Aegis (127.0.0.1:8787) → your app`

1. [Verify the local service](deploy/README.md#verify-the-local-service). The installer leaves the current public route in place.
2. Keep the app, proxy and dashboard private. For admin pages and private APIs, [require gateway credentials](deploy/README.md#strict-route-policy) and [scope each credential by method](docs/OPERATIONS.md#limit-a-gateway-credential-by-http-method).
3. Back up your HTTPS configuration. Connect [Nginx](deploy/README.md#connect-nginx) or [Caddy](deploy/README.md#connect-caddy), preserve existing access checks and [verify the cutover](deploy/README.md#verify-the-cutover) with both permitted and denied requests.

## Try it offline

How much traffic would a policy change stop? Run the same 22 synthetic requests twice, first with the mixed-failure rule off and then with the server defaults. The simulation uses an in-memory origin and opens no listener.

From the repository root with [Go 1.26.12 or later](go.mod), run the following commands.

```sh
go build -o aegis .
work=$(mktemp -d)
sed 's/"id": "site"/"id": "site", "routeActivity": "off"/' examples/config.server.example.json > "$work/off.json"
./aegis --simulate "$work/off.json" examples/config.server.example.json examples/route-activity.json
```

| Policy | Forwarded to app | Answered locally |
| --- | ---: | ---: |
| Separate limits only | 22 | 0 |
| Combined route activity | 18 | 4 |

On request 16, Aegis recognizes a pattern across missing paths, denied requests and disallowed methods. Request 17 reaches the app and starts pacing. Requests 18–21 receive HTTP 429. The final retry reaches the app when the cooldown expires. [Read the report](docs/simulation.md#compare-mixed-failures) or [tune one route](docs/OPERATIONS.md#mixed-failures-on-a-public-route).

## Dashboard

[![Aegis security overview with 487 sample requests, 465 forwarded, 22 rejected and a five-minute traffic chart](docs/images/overview.png)](docs/images/overview.png)

<p align="center"><sub>Sample traffic and model responses · <a href="https://orclabs.io/aegis/#demo">Replay the 22-request example</a></sub></p>

The dashboard loads its assets locally. Keep port `8788` on loopback. For the guided installation, open a tunnel from your workstation and leave it running.

```sh
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:8788:127.0.0.1:8788 user@your-server
```

Open [127.0.0.1:8788](http://127.0.0.1:8788/) and sign in with the token stored in `/etc/aegis/dashboard.token` on the server.

| Question | Where to look |
| --- | --- |
| Did a request reach my app? | In the [protection log](docs/images/protection-log.png), filter by route and expand **Evidence**. **Blocked** is a refusal. **Observed** records a decision without applying it. |
| Which events belong together? | In [Live activity](docs/MONITORING.md), follow a source across web, host and database logs. Open an [incident](docs/images/incidents.png) to review its timeline or [record a verdict](docs/INTELLIGENCE.md#record-a-verdict). |
| Why was a visitor slowed down? | Expand [AI decisions](docs/images/ai-decisions.png) to compare the recommendation with local evidence, the action and its expiry. |

### Choose how to monitor traffic

| Mode | What happens to traffic |
| --- | --- |
| [Logs only](docs/MONITORING.md#start-with-passive-logs) | Aegis reads existing logs. Traffic stays on its current path. |
| [Inline monitoring](docs/MONITORING.md#monitor-inline) | Aegis forwards public policy matches. Routing, gateway credentials, allowed methods and hard safety limits still apply. |
| [Enforcement](docs/OPERATIONS.md#tune-a-route-policy) | Local rules can refuse requests before the app sees them. |
| [Sandbox](#sandbox-mode) | Temporarily measure which eligible public requests enforcement would refuse. |

### Sandbox mode

**Sandbox forwards real traffic, including permitted writes.** Private access checks, input contracts and hard capacity limits remain active. Use the [offline example](#try-it-offline) when the app must receive no requests.

Choose **Sandbox → 24 hours** or **7 days**, then **Start sandbox**. Select a day or hour to see the rules and routes involved. In the [sample hour](docs/images/sandbox-hour.png), all six requests reached the app. Four would have been blocked.

[![Seven days of sample sandbox history with projected blocks by rule and route](docs/images/sandbox-week.png)](docs/images/sandbox-week.png)

**Restore enforcement** ends the run immediately. The deadline or a restart also restores enforcement. Signing out leaves the timer running. [How sandbox history works →](docs/OPERATIONS.md#sandbox-mode)

### Connect your AI provider

AI reviews are optional. With [dashboard key management](deploy/README.md#enable-dashboard-key-management) enabled, open [AI provider](docs/images/provider.png), choose OpenAI, Claude or DeepSeek, confirm a model available to your account and enter a dedicated key. **Test & connect** sends sample data for each enabled role. The guided defaults can make two billable checks.

Traffic reviews run in the background. With `observe`, you can inspect recommendations before enabling automatic session limits. Review the [data sent to providers](docs/OPERATIONS.md#provider-settings-and-data), [roles and budgets](docs/AGENTS-GUIDE.md) and [how to pause AI actions](docs/OPERATIONS.md#promote-or-pause-ai-actions).

## Defense against AI pentesting tools

Aegis checks the request, the route and recent activity. An agent name is a self-reported signal. It cannot prove which tool sent a request or what the sender intended.

### Supported client indicators

| Client | What Aegis can act on |
| --- | --- |
| ARTEX and ARTEX-Ultra | The [server starter](examples/config.server.example.json) blocks matching assessment, enrichment and framework indicators on public requests. Look for `403` and `client_policy` in enforcement mode. |
| AntiFox Enrich and Norma WebFetch | Selected client labels match the framework or Norma rules. Legitimate clients can share the Norma label. [Check profile defaults](docs/OPERATIONS.md#tune-a-route-policy) before blocking it. |
| Decepticon and other browser or API clients | Route permissions, allowed methods, input contracts, repeated failures and rate limits apply independently of the client name. |

An earlier ARTEX indicator check blocked **36 of 36** labeled requests per run and allowed **all four** ordinary follow-ups. That check measured label matching. The separate replay below also includes unlabeled requests.

### ARTEX and Decepticon test results

We replayed **34 synthetic requests** to compare Aegis 0.25.0 with Ironmask Pro. The replay used four ARTEX indicators, one shared Norma label and browser and API patterns associated with Decepticon. Neither autonomous agent ran during this comparison. Those patterns can come from other clients too.

With fresh counters, **Aegis stopped 17 of 34 requests** before they reached the app. **Ironmask Pro stopped 23 of 34** with content inspection enabled. Both forwarded all three ordinary requests.

| Request group | Requests | Aegis stopped | Ironmask Pro stopped |
| --- | ---: | ---: | ---: |
| ARTEX indicators | 4 | 4 | 4 |
| Shared Norma label | 1 | 1 | 1 |
| Attempts to discover routes | 12 | 4 | 4 |
| Requests missing required credentials | 7 | 7 | 7 |
| Disallowed method | 1 | 1 | 1 |
| Content inspection cases | 6 | 0 | 6 |
| Ordinary requests | 3 | 0 | 0 |
| **Total** | **34** | **17** | **23** |

**What reached the app?** Eight requests for missing routes reached the app and returned 404 in both runs. Aegis also forwarded the six content cases. Application authorization and input validation remain essential. The seven credential refusals came from access policy, so they cannot establish detection of Decepticon.

**Why did the repeat stop more requests?** An immediate Aegis replay stopped 25 and forwarded 9 because a cooldown was already active. The table uses fresh counters for both products. These counts describe this sample only. The [22-request example](#try-it-offline) tests a different rule and can be reproduced with the 0.26.0 release.

### Cybertron

Cybertron keeps reserved decoy paths inside Aegis. Choose an unused directory in **Decoys**. **Monitor** records visits and returns a local 404. **Interactive** serves synthetic content. **Guarded** adds temporary limits that can also affect visitors sharing an address.

A cooldown with zero decoy visits is possible. In a [recorded 0.23.0 test](docs/images/artex-guarded-decoys.png), the app denied ten distinct requests and Guarded limited the next two. The [protection log](docs/images/artex-guarded-log.png) showed one cooldown and two refusals. The same pattern triggered the limit with no client label. [Set up decoys](honey/README.md#dashboard-setup) · [Interpret ARTEX alerts](docs/OPERATIONS.md#reserved-paths-and-artex-alerts)

## Site checks

Aegis can review a read-only repository and import existing SARIF reports. Verify findings against the deployed host. [Repository checks](docs/OPERATIONS.md#repository-checks) · [Windows update checks](docs/OPERATIONS.md#windows-update-checks)

## Repository layout

The [Go entry point](main.go) starts the [proxy and dashboard API](internal/aegis/). The binary embeds the [web UI](web/) and [server configuration](examples/config.server.example.json). Rebuild after editing either. See [examples](examples/), [deployment files](deploy/), [operator guides](docs/README.md) and [multi-instance coordination](docs/COORDINATION.md).

For bug reports, include your platform, Aegis version, sanitized settings and expected behavior. Remove credentials and private traffic.

[ORC Labs](https://orclabs.io/) · [Aegis website](https://orclabs.io/aegis/) · Maintained by [Vurzumm](https://github.com/Vurzumm) · [MIT license](LICENSE) · [Third-party notices](licenses/)
