![Aegis — Autonomous AI protection for websites and APIs](docs/images/aegis.svg)

<p align="center">
  <strong><a href="#install">Install</a></strong> &nbsp;·&nbsp;
  <a href="#https-and-access-control">HTTPS</a> &nbsp;·&nbsp;
  <a href="#connect-your-ai-provider">Connect AI</a> &nbsp;·&nbsp;
  <a href="#dashboard">Dashboard</a> &nbsp;·&nbsp;
  <a href="#sandbox-mode">Sandbox</a> &nbsp;·&nbsp;
  <a href="#defense-against-ai-pentesting-tools">AI pentesting defenses</a> &nbsp;·&nbsp;
  <a href="#how-protection-works">How it works</a> &nbsp;·&nbsp;
  <a href="#cybertron">Cybertron</a> &nbsp;·&nbsp;
  <a href="#site-checks">Site checks</a> &nbsp;·&nbsp;
  <a href="#repository-layout">Repository</a> &nbsp;·&nbsp;
  <a href="https://github.com/Animus-exe/Aegis/releases/tag/v0.25.0">Downloads ↗</a>
</p>

**Aegis protects websites and APIs and monitors server and database activity.** Run one Go binary between Nginx and your application to enforce access rules, slow automated probing and cap work on busy endpoints. You can also [monitor existing logs](docs/MONITORING.md#start-with-passive-logs) without changing how traffic reaches your site. AI reviews are optional.

**[Aegis 0.25.0](https://github.com/Animus-exe/Aegis/releases/tag/v0.25.0)** · [Install](#install) · [Upgrade an existing server](deploy/README.md#upgrade-to-0250)

- **[Defense against AI pentesting tools](#defense-against-ai-pentesting-tools)** combines ARTEX indicators with route-level controls for browser and API traffic. Repeated failures can trigger a short cooldown even when each separate limit would allow them.
- **[Live activity and incidents](docs/MONITORING.md)** bring web, network, SSH, Windows logon and database events into the private dashboard. Review a source timeline, opt into local IP history or configure high-severity alerts.
- **[Validated reloads and health checks](docs/MONITORING.md#reload-and-health)** let you apply compatible policy changes while requests finish and check the proxy over loopback.

**Upgrading an existing site?** Route activity limits take effect automatically on enforcing public prefixes where both probing controls throttle. Existing cookie settings stay in place. [Review the upgrade steps](deploy/README.md#upgrade-to-0250) before restarting.

[![Aegis dashboard showing live request volume, active restrictions, security warnings and AI call usage](docs/images/overview.png)](docs/images/overview.png)

<p align="center"><sub>Choose OpenAI, Claude or DeepSeek from the private dashboard. Traffic and model responses in the screenshots are illustrative.</sub></p>

## Install

**Linux x86-64 or ARM64 · No Go installation required**

Use a fresh host with systemd, sudo, Bash and an existing Nginx HTTPS site. Your application must already handle login and permissions. For an internal service or a mix of public and private routes, use the [access policy guide](deploy/README.md#strict-route-policy).

### Run the guided installer

Run as a regular user from a private directory. The first check verifies the [installer](install.sh). The installer then detects your CPU and verifies the matching Linux package.

```sh
url=https://github.com/Animus-exe/Aegis/releases/download/v0.25.0
sha=b1eb2fcf56988ae48a9811b407deb42b014dd2fa381574f2e6ee578792c4e09b
curl -fsSL "$url/install.sh" -o aegis-install.sh &&
echo "$sha  aegis-install.sh" | sha256sum -c - &&
bash aegis-install.sh
```

Enter your domain and private app URL. Choose **throttle** for automatic session limits or **observe** to review proposed actions first. This choice controls AI recommendations. Local rules enforce immediately. The separate [Sandbox switch](#sandbox-mode) lets you preview their effect. You can add an API key later.

The installer starts Aegis on `127.0.0.1:8787` and its private dashboard on `127.0.0.1:8788`. Your public traffic stays on its current route.

<details>
<summary><strong>Preview settings, download packages or build from source</strong></summary>

To inspect the generated configuration before installation, run `bash aegis-install.sh --preview` after verifying the script. Preview makes no system changes. Use `--file-key` for terminal-based key setup, separate models per role or a compatible endpoint.

| Linux package | Download |
| --- | --- |
| Intel or AMD · x86-64 | [aegis-0.25.0-linux-amd64.tar.gz](https://github.com/Animus-exe/Aegis/releases/download/v0.25.0/aegis-0.25.0-linux-amd64.tar.gz) |
| ARM · 64-bit | [aegis-0.25.0-linux-arm64.tar.gz](https://github.com/Animus-exe/Aegis/releases/download/v0.25.0/aegis-0.25.0-linux-arm64.tar.gz) |
| SHA-256 checksums | [SHA256SUMS](https://github.com/Animus-exe/Aegis/releases/download/v0.25.0/SHA256SUMS) |

With Git and Go 1.26.12 or later, build the same release locally and run the guided setup.

```sh
git clone --depth 1 --branch v0.25.0 https://github.com/Animus-exe/Aegis.git
cd Aegis && bash install.sh --from-source
```

For custom installation paths, strict routes, a private-only service or an existing installation, see [manual deployment and rollback](deploy/README.md).

</details>

### Connect your AI provider

1. Open the [private dashboard](#dashboard) over SSH and sign in. Select **AI provider** in the sidebar.
2. Choose [OpenAI](https://platform.openai.com/api-keys), [Claude (Anthropic)](https://platform.claude.com/keys/api-keys) or [DeepSeek](https://platform.deepseek.com/api_keys). Confirm the suggested model ID is available to your API account, then paste a dedicated API key.
3. Select **Test & connect**. Aegis checks each enabled role with sample data. The default setup sends up to two requests, which may incur charges.

<p align="center">
  <a href="docs/images/provider.png"><img src="docs/images/provider.png" width="420" alt="AI provider settings in Aegis with Claude selected, a suggested model ID, an empty API key field and the Test and connect button"></a>
</p>

One model handles all enabled reviews. Aegis encrypts the key on your server and starts reviews after all checks pass. **Test & replace** keeps the current connection active if a check fails. **Disconnect** removes the saved key and stops AI reviews. Local rules keep working throughout.

Already running Aegis? [Enable dashboard key management on an existing installation](deploy/README.md#enable-dashboard-key-management).

### Connect your site

Replace `site.example` and the path below with a real public route. Check the response and your application log before switching traffic.

```sh
curl -i http://127.0.0.1:8787/ \
  -H 'Host: site.example' \
  -H 'X-Forwarded-For: 192.0.2.10'
```

### HTTPS and access control

Nginx terminates TLS and forwards requests to Aegis over loopback. Back up the virtual host and preserve its existing access controls. Replace the application’s `location /` block inside the HTTPS `server` block with **one** include.

| Protocols on this host | Include |
| --- | --- |
| HTTP/1.1 and HTTP/2 | `include /opt/aegis/deploy/nginx-location.conf;` |
| HTTP/3, including hosts that also serve HTTP/1.1 and HTTP/2 | `include /opt/aegis/deploy/nginx-location-http3.conf;` |

The [HTTP/3 location](deploy/README.md#http3-listeners) requires an existing QUIC listener. Keep the origin private and route every protected hostname and path through Aegis. If you use a CDN or load balancer, [configure trusted client addresses](deploy/README.md) before cutover.

```sh
sudo nginx -t && sudo systemctl reload nginx
```

[Verify login, redirects and API access](deploy/README.md#verify-the-cutover) on each enabled protocol.

**Private services.** Use [`--private-only`](deploy/README.md#optional-private-only-startup-check) during validation and startup to reject a missing route list or any public route. [Limit each credential by HTTP method](docs/OPERATIONS.md#limit-a-gateway-credential-by-http-method) so readers and editors can share a route with different permissions. Aegis checks the credential and route regardless of the client’s name.

**Public and mixed sites.** Keep the standard startup command. Your app remains responsible for user permissions on public routes. Use [explicit route policies](deploy/README.md#strict-route-policy) to require a gateway credential on selected paths.

## Dashboard

From your workstation, substitute your SSH account and server below. Keep the tunnel open, visit [127.0.0.1:8788](http://127.0.0.1:8788/) and sign in with the token stored on the server in `/etc/aegis/dashboard.token`.

```sh
ssh -N -o ExitOnForwardFailure=yes \
  -L 127.0.0.1:8788:127.0.0.1:8788 user@your-server
```

Use the [AI provider panel](#connect-your-ai-provider) to manage keys. Select any screenshot for a full-size view. Keep the dashboard off public routes. [Dashboard access](docs/OPERATIONS.md#dashboard) · [Verify model access](deploy/README.md#verify-model-access) · [Read health states](docs/OPERATIONS.md#verify-autonomous-protection)

### Sandbox mode

**See which public requests Aegis would block while letting them reach your app.** On an enforcing instance with public routes, open **Dashboard → Sandbox**, choose **24 hours** or **7 days** and select **Start sandbox**. This forwards real requests to your app, including permitted writes. Private access checks, protected paths, request contracts, decoy reservations and capacity limits stay in force.

The chart shows the current UTC hour and 23 earlier hours, or today and six earlier UTC dates. Select a bar to inspect the affected share, rules, routes and recent matches. Each forwarded request counts once under the first rule that would have stopped it. The dashboard keeps projected blocks separate from actual rejections.

**Export JSON** saves the selected interval. **Restore enforcement** ends the run early. Enforcement also resumes at the deadline or on restart. The guided installer [saves hourly totals](deploy/README.md#save-sandbox-history) across restarts. Recent request samples stay in memory.

[![Aegis sandbox showing seven UTC days of synthetic traffic and the rules that would have blocked requests](docs/images/sandbox-week.png)](docs/images/sandbox-week.png)

The chart uses synthetic history. In the [selected hour](docs/images/sandbox-hour.png), all six local test requests reached the app. Three matched a client rule and one exceeded a rate limit. [How Aegis counts, stores and exports sandbox traffic](docs/OPERATIONS.md#sandbox-mode)

### Why did Aegis limit a session?

Expand a decision to compare the model’s recommendation with the local evidence, the action taken and when the restriction ends. A **Watch** decision leaves the request policy unchanged.

[![Recent AI traffic decisions with an expanded rate limit, evidence counts and expiration time](docs/images/ai-decisions.png)](docs/images/ai-decisions.png)

| Incident review | Protection log |
| --- | --- |
| [![Incident timeline with blocked requests, advice and operator review](docs/images/incidents.png)](docs/images/incidents.png) | [![Filtered protection events for a catalog route with AI pacing details](docs/images/protection-log.png)](docs/images/protection-log.png) |
| Compare related events, inspect the timeline and mark a false positive. | Filter by route, action, source or severity to trace individual refusals. |

## Defense against AI pentesting tools

Aegis can block a request that identifies itself as ARTEX, slow a browser probing restricted pages and refuse an unauthorized API call before it reaches your application. These controls run locally and work without an AI provider.

### Coverage by tool

| Tool | What Aegis checks | How Aegis responds |
| --- | --- | --- |
| **[ARTEX](https://github.com/BaaRai/ARTEX)** | Assessment, enrichment and framework labels, plus selected HTTP header names | The [server starter](examples/config.server.example.json) returns `403` on a matching public request and records `client_policy`. |
| **ARTEX-Ultra** | The ARTEX-Ultra label, related ARTEX indicators and repeated failures on public paths | The starter blocks matching labels. [Cybertron Guarded](#cybertron) can also restrict repeated probing even when the client never visits a decoy. |
| **[Decepticon](https://github.com/BitterSecurity/Decepticon)** | Browser and API requests, including repeated access denials, missing paths and disallowed methods | Aegis can pace follow-up requests, enforce [API input contracts](deploy/README.md#strict-route-policy) and require [private route credentials](#https-and-access-control). |
| **Plumb and other automated clients** | Request rates, configured route costs and concurrent requests | [Shared budgets](docs/OPERATIONS.md#tune-a-route-policy) cap traffic and concurrent work across related endpoints such as search and export. |

Client labels are self-reported. Aegis applies the same route and credential checks to every client. For Decepticon and Plumb, enforcement depends on those checks and request behavior. The dashboard’s **Other AI** category groups decoy visits for analytics only.

### How Aegis responds to a burst

Suppose a visitor requests several missing pages, tries a method the route disallows and receives access denials on other pages. Aegis [combines these failures](docs/OPERATIONS.md#mixed-failures-on-a-public-route) on the most specific public prefix. It counts each path once in 30 seconds, even if the query changes.

1. **Record the pattern.** The server starter records `route_activity` at 16 distinct paths from one IP when the sample includes both missing or disallowed paths (`404` or `405`) and application denials (`401` or `403`).
2. **Slow follow-up requests.** Another distinct failure starts a two-second wait. Early requests receive `429` with `Retry-After` directly from Aegis. A successful request after waiting clears pacing.
3. **Apply a temporary cooldown.** Three early retries or another distinct qualifying failure during pacing trigger a 15-second cooldown. Refused retries do not extend it.

**Shared networks.** The public starter uses the IP address by default. Where signed visitor cookies are already enabled, Aegis tracks the visitor separately and also counts failures toward the shared IP limit. Balanced uses eight paths per visitor and 16 per IP. Strong uses four and eight. A signed visitor with a recent successful request on the same route and IP and no recent failures can keep reading during this rule’s IP cooldown. Other limits still apply.

In the [22-request simulation](docs/simulation.md#compare-mixed-failures), the separate limits allowed all 22 requests through. With the combined rule enabled, Aegis answered four retries locally and forwarded the final request after cooldown.

### Choose and monitor your defenses

- **Public websites.** [Set up the server starter](examples/config.server.example.json) for client indicator blocking and automatic pacing. Add [reading limits](docs/OPERATIONS.md#reading-limits) for rapid or sustained collection of successful HTML responses.
- **APIs and admin areas.** The starter treats the whole site as public. [Make sensitive routes private](#https-and-access-control), scope credentials to the methods each client needs and enforce each user’s permissions in the application.
- **Decoys.** Choose an unused directory in **Dashboard → Decoys**. [Cybertron](#configure-decoys) can log visits, serve synthetic content or apply temporary limits. Decoys start off.
- **Optional AI review.** Enable [access and load reviews](docs/AGENTS-GUIDE.md#start-with-automatic-protection) to assess repeated denials, API violations and sustained pressure. The dashboard shows the evidence behind each decision. A review cannot grant access to a private route.
- **Existing installations.** The combined rule enforces on public prefixes where both `probing.action` and `accessProbing.action` are `throttle` and enforcement is active. Set `"routeActivity":"observe"` on one eligible route to preview that rule while keeping the other protections active.

Open **Dashboard → Protection log** and search by route or reason. A `route_activity` signal marks the threshold crossing. For `route_activity_pacing` and `route_activity_cooldown`, **Observed** means Aegis recorded a projected restriction and **Blocked** means it refused the request. The [route metrics](docs/MONITORING.md#review-route-activity) report these separately under `observed` and `rejected`.

**[Supported client indicators](#supported-client-indicators)** · **[Route activity settings](docs/OPERATIONS.md#mixed-failures-on-a-public-route)** · **[Preview public traffic in Sandbox](#sandbox-mode)**

## How protection works

### The AI model and the Aegis harness

<a href="docs/images/traffic-flow.svg">
  <picture>
    <source media="(max-width: 640px)" srcset="docs/images/traffic-flow-mobile.svg">
    <img width="100%" src="docs/images/traffic-flow.svg" alt="Aegis checks each request locally. The model reviews numeric summaries in the background. With fresh corroboration, at least eight suspicious signals and a score of 90/100 or higher, Aegis can pace later requests from the same signed session. Three early retries and another qualifying review can trigger a 60-second cooldown.">
  </picture>
</a>

[Traffic review settings](docs/AGENTS-GUIDE.md#start-with-automatic-protection) · [Local access policies](docs/OPERATIONS.md#tune-a-route-policy) · [Monitor or pause AI limits](docs/OPERATIONS.md#verify-autonomous-protection)

### Local protection

The guided installer enables these local controls even before you connect an AI provider.

- **Access denials.** [Limit repeated 401 and 403 responses](docs/OPERATIONS.md#limit-repeated-access-denials) across distinct paths. Separate session and address limits help account for visitors on shared networks.
- **Missing pages and bulk reads.** [Track missing paths per visitor](docs/OPERATIONS.md#tune-a-route-policy) and [pace repeated HTML reads by directory](docs/OPERATIONS.md#reading-limits). The installer’s `observe` choice applies only to AI actions.
- **Session privacy.** [Prevent caching of personalized responses](docs/OPERATIONS.md#protect-application-sessions-from-caching) when Aegis sees application cookies, authorization headers or access denials.

You can also [cap concurrent work across a group of routes](docs/OPERATIONS.md#tune-a-route-policy).

### Cybertron

Use [Sandbox mode](#sandbox-mode) to preview Cybertron’s public client blocks and cooldowns while keeping reserved decoy requests local.

**Aegis can limit repeated access attempts even if a client never visits a decoy.** Cybertron combines client indicators, local decoy responses and temporary limits. The dashboard shows which rule acted and whether the client touched a reserved URL.

[Compare defenses by tool](#coverage-by-tool) or [review the route activity rules](docs/OPERATIONS.md#mixed-failures-on-a-public-route).

#### Supported client indicators

The [server starter](examples/config.server.example.json) blocks ordinary public requests matching **ARTEX** or **ARTEX-Ultra** indicators. In enforcement mode, a matching `block` rule returns HTTP 403 and records `client_policy`. The labels are self-reported, so a match alone cannot establish who sent a request.

| Agent or client | What Aegis can match | `clientIndicators` setting |
| --- | --- | --- |
| **ARTEX** | Assessment and enrichment requests | `artexAssessment`, `artexEnrich` |
| **ARTEX framework** | ARTEX and ARTEXVerify products, selected browser and header markers, and Agent, Readonly, Pentest, Authorized Pentest, Auth Pentest, Audit, Verify, Spawn, Worker, Canary and Judge labels | `artexFramework` |
| **ARTEX-Ultra** | The ARTEX-Ultra product label, plus matching ARTEX family and enrichment indicators | `artexFramework`, `artexEnrich` |
| **AntiFox Enrich** | The `antifox-enrich` client label | `artexFramework` |
| **Norma WebFetch** | The shared `norma/0.4` client label, which legitimate applications can also use | `normaWebFetch` |

The server starter and Strong profile block all four indicator groups. Balanced and autonomous setups observe Norma and block the other three groups. Cautious observes all four. [Review the profile defaults](docs/OPERATIONS.md#tune-a-route-policy) before changing an existing site.

In the ARTEX indicator checks, Aegis refused all 36 labelled requests in each run and allowed all four ordinary follow-ups.

#### ARTEX alerts and session cooldowns

- **Local decoys.** [Passive reservations](docs/OPERATIONS.md#reserved-paths-and-artex-alerts) and Monitor return a local 404. Interactive serves synthetic archives, notes, exports, downloads and challenges. Reserved requests stay inside Aegis. A solved challenge grants no application access.
- **Signed sessions.** A configured cooldown can limit ordinary public requests from the same signed session. When a blocked ARTEX indicator and a decoy hit coincide in that session, Aegis records `artex_canary_match` once during the cooldown.
- **Guarded mode.** Aegis also counts distinct missing or denied public paths by address. Repeated failures can trigger a short HTTP 429 cooldown without a label, cookie or decoy visit. Other visitors sharing the address can be affected.

#### Configure decoys

Open **Dashboard → Decoys** and reserve an unused directory. Aegis keeps the directory local even when you later switch decoys off. Check that the app has no pages or health checks there.

| Level | What happens |
| --- | --- |
| Monitor | Records visits and returns a local 404. |
| Interactive | Serves synthetic content and records interactions. |
| Guarded | Adds session cooldowns and limits repeated requests for distinct missing or denied paths. Requires HTTPS and enforcement. |

Choose **Low**, **Medium** or **High** intensity for Interactive or Guarded. With a connected provider, **Ask AI for settings** uses aggregate counts to suggest a level and intensity. You choose the directory and approve the change. Turn on **Enable decoys** and select **Apply changes**.

The guided installer [saves decoy settings](deploy/README.md#save-dashboard-decoy-settings) on this instance. The dashboard shows recent visits, client signals and outcomes separately from Guarded limits.

[Setup, limits and persistence](honey/README.md#dashboard-setup) · [Compare policies offline](docs/simulation.md)

#### What the dashboard recorded when a client skipped every decoy

The following five scenarios compare Aegis 0.23.0 dashboard events with application responses. Each scenario starts with fresh counters. The ARTEX-Ultra rows use the published product label.

| Scenario | Decoy requests | What happened |
| --- | ---: | --- |
| ARTEX-Ultra label, starter policy | 0 | Aegis returned 403 on the first ordinary request. The app received none. |
| ARTEX-Ultra label, indicator set to observe | 0 | The app denied 10 distinct requests. Guarded returned 429 for the next two. |
| Same denied requests, no agent label | 0 | Guarded again limited two requests. The dashboard recorded no ARTEX label. |
| Labelled client visited the archive and verification endpoint | 3 | Aegis served all three locally, recorded a rejected answer and raised one session match. |
| Ordinary traffic | 0 | The app served all 12 requests with HTTP 200. Aegis recorded no protection events. |

For the second test we kept enforcement on and changed only `clientIndicators.artexFramework` to `observe`. **Guarded · High** started one 15-second address cooldown. [Security warnings](docs/images/artex-guarded-warning.png) showed 12 self-reported ARTEX signals. The [Decoys panel](docs/images/artex-guarded-decoys.png) showed zero decoy requests and two public requests limited by Guarded. The traffic assessment was **suspicious**.

[![Protection log filtered by probe with one cooldown start and two pairs of limit signals and blocked requests](docs/images/artex-guarded-log.png)](docs/images/artex-guarded-log.png)

Search **Protection log** for `probe`. The five rows represent **one cooldown and two blocked requests**. Each `decoy_probe_blocked` signal has a corresponding `probing_cooldown` refusal. The `decoy_probe_limit` event marks the start of the cooldown.

Compare the [direct decoy interactions](docs/images/artex-interactions.png). An empty interaction list means no matching visits were recorded. It cannot establish deliberate avoidance or rule out automation. Keep application authorization and route limits in place.

<details>
<summary><strong>Session scope, call budgets and deployment limits</strong></summary>

- The signed `__Host-aegis-visit` cookie lasts 15 minutes. Issuance sets `Cache-Control: private, no-store`. A restriction can affect valid requests in that session on the same route. Without the cookie, default address-based AI limits apply only to existing violations. Local IP and site budgets can still affect multiple visitors.
- Only traffic recommendations can affect admission. Models cannot grant access, execute commands or change policy.
- The guided profile keeps 30 days of aggregate incident history. Sandbox history covers up to seven days. All reviewers share a default per-process budget of six calls per rolling minute and 200 per UTC day. Restarts reset counters. Set provider-side spending limits.
- Each process protects one site and forwards HTTP/1.1 to one origin. The default body limit is 1 MiB and the timeout is 15 seconds. Plan separate handling for WebSockets and long-lived streams.
- Aegis operates at the HTTP layer. Keep direct origin and database access restricted. Upstream link saturation needs separate protection.

</details>

## Site checks

### Vulnerability reports and configuration errors

Enable repository checks to inspect a read-only copy of the code you deploy. Aegis can also import existing SARIF reports from source and server scanners. The optional AI reviewer suggests what to investigate first. Your team verifies and applies fixes.

[Enable repository checks and SARIF imports](docs/OPERATIONS.md#repository-checks) · [Configure the repository reviewer](docs/AGENTS-GUIDE.md#configure-the-roles)

### Windows update checks

For a Windows origin, the dashboard lists separate results for NemesIIS (CVE-2026-142748), IIS2Bleed (CVE-2026-145705) and the IIS access restriction bypass (CVE-2026-105519). Open **Repository → Check now** to refresh the report.

[Import a host inventory or use the read-only Windows exporter](docs/OPERATIONS.md#windows-update-checks). Aegis marks missing patch information **Unverified**. Repository files alone cannot confirm that a server has installed an update or restarted.

## Repository layout

| Folder | Contents |
| --- | --- |
| [`deploy/`](deploy/) | Nginx locations, the systemd unit and the Linux deployment guide |
| [`docs/`](docs/) | Operator guides and dashboard screenshots |
| [`examples/`](examples/) | [Server configuration](examples/config.server.example.json) and [route policy](examples/policy.example.json) |
| [`honey/`](honey/) | Decoy settings, reservation examples, synthetic responses and session handling |
| [`internal/aegis/`](internal/aegis/) | Command handling, reverse proxy, access policies, AI reviews and dashboard API |
| [`web/`](web/) | Dashboard HTML, CSS and JavaScript embedded in the binary |
| [`licenses/`](licenses/) | Third-party licenses and notices |

Run `go build .` from the repository root. The [entry point](main.go) starts the [Aegis CLI](internal/aegis/cli.go). Rebuild after changing the dashboard assets or embedded server configuration.

## Guides

[Deployment and rollback](deploy/README.md) · [Monitoring](docs/MONITORING.md) · [Operations](docs/OPERATIONS.md) · [AI reviewers](docs/AGENTS-GUIDE.md) · [Incidents](docs/INTELLIGENCE.md) · [Policy simulation](docs/simulation.md) · [Multiple instances](docs/COORDINATION.md)

For issues and pull requests, include the platform, version, sanitized configuration and expected behavior. Keep credentials and private traffic out of reports.

---

Developed and maintained by [**vurzumm**](https://github.com/Animus-exe) · [MIT license](LICENSE) · [Third-party notices](licenses/)
