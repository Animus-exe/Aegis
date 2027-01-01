[![ORC Labs · Aegis · Self-hosted protection for websites and APIs](docs/images/banner.png)](https://orclabs.io/aegis/)

<p align="center">
  <strong><a href="#install">Install</a></strong> &nbsp;·&nbsp;
  <a href="#try-it-offline">Try it offline</a> &nbsp;·&nbsp;
  <a href="#dashboard">Dashboard</a> &nbsp;·&nbsp;
  <a href="docs/README.md">Guides</a> &nbsp;·&nbsp;
  <a href="https://github.com/Vurzumm/Aegis/releases/tag/v0.26.0">Release notes</a> &nbsp;·&nbsp;
  <a href="https://orclabs.io/aegis/">Traffic demo</a>
</p>

**Aegis is a reverse proxy that runs on your server.** It limits repeated probes, checks access to private routes and caps the work that busy endpoints can send to your app. Open the private dashboard to see which requests reached the app, which rule intervened and when a restriction ends.

One Go binary includes the proxy and dashboard. Local rules work without an account or an AI key. To start without changing your traffic path, [follow existing logs](docs/MONITORING.md#start-with-passive-logs).

[![Aegis security overview with 487 sample requests, 465 forwarded, 22 rejected and a five-minute traffic chart](docs/images/overview.png)](docs/images/overview.png)

<p align="center"><sub>Sample traffic and model responses · <a href="https://orclabs.io/aegis/#demo">Replay the 22-request example</a></sub></p>

## Install

**[Aegis 0.26.0](https://github.com/Vurzumm/Aegis/releases/tag/v0.26.0)** brings the ORC Labs dashboard to desktop and mobile and adds a Caddy example. Already running Aegis? Follow the [upgrade and rollback guide](deploy/README.md#upgrade-to-0260) to keep your policy and credentials.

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

The ORC Labs console serves its own fonts, icons and artwork from the binary. Keep port `8788` on loopback. For the guided installation, open a tunnel from your workstation and leave it running.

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

A request that complies with the configured policy can reach your app. Keep application authorization, input validation and updates in place. The [22-request comparison](#try-it-offline) measures policy behavior on synthetic traffic. It does not measure a detection rate for a specific agent.

### Cybertron

Cybertron keeps reserved decoy paths inside Aegis. Choose an unused directory in **Decoys**. **Monitor** records visits and returns a local 404. **Interactive** serves synthetic content. **Guarded** adds temporary limits that can also affect visitors sharing an address.

A cooldown with zero decoy visits is possible. In a [recorded 0.23.0 test](docs/images/artex-guarded-decoys.png), the app denied ten distinct requests and Guarded limited the next two. The [protection log](docs/images/artex-guarded-log.png) showed one cooldown and two refusals. The same pattern triggered the limit with no client label. [Set up decoys](honey/README.md#dashboard-setup) · [Interpret ARTEX alerts](docs/OPERATIONS.md#reserved-paths-and-artex-alerts)

## Site checks

Aegis can review a read-only repository and import existing SARIF reports. Verify findings against the deployed host. [Repository checks](docs/OPERATIONS.md#repository-checks) · [Windows update checks](docs/OPERATIONS.md#windows-update-checks)

## Repository layout

The [Go entry point](main.go) starts the [proxy and dashboard API](internal/aegis/). The binary embeds the [web UI](web/) and [server configuration](examples/config.server.example.json). Rebuild after editing either. See [examples](examples/), [deployment files](deploy/), [operator guides](docs/README.md) and [multi-instance coordination](docs/COORDINATION.md).

For bug reports, include your platform, Aegis version, sanitized settings and expected behavior. Remove credentials and private traffic.

[ORC Labs](https://orclabs.io/aegis/) · Maintained by [Vurzumm](https://github.com/Vurzumm) · [MIT license](LICENSE) · [Third-party notices](licenses/)
