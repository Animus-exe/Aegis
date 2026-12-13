![Aegis — Autonomous AI protection for websites and APIs](docs/images/aegis.svg)

<p align="center">
  <strong><a href="#install">Install</a></strong> &nbsp;·&nbsp;
  <a href="#dashboard">Dashboard</a> &nbsp;·&nbsp;
  <a href="#how-protection-works">How it works</a> &nbsp;·&nbsp;
  <a href="#site-checks">Site checks</a> &nbsp;·&nbsp;
  <a href="#benchmarks">Benchmarks</a> &nbsp;·&nbsp;
  <a href="https://github.com/Animus-exe/Aegis/releases/tag/v0.19.0">Downloads ↗</a>
</p>

**Aegis runs between Nginx and your app as a single Go binary.** It checks each request locally and reviews suspicious patterns with AI in the background. It can slow one session while other visitors on the same IP keep browsing.

[![Aegis dashboard showing live request volume, active restrictions, security warnings and AI call usage](docs/images/overview.png)](docs/images/overview.png)

<p align="center"><sub>Aegis 0.19.0 · The dashboard captures use illustrative traffic and model responses.</sub></p>

## Install

**Linux x86-64 or ARM64 · No Go installation required**

Use a fresh host with systemd, sudo, Bash and an existing Nginx HTTPS site. Your application must already handle login and permissions. For an internal service or a mix of public and private routes, use the [access policy guide](deploy/README.md#strict-route-policy).

### 1. Run the guided installer

Run as a regular user from a private directory. The first check verifies the [installer](install.sh). The installer then detects your CPU and verifies the matching Linux package.

```sh
url=https://github.com/Animus-exe/Aegis/releases/download/v0.19.0
sha=00441e0c791e6a7b8d6152b159dc005b9f0c070357b735c40a29e5ac1b18a529
curl -fsSL "$url/install.sh" -o aegis-install.sh &&
echo "$sha  aegis-install.sh" | sha256sum -c - &&
bash aegis-install.sh
```

Enter your domain, private app URL, provider and model ID. Choose **throttle** for automatic session limits or **observe** to review proposed AI actions first. Both modes enforce local rules and can incur provider charges. The API key prompt hides your input.

The installer starts Aegis on `127.0.0.1:8787` and its private dashboard on `127.0.0.1:8788`. Your public traffic stays on its current route.

<details>
<summary><strong>Preview settings, download packages or build from source</strong></summary>

To inspect the generated configuration before installation, run `bash aegis-install.sh --preview` after verifying the script. Preview skips the key prompt and system changes.

| Linux package | Download |
| --- | --- |
| Intel or AMD · x86-64 | [aegis-0.19.0-linux-amd64.tar.gz](https://github.com/Animus-exe/Aegis/releases/download/v0.19.0/aegis-0.19.0-linux-amd64.tar.gz) |
| ARM · 64-bit | [aegis-0.19.0-linux-arm64.tar.gz](https://github.com/Animus-exe/Aegis/releases/download/v0.19.0/aegis-0.19.0-linux-arm64.tar.gz) |
| SHA-256 checksums | [SHA256SUMS](https://github.com/Animus-exe/Aegis/releases/download/v0.19.0/SHA256SUMS) |

With Git and Go 1.26.12 or later, build the same release locally and run the guided setup.

```sh
git clone --depth 1 --branch v0.19.0 https://github.com/Animus-exe/Aegis.git
cd Aegis && bash install.sh --from-source
```

For custom installation paths, strict routes, a private-only service or an existing installation, see [manual deployment and rollback](deploy/README.md).

</details>

### 2. Connect your site

Replace `site.example` and the path below with a real public route. Check the response and your application log before switching traffic.

```sh
curl -i http://127.0.0.1:8787/ \
  -H 'Host: site.example' \
  -H 'X-Forwarded-For: 192.0.2.10'
```

Back up your HTTPS virtual host. Preserve its access controls and replace its application `location /` block with this line inside `server`.

```nginx
include /opt/aegis/deploy/nginx-location.conf;
```

```sh
sudo nginx -t && sudo systemctl reload nginx
```

[Verify login, redirects and API access](deploy/README.md#verify-the-cutover). Keep the origin private. If you use a CDN or load balancer, [configure trusted client addresses](deploy/README.md) before cutover.

## Dashboard

From your workstation, substitute your SSH account and server below. Keep the tunnel open, visit [127.0.0.1:8788](http://127.0.0.1:8788/) and sign in with the token stored on the server in `/etc/aegis/dashboard.token`.

```sh
ssh -N -o ExitOnForwardFailure=yes \
  -L 127.0.0.1:8788:127.0.0.1:8788 user@your-server
```

Select any screenshot for a full-size view. Keep the dashboard off public routes. [Dashboard access](OPERATIONS.md#dashboard) · [Verify model access](deploy/README.md#verify-model-access) · [Read health states](OPERATIONS.md#verify-autonomous-protection)

### Why did Aegis limit a session?

Expand a decision to compare the model’s recommendation with the local evidence, the action taken and when the restriction ends. A **Watch** decision leaves the request policy unchanged.

[![Recent AI traffic decisions with an expanded rate limit, evidence counts and expiration time](docs/images/ai-decisions.png)](docs/images/ai-decisions.png)

| Incident review | Protection log |
| --- | --- |
| [![Incident timeline with blocked requests, advice and operator review](docs/images/incidents.png)](docs/images/incidents.png) | [![Filtered protection events for a catalog route with AI pacing details](docs/images/protection-log.png)](docs/images/protection-log.png) |
| Compare related events, inspect the timeline and mark a false positive. | Filter by route, action, source or severity to trace individual refusals. |

## How protection works

### The AI model and the Aegis harness

<a href="docs/images/traffic-flow.svg">
  <picture>
    <source media="(max-width: 640px)" srcset="docs/images/traffic-flow-mobile.svg">
    <img width="100%" src="docs/images/traffic-flow.svg" alt="Aegis checks each request locally. The model reviews numeric summaries in the background. With fresh corroboration, at least eight suspicious signals and a score of 90/100 or higher, Aegis can pace later requests from the same signed session. Three early retries and another qualifying review can trigger a 60-second cooldown.">
  </picture>
</a>

[Traffic review settings](AGENTS-GUIDE.md#start-with-automatic-protection) · [Local access policies](OPERATIONS.md#tune-a-route-policy) · [Monitor or pause AI limits](OPERATIONS.md#verify-autonomous-protection)

<details>
<summary><strong>Session scope, call budgets and deployment limits</strong></summary>

- The signed `__Host-aegis-visit` cookie lasts 15 minutes. Issuance sets `Cache-Control: private, no-store`. A restriction can affect valid requests in that session on the same route. Without the cookie, default address-based AI limits apply only to existing violations. Local IP and site budgets can still affect multiple visitors.
- Only traffic recommendations can affect admission. Models cannot grant access, execute commands or change policy.
- The guided profile keeps 30 days of aggregate history. All reviewers share a default per-process budget of six calls per rolling minute and 200 per UTC day. Restarts reset counters. Set provider-side spending limits.
- Each process protects one site and forwards HTTP/1.1 to one origin. The default body limit is 1 MiB and the timeout is 15 seconds. Plan separate handling for WebSockets and long-lived streams.
- Aegis operates at the HTTP layer. Keep direct origin and database access restricted. Upstream link saturation needs separate protection.

</details>

## Site checks

### Vulnerability reports and configuration errors

Enable repository checks to inspect a read-only copy of the code you deploy. Aegis can also import existing SARIF reports from source and server scanners. The optional AI reviewer suggests what to investigate first. Your team verifies and applies fixes.

<a href="docs/images/site-findings.svg">
  <picture>
    <source media="(max-width: 640px)" srcset="docs/images/site-findings-mobile.svg">
    <img width="100%" src="docs/images/site-findings.svg" alt="A sample site check found three local configuration and dependency issues and imported two scanner findings via SARIF. The model received only counts by category and severity. A controlled reply prioritized the database. Removing the published port from the sample Compose file reduced the count from five to four. The live deployment still needs verification.">
  </picture>
</a>

[Enable repository checks and SARIF imports](OPERATIONS.md#repository-checks) · [Configure the repository reviewer](AGENTS-GUIDE.md#configure-the-roles)

## Benchmarks

### Request throughput

<a href="docs/images/throughput.svg">
  <picture>
    <source media="(max-width: 640px)" srcset="docs/images/throughput-mobile.svg">
    <img width="100%" src="docs/images/throughput.svg" alt="Loopback medians in requests per second across five runs. Autonomous profile 39,551, local rules with history 38,595, local rules alone 40,282. The ranges overlap. All 495,434 timed autonomous reads succeeded with zero provider calls. Model latency, TLS and Nginx are excluded.">
  </picture>
</a>

### Enforcement and recovery

<a href="docs/images/verification.svg">
  <picture>
    <source media="(max-width: 640px)" srcset="docs/images/verification-mobile.svg">
    <img width="100%" src="docs/images/verification.svg" alt="A paced session received HTTP 429 without reaching the application. A separate session at the same IP received 200. Retrying after two seconds succeeded. An untrusted certificate prevented provider HTTP calls, all three login runs passed and 38 of 38 decisions matched across 28 offline replay schedules.">
  </picture>
</a>

## Guides

[Deployment and rollback](deploy/README.md) · [Operations](OPERATIONS.md) · [AI reviewers](AGENTS-GUIDE.md) · [Incidents](INTELLIGENCE.md) · [Policy simulation](simulation.md) · [Multiple instances](COORDINATION.md)

For issues and pull requests, include the platform, version, sanitized configuration and expected behavior. Keep credentials and private traffic out of reports. Tests and benchmarks are maintained separately.

---

Developed and maintained by [**vurzumm**](https://github.com/Animus-exe) · [MIT license](LICENSE) · [Third-party notices](licenses/)
