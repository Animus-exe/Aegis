![Aegis — Autonomous AI protection for websites and APIs](docs/images/aegis.svg)

<p align="center">
  <strong><a href="#install">Install</a></strong> &nbsp;·&nbsp;
  <a href="#dashboard">Dashboard</a> &nbsp;·&nbsp;
  <a href="#how-protection-works">How it works</a> &nbsp;·&nbsp;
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

| Stage | What happens |
| --- | --- |
| **Check locally** | Aegis checks paths, methods, credentials, size limits and capacity. [Strict policies](OPERATIONS.md#tune-a-route-policy) add input contracts and shared budgets. |
| **Review in the background** | The provider receives a fixed prompt and numeric summaries. URLs, addresses, headers, cookies, credentials and request bodies stay out of prompts. |
| **Pace a session** | The automatic profile requires corroborating evidence, at least eight suspicious signals and a model confidence score of at least 90/100. A qualifying decision allows one request every two seconds for 20 seconds. |
| **Recover automatically** | Three early retries and another qualifying review can trigger a 60-second cooldown. Early requests receive HTTP 429 and `Retry-After`. Restrictions expire automatically. |

Local controls continue during provider outages. Only the traffic reviewer can affect admission. The model cannot grant access, execute commands or edit your policy.

<details>
<summary><strong>Session scope, call budgets and deployment limits</strong></summary>

- The signed `__Host-aegis-visit` cookie lasts 15 minutes. Issuance sets `Cache-Control: private, no-store`. A restriction can affect valid requests in that session on the same route. Without the cookie, default address-based AI limits apply only to existing violations. Local IP and site budgets can still affect multiple visitors.
- The guided profile keeps 30 days of aggregate history. All reviewers share a default per-process budget of six calls per rolling minute and 200 per UTC day. Restarts reset counters. Set provider-side spending limits.
- Each process protects one site and forwards HTTP/1.1 to one origin. The default body limit is 1 MiB and the timeout is 15 seconds. Plan separate handling for WebSockets and long-lived streams.
- Aegis operates at the HTTP layer. Keep direct origin and database access restricted. Upstream link saturation needs separate protection.

</details>

## Benchmarks

**39,551 requests/s** median with the autonomous profile enabled. All **495,434** timed requests reached the application successfully. Clean reads used an established signed session and triggered zero provider calls.

| Profile | Median requests/s | Range over five runs |
| --- | ---: | ---: |
| Automatic protection, signed session and history | **39,551** | 37,260–43,617 |
| Local rules and history | 38,595 | 37,057–39,984 |
| Local rules | 40,282 | 39,236–41,166 |

<details>
<summary><strong>Measurement conditions and recovery checks</strong></summary>

Aegis 0.19.0 ran on an Apple M5 with macOS ARM64 and Go 1.26.12. Four workers requested `GET /catalog/items?page=1` over two loopback HTTP/1.1 hops using persistent connections and a two-byte response. Each run targeted two seconds. The rate and concurrency ceilings were raised. The ranges overlap. Measurements exclude Nginx, TLS, network distance, inference, initial cookie issuance and final history flush.

- A controlled provider response led to pacing for one signed session. A second session on the same IP received 200. The paced session recovered after two seconds.
- An untrusted provider certificate stopped the HTTP call. Local method restrictions and private-route checks stayed active.
- Three HTTPS runs preserved form login, session isolation, bearer authentication, redirects and logout.
- An offline replay reproduced all 38 recorded decisions across 28 traffic schedules. This checks consistency. Provider accuracy and response times depend on the workload.

The HTTPS checks used local applications. The trusted macOS provider case used a temporary certificate root in a separate process. The unchanged release binary handled the untrusted certificate and login checks.

</details>

## Guides

[Deployment and rollback](deploy/README.md) · [Operations](OPERATIONS.md) · [AI reviewers](AGENTS-GUIDE.md) · [Incidents](INTELLIGENCE.md) · [Policy simulation](simulation.md) · [Multiple instances](COORDINATION.md)

For issues and pull requests, include the platform, version, sanitized configuration and expected behavior. Keep credentials and private traffic out of reports. Tests and benchmarks are maintained separately.

---

Developed and maintained by [**vurzumm**](https://github.com/Animus-exe) · [MIT license](LICENSE) · [Third-party notices](licenses/)
