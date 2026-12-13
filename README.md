# Aegis

**Autonomous AI protection for websites and HTTP APIs.** Aegis runs between your HTTPS reverse proxy and your application. It enforces access rules on every request, asks a model to review suspicious patterns in the background, and can slow a session down or give it a temporary cooldown without waiting for an operator.

Developed and maintained by [vurzumm](https://github.com/Animus-exe).

[Deploy on Linux](deploy/README.md) · [Configure access](#choose-who-controls-access) · [Monitor protection](OPERATIONS.md#verify-autonomous-protection) · [Benchmarks](#benchmarks) · [MIT license](LICENSE)

```text
Visitor ── HTTPS ──► Nginx ──► Aegis ──► Private application
                                 │
                                 ├── Numeric summaries ──► AI provider
                                 ├── Incident history on disk
                                 └── Operator dashboard on loopback (optional)
```

## Protect your site

Each Aegis process protects one site. The supported layout uses a trusted Nginx server on the same host, an existing HTTPS domain and a private application. The [installation guide](deploy/README.md) covers the service account, API key, systemd unit, Nginx settings, verification and rollback.

Build **Aegis 0.19.0** with Go 1.26.12 or later from the source root.

```sh
go mod download
go mod verify
CGO_ENABLED=0 go build -trimpath -buildvcs=false -o aegis .
./aegis --version
./aegis --init-autonomous --help
```

For an application that already handles sign-in and authorization, generate an enforcing configuration. Replace the example origins and enter a model ID available to your provider account. The prompt asks for the **model name only**. Keep the key in a separate file on the server.

```sh
umask 077
printf 'OpenAI API model ID: '
read -r model
config_dir="$(mktemp -d)" &&
./aegis --init-autonomous \
  --public https://site.example --upstream http://127.0.0.1:8080 \
  --app-auth --provider openai --model "$model" \
  > "$config_dir/config.json" &&
printf 'Review %s/config.json before installation.\n' "$config_dir"
```

Generation is offline. It leaves the running site unchanged. [Install the configuration and connect Nginx](deploy/README.md#provision-the-provider-key) to put requests through Aegis. Keep the application unreachable from the public network. To stage the rollout, add `--observe` before the output redirection. It keeps local enforcement active and records AI recommendations without applying them. Both modes can incur provider charges once running.

### Choose who controls access

| Choice | Use when | What happens |
| --- | --- | --- |
| `--app-auth` | The application already protects every sensitive route | Aegis allows common methods across the site subject to local controls. The application remains responsible for login, roles and record access. |
| `--policy /absolute/routes.json` | You can enumerate all allowed routes and inputs | Aegis rejects unlisted paths. Add `--gateway-token /new/absolute/file` for private routes that use a separate gateway credential. |
| `--init-private` | Every route requires a gateway credential | This separate initializer creates a private-only policy with local enforcement. Automatic AI traffic limits require a public route. |

**Never use `--app-auth` to expose an internal service that trusts every incoming request.** Aegis cannot infer which records or operations belong to a user. The [mixed-site walkthrough](deploy/README.md#strict-route-policy) shows how to add a private route alongside public pages and assets.

## What Aegis does automatically

1. **Check the request locally.** Enforce path rules, credentials, methods, size limits and capacity. Use a strict policy for query and JSON validation, route-specific limits and shared budgets.
2. **Review patterns in the background.** Repeated violations, access denials or pressure can trigger a review. The model receives a fixed prompt and numeric summaries. Request bodies, URLs, cookies, addresses and credentials stay out of the prompt. Requests continue through local checks while the model responds.
3. **Apply a bounded response.** The generated profile requires local corroboration, at least eight suspicious signals and model confidence of at least 90 out of 100. A qualifying decision allows one request every two seconds for 20 seconds. Three early retries and a second qualifying review can trigger a 60-second cooldown. Early requests receive HTTP 429 with `Retry-After`. Limits expire automatically.
4. **Keep an incident history.** Aegis groups related events, learns traffic baselines and retains aggregate incident history for 30 days by default. The incident reviewer advises the operator. Only traffic decisions can change admission.

The default AI scope is a signed visitor session on a public route. A limit can affect valid requests in that session. Without a returned cookie, address-based AI limits apply only to requests that already violate policy. Local IP and site budgets can still affect other visitors. Ordinary successful reading alone does not trigger traffic review in this profile.

If the provider fails or reaches a budget, local rules and existing time-limited restrictions continue. The model cannot grant access, execute commands, edit policy or issue permanent bans.

## Verify and operate

With the [service files installed](deploy/README.md), run these commands as the service user.

```sh
sudo -u aegis /opt/aegis/aegis --check-server /etc/aegis/config.json
sudo -u aegis /opt/aegis/aegis --incidents /etc/aegis/config.json
```

The first checks configuration and local credentials offline. The second reads committed history. Use [the explicit provider check](deploy/README.md#verify-model-access) to verify account access and response format. Check the dashboard or `protectionHealth` in the service journal to confirm a fresh traffic review. A quiet site can show **Unverified** while local controls are active.

| Guide | Use it to |
| --- | --- |
| [Operations](OPERATIONS.md) | Tune routes and budgets, open the dashboard, manage keys and roll back automatic action |
| [AI reviewers](AGENTS-GUIDE.md) | Select providers and models, separate traffic actions from incident and repository advice |
| [Incident history](INTELLIGENCE.md) | Inspect evidence, confirm findings, correct false positives and manage retention |
| [Policy simulation](simulation.md) | Compare proposed changes against synthetic visits offline |
| [Multiple instances](COORDINATION.md) | Share history, detect policy drift and recover from coordinator outages |

## Deployment limits

- Aegis forwards HTTP/1.1 to one origin. The defaults are a 1 MiB buffered request body and a 15-second timeout. It rejects protocol upgrades, CONNECT and trailers. Plan separately for WebSockets and long-lived streams.
- The signed `__Host-aegis-visit` cookie lasts 15 minutes. Issuance sets `Cache-Control: private, no-store`. Verify caching, redirects, authentication and write operations before cutover.
- Restrict access to the origin and loopback listeners. Aegis operates at the HTTP layer. It cannot absorb upstream link saturation, repair application vulnerabilities or secure direct database connections.

## Benchmarks

**Aegis 0.19.0 forwarded all 495,434 timed requests with the autonomous profile enabled.** These clean requests used an established signed session, active AI workers and on-disk history. They triggered zero provider calls.

| Configuration | Median requests/s | Range over five runs | Successful requests |
| --- | ---: | ---: | ---: |
| Autonomous protection with signed session and history | 39,551 | 37,260–43,617 | 495,434 |
| Server starter with history | 38,595 | 37,057–39,984 | 487,143 |
| Server starter with local rules | 40,282 | 39,236–41,166 | 488,958 |

Measured on an Apple M5 running macOS ARM64 and Go 1.26.12. Four workers repeatedly requested `GET /catalog/items?page=1` over two loopback HTTP/1.1 hops with connection reuse and a two-byte response. Each run targeted two seconds. We raised the rate and concurrency ceilings. The ranges overlap. These figures describe clean forwarding and exclude Nginx, TLS, network distance, model latency, initial cookie issuance and the final history flush. Measure your application with representative traffic before setting limits.

### Enforcement and recovery

- **Session isolation.** With a controlled HTTPS provider, eight corroborated signals led to automatic pacing. A later read received 429 without reaching the application. A second session on the same IP received 200. The paced session received 200 after the two-second retry interval.
- **Provider failure.** When the provider presented an untrusted certificate, Aegis sent zero HTTP requests to it. Local method and private-route checks remained active.
- **Existing login.** Three HTTPS runs preserved form login, account isolation, bearer authentication, public redirects and logout.
- **Recorded AI decisions.** An offline replay of responses from an earlier live model evaluation reproduced all 38 decisions across 28 traffic schedules. The replay checks consistency. Model accuracy and response times depend on the provider and workload.

The HTTPS checks used local applications. On macOS the trusted provider case used a test-only certificate root in a separate process. The release binary performed the untrusted certificate and login checks.

## Contributing

Aegis is under active development. For a bug report or pull request, include your Go version, platform, a minimal sanitized configuration and the expected and observed behavior. Keep credentials and private traffic out of examples. Regression tests and benchmarks run separately from this source distribution.

[MIT license](LICENSE) · [Third-party notices](licenses/)
