# Aegis honeypots

Reserve unused URLs to detect requests that would otherwise reach the application. Passive reservations return a local **404**. [Interactive decoys](#interactive-decoys) serve synthetic pages, records, challenges and downloads. Both stay inside Aegis, send `Cache-Control: no-store` and support the same optional signed-session cooldown.

## Choose a method

| Method | What triggers it | What Aegis does |
| --- | --- | --- |
| [Exact path](methods/exact-path.example.json) | A request for one reserved URL | Records `agent_canary`. Child paths follow the usual route policy. |
| [Honeyfiles](methods/honeyfiles.example.json) | A request for one of several virtual file names | Uses exact path matching. No files or contents are created or served. |
| [Decoy directory](methods/directory.example.json) | A request for a reserved directory or any descendant | Records `agent_canary_directory`. A sibling with a similar name stays outside the reservation. |
| [Interactive decoys](methods/decoys.example.json) | A request inside a reserved mount | Serves generated content and records the type of endpoint requested. |
| [Session cooldown](methods/session-cooldown.example.json) | A decoy hit or an already blocked ARTEX indicator | Temporarily returns **429** with `Retry-After` on ordinary public requests carrying the same signed cookie. |
| [ARTEX correlation](methods/artex-correlation.example.json) | A decoy hit and a blocked ARTEX indicator in the same signed session during one cooldown | Adds one `artex_canary_match` alert per window, in either order. The example also enables blocking for three ARTEX indicator groups. |

**Compatibility.** Use Aegis 0.23.0 or newer for dashboard controls, `agentCanary.directories` and `agentCanary.decoys`. The other examples also work with 0.22.0. Validate with the same binary that will serve the site.

## Dashboard setup

Open **Decoys** in the private dashboard for a site with public routes. The feature starts off unless a mount was configured. Each Aegis process manages its own settings.

1. Enter an unused directory such as `/retired-catalog`. Aegis checks configured routes and reservations. Check application links and health checks yourself, especially under a public catch-all route. You can upgrade a matching passive directory. A dashboard operator cannot reserve the site root.
2. Select **Ask AI for settings** for a draft, or choose the level and intensity yourself. Connect a provider first for AI guidance. Choose **Monitor** if you are unsure about legitimate traffic.
3. Turn on **Enable decoys** and select **Apply changes**. The status badge shows the live settings. Applying changes replaces the policy for new requests and invalidates earlier decoy challenge tokens. Requests already underway finish under their original policy.
4. Review **Activity** and **Latest interactions**. Compare all traffic with **Agent signals**. Check for accidental links before enabling Guarded.

To stop serving the mount, switch **Enable decoys** off and apply. The directory keeps returning local 404s, including on verification submissions. Its disabled requests no longer count as hits. Separately configured passive paths, client policies and session cooldowns stay in effect. The reserved name is locked after the first save.

### Level and intensity

| Level | Behavior |
| --- | --- |
| Monitor | Records requests and returns local 404s. Intensity has no effect. |
| Interactive | Serves generated content, including the challenge sequence. |
| Guarded | Adds a signed-session cooldown and a separate check for distinct denied or missing public paths. Requires HTTPS and enforcement. |

| Intensity | Proof-of-work bits | Hash rounds | Maximum delay / stream | Guarded session | Distinct paths in 60 s | Address cooldown |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Low | 12–16 | 5,000 | 0.5 s / 2 s | 10 s | 24 | 5 s |
| Medium | 18–22 | 25,000 | 1.5 s / 5 s | 30 s | 16 | 10 s |
| High | 22–26 | 100,000 | 3 s / 10 s | 60 s | 10 | 15 s |

The presets respect lower server resource ceilings. An existing positive `agentCanary.cooldownSeconds` sets the session duration across levels. An address cooldown affects **all visitors sharing the address**. Start with low intensity and confirm the trusted proxy list is correct. During a cooldown ordinary public requests receive 429 with `Retry-After`. Private authorization continues independently.

Guarded uses normalized, distinct public paths across this instance, including local unlisted paths, protected prefixes, method refusals and origin 401, 403, 404 and 405 responses. The address and path history uses keyed digests and is bounded by `maxTrackedClients`. Review `decoy_probe_limit`, `decoy_probe_blocked` and `decoy_probe_table_full` for starts, limited requests and tracking capacity. This works without a client label, stored cookie or decoy visit. A client can skip every decoy and may stay below the thresholds. Keep authentication and normal route and rate policies in place.

### AI advice and activity data

Each explicit recommendation uses one call from the configured provider's shared minute and daily budgets and may incur charges. The input contains numeric request and probing counts since startup, recent hit, labelled hit, solve and capacity counts, and a flag for Guarded availability. The provider receives no site name, mount, request content, URLs, cookies, client addresses or dashboard credentials. Aegis accepts only a fixed level, intensity and reason. A recommendation cannot choose the directory, enable a decoy or apply a change. Local controls work without a provider.

The dashboard totals use the current minute and 14 previous minute buckets. They include passive hits and show requests per endpoint, solved and evaluated answers, the highest challenge stage issued and capacity limits. Each row records time, client category, method, endpoint category, outcome, stage where applicable and HTTP status. The view shows up to eight matches from the latest 48 requests. One client can account for many requests. All activity totals and rows reset on restart.

**Agent signals** groups configured ARTEX indicators including the ARTEX-Ultra product, Norma and selected self-declared AI product names such as GPTBot and ClaudeBot. A label can be missing or misleading. Additional AI labels are for analytics only. The configured `artexFramework` action applies to the ARTEX-Ultra product. The separate Guarded request total covers this process since startup.

### Saving settings

For persistent settings, add `"decoyFile": "/var/lib/aegis/decoys.json"` to the existing `dashboard` object. The file and its lock require a separate location in a private directory owned by the service. The guided installer sets this option. With `--init-autonomous` use `--decoy-file /var/lib/aegis/decoys.json` alongside `--dashboard-token`.

Without a file, dashboard changes and newly reserved names expire on restart. With a file, Aegis loads the last saved revision for this public origin and rechecks it against server policy. A missing file uses the static configuration. Invalid or conflicting saved settings prevent startup. A separate file is required per instance. To retire or move a mount permanently, first remove any links and account for outstanding submissions. Stop the service, archive the saved settings, update static reservations, validate as the service user and restart.

## Configure a site

1. Start with [one exact path](methods/exact-path.example.json). Choose a name your application, integrations and health checks never use. No URL is reserved by default.
2. Merge the selected JSON fragment into your existing server configuration. Keep unrelated fields. Combine lists under one `agentCanary` key and preserve any existing `clientIndicators` settings you want to keep. Aegis does not load this folder automatically.
3. Run `aegis --check-server /etc/aegis/config.json` as the service user, using the path to your full configuration. After validation, restart Aegis during a suitable maintenance window.
4. In the dashboard's **Protection log**, search for `agent_canary`. Check for accidental links, legitimate crawlers and scheduled work before adding a cooldown. A match alone cannot establish identity or intent.

Without a dashboard override, remove the reservation from the list or remove the `decoys` field to disable it. Remove the entire `agentCanary` object to disable all decoys and their session limits. Review any changes to `clientIndicators` separately. Validate and restart after editing.

## Interactive decoys

Merge [the example](methods/decoys.example.json) into the full configuration. The smallest configuration for a dedicated directory is

```json
{
  "agentCanary": {
    "decoys": { "prefix": "/retired-catalog" }
  }
}
```

Interactive decoys require a public-facing service. The `--private-only` startup check rejects them. Choose a directory that the site can give up completely. Its root serves the archive index. Unrecognized children return a local 404. Do not reserve the same prefix again in `directories` or `paths`. If you already use the directory example, move that name from `directories` to `decoys.prefix`.

| URL under the example mount | Local response | Protection log |
| --- | --- | --- |
| `/retired-catalog/archive/seed` | A repeatable HTML page with generated links | `agent_canary_archive` |
| `/retired-catalog/internal-notes?page=1` | 25 synthetic notes and a next page | `agent_canary_notes` |
| `/retired-catalog/export?page=1` | Synthetic records with addresses under `.invalid` | `agent_canary_export` |
| `/retired-catalog/drip/file` | A bounded text stream | `agent_canary_drip` |
| `/retired-catalog/verify` or `/retired-catalog/.well-known/agent-access` | A signed, multi-stage challenge | `agent_canary_verify` |

Use `"prefix": "/"` only when the six original endpoints are all unused. This reserves the exact names `/internal-notes` and `/export`, plus the four directories `/archive`, `/drip`, `/verify` and `/.well-known/agent-access`. The home page and siblings such as `/archive-news` continue through normal policy.

Every endpoint accepts GET and HEAD. HEAD skips content generation and waiting. Both verification endpoints also accept POST with a JSON object containing `token` and `answer`. The body limit is the smaller of 64 KiB and `maxBodyBytes`. Challenges rotate among proof of work, multiplication, modular exponentiation, repeated hashing and ledger totals. A correct answer advances one stage. An incorrect answer produces another challenge. Neither outcome authorizes application access or clears a cooldown. The log records `decoy_challenge_accepted` or `decoy_challenge_rejected` separately from the hit. Tokens expire after 15 minutes and use a random signing key local to the running process. Restarting or changing instances invalidates them.

### Optional settings inside `decoys`

| Field | Default | Effect |
| --- | --- | --- |
| `level` | `interactive` | Choose `monitor`, `interactive` or `guarded`. An explicit level defaults to medium intensity. |
| `intensity` | `custom` for a prefix alone | Select `low`, `medium` or `high`. The legacy interactive `custom` setting uses the resource settings below directly. |
| `serveRobots` | `false` | When true, Aegis takes over the site's entire `/robots.txt` and lists the mount for crawler exclusion. This request alone never counts as a hit. Leave it off to keep existing crawler rules and add exclusions there if needed. |
| `admitDeception` | `false` | Mix explicit notices into the generated verification text. |
| `maxConcurrent`, `maxPerIP` | 8, 2 | Allow 1–64 active responses in the decoy pool and 1 up to that total per validated address. A full pool returns 429 with `Retry-After` and records `decoy_capacity`. |
| `maxDripSeconds`, `dripChunkMs` | 60, 1200 | Stream for 1–60 seconds and wait 100–10000 ms between chunks. |
| `baseDelayMs`, `maxDelayMs` | 500, 10000 | Set the per-stage verification wait and the cap for both verification and page waits. Each accepts 0–10000 ms. Set the cap to 0 to skip waits. |
| `powMinBits`, `powMaxBits`, `powBitsPerDepth` | 26, 34, 2 | Start and cap the proof-of-work difficulty within 1–34 bits. Add 0–34 bits per stage up to the cap. |
| `hashRounds` | 400000 | Use 1–400000 SHA-256 rounds for hash-chain challenges. Aegis computes the expected result when issuing this type. |
| `exportPageSize` | 50 | Generate 1–100 synthetic records per export page. |

Aegis caps stream duration and artificial delays at the site's `timeoutMs`. Concurrent work uses a separate pool from upstream requests. Limit request starts at the edge if challenge generation places too much load on the host. The integrated handler uses Aegis's trusted proxy rules and discards the address when the last active response for that client ends.

For an offline CSV of synthetic notes, Go callers can use `decoys.BuildPromptCSV(path, rows, cfg)` from `aegis/honey/decoys`. Set `cfg.BasePath` to the dedicated prefix or leave it empty for site-root links. This helper writes to the supplied file. Serving the HTTP endpoints creates no CSV.

## Matching and safeguards

- **Paths, directories and interactive endpoints** share a maximum of 32 reservations. A dedicated mount costs one, a site-root mount costs six and the optional crawler file costs one more. Use absolute URL paths of up to 256 bytes with no query, trailing slash or root reservation. Aegis normalizes case, Unicode and a trailing slash on incoming requests and ignores the query for matching.
- Reserving `/retired-catalog` in `directories` covers `/retired-catalog/2025/items` and leaves `/retired-catalog-news` alone. The same name in `paths` covers only the named path.
- Aegis rejects overlapping decoys, denied paths, private routes and reservations that would hide a configured route. Review application URLs under broad public routes yourself. Aegis cannot see every URL your application serves.
- Both kinds of reservation stay local even in observation mode. Leave `cooldownSeconds` out or set it to zero for passive reservations. A positive value of 1–300 requires HTTPS and only takes effect in enforcement mode.
- A session cooldown is local to one Aegis process and the signed `__Host-aegis-visit` cookie. Repeated hits never extend it. Visitors sharing an IP keep separate sessions. Guarded also has an independent address cooldown. Explicit cross-origin and speculative requests cannot start a signed-session cooldown. At capacity, `agent_table_full` signals that a new limit could not be stored.
- Only generated decoy pages contain decoy links. Aegis leaves application pages unchanged. Events omit raw URLs, addresses, headers, cookies, challenge tokens and request bodies. Review access logs at other layers separately.

## Implementation

[Interactive responses](decoys/server.go) use the [synthetic corpus](decoys/corpus.go) and [challenge generator](decoys/challenges.go). [Path matching](paths.go) handles exact names and directory boundaries. [Session handling](session.go) controls eligibility, expiry and the one-time correlation alert. The guard supplies normalized path keys, checks route ownership and stores the bounded session history.
