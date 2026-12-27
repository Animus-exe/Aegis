# Monitor a site, servers and databases

Use **Dashboard → Live activity** to follow a source across web visits, SSH and Windows logons, network connections and database operations. **Incidents** shows longer-term evidence, learned baselines, severity and next steps. Both work with AI disabled. Leave the `ai` block out, as in the [example configuration](../deploy/monitor.example.json). The dashboard requires a local sign-in token. No AI provider or API key is needed for monitoring, grouping, guidance, baselines or incident review.

## Start with passive logs

With `--server --logs-only`, Aegis opens just the authenticated loopback dashboard. Keep the current web server, firewall and database routes unchanged. The reader follows local files and needs no database password. It cannot block a request, open a database session, or see an event that never reaches its inputs.

1. Copy [monitor.example.json](../deploy/monitor.example.json) to a private configuration file. Replace the site origin, instance ID and paths. Keep the usual server profile fields for validation. The upstream address is unused in logs-only mode. Remove any inputs you do not have. Give each host or database a distinct, non-sensitive input ID.
2. Give the service read access to the selected log files and traversal access to their parent directories. Prefer dedicated filtered feeds. Secure the original logs separately since they may contain addresses, usernames, SQL and credentials. Keep the history directory service-owned with mode `0700`. See [Linux installation](../deploy/README.md) for the account and service layout.
3. Generate the dashboard token once in a trusted terminal. Store it in your password manager. Skip generation when reusing an existing dashboard token. The following example assumes the `aegis` account, private `/etc/aegis` directory and software under `/opt/aegis` already exist.

```sh
sudo install -d -o aegis -g aegis -m 0700 /var/lib/aegis
sudo /opt/aegis/aegis --dashboard-token /etc/aegis/dashboard.token
sudo chown root:aegis /etc/aegis/dashboard.token
sudo chmod 0640 /etc/aegis/dashboard.token
sudo -u aegis /opt/aegis/aegis --check-server --logs-only /etc/aegis/config.json
sudo -u aegis /opt/aegis/aegis --server --logs-only /etc/aegis/config.json
```

For systemd, set both `ExecStartPre` and `ExecStart` to include `--logs-only` in a dedicated monitoring unit or drop-in. The [stock unit](../deploy/aegis.service) starts the inline proxy. Use a separate instance and dashboard port if a proxy already runs on this machine. Never switch a required inline proxy to logs-only while your web server still depends on its port.

From your workstation, forward the private dashboard with `ssh -N -L 8788:127.0.0.1:8788 user@your-server`. Open [the dashboard](http://127.0.0.1:8788/) on the workstation and sign in. Keep port 8788 off public routes. Check that every expected input says **following** and that its parsed count increases during normal use. An offline config check validates the settings and credentials. File availability and the last parsed event are runtime checks.

### Working with live events

- In **Logs only**, the overview counts site, server and database events in the live window. **Known sources** opens the source breakdown. **Flagged events** opens the same view filtered to events with a review signal. The request chart uses web access records only. **Log inputs** shows each reader's status and the number of lines it parsed since startup.
- **Security assessment** includes monitored activity from the last five minutes. Web sign-in refusals and explicit login failures are separate counts. An application or firewall decision never counts as a block by Aegis. Check input availability and any warnings about missing history before drawing conclusions from low counts.
- Choose **Site**, **Server** or **Database**. Narrow the results with **Flagged**, **Logins**, **Admin**, **ARTEX** or **Exports**. Click a source in the breakdown, event table or event details to open its timeline. Use **Clear** to return to all activity. Pausing freezes the display while collection continues.
- **Activity breakdown** groups the entire selection by source, route, target, input, activity, HTTP status, HTTP method, login outcome, network port, client label, review signal, severity or reason. Each row shows the count, share, known sources (or inputs when grouping by source), flagged and high counts, and first and last observation. Use **Next groups** for more than five groups. The event log pages independently.
- Select a group other than a known source to narrow the log, then switch the grouping to investigate another field. Select a severity count to isolate that level. Remove individual filters with ×. Area buttons preserve search and group filters and reset the quick filter. Choose **Details** for an event's timestamp, available evidence and local guidance.
- Sign-in visits and HTTP refusals are separate from explicit login successes and failures. A successful page response cannot confirm authentication. Unavailable sources contribute events but do not increase the known-source count. Reported rows and bytes sum the supplied counts across matching records. Multiple audit records can refer to one operation.
- The chart, source counts, activity breakdown and filter totals use the most recent 512 events within 15 minutes. A busy site can replace entries sooner. The private status API exposes the same view as `traffic.entries` and input health as `traffic.inputs`. Times reflect when Aegis processed each record. A backlog can distort timing and create bursts. Check the original audit timestamps before acting.
- The default view uses temporary source IDs. The example explicitly sets `dashboard.traffic.showIPs` to `true` to show normalized IPs to authenticated dashboard and API clients. Limit access to the token and any scripts that save responses. IPs can identify shared gateways. Check trusted-proxy configuration before interpreting an address.
- Aegis keeps fixed event labels, route/input IDs, response status, numeric sizes and optional IPs in the live view. It discards arbitrary paths, query values, request bodies, usernames, passwords, raw user agents, headers and SQL. Configure named routes for paths you need to distinguish. Recognized targets such as `/admin` use fixed labels even under a catch-all route.
- An ARTEX label is a self-reported indicator. On the proxy Aegis can also check specific header names. Access-log detection uses only the available user agent. A match cannot establish who ran the client. Unlabelled tools can go undetected.
- The live buffer clears on restart. Unchanged inputs, history path, retention, visibility, thresholds and dashboard credentials allow hot reload to preserve it. The [incident history](INTELLIGENCE.md) keeps aggregate evidence without IPs. A separate, optional IP archive retains address-level records.

### Save and search 30 days of IP history

The [monitoring example](../deploy/monitor.example.json) enables local history. To enable it on another installation, add the following fields to the existing `dashboard.traffic` object alongside your `inputs`.

```json
{
  "showIPs": true,
  "historyFile": "/var/lib/aegis/traffic.sqlite"
}
```

Use a dedicated absolute filename on a local disk. The parent directory must already exist, be owned by the service and have mode `0700`. The service creates a private `0600` SQLite database. Give each site a separate file, including its SQLite sidecars. The database contains readable IP addresses. Protect the disk, backups, service account and dashboard credentials accordingly. No database server, AI account or network lookup is needed.

1. Check the config, then start or reload Aegis. **Local IP history** shows the number of records saved since startup and any missed writes. History starts when recording is enabled. Aegis does not import logs from before startup.
2. Select any source or type a full IPv4 or IPv6 address into **Search activity** and press Enter. The **30-day IP history** lookup also finds addresses absent from the live table. It uses exact normalized matches. **Live only** switches back to the in-memory window.
3. A visit starts at the first retained event or after at least 30 minutes without activity from that address across all inputs. Returns are visits after the first one. The active-day selector shows event totals, visit starts and flagged counts by UTC date. Use it to inspect an individual day. Timeline rows use browser time and **Details** includes the UTC timestamp.
4. The summary includes all saved events for this IP during the rolling 30 days. Filters apply to the event list. Pages contain up to 30 events. Later pages hold the latest record ID from the first page so new writes cannot shift the list. Return to the first page to resume live updates.

**Details** explains the observed action, review signal and next check. Depending on the input, evidence can include the public route prefix, HTTP version and outcome, elapsed time, response bytes, query presence, ARTEX indicator, client port and SSH method, Windows event ID and logon type, network port, SQL command family, result code and reported volume. Configured public paths and fixed targets are labels. Arbitrary path suffixes, credential values, usernames, raw headers, request bodies and SQL text are discarded. Treat an export statement as an attempt until a trusted input reports completion. A source address alone cannot establish which account or person acted.

Only records with a usable IP are saved. Times reflect when Aegis processed each event. The archive is separate from shared incident state and notification data. Events are batched locally, normally every 200 ms, and flushed during orderly shutdown. An abrupt termination can lose pending records. Input outages, full disks and proxy queue saturation can leave gaps. The live panel warns of missed writes. Check storage usage on busy sites. Search excludes expired rows immediately. Aegis removes expired rows on startup and every ten minutes while running. SQLite can reuse freed space without shrinking the file. Removing `historyFile` stops writes and cleanup and leaves the existing database on disk. Omit the field for an in-memory timeline.

### Browse all saved IPs

Open **IP history** from the dashboard navigation. This section appears when `showIPs` and `historyFile` are enabled. It includes every IP with a recorded event in the rolling 30-day window, including IPs absent from the live feed. Select any IP to open its timeline.

- **Most returns** lists the three addresses with the most visits after their first visit. Ties favor more active UTC days. Site, server and database activity from the same IP all count toward the 30-minute inactivity window.
- **Most flagged activity** ranks addresses by the number of events with low, medium or high severity. High-severity counts break ties. Choose **IPs with high severity** to rank by high-severity events first. The most common flag shows the leading reason by frequency. Check the timeline to see the other reasons and the original outcomes.
- **IP directory** lists ten addresses per page. A complete IPv4 or IPv6 address matches exactly after normalization. A partial address searches the stored text. For example, `192.0.2.1` selects only that IP, while `192.0.2.` also finds `192.0.2.10`. The two rankings and the group counts always describe the entire archive window. The table and its page count follow the filters. Use **Refresh** to get the latest records and return to page one.

The visible first page checks for updates about once a minute. Later pages hold their snapshot as new events arrive. A renewed or expired snapshot restarts browsing at page one. Aegis builds a short-lived summary in memory on demand, with one row per recorded IP. The snapshot expires after five minutes. A large archive can take longer to read. IPs may represent shared networks, application servers or automated jobs. Verify unexpected activity in the timeline and the original logs.

For API access, use the authenticated same-origin `POST /api/traffic/sources` with the current `viewId` and the same browser session protections as the timeline. Optional fields are `filter` (all, returning, flagged, high), `order` (flagged, high, returns, days, last, events), `search` and `offset`. Reuse the returned `snapshot` and increment `offset` by `pageSize` for subsequent pages. HTTP 202 indicates that the scan is still running. Repeat with the provided snapshot. On HTTP 409, get the current view ID and start again without a snapshot or offset.

### Investigate a source

**Source timeline** shows all retained events with the same normalized IP or temporary source ID across inputs, independent of your current search, page and filters. You can also type a complete address or temporary ID into **Search activity** and press Enter. Unavailable addresses cannot be linked.

- Review **Routes visited** for route IDs, recognized targets, methods, response codes and counts. Use **Why flagged** to isolate the main review signal on each flagged event. Select an area, route or signal to narrow the timeline. **Oldest first** shows the sequence from the first retained event. To continue past 30 rows, choose **Next events** in saved history or **Show more events** in the live view.
- Check the explanation under each flagged event and open **Details** for the UTC time, input, evidence and next steps. Sign-in page refusal counts include **all sources** on that page and input. Server and database login failure counts cover this source on one input. A proxy, shared network or application server may represent many users. A database log can show the application host even when a browser initiated the work. Aegis does not infer links between different addresses.
- **Close** restores your existing selection. **Filter live log to this source** replaces the live filters with an exact match. When dashboard updates are paused, the timeline uses the frozen live snapshot only. Resume updates to query the archive.

By default both views share the same 512-event, 15-minute in-memory buffer. For a longer investigation window, set both limits in the existing `dashboard.traffic` object. For example, add `"timelineCapacity": 8192` and `"timelineMinutes": 60`. The capacity is shared across **all** sources and can range from 512 to 16,384 events. The age limit can range from 15 to 1,440 minutes. The first limit reached removes older entries. Larger limits use more RAM and retain addresses longer if IP display is on. Changes take effect on reload and start an empty buffer. The regular live dashboard and breakdown still cover 512 events and 15 minutes.

The private dashboard accepts an authenticated, same-origin `POST /api/traffic/source` with JSON fields `source` and `viewId` from the current `traffic` snapshot. Browser sessions also require the usual CSRF header. The default response includes the normalized source, live entries and whether the shared buffer has wrapped. With the archive enabled, add `"history":true` for persisted events, visits, returns, active days, route and signal counts and first and last observations. The response includes `matches`, `offset` and `through`. To continue, increment `offset` by 30 and pass the returned `through` ID. Use `oldest:true` to reverse the order. The filter `key` accepts `all`, `web`, `server`, `database`, `flagged`, or a `route`, `signal` or UTC `day` with its corresponding `value`. A new buffer invalidates earlier view IDs. Source selections stay out of the URL and browser storage.

### Check the status API

The authenticated `/api/status` response includes `traffic.breakdown` for the same retained events as `traffic.entries`, before browser filters. Use `retained`, `knownSources`, `unknownSourceEvents` and `flagged` for overview totals. Compare `byArea`, `bySeverity`, `byInput`, `byAction`, `byLogin`, `byRoute`, `byTarget`, `byMethod`, `byStatus`, `byPort`, `byFamily`, `bySignal` and `byReason` for details. Optional fields count only records where the field exists. The browser also shows an unspecified group so every matching event is accounted for. The separate `traffic.total` counts all events seen since the live buffer started.

To verify a local-only configuration, look for `ai.action` and `ai.health` equal to `off`, `ai.callsToday` equal to zero and `providerSettings.connected` equal to false.

## Connect inputs

Configure up to 16 entries in `dashboard.traffic.inputs`, each with a unique `id`, a supported `format` and an absolute `file` path. Use a local regular file per input. The reader starts at the end of existing files, polls each second, follows rotation and detected truncation, and skips malformed, unsupported or oversized records. It reads up to 512 KiB per poll per input and accepts newline-terminated records up to 64 KiB. The final path cannot be a symlink. The dashboard shows ignored records, unavailable files and backlogs.

An orderly stop performs one final bounded poll per input before flushing the IP archive. Records written during downtime, incomplete lines, a backlog beyond the final poll, rapid rotations or intervals without log access can still leave gaps. Keep the original audit trail.

| Format | Expected records |
| --- | --- |
| `caddy` | One JSON access event per line with `status`, `request.method`, `request.uri`, `request.client_ip` or `request.remote_ip`, and optional `request.headers.User-Agent` array. Use a trusted client address from the edge. |
| `web` | Normalized JSON lines from other web servers. Include path, method, numeric status, source IP and optional user agent. |
| `network` | Inbound firewall or flow records converted to the JSON form below. Use `tcp` or `udp`, destination port 1–65535 and event `connect`, `accepted` or `denied`. A port hit alone does not establish a login or database query. |
| `ssh` | Plain OpenSSH `sshd` or `sshd-session` accepted and failed authentication lines with a source IP and port. Feed an auth log or a filtered copy of the journal. |
| `windows` | Normalized Security log events for successful and failed logons. Missing IPs stay unavailable. |
| `postgresql` | PostgreSQL JSON logs with English connection and statement messages or a statement field. Authentication errors, reads, writes, schema operations, COPY exports and dump-client labels are classified when present. |
| `mysql` | MySQL audit JSON with one complete object per line. Supports connection, general and table_access records and available query statistics. Convert multiline arrays or encrypted files upstream. |
| `database` | Structured database or backup events for other engines or existing audit pipelines. Give each database a separate feed when you need per-database attribution. |

The following examples show individual records for the matching input formats. Keep each format in a separate file.

```jsonl
{"ip":"192.0.2.20","path":"/admin","method":"GET","status":404,"userAgent":"ExampleBrowser/1.0"}
{"ip":"192.0.2.20","protocol":"tcp","port":22,"event":"accepted"}
{"EventID":4625,"IPAddress":"192.0.2.20","LogonType":10}
{"event":"read","ip":"192.0.2.21","rows":18,"bytes":3456,"outcome":"success"}
{"event":"dump_completed","outcome":"success"}
```

### Windows logons

On the Windows host, supply a private pre-created output file. Run [export-windows-logons.ps1](../deploy/export-windows-logons.ps1) under an account permitted to read the Security log. It follows new events and writes only the event number, numeric logon type and optional IP. Use an existing secured log forwarder to copy those lines to the local file Aegis reads. Verify that logon auditing is enabled for the outcomes you need. See [Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent), [event 4624](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624) and [event 4625](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625).

```powershell
.\export-windows-logons.ps1 -OutputFile 'C:\Aegis\logons.jsonl'
```

### Database coverage

Use audit feeds with the operations you need. Connection-only logging cannot reveal reads and exports. Statement logging can contain sensitive values and add load. Prefer normalized records where possible. Review your engine's [PostgreSQL JSON logging](https://www.postgresql.org/docs/current/runtime-config-logging.html) or [MySQL audit format](https://dev.mysql.com/doc/refman/8.4/en/audit-log-file-formats.html).

The normalized `event` values are `connect`, `disconnect`, `login_failed`, `login_success`, `statement`, `read`, `write`, `schema`, `export` and `dump_completed`. Optional `rows` and `bytes` must be nonnegative integers. Set `outcome` to `success` or `failed` when known. Aegis accepts `dump_completed` only with `outcome: "success"` from a trusted producer.

**Exports** includes possible exports, failed export attempts, dump-client labels and large results. Aegis flags recognized export commands such as [COPY TO](https://www.postgresql.org/docs/current/sql-copy.html), successful dump reports, or a read or statement reporting at least 10,000 rows or 10 MiB. A failed operation cannot trigger the large-result rule. Routine backups can trigger alerts. Verify the account, destination, result and backup schedule in the source system. SQL classification is heuristic. It cannot detect every query shape, a series of small reads, unlogged activity or an offline copy of a database file. An export command alone cannot prove data was transferred.

## Monitor inline

To keep forwarding through Aegis, set `"mode":"monitor"` or force it with `--server --monitor-only`. Use the matching `--check-server --monitor-only` first. The flag remains in force on reload. For a single route under enforcement, set `"monitorOnly":true` on that public route. Keep separate private routes for protected resources. Remove any web log input duplicating requests you already proxy.

Inline monitoring forwards public policy matches, including rate, client, denied-prefix and contract matches. Ensure the application protects sensitive paths independently before enabling it. Routing, allowed methods, gateway authentication, unapproved public database responses, reserved decoys, request validity, size and hard site capacity checks still apply. Strict public contracts, guarded decoys and anonymous challenges can require enforcement. For observation with zero effect on delivery, use the logs-only startup command.

## Review route activity

Use [the mixed failure rule](OPERATIONS.md#mixed-failures-on-a-public-route) on public prefixes. Check `routeLimits` for the configured route ID and compare `signals`, `observed` and `rejected`. These counters use fixed codes and omit paths, IPs, cookies, bodies and credentials. Separate traffic logging settings still apply.

| Code | What to check |
| --- | --- |
| `route_activity` | Both failure categories reached the route threshold. Check expired logins, missing assets and broken links before tightening policy. |
| `route_activity_pacing` | A retry arrived early. A real refusal returns 429 and the remaining wait. |
| `route_activity_cooldown` | A short restriction followed continued failures or early retries. A real refusal returns 429. |
| `route_activity_table_full` | A failure history or clean visitor record could not fit. Check client volume and available memory before increasing `maxTrackedClients`. |

Sandbox records only the first projected enforcement reason on each forwarded request. Ending a preview discards its influence on live route limits. Compatible saved counts remain available after restart. A successful reload retains process totals and compatible sandbox history, with fresh temporary histories and visitor signing keys. A rejected reload keeps the active guard. Logs-only mode has no proxy listener.

**Roll back one route.** Set `"routeActivity":"off"` on the affected public prefix. Validate with `aegis --check-server` using the active profile and configuration path, then [reload](#reload-and-health). Confirm acceptance in the service log and repeat the [simulation](simulation.md#compare-mixed-failures). Existing limits remain in force.

**Downgrade the binary.** Before upgrading, preserve the previous executable, configuration and a consistent copy of local state including `dashboard.sandboxFile`. Keep newer history separately. Version 0.24.0 rejects the new field even when set to `off` and rejects sandbox history containing the new pacing or cooldown reasons. Validate the old binary against the old configuration and compatible state copies before switching back. A binary change requires a restart.

## Reload and health

Validate the same startup profile and send SIGHUP, or run `sudo systemctl reload aegis` with the supplied unit. Check the service log for acceptance. Invalid settings leave the old policy running. In-flight requests finish under their original policy. Wait for them to drain before another reload. Process counters continue. Temporary budgets and behavior trackers can reset. A changed dashboard token invalidates current sessions. Restart to change listeners, the public origin, timeout, site concurrency, or startup flags.

A direct loopback GET or HEAD of `http://127.0.0.1:8787/_aegis/health` returns 200 while the proxy can serve requests. Use the configured port and matching loopback Host. Public hosts, forwarding headers and query parameters receive 404. The probe bypasses traffic counts. It tests the proxy listener only. There is no proxy listener in logs-only mode.

For [Caddy active health checks](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy#active-health-checks), add the following to the Aegis upstream block. Configure fallback targets separately and preserve the site's access controls on each path.

```caddyfile
health_uri /_aegis/health
health_interval 5s
health_timeout 2s
health_status 200
health_headers {
    Host 127.0.0.1:8787
}
```

## High-severity alerts

Enable history first. Add the following top-level field only after reviewing local incident severity. Leave notifications absent to keep delivery off.

```json
{
  "notifications": {
    "mode": "high",
    "provider": "telegram",
    "chatId": "-123456",
    "secretFile": "/etc/aegis/telegram.token"
  }
}
```

Use a separate private file containing the bot token. For Slack or Discord, select `slack` or `discord`, omit `chatId` and store the provider webhook URL in the secret file. High mode sends only open, unreviewed high-severity incidents after they are committed. Messages contain a random incident ID, category, counts and response guidance. No visitor address, database name or route ID is sent. A shared delivery record suppresses repeat sends after acknowledgment. A lost acknowledgment can cause a retry. Existing configurations without a mode keep their status notifications.
