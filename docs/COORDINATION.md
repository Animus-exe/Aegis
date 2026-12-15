# Shared defensive history

Enable `intelligence` to retain incident summaries, feedback, traffic baselines and replica status across restarts. Omit the field to leave this storage off. Use one store per public site, a distinct `instance` name for each proxy and the same `publicOrigin` and `retentionDays` across replicas. Retention defaults to 30 days and accepts 1–365 days.

**Request limits remain local to each proxy.** Sharing history does not pool rate budgets, synchronize cooldowns, distribute policy changes or establish a global limit on provider calls. Keep clocks synchronized. Treat route and instance names, activity counts, timestamps and operator feedback as sensitive.

## One host

Merge the following top-level field into each proxy configuration. Use the same absolute file path and service account for all local writers.

```json
{
  "intelligence": {
    "instance": "edge-1",
    "file": "/var/lib/aegis/history.json",
    "retentionDays": 30
  }
}
```

The [systemd unit](../deploy/aegis.service) creates `/var/lib/aegis`. For a manual installation, create a private service-owned directory outside the web root.

```sh
sudo install -d -o aegis -g aegis -m 0700 /var/lib/aegis
```

Leave the history file absent on first use. An empty file fails validation. Aegis uses a separate `.lock` file, writes a private temporary file, syncs it, renames it atomically and syncs the directory. Use a local filesystem supporting these operations. Keep both files at mode `0600`. Avoid links and never replace the lock while writers are running.

## Multiple hosts

Run a dedicated coordinator on a private network with access restricted to participating proxies. One coordinator serves a single JSON document. Every holder of its bearer token can read and replace that document. Keep this endpoint off public site routes.

1. Prepare the state directory as above. Generate a new random token with the built-in token generator. Keep it separate from dashboard, application and provider credentials. Distribute this same token securely to participating hosts.

   ```sh
   sudo /opt/aegis/aegis --dashboard-token /etc/aegis/coordination.token
   sudo chown root:aegis /etc/aegis/coordination.token
   sudo chmod 0640 /etc/aegis/coordination.token
   ```

2. Save a dedicated `/etc/aegis/coordinator.json` on the coordinator host. Replace the sample IP with a specific local address and install a TLS certificate chain and key in PEM format. The certificate must cover the hostname used by clients. Use regular files and restrict the key to `0600` or `0640` with service read access.

   ```json
   {
     "listen": "10.0.0.20:8790",
     "file": "/var/lib/aegis/history.json",
     "tokenFile": "/etc/aegis/coordination.token",
     "certFile": "/etc/aegis/coordinator.crt",
     "keyFile": "/etc/aegis/coordinator.key"
   }
   ```

3. Run the coordinator under its service account. Keep it supervised separately from the HTTP proxy.

   ```sh
   sudo -u aegis /opt/aegis/aegis --coordinator /etc/aegis/coordinator.json
   ```

4. Configure each proxy with `endpoint` and `tokenFile` in place of `file`. Change the instance name on each host. The endpoint is an origin without credentials or a path. Aegis verifies the TLS certificate using system trust roots and refuses redirects.

   ```json
   {
     "intelligence": {
       "instance": "edge-2",
       "endpoint": "https://coordinator.internal:8790",
       "tokenFile": "/etc/aegis/coordination.token",
       "retentionDays": 30
     }
   }
   ```

For a local coordinator, use `127.0.0.1:8790` as the listener and `http://127.0.0.1:8790` as the endpoint. Omitting both TLS files is allowed only on literal loopback. If an internal TLS terminator handles HTTPS, forward only `GET` and `PUT` on `/v1/state`. Preserve `Authorization`, `ETag`, `If-Match`, response codes and the exact body bytes. Disable caching, body transformations and credential logging.

## Optional shared verification switch

To synchronize the dashboard's anonymous verification switch, set `"shareChallenges": true` inside `intelligence` on each participating proxy. This requires Strong protection in enforce mode with an eligible public reading route. Keep the setting off to control each proxy independently.

With sharing enabled, the dashboard writes the operator's choice to the same document as the incident history. Replicas with a matching policy apply the saved choice on their next successful synchronization, including after a restart. The switch retains its last saved value independently of incident retention. A different policy starts with its own `anonymousChallenges` setting. Check `policyDrift` in the report before changing the switch. If active replicas disagree on policy, the change returns HTTP 409. Reconcile their configurations and versions, wait for the report to converge and retry.

## Verification and recovery

Run `--check-server` as the service user before restarting each proxy. This offline check validates settings and credentials. Verify access to storage separately from each host with the incident report.

```sh
sudo -u aegis /opt/aegis/aegis --check-server /etc/aegis/config.json
sudo -u aegis /opt/aegis/aegis --incidents /etc/aegis/config.json
```

Check that `activeInstances` includes the expected names. A background worker polls every two seconds. During an outage the proxy continues local checks and the dashboard marks history as degraded. Shared switch changes and feedback can return HTTP 503. The worker retries pending evidence from memory. Extended outages can overflow its bounded collection, and unsaved entries can be lost if the process exits. Check `lastSync` and `dropped` on each dashboard after recovery.

The coordinator accepts up to 8 MiB of UTF-8 JSON. Each update reads the current document and submits a replacement conditional on its SHA-256 digest. If another writer wins, Aegis rereads and retries up to 16 total attempts, subject to the caller's deadline and a 15-second upper bound. A lost response leaves the outcome uncertain. Check the report before repeating a manual change.

Protect backups like the original. To restore, stop all writers, preserve the current file, restore a known-good copy for the same site with the original owner and permissions, then restart and verify. A checksum detects accidental damage. Any trusted writer can replace both the document and its checksum. Rotate the token by provisioning a new file on every participating host and restarting the coordinator and clients together.
