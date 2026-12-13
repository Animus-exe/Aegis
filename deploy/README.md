# Run Aegis behind Nginx on Linux

This guide assumes a fresh installation on one host with systemd, an existing Nginx HTTPS virtual host and an application listening on `127.0.0.1:8080`.

```text
Visitor → Nginx (HTTPS) → Aegis (127.0.0.1:8787) → application (127.0.0.1:8080)
```

Keep both backend ports private, including on IPv6. Use this layout only where local processes are trusted. Any process that can reach the proxy on loopback can supply the client address. The example assumes visitors connect directly to Nginx. If you use a CDN or load balancer, configure Nginx to trust client addresses only from that upstream network first.

## Build and install

Run these commands from the source root on the target host with the Go version specified in [go.mod](../go.mod). Stop if a step fails.

```sh
go mod download
go mod verify
CGO_ENABLED=0 go build -trimpath -buildvcs=false -o aegis .
./aegis --version

sudo useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin aegis
sudo install -d -m 0755 /opt/aegis/deploy
sudo install -m 0755 aegis /opt/aegis/aegis
sudo install -m 0644 deploy/nginx-location.conf deploy/nginx-mtls.conf /opt/aegis/deploy/
sudo install -m 0644 deploy/aegis.service /etc/systemd/system/aegis.service
sudo install -d -m 0750 -o root -g aegis /etc/aegis
```

## Generate a site configuration

First back up the existing virtual host and record the normal behavior of login, redirects, static files, writes and API calls. Keep the current site serving traffic while you prepare the new service. Run these commands in one shell. Stop on any error.

Replace `site.example` with the exact public hostname and include the port for nonstandard HTTPS. The upstream must be a separate private origin. Bind a local application to the loopback address. Use verified HTTPS for a remote origin and restrict its ingress to Aegis.

```sh
umask 077
config_dir="$(mktemp -d "$HOME/aegis-config.XXXXXXXX")" || exit 1
public=https://site.example
upstream=http://127.0.0.1:8080
printf 'OpenAI API model ID: '
read -r model
```

Choose **one** of the two configurations below. Both enable local enforcement, automatic traffic decisions, incident advice and 30 days of local history. For a measured rollout, include `--observe` to withhold AI traffic restrictions while local rules still enforce. To add the optional dashboard, include `--dashboard-token /etc/aegis/dashboard.token` and [create its token](../OPERATIONS.md#dashboard) before validation.

| Provider | Initializer options |
| --- | --- |
| OpenAI | `--provider openai --model "$model"` with a Chat Completions model that supports JSON output |
| Anthropic | `--provider anthropic --model "$model"` with a Messages API model |
| DeepSeek | `--provider deepseek --model deepseek-flash` or `--model deepseek-v4-pro` with the same provider |
| Compatible service | `--provider compatible --model "$model" --endpoint https://models.example/v1/chat/completions` |

Enter a model ID supported by your account. Use only an inference service you trust with that provider credential and aggregate data. Compatible services require a verified HTTPS endpoint, bearer authentication and JSON responses. Leave credentials, query strings and fragments out of the endpoint.

### Existing application login

Choose this when the application already authenticates and authorizes users. The generated public route permits GET, HEAD, POST, PUT, PATCH, DELETE and OPTIONS across the site. Local rate, probe and protected-path controls still apply. Review this scope before exposing traffic.

```sh
/opt/aegis/aegis --init-autonomous \
  --public "$public" --upstream "$upstream" \
  --provider openai --model "$model" --app-auth \
  > "$config_dir/config.json"
```

The application receives its upstream `Host`, the public `X-Forwarded-Host`, `X-Forwarded-Proto: https` and one client address. Set the application's public base URL or configure it to trust these headers only from Aegis. Normal application cookies and `Authorization` pass through. Reserve `__Host-aegis-visit` for Aegis. The proxy removes its own visitor cookie and gateway credentials before forwarding.

### Strict route policy

Choose this when you know the complete set of public paths, methods and input fields. Save a policy as `$config_dir/routes.json`. The example allows the homepage, one asset and an item lookup. The staff prefix requires a separate gateway credential. Unlisted paths return 404. Replace the entire list with your site's routes, including login callbacks and required assets.

```json
{
  "routes": [
    {
      "id": "home", "prefix": "/", "match": "exact", "access": "public",
      "methods": ["GET", "HEAD"], "contract": {"action": "reject"}
    },
    {
      "id": "css", "prefix": "/assets/main.css", "match": "exact", "access": "public",
      "methods": ["GET", "HEAD"], "contract": {"action": "reject"}
    },
    {
      "id": "item", "prefix": "/items", "access": "public",
      "methods": ["GET", "HEAD"], "contract": {"action": "reject", "segments": ["uint"]}
    },
    {
      "id": "staff", "prefix": "/staff", "access": "private",
      "methods": ["GET", "HEAD"], "credentialIds": ["gateway"]
    }
  ]
}
```

```sh
/opt/aegis/aegis --init-autonomous \
  --public "$public" --upstream "$upstream" \
  --provider openai --model "$model" \
  --policy "$config_dir/routes.json" --gateway-token "$config_dir/gateway.token" \
  > "$config_dir/config.json"
```

Use an absolute, new gateway token path. The command creates a seven-day token. Store it in your trusted gateway's secret manager, send it over HTTPS in `X-Aegis-Access-Token` and [rotate before expiry](../OPERATIONS.md#rotate-a-gateway-token). Keep it out of client-side code, URLs and logs. Use an authenticated gateway that strips incoming credential headers before inserting its own. Omit `--gateway-token` for an all-public policy.

A strict public route needs a rejecting contract and an exact match or explicit path segments. The limit is 64 routes. Check generated filenames, forms and dynamic paths against the [contract rules](../OPERATIONS.md#tune-a-route-policy). For a private-only service use `--init-private` instead.

## Provision the provider key

If you generated the configuration in the [project README](../README.md#protect-your-site), use its existing `$config_dir` after the build and install steps above. Review the JSON and confirm the site, model, credential paths and scope. Keep service files outside the checkout and web root.

Use a protected file from your secret manager as standard input. Replace the input path below. The key creation command refuses to overwrite an existing file. Set a provider-side spending limit before making requests.

```sh
sudo /opt/aegis/aegis --set-ai-key /etc/aegis/ai.key < /path/to/protected/provider-key
sudo chown root:aegis /etc/aegis/ai.key
sudo chmod 0640 /etc/aegis/ai.key
sudo install -m 0640 -o root -g aegis "$config_dir/config.json" /etc/aegis/config.json
sudo -u aegis /opt/aegis/aegis --check-server /etc/aegis/config.json
```

Expect `Configuration valid (enforce mode).` This offline check reads configuration and service credentials. Check gateway expiry separately. The service unit hides home directories and uses a private temporary directory. Keep the installed files in the indicated locations.

## Verify model access

This **optional, billable** check sends one synthetic request for each enabled role and stops on the first failure. The generated profile makes two requests on success, even when the model is the same. The command runs independently of the service's quota counters and leaves live decisions, history and the application untouched.

```sh
sudo -u aegis /opt/aegis/aegis --check-provider /etc/aegis/config.json
```

Expect `traffic OK` and `incident OK`. Enabling repository review adds `repository OK`. Resolve key, network, quota or response-format errors before relying on automatic reviews. This check verifies the provider contract. Use [runtime health](../OPERATIONS.md#verify-autonomous-protection) to see whether site activity has triggered a successful review.

## Start the service

```sh
sudo systemd-analyze verify /etc/systemd/system/aegis.service
sudo systemctl daemon-reload
sudo systemctl enable --now aegis.service
sudo systemctl status aegis.service --no-pager
```

The unit creates `/var/lib/aegis` for history. It runs an offline configuration check at startup. Provider availability never gates service startup, though the key file must be readable and valid. Verify a known read before switching traffic. Change the host and path to match your site.

```sh
curl -i -H 'Host: site.example' -H 'X-Forwarded-For: 192.0.2.10' http://127.0.0.1:8787/
sudo journalctl -u aegis.service -n 30 --no-pager
sudo -u aegis /opt/aegis/aegis --incidents /etc/aegis/config.json
```

Confirm the application returned its expected response, one application request arrived and the public redirect hostname is correct. Allow a history sync, then check for the instance in `activeInstances` and a healthy sync in the journal. A site without incidents can have an empty incident list.

## Connect Nginx

Back up the virtual host. Replace its application `location /` block with this line inside the HTTPS `server` block.

```nginx
include /opt/aegis/deploy/nginx-location.conf;
```

Preserve existing access controls. Review more specific locations, rewrites, caches and alternate hostnames for direct paths to the application. The [location snippet](nginx-location.conf) overwrites `X-Forwarded-For`, forwards the incoming host and disables proxy caching. Its `1m` body limit matches Aegis's default `maxBodyBytes` of 1,048,576. Adjust both together for larger uploads.

For a dedicated private hostname that also requires client certificates, install the trusted client CA bundle at `/etc/aegis/client-ca.pem` and include [nginx-mtls.conf](nginx-mtls.conf) at the same server level. Confirm the verification depth fits your certificate chain. The private route still requires its Aegis token.

```sh
sudo nginx -t && sudo systemctl reload nginx
sudo journalctl -u aegis.service -n 30 --no-pager
```

### Verify the cutover

- Request a public page, its assets and a representative API read over HTTPS. Confirm the expected response and corresponding application log entries. Verify redirects keep the public hostname.
- Use a test account for login, a permitted write and logout. Confirm an independent session cannot read private data. Check the browser's cookie and cache behavior.
- For strict policies, confirm unlisted paths return 404 and missing gateway credentials return 401. Neither request should reach the application. Confirm an authorized gateway request does reach it.
- Review `aegis_metrics` for unexpected refusals and upstream failures. Confirm history sync, budget and [traffic review status](../OPERATIONS.md#verify-autonomous-protection). Keep the dashboard off public routes.
- If you staged with `--observe`, use the [promotion steps](../OPERATIONS.md#verify-autonomous-protection) once normal user journeys and proposed decisions look correct.

## Change or roll back

The service unit creates a private `/var/lib/aegis` directory. [Incident history](../INTELLIGENCE.md) uses it only when configured. Protect that file separately. A rollback to a version without history support also requires its compatible configuration. For multiple hosts, read the [coordinator recovery procedure](../COORDINATION.md#verification-and-recovery).

Save a protected copy of the current binary, configuration and Nginx files before making changes. Run `--check-server` as the service user and `nginx -t` before restarting Aegis and reloading Nginx. Restarting Aegis resets in-memory counters, limits and sessions and may briefly interrupt requests. If checks fail, restore the matching files, validate them and restart the affected services. Keep the application isolated throughout.
