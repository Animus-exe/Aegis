#!/usr/bin/env bash
# Fresh, single-host installs only. Leave the public HTTPS route under operator control.
set -euo pipefail
set +x
umask 077

version=0.23.0
base_url="https://github.com/Animus-exe/Aegis/releases/download/v$version"
source_build=false
preview=false
file_key=false

die() { printf 'Aegis: %s\n' "$*" >&2; exit 1; }
need() { command -v "$1" >/dev/null || die "Install $1 first."; }
ask() {
    local value
    printf '%s ' "$1" >&2
    IFS= read -r value || die "Run this script in a terminal with input available."
    printf '%s' "${value:-${2:-}}"
}

for arg in "$@"; do
    case $arg in
        --from-source) source_build=true ;;
        --preview) preview=true ;;
        --file-key) file_key=true ;;
        --help|-h)
            cat <<'HELP'
bash install.sh [--from-source] [--preview] [--file-key]
  Install Aegis on a fresh Linux host with systemd, sudo and an existing HTTPS Nginx site.
  Requires an app that already handles its own access control.
  By default, connect OpenAI, Claude or DeepSeek later in the private dashboard.
  --file-key     Configure the provider here and keep the key in /etc/aegis/ai.key.
                 Use this option for custom compatible endpoints.
  --from-source  Build the local checkout using Go instead of downloading the Linux package.
  --preview      Generate and print settings without asking for a key or making system changes.
HELP
            exit 0 ;;
        *) die 'Unknown option. Run bash install.sh --help.' ;;
    esac
done

if ! "$preview" || ! "$source_build"; then
    [[ $(uname -s) == Linux ]] || die 'Linux is required. Use --from-source --preview to inspect settings locally.'
fi
if ! "$preview"; then
    (( EUID != 0 )) || die 'Run as a regular user. The installer requests sudo only for system changes and checks.'
    for tool in sudo systemctl systemd-analyze getent; do need "$tool"; done
    systemctl show --property=Version --value >/dev/null || die 'A running systemd host is required.'
    if getent passwd aegis >/dev/null || getent group aegis >/dev/null; then
        die 'An aegis user or group already exists. Use the manual deployment guide.'
    fi
fi

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
if "$source_build"; then
    need go
    root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
    [[ -f "$root/go.mod" && -f "$root/deploy/aegis.service" ]] || die 'Run --from-source from a complete Aegis checkout.'
    printf 'Building Aegis %s from source…\n' "$version" >&2
    bin="$work/aegis"
    (cd "$root" && go mod download && go mod verify >&2 && CGO_ENABLED=0 go build -trimpath -buildvcs=false -o "$bin" .)
else
    for tool in curl sha256sum tar; do need "$tool"; done
    case $(uname -m) in
        x86_64|amd64)
            arch=amd64
            digest=6f796f4868286c8371d6f1dad5d0ca8d1582bdc11748a43e9ebbae10032ed384 ;;
        aarch64|arm64)
            arch=arm64
            digest=8d552571c884c99bea49c0ae34f97900573466c47a49ff78d33e297e123c71df ;;
        *) die 'Available Linux downloads support x86-64 and ARM64.' ;;
    esac
    package="aegis-$version-linux-$arch"
    printf 'Downloading and verifying %s…\n' "$package" >&2
    curl --proto '=https' --proto-redir '=https' -fsSL --retry 2 "$base_url/$package.tar.gz" -o "$work/package.tar.gz"
    (cd "$work" && printf '%s  package.tar.gz\n' "$digest" | sha256sum --check - >&2) || die 'Package checksum mismatch. Nothing installed.'
    tar -xzf "$work/package.tar.gz" -C "$work"
    root="$work/$package"
    bin="$root/aegis"
fi
[[ $("$bin" --version) == "$version" ]] || die 'Unexpected Aegis binary version.'
locations=("$root/deploy/nginx-location.conf" "$root/deploy/nginx-location-http3.conf" "$root/deploy/nginx-mtls.conf")
for file in "$root/deploy/aegis.service" "${locations[@]}"; do
    [[ -f "$file" ]] || die "Missing $file."
done

printf '\nAegis %s · single-site setup\n' "$version" >&2
public=$(ask 'Public HTTPS site (e.g. https://shop.example.org):')
[[ -n $public ]] || die 'Enter the public HTTPS site.'
[[ $public == *://* ]] || public="https://$public"
[[ $public == [Hh][Tt][Tt][Pp][Ss]://* ]] || die 'Enter a public HTTPS origin such as https://shop.example.org.'
origin=$(ask 'Private application URL [http://127.0.0.1:8080]:' http://127.0.0.1:8080)
args=(--init-autonomous --public "$public" --upstream "$origin" --app-auth
      --dashboard-token /etc/aegis/dashboard.token
      --decoy-file /var/lib/aegis/decoys.json --sandbox-file /var/lib/aegis/sandbox.json)
if "$file_key"; then
    provider=$(ask 'AI provider (openai, claude, deepseek, compatible) [openai]:' openai)
    case $provider in
        claude) provider=anthropic ;;
        openai|anthropic|deepseek|compatible) ;;
        *) die 'Unsupported provider.' ;;
    esac
    model=$(ask 'Model ID from your provider account:')
    args+=(--provider "$provider" --model "$model")
    if [[ $provider == compatible ]]; then
        endpoint=$(ask 'Trusted HTTPS endpoint ending in /chat/completions:')
        args+=(--endpoint "$endpoint")
    fi
else
    printf 'Local rules work without a key. Connect OpenAI, Claude or DeepSeek in the private dashboard later.\n' >&2
    args+=(--dashboard-file /var/lib/aegis/provider.json)
fi
action=$(ask 'AI action once connected (throttle or observe) [throttle]:' throttle)
case $action in
    throttle) ;;
    observe) args+=(--observe) ;;
    *) die 'Choose throttle or observe.' ;;
esac
"$bin" "${args[@]}" > "$work/config.json"
if "$preview"; then
    cat "$work/config.json"
    exit 0
fi

printf '\n%s → Aegis on 127.0.0.1:8787 → %s\n' "$public" "$origin" >&2
if "$file_key"; then
    printf 'File-managed provider: %s / %s.\n' "$provider" "$model" >&2
fi
printf 'AI action once connected: %s. Private dashboard: 127.0.0.1:8788.\n' "$action" >&2
cat >&2 <<'NOTICE'
The app must already enforce login and permissions on every sensitive route.
Eligible reviews send numeric summaries to your provider and can incur charges.
This creates the aegis account, installs and starts the service, and leaves Nginx unchanged.
NOTICE
[[ $(ask 'Does the app control its own access, and should setup proceed? [yes/no]') == yes ]] || die 'Cancelled before installation.'

sudo -v
sudo nginx -t
unit=/etc/systemd/system/aegis.service
for path in /opt/aegis /etc/aegis /var/lib/aegis "$unit" /lib/systemd/system/aegis.service /usr/lib/systemd/system/aegis.service; do
    if sudo test -e "$path" || sudo test -L "$path"; then die "Existing $path. Use the manual guide to upgrade."; fi
done

settings=("$work/config.json" "$work/dashboard.token")
if "$file_key"; then
    unset api_key
    printf 'Provider API key (hidden): ' >&2
    IFS= read -rs api_key || die 'Failed to read key.'
    printf '\n' >&2
    printf '%s\n' "$api_key" | "$bin" --set-ai-key "$work/ai.key"
    unset api_key
    settings+=("$work/ai.key")
fi
"$bin" --dashboard-token "$work/dashboard.token"

trap 'printf "Setup stopped. Check the last error and the manual installation guide before retrying. Nginx is unchanged.\n" >&2' ERR
sudo useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin aegis
sudo install -d -m 0755 /opt/aegis/deploy
sudo install -m 0755 "$bin" /opt/aegis/aegis
sudo install -m 0644 "${locations[@]}" /opt/aegis/deploy/
sudo install -d -o root -g aegis -m 0750 /etc/aegis
sudo install -o root -g aegis -m 0640 "${settings[@]}" /etc/aegis/
sudo install -d -o aegis -g aegis -m 0700 /var/lib/aegis
sudo -u aegis /opt/aegis/aegis --check-server /etc/aegis/config.json
sudo install -m 0644 "$root/deploy/aegis.service" "$unit"
sudo systemd-analyze verify "$unit"
sudo systemctl daemon-reload
sudo systemctl enable --now aegis.service
sudo systemctl is-active --quiet aegis.service
trap - ERR

cat <<'NEXT'

Aegis is running on 127.0.0.1:8787. Your public traffic has not changed.
1. Check a known route locally and confirm that it reaches your app.
2. After verifying access rules, replace the app location in the HTTPS server block with
   include /opt/aegis/deploy/nginx-location.conf;
   For HTTP/3, follow the HTTP/3 section in the deployment guide instead.
3. Run sudo nginx -t && sudo systemctl reload nginx and verify your site over HTTPS.

Dashboard access requires /etc/aegis/dashboard.token and an SSH tunnel to 127.0.0.1:8788.
Cutover and rollback guide: https://github.com/Animus-exe/Aegis/blob/v0.23.0/deploy/README.md#connect-nginx
NEXT
if ! "$file_key"; then
    cat <<'AI'
In the dashboard, select “AI provider”. Choose a provider, confirm the model ID and enter your API key.
Select “Test & connect” to run one potentially billable check per enabled role and start reviews on success.
AI
fi
