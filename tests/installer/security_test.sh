#!/usr/bin/env bash
# The installer functions loaded below use this fixture’s settings.
# shellcheck disable=SC2034
set -Eeuo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
fixture="$(mktemp -d)"
trap 'rm -rf -- "$fixture"' EXIT
export fixture
# Load installer functions without invoking its entry point.
# shellcheck disable=SC1090
source <(sed '/^main() {$/,$d' "$ROOT/install.sh")

export CORE_TOKEN=fixture-github-bearer ACCOUNT_TOKEN=fixture-account-bearer
export JOIN_TOKEN=LPN1.fixture-ca-pin.fixture-join-secret
export INSTALL_SECRET=fixture-install-secret
GITHUB_TOKEN="$CORE_TOKEN"
ACCOUNT_GH_TOKEN="$ACCOUNT_TOKEN"
PANEL_URL=https://panel.example.test
PANEL_CURL_RESOLVE=""
ARCH=amd64; REL_VERSION=1.2.3; OS_ID=debian; OS_VER=12
NODE_NAME=fixture; NODE_NETWORK=private; NODE_ADDRESS=192.0.2.2
NODE_INGRESS=via-panel; NODE_PUBLIC_IP=192.0.2.2; SERVER_TYPES=app
ETC="$fixture/etc"
mkdir -p "$ETC/pki" "$fixture/portal/deploy/cohost" "$fixture/portal/.git" "$fixture/account" "$fixture/bin"
chmod 0700 "$fixture/account"
printf '%s\n' "$ACCOUNT_TOKEN" >"$fixture/account/github.token"
chmod 0600 "$fixture/account/github.token"
ACCOUNT_CONFIG="$fixture/panel.conf"
printf 'LPANEL_ACCOUNT_PORTAL_UPSTREAM_WEB="127.0.0.1:8201"\n' >"$ACCOUNT_CONFIG"

reject_secret_args() {
  local argument
  local basic64
  basic64="$(printf 'x-access-token:%s' "$ACCOUNT_TOKEN" | base64 -w0)"
  for argument in "$@"; do
    case "$argument" in
      *"$CORE_TOKEN"*|*"$ACCOUNT_TOKEN"*|*"${JOIN_TOKEN##*.}"*|*"$INSTALL_SECRET"*|*"$basic64"*)
        printf 'Secret passed in process arguments\n' >&2
        return 1 ;;
    esac
  done
}
export -f reject_secret_args

jq() {
  reject_secret_args "$@" || return 1
  command jq "$@"
}

curl() {
  reject_secret_args "$@" || return 1
  [[ " $* " == *' -H @- '* ]] || return 1
  case "${!#}" in
    "https://api.github.com/repos/$ACCOUNT_REPO") grep -Fxq "Authorization: Bearer $ACCOUNT_TOKEN"; printf 200 ;;
    *) grep -Fxq "Authorization: Bearer $CORE_TOKEN"; printf '{}\n' ;;
  esac
}

panel_curl() {
  reject_secret_args "$@" || return 1
  case "${!#}" in
    "$PANEL_URL/api/nodes/join")
      [[ "$1" == -o && "$(stat -c %a "$2")" == 600 ]] || return 1
      # Compare the received data without putting the expected secret in jq arguments.
      [[ "$(command jq -er .token)" == "$JOIN_TOKEN" ]] || return 1
      printf '{"node_id":"fixture","install_secret":"%s","panel_source_ips":["192.0.2.1"],"ca_cert_pem":"CA","node_cert_pem":"node"}\n' \
        "$INSTALL_SECRET" >"$2"
      printf 201 ;;
    "$PANEL_URL/api/nodes/join/status")
      [[ " $* " == *' -H @- '* ]]
      grep -Fxq "Authorization: Bearer $INSTALL_SECRET"
      printf '{"status":"online"}\n' ;;
    *) return 1 ;;
  esac
}

ca_fingerprint() { printf fixture-ca-pin; }
openssl() {
  reject_secret_args "$@" || return 1
  case "$1" in
    ecparam|req)
      while [[ "$1" != -out ]]; do shift; done
      printf 'fixture\n' >"$2" ;;
    verify) : ;;
    x509|pkey) printf 'fixture public key\n' ;;
    *) return 1 ;;
  esac
}

gh_api releases/latest >/dev/null
check_account_repo_access
node_join
node_wait_online

# Exercise the portal updater's old-config migration and token transport with
# a stubbed checkout, deployment command and renderer.
sed -e "s|^SRC=.*|SRC=$fixture/portal|" \
    -e "s|^ETC=.*|ETC=$fixture/account|" \
    -e "s|^AUTHOR_ETC=.*|AUTHOR_ETC=$fixture/author-etc|" \
    -e "s|^LOG=.*|LOG=$fixture/account-update.log|" \
    -e "s|^PANEL_CONF=.*|PANEL_CONF=$ACCOUNT_CONFIG|" \
    -e "s|/usr/local/sbin/lpanel-system|$fixture/bin/render|" \
    -e '/^\[\[ \$EUID -eq 0 \]\]/d' \
    "$ROOT/scripts/lpanel-account-update" >"$fixture/account-update"
cp "$ROOT/scripts/lpanel-update-lock" "$fixture/lpanel-update-lock"
cat >>"$fixture/lpanel-update-lock" <<'STUB'
AGENT_STATE="$fixture/state"
lock_panel_config() { [[ "$*" == acquire ]]; }
STUB
cat >"$fixture/bin/git" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
reject_secret_args "$@"
case "$3" in
  fetch)
    [[ "$GIT_CONFIG_COUNT:$GIT_CONFIG_KEY_0" == 1:http.extraHeader ]]
    [[ "$GIT_CONFIG_VALUE_0" == "Authorization: Basic $(printf 'x-access-token:%s' "$ACCOUNT_TOKEN" | base64 -w0)" ]]
    touch "$fixture/portal-fetch" ;;
  rev-parse) printf '0123456789abcdef\n' ;;
  merge) : ;;
  *) exit 1 ;;
esac
STUB
cat >"$fixture/bin/render" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
[[ "$*" == render ]]
grep -Fxq 'LPANEL_ACCOUNT_PORTAL_UPSTREAM_WEB="unix:/run/lpanel-account/web.sock"' "$fixture/panel.conf"
touch "$fixture/socket-config-rendered"
STUB
cat >"$fixture/portal/deploy/cohost/update.sh" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
[[ "$*" == "--config-dir $fixture/account --web-socket /run/lpanel-account/web.sock" ]]
[[ -f "$fixture/socket-config-rendered" ]]
touch "$fixture/portal-deployed"
STUB
cat >"$fixture/bin/sync" <<'STUB'
#!/usr/bin/env bash
if [[ "$*" == "-- $fixture/author-etc" && -e "$fixture/deny-author-sync" ]]; then exit 1; fi
exec /usr/bin/sync "$@"
STUB
chmod +x "$fixture/bin/git" "$fixture/bin/render" "$fixture/bin/sync" "$fixture/portal/deploy/cohost/update.sh"
mkdir -m 0700 "$fixture/author-etc"
pending="$fixture/author-etc/.pending-update"
printf '0123456789abcdef0123456789abcdef01234567\n' >"$pending"
if PATH="$fixture/bin:$PATH" bash "$fixture/account-update" >"$fixture/pending-author" 2>&1; then exit 1; fi
grep -Fq 'author rollback is pending; run lpanel-author-update' "$fixture/pending-author"
[[ ! -e "$fixture/portal-fetch" && ! -e "$fixture/portal-deployed" && ! -e "$fixture/socket-config-rendered" ]]
rm "$pending"
ln -s "$fixture/missing" "$pending"
if PATH="$fixture/bin:$PATH" bash "$fixture/account-update" >"$fixture/pending-author" 2>&1; then exit 1; fi
grep -Fq 'author rollback is pending' "$fixture/pending-author"
[[ ! -e "$fixture/portal-fetch" && ! -e "$fixture/portal-deployed" ]]
rm "$pending"
touch "$fixture/deny-author-sync"
if PATH="$fixture/bin:$PATH" bash "$fixture/account-update" >"$fixture/uncertain-author" 2>&1; then exit 1; fi
grep -Fq 'could not verify durable author update state' "$fixture/uncertain-author"
[[ ! -e "$fixture/portal-fetch" && ! -e "$fixture/portal-deployed" ]]
rm "$fixture/deny-author-sync"
PATH="$fixture/bin:$PATH" bash "$fixture/account-update"
[[ -f "$fixture/portal-fetch" && -f "$fixture/portal-deployed" ]]

printf 'Installer token transport and portal web socket migration passed\n'
