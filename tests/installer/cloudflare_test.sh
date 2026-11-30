#!/usr/bin/env bash
# Source production helpers with temporary paths and fake network/service commands.
# shellcheck disable=SC2034
set -Eeuo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
mode="${1:-}"
if [[ "$mode" == --cf-prompt || "$mode" == --cf-input ]]; then shift; fi
# shellcheck disable=SC1090
source <(sed '/^main() {$/,$d' "$ROOT/install.sh")
if [[ "$mode" == --cf-prompt ]]; then
  CLOUDFLARE_PROXIED=1
  ASSUME_YES=0
  TTY=/dev/stdin
  have_tty() { return 0; }
  ask_cloudflare_token
  [[ -z "$CLOUDFLARE_TOKEN" || "$CLOUDFLARE_TOKEN" == test_CF-token-123 ]]
  printf 'Cloudflare prompt accepted input\n'
  exit
elif [[ "$mode" == --cf-input ]]; then
  [[ "$CLOUDFLARE_TOKEN" == test_CF-token-123 && ! -v LPANEL_CLOUDFLARE_TOKEN ]]
  exit
fi

test_tmp="$(mktemp -d)"
trap 'rm -rf -- "$test_tmp"' EXIT
VAR="$test_tmp/var"; ETC="$test_tmp/etc"; LOG="$test_tmp/log"
CF_CACHE="$VAR/cloudflare-ips.txt"
mkdir -p "$VAR" "$ETC" "$LOG"
CF4=$'173.245.48.0/20\n104.16.0.0/13'
CF6=$'2400:cb00::/32\n2606:4700::/32'
DOWNLOAD_MODE=good
curl() {
  local output="" url="" socket=""
  while (( $# )); do
    case "$1" in
      -o) output="$2"; shift ;;
      --unix-socket) socket="$2"; shift ;;
      http://localhost/) url="$1" ;;
      https://*) url="$1" ;;
    esac
    shift
  done
  case "$url" in
    http://localhost/)
      grep -Fxq "    listen unix:$socket;" "$test_tmp/served-probe" || return 1
      if [[ "$PROBE_WRONG_GENERATION" == 1 && "$socket" == "$NGINX_PROBE_DIR/probe.sock" ]]; then
        printf 'ffffffffffffffffffffffffffffffff'
      else
        sed -nE 's/^    return 200 ([a-f0-9]{32});$/\1/p' "$test_tmp/served-probe"
      fi ;;
    https://api.ipify.org) printf '203.0.113.10'; return ;;
    https://www.cloudflare.com/ips-v4)
      [[ "$DOWNLOAD_MODE" != fail4 ]] || return 7
      case "$DOWNLOAD_MODE" in
        malformed) printf '104.16.0.0/13; include /tmp/bad;\n' >"$output" ;;
        broad) printf '0.0.0.0/0\n' >"$output" ;;
        hostbits) printf '104.16.0.1/13\n' >"$output" ;;
        private) printf '127.0.0.0/8\n' >"$output" ;;
        empty) : >"$output" ;;
        wrongfamily) printf '%s\n' "$CF6" >"$output" ;;
        *) printf '%s\n' "$CF4" >"$output" ;;
      esac ;;
    https://www.cloudflare.com/ips-v6)
      [[ "$DOWNLOAD_MODE" != fail6 ]] || return 7
      case "$DOWNLOAD_MODE" in
        malformed6) printf '2606:4700::/999\n' >"$output" ;;
        empty6) : >"$output" ;;
        wrongfamily6) printf '%s\n' "$CF4" >"$output" ;;
        *) printf '%s\n' "$CF6" >"$output" ;;
      esac ;;
    *) return 1 ;;
  esac
}

getent() {
  local ip
  case "$2" in
    admin.example.test) ip=104.16.5.6 ;;
    panel.example.test) ip=2606:4700::1234 ;;
    example.test|mail.example.test) ip=203.0.113.10 ;;
    www.example.test) ip=104.16.8.9 ;;
    account.example.test) ip=173.245.48.8 ;;
    spoof.example.test) ip=198.51.100.99 ;;
    *) return 2 ;;
  esac
  if [[ "${DNS_ALIAS_ONLY:-0}" == 1 && "$2" != www.example.test ]]; then ip=203.0.113.10; fi
  # IPv6-only names must also be recognized as proxied.
  [[ "$1" != ahostsv4 || "$ip" != *:* ]] || return 2
  printf '%s STREAM %s\n' "$ip" "$2"
}

ADMIN_DOMAIN=admin.example.test; PANEL_DOMAIN=panel.example.test
LANDING_DOMAIN=example.test; MAIL_HOST=mail.example.test
ACCOUNT_DOMAIN=account.example.test; WITH_ACCOUNT=1
ADMIN_EMAIL=author@example.test; AUTHOR_EMAIL="$ADMIN_EMAIL"
OS_ID=debian; OS_VER=12; ARCH=amd64; WEB_STACK=fpm
ASSUME_YES=1
check_dns
[[ "$CLOUDFLARE_PROXIED" == 1 ]]
[[ "${DNS_STATUS[*]}" == *'admin.example.test|cloudflare'* ]]
[[ "${DNS_STATUS[*]}" == *'panel.example.test|cloudflare'* ]]
[[ "${DNS_STATUS[*]}" == *'account.example.test|cloudflare'* ]]
[[ "${DNS_STATUS[*]}" == *'mail.example.test|ok'* ]]
cloudflare_proxied admin.example.test
cloudflare_proxied panel.example.test
if cloudflare_proxied spoof.example.test; then exit 1; fi
cp "$CF_CACHE" "$test_tmp/good-ips"
DNS_ALIAS_ONLY=1
check_dns
[[ "$CLOUDFLARE_PROXIED" == 1 && "${DNS_STATUS[*]}" == *'www.example.test|cloudflare'* ]]
DNS_ALIAS_ONLY=0

for DOWNLOAD_MODE in fail4 fail6 malformed malformed6 broad hostbits private empty empty6 wrongfamily wrongfamily6; do
  if cloudflare_download >"$test_tmp/download"; then
    printf 'Unexpectedly accepted %s\n' "$DOWNLOAD_MODE" >&2; exit 1
  fi
  check_dns >/dev/null
  cmp "$CF_CACHE" "$test_tmp/good-ips"
  [[ "${DNS_STATUS[*]}" == *'panel.example.test|cloudflare'* ]]
done
DOWNLOAD_MODE=good
cp "$CF_CACHE" "$test_tmp/unsafe-cache"
chmod 0666 "$test_tmp/unsafe-cache"
if cloudflare_cidrs "$test_tmp/unsafe-cache"; then exit 1; fi
ln -s "$CF_CACHE" "$test_tmp/cache-link"
if cloudflare_cidrs "$test_tmp/cache-link"; then exit 1; fi

CLOUDFLARE_TOKEN=""
summary="$(print_summary_and_confirm)"
[[ "$summary" == *'proxied by Cloudflare — OK'* && "$summary" == *'Full (strict)'* ]]
[[ "$summary" == *'Cloudflare Origin Certificate'* && "$summary" == *'DNS-only'* ]]
CLOUDFLARE_TOKEN=test_CF-token-123
store_cloudflare_token
[[ "$(stat -c %a "$ETC/cloudflare.ini")" == 600 ]]
[[ "$(cat "$ETC/cloudflare.ini")" == 'dns_cloudflare_api_token = test_CF-token-123' ]]
[[ "$(print_summary_and_confirm)" != *"$CLOUDFLARE_TOKEN"* ]]
# A skipped token must preserve existing credentials.
CLOUDFLARE_TOKEN=""
store_cloudflare_token
[[ -s "$ETC/cloudflare.ini" ]]

# Token presence installs the plugin, without exposing credentials to apt.
apt-get() { printf '%s\n' "$*" >>"$test_tmp/apt"; }
debconf-set-selections() { cat >/dev/null; }
CLOUDFLARE_TOKEN=test_CF-token-123
install_packages >/dev/null
grep -q python3-certbot-dns-cloudflare "$test_tmp/apt"
if grep -q "$CLOUDFLARE_TOKEN" "$test_tmp/apt"; then exit 1; fi

# Both standalone bootstrap and installed system management use the same helpers.
sed -n '/^# Keep these helpers/,/^store_cloudflare_token()/ { /^store_cloudflare_token()/!p; }' \
  "$ROOT/install.sh" >"$test_tmp/installer-helpers"
sed -n '/^# Keep these helpers/,/^cert_for()/ { /^cert_for()/!p; }' \
  "$ROOT/scripts/lpanel-system" >"$test_tmp/system-helpers"
cmp "$test_tmp/installer-helpers" "$test_tmp/system-helpers"
# shellcheck disable=SC1090
source <(sed -n '/^# Keep these helpers/,/^case / { /^case /!p; }' "$ROOT/scripts/lpanel-system")
# shellcheck source=scripts/lpanel-update-lock
source "$ROOT/scripts/lpanel-update-lock"
AGENT_STATE="$test_tmp/agent-state"
NGINX_DIR="$test_tmp/nginx"; NGINX_LOG_DIR="$test_tmp/nginx-log"
NGINX_PROBE_CONFIG="$test_tmp/nginx-probe.conf"
NGINX_PROBE_DIR="$test_tmp/run/lpanel-nginx"
NGINX_UNIT_DROPIN="$test_tmp/systemd/nginx.service.d/50-lpanel-probe.conf"
ACME_ROOT="$test_tmp/acme"; LE="$test_tmp/certs"
SYSTEM_SSL="$test_tmp/system-ssl"
mkdir -p "$NGINX_DIR" "$LE" "$test_tmp/run"
PANEL="$PANEL_DOMAIN"; ADMIN="$ADMIN_DOMAIN"; MAIL="$MAIL_HOST"; LANDING="$LANDING_DOMAIN"
ACCOUNT="$ACCOUNT_DOMAIN"; ACCOUNT_API=unix:/run/lpanel-account/api.sock
ACCOUNT_WEB=127.0.0.1:8201; API=127.0.0.1:8090
PREFIX="$test_tmp/prefix"; SNAKE_CERT="$test_tmp/snake.crt"; SNAKE_KEY="$test_tmp/snake.key"
LPANEL_ADMIN_EMAIL="$ADMIN_EMAIL"
NGINX_FAIL=0; NGINX_LIVE_FAIL=0; RELOAD_FAIL=0; RELOAD_IGNORED=0
NGINX_ACTIVE=1; PROBE_WRONG_GENERATION=0
default_conf="$NGINX_DIR/lpanel-00-default.conf"
ADMIN_HASH_CONF=""
ADMIN_HASH_VALID=1
EXISTING_CONFLICTS=0
CANDIDATE_CONFLICTS=0
log() { printf '[lpanel-system] %s\n' "$*"; }
assert_config_locked() {
  if flock -n "$AGENT_STATE/transactions" true; then
    printf 'nginx configuration was accessed without the agent lock\n' >&2
    return 1
  fi
}
nginx() {
  local config_dir="${NGINX_TEST_DIR:-$NGINX_DIR}"
  assert_config_locked || return 1
  printf '%snginx %s\n' "${NGINX_TEST_DIR:+candidate }" "$*" >>"$test_tmp/services"
  [[ "$(stat -c '%u:%a' "$NGINX_LOG_DIR/domains")" == "$EUID:700" ]] || return 1
  [[ "$NGINX_FAIL" == 0 ]] || return 1
  [[ "$NGINX_LIVE_FAIL" == 0 || -n "${NGINX_TEST_DIR:-}" ]] || return 1
  if [[ -n "$ADMIN_HASH_CONF" ]] && grep -q '^server_names_hash_bucket_size ' "$config_dir/lpanel-00-default.conf"; then
    printf 'nginx: [emerg] "server_names_hash_bucket_size" directive is duplicate in %s:1\n' "$ADMIN_HASH_CONF" >&2
    return 1
  fi
  if [[ "$ADMIN_HASH_VALID" == 0 ]]; then
    printf 'nginx: [emerg] could not build server_names_hash\n' >&2
    return 1
  fi
  local count="$EXISTING_CONFLICTS" i
  if [[ -n "${NGINX_TEST_DIR:-}" ]]; then count="$CANDIDATE_CONFLICTS"; fi
  for ((i=0; i<count; i++)); do
    printf 'nginx: [warn] conflicting server name "%s" on 0.0.0.0:80, ignored\n' "$PANEL" >&2
  done
}
unshare() {
  [[ $# == 8 && "$1 $2 $3 $4 $5 $6" == '--mount --propagation private -- python3 -' && "$8" == "$NGINX_DIR" ]] || return 2
  local NGINX_TEST_DIR="$7"
  local probe="${NGINX_TEST_DIR%/*}/candidate-probe.conf"
  grep -Fxq "include ${probe%.conf}.[c]onf;" "$NGINX_TEST_DIR/lpanel-00-default.conf" || return 2
  grep -Fxq "    listen unix:${NGINX_TEST_DIR%/*}/probe.sock;" "$probe" || return 2
  if [[ -n "$ADMIN_HASH_CONF" ]]; then
    # A restart reading the live tree during either test must see only the
    # administrator's directive, even when the candidate has a duplicate.
    if grep -q '^server_names_hash_bucket_size ' "$default_conf"; then
      printf 'Duplicate hash bucket visible in live config during validation\n' >&2
      return 2
    fi
    cmp "$NGINX_DIR/zz-local.conf" "$NGINX_TEST_DIR/zz-local.conf" || return 2
  fi
  nginx -t -q
}
systemctl() {
  assert_config_locked || return 1
  printf 'systemctl %s\n' "$*" >>"$test_tmp/services"
  case "$1" in
    is-active) [[ "$NGINX_ACTIVE" == 1 ]] || return 3 ;;
    reload)
      [[ "$RELOAD_FAIL" == 0 ]] || return 1
      if [[ "$RELOAD_IGNORED" == 0 ]]; then cp "$NGINX_PROBE_CONFIG" "$test_tmp/served-probe"; fi
      ;;
    start|restart)
      NGINX_ACTIVE=1
      if [[ -f "$NGINX_PROBE_CONFIG" ]]; then
        cp "$NGINX_PROBE_CONFIG" "$test_tmp/served-probe"
      else
        rm -f "$test_tmp/served-probe"
      fi
      ;;
    stop) NGINX_ACTIVE=0; rm -f "$test_tmp/served-probe" ;;
  esac
}
update_postfix_tls() { :; }

# Initial offline installation must not trust arbitrary client headers.
rm "$CF_CACHE"
DOWNLOAD_MODE=fail4
for failure in candidate live probe; do
  : >"$test_tmp/services"
  case "$failure" in
    candidate) NGINX_FAIL=1 ;;
    live) NGINX_LIVE_FAIL=1 ;;
    probe) NGINX_ACTIVE=0; PROBE_WRONG_GENERATION=1 ;;
  esac
  if cmd_render; then exit 1; fi
  [[ ! -e "$NGINX_PROBE_CONFIG" && ! -e "$NGINX_UNIT_DROPIN" && ! -e "$NGINX_PROBE_DIR" ]]
  [[ ! -e "$default_conf" ]]
  if [[ "$failure" == probe ]]; then
    grep -Fxq 'systemctl stop nginx' "$test_tmp/services"
    [[ "$(grep -Fxc 'systemctl daemon-reload' "$test_tmp/services")" == 2 ]]
  else
    if grep -Fxq 'systemctl daemon-reload' "$test_tmp/services"; then exit 1; fi
  fi
  NGINX_FAIL=0; NGINX_LIVE_FAIL=0; NGINX_ACTIVE=1; PROBE_WRONG_GENERATION=0
done
: >"$test_tmp/services"
cmd_render
if grep -q '^set_real_ip_from ' "$NGINX_DIR/lpanel-00-realip.conf"; then exit 1; fi
[[ ! -e "$CF_CACHE" ]]
[[ "$(stat -c '%u:%a' "$NGINX_LOG_DIR/domains")" == "$EUID:700" ]]
grep -qx 'server_names_hash_bucket_size 512;' "$default_conf"
grep -Fxq 'RuntimeDirectory=lpanel-nginx' "$NGINX_UNIT_DROPIN"
grep -Fxq 'RuntimeDirectoryMode=0700' "$NGINX_UNIT_DROPIN"
grep -Fxq 'RuntimeDirectoryPreserve=no' "$NGINX_UNIT_DROPIN"
grep -Fxq 'KillMode=control-group' "$NGINX_UNIT_DROPIN"
grep -Fxq 'SendSIGKILL=yes' "$NGINX_UNIT_DROPIN"
[[ "$(stat -c '%u:%a' "$NGINX_PROBE_DIR")" == "$EUID:700" ]]
if grep -Eq '^ExecStartPre=' "$NGINX_UNIT_DROPIN"; then exit 1; fi
grep -Fxq "    listen unix:$NGINX_PROBE_DIR/probe.sock;" "$NGINX_PROBE_CONFIG"
DOWNLOAD_MODE=good
cmd_cloudflare_ips
grep -qx 'set_real_ip_from 104.16.0.0/13;' "$NGINX_DIR/lpanel-00-realip.conf"
grep -qx 'set_real_ip_from 2606:4700::/32;' "$NGINX_DIR/lpanel-00-realip.conf"
grep -qx 'real_ip_header CF-Connecting-IP;' "$NGINX_DIR/lpanel-00-realip.conf"
[[ "$(grep -c '^set_real_ip_from ' "$NGINX_DIR/lpanel-00-realip.conf")" == 4 ]]
[[ "$(sed -n '1p' "$test_tmp/services")" == 'nginx -t -q' ]]
[[ "$(sed -n '2p' "$test_tmp/services")" == 'candidate nginx -t -q' ]]
cp "$NGINX_DIR/lpanel-00-realip.conf" "$test_tmp/good-conf"
cp "$NGINX_PROBE_CONFIG" "$test_tmp/good-probe"

# The agent and the Cloudflare timer must exclude each other before validation.
(
  exec 7<"$AGENT_STATE/transactions"
  flock -n 7
  CF4=104.24.0.0/14
  : >"$test_tmp/services"
  if cmd_cloudflare_ips; then exit 1; fi
  [[ ! -s "$test_tmp/services" ]]
  cmp "$test_tmp/good-ips" "$CF_CACHE"
  cmp "$test_tmp/good-conf" "$NGINX_DIR/lpanel-00-realip.conf"
  cmp "$test_tmp/good-probe" "$NGINX_PROBE_CONFIG"
)

for DOWNLOAD_MODE in fail4 fail6 malformed empty; do
  : >"$test_tmp/services"
  if cmd_cloudflare_ips; then exit 1; fi
  cmp "$test_tmp/good-ips" "$CF_CACHE"
  cmp "$test_tmp/good-conf" "$NGINX_DIR/lpanel-00-realip.conf"
  [[ ! -s "$test_tmp/services" ]]
done
DOWNLOAD_MODE=good
CF4=104.24.0.0/14
NGINX_FAIL=1
: >"$test_tmp/services"
if cmd_cloudflare_ips; then exit 1; fi
cmp "$test_tmp/good-ips" "$CF_CACHE"
cmp "$test_tmp/good-conf" "$NGINX_DIR/lpanel-00-realip.conf"
if grep -q 'systemctl reload' "$test_tmp/services"; then exit 1; fi
NGINX_FAIL=0; RELOAD_FAIL=1
if cmd_cloudflare_ips; then exit 1; fi
cmp "$test_tmp/good-ips" "$CF_CACHE"
cmp "$test_tmp/good-conf" "$NGINX_DIR/lpanel-00-realip.conf"
RELOAD_FAIL=0
RELOAD_IGNORED=1
: >"$test_tmp/services"
if cmd_cloudflare_ips; then exit 1; fi
grep -Fxq 'systemctl reload nginx' "$test_tmp/services"
grep -Fxq 'systemctl restart nginx' "$test_tmp/services"
cmp "$test_tmp/good-ips" "$CF_CACHE"
cmp "$test_tmp/good-conf" "$NGINX_DIR/lpanel-00-realip.conf"
cmp "$test_tmp/good-probe" "$NGINX_PROBE_CONFIG"
cmp "$test_tmp/good-probe" "$test_tmp/served-probe"
RELOAD_IGNORED=0

# Manual Origin Certificates survive renders without editing managed nginx files.
mkdir -p "$SYSTEM_SSL/$ADMIN"
printf 'origin certificate\n' >"$SYSTEM_SSL/$ADMIN/fullchain.pem"
printf 'origin private key\n' >"$SYSTEM_SSL/$ADMIN/privkey.pem"
[[ "$(cert_for "$ADMIN")" == "$SYSTEM_SSL/$ADMIN/fullchain.pem $SYSTEM_SSL/$ADMIN/privkey.pem" ]]
mkdir -p "$LE/$ADMIN"
printf 'public certificate\n' >"$LE/$ADMIN/fullchain.pem"
printf 'public private key\n' >"$LE/$ADMIN/privkey.pem"
[[ "$(cert_for "$ADMIN")" == "$LE/$ADMIN/fullchain.pem $LE/$ADMIN/privkey.pem" ]]

# Render includes HTTP-scope real-IP trust alongside system and hosted vhosts.
cmd_render
grep -Fxq "include ${NGINX_PROBE_CONFIG%.conf}.[c]onf;" "$default_conf"
grep -Fxq "    listen unix:$NGINX_PROBE_DIR/probe.sock;" "$NGINX_PROBE_CONFIG"
render_nginx_probe /run/lpanel/nginx-probe.sock 11111111111111111111111111111111 >"$NGINX_PROBE_CONFIG"
cp "$NGINX_PROBE_CONFIG" "$test_tmp/legacy-probe"
PROBE_WRONG_GENERATION=1
if cmd_render; then exit 1; fi
cmp "$test_tmp/legacy-probe" "$NGINX_PROBE_CONFIG"
PROBE_WRONG_GENERATION=0
: >"$test_tmp/services"
cmd_render
grep -Fxq 'systemctl restart nginx' "$test_tmp/services"
grep -Fxq "    listen unix:$NGINX_PROBE_DIR/probe.sock;" "$NGINX_PROBE_CONFIG"
cmp "$test_tmp/good-conf" "$NGINX_DIR/lpanel-00-realip.conf"
grep -q 'X-Forwarded-For \$remote_addr;' "$NGINX_DIR/lpanel-account.conf"
printf 'hosted customer config\n' >"$NGINX_DIR/customer.conf"
printf '# previous panel config\n' >>"$NGINX_DIR/lpanel-panel.conf"
cp "$NGINX_DIR/lpanel-panel.conf" "$test_tmp/good-panel"
NGINX_FAIL=1
if cmd_render; then exit 1; fi
cmp "$test_tmp/good-panel" "$NGINX_DIR/lpanel-panel.conf"
[[ "$(cat "$NGINX_DIR/customer.conf")" == 'hosted customer config' ]]
NGINX_FAIL=0
RELOAD_FAIL=1
if cmd_render; then exit 1; fi
cmp "$test_tmp/good-panel" "$NGINX_DIR/lpanel-panel.conf"
RELOAD_FAIL=0
cp "$NGINX_PROBE_CONFIG" "$test_tmp/good-probe"
RELOAD_IGNORED=1
: >"$test_tmp/services"
if cmd_render; then exit 1; fi
grep -Fxq 'systemctl reload nginx' "$test_tmp/services"
grep -Fxq 'systemctl restart nginx' "$test_tmp/services"
cmp "$test_tmp/good-panel" "$NGINX_DIR/lpanel-panel.conf"
cmp "$test_tmp/good-probe" "$NGINX_PROBE_CONFIG"
cmp "$test_tmp/good-probe" "$test_tmp/served-probe"
RELOAD_IGNORED=0

# A failed file write after earlier replacements must also roll back the batch.
# shellcheck disable=SC1090
source <(declare -f atomic_install | sed '1s/atomic_install/real_atomic_install/')
atomic_install() {
  if [[ -f "$test_tmp/fail-write" && "$2" == "$NGINX_DIR/lpanel-panel.conf" ]]; then
    rm "$test_tmp/fail-write"
    return 1
  fi
  real_atomic_install "$@"
}
touch "$test_tmp/fail-write"
if cmd_render; then exit 1; fi
cmp "$test_tmp/good-panel" "$NGINX_DIR/lpanel-panel.conf"
cmp "$test_tmp/good-conf" "$NGINX_DIR/lpanel-00-realip.conf"

# Upgrades secure existing 0644 logs before nginx runs.
legacy_log="$NGINX_LOG_DIR/domains/example.test.access.log"
printf 'existing access log\n' >"$legacy_log"
chmod 0644 "$legacy_log"
chmod 0755 "$NGINX_LOG_DIR/domains"
cmd_render
[[ "$(stat -c '%u:%a' "$NGINX_LOG_DIR/domains")" == "$EUID:700" ]]
grep -qx 'existing access log' "$legacy_log"

# Renewed certificates can keep the same paths and render identical vhosts.
cp "$NGINX_PROBE_CONFIG" "$test_tmp/good-probe"
cp "$NGINX_DIR/lpanel-admin.conf" "$test_tmp/good-admin"
printf 'renewed certificate\n' >"$LE/$ADMIN/fullchain.pem"
: >"$test_tmp/services"
cmd_render
cmp "$test_tmp/good-admin" "$NGINX_DIR/lpanel-admin.conf"
if cmp -s "$test_tmp/good-probe" "$NGINX_PROBE_CONFIG"; then exit 1; fi
cmp "$NGINX_PROBE_CONFIG" "$test_tmp/served-probe"
grep -Fxq 'systemctl reload nginx' "$test_tmp/services"
if grep -Fxq 'systemctl restart nginx' "$test_tmp/services"; then exit 1; fi

# Config rollback preserves the tighter permissions.
chmod 0755 "$NGINX_LOG_DIR/domains"
NGINX_LIVE_FAIL=1
printf '# previous panel config\n' >>"$NGINX_DIR/lpanel-panel.conf"
cp "$NGINX_DIR/lpanel-panel.conf" "$test_tmp/good-panel"
if cmd_render; then exit 1; fi
NGINX_LIVE_FAIL=0
cmp "$test_tmp/good-panel" "$NGINX_DIR/lpanel-panel.conf"
[[ "$(stat -c '%u:%a' "$NGINX_LOG_DIR/domains")" == "$EUID:700" ]]

# An unexpected log-directory symlink blocks render before nginx and is left alone.
mv "$NGINX_LOG_DIR/domains" "$NGINX_LOG_DIR/old-domains"
mkdir -m 0755 "$test_tmp/log-link-target"
ln -s "$test_tmp/log-link-target" "$NGINX_LOG_DIR/domains"
: >"$test_tmp/services"
if cmd_render; then exit 1; fi
[[ ! -s "$test_tmp/services" ]]
[[ "$(stat -c %a "$test_tmp/log-link-target")" == 755 ]]
rm "$NGINX_LOG_DIR/domains"
mv "$NGINX_LOG_DIR/old-domains" "$NGINX_LOG_DIR/domains"

# A pre-existing warning may persist. Adding another instance of that warning
# must fail candidate validation before any live changes or service commands.
EXISTING_CONFLICTS=1
CANDIDATE_CONFLICTS=1
cmd_render
cp "$NGINX_DIR/lpanel-panel.conf" "$test_tmp/good-panel"
cp "$NGINX_PROBE_CONFIG" "$test_tmp/good-probe"
panel_inode="$(stat -c %i "$NGINX_DIR/lpanel-panel.conf")"
CANDIDATE_CONFLICTS=2
: >"$test_tmp/services"
if cmd_render 2>"$test_tmp/conflict-error"; then exit 1; fi
grep -q 'conflicting server name' "$test_tmp/conflict-error"
cmp "$test_tmp/good-panel" "$NGINX_DIR/lpanel-panel.conf"
cmp "$test_tmp/good-probe" "$NGINX_PROBE_CONFIG"
[[ "$(stat -c %i "$NGINX_DIR/lpanel-panel.conf")" == "$panel_inode" ]]
if grep -q '^systemctl ' "$test_tmp/services"; then exit 1; fi
EXISTING_CONFLICTS=0
CANDIDATE_CONFLICTS=0

# The duplicate diagnostic can point at either config, depending on include order.
admin_conf="$NGINX_DIR/zz-local.conf"
render_default >"$default_conf"
printf 'server_names_hash_bucket_size 1024;\n' >"$admin_conf"
for ADMIN_HASH_CONF in "$default_conf" "$admin_conf"; do
  : >"$test_tmp/services"
  cmd_render
  if grep -q '^server_names_hash_bucket_size ' "$default_conf"; then exit 1; fi
  grep -qx 'server_names_hash_bucket_size 1024;' "$admin_conf"
  [[ "$(grep -c '^candidate nginx -t -q$' "$test_tmp/services")" == 2 ]]
  [[ "$(grep -c '^nginx -t -q$' "$test_tmp/services")" == 2 ]]
  grep -qx 'systemctl reload nginx' "$test_tmp/services"
done

# If nginx still rejects the candidate after removing the fallback, leave the live files untouched.
printf '# previous managed default\n' >>"$default_conf"
cp "$default_conf" "$test_tmp/good-default"
default_inode="$(stat -c %i "$default_conf")"
ADMIN_HASH_VALID=0
: >"$test_tmp/services"
if cmd_render; then exit 1; fi
cmp "$test_tmp/good-default" "$default_conf"
[[ "$(stat -c %i "$default_conf")" == "$default_inode" ]]
grep -qx 'server_names_hash_bucket_size 1024;' "$admin_conf"
[[ "$(grep -c '^candidate nginx -t -q$' "$test_tmp/services")" == 2 ]]
[[ "$(grep -c '^nginx -t -q$' "$test_tmp/services")" == 1 ]]
if grep -q '^systemctl ' "$test_tmp/services"; then exit 1; fi
ADMIN_HASH_CONF=""
ADMIN_HASH_VALID=1
rm "$admin_conf"
cmd_render
grep -qx 'server_names_hash_bucket_size 512;' "$default_conf"

# Standalone render refuses to publish during an agent restart. Activation can
# render while holding the shared lock on the inherited descriptor.
(
  exec 7<"$AGENT_STATE/transactions"
  flock -n 7
  : >"$test_tmp/services"
  if cmd_render; then exit 1; fi
  [[ ! -s "$test_tmp/services" ]]
)
(
  lock_panel_config acquire
  cmd_render
)

# Certificate selection covers mixed apex/www, IPv6, account portal and direct mail.
certbot() { printf '%s\n' "$*" >>"$test_tmp/certbot"; }
public_ip() { printf '203.0.113.10'; }
cmd_ssl
[[ "$(wc -l <"$test_tmp/certbot")" == 5 ]]
[[ "$(grep -c -- --dns-cloudflare "$test_tmp/certbot")" == 4 ]]
grep -q -- '--webroot .*--cert-name mail.example.test' "$test_tmp/certbot"
grep -q -- '--cert-name example.test -d example.test -d www.example.test' "$test_tmp/certbot"
[[ "$(grep -c -- '--deploy-hook /usr/local/sbin/lpanel-system render' "$test_tmp/certbot")" == 5 ]]
if grep -q "$CLOUDFLARE_TOKEN" "$test_tmp/certbot"; then exit 1; fi

rm "$ETC/cloudflare.ini"
: >"$test_tmp/certbot"
if cmd_ssl >"$test_tmp/no-token"; then exit 1; fi
[[ "$(wc -l <"$test_tmp/certbot")" == 2 ]]
if grep -q -- --dns-cloudflare "$test_tmp/certbot"; then exit 1; fi
grep -q 'Cloudflare Origin Certificate' "$test_tmp/no-token"
grep -q 'Full (strict)' "$test_tmp/no-token"

# Parse environment/CLI input and reject credentials that could inject INI settings.
LPANEL_CLOUDFLARE_TOKEN=test_CF-token-123 bash "$0" --cf-input
bash "$0" --cf-input --cloudflare-token test_CF-token-123
if bash "$0" --cf-input --cloudflare-token $'secret\ninjected = yes' >"$test_tmp/invalid" 2>&1; then exit 1; fi
if grep -q secret "$test_tmp/invalid"; then exit 1; fi

# Observe terminal echo for optional empty input and invalid/valid token retry.
python3 - "$ROOT" <<'PY'
import os
import pty
import select
import subprocess
import sys
import termios
import time
from pathlib import Path

script = Path(sys.argv[1]) / "tests/installer/cloudflare_test.sh"
for values in ([b""], [b"bad token", b"test_CF-token-123"]):
    master, terminal = pty.openpty()
    with subprocess.Popen(["bash", str(script), "--cf-prompt"], stdin=terminal,
                          stdout=terminal, stderr=terminal) as child:
        os.close(terminal)
        transcript = bytearray()

        def expect(marker, offset):
            deadline = time.monotonic() + 5
            while transcript.find(marker, offset) == -1:
                ready, _, _ = select.select([master], [], [], max(0, deadline - time.monotonic()))
                assert ready, f"Prompt missing: {marker!r}"
                transcript.extend(os.read(master, 4096))

        try:
            for value in values:
                expect(b"  : ", len(transcript))
                assert not termios.tcgetattr(master)[3] & termios.ECHO
                os.write(master, value + b"\n")
            expect(b"Cloudflare prompt accepted input", len(transcript))
            assert child.wait(timeout=5) == 0
            for value in values:
                assert not value or value not in transcript, "Token was echoed"
        finally:
            if child.poll() is None:
                child.kill()
            os.close(master)
PY
printf 'Cloudflare installer, real-IP rollback, certificate and token tests passed\n'
