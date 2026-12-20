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
      if [[ "${CHECK_RENDER_DOWNLOAD:-0}" == 1 ]]; then
        touch "$test_tmp/download-attempted"
        flock -n "$AGENT_STATE/transactions" true || return 1
        touch "$test_tmp/download-unlocked"
        # Simulate the timer publishing its already validated list while
        # this renderer is still downloading.
        cp "$test_tmp/good-ips" "$CF_CACHE"
      fi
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
install_database_packages() { :; }
CLOUDFLARE_TOKEN=test_CF-token-123
install_packages >/dev/null
grep -q python3-certbot-dns-cloudflare "$test_tmp/apt"
grep -qw libnginx-mod-http-lua "$test_tmp/apt"
if grep -q "$CLOUDFLARE_TOKEN" "$test_tmp/apt"; then exit 1; fi

# Fresh panel installs keep state private before the release renderer runs.
(
  PREFIX="$test_tmp/fresh/opt"; VAR="$test_tmp/fresh/var"
  ETC="$test_tmp/fresh/etc"; LOG="$test_tmp/fresh/log"
  SERVICE_USER="$(id -un)"
  LICENSE_TOKEN=test-license-token; SERVER_FP=test-server-fingerprint
  PRIVATE_IPS_STR=""
  install() {
    local args=()
    while (( $# )); do
      case "$1" in
        -o|-g) shift ;;
        /var/cache/lpanel) args+=("$test_tmp/fresh/cache") ;;
        *) args+=("$1") ;;
      esac
      shift
    done
    command install "${args[@]}"
  }
  chown() { :; }
  setup_base >/dev/null
  [[ "$(stat -c %a "$VAR")" == 750 && ! -e "$VAR/acme" ]]
)

# Both standalone bootstrap and installed system management use the same helpers.
sed -n '/^# Keep these helpers/,/^store_cloudflare_token()/ { /^store_cloudflare_token()/!p; }' \
  "$ROOT/install.sh" >"$test_tmp/installer-helpers"
sed -n '/^# Keep these helpers/,/^cert_for()/ { /^cert_for()/!p; }' \
  "$ROOT/scripts/lpanel-system" >"$test_tmp/system-helpers"
cmp "$test_tmp/installer-helpers" "$test_tmp/system-helpers"
# shellcheck disable=SC1090
source <(sed -n '/^# Keep these helpers/,/^case / { /^case /!p; }' "$ROOT/scripts/lpanel-system")
load_system_config() { :; } # Tests supply the configuration globals directly.
# shellcheck source=scripts/lpanel-update-lock
source "$ROOT/scripts/lpanel-update-lock"
AGENT_STATE="$test_tmp/agent-state"
NGINX_DIR="$test_tmp/nginx"; NGINX_LOG_DIR="$test_tmp/nginx-log"
NGINX_MAIN_CONFIG="$test_tmp/nginx.conf"
NGINX_PROBE_CONFIG="$test_tmp/nginx-probe.conf"
NGINX_PROBE_DIR="$test_tmp/run/lpanel-nginx"
NGINX_RENDER_JOURNAL="$AGENT_STATE/transactions/system-nginx.restart"
ensure_nginx_worker() { :; }
nginx_worker_proxy_membership() { printf 'present\n'; }
nginx_journal="$NGINX_RENDER_JOURNAL"
ACME_ROOT="$test_tmp/acme-fs/var/lib/lpanel-acme"; LE="$test_tmp/letsencrypt/live"
panel_state="${ACME_ROOT%/*}/lpanel"
SYSTEM_SSL="$test_tmp/system-ssl"
mkdir -p "$NGINX_DIR" "$LE" "$test_tmp/run"
install -d -m 0755 "$test_tmp/acme-fs" "$test_tmp/acme-fs/var" "${ACME_ROOT%/*}"
install -d -m 0750 "$panel_state"
printf 'private panel state\n' >"$panel_state/panel.db"
chmod 0644 "$panel_state/panel.db"
ln -s "$test_tmp/legacy-webroot" "$panel_state/acme"
printf '# main nginx config\nevents {}\nhttp {}\n' >"$NGINX_MAIN_CONFIG"
chmod 0640 "$NGINX_MAIN_CONFIG"
cp -p "$NGINX_MAIN_CONFIG" "$test_tmp/original-nginx.conf"
PANEL="$PANEL_DOMAIN"; ADMIN="$ADMIN_DOMAIN"; MAIL="$MAIL_HOST"; LANDING="$LANDING_DOMAIN"
ACCOUNT="$ACCOUNT_DOMAIN"; ACCOUNT_API=unix:/run/lpanel-account/api.sock
ACCOUNT_WEB=unix:/run/lpanel-account/web.sock; API=unix:/run/lpanel-api/proxy.sock
PREFIX="$test_tmp/prefix"; SNAKE_CERT="$test_tmp/snake.crt"; SNAKE_KEY="$test_tmp/snake.key"
LPANEL_ADMIN_EMAIL="$ADMIN_EMAIL"
NGINX_FAIL=0; NGINX_LIVE_FAIL=0; RELOAD_FAIL=0; RELOAD_IGNORED=0
NGINX_ACTIVE=1; PROBE_WRONG_GENERATION=0
NGINX_LUA=1
NGINX_DUMP_INVALID=0
NAMESPACE_MODE=isolated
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
  if [[ "${*}" == -T ]]; then
    [[ "$NGINX_LUA" == 1 ]] || return 1
    if [[ -f "$config_dir/lpanel-panel.conf" ]]; then
      printf '# configuration file %s:\n' "$config_dir/lpanel-panel.conf"
      cat "$config_dir/lpanel-panel.conf"
    fi
    return
  fi
  printf '%snginx %s\n' "${NGINX_TEST_DIR:+candidate }" "$*" >>"$test_tmp/services"
  [[ "$(stat -c '%u:%a' "$NGINX_LOG_DIR/domains")" == "$EUID:700" ]] || return 1
  [[ "$NGINX_FAIL" == 0 ]] || return 1
  if [[ "$NGINX_LIVE_FAIL" == 1 && -z "${NGINX_TEST_DIR:-}" && -f "$NGINX_PROBE_CONFIG" ]] &&
      ! cmp -s "$NGINX_PROBE_CONFIG" "$test_tmp/served-probe"; then
    return 1
  fi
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
  if [[ "$*" == '-T -q' ]]; then
    if [[ "$NGINX_DUMP_INVALID" == 1 ]]; then return 1; fi
    if [[ "$NGINX_LUA" == 0 ]]; then printf '# '; fi
    printf 'load_module modules/ngx_http_lua_module.so;\n'
  elif [[ "$NGINX_LUA" == 0 ]] && grep -Fq 'lua_need_request_body' "$config_dir/lpanel-panel.conf"; then
    printf 'nginx: [emerg] unknown directive "lua_need_request_body" in %s:123\n' \
      "${NGINX_LUA_ERROR_PATH:-$NGINX_DIR/lpanel-panel.conf}" >&2
    return 1
  fi
}
# Read the original source because Bash 5.2 can reprint heredocs incorrectly.
# shellcheck disable=SC1090
source <(sed -n '/^test_nginx_candidate() {$/,/^}$/ { s/^test_nginx_candidate()/test_nginx_mount_syscalls()/; p; }' \
  "$ROOT/scripts/lpanel-system")
test_nginx_candidate() {
  if [[ "$NAMESPACE_MODE" == in-place ]]; then return 2; fi
  if [[ "$NAMESPACE_MODE" != isolated ]]; then
    test_nginx_mount_syscalls "$@"
    return
  fi
  [[ "$3" == "$NGINX_MAIN_CONFIG" ]] || return 1
  grep -Fxq 'worker_shutdown_timeout 30s;' "$2" || return 1
  local NGINX_TEST_DIR="$1"
  local probe="${NGINX_TEST_DIR%/*}/candidate-probe.conf"
  grep -Fxq "include ${probe%.conf}.[c]onf;" "$NGINX_TEST_DIR/lpanel-00-default.conf" || return 1
  grep -Fxq "    listen unix:${NGINX_TEST_DIR%/*}/probe.sock;" "$probe" || return 1
  if [[ -n "$ADMIN_HASH_CONF" ]]; then
    # A restart reading the live tree during either test must see only the
    # administrator's directive, even when the candidate has a duplicate.
    if grep -q '^server_names_hash_bucket_size ' "$default_conf"; then
      printf 'Duplicate hash bucket visible in live config during validation\n' >&2
      return 1
    fi
    cmp "$NGINX_DIR/zz-local.conf" "$NGINX_TEST_DIR/zz-local.conf" || return 1
  fi
  nginx -t -q 2>"$4"
}
systemctl() {
  assert_config_locked || return 1
  printf 'systemctl %s\n' "$*" >>"$test_tmp/services"
  if [[ "$*" == 'restart lpanel-agent lpanel-api' ]]; then
    if [[ -f "$test_tmp/reject-author-panel-restart" ]] && grep -q '^LPANEL_AUTHOR_DOMAIN=' "$ETC/lpanel.conf"; then
      return 1
    fi
    return 0
  fi
  case "$1" in
    show)
      if [[ "$*" == 'show --property=MainPID --value lpanel-agent' ]]; then
        printf '1234\n'
        return "$?"
      fi
      [[ "$*" == 'show --property=ActiveState --value nginx' ]] || return 1
      printf '%s\n' "${NGINX_SERVICE_STATE:-active}"
      ;;
    is-active) [[ "$NGINX_ACTIVE" == 1 ]] || return 3 ;;
    reload)
      [[ "$RELOAD_FAIL" == 0 ]] || return 1
      if [[ "$RELOAD_IGNORED" == 0 ]]; then cp "$NGINX_PROBE_CONFIG" "$test_tmp/served-probe"; fi
      if [[ -f "$test_tmp/kill-on-reload" ]]; then
        rm "$test_tmp/kill-on-reload"
        kill -KILL "$BASHPID"
      fi
      ;;
    start|restart)
      cmd_recover_nginx_boot 7<&- 8<&- || return 1
      NGINX_ACTIVE=1
      cp "$NGINX_MAIN_CONFIG" "$test_tmp/served-main"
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

# Refuse an untrusted webroot before running nginx or creating a challenge directory.
mkdir -m 0755 "$test_tmp/legacy-webroot"
ln -s "$test_tmp/legacy-webroot" "$ACME_ROOT"
: >"$test_tmp/services"
if cmd_render; then exit 1; fi
[[ -L "$ACME_ROOT" && ! -e "$test_tmp/legacy-webroot/.well-known" ]]
[[ ! -s "$test_tmp/services" ]]
rm -- "$ACME_ROOT"
mkdir -m 0775 "$ACME_ROOT"
if cmd_render; then exit 1; fi
[[ "$(stat -c %a "$ACME_ROOT")" == 775 && ! -e "$ACME_ROOT/.well-known" ]]
[[ ! -s "$test_tmp/services" ]]
rmdir -- "$ACME_ROOT"
chmod 0775 "${ACME_ROOT%/*}"
if cmd_render; then exit 1; fi
[[ ! -e "$ACME_ROOT" && ! -s "$test_tmp/services" ]]
chmod 0755 "${ACME_ROOT%/*}"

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
  [[ ! -e "$NGINX_PROBE_CONFIG" && ! -e "$NGINX_PROBE_DIR" ]]
  [[ ! -e "$default_conf" ]]
  cmp "$test_tmp/original-nginx.conf" "$NGINX_MAIN_CONFIG"
  [[ "$(stat -c %a "$NGINX_MAIN_CONFIG")" == 640 ]]
  [[ "$(stat -c %a "$panel_state")" == 750 ]]
  if [[ "$failure" == probe ]]; then
    grep -Fxq 'systemctl stop nginx' "$test_tmp/services"
  fi
  if grep -Fxq 'systemctl daemon-reload' "$test_tmp/services"; then exit 1; fi
  NGINX_FAIL=0; NGINX_LIVE_FAIL=0; NGINX_ACTIVE=1; PROBE_WRONG_GENERATION=0
done
: >"$test_tmp/services"
cmd_render
[[ "$(stat -c %a "$panel_state")" == 750 ]]
[[ "$(stat -c %a "$panel_state/panel.db")" == 644 ]]
[[ "$(readlink "$panel_state/acme")" == "$test_tmp/legacy-webroot" ]]
[[ ! -e "$test_tmp/legacy-webroot/.well-known" ]]
for directory in "$ACME_ROOT" "$ACME_ROOT/.well-known" "$ACME_ROOT/.well-known/acme-challenge"; do
  [[ "$(stat -c '%u:%a' "$directory")" == "$EUID:755" ]]
done
for vhost in admin panel landing mail account; do
  grep -Fxq "        root $ACME_ROOT;" "$NGINX_DIR/lpanel-$vhost.conf"
  if [[ "$vhost" != panel && "$vhost" != admin ]] &&
    grep -q phpmyadmin "$NGINX_DIR/lpanel-$vhost.conf"; then exit 1; fi
done
panel_conf="$NGINX_DIR/lpanel-panel.conf"
admin_conf="$NGINX_DIR/lpanel-admin.conf"
grep -Fxq '    location = /phpmyadmin { return 404; }' "$admin_conf"
grep -Fxq '    location ^~ /phpmyadmin/ { return 404; }' "$admin_conf"
if grep -Eq 'lpanel-signon|fastcgi_pass|auth_request /_lpanel_phpmyadmin_auth' "$admin_conf"; then exit 1; fi
grep -Fq 'location ^~ /phpmyadmin/' "$panel_conf"
default_tls="$(sed -n '/listen 443 ssl http2 default_server;/,/^}$/p' "$default_conf")"
grep -Fxq '    ssl_protocols TLSv1.2 TLSv1.3;' <<<"$default_tls"
grep -Fxq '    ssl_reject_handshake on;' <<<"$default_tls"
grep -Fq 'location = /phpmyadmin/ { rewrite ^ /phpmyadmin/index.php last; }' "$panel_conf"
for zone in \
  'limit_req_zone $binary_remote_addr zone=lpanel_pma_ip_rate:1m rate=5r/s;' \
  'limit_req_zone $binary_remote_addr zone=lpanel_pma_denied_rate:1m rate=1r/s;' \
  'limit_req_zone $lpanel_pma_service zone=lpanel_pma_rate:1m rate=20r/s;' \
  'limit_req_zone $lpanel_pma_user zone=lpanel_pma_user_rate:1m rate=2r/s;' \
  'limit_conn_zone $binary_remote_addr zone=lpanel_pma_ip_conn:1m;' \
  'limit_conn_zone $lpanel_pma_user zone=lpanel_pma_user_conn:1m;' \
  'limit_conn_zone $lpanel_pma_service zone=lpanel_pma_conn:1m;'; do
  grep -Fxq "$zone" "$default_conf"
done
grep -Fq '"$request_method $uri $server_protocol"' "$default_conf"
grep -Fxq '    /phpmyadmin/lpanel-signon.php no-referrer;' "$default_conf"
grep -Fxq '    ~^/phpmyadmin(?:/|$) same-origin;' "$default_conf"
grep -Fq "lpanel-signon.php $PREFIX/current/packaging/phpmyadmin/signon.php;" "$panel_conf"
for role in panel admin; do
  grep -Fxq "    access_log /var/log/nginx/lpanel-$role.access.log lpanel_panel;" "$NGINX_DIR/lpanel-$role.conf"
  grep -Fxq '    location ^~ /api/internal/phpmyadmin/ { return 404; }' "$NGINX_DIR/lpanel-$role.conf"
  grep -Fxq '    add_header X-Frame-Options "DENY" always;' "$NGINX_DIR/lpanel-$role.conf"
done
grep -Fxq '    add_header Referrer-Policy "$lpanel_panel_referrer_policy" always;' "$panel_conf"
grep -Fxq '    add_header Content-Security-Policy "$lpanel_client_csp" always;' "$panel_conf"
grep -Fxq 'map $request_uri $lpanel_terminal_csp {' "$default_conf"
grep -F '    ~^/terminal(?:[?]|$) ' "$default_conf" |
  grep -Fq "style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self' wss://$PANEL;"
grep -Fxq '    default $lpanel_terminal_csp;' "$default_conf"
grep -Fxq '        proxy_set_header Upgrade $http_upgrade;' "$panel_conf"
for csp_conf in "$admin_conf" "$default_conf"; do
  grep -Fq "default-src 'none'; script-src 'self'; style-src 'self';" "$csp_conf"
  grep -Fq "frame-ancestors 'none'" "$csp_conf"
done
auth_location="$(sed -n '/^    location = \/_lpanel_phpmyadmin_auth {$/,/^    }$/p' "$panel_conf")"
for directive in \
  'internal;' 'proxy_pass http://unix:/run/lpanel-api/proxy.sock:/api/internal/phpmyadmin/session;' \
  'proxy_method GET;' 'proxy_pass_request_body off;' 'proxy_cache off;' \
  'proxy_set_header Host $host;' 'proxy_set_header Cookie $http_cookie;' 'proxy_set_header X-Real-IP $remote_addr;' \
  'proxy_set_header X-Lpanel-Pma-Entry $pma_entry;' 'proxy_set_header X-Lpanel-Pma-Launch $lpanel_pma_launch;'; do
  grep -Fxq "        $directive" <<<"$auth_location"
done
php_location="$(sed -n '/^        location .*?<pma_script>/,/^        }$/p' "$panel_conf")"
grep -Fq 'index\.php|url\.php|js/messages\.php|lpanel-signon\.php' <<<"$php_location"
for directive in \
  'set $pma_entry $pma_script;' 'satisfy all;' 'auth_request /_lpanel_phpmyadmin_auth;' \
  'set $lpanel_pma_launch $arg_t;' \
  'auth_request_set $lpanel_pma_session $upstream_http_x_lpanel_pma_session;' \
  'auth_request_set $lpanel_pma_user $upstream_http_x_lpanel_pma_user;' \
  'auth_request_set $lpanel_pma_admin_launch $upstream_http_x_lpanel_pma_admin_launch;' \
  'error_page 401 403 = @lpanel_phpmyadmin_denied;' \
  'try_files "" @lpanel_phpmyadmin_authorized;'; do
  grep -Fxq "            $directive" <<<"$php_location"
done
denied_location="$(sed -n '/^    location @lpanel_phpmyadmin_denied {$/,/^    }$/p' "$panel_conf")"
grep -Fxq '        limit_req zone=lpanel_pma_denied_rate burst=2 nodelay;' <<<"$denied_location"
grep -Fxq '        limit_req_status 429;' <<<"$denied_location"
grep -Fxq '        try_files "" =401;' <<<"$denied_location"
if grep -Eq 'fastcgi_pass|limit_conn |zone=lpanel_pma_(ip_rate|rate) ' <<<"$denied_location" ||
   grep -Eq 'fastcgi_pass|limit_req |limit_conn ' <<<"$php_location"; then
  exit 1
fi

authorized_location="$(sed -n '/^    location @lpanel_phpmyadmin_authorized {$/,/^    }$/p' "$panel_conf")"
[[ "$(grep -Fc 'fastcgi_pass unix:/run/php/lpanel-pma.sock;' "$panel_conf")" == 1 ]]
for directive in \
  'if ($lpanel_pma_user = "") { return 403; }' \
  'limit_req zone=lpanel_pma_ip_rate burst=10 nodelay;' \
  'limit_req zone=lpanel_pma_rate burst=20 nodelay;' \
  'limit_req zone=lpanel_pma_user_rate burst=8 nodelay;' \
  'limit_conn lpanel_pma_user_conn 2;' \
  'limit_conn lpanel_pma_ip_conn 8;' 'limit_conn lpanel_pma_conn 12;' \
  'limit_req_log_level notice;' 'limit_conn_log_level notice;' \
  'limit_req_status 429;' 'limit_conn_status 429;' \
  'client_body_timeout 15s;' 'satisfy all;' 'lua_need_request_body off;' 'access_by_lua_block {' \
  'fastcgi_param SCRIPT_FILENAME $lpanel_pma_filename;' \
  'fastcgi_param LPANEL_PMA_SESSION $lpanel_pma_session;' \
  'fastcgi_param LPANEL_PMA_ADMIN_LAUNCH $lpanel_pma_admin_launch;' \
  'fastcgi_request_buffering on;' 'fastcgi_max_temp_file_size 0;' \
  'fastcgi_hide_header Referrer-Policy;' 'fastcgi_read_timeout 70s;' \
  'fastcgi_pass unix:/run/php/lpanel-pma.sock;'; do
  grep -Fxq "        $directive" <<<"$authorized_location"
done
if grep -Fq 'LPANEL_PMA_API_PORT' <<<"$authorized_location"; then exit 1; fi
grep -Fq "stream_socket_client('unix:///run/lpanel-pma/exchange.sock'" "$ROOT/packaging/phpmyadmin/signon.php"
grep -Fq "json_encode(['token' => \$token]" "$ROOT/packaging/phpmyadmin/signon.php"
if grep -Ei '127\.0\.0\.1|tcp://|Cookie:|X-CSRF-Token|\$_COOKIE|\$_SERVER\[.HTTP_' \
    "$ROOT/packaging/phpmyadmin/signon.php"; then exit 1; fi
for lua_line in \
  'string.match(ngx.var.lpanel_pma_user or "", "^%d+$")' \
  'local upload_timeout = 30' 'ngx.sleep(upload_timeout)' \
  'ngx.req.read_body()' 'assert(ngx.thread.kill(timer))' 'if ngx.now() >= deadline then'; do
  grep -Fq "$lua_line" <<<"$authorized_location"
done
[[ "$(grep -Fc 'return ngx.exit(ngx.HTTP_REQUEST_TIMEOUT)' <<<"$authorized_location")" == 2 ]]
if grep -Fq 'zone=lpanel_pma_denied_rate' <<<"$authorized_location"; then exit 1; fi
grep -Fxq 'worker_shutdown_timeout 30s;' "$NGINX_MAIN_CONFIG"
[[ "$(stat -c %a "$NGINX_MAIN_CONFIG")" == 640 ]]
if grep -q '^set_real_ip_from ' "$NGINX_DIR/lpanel-00-realip.conf"; then exit 1; fi
[[ ! -e "$CF_CACHE" ]]
[[ "$(stat -c '%u:%a' "$NGINX_LOG_DIR/domains")" == "$EUID:700" ]]
grep -qx 'server_names_hash_bucket_size 512;' "$default_conf"
[[ "$(stat -c '%u:%a' "$NGINX_PROBE_DIR")" == "$EUID:700" ]]
grep -Fxq "    listen unix:$NGINX_PROBE_DIR/probe.sock;" "$NGINX_PROBE_CONFIG"
[[ "$(sed -n '1p' "$test_tmp/services")" == 'nginx -T -q' ]]
[[ "$(sed -n '2p' "$test_tmp/services")" == 'candidate nginx -t -q' ]]

# Without an installed phpMyAdmin, missing Lua keeps authenticated PHP requests closed.
NGINX_LUA=0 NGINX_LUA_ERROR_PATH="$NGINX_DIR/./lpanel-panel.conf" cmd_render >"$test_tmp/pma-disabled"
grep -Fq 'phpMyAdmin PHP endpoints disabled' "$test_tmp/pma-disabled"
grep -Fxq '    location @lpanel_phpmyadmin_authorized { return 503; }' "$panel_conf"
grep -Fq 'auth_request /_lpanel_phpmyadmin_auth;' "$panel_conf"
if grep -Eq 'fastcgi_pass|access_by_lua_block' "$panel_conf"; then exit 1; fi
# Restricted hosts must reach the same fail-closed result inside the journal.
NGINX_LUA=0 NGINX_LUA_ERROR_PATH="$NGINX_DIR//lpanel-panel.conf" NAMESPACE_MODE=in-place cmd_render
grep -Fxq '    location @lpanel_phpmyadmin_authorized { return 503; }' "$panel_conf"
# The same diagnostic in another vhost must still fail the render.
cp "$panel_conf" "$test_tmp/pma-disabled.conf"
if NGINX_LUA=0 NGINX_LUA_ERROR_PATH="$NGINX_DIR/./custom/lpanel-panel.conf" cmd_render; then exit 1; fi
cmp "$test_tmp/pma-disabled.conf" "$panel_conf"

# Repairing invalid live files can restore the Lua endpoints before installation.
NGINX_DUMP_INVALID=1 cmd_render
grep -Fq 'access_by_lua_block' "$panel_conf"
NGINX_DUMP_INVALID=1 NAMESPACE_MODE=in-place cmd_render
grep -Fq 'access_by_lua_block' "$panel_conf"

# Repairing an invalid live config validates the Lua-enabled candidate when
# phpMyAdmin is installed. Missing Lua must preserve the previous vhost.
mkdir -p "$PREFIX/tools/phpmyadmin/5.2.3"
ln -s 5.2.3 "$PREFIX/tools/phpmyadmin/current"
NGINX_DUMP_INVALID=1 cmd_render
grep -Fq 'access_by_lua_block' "$panel_conf"
cp "$panel_conf" "$test_tmp/installed-pma.conf"
: >"$test_tmp/services"
if NGINX_LUA=0 cmd_render; then exit 1; fi
cmp "$test_tmp/installed-pma.conf" "$panel_conf"
if NGINX_LUA=0 NAMESPACE_MODE=in-place cmd_render; then exit 1; fi
cmp "$test_tmp/installed-pma.conf" "$panel_conf"
if grep -Eq '^systemctl (start|restart|reload|stop) nginx$' "$test_tmp/services"; then exit 1; fi

DOWNLOAD_MODE=good
cmd_cloudflare_ips
(
  # The firewall must receive the exact installed ranges after nginx has
  # served the new generation, while the config lock is still held.
  cp "$NGINX_DIR/lpanel-00-realip.conf" "$test_tmp/before-firewall-refresh"
  cp "$CF_CACHE" "$test_tmp/before-firewall-cache"
  CF4=198.41.128.0/17
  CF6=2a06:98c0::/29
  refresh_firewall_proxies() {
    assert_config_locked &&
      cmp "$NGINX_PROBE_CONFIG" "$test_tmp/served-probe" &&
      grep -Fxq 'set_real_ip_from 198.41.128.0/17;' "$NGINX_DIR/lpanel-00-realip.conf" &&
      grep -Fxq 'set_real_ip_from 2a06:98c0::/29;' "$NGINX_DIR/lpanel-00-realip.conf" || return 1
    touch "$test_tmp/firewall-refresh-called"
    return 1
  }
  if cmd_cloudflare_ips; then exit 1; fi
  [[ -f "$test_tmp/firewall-refresh-called" ]]
  cmp "$NGINX_DIR/lpanel-00-realip.conf" "$test_tmp/before-firewall-refresh"
  cmp "$CF_CACHE" "$test_tmp/before-firewall-cache"
)
grep -qx 'set_real_ip_from 104.16.0.0/13;' "$NGINX_DIR/lpanel-00-realip.conf"
grep -qx 'set_real_ip_from 2606:4700::/32;' "$NGINX_DIR/lpanel-00-realip.conf"
grep -qx 'real_ip_header CF-Connecting-IP;' "$NGINX_DIR/lpanel-00-realip.conf"
[[ "$(grep -c '^set_real_ip_from ' "$NGINX_DIR/lpanel-00-realip.conf")" == 4 ]]
cp "$NGINX_DIR/lpanel-00-realip.conf" "$test_tmp/good-conf"
cp "$NGINX_PROBE_CONFIG" "$test_tmp/good-probe"

# A cache miss downloads outside the config lock, then uses the cache if
# another process published a valid list in the meantime.
rm "$CF_CACHE"
(
  CHECK_RENDER_DOWNLOAD=1 CF4=104.24.0.0/14
  cmd_render
)
[[ -f "$test_tmp/download-unlocked" ]]
cmp "$test_tmp/good-ips" "$CF_CACHE"
cmp "$test_tmp/good-conf" "$NGINX_DIR/lpanel-00-realip.conf"

rm "$CF_CACHE"
cmd_render
cmp "$test_tmp/good-ips" "$CF_CACHE"

# Activation supplies the lock and relies on the timer on a cache miss.
rm "$CF_CACHE" "$test_tmp/download-unlocked" "$test_tmp/download-attempted"
(
  lock_panel_config acquire
  CHECK_RENDER_DOWNLOAD=1 CF4=104.24.0.0/14
  cmd_render
)
[[ ! -e "$CF_CACHE" && ! -e "$test_tmp/download-attempted" ]]
cmp "$test_tmp/good-conf" "$NGINX_DIR/lpanel-00-realip.conf"
cp "$test_tmp/good-ips" "$CF_CACHE"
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
grep -Fxq '        proxy_pass http://unix:/run/lpanel-account/web.sock:;' "$NGINX_DIR/lpanel-account.conf"
for vhost in admin panel; do
  auth_location="$(sed -n '\|^    location /api/auth/ {|,\|^    }|p' "$NGINX_DIR/lpanel-$vhost.conf")"
  grep -Fxq '        proxy_pass http://unix:/run/lpanel-api/proxy.sock:;' <<<"$auth_location"
  grep -Fxq '        proxy_set_header X-Real-IP $remote_addr;' <<<"$auth_location"
  grep -Fxq '        client_max_body_size 16k;' <<<"$auth_location"
  grep -Fxq '    client_max_body_size 256m;' "$NGINX_DIR/lpanel-$vhost.conf"
  upload_location="$(sed -n '/^    location ~ .*\/files\/.*\/upload/,/^    }/p' "$NGINX_DIR/lpanel-$vhost.conf")"
  grep -Fxq '    location ~ ^/api/(admin|client)/files/[^/]+/upload/?$ {' <<<"$upload_location"
  grep -Fxq '        proxy_pass http://unix:/run/lpanel-api/proxy.sock:;' <<<"$upload_location"
  grep -Fxq '        proxy_http_version 1.1;' <<<"$upload_location"
  grep -Fxq '        proxy_request_buffering off;' <<<"$upload_location"
  grep -Fxq '        client_max_body_size 16m;' <<<"$upload_location"
done
cpanel_location="$(sed -n '\|^    location = /api/admin/cpanel-imports/archives {|,\|^    }|p' "$NGINX_DIR/lpanel-admin.conf")"
grep -Fxq '        proxy_pass http://unix:/run/lpanel-api/proxy.sock:;' <<<"$cpanel_location"
grep -Fxq '        proxy_request_buffering off;' <<<"$cpanel_location"
grep -Fxq '        client_max_body_size 2g;' <<<"$cpanel_location"
grep -Fxq '        proxy_read_timeout 1210s;' <<<"$cpanel_location"
! grep -Fq '/api/admin/cpanel-imports/archives' "$NGINX_DIR/lpanel-panel.conf"
git_location="$(sed -n '\|^    location \^~ /api/git/ {|,\|^    }|p' "$NGINX_DIR/lpanel-panel.conf")"
grep -Fxq '        proxy_pass http://unix:/run/lpanel-api/proxy.sock:;' <<<"$git_location"
grep -Fxq '        proxy_request_buffering off;' <<<"$git_location"
grep -Fxq '        client_max_body_size 16m;' <<<"$git_location"
for path in /api/admin/system/rebuild /api/admin/system/rebuild/; do
  rebuild_location="$(sed -n "\\|^    location = $path {|,\\|^    }|p" "$NGINX_DIR/lpanel-admin.conf")"
  grep -Fxq '        proxy_pass http://unix:/run/lpanel-api/proxy.sock:;' <<<"$rebuild_location"
  grep -Fxq '        client_max_body_size 1k;' <<<"$rebuild_location"
done
grep -Fxq 'Environment=LPANEL_API_PROXY_SOCKET=/run/lpanel-api/proxy.sock' \
  "$ROOT/packaging/systemd/panel/lpanel-api.service"
grep -Fxq '        proxy_pass http://unix:/run/lpanel-api/proxy.sock:;' "$NGINX_DIR/lpanel-landing.conf"
landing_conf="$NGINX_DIR/lpanel-landing.conf"
grep -Fq "script-src 'self'; style-src 'self'" "$landing_conf"
grep -Fxq '    location = / { rewrite ^ /api/public/storefront last; }' "$landing_conf"
storefront_location="$(sed -n '\|^    location = /api/public/storefront {|,\|^    }|p' "$landing_conf")"
grep -Fxq '        internal;' <<<"$storefront_location"
grep -Fxq '        error_page 404 500 502 503 504 = /index.html;' <<<"$storefront_location"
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
[[ "$(stat -c %a "$panel_state")" == 750 ]]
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

# Interrupt a partial live write so recovery is exercised across processes.
# shellcheck disable=SC1090
source <(sed -n '/^atomic_install() {/,/^}$/ { s/^atomic_install()/real_atomic_install()/; p; }' \
  "$ROOT/scripts/lpanel-system")
atomic_install() {
  real_atomic_install "$@" || return 1
  if [[ -f "$test_tmp/kill-on-write" && "$2" == "$default_conf" ]]; then
    rm "$test_tmp/kill-on-write"
    kill -KILL "$BASHPID"
  fi
}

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

# Denied namespace or bind setup uses the same locked transaction. A failed
# live test restores existing files and removes newly created vhosts.
cat >"$test_tmp/mount-syscalls.py" <<'PY'
import ctypes
import errno
from types import SimpleNamespace
import subprocess
import sys

mode = sys.argv[1]
sys.argv[:] = ["-", *sys.argv[2:]]
source_dir, target_dir, source_main, target_main = [arg.encode() for arg in sys.argv[1:]]
calls = []


def result(expected, error=0):
    def syscall(*args):
        assert args == expected
        calls.append(args)
        ctypes.set_errno(error)
        return -1 if error else 0
    return syscall


unshare = result((0x20000,), errno.EPERM if mode == "denied" else 0)
mounts = [
    result((None, b"/", None, 0x44000, None),
           errno.EACCES if mode == "propagation-denied" else 0),
    result((source_dir, target_dir, None, 0x1000, None)),
    result((source_main, target_main, None, 0x1000, None),
           {"bind-denied": errno.EPERM, "bind-failed": errno.ENOTDIR}.get(mode, 0)),
]


def mount(*args):
    return mounts[len(calls) - 1](*args)


def nginx(args):
    assert len(calls) == 4
    assert args == ["nginx", "-t", "-q"]
    return SimpleNamespace(returncode=77 if mode == "nginx-failed" else 0)


ctypes.CDLL = lambda *args, **kwargs: SimpleNamespace(unshare=unshare, mount=mount)
subprocess.run = nginx
exec(compile(sys.stdin.read(), "<nginx mount validation>", "exec"))
PY
cat >"$test_tmp/journal-fsync.py" <<'PY'
import errno
import os
from pathlib import Path
import sys

failure, journal = map(Path, sys.argv[1:3])
sys.argv[:] = ["-", *sys.argv[2:]]
fsync = os.fsync
unlink = Path.unlink
phase = failure.read_text().strip()


def fail_sync(fd):
    path = Path(os.readlink(f"/proc/self/fd/{fd}"))
    if failure.exists() and path == journal and (
        phase == "apply" and (journal / "service").stat().st_size
    ):
        failure.unlink()
        raise OSError(errno.EIO, f"injected nginx {phase} fsync failure")
    fsync(fd)


def fail_marker_unlink(path, *args, **kwargs):
    if path == journal / "decision":
        raise OSError(errno.EIO, "the decision slot may only be replaced")
    return unlink(path, *args, **kwargs)


os.fsync = fail_sync
Path.unlink = fail_marker_unlink
exec(compile(sys.stdin.read(), "<nginx render journal>", "exec"))
PY
cat >"$test_tmp/full-filesystem.py" <<'PY'
import errno
import os
import sys

sys.argv[:] = ["-", *sys.argv[1:]]
source = compile(sys.stdin.read(), "<full filesystem>", "exec")


def deny_allocation(event, args):
    write = event == "open" and args[2] & (os.O_WRONLY | os.O_RDWR | os.O_CREAT)
    new_entry = event == "os.rename" and not os.path.lexists(args[1])
    if write or new_entry or event in ("os.mkdir", "os.link", "os.symlink", "os.truncate"):
        raise OSError(errno.ENOSPC, "all new block and inode allocations denied")


sys.addaudithook(deny_allocation)
exec(source)
PY
cat >"$test_tmp/backup-device.py" <<'PY'
import os
from pathlib import Path
import sys

lstat = Path.lstat


def remapped_device(path):
    metadata = list(lstat(path))
    if path.name.startswith(".lpanel-render-backup-"):
        metadata[2] += 1
    return os.stat_result(metadata)


Path.lstat = remapped_device
sys.argv[:] = ["-", *sys.argv[1:]]
exec(compile(sys.stdin.read(), "<remapped backup device>", "exec"))
PY
python3() {
  local -a args=("$@")
  if [[ "$1" == -I ]]; then args=("${@:2}"); fi
  if [[ ${#args[@]} == 5 && "${args[0]}" == - && "${args[2]}" == "$NGINX_DIR" ]]; then
    command python3 -I "$test_tmp/mount-syscalls.py" "$NAMESPACE_MODE" "${args[@]:1}"
  elif [[ ${#args[@]} == 3 && "${args[0]}" == - && "${args[1]}" == "$nginx_journal" && -f "$test_tmp/fail-journal-sync" ]]; then
    command python3 -I "$test_tmp/journal-fsync.py" "$test_tmp/fail-journal-sync" "${args[@]:1}"
  elif [[ "${args[0]}" == - && -e "$nginx_journal" && -f "$test_tmp/full-filesystem" ]]; then
    command python3 -I "$test_tmp/full-filesystem.py" "${args[@]:1}"
  elif [[ "${args[1]:-}" == "$nginx_journal" && "${args[2]:-}" == restore && -f "$test_tmp/remap-backup-device" ]]; then
    command python3 -I "$test_tmp/backup-device.py" "${args[@]:1}"
  else
    command python3 "$@"
  fi
}

sync() {
  if [[ "$*" == "-- $nginx_journal" && -s "$nginx_journal/decision" &&
        -f "$test_tmp/fail-journal-sync" && "$(<"$test_tmp/fail-journal-sync")" == commit ]]; then
    rm "$test_tmp/fail-journal-sync"
    printf 'injected nginx commit fsync failure\n' >&2
    return 1
  fi
  command sync "$@"
}

# Every new allocation fails once the journal has been prepared. Restoring
# the old config and clearing the journal must still succeed.
NAMESPACE_MODE=denied
touch "$test_tmp/full-filesystem"
: >"$test_tmp/services"
if cmd_render >"$test_tmp/enospc-output" 2>&1; then exit 1; fi
rm "$test_tmp/full-filesystem"
grep -Fq 'all new block and inode allocations denied' "$test_tmp/enospc-output"
[[ ! -e "$nginx_journal" && ! -e "${nginx_journal%.restart}.done" ]]
[[ "$(grep -Fxc 'nginx -T -q' "$test_tmp/services")" == 1 ]]
[[ "$(grep -Fxc 'nginx -t -q' "$test_tmp/services")" == 1 ]]
if grep -Eq '^systemctl (start|restart|reload|stop|daemon-reload)' "$test_tmp/services"; then exit 1; fi
cmp "$test_tmp/good-panel" "$NGINX_DIR/lpanel-panel.conf"
cmp "$test_tmp/good-conf" "$NGINX_DIR/lpanel-00-realip.conf"
cmp "$NGINX_PROBE_CONFIG" "$test_tmp/served-probe"

cp "$NGINX_PROBE_CONFIG" "$test_tmp/good-probe"
cp "$default_conf" "$test_tmp/good-default"
rm "$NGINX_DIR/lpanel-panel.conf"
ln -s "$test_tmp/good-panel" "$NGINX_DIR/lpanel-panel.conf"
rm "$NGINX_DIR/lpanel-account.conf"
cp -p "$test_tmp/original-nginx.conf" "$NGINX_MAIN_CONFIG"
for NAMESPACE_MODE in denied propagation-denied bind-denied; do
  NGINX_LIVE_FAIL=1
  : >"$test_tmp/services"
  if cmd_render >"$test_tmp/fallback-output" 2>&1; then exit 1; fi
  grep -Fq 'checking config in place' "$test_tmp/fallback-output"
  grep -Fq 'nginx rejected the new config' "$test_tmp/fallback-output"
  [[ "$(grep -Fxc 'nginx -T -q' "$test_tmp/services")" == 1 ]]
  [[ "$(grep -Fxc 'nginx -t -q' "$test_tmp/services")" == 2 ]]
  if grep -Eq '^systemctl (start|restart|reload|stop|daemon-reload)' "$test_tmp/services"; then exit 1; fi
  cmp "$test_tmp/original-nginx.conf" "$NGINX_MAIN_CONFIG"
  [[ "$(stat -c %a "$NGINX_MAIN_CONFIG")" == 640 ]]
  cmp "$test_tmp/good-panel" "$NGINX_DIR/lpanel-panel.conf"
  [[ "$(readlink "$NGINX_DIR/lpanel-panel.conf")" == "$test_tmp/good-panel" ]]
  cmp "$test_tmp/good-default" "$default_conf"
  cmp "$test_tmp/good-probe" "$test_tmp/served-probe"
  cmp "$test_tmp/good-probe" "$NGINX_PROBE_CONFIG"
  [[ ! -e "$NGINX_DIR/lpanel-account.conf" ]]
  [[ ! -e "$nginx_journal" ]]
done

# A genuine ENOTDIR and an nginx failure with status 77 both fail closed.
NGINX_LIVE_FAIL=0
panel_inode="$(stat -c %i "$NGINX_DIR/lpanel-panel.conf")"
for NAMESPACE_MODE in bind-failed nginx-failed; do
  : >"$test_tmp/services"
  if cmd_render >"$test_tmp/mount-output" 2>&1; then exit 1; fi
  grep -Fq 'could not validate the nginx candidate' "$test_tmp/mount-output"
  if [[ "$NAMESPACE_MODE" == bind-failed ]]; then
    grep -Fq 'bind nginx main config: Not a directory' "$test_tmp/mount-output"
  fi
  [[ "$(cat "$test_tmp/services")" == 'nginx -T -q' ]]
  [[ "$(stat -c %i "$NGINX_DIR/lpanel-panel.conf")" == "$panel_inode" ]]
done
NAMESPACE_MODE=syscalls-ok
test_nginx_mount_syscalls "$NGINX_DIR" "$NGINX_MAIN_CONFIG" "$NGINX_MAIN_CONFIG" "$test_tmp/mount-output"

# With no journal the start hook returns even while another task holds
# the configuration lock.
(lock_panel_config acquire && cmd_recover_nginx_boot 8<&-)

# A start already past ExecStartPre can still be reading live files.
cp "$NGINX_PROBE_CONFIG" "$test_tmp/before-start"
: >"$test_tmp/services"
if NGINX_SERVICE_STATE=activating cmd_render >"$test_tmp/starting-output" 2>&1; then exit 1; fi
grep -Fq 'nginx is changing state' "$test_tmp/starting-output"
if grep -Eq '^systemctl (start|restart|reload|stop|daemon-reload)' "$test_tmp/services"; then exit 1; fi
[[ ! -e "$nginx_journal" ]]
cmp "$test_tmp/before-start" "$test_tmp/served-probe"
cmp "$test_tmp/before-start" "$NGINX_PROBE_CONFIG"

# A killed fallback leaves a durable rollback record. An intact backup
# copied to another inode is valid. Same-size content changes are rejected.
NAMESPACE_MODE=denied
default_inode="$(stat -c %i "$default_conf")"
touch "$test_tmp/kill-on-write"
: >"$test_tmp/services"
if { TMPDIR="$test_tmp" cmd_render; } >"$test_tmp/killed-write-output" 2>&1; then exit 1; fi
[[ -f "$nginx_journal/files" && ! -s "$nginx_journal/service" ]]
[[ "$(stat -c %i "$default_conf")" != "$default_inode" ]]
if (lock_panel_config acquire); then exit 1; fi
backup="$NGINX_DIR/.lpanel-render-backup-${default_conf##*/}.bak"
cp -p "$backup" "$test_tmp/intact-backup"
cp -p "$backup" "$NGINX_DIR/backup-copy"
printf X | dd of="$NGINX_DIR/backup-copy" bs=1 count=1 conv=notrunc status=none
mv -fT "$NGINX_DIR/backup-copy" "$backup"
if cmd_recover_nginx_boot >"$test_tmp/corrupt-output" 2>&1; then exit 1; fi
grep -Fq 'Corrupt nginx rollback backup' "$test_tmp/corrupt-output"
[[ -d "$nginx_journal" && "$(stat -c %i "$default_conf")" != "$default_inode" ]]
# Use the copy made while the original inode was still allocated.
mv -fT "$test_tmp/intact-backup" "$backup"
[[ "$(stat -c %i "$backup")" != "$default_inode" ]]

# Replay after a second interruption that consumed some backup links.
# shellcheck disable=SC1090
source <(sed -n '/^nginx_render_journal() {$/,/^}$/ { s/^nginx_render_journal()/real_nginx_render_journal()/; p; }' \
  "$ROOT/scripts/lpanel-system")
nginx_render_journal() {
  real_nginx_render_journal "$@" || return 1
  if [[ "$1" == restore && -f "$test_tmp/kill-after-restore" ]]; then
    rm "$test_tmp/kill-after-restore"
    kill -KILL "$BASHPID"
  fi
}
touch "$test_tmp/kill-after-restore"
touch "$test_tmp/remap-backup-device"
if cmd_recover_nginx_boot >"$test_tmp/killed-restore-output" 2>&1; then exit 1; fi
rm "$test_tmp/remap-backup-device"
[[ -d "$nginx_journal" && "$(stat -c %i "$default_conf")" != "$default_inode" ]]
NGINX_FAIL=1
if cmd_recover_nginx_boot; then exit 1; fi
[[ -d "$nginx_journal" ]]
NGINX_FAIL=0
cmd_recover_nginx_boot
[[ ! -e "$nginx_journal" ]]
if grep -Eq '^systemctl (start|restart|reload|stop|daemon-reload)' "$test_tmp/services"; then exit 1; fi
cmp "$test_tmp/good-default" "$default_conf"
cmp "$test_tmp/original-nginx.conf" "$NGINX_MAIN_CONFIG"
cmp "$test_tmp/good-probe" "$NGINX_PROBE_CONFIG"

# The start hook waits for a busy renderer even when the service was
# previously active. Recovery itself leaves the start to systemd.
touch "$test_tmp/kill-on-write"
if { TMPDIR="$test_tmp" cmd_render; } >"$test_tmp/killed-write-output" 2>&1; then exit 1; fi
[[ -f "$nginx_journal/active" && ! -s "$nginx_journal/service" ]]
NGINX_ACTIVE=0
rm "$test_tmp/served-probe"
rmdir "$NGINX_PROBE_DIR"
: >"$test_tmp/services"
(
  lock_panel_config acquire system-nginx
  cmd_recover_nginx_boot 8<&- &
  boot_pid=$!
  sleep 0.3
  kill -0 "$boot_pid"
  [[ -e "$nginx_journal" ]]
  flock -u 8
  wait "$boot_pid"
)
[[ ! -e "$nginx_journal" && -d "$NGINX_PROBE_DIR" ]]
[[ "$(cat "$test_tmp/services")" == 'nginx -t -q' && ! -e "$test_tmp/served-probe" ]]
cp "$NGINX_PROBE_CONFIG" "$test_tmp/served-probe"
cmp "$test_tmp/good-probe" "$test_tmp/served-probe"
NGINX_ACTIVE=1

# A pre-existing main-context value is updated once, preserving the comments
# and unrelated directives on the same line and across multiple lines.
cat >"$NGINX_MAIN_CONFIG" <<'EOF'
# worker_shutdown_timeout 90s;
env NAME=${{PLACEHOLDER};
http {
    map $host $mapped { worker_shutdown_timeout untouched; }
    map $host $other { default a}b; }
}
env 'NAME=worker_shutdown_timeout 90s;'; worker_shutdown_timeout # keep this comment
  60s; events {}
EOF
if [[ $EUID == 0 ]]; then chown 65534:65534 "$NGINX_MAIN_CONFIG"; fi
if command -v setfacl >/dev/null; then
  setfacl -m g:65533:r-- "$NGINX_MAIN_CONFIG"
  getfacl -cp "$NGINX_MAIN_CONFIG" >"$test_tmp/main-acl"
fi
main_metadata="$(stat -c '%u:%g:%a' "$NGINX_MAIN_CONFIG")"
python3 -I -c 'import os, sys; os.setxattr(sys.argv[1], "user.lpanel-test", b"nginx metadata")' "$NGINX_MAIN_CONFIG"
sed 's/^  60s;/  30s;/' "$NGINX_MAIN_CONFIG" |
  nginx_config_tokens panel-worker >"$test_tmp/expected-nginx.conf"
NAMESPACE_MODE=bind-denied
: >"$test_tmp/services"
cmd_render
cmp "$test_tmp/expected-nginx.conf" "$NGINX_MAIN_CONFIG"
[[ "$(stat -c '%u:%g:%a' "$NGINX_MAIN_CONFIG")" == "$main_metadata" ]]
python3 -I -c 'import os, sys; assert os.getxattr(sys.argv[1], "user.lpanel-test") == b"nginx metadata"' "$NGINX_MAIN_CONFIG"
if [[ -f "$test_tmp/main-acl" ]]; then
  getfacl -cp "$NGINX_MAIN_CONFIG" | cmp "$test_tmp/main-acl" -
fi
cmp "$NGINX_PROBE_CONFIG" "$test_tmp/served-probe"
grep -Fxq 'systemctl restart nginx' "$test_tmp/services"
main_inode="$(stat -c %i "$NGINX_MAIN_CONFIG")"
NAMESPACE_MODE=denied
: >"$test_tmp/services"
cmd_render
cmp "$test_tmp/expected-nginx.conf" "$NGINX_MAIN_CONFIG"
[[ "$(stat -c %i "$NGINX_MAIN_CONFIG")" == "$main_inode" ]]
grep -Fxq 'systemctl reload nginx' "$test_tmp/services"

# A reload can take effect before a killed renderer commits. Recovery must
# restore the old files and verify that nginx serves their generation again.
cp "$NGINX_PROBE_CONFIG" "$test_tmp/before-interrupted-reload"
mv "$CF_CACHE" "$test_tmp/before-interrupted-cache"
touch "$test_tmp/kill-on-reload"
: >"$test_tmp/services"
if { TMPDIR="$test_tmp" cmd_render; } >"$test_tmp/killed-reload-output" 2>&1; then exit 1; fi
[[ -s "$nginx_journal/service" ]]
[[ ! -e "$CF_CACHE" ]]
if cmp -s "$test_tmp/served-probe" "$test_tmp/before-interrupted-reload"; then exit 1; fi
(lock_system_config)
[[ ! -e "$nginx_journal" ]]
grep -Fxq 'systemctl stop nginx' "$test_tmp/services"
grep -Fxq 'systemctl restart nginx' "$test_tmp/services"
cmp "$test_tmp/before-interrupted-reload" "$NGINX_PROBE_CONFIG"
cmp "$test_tmp/before-interrupted-reload" "$test_tmp/served-probe"
[[ ! -e "$CF_CACHE" ]]
mv "$test_tmp/before-interrupted-cache" "$CF_CACHE"

# A failed commit sync after a verified reload must restore the old files
# and the old served generation before a new transaction can proceed.
default_inode="$(stat -c %i "$default_conf")"
for phase in apply commit; do
  printf '%s\n' "$phase" >"$test_tmp/fail-journal-sync"
  : >"$test_tmp/services"
  if cmd_render >"$test_tmp/commit-output" 2>&1; then exit 1; fi
  grep -Fq "injected nginx $phase fsync failure" "$test_tmp/commit-output"
  if [[ "$phase" == commit ]]; then
    grep -Fxq 'systemctl reload nginx' "$test_tmp/services"
    grep -Fxq 'systemctl restart nginx' "$test_tmp/services"
  elif grep -Eq '^systemctl (start|restart|reload|stop|daemon-reload)' "$test_tmp/services"; then
    exit 1
  fi
  [[ ! -e "$nginx_journal" && ! -e "${nginx_journal%.restart}.done" ]]
  [[ "$(stat -c %i "$default_conf")" == "$default_inode" ]]
  cmp "$test_tmp/before-interrupted-reload" "$NGINX_PROBE_CONFIG"
  cmp "$test_tmp/before-interrupted-reload" "$test_tmp/served-probe"
done
NAMESPACE_MODE=isolated
# The isolated-candidate stub expects a single-line timeout directive.
nginx_config_tokens shutdown-timeout <"$test_tmp/original-nginx.conf" |
  nginx_config_tokens panel-worker >"$NGINX_MAIN_CONFIG"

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
  [[ "$(grep -Fxc 'nginx -T -q' "$test_tmp/services")" == 1 ]]
  [[ "$(grep -Fxc 'nginx -t -q' "$test_tmp/services")" == 1 ]]
  grep -qx 'systemctl reload nginx' "$test_tmp/services"
done

NAMESPACE_MODE=denied
: >"$test_tmp/services"
cmd_render
if grep -q '^server_names_hash_bucket_size ' "$default_conf"; then exit 1; fi
[[ "$(grep -Fxc 'nginx -T -q' "$test_tmp/services")" == 1 ]]
[[ "$(grep -Fxc 'nginx -t -q' "$test_tmp/services")" == 2 ]]
grep -Fxq 'systemctl reload nginx' "$test_tmp/services"
NAMESPACE_MODE=isolated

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
  [[ "$(grep -Fxc 'nginx -T -q' "$test_tmp/services")" == 1 ]]
  if grep -Fxq 'nginx -t -q' "$test_tmp/services"; then exit 1; fi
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
grep -Fq -- "--webroot -w $ACME_ROOT --cert-name mail.example.test" "$test_tmp/certbot"
grep -q -- '--cert-name example.test -d example.test -d www.example.test' "$test_tmp/certbot"
! grep -q -- '--deploy-hook' "$test_tmp/certbot"
[[ -x "${LE%/*}/renewal-hooks/deploy/50-lpanel-render" ]]
grep -Fxq 'exec /usr/local/sbin/lpanel-system render' "${LE%/*}/renewal-hooks/deploy/50-lpanel-render"
if grep -q "$CLOUDFLARE_TOKEN" "$test_tmp/certbot"; then exit 1; fi

rm "$ETC/cloudflare.ini"
: >"$test_tmp/certbot"
if cmd_ssl >"$test_tmp/no-token"; then exit 1; fi
[[ "$(wc -l <"$test_tmp/certbot")" == 2 ]]
if grep -q -- --dns-cloudflare "$test_tmp/certbot"; then exit 1; fi
grep -q 'Cloudflare Origin Certificate' "$test_tmp/no-token"
grep -q 'Full (strict)' "$test_tmp/no-token"

# Installation readiness reads the active include graph from nginx -T.
(
  lock_panel_config acquire
  check_phpmyadmin
  if NGINX_LUA=0 check_phpmyadmin; then exit 1; fi
)
rm -- "$PREFIX/tools/phpmyadmin/current"
NGINX_LUA=0 cmd_render
grep -Fxq '    location @lpanel_phpmyadmin_authorized { return 503; }' "$panel_conf"
(
  lock_panel_config acquire
  if check_phpmyadmin; then exit 1; fi
)

# Migration removes only the exact standalone setting. The parser is optional.
mkdir -p "${LE%/*}/renewal"
renewals="${LE%/*}/renewal"
printf '[renewalparams]\n# keep this comment\nrenew_hook = /usr/local/sbin/lpanel-system render\nauthenticator = webroot\n' \
  >"$renewals/exact.conf"
printf '[renewalparams]\nrenew_hook = "/usr/local/sbin/lpanel-system render" # local settings\n' \
  >"$renewals/custom.conf"
printf '[renewalparams]\ninvalid\nand unrelated\n' >"$renewals/broken.conf"
cp "$renewals/exact.conf" "$test_tmp/original-exact"
cp "$renewals/custom.conf" "$test_tmp/original-custom"
cp "$renewals/broken.conf" "$test_tmp/original-broken"
if command python3 -I -c 'import configobj' >/dev/null 2>&1; then
  install_certbot_hook >"$test_tmp/renewal-output" 2>&1
  grep -Fq 'left untouched' "$test_tmp/renewal-output"
  sed '/^renew_hook = /d' "$test_tmp/original-exact" | cmp - "$renewals/exact.conf"
else
  install_certbot_hook >"$test_tmp/renewal-output" 2>&1
  grep -Fq 'ConfigObj unavailable' "$test_tmp/renewal-output"
  cmp "$test_tmp/original-exact" "$renewals/exact.conf"
fi
cmp "$test_tmp/original-custom" "$renewals/custom.conf"
cmp "$test_tmp/original-broken" "$renewals/broken.conf"

# The panel worker migration owns its group grant and rolls back without the
# co-host lock or a healthy author deployment.
(
  NGINX_ACCOUNT_DIR="$test_tmp/accounts"
  mkdir "$NGINX_ACCOUNT_DIR"
  touch "$NGINX_ACCOUNT_DIR/"{group,gshadow}
  getent() {
    case "$*" in
      '-s files passwd lpanel-nginx')
        [[ -e "$test_tmp/worker-created" ]] || return 2
        printf 'lpanel-nginx:x:1977:33::/nonexistent:/usr/sbin/nologin\n' ;;
      'group www-data') printf 'www-data:x:33:\n' ;;
      '-s files gshadow lpanel-proxy')
        if [[ -e "$test_tmp/proxy-shadow-member" ]]; then
          printf 'lpanel-proxy:!::lpanel-nginx\n'
        else
          printf 'lpanel-proxy:!::\n'
        fi ;;
      *) return 2 ;;
    esac
  }
  # shellcheck disable=SC1090
  source <(sed -n '/^ensure_nginx_worker() {/,/^}/p; /^nginx_worker_proxy_membership() {/,/^}/p' "$ROOT/scripts/lpanel-system")
  id() {
    [[ "$*" == '-nG lpanel-nginx' ]] || return 1
    if [[ -e "$test_tmp/proxy-member" ]]; then printf 'www-data lpanel-proxy\n'
    else printf 'www-data\n'; fi
  }
  useradd() {
    [[ "$*" == '--system --no-create-home --gid www-data --home-dir /nonexistent --shell /usr/sbin/nologin lpanel-nginx' ]] &&
      assert_config_locked && touch "$test_tmp/worker-created"
  }
  usermod() {
    [[ "$*" == '-a -G lpanel-proxy lpanel-nginx' && "$(<"$nginx_journal/proxy-membership")" == absent ]] &&
      assert_config_locked || return 1
    touch "$test_tmp/proxy-shadow-member" || return 1
    if [[ "${interrupt_proxy_grant:-0}" == 1 ]]; then kill -KILL "$BASHPID"; fi
    touch "$test_tmp/proxy-member"
  }
  gpasswd() {
    [[ "$*" == '-d lpanel-nginx lpanel-proxy' ]] && assert_config_locked || return 1
    cmp "$test_tmp/legacy-nginx.conf" "$NGINX_MAIN_CONFIG" || return 1
    if [[ -s "$nginx_journal/service" ]]; then
      cmp "$test_tmp/legacy-nginx.conf" "$test_tmp/served-main" &&
        [[ "$NGINX_ACTIVE" == 1 ]] || return 1
    fi
    printf 'revoked after restore\n' >>"$test_tmp/proxy-events"
    if [[ "${proxy_revoke_failure:-0}" == 1 ]]; then
      printf 'gpasswd: No space left on device\n' >&2
      return 1
    fi
    rm -f "$test_tmp/proxy-"{member,shadow-member}
  }
  verify_panel_api() {
    [[ "$1" == 1.2.3 && -e "$test_tmp/proxy-member" && "${worker_panel_502:-0}" == 0 ]]
  }

  mkdir -p "$PREFIX/current"
  printf '1.2.3\n' >"$PREFIX/current/VERSION"
  sed 's/user lpanel-nginx www-data;/user www-data;/' "$NGINX_MAIN_CONFIG" >"$test_tmp/legacy-nginx.conf"
  cp "$test_tmp/legacy-nginx.conf" "$NGINX_MAIN_CONFIG"
  if worker_panel_502=1 proxy_revoke_failure=1 cmd_render >"$test_tmp/worker-failed" 2>&1; then exit 1; fi
  grep -Fxq 'revoked after restore' "$test_tmp/proxy-events"
  grep -Fq 'WARNING: retained the lpanel-nginx proxy group grant' "$test_tmp/worker-failed"
  [[ -s "$AGENT_STATE/nginx-proxy-group.warning" && -e "$test_tmp/proxy-member" && ! -e "$nginx_journal" ]]
  cmp "$test_tmp/legacy-nginx.conf" "$test_tmp/served-main"

  # A pre-existing grant survives rollback.
  if worker_panel_502=1 cmd_render; then exit 1; fi
  [[ -e "$test_tmp/proxy-member" && -e "$test_tmp/proxy-shadow-member" ]]
  [[ $(wc -l <"$test_tmp/proxy-events") -eq 1 ]]
  rm "$test_tmp/proxy-"{member,shadow-member}

  # Boot recovers a grant interrupted before the render touched live files.
  if interrupt_proxy_grant=1 cmd_render; then exit 1; fi
  [[ "$(<"$nginx_journal/proxy-membership")" == absent && -e "$test_tmp/proxy-shadow-member" ]]
  [[ ! -e "$test_tmp/proxy-member" && ! -s "$nginx_journal/service" ]]
  cmd_recover_nginx_boot
  [[ ! -e "$nginx_journal" && ! -e "$test_tmp/proxy-shadow-member" ]]

  cmd_render
  grep -Fxq 'user lpanel-nginx www-data;' "$test_tmp/served-main"
  [[ -f "$test_tmp/worker-created" && -f "$test_tmp/proxy-member" &&
     ! -e "$nginx_journal" && ! -e "$AGENT_STATE/nginx-proxy-group.warning" ]]
  cmd_render
  [[ $(wc -l <"$test_tmp/proxy-events") -eq 2 ]]
)

# The author install publishes only the author vhost and domain reservation.
(
  require_running_nginx_worker() {
    grep -Fxq 'user lpanel-nginx www-data;' "$NGINX_MAIN_CONFIG"
  }
  verify_pending_author_ingress() {
    assert_config_locked && grep -Fxq "    127.0.0.1 $1;" "$NGINX_DIR/lpanel-author.conf"
  }
  load_system_config() {
    unset LPANEL_AUTHOR_DOMAIN
    # shellcheck disable=SC1091
    source "$ETC/lpanel.conf"
    AUTHOR="${LPANEL_AUTHOR_DOMAIN:-}"
  }
  verify_panel_api() {
    [[ "$1" == 1.2.3 ]] || return 1
    printf '%s\n' "${2:-through-nginx}" >>"$test_tmp/author-panel-api-probes"
  }
  LPANEL_AGENT_SOCKET="$test_tmp/agent.sock"
  python3() {
    if [[ "$*" != "-I - $LPANEL_AGENT_SOCKET 1234" ]]; then
      command python3 "$@"
      # A bare return in a Bash 5.2 EXIT trap can reuse the trap's exit status.
      return "$?"
    fi
    assert_config_locked &&
      ! flock -sn "$nginx_journal/author-agent-start" true &&
      [[ ! -s "$nginx_journal/decision" ]] || return 1
    if grep -q '^LPANEL_AUTHOR_DOMAIN=' "$ETC/lpanel.conf"; then
      printf 'candidate\n' >>"$test_tmp/author-agent-probes"
      [[ "${author_agent_failure:-0}" == 0 ]]
    else
      printf 'rollback\n' >>"$test_tmp/author-agent-probes"
      [[ "${rollback_agent_failure:-0}" == 0 ]]
    fi
  }
  check_hosted_author_names() {
    assert_config_locked && [[ "$1" == author.example.test ]] || return 1
    case "${author_conflict:-}" in
      existing) return 1 ;;
      in-flight) ! grep -Fq 'LPANEL_AUTHOR_DOMAIN=' "$ETC/lpanel.conf" ;;
    esac
  }
  verify_author_ingress() {
    assert_config_locked &&
      [[ "$1" == "${author_expected_cert:-$LE/author.example.test/fullchain.pem}" &&
         -s "$nginx_journal/service" && ! -s "$nginx_journal/decision" ]] &&
      grep -Fxq "    127.0.0.1 $2;" "$NGINX_DIR/lpanel-author.conf" &&
      grep -Fq 'proxy_pass http://unix:/run/lpanel-author/api.sock:;' "$NGINX_DIR/lpanel-author.conf" || return 1
    printf '%s\n' "$1" >>"$test_tmp/author-ingress-probes"
    [[ "${author_ingress_failure:-0}" == 0 ]]
  }
  printf '# panel configuration\n' >"$ETC/lpanel.conf"
  cp "$ETC/lpanel.conf" "$test_tmp/original-panel-conf"
  cp "$NGINX_MAIN_CONFIG" "$test_tmp/before-author-worker.conf"
  cp -a "$NGINX_DIR" "$test_tmp/before-author-vhosts"
  cp "$NGINX_PROBE_CONFIG" "$test_tmp/before-author-probe"
  for author_conflict in existing in-flight; do
    if cmd_render_author author.example.test; then exit 1; fi
    cmp "$test_tmp/original-panel-conf" "$ETC/lpanel.conf"
    [[ ! -e "$NGINX_DIR/lpanel-author.conf" && ! -e "$nginx_journal" ]]
  done
  unset author_conflict
  touch "$test_tmp/reject-author-panel-restart"
  if cmd_render_author author.example.test; then exit 1; fi
  cmp "$test_tmp/original-panel-conf" "$ETC/lpanel.conf"
  cmp "$test_tmp/before-author-worker.conf" "$NGINX_MAIN_CONFIG"
  [[ ! -e "$NGINX_DIR/lpanel-author.conf" && ! -e "$nginx_journal" ]]
  rm "$test_tmp/reject-author-panel-restart"

  : >"$test_tmp/author-agent-probes"
  if author_agent_failure=1 cmd_render_author author.example.test; then exit 1; fi
  printf 'candidate\nrollback\n' | cmp - "$test_tmp/author-agent-probes"
  cmp "$test_tmp/original-panel-conf" "$ETC/lpanel.conf"
  [[ ! -e "$NGINX_DIR/lpanel-author.conf" && ! -e "$nginx_journal" ]]

  if author_agent_failure=1 rollback_agent_failure=1 cmd_render_author author.example.test; then exit 1; fi
  cmp "$test_tmp/original-panel-conf" "$ETC/lpanel.conf"
  [[ ! -e "$NGINX_DIR/lpanel-author.conf" && -d "$nginx_journal" && ! -s "$nginx_journal/decision" ]]
  : >"$test_tmp/services"
  rollback_agent_failure=1 cmd_recover_nginx_boot
  [[ ! -e "$nginx_journal" ]]
  if grep -Fq 'systemctl restart lpanel-agent lpanel-api' "$test_tmp/services"; then exit 1; fi

  cmd_render_author author.example.test
  cmp "$test_tmp/before-author-worker.conf" "$NGINX_MAIN_CONFIG"
  cmp "$test_tmp/before-author-probe" "$NGINX_PROBE_CONFIG"
  diff -r -x lpanel-author.conf "$test_tmp/before-author-vhosts" "$NGINX_DIR"
  grep -Fxq 'LPANEL_AUTHOR_DOMAIN="author.example.test"' "$ETC/lpanel.conf"
  grep -Fxq 'user lpanel-nginx www-data;' "$NGINX_MAIN_CONFIG"
  grep -Fxq '    server_name author.example.test;' "$NGINX_DIR/lpanel-author.conf"
  [[ ! -e "$test_tmp/author-ingress-probes" ]]
  load_system_config

  ACCOUNT_ETC="$test_tmp/author-portal"
  AUTHOR_ETC="$test_tmp/author-etc"
  mkdir -m 0700 "$ACCOUNT_ETC"
  cloudflare_proxied() { [[ "$1" == "$AUTHOR" && "${author_proxied:-1}" == 1 ]]; }
  points_here() { [[ "$*" == "$AUTHOR 203.0.113.10" ]]; }
  store_cloudflare_token
  author_pending() {
    grep -Fxq '    return 503;' "$NGINX_DIR/lpanel-author.conf" &&
      grep -Fxq "    ssl_certificate     $SNAKE_CERT;" "$NGINX_DIR/lpanel-author.conf" &&
      ! grep -q 'proxy_pass' "$NGINX_DIR/lpanel-author.conf"
  }
  write_author_cert() {
    mkdir -p "$LE/$AUTHOR"
    printf 'author cert\n' >"$LE/$AUTHOR/fullchain.pem"
    printf 'author key\n' >"$LE/$AUTHOR/privkey.pem"
  }
  certbot() {
    printf '%s\n' "$*" >>"$test_tmp/certbot" || return 1
    if [[ "$*" != *"--cert-name $AUTHOR -d $AUTHOR"* ]]; then return 0; fi
    if [[ "${reject_shared_credentials:-0}" == 1 &&
          "$*" == *"--dns-cloudflare-credentials $ETC/cloudflare.ini "* ]]; then
      return 1
    fi
    if [[ "$*" == *"--dns-cloudflare-credentials $AUTHOR_ETC/"* ]]; then
      local credentials
      while [[ "$1" != --dns-cloudflare-credentials ]]; do shift; done
      credentials="$2"
      [[ "$(stat -c '%u:%a' "$credentials")" == "$EUID:600" ]] &&
        grep -Fxq 'dns_cloudflare_api_token = author-fallback-token' "$credentials" || return 1
      [[ "${reject_author_credentials:-0}" == 0 ]] || return 1
      printf '[renewalparams]\ndns_cloudflare_credentials = %s\n' "$credentials" >"$renewals/$AUTHOR.conf" || return 1
    fi
    if [[ "${issue_author_cert:-0}" == 1 ]]; then write_author_cert || return 1; fi
    author_pending || return 1
    # Targeted issuance leaves the panel render hook to ordinary renewals.
    [[ " $* " == *' --no-directory-hooks '* ]] &&
      author_pending && cp "$NGINX_DIR/lpanel-author.conf" "$test_tmp/author-acme-only"
  }

  # A failed attempt at both credentials leaves the shared token and all
  # existing renewal profiles untouched, even with a legacy hook to migrate.
  cp "$ETC/cloudflare.ini" "$test_tmp/shared-cloudflare.ini"
  cp "$test_tmp/original-exact" "$renewals/exact.conf"
  cp -a "$renewals" "$test_tmp/before-author-issuance"
  : >"$test_tmp/certbot"
  if reject_shared_credentials=1 reject_author_credentials=1 cmd_author_ssl "$AUTHOR" author-fallback-token; then exit 1; fi
  grep -Fq -- "--dns-cloudflare-credentials $ETC/cloudflare.ini" "$test_tmp/certbot"
  grep -Fq -- "--dns-cloudflare-credentials $AUTHOR_ETC/cloudflare-" "$test_tmp/certbot"
  [[ $(wc -l <"$test_tmp/certbot") -eq 2 ]]
  if compgen -G "$AUTHOR_ETC/cloudflare-*.ini"; then exit 1; fi
  cmp "$test_tmp/shared-cloudflare.ini" "$ETC/cloudflare.ini"
  diff -r "$test_tmp/before-author-issuance" "$renewals"
  author_pending

  # An already installed cert must not let the ACME bootstrap render commit
  # the routes. A newly issued cert must not let the deploy hook commit them.
  : >"$test_tmp/certbot"
  write_author_cert
  if author_ingress_failure=1 cmd_ssl "$AUTHOR"; then exit 1; fi
  [[ $(wc -l <"$test_tmp/certbot") -eq 1 ]]
  grep -Fq -- "--dns-cloudflare --dns-cloudflare-credentials $ETC/cloudflare.ini --cert-name $AUTHOR -d $AUTHOR" "$test_tmp/certbot"
  cmp "$test_tmp/author-acme-only" "$NGINX_DIR/lpanel-author.conf"
  [[ ! -e "$nginx_journal" && $(wc -l <"$test_tmp/author-ingress-probes") -eq 2 ]]

  rm "$LE/$AUTHOR/"{fullchain,privkey}.pem
  : >"$test_tmp/certbot"
  if issue_author_cert=1 author_ingress_failure=1 author_proxied=0 cmd_ssl "$AUTHOR"; then exit 1; fi
  [[ $(wc -l <"$test_tmp/certbot") -eq 1 ]]
  grep -Fq -- "--webroot -w $ACME_ROOT --cert-name $AUTHOR -d $AUTHOR" "$test_tmp/certbot"
  cmp "$test_tmp/author-acme-only" "$NGINX_DIR/lpanel-author.conf"
  [[ ! -e "$nginx_journal" && $(wc -l <"$test_tmp/author-ingress-probes") -eq 4 ]]

  # An unrelated panel certificate request or a release render leaves a
  # pending author vhost closed, independently of the companion's health.
  : >"$test_tmp/author-ingress-probes"
  (
    lock_panel_config acquire
    author_ingress_failure=1 cmd_render 1.2.3 --defer-commit
    [[ -d "$nginx_journal" && ! -s "$nginx_journal/decision" ]]
    nginx_render_journal commit-deferred
    recover_nginx_render
  )
  points_here() { [[ "$*" == "$PANEL 203.0.113.10" ]]; }
  author_ingress_failure=1 cmd_ssl "$PANEL"
  author_pending
  [[ ! -s "$test_tmp/author-ingress-probes" ]]

  reject_shared_credentials=1 cmd_author_ssl "$AUTHOR" author-fallback-token
  cert_credentials="$(sed -n 's/^dns_cloudflare_credentials = //p' "$renewals/$AUTHOR.conf")"
  [[ "$cert_credentials" == "$AUTHOR_ETC"/cloudflare-*.ini && "$(stat -c %a "$cert_credentials")" == 600 ]]
  cmp "$test_tmp/shared-cloudflare.ini" "$ETC/cloudflare.ini"
  [[ ! -e "$nginx_journal" && $(wc -l <"$test_tmp/author-ingress-probes") -eq 1 ]]
  grep -Fxq '    default $remote_addr;' "$NGINX_DIR/lpanel-author.conf"
  grep -Fxq '    proxy_set_header X-Real-IP $lpanel_author_client_addr;' "$NGINX_DIR/lpanel-author.conf"
  grep '^limit_req_zone ' "$NGINX_DIR/lpanel-author.conf" >"$test_tmp/author-zone"
  (
    lock_panel_config acquire
    author_ingress_failure=1 cmd_render 1.2.3 --defer-commit
    nginx_render_journal commit-deferred
    recover_nginx_render
  )
  # The Certbot deploy hook's render leaves enabled routes in place during
  # an author outage and does not attempt an author health probe.
  author_ingress_failure=1 author_proxied=0 cmd_render
  grep -Fxq '    default $realip_remote_addr;' "$NGINX_DIR/lpanel-author.conf"
  grep -Fxq '    proxy_set_header X-Real-IP $lpanel_author_client_addr;' "$NGINX_DIR/lpanel-author.conf"
  grep '^limit_req_zone ' "$NGINX_DIR/lpanel-author.conf" | cmp - "$test_tmp/author-zone"
  [[ $(wc -l <"$test_tmp/author-ingress-probes") -eq 1 ]]

  # A manually provisioned Cloudflare Origin Certificate can enable ingress
  # when there are no usable DNS-01 credentials.
  mv "$ETC/cloudflare.ini" "$test_tmp/shared-cloudflare.saved"
  mv "$cert_credentials" "$test_tmp/author-cloudflare.saved"
  manual_author_cert="$SYSTEM_SSL/$AUTHOR"
  mkdir -p "$manual_author_cert"
  mv "$LE/$AUTHOR/"{fullchain,privkey}.pem "$manual_author_cert/"
  author_expected_cert="$manual_author_cert/fullchain.pem" cmd_ssl "$AUTHOR"
  [[ $(wc -l <"$test_tmp/author-ingress-probes") -eq 2 ]]
  mv "$test_tmp/shared-cloudflare.saved" "$ETC/cloudflare.ini"
  mv "$test_tmp/author-cloudflare.saved" "$cert_credentials"

  # Author certificate setup leaves the panel worker and shared listener alone.
  cmp "$test_tmp/before-author-worker.conf" "$NGINX_MAIN_CONFIG"

)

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
