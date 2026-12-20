#!/usr/bin/env bash
# LUDOM PANEL installer — installs either the PANEL server or a NODE app server.
#
#   curl -fsSL https://github.com/ludomtechnologies/Lpanel-OSS/releases/latest/download/install.sh -o install.sh
#   sudo bash install.sh                      # asks which role to install
#
# Panel server, non-interactive:
#   sudo bash install.sh --role panel --license-key LPK-XXXXX-XXXXX-XXXXX-XXXXX \
#        --admin-domain admin.example.com --panel-domain panel.example.com \
#        --mail-host mail.example.com --landing-domain example.com \
#        [--web-stack fpm|ols] [--mysql-provider mariadb|percona] [--admin-email you@example.com] [--channel stable] [--yes]
#
# AUTHOR install (only the LUDOM PANEL author): panel + the account/licensing portal on this server.
#   LPANEL_ACCOUNT_GITHUB_TOKEN=github_pat_xxx sudo -E bash install.sh --with-account-portal \
#        --signing-key /root/lpanel-signing.key [--account-domain account.example.com] [--author-email you@example.com]
#
# Node app server (runs clients' Node.js apps), non-interactive — get the token in the panel:
#   Admin → Servers → Add server
#   sudo bash install.sh --role node --panel-url https://panel.example.com --join-token-stdin \
#        [--server-types app,web,lb] [--node-name node1] [--node-network private|public] [--node-address IP] \
#        [--node-ingress via-panel|direct] [--panel-ip PANEL_PRIVATE_IP] [--yes] < /root/lpanel-join.token
#
# Run `bash install.sh --help` for all options.
set -Eeuo pipefail
set +x  # Installer inputs can contain credentials.

# ---------------------------------------------------------------------------
# The release workflow embeds the trusted key from packaging/release.pub.
# See docs/RELEASING.md for key setup.
# ---------------------------------------------------------------------------
LPANEL_REPO_DEFAULT="ludomtechnologies/Lpanel-OSS"
LPANEL_PUBKEY="" # Replaced by the release workflow.
if [[ -z "$LPANEL_PUBKEY" && -r "${BASH_SOURCE[0]%/*}/packaging/release.pub" ]]; then
  LPANEL_PUBKEY="$(sed -n '/^RW[A-Za-z0-9+/=]*$/p' "${BASH_SOURCE[0]%/*}/packaging/release.pub")"
fi
# Licensing: the author's account portal, where admins register and get one key per server.
# Replace with your real portal domain before the first release (see docs/LICENSING.md).
LPANEL_ACCOUNT_URL_DEFAULT="https://account.sampleLpanel.com"

PREFIX=/opt/lpanel
ETC=/etc/lpanel
VAR=/var/lib/lpanel
LOG=/var/log/lpanel
SERVICE_USER=lpanel

# ---------------------------------------------------------------------------
# Output helpers
# ---------------------------------------------------------------------------
if [[ -t 1 ]]; then
  C_RESET=$'\e[0m'; C_BOLD=$'\e[1m'; C_RED=$'\e[31m'; C_GREEN=$'\e[32m'; C_YELLOW=$'\e[33m'; C_BLUE=$'\e[34m'
else
  C_RESET=""; C_BOLD=""; C_RED=""; C_GREEN=""; C_YELLOW=""; C_BLUE=""
fi
info()  { printf '%s==>%s %s\n' "$C_BLUE$C_BOLD" "$C_RESET" "$*"; }
ok()    { printf '%s ok%s %s\n' "$C_GREEN" "$C_RESET" "$*"; }
warn()  { printf '%swarn%s %s\n' "$C_YELLOW" "$C_RESET" "$*" >&2; }
die()   { printf '%serror%s %s\n' "$C_RED$C_BOLD" "$C_RESET" "$*" >&2; exit 1; }
trap 'die "installer failed at line $LINENO (see $LOG/install.log)"' ERR

usage() {
  cat <<EOF
LUDOM PANEL installer

  --role panel|node         What to install (asked if not given)

Panel server options:
  --license-key KEY         Your server license key from the account portal (LPK-XXXXX-XXXXX-XXXXX-XXXXX)
  --account-url URL         Account/licensing portal (default: $LPANEL_ACCOUNT_URL_DEFAULT)
  --web-stack fpm|ols       PHP web server for hosted sites: fpm = nginx + PHP-FPM (default),
                            ols = OpenLiteSpeed (.htaccess support, LSCache) behind nginx
  --mysql-provider mariadb|percona
                            MySQL-compatible server for a fresh panel (default: mariadb)
  --admin-domain DOMAIN     Admin panel domain, for you and your staff (e.g. admin.example.com)
  --panel-domain DOMAIN     Client panel domain, where your hosting clients log in (e.g. panel.example.com)
  --smtp-relay HOST[:PORT]  Configure Postfix outbound relay (default port 587; bracket IPv6 with a port)
  --smtp-relay-user USER    Relay username (required with --smtp-relay)
  --smtp-relay-password-file FILE
                            Root-owned 0600 password file (required with --smtp-relay)
                            Relay flags replace unmanaged Postfix relay settings.
  --mail-host HOST          Mail server host for SMTP (e.g. mail.example.com)
  --landing-domain DOMAIN   Landing page domain for plans/packages (e.g. example.com)
  --admin-email EMAIL       Admin email (optional; used for the admin account and Let's Encrypt)
  --channel stable|beta     Update channel (default: stable)
  --no-auto-update          Install, but don't apply updates automatically
  --repo OWNER/NAME         GitHub repo to install from (default: $LPANEL_REPO_DEFAULT)
  --dns-nameservers "LIST"  Space-separated authoritative nameservers (default: ns1 and ns2 under
                            the Client Panel Domain's parent)
  --no-dns                  Skip authoritative DNS on a new panel server
  --skip-ssl                Don't request Let's Encrypt certificates now
  --cloudflare-token TOKEN  Cloudflare DNS API token (or env LPANEL_CLOUDFLARE_TOKEN).
                            Optional hidden prompt when a domain is proxied; used for DNS-01 SSL.

Author install (LUDOM PANEL author only; also installs the account/licensing portal):
  --with-account-portal     Install the account portal on this server and give this panel
                            a lifetime author license from it (no license key needed)
  --account-domain DOMAIN   Account portal domain (e.g. account.example.com)
  --signing-key FILE        Ed25519 license signing key (PEM). Its public key must already be
                            in packaging/license-keys/ of the LUDOM PANEL release being installed
  --author-email EMAIL      Legacy portal author email (also the default admin email)
  --account-repo OWNER/NAME Private account portal repo (default: ludomtechnologies/Lpanel-Account)
  (GitHub token: env LPANEL_ACCOUNT_GITHUB_TOKEN, read-only access to that repo; asked if unset)
  --with-author             Install the product site and author back-office alongside the account portal
  --author-domain DOMAIN    Dedicated hostname for the product site and back-office (required with --with-author)
  (GitHub token: env LPANEL_AUTHOR_GITHUB_TOKEN, read-only access to LPanel-Author; prompted if needed)

Additional server options (Node.js app server, PHP web server, load balancer):
  --server-types LIST       Comma-separated: app (Node.js apps), web (PHP web server for load
                            balancing the main server's sites), lb (load balancer). Default: app
  --panel-url URL           Your panel, e.g. https://panel.example.com
  --join-token-stdin        One-time token from Admin → Servers → Add server
  --node-name NAME          Name shown in the panel (default: this server's hostname)
  --node-network MODE       private = panel connects over LAN/VPC/VPN, public = over the internet
  --node-address IP         IP the panel uses to reach this server (default: detected)
  --node-bind-address IP    Local IPv4 the node agent listens on (use the forwarding destination for NAT)
  --node-ingress MODE       via-panel = app traffic enters through the panel's public IP,
                            direct = app domains point straight at this server's public IP
  --panel-ip IP             Panel's private IP, if this server can't reach the panel URL
                            through its public IP (common when servers share one public IP)
  --insecure-tls            Accept a self-signed panel certificate during join (not recommended)

Common options:
  --version X.Y.Z           Install a specific release (nodes default to the panel's version)
  --local-release PATH      Install a local release tarball with SHA256SUMS beside it
  --allow-unsigned          Explicitly permit a release without a signature
  --force                   Skip the "fresh server" safety checks
  -y, --yes                 Don't ask for confirmation
  -h, --help                Show this help
EOF
}

# ---------------------------------------------------------------------------
# Arguments
# ---------------------------------------------------------------------------
ROLE=""
PANEL_DOMAIN=""; MAIL_HOST=""; LANDING_DOMAIN=""; ADMIN_EMAIL=""
PANEL_URL=""; JOIN_TOKEN=""; NODE_NAME=""; NODE_NETWORK=""; NODE_ADDRESS=""; NODE_INGRESS=""
NODE_BIND_ADDRESS=""
PANEL_IP=""; INSECURE_TLS=0
LICENSE_KEY=""; ACCOUNT_URL="$LPANEL_ACCOUNT_URL_DEFAULT"; WEB_STACK=""; SERVER_TYPES=""
MYSQL_PROVIDER=""
NO_DNS=0; DNS_NAMESERVERS=""; DNS_LISTEN=""; DNS_INSTALL_SUMMARY=""; FRESH_PANEL=0
SMTP_RELAY=""; SMTP_RELAY_USER=""; SMTP_RELAY_PASSWORD_FILE=""
SMTP_RELAY_HOST=""; SMTP_RELAY_PORT=587
ADMIN_DOMAIN=""; WITH_ACCOUNT=0; ACCOUNT_DOMAIN=""; SIGNING_KEY_FILE=""; AUTHOR_EMAIL=""
ACCOUNT_REPO="ludomtechnologies/Lpanel-Account"; ACCOUNT_GH_TOKEN="${LPANEL_ACCOUNT_GITHUB_TOKEN:-}"
ACCOUNT_SRC=/opt/lpanel-account/src; ACCOUNT_ETC=/etc/lpanel-account
ACCOUNT_API_SOCKET=/run/lpanel-account/api.sock; ACCOUNT_WEB_SOCKET=/run/lpanel-account/web.sock; AUTHOR_PASS=""
LEGACY_PORTAL=0
WITH_AUTHOR=0; AUTHOR_DOMAIN=""; AUTHOR_GH_TOKEN="${LPANEL_AUTHOR_GITHUB_TOKEN:-}"
unset LPANEL_AUTHOR_GITHUB_TOKEN
CHANNEL="stable"; WANT_VERSION=""; LOCAL_RELEASE=""; ALLOW_UNSIGNED=0; AUTO_UPDATE="yes"; REPO="$LPANEL_REPO_DEFAULT"
SKIP_SSL=0; FORCE=0; ASSUME_YES=0
CLOUDFLARE_TOKEN="${LPANEL_CLOUDFLARE_TOKEN:-}"
unset LPANEL_CLOUDFLARE_TOKEN
CF_CACHE="$VAR/cloudflare-ips.txt"
CLOUDFLARE_PROXIED=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --role)           ROLE="${2:-}"; shift 2 ;;
    --license-key)    LICENSE_KEY="${2:-}"; shift 2 ;;
    --account-url)    ACCOUNT_URL="${2:-}"; shift 2 ;;
    --web-stack)      WEB_STACK="${2:-}"; shift 2 ;;
    --mysql-provider)
      [[ "${2:-}" == mariadb || "${2:-}" == percona ]] || die "--mysql-provider must be 'mariadb' or 'percona'"
      MYSQL_PROVIDER="$2"; shift 2 ;;
    --server-types)   SERVER_TYPES="${2:-}"; shift 2 ;;
    --panel-url)      PANEL_URL="${2:-}"; shift 2 ;;
    --join-token)     die "use --join-token-stdin to keep the token out of process arguments" ;;
    --join-token-stdin)
      IFS= read -r JOIN_TOKEN || [[ -n "$JOIN_TOKEN" ]] || die "could not read the join token from stdin"
      shift ;;
    --node-name)      NODE_NAME="${2:-}"; shift 2 ;;
    --node-network)   NODE_NETWORK="${2:-}"; shift 2 ;;
    --node-address)   NODE_ADDRESS="${2:-}"; shift 2 ;;
    --node-bind-address)
      [[ -n "${2:-}" && "$2" != --* ]] || die "--node-bind-address requires a local IPv4 address"
      NODE_BIND_ADDRESS="$2"; shift 2 ;;
    --node-ingress)   NODE_INGRESS="${2:-}"; shift 2 ;;
    --panel-ip)       PANEL_IP="${2:-}"; shift 2 ;;
    --insecure-tls)   INSECURE_TLS=1; shift ;;
    --panel-domain)   PANEL_DOMAIN="${2:-}"; shift 2 ;;
    --admin-domain)   ADMIN_DOMAIN="${2:-}"; shift 2 ;;
    --with-account-portal) WITH_ACCOUNT=1; ROLE=panel; shift ;;
    --with-author) WITH_AUTHOR=1; shift ;;
    --author-domain)
      [[ -n "${2:-}" && "$2" != --* ]] || die "--author-domain requires a domain"
      AUTHOR_DOMAIN="${2,,}"; shift 2 ;;
    --account-domain) ACCOUNT_DOMAIN="${2:-}"; shift 2 ;;
    --signing-key)    SIGNING_KEY_FILE="${2:-}"; shift 2 ;;
    --author-email)   AUTHOR_EMAIL="${2:-}"; shift 2 ;;
    --account-repo)   ACCOUNT_REPO="${2:-}"; shift 2 ;;
    --smtp-relay|--smtp-relay-user|--smtp-relay-password-file)
      [[ -n "${2:-}" && "$2" != --* ]] || die "$1 requires a value"
      case "$1" in
        --smtp-relay) SMTP_RELAY="$2" ;;
        --smtp-relay-user) SMTP_RELAY_USER="$2" ;;
        --smtp-relay-password-file) SMTP_RELAY_PASSWORD_FILE="$2" ;;
      esac
      shift 2 ;;
    --mail-host)      MAIL_HOST="${2:-}"; shift 2 ;;
    --landing-domain) LANDING_DOMAIN="${2:-}"; shift 2 ;;
    --admin-email)    ADMIN_EMAIL="${2:-}"; shift 2 ;;
    --channel)        CHANNEL="${2:-}"; shift 2 ;;
    --version)        WANT_VERSION="${2#v}"; shift 2 ;;
    --allow-unsigned) ALLOW_UNSIGNED=1; shift ;;
    --local|--local-release)
      [[ -n "${2:-}" && "$2" != --* ]] || die "--local-release requires a tarball path"
      LOCAL_RELEASE="$2"; shift 2 ;;
    --no-auto-update) AUTO_UPDATE="no"; shift ;;
    --repo)           REPO="${2:-}"; shift 2 ;;
    --dns-nameservers)
      [[ -n "${2:-}" && "$2" != --* ]] || die "--dns-nameservers requires a quoted list"
      DNS_NAMESERVERS="$2"; shift 2 ;;
    --no-dns)        NO_DNS=1; shift ;;
    --skip-ssl)       SKIP_SSL=1; shift ;;
    --cloudflare-token)
      [[ -n "${2:-}" ]] || die "--cloudflare-token requires a token"
      CLOUDFLARE_TOKEN="$2"; shift 2 ;;
    --force)          FORCE=1; shift ;;
    -y|--yes)         ASSUME_YES=1; shift ;;
    -h|--help)        usage; exit 0 ;;
    *) die "unknown option: $1 (see --help)" ;;
  esac
done

[[ "$CHANNEL" == "stable" || "$CHANNEL" == "beta" ]] || die "--channel must be 'stable' or 'beta'"
[[ -z "$ROLE" || "$ROLE" == panel || "$ROLE" == node ]] || die "--role must be 'panel' or 'node'"
[[ -z "$WEB_STACK" || "$WEB_STACK" == fpm || "$WEB_STACK" == ols ]] || die "--web-stack must be 'fpm' or 'ols'"
[[ "$ACCOUNT_REPO" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || die "--account-repo must look like owner/name"
[[ "$ACCOUNT_URL" =~ ^https://[a-zA-Z0-9.-]+(:[0-9]+)?$ ]] || die "--account-url must look like https://account.example.com"
[[ -z "$NODE_NETWORK" || "$NODE_NETWORK" == private || "$NODE_NETWORK" == public ]] || die "--node-network must be 'private' or 'public'"
[[ -z "$NODE_INGRESS" || "$NODE_INGRESS" == via-panel || "$NODE_INGRESS" == direct ]] || die "--node-ingress must be 'via-panel' or 'direct'"
[[ "$REPO" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || die "--repo must look like owner/name"
[[ -z "$CLOUDFLARE_TOKEN" || ( ${#CLOUDFLARE_TOKEN} -le 256 && "$CLOUDFLARE_TOKEN" =~ ^[A-Za-z0-9_-]+$ ) ]] \
  || die "invalid Cloudflare API token (expected letters, digits, underscores or hyphens)"

# ---------------------------------------------------------------------------
# Validation helpers
# ---------------------------------------------------------------------------
DOMAIN_RE='^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$'

valid_domain() {
  local d="$1"
  [[ ${#d} -le 253 && "$d" =~ $DOMAIN_RE ]]
}

valid_email() {
  local LC_ALL=C
  [[ ${#1} -le 254 && "$1" =~ ^[A-Za-z0-9_%+-]+(\.[A-Za-z0-9_%+-]+)*@([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$ ]]
}

lower() { printf '%s' "$1" | tr '[:upper:]' '[:lower:]'; }

# Read from the terminal even when the script is piped into bash.
TTY=/dev/tty
have_tty() { [[ -r $TTY && -w $TTY ]] && { : <"$TTY"; } 2>/dev/null; }

prompt_domain() {
  # prompt_domain VAR "Label" "help text" "default"
  local __var="$1" label="$2" help="$3" def="${4:-}" ans
  while true; do
    printf '\n%s%s%s\n  %s\n' "$C_BOLD" "$label" "$C_RESET" "$help" >"$TTY"
    if [[ -n "$def" ]]; then printf '  [%s]: ' "$def" >"$TTY"; else printf '  : ' >"$TTY"; fi
    IFS= read -r ans <"$TTY" || die "no input"
    ans="$(lower "${ans:-$def}")"
    ans="${ans%.}"                    # tolerate a trailing dot
    ans="${ans#http://}"; ans="${ans#https://}"; ans="${ans%%/*}"
    if valid_domain "$ans"; then printf -v "$__var" '%s' "$ans"; return; fi
    printf '  %sThat is not a valid domain name. Use letters, digits, hyphens and dots (IDN: use the xn-- form).%s\n' "$C_RED" "$C_RESET" >"$TTY"
  done
}

valid_ipv4() {
  local IFS=. o; local -a p
  [[ "$1" =~ ^[0-9]+(\.[0-9]+){3}$ ]] || return 1
  read -r -a p <<<"$1"
  for o in "${p[@]}"; do [[ $o -le 255 ]] || return 1; done
}

is_private_ipv4() {  # RFC1918 + 100.64.0.0/10 (CGNAT, Tailscale, many VPNs)
  case "$1" in
    10.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*) return 0 ;;
    100.6[4-9].*|100.[7-9][0-9].*|100.1[01][0-9].*|100.12[0-7].*) return 0 ;;
  esac
  return 1
}

prompt_value() {
  # prompt_value VAR "Label" "help" "default" validator "error message"
  local __var="$1" label="$2" help="$3" def="$4" validator="$5" err="$6" ans
  while true; do
    printf '\n%s%s%s\n  %s\n' "$C_BOLD" "$label" "$C_RESET" "$help" >"$TTY"
    if [[ -n "$def" ]]; then printf '  [%s]: ' "$def" >"$TTY"; else printf '  : ' >"$TTY"; fi
    IFS= read -r ans <"$TTY" || die "no input"
    ans="${ans:-$def}"
    ans="${ans#"${ans%%[![:space:]]*}"}"; ans="${ans%"${ans##*[![:space:]]}"}"
    if "$validator" "$ans"; then printf -v "$__var" '%s' "$ans"; return; fi
    printf '  %s%s%s\n' "$C_RED" "$err" "$C_RESET" >"$TTY"
  done
}

prompt_choice() {
  # prompt_choice VAR "Question" DEFAULT_INDEX "option 1" "option 2" ...  -> VAR = chosen index (1-based)
  local __var="$1" q="$2" def="$3"; shift 3
  local n=$# i ans
  while true; do
    printf '\n%s%s%s\n' "$C_BOLD" "$q" "$C_RESET" >"$TTY"
    i=1; for o in "$@"; do printf '  %d) %s\n' "$i" "$o" >"$TTY"; i=$((i + 1)); done
    printf '  Choose 1-%d%s: ' "$n" "${def:+ [$def]}" >"$TTY"
    IFS= read -r ans <"$TTY" || die "no input"
    ans="${ans:-$def}"
    if [[ "$ans" =~ ^[0-9]+$ && $ans -ge 1 && $ans -le $n ]]; then printf -v "$__var" '%s' "$ans"; return; fi
    printf '  %sPlease enter a number from 1 to %d.%s\n' "$C_RED" "$n" "$C_RESET" >"$TTY"
  done
}

prompt_multi() {
  # prompt_multi VAR "Question" "DEFAULT e.g. 1" "option 1" ... -> VAR = "1 3" (chosen indices)
  local __var="$1" q="$2" def="$3"; shift 3
  local n=$# i ans part ok picked
  while true; do
    printf '\n%s%s%s\n' "$C_BOLD" "$q" "$C_RESET" >"$TTY"
    i=1; for o in "$@"; do printf '  %d) %s\n' "$i" "$o" >"$TTY"; i=$((i + 1)); done
    printf '  One or more, separated by commas [%s]: ' "$def" >"$TTY"
    IFS= read -r ans <"$TTY" || die "no input"
    ans="${ans:-$def}"; ans="${ans// /}"
    ok=1; picked=""
    IFS=, read -r -a parts <<<"$ans"
    [[ ${#parts[@]} -gt 0 ]] || ok=0
    for part in "${parts[@]}"; do
      if [[ "$part" =~ ^[0-9]+$ && $part -ge 1 && $part -le $n ]]; then
        [[ " $picked " == *" $part "* ]] || picked="$picked $part"
      else ok=0; fi
    done
    if [[ $ok -eq 1 ]]; then printf -v "$__var" '%s' "${picked# }"; return; fi
    printf '  %sEnter numbers from 1 to %d, e.g. 1 or 1,2.%s\n' "$C_RED" "$n" "$C_RESET" >"$TTY"
  done
}

normalize_license_key() {  # remove whitespace/dashes before optional prefix; validate with valid_license_key
  local k body whitespace fold
  local LC_ALL=C.UTF-8
  # Match Python str.isspace(), including whitespace from pasted Unicode text.
  # Decode escapes after setting the locale, even if Bash parsed this function in C.
  printf -v whitespace '%b' ' \t\n\v\f\r\x1c\x1d\x1e\x1f\u0085\u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000'
  k="${1//["$whitespace"]/}"; k="${k//-/}"
  # Unicode uppercases that become ASCII; other non-ASCII letters fail validation.
  for fold in 'ß:SS' 'ı:I' 'ſ:S' 'ﬀ:FF' 'ﬁ:FI' 'ﬂ:FL' 'ﬃ:FFI' 'ﬄ:FFL' 'ﬅ:ST' 'ﬆ:ST'; do
    k="${k//"${fold%:*}"/"${fold#*:}"}"
  done
  k="$(printf '%s' "$k" | tr '[:lower:]' '[:upper:]')"
  body="${k#LPK}"
  body="$(printf '%s' "$body" | tr 'OIL' '011')"
  if [[ ${#body} -eq 20 ]]; then
    printf 'LPK-%s-%s-%s-%s' "${body:0:5}" "${body:5:5}" "${body:10:5}" "${body:15:5}"
  else
    printf '%s' "$k"
  fi
}
LPK_ALPHABET="0123456789ABCDEFGHJKMNPQRSTVWXYZ"   # Crockford base32
license_checksum_ok() {  # Luhn mod 32 over the 20 key characters (the last one is the check character)
  local body="${1#LPK-}" i c code factor=1 sum=0 addend n=32 prefix
  body="${body//-/}"
  for (( i=${#body}-1; i>=0; i-- )); do
    c="${body:i:1}"
    prefix="${LPK_ALPHABET%%"$c"*}"; code=${#prefix}
    [[ $code -lt $n ]] || return 1
    addend=$(( factor * code ))
    factor=$(( factor == 2 ? 1 : 2 ))
    addend=$(( addend / n + addend % n ))
    sum=$(( sum + addend ))
  done
  (( sum % n == 0 ))
}
valid_license_key() { [[ "$1" =~ ^LPK(-[0-9A-HJKMNP-TV-Z]{5}){4}$ ]] && license_checksum_ok "$1"; }
valid_license_input() { valid_license_key "$(normalize_license_key "$1")"; }

server_fingerprint() {  # stable per machine: survives reinstalls, differs between servers
  local mid="" uuid=""
  mid="$(tr -d '[:space:]' </etc/machine-id 2>/dev/null || true)"
  [[ -n "$mid" ]] || die "/etc/machine-id is missing — cannot identify this server for licensing"
  if [[ -r /sys/class/dmi/id/product_uuid ]]; then
    uuid="$(tr -d '[:space:]' </sys/class/dmi/id/product_uuid 2>/dev/null | tr '[:upper:]' '[:lower:]' || true)"
  fi
  printf 'lpanel:%s:%s' "$mid" "$uuid" | sha256sum | cut -d' ' -f1
}

prompt_secret() {  # prompt_secret VAR "Label" "help" [validator "error message"]
  local __var="$1" label="$2" help="$3" ans
  local validator="${4:-}" err="${5:-"This can't be empty."}"
  while true; do
    printf '\n%s%s%s\n  %s\n' "$C_BOLD" "$label" "$C_RESET" "$help" >"$TTY"
    IFS= read -rsp '  : ' ans <"$TTY" 2>"$TTY" || die "no input"
    printf '\n' >"$TTY"
    if [[ -n "$ans" ]] && { [[ -z "$validator" ]] || "$validator" "$ans"; }; then
      printf -v "$__var" '%s' "$ans"
      return
    fi
    printf '  %s%s%s\n' "$C_RED" "$err" "$C_RESET" >"$TTY"
  done
}

valid_email_input() { valid_email "$1"; }
valid_signing_key_file() {
  [[ -f "$1" && -r "$1" ]] || return 1
  openssl pkey -in "$1" -noout -text 2>/dev/null | head -n1 | grep -qi 'ED25519 Private-Key'
}

confirm() {
  [[ $ASSUME_YES -eq 1 ]] && return 0
  local ans
  printf '%s [y/N]: ' "$1" >"$TTY"
  IFS= read -r ans <"$TTY" || return 1
  [[ "$ans" =~ ^[Yy]([Ee][Ss])?$ ]]
}

# ---------------------------------------------------------------------------
# Preflight
# ---------------------------------------------------------------------------
preflight() {
  [[ $EUID -eq 0 ]] || die "run as root (sudo bash install.sh)"

  [[ -r /etc/os-release ]] || die "cannot detect the OS (/etc/os-release missing)"
  # shellcheck disable=SC1091
  . /etc/os-release
  OS_ID="${ID:-}"; OS_VER="${VERSION_ID:-}"
  case "$OS_ID:$OS_VER" in
    debian:12|debian:13|ubuntu:24.04|ubuntu:26.04) ;;
    *) die "unsupported OS: ${PRETTY_NAME:-$OS_ID $OS_VER}. Supported: Debian 12/13, Ubuntu 24.04/26.04." ;;
  esac

  case "$(uname -m)" in
    x86_64|amd64) ARCH=amd64 ;;
    aarch64|arm64) ARCH=arm64 ;;
    *) die "unsupported CPU architecture: $(uname -m) (need x86_64 or arm64)" ;;
  esac

  command -v systemctl >/dev/null && [[ -d /run/systemd/system ]] || die "systemd is required"

  if [[ -e "$PREFIX/current" ]]; then
    die "LUDOM PANEL is already installed. Use 'lpanel-update' to update, or 'lpanel-update --check' to see available versions."
  fi

  if [[ $FORCE -eq 0 ]]; then
    local conflicts=()
    for p in apache2 httpd lighttpd caddy; do
      dpkg -s "$p" >/dev/null 2>&1 && conflicts+=("$p")
    done
    [[ -d /usr/local/hestia ]]     && conflicts+=("HestiaCP")
    [[ -d /usr/local/cpanel ]]     && conflicts+=("cPanel")
    [[ -d /www/server/panel ]]     && conflicts+=("aaPanel")
    [[ -d /usr/local/CyberCP ]]    && conflicts+=("CyberPanel")
    [[ -d /usr/local/psa ]]        && conflicts+=("Plesk")
    if [[ ${#conflicts[@]} -gt 0 ]]; then
      die "this server already has: ${conflicts[*]}. LUDOM PANEL needs a fresh server (use --force to override at your own risk)."
    fi
    if ss -Htlnp 2>/dev/null | awk '{print $4}' | grep -Eq '(^|:)(80|443)$'; then
      if ! ss -Htlnp 2>/dev/null | grep -E ':(80|443)\s' | grep -q nginx; then
        die "ports 80/443 are already in use by something other than nginx (use --force to override)"
      fi
    fi
  fi

  local mem_mb
  mem_mb=$(awk '/MemTotal/ {print int($2/1024)}' /proc/meminfo)
  [[ $mem_mb -ge 900 ]] || warn "only ${mem_mb} MB RAM detected; 1 GB or more is recommended"

  local free_gb
  free_gb=$(df -Pk / | awk 'NR==2 {print int($4/1024/1024)}')
  [[ $free_gb -ge 5 ]] || die "need at least 5 GB free on / (found ${free_gb} GB)"
}

# ---------------------------------------------------------------------------
# Questions
# ---------------------------------------------------------------------------
ask_questions() {
  local need_prompt=0
  [[ -z "$PANEL_DOMAIN" || -z "$ADMIN_DOMAIN" || -z "$MAIL_HOST" || -z "$LANDING_DOMAIN" || -z "$WEB_STACK" ]] && need_prompt=1
  if [[ $WITH_ACCOUNT -eq 1 ]]; then
    AUTHOR_EMAIL="${AUTHOR_EMAIL:-$ADMIN_EMAIL}"
    [[ -z "$ACCOUNT_DOMAIN" || -z "$SIGNING_KEY_FILE" || -z "$AUTHOR_EMAIL" || -z "$ACCOUNT_GH_TOKEN" ]] && need_prompt=1
  else
    [[ -z "$LICENSE_KEY" ]] && need_prompt=1
  fi
  if [[ $need_prompt -eq 1 ]]; then
    have_tty || die "no terminal available for questions; pass the options shown by --help"
  fi

  if [[ $WITH_ACCOUNT -eq 1 ]]; then
    if [[ -z "$AUTHOR_EMAIL" ]]; then
      prompt_value AUTHOR_EMAIL "Your email" "LUDOM PANEL admin email and legacy portal author email" \
        "" valid_email_input "Enter a valid email address"
    fi
    valid_email "$AUTHOR_EMAIL" || die "invalid author email (from --author-email or --admin-email)"
    [[ -n "$ADMIN_EMAIL" ]] || ADMIN_EMAIL="$AUTHOR_EMAIL"
    if [[ -z "$SIGNING_KEY_FILE" ]]; then
      prompt_value SIGNING_KEY_FILE "License signing key" \
        "Path to your Ed25519 signing key (PEM), e.g. /root/lpanel-signing.key — see docs/LICENSING.md" "" \
        valid_signing_key_file "Not a readable Ed25519 private key (create one with: openssl genpkey -algorithm ed25519)"
    fi
    valid_signing_key_file "$SIGNING_KEY_FILE" || die "--signing-key must be a readable Ed25519 private key (PEM)"
    if [[ -z "$ACCOUNT_GH_TOKEN" ]]; then
      prompt_secret ACCOUNT_GH_TOKEN "GitHub token" \
        "Read-only token for the private repo $ACCOUNT_REPO (fine-grained, Contents: read). Not shown while typing."
    fi
  elif [[ -z "$LICENSE_KEY" ]]; then
    printf '\n%sLicense%s — sign in at %s, open Licenses and copy the key for this server.\n' "$C_BOLD" "$C_RESET" "$ACCOUNT_URL" >"$TTY"
    printf 'One key per server. Renewing keeps the same key.\n' >"$TTY"
    prompt_secret LICENSE_KEY "License key" "Format LPK-XXXXX-XXXXX-XXXXX-XXXXX (hidden while typing)" \
      valid_license_input \
      "That key isn't valid — check for typos (format LPK-XXXXX-XXXXX-XXXXX-XXXXX)."
  fi
  if [[ $WITH_ACCOUNT -eq 0 ]]; then
    LICENSE_KEY="$(normalize_license_key "$LICENSE_KEY")"
    valid_license_key "$LICENSE_KEY" || die "invalid license key format"
  fi

  if [[ -z "$PANEL_DOMAIN" || -z "$ADMIN_DOMAIN" || -z "$MAIL_HOST" || -z "$LANDING_DOMAIN" ]]; then
    printf '\n%sDomains%s — these domains are needed. Point their DNS A records at this server first\n' "$C_BOLD" "$C_RESET" >"$TTY"
    printf 'so free SSL certificates can be issued. Press Enter to accept a suggested value.\n' >"$TTY"
  fi

  if [[ -z "$PANEL_DOMAIN" ]]; then
    prompt_domain PANEL_DOMAIN "Client Panel Domain" \
      "Where your hosting clients log in (e.g. panel.domain.com)"
  fi
  PANEL_DOMAIN="$(lower "$PANEL_DOMAIN")"
  valid_domain "$PANEL_DOMAIN" || die "invalid client panel domain: $PANEL_DOMAIN"

  # Suggest defaults from the panel domain's parent (panel.example.com -> example.com)
  local base="${PANEL_DOMAIN#*.}"
  valid_domain "$base" || base=""

  if [[ -z "$ADMIN_DOMAIN" ]]; then
    prompt_domain ADMIN_DOMAIN "Admin Panel Domain" \
      "Where you and your staff manage the server (e.g. admin.domain.com)" "${base:+admin.$base}"
  fi
  ADMIN_DOMAIN="$(lower "$ADMIN_DOMAIN")"
  valid_domain "$ADMIN_DOMAIN" || die "invalid admin panel domain: $ADMIN_DOMAIN"

  if [[ -z "$MAIL_HOST" ]]; then
    prompt_domain MAIL_HOST "Mail Server Host" \
      "Hostname of the SMTP server (e.g. mail.domain.com)" "${base:+mail.$base}"
  fi
  MAIL_HOST="$(lower "$MAIL_HOST")"
  valid_domain "$MAIL_HOST" || die "invalid mail host: $MAIL_HOST"

  if [[ -z "$LANDING_DOMAIN" ]]; then
    prompt_domain LANDING_DOMAIN "Landing Page Domain" \
      "Public site that shows your plans, packages, etc. (e.g. domain.com)" "$base"
  fi
  LANDING_DOMAIN="$(lower "$LANDING_DOMAIN")"
  valid_domain "$LANDING_DOMAIN" || die "invalid landing page domain: $LANDING_DOMAIN"

  if [[ -n "$ADMIN_EMAIL" ]]; then
    valid_email "$ADMIN_EMAIL" || die "invalid admin email: $ADMIN_EMAIL"
  fi

  if [[ -z "$WEB_STACK" ]]; then
    local c
    prompt_choice c "PHP web server for your clients' websites" 1 \
      "nginx + PHP-FPM — lightest and fastest for most sites (default)" \
      "OpenLiteSpeed — supports .htaccess and LSCache (popular for WordPress); runs behind nginx"
    if [[ "$c" == 1 ]]; then WEB_STACK=fpm; else WEB_STACK=ols; fi
  fi

  if [[ $WITH_ACCOUNT -eq 1 ]]; then
    if [[ -z "$ACCOUNT_DOMAIN" ]]; then
      prompt_domain ACCOUNT_DOMAIN "Account Portal Domain" \
        "Where your LUDOM PANEL customers manage licenses (e.g. account.domain.com)" \
        "${base:+account.$base}"
    fi
    ACCOUNT_DOMAIN="$(lower "$ACCOUNT_DOMAIN")"
    valid_domain "$ACCOUNT_DOMAIN" || die "invalid account portal domain: $ACCOUNT_DOMAIN"
    ACCOUNT_URL="https://$ACCOUNT_DOMAIN"
  fi

  local all=("$PANEL_DOMAIN" "$ADMIN_DOMAIN" "$MAIL_HOST" "$LANDING_DOMAIN")
  [[ $WITH_ACCOUNT -eq 1 ]] && all+=("$ACCOUNT_DOMAIN")
  if [[ $WITH_AUTHOR -eq 1 ]]; then
    [[ "$AUTHOR_DOMAIN" != "www.$LANDING_DOMAIN" ]] || die "the author domain must differ from the landing page alias"
    all+=("$AUTHOR_DOMAIN")
  fi
  if [[ $(printf '%s\n' "${all[@]}" | sort -u | wc -l) -ne ${#all[@]} ]]; then
    die "every system domain must be different"
  fi
}

# ---------------------------------------------------------------------------
# DNS check (warn only — SSL is retried later with `lpanel-system ssl`)
# ---------------------------------------------------------------------------
detect_public_ip() {
  local ip=""
  ip=$(curl -fsS4 --max-time 5 https://api.ipify.org 2>/dev/null || true)
  if [[ ! "$ip" =~ ^[0-9]+(\.[0-9]+){3}$ ]]; then
    ip=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}') || ip=""
  fi
  printf '%s' "$ip"
}

detect_private_ips() {  # prints space-separated private IPv4s of this machine
  local ip
  while read -r ip; do
    if is_private_ipv4 "$ip"; then printf '%s ' "$ip"; fi
  done < <(ip -4 -o addr show scope global 2>/dev/null | awk '{split($4,a,"/"); print a[1]}')
  return 0
}

ca_fingerprint() {  # base64url(sha256(DER)) of a certificate — the pin embedded in join tokens
  openssl x509 -in "$1" -outform DER | openssl dgst -sha256 -binary | base64 | tr '+/' '-_' | tr -d '=\n'
}

dns_points_here() {
  local name="$1" ip="$2"
  getent ahostsv4 "$name" 2>/dev/null | awk '{print $1}' | sort -u | grep -qxF "$ip"
}

# Keep these helpers identical in install.sh and scripts/lpanel-system: the
# installer must also work as a standalone download, before a release exists.
cloudflare_cidrs() {
  python3 -I - "$@" <<'CFPY'
import ipaddress
import os
import stat
import sys

try:
    networks = []
    for index, name in enumerate(sys.argv[1:]):
        # The API user owns the cache directory, so do not follow links or
        # trust a file it replaced. Download files are created by this user too.
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "r", encoding="ascii") as source:
            info = os.fstat(source.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
                raise ValueError("untrusted list ownership or permissions")
            data = source.read(65537)
        if len(data) > 65536:
            raise ValueError("oversized list")
        lines = data.splitlines()
        if not lines or len(lines) > 1024:
            raise ValueError("empty or oversized list")
        for line in lines:
            if "/" not in line:
                raise ValueError("CIDR required")
            net = ipaddress.ip_network(line, strict=True)
            if not net.network_address.is_global or not net.broadcast_address.is_global:
                raise ValueError("non-public range")
            if len(sys.argv) == 3 and net.version != (4 if index == 0 else 6):
                raise ValueError("wrong address family")
            networks.append(net)
    if {net.version for net in networks} != {4, 6}:
        raise ValueError("both address families required")
    print("\n".join(dict.fromkeys(str(net) for net in networks)))
except (OSError, UnicodeError, ValueError):
    sys.exit(1)
CFPY
}

cloudflare_download() (
  local tmp
  tmp="$(mktemp -d)" || return 1
  trap 'rm -rf -- "$tmp"' EXIT
  curl -fsS --proto '=https' --tlsv1.2 --connect-timeout 5 --max-time 20 --max-filesize 65536 \
    https://www.cloudflare.com/ips-v4 -o "$tmp/v4" &&
    curl -fsS --proto '=https' --tlsv1.2 --connect-timeout 5 --max-time 20 --max-filesize 65536 \
      https://www.cloudflare.com/ips-v6 -o "$tmp/v6" &&
    cloudflare_cidrs "$tmp/v4" "$tmp/v6"
)

cloudflare_proxied() {
  local cidrs
  cidrs="$(cloudflare_cidrs "$CF_CACHE")" || return 1
  getent ahosts "$1" 2>/dev/null | python3 -I -c '
import ipaddress
import sys

networks = [ipaddress.ip_network(line) for line in sys.argv[1].splitlines()]
for line in sys.stdin:
    try:
        addr = ipaddress.ip_address(line.split()[0])
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
            addr = addr.ipv4_mapped
        if any(addr in net for net in networks):
            sys.exit(0)
    except (ValueError, IndexError):
        pass
sys.exit(1)
' "$cidrs"
}

atomic_install() {  # SOURCE TARGET MODE [METADATA_REFERENCE]; fsync and rename in the target directory
  python3 -I - "$@" <<'CFPY'
import os
import subprocess
import sys
import tempfile
from pathlib import Path

source, target = map(Path, sys.argv[1:3])
fd, temporary = tempfile.mkstemp(prefix=".lpanel-", dir=target.parent)
try:
    with os.fdopen(fd, "wb") as output:
        os.fchmod(output.fileno(), int(sys.argv[3], 8))
        output.write(source.read_bytes())
        output.flush()
        if len(sys.argv) == 5:
            subprocess.run(["cp", "--attributes-only", "--preserve=mode,ownership,xattr",
                            "--", sys.argv[4], temporary], check=True)
        os.fsync(output.fileno())
    os.replace(temporary, target)
    directory = os.open(target.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
finally:
    if os.path.exists(temporary):
        os.unlink(temporary)
CFPY
}

secure_hosted_logs() {
  local directory="$1"
  if [[ -L "$directory" || ( -e "$directory" && ! -O "$directory" ) ]]; then
    printf 'Untrusted hosted nginx log directory: %s\n' "$directory" >&2
    return 1
  fi
  # nginx can create logs with mode 0644. The directory protects those files
  # and existing logs. Workers use the static log descriptors from the master.
  install -d -m 0700 -- "$directory"
}

store_cloudflare_token() (
  [[ -n "$CLOUDFLARE_TOKEN" ]] || return 0
  local tmp
  umask 077
  tmp="$(mktemp)"
  trap 'rm -f -- "$tmp"' EXIT
  # printf is a shell builtin; the token is never passed to a child process.
  printf 'dns_cloudflare_api_token = %s\n' "$CLOUDFLARE_TOKEN" >"$tmp"
  atomic_install "$tmp" "$ETC/cloudflare.ini" 0600
)

check_dns() {
  PUBLIC_IP="$(detect_public_ip)"
  [[ -n "$PUBLIC_IP" ]] || { warn "could not detect this server's public IPv4"; PUBLIC_IP="(unknown)"; }
  DNS_STATUS=()
  CLOUDFLARE_PROXIED=0
  local d ranges tmp
  if ranges="$(cloudflare_download)"; then
    mkdir -p -- "$VAR"
    tmp="$(mktemp)"
    printf '%s\n' "$ranges" >"$tmp"
    atomic_install "$tmp" "$CF_CACHE" 0644
    rm -f -- "$tmp"
  else
    warn "Cloudflare ranges could not be refreshed; keeping the last good cached list"
  fi
  local names=("$ADMIN_DOMAIN" "$PANEL_DOMAIN" "$LANDING_DOMAIN" "www.$LANDING_DOMAIN" "$MAIL_HOST")
  [[ $WITH_ACCOUNT -eq 1 ]] && names+=("$ACCOUNT_DOMAIN")
  [[ $WITH_AUTHOR -eq 1 ]] && names+=("$AUTHOR_DOMAIN")
  for d in "${names[@]}"; do
    if cloudflare_proxied "$d"; then
      DNS_STATUS+=("$d|cloudflare")
      CLOUDFLARE_PROXIED=1
    elif [[ "$PUBLIC_IP" != "(unknown)" ]] && dns_points_here "$d" "$PUBLIC_IP"; then
      DNS_STATUS+=("$d|ok")
    else
      DNS_STATUS+=("$d|missing")
    fi
  done
}

ask_cloudflare_token() {
  [[ $CLOUDFLARE_PROXIED -eq 1 && -z "$CLOUDFLARE_TOKEN" && $ASSUME_YES -eq 0 ]] || return 0
  have_tty || return 0
  while true; do
    printf '\nCloudflare DNS API token (optional, hidden; Enter to skip)\n' >"$TTY"
    IFS= read -rsp '  : ' CLOUDFLARE_TOKEN <"$TTY" 2>"$TTY" || die "no input"
    printf '\n' >"$TTY"
    [[ -z "$CLOUDFLARE_TOKEN" || ( ${#CLOUDFLARE_TOKEN} -le 256 && "$CLOUDFLARE_TOKEN" =~ ^[A-Za-z0-9_-]+$ ) ]] && return 0
    printf '  Invalid token format.\n' >"$TTY"
  done
}

cloudflare_guidance() {
  [[ $CLOUDFLARE_PROXIED -eq 1 ]] || return 0
  printf '  Cloudflare: set SSL mode to Full (strict).\n'
  if [[ -n "$CLOUDFLARE_TOKEN" ]]; then
    printf '  Proxied domains will use DNS-01 certificates with the saved API token.\n'
  else
    printf '  Provide a Cloudflare API token or install a Cloudflare Origin Certificate.\n'
    printf '  The default self-signed certificate does not work with Full (strict).\n'
  fi
  printf '  Mail host %s must be DNS-only (grey cloud). See docs/CLOUDFLARE.md.\n' "$MAIL_HOST"
}

author_site_links() {
  printf '  Product site https://%s/\n  Author back-office https://%s/author/\n' "$AUTHOR_DOMAIN" "$AUTHOR_DOMAIN"
}

prepare_authoritative_dns() {
  if [[ -e "$PREFIX/current" || -e "$ETC/lpanel.conf" ]]; then
    [[ -z "$DNS_NAMESERVERS" && $NO_DNS -eq 0 ]] ||
      die "DNS installer options apply to new panel installs. Use lpanel dns on this server."
    return 0
  fi
  FRESH_PANEL=1
  if [[ $NO_DNS -eq 1 ]]; then
    DNS_INSTALL_SUMMARY="Authoritative DNS disabled by --no-dns."
    return 0
  fi
  if [[ -n ${LPANEL_DNS_LISTEN+x} ]]; then
    # Validate before writing the override into the panel's environment file.
    # The agent checks local assignment and handles default-route selection.
    DNS_LISTEN="$(python3 -I - "$LPANEL_DNS_LISTEN" <<'PY'
import ipaddress
import sys

try:
    ip = ipaddress.ip_address(sys.argv[1])
except ValueError:
    sys.exit(1)
if ip.is_unspecified or ip.is_loopback or ip.is_multicast or (
    ip.version == 6 and (ip.scope_id or ip.is_link_local or ip.ipv4_mapped)
) or str(ip) == '255.255.255.255':
    sys.exit(1)
print(ip)
PY
    )" || die "LPANEL_DNS_LISTEN must be a usable unicast IP address"
  fi
  if [[ "$PUBLIC_IP" == "(unknown)" || -z "$PUBLIC_IP" ]]; then
    DNS_INSTALL_SUMMARY="Authoritative DNS disabled because the server public IP could not be detected."
  elif [[ -z "$DNS_NAMESERVERS" ]]; then
    local base="${PANEL_DOMAIN#*.}"
    if [[ "$base" == "$PANEL_DOMAIN" ]] || ! valid_domain "$base" || ! valid_domain "ns1.$base"; then
      DNS_INSTALL_SUMMARY="Authoritative DNS disabled because the panel hostname has no usable parent domain. Supply --dns-nameservers or enable DNS in Admin → Domain settings."
    else
      DNS_NAMESERVERS="ns1.$base ns2.$base"
    fi
  fi
  if [[ -n "$DNS_INSTALL_SUMMARY" ]]; then warn "$DNS_INSTALL_SUMMARY"; fi
}

panel_dns_settings() {
  if [[ $FRESH_PANEL -eq 0 && -f "$ETC/lpanel.conf" ]]; then
    awk '/^[[:blank:]]*LPANEL_DNS[A-Z0-9_]*[[:blank:]]*=/' "$ETC/lpanel.conf"
  else
    printf '%s\n' 'LPANEL_DNS_ENABLED=false'
    if [[ -n "$DNS_LISTEN" ]]; then printf 'LPANEL_DNS_LISTEN="%s"\n' "$DNS_LISTEN"; fi
  fi
}

install_authoritative_dns() {
  [[ $FRESH_PANEL -eq 1 && $NO_DNS -eq 0 && -z "$DNS_INSTALL_SUMMARY" ]] || return 0
  info "Installing and testing authoritative PowerDNS"
  # Use the agent's journaled setup and listener selection, including on NAT hosts.
  # Activation is complete, so the job can run with the shared config lock.
  if ! DNS_INSTALL_SUMMARY="$("$PREFIX/current/venv/bin/lpanel" dns enable --nameservers "$DNS_NAMESERVERS" 2>>"$LOG/install.log")"; then
    DNS_INSTALL_SUMMARY="Authoritative DNS setup failed. See $LOG/install.log and Admin → Domain settings for the job result."
    warn "$DNS_INSTALL_SUMMARY"
  fi
}

print_summary_and_confirm() {
  printf '\n%sSummary%s\n' "$C_BOLD" "$C_RESET"
  printf '  Admin Panel          https://%s\n' "$ADMIN_DOMAIN"
  printf '  Client Panel         https://%s\n' "$PANEL_DOMAIN"
  printf '  Mail Server Host     %s\n' "$MAIL_HOST"
  if [[ -n "$SMTP_RELAY_HOST" ]]; then
    printf '  Outbound SMTP relay  [%s]:%s (user %s, adopts existing settings)\n' \
      "$SMTP_RELAY_HOST" "$SMTP_RELAY_PORT" "$SMTP_RELAY_USER"
  fi
  printf '  Landing Page Domain  %s\n' "$LANDING_DOMAIN"
  [[ -n "$ADMIN_EMAIL" ]] && printf '  Admin email          %s\n' "$ADMIN_EMAIL"
  if [[ $WITH_ACCOUNT -eq 1 ]]; then
    printf '  Account Portal       https://%s\n' "$ACCOUNT_DOMAIN"
    printf '  License              lifetime author license, issued by your account portal\n'
  else
    printf '  License key          …%s   (checked with %s next)\n' "${LICENSE_KEY: -5}" "$ACCOUNT_URL"
  fi
  if [[ $WITH_AUTHOR -eq 1 ]]; then author_site_links; fi
  if [[ "$WEB_STACK" == ols ]]; then
    printf '  PHP web server       OpenLiteSpeed + LSPHP 8.3 (behind nginx)\n'
  else
    printf '  PHP web server       nginx + PHP-FPM\n'
  fi
  printf '  Server IP            %s   OS %s %s (%s)\n' "$PUBLIC_IP" "$OS_ID" "$OS_VER" "$ARCH"
  if [[ -n "$DNS_INSTALL_SUMMARY" ]]; then
    printf '  %s\n' "$DNS_INSTALL_SUMMARY"
  elif [[ $FRESH_PANEL -eq 1 ]]; then
    printf '  DNS nameservers      %s\n' "$DNS_NAMESERVERS"
  fi
  printf '  MySQL provider       %s\n' "$MYSQL_PROVIDER"
  if [[ -n "$LOCAL_RELEASE" ]]; then
    printf '  Release tarball      %s\n' "$LOCAL_RELEASE"
  fi
  printf '  Updates              channel=%s, automatic=%s, from github.com/%s\n' "$CHANNEL" "$AUTO_UPDATE" "$REPO"
  printf '\n  DNS:\n'
  local row d st
  for row in "${DNS_STATUS[@]}"; do
    d="${row%%|*}"; st="${row##*|}"
    if [[ "$st" == ok ]]; then
      printf '    %s✓%s %s -> %s\n' "$C_GREEN" "$C_RESET" "$d" "$PUBLIC_IP"
    elif [[ "$st" == cloudflare ]]; then
      printf '    %s✓%s %s: proxied by Cloudflare — OK\n' "$C_GREEN" "$C_RESET" "$d"
    else
      printf '    %s✗%s %s does not resolve to %s yet (a self-signed certificate will be used until it does)\n' "$C_YELLOW" "$C_RESET" "$d" "$PUBLIC_IP"
    fi
  done
  cloudflare_guidance
  printf '\n'
  if [[ $ASSUME_YES -eq 0 ]]; then
    have_tty || die "no terminal for confirmation; pass --yes"
    confirm "Install LUDOM PANEL with these settings?" || die "aborted"
  fi
}

# ---------------------------------------------------------------------------
# Packages
# ---------------------------------------------------------------------------
database_package_present() {
  local state
  state="$(dpkg-query -W -f='${db:Status-Status}' "$1" 2>/dev/null)" || return 1
  [[ -n "$state" && "$state" != not-installed && "$state" != config-files ]]
}

check_mysql_provider() {
  local package stamp="$ETC/mysql-provider"
  if [[ -e "$stamp" || -L "$stamp" ]]; then
    [[ -f "$stamp" && ! -L "$stamp" && -O "$stamp" && "$(cat "$stamp")" == "$MYSQL_PROVIDER" ]] ||
      die "the MySQL provider was already selected on this server; use the original provider"
  elif [[ "$MYSQL_PROVIDER" == percona ]]; then
    if [[ -e /var/lib/mysql || -L /var/lib/mysql ]]; then
      local contents
      [[ -d /var/lib/mysql && ! -L /var/lib/mysql ]] &&
        contents="$(ls -A /var/lib/mysql)" && [[ -z "$contents" ]] ||
        die "Percona requires a fresh MySQL data directory"
    fi
    systemctl is-active --quiet mysql.service && die "a MySQL service is already active"
  fi
  local conflicting=(mysql-server mysql-server-8.0 mysql-server-8.4 mysql-community-server)
  if [[ "$MYSQL_PROVIDER" == percona ]]; then
    conflicting+=(mariadb-server mariadb-server-core)
    if [[ ! -f "$stamp" ]]; then conflicting+=(percona-server-server percona-server-server-core); fi
  else
    conflicting+=(percona-server-server)
  fi
  for package in "${conflicting[@]}"; do
    if database_package_present "$package"; then
      die "found $package; the installer does not replace existing MySQL providers"
    fi
  done
}

install_mysql_setting() {
  local source="$1" target="$2"
  if [[ -e "$target" || -L "$target" ]]; then
    if [[ ! -f "$target" || -L "$target" || ! -O "$target" ]] || ! cmp -s -- "$source" "$target"; then
      warn "existing MySQL provisioning file differs: $target"
      return 1
    fi
  else
    atomic_install "$source" "$target" "$3"
  fi
}

configure_percona_repository() {
  local key="$RELEASE_DIR/packaging/percona-archive-keyring.asc" suite
  case "$OS_ID:$OS_VER" in
    debian:12) suite=bookworm ;;
    debian:13) suite=trixie ;;
    ubuntu:24.04) suite=noble ;;
    ubuntu:26.04) suite=resolute ;;
    *) die "Percona packages are unavailable for this OS" ;;
  esac
  local dir
  for dir in /etc/apt/keyrings /etc/apt/sources.list.d /etc/apt/preferences.d; do
    [[ -d "$dir" ]] || install -d -m 0755 "$dir" || return 1
  done
  install_mysql_setting "$key" /etc/apt/keyrings/lpanel-percona.asc 0644 || return 1
  # The server package depends on percona-telemetry-agent, which has a separate
  # signed repository. The installer disables telemetry during package setup.
  local repo
  for repo in ps-84-lts telemetry; do
    printf 'deb [arch=%s signed-by=/etc/apt/keyrings/lpanel-percona.asc] https://repo.percona.com/%s/apt %s main\n' \
      "$ARCH" "$repo" "$suite"
  done >"$work/source" || return 1
  cat >"$work/preferences" <<'EOF' || return 1
Package: percona-server-* libperconaserverclient* percona-telemetry-agent
Pin: origin repo.percona.com
Pin-Priority: 500

Package: *
Pin: origin repo.percona.com
Pin-Priority: -1
EOF
  install_mysql_setting "$work/preferences" /etc/apt/preferences.d/lpanel-percona 0644 || return 1
  install_mysql_setting "$work/source" /etc/apt/sources.list.d/lpanel-percona.list 0644
}

prepare_percona() {
  cat >"$work/config" <<'EOF' || return 1
[mysqld]
skip-networking = ON
socket = /run/mysqld/mysqld.sock
mysqlx = OFF
local-infile = OFF
partial-revokes = OFF
percona-telemetry-disable = ON
skip-log-bin
EOF
  [[ -d "${mysql_config%/*}" ]] || install -d -m 0755 "${mysql_config%/*}" || return 1
  install_mysql_setting "$work/config" "$mysql_config" 0644
}

validate_percona_config() {
  awk -v directory="${mysql_config%/*}" '
    $1 == "!includedir" && ($2 == directory || $2 == directory "/") { included = 1 }
    END { exit !included }
  ' /etc/mysql/my.cnf ||
    die "Percona my.cnf does not include the LUDOM PANEL drop-in directory"
  # Use the same option file and arguments for the checks and the service.
  # Exclude ambient MYSQLD_OPTS, home option files and persisted overrides.
  local args=(--defaults-file=/etc/mysql/my.cnf --defaults-group-suffix=
    --persisted-globals-load=OFF --mysqlx=OFF)
  local mysqld=/usr/sbin/mysqld
  runuser -u mysql -- "$mysqld" "${args[@]}" --validate-config >>"$LOG/install.log" 2>&1
  runuser -u mysql -- "$mysqld" "${args[@]}" --verbose --help >"$work/effective" 2>>"$LOG/install.log"
  awk '
    /^Variables \(--variable-name=value\)$/ { values = 1 }
    !values { next }
    $1 == "skip-networking" { network++; if (NF != 2 || $2 != "TRUE") invalid = 1 }
    $1 == "admin-address" { admin++; if ($0 !~ /^admin-address[[:space:]]+\(No default value\)$/) invalid = 1 }
    $1 == "socket" { socket++; if (NF != 2 || $2 !~ /^(\/var)?\/run\/mysqld\/mysqld\.sock$/) invalid = 1 }
    $1 == "datadir" { datadir++; if (NF != 2 || $2 !~ /^\/var\/lib\/mysql\/?$/) invalid = 1 }
    END { exit (invalid || network != 1 || admin != 1 || socket != 1 || datadir != 1) }
  ' "$work/effective" || die "Percona effective configuration does not match the local database settings"

  # Package setup already initialized the database inside the private network.
  # Start only the validated command, without the vendor pre-start bootstrap.
  {
    printf '[Service]\nExecStartPre=\nExecStart=\nExecStart=%s' "$mysqld"
    printf ' %s' "${args[@]}"
    printf '\n'
  } >"$work/startup"
}

database_files() {
  # Snapshot only provider-owned entries. Never follow config or unit symlinks.
  python3 -I - "$@" <<'PY'
import filecmp
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

action, snapshot, kind, *paths = sys.argv[1:]
snapshot = Path(snapshot)
paths = list(map(Path, paths))

def walk_error(error):
    raise error

def unit_paths():
    persistent, runtime, etc = paths
    names = {"mysql.service", "mysqld.service", "mariadb.service", "percona-telemetry-agent.service"}
    for root in (persistent, runtime, *etc.glob("rc[0-6S].d")):
        if not root.is_dir():
            continue
        for directory, dirs, files in os.walk(root, onerror=walk_error):
            for name in dirs + files:
                path = Path(directory, name)
                if path.is_symlink() and (
                    name in names or Path(os.readlink(path)).name in names
                    or re.fullmatch(r"[SK][0-9]{2}(mysql|mysqld|mariadb|percona-telemetry-agent)", name)
                ):
                    yield path

def exists(path):
    return path.exists() or path.is_symlink()

def same(left, right):
    if not exists(left) or not exists(right):
        return not exists(left) and not exists(right)
    first, second = left.lstat(), right.lstat()
    if (first.st_mode, first.st_uid, first.st_gid) != (second.st_mode, second.st_uid, second.st_gid):
        return False
    if left.is_symlink():
        return os.readlink(left) == os.readlink(right)
    if left.is_dir():
        names = {child.name for child in left.iterdir()}
        return names == {child.name for child in right.iterdir()} and all(
            same(left / name, right / name) for name in names
        )
    if not stat.S_ISREG(first.st_mode):
        raise ValueError(f"unexpected database configuration entry: {left}")
    return first.st_mtime_ns == second.st_mtime_ns and filecmp.cmp(left, right, shallow=False)

def copy(source, dest):
    subprocess.run(["cp", "-aT", "--", source, dest], check=True)

def remove(path):
    subprocess.run(["rm", "-rf", "--one-file-system", "--", path], check=True)

def restore(source, dest):
    if same(source, dest):
        return
    if not exists(source):
        remove(dest)
    elif source.is_dir() and not source.is_symlink():
        if dest.is_symlink() or (dest.exists() and not dest.is_dir()):
            remove(dest)
        dest.mkdir(parents=True, exist_ok=True)
        for child in dest.iterdir():
            if not exists(source / child.name):
                remove(child)
        for child in source.iterdir():
            restore(child, dest / child.name)
        owner = source.stat()
        os.chown(dest, owner.st_uid, owner.st_gid)
        shutil.copystat(source, dest)
    else:
        if dest.is_dir() and not dest.is_symlink():
            remove(dest)
        dest.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix=".lpanel-", dir=dest.parent) as temporary:
            staged = Path(temporary, "entry")
            copy(source, staged)
            if not staged.is_symlink():
                with staged.open("rb") as file:
                    os.fsync(file.fileno())
            os.replace(staged, dest)
    parent = os.open(dest.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(parent)
    finally:
        os.close(parent)

if kind == "units":
    entries = set(unit_paths())
    parents = {
        root: sorted(str(path) for path in root.iterdir() if path.is_dir() and not path.is_symlink())
        for root in paths[:2] if root.is_dir()
    }
    parents.update({paths[2]: sorted(str(path) for path in paths[2].glob("rc[0-6S].d"))})
else:
    entries = set(paths)
    parents = {}

if action == "save":
    manifest = {}
    missing_dirs = set()
    for index, path in enumerate(sorted(entries)):
        filename = str(index)
        manifest[str(path)] = filename
        if exists(path):
            copy(path, snapshot / filename)
        for parent in path.parents:
            if parent.is_dir():
                break
            missing_dirs.add(str(parent))
    (snapshot / "files.json").write_text(json.dumps([manifest, sorted(missing_dirs),
                                                      {str(k): v for k, v in parents.items()}]))
else:
    manifest, missing_dirs, previous_parents = json.loads((snapshot / "files.json").read_text())
    new_entries = entries - {Path(name) for name in manifest}
    changed = new_entries or any(Path(name).is_dir() for name in missing_dirs) or any(
        not same(Path(name), snapshot / filename) for name, filename in manifest.items()
    )
    if action == "changed":
        sys.exit(0 if changed else 3)
    for entry in new_entries:
        entry.unlink()
    for name, filename in manifest.items():
        restore(snapshot / filename, Path(name))
    if kind == "units":
        for root, current_dirs in parents.items():
            for name in set(current_dirs) - set(previous_parents.get(str(root), [])):
                if not any(Path(name).iterdir()):
                    Path(name).rmdir()
    for name in sorted(missing_dirs, key=len, reverse=True):
        path = Path(name)
        if path.is_dir() and not any(path.iterdir()):
            path.rmdir()
PY
}

database_packages() {
  dpkg-query -W -f='${binary:Package}\t${db:Status-Status}\n' |
    awk -F '\t' '
      $2 == "not-installed" { next }
      /^percona-server-server[[:space:]:]/ { print "1", $0; next }
      /^percona-server-client[[:space:]:]/ { print "2", $0; next }
      /^percona-server-common[[:space:]:]/ { print "5", $0; next }
      /^percona-server-/ { print "3", $0; next }
      /^(libperconaserverclient|percona-telemetry-agent[[:space:]:]|mysql-common[[:space:]:])/ { print "4", $0 }
    ' | sort | cut -d' ' -f2-
}

restore_database_packages() {
  local before="$1" package state previous action
  database_packages >"$work/package-rollback" || return 1
  # Restore package selections in dependency order. Keep downloaded archives
  # and shared distribution dependencies for a retry.
  while IFS=$'\t' read -r package state; do
    previous="$(awk -F '\t' -v package="$package" '$1 == package { print $2 }' "$before")"
    case "$previous:$state" in
      :*) action=--purge ;;
      config-files:config-files) continue ;;
      config-files:*) action=--remove ;;
      *) continue ;;
    esac
    if [[ "$action" == --purge && "${package%%:*}" == percona-server-server ]]; then
      # Restore the saved bootstrap paths ourselves, including an empty data mount.
      printf 'percona-server-server percona-server-server/remove-data-dir boolean false\n' |
        debconf-set-selections >>"$LOG/install.log" 2>&1 || return 1
    fi
    dpkg --force-remove-reinstreq "$action" -- "$package" >>"$LOG/install.log" 2>&1 || return 1
  done <"$work/package-rollback"
}

database_activity() {
  local unit state
  for unit in mysql.service mariadb.service percona-telemetry-agent.service; do
    state="$(systemctl show --property=ActiveState --value "$unit")" || return 1
    case "$state" in
      inactive|active) ;;
      *) return 1 ;;
    esac
    printf '%s %s\n' "$unit" "$state"
  done
}

restore_database_activity() {
  local unit state current
  while read -r unit state; do
    current="$(systemctl show --property=ActiveState --value "$unit")" || return 1
    [[ "$current" != "$state" ]] || continue
    if [[ "$state" == active ]]; then
      systemctl start "$unit" || return 1
    else
      systemctl stop "$unit" || return 1
      # A start can fail without a running process but leave a failed unit.
      if [[ "$(systemctl show --property=ActiveState --value "$unit")" == failed ]]; then
        systemctl reset-failed "$unit" || return 1
      fi
    fi
    [[ "$(systemctl show --property=ActiveState --value "$unit")" == "$state" ]] || return 1
  done <"$1/activity"
}

database_checkpoint() {
  local action="$1" kind="$2" snapshot="$3" status=0
  local paths=()
  case "$kind" in
    repository) paths=(/etc/apt/keyrings/lpanel-percona.asc /etc/apt/preferences.d/lpanel-percona
      /etc/apt/sources.list.d/lpanel-percona.list) ;;
    config) paths=(/etc/mysql) ;;
    startup) paths=("${mysql_startup%/*}") ;;
    policy) paths=("$database_policy") ;;
    stamp) paths=("$ETC/mysql-provider") ;;
    units) paths=(/etc/systemd/system /run/systemd/system /etc) ;;
    packages) paths=(/etc/mysql /etc/alternatives/my.cnf /var/lib/dpkg/alternatives/my.cnf
      /etc/init.d/mysql /etc/init/mysql.conf /etc/default/mysql /var/lib/mysql /var/lib/mysql-files
      /var/lib/mysql-keyring /var/log/mysql /run/mysqld
      /etc/apparmor.d/usr.sbin.mysqld /etc/apparmor.d/usr.sbin.mysqld.in2 /etc/apparmor.d/old_apparmor
      /etc/apparmor.d/local/usr.sbin.mysqld /etc/apparmor.d/local/usr.sbin.mysqld.in) ;;
  esac
  # Rollback runs in an EXIT trap. Bash 5.2 can make a bare return use the
  # status on entry to the trap instead of the checkpoint command's status.
  case "$action:$kind" in
    save:activity) database_activity >"$snapshot/activity"; return "$?" ;;
    changed:activity)
      # Include transient/failed states when observing a partial start.
      local unit state current
      while read -r unit state; do
        current="$(systemctl show --property=ActiveState --value "$unit")" || return 1
        [[ "$current" == "$state" ]] || return 0
      done <"$snapshot/activity"
      return 3 ;;
    restore:activity) restore_database_activity "$snapshot"; return "$?" ;;
    save:packages)
      database_packages >"$snapshot/packages" || return 1
      mkdir -- "$snapshot/units" "$snapshot/config" || return 1
      database_activity >"$snapshot/activity" || return 1
      database_files save "$snapshot/units" units /etc/systemd/system /run/systemd/system /etc &&
        database_files save "$snapshot/config" files "${paths[@]}"
      return "$?" ;;
    changed:packages)
      database_packages >"$work/packages-now" || return 1
      cmp -s "$work/packages-now" "$snapshot/packages" || return 0
      database_checkpoint changed activity "$snapshot" || status=$?
      [[ "$status" == 3 ]] || return "$status"
      status=0
      database_files changed "$snapshot/units" units /etc/systemd/system /run/systemd/system /etc || status=$?
      [[ "$status" == 3 ]] || return "$status"
      database_files changed "$snapshot/config" files "${paths[@]}"
      return "$?" ;;
    restore:packages)
      restore_database_activity "$snapshot" || return 1
      restore_database_packages "$snapshot/packages" || return 1
      database_files restore "$snapshot/config" files "${paths[@]}" || return 1
      database_files restore "$snapshot/units" units /etc/systemd/system /run/systemd/system /etc &&
        systemctl daemon-reload
      return "$?" ;;
  esac
  database_files "$action" "$snapshot" "$kind" "${paths[@]}" || return "$?"
  if [[ "$action:$kind" == restore:units || "$action:$kind" == restore:startup ]]; then
    systemctl daemon-reload
  fi
}

record_database_step() {
  local status=0
  [[ -n "$pending_snapshot" ]] || return 0
  database_checkpoint changed "$pending_kind" "$pending_snapshot" || status=$?
  case "$status" in
    0) undo_kinds+=("$pending_kind"); undo_paths+=("$pending_snapshot") ;;
    3) ;;
    *) return 1 ;;
  esac
  pending_snapshot=
}

database_step() {
  local kind="$1" snapshot status=0
  shift
  snapshot="$work/initial-$kind"
  if [[ -n "${used_checkpoint[$kind]:-}" || "$kind" == config || "$kind" == packages ]]; then
    snapshot="$work/step-$((++step_number))"
    mkdir -- "$snapshot"
    database_checkpoint save "$kind" "$snapshot"
  fi
  used_checkpoint[$kind]=1
  pending_kind="$kind"
  pending_snapshot="$snapshot"
  "$@" || status=$?
  record_database_step
  return "$status"
}

finish_database_install() {
  local status="$1" n rollback_failed=0
  trap - EXIT ERR
  trap '' HUP INT TERM
  if [[ "$committed" == 0 ]]; then
    record_database_step || rollback_failed=1
    for ((n=${#undo_kinds[@]} - 1; rollback_failed == 0 && n >= 0; n--)); do
      # Do not unwind safety guards or restore data if an earlier undo could
      # not stop the service or restore its prerequisites.
      database_checkpoint restore "${undo_kinds[n]}" "${undo_paths[n]}" || rollback_failed=1
    done
    [[ "$rollback_failed" == 0 ]] ||
      die "Percona configuration rollback incomplete; inspect $work and $LOG/install.log"
  fi
  rm -rf -- "$work"
  exit "$status"
}

install_percona() (
  local work mysql_state telemetry_state fragment kind
  local committed=0 step_number=0 pending_snapshot='' pending_kind=''
  local undo_kinds=() undo_paths=()
  local -A used_checkpoint=()
  local mysql_config=/etc/mysql/mysql.conf.d/zz-lpanel.cnf
  local mysql_startup=/etc/systemd/system/mysql.service.d/lpanel.conf
  local database_policy=/usr/sbin/policy-rc.d
  local stamp="$ETC/mysql-provider"
  work="$(mktemp -d)"
  trap 'finish_database_install "$?"' EXIT
  trap 'exit 1' HUP INT TERM
  # The whole baseline is captured before changing repositories, files or units.
  local checkpoints=(repository policy config startup stamp units activity)
  if [[ ! -f "$stamp" ]]; then checkpoints+=(packages); fi
  for kind in "${checkpoints[@]}"; do
    mkdir -- "$work/initial-$kind"
    database_checkpoint save "$kind" "$work/initial-$kind"
  done
  mysql_state="$(awk '$1 == "mysql.service" { print $2 }' "$work/initial-activity/activity")"
  telemetry_state="$(awk '$1 == "percona-telemetry-agent.service" { print $2 }' "$work/initial-activity/activity")"

  if [[ "$mysql_state" == active && -f "$stamp" ]]; then
    [[ "$telemetry_state" == inactive && "$(systemctl is-enabled percona-telemetry-agent.service)" == masked ]] ||
      die "Percona telemetry is enabled on the running installation"
    setup_percona
    committed=1
    ok "Percona Server ready"
    exit 0
  fi

  [[ "$mysql_state" == inactive && "$(systemctl show --property=LoadState --value mysql.service)" != masked ]] ||
    die "MySQL must be stopped and unmasked before installation"
  [[ "$(systemctl show --property=ActiveState --value mariadb.service)" == inactive ]] ||
    die "MariaDB must be stopped before installing Percona"
  if [[ "$telemetry_state" == active &&
        "$(systemctl show --property=LoadState --value percona-telemetry-agent.service)" != loaded ]]; then
    die "cannot restore the running telemetry service after installation failure"
  fi
  fragment="$(systemctl show --property=FragmentPath --value mysql.service)"
  case "$fragment" in
    ''|/lib/systemd/system/mysql.service|/usr/lib/systemd/system/mysql.service) ;;
    *) die "Percona requires the packaged MySQL service unit" ;;
  esac

  if [[ ! -f "$stamp" ]]; then
    database_step repository configure_percona_repository
    apt-get -o APT::Update::Error-Mode=any update -qq
    local packages=(apt-get install -y -qq --no-remove --no-install-recommends
      percona-server-server percona-server-client)
    "${packages[@]}" --download-only >>"$LOG/install.log" 2>&1
    printf '#!/bin/sh\nexit 101\n' >"$work/deny-start"
    database_step policy atomic_install "$work/deny-start" "$database_policy" 0755
  fi

  if [[ "$telemetry_state" == active ]]; then
    database_step activity systemctl stop percona-telemetry-agent.service
  fi
  database_step units systemctl mask percona-telemetry-agent.service
  database_step units systemctl mask mysql.service
  [[ "$(systemctl show --property=LoadState --value mysql.service)" == masked ]] ||
    die "could not defer Percona service startup during installation"

  if [[ ! -f "$stamp" ]]; then
    # Percona's postinst also runs a private bootstrap directly. Keep it off
    # the host network while policy-rc.d and the masks block service starts.
    PERCONA_TELEMETRY_DISABLE=1 database_step packages unshare --net -- python3 -I -c '
import os
import subprocess
import sys

subprocess.run(["ip", "link", "set", "dev", "lo", "up"], check=True)
os.execvp(sys.argv[1], sys.argv[1:])
' "${packages[@]}" --no-download >>"$LOG/install.log" 2>&1
  fi
  [[ "$(systemctl is-enabled percona-telemetry-agent.service)" == masked &&
     "$(systemctl show --property=ActiveState --value percona-telemetry-agent.service)" == inactive ]] ||
    die "Percona telemetry was not disabled during installation"
  [[ "$(systemctl show --property=LoadState --value mysql.service)" == masked &&
     "$(systemctl show --property=ActiveState --value mysql.service)" == inactive ]] ||
    die "Percona service was not held inactive during installation"

  database_step config prepare_percona
  validate_percona_config
  if [[ ! -d "${mysql_startup%/*}" ]]; then
    database_step startup install -d -m 0755 "${mysql_startup%/*}"
  fi
  database_step startup install_mysql_setting "$work/startup" "$mysql_startup" 0644
  database_step units systemctl unmask mysql.service
  systemctl daemon-reload
  fragment="$(systemctl show --property=FragmentPath --value mysql.service)"
  [[ "$fragment" == /lib/systemd/system/mysql.service || "$fragment" == /usr/lib/systemd/system/mysql.service ]] ||
    die "Percona requires the packaged MySQL service unit"
  [[ "$(systemctl show --property=DropInPaths --value mysql.service)" == "$mysql_startup" ]] ||
    die "unexpected MySQL service overrides; cannot verify the startup command"
  database_step activity systemctl start mysql.service
  [[ "$(systemctl show --property=ActiveState --value mysql.service)" == active ]] ||
    die "Percona service did not start"
  setup_percona
  database_step units systemctl enable mysql.service
  if [[ ! -f "$stamp" ]]; then
    printf 'percona\n' >"$work/provider"
    if [[ ! -d "$ETC" ]]; then database_step stamp install -d -m 0750 "$ETC"; fi
    database_step stamp install_mysql_setting "$work/provider" "$stamp" 0600
    database_checkpoint restore policy "$work/initial-policy"
  fi
  committed=1
  ok "Percona Server ready"
)

install_database_packages() (
  # Serialize the provider check and package transaction with other installs.
  exec 9>>/run/lpanel-update.lock
  flock -n 9 || die "another LUDOM PANEL installation or update is running"
  check_mysql_provider
  if [[ "$MYSQL_PROVIDER" == percona ]]; then
    install_percona
  else
    apt-get install -y -qq --no-remove --no-install-recommends mariadb-server mariadb-client >>"$LOG/install.log" 2>&1
  fi
)

install_packages() {
  info "Installing system packages (this can take a few minutes)"
  export DEBIAN_FRONTEND=noninteractive
  echo "postfix postfix/main_mailer_type select Internet Site" | debconf-set-selections
  echo "postfix postfix/mailname string $MAIL_HOST"           | debconf-set-selections

  local pkgs=(
    ca-certificates curl jq tar gzip xz-utils unzip coreutils acl sqlite3 ssl-cert python3 python3-venv git
    nginx libnginx-mod-http-lua certbot gpgv nftables logrotate
    php-fpm php-cli php-mysql php-curl php-gd php-mbstring php-xml php-zip php-intl php-bcmath php-redis
    postfix libsasl2-modules
  )
  [[ -n "$CLOUDFLARE_TOKEN" ]] && pkgs+=(python3-certbot-dns-cloudflare)
  apt-get update -qq
  apt-get install -y -qq --no-install-recommends "${pkgs[@]}" >>"$LOG/install.log" 2>&1
  install_database_packages
  ok "packages installed"
  if [[ "$WEB_STACK" == ols ]]; then install_openlitespeed; fi
}

license_activate() {
  info "Checking your license with $ACCOUNT_URL"
  SERVER_FP="$(server_fingerprint)"
  local body code resp msg url="$ACCOUNT_URL"
  local curl_transport=()
  if [[ -n "${1:-}" ]]; then
    curl_transport=(--unix-socket "$1" --noproxy '*')
    url=http://localhost
  fi
  resp="$(mktemp)"
  body="$(jq -R --arg fp "$SERVER_FP" \
    --arg hostname "$(hostname -f 2>/dev/null || hostname)" --arg public_ip "$PUBLIC_IP" \
    --arg panel_domain "$PANEL_DOMAIN" --arg version "$REL_VERSION" --arg os "$OS_ID $OS_VER" --arg arch "$ARCH" \
    '{key:., server_fingerprint:$fp, hostname:$hostname,
      public_ip:(if $public_ip == "(unknown)" then null else $public_ip end),
      panel_domain:$panel_domain, version:$version, os:$os, arch:$arch}' <<<"$LICENSE_KEY")"
  if ! code="$(curl "${curl_transport[@]}" -sS --max-time 30 -o "$resp" -w '%{http_code}' \
      -H 'Content-Type: application/json' --data-binary @- "$url/api/v1/licenses/activate" <<<"$body")"; then
    rm -f "$resp"
    [[ -z "${1:-}" ]] || die "cannot reach the account portal socket at $1"
    die "cannot reach the account portal at $url — check this server's internet access"
  fi
  msg="$(jq -r '.message // .detail // empty' "$resp" 2>/dev/null || true)"
  case "$code" in
    200|201) ;;
    402) die "this license has expired. Renew it at $ACCOUNT_URL (your key stays the same), then run the installer again.${msg:+ ($msg)}" ;;
    403) die "this license is suspended.${msg:+ $msg} Contact support through $ACCOUNT_URL." ;;
    404) die "license key not found. Copy it again from $ACCOUNT_URL → Licenses." ;;
    409) die "this key is already active on another server. Release it in $ACCOUNT_URL → Licenses, or use the key meant for this server.${msg:+ ($msg)}" ;;
    429) die "too many activation attempts — wait a few minutes and try again." ;;
    *)   die "the account portal answered HTTP $code${msg:+: $msg}" ;;
  esac
  LICENSE_TOKEN="$(jq -r '.license_token // empty' "$resp")"
  LICENSE_PLAN="$(jq -r '.plan.name // "unknown"' "$resp")"
  LICENSE_EXPIRES="$(jq -r 'if .expires_at == null then "never (lifetime)" else .expires_at end' "$resp")"
  rm -f "$resp"
  [[ "$LICENSE_TOKEN" =~ ^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$ ]] || die "the account portal returned an invalid license token"
  ok "license active — plan: $LICENSE_PLAN, valid until: $LICENSE_EXPIRES"
}

install_openlitespeed() {
  info "Installing OpenLiteSpeed and LSPHP 8.3 from the official LiteSpeed repository"
  local script; script="$(mktemp)"
  curl -fsSL --retry 3 -o "$script" https://repo.litespeed.sh || die "cannot download the LiteSpeed repository setup script"
  printf 'repo.litespeed.sh sha256 %s\n' "$(sha256sum "$script" | cut -d' ' -f1)" >>"$LOG/install.log"
  bash "$script" >>"$LOG/install.log" 2>&1 || die "LiteSpeed repository setup failed (see $LOG/install.log)"
  rm -f "$script"
  apt-get update -qq
  apt-get install -y -qq openlitespeed lsphp83 lsphp83-common lsphp83-mysql >>"$LOG/install.log" 2>&1 \
    || die "OpenLiteSpeed packages failed to install (see $LOG/install.log)"
  # LUDOM PANEL writes OpenLiteSpeed's config itself (listening on 127.0.0.1 behind nginx). Keep it stopped
  # until then so its stock listeners (8088 example site, 7080 WebAdmin) are never exposed.
  systemctl disable --now lshttpd >/dev/null 2>&1 || true
  systemctl disable --now lsws >/dev/null 2>&1 || true
  ok "OpenLiteSpeed installed (LUDOM PANEL configures it on first start)"
}

# ---------------------------------------------------------------------------
# AUTHOR INSTALL — account/licensing portal on the same server (docs/LICENSING.md
# "Author server"). The portal code lives in the private repo $ACCOUNT_REPO and
# provides the deploy/cohost/* scripts this installer calls (Lpanel-Account T0.2).
# ---------------------------------------------------------------------------
github_basic_header() {
  printf 'Authorization: Basic %s' "$(printf 'x-access-token:%s' "$ACCOUNT_GH_TOKEN" | base64 -w0)"
}

check_account_repo_access() {
  local code
  code="$(printf 'Authorization: Bearer %s\n' "$ACCOUNT_GH_TOKEN" | curl -q -sS -o /dev/null -w '%{http_code}' --max-time 20 \
    -H @- -H "Accept: application/vnd.github+json" \
    "https://api.github.com/repos/$ACCOUNT_REPO")" || die "cannot reach api.github.com"
  [[ "$code" == 200 ]] || die "the GitHub token cannot read $ACCOUNT_REPO (HTTP $code). Use a fine-grained token with read-only Contents access to that repo."
  ok "GitHub token can read $ACCOUNT_REPO"
}

# The panel trusts only license-signing keys shipped in the LUDOM PANEL release
# (packaging/license-keys/*.pem). Check the author's key before provisioning the portal.
check_signing_key_trusted() {
  local mine listing url pem
  mine="$(openssl pkey -in "$SIGNING_KEY_FILE" -pubout -outform DER 2>/dev/null | sha256sum | cut -d' ' -f1)"
  if [[ -n "$LOCAL_RELEASE" ]]; then
    for pem in "$RELEASE_DIR"/packaging/license-keys/*.pem; do
      [[ -f "$pem" ]] || continue
      if [[ "$(openssl pkey -pubin -in "$pem" -outform DER 2>/dev/null | sha256sum | cut -d' ' -f1)" == "$mine" ]]; then
        ok "release $REL_TAG trusts your signing key"
        return 0
      fi
    done
  else
    listing="$(curl -fsSL --max-time 20 -H "Accept: application/vnd.github+json" \
      "https://api.github.com/repos/$REPO/contents/packaging/license-keys?ref=$REL_TAG" 2>/dev/null || true)"
    while IFS= read -r url; do
      [[ -n "$url" ]] || continue
      pem="$(curl -fsSL --max-time 20 "$url" 2>/dev/null || true)"
      if [[ "$(openssl pkey -pubin -in <(printf '%s\n' "$pem") -outform DER 2>/dev/null | sha256sum | cut -d' ' -f1)" == "$mine" ]]; then
        ok "release $REL_TAG trusts your signing key"
        return 0
      fi
    done < <(jq -r '.[]? | select(.name | endswith(".pem")) | .download_url' <<<"$listing" 2>/dev/null)
  fi
  die "LUDOM PANEL $REL_TAG does not trust this signing key. Add its public key to packaging/license-keys/ in $REPO
       (openssl pkey -in $SIGNING_KEY_FILE -pubout), tag a new release, then run the installer again."
}

install_docker() {
  if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
    ok "Docker already installed"; return 0
  fi
  info "Installing Docker Engine from Docker's official repository"
  install -m 0755 -d /etc/apt/keyrings
  curl -fsSL "https://download.docker.com/linux/$OS_ID/gpg" -o /etc/apt/keyrings/docker.asc \
    || die "cannot download Docker's signing key"
  chmod a+r /etc/apt/keyrings/docker.asc
  local codename; codename="$(. /etc/os-release && echo "${VERSION_CODENAME:-}")"
  [[ -n "$codename" ]] || die "cannot determine the OS codename for Docker's repository"
  printf 'deb [arch=%s signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/%s %s stable\n' \
    "$(dpkg --print-architecture)" "$OS_ID" "$codename" >/etc/apt/sources.list.d/docker.list
  apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq docker-ce docker-ce-cli containerd.io \
    docker-buildx-plugin docker-compose-plugin >>"$LOG/install.log" 2>&1 \
    || die "Docker failed to install (is $OS_ID $codename supported by Docker yet? see $LOG/install.log)"
  systemctl enable --now docker >/dev/null 2>&1
  ok "Docker installed"
}

account_portal_install() {
  info "Installing the account portal for https://$ACCOUNT_DOMAIN from $ACCOUNT_REPO"
  install -d -m 0755 /opt/lpanel-account
  install -d -m 0700 "$ACCOUNT_ETC" "$ACCOUNT_ETC/secrets"
  ( umask 077; printf '%s\n' "$ACCOUNT_GH_TOKEN" >"$ACCOUNT_ETC/github.token" )
  install -m 0600 "$SIGNING_KEY_FILE" "$ACCOUNT_ETC/secrets/signing.key"

  local hdr; hdr="$(github_basic_header)"
  if [[ -d "$ACCOUNT_SRC/.git" ]]; then
    GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=http.extraHeader GIT_CONFIG_VALUE_0="$hdr" \
      git -C "$ACCOUNT_SRC" pull -q --ff-only >>"$LOG/install.log" 2>&1 || die "git pull of $ACCOUNT_REPO failed"
  else
    GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=http.extraHeader GIT_CONFIG_VALUE_0="$hdr" \
      git clone -q --depth 1 "https://github.com/$ACCOUNT_REPO.git" "$ACCOUNT_SRC" \
      >>"$LOG/install.log" 2>&1 || die "git clone of $ACCOUNT_REPO failed"
  fi
  local s
  for s in install.sh license.sh update.sh; do
    [[ -x "$ACCOUNT_SRC/deploy/cohost/$s" ]] \
      || die "$ACCOUNT_REPO has no deploy/cohost/$s yet — build Lpanel-Account task T0.2 (co-host mode) first"
  done

  "$ACCOUNT_SRC/deploy/cohost/install.sh" \
      --domain "$ACCOUNT_DOMAIN" --api-socket "$ACCOUNT_API_SOCKET" --web-socket "$ACCOUNT_WEB_SOCKET" \
      --smtp-host 127.0.0.1 --smtp-port 25 --mail-from "no-reply@$ACCOUNT_DOMAIN" \
      --signing-key "$ACCOUNT_ETC/secrets/signing.key" \
      --config-dir "$ACCOUNT_ETC" --data-dir /var/lib/lpanel-account >>"$LOG/install.log" 2>&1 \
    || die "account portal setup failed (see $LOG/install.log)"

  ok "account portal running (https://$ACCOUNT_DOMAIN once its certificate is issued)"
}

create_legacy_portal_author() {
  local helper="$ACCOUNT_SRC/deploy/cohost/author.sh" output
  [[ -x "$helper" ]] || die "the legacy account portal is missing deploy/cohost/author.sh"
  AUTHOR_PASS="$(openssl rand -hex 16)"
  if ! output="$(printf '%s\n' "$AUTHOR_PASS" | "$helper" create --email "$AUTHOR_EMAIL" 2>&1)"; then
    AUTHOR_PASS=""
    printf '%s\n' "$output" >>"$LOG/install.log"
    grep -Fxq 'An author already exists' <<<"$output" ||
      die "could not create the legacy portal author (see $LOG/install.log)"
  fi
}

install_author_site() {
  local helper="$PREFIX/current/scripts/lpanel-author-install"
  local options=()
  [[ -x "$helper" ]] && "$PREFIX/current/scripts/lpanel-system" check-nginx-worker >/dev/null 2>&1 ||
    die "run lpanel-update first to move nginx to the dedicated worker"
  [[ $ASSUME_YES -eq 0 ]] || options+=(--yes)
  [[ $SKIP_SSL -eq 1 ]] || options+=(--ssl)
  printf '%s\n' "$AUTHOR_GH_TOKEN" "$CLOUDFLARE_TOKEN" | "$helper" "$AUTHOR_DOMAIN" "${options[@]}"
  unset AUTHOR_GH_TOKEN
  author_site_links
  info "For account creation or migration, see docs/AUTHOR-SITE.md"
}

author_license_issue() {
  info "Provisioning this server's lifetime author license from your account portal"
  local helper="$ACCOUNT_SRC/deploy/cohost/license.sh" usage out
  local args=(provision-host)
  # Both shipped wrappers print usage before touching the database on an empty invocation.
  if ! usage="$("$helper" </dev/null 2>&1)" &&
      [[ "$usage" == 'Usage: license.sh issue-author --email EMAIL --fingerprint FP --label LABEL' ]]; then
    create_legacy_portal_author
    LEGACY_PORTAL=1
    args=(issue-author --email "$AUTHOR_EMAIL")
  fi
  args+=(--fingerprint "$SERVER_FP" --label "$ADMIN_DOMAIN (author server)")
  out="$("$helper" "${args[@]}" </dev/null 2>>"$LOG/install.log")" ||
    die "account portal host license provisioning failed (see $LOG/install.log)"
  LICENSE_KEY="$(normalize_license_key "${out##*$'\n'}")"
  valid_license_key "$LICENSE_KEY" || die "the account portal did not return a valid license key (see $LOG/install.log)"
  # Activate against the local portal directly (its public certificate doesn't exist yet).
  license_activate "$ACCOUNT_API_SOCKET"
}

account_done_lines() {
  [[ $WITH_ACCOUNT -eq 1 ]] || return 0
  printf '\n  Account portal https://%s/\n  Portal updates lpanel-account-update\n' "$ACCOUNT_DOMAIN"
  if [[ $LEGACY_PORTAL -eq 1 ]]; then
    printf '  Legacy author  https://%s/author (%s)\n' "$ACCOUNT_DOMAIN" "$AUTHOR_EMAIL"
    if [[ -n "$AUTHOR_PASS" ]]; then
      printf '  Author password %s (set up two-factor authentication at first login)\n' "$AUTHOR_PASS"
    fi
  fi
}

# ---------------------------------------------------------------------------
# Users, directories, config
# ---------------------------------------------------------------------------
setup_base() {
  info "Creating the lpanel service user and directories"
  if ! id "$SERVICE_USER" >/dev/null 2>&1; then
    useradd --system --home-dir "$VAR" --shell /usr/sbin/nologin --user-group "$SERVICE_USER"
  fi
  install -d -m 0755 "$PREFIX" "$PREFIX/releases"
  install -d -m 0750 -o root -g "$SERVICE_USER" "$ETC"
  install -d -m 0750 -o "$SERVICE_USER" -g "$SERVICE_USER" "$VAR"
  install -d -m 0700 -o root -g root "$VAR/backups"
  install -d -m 0750 -o root -g "$SERVICE_USER" "$LOG"
  install -d -m 0755 /var/cache/lpanel
  store_cloudflare_token

  local dns_settings
  dns_settings="$(panel_dns_settings)"
  umask 027
  cat >"$ETC/lpanel.conf" <<EOF
# LUDOM PANEL configuration — read by the installer, updater and systemd units.
LPANEL_PANEL_DOMAIN="$PANEL_DOMAIN"
LPANEL_ADMIN_DOMAIN="$ADMIN_DOMAIN"
LPANEL_ACCOUNT_PORTAL_DOMAIN="$ACCOUNT_DOMAIN"
LPANEL_ACCOUNT_PORTAL_UPSTREAM_API="unix:$ACCOUNT_API_SOCKET"
LPANEL_ACCOUNT_PORTAL_UPSTREAM_WEB="unix:$ACCOUNT_WEB_SOCKET"
LPANEL_MAIL_HOST="$MAIL_HOST"
LPANEL_LANDING_DOMAIN="$LANDING_DOMAIN"
LPANEL_ADMIN_EMAIL="$ADMIN_EMAIL"
LPANEL_PUBLIC_IP="$PUBLIC_IP"
$dns_settings
LPANEL_ROLE="panel"
LPANEL_WEB_STACK="$WEB_STACK"
LPANEL_MYSQL_PROVIDER="$MYSQL_PROVIDER"
LPANEL_ACCOUNT_URL="$ACCOUNT_URL"
LPANEL_SERVER_FINGERPRINT="$SERVER_FP"
LPANEL_LICENSE_TOKEN_FILE="$ETC/license.token"
LPANEL_PRIVATE_IPS="$PRIVATE_IPS_STR"
LPANEL_NODE_PKI="$ETC/pki"
LPANEL_REPO="$REPO"
LPANEL_UPDATE_CHANNEL="$CHANNEL"
LPANEL_AUTO_UPDATE="$AUTO_UPDATE"
LPANEL_DB_URL="sqlite:///$VAR/panel.db"
LPANEL_AGENT_SOCKET="/run/lpanel/agent.sock"
LPANEL_SMTP_HOST="127.0.0.1"
LPANEL_SMTP_PORT="25"
LPANEL_SMTP_FROM="no-reply@$LANDING_DOMAIN"
EOF
  chown root:"$SERVICE_USER" "$ETC/lpanel.conf"; chmod 0640 "$ETC/lpanel.conf"

  if [[ ! -s "$ETC/secrets.env" ]]; then
    printf 'LPANEL_SECRET_KEY="%s"\n' "$(head -c 48 /dev/urandom | base64 | tr -d '\n/+=' | head -c 64)" >"$ETC/secrets.env"
  fi
  chown root:"$SERVICE_USER" "$ETC/secrets.env"; chmod 0640 "$ETC/secrets.env"

  if [[ -n "$LPANEL_PUBKEY" ]]; then
    printf '%s\n' "untrusted comment: Lpanel release key" "$LPANEL_PUBKEY" >"$ETC/release.pub"
    chmod 0644 "$ETC/release.pub"
  fi
  umask 022
  ok "config written to $ETC/lpanel.conf"
}

install_panel_license() {
  # shellcheck source=scripts/lpanel-update-lock
  . "$RELEASE_DIR/scripts/lpanel-update-lock"
  # shellcheck source=scripts/lpanel-update-license
  . "$RELEASE_DIR/scripts/lpanel-update-license"
  supports_update_license "$RELEASE_DIR" || die "selected release cannot authorize the release switch"
  lock_panel_config acquire && lock_update_license || die "could not lock panel licensing"
  if [[ $WITH_ACCOUNT -eq 1 ]]; then
    author_license_issue
  elif [[ -z "${LICENSE_TOKEN:-}" ]]; then
    # On reinstall, serialize the portal call with refresh along with the
    # writes, so an older activation cannot clear a newer refusal.
    license_activate
  fi
  publish_installer_license || die "could not publish the verified installer license"
  exec 7<&- 8<&-
}

publish_installer_license() (
  local work state file
  work="$(mktemp -d "$ETC/.license-install.XXXXXX")" || exit 1
  trap 'rm -rf -- "$work"' EXIT
  printf '%s\n' "$LICENSE_TOKEN" >"$work/license.token" || exit 1
  state="$(LPANEL_SERVER_FINGERPRINT="$SERVER_FP" license_decision "$REL_VERSION" \
    "$work/license.token" "$RELEASE_DIR/packaging/license-keys" '')" || exit 1
  [[ "$state" == active ]] || exit 1
  LPANEL_LICENSE_TOKEN_FILE="$ETC/license.token" reserve_license_storage || exit 1
  awk '!/^LPANEL_LICENSE_KEY=/' "$ETC/secrets.env" >"$work/secrets.env" || exit 1
  printf 'LPANEL_LICENSE_KEY="%s"\n' "$LICENSE_KEY" >>"$work/secrets.env" || exit 1
  printf '{"state":"active"}\n' >"$work/license-status.json" || exit 1
  for file in license.token secrets.env license-status.json; do
    chmod 0640 "$work/$file" && chgrp --reference="$ETC" "$work/$file" &&
      sync -- "$work/$file" || exit 1
    if [[ -e "$ETC/$file" || -L "$ETC/$file" ]]; then
      [[ -f "$ETC/$file" && ! -L "$ETC/$file" ]] || exit 1
      cp -p -- "$ETC/$file" "$work/$file.old" || exit 1
    fi
  done
  if mv -fT -- "$work/license.token" "$ETC/license.token" &&
     mv -fT -- "$work/secrets.env" "$ETC/secrets.env" &&
     mv -fT -- "$work/license-status.json" "$ETC/license-status.json" &&
     sync -- "$ETC"; then
    exit 0
  fi
  for file in license-status.json secrets.env license.token; do
    if [[ -f "$work/$file.old" ]]; then
      mv -fT -- "$work/$file.old" "$ETC/$file" || exit 1
    else
      rm -f -- "$ETC/$file" || exit 1
    fi
  done
  sync -- "$ETC"
  exit 1
)

setup_pki() {
  info "Creating the node certificate authority (used to link Node app servers)"
  local d="$ETC/pki"
  install -d -m 0750 -o root -g "$SERVICE_USER" "$d"
  if [[ -s "$d/ca.pem" && -s "$d/ca.key" ]]; then ok "node CA already exists"; return; fi
  (
    umask 077
    openssl ecparam -name prime256v1 -genkey -noout -out "$d/ca.key"
    openssl req -x509 -new -key "$d/ca.key" -sha256 -days 3650 \
      -subj "/CN=Lpanel Node CA ($PANEL_DOMAIN)" \
      -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
      -addext "keyUsage=critical,keyCertSign,cRLSign" -out "$d/ca.pem"
    openssl ecparam -name prime256v1 -genkey -noout -out "$d/panel-client.key"
    openssl req -new -key "$d/panel-client.key" -subj "/CN=lpanel-panel" -out "$d/panel-client.csr"
    openssl x509 -req -in "$d/panel-client.csr" -CA "$d/ca.pem" -CAkey "$d/ca.key" \
      -set_serial "0x$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')" -days 3650 -sha256 \
      -extfile <(printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n') \
      -out "$d/panel-client.pem" 2>/dev/null
    rm -f "$d/panel-client.csr"
  )
  chmod 0600 "$d/ca.key"
  chmod 0644 "$d/ca.pem" "$d/panel-client.pem"
  chown root:"$SERVICE_USER" "$d/panel-client.key"; chmod 0640 "$d/panel-client.key"
  ok "node CA ready (pin $(ca_fingerprint "$d/ca.pem"))"
}

setup_mariadb() {
  info "Configuring MariaDB"
  systemctl enable --now mariadb >/dev/null 2>&1
  # Debian/Ubuntu use unix_socket auth for root by default. Remove the test DB and anonymous users.
  mariadb --protocol=socket -uroot <<'SQL' >>"$LOG/install.log" 2>&1
DELETE FROM mysql.global_priv WHERE User='';
DROP DATABASE IF EXISTS test;
DELETE FROM mysql.db WHERE Db='test' OR Db='test\\_%';
FLUSH PRIVILEGES;
SQL
  ok "MariaDB ready"
}

setup_percona() {
  info "Configuring Percona Server for MySQL"
  local verified
  local mysql_root=(mysql --no-defaults --no-login-paths --protocol=socket --socket=/run/mysqld/mysqld.sock
    -uroot --batch --skip-column-names)
  verified="$("${mysql_root[@]}" <<'SQL'
SELECT @@version_comment LIKE 'Percona Server%' AND @@GLOBAL.skip_networking = 1
AND @@GLOBAL.admin_address IS NULL
AND @@GLOBAL.partial_revokes = 0 AND @@GLOBAL.log_bin = 0 AND @@GLOBAL.local_infile = 0
AND @@GLOBAL.percona_telemetry_disable = 1
AND NOT EXISTS(SELECT 1 FROM information_schema.PLUGINS WHERE PLUGIN_NAME='mysqlx' AND PLUGIN_STATUS='ACTIVE')
AND EXISTS(SELECT 1 FROM mysql.user WHERE User='root' AND Host='localhost' AND plugin='auth_socket')
AND NOT EXISTS(SELECT 1 FROM mysql.user WHERE User='' OR (User='root' AND Host<>'localhost'));
SQL
)"
  [[ "$verified" == 1 ]] || die "Percona failed the local configuration and authentication check"
  LPANEL_MYSQL_PROVIDER=percona "$RELEASE_DIR/bin/lpanel-agent" check-mysql
  "${mysql_root[@]}" <<'SQL' >>"$LOG/install.log" 2>&1
CREATE DATABASE IF NOT EXISTS lpanel_internal;
CREATE TABLE IF NOT EXISTS lpanel_internal.phpmyadmin_logins (
  username VARBINARY(32) PRIMARY KEY,
  logical_name VARBINARY(80) NOT NULL,
  expires_at BIGINT UNSIGNED NOT NULL,
  INDEX (expires_at)
) ENGINE=InnoDB;
SQL
}

parse_smtp_relay() {
  [[ -n "$SMTP_RELAY$SMTP_RELAY_USER$SMTP_RELAY_PASSWORD_FILE" ]] || return 0
  [[ "$ROLE" == panel ]] || die "SMTP relay options are only available on panel servers"
  [[ -n "$SMTP_RELAY" && -n "$SMTP_RELAY_USER" && -n "$SMTP_RELAY_PASSWORD_FILE" ]] ||
    die "provide --smtp-relay, --smtp-relay-user and --smtp-relay-password-file together"
  [[ "$SMTP_RELAY_PASSWORD_FILE" != - && -f "$SMTP_RELAY_PASSWORD_FILE" &&
     ! -L "$SMTP_RELAY_PASSWORD_FILE" && "$(stat -c '%u:%a' -- "$SMTP_RELAY_PASSWORD_FILE")" == 0:600 ]] ||
    die "the SMTP relay password file must be a root-owned regular file with mode 0600"
  local endpoint='^\[([^]]+)\](:([0-9]{1,5}))?$'
  if [[ "$SMTP_RELAY" =~ $endpoint ]]; then
    SMTP_RELAY_HOST="${BASH_REMATCH[1]}"
    SMTP_RELAY_PORT="${BASH_REMATCH[3]:-587}"
  elif [[ "$SMTP_RELAY" =~ ^([^:]+):([0-9]{1,5})$ ]]; then
    SMTP_RELAY_HOST="${BASH_REMATCH[1]}"
    SMTP_RELAY_PORT="${BASH_REMATCH[2]}"
  else
    SMTP_RELAY_HOST="$SMTP_RELAY"
  fi
  [[ "$SMTP_RELAY_HOST" =~ ^[a-zA-Z0-9.:_-]+$ && ! "$SMTP_RELAY_USER" =~ [[:space:][:cntrl:]:] ]] ||
    die "invalid SMTP relay host or username"
  SMTP_RELAY_PORT=$((10#$SMTP_RELAY_PORT))
  (( SMTP_RELAY_PORT >= 1 && SMTP_RELAY_PORT <= 65535 )) ||
    die "the SMTP relay port must be between 1 and 65535"
}

apply_smtp_relay() {
  [[ -n "$SMTP_RELAY_HOST" ]] || return 0
  "$PREFIX/current/venv/bin/lpanel" mail relay set --host "$SMTP_RELAY_HOST" \
    --port "$SMTP_RELAY_PORT" --username "$SMTP_RELAY_USER" --adopt-existing \
    --password-file "$SMTP_RELAY_PASSWORD_FILE" || die "could not configure the outbound SMTP relay"
}

setup_postfix() {
  info "Configuring Postfix (send-only SMTP for panel email, host $MAIL_HOST)"
  local driver="$RELEASE_DIR/scripts/lpanel-system"
  # Use the same backed-up, verified apply as updates.
  if ! grep -Fxq '# lpanel-postfix-install-v1' "$driver" 2>/dev/null; then
    driver="$PREFIX/current/scripts/lpanel-system"
  fi
  grep -Fxq '# lpanel-postfix-install-v1' "$driver" 2>/dev/null ||
    die "use the installer shipped with this release to configure Postfix"
  install -d -m 0700 /var/lib/lpanel-agent /var/lib/lpanel-agent/transactions
  "$driver" install-postfix || die "could not configure Postfix (including authorized_mailq_users = root)"
  systemctl enable postfix >/dev/null 2>&1
  ok "Postfix ready (full mailboxes come in a later LUDOM PANEL release)"
}

setup_nginx_base() {
  info "Preparing nginx"
  secure_hosted_logs /var/log/nginx/domains || die "could not secure hosted nginx logs"
  if [[ -L /etc/nginx/sites-enabled/default ]]; then
    rm -f /etc/nginx/sites-enabled/default
  fi
  install -d -m 0755 /etc/nginx/lpanel /etc/nginx/lpanel/sites
  cat >/etc/nginx/conf.d/lpanel-sites.conf <<'EOF'
# Managed by Lpanel — hosted customer sites
include /etc/nginx/lpanel/sites/*.conf;
EOF
  systemctl enable nginx >/dev/null 2>&1
  ok "nginx prepared"
}

# ---------------------------------------------------------------------------
# Release download + verification
# ---------------------------------------------------------------------------
gh_api() {
  local url="https://api.github.com/repos/$REPO/$1"
  local options=(-fsSL --retry 3 --max-time 30 -H 'Accept: application/vnd.github+json')
  if [[ -n "${GITHUB_TOKEN:-}" ]]; then
    [[ "$GITHUB_TOKEN" != *$'\r'* && "$GITHUB_TOKEN" != *$'\n'* ]] || return 1
    printf 'Authorization: Bearer %s\n' "$GITHUB_TOKEN" | curl -q "${options[@]}" -H @- "$url"
  else
    curl -q "${options[@]}" "$url"
  fi
}

# A sticky root-owned ancestor (for example /tmp) cannot replace a root-owned
# child. The media directory itself must be root-owned and unwritable by others.
trusted_local_release() {
  python3 -I - "$1" <<'PY'
from pathlib import Path
import os
import stat
import sys

tarball = Path(sys.argv[1]).absolute()
directory = tarball.parent
try:
    for path in (directory, *directory.parents):
        mode = path.lstat()
        owners = {os.geteuid()} if path == directory else {0, os.geteuid()}
        if (not stat.S_ISDIR(mode.st_mode) or mode.st_uid not in owners or
                (mode.st_mode & 0o022 and (path == directory or not mode.st_mode & stat.S_ISVTX))):
            sys.exit(f"Untrusted local release directory: {path}")
    for path in (tarball, directory / "SHA256SUMS", directory / "SHA256SUMS.minisig"):
        try:
            mode = path.lstat()
        except FileNotFoundError:
            if path.name == "SHA256SUMS.minisig":
                continue
            raise
        if not stat.S_ISREG(mode.st_mode) or mode.st_uid != os.geteuid() or mode.st_mode & 0o022:
            sys.exit(f"Untrusted local release file: {path}")
except OSError as error:
    sys.exit(str(error))
PY
}

resolve_release() {
  local json
  if [[ -n "$LOCAL_RELEASE" ]]; then
    REL_ASSET="${LOCAL_RELEASE##*/}"
    [[ "$REL_ASSET" =~ ^lpanel-([0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?)-linux-$ARCH\.tar\.gz$ ]] \
      || die "expected a local tarball named lpanel-VERSION-linux-$ARCH.tar.gz"
    REL_VERSION="${BASH_REMATCH[1]}"
    [[ -z "$WANT_VERSION" || "$WANT_VERSION" == "$REL_VERSION" ]] \
      || die "local release version $REL_VERSION does not match requested version $WANT_VERSION"
    REL_TAG="v$REL_VERSION"
    LOCAL_RELEASE_DIR="$(dirname -- "$LOCAL_RELEASE")"
    [[ -f "$LOCAL_RELEASE_DIR/SHA256SUMS" ]] || die "local release requires SHA256SUMS beside the tarball"
    trusted_local_release "$LOCAL_RELEASE" || die "local media must be root-owned and protected from other users"
    return
  fi

  info "Looking up the LUDOM PANEL release on github.com/$REPO"
  if [[ -n "$WANT_VERSION" ]]; then
    json=$(gh_api "releases/tags/v$WANT_VERSION") || die "release v$WANT_VERSION not found in $REPO"
  elif [[ "$CHANNEL" == "beta" ]]; then
    json=$(gh_api "releases?per_page=20" | jq '[.[] | select(.draft == false)][0]') || die "cannot list releases of $REPO"
  else
    json=$(gh_api "releases/latest") || die "no published release found in $REPO yet (create one by pushing a vX.Y.Z tag — see docs/RELEASING.md)"
  fi
  [[ -n "$json" && "$json" != "null" ]] || die "no release found in $REPO"
  REL_TAG=$(jq -r '.tag_name' <<<"$json")
  REL_VERSION="${REL_TAG#v}"
  [[ "$REL_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] || die "release tag '$REL_TAG' is not semver"
  local asset="lpanel-$REL_VERSION-linux-$ARCH.tar.gz"
  REL_TARBALL_URL=$(jq -r --arg n "$asset" '.assets[] | select(.name == $n) | .browser_download_url' <<<"$json")
  REL_SUMS_URL=$(jq -r '.assets[] | select(.name == "SHA256SUMS") | .browser_download_url' <<<"$json")
  REL_SIG_URL=$(jq -r '.assets[] | select(.name == "SHA256SUMS.minisig") | .browser_download_url' <<<"$json")
  REL_ASSET="$asset"
  [[ -n "$REL_TARBALL_URL" ]] || die "release $REL_TAG has no asset $asset"
  [[ -n "$REL_SUMS_URL" ]]    || die "release $REL_TAG has no SHA256SUMS asset"
}

WORK=""; UNPACKED=""; RELEASE_STAGING=""
NODE_INSTALL_DIR=""; NODE_JOIN_IDENTITY=""
cleanup_release() {
  if [[ -n "$WORK" ]]; then rm -rf -- "$WORK"; fi
  if [[ -n "$RELEASE_STAGING" ]]; then rm -rf -- "$RELEASE_STAGING"; fi
  if [[ -n "$NODE_INSTALL_DIR" ]]; then rm -rf -- "$NODE_INSTALL_DIR"; fi
}

download_and_verify() {
  if [[ -n "$LOCAL_RELEASE" ]]; then
    WORK=$(mktemp -d /tmp/lpanel-install.XXXXXX)
    info "Staging local LUDOM PANEL $REL_VERSION ($ARCH)"
    cp -- "$LOCAL_RELEASE" "$WORK/$REL_ASSET"
    cp -- "$LOCAL_RELEASE_DIR/SHA256SUMS" "$WORK/SHA256SUMS"
  else
    install -d -m 0755 /var/cache/lpanel
    WORK=$(mktemp -d /var/cache/lpanel/install.XXXXXX)
    info "Downloading LUDOM PANEL $REL_VERSION ($ARCH)"
    curl -fsSL --retry 3 -o "$WORK/$REL_ASSET" "$REL_TARBALL_URL"
    curl -fsSL --retry 3 -o "$WORK/SHA256SUMS" "$REL_SUMS_URL"
  fi

  local release_key=""
  if [[ -n "$LPANEL_PUBKEY" ]]; then
    release_key="$WORK/release.pub"
    printf '%s\n' "untrusted comment: Lpanel release key" "$LPANEL_PUBKEY" >"$release_key"
  elif [[ -e "$ETC/release.pub" || -L "$ETC/release.pub" ]]; then
    [[ -f "$ETC/release.pub" && ! -L "$ETC/release.pub" && -s "$ETC/release.pub" ]] || die "invalid release signing key at $ETC/release.pub"
    release_key="$ETC/release.pub"
  fi
  if [[ -n "$LOCAL_RELEASE" ]]; then
    if [[ -f "$LOCAL_RELEASE_DIR/SHA256SUMS.minisig" ]]; then
      cp -- "$LOCAL_RELEASE_DIR/SHA256SUMS.minisig" "$WORK/SHA256SUMS.minisig"
    fi
  elif [[ -n "${REL_SIG_URL:-}" ]]; then
    curl -fsSL --retry 3 -o "$WORK/SHA256SUMS.minisig" "$REL_SIG_URL"
  fi
  if [[ -f "$WORK/SHA256SUMS.minisig" ]]; then
    [[ -n "$release_key" ]] || die "install the trusted release signing key at $ETC/release.pub"
    minisign -Vqm "$WORK/SHA256SUMS" -p "$release_key" || die "signature check FAILED for $REL_TAG — not installing"
    ok "signature verified"
  elif [[ $ALLOW_UNSIGNED -eq 1 ]]; then
    warn "installing unsigned release $REL_TAG by explicit --allow-unsigned"
    logger -t lpanel-install -- "installing unsigned release $REL_TAG by explicit --allow-unsigned" || true
  else
    die "release $REL_TAG is unsigned; signed releases are required"
  fi

  local sumline
  sumline=$(awk -v n="$REL_ASSET" 'substr($0, 65, 2) ~ /^ [ *]$/ && substr($0, 67) == n' "$WORK/SHA256SUMS")
  [[ -n "$sumline" && $(wc -l <<<"$sumline") -eq 1 ]] || die "SHA256SUMS has no single entry for $REL_ASSET"
  (cd "$WORK" && sha256sum -c --quiet - <<<"$sumline") || die "checksum mismatch for $REL_ASSET — not installing"
  ok "checksum verified"

  # Refuse archives with absolute paths or '..' components.
  if ! tar -tzf "$WORK/$REL_ASSET" | awk '/^\/|(^|\/)\.\.(\/|$)/ { unsafe=1 } END { exit unsafe }'; then
    die "release archive is invalid or contains unsafe paths — not installing"
  fi

  local activator member link target
  UNPACKED="$(mktemp -d "$WORK/release.XXXXXX")"
  UNPACKED="$(realpath -e -- "$UNPACKED")"
  activator="$UNPACKED/scripts/lpanel-activate"
  tar -xzf "$WORK/$REL_ASSET" -C "$UNPACKED" --strip-components=1 --no-same-owner --no-same-permissions
  # Do this inside the private work directory, before any copy or rename into releases/.
  find "$UNPACKED" ! -type d ! -type f -print0 >"$WORK/release-links"
  while IFS= read -r -d '' member; do
    IFS= read -r -d '' link < <(readlink -z -- "$member") || die "release archive contains an unsupported file type"
    IFS= read -r -d '' target < <(realpath -mz -- "$member") || die "could not resolve a release link"
    [[ "$link" != /* && ( "$target" == "$UNPACKED/"* || "$target" == "$UNPACKED" ) ]] ||
      die "release archive contains a link outside the release"
  done <"$WORK/release-links"
  if [[ $EUID -eq 0 ]]; then chown -hR root:root -- "$UNPACKED"; fi
  chmod -R go-w,u-s,g-s,o-t,go+rX -- "$UNPACKED"
  [[ -f "$UNPACKED/VERSION" && ! -L "$UNPACKED/VERSION" && "$(cat "$UNPACKED/VERSION")" == "$REL_VERSION" ]] ||
    die "release VERSION file does not match $REL_VERSION"
  if [[ -n "$LOCAL_RELEASE" ]]; then
    [[ -f "$activator" && ! -L "$activator" && -x "$activator" && -s "$activator" ]] || die "release is missing its activator"
    if [[ "$ROLE" == node ]]; then
      # A legacy node activator may lack --check-release-layout.
      for member in bin/lpanel-node scripts/lpanel-update scripts/lpanel-node-firewall; do
        [[ -f "$UNPACKED/$member" && -s "$UNPACKED/$member" && -x "$UNPACKED/$member" ]] ||
          die "local node release is missing executable $member"
      done
      for member in lpanel-node.service lpanel-node-firewall.service lpanel-update.service lpanel-update.timer; do
        [[ -f "$UNPACKED/packaging/systemd/node/$member" && -s "$UNPACKED/packaging/systemd/node/$member" ]] ||
          die "local node release is missing unit $member"
      done
    else
      member="$UNPACKED/api/python/bin/python3"
      [[ -f "$member" && -s "$member" && -x "$member" ]] ||
        die "invalid local panel release layout: bundled Python is missing"
      [[ -d "$UNPACKED/api/wheels" && -n "$(find "$UNPACKED/api/wheels" -maxdepth 1 -type f -name '*.whl' -size +0c -print -quit)" ]] ||
        die "invalid local panel release layout: no non-empty wheels"
      grep -Fxq '# lpanel-local-release-v2' "$activator" ||
        die "local panel release must support offline activation preflight"
      grep -Fxq '# lpanel-license-switch-v1' "$activator" ||
        die "local panel release cannot verify the license at the release switch"
      "$activator" --check-release-layout panel "$UNPACKED" || die "invalid local panel release layout"
    fi
  fi
}

# Earlier releases can be selected on an already hardened server through its
# installed driver. A first installation needs to bring its own driver.
select_activation_driver() {
  ACTIVATE_INSTALLED=0
  if [[ -L "$PREFIX/current" ]] && {
    { grep -Fxq '# lpanel-panel-firewall-v1' "$PREFIX/current/packaging/systemd/panel/lpanel-agent.service" 2>/dev/null &&
        ! grep -Fxq '# lpanel-panel-firewall-v1' "$UNPACKED/packaging/systemd/panel/lpanel-agent.service" 2>/dev/null; } ||
    [[ -f "$PREFIX/current/packaging/systemd/panel/lpanel-panel-firewall.service" &&
        ! -f "$UNPACKED/packaging/systemd/panel/lpanel-panel-firewall.service" ]];
  }; then
    [[ -x /usr/local/sbin/lpanel-activate ]] && grep -Fxq '# lpanel-panel-firewall-v1' /usr/local/sbin/lpanel-activate ||
      die "installed activator cannot retire the panel firewall before the downgrade"
    ACTIVATE_INSTALLED=1
    return 0
  fi
  if [[ -L "$PREFIX/current" ]] &&
     grep -Fxq '# lpanel-dns-cluster-v1' "$PREFIX/current/scripts/lpanel-activate" &&
     ! grep -Fxq '# lpanel-dns-cluster-v1' "$UNPACKED/scripts/lpanel-activate"; then
    [[ -x /usr/local/sbin/lpanel-activate ]] &&
      grep -Fxq '# lpanel-dns-cluster-v1' /usr/local/sbin/lpanel-activate ||
      die "installed activator cannot preserve DNS clustering state"
    ACTIVATE_INSTALLED=1
    return 0
  fi
  if grep -Fxq '# lpanel-maintenance-switch-v1' "$UNPACKED/scripts/lpanel-activate" 2>/dev/null; then
    return 0
  fi
  if [[ -L "$PREFIX/current" && -x /usr/local/sbin/lpanel-activate ]] &&
      grep -Fxq '# lpanel-maintenance-switch-v1' /usr/local/sbin/lpanel-activate; then
    ACTIVATE_INSTALLED=1
    return 0
  fi
  die "release must include a maintenance-capable activator"
}

activate_release() {
  local driver="$RELEASE_DIR/scripts/lpanel-activate"
  if [[ $ACTIVATE_INSTALLED -eq 1 ]]; then driver=/usr/local/sbin/lpanel-activate; fi
  "$driver" --first-install "$@" "$RELEASE_DIR"
}

publish_release() {
  local dest="$PREFIX/releases/$REL_VERSION" staged target current previous
  install -d -m 0755 "$PREFIX" "$PREFIX/releases"
  RELEASE_STAGING="$(mktemp -d "$PREFIX/releases/.install.XXXXXX")"
  staged="$RELEASE_STAGING/release"
  mv -T -- "$UNPACKED" "$staged"
  chmod 0755 "$staged"
  target="$(realpath -m -- "$dest")"
  current="$(realpath -m -- "$PREFIX/current")"
  previous="$(realpath -m -- "$PREFIX/previous")"
  if [[ -e "$dest" || -L "$dest" || "$target" == "$current" || "$target" == "$previous" ]]; then
    dest="$RELEASE_STAGING.candidate"
    target="$(realpath -m -- "$dest")"
  fi
  [[ "$target" != "$current" && "$target" != "$previous" ]] ||
    die "candidate path conflicts with an installed release link"
  mv -nT -- "$staged" "$dest"
  [[ ! -d "$staged" ]] || die "could not publish the install candidate"
  sync -- "$PREFIX/releases"
  RELEASE_DIR="$dest"
  rmdir -- "$RELEASE_STAGING"
  RELEASE_STAGING=""
  rm -rf -- "$WORK"
  WORK=""
}

# ---------------------------------------------------------------------------
# Finish
# ---------------------------------------------------------------------------
create_admin() {
  info "Creating the first admin account"
  ADMIN_USER="admin"
  ADMIN_PASS="$(head -c 32 /dev/urandom | base64 | tr -d '\n/+=' | head -c 20)"
  local args=(admin create --username "$ADMIN_USER" --password-stdin)
  [[ -n "$ADMIN_EMAIL" ]] && args+=(--email "$ADMIN_EMAIL")
  # Run as the service user so SQLite files stay owned by lpanel.
  if ! printf '%s\n' "$ADMIN_PASS" | (
        set -a; . "$ETC/lpanel.conf"; . "$ETC/secrets.env"; set +a
        exec runuser -u "$SERVICE_USER" -- /usr/local/bin/lpanel "${args[@]}"
      ) >>"$LOG/install.log" 2>&1; then
    die "could not create the admin account (see $LOG/install.log)"
  fi
  umask 077
  cat >/root/lpanel-credentials.txt <<EOF
LUDOM PANEL admin login
  URL:      https://$ADMIN_DOMAIN/
  Username: $ADMIN_USER
  Password: $ADMIN_PASS
Change this password after your first login, then delete this file.
EOF
  if [[ -n "$AUTHOR_PASS" ]]; then
    cat >>/root/lpanel-credentials.txt <<EOF

Legacy account portal (author)
  URL:      https://$ACCOUNT_DOMAIN/author
  Email:    $AUTHOR_EMAIL
  Password: $AUTHOR_PASS
EOF
  fi
  umask 022
  ok "admin account created"
}

print_done() {
  local v; v=$(cat "$PREFIX/current/VERSION")
  cat <<EOF

${C_GREEN}${C_BOLD}LUDOM PANEL $v is installed.${C_RESET}

  Admin panel    https://$ADMIN_DOMAIN/
  Client panel   https://$PANEL_DOMAIN/
  Landing page   https://$LANDING_DOMAIN/
  Mail host      $MAIL_HOST

  License        …${LICENSE_KEY: -5} — $LICENSE_PLAN, valid until $LICENSE_EXPIRES
                 (manage it at $ACCOUNT_URL; renewing keeps the same key)
$(account_done_lines)
$(if [[ $WITH_AUTHOR -eq 1 ]]; then author_site_links; fi)
$(cloudflare_guidance)
  Admin username $ADMIN_USER
  Admin password $ADMIN_PASS
  (also saved to /root/lpanel-credentials.txt)

DNS records to add at your DNS provider (if you haven't already):
  A     $ADMIN_DOMAIN        $PUBLIC_IP
  A     $PANEL_DOMAIN        $PUBLIC_IP
  A     $LANDING_DOMAIN      $PUBLIC_IP
  A     www.$LANDING_DOMAIN  $PUBLIC_IP
  A     $MAIL_HOST           $PUBLIC_IP$( [[ $WITH_ACCOUNT -eq 1 ]] && printf '\n  A     %s   %s' "$ACCOUNT_DOMAIN" "$PUBLIC_IP")
  MX    $LANDING_DOMAIN      10 $MAIL_HOST
  TXT   $LANDING_DOMAIN      "v=spf1 a:$MAIL_HOST -all"
  PTR   $PUBLIC_IP           $MAIL_HOST   (set this "reverse DNS" at your server provider)

$DNS_INSTALL_SUMMARY

Useful commands:
  lpanel-system ssl          retry SSL certificates after DNS is in place
  lpanel-update --check      see whether an update is available
  lpanel-update              update now
  lpanel-update --rollback   go back to the previous version
  lpanel doctor              health check

Node.js app servers: in the admin panel go to Servers → Add server, then run this
installer on the new VM and choose "Node app server".

Automatic updates: $AUTO_UPDATE (channel: $CHANNEL). Change them in $ETC/lpanel.conf.
EOF
}

panel_main() {
  check_mysql_provider
  # curl/jq/openssl are needed for questions (signing key check), DNS and release lookup
  ensure_bootstrap_tools
  ask_questions
  check_dns
  prepare_authoritative_dns
  ask_cloudflare_token
  PRIVATE_IPS_STR="$(detect_private_ips)"; PRIVATE_IPS_STR="${PRIVATE_IPS_STR% }"
  print_summary_and_confirm

  if [[ -z "$LOCAL_RELEASE" ]]; then
    resolve_release
    download_and_verify
  fi
  ok "will install $REL_TAG"
  if [[ "$MYSQL_PROVIDER" == percona ]]; then
    grep -Fxq '# lpanel-percona-v1' "$UNPACKED/scripts/lpanel-activate" &&
      [[ -s "$UNPACKED/packaging/percona-archive-keyring.asc" ]] ||
      die "this release does not support Percona Server"
  fi
  if [[ $WITH_ACCOUNT -eq 1 ]]; then
    check_account_repo_access
    RELEASE_DIR="$UNPACKED" check_signing_key_trusted
  elif [[ ! -e "$PREFIX/current" ]]; then
    license_activate
  fi

  select_activation_driver
  publish_release
  install_packages
  SERVER_FP="$(server_fingerprint)"
  setup_base
  if [[ $WITH_ACCOUNT -eq 1 ]]; then
    install_docker
    account_portal_install
    ln -sfn "$PREFIX/current/scripts/lpanel-account-update" /usr/local/sbin/lpanel-account-update
  fi
  setup_pki
  if [[ "$MYSQL_PROVIDER" == mariadb ]]; then setup_mariadb; fi
  setup_postfix
  setup_nginx_base
  install_panel_license

  info "Activating LUDOM PANEL $REL_VERSION"
  if ! activate_release 2>&1 | tee -a "$LOG/install.log"; then
    die "activation failed (see $LOG/install.log)"
  fi

  apply_smtp_relay
  create_admin

  if [[ $SKIP_SSL -eq 0 ]]; then
    info "Requesting Let's Encrypt certificates"
    /usr/local/sbin/lpanel-system ssl || warn "some certificates could not be issued yet; run 'lpanel-system ssl' once DNS points here"
  elif ! cloudflare_cidrs "$CF_CACHE" >/dev/null; then
    systemctl start --no-block lpanel-cloudflare-ips.service ||
      warn "could not queue a Cloudflare IP refresh; the timer will retry it"
  fi

  systemctl enable --now lpanel-update.timer >/dev/null 2>&1
  install_authoritative_dns
  print_done
  if [[ $WITH_AUTHOR -eq 1 ]]; then install_author_site; fi
}

# ===========================================================================
# NODE APP SERVER ROLE
# A node runs clients' Node.js apps. The panel connects to it over mutual TLS
# (port 7443) using the node's private IP (same LAN/VPC/VPN) or public IP, and
# polls a heartbeat. See docs/NODES.md.
# ===========================================================================
NODE_AGENT_PORT=7443
NODE_PROXY_PORT=8088

ensure_bootstrap_tools() {
  local need=()
  command -v curl >/dev/null    || need+=(curl)
  command -v jq >/dev/null      || need+=(jq)
  command -v openssl >/dev/null || need+=(openssl)
  command -v python3 >/dev/null || need+=(python3)
  if [[ "$ROLE" == node || "$MYSQL_PROVIDER" == percona ]] && ! command -v ip >/dev/null; then
    need+=(iproute2)
  fi
  if [[ $ALLOW_UNSIGNED -eq 0 || -n "$LPANEL_PUBKEY" || -e "$ETC/release.pub" || -L "$ETC/release.pub" ]]; then
    command -v minisign >/dev/null || need+=(minisign)
  fi
  if [[ ${#need[@]} -gt 0 ]]; then
    install -d -m 0750 "$LOG"
    apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq ca-certificates "${need[@]}" >>"$LOG/install.log" 2>&1
  fi
}

normalize_panel_url() {  # prints https://host, or fails
  local u host
  u="$(lower "$1")"; u="${u%/}"
  [[ "$u" == http://* ]] && return 1
  [[ "$u" == https://* ]] || u="https://$u"
  host="${u#https://}"; host="${host%%/*}"
  valid_domain "$host" || return 1
  printf 'https://%s' "$host"
}
valid_panel_url() { normalize_panel_url "$1" >/dev/null; }
has_type()        { [[ " $SERVER_TYPES " == *" $1 "* ]]; }
type_labels() {
  local t out=()
  for t in $SERVER_TYPES; do
    case "$t" in app) out+=("Node.js app server") ;; web) out+=("PHP web server") ;; lb) out+=("load balancer") ;; esac
  done
  local IFS=,; printf '%s' "${out[*]}" | sed 's/,/, /g'
}
valid_token()     { [[ "$1" =~ ^LPN1\.[A-Za-z0-9_-]{43}\.[A-Za-z0-9_-]{32,128}$ ]]; }
valid_node_name() { [[ "$1" =~ ^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$ ]]; }

set_resolve() {
  RESOLVE=()
  if [[ -n "$PANEL_IP" ]]; then RESOLVE=(--resolve "$PANEL_HOST:443:$PANEL_IP"); fi
  CURL_TLS=()
  if [[ $INSECURE_TLS -eq 1 ]]; then CURL_TLS=(-k); fi
}
panel_curl() { curl -sS --max-time 20 "${RESOLVE[@]}" "${CURL_TLS[@]}" "$@"; }

choose_role() {
  [[ -n "$ROLE" ]] && return 0
  if [[ -n "$PANEL_URL$JOIN_TOKEN" ]]; then ROLE=node; return 0; fi
  if [[ -n "$PANEL_DOMAIN$MAIL_HOST$LANDING_DOMAIN" ]]; then ROLE=panel; return 0; fi
  have_tty || die "pass --role panel or --role node"
  local c
  prompt_choice c "What do you want to install on this server?" 1 \
    "Panel server — admin panel, client panel, landing page, websites, databases, mail" \
    "Additional server — Node.js apps, extra PHP web server for load balancing, or load balancer (links to an existing panel)"
  if [[ "$c" == 1 ]]; then ROLE=panel; else ROLE=node; fi
}

node_select_bind_address() {
  local interactive="$1" addresses ip choice
  local -a local_ips
  addresses="$(ip -4 -o addr show scope global)" || die "could not read the node's local IPv4 addresses"
  mapfile -t local_ips < <(awk '$3 == "inet" {
    split($4, addr, "/")
    if (addr[1] != "0.0.0.0" && !seen[addr[1]]++) print addr[1]
  }' <<<"$addresses")
  for ip in "${local_ips[@]}"; do
    if [[ "${NODE_BIND_ADDRESS:-$NODE_ADDRESS}" == "$ip" ]]; then
      NODE_BIND_ADDRESS="$ip"
      return
    fi
  done
  [[ -z "$NODE_BIND_ADDRESS" ]] || die "--node-bind-address must be an IPv4 address assigned to this server"
  [[ ${#local_ips[@]} -gt 0 ]] || die "no local IPv4 found for the node agent listener"
  if [[ ${#local_ips[@]} -eq 1 ]]; then
    NODE_BIND_ADDRESS="${local_ips[0]}"
  elif [[ "$interactive" -eq 1 ]] && have_tty; then
    prompt_choice choice "Which local IP receives connections forwarded to port $NODE_AGENT_PORT?" "" "${local_ips[@]}"
    NODE_BIND_ADDRESS="${local_ips[$((choice - 1))]}"
  else
    die "the advertised address is not local; use --node-bind-address to choose the forwarding destination"
  fi
}

node_ask_questions() {
  local interactive=0
  [[ -z "$PANEL_URL" || -z "$JOIN_TOKEN" ]] && interactive=1
  if [[ $interactive -eq 1 ]]; then
    have_tty || die "no terminal available; pass --panel-url and --join-token-stdin"
    printf '\n%sNode app server setup%s — first create a join token in your panel:\n' "$C_BOLD" "$C_RESET" >"$TTY"
    printf 'Admin → Servers → Add server. The token is valid for 1 hour and works once.\n' >"$TTY"
  fi

  if [[ -z "$PANEL_URL" ]]; then
    prompt_value PANEL_URL "Panel URL" "The address of your LUDOM PANEL panel (e.g. https://panel.domain.com)" "" \
      valid_panel_url "Enter the panel's https:// address, e.g. https://panel.domain.com"
  fi
  PANEL_URL="$(normalize_panel_url "$PANEL_URL")" || die "invalid panel URL (must be https://<domain>)"
  PANEL_HOST="${PANEL_URL#https://}"

  if [[ -z "$JOIN_TOKEN" ]]; then
    prompt_secret JOIN_TOKEN "Join token" "Paste the token shown in Admin → Servers → Add server (starts with LPN1.)" \
      valid_token "That doesn't look like a join token. It starts with LPN1. and has three parts separated by dots."
  fi
  valid_token "$JOIN_TOKEN" || die "invalid join token"

  if [[ -z "$NODE_NAME" ]]; then
    local def; def="$(lower "$(hostname -s 2>/dev/null || echo node)")"
    def="$(printf '%s' "$def" | tr -c 'a-z0-9-' '-' | sed 's/^-*//; s/-*$//' | cut -c1-32)"
    valid_node_name "$def" || def="node1"
    if have_tty && [[ $interactive -eq 1 ]]; then
      prompt_value NODE_NAME "Server name" "How this server is shown in the panel (letters, digits, hyphens)" "$def" \
        valid_node_name "Use 1–32 lowercase letters, digits or hyphens"
    else
      NODE_NAME="$def"
    fi
  fi
  valid_node_name "$NODE_NAME" || die "invalid node name: $NODE_NAME"

  # --- what this server does -----------------------------------------------
  if [[ -z "$SERVER_TYPES" ]]; then
    if have_tty && [[ $interactive -eq 1 ]]; then
      local picks t
      prompt_multi picks "What will this server do?" 1 \
        "Node.js app server — runs clients' Next.js, Nuxt, Express, … apps" \
        "PHP web server — an extra web server so the main server's PHP sites can be load balanced" \
        "Load balancer — receives website traffic and spreads it over web and app servers"
      SERVER_TYPES=""
      for t in $picks; do
        case "$t" in 1) SERVER_TYPES+=" app" ;; 2) SERVER_TYPES+=" web" ;; 3) SERVER_TYPES+=" lb" ;; esac
      done
    else
      SERVER_TYPES="app"
    fi
  fi
  SERVER_TYPES="${SERVER_TYPES//,/ }"
  local t norm=""
  for t in $SERVER_TYPES; do
    case "$t" in app|web|lb) [[ " $norm " == *" $t "* ]] || norm+=" $t" ;; *) die "unknown server type: $t (use app, web, lb)" ;; esac
  done
  SERVER_TYPES="${norm# }"
  [[ -n "$SERVER_TYPES" ]] || die "choose at least one server type"

  # --- how the panel reaches this server ---------------------------------
  NODE_PUBLIC_IP="$(detect_public_ip)"
  valid_ipv4 "$NODE_PUBLIC_IP" || NODE_PUBLIC_IP=""
  read -r -a PRIVATE_IPS <<<"$(detect_private_ips)"
  PANEL_RESOLVED_IP="$(getent ahostsv4 "$PANEL_HOST" 2>/dev/null | awk 'NR==1 {print $1}')"
  SHARED_PUBLIC_IP=0
  if [[ -n "$NODE_PUBLIC_IP" && "$NODE_PUBLIC_IP" == "$PANEL_RESOLVED_IP" ]]; then
    SHARED_PUBLIC_IP=1   # same NAT/public IP as the panel: must use the private network
  fi

  if [[ -n "$NODE_ADDRESS" ]]; then
    valid_ipv4 "$NODE_ADDRESS" || die "--node-address must be an IPv4 address"
    if [[ -z "$NODE_NETWORK" ]]; then
      if is_private_ipv4 "$NODE_ADDRESS"; then NODE_NETWORK=private; else NODE_NETWORK=public; fi
    fi
  elif [[ -n "$NODE_NETWORK" ]]; then
    if [[ "$NODE_NETWORK" == private ]]; then
      [[ ${#PRIVATE_IPS[@]} -gt 0 ]] || die "no private IPv4 found on this server; use --node-address"
      NODE_ADDRESS="${PRIVATE_IPS[0]}"
    else
      [[ -n "$NODE_PUBLIC_IP" ]] || die "could not detect a public IPv4; use --node-address"
      NODE_ADDRESS="$NODE_PUBLIC_IP"
    fi
  elif have_tty && [[ $interactive -eq 1 ]]; then
    local labels=() values=() ip c
    for ip in "${PRIVATE_IPS[@]}"; do
      labels+=("Private network — the panel connects to $ip (same LAN, VPC or VPN as the panel)")
      values+=("private|$ip")
    done
    if [[ -n "$NODE_PUBLIC_IP" && $SHARED_PUBLIC_IP -eq 0 ]]; then
      labels+=("Public internet — the panel connects to $NODE_PUBLIC_IP")
      values+=("public|$NODE_PUBLIC_IP")
    fi
    labels+=("Another IP address (enter it)"); values+=("other|")
    if [[ $SHARED_PUBLIC_IP -eq 1 ]]; then
      printf '\n  %sThis server shares its public IP (%s) with the panel, so the panel must use the private network.%s\n' \
        "$C_YELLOW" "$NODE_PUBLIC_IP" "$C_RESET" >"$TTY"
    fi
    prompt_choice c "How should the panel connect to this server?" 1 "${labels[@]}"
    local v="${values[$((c - 1))]}"
    NODE_NETWORK="${v%%|*}"; NODE_ADDRESS="${v#*|}"
    if [[ "$NODE_NETWORK" == other ]]; then
      prompt_value NODE_ADDRESS "This server's IP address" "The IP the panel should connect to" "" \
        valid_ipv4 "Enter an IPv4 address"
      if is_private_ipv4 "$NODE_ADDRESS"; then NODE_NETWORK=private; else NODE_NETWORK=public; fi
    fi
  else
    if [[ ${#PRIVATE_IPS[@]} -gt 0 ]]; then NODE_NETWORK=private; NODE_ADDRESS="${PRIVATE_IPS[0]}"
    elif [[ -n "$NODE_PUBLIC_IP" ]]; then NODE_NETWORK=public; NODE_ADDRESS="$NODE_PUBLIC_IP"
    else die "could not detect this server's IP; pass --node-address"; fi
  fi
  if [[ "$NODE_NETWORK" == public && $SHARED_PUBLIC_IP -eq 1 && $FORCE -eq 0 ]]; then
    die "this server shares its public IP with the panel — use --node-network private (or --force if you forward port $NODE_AGENT_PORT)"
  fi
  node_select_bind_address "$interactive"

  # --- how website visitors reach the apps -------------------------------
  if has_type lb; then
    # A load balancer IS the entry point for visitors.
    NODE_INGRESS=direct
    if [[ -z "$NODE_PUBLIC_IP" || $SHARED_PUBLIC_IP -eq 1 ]]; then
      [[ $FORCE -eq 1 ]] || die "a load balancer needs its own public IP (or forwarded ports 80/443 — then re-run with --force)"
    fi
  fi
  if [[ -z "$NODE_INGRESS" ]] && ! has_type app && has_type web; then
    NODE_INGRESS=via-panel   # PHP web servers are reached through the panel or a load balancer
  fi
  if [[ -z "$NODE_INGRESS" ]]; then
    if [[ $SHARED_PUBLIC_IP -eq 1 || -z "$NODE_PUBLIC_IP" ]]; then
      NODE_INGRESS=via-panel
    elif have_tty && [[ $interactive -eq 1 ]]; then
      local def=1 c
      [[ "$NODE_NETWORK" == public ]] && def=2
      prompt_choice c "How will website visitors reach apps on this server?" "$def" \
        "Through the panel server — app domains point to the panel's IP${PANEL_RESOLVED_IP:+ ($PANEL_RESOLVED_IP)}. Best when servers share one public IP." \
        "Directly — app domains point to this server's public IP ($NODE_PUBLIC_IP)"
      if [[ "$c" == 1 ]]; then NODE_INGRESS=via-panel; else NODE_INGRESS=direct; fi
    else
      if [[ "$NODE_NETWORK" == public ]]; then NODE_INGRESS=direct; else NODE_INGRESS=via-panel; fi
    fi
  fi
  if [[ "$NODE_INGRESS" == direct && ( -z "$NODE_PUBLIC_IP" || $SHARED_PUBLIC_IP -eq 1 ) && $FORCE -eq 0 ]]; then
    die "direct ingress needs this server to have its own public IP; use --node-ingress via-panel"
  fi
}

node_check_panel() {
  info "Checking that this server can reach $PANEL_URL"
  set_resolve
  local body why
  while ! body="$(panel_curl -f "$PANEL_URL/api/health" 2>"$LOG/panel-check.err")"; do
    why="$(tail -n 1 "$LOG/panel-check.err")"
    if grep -qiE 'certificate|SSL' "$LOG/panel-check.err" && [[ $INSECURE_TLS -eq 0 ]]; then
      die "the panel's TLS certificate is not trusted ($why). Run 'lpanel-system ssl' on the panel, or re-run with --insecure-tls."
    fi
    if [[ -z "$PANEL_IP" ]] && have_tty && [[ $ASSUME_YES -eq 0 ]]; then
      warn "cannot reach $PANEL_URL from this server ($why)"
      printf '  If the panel is on the same private network, enter its private IP to connect to it directly.\n' >"$TTY"
      prompt_value PANEL_IP "Panel server's private IP" "e.g. 10.0.0.2" "" valid_ipv4 "Enter an IPv4 address like 10.0.0.2"
      set_resolve
    else
      die "cannot reach the panel at $PANEL_URL${PANEL_IP:+ via $PANEL_IP} ($why)"
    fi
  done
  PANEL_VERSION="$(jq -r '.version // empty' <<<"$body" 2>/dev/null || true)"
  [[ "$PANEL_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] \
    || die "$PANEL_URL did not answer like a LUDOM PANEL panel (got: ${body:0:120})"
  ok "panel reachable (LUDOM PANEL $PANEL_VERSION)${PANEL_IP:+ via private IP $PANEL_IP}"
  # A node always runs the same version as its panel.
  [[ -n "$WANT_VERSION" ]] || WANT_VERSION="$PANEL_VERSION"
}

node_summary_and_confirm() {
  printf '\n%sSummary%s\n' "$C_BOLD" "$C_RESET"
  printf '  Role                 additional server: %s\n' "$(type_labels)"
  printf '  Panel                %s%s (LUDOM PANEL %s)\n' "$PANEL_URL" "${PANEL_IP:+ via $PANEL_IP}" "$PANEL_VERSION"
  printf '  Server name          %s\n' "$NODE_NAME"
  printf '  Panel connects to    %s:%s  (%s network, mutual TLS)\n' "$NODE_ADDRESS" "$NODE_AGENT_PORT" "$NODE_NETWORK"
  if [[ "$NODE_BIND_ADDRESS" != "$NODE_ADDRESS" ]]; then
    printf '  Node agent listens   %s:%s  (local forwarding destination)\n' "$NODE_BIND_ADDRESS" "$NODE_AGENT_PORT"
  fi
  if [[ "$NODE_INGRESS" == via-panel ]]; then
    printf '  App traffic          through the panel server → %s:%s\n' "$NODE_ADDRESS" "$NODE_PROXY_PORT"
  else
    printf '  App traffic          directly to %s (ports 80/443)\n' "$NODE_PUBLIC_IP"
  fi
  printf '  OS                   %s %s (%s)\n' "$OS_ID" "$OS_VER" "$ARCH"
  printf '  Firewall             port %s and %s accept connections from the panel only\n\n' "$NODE_AGENT_PORT" "$NODE_PROXY_PORT"
  if [[ $ASSUME_YES -eq 0 ]]; then
    have_tty || die "no terminal for confirmation; pass --yes"
    confirm "Install the LUDOM PANEL server agent and link this server to the panel?" || die "aborted"
  fi
}

node_install_packages() {
  info "Installing system packages"
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  local pkgs=(ca-certificates curl jq tar gzip xz-utils coreutils acl openssl nftables nginx rsync ssl-cert)
  apt-get install -y -qq --no-install-recommends "${pkgs[@]}" >>"$LOG/install.log" 2>&1
  ok "base packages installed"
}

node_install_type_packages() {  # after join, because a web server must match the panel's PHP stack
  local pkgs=()
  if has_type app; then pkgs+=(git build-essential python3); fi
  if has_type web; then
    pkgs+=(php-fpm php-cli php-mysql php-curl php-gd php-mbstring php-xml php-zip php-intl php-bcmath php-redis mariadb-client)
  fi
  if [[ ${#pkgs[@]} -gt 0 ]]; then
    info "Installing packages for: $(type_labels)"
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends "${pkgs[@]}" >>"$LOG/install.log" 2>&1
  fi
  if has_type web && [[ "$WEB_STACK" == ols ]]; then install_openlitespeed; fi
  ok "packages ready"
}

node_setup_base() {
  install -d -m 0755 "$PREFIX" "$PREFIX/releases" "$PREFIX/runtimes" /var/cache/lpanel
  install -d -m 0750 "$ETC" "$LOG"
  [[ ! -L "$ETC/pki" ]] || die "the node PKI directory cannot be a symlink"
  install -d -m 0700 "$ETC/pki" "$VAR/backups"
  install -d -m 0755 "$VAR" "$VAR/acme/.well-known/acme-challenge" /srv/lpanel-apps
  # nginx: the node agent writes app vhosts into /etc/nginx/lpanel/apps/
  [[ -L /etc/nginx/sites-enabled/default ]] && rm -f /etc/nginx/sites-enabled/default
  install -d -m 0755 /etc/nginx/lpanel/apps
  printf '# Managed by Lpanel — Node.js app vhosts\ninclude /etc/nginx/lpanel/apps/*.conf;\n' >/etc/nginx/conf.d/lpanel-apps.conf
  systemctl enable nginx >/dev/null 2>&1
}

node_prune_join_identities() {
  local identity expired
  [[ ! -L "$ETC/pki" ]] || die "the node PKI directory cannot be a symlink"
  [[ -d "$ETC/pki" ]] || return 0
  for identity in "$ETC/pki"/.join-*; do
    [[ "${identity##*/}" =~ ^[.]join-[0-9a-f]{64}$ ]] || continue
    if [[ $# -gt 0 && "$identity" != "$1" ]]; then
      rm -rf -- "$identity" || return 1
    else
      # Identity directories are published once and never modified on retries.
      expired="$(find "$identity" -maxdepth 0 ! -newermt '1 hour ago' -print)" || return 1
      if [[ -n "$expired" ]]; then rm -rf -- "$identity" || return 1; fi
    fi
  done
  sync -- "$ETC/pki"
}

node_select_join_identity() {
  local token_digest
  token_digest="$(printf '%s' "$JOIN_TOKEN" | sha256sum)" || return 1
  NODE_JOIN_IDENTITY="$ETC/pki/.join-${token_digest%% *}"
  node_prune_join_identities "$NODE_JOIN_IDENTITY"
}

node_join() {
  info "Linking this server to $PANEL_URL"
  local d="$NODE_INSTALL_DIR/pki" resp="$NODE_INSTALL_DIR/resp.json" body code attempt
  local staged="$NODE_INSTALL_DIR/identity"
  if [[ ! -e "$NODE_JOIN_IDENTITY" && ! -L "$NODE_JOIN_IDENTITY" ]]; then
    (
      umask 077
      mkdir -- "$staged"
      openssl ecparam -name prime256v1 -genkey -noout -out "$staged/node.key"
      openssl req -new -key "$staged/node.key" -subj "/CN=lpanel-node-$NODE_NAME" -out "$staged/node.csr"
      sync -- "$staged/node.key" "$staged/node.csr" "$staged"
      mv -T -- "$staged" "$NODE_JOIN_IDENTITY"
      sync -- "$ETC/pki"
    )
  fi
  [[ -d "$NODE_JOIN_IDENTITY" && ! -L "$NODE_JOIN_IDENTITY" &&
     -s "$NODE_JOIN_IDENTITY/node.key" && ! -L "$NODE_JOIN_IDENTITY/node.key" &&
     -s "$NODE_JOIN_IDENTITY/node.csr" && ! -L "$NODE_JOIN_IDENTITY/node.csr" ]] ||
    die "could not recover the private key and CSR for this join token"
  install -d -m 0700 "$d"
  install -m 0600 -- "$NODE_JOIN_IDENTITY/node.key" "$d/node.key"
  body="$(printf '%s' "$JOIN_TOKEN" | jq -Rs \
    --arg csr "$(cat "$NODE_JOIN_IDENTITY/node.csr")" --arg name "$NODE_NAME" \
    --arg hostname "$(hostname -f 2>/dev/null || hostname)" \
    --arg network "$NODE_NETWORK" --arg address "$NODE_ADDRESS" \
    --argjson port "$NODE_AGENT_PORT" --argjson proxy_port "$NODE_PROXY_PORT" \
    --arg ingress "$NODE_INGRESS" --arg public_ip "$NODE_PUBLIC_IP" --arg private_ips "${PRIVATE_IPS[*]:-}" \
    --arg types "$SERVER_TYPES" \
    --arg os "$OS_ID $OS_VER" --arg arch "$ARCH" --arg version "$REL_VERSION" \
    --argjson cpus "$(nproc)" --argjson mem_mb "$(awk '/MemTotal/ {print int($2/1024)}' /proc/meminfo)" \
    '{token:., csr_pem:$csr, name:$name, hostname:$hostname, types:($types | split(" ")),
      network:$network, address:$address,
      port:$port, proxy_port:$proxy_port, ingress:$ingress, public_ip:$public_ip,
      private_ips:($private_ips | split(" ") | map(select(length > 0))),
      os:$os, arch:$arch, version:$version, cpus:$cpus, memory_mb:$mem_mb}')"

  install -m 0600 -- /dev/null "$resp"
  for attempt in 1 2 3; do
    if code="$(panel_curl -o "$resp" -w '%{http_code}' -H 'Content-Type: application/json' \
               --data-binary @- "$PANEL_URL/api/nodes/join" <<<"$body")" &&
       [[ "$code" != 502 && "$code" != 504 ]]; then
      break
    fi
    if [[ "$attempt" == 3 ]]; then
      die "could not complete the join request. Re-run with the same token and settings before the token expires"
    fi
    sleep "$attempt"
  done
  if [[ "$code" != 200 && "$code" != 201 ]]; then
    die "the panel refused to link this server (HTTP $code): $(jq -r '.detail // .message // "no details"' "$resp" 2>/dev/null || echo 'no details')"
  fi

  NODE_ID="$(jq -r '.node_id // empty' "$resp")"
  INSTALL_SECRET="$(jq -r '.install_secret // empty' "$resp")"
  PANEL_SOURCE_IPS="$(jq -r '(.panel_source_ips // []) | join(" ")' "$resp")"
  PROXY_SOURCE_IPS="$(jq -r '(.proxy_source_ips // .panel_source_ips // []) | join(" ")' "$resp")"
  WEB_STACK="$(jq -r '.web_stack // "fpm"' "$resp")"
  [[ "$WEB_STACK" == fpm || "$WEB_STACK" == ols ]] || die "panel returned an unknown web stack: $WEB_STACK"
  jq -r '.ca_cert_pem // empty'   "$resp" >"$d/ca.pem"
  jq -r '.node_cert_pem // empty' "$resp" >"$d/node.pem"
  rm -- "$resp"

  [[ "$NODE_ID" =~ ^[A-Za-z0-9_-]{1,64}$ ]] || die "panel returned an invalid node id"
  [[ -n "$INSTALL_SECRET" ]] || die "panel returned no install secret"
  local ip
  [[ -n "$PANEL_SOURCE_IPS" ]] || die "panel returned no source IPs for the firewall"
  for ip in $PANEL_SOURCE_IPS $PROXY_SOURCE_IPS; do valid_ipv4 "$ip" || die "panel returned an invalid source IP: $ip"; done

  # Pin: the CA the panel sent must be the one whose fingerprint is in the token.
  local want="${JOIN_TOKEN#LPN1.}"; want="${want%%.*}"
  local got; got="$(ca_fingerprint "$d/ca.pem" 2>/dev/null || true)"
  if [[ "$got" != "$want" ]]; then
    rm -f "$d/ca.pem" "$d/node.pem"
    die "the panel's certificate authority does not match the join token — possible man-in-the-middle. Aborting."
  fi
  openssl verify -CAfile "$d/ca.pem" "$d/node.pem" >/dev/null 2>&1 || die "node certificate is not signed by the panel CA"
  local cert_key private_key_public
  cert_key="$(openssl x509 -in "$d/node.pem" -noout -pubkey)" &&
    private_key_public="$(openssl pkey -in "$d/node.key" -pubout)" &&
    [[ -n "$cert_key" && "$cert_key" == "$private_key_public" ]] \
    || die "node certificate does not match this server's key"
  chmod 0600 "$d/node.key"; chmod 0644 "$d/ca.pem" "$d/node.pem"
  ok "linked as node $NODE_ID (CA pin verified)"
}

node_write_config() (
  umask 027
  cat >"$NODE_INSTALL_DIR/lpanel.conf" <<EOF
# LUDOM PANEL NODE configuration — read by the node agent, updater and systemd units.
LPANEL_ROLE="node"
LPANEL_NODE_TYPES="$SERVER_TYPES"
LPANEL_WEB_STACK="$WEB_STACK"
LPANEL_PANEL_URL="$PANEL_URL"
LPANEL_PANEL_IP="$PANEL_IP"
LPANEL_NODE_ID="$NODE_ID"
LPANEL_NODE_NAME="$NODE_NAME"
LPANEL_NODE_NETWORK="$NODE_NETWORK"
LPANEL_NODE_ADDRESS="$NODE_ADDRESS"
LPANEL_NODE_LISTEN="$NODE_BIND_ADDRESS:$NODE_AGENT_PORT"
LPANEL_NODE_PROXY_PORT="$NODE_PROXY_PORT"
LPANEL_NODE_INGRESS="$NODE_INGRESS"
LPANEL_NODE_HEALTH_LISTEN="127.0.0.1:743"
LPANEL_NODE_PKI="$ETC/pki"
LPANEL_NODE_APPS_DIR="/srv/lpanel-apps"
LPANEL_NODE_RUNTIMES_DIR="$PREFIX/runtimes"
LPANEL_PANEL_SOURCE_IPS="$PANEL_SOURCE_IPS"
LPANEL_PROXY_SOURCE_IPS="$PROXY_SOURCE_IPS"
LPANEL_PUBLIC_IP="$NODE_PUBLIC_IP"
LPANEL_PRIVATE_IPS="${PRIVATE_IPS[*]:-}"
LPANEL_REPO="$REPO"
LPANEL_UPDATE_CHANNEL="$CHANNEL"
LPANEL_AUTO_UPDATE="$AUTO_UPDATE"
EOF
  chmod 0640 "$NODE_INSTALL_DIR/lpanel.conf"
  if [[ -n "$LPANEL_PUBKEY" ]]; then
    printf '%s\n' "untrusted comment: Lpanel release key" "$LPANEL_PUBKEY" >"$NODE_INSTALL_DIR/release.pub"
    chmod 0644 "$NODE_INSTALL_DIR/release.pub"
  fi
)

node_wait_online() {
  info "Waiting for the panel to connect to $NODE_ADDRESS:$NODE_AGENT_PORT (heartbeat)"
  local i resp st err=""
  for i in $(seq 1 40); do
    resp="$(printf 'Authorization: Bearer %s\n' "$INSTALL_SECRET" | panel_curl -f -H @- "$PANEL_URL/api/nodes/join/status" 2>/dev/null || true)"
    st="$(jq -r '.status // empty' <<<"$resp" 2>/dev/null || true)"
    err="$(jq -r '.last_error // empty' <<<"$resp" 2>/dev/null || true)"
    if [[ "$st" == online ]]; then ok "the panel reached this server — heartbeat is working"; return 0; fi
    sleep 3
  done
  warn "the panel has not reached this server yet${err:+ (last error: $err)}"
  cat >&2 <<EOF
  Check that:
    • the panel server can reach $NODE_ADDRESS on TCP port $NODE_AGENT_PORT
      (cloud firewall / security group / router rules)
    • lpanel-node is running here:  systemctl status lpanel-node
  The node stays registered and turns online by itself once the panel can connect.
EOF
  return 1
}

node_print_done() {
  local v; v="$(cat "$PREFIX/current/VERSION")"
  local dns_ip="$NODE_PUBLIC_IP"
  [[ "$NODE_INGRESS" == via-panel ]] && dns_ip="${PANEL_RESOLVED_IP:-<panel public IP>}"
  cat <<EOF

${C_GREEN}${C_BOLD}LUDOM PANEL server agent $v is installed and linked to $PANEL_URL.${C_RESET}

  Server name     $NODE_NAME   (node id $NODE_ID)
  Server types    $(type_labels)
  Panel → node    $NODE_ADDRESS:$NODE_AGENT_PORT over mutual TLS, heartbeat monitored by the panel
  Traffic         $NODE_INGRESS$(has_type lb && printf ' (this server is a load balancer: point load-balanced domains at %s)' "$NODE_PUBLIC_IP")
  Domains         $(has_type lb && echo "load-balanced domains → $NODE_PUBLIC_IP" || echo "app domains (A record) → $dns_ip")

Manage this server from the panel: Admin → Servers → $NODE_NAME.
Updates follow the panel's version automatically (lpanel-update --check to see status).
EOF
}

node_main() {
  exec 9>>/run/lpanel-update.lock
  flock -n 9 || die "another LUDOM PANEL installation or update is running"
  [[ ! -e "$PREFIX/current" && ! -L "$PREFIX/current" ]] || die "LUDOM PANEL is already installed"
  node_prune_join_identities
  ensure_bootstrap_tools
  node_ask_questions
  node_select_join_identity
  node_check_panel
  node_summary_and_confirm

  if [[ -z "$LOCAL_RELEASE" ]]; then
    resolve_release
    download_and_verify
  fi
  [[ "$REL_VERSION" == "$PANEL_VERSION" ]] || warn "installing $REL_VERSION while the panel runs $PANEL_VERSION"

  select_activation_driver
  local driver="$UNPACKED/scripts/lpanel-activate"
  if [[ $ACTIVATE_INSTALLED -eq 1 ]]; then driver=/usr/local/sbin/lpanel-activate; fi
  grep -Fxq '# lpanel-node-activation-transaction-v1' "$driver" ||
    die "node installation requires a release with node activation rollback support"
  publish_release
  node_install_packages
  node_setup_base
  NODE_INSTALL_DIR="$(mktemp -d "$ETC/.node-install.XXXXXX")"
  node_join
  node_install_type_packages
  node_write_config

  info "Activating the node agent $REL_VERSION"
  if ! activate_release --node-install-dir "$NODE_INSTALL_DIR" 2>&1 | tee -a "$LOG/install.log"; then
    die "activation failed (see $LOG/install.log)"
  fi
  node_prune_join_identities ""
  node_wait_online || true
  node_print_done
}

main() {
  trap cleanup_release EXIT
  if [[ $WITH_AUTHOR -eq 1 ]]; then
    [[ $EUID -eq 0 ]] || die "run as root (sudo bash install.sh)"
    [[ "$ROLE" != node ]] || die "--with-author is only available on panel servers"
    valid_domain "$AUTHOR_DOMAIN" || die "--with-author requires a valid --author-domain"
    if [[ -e "$PREFIX/current" ]]; then
      [[ -z "$MYSQL_PROVIDER" ]] || die "--mysql-provider applies only to new panel installs"
      install_author_site
      return
    fi
    [[ $WITH_ACCOUNT -eq 1 ]] || die "--with-author requires a co-hosted account portal or --with-account-portal"
  elif [[ -n "$AUTHOR_DOMAIN" ]]; then
    die "--author-domain requires --with-author"
  fi
  preflight
  choose_role
  parse_smtp_relay
  [[ $NO_DNS -eq 0 || -z "$DNS_NAMESERVERS" ]] || die "--dns-nameservers and --no-dns cannot be combined"
  [[ "$ROLE" == panel || ( $NO_DNS -eq 0 && -z "$DNS_NAMESERVERS" ) ]] ||
    die "DNS installer options are only available on panel servers"
  [[ "$ROLE" == panel || -z "$MYSQL_PROVIDER" ]] || die "--mysql-provider is only available on panel servers"
  MYSQL_PROVIDER="${MYSQL_PROVIDER:-mariadb}"
  if [[ -n "$LOCAL_RELEASE" ]]; then
    ensure_bootstrap_tools
    resolve_release
    download_and_verify
  fi
  install -d -m 0750 "$LOG"
  : >"$LOG/install.log"
  if [[ "$ROLE" == panel ]]; then panel_main; else node_main; fi
}

main "$@"
