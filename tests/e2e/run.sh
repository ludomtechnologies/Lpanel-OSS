#!/usr/bin/env bash
# Run only on an explicitly marked, disposable systemd VM.
set -Eeuo pipefail
umask 077

usage() {
  cat <<USAGE
Usage: $0 [--allow-unsigned] [--release-key FILE] [--portal-key FILE]
          [--log-dir DIR] RELEASE_N RELEASE_N_PLUS_1 BROKEN_RELEASE_N_PLUS_2

Use media from make-test-releases.sh. The runner looks beside release N
for install.sh, release.pub and portal-signing.pem. Each archive needs
SHA256SUMS and, by default, SHA256SUMS.minisig beside it.
Browser setup downloads Playwright from PyPI and Chromium from its browser CDN.
USAGE
}

log_step_failure() {
  local status="$1" line="$2" command="$3"
  (( status != 0 )) || return 0
  if [[ "$command" == '"$@"' ]]; then
    line="$step_call_line"
    command="${step_command% }"
  fi
  printf 'e2e: line %s: %s (exit %s)\n' "$line" "${command//$'\n'/\\n}" "$status" >&3
}

die() {
  if [[ -n "${step_log:-}" ]]; then
    log_step_failure 1 "${BASH_LINENO[0]}" "die: $*"
    trap - EXIT
  else
    printf 'e2e: %s\n' "$*" >&2
  fi
  exit 1
}

parse_args() {
  media=()
  allow_unsigned=()
  release_key="" portal_key="" log_dir=""
  while (( $# )); do
    case "$1" in
      -h|--help) usage; exit 0 ;;
      --allow-unsigned) allow_unsigned=(--allow-unsigned); shift ;;
      --release-key|--portal-key|--log-dir)
        [[ -n "${2:-}" && "$2" != --* ]] || die "$1 requires a value"
        case "$1" in
          --release-key) release_key="$2" ;;
          --portal-key) portal_key="$2" ;;
          --log-dir) log_dir="$2" ;;
        esac
        shift 2 ;;
      --) shift; media+=("$@"); break ;;
      -*) die "unknown option: $1" ;;
      *) media+=("$1"); shift ;;
    esac
  done
  [[ ${#media[@]} == 3 ]] || die "pass exactly three release tarballs (see --help)"
}

guard_host() {
  local uid="$1" os_release="$2" marker="$3"
  [[ "$uid" == 0 ]] || die "run as root on a disposable VM"
  [[ -r "$os_release" ]] &&
    grep -Exq "ID=(debian|ubuntu|\"debian\"|\"ubuntu\"|'debian'|'ubuntu')" "$os_release" ||
    die "expected Debian or Ubuntu in /etc/os-release"
  [[ -f "$marker" && ! -L "$marker" && -O "$marker" ]] ||
    die "refusing to run without a root-owned /etc/lpanel-e2e-disposable marker"
}

exists() { [[ -e "$1" || -L "$1" ]]; }

reset_early_install() {
  local root="$1" path unexpected prefix="$1/opt/lpanel"
  for path in "$root/etc/lpanel" "$prefix/current" "$prefix/previous" \
    "$root/root/lpanel-credentials.txt" "$root/var/lib/lpanel" \
    "$root/var/lib/lpanel-agent" "$root/var/lib/lpanel-acme" "$root/var/lib/lpanel-uninstall" \
    "$root/etc/nginx/lpanel" "$root/etc/systemd/system/lpanel-api.service"; do
    if exists "$path"; then
      die "an installed or configured Lpanel was found at $path; restore the clean VM snapshot or use a fresh disposable VM"
    fi
  done
  if exists "$prefix"; then
    [[ -d "$prefix" && ! -L "$prefix" && -O "$prefix" &&
       -f "$prefix/.e2e-install" && ! -L "$prefix/.e2e-install" && -O "$prefix/.e2e-install" ]] ||
      die "unrecognized Lpanel state at $prefix; restore the clean VM snapshot or use a fresh disposable VM"
    unexpected="$(find "$prefix" -mindepth 1 -maxdepth 1 ! -name .e2e-install ! -name releases -print -quit)"
    [[ -z "$unexpected" ]] && ! mountpoint -q -- "$prefix" ||
      die "unexpected files in $prefix; restore the clean VM snapshot or use a fresh disposable VM"
    rm -rf --one-file-system --preserve-root=all -- "$prefix"
  fi
}

remaining_lpanel_paths() (
  local path root="$1"
  shopt -s nullglob
  for path in "$root"/{opt,etc,var/lib,var/cache,var/log}/lpanel \
    "$root/var/lib/"lpanel-{agent,acme,uninstall} "$root/srv/lpanel-apps" \
    "$root/run/"lpanel{,-api,-nginx,-pma,-update.live,-update.lock} \
    "$root/run/php/lpanel-pma.sock" "$root/root/lpanel-credentials.txt" \
    "$root/etc/nginx/lpanel" "$root/etc/nginx/conf.d/"lpanel-*.conf \
    "$root/var/log/nginx/domains" "$root/var/log/nginx/"lpanel-*.log* \
    "$root/etc/php/"*/fpm/pool.d/{lpanel-pma,lp-*}.{conf,off} \
    "$root/etc/letsencrypt/renewal-hooks/deploy/50-lpanel-render" \
    "$root/usr/local/bin/"lpanel{,-node} \
    "$root/usr/local/sbin/"lpanel-{update,activate,system,node-firewall,account-update} \
    "$root/etc/systemd/system/nginx.service.d/50-lpanel-probe.conf" \
    "$root/"{etc,run}/systemd/system/lpanel*.{service,timer,socket}{,.d} \
    "$root/"{etc,run}/systemd/system/*.{wants,requires}/lpanel*; do
    if exists "$path"; then printf '%s\n' "$path"; fi
  done
  return 0
)

prepare_inputs() {
  local arch path asset i sidecar
  case "$(uname -m)" in
    x86_64|amd64) arch=amd64 ;;
    aarch64|arm64) arch=arm64 ;;
    *) die "unsupported VM architecture" ;;
  esac
  local pattern="^lpanel-([0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?)-linux-$arch\.tar\.gz$"
  for i in "${!media[@]}"; do
    path="$(realpath -e -- "${media[i]}")"
    asset="${path##*/}"
    [[ -f "$path" && "$asset" =~ $pattern ]] || die "unexpected release archive: $path"
    versions[i]="${BASH_REMATCH[1]}"
    media[i]="$path"
    [[ -f "${path%/*}/SHA256SUMS" ]] || die "SHA256SUMS is missing beside $path"
    if [[ ! -f "${path%/*}/SHA256SUMS.minisig" ]] && (( ${#allow_unsigned[@]} == 0 )); then
      die "SHA256SUMS.minisig is missing beside $path (see --allow-unsigned)"
    fi
    staged[i]="$work/media/$i/$asset"
  done
  [[ "${versions[0]}" != "${versions[1]}" && "${versions[0]}" != "${versions[2]}" &&
     "${versions[1]}" != "${versions[2]}" ]] || die "release versions must be distinct"

  sidecar="${media[0]%/*}/portal-signing.pem"
  portal_key="${portal_key:-$sidecar}"
  release_key="${release_key:-${media[0]%/*}/release.pub}"
  bundle_installer="${media[0]%/*}/install.sh"
  [[ -f "$bundle_installer" && -f "$release_key" && -f "$portal_key" ]] ||
    die "missing install.sh, release.pub or portal-signing.pem; rebuild the bundle with make-test-releases.sh"
}

public_key() { sed -n '/^RW[A-Za-z0-9+/=]*$/p' "$@"; }

check_checksum() {
  local file="$1" manifest="$2" asset sum
  asset="${file##*/}"
  sum="$(awk -v asset="$asset" 'substr($0,65,2) ~ /^ [ *]$/ && substr($0,67)==asset' "$manifest")"
  [[ -n "$sum" && "$(wc -l <<<"$sum")" == 1 ]] || die "expected one checksum for $asset"
  (cd "${file%/*}" && sha256sum -c <<<"$sum")
}

stage_media() {
  local i path asset dir media_dir key
  install -m 0600 "$portal_key" "$work/portal-signing.pem"
  openssl pkey -in "$work/portal-signing.pem" -pubout -out "$work/portal.pem"
  install -m 0600 "$release_key" "$work/release.pub"
  install -m 0700 "$bundle_installer" "$work/install.sh"
  key="$(public_key "$work/release.pub")"
  [[ "$key" =~ ^RW[A-Za-z0-9+/=]{54}$ ]] || die "invalid test release public key"
  grep -Fxq "LPANEL_PUBKEY=\"$key\"" "$work/install.sh" ||
    die "bundled installer does not embed the test release public key"

  for i in "${!media[@]}"; do
    path="${media[i]}" asset="${path##*/}" dir="${path%/*}" media_dir="${staged[i]%/*}"
    mkdir -p -- "$media_dir"
    cp -- "$path" "$dir/SHA256SUMS" "$media_dir/"
    if [[ -f "$dir/SHA256SUMS.minisig" ]]; then
      cp -- "$dir/SHA256SUMS.minisig" "$media_dir/"
      minisign -Vm "$media_dir/SHA256SUMS" -p "$work/release.pub"
    else
      (( ${#allow_unsigned[@]} > 0 )) || die "missing signature for $asset"
    fi
    check_checksum "${staged[i]}" "$media_dir/SHA256SUMS"
    if (( i == 0 )); then
      check_checksum "$work/install.sh" "$media_dir/SHA256SUMS"
    fi
    tar -xOzf "${staged[i]}" "${asset%.tar.gz}/packaging/release.pub" |
      cmp -s - "$work/release.pub" || die "release key does not match $asset"
    tar -xOzf "${staged[i]}" "${asset%.tar.gz}/packaging/license-keys/test-portal.pem" |
      cmp -s - "$work/portal.pem" || die "portal key does not match $asset"
  done
  # Keep an otherwise identical copy without the detached signature.
  mkdir "$work/unsigned"
  ln -- "${staged[0]}" "$work/unsigned/${staged[0]##*/}"
  cp -- "${staged[0]%/*}/SHA256SUMS" "$work/unsigned/"
}

configure_fixtures() {
  local root="$1" hosts="$1/etc/hosts" certbot="$1/etc/letsencrypt/cli.ini"
  local dropin="$1/etc/systemd/system/lpanel-update.service.d/90-e2e.conf"
  local ca="$1/usr/local/share/ca-certificates/lpanel-e2e-local.crt"
  local hosts_entry="127.0.0.1 $admin $panel $mail $landing $site"
  local acme_server='server = https://127.0.0.1:14000/dir'
  local update_condition=$'[Unit]\nConditionPathExists=!/etc/lpanel-e2e-disposable'
  local path
  for path in "$hosts" "$certbot" "$dropin" "$ca"; do
    if exists "$path"; then
      [[ -f "$path" && ! -L "$path" && -O "$path" ]] || die "unrecognized fixture file at $path"
    fi
  done
  if exists "$dropin"; then
    cmp -s "$dropin" <(printf '%s\n' "$update_condition") || die "unrecognized updater drop-in at $dropin"
  fi
  if exists "$ca"; then
    [[ "$(openssl x509 -in "$ca" -noout -subject -nameopt RFC2253)" == 'subject=CN=Lpanel-E2E' ]] ||
      die "unrecognized local CA at $ca"
  fi

  # Remove only the exact records left by earlier runs, including the first suite version.
  if [[ -f "$certbot" ]] && grep -Fxq '# Lpanel disposable VM' "$certbot"; then
    sed -i '/^# Lpanel disposable VM$/{ $!N; /\nserver = https:\/\/127\.0\.0\.1:14000\/dir$/d; P; D; }' "$certbot"
  fi
  if [[ -f "$certbot" ]] && grep -Eq '^[[:space:]]*server[[:space:]]*=' "$certbot"; then
    die "existing ACME server configured at $certbot"
  fi
  if grep -Fxq "$hosts_entry" "$hosts"; then
    sed -i "/^${hosts_entry//./\\.}\$/d" "$hosts"
  fi
  # Keep the scheduled GitHub check from racing the local updater assertions.
  mkdir -p -- "${dropin%/*}"
  if [[ ! -f "$dropin" ]]; then printf '%s\n' "$update_condition" >"$dropin"; fi
  for path in "$hosts" "$certbot"; do
    if [[ -s "$path" && -n "$(tail -c 1 -- "$path")" ]]; then printf '\n' >>"$path"; fi
  done
  printf '%s\n' "$hosts_entry" >>"$hosts"
  printf '%s\n' '# Lpanel disposable VM' "$acme_server" >>"$certbot"
}

reset_pebble_certbot() {
  local domain profile
  # A fresh Pebble process has a new CA and does not know the old ACME account.
  for domain in "$admin" "$panel" "$mail" "$landing"; do
    profile="/etc/letsencrypt/renewal/$domain.conf"
    if exists "$profile"; then
      grep -Eq '^server[[:space:]]*=[[:space:]]*https://127\.0\.0\.1:14000/dir$' "$profile" ||
        die "unrecognized Certbot profile at $profile"
      certbot delete --non-interactive --cert-name "$domain"
    fi
  done
  rm -rf --one-file-system -- /etc/letsencrypt/accounts/127.0.0.1:14000/dir
}

prepare_browser() {
  local python="$work/browser-venv/bin/python"
  /usr/bin/python3 -m venv "$work/browser-venv" || die "could not create the browser virtual environment"
  "$python" -m pip install --disable-pip-version-check 'playwright==1.65.3' ||
    die "could not install Playwright in the browser virtual environment"
  "$python" -m playwright install --with-deps --no-shell chromium ||
    die "could not install Playwright Chromium or its system dependencies"
  "$python" "$here/scenarios.py" browser-check | tee "$work/browser-info" ||
    die "Playwright Chromium could not launch and render a test page"
}

bootstrap() {
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq --no-install-recommends ca-certificates curl jq openssl minisign openssh-server \
    iproute2 pebble dnsmasq-base certbot python3 python3-aiosmtpd python3-venv

  stage_media
  prepare_browser
  configure_fixtures ""
  reset_pebble_certbot

  dnsmasq --keep-in-foreground --conf-file=/dev/null --no-resolv --local=/test/ \
    --listen-address=127.0.0.1 --bind-interfaces --port=15353 \
    >"$log_dir/dnsmasq.log" 2>&1 9>&- &
  echo "$!" >"$work/dnsmasq.pid"

  openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=Lpanel-E2E \
    -addext 'subjectAltName=IP:127.0.0.1,DNS:localhost' \
    -keyout "$work/service.key" -out "$work/service.crt"
  install -m 0644 "$work/service.crt" /usr/local/share/ca-certificates/lpanel-e2e-local.crt
  update-ca-certificates

  jq -n --arg cert "$work/service.crt" --arg key "$work/service.key" '{pebble: {
    listenAddress: "127.0.0.1:14000", managementListenAddress: "127.0.0.1:15000",
    certificate: $cert, privateKey: $key, httpPort: 80, tlsPort: 443
  }}' >"$work/pebble.json"
  env -u PEBBLE_VA_ALWAYS_VALID PEBBLE_VA_NOSLEEP=1 PEBBLE_WFE_NONCEREJECT=0 \
    pebble -config "$work/pebble.json" -strict=false -dnsserver 127.0.0.1:15353 \
    >"$log_dir/pebble.log" 2>&1 9>&- &
  echo "$!" >"$work/pebble.pid"
  curl -fsS --noproxy '*' --cacert "$work/service.crt" --retry 20 --retry-connrefused \
    --retry-max-time 30 --max-time 3 https://127.0.0.1:15000/roots/0 >"$work/pebble-root.pem"
  openssl x509 -in "$work/pebble-root.pem" -noout

  local release="$work/portal-release"
  mkdir "$release"
  # Use the verified release's Python and wheelhouse without contacting PyPI.
  tar -xzf "${staged[0]}" --strip-components=1 -C "$release"
  "$release/bin/uv" venv --offline --no-config --no-python-downloads \
    --python "$release/api/python/bin/python3" "$work/portal-venv"
  "$release/bin/uv" pip install --offline --no-config --no-index \
    --python "$work/portal-venv/bin/python" --find-links "$release/api/wheels" lpanel
  "$work/portal-venv/bin/python" "$here/../fakes/account_portal.py" --port 18443 \
    --ssl-certfile "$work/service.crt" --ssl-keyfile "$work/service.key" \
    --signing-key "$work/portal-signing.pem" >"$log_dir/account-portal.log" 2>&1 9>&- &
  echo "$!" >"$work/portal.pid"
  curl -fsS --noproxy '*' --cacert "$work/service.crt" --retry 20 --retry-connrefused \
    --retry-max-time 30 --max-time 3 https://127.0.0.1:18443/openapi.json >/dev/null

  /usr/bin/python3 "$here/scenarios.py" smtp >"$log_dir/smtp.log" 2>&1 9>&- &
  echo "$!" >"$work/smtp.pid"
  for _ in {1..50}; do
    if [[ -f "$work/smtp-ready" ]]; then break; fi
    sleep 0.2
  done
  [[ -f "$work/smtp-ready" ]] || die "SMTP sink did not start"

  # Keep real transport for every curl call except public IP discovery on this VM.
  mkdir "$work/bin"
  cat >"$work/bin/curl" <<'BASH'
#!/usr/bin/env bash
if [[ "$*" == '-fsS4 --max-time 5 https://api.ipify.org' ]]; then
  printf '127.0.0.1\n'
else
  exec /usr/bin/curl "$@"
fi
BASH
  chmod 0755 "$work/bin/curl"
}

install_panel() {
  local archive="$1"
  shift
  PATH="$work/bin:$PATH" bash "$work/install.sh" \
    --role panel --web-stack fpm --account-url https://127.0.0.1:18443 \
    --license-key LPK-01234-56789-ABCDE-FGHJS --admin-domain "$admin" \
    --panel-domain "$panel" --mail-host "$mail" --landing-domain "$landing" \
    --local-release "$archive" --yes --no-auto-update "$@" 2>&1 |
    sed -E '/^[[:space:]]*Admin password[[:space:]]/d'
}

unsigned_install() {
  if install_panel "$work/unsigned/${staged[0]##*/}" >"$work/unsigned-install.log"; then
    die "installer accepted an unsigned release"
  fi
  cat "$work/unsigned-install.log"
  grep -F 'unsigned; signed releases are required' "$work/unsigned-install.log"
  [[ ! -e /opt/lpanel/current && ! -e /etc/lpanel/lpanel.conf ]]
}

assert_release() {
  local version="$1"
  [[ "$(readlink -e /opt/lpanel/current)" == "/opt/lpanel/releases/$version" ]]
  [[ "$(cat /opt/lpanel/current/VERSION)" == "$version" ]]
  cmp -s /opt/lpanel/current/packaging/release.pub "$work/release.pub" ||
    die "installed release $version is missing the test release key"
  [[ "$(public_key /etc/lpanel/release.pub)" == "$(public_key "$work/release.pub")" ]] ||
    die "the updater's installed key does not match the test release key"
  curl -fsS --noproxy '*' --max-time 5 --cacert "$work/pebble-root.pem" \
    "https://$admin/api/health" | jq -e --arg version "$version" \
    '.status == "ok" and .version == $version'
}

install_release() {
  # Mark an initially empty prefix so a retry can identify a candidate left
  # by an installer that stopped before writing any service configuration.
  mkdir -m 0755 /opt/lpanel
  touch /opt/lpanel/.e2e-install
  install_panel "${staged[0]}" "${allow_unsigned[@]}"
  assert_release "${versions[0]}"
  # The installer configures Postfix on 25. Send panel mail to the test sink.
  sed -i 's/^LPANEL_SMTP_PORT=.*/LPANEL_SMTP_PORT="12525"/' /etc/lpanel/lpanel.conf
  grep -Fx 'LPANEL_SMTP_PORT="12525"' /etc/lpanel/lpanel.conf
  systemctl restart lpanel-api
  curl -fsS --noproxy '*' --max-time 5 --retry-all-errors --retry 15 --retry-delay 1 \
    --cacert "$work/pebble-root.pem" "https://$admin/api/health" >/dev/null
  assert_release "${versions[0]}"
  jq -e '.state == "active"' /etc/lpanel/license-status.json
  /usr/bin/python3 "$here/scenarios.py" domains
}

unsigned_update() {
  local asset="${staged[1]##*/}"
  mkdir "$work/unsigned-update"
  ln -- "${staged[1]}" "$work/unsigned-update/$asset"
  cp -- "${staged[1]%/*}/SHA256SUMS" "$work/unsigned-update/"
  if /usr/local/sbin/lpanel-update --local "$work/unsigned-update/$asset" --yes >"$work/unsigned-update.log" 2>&1; then
    die "updater accepted an unsigned release"
  fi
  cat "$work/unsigned-update.log"
  grep -F 'unsigned; signed releases are required' "$work/unsigned-update.log"
  assert_release "${versions[0]}"
  [[ ! -e "/opt/lpanel/releases/${versions[1]}" ]]
}

update_release() {
  /usr/local/sbin/lpanel-update --local "${staged[1]}" --yes "${allow_unsigned[@]}"
  assert_release "${versions[1]}"
  [[ "$(readlink -e /opt/lpanel/previous)" == "/opt/lpanel/releases/${versions[0]}" ]]
  jq -e --arg version "${versions[1]}" '.state == "updated" and .current == $version' /var/lib/lpanel/update-status.json
}

broken_update() {
  if /usr/local/sbin/lpanel-update --local "${staged[2]}" --yes "${allow_unsigned[@]}" >"$work/broken-update.log" 2>&1; then
    die "broken release unexpectedly succeeded"
  fi
  cat "$work/broken-update.log"
  grep -F "health check failed for ${versions[2]}" "$work/broken-update.log"
  assert_release "${versions[1]}"
  [[ "$(readlink -e /opt/lpanel/previous)" == "/opt/lpanel/releases/${versions[0]}" ]]
  [[ ! -e "/opt/lpanel/releases/${versions[2]}" ]]
  jq -e --arg current "${versions[1]}" --arg latest "${versions[2]}" \
    '.state == "rolled_back" and .current == $current and .latest == $latest' /var/lib/lpanel/update-status.json
}

manual_rollback() {
  /usr/local/sbin/lpanel-update --rollback --yes
  assert_release "${versions[0]}"
  jq -e --arg version "${versions[0]}" '.state == "rolled_back" and .current == $version' /var/lib/lpanel/update-status.json
}

security_checks() {
  local listeners
  listeners="$(ss -H -ltn 'sport = :8090')"
  [[ -z "$listeners" ]] || die "unexpected TCP listener on port 8090: $listeners"
  /usr/bin/python3 "$here/scenarios.py" phpmyadmin
}

assert_no_lpanel_units() {
  local leftovers
  leftovers="$(systemctl list-units --all --plain --full --no-legend --no-pager 'lpanel*')"
  [[ -z "$leftovers" ]] || die "Lpanel units are still loaded: $leftovers"
  # A filtered list-unit-files query exits 1 when no units match.
  leftovers="$(systemctl list-unit-files --full --no-legend --no-pager)"
  leftovers="$(awk '$1 ~ /^lpanel/' <<<"$leftovers")"
  [[ -z "$leftovers" ]] || die "Lpanel unit files remain: $leftovers"
}

purge_uninstall() {
  local leftovers database name status asset="${staged[0]##*/}"
  # Copy the script out of the verified media before it removes the installed release.
  tar -xOzf "${staged[0]}" "${asset%.tar.gz}/uninstall.sh" >"$work/uninstall.sh"
  bash "$work/uninstall.sh" --purge --purge-config <<<"$panel"
  leftovers="$(remaining_lpanel_paths "")"
  [[ -z "$leftovers" ]] || die "Lpanel paths remain after purge: $leftovers"
  assert_no_lpanel_units
  for database in passwd group; do
    for name in lpanel lpanel-pma lpanel-proxy; do
      status=0
      getent "$database" "$name" || status=$?
      [[ "$status" == 2 ]] || die "$database lookup for $name did not confirm its removal (exit $status)"
    done
  done
  [[ "$(dpkg-query -W -f='${Status}\n' nginx php-fpm mariadb-server)" == \
    $'install ok installed\ninstall ok installed\ninstall ok installed' ]] ||
    die 'nginx, PHP-FPM or MariaDB is missing after purge'
}

run_step() {
  local id="$1" title="$2" prerequisites="$3" dependency pid
  shift 3
  local -a required=()
  read -r -a required <<<"$prerequisites"
  for dependency in "${required[@]}"; do
    if [[ "${passed[$dependency]:-}" != yes ]]; then
      printf 'SKIP %s (requires %s)\n' "$title" "$dependency"
      (( skipped += 1 ))
      return 0
    fi
  done
  printf 'RUN  %s\n' "$title"
  local step_log="$log_dir/$id.log" step_call_line="${BASH_LINENO[0]}" step_command
  printf -v step_command '%q ' "$@"
  # Run outside the wait condition so errexit applies within each step.
  (
    # Keep diagnostics in the step log even if a command redirects stderr.
    trap 'log_step_failure "$?" "$LINENO" "$BASH_COMMAND"; trap - EXIT' ERR
    # Keep the call site for shell exits that bypass ERR.
    trap 'log_step_failure "$?" "$step_call_line" "$BASH_COMMAND"' EXIT
    "$@"
  ) >"$step_log" 2>&1 3>&2 &
  pid=$!
  if wait "$pid"; then
    printf 'PASS %s\n' "$title"
    passed[$id]=yes
    (( successes += 1 ))
  else
    printf 'FAIL %s (exit %s, see %s)\n' "$title" "$?" "$step_log"
    if [[ -f "$step_log" ]]; then tail -n 25 "$step_log"; fi
    (( failures += 1 ))
  fi
}

cleanup_work() {
  local directory="$1" pid_file pid
  [[ -d "$directory" && ! -L "$directory" && "$(stat -c '%u:%a' -- "$directory")" == "$EUID:700" ]] ||
    die "unrecognized E2E work directory at $directory"
  for pid_file in "$directory/"*.pid; do
    [[ -f "$pid_file" ]] || continue
    pid="$(cat "$pid_file")"
    if [[ "$pid" =~ ^[1-9][0-9]*$ ]] &&
      grep -zFxq "LPANEL_E2E_WORK=$directory" "/proc/$pid/environ" 2>/dev/null; then
      kill -- "$pid" 2>/dev/null || true
    fi
  done
  rm -rf --one-file-system -- "$directory"
}

main() {
  local state=/var/tmp/lpanel-e2e stale
  parse_args "$@"
  guard_host "$EUID" /etc/os-release /etc/lpanel-e2e-disposable
  [[ -d /run/systemd/system ]] || die "systemd is required"
  exec 9>>/run/lpanel-e2e.lock
  flock -n 9 || die "another E2E run is active"
  reset_early_install ""

  here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  admin=admin.lpanel.test panel=panel.lpanel.test mail=mail.lpanel.test
  landing=lpanel.test site=site.lpanel-e2e.test
  if ! exists "$state"; then mkdir -m 0700 -- "$state"; fi
  [[ -d "$state" && ! -L "$state" && "$(stat -c '%u:%a' -- "$state")" == "$EUID:700" ]] ||
    die "unrecognized E2E state directory at $state"
  for stale in "$state"/run.*; do
    if exists "$stale"; then cleanup_work "$stale"; fi
  done
  work="$(mktemp -d "$state/run.XXXXXX")"
  trap 'cleanup_work "$work"' EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  versions=() staged=()
  prepare_inputs
  if [[ -z "$log_dir" ]]; then
    log_dir="$(mktemp -d /var/tmp/lpanel-e2e-logs.XXXXXX)"
  else
    mkdir -m 0700 -- "$log_dir"
    log_dir="$(realpath -e -- "$log_dir")"
  fi
  printf 'Logs: %s\n' "$log_dir"

  export LPANEL_E2E_WORK="$work" LPANEL_E2E_ADMIN="$admin" LPANEL_E2E_PANEL="$panel" \
    LPANEL_E2E_MAIL="$mail" LPANEL_E2E_LANDING="$landing" LPANEL_E2E_SITE="$site"
  export PLAYWRIGHT_BROWSERS_PATH="$work/browsers"
  export REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt
  export NO_PROXY="${NO_PROXY:+$NO_PROXY,}127.0.0.1,$admin,$panel,$mail,$landing,$site"
  export no_proxy="$NO_PROXY"

  declare -A passed=()
  successes=0 failures=0 skipped=0
  run_step setup 'Prepare release media, Chromium, DNS, Pebble, SMTP, and account portal' '' bootstrap
  if [[ ${passed[setup]:-} == yes ]]; then cat "$work/browser-info"; fi
  run_step unsigned_install 'Installer refuses unsigned media by default' setup unsigned_install
  run_step install 'Install release N with four distinct HTTPS domains and activate its license' setup install_release
  run_step admin_login 'Admin signs in on the admin domain and is rejected on the client domain' install \
    "$work/browser-venv/bin/python" "$here/scenarios.py" admin-login
  run_step plan 'Create a public plan and see it render on the landing page' admin_login \
    "$work/browser-venv/bin/python" "$here/scenarios.py" plan
  run_step signup 'Sign up on the landing domain and verify email from the SMTP sink' plan \
    /usr/bin/python3 "$here/scenarios.py" signup
  run_step client_login 'Client signs in on the client domain and is rejected on the admin domain' signup \
    "$work/browser-venv/bin/python" "$here/scenarios.py" client-login
  run_step isolation 'Host-only cookies and admin API host isolation' 'admin_login client_login' \
    /usr/bin/python3 "$here/scenarios.py" isolation
  run_step approval 'Approve the signup and serve the provisioned site placeholder' signup \
    /usr/bin/python3 "$here/scenarios.py" approval
  run_step database 'Create a MariaDB database and enforce the one-database plan limit' 'client_login approval' \
    /usr/bin/python3 "$here/scenarios.py" database
  run_step jailed_ssh 'Verify key authorization, jailed access, and revocation' 'client_login approval' \
    /usr/bin/python3 "$here/scenarios.py" jailed-ssh
  run_step security 'No listener on TCP 8090 or phpMyAdmin on the admin domain' install security_checks
  run_step unsigned_update 'Updater refuses unsigned media by default' install unsigned_update
  run_step update 'Update from release N to N+1' install update_release
  run_step broken 'Release N+2 fails its health check and rolls back to N+1' update broken_update
  run_step rollback 'Explicit rollback restores release N' update manual_rollback

  if [[ -f /var/log/lpanel/install.log ]]; then
    sed -E '/^[[:space:]]*Admin password[[:space:]]/d' /var/log/lpanel/install.log >"$log_dir/installer.log"
  fi
  run_step purge 'Purge uninstall leaves no LPanel state' rollback purge_uninstall
  journalctl -b --no-pager -n 300 -u lpanel-api -u lpanel-agent -u nginx -u mariadb \
    >"$log_dir/systemd.log" 2>&1 || true
  if [[ -f /var/log/letsencrypt/letsencrypt.log ]]; then
    cp /var/log/letsencrypt/letsencrypt.log "$log_dir/certbot.log"
  fi
  printf '\nSummary: %s PASS, %s FAIL, %s SKIP\n' "$successes" "$failures" "$skipped"
  (( failures == 0 && skipped == 0 ))
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
