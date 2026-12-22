#!/usr/bin/env bash
# Exercise panel activation and rollback with real SQLite and mount namespaces denied.
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
test_root="$(mktemp -d)"
trap 'rm -rf -- "$test_root"' EXIT
export ACTIVATION_TEST_ROOT="$test_root"
ACTIVATION_TEST_PYTHON="${ACTIVATION_TEST_PYTHON:-$(command -v python3)}"
export ACTIVATION_TEST_PYTHON
export PATH="$test_root/bin:$PATH"
prefix="$test_root/opt"
old="$prefix/releases/1.2.3"
new="$prefix/releases/1.2.4"
state="$test_root/var/lpanel-agent"
db="$test_root/var/lpanel/panel.db"
mkdir -p "$test_root"/{bin,etc/nginx/conf.d,etc/nginx/lpanel,etc/postfix,run,systemd,active,enabled,enabled-runtime,usr/local/bin,usr/local/sbin,var/lpanel,protected}
install -d -m 0755 "$test_root/acme-fs" "$test_root/acme-fs/var" "$test_root/acme-fs/var/lib"
fingerprint="$(printf '%064d' 0)"
cat >"$test_root/etc/lpanel.conf" <<EOF
LPANEL_ROLE=panel
LPANEL_DB_URL="sqlite:///$db"
LPANEL_SERVER_FINGERPRINT=$fingerprint
LPANEL_PANEL_DOMAIN=panel.example.test
LPANEL_MAIL_HOST=mail.example.test
LPANEL_LANDING_DOMAIN=example.test
LPANEL_DNS_ENABLED=false
EOF
printf 'events {}\nhttp {}\n' >"$test_root/etc/nginx/nginx.conf"
printf 'myhostname = mail.example.test\n' >"$test_root/etc/postfix/main.cf"
cp "$test_root/etc/postfix/main.cf" "$test_root/postfix.live"
printf '1\n' >"$test_root/postfix.generation"
printf '# Postfix test configuration\n' >"$test_root/etc/postfix/master.cf"
printf '104.16.0.0/13\n2606:4700::/32\n' >"$test_root/var/lpanel/cloudflare-ips.txt"

for release in "$old" "$new"; do
  mkdir -p "$release"/{bin,api/wheels,web/admin,web/panel,web/landing,scripts,packaging/systemd/panel,venv/bin}
  touch "$release"/{bin/uv,web/admin/index.html,web/panel/index.html,web/landing/index.html,scripts/lpanel-update}
  printf '#!/usr/bin/env bash\n[[ "$1" == retire-firewall || "$1" == restore-firewall || "$1" == ssh-component-release ]]\n' >"$release/bin/lpanel-agent"
  chmod +x "$release/bin/lpanel-agent"
  printf '%s\n' "${release##*/}" >"$release/VERSION"
  printf '1\n' >"$release/SCHEMA"
  mkdir -p "$release/packaging/systemd/panel/nginx.service.d"
  cp -a "$ROOT/packaging/activation" "$release/packaging/"
  cp "$ROOT/packaging/systemd/panel/"lpanel-{agent,api,phpmyadmin-storage,phpmyadmin-storage-rollback}.service "$release/packaging/systemd/panel/"
  sed -e "s|/usr/local/|$test_root/usr/local/|" -e "s|/var/lib/lpanel-agent|$state|" \
      -e '/^\(Wants\|After\)=lpanel-waf-audit\.service$/d' \
      "$ROOT/packaging/systemd/panel/nginx.service.d/50-lpanel-probe.conf" \
      >"$release/packaging/systemd/panel/nginx.service.d/50-lpanel-probe.conf"
  sed -e "s|^PREFIX=.*|PREFIX=$prefix|" \
      -e "s|^ETC=.*|ETC=$test_root/etc|" \
      -e "s|^APT_CONF_DIR=.*|APT_CONF_DIR=$test_root/etc/apt/apt.conf.d|" \
      -e "s|^PHP_DIR=.*|PHP_DIR=$test_root/etc/php|" \
      -e "s|^PHP_FPM_BIN_DIR=.*|PHP_FPM_BIN_DIR=$test_root/bin|" \
      -e "s|^DNS_DIRECTORY=.*|DNS_DIRECTORY=$test_root/etc/powerdns/lpanel|" \
      -e "s|^WAF_DIRECTORY=.*|WAF_DIRECTORY=$test_root/etc/nginx/lpanel|" \
      -e "s|^SYSTEMD_RUNTIME_DIR=.*|SYSTEMD_RUNTIME_DIR=$test_root/run/systemd/system|" \
      -e "s|^TERMINAL_SOCKET=.*|TERMINAL_SOCKET=$test_root/run/terminal.sock|" \
      -e "s|/etc/postfix/lpanel-submission-active|$test_root/etc/postfix/lpanel-submission-active|g" \
      -e "s|/etc/systemd/system|$test_root/systemd|g" \
      -e "s|/usr/local/|$test_root/usr/local/|g" \
      -e "s|/usr/bin/unzip|$test_root/bin/unzip|g" \
      -e "s|/usr/sbin/nft|$test_root/bin/nft|g" \
      -e "s|/var/cache/lpanel/uv|$test_root/cache/uv|g" \
      -e "s|/usr/bin/git|$test_root/bin/git|g" \
      -e '/^\[\[ \$EUID -eq 0 \]\]/d' \
      "$ROOT/scripts/lpanel-activate" >"$release/scripts/lpanel-activate"
  sed -e "s|^PREFIX=.*|PREFIX=$prefix|" \
      -e "s|^ETC=.*|ETC=$test_root/etc|" \
      -e "s|^VAR=.*|VAR=$test_root/var/lpanel|" \
      -e "s|/etc/systemd/system|$test_root/systemd|g" \
      -e "s|^LOCK=.*|LOCK=$test_root/run/update.lock|" \
      -e "s|^UNINSTALL_STATE=.*|UNINSTALL_STATE=$test_root/var/lpanel-uninstall|" \
      -e '/^\[\[ \$EUID -eq 0 \]\]/d' \
      "$ROOT/scripts/lpanel-update" >"$release/scripts/lpanel-update"
  sed -e "s|^AGENT_STATE=.*|AGENT_STATE=$state|" \
      -e "s|/etc/nginx/lpanel/sites|$test_root/etc/nginx/lpanel/sites|" \
      -e "s|/etc/php|$test_root/etc/php|" \
      -e "s|/etc/systemd/system|$test_root/systemd|" \
      "$ROOT/scripts/lpanel-update-lock" >"$release/scripts/lpanel-update-lock"
  sed -e 's/time.time(), dev)/float(os.environ["ACTIVATION_TEST_TIME"]) + int(Path(token).with_name("clock-step").exists()) * 7200, dev)/' \
    "$ROOT/scripts/lpanel-update-license" >"$release/scripts/lpanel-update-license"
  cat >"$release/venv/bin/lpanel" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
[[ "$1" == db ]]
schema="$(<"${0%/*}/../../SCHEMA")"
if [[ "$2" == heads ]]; then echo "$schema"; exit; fi
python3 - "${LPANEL_DB_URL#sqlite:///}" "$2" "$schema" <<'PY'
import sqlite3
import sys

with sqlite3.connect(sys.argv[1]) as db:
    if sys.argv[2] == "current":
        print(db.execute("PRAGMA user_version").fetchone()[0])
    else:
        assert sys.argv[2] == "migrate"
        db.execute("CREATE TABLE IF NOT EXISTS version (name TEXT)")
        db.execute("UPDATE version SET name = 'after update'")
        db.execute(f"PRAGMA user_version = {int(sys.argv[3])}")
PY
[[ "$2" == migrate ]] || exit 0
if [[ -f "$ACTIVATION_TEST_ROOT/expire-during-migration" ]]; then
  touch "$ACTIVATION_TEST_ROOT/etc/clock-step"
fi
if [[ -f "$ACTIVATION_TEST_ROOT/refuse-during-migration" ]]; then
  (
    flock -n 5
    printf '{"state":"restricted","code":"suspended"}\n' >"$ACTIVATION_TEST_ROOT/etc/license-status.json.new"
    mv -T "$ACTIVATION_TEST_ROOT/etc/license-status.json.new" "$ACTIVATION_TEST_ROOT/etc/license-status.json"
  ) 5<"$ACTIVATION_TEST_ROOT/var/lpanel-agent/license"
fi
STUB
  sed -e "s|^PREFIX=.*|PREFIX=$prefix|" \
      -e "s|^ETC=.*|ETC=$test_root/etc|" \
      -e "s|/etc/nginx/|$test_root/etc/nginx/|g" \
      -e "s|^POSTFIX_DIR=.*|POSTFIX_DIR=$test_root/etc/postfix|" \
      -e "s|/run/lpanel-nginx|$test_root/run/lpanel-nginx|g" \
      -e "s|^NGINX_ACCOUNT_DIR=.*|NGINX_ACCOUNT_DIR=$test_root/etc|" \
      -e "s|/etc/systemd/system|$test_root/systemd|g" \
      -e "s|/var/log/nginx|$test_root/nginx-log|g" \
      -e "s|/var/lib/lpanel/|$test_root/var/lpanel/|g" \
      -e "s|^UNINSTALL_STATE=.*|UNINSTALL_STATE=$test_root/var/lpanel-uninstall|" \
      -e "s|^ACME_ROOT=.*|ACME_ROOT=$test_root/acme-fs/var/lib/lpanel-acme|" \
      -e "s|^LE=.*|LE=$test_root/letsencrypt/live|" \
      -e "s|^PREFIX=.*|PREFIX=$prefix|" \
      -e '/^    nginx_render_journal commit-deferred$/i\    if [[ -f "$ACTIVATION_TEST_ROOT/crash-before-firewall-commit" ]]; then kill -KILL "$PPID"; exit 42; fi' \
      -e '/^    nginx_render_journal commit-deferred$/a\    if [[ -f "$ACTIVATION_TEST_ROOT/crash-after-firewall-commit" ]]; then kill -KILL "$PPID"; exit 42; fi\n    if [[ -f "$ACTIVATION_TEST_ROOT/fail-commit-exit" ]]; then exit 42; fi' \
      -e '/^\[\[ \$EUID -eq 0 \]\]/d' \
      "$ROOT/scripts/lpanel-system" >"$release/scripts/lpanel-system"
  chmod +x "$release/venv/bin/lpanel" "$release/scripts/"lpanel-{activate,system,update}
done
install -m 0755 /dev/null "$test_root/bin/nft"
sed -i '/^# lpanel-panel-firewall-v1$/d; /lpanel-panel-firewall.service$/d' "$old/packaging/systemd/panel/lpanel-agent.service"
mkdir -p "$test_root/etc/apt/apt.conf.d"
cp "$ROOT/packaging/apt-php-fpm.conf" "$new/packaging/"
cp "$ROOT/packaging/systemd/panel/"lpanel-php-fpm{-refresh,@}.service "$new/packaging/systemd/panel/"
cp "$ROOT/packaging/systemd/panel/lpanel-panel-firewall.service" "$new/packaging/systemd/panel/"
cp "$ROOT/packaging/systemd/panel/lpanel-phpmyadmin-exchange.socket" "$new/packaging/systemd/panel/"
cp "$ROOT/packaging/systemd/panel/"lpanel-ssh{.slice,.socket,@.service,-verify.socket} "$new/packaging/systemd/panel/"
cp -a "$ROOT/packaging/ssh" "$new/packaging/"
sed -i 's/ lpanel-terminal\.socket//g' "$old/packaging/systemd/panel/lpanel-api.service" \
  "$new/packaging/systemd/panel/lpanel-api.service"
sed -i '/^Requires=lpanel-phpmyadmin-exchange.socket$/d; /^Sockets=lpanel-phpmyadmin-exchange.socket$/d' \
  "$old/packaging/systemd/panel/lpanel-api.service"
cp "$ROOT/packaging/"{hosted-suspension-format-v1,laravel-queue-unit-v1,hosted-runtime-unit-v1,hosted-domain-pointers-v1} "$new/packaging/"
ln -s "$old" "$prefix/current"
cp "$old/packaging/systemd/panel/"*.service "$test_root/systemd/"
touch "$test_root/active/"lpanel-{agent,api}.service "$test_root/enabled/lpanel-agent.service"

mkdir -p "$old/packaging/license-keys" "$new/packaging/license-keys"
openssl genpkey -algorithm ED25519 -out "$test_root/signing.pem"
openssl pkey -in "$test_root/signing.pem" -pubout -out "$old/packaging/license-keys/test.pem"
cp "$old/packaging/license-keys/test.pem" "$new/packaging/license-keys/"
encode_jws() { base64 -w0 | tr '+/' '-_' | tr -d '='; }
issued="$(date +%s)"
export ACTIVATION_TEST_TIME="$issued"
header="$(printf '{"alg":"EdDSA","kid":"test"}' | encode_jws)"
claims="$(jq -nc --arg fp "$fingerprint" --argjson iat "$issued" --argjson exp "$((issued + 3600))" \
  '{iss:"https://account.example.test",sub:"test",plan:"lifetime",max_servers:null,status:"active",fp:$fp,iat:$iat,exp:$exp}')"
printf '%s.%s' "$header" "$(printf '%s' "$claims" | encode_jws)" >"$test_root/message"
signature="$(openssl pkeyutl -sign -rawin -inkey "$test_root/signing.pem" -in "$test_root/message" | encode_jws)"
printf '%s.%s\n' "$(cat "$test_root/message")" "$signature" >"$test_root/etc/license.token"

cat >"$test_root/bin/apt-get" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >>"$ACTIVATION_TEST_ROOT/apt.calls"
case "$*" in
  'update'|'update -qq') ;;
  'install -y --no-install-recommends git')
    install -m 0755 /dev/null "$ACTIVATION_TEST_ROOT/bin/git" ;;
  'install -y -qq --no-install-recommends unzip')
    install -m 0755 /dev/null "$ACTIVATION_TEST_ROOT/bin/unzip" ;;
  *) exit 1 ;;
esac
STUB
chmod +x "$test_root/bin/apt-get"
cat >"$test_root/bin/runuser" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
[[ "$1 $2 $3" == '-u lpanel --' ]]
[[ ! -e /proc/self/fd/8 && ! -e /proc/self/fd/9 ]]
[[ ! -v LPANEL_ACTIVATION_RESULT ]]
shift 3
if [[ ( -f "$ACTIVATION_TEST_ROOT/fail-db-restore-sync" ||
        -f "$ACTIVATION_TEST_ROOT/fail-db-restore-recovery" ||
        -f "$ACTIVATION_TEST_ROOT/fail-db-sidecar-cleanup" ) && "$3" == -c &&
      "$4" == *'os.replace(replacement, target)'* ]]; then
  exec /usr/bin/python3 -I -c '
import errno
import os
from pathlib import Path
import stat
import sys

script = sys.argv.pop(1)
db = Path(sys.argv[1])
root = Path(os.environ["ACTIVATION_TEST_ROOT"])
wal = db.with_name(db.name + "-wal")
shm = db.with_name(db.name + "-shm")
shm.write_bytes(b"original shared memory")
original = db.read_bytes()
fsync = os.fsync

def fail_directory_sync_once(fd):
    if stat.S_ISDIR(os.fstat(fd).st_mode) and db.read_bytes() != original:
        if (root / "fail-db-restore-recovery").exists():
            def fail_recovery_sync(fd):
                raise OSError(errno.EIO, "injected SQLite recovery sync failure")

            os.fsync = fail_recovery_sync
        else:
            os.fsync = fsync
        raise OSError(errno.EIO, "injected SQLite restore sync failure")
    fsync(fd)

if (root / "fail-db-sidecar-cleanup").exists():
    wal.write_bytes(b"original WAL")
    unlink = Path.unlink

    def fail_shm_unlink(path, *args, **kwargs):
        if path == shm:
            assert not wal.exists() and db.read_bytes() == original
            raise OSError(errno.EIO, "injected SQLite sidecar cleanup failure")
        return unlink(path, *args, **kwargs)

    Path.unlink = fail_shm_unlink
else:
    os.fsync = fail_directory_sync_once
exec(script)
' "${@:4}"
fi
exec "$@"
STUB
cat >"$test_root/bin/getent" <<'STUB'
#!/usr/bin/env bash
case "$*" in
  '-s files passwd lpanel-nginx')
    [[ -f "$ACTIVATION_TEST_ROOT/worker-created" ]] || exit 2
    printf 'lpanel-nginx:x:1977:33::/nonexistent:/usr/sbin/nologin\n' ;;
  'group www-data') printf 'www-data:x:33:\n' ;;
  'group lpanel-proxy') [[ -f "$ACTIVATION_TEST_ROOT/proxy-group" ]] ;;
  '-s files group lpanel-pma') [[ -f "$ACTIVATION_TEST_ROOT/pma-group" ]] ;;
  *) exit 1 ;;
esac
STUB
cat >"$test_root/bin/groupadd" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
case "$*" in
  '--system lpanel-proxy') group=proxy ;;
  '--system lpanel-pma') group=pma ;;
  *) exit 1 ;;
esac
[[ ! -e "$ACTIVATION_TEST_ROOT/$group-group" ]]
touch "$ACTIVATION_TEST_ROOT/$group-group"
STUB
cat >"$test_root/bin/id" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
[[ "$*" == '-nG lpanel-nginx' ]]
if [[ -f "$ACTIVATION_TEST_ROOT/proxy-member" ]]; then
  printf 'www-data lpanel-proxy\n'
else
  printf 'www-data\n'
fi
STUB
cat >"$test_root/bin/useradd" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
[[ "$*" == '--system --no-create-home --gid www-data --home-dir /nonexistent --shell /usr/sbin/nologin lpanel-nginx' ]]
touch "$ACTIVATION_TEST_ROOT/worker-created" "$ACTIVATION_TEST_ROOT/etc/group"
STUB
cat >"$test_root/bin/usermod" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
[[ "$*" == '-a -G lpanel-proxy lpanel-nginx' && -f "$ACTIVATION_TEST_ROOT/proxy-group" ]]
journal="$ACTIVATION_TEST_ROOT/var/lpanel-agent/transactions/system-nginx.restart"
[[ ! -e "$ACTIVATION_TEST_ROOT/proxy-member" && "$(<"$journal/proxy-membership")" == absent ]]
touch "$ACTIVATION_TEST_ROOT/proxy-member"
STUB
cat >"$test_root/bin/gpasswd" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
[[ "$*" == '-d lpanel-nginx lpanel-proxy' ]]
rm "$ACTIVATION_TEST_ROOT/proxy-member"
STUB
cat >"$test_root/bin/systemctl" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >>"$ACTIVATION_TEST_ROOT/systemctl.calls"
guard="$ACTIVATION_TEST_ROOT/systemd/lpanel-api.service.d/50-lpanel-db-rollback.conf"
loaded_guard="$ACTIVATION_TEST_ROOT/api-loaded-guard"
case "$*" in
  'show --property=MemoryAccounting --value -- '*'.slice') printf 'yes\n' ;;
  'set-property --runtime -- '*'.slice MemoryAccounting=yes')
    slice="$4"
    grep -Fxq 'SocketBindDeny=tcp:21' "$ACTIVATION_TEST_ROOT/systemd/$slice.d/50-lpanel-ftp-bind.conf"
    grep -Fxq 'SocketBindDeny=tcp:50000-50127' "$ACTIVATION_TEST_ROOT/systemd/$slice.d/50-lpanel-ftp-bind.conf" ;;
  'show --property=TimeoutStopUSec,KillMode,SendSIGKILL,FinalKillSignal -- php'*-fpm.service)
    unit="${!#}"
    if [[ -f "$ACTIVATION_TEST_ROOT/refuse-php-stop-policy" ]]; then
      printf 'TimeoutStopUSec=90s\nKillMode=control-group\nSendSIGKILL=yes\nFinalKillSignal=9\n'
    else
      awk -F= '
        $1 == "TimeoutStopSec" { print "TimeoutStopUSec=" $2 }
        $1 == "FinalKillSignal" && $2 == "SIGKILL" { print "FinalKillSignal=9" }
        $1 == "KillMode" || $1 == "SendSIGKILL" { print }
      ' "$ACTIVATION_TEST_ROOT/systemd/$unit.d/50-lpanel.conf"
    fi ;;
  'show --property=MainPID,ActiveState,SubState lpanel-api.service')
    if [[ -f "$ACTIVATION_TEST_ROOT/active/lpanel-api.service" ]]; then
      printf 'MainPID=42\nActiveState=active\nSubState=running\n'
    else
      printf 'MainPID=0\nActiveState=failed\nSubState=failed\nExecMainStatus=203\n'
    fi ;;
  'show --property=Type --value postfix.service')
    if [[ -f "$ACTIVATION_TEST_ROOT/postfix-wrapper" ]]; then
      printf 'oneshot\n'
    else
      printf 'forking\n'
    fi ;;
  'show --property=InvocationID --value postfix.service'|'show --property=InvocationID --value postfix@-.service')
    printf '%032x\n' "$(<"$ACTIVATION_TEST_ROOT/postfix.generation")" ;;
  'is-active --quiet postfix.service'|'is-active --quiet postfix@-.service') : ;;
  'restart postfix.service'|'restart postfix@-.service')
    config="$ACTIVATION_TEST_ROOT/etc/postfix/main.cf"
    [[ -f "$ACTIVATION_TEST_ROOT/var/lpanel-agent/transactions/system-postfix.restart" ]]
    if [[ -f "$ACTIVATION_TEST_ROOT/postfix-wrapper" ]]; then
      [[ "$2" == postfix@-.service ]]
    else
      [[ "$2" == postfix.service ]]
    fi
    if grep -Fxq 'authorized_mailq_users = root' "$config"; then
      if [[ -f "$ACTIVATION_TEST_ROOT/skip-postfix-restart" ]]; then exit 0; fi
      if [[ -f "$ACTIVATION_TEST_ROOT/fail-postfix-restart" ]]; then
        rm -f "$ACTIVATION_TEST_ROOT/postfix.live"
        exit 1
      fi
    elif [[ -f "$ACTIVATION_TEST_ROOT/fail-postfix-rollback" ]]; then
      exit 1
    fi
    printf '%s\n' "$(( $(<"$ACTIVATION_TEST_ROOT/postfix.generation") + 1 ))" \
      >"$ACTIVATION_TEST_ROOT/postfix.generation"
    if [[ -f "$ACTIVATION_TEST_ROOT/revert-postfix-settings" ]]; then
      cp "$ACTIVATION_TEST_ROOT/postfix.original" "$config"
    fi
    if [[ -f "$ACTIVATION_TEST_ROOT/fail-postfix-status" ]] &&
        grep -Fxq 'authorized_mailq_users = root' "$config"; then
      rm -f "$ACTIVATION_TEST_ROOT/postfix.live"
    else
      cp "$config" "$ACTIVATION_TEST_ROOT/postfix.live"
    fi ;;
  'show --property=ActiveState --value nginx') printf 'active\n' ;;
  'show --property=DropInPaths --value lpanel-api.service')
    if [[ -f "$loaded_guard" ]]; then printf '%s\n' "$guard"; fi ;;
  'is-active --quiet nginx'|'stop nginx') ;;
  daemon-reload)
    cleanup="$ACTIVATION_TEST_ROOT/systemd/lpanel-phpmyadmin-cleanup.service"
    if [[ -f "$cleanup" ]]; then
      cp "$cleanup" "$ACTIVATION_TEST_ROOT/loaded-phpmyadmin-cleanup.service"
    fi
    if [[ -f "$guard" ]]; then
      cp "$guard" "$loaded_guard"
    else
      rm -f "$loaded_guard"
    fi
    if [[ -f "$ACTIVATION_TEST_ROOT/fail-daemon-reload" ]] &&
        grep -Fq 'ExecStartPre=' "$ACTIVATION_TEST_ROOT/systemd/nginx.service.d/50-lpanel-probe.conf"; then
      rm "$ACTIVATION_TEST_ROOT/fail-daemon-reload"
      exit 1
    fi ;;
  'start nginx'|'restart nginx')
    "$ACTIVATION_TEST_ROOT/usr/local/sbin/lpanel-system" recover-nginx --boot 7<&- 8<&-
    ;&
  'reload nginx')
    cp "$ACTIVATION_TEST_ROOT/etc/nginx/lpanel/nginx-probe.conf" "$ACTIVATION_TEST_ROOT/served-probe" ;;
  *)
    action="$1"
    shift
    now=0
    enablement=enabled
    while [[ "${1:-}" == -* ]]; do
      case "$1" in
        --now) now=1 ;;
        --runtime) enablement=enabled-runtime ;;
        --) shift; break ;;
      esac
      shift
    done
    for unit in "$@"; do
      [[ "$unit" == *.* ]] || unit="$unit.service"
      file="$ACTIVATION_TEST_ROOT/systemd/$unit"
      active="$ACTIVATION_TEST_ROOT/active/$unit"
      enable_dir="$ACTIVATION_TEST_ROOT/systemd"
      if [[ "$enablement" == enabled-runtime ]]; then enable_dir="$ACTIVATION_TEST_ROOT/run/systemd/system"; fi
      case "$action" in
        list-unit-files)
          if [[ -f "$ACTIVATION_TEST_ROOT/enabled/$unit" ]]; then
            printf '%s enabled enabled\n' "$unit"
          elif [[ -f "$ACTIVATION_TEST_ROOT/enabled-runtime/$unit" ]]; then
            printf '%s enabled-runtime enabled\n' "$unit"
          elif [[ -f "$file" ]]; then
            printf '%s disabled enabled\n' "$unit"
          else
            exit 1
          fi ;;
        list-units)
          if [[ -f "$active" ]]; then printf '%s loaded active running\n' "$unit"; fi ;;
        is-active)
          [[ -f "$active" ]] || exit 3 ;;
        enable)
          [[ -f "$file" ]]
          if [[ "$unit" == lpanel-panel-firewall.service ]]; then
            if grep -Fxq 'WantedBy=sysinit.target' "$file"; then
              directory="$enable_dir/sysinit.target.wants"
            else
              directory="$enable_dir/sysinit.target.requires"
            fi
            mkdir -p -- "$directory"
            ln -sfn -- "$file" "$directory/$unit"
          fi
          touch "$ACTIVATION_TEST_ROOT/$enablement/$unit"
          if [[ $now -eq 1 ]]; then touch "$active"; fi ;;
        disable)
          if [[ "$unit" == lpanel-panel-firewall.service ]]; then
            rm -f -- "$enable_dir"/sysinit.target.{wants,requires}/"$unit"
          fi
          rm -f -- "$ACTIVATION_TEST_ROOT/$enablement/$unit" ;;
        start|restart)
          [[ -f "$file" ]]
          if [[ "$unit" == lpanel-terminal.socket ]]; then
            if [[ "$action" == restart ]]; then rm -f -- "$active"; fi
            if [[ ! -f "$active" ]]; then
              if [[ -e "$ACTIVATION_TEST_ROOT/terminal-inactive" ||
                    ( -e "$ACTIVATION_TEST_ROOT/terminal-fail-rebind" &&
                      -e "$ACTIVATION_TEST_ROOT/terminal-binds" ) ]]; then
                exit 1
              fi
              cat "$ACTIVATION_TEST_ROOT/opt/current/VERSION" >>"$ACTIVATION_TEST_ROOT/terminal-binds"
            fi
          fi
          if [[ "$unit" == lpanel-agent.service ]] &&
              grep -Fxq 'Requires=lpanel-panel-firewall.service' "$file" &&
              [[ ! -f "$ACTIVATION_TEST_ROOT/active/lpanel-panel-firewall.service" ]]; then
            if [[ "$action" == restart ]]; then rm -f -- "$active"; fi
            systemctl start lpanel-panel-firewall.service
          fi
          if [[ "$unit" == lpanel-panel-firewall.service && ! -f "$active" ]]; then
            [[ ! -f "$ACTIVATION_TEST_ROOT/active/lpanel-agent.service" ]]
            [[ -x "$ACTIVATION_TEST_ROOT/opt/firewall-boot/scripts/lpanel-system" ]]
            marker="$ACTIVATION_TEST_ROOT/run/lpanel-firewall-boot-failed"
            touch "$marker"
            if [[ -f "$ACTIVATION_TEST_ROOT/test-firewall-commands" ]]; then
              "$ACTIVATION_TEST_ROOT/opt/firewall-boot/scripts/lpanel-system" restore-panel-firewall 8<&-
            fi
            rm -- "$marker"
          fi
          if [[ "$unit" == lpanel-api.service ]]; then
            version="$(cat "$ACTIVATION_TEST_ROOT/opt/current/VERSION")"
            if [[ -f "$loaded_guard" ]]; then
              permission="$(sed -n 's/^ConditionPathExists=//p' "$loaded_guard")"
              [[ -e "$permission" ]] || continue
              maintenance_env="$(sed -n 's/^EnvironmentFile=//p' "$loaded_guard")"
              grep -Fxq 'LPANEL_MAINTENANCE=1' "$maintenance_env"
              if [[ -f "$ACTIVATION_TEST_ROOT/fail-api-start" ]] &&
                  grep -Fxq "$version" "$ACTIVATION_TEST_ROOT/fail-api-start"; then
                # Type=simple may report start success before ExecStart fails.
                continue
              fi
            fi
            grep -Fxq 'SupplementaryGroups=lpanel-proxy' "$file"
            [[ -f "$ACTIVATION_TEST_ROOT/proxy-group" ]]
            if grep -Fxq 'Sockets=lpanel-phpmyadmin-exchange.socket' "$file"; then
              [[ -f "$ACTIVATION_TEST_ROOT/pma-group" ]]
              [[ -f "$ACTIVATION_TEST_ROOT/systemd/lpanel-phpmyadmin-exchange.socket" ]]
              touch "$ACTIVATION_TEST_ROOT/active/lpanel-phpmyadmin-exchange.socket"
            fi
            if grep -Eq '^Wants=.*\blpanel-terminal\.socket\b' "$file"; then
              systemctl start lpanel-terminal.socket || true
            fi
            if [[ -f "$ACTIVATION_TEST_ROOT/expect-db-absent" ]]; then
              db="$ACTIVATION_TEST_ROOT/var/lpanel/panel.db"
              [[ ! -e "$db" && ! -e "$db-wal" && ! -e "$db-shm" && ! -e "$db-journal" ]]
            fi
            if [[ ! -f "$loaded_guard" && -f "$ACTIVATION_TEST_ROOT/api-writes-on-start" ]] &&
                grep -Fxq "$version" "$ACTIVATION_TEST_ROOT/api-writes-on-start"; then
              python3 - "$ACTIVATION_TEST_ROOT/var/lpanel/panel.db" <<'PY'
import sqlite3
import sys

with sqlite3.connect(sys.argv[1]) as db:
    db.execute("UPDATE version SET name = 'write after API startup'")
PY
              touch "$ACTIVATION_TEST_ROOT/api-write-accepted"
            fi
            if [[ ! -f "$loaded_guard" && -f "$ACTIVATION_TEST_ROOT/fail-api-after-commit" ]] &&
                grep -Fxq "$version" "$ACTIVATION_TEST_ROOT/fail-api-after-commit"; then
              exit 1
            fi
          fi
          touch "$active" ;;
        stop)
          [[ -f "$file" || -f "$active" ]] || exit 5
          if [[ "$unit" == lpanel-panel-firewall.service ]]; then
            [[ ! -e "$ACTIVATION_TEST_ROOT/enabled/$unit" ]]
          fi
          if [[ "$unit" == lpanel-api.service && -f "$ACTIVATION_TEST_ROOT/fail-recovery-stop" &&
                -f "$ACTIVATION_TEST_ROOT/api-write-accepted" &&
                "$(cat "$ACTIVATION_TEST_ROOT/opt/current/VERSION")" == 1.2.3 ]]; then
            exit 1
          fi
          if [[ "$unit" == lpanel-api.service && -f "$ACTIVATION_TEST_ROOT/refuse-during-rollback" ]]; then
            (
              flock -n 5
              printf '{"state":"restricted","code":"suspended"}\n' >"$ACTIVATION_TEST_ROOT/etc/license-status.json.new"
              mv -T "$ACTIVATION_TEST_ROOT/etc/license-status.json.new" "$ACTIVATION_TEST_ROOT/etc/license-status.json"
            ) 5<"$ACTIVATION_TEST_ROOT/var/lpanel-agent/license"
          fi
          if [[ "$unit" == lpanel-api.service ]] &&
              grep -Fxq 'PartOf=lpanel-api.service' "$ACTIVATION_TEST_ROOT/systemd/lpanel-terminal.socket" 2>/dev/null; then
            rm -f -- "$ACTIVATION_TEST_ROOT/active/lpanel-terminal.socket"
          fi
          if [[ "$unit" != lpanel-added.timer || ! -f "$ACTIVATION_TEST_ROOT/stuck-timer" ]]; then
            rm -f -- "$active"
          fi ;;
        *) exit 1 ;;
      esac
    done ;;
esac
STUB
cat >"$test_root/bin/sync" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
if [[ "${!#}" == "$ACTIVATION_TEST_ROOT/var/lpanel-agent/update-backups/.last-switch-db."* &&
      -f "$ACTIVATION_TEST_ROOT/fail-backup-marker" ]]; then
  rm "$ACTIVATION_TEST_ROOT/fail-backup-marker"
  # Model the timer becoming enabled and active before the failed check.
  touch "$ACTIVATION_TEST_ROOT/active/lpanel-added.timer" "$ACTIVATION_TEST_ROOT/enabled-runtime/lpanel-added.timer"
  exit 1
fi
if [[ "${!#}" == "$ACTIVATION_TEST_ROOT/opt" && -f "$ACTIVATION_TEST_ROOT/fail-final-link-sync" ]]; then
  # Inject the first sync after the previous link changes.
  if [[ "$(readlink "$ACTIVATION_TEST_ROOT/opt/previous")" == "$ACTIVATION_TEST_ROOT/opt/releases/1.2.3" ]]; then
    rm "$ACTIVATION_TEST_ROOT/fail-final-link-sync"
    systemctl start lpanel-api
    if [[ -e "$ACTIVATION_TEST_ROOT/api-loaded-guard" &&
          ! -e "$ACTIVATION_TEST_ROOT/api-write-accepted" ]]; then
      touch "$ACTIVATION_TEST_ROOT/api-was-quiesced"
    fi
    exit 1
  fi
fi
if [[ "${!#}" == "$ACTIVATION_TEST_ROOT/opt" && -f "$ACTIVATION_TEST_ROOT/fail-restore-link-sync" &&
      "$(readlink "$ACTIVATION_TEST_ROOT/opt/previous")" == "$ACTIVATION_TEST_ROOT/opt/releases/1.2.4" ]]; then
  rm "$ACTIVATION_TEST_ROOT/fail-restore-link-sync"
  # An independent systemd start job must also be gated before commit.
  systemctl start lpanel-api
  if [[ -e "$ACTIVATION_TEST_ROOT/api-loaded-guard" &&
        ! -e "$ACTIVATION_TEST_ROOT/api-write-accepted" ]]; then
    touch "$ACTIVATION_TEST_ROOT/api-was-quiesced"
  fi
  exit 1
fi
exec /usr/bin/sync "$@"
STUB
cat >"$test_root/bin/mv" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
if [[ "$*" == "-T $ACTIVATION_TEST_ROOT/opt/current.new $ACTIVATION_TEST_ROOT/opt/current" &&
      "${ACTIVATION_TEST_EXPECT_LICENSE_LOCK:-}" == yes ]]; then
  if flock -n "$ACTIVATION_TEST_ROOT/var/lpanel-agent/license" true; then
    echo "release switched without the license lock" >&2
    exit 1
  fi
fi
exec /usr/bin/mv "$@"
STUB
cat >"$test_root/bin/curl" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
version="$(cat "$ACTIVATION_TEST_ROOT/opt/current/VERSION")"
case "${!#}" in
  http://localhost/)
    [[ "$*" == *"--unix-socket $ACTIVATION_TEST_ROOT/run/lpanel-nginx/probe.sock"* ]]
    sed -nE 's/^    return 200 ([a-f0-9]{32});$/\1/p' "$ACTIVATION_TEST_ROOT/served-probe" ;;
  http://127.0.0.1:8090/*)
    touch "$ACTIVATION_TEST_ROOT/contacted-tcp-8090"
    exit 1 ;;
  http://localhost/api/health)
    [[ " $* " == *' --unix-socket /run/lpanel-api/proxy.sock '* ]]
    [[ -f "$ACTIVATION_TEST_ROOT/active/lpanel-api.service" ]]
    while [[ "$1" != --dump-header ]]; do shift; done
    : >"$2"
    if [[ -f "$ACTIVATION_TEST_ROOT/api-loaded-guard" ]]; then
      printf 'X-Lpanel-Maintenance: 1\r\n' >"$2"
    fi
    if [[ -f "$ACTIVATION_TEST_ROOT/fail-loopback" ]] &&
        grep -Fxq "$version" "$ACTIVATION_TEST_ROOT/fail-loopback"; then exit 1; fi
    printf '{"status":"ok","version":"%s"}\n' "$version" ;;
  https://panel.example.test/api/health)
    [[ -f "$ACTIVATION_TEST_ROOT/active/lpanel-api.service" ]]
    [[ "$*" == *'--resolve panel.example.test:443:127.0.0.1'* ]]
    [[ "$*" == *'--header Host: panel.example.test'* ]]
    cmp "$ACTIVATION_TEST_ROOT/etc/nginx/lpanel/nginx-probe.conf" "$ACTIVATION_TEST_ROOT/served-probe"
    grep -Fxq '        proxy_pass http://unix:/run/lpanel-api/proxy.sock:;' \
      "$ACTIVATION_TEST_ROOT/etc/nginx/conf.d/lpanel-panel.conf"
    if [[ -f "$ACTIVATION_TEST_ROOT/fail-proxy" ]] &&
        grep -Fxq "$version" "$ACTIVATION_TEST_ROOT/fail-proxy"; then
      printf '<html>Bad Gateway</html>\n502'
    else
      printf '{"status":"ok","version":"%s"}\n200' "$version"
    fi ;;
  *) exit 1 ;;
esac
STUB
cat >"$test_root/bin/postconf" <<'STUB'
#!/usr/bin/env bash
[[ "$*" == '-h smtpd_tls_cert_file' ]]
printf '/etc/ssl/certs/ssl-cert-snakeoil.pem\n'
STUB
cat >"$test_root/bin/sleep" <<'STUB'
#!/usr/bin/env bash
if [[ "$*" == 1 ]]; then exit 0; fi
exec /bin/sleep "$@"
STUB
cat >"$test_root/bin/python3" <<'STUB'
#!/usr/bin/env bash
if [[ $# == 6 && "$1" == -I && "$2" == - && "$4" == "$ACTIVATION_TEST_ROOT/etc/nginx/conf.d" ]]; then
  printf '%s\n' "$*" >>"$ACTIVATION_TEST_ROOT/unshare.calls"
  exec "$ACTIVATION_TEST_PYTHON" -I -c '
import ctypes
import errno
import sys
from types import SimpleNamespace

def deny(flags):
    assert flags == 0x20000
    ctypes.set_errno(errno.EPERM)
    return -1

ctypes.CDLL = lambda *args, **kwargs: SimpleNamespace(unshare=deny, mount=lambda *args: 0)
sys.argv[0] = "-"
exec(compile(sys.stdin.read(), "<nginx mount validation>", "exec"))
' "${@:3}"
fi
exec "$ACTIVATION_TEST_PYTHON" "$@"
STUB
cat >"$test_root/bin/nginx" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
[[ "$*" == '-t -q' || "$*" == '-T -q' ]]
if flock -n "$ACTIVATION_TEST_ROOT/var/lpanel-agent/transactions" true; then
  echo "nginx renderer ran without the configuration lock" >&2
  exit 1
fi
if [[ -f "$ACTIVATION_TEST_ROOT/etc/nginx/lpanel/sites/waf.example.com.conf" &&
      "$(cat "$ACTIVATION_TEST_ROOT/opt/current/VERSION")" == 1.2.3 ]]; then
  [[ ! -L "$ACTIVATION_TEST_ROOT/etc/nginx/lpanel/waf-enabled" ]]
fi
journal="$ACTIVATION_TEST_ROOT/var/lpanel-agent/transactions/system-nginx.restart"
if [[ -f "$journal/files" && ! -s "$journal/service" ]]; then
  if [[ -f "$ACTIVATION_TEST_ROOT/kill-render" ]]; then
    rm "$ACTIVATION_TEST_ROOT/kill-render"
    touch "$ACTIVATION_TEST_ROOT/killed-render"
    kill -KILL "$PPID"
    exit 1
  fi
  if [[ -f "$ACTIVATION_TEST_ROOT/killed-render" && ! -e "$ACTIVATION_TEST_ROOT/recovered-with" ]]; then
    cat "$ACTIVATION_TEST_ROOT/opt/current/VERSION" >"$ACTIVATION_TEST_ROOT/recovered-with"
  fi
fi
if [[ "$*" == '-T -q' ]]; then
  if [[ -f "$ACTIVATION_TEST_ROOT/nginx-lua-enabled" ]]; then
    cat <<'CONF'
# configuration file /etc/nginx/nginx.conf:
include /etc/nginx/modules-enabled/*.conf;
http {
  init_by_lua_block {
    -- A quote " in a line comment cannot consume the next file.
    --[=[
      Another quote ' and a closing brace } in a long comment.
    ]=]
    local example = [[-- not a comment }]]
  }
}
# configuration file /etc/nginx/modules-enabled/50-mod-http-lua.conf:
load_module
  "/custom modules/#enabled/custom_ngx_http_lua_module.so";
CONF
  fi
elif [[ -f "$ACTIVATION_TEST_ROOT/etc/nginx/conf.d/lpanel-panel.conf" ]]; then
  grep -Fxq 'worker_shutdown_timeout 30s;' "$ACTIVATION_TEST_ROOT/etc/nginx/nginx.conf"
fi
printf '%s\n' "$*" >>"$ACTIVATION_TEST_ROOT/nginx.calls"
STUB
cat >"$test_root/bin/postconf" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
config="$ACTIVATION_TEST_ROOT/etc/postfix/main.cf"
if [[ "$1" == -c ]]; then
  config="$2/main.cf"
  [[ -f "$2/master.cf" ]]
  shift 2
fi
case "$*" in
  '-h smtpd_tls_cert_file') printf '/etc/ssl/certs/ssl-cert-snakeoil.pem\n' ;;
  '-xh authorized_mailq_users') sed -n 's/^authorized_mailq_users = //p' "$config" ;;
  '-xh enable_long_queue_ids') sed -n 's/^enable_long_queue_ids = //p' "$config" ;;
  '-e authorized_mailq_users = root enable_long_queue_ids = yes'*)
    [[ "$config" == "$ACTIVATION_TEST_ROOT/etc/postfix/.lpanel-queue."*/main.cf ]]
    printf '%s\n' "${@:2}" >>"$config" ;;
  *) exit 1 ;;
esac
STUB
cat >"$test_root/bin/postfix" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
[[ "$#" == 3 && "$1" == -c && "$2" == "$ACTIVATION_TEST_ROOT/etc/postfix" ]]
case "$3" in
  check)
    if [[ -f "$ACTIVATION_TEST_ROOT/fail-postfix-check" ]] &&
        grep -Fxq 'authorized_mailq_users = root' "$2/main.cf"; then exit 1; fi ;;
  status) [[ -f "$ACTIVATION_TEST_ROOT/postfix.live" ]] ;;
  *) exit 1 ;;
esac
STUB
chmod +x "$test_root/bin/"*

python3 - "$db" <<'PY'
import sqlite3
import sys

with sqlite3.connect(sys.argv[1]) as db:
    db.execute("CREATE TABLE version (name TEXT)")
    db.execute("INSERT INTO version VALUES ('before update')")
    db.execute("PRAGMA user_version = 1")
PY
db_value() {
  python3 - "$1" <<'PY'
import sqlite3
import sys

with sqlite3.connect(sys.argv[1]) as db:
    print(db.execute("SELECT name FROM version").fetchone()[0])
PY
}

activate() { bash "$new/scripts/lpanel-activate" "$@"; }
update() {
  local updater="$test_root/usr/local/sbin/lpanel-update"
  if [[ ! -x "$updater" ]]; then updater="$prefix/current/scripts/lpanel-update"; fi
  "$updater" "$@"
}
activation_result="$test_root/activation-result"
mkdir -m 0700 "$state" "$state/transactions"

if [[ "${1:-}" == --terminal-* ]]; then
  scenario="${1#--terminal-}"
  units="$new/packaging/systemd/panel"
  cp "$ROOT/packaging/systemd/panel/"lpanel-terminal{.socket,@.service,.slice} "$units/"
  cp "$ROOT/packaging/systemd/panel/lpanel-api.service" "$units/"
  case "$scenario" in
    invalid-unit) sed -i '/^ExecStart=/d' "$units/lpanel-terminal@.service" ;;
    inactive) touch "$test_root/terminal-inactive" ;;
    lost-on-api-stop)
      sed -i '/^Description=/a PartOf=lpanel-api.service' "$units/lpanel-terminal.socket" ;;
    replacement-failed)
      old_units="$old/packaging/systemd/panel"
      cp "$units/"lpanel-terminal{.socket,@.service,.slice} "$old_units/"
      sed -i 's/^After=.*/& lpanel-terminal.socket/; s/^Wants=.*/& lpanel-terminal.socket/' "$old_units/lpanel-api.service"
      printf '# Previous listener\n' >>"$old_units/lpanel-terminal.socket"
      cp "$old_units/"lpanel-terminal{.socket,@.service,.slice} "$old_units/lpanel-api.service" "$test_root/systemd/"
      touch "$test_root/active/lpanel-terminal.socket" ;;
    worker-failed) cp "$units/lpanel-ssh.socket" "$test_root/systemd/" ;;
    worker-ready)
      mkdir "$state/ssh"
      touch "$state/ssh/sshd_config"
      install -m 0755 /dev/null "$state/ssh/busybox" ;;
    listener-broken|listener-ready) ;;
    *) exit 1 ;;
  esac
  case "$scenario" in
    listener-ready|worker-ready|worker-failed)
      # Any stop followed by another bind models a failure to start the live listener.
      touch "$test_root/terminal-fail-rebind"
      python3 - "$test_root/run/terminal.sock" "$scenario" <<'PY' &
import socket
import sys

path, scenario = sys.argv[1:]
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
    listener.settimeout(90)
    listener.bind(path)
    listener.listen()
    with listener.accept()[0] as worker:
        worker.settimeout(5)
        assert worker.recv(1) == (b"" if scenario == "listener-ready" else b"\x00")
        if scenario == "worker-ready":
            worker.sendall(b"lpanel-terminal-v1\n")
PY
      terminal_server=$!
      trap 'kill "$terminal_server" 2>/dev/null || true; rm -rf -- "$test_root"' EXIT
      for ((attempt=0; attempt<100; attempt++)); do
        if [[ -S "$test_root/run/terminal.sock" ]]; then break; fi
        sleep 0.01
      done
      [[ -S "$test_root/run/terminal.sock" ]] ;;
  esac
  touch "$test_root/nginx-lua-enabled" "$test_root/proxy-group"
  ln -s "$old/scripts/lpanel-system" "$test_root/usr/local/sbin/lpanel-system"
  "$old/scripts/lpanel-system" render
  output="$test_root/terminal-output"
  if activate "$new" >"$output" 2>&1; then
    [[ "$scenario" == listener-ready || "$scenario" == worker-ready ]] || { cat "$output"; exit 1; }
    [[ "$(readlink "$prefix/current")" == "$new" && "$(db_value "$db")" == 'after update' ]]
    [[ -f "$test_root/active/lpanel-terminal.socket" &&
       "$(cat "$test_root/terminal-binds")" == 1.2.4 ]]
  else
    case "$scenario" in
      invalid-unit|lost-on-api-stop)
        grep -Fq 'web terminal units failed verification or the listener did not start' "$output" ;;
      inactive) grep -Fq 'web terminal listener did not start' "$output" ;;
      listener-broken|replacement-failed) grep -Fq 'web terminal listener probe failed' "$output" ;;
      worker-failed) grep -Fq 'web terminal worker probe failed' "$output" ;;
      *) cat "$output"; exit 1 ;;
    esac
    [[ "$(readlink "$prefix/current")" == "$old" && "$(db_value "$db")" == 'before update' ]]
    [[ ! -e "$test_root/api-loaded-guard" ]]
    if [[ "$scenario" == replacement-failed ]]; then
      [[ -f "$test_root/active/lpanel-terminal.socket" &&
         "$(cat "$test_root/terminal-binds")" == $'1.2.4\n1.2.3' ]]
      cmp "$old_units/lpanel-terminal.socket" "$test_root/systemd/lpanel-terminal.socket"
    else
      [[ ! -e "$test_root/active/lpanel-terminal.socket" &&
         ! -e "$test_root/systemd/lpanel-terminal.socket" &&
         ! -e "$test_root/systemd/lpanel-terminal@.service" &&
         ! -e "$test_root/systemd/lpanel-terminal.slice" ]]
    fi
  fi
  if [[ -n "${terminal_server:-}" ]]; then wait "$terminal_server"; fi
  printf 'Web terminal release scenario passed (%s)\n' "$scenario"
  exit 0
fi

if [[ "${1:-}" == --ssh-* ]]; then
  scenario="${1#--ssh-}"
  socket=lpanel-ssh.socket
  socket_file="$test_root/systemd/$socket"
  mkdir -p "$state/ssh"
  printf 'previous SSH component\n' >"$socket_file"
  touch "$test_root/enabled/$socket"
  if [[ "$scenario" != enabled-stopped ]]; then touch "$test_root/active/$socket"; fi
  printf 'candidate SSH component\n' >>"$new/packaging/systemd/panel/$socket"
  printf '%s\n' "$scenario" >"$test_root/ssh-scenario"
  cat >"$new/bin/lpanel-agent" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
if [[ "$1" == retire-firewall || "$1" == restore-firewall ]]; then exit 0; fi
[[ "$*" == ssh-component-release ]]
root="$ACTIVATION_TEST_ROOT"
state="$root/var/lpanel-agent/ssh"
socket=lpanel-ssh.socket
scenario="$(cat "$root/ssh-scenario")"
[[ "$(cat "$root/opt/current/VERSION")" == 1.2.4 ]]
[[ -f "$root/active/lpanel-api.service" && ! -e "$root/api-loaded-guard" ]]
[[ -f "$root/enabled/$socket" && "$(cat "$root/systemd/$socket")" == 'previous SSH component' ]]
printf '%s\n' "$*" >>"$root/ssh.calls"
case "$scenario" in
  failed)
    [[ -f "$root/active/$socket" ]]
    printf 'Authenticated SSH verification failed. Previous component restored.\n' >"$state/health"
    exit 1 ;;
  enabled-stopped)
    [[ ! -e "$root/active/$socket" ]] ;;
  healthy)
    [[ -f "$root/active/$socket" ]] ;;
  *) exit 1 ;;
esac
printf 'candidate SSH component\n' >"$root/systemd/$socket"
STUB
  chmod +x "$new/bin/lpanel-agent"
  touch "$test_root/nginx-lua-enabled" "$test_root/proxy-group"
  ln -s "$old/scripts/lpanel-system" "$test_root/usr/local/sbin/lpanel-system"
  "$old/scripts/lpanel-system" render
  LPANEL_ACTIVATION_RESULT="$activation_result" activate "$new" >"$test_root/ssh-output" 2>&1 ||
    { cat "$test_root/ssh-output"; exit 1; }
  [[ "$(readlink "$prefix/current")" == "$new" && "$(db_value "$db")" == 'after update' ]]
  [[ "$(cat "$test_root/ssh.calls")" == ssh-component-release ]]
  [[ -f "$test_root/enabled/$socket" ]]
  case "$scenario" in
    failed)
      grep -Fq 'jailed SSH needs attention; the panel release is active' "$test_root/ssh-output"
      grep -Fq 'Previous component restored.' "$state/ssh/health"
      [[ ! -e "$activation_result" && "$(cat "$socket_file")" == 'previous SSH component' ]]
      [[ -f "$test_root/active/$socket" ]] ;;
    enabled-stopped)
      [[ ! -e "$test_root/active/$socket" && ! -e "$state/ssh/health" ]]
      [[ "$(cat "$socket_file")" == 'candidate SSH component' ]] ;;
    healthy)
      [[ -f "$test_root/active/$socket" && ! -e "$state/ssh/health" ]]
      [[ "$(cat "$socket_file")" == 'candidate SSH component' ]] ;;
  esac
  printf 'Jailed SSH release scenario passed (%s)\n' "$scenario"
  exit 0
fi
# A legacy install gets both settings only after a verified service restart.
postfix_main="$test_root/etc/postfix/main.cf"
postfix_backup="$state/transactions/system-postfix.restart"
configure_queue() { "$new/scripts/lpanel-system" update-postfix-queue; }
assert_postfix_restored() {
  cmp "$test_root/postfix.original" "$postfix_main"
  cmp "$test_root/postfix.original" "$test_root/postfix.live"
  [[ "$(stat -c %a "$postfix_main")" == 640 && ! -e "$postfix_backup" ]]
}
chmod 0640 "$postfix_main"
cp "$postfix_main" "$test_root/postfix.original"
for fault in fail-postfix-check fail-postfix-restart skip-postfix-restart fail-postfix-status revert-postfix-settings; do
  touch "$test_root/$fault"
  if configure_queue; then exit 1; fi
  assert_postfix_restored
  rm "$test_root/$fault"
done

# An unsuccessful rollback retains the backup for the next attempt.
touch "$test_root/fail-postfix-status" "$test_root/fail-postfix-rollback"
if configure_queue; then exit 1; fi
cmp "$test_root/postfix.original" "$postfix_backup"
[[ ! -e "$test_root/postfix.live" ]]
if output="$(activate "$new" 2>&1)"; then exit 1; fi
[[ "$output" == *"configuration recovery is pending: $postfix_backup"* ]]
[[ "$(readlink "$state/transactions/system-postfix.candidate")" == "$new/scripts/lpanel-system" ]]
[[ "$output" == *"$new/scripts/lpanel-system update-postfix-queue"* ]]
rm "$test_root/fail-postfix-status" "$test_root/fail-postfix-rollback"

# Debian and Ubuntu releases with a wrapper must restart the instance unit.
touch "$test_root/postfix-wrapper"
configure_queue
grep -Fxq 'restart postfix@-.service' "$test_root/systemctl.calls"
rm "$test_root/postfix-wrapper"
grep -Fxq 'authorized_mailq_users = root' "$postfix_main"
grep -Fxq 'enable_long_queue_ids = yes' "$postfix_main"
grep -Fxq 'myhostname = mail.example.test' "$postfix_main"
cmp "$postfix_main" "$test_root/postfix.live"
[[ ! -e "$postfix_backup" ]]
generation="$(<"$test_root/postfix.generation")"
configure_queue
[[ "$(<"$test_root/postfix.generation")" == "$generation" ]]
# Fresh-install settings use the same stage, backup, and verified apply.
cp "$test_root/postfix.original" "$postfix_main"
cp "$test_root/postfix.original" "$test_root/postfix.live"
touch "$test_root/fail-postfix-restart"
if "$new/scripts/lpanel-system" install-postfix; then exit 1; fi
assert_postfix_restored
rm "$test_root/fail-postfix-restart"
"$new/scripts/lpanel-system" install-postfix
grep -Fxq 'authorized_mailq_users = root' "$postfix_main"
grep -Fxq 'inet_interfaces = loopback-only' "$postfix_main"
cmp "$postfix_main" "$test_root/postfix.live"
[[ ! -e "$postfix_backup" && ! -L "$state/transactions/system-postfix.candidate" ]]
if [[ "${1:-}" == --postfix-queue ]]; then
  echo 'Postfix queue configuration tests passed'
  exit 0
fi
cp "$test_root/postfix.original" "$postfix_main"
cp "$test_root/postfix.original" "$test_root/postfix.live"
rm "$test_root/systemctl.calls"

if [[ "${1:-}" == --firewall-* ]]; then
  touch "$test_root/test-firewall-commands"
  mkdir "$state/firewall"
  touch "$state/firewall/state.json"
  cat >"$new/bin/lpanel-agent" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
case "$1" in
  restore-firewall)
    [[ ! -f "$ACTIVATION_TEST_ROOT/firewall-restore-fails" ]]
    touch "$ACTIVATION_TEST_ROOT/firewall-live" ;;
  retire-firewall)
    [[ "$(cat "$ACTIVATION_TEST_ROOT/opt/current/VERSION")" == 1.2.3 ]]
    touch "$ACTIVATION_TEST_ROOT/firewall-removal-attempted"
    [[ ! -f "$ACTIVATION_TEST_ROOT/firewall-removal-fails" ]]
    rm -f "$ACTIVATION_TEST_ROOT/firewall-live"
    if [[ -f "$ACTIVATION_TEST_ROOT/crash-after-firewall-remove" ]]; then kill -KILL "$PPID"; fi ;;
  *) exit 1 ;;
esac
STUB
  chmod +x "$new/bin/lpanel-agent"
  if [[ "$1" == --firewall-boot-migration ]]; then
    unit=lpanel-panel-firewall.service
    installed="$test_root/systemd/$unit"
    sed 's/^WantedBy=sysinit.target$/RequiredBy=sysinit.target/' \
      "$new/packaging/systemd/panel/$unit" >"$old/packaging/systemd/panel/$unit"
    cp "$old/packaging/systemd/panel/$unit" "$installed"
    cp "$new/packaging/systemd/panel/lpanel-agent.service" "$old/packaging/systemd/panel/"
    sed -i '/^After=lpanel-panel-firewall.service$/a Requires=lpanel-panel-firewall.service' \
      "$old/packaging/systemd/panel/lpanel-agent.service"
    cp "$old/packaging/systemd/panel/lpanel-agent.service" "$test_root/systemd/"
    systemctl enable "$unit"
    systemctl enable --runtime "$unit"
    for directory in "$test_root/systemd" "$test_root/run/systemd/system"; do
      [[ -L "$directory/sysinit.target.requires/$unit" ]]
    done
    printf 'previous rules\n' >"$test_root/firewall-live"
    touch "$test_root/firewall-restore-fails"
    activate "$new" >"$test_root/firewall-boot-migration.log" 2>&1 || {
      cat "$test_root/firewall-boot-migration.log"
      exit 1
    }
    [[ "$(readlink "$test_root/systemd/sysinit.target.wants/$unit")" == "$installed" ]]
    for directory in "$test_root/systemd" "$test_root/run/systemd/system"; do
      [[ ! -L "$directory/sysinit.target.requires/$unit" ]]
    done
    grep -Fq 'firewall boot restore failed; the panel agent will retry' "$test_root/firewall-boot-migration.log"
    [[ -f "$test_root/run/lpanel-firewall-boot-failed" && ! -f "$test_root/active/$unit" ]]
    [[ -f "$test_root/active/lpanel-agent.service" && -f "$test_root/active/lpanel-api.service" ]]
    [[ "$(<"$test_root/firewall-live")" == 'previous rules' ]]
    exit 0
  fi
  if [[ "$1" == --firewall-crash-* ]]; then
    # Simulate an external kill across the nginx journal decision. The stable
    # boot loader is invoked directly before bringing up the stub agent.
    activate "$new"
    phase="${1#--firewall-crash-}"
    touch "$test_root/crash-$phase-firewall-commit"
    if activate --rollback >"$test_root/firewall-crash.log" 2>&1; then exit 1; fi
    rm "$test_root/crash-$phase-firewall-commit"
    journal="$state/transactions/system-nginx.restart"
    [[ "$(readlink "$prefix/current")" == "$old" && -f "$journal/firewall-retirement" ]]
    [[ -f "$test_root/firewall-live" && -f "$test_root/enabled/lpanel-panel-firewall.service" ]]
    rm "$test_root/firewall-live" # kernel state disappears on reboot
    "$prefix/firewall-boot/scripts/lpanel-system" restore-panel-firewall
    if [[ "$phase" == before ]]; then
      [[ ! -s "$journal/decision" && -f "$test_root/firewall-live" ]]
      [[ ! -e "$test_root/firewall-removal-attempted" && -f "$test_root/enabled/lpanel-panel-firewall.service" ]]
    else
      [[ -s "$journal/decision" && ! -e "$test_root/firewall-live" ]]
      [[ -f "$test_root/firewall-removal-attempted" && ! -e "$test_root/enabled/lpanel-panel-firewall.service" ]]
      "$prefix/firewall-boot/scripts/lpanel-system" recover-nginx --boot
      [[ ! -e "$journal" && ! -e "$test_root/systemd/lpanel-panel-firewall.service" ]]
    fi
    exit 0
  fi
  if [[ "$1" == --firewall-downgrade ]]; then
    printf '2\n' >"$new/SCHEMA"
    activate "$new"
    [[ -f "$test_root/firewall-live" ]]
    # A refused switch leaves the existing firewall enforced.
    touch "$test_root/refuse-during-rollback"
    if activate --rollback --restore-db >"$test_root/firewall-refused.log" 2>&1; then exit 1; fi
    [[ ! -e "$test_root/firewall-removal-attempted" && -f "$test_root/firewall-live" ]]
    [[ "$(readlink "$prefix/current")" == "$new" ]]
    rm "$test_root/refuse-during-rollback" "$test_root/etc/license-status.json"

    # Recovery exits with the API guarded when SQLite restoration cannot be verified.
    touch "$test_root/fail-db-restore-recovery"
    if LPANEL_MANAGE_PENDING_UPDATE=1 LPANEL_ACTIVATION_RESULT="$activation_result" \
        activate --rollback --restore-db >"$test_root/firewall-downgrade.log" 2>&1; then exit 1; fi
    grep -Fq 'injected SQLite recovery sync failure' "$test_root/firewall-downgrade.log"
    grep -Fq 'could not verify that the panel database was restored' "$test_root/firewall-downgrade.log"
    [[ "$(readlink "$prefix/current")" == "$new" ]]
    [[ -f "$test_root/firewall-live" && ! -e "$test_root/firewall-removal-attempted" ]]
    [[ -f "$test_root/enabled/lpanel-panel-firewall.service" && -f "$test_root/api-loaded-guard" ]]
    exit 0
  fi
  if [[ "$1" == --firewall-rollback-verified ]]; then
    # The already-installed panel has the API proxy group before nginx renders.
    touch "$test_root/proxy-group"
    ln -s "$old/scripts/lpanel-system" "$test_root/usr/local/sbin/lpanel-system"
    "$old/scripts/lpanel-system" render
  fi
  printf '1.2.4\n' >"$test_root/fail-loopback"
  if [[ "$1" == --firewall-retirement-interrupted ]]; then
    touch "$test_root/crash-after-firewall-remove"
  elif [[ "$1" == --firewall-rollback ]]; then
    touch "$test_root/firewall-removal-fails"
  fi
  if LPANEL_MANAGE_PENDING_UPDATE=1 LPANEL_ACTIVATION_RESULT="$activation_result" \
      activate "$new" >"$test_root/firewall-rollback.log" 2>&1; then
    echo 'activation accepted an unverified firewall removal' >&2
    exit 1
  fi
  grep -Fq 'health check failed for 1.2.4' "$test_root/firewall-rollback.log"
  if [[ "$1" == --firewall-rollback-verified ]]; then
    grep -Fxq 'rolled_back 1.2.3' "$activation_result" || { cat "$test_root/firewall-rollback.log"; exit 1; }
    [[ "$(readlink "$prefix/current")" == "$old" && ! -e "$state/firewall-activation" ]]
    [[ ! -e "$test_root/firewall-live" && ! -e "$test_root/systemd/lpanel-panel-firewall.service" ]]
    exit 0
  fi
  if [[ "$1" == --firewall-rollback ]]; then
    grep -Fq 'could not verify panel firewall retirement after rollback' "$test_root/firewall-rollback.log"
    [[ -f "$test_root/firewall-live" ]]
    rm "$test_root/firewall-removal-fails"
  else
    [[ ! -e "$test_root/firewall-live" ]]
    rm "$test_root/crash-after-firewall-remove"
  fi
  [[ -f "$test_root/firewall-removal-attempted" && -f "$test_root/enabled/lpanel-panel-firewall.service" ]]
  [[ "$(readlink "$prefix/current")" == "$old" && -f "$state/firewall-activation" ]]
  [[ "$(readlink "$prefix/releases/.pending-update")" == "$new" && ! -e "$activation_result" ]]
  "$prefix/firewall-boot/scripts/lpanel-system" restore-panel-firewall
  [[ ! -e "$state/firewall-activation" && ! -e "$test_root/firewall-live" ]]
  [[ ! -e "$test_root/systemd/lpanel-panel-firewall.service" && ! -e "$test_root/enabled/lpanel-panel-firewall.service" ]]
  exit 0
fi

printf 'preserve this file\n' >"$test_root/protected/last-switch-db"
ln -s "$test_root/protected" "$test_root/var/lpanel/backups"
ln -s "$test_root/protected" "$state/update-backups"
if LPANEL_ACTIVATION_RESULT="$activation_result" activate "$new"; then
  echo "activation accepted a symlink at its database backup directory" >&2
  exit 1
fi
[[ ! -e "$activation_result" ]]
rm "$state/update-backups"
if activate --update-lock-held "$new"; then
  echo "activation accepted a missing inherited configuration lock" >&2
  exit 1
fi
touch "$state/transactions/nginx.service.restart"
if activate "$new"; then
  echo "activation accepted a retained restart guard" >&2
  exit 1
fi
rm "$state/transactions/nginx.service.restart"
for php_guard in php8.5.php-package .pending-php.json .pending-php.commit; do
  touch "$state/transactions/$php_guard"
  if output="$(activate "$new" 2>&1)"; then
    echo "activation accepted a retained PHP host transaction" >&2
    exit 1
  fi
  [[ "$output" == *"configuration recovery is pending: $state/transactions/$php_guard"* ]]
  rm "$state/transactions/$php_guard"
done
(
  flock -n 7
  if output="$(activate "$new" 7<&- 2>&1)"; then
    echo "activation acquired the configuration lock during tool publication" >&2
    exit 1
  fi
  [[ "$output" == *"panel configuration is in use"* ]]
) 7<"$state/transactions"
touch "$state/transactions/.pending-tools.json"
if output="$(activate "$new" 2>&1)"; then
  echo "activation accepted pending tool publication recovery" >&2
  exit 1
fi
[[ "$output" == *"configuration recovery is pending: $state/transactions/.pending-tools.json"* ]]
rm "$state/transactions/.pending-tools.json"
[[ ! -e "$test_root/systemctl.calls" && "$(readlink "$prefix/current")" == "$old" ]]

# Direct activation from the installed release must also reject an update
# target that would install an updater without the final license check.
mv -- "$new/scripts/lpanel-update-license" "$test_root/target-license-helper"
if output="$(bash "$old/scripts/lpanel-activate" "$new" 2>&1)"; then
  echo "direct activation accepted a legacy release" >&2
  exit 1
fi
[[ "$output" == *'target release cannot verify the license at the release switch'* ]]
[[ ! -e "$test_root/systemctl.calls" && "$(readlink "$prefix/current")" == "$old" ]]
mv -- "$test_root/target-license-helper" "$new/scripts/lpanel-update-license"

# An in-flight refresh has no refusal file yet. Activation must leave the
# original release and DB in place without restarting the agent mid-refresh.
mkdir -m 0700 "$state/license"
(
  flock -n 5
  result=0
  activate "$new" 5<&- || result=$?
  [[ $result == 11 && ! -s "$test_root/systemctl.calls" ]]
  [[ "$(readlink "$prefix/current")" == "$old" && "$(db_value "$db")" == 'before update' ]]
) 5<"$state/license"

# A refusal before migration leaves the DB and services alone.
printf '{"state":"restricted","code":"suspended"}\n' >"$test_root/etc/license-status.json"
result=0
activate "$new" || result=$?
[[ $result == 11 && ! -s "$test_root/systemctl.calls" ]]
[[ "$(db_value "$db")" == 'before update' ]]
rm "$test_root/etc/license-status.json"

# A unit installation failure restores the previous drop-in without
# touching the running nginx service or starting a render.
unit="$test_root/systemd/nginx.service.d/50-lpanel-probe.conf"
mkdir -p "${unit%/*}"
printf '# existing probe unit\n[Service]\nRuntimeDirectory=lpanel-nginx\n' >"$unit"
cp "$unit" "$test_root/prior-unit"
touch "$test_root/fail-daemon-reload"
if activate "$new"; then exit 1; fi
cmp "$test_root/prior-unit" "$unit"
if grep -Eq '^(start|restart|reload|stop) nginx$' "$test_root/systemctl.calls"; then exit 1; fi
[[ ! -e "$test_root/nginx.calls" && "$(readlink "$prefix/current")" == "$old" ]]
: >"$test_root/systemctl.calls"

# PHP-FPM is inventoried by configuration and executable path. The stub
# executables must never be invoked by activation.
for php in 8.3 8.4; do
  mkdir -p "$test_root/etc/php/$php/fpm"
  printf '#!/bin/false\n' >"$test_root/bin/php-fpm$php"
  chmod +x "$test_root/bin/php-fpm$php"
done
mkdir -p "$test_root/etc/php/8.2/fpm"
php_unit="$test_root/systemd/php8.3-fpm.service.d/50-lpanel.conf"
mkdir -p "${php_unit%/*}"
printf '[Service]\nTimeoutStopSec=90s\n' >"$php_unit"
cp "$php_unit" "$test_root/prior-php-unit"
touch "$test_root/refuse-php-stop-policy"
if activate "$new" >"$test_root/php-failure" 2>&1; then exit 1; fi
grep -Fq 'could not verify PHP-FPM stop policy for 8.3' "$test_root/php-failure"
cmp "$php_unit" "$test_root/prior-php-unit"
[[ "$(readlink "$prefix/current")" == "$old" && "$(db_value "$db")" == 'before update' ]]
rm "$test_root/refuse-php-stop-policy"
: >"$test_root/systemctl.calls"

# Simulate an upgrade from a release that shipped the retired maintenance units.
for retired in lpanel-phpmyadmin-update.{timer,service}; do
  touch "$old/packaging/systemd/panel/$retired" "$test_root/systemd/$retired" "$test_root/active/$retired"
done
touch "$test_root/enabled/lpanel-phpmyadmin-update.timer"

# An automatic update must leave a legacy phpMyAdmin installation and its
# running services alone until nginx has the upload protection dependency.
pma="$prefix/tools/phpmyadmin"
mkdir -p "$pma/5.2.3"
touch "$pma/5.2.3/index.php"
ln -s 5.2.3 "$pma/current"
panel_vhost="$test_root/etc/nginx/conf.d/lpanel-panel.conf"
printf 'fastcgi_pass unix:/run/php/lpanel-pma.sock;\n' >"$test_root/legacy-panel.conf"
cp "$test_root/legacy-panel.conf" "$panel_vhost"
(
  flock -n 8
  if LPANEL_MANAGE_PENDING_UPDATE=1 LPANEL_ACTIVATION_RESULT="$activation_result" \
      activate --update-lock-held "$new"; then
    echo 'activation accepted an installed phpMyAdmin without nginx Lua' >&2
    exit 1
  fi
) 8<"$state/transactions"
grep -Fq 'blocked release switch deferred to preserve phpMyAdmin' "$activation_result"
[[ "$(readlink "$prefix/current")" == "$old" && "$(db_value "$db")" == 'before update' ]]
[[ ! -e "$prefix/releases/.pending-update" && ! -e "$prefix/previous" ]]
[[ ! -s "$test_root/systemctl.calls" && "$(cat "$test_root/nginx.calls")" == '-T -q' ]]
cmp "$test_root/legacy-panel.conf" "$panel_vhost"
rm "$activation_result" "$test_root/nginx.calls"

touch "$test_root/nginx-lua-enabled"
(
  flock -n 8
  ACTIVATION_TEST_EXPECT_LICENSE_LOCK=yes activate --update-lock-held "$new"
) 8<"$state/transactions"
for php in 8.3 8.4; do
  cmp "$ROOT/agent/crates/agent/templates/php-fpm-stop.conf" "$test_root/systemd/php$php-fpm.service.d/50-lpanel.conf"
  grep -Fqx "show --property=TimeoutStopUSec,KillMode,SendSIGKILL,FinalKillSignal -- php$php-fpm.service" "$test_root/systemctl.calls"
done
[[ ! -e "$test_root/systemd/php8.2-fpm.service.d" ]]
assert_retired_phpmyadmin_units() {
  local unit
  for unit in lpanel-phpmyadmin-update.{timer,service}; do
    [[ ! -e "$test_root/systemd/$unit" && ! -e "$test_root/active/$unit" &&
       ! -e "$test_root/enabled/$unit" ]]
  done
}
assert_retired_phpmyadmin_units
[[ "$(grep -E '^stop (-- lpanel-phpmyadmin-update\.(timer|service)|lpanel-api)$' "$test_root/systemctl.calls")" == \
   $'stop -- lpanel-phpmyadmin-update.timer\nstop -- lpanel-phpmyadmin-update.service\nstop lpanel-api\nstop lpanel-api' ]]
flock -n "$state/license" true
marker="$state/update-backups/last-switch-db"
release_marker="$marker-releases"
mapfile -t backup_record <"$release_marker"
backup="${backup_record[0]}"
[[ "$(cat "$marker")" == "$backup" ]]
[[ "${backup_record[1]}" == "$new" && "${backup_record[2]}" == "$old" ]]
[[ "${backup%/*}" == "$state/update-backups" ]]
[[ "$(stat -c '%a' "$state/update-backups" "$marker" "$release_marker" "$backup")" == $'700\n600\n600\n600' ]]
[[ "$(db_value "$backup")" == 'before update' && "$(db_value "$db")" == 'after update' ]]
[[ "$(readlink "$prefix/current")" == "$new" ]]
[[ -d "$test_root/acme-fs/var/lib/lpanel-acme/.well-known/acme-challenge" ]]
[[ "$(wc -l <"$test_root/unshare.calls")" == 1 ]]
[[ "$(cat "$test_root/nginx.calls")" == $'-T -q\n-T -q\n-t -q' ]]
grep -Fq 'access_by_lua_block' "$panel_vhost"
grep -Fq 'fastcgi_pass unix:/run/php/lpanel-pma.sock;' "$panel_vhost"
if grep -Fq 'location @lpanel_phpmyadmin_authorized { return 503; }' "$panel_vhost"; then exit 1; fi
cmp "$unit" "$new/packaging/systemd/panel/nginx.service.d/50-lpanel-probe.conf"
cmp "$test_root/systemd/lpanel-phpmyadmin-storage.service" "$new/packaging/systemd/panel/lpanel-phpmyadmin-storage.service"
cmp "$test_root/systemd/lpanel-phpmyadmin-storage-rollback.service" "$new/packaging/systemd/panel/lpanel-phpmyadmin-storage-rollback.service"
exchange_unit="$test_root/systemd/lpanel-phpmyadmin-exchange.socket"
cmp "$exchange_unit" "$new/packaging/systemd/panel/lpanel-phpmyadmin-exchange.socket"
[[ ! -e "$test_root/systemd/lpanel-ssh.slice" ]]
for setting in 'ListenStream=/run/lpanel-pma/exchange.sock' 'SocketUser=root' 'SocketGroup=lpanel-pma' 'SocketMode=0660'; do
  grep -Fxq "$setting" "$exchange_unit"
done
grep -Fxq 'After=lpanel-phpmyadmin-storage.service' "$test_root/systemd/lpanel-phpmyadmin-storage-rollback.service"
grep -Fxq 'After=network.target mariadb.service lpanel-phpmyadmin-storage.service' "$test_root/systemd/lpanel-agent.service"
grep -Fxq 'Wants=mariadb.service lpanel-phpmyadmin-storage.service' "$test_root/systemd/lpanel-agent.service"
[[ "$(find "${unit%/*}" -maxdepth 1 -type f -printf '%f\n')" == 50-lpanel-probe.conf ]]
[[ "$(grep -E '^(daemon-reload|restart nginx)$' "$test_root/systemctl.calls")" == \
   $'daemon-reload\ndaemon-reload\ndaemon-reload\ndaemon-reload\ndaemon-reload\nrestart nginx\ndaemon-reload' ]]
(
  flock -n 8
  "$test_root/usr/local/sbin/lpanel-system" recover-nginx --boot 8<&-
) 8<"$state/transactions"
grep -Fxq 'worker_shutdown_timeout 30s;' "$test_root/etc/nginx/nginx.conf"
grep -Fxq 'user lpanel-nginx www-data;' "$test_root/etc/nginx/nginx.conf"
[[ -f "$test_root/proxy-member" && ! -e "$state/transactions/system-nginx.restart" ]]
cmp "$test_root/etc/nginx/lpanel/nginx-probe.conf" "$test_root/served-probe"

sites="$test_root/etc/nginx/lpanel/sites"
pools="$test_root/etc/php/8.3/fpm/pool.d"
mkdir -p "$sites" "$pools"
printf 'saved vhost\n' >"$sites/example.com.off"
printf 'suspension page\n' >"$sites/example.com.conf"
cp "$test_root/systemctl.calls" "$test_root/before-rollback.calls"
assert_rollback_blocked() {
  local output
  if output="$(activate --rollback --restore-db 2>&1)"; then
    echo "rollback should have been blocked: $1" >&2
    exit 1
  fi
  [[ "$output" == *"$1"* ]]
  [[ "$(readlink "$prefix/current")" == "$new" && "$(readlink "$prefix/previous")" == "$old" ]]
  [[ "$(db_value "$db")" == 'after update' ]]
  cmp "$test_root/systemctl.calls" "$test_root/before-rollback.calls"
}
assert_rollback_blocked 'cannot restore suspended vhosts'
[[ "$(cat "$sites/example.com.conf")" == 'suspension page' ]]
rm "$sites/example.com.conf"
printf 'saved pool\n' >"$pools/lp-alice.off"
assert_rollback_blocked 'cannot restore suspended PHP-FPM pools'
[[ "$(cat "$pools/lp-alice.off")" == 'saved pool' ]]
rm "$pools/lp-alice.off"
printf '# lpanel-domain-pointers\n' >>"$sites/example.com.off"
assert_rollback_blocked 'Remove parked domains in Sites before switching releases.'
printf 'saved vhost\n' >"$sites/example.com.off"
grep -Fqx 'map $server_name $lpanel_directory_auth_site { default ""; }' \
  "$test_root/etc/nginx/conf.d/lpanel-00-default.conf"
grep -Fqx 'limit_req_zone $lpanel_directory_auth_site_key zone=lpanel_directory_auth_site_ceiling:2m rate=200r/s;' \
  "$test_root/etc/nginx/conf.d/lpanel-00-default.conf"
grep -Fqx 'limit_req_zone $lpanel_directory_auth_source zone=lpanel_directory_auth_source_rate:10m rate=25r/s;' \
  "$test_root/etc/nginx/conf.d/lpanel-00-default.conf"
grep -Fqx 'limit_req_zone $lpanel_directory_auth_site zone=lpanel_directory_auth_site_rate:1m rate=2r/s;' \
  "$test_root/etc/nginx/conf.d/lpanel-00-default.conf"
site_tools="$state/site-tools/alice"
install -d -m 0700 "$state/site-tools" "$site_tools"
site_rules="$site_tools/$(printf '%064d' 0)"
printf '{"protection":[{"path":"/private"}]}\n' >"$site_rules"
chmod 0600 "$site_rules"
assert_rollback_blocked 'target release cannot preserve site tools'
if output="$(update --rollback --restore-db 2>&1)"; then
  echo "updater rolled back to a release that cannot preserve directory protection" >&2
  exit 1
fi
[[ "$output" == *"target release cannot preserve site tools"* ]]
cmp "$test_root/systemctl.calls" "$test_root/before-rollback.calls"
[[ "$(readlink "$prefix/current")" == "$new" && "$(db_value "$db")" == 'after update' ]]
printf '{malformed\n' >"$site_rules"
assert_rollback_blocked 'could not verify saved site tools'
rm "$test_root/nginx-lua-enabled"
printf '{"protection":[{"path":"/private"}]}\n' >"$site_rules"
cp "$ROOT/packaging/site-directory-protection-v1" "$old/packaging/"
assert_rollback_blocked 'release switch deferred to preserve phpMyAdmin'
rm "$old/packaging/site-directory-protection-v1"
printf '{"redirects":[{"path":"/old"}],"protection":[]}\n' >"$site_rules"
assert_rollback_blocked 'Remove redirects, error pages, and directory protection in Site tools'
printf '{"protection":[]}\n' >"$site_rules"
python3 - "$db" <<'PY'
import sqlite3
import sys

with sqlite3.connect(sys.argv[1]) as db:
    db.execute("CREATE TABLE sites (site_tools TEXT)")
    db.execute("INSERT INTO sites VALUES (?)", ('{"redirects":[],"errors":[{"status":404}],"protection":[]}',))
PY
assert_rollback_blocked 'target release cannot preserve site tools'
python3 - "$db" <<'PY'
import sqlite3
import sys

with sqlite3.connect(sys.argv[1]) as db:
    db.execute("DROP TABLE sites")
PY
touch "$test_root/nginx-lua-enabled"

hosted_unit="$test_root/systemd/lpanel-hosted-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.service"
touch "$hosted_unit"
assert_rollback_blocked 'target release is incompatible with hosted runtimes'
if output="$(update --rollback --restore-db 2>&1)"; then
  echo 'updater rolled back to a release without the hosted app launcher' >&2
  exit 1
fi
[[ "$output" == *'target release is incompatible with hosted runtimes'* ]]
cmp "$test_root/systemctl.calls" "$test_root/before-rollback.calls"
rm "$hosted_unit"
mkdir -m 0700 "$state/hosted-runtime"
hosted_record="$state/hosted-runtime/alice-app-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.json"
touch "$hosted_record"
assert_rollback_blocked 'target release is incompatible with hosted runtimes'
rm "$hosted_record"

sed -i '/^# lpanel-account-slices-v1$/d' "$old/scripts/lpanel-activate"
cmp "$new/packaging/apt-php-fpm.conf" "$test_root/etc/apt/apt.conf.d/99-lpanel-php-fpm"
resource_config="$test_root/systemd/lpanel-acct-alice.slice"
printf '# managed-by: lpanel\n[Slice]\nMemoryMax=128M\n' >"$resource_config"
assert_rollback_blocked 'target release is incompatible with account resource slices'
rm "$resource_config"

mv "$marker" "$marker.save"
if activate --rollback --restore-db; then
  echo "rollback accepted a missing protected backup marker" >&2
  exit 1
fi
[[ "$(readlink "$prefix/current")" == "$new" ]]
mv "$marker.save" "$marker"
cp "$marker" "$test_root/expected-marker"
cp "$release_marker" "$test_root/expected-release-marker"
printf '%s\n' "$backup" "$old" "$new" >"$release_marker"
assert_rollback_blocked 'does not identify the current release and requested rollback target'
printf '%s\n' "$backup" >"$release_marker"
assert_rollback_blocked 'does not identify the current release and requested rollback target'
cp "$test_root/expected-release-marker" "$release_marker"
printf '%s\n' "$state/update-backups/panel-mismatched.db" >"$marker"
assert_rollback_blocked 'rollback database pointer does not match the recorded release pair'
cp "$test_root/expected-marker" "$marker"

touch "$test_root/fail-db-restore-sync"
cp "$db" "$test_root/prior-db"
if activate --rollback --restore-db >"$test_root/restore-output" 2>&1; then exit 1; fi
grep -Fq 'injected SQLite restore sync failure' "$test_root/restore-output"
[[ "$(readlink "$prefix/current")" == "$new" && "$(readlink "$prefix/previous")" == "$old" ]]
cmp "$test_root/prior-db" "$db"
[[ "$(cat "$db-shm")" == 'original shared memory' && -f "$test_root/active/lpanel-api.service" ]]
rm "$test_root/fail-db-restore-sync" "$db-shm"

touch "$test_root/fail-db-sidecar-cleanup"
if activate --rollback --restore-db >"$test_root/restore-output" 2>&1; then exit 1; fi
grep -Fq 'injected SQLite sidecar cleanup failure' "$test_root/restore-output"
[[ "$(readlink "$prefix/current")" == "$new" && "$(readlink "$prefix/previous")" == "$old" ]]
cmp "$test_root/prior-db" "$db"
[[ "$(cat "$db-wal")" == 'original WAL' && "$(cat "$db-shm")" == 'original shared memory' ]]
[[ -f "$test_root/active/lpanel-api.service" ]]
cmp "$test_root/expected-marker" "$marker"
cmp "$test_root/expected-release-marker" "$release_marker"
rm "$test_root/fail-db-sidecar-cleanup" "$db-wal" "$db-shm"

touch "$test_root/refuse-during-rollback"
result=0
activate --rollback --restore-db || result=$?
[[ $result == 11 && "$(readlink "$prefix/current")" == "$new" ]]
[[ "$(readlink "$prefix/previous")" == "$old" && "$(db_value "$db")" == 'after update' ]]
rm "$test_root/refuse-during-rollback" "$test_root/etc/license-status.json"
queue_unit="$test_root/systemd/lpanel-queue-test.service"
touch "$queue_unit"
if output="$(activate --rollback --restore-db 2>&1)"; then
  echo "activation rolled back to a release that cannot manage persistent queue workers" >&2
  exit 1
fi
[[ "$output" == *"target release is incompatible with Laravel queue workers"* ]]
rm "$queue_unit"
rm "$old/packaging/systemd/panel/nginx.service.d/50-lpanel-probe.conf"

# A failure at the last pre-commit sync must leave the target API and its
# startup writers stopped, including when an independent start is attempted.
touch "$test_root/fail-restore-link-sync"
printf '1.2.3\n' >"$test_root/api-writes-on-start"
if update --rollback --restore-db >"$test_root/link-output" 2>&1; then exit 1; fi
[[ -f "$test_root/api-was-quiesced" && ! -e "$test_root/api-write-accepted" ]]
[[ "$(readlink "$prefix/current")" == "$new" && "$(readlink "$prefix/previous")" == "$old" ]]
[[ "$(db_value "$db")" == 'after update' && -f "$test_root/active/lpanel-api.service" ]]
[[ ! -e "$prefix/releases/.pending-update" ]]
cmp "$test_root/expected-marker" "$marker"
cmp "$test_root/expected-release-marker" "$release_marker"
rm "$test_root/api-was-quiesced"

# The links and restored DB are prepared, but systemd rejects the target
# start with 203/EXEC after systemctl has reported success. Recover the prior release and DB.
printf '1.2.3\n' >"$test_root/fail-api-start"
if update --rollback --restore-db >"$test_root/start-output" 2>&1; then exit 1; fi
grep -Fq 'rolled back to 1.2.4' "$test_root/start-output"
[[ "$(readlink "$prefix/current")" == "$new" && "$(readlink "$prefix/previous")" == "$old" ]]
[[ "$(db_value "$db")" == 'after update' && -f "$test_root/active/lpanel-api.service" ]]
[[ ! -e "$test_root/api-write-accepted" && ! -e "$test_root/api-loaded-guard" &&
   ! -e "$prefix/releases/.pending-update" ]]
cmp "$test_root/expected-marker" "$marker"
cmp "$test_root/expected-release-marker" "$release_marker"
rm "$test_root/fail-api-start" "$test_root/api-writes-on-start"

# The rollback target predates WAF. Keep both hosted vhosts and audit data
# while withdrawing the link that exposes live WAF fragments to nginx.
cp "$ROOT/packaging/systemd/panel/"lpanel-waf-audit{.service,-retention.service,-retention.timer} "$new/packaging/systemd/panel/"
cp "$new/packaging/systemd/panel/"lpanel-waf-audit{.service,-retention.service,-retention.timer} "$test_root/systemd/"
link="$test_root/etc/nginx/lpanel/waf-enabled"
runtime="$test_root/run/lpanel-waf/sites/fixture"
mkdir -p "$runtime/events"
printf 'modsecurity on;\n' >"$runtime/server.conf"
ln -s /run/lpanel-waf/sites "$link"
cat >"$sites/waf.example.com.conf" <<'CONF'
server {
    server_name waf.example.com;
    include /etc/nginx/lpanel/waf-enabled/fixture/server.con[f];
}
CONF
cp "$sites/waf.example.com.conf" "$test_root/waf-expected-vhost"
sed -e "s|/usr/local/|$test_root/usr/local/|" -e "s|/var/lib/lpanel-agent|$state|" \
    "$ROOT/packaging/systemd/panel/nginx.service.d/50-lpanel-probe.conf" \
    >"$new/packaging/systemd/panel/nginx.service.d/50-lpanel-probe.conf"

# A target startup failure restores the WAF gate and the prior unit set.
printf '1.2.3\n' >"$test_root/fail-api-start"
if update --rollback --restore-db >"$test_root/waf-output" 2>&1; then exit 1; fi
grep -Fq 'rolled back to 1.2.4' "$test_root/waf-output"
[[ "$(readlink "$link")" == /run/lpanel-waf/sites && "$(readlink "$prefix/current")" == "$new" ]]
cmp "$test_root/waf-expected-vhost" "$sites/waf.example.com.conf"
test -f "$test_root/systemd/lpanel-waf-audit.service"
rm "$test_root/fail-api-start"

# An unlimited account kept the legacy pool while the previous release
# lacked account slice support. Its pool remains readable after rollback.
legacy_pool="$pools/lp-alice.conf"
printf '; managed-by: lpanel\n[lp-alice]\n' >"$legacy_pool"
resource_config="$test_root/systemd/lpanel-acct-alice.slice"
printf '# managed-by: lpanel\n[Slice]\nMemoryMax=infinity\nTasksMax=infinity\n' >"$resource_config"

activate --rollback --restore-db
[[ ! -e "$test_root/etc/apt/apt.conf.d/99-lpanel-php-fpm" ]]
grep -Fxq '[lp-alice]' "$legacy_pool"
rm "$legacy_pool" "$resource_config"
[[ ! -L "$link" && -f "$runtime/server.conf" ]]
[[ ! -e "$test_root/systemd/lpanel-waf-audit.service" &&
   ! -e "$test_root/systemd/lpanel-waf-audit-retention.timer" ]]
cmp "$test_root/waf-expected-vhost" "$sites/waf.example.com.conf"
# Simulate reboot with an empty /run and the same preserved hosted vhosts.
rm -rf -- "$test_root/run/lpanel-waf"
flock "$state/transactions" nginx -t -q
rm "$sites/waf.example.com.conf"
sed -i '/^\(Wants\|After\)=lpanel-waf-audit\.service$/d' "$new/packaging/systemd/panel/nginx.service.d/50-lpanel-probe.conf"
rm "$new/packaging/systemd/panel/"lpanel-waf-audit{.service,-retention.service,-retention.timer}
[[ "$(readlink "$prefix/current")" == "$old" && "$(db_value "$db")" == 'before update' ]]
[[ "$(stat -c '%a' "$db")" == 600 ]]
grep -Fxq '[Service]' "$unit"
grep -Fxq 'RuntimeDirectory=lpanel-nginx' "$unit"
grep -Fxq 'RuntimeDirectoryMode=0700' "$unit"
if grep -Eq '^(ExecStartPre|RequiresMountsFor)=|^(Requires|Wants|After)=lpanel-waf-audit\.service$' "$unit"; then exit 1; fi
cp "$new/packaging/systemd/panel/nginx.service.d/50-lpanel-probe.conf" \
   "$old/packaging/systemd/panel/nginx.service.d/"
cp "$marker" "$test_root/expected-marker"
cp "$release_marker" "$test_root/expected-release-marker"
mapfile -t backup_record <"$release_marker"
[[ "$(cat "$marker")" == "${backup_record[0]}" ]]
[[ "${backup_record[1]}" == "$old" && "${backup_record[2]}" == "$new" ]]
[[ "$(db_value "${backup_record[0]}")" == 'after update' ]]
assert_retired_phpmyadmin_units
[[ "$(cat "$test_root/protected/last-switch-db")" == 'preserve this file' ]]
[[ "$(find "$test_root/protected" -mindepth 1 -printf '%f\n')" == last-switch-db ]]
[[ "$(cat "$sites/example.com.off")" == 'saved vhost' ]]

assert_license_denied_at_switch() {
  local result=0
  : >"$test_root/systemctl.calls"
  LPANEL_ACTIVATION_RESULT="$activation_result" activate "$@" || result=$?
  [[ $result == 11 ]]
  [[ "$(cat "$activation_result")" == 'rolled_back 1.2.3' ]]
  [[ "$(readlink "$prefix/current")" == "$old" && "$(readlink "$prefix/previous")" == "$new" ]]
  [[ ! -e "$prefix/current.new" ]]
  cmp "$test_root/expected-marker" "$marker"
  cmp "$test_root/expected-release-marker" "$release_marker"
  grep -Fxq 'stop lpanel-api' "$test_root/systemctl.calls"
  grep -Fxq 'restart lpanel-api.service' "$test_root/systemctl.calls"
  if grep -Eq '^enable --now |^(start|restart|reload|stop) nginx$' "$test_root/systemctl.calls"; then exit 1; fi
  rm "$activation_result"
}

# A refresh that publishes during migration must trigger verified rollback.
touch "$test_root/refuse-during-migration"
assert_license_denied_at_switch "$new"
[[ -f "$test_root/etc/license-status.json" && "$(db_value "$db")" == 'before update' ]]
rm "$test_root/etc/license-status.json"

# A denied switch must restore the original absence before restarting the API.
mv -- "$db" "$db.saved"
touch "$test_root/expect-db-absent"
assert_license_denied_at_switch "$new"
[[ ! -e "$db" && -f "$test_root/etc/license-status.json" ]]
mv -- "$db.saved" "$db"
rm -- "$test_root/expect-db-absent" "$test_root/etc/license-status.json"

# When the restored panel fails its proxy health check, no rollback is verified.
printf '1.2.3\n' >"$test_root/fail-proxy"
result=0
LPANEL_ACTIVATION_RESULT="$activation_result" activate "$new" >"$test_root/license-output" 2>&1 || result=$?
[[ $result == 1 && ! -e "$activation_result" ]]
grep -Fq 'license could not authorize the release switch' "$test_root/license-output"
grep -Fq 'could not verify the restored panel through nginx' "$test_root/license-output"
[[ "$(readlink "$prefix/current")" == "$old" && "$(db_value "$db")" == 'before update' ]]
rm "$test_root/fail-proxy" "$test_root/refuse-during-migration" "$test_root/etc/license-status.json"

# The installer-style invocation also rechecks the clock after migration.
touch "$test_root/expire-during-migration"
assert_license_denied_at_switch --first-install "$new"
[[ -f "$test_root/etc/clock-step" && "$(db_value "$db")" == 'before update' ]]
rm -- "$test_root/expire-during-migration" "$test_root/etc/clock-step"

# A late backup failure must restore the installed unit files, enablement and
# activity even if an introduced timer was activated before the check failed.
new_units="$new/packaging/systemd/panel"
cp "$ROOT/packaging/ftp-bind-policy.conf" "$new/packaging/"
cp "$ROOT/packaging/systemd/panel/"{lpanel-ftp-reserve-ports.service,lpanelftp.slice} "$new_units/"
cp "$ROOT/packaging/systemd/panel/lpanel-renew.timer" "$new_units/lpanel-added.timer"
cp "$ROOT/packaging/systemd/panel/lpanel-renew.service" "$new_units/lpanel-added.service"
printf '# previously installed unit\n' >>"$test_root/systemd/lpanel-api.service"
cp "$test_root/systemd/lpanel-api.service" "$test_root/prior-api-unit"
rm "$test_root/enabled/lpanel-api.service"
touch "$test_root/enabled-runtime/lpanel-api.service"
for scenario in restored stuck; do
  : >"$test_root/systemctl.calls"
  touch "$test_root/fail-backup-marker"
  if [[ "$scenario" == stuck ]]; then touch "$test_root/stuck-timer"; fi
  if LPANEL_ACTIVATION_RESULT="$activation_result" activate "$new" >"$test_root/backup-output" 2>&1; then
    echo 'activation accepted a failed final backup check' >&2
    exit 1
  fi
  [[ "$(readlink "$prefix/current")" == "$old" && "$(readlink "$prefix/previous")" == "$new" ]]
  cmp "$test_root/expected-marker" "$marker"
  cmp "$test_root/expected-release-marker" "$release_marker"
  [[ "$(db_value "$db")" == 'before update' ]]
  cmp "$test_root/prior-api-unit" "$test_root/systemd/lpanel-api.service"
  [[ -f "$test_root/enabled-runtime/lpanel-api.service" && ! -e "$test_root/enabled/lpanel-api.service" ]]
  [[ -f "$test_root/active/lpanel-api.service" ]]
  for slice in system.slice user.slice lpanel.slice; do
    grep -Fxq "set-property --runtime -- $slice MemoryAccounting=yes" "$test_root/systemctl.calls"
    [[ ! -e "$test_root/systemd/$slice.d/50-lpanel-ftp-bind.conf" ]]
  done
  grep -Fxq 'start lpanel-ftp-reserve-ports.service' "$test_root/systemctl.calls"
  [[ ! -e "$test_root/systemd/lpanelftp.slice" && ! -e "$test_root/systemd/lpanel-ftp-reserve-ports.service" ]]
  grep -Fxq 'stop -- lpanel-added.timer' "$test_root/systemctl.calls"
  grep -Fxq 'disable --runtime --no-reload -- lpanel-added.timer' "$test_root/systemctl.calls"
  if grep -Fxq 'enable --now lpanel-added.timer' "$test_root/systemctl.calls"; then
    echo 'activation enabled a new timer before the final backup check' >&2
    exit 1
  fi
  [[ ! -e "$test_root/systemd/lpanel-added.timer" && ! -e "$test_root/systemd/lpanel-added.service" ]]
  [[ ! -e "$test_root/enabled/lpanel-added.timer" && ! -e "$test_root/enabled-runtime/lpanel-added.timer" ]]
  if [[ "$scenario" == restored ]]; then
    [[ ! -e "$test_root/active/lpanel-added.timer" ]]
    [[ "$(cat "$activation_result")" == 'rolled_back 1.2.3' ]]
    rm "$activation_result"
  else
    grep -Fq 'could not verify restored systemd unit lpanel-added.timer' "$test_root/backup-output"
    [[ -f "$test_root/active/lpanel-added.timer" && ! -e "$activation_result" ]]
  fi
done
rm "$new/packaging/ftp-bind-policy.conf" "$new_units/"{lpanel-ftp-reserve-ports.service,lpanelftp.slice}
rm "$test_root/stuck-timer" "$test_root/active/lpanel-added.timer" "$new_units/"lpanel-added.{timer,service}

touch "$test_root/fail-final-link-sync"
printf '1.2.4\n' >"$test_root/api-writes-on-start"
if LPANEL_ACTIVATION_RESULT="$activation_result" activate "$new" >"$test_root/link-output" 2>&1; then exit 1; fi
[[ ! -e "$test_root/fail-final-link-sync" && "$(cat "$activation_result")" == 'rolled_back 1.2.3' ]]
[[ -f "$test_root/api-was-quiesced" && ! -e "$test_root/api-write-accepted" ]]
[[ "$(readlink "$prefix/current")" == "$old" && "$(readlink "$prefix/previous")" == "$new" ]]
cmp "$test_root/expected-marker" "$marker"
cmp "$test_root/expected-release-marker" "$release_marker"
[[ "$(db_value "$db")" == 'before update' ]]
rm "$activation_result" "$test_root/api-was-quiesced" "$test_root/api-writes-on-start"

# Both releases can switch back when the target advertises format support.
printf 'suspension page\n' >"$sites/example.com.conf"
printf 'saved pool\n' >"$pools/lp-alice.off"
activate --rollback
[[ "$(readlink "$prefix/current")" == "$new" && "$(db_value "$db")" == 'before update' ]]
[[ "$(cat "$sites/example.com.conf")" == 'suspension page' && "$(cat "$pools/lp-alice.off")" == 'saved pool' ]]
rm "$sites/example.com.conf" "$pools/lp-alice.off"

# The previous API only serializes English or a missing personal preference.
cp "$old/scripts/lpanel-activate" "$test_root/old-activation-with-locales"
sed -i '/^# lpanel-expanded-locales-v1$/d' "$old/scripts/lpanel-activate"
python3 - "$db" <<'PY'
import sqlite3
import sys

with sqlite3.connect(sys.argv[1]) as db:
    db.execute("CREATE TABLE users (role TEXT, locale TEXT)")
    db.executemany("INSERT INTO users VALUES (?, ?)", [
        ("admin", "fil"), ("client", "es"), ("client", "en"),
        ("client", "en-GB"), ("client", None),
    ])
    db.execute("CREATE TRIGGER reject_locale_reset BEFORE UPDATE OF locale ON users "
               "BEGIN SELECT RAISE(IGNORE); END")
PY
user_locales() {
  python3 - "$db" <<'PY'
import json
import sqlite3
import sys

with sqlite3.connect(sys.argv[1]) as db:
    print(json.dumps(db.execute("SELECT role, locale FROM users ORDER BY rowid").fetchall()))
PY
}
locales_before="$(user_locales)"
if update --rollback >"$test_root/locale-output" 2>&1 ||
   ! grep -Fq 'could not prepare user language preferences' "$test_root/locale-output"; then
  cat "$test_root/locale-output" >&2
  exit 1
fi
[[ "$(readlink "$prefix/current")" == "$new" && "$(user_locales)" == "$locales_before" ]]
python3 - "$db" <<'PY'
import sqlite3
import sys

with sqlite3.connect(sys.argv[1]) as db:
    db.execute("DROP TRIGGER reject_locale_reset")
PY
printf '1.2.3\n' >"$test_root/fail-api-start"
if update --rollback >"$test_root/locale-output" 2>&1; then exit 1; fi
[[ "$(readlink "$prefix/current")" == "$new" && "$(user_locales)" == "$locales_before" ]]
rm "$test_root/fail-api-start"
update --rollback
[[ "$(readlink "$prefix/current")" == "$old" && "$(db_value "$db")" == 'before update' ]]
[[ "$(user_locales)" == '[["admin", null], ["client", null], ["client", "en"], ["client", "en-GB"], ["client", null]]' ]]
cp "$test_root/old-activation-with-locales" "$old/scripts/lpanel-activate"
activate --rollback
[[ "$(readlink "$prefix/current")" == "$new" ]]

# If the renderer dies mid-validation, activation must recover nginx using
# the release that owns the journal before rolling back the release.
touch "$test_root/kill-render"
: >"$test_root/systemctl.calls"
if TMPDIR="$test_root" activate "$old" >"$test_root/kill-output" 2>&1 ||
    [[ ! -f "$test_root/recovered-with" || "$(cat "$test_root/recovered-with")" != 1.2.3 ]]; then
  cat "$test_root/kill-output" >&2
  exit 1
fi
[[ ! -e "$state/transactions/system-nginx.restart" ]]
[[ "$(readlink "$prefix/current")" == "$new" && "$(db_value "$db")" == 'before update' ]]
if grep -Eq '^(start|restart|reload|stop) nginx$' "$test_root/systemctl.calls"; then exit 1; fi
cmp "$test_root/etc/nginx/lpanel/nginx-probe.conf" "$test_root/served-probe"

printf '1.2.3\n' >"$test_root/fail-api-start"
# The loopback API may be healthy while nginx still returns 502.
printf '1.2.4\n' >"$test_root/fail-proxy"
if LPANEL_ACTIVATION_RESULT="$activation_result" activate "$old" >"$test_root/proxy-output" 2>&1; then exit 1; fi
grep -Fq 'could not verify the restored panel through nginx' "$test_root/proxy-output"
[[ "$(readlink "$prefix/current")" == "$new" && ! -e "$activation_result" ]]

# First install has no API unit for systemctl to stop before migration.
rm -f "$test_root/fail-api-start" "$test_root/fail-proxy" "$prefix/current" "$prefix/previous" "$marker" "$release_marker"
rm -f "$test_root/"{systemd,active,enabled,enabled-runtime}/lpanel-{api,agent,panel-firewall}.service
: >"$test_root/systemctl.calls"
rm -f "$db"
cp "$test_root/postfix.original" "$postfix_main"
cp "$test_root/postfix.original" "$test_root/postfix.live"
touch "$test_root/fail-postfix-restart"
if output="$(activate --first-install "$new" 2>&1)"; then exit 1; fi
[[ "$output" == *'could not secure the Postfix queue before activation'* ]]
[[ ! -e "$db" && ! -e "$prefix/current" ]]
assert_postfix_restored
rm "$test_root/fail-postfix-restart"
touch "$test_root/expire-during-migration"
result=0
LPANEL_ACTIVATION_RESULT="$activation_result" activate --first-install "$new" || result=$?
[[ $result == 11 && -f "$test_root/etc/clock-step" ]]
[[ ! -e "$db" && ! -e "$prefix/current" && ! -e "$prefix/current.new" && ! -e "$activation_result" ]]
rm -- "$test_root/expire-during-migration" "$test_root/etc/clock-step"
activate --first-install "$new"
[[ "$(readlink "$prefix/current")" == "$new" && -f "$test_root/active/lpanel-api.service" ]]
cmp "$postfix_main" "$test_root/postfix.live"
grep -Fxq 'enable_long_queue_ids = yes' "$postfix_main"
[[ "$(grep -cFx 'stop lpanel-api' "$test_root/systemctl.calls")" == 1 ]]

# A release without the cleanup command cannot take over until the outgoing
# agent has revoked temporary logins, including during automatic recovery.
cp "$ROOT/packaging/systemd/panel/"lpanel-phpmyadmin-cleanup.{timer,service} "$new_units/"
cat >"$new/bin/lpanel-agent" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
if [[ "$1" == retire-firewall || "$1" == restore-firewall ]]; then exit 0; fi
[[ "$*" == revoke-phpmyadmin-logins ]]
[[ "$(cat "$ACTIVATION_TEST_ROOT/opt/current/VERSION")" == 1.2.4 ]]
[[ ! -e "$ACTIVATION_TEST_ROOT/active/lpanel-api.service" ]]
[[ ! -e "$ACTIVATION_TEST_ROOT/active/lpanel-agent.service" ]]
printf 'revoke phpMyAdmin logins\n' >>"$ACTIVATION_TEST_ROOT/systemctl.calls"
[[ ! -e "$ACTIVATION_TEST_ROOT/fail-login-revocation" ]]
rm -f "$ACTIVATION_TEST_ROOT/temporary-logins"
STUB
chmod +x "$new/bin/lpanel-agent"
cp "$new_units/"lpanel-phpmyadmin-cleanup.{timer,service} "$test_root/systemd/"
touch "$test_root/"{active,enabled}/lpanel-phpmyadmin-cleanup.timer
ln -sfn "$old" "$prefix/previous"
touch "$test_root/"{temporary-logins,fail-login-revocation}
if activate --rollback; then
  echo 'rollback accepted a failed phpMyAdmin revocation' >&2
  exit 1
fi
[[ "$(readlink "$prefix/current")" == "$new" && -f "$test_root/temporary-logins" ]]
[[ -f "$test_root/active/lpanel-agent.service" && -f "$test_root/active/lpanel-api.service" ]]
[[ -f "$test_root/active/lpanel-phpmyadmin-cleanup.timer" ]]
rm "$test_root/fail-login-revocation"
activate --rollback
[[ "$(readlink "$prefix/current")" == "$old" && ! -e "$test_root/temporary-logins" ]]
[[ ! -e "$test_root/active/lpanel-phpmyadmin-cleanup.timer" ]]

# An already enabled expiry timer must pick up the replacement service sandbox.
cleanup=lpanel-phpmyadmin-cleanup.service
cleanup_timer=lpanel-phpmyadmin-cleanup.timer
old_units="$old/packaging/systemd/panel"
sed '/^StateDirectory/d; /^ReadWritePaths=/d' "$new_units/$cleanup" >"$old_units/$cleanup"
cp "$new_units/$cleanup_timer" "$old_units/"
cp "$old_units/"lpanel-phpmyadmin-cleanup.{service,timer} "$test_root/systemd/"
touch "$test_root/"{active,enabled}/"$cleanup_timer"
rm -f "$test_root/loaded-phpmyadmin-cleanup.service"
activate "$new"
cmp "$new_units/$cleanup" "$test_root/systemd/$cleanup"
cmp "$new_units/$cleanup" "$test_root/loaded-phpmyadmin-cleanup.service"
[[ -f "$test_root/active/$cleanup_timer" && -f "$test_root/enabled/$cleanup_timer" ]]
# The previous renderer predates the local WordPress purge listener.
cp "$old/scripts/lpanel-activate" "$test_root/old-activation-with-page-cache"
cp "$old/scripts/lpanel-system" "$test_root/old-renderer-with-page-cache"
sed -i '/^# lpanel-page-cache-renderer-v1$/d' "$old/scripts/lpanel-activate"
sed -i '/^    listen unix:\/run\/lpanel-page-cache.sock;$/d' "$old/scripts/lpanel-system"
activate --rollback
grep -Fxq '    listen unix:/run/lpanel-page-cache.sock;' \
  "$test_root/etc/nginx/conf.d/lpanel-panel.conf"
[[ "$(readlink "$test_root/usr/local/sbin/lpanel-system")" == "$new/scripts/lpanel-system" ]]
cp "$test_root/old-activation-with-page-cache" "$old/scripts/lpanel-activate"
cp "$test_root/old-renderer-with-page-cache" "$old/scripts/lpanel-system"
cmp "$old_units/$cleanup" "$test_root/loaded-phpmyadmin-cleanup.service"
rm "$old_units/$cleanup" "$old_units/$cleanup_timer" "$test_root/systemd/$cleanup" "$test_root/systemd/$cleanup_timer"
rm "$test_root/"{active,enabled}/"$cleanup_timer"

printf '1.2.4\n' >"$test_root/fail-proxy"
touch "$test_root/temporary-logins"
if LPANEL_ACTIVATION_RESULT="$activation_result" activate "$new"; then
  echo 'activation accepted an unreachable upstream' >&2
  exit 1
fi
[[ "$(cat "$activation_result")" == 'rolled_back 1.2.3' ]]
[[ "$(readlink "$prefix/current")" == "$old" && ! -e "$test_root/temporary-logins" ]]

touch "$test_root/"{temporary-logins,fail-login-revocation}
before_recovery="$(sha256sum "$db")"
if LPANEL_ACTIVATION_RESULT="$activation_result" activate "$new"; then
  echo 'activation accepted an unreachable upstream after a failed revocation' >&2
  exit 1
fi
[[ "$(cat "$activation_result")" == 'rolled_back 1.2.3' ]]
[[ "$(readlink "$prefix/current")" == "$old" && "$(sha256sum "$db")" == "$before_recovery" ]]
[[ -f "$test_root/active/lpanel-agent.service" && -f "$test_root/active/lpanel-api.service" ]]
[[ ! -e "$test_root/active/lpanel-phpmyadmin-exchange.socket" ]]
[[ -f "$test_root/temporary-logins" && -f "$test_root/active/lpanel-phpmyadmin-recovery.timer" ]]
cmp "$state/phpmyadmin-recovery/agent" "$new/bin/lpanel-agent"

[[ "$(cat "$test_root/apt.calls")" == $'update\ninstall -y --no-install-recommends git\nupdate -qq\ninstall -y -qq --no-install-recommends unzip' ]]
rm "$test_root/fail-proxy" "$test_root/fail-login-revocation"

# The old activator has no maintenance handshake. The pinned driver handles both directions.
sed -i '/^# lpanel-maintenance-switch-v1$/d' "$old/scripts/lpanel-activate"
sed -i '/^# lpanel-api-maintenance-v1$/d' "$old/packaging/systemd/panel/lpanel-api.service"

# Set up two releases with different schema revisions and let each installed
# activator handle its own direction of the trip through the updater.
ln -sfn "$old" "$prefix/current"
python3 - "$db" <<'PY'
import sqlite3
import sys

with sqlite3.connect(sys.argv[1]) as db:
    db.execute("INSERT INTO version VALUES ('before cross-version rollback')")
PY
printf '2\n' >"$new/SCHEMA"
# Keep an enabled author vhost with unreachable upstreams through a panel
# activation and both lpanel-update release switches. No author stack is started.
cp "$test_root/etc/lpanel.conf" "$test_root/pre-author.conf"
cat >>"$test_root/etc/lpanel.conf" <<'EOF'
LPANEL_ACCOUNT_PORTAL_DOMAIN=account.example.test
LPANEL_ACCOUNT_PORTAL_UPSTREAM_WEB=unix:/run/lpanel-account/web.sock
LPANEL_AUTHOR_DOMAIN=author.example.test
EOF
author_cert="$test_root/letsencrypt/live/author.example.test"
mkdir -p "$author_cert"
printf 'fixture\n' >"$author_cert/fullchain.pem"
printf 'fixture\n' >"$author_cert/privkey.pem"
author_vhost="$test_root/etc/nginx/conf.d/lpanel-author.conf"
author_route='    location = /health { proxy_pass http://unix:/run/lpanel-author/api.sock:; }'
printf '%s\n' "$author_route" >"$author_vhost"
for release in "$old" "$new"; do
  install -m 0755 /bin/false "$release/scripts/lpanel-author-install"
  cat >"$release/venv/bin/python" <<'STUB'
#!/usr/bin/env bash
printf 'author health probe during panel activation\n' >>"$ACTIVATION_TEST_ROOT/author-probe"
exit 1
STUB
  chmod +x "$release/venv/bin/python"
done
activate "$new"
mkdir -p "$state/firewall"
touch "$state/firewall/state.json"
cp "$new/bin/lpanel-agent" "$test_root/agent-before-firewall"
cat >"$new/bin/lpanel-agent" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
if [[ "$*" != retire-firewall ]]; then
  exec "$ACTIVATION_TEST_ROOT/agent-before-firewall" "$@"
fi
[[ "$(cat "$ACTIVATION_TEST_ROOT/opt/current/VERSION")" == 1.2.3 ]]
[[ -s "$ACTIVATION_TEST_ROOT/var/lpanel-agent/transactions/system-nginx.restart/decision" ]]
touch "$ACTIVATION_TEST_ROOT/firewall-retired"
STUB
chmod +x "$new/bin/lpanel-agent"
if update --rollback >"$test_root/schema-output" 2>&1; then exit 1; fi
grep -Fq 'the database schema changed' "$test_root/schema-output"
[[ ! -e "$test_root/firewall-retired" ]]
grep -Fxq "$author_route" "$author_vhost"
# DNS authority survives disabling the worker and must block a database restore.
dns_dir="$test_root/etc/powerdns/lpanel"
mkdir -p "$dns_dir/zones"
python3 - "$db" <<'PY'
import sqlite3
import sys

with sqlite3.connect(sys.argv[1]) as db:
    db.execute("""CREATE TABLE dns_zones (
        domain TEXT PRIMARY KEY, records TEXT, revision INTEGER,
        published_revision INTEGER, published TEXT, retiring INTEGER,
        boot_id TEXT, deadline_ns INTEGER, failed INTEGER, retry_at REAL
    )""")
    db.executemany("INSERT INTO dns_zones VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", [
        ("shop.customer.test", '[{"type":"A"}]', 4, 4, '{"serial":9}', 0, "old", 42, 0, 17),
        ("removed.customer.test", "[]", 3, 3, None, 1, "old", 0, 0, 0),
    ])
PY
cp "$db" "$test_root/db-with-dns"
cp "$test_root/systemctl.calls" "$test_root/before-rollback.calls"
printf '// Managed by Lpanel\nzone "shop.customer.test" { type native; file "%s/zones/shop.customer.test"; };\n' \
  "$dns_dir" >"$dns_dir/named.conf"
printf '; serial 1\n' >"$dns_dir/zones/shop.customer.test"
assert_rollback_blocked 'the managed PowerDNS registry is not empty'
printf '// Managed by Lpanel\n' >"$dns_dir/named.conf"
assert_rollback_blocked 'the managed PowerDNS zone directory is not empty'
rm "$dns_dir/zones/shop.customer.test"
mv "$dns_dir/named.conf" "$dns_dir/empty-registry"
ln -s empty-registry "$dns_dir/named.conf"
assert_rollback_blocked 'untrusted PowerDNS path'
cmp "$test_root/db-with-dns" "$db"
[[ ! -e "$prefix/releases/.pending-update" ]]
mv -Tf "$dns_dir/empty-registry" "$dns_dir/named.conf"
python3 - "$db" <<'PY'
import sqlite3
import sys

with sqlite3.connect(sys.argv[1]) as db:
    db.execute("CREATE TABLE dns_replicas (domain TEXT)")
    db.execute("INSERT INTO dns_replicas VALUES ('removed.customer.test')")
PY
assert_rollback_blocked 'DNS replicas still reserve hosted domains'
python3 - "$db" <<'PY'
import sqlite3
import sys

with sqlite3.connect(sys.argv[1]) as db:
    db.execute("DROP TABLE dns_replicas")
PY
[[ ! -e "$test_root/firewall-retired" ]]
update --rollback --restore-db
[[ -f "$test_root/firewall-retired" ]]
[[ ! -e "$test_root/systemd/lpanel-panel-firewall.service" && ! -e "$test_root/enabled/lpanel-panel-firewall.service" ]]
cp -aT "$test_root/agent-before-firewall" "$new/bin/lpanel-agent"
rm "$state/firewall/state.json"
[[ "$(readlink "$prefix/current")" == "$old" && "$(readlink "$prefix/previous")" == "$new" ]]
[[ "$(LPANEL_DB_URL="sqlite:///$db" "$old/venv/bin/lpanel" db current)" == 1 ]]
if update --rollback >"$test_root/schema-output" 2>&1; then exit 1; fi
grep -Fq 'the database schema changed' "$test_root/schema-output"
update --rollback --restore-db
[[ "$(readlink "$prefix/current")" == "$new" && "$(readlink "$prefix/previous")" == "$old" ]]
[[ "$(LPANEL_DB_URL="sqlite:///$db" "$new/venv/bin/lpanel" db current)" == 2 ]]
[[ ! -e "$prefix/releases/.pending-update" && ! -e "$test_root/author-probe" ]]
grep -Fxq "$author_route" "$author_vhost"
mv "$test_root/pre-author.conf" "$test_root/etc/lpanel.conf"
python3 - "$db" <<'PY'
import sqlite3
import sys

with sqlite3.connect(sys.argv[1]) as db:
    assert db.execute("""SELECT domain, records, revision, retiring,
                         published_revision, published, boot_id, deadline_ns, failed, retry_at
                         FROM dns_zones ORDER BY domain""").fetchall() == [
        ("removed.customer.test", "[]", 3, 1, 0, None, None, 0, 0, 0),
        ("shop.customer.test", '[{"type":"A"}]', 4, 0, 0, None, None, 0, 0, 0),
    ]
PY

# A -> B has succeeded. A failed health check on B -> C must leave B active
# and preserve A as both the rollback target and the owner of the backup.
third="$prefix/releases/1.2.5"
cp -a "$new" "$third"
printf '1.2.5\n' >"$third/VERSION"
printf '1.2.5\n' >"$test_root/fail-loopback"
cp "$marker" "$test_root/pre-c-marker"
cp "$release_marker" "$test_root/pre-c-release-marker"
cp "$(cat "$marker")" "$test_root/a-db"
python3 - "$db" <<'PY'
import sqlite3
import sys

with sqlite3.connect(sys.argv[1]) as db:
    db.execute("UPDATE version SET name = 'written on release B'")
    db.execute("""UPDATE dns_zones SET published_revision = revision,
                 published = '{"serial": 12}' WHERE retiring = 0""")
PY
printf '// Managed by Lpanel\nzone "shop.customer.test" { type native; file "%s/zones/shop.customer.test"; };\n' \
  "$dns_dir" >"$dns_dir/named.conf"
printf '; serial 12\n' >"$dns_dir/zones/shop.customer.test"
if activate "$third" >"$test_root/third-output" 2>&1; then exit 1; fi
grep -Fq 'health check failed for 1.2.5' "$test_root/third-output"
[[ "$(readlink "$prefix/current")" == "$new" && "$(readlink "$prefix/previous")" == "$old" ]]
[[ "$(db_value "$db")" == 'written on release B' ]]
python3 - "$db" <<'PY'
import sqlite3
import sys

with sqlite3.connect(sys.argv[1]) as db:
    assert db.execute("""SELECT published_revision, revision, published
                         FROM dns_zones WHERE domain = 'shop.customer.test'""").fetchone() == (
        4, 4, '{"serial": 12}',
    )
PY
grep -q 'shop.customer.test' "$dns_dir/named.conf"
grep -Fxq '; serial 12' "$dns_dir/zones/shop.customer.test"
cmp "$test_root/pre-c-marker" "$marker"
cmp "$test_root/pre-c-release-marker" "$release_marker"
rm "$test_root/fail-loopback"
printf '// Managed by Lpanel\n' >"$dns_dir/named.conf"
rm "$dns_dir/zones/shop.customer.test"
update --rollback --restore-db
[[ "$(readlink "$prefix/current")" == "$old" && "$(readlink "$prefix/previous")" == "$new" ]]
[[ "$(db_value "$db")" == "$(db_value "$test_root/a-db")" ]]
update --rollback --restore-db
[[ "$(readlink "$prefix/current")" == "$new" && "$(db_value "$db")" == 'written on release B' ]]

# A legacy-readable pointer may be the only marker after a pre-H4a update.
[[ "$(wc -l <"$marker")" == 1 ]]
rm "$release_marker"
update --rollback --restore-db
[[ "$(readlink "$prefix/current")" == "$old" ]]
[[ -f "$test_root/systemd/lpanel-api.service.d/40-lpanel-legacy-api.conf" ]]
grep -Fq 'recover-nginx --boot' "$unit"
grep -Fq 'proxy.sock:/api/client/phpmyadmin-auth;' "$panel_vhost"
if grep -Fq 'auto_prepend_file=' "$panel_vhost"; then exit 1; fi
update --rollback --restore-db
[[ "$(readlink "$prefix/current")" == "$new" ]]
[[ ! -e "$test_root/systemd/lpanel-api.service.d/40-lpanel-legacy-api.conf" ]]
grep -Fq 'proxy.sock:/api/internal/phpmyadmin/session;' "$panel_vhost"
grep -Fq "auto_prepend_file=$prefix/current/packaging/phpmyadmin/guard.php" "$panel_vhost"

# A web-only site with explicit local mail authority still blocks downgrade.
cp "$ROOT/packaging/mail-publication-v1" "$new/packaging/"
python3 - "$db" <<'PY'
import sqlite3
import sys

with sqlite3.connect(sys.argv[1]) as db:
    db.executescript("""
        CREATE TABLE mail_domain_authorizations (site_id INTEGER PRIMARY KEY);
        INSERT INTO mail_domain_authorizations VALUES (123);
    """)
PY
if update --rollback --restore-db >"$test_root/mail-rollback-output" 2>&1; then exit 1; fi
grep -Fq 'release switch would detach hosted mail from its database' "$test_root/mail-rollback-output"
[[ "$(readlink "$prefix/current")" == "$new" && ! -e "$prefix/releases/.pending-update" ]]
python3 - "$db" <<'PY'
import sqlite3
import sys

with sqlite3.connect(sys.argv[1]) as db:
    db.execute("DROP TABLE mail_domain_authorizations")
PY

# The privileged live state also blocks direct activation of the older release,
# even when the API database has no grants or jobs left.
printf '%s\n' '{"example.test":{"settings":{"mailboxes":[{}],"forwarders":[],"catch_all":null}}}' >"$state/mail.json"
if activate "$old" >"$test_root/mail-downgrade-output" 2>&1; then exit 1; fi
grep -Fq 'release switch would detach hosted mail from its database' "$test_root/mail-downgrade-output"
[[ "$(readlink "$prefix/current")" == "$new" && ! -e "$prefix/releases/.pending-update" ]]
rm "$state/mail.json" "$new/packaging/mail-publication-v1"

# Releases without R4.2 cannot take over a published SMTP policy.
cp "$ROOT/packaging/mail-spam-policy-v1" "$new/packaging/"
printf '%s\n' '{"revision":1,"policy":{"enabled":true}}' >"$state/spam-policy.json"
if activate "$old" >"$test_root/spam-downgrade-output" 2>&1; then exit 1; fi
grep -Fq 'abandon SMTP policy' "$test_root/spam-downgrade-output"
[[ "$(readlink "$prefix/current")" == "$new" && ! -e "$prefix/releases/.pending-update" ]]
rm "$state/spam-policy.json"

set_spam_history() {
  python3 - "$db" "$@" <<'PY'
import json
import sqlite3
import sys

path, status, applied, restrictions = sys.argv[1:]
with sqlite3.connect(path) as db:
    db.executescript("""
        CREATE TABLE IF NOT EXISTS jobs (id INTEGER PRIMARY KEY, kind TEXT, status TEXT);
        CREATE TABLE IF NOT EXISTS mail_spam_settings (
            id INTEGER PRIMARY KEY, revision INTEGER, applied_revision INTEGER,
            applied_enabled INTEGER, policy TEXT, job_id INTEGER
        );
    """)
    db.execute("INSERT OR REPLACE INTO jobs VALUES (1, 'mail.configure_spam', ?)", (status,))
    policy = dict(enabled=False, require_helo=restrictions == "yes", check_sender=False,
                  check_recipient=False, rbls=[], account_rate=None)
    db.execute("INSERT OR REPLACE INTO mail_spam_settings VALUES (1, 1, ?, 0, ?, 1)",
               (int(applied), json.dumps(policy)))
PY
}

# An interrupted reset cannot authorize a downgrade even when the policy file
# is absent and database history would otherwise permit rollback.
set_spam_history ok 1 no
mkdir -p "$state/transactions"
printf '%s\n' '{"phase":"applying"}' >"$state/transactions/smtp-policy.json"
if activate "$old" >"$test_root/spam-journal-output" 2>&1; then exit 1; fi
grep -Fq "configuration recovery is pending: $state/transactions/smtp-policy.json" "$test_root/spam-journal-output"
rm "$state/transactions/smtp-policy.json"

set_spam_history queued 0 yes
if activate "$old" >"$test_root/spam-pending-output" 2>&1; then exit 1; fi
grep -Fq 'abandon SMTP policy' "$test_root/spam-pending-output"
set_spam_history ok 1 yes
if activate "$old" >"$test_root/spam-active-output" 2>&1; then exit 1; fi
grep -Fq 'abandon SMTP policy' "$test_root/spam-active-output"
set_spam_history failed 0 yes
update --rollback --restore-db
[[ "$(readlink "$prefix/current")" == "$old" ]]
update --rollback --restore-db
[[ "$(readlink "$prefix/current")" == "$new" ]]
set_spam_history ok 1 no
update --rollback --restore-db
[[ "$(readlink "$prefix/current")" == "$old" ]]
update --rollback --restore-db
[[ "$(readlink "$prefix/current")" == "$new" ]]
python3 - "$db" <<'PY'
import sqlite3
import sys

with sqlite3.connect(sys.argv[1]) as db:
    db.executescript("DROP TABLE mail_spam_settings; DROP TABLE jobs;")
PY
rm "$new/packaging/mail-spam-policy-v1"

# Both the published filters and any desired rules in SQLite need a reader
# that understands them. Plain mailbox state is compatible with R4.2.
cp "$ROOT/packaging/mail-publication-v1" "$old/packaging/"
cp "$ROOT/packaging/mail-publication-v1" "$new/packaging/"
cp "$ROOT/packaging/mail-filters-v1" "$new/packaging/"
cp "$ROOT/packaging/mail-lists-split-v1" "$new/packaging/"
printf '%s\n' '{"example.test":{"settings":{"mailboxes":[],"forwarders":[],"catch_all":null,"split_delivery":"secondary.example.test"}}}' >"$state/mail.json"
if activate "$old" >"$test_root/split-published-output" 2>&1; then exit 1; fi
grep -Fq 'mailing lists, or split delivery' "$test_root/split-published-output"
[[ "$(readlink "$prefix/current")" == "$new" && ! -e "$prefix/releases/.pending-update" ]]
printf '%s\n' '{"example.test":{"settings":{"mailboxes":[{"filters":[{}]}],"forwarders":[],"catch_all":null}}}' >"$state/mail.json"
if activate "$old" >"$test_root/filters-published-output" 2>&1; then exit 1; fi
grep -Fq 'abandon SMTP policy or mailbox filters' "$test_root/filters-published-output"
[[ "$(readlink "$prefix/current")" == "$new" && ! -e "$prefix/releases/.pending-update" ]]
printf '%s\n' '{"example.test":{"settings":{"mailboxes":[{}],"forwarders":[],"catch_all":null}}}' >"$state/mail.json"
python3 - "$db" <<'PY'
import sqlite3
import sys

with sqlite3.connect(sys.argv[1]) as db:
    db.execute("CREATE TABLE mail_settings (config TEXT NOT NULL, applied_config TEXT NOT NULL)")
    db.execute("INSERT INTO mail_settings VALUES (?, ?)", ('{"mailboxes":[{"filters":[{}]}]}', '{}'))
PY
if activate "$old" >"$test_root/filters-draft-output" 2>&1; then exit 1; fi
grep -Fq 'abandon SMTP policy or mailbox filters' "$test_root/filters-draft-output"
[[ "$(readlink "$prefix/current")" == "$new" && ! -e "$prefix/releases/.pending-update" ]]
python3 - "$db" <<'PY'
import sqlite3
import sys

with sqlite3.connect(sys.argv[1]) as db:
    db.execute("UPDATE mail_settings SET config = ?", ('{"lists":[{"local":"news"}]}',))
PY
if activate "$old" >"$test_root/lists-draft-output" 2>&1; then exit 1; fi
grep -Fq 'mailing lists, or split delivery' "$test_root/lists-draft-output"
[[ "$(readlink "$prefix/current")" == "$new" && ! -e "$prefix/releases/.pending-update" ]]
python3 - "$db" <<'PY'
import sqlite3
import sys

with sqlite3.connect(sys.argv[1]) as db:
    db.execute("DROP TABLE mail_settings")
PY
activate "$old"
[[ "$(readlink "$prefix/current")" == "$old" ]]
activate "$new"
[[ "$(readlink "$prefix/current")" == "$new" ]]
rm "$state/mail.json" "$new/packaging/mail-filters-v1" "$new/packaging/mail-lists-split-v1" \
  "$old/packaging/mail-publication-v1" "$new/packaging/mail-publication-v1"

# A release without the submission policy must not inherit its Postfix service.
cp "$ROOT/packaging/mail-submission-v1" "$new/packaging/"
submission_active="$test_root/etc/postfix/lpanel-submission-active"
printf '%s\n' '["fixture",{}]' >"$submission_active"
if activate "$old" >"$test_root/submission-output" 2>&1; then exit 1; fi
grep -Fq 'SMTP submission' "$test_root/submission-output"
[[ "$(readlink "$prefix/current")" == "$new" && ! -e "$prefix/releases/.pending-update" ]]
rm "$submission_active" "$new/packaging/mail-submission-v1"

# A healthy Unix socket is insufficient when nginx returns 502.
printf '1.2.3\n' >"$test_root/api-writes-on-start"
printf '1.2.3\n' >"$test_root/fail-proxy"
cp "$test_root/etc/nginx/conf.d/lpanel-panel.conf" "$test_root/prior-panel-nginx"
cp "$test_root/served-probe" "$test_root/prior-served-probe"
before_value="$(db_value "$db")"
if update --rollback --restore-db >"$test_root/proxy-output" 2>&1; then exit 1; fi
grep -Fq 'nginx panel API health check failed (last HTTP status 502)' "$test_root/proxy-output"
[[ ! -e "$test_root/api-write-accepted" && "$(db_value "$db")" == "$before_value" ]]
[[ "$(readlink "$prefix/current")" == "$new" && "$(readlink "$prefix/previous")" == "$old" ]]
[[ ! -e "$prefix/releases/.pending-update" && ! -e "$test_root/api-loaded-guard" ]]
cmp "$test_root/prior-panel-nginx" "$test_root/etc/nginx/conf.d/lpanel-panel.conf"
cmp "$test_root/prior-served-probe" "$test_root/served-probe"
rm "$test_root/fail-proxy"

# A failure after committing retains the selected release and any accepted writes.
printf '1.2.3\n' >"$test_root/fail-api-after-commit"
if update --rollback --restore-db >"$test_root/post-commit-output" 2>&1; then exit 1; fi
[[ -f "$test_root/api-write-accepted" && "$(db_value "$db")" == 'write after API startup' ]]
[[ "$(readlink "$prefix/current")" == "$old" && "$(readlink "$prefix/previous")" == "$new" ]]
[[ ! -e "$prefix/releases/.pending-update" && ! -e "$test_root/contacted-tcp-8090" ]]
jq -e '.state == "needs_attention" and .current == "1.2.3"' "$test_root/var/lpanel/update-status.json" >/dev/null

# A failed command exit after the durable decision must retain the selected
# database. The API remains gated until recovery finishes.
rm "$test_root/fail-api-after-commit" "$test_root/api-write-accepted"
touch "$test_root/fail-commit-exit"
if update --rollback --restore-db >"$test_root/commit-output" 2>&1; then exit 1; fi
grep -Fq 'could not finish the nginx commit' "$test_root/commit-output"
[[ "$(readlink "$prefix/current")" == "$new" && "$(readlink "$prefix/previous")" == "$old" ]]
[[ "$(db_value "$db")" == "$before_value" && ! -e "$test_root/api-write-accepted" ]]
[[ -f "$test_root/api-loaded-guard" && -s "$state/transactions/system-nginx.restart/decision" ]]
[[ ! -e "$prefix/releases/.pending-update" ]]
jq -e '.state == "needs_attention" and .current == "1.2.4"' "$test_root/var/lpanel/update-status.json" >/dev/null

for scenario in invalid-unit inactive lost-on-api-stop listener-broken replacement-failed listener-ready worker-failed worker-ready; do
  bash "$0" "--terminal-$scenario"
done
for scenario in enabled-stopped failed healthy; do
  bash "$0" "--ssh-$scenario"
done
for scenario in boot-migration rollback rollback-verified downgrade crash-before crash-after retirement-interrupted; do
  PATH="${PATH#"$test_root/bin:"}" bash "${BASH_SOURCE[0]}" "--firewall-$scenario"
done
printf 'Activation, verified unit rollback, backup and suspension compatibility tests passed\n'
