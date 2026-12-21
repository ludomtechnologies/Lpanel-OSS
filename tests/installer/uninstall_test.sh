#!/usr/bin/env bash
set -Eeuo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
test_tmp="$(mktemp -d)"
agent_pid=""
pma_pid=""
cleanup() {
  if [[ -n "$agent_pid" ]]; then kill "$agent_pid" 2>/dev/null || true; fi
  if [[ -n "$pma_pid" ]]; then kill "$pma_pid" 2>/dev/null || true; fi
  rm -rf -- "$test_tmp"
}
trap cleanup EXIT

mkdir "$test_tmp/bin"
export PATH="$test_tmp/bin:$PATH"
cat >"$test_tmp/bin/systemctl" <<'STUB'
#!/usr/bin/env bash
set -eu
printf '%s\n' "$*" >>"$uninstall_root/systemctl.calls"
dropin="$uninstall_root/etc/systemd/system/nginx.service.d/50-lpanel-probe.conf"
journal="$uninstall_root/var/lib/lpanel-agent/transactions/system-nginx.restart"
purge_guard="$uninstall_root/etc/systemd/system/lpanel-api.service.d/50-lpanel-purge.conf"
case "$1" in
  disable)
    boot_unit=lpanel-panel-firewall.service
    case "$*" in
      "disable --runtime --no-reload $boot_unit")
        rm -f -- "$uninstall_root/run/systemd/system/sysinit.target.requires/$boot_unit" ;;
      "disable $boot_unit")
        rm -f -- "$uninstall_root/etc/systemd/system/sysinit.target.requires/$boot_unit" ;;
      *) exit 1 ;;
    esac
    ;;
  list-units)
    name="${!#}"
    if [[ -f "$uninstall_root/etc/systemd/system/$name" || "$name" == lpanel-update-manual.service ]]; then
      state=inactive
      if [[ -e "$uninstall_root/active/$name" ]]; then state=active; fi
      printf '%s loaded %s -\n' "$name" "$state"
    fi
    ;;
  show)
    case "${!#}" in
      nginx) cat "$uninstall_root/nginx.state" ;;
      php8.3-fpm.service)
        if [[ -e "$uninstall_root/pma-active" ]]; then echo active; else echo inactive; fi
        ;;
      *) exit 1 ;;
    esac
    ;;
  stop)
    if [[ "$*" == 'stop nginx' ]]; then
      printf 'inactive\n' >"$uninstall_root/nginx.state"
    else
      [[ "$2" == -- && ( "$3" == lpanel-*.service || "$3" == lpanel-*.timer ||
                        "$3" == lpanel-phpmyadmin-exchange.socket || "$3" == lpanel-ssh.socket ||
                        "$3" == lpanel-ssh.slice || "$3" == lpanel-ssh-verify.socket ||
                        "$3" == lpanel-sshverify.slice || "$3" == lpanelftp.slice ||
                        "$3" == lpanel-terminal.socket || "$3" == lpanel-terminal.slice ) ]]
      if [[ "$3" == lpanel-panel-firewall.service ]]; then
        [[ ! -L "$uninstall_root/etc/systemd/system/sysinit.target.requires/$3" ]]
      fi
      rm -f -- "$uninstall_root/active/$3"
      [[ ! -e "$uninstall_root/reject-stop-$3" ]]
    fi
    ;;
  restart)
    [[ "$2" == nginx ]]
    if [[ -e "$uninstall_root/reject-restart" &&
          ! -e "$uninstall_root/etc/nginx/conf.d/lpanel-panel.conf" ]]; then
      printf 'failed\n' >"$uninstall_root/nginx.state"
      exit 1
    fi
    printf 'active\n' >"$uninstall_root/nginx.state"
    probe="$uninstall_root/etc/nginx/conf.d/lpanel-uninstall-probe.conf"
    if [[ -f "$probe" && -e "$uninstall_root/stale-nginx-generation" ]]; then
      exit 0  # systemd reports success while nginx still serves the old probe.
    fi
    if [[ -f "$probe" ]]; then touch "$uninstall_root/run/lpanel-nginx/probe.sock"; fi
    if [[ ! -f "$probe" ]]; then probe="$uninstall_root/etc/nginx/lpanel/nginx-probe.conf"; fi
    sed -nE 's/^    return 200 ([a-f0-9]{32});$/\1/p' "$probe" >"$uninstall_root/nginx.loaded"
    ;;
  is-active)
    if [[ "${!#}" == nginx ]]; then
      grep -qx active "$uninstall_root/nginx.state"
    elif [[ "${!#}" == php8.3-fpm.service ]]; then
      [[ -e "$uninstall_root/pma-active" ]]
    else
      [[ -e "$uninstall_root/active/${!#}" ]]
    fi
    ;;
  reload)
    [[ "$*" == 'reload -- php8.3-fpm.service' ]]
    if [[ ! -f "$uninstall_root/etc/php/8.3/fpm/pool.d/lp-lpanel-webmail.conf" ]]; then
      touch "$uninstall_root/webmail-reloaded"
    fi
    if [[ ! -f "$uninstall_root/etc/php/8.3/fpm/pool.d/lpanel-pma.conf" &&
          -e "$uninstall_root/fail-pma-reload" ]]; then
      rm -- "$uninstall_root/pma-active"
      exit 1
    fi
    if [[ ! -f "$uninstall_root/etc/php/8.3/fpm/pool.d/lpanel-pma.conf" &&
          ! -e "$uninstall_root/stale-pma-reload" ]]; then
      touch "$uninstall_root/pma-stop"
    fi
    ;;
  start)
    name="${!#}"
    [[ -f "$uninstall_root/etc/systemd/system/$name" ]]
    case "$name" in
      php8.3-fpm.service) touch "$uninstall_root/pma-active" ;;
      lpanel-phpmyadmin-storage-rollback.service)
        [[ ! -e "$uninstall_root/reject-unmount" ]]
        rm -f -- "$uninstall_root/pma-mounted"
        ;;
      lpanel-phpmyadmin-storage.service) touch "$uninstall_root/pma-mounted" ;;
      lpanel-api.service)
        if [[ -f "$uninstall_root/api-start-condition" &&
              -e "$(cat "$uninstall_root/api-start-condition")" ]]; then
          exit 0  # A skipped systemd condition is a successful start job.
        fi
        touch "$uninstall_root/active/$name"
        ;;
      *) touch "$uninstall_root/active/$name" ;;
    esac
    ;;
  daemon-reload)
    if [[ -f "$purge_guard" ]]; then
      sed -n 's/^ConditionPathExists=!//p' "$purge_guard" >"$uninstall_root/api-start-condition"
    else
      rm -f -- "$uninstall_root/api-start-condition"
    fi
    if [[ -e "$uninstall_root/reject-maintenance-reload" ]]; then exit 1; fi
    if [[ -d "$journal" && ! -s "$journal/decision" ]]; then
      [[ -f "$dropin" ]] || exit 1
      if [[ -e "$uninstall_root/interrupt-nginx-removal" ]]; then
        kill -KILL "$(cat "$uninstall_root/runner.pid")" "$PPID"
        exit 1
      fi
    fi
    if [[ ! -e "$dropin" && -e "$uninstall_root/reject-hook-removal" ]]; then exit 1; fi
    if [[ ! -e "$uninstall_root/etc/systemd/system/lpanel-api.service" &&
          ! -e "$uninstall_root/etc/systemd/system/lpanel-node.service" ]]; then
      [[ ! -e "$uninstall_root/reject-daemon-reload" ]]
      if [[ -f "$uninstall_root/mount-on-reload" ]]; then
        cp -- "$uninstall_root/mount-on-reload" "$uninstall_root/mounts"
      fi
    fi
    ;;
  *) exit 1 ;;
esac
STUB
cat >"$test_tmp/bin/nginx" <<'STUB'
#!/usr/bin/env bash
set -eu
[[ "$*" == '-t -q' ]]
printf '%s\n' "$*" >>"$uninstall_root/nginx.calls"
if [[ -f "$uninstall_root/run/lpanel-waf/sites/fixture/server.conf" &&
      ! -e "$uninstall_root/etc/nginx/conf.d/lpanel-panel.conf" ]]; then
  [[ ! -L "$uninstall_root/etc/nginx/lpanel/waf-enabled" ]]
fi
[[ ! -e "$uninstall_root/reject-config" || -f "$uninstall_root/etc/nginx/conf.d/lpanel-panel.conf" ]]
STUB
cat >"$test_tmp/bin/findmnt" <<'STUB'
#!/usr/bin/env bash
set -eu
[[ "$*" == '--noheadings --output TARGET,SOURCE,FSTYPE --raw' ]]
[[ ! -e "$uninstall_root/reject-mount-query" ]]
printf '/ /dev/sda ext4\n'
if [[ -f "$uninstall_root/mounts" ]]; then cat "$uninstall_root/mounts"; fi
if [[ -f "$uninstall_root/pma-mounted" ]]; then
  printf '%s lpanel-pma tmpfs\n' "$uninstall_root/var/lib/lpanel/pma-tmp"
fi
STUB
cat >"$test_tmp/bin/rm" <<'STUB'
#!/usr/bin/env bash
set -eu
if [[ "${!#}" == "${uninstall_root:-}/etc/systemd/system/lpanel-api.service" &&
      -e "${uninstall_root:-}/reject-unit-removal" ]]; then
  [[ ! -e "$uninstall_root/etc/systemd/system/lpanel-update.timer" ]]
  touch "$uninstall_root/unit-removal-refused"
  exit 1
fi
if [[ "${!#}" == "${uninstall_root:-}/etc/systemd/system/lpanel-api.service" &&
      -e "${uninstall_root:-}/interrupt-unit-removal" ]]; then
  /bin/rm "$@"
  kill -KILL "$(cat "$uninstall_root/runner.pid")"
  exit 1
fi
if [[ "${!#}" == "${uninstall_root:-}/var/lib/lpanel" &&
      -e "${uninstall_root:-}/reject-data-removal" ]]; then
  exit 1
fi
if [[ "${!#}" == "${uninstall_root:-}/opt/lpanel" && -e "${uninstall_root:-}/interrupt-release-removal" ]]; then
  /bin/rm -rf -- "$uninstall_root/opt/lpanel/current/"{uninstall.sh,scripts}
  exit 1
fi
exec /bin/rm "$@"
STUB
cat >"$test_tmp/bin/curl" <<'STUB'
#!/usr/bin/env bash
set -eu
grep -qx active "$uninstall_root/nginx.state"
cat "$uninstall_root/nginx.loaded"
STUB
cat >"$test_tmp/bin/mariadb" <<'STUB'
#!/usr/bin/env bash
set -eu
[[ "$1" == alice ]]
printf '%s\n' "$1" >>"$uninstall_root/mariadb.calls"
rm -- "$uninstall_root/var/lib/mysql/alice_app"
STUB
cat >"$test_tmp/bin/getent" <<'STUB'
#!/usr/bin/env bash
set -eu
[[ "$1" == -s && "$2" == files && ( "$3" == passwd || "$3" == group ) ]]
[[ -f "$uninstall_root/identities/$3/$4" ]] || exit 2
STUB
cat >"$test_tmp/bin/userdel" <<'STUB'
#!/usr/bin/env bash
set -eu
[[ "$1" == -- && "$2" == lpanel* ]]
rm -- "$uninstall_root/identities/passwd/$2"
STUB
cat >"$test_tmp/bin/groupdel" <<'STUB'
#!/usr/bin/env bash
set -eu
[[ "$1" == -- && "$2" == lpanel* && ! -e "$uninstall_root/identities/passwd/$2" ]]
rm -- "$uninstall_root/identities/group/$2"
STUB
chmod +x "$test_tmp/bin/"*

fixture() {
  local conf unit
  export uninstall_root="$test_tmp/$1"
  release="$uninstall_root/opt/lpanel/current"
  saved="$uninstall_root/var/lib/lpanel-uninstall/uninstall.sh"
  fake_agent_socket=/run/lpanel/agent.sock
  mkdir -p "$release/scripts" "$uninstall_root"/{etc/lpanel,etc/nginx/conf.d,etc/nginx/lpanel/sites,etc/php/8.3/fpm/pool.d}
  mkdir -p "$uninstall_root"/{active,home/alice,run/lpanel,run/php,usr/local/bin,usr/local/sbin,usr/sbin,var/lib/mysql,var/lib/lpanel,var/log/nginx}
  mkdir -p "$uninstall_root"/etc/systemd/system/{nginx.service.d,timers.target.wants,multi-user.target.wants}
  mkdir -p "$uninstall_root"/run/systemd/system/local.target.wants
  mkdir -p "$uninstall_root"/{var/log/lpanel,var/log/nginx/domains,var/lib/lpanel-acme,var/cache/lpanel,root}
  install -d -m 0700 "$uninstall_root/var/lib/lpanel-site-logrotate"
  touch "$uninstall_root/var/lib/lpanel-site-logrotate/status"
  mkdir -p "$uninstall_root"/run/lpanel{,-api,-nginx,-pma} "$uninstall_root"/identities/{passwd,group}
  chmod 0700 "$uninstall_root/run/lpanel-nginx"
  mkfifo "$uninstall_root/run/lpanel-update.live"
  touch "$uninstall_root/run/lpanel-update.lock" "$uninstall_root/root/lpanel-credentials.txt" \
    "$uninstall_root/var/log/lpanel/install.log" "$uninstall_root/var/log/nginx/lpanel-admin.access.log.1" \
    "$uninstall_root/identities/"{passwd,group}/{lpanel,lpanel-pma,lpanel-proxy,unrelated}
  install -d -m 0700 "$uninstall_root"/var/lib/lpanel-agent{,/accounts,/update-backups}
  printf 'LPANEL_ROLE=panel\nLPANEL_PANEL_DOMAIN="panel.example.test"\nLPANEL_MAIL_HOST=mail.example.test\nLPANEL_LANDING_DOMAIN=example.test\n' >"$uninstall_root/etc/lpanel/lpanel.conf"
  printf 'LPANEL_SECRET_KEY=fixture\n' >"$uninstall_root/etc/lpanel/secrets.env"
  # Keep all destructive paths in the fixture. The copied scripts use the same
  # commands and validation, with the root check disabled for CI's UID.
  sed -e "s|^ROOT=\"\"$|ROOT=\"$uninstall_root\"|" -e '/^  \[\[ \$EUID -eq 0 \]\]/d' \
    "$repo/uninstall.sh" >"$release/uninstall.sh"
  grep -Fxq "ROOT=\"$uninstall_root\"" "$release/uninstall.sh"
  sed -e "s|^\([A-Z_]*\)=/|\1=$uninstall_root/|" -e '/^\[\[ \$EUID -eq 0 \]\]/d' \
    "$repo/scripts/lpanel-system" >"$release/scripts/lpanel-system"
  sed -e "s|^AGENT_STATE=/|AGENT_STATE=$uninstall_root/|" \
    "$repo/scripts/lpanel-update-lock" >"$release/scripts/lpanel-update-lock"
  chmod +x "$release/scripts/lpanel-system"
  cat >"$uninstall_root/usr/sbin/php-fpm8.3" <<'STUB'
#!/usr/bin/env bash
set -eu
[[ "$*" == -t && "$PWD" == / ]]
echo "$*" >>"$uninstall_root/php.calls"
STUB
  chmod +x "$uninstall_root/usr/sbin/php-fpm8.3"
  cp "$repo/packaging/systemd/panel/"*.{service,timer,socket,slice} "$uninstall_root/etc/systemd/system/"
  cp "$repo/packaging/systemd/panel/lpanel-ssh.slice" "$uninstall_root/etc/systemd/system/lpanel-sshverify.slice"
  cp "$repo/packaging/systemd/panel/lpanel-ssh@.service" "$uninstall_root/etc/systemd/system/lpanel-ssh-verify@.service"
  cp "$repo/packaging/systemd/panel/nginx.service.d/50-lpanel-probe.conf" \
    "$uninstall_root/etc/systemd/system/nginx.service.d/"
  for unit in "$repo/packaging/systemd/panel/"*.{service,timer,socket,slice}; do
    mkdir "$uninstall_root/etc/systemd/system/${unit##*/}.d"
    touch "$uninstall_root/etc/systemd/system/${unit##*/}.d/70-lpanel-test.conf"
  done
  ln -s ../lpanel-update.timer "$uninstall_root/etc/systemd/system/timers.target.wants/lpanel-update.timer"
  ln -s ../lpanel-renew.timer "$uninstall_root/etc/systemd/system/timers.target.wants/lpanel-renew.timer"
  ln -s ../lpanel-site-logrotate.timer "$uninstall_root/etc/systemd/system/timers.target.wants/lpanel-site-logrotate.timer"
  ln -s ../lpanel-api.service "$uninstall_root/etc/systemd/system/multi-user.target.wants/lpanel-api.service"
  mkdir "$uninstall_root/etc/systemd/system/sysinit.target.requires"
  ln -s ../lpanel-panel-firewall.service \
    "$uninstall_root/etc/systemd/system/sysinit.target.requires/lpanel-panel-firewall.service"
  ln -s /etc/systemd/system/lpanel-cloudflare-ips.timer \
    "$uninstall_root/run/systemd/system/local.target.wants/lpanel-cloudflare-ips.timer"
  ln -s /opt/lpanel/current/scripts/lpanel-update "$uninstall_root/usr/local/sbin/lpanel-update"
  ln -s ../../../opt/lpanel/current/scripts/lpanel-system "$uninstall_root/usr/local/sbin/lpanel-system"
  touch "$uninstall_root/usr/local/bin/lpanel"
  for conf in lpanel-00-default lpanel-00-realip lpanel-panel lpanel-landing lpanel-mail lpanel-admin lpanel-account; do
    printf 'vhost %s\n' "$conf" >"$uninstall_root/etc/nginx/conf.d/$conf.conf"
  done
  printf 'server_names_hash_bucket_size 512;\n' >>"$uninstall_root/etc/nginx/conf.d/lpanel-00-default.conf"
  mkdir -p "$uninstall_root/etc/nginx/lpanel/webmail"
  printf '# Managed by Lpanel webmail\n' >"$uninstall_root/etc/nginx/conf.d/roundcube-webmail.conf"
  printf '# Managed by Lpanel webmail\n' >"$uninstall_root/etc/nginx/lpanel/webmail/redirect.inc"
  printf '; Managed by Lpanel webmail\n' >"$uninstall_root/etc/php/8.3/fpm/pool.d/lp-lpanel-webmail.conf"
  printf 'include /etc/nginx/lpanel/sites/*.conf;\n' >"$uninstall_root/etc/nginx/conf.d/lpanel-sites.conf"
  cat >"$uninstall_root/etc/nginx/lpanel/nginx-probe.conf" <<EOF
# managed-by: lpanel
server {
    listen unix:$uninstall_root/run/lpanel-nginx/probe.sock;
    access_log off;
    default_type text/plain;
    return 200 0123456789abcdef0123456789abcdef;
}
EOF
  printf 'active\n' >"$uninstall_root/nginx.state"
  printf '0123456789abcdef0123456789abcdef\n' >"$uninstall_root/nginx.loaded"
  touch "$uninstall_root/active/"{lpanel-api.service,lpanel-agent.service,lpanel-update.timer,lpanel-cloudflare-ips.timer}
  touch "$uninstall_root/active/lpanel-site-logrotate.timer"
  touch "$uninstall_root/active/"{lpanel-phpmyadmin-exchange.socket,lpanel-ssh.socket,lpanel-ssh.slice,lpanel-ssh-verify.socket,lpanel-sshverify.slice}
  touch "$uninstall_root/home/alice/index.php" "$uninstall_root/var/lib/lpanel/panel.db" \
    "$uninstall_root/var/lib/lpanel-agent/accounts/alice.json" \
    "$uninstall_root/var/lib/lpanel-agent/update-backups/panel-backup.db" \
    "$uninstall_root/var/lib/mysql/"{alice_app,unrelated} \
    "$uninstall_root/etc/nginx/lpanel/sites/customer.test.conf" \
    "$uninstall_root/etc/php/8.3/fpm/pool.d/lp-alice.conf" \
    "$uninstall_root/etc/nginx/conf.d/lpanel-custom.conf" \
    "$uninstall_root/etc/systemd/system/lpanel-account-portal.service"
}

assert_removed() {
  local conf unit
  [[ ! -e "$release" && ! -e "$uninstall_root/opt/lpanel" &&
     ! -L "$uninstall_root/usr/local/sbin/lpanel-update" &&
     ! -L "$uninstall_root/usr/local/sbin/lpanel-system" &&
     ! -e "$uninstall_root/etc/apt/apt.conf.d/99-lpanel-php-fpm" ]]
  for conf in lpanel-00-realip lpanel-panel lpanel-landing lpanel-mail lpanel-admin lpanel-account; do
    [[ ! -e "$uninstall_root/etc/nginx/conf.d/$conf.conf" ]]
  done
  for unit in "$repo/packaging/systemd/panel/"*.{service,timer,socket,slice}; do
    [[ ! -e "$uninstall_root/etc/systemd/system/${unit##*/}" ]]
  done
  [[ ! -e "$uninstall_root/etc/nginx/conf.d/roundcube-webmail.conf" &&
     ! -e "$uninstall_root/etc/nginx/lpanel/webmail/redirect.inc" &&
     ! -e "$uninstall_root/etc/php/8.3/fpm/pool.d/lp-lpanel-webmail.conf" ]]
  [[ ! -e "$uninstall_root/etc/systemd/system/nginx.service.d/50-lpanel-probe.conf" &&
     ! -L "$uninstall_root/etc/systemd/system/timers.target.wants/lpanel-update.timer" &&
     ! -L "$uninstall_root/etc/systemd/system/timers.target.wants/lpanel-renew.timer" &&
     ! -L "$uninstall_root/etc/systemd/system/timers.target.wants/lpanel-site-logrotate.timer" &&
     ! -L "$uninstall_root/etc/systemd/system/multi-user.target.wants/lpanel-api.service" &&
     ! -L "$uninstall_root/etc/systemd/system/sysinit.target.requires/lpanel-panel-firewall.service" &&
     ! -L "$uninstall_root/run/systemd/system/local.target.wants/lpanel-cloudflare-ips.timer" &&
     ! -e "$uninstall_root/etc/nginx/lpanel/nginx-probe.conf" &&
     ! -e "$uninstall_root/etc/nginx/conf.d/lpanel-uninstall-probe.conf" &&
     ! -e "$uninstall_root/run/lpanel-nginx/probe.sock" &&
     ! -e "$uninstall_root/etc/systemd/system/lpanel-api.service.d/50-lpanel-purge.conf" &&
     -f "$uninstall_root/etc/nginx/conf.d/lpanel-custom.conf" &&
     -f "$uninstall_root/etc/systemd/system/lpanel-account-portal.service" &&
     -f "$uninstall_root/usr/local/bin/lpanel" &&
     -f "$uninstall_root/var/lib/mysql/unrelated" ]]
  [[ -z "$(ls -A "$uninstall_root/active")" ]]
  [[ ! -e "${saved%/*}" ]]
  grep -Fxq 'stop -- lpanel-update-manual.service' "$uninstall_root/systemctl.calls"
  grep -Fxq 'restart nginx' "$uninstall_root/systemctl.calls"
  grep -Fxq 'daemon-reload' "$uninstall_root/systemctl.calls"
}

assert_purged() {
  local path
  for path in opt/lpanel var/lib/lpanel{,-agent,-acme,-uninstall,-site-logrotate} var/cache/lpanel var/log/lpanel \
    var/log/nginx/{domains,lpanel-admin.access.log.1} run/lpanel{,-api,-nginx,-pma,-update.live,-update.lock} \
    run/php/lpanel-pma.sock root/lpanel-credentials.txt etc/nginx/lpanel \
    etc/systemd/system/nginx.service.d identities/{passwd,group}/{lpanel,lpanel-proxy,lpanel-pma}; do
    [[ ! -e "$uninstall_root/$path" && ! -L "$uninstall_root/$path" ]]
  done
  [[ -f "$uninstall_root/identities/passwd/unrelated" && -f "$uninstall_root/identities/group/unrelated" ]]
  if compgen -G "$uninstall_root/etc/systemd/system/lpanel-*.d"; then return 1; fi
  [[ "$(tail -n 1 "$uninstall_root/systemctl.calls")" == daemon-reload ]]
}

fixture default
api_dropins="$uninstall_root/etc/systemd/system/lpanel-api.service.d"
rollback_guard="$api_dropins/50-lpanel-db-rollback.conf"
mkdir -p "$api_dropins"
printf '[Unit]\nConditionPathExists=!%s\n' "$rollback_guard" >"$rollback_guard"
printf '[Service]\nEnvironment=ADMIN_OVERRIDE=1\n' >"$api_dropins/99-local.conf"
if printf 'admin.example.test\n' | bash "$release/uninstall.sh" --purge >"$test_tmp/refused" 2>&1; then
  echo 'Uninstall accepted the wrong domain' >&2
  exit 1
fi
grep -Fq 'panel domain did not match' "$test_tmp/refused"
[[ ! -e "$saved" && -d "$release" ]]
! grep -Eq '^(stop|start|daemon-reload) ' "$uninstall_root/systemctl.calls"
# Exercise the privileged journal and atomic write helpers from a directory
# with module names that must never be imported.
mkdir "$test_tmp/caller"
for module in tempfile json; do
  printf 'raise ImportError("unexpected working-directory module")\n' >"$test_tmp/caller/$module.py"
done
touch "$uninstall_root/pma-mounted" "$uninstall_root/pma-active"
cp "$repo/agent/crates/agent/templates/phpmyadmin-pool.conf" "$uninstall_root/etc/php/8.3/fpm/pool.d/lpanel-pma.conf"
renewal="$uninstall_root/etc/letsencrypt/renewal"
mkdir -p "$renewal" "$uninstall_root/etc/letsencrypt/live/panel.example.test"
touch "$uninstall_root/etc/letsencrypt/live/panel.example.test/fullchain.pem"
printf '[renewalparams]\nrenew_hook = /usr/local/sbin/lpanel-system render\ninvalid line\n' >"$renewal/malformed.conf"
cp "$renewal/malformed.conf" "$test_tmp/original-renewal"
deploy="$uninstall_root/etc/letsencrypt/renewal-hooks/deploy"
mkdir -p "$deploy"
touch "$deploy/50-lpanel-render" "$deploy/admin-hook"
touch "$api_dropins/40-lpanel-legacy-api.conf"
mkdir -p "$release/bin" "$release/packaging/systemd/panel"
touch "$release/packaging/systemd/panel/lpanel-phpmyadmin-cleanup.timer" "$uninstall_root/temporary-logins"
cp "$repo/packaging/systemd/panel/lpanel-agent.service" "$release/packaging/systemd/panel/"
mkdir "$uninstall_root/var/lib/lpanel-agent/firewall"
touch "$uninstall_root/var/lib/lpanel-agent/firewall/rollback.json" \
  "$uninstall_root/active/lpanel-panel-firewall.service"
mkdir -p "$uninstall_root/etc/apt/apt.conf.d" "$uninstall_root/etc/systemd/system/lpanel-php-fpm@alice-8.3.service.d"
install -m 0644 "$repo/packaging/apt-php-fpm.conf" "$uninstall_root/etc/apt/apt.conf.d/99-lpanel-php-fpm"
mv "$uninstall_root/etc/php/8.3/fpm/"{pool.d/lp-alice.conf,lpanel-pool-alice.conf}
printf '# managed-by: lpanel\n[Slice]\nMemoryMax=512M\n' >"$uninstall_root/etc/systemd/system/lpanel-acct-alice.slice"
touch "$uninstall_root/"{active/lpanel-php-fpm-refresh.service,active/lpanel-php-fpm@alice-8.3.service}
touch "$uninstall_root/etc/systemd/system/lpanel-php-fpm@alice-8.3.service.d/50-lpanel.conf"
cat >"$release/bin/lpanel-agent" <<'STUB'
#!/usr/bin/env bash
set -eu
[[ "$LPANEL_ROOT" == "$uninstall_root" ]]
[[ ! -e "$uninstall_root/active/lpanel-phpmyadmin-exchange.socket" &&
   ! -e "$uninstall_root/active/lpanel-ssh.socket" &&
   ! -e "$uninstall_root/active/lpanel-ssh.slice" &&
   ! -e "$uninstall_root/active/lpanel-ssh-verify.socket" &&
   ! -e "$uninstall_root/active/lpanel-sshverify.slice" &&
   ! -e "$uninstall_root/active/lpanel-api.service" &&
   ! -e "$uninstall_root/active/lpanel-agent.service" ]]
case "$*" in
  remove-firewall)
    [[ -L "$uninstall_root/etc/systemd/system/sysinit.target.requires/lpanel-panel-firewall.service" ]]
    touch "$uninstall_root/firewall-retired" ;;
  revoke-phpmyadmin-logins) rm -f "$uninstall_root/temporary-logins" ;;
  retire-account-limits)
    [[ ! -e "$uninstall_root/active/lpanel-php-fpm-refresh.service" ]]
    mv "$uninstall_root/etc/php/8.3/fpm/"{lpanel-pool-alice.conf,pool.d/lp-alice.conf}
    rm "$uninstall_root/"{active/lpanel-php-fpm@alice-8.3.service,etc/systemd/system/lpanel-acct-alice.slice}
    rm "$uninstall_root/etc/systemd/system/lpanel-php-fpm@alice-8.3.service.d/50-lpanel.conf" ;;
  *) exit 1 ;;
esac
STUB
chmod +x "$release/bin/lpanel-agent"
# Model an enabled site with storage currently mounted. A default uninstall
# must withdraw its WAF includes before removing the boot initializer.
waf_link="$uninstall_root/etc/nginx/lpanel/waf-enabled"
waf_runtime="$uninstall_root/run/lpanel-waf/sites/fixture"
waf_site="$uninstall_root/etc/nginx/lpanel/sites/customer.test.conf"
ln -s /run/lpanel-waf/sites "$waf_link"
mkdir -p "$waf_runtime/events"
printf 'modsecurity on;\n' >"$waf_runtime/server.conf"
cat >"$waf_site" <<'CONF'
server {
    server_name customer.test;
    include /etc/nginx/lpanel/waf-enabled/fixture/server.con[f];
}
CONF
cp "$waf_site" "$test_tmp/waf-site"
cp "$repo/packaging/systemd/panel/"lpanel-waf-audit{.service,-retention.service,-retention.timer} \
  "$uninstall_root/etc/systemd/system/"
touch "$uninstall_root/active/"{lpanelftp.slice,lpanel-terminal.socket,lpanel-terminal.slice}
(cd "$test_tmp/caller" && PYTHONPATH="$PWD" bash "../default/opt/lpanel/current/uninstall.sh") >"$test_tmp/default.log"
assert_removed
[[ -f "$uninstall_root/etc/php/8.3/fpm/pool.d/lp-alice.conf" &&
   ! -e "$uninstall_root/etc/php/8.3/fpm/lpanel-pool-alice.conf" &&
   ! -e "$uninstall_root/etc/systemd/system/lpanel-acct-alice.slice" &&
   ! -e "$uninstall_root/etc/systemd/system/lpanel-php-fpm@alice-8.3.service.d" ]]
[[ ! -L "$waf_link" && -f "$waf_runtime/server.conf" ]]
[[ ! -e "$uninstall_root/etc/systemd/system/lpanel-waf-audit.service" ]]
cmp "$test_tmp/waf-site" "$waf_site"
rm -rf -- "$uninstall_root/run/lpanel-waf"
nginx -t -q
grep -Fq 'Installer credentials retained at /root/lpanel-credentials.txt.' "$test_tmp/default.log"
[[ -f "$uninstall_root/root/lpanel-credentials.txt" && -f "$uninstall_root/identities/passwd/lpanel" &&
   ! -d "$uninstall_root/etc/systemd/system/lpanel-update.timer.d" ]]
[[ "$(grep -E '^stop -- lpanel-(phpmyadmin-exchange\.socket|api\.service)$' "$uninstall_root/systemctl.calls")" == \
   $'stop -- lpanel-phpmyadmin-exchange.socket\nstop -- lpanel-api.service' ]]
[[ ! -e "$uninstall_root/etc/systemd/system/lpanel-ssh.socket" &&
   ! -e "$uninstall_root/etc/systemd/system/lpanel-ssh@.service" &&
   ! -e "$uninstall_root/etc/systemd/system/lpanel-ssh.slice" &&
   ! -e "$uninstall_root/etc/systemd/system/lpanel-ssh-verify.socket" &&
   ! -e "$uninstall_root/etc/systemd/system/lpanel-ssh-verify@.service" &&
   ! -e "$uninstall_root/etc/systemd/system/lpanel-sshverify.slice" ]]
[[ ! -e "$rollback_guard" && ! -e "$api_dropins/40-lpanel-legacy-api.conf" ]]
grep -Fxq 'Environment=ADMIN_OVERRIDE=1' "$api_dropins/99-local.conf"
cmp "$test_tmp/original-renewal" "$renewal/malformed.conf"
[[ ! -e "$deploy/50-lpanel-render" && -e "$deploy/admin-hook" ]]
[[ -f "$uninstall_root/etc/letsencrypt/live/panel.example.test/fullchain.pem" ]]
[[ ! -e "$uninstall_root/pma-mounted" && ! -e "$uninstall_root/etc/php/8.3/fpm/pool.d/lpanel-pma.conf" ]]
[[ -e "$uninstall_root/webmail-reloaded" ]]
[[ ! -e "$uninstall_root/temporary-logins" ]]
[[ -f "$uninstall_root/firewall-retired" ]]
grep -Fxq -- '-t' "$uninstall_root/php.calls"
grep -Fxq 'reload -- php8.3-fpm.service' "$uninstall_root/systemctl.calls"
[[ -f "$uninstall_root/home/alice/index.php" &&
   -f "$uninstall_root/etc/nginx/lpanel/sites/customer.test.conf" &&
   -f "$uninstall_root/etc/php/8.3/fpm/pool.d/lp-alice.conf" &&
   -f "$uninstall_root/var/lib/mysql/alice_app" &&
   -f "$uninstall_root/var/lib/lpanel/panel.db" &&
   -f "$uninstall_root/var/lib/lpanel-agent/update-backups/panel-backup.db" &&
   ! -e "$uninstall_root/mariadb.calls" ]]
retired="$uninstall_root/etc/nginx/conf.d/lpanel-00-default.conf"
grep -Fxq 'server_names_hash_bucket_size 512;' "$retired"
grep -Fxq 'include /etc/nginx/lpanel/sites/*.conf;' "$uninstall_root/etc/nginx/conf.d/lpanel-sites.conf"
python3 - "$retired" <<'PY'
from pathlib import Path
import re
import sys

config = Path(sys.argv[1]).read_text()
http, tls = [set(block.splitlines()) for block in re.findall(r"server \{\n([^}]+)\}", config)]
assert http == {"    listen 80 default_server;", "    listen [::]:80 default_server;",
                "    server_name _;", "    return 444;"}
assert tls == {"    listen 443 ssl http2 default_server;", "    listen [::]:443 ssl http2 default_server;",
               "    server_name _;", "    ssl_protocols TLSv1.2 TLSv1.3;",
               "    ssl_reject_handshake on;", "    return 444;"}
assert "include" not in config
PY

assert_maintenance() {
  local guard="$uninstall_root/etc/systemd/system/lpanel-api.service.d/50-lpanel-purge.conf"
  [[ -f "$guard" && ! -e "$uninstall_root/active/lpanel-api.service" &&
     ! -e "$uninstall_root/active/lpanel-update.timer" ]]
  if [[ -f "$uninstall_root/etc/systemd/system/lpanel-api.service" ]]; then
    rm -f -- "$uninstall_root/api-start-condition"
    systemctl daemon-reload
    systemctl start lpanel-api.service
    [[ ! -e "$uninstall_root/active/lpanel-api.service" ]]
  fi
}

for failure in reject-config reject-restart stale-nginx-generation; do
  fixture "$failure"
  cp -a "$uninstall_root/etc/nginx" "$test_tmp/nginx-before"
  touch "$uninstall_root/$failure"
  if bash "$release/uninstall.sh" >"$test_tmp/$failure.log" 2>&1; then
    echo "Uninstall succeeded despite $failure" >&2
    exit 1
  fi
  diff -r "$test_tmp/nginx-before" "$uninstall_root/etc/nginx"
  rm -rf -- "$test_tmp/nginx-before"
  [[ -f "$uninstall_root/etc/systemd/system/lpanel-api.service" &&
     -L "$uninstall_root/etc/systemd/system/multi-user.target.wants/lpanel-api.service" ]]
  assert_maintenance
  grep -qx active "$uninstall_root/nginx.state"
  grep -qx '0123456789abcdef0123456789abcdef' "$uninstall_root/nginx.loaded"
  grep -Fq 'Re-run to resume' "$test_tmp/$failure.log"
  if [[ "$failure" == stale-nginx-generation ]]; then
    grep -Fq 'nginx did not serve the uninstall generation' "$test_tmp/$failure.log"
  fi
  rm -- "$uninstall_root/$failure"
  bash "$saved"
  assert_removed
done

for failure in reject-daemon-reload reject-unit-removal reject-hook-removal; do
  fixture "$failure"
  touch "$uninstall_root/$failure"
  if bash "$release/uninstall.sh" >"$test_tmp/$failure.log" 2>&1; then
    echo "Uninstall succeeded despite $failure" >&2
    exit 1
  fi
  [[ -f "$uninstall_root/etc/systemd/system/lpanel-api.service" &&
     -L "$uninstall_root/etc/systemd/system/multi-user.target.wants/lpanel-api.service" &&
     -L "$uninstall_root/run/systemd/system/local.target.wants/lpanel-cloudflare-ips.timer" &&
     -f "$uninstall_root/etc/systemd/system/nginx.service.d/50-lpanel-probe.conf" &&
     -f "${saved%/*}/nginx.done" && ! -f "${saved%/*}/units.done" ]]
  assert_maintenance
  if [[ "$failure" == reject-unit-removal ]]; then [[ -f "$uninstall_root/unit-removal-refused" ]]; fi
  rm -- "$uninstall_root/$failure"
  bash "$saved"
  assert_removed
  [[ "$(grep -Fxc 'restart nginx' "$uninstall_root/systemctl.calls")" == 1 ]]
done

fixture reject-stop
touch "$uninstall_root/reject-stop-lpanel-api.service"
if bash "$release/uninstall.sh"; then exit 1; fi
assert_maintenance
[[ ! -e "${saved%/*}/maintenance.done" && ! -e "$uninstall_root/nginx.calls" ]]
rm "$uninstall_root/reject-stop-lpanel-api.service"
bash "$saved"
assert_removed

fixture reject-maintenance-reload
touch "$uninstall_root/reject-maintenance-reload"
if bash "$release/uninstall.sh"; then exit 1; fi
[[ ! -e "$uninstall_root/active/lpanel-api.service" &&
   ! -e "${saved%/*}/maintenance.done" && ! -e "$uninstall_root/nginx.calls" ]]
rm "$uninstall_root/reject-maintenance-reload"
assert_maintenance
bash "$saved"
assert_removed

interrupt_uninstall() {
  local pid status=0
  bash "$release/uninstall.sh" >"$test_tmp/interrupted.log" 2>&1 &
  pid=$!
  printf '%s\n' "$pid" >"$uninstall_root/runner.pid"
  wait "$pid" || status=$?
  [[ "$status" == 137 ]]
  # Wait for children that inherited the lock to observe the interruption.
  flock -w 5 "$uninstall_root/run/lpanel-update.lock" true
}

fixture interrupted-nginx
journal="$uninstall_root/var/lib/lpanel-agent/transactions/system-nginx.restart"
dropin="$uninstall_root/etc/systemd/system/nginx.service.d/50-lpanel-probe.conf"
cp -a "$uninstall_root/etc/nginx" "$test_tmp/boot-nginx"
touch "$uninstall_root/interrupt-nginx-removal"
interrupt_uninstall
[[ -f "$dropin" && -f "$journal/decision" && ! -s "$journal/decision" &&
   -f "$uninstall_root/etc/systemd/system/lpanel-api.service" &&
   -L "$uninstall_root/etc/systemd/system/multi-user.target.wants/lpanel-api.service" &&
   ! -e "$uninstall_root/etc/nginx/conf.d/lpanel-panel.conf" ]]
"$uninstall_root/usr/local/sbin/lpanel-system" recover-nginx --boot
diff -r "$test_tmp/boot-nginx" "$uninstall_root/etc/nginx"
[[ ! -e "$journal" ]]
rm -- "$uninstall_root/interrupt-nginx-removal"
assert_maintenance
bash "$saved"
assert_removed

fixture interrupted-units
touch "$uninstall_root/interrupt-unit-removal"
interrupt_uninstall
[[ -f "${saved%/*}/nginx.done" && -d "${saved%/*}/units-backup" &&
   ! -e "$uninstall_root/etc/systemd/system/lpanel-api.service" &&
   ! -e "$uninstall_root/var/lib/lpanel-agent/transactions/system-nginx.restart" ]]
rm -- "$uninstall_root/interrupt-unit-removal"
# Runtime enablement directories may be empty after reboot.
rm -rf -- "$uninstall_root/run/systemd/system"
# Fail the retry and verify the original unit and enablement links were recovered.
touch "$uninstall_root/reject-hook-removal"
if bash "$saved"; then exit 1; fi
[[ -f "$uninstall_root/etc/systemd/system/lpanel-api.service" &&
   -L "$uninstall_root/etc/systemd/system/multi-user.target.wants/lpanel-api.service" &&
   -L "$uninstall_root/run/systemd/system/local.target.wants/lpanel-cloudflare-ips.timer" ]]
assert_maintenance
rm -- "$uninstall_root/reject-hook-removal"
bash "$saved"
assert_removed

fixture interrupted-release
touch "$uninstall_root/interrupt-release-removal"
if bash "$release/uninstall.sh" >"$test_tmp/release-removal.log" 2>&1; then exit 1; fi
grep -Fq 'Re-run to resume' "$test_tmp/release-removal.log"
[[ -f "$saved" && ! -e "$release/uninstall.sh" && ! -e "$release/scripts/lpanel-system" ]]
rm -- "$uninstall_root/interrupt-release-removal"
bash "$saved"
assert_removed

fixture transient-update
touch "$uninstall_root/active/lpanel-update-manual.service"
if bash "$release/uninstall.sh" >"$test_tmp/transient.log" 2>&1; then exit 1; fi
grep -Fq 'is active without an installed unit file for rollback' "$test_tmp/transient.log"
if grep -Eq '^stop ' "$uninstall_root/systemctl.calls"; then exit 1; fi
[[ -d "$release" && ! -e "$saved" && ! -e "$uninstall_root/nginx.calls" ]]

for blocked in opt/lpanel 'var/lib/lpanel/snapshots for tenant' var/lib/lpanel-agent/update-backups \
  var/lib/lpanel/pma-tmp etc/nginx/conf.d/lpanel-panel.conf etc/systemd/system/lpanel-api.service home/alice/uploads; do
  fixture "mount-${blocked//[^a-z0-9]/-}"
  printf '%s /dev/sdb ext4\n' "$uninstall_root/${blocked// /\\x20}" >"$uninstall_root/mounts"
  mode=(--purge)
  if [[ "$blocked" == opt/lpanel || "$blocked" == var/lib/lpanel/pma-tmp ]]; then mode=(); fi
  if printf 'panel.example.test\n' | bash "$release/uninstall.sh" "${mode[@]}" >"$test_tmp/mounted.log" 2>&1; then
    echo "Uninstall succeeded with a mount at $blocked" >&2
    exit 1
  fi
  grep -Fq "unmount $uninstall_root/$blocked" "$test_tmp/mounted.log"
  [[ ! -e "$saved" && ! -e "$uninstall_root/systemctl.calls" && ! -e "$uninstall_root/nginx.calls" &&
     ! -e "$uninstall_root/mariadb.calls" && -d "$release" &&
     -f "$uninstall_root/var/lib/lpanel-agent/accounts/alice.json" ]]
done

fixture mount-query-error
touch "$uninstall_root/reject-mount-query"
if bash "$release/uninstall.sh" >"$test_tmp/mount-query.log" 2>&1; then exit 1; fi
grep -Fq 'could not check mounts' "$test_tmp/mount-query.log"
[[ ! -e "$uninstall_root/systemctl.calls" && ! -e "$saved" && -d "$release" ]]

fixture late-mount
printf '%s /dev/sdb ext4\n' "$uninstall_root/opt/lpanel" >"$uninstall_root/mount-on-reload"
if bash "$release/uninstall.sh" >"$test_tmp/late-mount.log" 2>&1; then exit 1; fi
grep -Fq "unmount $uninstall_root/opt/lpanel" "$test_tmp/late-mount.log"
[[ -d "$release" && -f "$saved" ]]
rm -- "$uninstall_root"/{mounts,mount-on-reload}
bash "$saved"
assert_removed

for database in /var/log/lpanel/external.db /var/lib/lpanel/linked.db /var/lib/lpanel/sidecars.db; do
  fixture "external-db-${database##*/}"
  touch "$uninstall_root/var/log/lpanel/external.db"
  ln -s "$uninstall_root/var/log/lpanel/external.db" "$uninstall_root/var/lib/lpanel/linked.db"
  ln -s "$uninstall_root/var/log/lpanel/external.db" "$uninstall_root/var/lib/lpanel/sidecars.db-wal"
  printf 'LPANEL_DB_URL="sqlite:////var/lib/lpanel/panel.db"\n' >>"$uninstall_root/etc/lpanel/lpanel.conf"
  printf 'LPANEL_DB_URL = "sqlite:///%s"\n' "$database" >>"$uninstall_root/etc/lpanel/secrets.env"
  if printf 'panel.example.test\n' | bash "$release/uninstall.sh" --purge >"$test_tmp/database.log" 2>&1; then exit 1; fi
  grep -Fq 'SQLite database is outside the managed purge paths' "$test_tmp/database.log"
  [[ ! -e "$saved" && ! -e "$uninstall_root/systemctl.calls" && -d "$release" ]]
done

fixture orphan
rm "$uninstall_root/var/lib/lpanel-agent/accounts/alice.json"
touch "$uninstall_root/pma-mounted"
if printf 'panel.example.test\n' | bash "$release/uninstall.sh" --purge >"$test_tmp/orphan.log" 2>&1; then exit 1; fi
grep -Fq 'hosted nginx configuration remains' "$test_tmp/orphan.log"
[[ ! -e "$saved" && -f "$uninstall_root/etc/nginx/conf.d/lpanel-sites.conf" &&
   -f "$uninstall_root/var/lib/lpanel/panel.db" && -f "$uninstall_root/pma-mounted" ]]

fixture unmount-error
touch "$uninstall_root"/{pma-mounted,reject-unmount}
if bash "$release/uninstall.sh" >"$test_tmp/unmount.log" 2>&1; then exit 1; fi
assert_maintenance
[[ -e "$uninstall_root/pma-mounted" && -f "${saved%/*}/pma-pool.done" && ! -f "${saved%/*}/pma-storage.done" ]]
rm -- "$uninstall_root/reject-unmount"
bash "$saved"
assert_removed

start_fake_pma() {
  (cd / && python3 -I - "$uninstall_root" <<'PY'
from pathlib import Path
import socket
import sys

root = Path(sys.argv[1])
path = root / "run/php/lpanel-pma.sock"
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
    server.bind(str(path))
    server.listen()
    server.settimeout(0.05)
    (root / "pma-ready").touch()
    while not (root / "pma-stop").exists():
        try:
            connection, _ = server.accept()
        except TimeoutError:
            continue
        connection.close()
path.unlink()
PY
  ) &
  pma_pid=$!
  for _ in {1..50}; do
    if [[ -f "$uninstall_root/pma-ready" ]]; then return; fi
    sleep 0.1
  done
  return 1
}

fixture stale-pma
cp "$repo/agent/crates/agent/templates/phpmyadmin-pool.conf" "$uninstall_root/etc/php/8.3/fpm/pool.d/lpanel-pma.conf"
touch "$uninstall_root"/{pma-active,pma-mounted,stale-pma-reload}
start_fake_pma
if bash "$release/uninstall.sh" >"$test_tmp/stale-pma.log" 2>&1; then exit 1; fi
grep -Fq 'still accepts connections' "$test_tmp/stale-pma.log"
[[ -f "$uninstall_root/etc/php/8.3/fpm/pool.d/lpanel-pma.conf" && -f "$uninstall_root/pma-mounted" ]]
assert_maintenance
rm -- "$uninstall_root/stale-pma-reload"
bash "$saved"
wait "$pma_pid"
pma_pid=""
assert_removed

fixture failed-pma-reload
cp "$repo/agent/crates/agent/templates/phpmyadmin-pool.conf" "$uninstall_root/etc/php/8.3/fpm/pool.d/lpanel-pma.conf"
touch "$uninstall_root"/{pma-active,fail-pma-reload,etc/systemd/system/php8.3-fpm.service}
if bash "$release/uninstall.sh"; then exit 1; fi
[[ -f "$uninstall_root/etc/php/8.3/fpm/pool.d/lpanel-pma.conf" && -f "$uninstall_root/pma-active" ]]
grep -Fxq 'start -- php8.3-fpm.service' "$uninstall_root/systemctl.calls"
assert_maintenance
rm -- "$uninstall_root/fail-pma-reload"
bash "$saved"
assert_removed

start_fake_agent() {
  (cd / && python3 -I - "$uninstall_root" "$1" "$fake_agent_socket" <<'PY'
import json
from pathlib import Path
import shutil
import socket
import subprocess
import sys

root = Path(sys.argv[1])
mode = sys.argv[2]
guard = root / "etc/systemd/system/lpanel-api.service.d/50-lpanel-purge.conf"
users = {"complete": ("alice",), "partial": ("alice", "bob"), "resume": ("bob",)}[mode]
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
    server.bind(str(root / sys.argv[3].lstrip("/")))
    server.listen()
    # The uninstall guards are published and fsynced before the agent call.
    server.settimeout(90)
    for user in users:
        conn, _ = server.accept()
        with conn, conn.makefile("rb") as request:
            payload = json.loads(request.readline())
            assert payload == {"id": user, "op": "account.delete", "params": {"user": user, "force": True}}
            assert not (root / "active/lpanel-api.service").exists()
            assert guard.is_file()
            assert (root / "api-start-condition").read_text().strip() == str(guard)
            if user == "bob" and mode == "partial":
                # Closing without a reply leaves the deletion outcome uncertain.
                continue
            if user == "alice":
                subprocess.run(["mariadb", "alice"], check=True)
                shutil.rmtree(root / "home/alice")
                (root / "etc/nginx/lpanel/sites/customer.test.conf").unlink()
                (root / "etc/php/8.3/fpm/pool.d/lp-alice.conf").unlink()
            (root / f"var/lib/lpanel-agent/accounts/{user}.json").unlink()
            result = {"id": user, "ok": True, "result": {"user": user, "deleted": True}}
            conn.sendall(json.dumps(result).encode() + b"\n")
PY
  ) &
  agent_pid=$!
  local deadline=$((SECONDS + 10))
  until [[ -S "$uninstall_root$fake_agent_socket" ]]; do
    (( SECONDS < deadline )) && kill -0 "$agent_pid" || return 1
    sleep 0.05
  done
}

wait_fake_agent() {
  wait "$agent_pid"
  agent_pid=""
  rm -f -- "$uninstall_root$fake_agent_socket"
}

fixture purge
touch "$uninstall_root/etc/systemd/system/lpanel-update.service.d/90-e2e.conf"
fake_agent_socket=/run/lpanel/override.sock
printf 'LPANEL_AGENT_SOCKET=/run/lpanel/wrong.sock\n' >>"$uninstall_root/etc/lpanel/lpanel.conf"
cat >>"$uninstall_root/etc/lpanel/secrets.env" <<'ENV'
; systemd comment
LPANEL_AGENT_SOCKET = "/run/lpanel/over\
ride.sock"
LPANEL_DB_URL = 'sqlite:////var/lib/lpanel/custom db.sqlite'
LPANEL_OTHER_SETTING=$(exit 1)
ENV
touch "$uninstall_root/var/lib/lpanel/custom db.sqlite" "$uninstall_root/pma-mounted"
start_fake_agent complete
(cd "$test_tmp/caller" && printf 'panel.example.test\n' | PYTHONPATH="$PWD" bash "$release/uninstall.sh" --purge)
wait_fake_agent
assert_removed
assert_purged
[[ ! -e "$uninstall_root/home/alice" &&
   ! -e "$uninstall_root/etc/nginx/conf.d/lpanel-00-default.conf" &&
   ! -e "$uninstall_root/etc/nginx/lpanel/sites/customer.test.conf" &&
   ! -e "$uninstall_root/etc/nginx/conf.d/lpanel-sites.conf" &&
   ! -e "$uninstall_root/etc/php/8.3/fpm/pool.d/lp-alice.conf" &&
   ! -e "$uninstall_root/var/lib/mysql/alice_app" &&
   ! -e "$uninstall_root/var/lib/lpanel" &&
   ! -e "$uninstall_root/var/lib/lpanel-agent/update-backups" &&
   -f "$uninstall_root/etc/lpanel/secrets.env" &&
   "$(stat -c %a "$uninstall_root/etc/lpanel")" == 700 ]]
grep -Fxq alice "$uninstall_root/mariadb.calls"

fixture partial-purge
touch "$uninstall_root/var/lib/lpanel-agent/accounts/bob.json"
start_fake_agent partial
if printf 'panel.example.test\n' | bash "$release/uninstall.sh" --purge >"$test_tmp/partial.log" 2>&1; then exit 1; fi
wait_fake_agent
grep -Fq 'Incomplete agent response while purging bob' "$test_tmp/partial.log"
grep -Fq 'Re-run to resume' "$test_tmp/partial.log"
[[ ! -e "$uninstall_root/var/lib/lpanel-agent/accounts/alice.json" &&
   -f "$uninstall_root/var/lib/lpanel-agent/accounts/bob.json" ]]
assert_maintenance

touch "$uninstall_root/reject-config"
start_fake_agent resume
if bash "$saved" >"$test_tmp/teardown.log" 2>&1; then exit 1; fi
wait_fake_agent
grep -Fq 'nginx rejected the removal' "$test_tmp/teardown.log"
[[ ! -e "$uninstall_root/var/lib/lpanel-agent/accounts/bob.json" ]]
assert_maintenance
rm -- "$uninstall_root/reject-config"
touch "$uninstall_root/reject-data-removal"
if bash "$release/uninstall.sh" >"$test_tmp/data-removal.log" 2>&1; then exit 1; fi
[[ -d "$release" && -f "$uninstall_root/var/lib/lpanel/panel.db" ]]
assert_maintenance
rm -- "$uninstall_root/reject-data-removal"
bash "$saved"
assert_removed
assert_purged

fixture full-purge
start_fake_agent complete
printf 'panel.example.test\n' | bash "$release/uninstall.sh" --purge --purge-config
wait_fake_agent
assert_removed
assert_purged
[[ ! -e "$uninstall_root/etc/lpanel" ]]

fixture purge-config
if printf 'wrong.example.test\n' | bash "$release/uninstall.sh" --purge-config >"$test_tmp/config-refused" 2>&1; then exit 1; fi
grep -Fq 'panel domain did not match' "$test_tmp/config-refused"
[[ ! -e "$saved" && -f "$uninstall_root/etc/lpanel/secrets.env" ]]
printf 'ssl_certificate /etc/lpanel/ssl/customer.test/fullchain.pem;\n' >"$uninstall_root/etc/nginx/lpanel/sites/customer.test.conf"
if printf 'panel.example.test\n' | bash "$release/uninstall.sh" --purge-config >"$test_tmp/config-tls-refused" 2>&1; then exit 1; fi
grep -Fq 'hosted nginx configuration uses /etc/lpanel' "$test_tmp/config-tls-refused"
[[ ! -e "$saved" ]]
: >"$uninstall_root/etc/nginx/lpanel/sites/customer.test.conf"
printf 'panel.example.test\n' | bash "$release/uninstall.sh" --purge-config
assert_removed
[[ ! -e "$uninstall_root/etc/lpanel" && -f "$uninstall_root/var/lib/lpanel/panel.db" ]]

fixture node
rm -- "$uninstall_root/etc/systemd/system/"lpanel-*.{service,timer}
cp "$repo/packaging/systemd/node/"*.{service,timer} "$uninstall_root/etc/systemd/system/"
printf 'LPANEL_ROLE=node\nLPANEL_PANEL_URL=https://panel.example.test\n' >"$uninstall_root/etc/lpanel/lpanel.conf"
touch "$uninstall_root/active/"{lpanel-node.service,lpanel-node-firewall.service}
ln -s ../lpanel-node.service "$uninstall_root/etc/systemd/system/multi-user.target.wants/lpanel-node.service"
touch "$uninstall_root/reject-daemon-reload"
if bash "$release/uninstall.sh"; then exit 1; fi
[[ -d "$release" && -f "$uninstall_root/etc/systemd/system/lpanel-node-firewall.service" &&
   -L "$uninstall_root/etc/systemd/system/multi-user.target.wants/lpanel-node.service" &&
   ! -e "$uninstall_root/active/lpanel-node.service" && ! -e "$uninstall_root/active/lpanel-node-firewall.service" ]]
rm -- "$uninstall_root/reject-daemon-reload"
bash "$saved"
[[ ! -e "$release" && ! -f "$uninstall_root/etc/systemd/system/lpanel-node.service" &&
   ! -f "$uninstall_root/etc/systemd/system/lpanel-node-firewall.service" &&
   ! -e "$uninstall_root/nginx.calls" && -f "$uninstall_root/var/lib/lpanel/panel.db" ]]
grep -Fxq 'stop -- lpanel-node-firewall.service' "$uninstall_root/systemctl.calls"

fixture node-purge
rm -- "$uninstall_root/etc/systemd/system/"lpanel-*.{service,timer,socket}
cp "$repo/packaging/systemd/node/"*.{service,timer} "$uninstall_root/etc/systemd/system/"
printf 'LPANEL_ROLE=node\nLPANEL_PANEL_URL=https://panel.example.test\n' >"$uninstall_root/etc/lpanel/lpanel.conf"
mkdir -p "$uninstall_root"/{srv/lpanel-apps,etc/nginx/lpanel/apps}
printf '# Managed by Lpanel — Node.js app vhosts\ninclude /etc/nginx/lpanel/apps/*.conf;\n' \
  >"$uninstall_root/etc/nginx/conf.d/lpanel-apps.conf"
touch "$uninstall_root/srv/lpanel-apps/tenant"
if printf 'panel.example.test\n' | bash "$release/uninstall.sh" --purge >"$test_tmp/node-purge-refused" 2>&1; then exit 1; fi
grep -Fq 'remove hosted node apps before purging' "$test_tmp/node-purge-refused"
[[ -f "$uninstall_root/srv/lpanel-apps/tenant" ]]
rm -- "$uninstall_root/srv/lpanel-apps/tenant"
printf 'panel.example.test\n' | bash "$release/uninstall.sh" --purge --purge-config
[[ ! -e "$uninstall_root/srv/lpanel-apps" && ! -e "$uninstall_root/etc/nginx/lpanel/apps" &&
   ! -e "$uninstall_root/etc/nginx/conf.d/lpanel-apps.conf" && ! -e "$uninstall_root/etc/lpanel" ]]

printf 'Uninstall tests passed\n'
