#!/usr/bin/env bash
# Test the installer's provider branches with stubbed package and service commands.
set -Eeuo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
export MYSQL_TEST_ROOT="$work"
export MYSQL_TEST_RELEASE="$work/release"
mkdir -p "$work/release/"{packaging,bin} "$work/usr/sbin"
cp "$repo/packaging/percona-archive-keyring.asc" "$work/release/packaging/"
cat >"$work/release/bin/lpanel-agent" <<'STUB'
#!/usr/bin/env bash
[[ "$*" == check-mysql && "$LPANEL_MYSQL_PROVIDER" == percona && "${PERCONA_FAIL_STAGE:-}" != agent ]]
STUB
chmod +x "$work/release/bin/lpanel-agent"

sed -e 's|^ETC=.*|ETC="$MYSQL_TEST_ROOT/etc/lpanel"|' \
  -e 's|^LOG=.*|LOG="$MYSQL_TEST_ROOT/log"|' \
  -e 's|/etc/systemd/system /run/systemd/system /etc|"$MYSQL_TEST_ROOT/etc/systemd/system" "$MYSQL_TEST_ROOT/run/systemd/system" "$MYSQL_TEST_ROOT/etc"|g' \
  -e 's|/var/lib/mysql|$MYSQL_TEST_ROOT/var/lib/mysql|g' \
  -e 's|/etc/apt/|$MYSQL_TEST_ROOT/etc/apt/|g' \
  -e 's|/etc/mysql|$MYSQL_TEST_ROOT/etc/mysql|g' \
  -e 's|mysql_startup=/etc/systemd/system/|mysql_startup=$MYSQL_TEST_ROOT/etc/systemd/system/|' \
  -e 's|/run/lpanel-update.lock|$MYSQL_TEST_ROOT/update.lock|g' \
  -e 's|/usr/sbin/policy-rc.d|$MYSQL_TEST_ROOT/usr/sbin/policy-rc.d|g' \
  -e 's|/etc/alternatives/|$MYSQL_TEST_ROOT/etc/alternatives/|g' \
  -e 's|/var/lib/dpkg/alternatives/|$MYSQL_TEST_ROOT/var/lib/dpkg/alternatives/|g' \
  -e 's|/etc/init.d/|$MYSQL_TEST_ROOT/etc/init.d/|g' \
  -e 's|/etc/init/|$MYSQL_TEST_ROOT/etc/init/|g' \
  -e 's|/etc/default/|$MYSQL_TEST_ROOT/etc/default/|g' \
  -e 's|/etc/apparmor.d/|$MYSQL_TEST_ROOT/etc/apparmor.d/|g' \
  -e 's| /var/log/mysql /run/mysqld| $MYSQL_TEST_ROOT/var/log/mysql $MYSQL_TEST_ROOT/run/mysqld|g' \
  -e '$d' "$repo/install.sh" >"$work/installer"
cat >>"$work/installer" <<'STUB'
preflight() {
  ARCH=arm64
  case "${MYSQL_TEST_OS:-ubuntu}" in
    debian) OS_ID=debian; OS_VER=12 ;;
    ubuntu) OS_ID=ubuntu; OS_VER=24.04 ;;
  esac
}
choose_role() { ROLE="${ROLE:-panel}"; }
dpkg-query() {
  if [[ "$#" == 2 ]]; then
    if [[ -f "$MYSQL_TEST_ROOT/packages" ]]; then cat "$MYSQL_TEST_ROOT/packages"; fi
  elif [[ "${*: -1}" == "${INSTALLED_DATABASE:-}" ]] ||
       grep -q "^${*: -1}"$'\t' "$MYSQL_TEST_ROOT/packages" 2>/dev/null; then
    printf 'installed'
  else
    return 1
  fi
}
dpkg() {
  local package="${*: -1}" state="$MYSQL_TEST_ROOT/packages"
  [[ "$1 $2 $3" == '--force-remove-reinstreq --purge --' ]] || return 1
  # Rollback must stop the service and restore the startup guard first.
  [[ ! -f "$MYSQL_TEST_ROOT/mysql.service.active" ]] || return 1
  [[ "$(readlink "$MYSQL_TEST_ROOT/etc/systemd/system/mysql.service")" == /dev/null ]] || return 1
  [[ "$package" == "$(head -1 "$state" | cut -f1)" ]] || return 1
  sed -i '1d' "$state"
  if [[ ! -s "$state" ]]; then rm -- "$state"; fi
}

systemctl() {
  local unit="${*: -1}"
  local active="$MYSQL_TEST_ROOT/$unit.active"
  local units="$MYSQL_TEST_ROOT/etc/systemd/system"
  case "$1" in
    show)
      case "$2" in
        --property=LoadState)
          if [[ -L "$units/$unit" ]]; then printf 'masked\n'; else printf 'loaded\n'; fi ;;
        --property=FragmentPath) printf '/usr/lib/systemd/system/mysql.service\n' ;;
        --property=DropInPaths)
          printf '%s/mysql.service.d/lpanel.conf\n' "$units"
          if [[ "${PERCONA_FAIL_STAGE:-}" == override ]]; then printf 'another.conf\n'; fi ;;
        --property=ActiveState)
          if [[ -f "$active" ]]; then
            printf 'active\n'
          elif [[ -f "$MYSQL_TEST_ROOT/$unit.failed" ]]; then
            printf 'failed\n'
          else
            printf 'inactive\n'
          fi ;;
      esac
      return 0 ;;
    is-active) [[ -f "$active" ]]; return ;;
    is-enabled)
      if [[ "$(readlink "$units/$unit")" == /dev/null ]]; then
        printf 'masked\n'
        return 1
      fi
      return 4 ;;
  esac
  printf 'systemctl %s\n' "$*" >>"$MYSQL_TEST_ROOT/commands"
  case "$1:$unit" in
    mask:*)
      mkdir -p "$units"
      ln -sfn /dev/null "$units/$unit" ;;
    unmask:mysql.service)
      test -f "$MYSQL_TEST_ROOT/effective-checked" || return 1
      rm -- "$units/$unit" ;;
    stop:*) rm -f -- "$active" ;;
    reset-failed:*) rm -f -- "$MYSQL_TEST_ROOT/$unit.failed" ;;
    start:mysql.service)
      test ! -L "$units/$unit" || return 1
      test -f "$MYSQL_TEST_ROOT/effective-checked" || return 1
      grep -Fxq 'ExecStartPre=' "$units/mysql.service.d/lpanel.conf" || return 1
      grep -Fxq "ExecStart=/usr/sbin/mysqld --defaults-file=$MYSQL_TEST_ROOT/etc/mysql/my.cnf --defaults-group-suffix= --persisted-globals-load=OFF --mysqlx=OFF" \
        "$units/mysql.service.d/lpanel.conf" || return 1
      if [[ "${PERCONA_FAIL_STAGE:-}" == start-failed ]]; then
        touch "$MYSQL_TEST_ROOT/$unit.failed"
        return 1
      fi
      touch "$active"
      [[ "${PERCONA_FAIL_STAGE:-}" != start ]] ;;
    start:*) touch "$active" ;;
    enable:mysql.service)
      enable_fixture_unit "$unit"
      [[ "${PERCONA_FAIL_STAGE:-}" != enable ]] ;;
  esac
}
enable_fixture_unit() {
  local unit="$1" wants="$MYSQL_TEST_ROOT/etc/systemd/system/multi-user.target.wants"
  mkdir -p "$wants"
  ln -sfn "/usr/lib/systemd/system/$unit" "$wants/$unit"
}

apt-get() {
  printf 'apt %s\n' "$*" >>"$MYSQL_TEST_ROOT/commands"
  case " $* " in
    *' APT::Update::Error-Mode=any '*)
      [[ "${PERCONA_FAIL_STAGE:-}" != update ]] ;;
    *' postfix '*)
      # Simulate the Exim removal that APT requires when installing Postfix.
      [[ " $* " != *' --no-remove '* && " $* " != *'server-client '* && " $* " != *' mariadb-client '* ]] || return 1
      test -f "$MYSQL_TEST_ROOT/exim-installed" || return 1
      rm -- "$MYSQL_TEST_ROOT/exim-installed" ;;
    *' mariadb-server '*|*' percona-server-server '*)
      [[ " $* " == *' --no-remove '* ]] || return 1
      if [[ " $* " == *' percona-server-server '* ]]; then
        if [[ " $* " == *' --download-only '* ]]; then
          [[ "${PERCONA_FAIL_STAGE:-}" != download ]]; return
        fi
        [[ " $* " == *' --no-download '* && "$MYSQL_TEST_NETNS" == private ]] || return 1
        [[ "$PERCONA_TELEMETRY_DISABLE" == 1 ]] || return 1
        test -s "$MYSQL_TEST_ROOT/etc/apt/keyrings/lpanel-percona.asc" || return 1
        test "$(readlink "$MYSQL_TEST_ROOT/etc/systemd/system/percona-telemetry-agent.service")" = /dev/null || return 1
        test "$(readlink "$MYSQL_TEST_ROOT/etc/systemd/system/mysql.service")" = /dev/null || return 1
        test ! -e "$MYSQL_TEST_ROOT/mysql.service.active" || return 1
        [[ -x "$MYSQL_TEST_ROOT/usr/sbin/policy-rc.d" ]] || return 1
        local status=0
        "$MYSQL_TEST_ROOT/usr/sbin/policy-rc.d" mysql start || status=$?
        [[ "$status" == 101 ]] || return 1
        # Simulate maintainer scripts changing configuration, package status,
        # boot links and the initially empty bootstrap data directory.
        printf 'private MySQL bootstrap\n' >>"$MYSQL_TEST_ROOT/commands"
        enable_fixture_unit mysql.service
        enable_fixture_unit percona-telemetry-agent.service
        mkdir -p "$MYSQL_TEST_ROOT"/{etc/rc2.d,etc/mysql/mysql.conf.d,var/lib/mysql}
        ln -sfn ../init.d/mysql "$MYSQL_TEST_ROOT/etc/rc2.d/S01mysql"
        if [[ "${PERCONA_FAIL_STAGE:-}" != missing-include ]]; then
          printf '!includedir %s/etc/mysql/mysql.conf.d/\n' "$MYSQL_TEST_ROOT" >"$MYSQL_TEST_ROOT/etc/mysql/mysql.cnf"
          ln -sfn mysql.cnf "$MYSQL_TEST_ROOT/etc/mysql/my.cnf"
        fi
        printf 'package replacement\n' >"$MYSQL_TEST_ROOT/etc/mysql/mysql.conf.d/vendor.cnf"
        chmod 644 "$MYSQL_TEST_ROOT/etc/mysql/mysql.conf.d/vendor.cnf"
        printf '%s\tinstalled\n' percona-server-server percona-server-client libperconaserverclient24 percona-server-common \
          >"$MYSQL_TEST_ROOT/packages"
        touch "$MYSQL_TEST_ROOT/var/lib/mysql/ibdata1"
        if [[ "${PERCONA_FAIL_STAGE:-}" == signal ]]; then kill -TERM "$BASHPID"; fi
        [[ "${PERCONA_FAIL_STAGE:-}" != packages ]]
      fi ;;
  esac
}
unshare() {
  [[ "$1 $2 $3 $4 $5" == '--net -- python3 -I -c' ]] || return 1
  [[ "$6" == *'subprocess.run(["ip", "link", "set", "dev", "lo", "up"], check=True)'* ]] || return 1
  shift 6
  [[ "${PERCONA_FAIL_STAGE:-}" != isolation ]] || return 1
  printf 'namespace created\n' >>"$MYSQL_TEST_ROOT/commands"
  [[ "${PERCONA_FAIL_STAGE:-}" != loopback ]] || return 1
  MYSQL_TEST_NETNS=private "$@"
}
debconf-set-selections() { cat >>"$MYSQL_TEST_ROOT/debconf"; }
mariadb() {
  printf 'mariadb %s\n' "$*" >>"$MYSQL_TEST_ROOT/commands"
  cat >"$MYSQL_TEST_ROOT/configure.sql"
}
mysql() {
  printf 'mysql %s\n' "$*" >>"$MYSQL_TEST_ROOT/commands"
  cat >>"$MYSQL_TEST_ROOT/configure.sql"
  printf '%s\n' "${MYSQL_VERIFICATION:-1}"
}
runuser() {
  [[ "$1 $2 $3 $4" == '-u mysql -- /usr/sbin/mysqld' ]] || return 1
  shift 4
  printf 'mysqld %s\n' "$*" >>"$MYSQL_TEST_ROOT/commands"
  [[ "$1 $2 $3 $4" == "--defaults-file=$MYSQL_TEST_ROOT/etc/mysql/my.cnf --defaults-group-suffix= --persisted-globals-load=OFF --mysqlx=OFF" ]] || return 1
  [[ "$(readlink "$MYSQL_TEST_ROOT/etc/systemd/system/mysql.service")" == /dev/null ]] || return 1
  [[ ! -f "$MYSQL_TEST_ROOT/mysql.service.active" ]] || return 1
  grep -Fxq 'skip-networking = ON' "$MYSQL_TEST_ROOT/etc/mysql/mysql.conf.d/zz-lpanel.cnf" || return 1
  grep -Fxq 'mysqlx = OFF' "$MYSQL_TEST_ROOT/etc/mysql/mysql.conf.d/zz-lpanel.cnf" || return 1
  grep -Fxq 'percona-telemetry-disable = ON' "$MYSQL_TEST_ROOT/etc/mysql/mysql.conf.d/zz-lpanel.cnf" || return 1
  case "$5 ${6:-}" in
    '--validate-config ') [[ "${PERCONA_FAIL_STAGE:-}" != config ]] ;;
    '--verbose --help')
      local network=TRUE admin='(No default value)'
      if [[ "${PERCONA_FAIL_STAGE:-}" == listener ]]; then network=FALSE; fi
      if [[ "${PERCONA_FAIL_STAGE:-}" == admin ]]; then admin=192.0.2.15; fi
      printf 'Variables (--variable-name=value)\nskip-networking %s\nadmin-address %s\n' "$network" "$admin"
      printf 'socket /run/mysqld/mysqld.sock\ndatadir /var/lib/mysql/\n'
      touch "$MYSQL_TEST_ROOT/effective-checked" ;;
    *) return 1 ;;
  esac
}
panel_main() {
  RELEASE_DIR="$MYSQL_TEST_RELEASE"
  check_mysql_provider
  touch "$MYSQL_TEST_ROOT/exim-installed"
  install_packages
  if [[ "$MYSQL_PROVIDER" == mariadb ]]; then setup_mariadb; fi
}
node_main() { return 55; }

main "$@"
STUB

MYSQL_TEST_OS=debian bash "$work/installer"
grep -Fxq 'apt install -y -qq --no-remove --no-install-recommends mariadb-server mariadb-client' "$work/commands"
[[ ! -e "$work/exim-installed" ]]
grep -Fxq 'systemctl enable --now mariadb' "$work/commands"
grep -q 'mysql.global_priv' "$work/configure.sql"
[[ ! -d "$work/etc/apt" ]]

: >"$work/commands"
: >"$work/configure.sql"
MYSQL_TEST_OS=debian bash "$work/installer" --mysql-provider percona
grep -Fxq 'apt install -y -qq --no-remove --no-install-recommends percona-server-server percona-server-client --download-only' "$work/commands"
grep -Fxq 'apt install -y -qq --no-remove --no-install-recommends percona-server-server percona-server-client --no-download' "$work/commands"
[[ ! -e "$work/exim-installed" ]]
grep -Eq '^mysqld .* --validate-config$' "$work/commands"
grep -Fxq 'systemctl start mysql.service' "$work/commands"
grep -Fxq 'systemctl enable mysql.service' "$work/commands"
grep -Fxq 'percona' "$work/etc/lpanel/mysql-provider"
grep -Fxq 'mysql --no-defaults --no-login-paths --protocol=socket --socket=/run/mysqld/mysqld.sock -uroot --batch --skip-column-names' "$work/commands"
grep -q "plugin='auth_socket'" "$work/configure.sql"
grep -q '@@GLOBAL.partial_revokes = 0' "$work/configure.sql"
grep -q '@@GLOBAL.skip_networking = 1' "$work/configure.sql"
[[ ! -e "$work/usr/sbin/policy-rc.d" && ! -L "$work/etc/systemd/system/mysql.service" ]]
grep -q 'CREATE TABLE IF NOT EXISTS lpanel_internal.phpmyadmin_logins' "$work/configure.sql"
grep -Eq 'arch=arm64 signed-by=.*lpanel-percona.asc] https://repo.percona.com/ps-84-lts/apt bookworm main$' \
  "$work/etc/apt/sources.list.d/lpanel-percona.list"
grep -Eq 'arch=arm64 signed-by=.*lpanel-percona.asc] https://repo.percona.com/telemetry/apt bookworm main$' \
  "$work/etc/apt/sources.list.d/lpanel-percona.list"
cmp "$repo/packaging/percona-archive-keyring.asc" "$work/etc/apt/keyrings/lpanel-percona.asc"
if grep -Eq 'mariadb-server|mysql.global_priv' "$work/commands" "$work/configure.sql"; then exit 1; fi

rejected() {
  local diagnostic="$1"
  shift
  if "$@" >"$work/output" 2>&1; then
    printf 'Unexpected installer success: %s\n' "$diagnostic" >&2
    exit 1
  fi
  if ! grep -Fq -- "$diagnostic" "$work/output"; then
    cat "$work/output" >&2
    return 1
  fi
}

rejected 'only available on panel servers' bash "$work/installer" --role node --mysql-provider percona
rejected 'must be' bash "$work/installer" --mysql-provider sqlite
rejected 'does not replace existing MySQL providers' env MYSQL_TEST_ROOT="$work/conflict" INSTALLED_DATABASE=mariadb-server \
  bash "$work/installer" --mysql-provider percona --force
rejected 'does not replace existing MySQL providers' env MYSQL_TEST_ROOT="$work/conflict" INSTALLED_DATABASE=percona-server-server \
  bash "$work/installer" --force
rejected 'use the original provider' bash "$work/installer"

# A retry with a running, verified provider must leave service activity alone.
cp -a "$work/etc" "$work/verified-etc"
: >"$work/commands"
rejected 'failed the local configuration and authentication check' env MYSQL_VERIFICATION=0 \
  bash "$work/installer" --mysql-provider percona
diff -r --no-dereference "$work/verified-etc" "$work/etc"
[[ -f "$work/mysql.service.active" ]]
if grep -Eq '^systemctl (mask|stop|start|restart) mysql.service$' "$work/commands"; then exit 1; fi

# Compare the entire provider state, including modes and dangling symlinks.
provider_state() {
  (
    cd "$1"
    shopt -s nullglob
    local entries=(etc usr var run packages *.active *.failed)
    local present=() entry
    for entry in "${entries[@]}"; do
      if [[ -e "$entry" || -L "$entry" ]]; then present+=("$entry"); fi
    done
    tar --sort=name --mtime=@0 -cf - "${present[@]}"
  )
}
for stage in update download isolation loopback packages signal config missing-include listener admin override start start-failed authentication agent enable; do
  fixture="$work/failure-$stage"
  mkdir -p "$fixture"/{etc/mysql/mysql.conf.d,etc/systemd/system/multi-user.target.wants,run/systemd/system,usr/sbin,var/lib/mysql,log}
  # Preserve an existing policy symlink, custom config, an empty data directory
  # and a telemetry service with pre-existing runtime/boot state.
  ln -s /existing/policy "$fixture/usr/sbin/policy-rc.d"
  printf '[mysqld]\nbind-address = *\n' >"$fixture/etc/mysql/my.cnf"
  printf 'original vendor settings\n' >"$fixture/etc/mysql/mysql.conf.d/vendor.cnf"
  chmod 600 "$fixture/etc/mysql/mysql.conf.d/vendor.cnf"
  if [[ "$stage" == config ]]; then
    mv "$fixture/etc/mysql/my.cnf" "$fixture/etc/mysql/previous.cnf"
    ln -s previous.cnf "$fixture/etc/mysql/my.cnf"
  fi
  if [[ "$stage" == update ]]; then
    mkdir -p "$fixture/etc/apt/keyrings"
    cp "$repo/packaging/percona-archive-keyring.asc" "$fixture/etc/apt/keyrings/lpanel-percona.asc"
    chmod 600 "$fixture/etc/apt/keyrings/lpanel-percona.asc"
  fi
  ln -s /lib/systemd/system/percona-telemetry-agent.service \
    "$fixture/etc/systemd/system/multi-user.target.wants/percona-telemetry-agent.service"
  ln -s /dev/null "$fixture/run/systemd/system/mariadb.service"
  touch "$fixture/percona-telemetry-agent.service.active"
  provider_state "$fixture" >"$work/before.tar"
  verification=1
  case "$stage" in
    missing-include) diagnostic='does not include the LUDOM PANEL drop-in directory' ;;
    admin|listener) diagnostic='effective configuration does not match' ;;
    override) diagnostic='unexpected MySQL service overrides' ;;
    authentication) verification=0; diagnostic='failed the local configuration and authentication check' ;;
    *) diagnostic='installer failed' ;;
  esac
  rejected "$diagnostic" env MYSQL_TEST_ROOT="$fixture" PERCONA_FAIL_STAGE="$stage" MYSQL_VERIFICATION="$verification" \
    bash "$work/installer" --mysql-provider percona
  provider_state "$fixture" >"$work/after.tar"
  if grep -Fq 'Percona configuration rollback incomplete' "$work/output" ||
     ! cmp -s "$work/before.tar" "$work/after.tar"; then
    printf 'Provider state was not fully restored after %s failure\n' "$stage" >&2
    cat "$work/output" >&2
    diff -u <(tar -tvf "$work/before.tar") <(tar -tvf "$work/after.tar") >&2
    exit 1
  fi
  if [[ "$stage" == authentication ]] && grep -q 'CREATE DATABASE' "$fixture/configure.sql"; then exit 1; fi
  case "$stage" in
    update|download|isolation|loopback|packages|signal|config|missing-include|listener|admin|override)
      if grep -Fxq 'systemctl start mysql.service' "$fixture/commands"; then exit 1; fi ;;
  esac
  case "$stage" in
    isolation|loopback)
      if grep -Fq 'private MySQL bootstrap' "$fixture/commands"; then exit 1; fi ;;
  esac
done

for stage in isolation loopback packages authentication; do
  MYSQL_TEST_ROOT="$work/failure-$stage" bash "$work/installer" --mysql-provider percona
  grep -Fxq percona "$work/failure-$stage/etc/lpanel/mysql-provider"
  [[ -f "$work/failure-$stage/mysql.service.active" ]]
  [[ "$(readlink "$work/failure-$stage/usr/sbin/policy-rc.d")" == /existing/policy ]]
done

# A stopped, previously verified installation skips APT and returns to its
# stopped state on failure. Its database files and package status are retained.
fixture="$work/failure-packages"
rm -- "$fixture/mysql.service.active"
provider_state "$fixture" >"$work/before.tar"
: >"$fixture/commands"
rejected 'failed the local configuration and authentication check' env MYSQL_TEST_ROOT="$fixture" MYSQL_VERIFICATION=0 \
  bash "$work/installer" --mysql-provider percona
provider_state "$fixture" >"$work/after.tar"
cmp "$work/before.tar" "$work/after.tar"
if grep -q 'apt .*percona-server-server' "$fixture/commands"; then exit 1; fi
MYSQL_TEST_ROOT="$fixture" bash "$work/installer" --mysql-provider percona

mv "$work/etc/lpanel/mysql-provider" "$work/old-provider"
rejected 'requires a fresh MySQL data directory' bash "$work/installer" --mysql-provider percona

# Render the shipped units through the same activation function used by updates.
# shellcheck disable=SC1090
source <(sed -n '/^install_units()/,/^)/p' "$repo/scripts/lpanel-activate")
retired_panel_unit() { return 1; }
setup_api_proxy_group() { :; }
change_ftp_bind_policy() { [[ "$1" == "$unit_release" && "$2" == install ]]; }
realize_ftp_bind_policy() { :; }
getent() { return 0; }
systemctl() { [[ "$*" == daemon-reload ]]; }
export ROLE=panel
SYSTEMD_DIR="$work/systemd"
PREFIX="$work/opt"
unit_release="$work/unit-release"
mkdir -p "$SYSTEMD_DIR" "$PREFIX" "$unit_release/bin"
ln -s "$repo/packaging" "$unit_release/packaging"
printf '#!/bin/bash\nexit 0\n' >"$unit_release/bin/lpanel-agent"
chmod 0755 "$unit_release/bin/lpanel-agent"
for provider_unit in mysql.service mariadb.service; do
  export MYSQL_UNIT="$provider_unit"
  FTP_RESERVE_UNIT=lpanel-ftp-reserve-ports.service install_units "$unit_release"
  grep -Fxq "Wants=$provider_unit lpanel-phpmyadmin-storage.service" "$SYSTEMD_DIR/lpanel-agent.service"
  grep -Fxq "After=$provider_unit" "$SYSTEMD_DIR/lpanel-phpmyadmin-cleanup.service"
  mysql_gate="$SYSTEMD_DIR/mariadb.service.d/50-lpanel-remote-ingress.conf"
  if [[ "$provider_unit" == mariadb.service ]]; then
    [[ "$PREFIX/mysql-ingress-agent" -ef "$unit_release/bin/lpanel-agent" ]]
    grep -Fxq 'After=nftables.service lpanel-panel-firewall.service' "$mysql_gate"
    grep -Fxq 'ExecStartPre=-+/opt/lpanel/mysql-ingress-agent gate-mysql-listener' "$mysql_gate"
  else
    [[ ! -e "$mysql_gate" && ! -e "$PREFIX/mysql-ingress-agent" ]]
  fi
done
rm "$unit_release/bin/lpanel-agent"
[[ -x "$PREFIX/mysql-ingress-agent" ]]
# A rollback to a non-managing release needs a closed listener and no grants.
# shellcheck disable=SC1090
source <(sed -n '/^remote_mysql_release_compatible()/,/^}/p; /^remote_mysql_unit_files()/,/^}/p; /^same_unit_file()/,/^}/p' "$repo/scripts/lpanel-activate")
AGENT_STATE="$work/agent-state"
old_release="$work/old-release"
mkdir -p "$AGENT_STATE/remote-mysql" "$old_release/scripts" "$unit_release/scripts"
cp -- "$repo/scripts/lpanel-activate" "$unit_release/scripts/lpanel-activate"
registry="$AGENT_STATE/remote-mysql/state.json"
listener="$work/listener.cnf"
printf '[mariadbd]\nbind-address=127.0.0.1,192.0.2.8\n' >"$listener"
remote_mysql_release_compatible "$unit_release" "$listener"
if remote_mysql_release_compatible "$old_release" "$listener"; then exit 1; fi
printf '[mariadbd]\nbind-address=127.0.0.1\n' >"$listener"
printf '{"enabled":false,"bind":null,"grants":[{}]}\n' >"$registry"
if remote_mysql_release_compatible "$old_release" "$listener"; then exit 1; fi
printf '{"enabled":false,"bind":null,"grants":[]}\n' >"$registry"
remote_mysql_release_compatible "$old_release" "$listener"
touch "$AGENT_STATE/remote-mysql/pending.json"
if remote_mysql_release_compatible "$old_release" "$listener"; then exit 1; fi
rm -- "$AGENT_STATE/remote-mysql/pending.json"

# Include the installed drop-in and independent executable in rollback.
unit_backup="$work/remote-unit-backup"
mkdir "$unit_backup"
remote_mysql_unit_files snapshot
rm -- "$mysql_gate" "$PREFIX/mysql-ingress-agent"
remote_mysql_unit_files restore
cmp "$mysql_gate" "$repo/packaging/systemd/panel/mariadb.service.d/50-lpanel-remote-ingress.conf"
[[ -x "$PREFIX/mysql-ingress-agent" ]]
printf 'MariaDB and Percona installation, refusal and unit rendering checks passed.\n'
