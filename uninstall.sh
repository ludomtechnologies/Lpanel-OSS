#!/usr/bin/env bash
# Remove LUDOM PANEL from this server.
set -Eeuo pipefail
umask 077
shopt -s nullglob

ROOT=""
PREFIX="$ROOT/opt/lpanel"
ETC="$ROOT/etc/lpanel"
VAR="$ROOT/var/lib/lpanel"
AGENT_STATE="$ROOT/var/lib/lpanel-agent"
STATE="$ROOT/var/lib/lpanel-uninstall"
SYSTEMD_DIR="$ROOT/etc/systemd/system"
NGINX_DROPIN="$SYSTEMD_DIR/nginx.service.d/50-lpanel-probe.conf"
NGINX_DIR="$ROOT/etc/nginx"
NODE_NGINX_INCLUDE="$NGINX_DIR/conf.d/lpanel-apps.conf"
PMA_TMP="$VAR/pma-tmp"
SITE_LOG_ROOT="$ROOT/var/log/lpanel-site-errors"
PMA_SOCKET="$ROOT/run/php/lpanel-pma.sock"
WEBMAIL_SOCKET="$ROOT/run/php/lp-lpanel-webmail.sock"
CREDENTIALS="$ROOT/root/lpanel-credentials.txt"
UPDATE_LOCK="$ROOT/run/lpanel-update.lock"
PHP_PACKAGE_HOOK="$ROOT/etc/apt/apt.conf.d/99-lpanel-php-fpm"

die() { printf '[lpanel-uninstall] ERROR: %s\n' "$*" >&2; exit 1; }

exists() { [[ -e "$1" || -L "$1" ]]; }

private_state() {
  [[ -d "$STATE" && ! -L "$STATE" && "$(stat -c '%u:%a' -- "$STATE")" == "$EUID:700" ]] ||
    die "untrusted uninstall journal: $STATE"
}

read_config() {
  python3 -I - "$ETC" <<'PY'
import os
from pathlib import Path
import re
import stat
import sys
from urllib.parse import parse_qsl

# EnvironmentFile is data. In particular, systemd does not expand variables,
# run command substitutions, or strip interior quotes in unquoted values.
assignment = re.compile(r"[ \t\r]*([A-Za-z_][A-Za-z_0-9]*)[ \t\r]*=[ \t\r]*")
quoted = re.compile(r"""(?:'([^']*)'|"((?:\\[\s\S]|[^"\\])*)")""")
unquoted = re.compile(r"\\[\s\S]|[^\\\n]")
space = re.compile(r"[ \t\r]*")
env = {}
directory = Path(sys.argv[1])
try:
    parent = directory.lstat()
    if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.geteuid() or parent.st_mode & 0o022:
        sys.exit("Untrusted LUDOM PANEL configuration directory")
    for name in ("lpanel.conf", "secrets.env"):
        path = directory / name
        try:
            info = path.lstat()
        except FileNotFoundError:
            if name == "secrets.env":
                continue
            raise
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
            sys.exit(f"Untrusted LUDOM PANEL configuration file: {path}")
        data = path.read_bytes().decode("utf-8")
        if "\0" in data or "\ufeff" in data:
            sys.exit(f"Invalid environment file: {path}")
        pos = 0
        while pos < len(data):
            key = assignment.match(data, pos)
            if not key:
                end = data.find("\n", pos)
                pos = end + 1 if end >= 0 else len(data)
                continue
            pos = key.end()
            setting = []
            while data[pos:pos+1] in ("'", '"'):
                part = quoted.match(data, pos)
                if part is None:
                    sys.exit(f"Unterminated quote in environment file: {path}")
                single, double = part.groups()
                setting.append(single if single is not None else
                               re.sub(r'\\(["\\$\x60\n])', lambda m: m[1].strip("\n"), double))
                pos = space.match(data, part.end()).end()
            tokens = []
            while part := unquoted.match(data, pos):
                tokens.append(part[0])
                pos = part.end()
            # Escaped whitespace stays part of the value.
            while tokens and tokens[-1] in (" ", "\t", "\r"):
                tokens.pop()
            setting.extend(token[1:].strip("\n") if token.startswith("\\") else token
                           for token in tokens)
            env[key[1]] = "".join(setting)
            pos += 1

    role = env.get("LPANEL_ROLE", "panel")
    if role == "panel":
        domain = env.get("LPANEL_PANEL_DOMAIN", "")
        socket = env.get("LPANEL_AGENT_SOCKET", "/run/lpanel/agent.sock")
        if not socket:
            sys.exit("LPANEL_AGENT_SOCKET must name a Unix socket")
        api_env = {key.lower(): setting for key, setting in env.items()}
        db_url = api_env.get("lpanel_db_url", "sqlite:////var/lib/lpanel/panel.db")
        database, _, query = db_url.removeprefix("sqlite:///").partition("?")
        if not db_url.startswith("sqlite:///") or not database or database == ":memory:" or parse_qsl(query):
            sys.exit("LPANEL_DB_URL must be a SQLite file URL (sqlite:///path)")
    else:
        domain = env.get("LPANEL_PANEL_URL", "").removeprefix("https://")
        socket = database = ""
    mysql_provider = env.get("LPANEL_MYSQL_PROVIDER", "mariadb")
    if mysql_provider not in ("mariadb", "percona"):
        sys.exit("Invalid LPANEL_MYSQL_PROVIDER")
    for field in (role, domain, socket, database, mysql_provider):
        if "\n" in field or "\r" in field:
            sys.exit("Invalid line break in LUDOM PANEL uninstall settings")
        print(field)
    print("end")
except (OSError, UnicodeError) as error:
    sys.exit(f"Could not read LUDOM PANEL configuration: {error}")
PY
}

unit_paths() {
  local directory child path target unit dropin_dir guard
  unit_files=()
  dropin_dirs=()
  if [[ "$role" == panel ]] && exists "$PHP_PACKAGE_HOOK"; then
    for directory in "$ROOT/etc/apt" "${PHP_PACKAGE_HOOK%/*}"; do
      [[ -d "$directory" && ! -L "$directory" && "$(stat -c %u -- "$directory")" == "$EUID" ]] &&
        (( (8#$(stat -c %a -- "$directory") & 022) == 0 )) ||
        die "untrusted PHP package hook directory: $directory"
    done
    [[ -f "$PHP_PACKAGE_HOOK" && ! -L "$PHP_PACKAGE_HOOK" &&
       "$(stat -c '%u:%a' -- "$PHP_PACKAGE_HOOK")" == "$EUID:644" ]] &&
      grep -Fxq '// Managed by Lpanel' "$PHP_PACKAGE_HOOK" ||
      die "unmanaged PHP package hook: $PHP_PACKAGE_HOOK"
    unit_files+=("$PHP_PACKAGE_HOOK")
  fi
  for directory in "$SYSTEMD_DIR" "$ROOT/run/systemd/system"; do
    if [[ "$role" == panel ]]; then
      for dropin_dir in "$directory"/lpanel-php-fpm@*.service.d; do
        if [[ "${dropin_dir##*/}" =~ ^lpanel-php-fpm@[a-z][a-z0-9]{2,31}-[0-9]+\.[0-9]+\.service\.d$ &&
              -d "$dropin_dir" && ! -L "$dropin_dir" ]]; then
          dropin_dirs+=("$dropin_dir")
        fi
      done
      for unit in system.slice user.slice lpanel.slice; do
        path="$directory/$unit.d/50-lpanel-ftp-bind.conf"
        if exists "$path"; then unit_files+=("$path"); fi
      done
    fi
    for unit in "${units[@]}"; do
      path="$directory/$unit"
      if exists "$path"; then unit_files+=("$path"); fi
    done
    for unit in "${units[@]}" nginx.service; do
      dropin_dir="$directory/$unit.d"
      if [[ "$unit" != nginx.service ]] && exists "$dropin_dir"; then dropin_dirs+=("$dropin_dir"); fi
      [[ -d "$dropin_dir" && ! -L "$dropin_dir" ]] || continue
      guard_path "$unit" guard
      local dropins=("$dropin_dir/"[0-9][0-9]-lpanel-*.conf)
      if [[ "$purge" == 1 && "$unit" != nginx.service ]]; then dropins=("$dropin_dir/"*.conf); fi
      for path in "${dropins[@]}"; do
        # Keep the uninstall guard until the final data phase succeeds.
        [[ "$path" != "$guard" && ( -f "$path" || -L "$path" ) ]] || continue
        unit_files+=("$path")
      done
    done
    for child in "$directory"/*; do
      # Unit aliases and enablement links may be in either systemd tree.
      local candidates=("$child")
      if [[ -d "$child" && ! -L "$child" && "$child" != *.d ]]; then candidates=("$child"/*); fi
      for path in "${candidates[@]}"; do
        [[ -L "$path" ]] || continue
        target="$(readlink -- "$path")"
        for unit in "${units[@]}"; do
          [[ "${target##*/}" == "$unit" ]] || continue
          if [[ "$path" != "$directory/$unit" ]]; then unit_files+=("$path"); fi
          break
        done
      done
    done
  done
}

managed_link() {
  local target
  [[ -L "$1" ]] || return 1
  target="$(readlink -- "$1")" || return 1
  [[ "$target" == /opt/lpanel/current/* ||
     "$target" == "$PREFIX/releases/"*/scripts/"${1##*/}" ||
     "$1" -ef "$PREFIX/current/scripts/${1##*/}" ]]
}

account_records() {
  local dir record user
  users=()
  [[ "$role" == panel && "$purge" == 1 ]] || return 0
  dir="$AGENT_STATE/accounts"
  exists "$dir" || return 0
  for record in "$AGENT_STATE" "$dir"; do
    [[ -d "$record" && ! -L "$record" && "$(stat -c '%u:%a' -- "$record")" == "$EUID:700" ]] ||
      die "untrusted hosting account directory: $record"
  done
  for record in "$dir/"*.json; do
    user="${record##*/}"
    user="${user%.json}"
    [[ -f "$record" && ! -L "$record" && "$user" =~ ^[a-z][a-z0-9]{2,31}$ ]] ||
      die "invalid hosting account record: $record"
    users+=("$user")
  done
  if (( ${#users[@]} )); then
    [[ -f "$SYSTEMD_DIR/lpanel-agent.service" ]] || die "the LUDOM PANEL agent must be installed to purge hosting accounts"
  fi
}

check_mounts() {
  local policy="$1" mounts target source filesystem path index
  shift
  local paths=("$@") parents=() resolved_parents=()
  # Keep both the original and parent-resolved paths for mount checks.
  for path in "$@"; do
    parents+=("${path%/*}")
  done
  if (( $# )); then
    # The final empty record is emitted only if every parent resolves.
    mapfile -d '' -t resolved_parents < <(
      printf '%s\0' "${parents[@]}" | xargs -0 realpath -mz -- && printf '\0'
    )
    (( ${#resolved_parents[@]} == $# + 1 )) || die "could not resolve uninstall path parents"
    for index in "${!parents[@]}"; do
      path="${paths[index]}"
      paths+=("${resolved_parents[index]%/}/${path##*/}")
    done
  fi
  managed_pma_mount=0
  mounts="$(findmnt --noheadings --output TARGET,SOURCE,FSTYPE --raw)" && [[ -n "$mounts" ]] ||
    die "could not check mounts under the uninstall paths"
  while read -r target source filesystem; do
    printf -v target '%b' "$target"
    for path in "${paths[@]}"; do
      if [[ "$target" == "$path" || "$target" == "$path/"* ]]; then
        if [[ "$policy" != strict && "$target" == "$PMA_TMP" &&
              "$source" == lpanel-pma && "$filesystem" == tmpfs && "$managed_pma_mount" == 0 ]]; then
          managed_pma_mount=1
          break
        fi
        if [[ "$policy" == allow-panel && "$target" == "$SITE_LOG_ROOT/"* &&
              "${target##*/}" =~ ^([0-9a-f]{32}|pool-[0-9]+)$ &&
              "$target" == "$SITE_LOG_ROOT/${target##*/}" &&
              "$source" == lpanel-site-errors && "$filesystem" == tmpfs ]]; then
          break
        fi
        die "unmount $target before removing $path"
      fi
    done
  done <<<"$mounts"
}

check_database() {
  local path real managed canonical field allowed
  [[ "$role" == panel ]] || return 0
  for field in "$database" "$database-wal" "$database-shm" "$database-journal"; do
    path="$(realpath -ms -- "$field")"
    real="$(realpath -m -- "$field")"
    allowed=0
    for managed in "${data_dirs[@]}"; do
      canonical="$(realpath -m -- "$managed")"
      if [[ "$path" == "$managed/"* && "$real" == "$canonical/"* ]]; then allowed=1; fi
      if [[ "$purge" == 0 && ( "$path" == "$managed/"* || "$real" == "$canonical/"* ) ]]; then
        die "SQLite database would be removed by this uninstall: $database (use --purge to delete it)"
      fi
    done
    if [[ "$purge" == 1 && "$allowed" == 0 ]]; then
      die "SQLite database is outside the managed purge paths: $database"
    fi
    if [[ "$purge" == 0 && ( "$path" == "$PMA_TMP/"* || "$real" == "$PMA_TMP/"* ) ]]; then
      die "SQLite database uses phpMyAdmin temporary storage: $database"
    fi
  done
}

load_paths() {
  local path unit user
  if [[ "$purge" == 1 && -L "$AGENT_STATE" ]]; then
    die "untrusted agent state directory: $AGENT_STATE"
  fi
  unit_paths
  account_records
  mount_paths=("$STATE" "${data_dirs[@]}" "${purge_paths[@]}" "${unit_files[@]}")
  if [[ "$purge" == 1 ]]; then mount_paths+=("${dropin_dirs[@]}" "$UPDATE_LOCK"); fi
  for path in "${links[@]}"; do
    path="$ROOT/usr/local/$path"
    if managed_link "$path"; then mount_paths+=("$path"); fi
  done
  for unit in "${guarded_units[@]}"; do
    guard_path "$unit" path
    mount_paths+=("$path")
  done
  if [[ "$role" == panel ]]; then
    mount_paths+=("$PMA_TMP" "$PMA_SOCKET" "$WEBMAIL_SOCKET" "$NGINX_DIR/conf.d/"lpanel-{00-default,00-realip,panel,landing,mail,admin,account,author,uninstall-probe}.conf
      "$NGINX_DIR/conf.d/roundcube-webmail.conf" "$NGINX_DIR/lpanel/webmail/redirect.inc"
      "$NGINX_DIR/lpanel/nginx-probe.conf" "$ROOT/run/lpanel-nginx/probe.sock"
      "$ROOT/etc/letsencrypt/renewal-hooks/deploy/50-lpanel-render")
    if [[ "$purge" == 1 ]]; then
      mount_paths+=("$NGINX_DIR/conf.d/lpanel-sites.conf" "$NGINX_DIR/lpanel/sites" "$NGINX_DIR/lpanel/webmail" "$ETC/ssl")
      for user in "${users[@]}"; do
        mount_paths+=("$ROOT/home/$user" "$ROOT/home/.lpanel-deleting/$user" "$AGENT_STATE/accounts/$user.json"
          "$ROOT/etc/php/"*/fpm/pool.d/"lp-$user".{conf,off})
      done
    fi
    for path in "$ROOT/etc/php/"*/fpm/pool.d/lpanel-pma.conf; do
      [[ -f "$path" && ! -L "$path" && "$(head -n 1 -- "$path")" == '; Managed by Lpanel (phpMyAdmin)' ]] ||
        die "unmanaged phpMyAdmin pool: $path"
      mount_paths+=("$path")
    done
    for path in "$ROOT/etc/php/"*/fpm/pool.d/lp-lpanel-webmail.conf; do
      [[ -f "$path" && ! -L "$path" && "$(head -n 1 -- "$path")" == '; Managed by Lpanel webmail' ]] ||
        die "unmanaged Roundcube pool: $path"
      mount_paths+=("$path")
    done
  elif [[ "$purge" == 1 ]]; then
    mount_paths+=("$NODE_NGINX_INCLUDE" "${node_app_dirs[@]}")
  fi
  for path in "${data_dirs[@]}"; do
    if [[ -L "$path" ]]; then die "managed deletion path is a symlink: $path"; fi
  done
}

preflight() {
  local unit row state path content
  check_database
  load_paths
  check_mounts "${mount_policy}" "${mount_paths[@]}"
  if [[ "$role" == panel ]]; then
    check_mail_recovery
    if [[ "$managed_pma_mount" == 1 && ! -f "$SYSTEMD_DIR/lpanel-phpmyadmin-storage-rollback.service" ]]; then
      die "the phpMyAdmin storage rollback unit is required to unmount $PMA_TMP"
    fi
    if [[ "$purge" == 1 && "${#users[@]}" == 0 ]]; then
      for path in "$NGINX_DIR/lpanel/sites/"*.{conf,off}; do
        die "hosted nginx configuration remains after account deletion: $path"
      done
    fi
    if [[ "$purge_config" == 1 && "$purge" == 0 ]]; then
      for path in "$NGINX_DIR/lpanel/sites/"*.{conf,off}; do
        if grep -Fq /etc/lpanel/ "$path"; then
          die "hosted nginx configuration uses /etc/lpanel: $path (use --purge to delete hosted sites)"
        fi
      done
    fi
  elif [[ "$purge" == 1 && ! -f "$STATE/nginx.done" ]]; then
    for path in "${node_app_dirs[@]}"; do
      if exists "$path"; then
        [[ -d "$path" && ! -L "$path" ]] && content="$(find "$path" -mindepth 1 -maxdepth 1 -print -quit)" && [[ -z "$content" ]] ||
          die "remove hosted node apps before purging $path"
      fi
    done
  fi
  if ! exists "$STATE/units.done"; then
    for unit in "${units[@]}"; do
      row="$(systemctl list-units --all --plain --full --no-legend --no-pager -- "$unit")"
      [[ -n "$row" ]] || continue
      read -r _ _ state _ <<<"$row"
      case "$state" in
        active)
          [[ -f "$SYSTEMD_DIR/$unit" ]] ||
            die "$unit is active without an installed unit file for rollback"
          ;;
        inactive|failed) ;;
        *) die "$unit is changing state; retry after its job settles" ;;
      esac
    done
  fi
}

check_mail_recovery() {
  local name
  for name in smtp-policy.json rspamd-install.json mail.json; do
    if exists "$AGENT_STATE/transactions/$name"; then
      die "finish mail recovery before uninstalling: $name is pending"
    fi
  done
}

guard_path() {
  if [[ "$1" == lpanel-api.service ]]; then
    printf -v "$2" '%s/lpanel-api.service.d/50-lpanel-purge.conf' "$SYSTEMD_DIR"
  else
    printf -v "$2" '%s/%s.d/50-lpanel-uninstall.conf' "$SYSTEMD_DIR" "$1"
  fi
}

stop_units() {
  local unit row state failed=0 skip_inactive=0
  if [[ "${1:-}" == --skip-inactive ]]; then
    skip_inactive=1
    shift
  fi
  for unit in "$@"; do
    row="$(systemctl list-units --all --plain --full --no-legend --no-pager -- "$unit")" || return 1
    read -r _ _ state _ <<<"$row"
    if [[ "$skip_inactive" == 1 && ( -z "$row" || "$state" == inactive ) ]]; then continue; fi
    if [[ -n "$row" ]] || exists "$SYSTEMD_DIR/$unit"; then
      systemctl stop -- "$unit" || failed=1
      if [[ "$state" == failed ]]; then systemctl reset-failed -- "$unit" || failed=1; fi
      if systemctl is-active --quiet -- "$unit"; then
        printf '[lpanel-uninstall] ERROR: %s is still active\n' "$unit" >&2
        failed=1
      fi
    fi
  done
  (( failed == 0 ))
}

maintenance() {
  local unit path condition failed=0
  local guards=()
  for unit in "${guarded_units[@]}"; do
    guard_path "$unit" path
    condition="$path"
    if [[ "$unit" == lpanel-agent.service ]]; then condition="$STATE/accounts.done"; fi
    guards+=("$path" "$condition")
  done
  python3 -I - "$SYSTEMD_DIR" "${guards[@]}" <<'PY' || return 1
import os
from pathlib import Path
import stat
import sys
import tempfile


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


systemd_dir, *guards = sys.argv[1:]
entries = iter(guards)
for filename, condition in zip(entries, entries, strict=True):
    path = Path(filename)
    directory = path.parent
    directory.mkdir(parents=True, exist_ok=True)
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid():
        sys.exit(f"Untrusted systemd drop-in directory: {directory}")
    with tempfile.NamedTemporaryFile(dir=directory, prefix=".lpanel-uninstall.", delete=False) as temporary:
        temporary.write(b"[Unit]\nConditionPathExists=!" + os.fsencode(condition) + b"\n")
        temporary.flush()
        os.fsync(temporary.fileno())
    os.replace(temporary.name, path)
    sync_directory(directory)
sync_directory(systemd_dir)
PY
  systemctl daemon-reload || failed=1
  # The guards block new terminal starts. Close the listener before draining its slice.
  stop_units --skip-inactive "${terminal_units[@]}" || failed=1
  stop_units "${timers[@]}" "${services[@]}" || failed=1
  (( failed == 0 ))
}

mark_phase() {
  local phase="$1" marker
  marker="$(mktemp "$STATE/.phase.XXXXXX")" || return 1
  sync -- "$marker" && mv -T -- "$marker" "$STATE/$phase.done" || return 1
  if ! sync -- "$STATE"; then
    rm -f -- "$STATE/$phase.done"
    sync -- "$STATE"
    return 1
  fi
}

# Keep a durable copy of each configuration entry before unlinking any of them.
backup_files() {
  local phase="$1" path staged index=0
  shift
  staged="$(mktemp -d "$STATE/.$phase.XXXXXX")"
  : >"$staged/paths"
  for path in "$@"; do
    cp -a -- "$path" "$staged/$index"
    if [[ ! -L "$path" ]]; then sync -- "$staged/$index"; fi
    printf '%s\0' "$path" >>"$staged/paths"
    index=$((index + 1))
  done
  sync -- "$staged/paths" "$staged"
  mv -T -- "$staged" "$STATE/$phase-backup"
  sync -- "$STATE"
}

remove_files() {
  local path
  for path in "$@"; do
    rm -f -- "$path"
    sync -- "${path%/*}"
  done
}

restore_files() {
  local backup="$STATE/$1-backup" path temporary index=0
  while IFS= read -r -d '' path; do
    if ! exists "$path"; then
      if [[ "$path" == "$ROOT/run/systemd/system/"* && ! -d "${path%/*}" ]]; then
        install -d -m 0755 -- "${path%/*}" || return 1
      fi
      temporary="$(mktemp "${path%/*}/.lpanel-uninstall.XXXXXX")" || return 1
      cp -a --remove-destination -- "$backup/$index" "$temporary" || return 1
      if [[ ! -L "$temporary" ]]; then sync -- "$temporary" || return 1; fi
      mv -T -- "$temporary" "$path" || return 1
    fi
    sync -- "${path%/*}" || return 1
    index=$((index + 1))
  done <"$backup/paths"
}

pool_version() {
  local version="${1%/fpm/pool.d/*}"
  version="${version##*/}"
  [[ "$version" =~ ^[0-9]+\.[0-9]+$ ]] || return 1
  printf '%s\n' "$version"
}

pool_socket() {
  case "$1" in
    pma) printf '%s\n' "$PMA_SOCKET" ;;
    webmail) printf '%s\n' "$WEBMAIL_SOCKET" ;;
    *) return 1 ;;
  esac
}

save_pool_state() {
  local component="$1" path version unit state staged
  shift
  staged="$(mktemp "$STATE/.$component-state.XXXXXX")"
  pool_socket_state "$component" snapshot >"$staged"
  for path in "$@"; do
    version="$(pool_version "$path")" || return 1
    unit="php$version-fpm.service"
    state="$(systemctl show --property=ActiveState --value "$unit")" || return 1
    case "$state" in
      active) printf '%s\n' "$unit" >>"$staged" ;;
      inactive|failed) ;;
      *) die "$unit is changing state; retry after its job settles" ;;
    esac
  done
  sync -- "$staged"
  mv -fT -- "$staged" "$STATE/$component-state"
  sync -- "$STATE"
}

reload_pools() {
  local component="$1" action="$2"
  local path version unit
  local -a state
  shift 2
  mapfile -t state <"$STATE/$component-state" || return 1
  for path in "$@"; do
    version="$(pool_version "$path")" || return 1
    "$ROOT/usr/sbin/php-fpm$version" -t || return 1
  done
  for unit in "${state[@]:1}"; do
    if [[ "$action" == restore ]] && ! systemctl is-active --quiet -- "$unit"; then
      systemctl start -- "$unit" || return 1
    else
      systemctl reload -- "$unit" || return 1
    fi
    systemctl is-active --quiet -- "$unit" || return 1
  done
  if [[ "$action" == restore ]]; then
    pool_socket_state "$component" "${state[0]}"
  else
    pool_socket_state "$component" closed
  fi
}

pool_socket_state() {
  local socket
  socket="$(pool_socket "$1")" || return 1
  python3 -I - "$socket" "$2" <<'PY'
import socket
import sys
import time

path, expected = sys.argv[1:]
for attempt in range(30):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(0.2)
        try:
            connection.connect(path)
        except (FileNotFoundError, ConnectionRefusedError):
            state = "closed"
        except TimeoutError:
            state = None
        else:
            state = "listening"
    if state == expected:
        break
    if expected == "snapshot" and state is not None:
        print(state)
        break
    time.sleep(0.1)
else:
    if expected == "closed":
        sys.exit(f"PHP-FPM still accepts connections on {path}")
    sys.exit(f"Could not verify the PHP-FPM socket state at {path}")
PY
}

recover_phase() {
  local phase="$1" path retired
  local paths=()
  [[ -d "$STATE/$phase-backup" && ! -f "$STATE/$phase.done" ]] || return 0
  while IFS= read -r -d '' path; do paths+=("$path"); done <"$STATE/$phase-backup/paths"
  check_mounts strict "${paths[@]}"
  restore_files "$phase" || return 1
  case "$phase" in
    units) systemctl daemon-reload || return 1 ;;
    pma-pool|webmail-pool) reload_pools "${phase%-pool}" restore "${paths[@]}" || return 1 ;;
    nginx) nginx -t -q || return 1 ;;
  esac
  # Once the restored entries and service state are durable, retire the
  # entire backup before cleaning it up. Recovery never reads a partial copy.
  retired="$(mktemp -d "$STATE/.restored.XXXXXX")" || return 1
  mv -T -- "$STATE/$phase-backup" "$retired/backup" && sync -- "$retired" "$STATE" || return 1
  rm -rf --one-file-system -- "$retired"
}

finish_uninstall() {
  local status="$1" running_phases="$2"
  trap - EXIT
  trap '' HUP INT TERM
  if [[ "$status" != 0 ]]; then
    printf '[lpanel-uninstall] Uninstall is incomplete. Re-run to resume: sudo bash %q\n' "$STATE/uninstall.sh" >&2
    if [[ "$running_phases" == 1 ]]; then
      recover_phase units && recover_phase webmail-pool && recover_phase pma-pool && recover_phase nginx ||
        printf '[lpanel-uninstall] Rollback incomplete. Backups are retained in %s.\n' "$STATE" >&2
    fi
  fi
  exit "$status"
}

purge_hosting_accounts() {
  [[ "$purge" == 1 && "$role" == panel ]] || return 0
  account_records
  (( ${#users[@]} )) || return 0
  systemctl start lpanel-agent.service
  python3 -I - "$socket" "${users[@]}" <<'PY'
import json
import os
import socket
import struct
import sys
import time

socket_path, *users = sys.argv[1:]

for user in users:
    request = {"id": user, "op": "account.delete", "params": {"user": user, "force": True}}
    try:
        while True:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
                connection.settimeout(40)
                for attempt in range(30):
                    try:
                        connection.connect(socket_path)
                        break
                    except (FileNotFoundError, ConnectionRefusedError):
                        if attempt == 29:
                            raise
                        time.sleep(0.1)
                credentials = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
                if struct.unpack("3i", credentials)[1] != os.geteuid():
                    sys.exit("Untrusted LUDOM PANEL agent peer")
                connection.sendall(json.dumps(request).encode() + b"\n")
                with connection.makefile("rb") as response:
                    line = response.readline(65537)
                    if len(line) > 65536 or not line.endswith(b"\n"):
                        sys.exit(f"Incomplete agent response while purging {user}")
                    reply = json.loads(line)
            if reply.get("id") != user:
                sys.exit(f"Unexpected agent response while purging {user}")
            if reply.get("ok") is True and reply.get("result") == {"user": user, "deleted": True}:
                break
            error = reply.get("error") or {}
            if (reply.get("ok") is False and error.get("code") == "conflict"
                    and error.get("message") == "account deleted; retry account.delete to finish home cleanup"):
                continue
            sys.exit(f"Could not purge {user}: {error.get('message', 'unexpected agent response')}")
    except (OSError, ValueError, AttributeError) as error:
        sys.exit(f"Could not purge {user}: {error}")
PY
}

remove_tool_pool() {
  local component="$1" filename="$2"
  local pools=("$ROOT/etc/php/"*/fpm/pool.d/"$filename")
  (( ${#pools[@]} )) || { pool_socket_state "$component" closed; return; }
  save_pool_state "$component" "${pools[@]}"
  backup_files "$component-pool" "${pools[@]}"
  remove_files "${pools[@]}"
  reload_pools "$component" apply "${pools[@]}"
}

remove_pma_mount() {
  check_mounts allow-pma "$PMA_TMP"
  if [[ "$managed_pma_mount" == 1 ]]; then
    systemctl start lpanel-phpmyadmin-storage-rollback.service
    check_mounts strict "$PMA_TMP"
  fi
}

remove_node_nginx_include() {
  exists "$NODE_NGINX_INCLUDE" || return 0
  [[ -f "$NODE_NGINX_INCLUDE" && ! -L "$NODE_NGINX_INCLUDE" ]] &&
    cmp -s "$NODE_NGINX_INCLUDE" <(printf '# Managed by Lpanel — Node.js app vhosts\ninclude /etc/nginx/lpanel/apps/*.conf;\n') ||
    die "unmanaged node nginx include: $NODE_NGINX_INCLUDE"
  # Preflight checked that there are no app vhosts. Removing the empty include
  # leaves the running configuration equivalent to the tested on-disk config.
  backup_files nginx "$NODE_NGINX_INCLUDE"
  remove_files "$NODE_NGINX_INCLUDE"
  nginx -t -q
}

remove_units() {
  stop_units "${post_nginx_services[@]}"
  unit_paths
  check_mounts strict "${unit_files[@]}"
  backup_files units "${unit_files[@]}"
  remove_files "${unit_files[@]}"
  systemctl daemon-reload
}

retire_resource_limits() {
  local path
  local paths=("$ROOT"/etc/php/*/fpm/lpanel-pool-*.{conf,off})
  for path in "$SYSTEMD_DIR"/lpanel-acct-*.slice; do
    if [[ -f "$path" && ! -L "$path" ]] && grep -Fxq '# managed-by: lpanel' "$path"; then
      paths+=("$path")
    fi
  done
  (( ${#paths[@]} > 0 )) || return 0
  check_mounts strict "${paths[@]}"
  LPANEL_ROOT="${ROOT:-/}" "$PREFIX/current/bin/lpanel-agent" retire-account-limits ||
    die "could not migrate hosted PHP pools and account limits before removing the panel units"
}

revoke_pma_logins() {
  local release="$PREFIX/current" agent="$AGENT_STATE/phpmyadmin-recovery/agent"
  if [[ -f "$release/packaging/systemd/panel/lpanel-phpmyadmin-cleanup.timer" ]]; then
    agent="$release/bin/lpanel-agent"
  elif ! exists "$agent"; then
    return 0
  fi
  LPANEL_ROOT="${ROOT:-/}" LPANEL_MYSQL_PROVIDER="$mysql_provider" "$agent" revoke-phpmyadmin-logins ||
    die "could not revoke temporary phpMyAdmin logins"
}

remove_certbot_deploy_hook() {
  local hook="$ROOT/etc/letsencrypt/renewal-hooks/deploy/50-lpanel-render"
  if exists "$hook"; then
    check_mounts strict "$hook"
    remove_files "$hook"
  fi
}

remove_system_identities() {
  local database name status command
  # Consult the local account database. These names belong to setup_base,
  # ensure_proxy_group and the phpMyAdmin activation/storage setup.
  for database in passwd group; do
    command=userdel
    if [[ "$database" == group ]]; then command=groupdel; fi
    for name in lpanel-pma lpanel-proxy lpanel; do
      status=0
      getent -s files "$database" "$name" >/dev/null || status=$?
      case "$status" in
        0) "$command" -- "$name" ;;
        2) ;;
        *) die "could not query local $database entry for $name" ;;
      esac
    done
  done
}

remove_data() {
  local path unit
  load_paths
  check_mounts strict "${mount_paths[@]}"
  for unit in "${links[@]}"; do
    path="$ROOT/usr/local/$unit"
    if managed_link "$path"; then remove_files "$path"; fi
  done
  # Keep the guarded units disabled and the update lock held while deleting data.
  for path in "${data_dirs[@]}" "${purge_paths[@]}"; do
    exists "$path" || continue
    rm -rf --one-file-system --preserve-root=all -- "$path"
    sync -- "${path%/*}"
  done
  for path in "${node_app_dirs[@]}"; do
    if exists "$path"; then
      rmdir -- "$path"
      sync -- "${path%/*}"
    fi
  done
  for unit in "${guarded_units[@]}"; do
    guard_path "$unit" path
    if exists "$path"; then remove_files "$path"; fi
  done
  for path in "${dropin_dirs[@]}" "${NGINX_DROPIN%/*}"; do
    if [[ "$purge" == 1 && "$path" != "${NGINX_DROPIN%/*}" ]]; then
      rm -rf --one-file-system --preserve-root=all -- "$path"
    elif [[ -d "$path" && ! -L "$path" ]]; then
      rmdir --ignore-fail-on-non-empty -- "$path"
    else
      continue
    fi
    sync -- "${path%/*}"
  done
  if [[ "$purge" == 1 ]]; then
    if [[ "$purge_config" == 0 ]] && exists "$ETC"; then
      # Retained secrets must stay private after the service GID can be reused.
      [[ -d "$ETC" && ! -L "$ETC" ]] || die "untrusted LUDOM PANEL configuration directory: $ETC"
      chmod 0700 -- "$ETC"
      sync -- "$ETC"
    fi
    remove_system_identities
    if [[ -d "$NGINX_DIR/lpanel" && ! -L "$NGINX_DIR/lpanel" ]]; then
      if [[ -d "$NGINX_DIR/lpanel/webmail" && ! -L "$NGINX_DIR/lpanel/webmail" ]]; then
        check_mounts strict "$NGINX_DIR/lpanel/webmail"
        rmdir --ignore-fail-on-non-empty -- "$NGINX_DIR/lpanel/webmail"
        sync -- "$NGINX_DIR/lpanel"
      fi
      rmdir --ignore-fail-on-non-empty -- "$NGINX_DIR/lpanel"
      sync -- "$NGINX_DIR"
    fi
  fi
  systemctl daemon-reload
}

finish_success() {
  check_mounts strict "$STATE" "$UPDATE_LOCK"
  if [[ "$purge" == 1 && /proc/self/fd/9 -ef "$UPDATE_LOCK" ]]; then remove_files "$UPDATE_LOCK"; fi
  rm -rf --one-file-system --preserve-root=all -- "$STATE"
  sync -- "${STATE%/*}"
  if [[ "$purge" == 0 ]] && exists "$CREDENTIALS"; then
    printf 'Installer credentials retained at /root/lpanel-credentials.txt.\n'
  fi
  printf 'LUDOM PANEL uninstalled.\n'
}

save_runner() {
  local staged
  staged="$(mktemp -d "$ROOT/var/lib/.lpanel-uninstall.XXXXXX")"
  mkdir -- "$staged/scripts"
  install -m 0700 -- "$self" "$staged/uninstall.sh"
  if [[ "$role" == panel ]]; then
    install -m 0700 -- "$PREFIX/current/scripts/lpanel-system" "$PREFIX/current/scripts/lpanel-update-lock" "$staged/scripts/"
    sync -- "$staged/scripts/"* "$staged/scripts"
  fi
  printf '%s\n' "$purge" "$purge_config" "$role" "$socket" "$database" "$mysql_provider" >"$staged/options"
  sync -- "$staged/options" "$staged/uninstall.sh" "$staged"
  mv -T -- "$staged" "$STATE"
  sync -- "${STATE%/*}"
}

main() {
  local purge=0 purge_config=0 explicit=0 role socket database config domain confirmation mode="" unit self
  local resume=0 managed_pma_mount=0 mount_policy=strict retain_site_logs=0
  local -a fields unit_files dropin_dirs mount_paths users guarded_units unit_templates=()
  local purge_paths=() node_app_dirs=()
  local data_dirs=("$PREFIX") timers=(lpanel-update.timer)
  local services=(lpanel-update.service lpanel-update-manual.service)
  local terminal_units=() agent_unit=() post_nginx_services=() firewall_unit=()
  local links=(sbin/lpanel-update sbin/lpanel-activate)
  while (( $# )); do
    case "$1" in
      --purge) purge=1; explicit=1 ;;
      --purge-config) purge_config=1; explicit=1 ;;
      -h|--help) printf 'Usage: sudo bash uninstall.sh [--purge] [--purge-config]\n'; return ;;
      *) die "usage: uninstall.sh [--purge] [--purge-config]" ;;
    esac
    shift
  done
  [[ $EUID -eq 0 ]] || die "must run as root"
  self="$(realpath -- "${BASH_SOURCE[0]}")"
  cd /

  if exists "$STATE"; then
    private_state
    if [[ -f "$STATE/files.done" ]]; then
      if [[ ! -e "$PREFIX/current/uninstall.sh" || "$self" -ef "$STATE/uninstall.sh" ]]; then
        mapfile -t fields <"$STATE/options"
        if [[ "$explicit" == 1 ]]; then
          [[ "$purge" == "${fields[0]}" && "$purge_config" == "${fields[1]}" ]] ||
            die "uninstall already completed with different options"
        fi
        purge="${fields[0]}"
        exec 9>>"$UPDATE_LOCK"
        flock -n 9 || die "another LUDOM PANEL update or uninstall is running"
        finish_success
        return
      fi
    else
      resume=1
    fi
  fi
  if [[ "$resume" == 1 ]]; then
    mapfile -t fields <"$STATE/options"
    [[ "${#fields[@]}" == 5 || "${#fields[@]}" == 6 ]] || die "invalid uninstall journal options"
    if [[ "$explicit" == 1 && ( "$purge" != "${fields[0]}" || "$purge_config" != "${fields[1]}" ) ]]; then
      die "uninstall options are already recorded; re-run to resume: sudo bash $STATE/uninstall.sh"
    fi
    purge="${fields[0]}"
    purge_config="${fields[1]}"
    role="${fields[2]}"
    socket="${fields[3]}"
    database="${fields[4]}"
    mysql_provider="${fields[5]:-mariadb}"
  else
    config="$(read_config)" || die "could not load the service configuration"
    mapfile -t fields <<<"$config"
    role="${fields[0]}"
    domain="${fields[1]}"
    socket="${fields[2]}"
    database="${fields[3]}"
    mysql_provider="${fields[4]}"
    if [[ "$role" == panel ]]; then
      socket="$ROOT/${socket#/}"
      database="$ROOT/${database#/}"
    fi
  fi
  case "$role" in
    panel)
      mount_policy=allow-panel
      timers+=(lpanel-appinstall-cron.timer lpanel-cloudflare-ips.timer lpanel-renew.timer
        lpanel-phpmyadmin-cleanup.timer lpanel-phpmyadmin-recovery.timer lpanel-phpmyadmin-update.timer)
      if [[ "$purge" == 0 && -d "$SITE_LOG_ROOT" && -f "$SYSTEMD_DIR/lpanel-site-log-storage.service" ]]; then
        retain_site_logs=1
      else
        timers+=(lpanel-site-logrotate.timer)
        services+=(lpanel-site-logrotate.service)
      fi
      services+=(lpanel-appinstall-cron.service lpanel-cloudflare-ips.service lpanel-renew.service
        lpanel-phpmyadmin-exchange.socket lpanel-ssh.socket lpanel-ssh-verify.socket lpanel-ssh.slice lpanel-sshverify.slice
        lpanel-api.service lpanel-ftp.service lpanelftp.slice
        lpanel-ftp-reserve-ports.service
        lpanel-phpmyadmin-cleanup.service lpanel-phpmyadmin-recovery.service lpanel-phpmyadmin-storage.service
        lpanel-phpmyadmin-update.service lpanel-php-fpm-refresh.service)
      # Configured mail services require this unit even after the panel is removed.
      if exists "$ETC/mail-recover-on-start.py"; then
        if [[ "$purge_config" == 1 ]]; then
          die "detach the mail services from LUDOM PANEL recovery and remove $ETC/mail-recover-on-start.py before using --purge-config"
        fi
      else
        services+=(lpanel-smtp-policy-recovery.service)
      fi
      terminal_units=(lpanel-terminal.socket lpanel-terminal.slice)
      unit_templates=(lpanel-ssh@.service lpanel-ssh-verify@.service lpanel-terminal@.service lpanel-php-fpm@.service)
      agent_unit=(lpanel-agent.service)
      post_nginx_services=(lpanel-phpmyadmin-storage-rollback.service lpanel-waf-audit-retention.timer
        lpanel-waf-audit-retention.service lpanel-waf-audit.service)
      if [[ "$retain_site_logs" == 0 ]]; then post_nginx_services+=(lpanel-site-log-storage.service); fi
      firewall_unit=(lpanel-panel-firewall.service)
      links+=(bin/lpanel sbin/lpanel-system sbin/lpanel-account-update sbin/lpanel-author-update)
      if [[ "$resume" == 0 ]]; then
        for unit in lpanel-system lpanel-update-lock; do
          [[ -r "$PREFIX/current/scripts/$unit" ]] || die "the installed $unit helper is required"
        done
        [[ -x "$ROOT/usr/local/sbin/lpanel-system" ]] &&
          grep -Fxq 'ExecStartPre=/usr/local/sbin/lpanel-system recover-nginx --boot' "$NGINX_DROPIN" ||
          die "nginx boot recovery hook is required to remove vhosts"
      fi
      ;;
    node)
      services+=(lpanel-node.service lpanel-node-firewall.service)
      links+=(bin/lpanel-node sbin/lpanel-node-firewall)
      ;;
    *) die "unknown LUDOM PANEL role: $role" ;;
  esac
  local units=("${timers[@]}" "${services[@]}" "${terminal_units[@]}" "${unit_templates[@]}"
    "${agent_unit[@]}" "${post_nginx_services[@]}" "${firewall_unit[@]}")
  guarded_units=("${timers[@]}" "${services[@]}" "${terminal_units[@]}" "${agent_unit[@]}")
  if [[ "$purge" == 1 ]]; then
    data_dirs=("$VAR" "$AGENT_STATE/update-backups" "$PREFIX")
    # Installer directories, activator/system runtime state, and generated nginx logs.
    purge_paths=("$AGENT_STATE" "$ROOT/var/lib/lpanel-acme" "$ROOT/var/cache/lpanel" "$ROOT/var/log/lpanel"
      "$ROOT/run/"lpanel{,-api,-nginx,-pma,-update.live} "$PMA_SOCKET" "$CREDENTIALS"
      "$ROOT/var/log/nginx/"lpanel-{account,author,panel,admin,landing}.{access,error}.log*)
    if [[ "$role" == panel ]]; then
      purge_paths+=("$NGINX_DIR/lpanel/sites" "$ROOT/var/log/nginx/domains" "$ROOT/var/lib/lpanel-site-logrotate" "$SITE_LOG_ROOT"
        "$ROOT/run/"lpanel-ssh{,-sessions,-verify} "$ROOT/run/lpanel-terminal")
    else
      node_app_dirs=("$NGINX_DIR/lpanel/apps" "$ROOT/srv/lpanel-apps")
    fi
    mode=--purge
  fi
  if [[ "$purge_config" == 1 ]]; then data_dirs+=("$ETC"); fi

  if [[ "$resume" == 1 ]]; then
    trap 'finish_uninstall $? 0' EXIT
  fi
  # A runner reached by exec inherits the lock from the preflighted script.
  if [[ ! "$self" -ef "$STATE/uninstall.sh" || ! /proc/self/fd/9 -ef "$UPDATE_LOCK" ]]; then
    preflight
  fi
  if [[ "$resume" == 0 && ( "$purge" == 1 || "$purge_config" == 1 ) ]]; then
    [[ "$domain" =~ ^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$ ]] || die "no valid panel domain configured"
    if [[ "$purge" == 1 ]]; then printf 'Purge permanently deletes local LUDOM PANEL data and managed hosting accounts.\n' >&2; fi
    if [[ "$purge_config" == 1 ]]; then printf 'Purge-config permanently deletes /etc/lpanel, including credentials.\n' >&2; fi
    printf 'Type %s to continue: ' "$domain" >&2
    IFS= read -r confirmation && [[ "$confirmation" == "$domain" ]] ||
      die "panel domain did not match; nothing removed"
  fi

  # An inherited descriptor keeps the updater out across the exec below.
  if [[ ! /proc/self/fd/9 -ef "$UPDATE_LOCK" ]]; then
    exec 9>>"$UPDATE_LOCK"
  fi
  flock -n 9 || die "another LUDOM PANEL update or uninstall is running"
  if [[ "$resume" == 0 ]]; then
    # Another invocation may have published its journal during preflight.
    [[ "$(read_config)" == "$config" ]] || die "service configuration changed during preflight; re-run uninstall"
    preflight
    if exists "$STATE"; then
      private_state
      [[ -f "$STATE/files.done" ]] || die "uninstall already started; re-run to resume: sudo bash $STATE/uninstall.sh"
      check_mounts strict "$STATE"
      rm -rf --one-file-system -- "$STATE"
    fi
    [[ -f "$PREFIX/current/uninstall.sh" ]] || die "no LUDOM PANEL release found"
    save_runner
  fi
  if [[ ! "$self" -ef "$STATE/uninstall.sh" ]]; then
    exec bash "$STATE/uninstall.sh"
  fi

  trap 'finish_uninstall $? 1' EXIT
  trap 'exit 129' HUP
  trap 'exit 130' INT
  trap 'exit 143' TERM

  recover_phase units
  recover_phase webmail-pool
  recover_phase pma-pool
  recover_phase nginx
  if [[ ! -f "$STATE/maintenance.done" ]]; then
    maintenance
    mark_phase maintenance
  fi
  if [[ ! -f "$STATE/accounts.done" ]]; then
    purge_hosting_accounts
    mark_phase accounts
  fi
  if [[ "$role" == panel && ! -f "$STATE/units.done" ]]; then
    stop_units "${agent_unit[@]}"
    if [[ ! -f "$STATE/account-limits.done" ]]; then
      retire_resource_limits
      mark_phase account-limits
    fi
    check_mail_recovery
    if grep -Fxq '# lpanel-panel-firewall-v1' "$PREFIX/current/packaging/systemd/panel/lpanel-agent.service" 2>/dev/null; then
      for entry in "$AGENT_STATE/firewall/"{generation-0,generation-1,state,rollback,commit-guard}.json; do
        [[ -f "$entry" ]] || continue
        LPANEL_ROOT="${ROOT:-/}" "$PREFIX/current/bin/lpanel-agent" remove-firewall ||
          die "could not remove the panel firewall table"
        break
      done
    fi
    if [[ -f "$SYSTEMD_DIR/${firewall_unit[0]}" ]]; then
      systemctl disable --runtime --no-reload "${firewall_unit[@]}"
      systemctl disable "${firewall_unit[@]}"
      stop_units "${firewall_unit[@]}"
    fi
    if [[ ! -f "$STATE/pma-logins.done" ]]; then
      revoke_pma_logins
      mark_phase pma-logins
    fi
  fi
  if [[ ! -f "$STATE/nginx.done" ]]; then
    if [[ "$role" == panel ]]; then
      "$STATE/scripts/lpanel-system" remove-vhosts "$mode"
      "$STATE/scripts/lpanel-system" recover-nginx
    elif [[ "$purge" == 1 ]]; then
      remove_node_nginx_include
    fi
    mark_phase nginx
  fi
  if [[ "$role" == panel && ! -f "$STATE/pma-pool.done" ]]; then
    remove_tool_pool pma lpanel-pma.conf
    mark_phase pma-pool
  fi
  if [[ "$role" == panel && ! -f "$STATE/webmail-pool.done" ]]; then
    remove_tool_pool webmail lp-lpanel-webmail.conf
    mark_phase webmail-pool
  fi
  if [[ "$role" == panel && ! -f "$STATE/pma-storage.done" ]]; then
    remove_pma_mount
    mark_phase pma-storage
  fi
  if [[ "$role" == panel && "$purge" == 1 && -d "$SITE_LOG_ROOT" && ! -f "$STATE/site-logs.done" ]]; then
    stop_units lpanel-site-log-storage.service
    local log_release
    log_release="$(sed -n 's|^ExecStart="\(.*\)/bin/lpanel-agent" prepare-site-logs$|\1|p' \
      "$SYSTEMD_DIR/lpanel-site-log-storage.service")"
    [[ "$log_release" == "$PREFIX/releases/"* && -x "$log_release/bin/lpanel-agent" ]] ||
      die "the installed hosted log storage helper is required to unmount $SITE_LOG_ROOT"
    LPANEL_ROOT="${ROOT:-/}" "$log_release/bin/lpanel-agent" detach-site-logs
    check_mounts strict "$SITE_LOG_ROOT"
    mark_phase site-logs
  fi
  if [[ ! -f "$STATE/units.done" ]]; then
    remove_units
    mark_phase units
  fi
  if [[ "$role" == panel && ! -f "$STATE/certbot.done" ]]; then
    remove_certbot_deploy_hook
    mark_phase certbot
  fi
  remove_data
  mark_phase files
  finish_success
}

main "$@"
