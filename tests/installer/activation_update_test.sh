#!/usr/bin/env bash
# Exercise panel activation and rollback with real SQLite and isolated paths.
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
test_root="$(mktemp -d)"
trap 'rm -rf -- "$test_root"' EXIT
export ACTIVATION_TEST_ROOT="$test_root"
export PATH="$test_root/bin:$PATH"
prefix="$test_root/opt"
old="$prefix/releases/1.2.3"
new="$prefix/releases/1.2.4"
state="$test_root/var/lpanel-agent"
db="$test_root/var/lpanel/panel.db"
mkdir -p "$test_root"/{bin,etc,systemd,usr/local/bin,usr/local/sbin,var/lpanel,protected}
printf 'LPANEL_ROLE=panel\nLPANEL_DB_URL="sqlite:///%s"\n' "$db" >"$test_root/etc/lpanel.conf"

for release in "$old" "$new"; do
  mkdir -p "$release"/{bin,api/wheels,web/admin,web/panel,web/landing,scripts,packaging/systemd/panel,venv/bin}
  touch "$release"/{bin/lpanel-agent,bin/uv,web/admin/index.html,web/panel/index.html,web/landing/index.html,scripts/lpanel-update}
  printf '%s\n' "${release##*/}" >"$release/VERSION"
  sed -e "s|^PREFIX=.*|PREFIX=$prefix|" \
      -e "s|^ETC=.*|ETC=$test_root/etc|" \
      -e "s|/etc/systemd/system|$test_root/systemd|g" \
      -e "s|/usr/local/|$test_root/usr/local/|g" \
      -e "s|/var/cache/lpanel/uv|$test_root/cache/uv|g" \
      -e '/^\[\[ \$EUID -eq 0 \]\]/d' \
      "$ROOT/scripts/lpanel-activate" >"$release/scripts/lpanel-activate"
  sed -e "s|^AGENT_STATE=.*|AGENT_STATE=$state|" \
      -e "s|/etc/nginx/lpanel/sites|$test_root/etc/nginx/lpanel/sites|" \
      -e "s|/etc/php|$test_root/etc/php|" \
      "$ROOT/scripts/lpanel-update-lock" >"$release/scripts/lpanel-update-lock"
  cat >"$release/venv/bin/lpanel" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
[[ "$1" == db ]]
if [[ "$2" != migrate ]]; then echo schema; exit; fi
python3 - "${LPANEL_DB_URL#sqlite:///}" <<'PY'
import sqlite3
import sys

with sqlite3.connect(sys.argv[1]) as db:
    db.execute("UPDATE version SET name = 'after update'")
PY
STUB
  cat >"$release/scripts/lpanel-system" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
[[ "$1" == render ]]
if flock -n "$ACTIVATION_TEST_ROOT/var/lpanel-agent/transactions" true; then
  echo "nginx renderer ran without the configuration lock" >&2
  exit 1
fi
STUB
  chmod +x "$release/venv/bin/lpanel" "$release/scripts/lpanel-system"
done
cp "$ROOT/packaging/hosted-suspension-format-v1" "$new/packaging/"
ln -s "$old" "$prefix/current"

cat >"$test_root/bin/runuser" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
[[ "$1 $2 $3" == '-u lpanel --' ]]
[[ ! -e /proc/self/fd/8 && ! -e /proc/self/fd/9 ]]
shift 3
exec "$@"
STUB
cat >"$test_root/bin/systemctl" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$ACTIVATION_TEST_ROOT/systemctl.calls"
STUB
cat >"$test_root/bin/curl" <<'STUB'
#!/usr/bin/env bash
printf '{"status":"ok","version":"%s"}\n' "$(cat "$ACTIVATION_TEST_ROOT/opt/current/VERSION")"
STUB
chmod +x "$test_root/bin/"*

python3 - "$db" <<'PY'
import sqlite3
import sys

with sqlite3.connect(sys.argv[1]) as db:
    db.execute("CREATE TABLE version (name TEXT)")
    db.execute("INSERT INTO version VALUES ('before update')")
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
mkdir -m 0700 "$state" "$state/transactions"
printf 'preserve this file\n' >"$test_root/protected/last-switch-db"
ln -s "$test_root/protected" "$test_root/var/lpanel/backups"
ln -s "$test_root/protected" "$state/update-backups"
if activate "$new"; then
  echo "activation accepted a symlink at its database backup directory" >&2
  exit 1
fi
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
[[ ! -e "$test_root/systemctl.calls" && "$(readlink "$prefix/current")" == "$old" ]]

(
  flock -n 8
  activate --update-lock-held "$new"
) 8<"$state/transactions"
marker="$state/update-backups/last-switch-db"
backup="$(cat "$marker")"
[[ "${backup%/*}" == "$state/update-backups" ]]
[[ "$(stat -c '%a' "$state/update-backups" "$marker" "$backup")" == $'700\n600\n600' ]]
[[ "$(db_value "$backup")" == 'before update' && "$(db_value "$db")" == 'after update' ]]
[[ "$(readlink "$prefix/current")" == "$new" ]]

sites="$test_root/etc/nginx/lpanel/sites"
pools="$test_root/etc/php/8.3/fpm/pool.d"
mkdir -p "$sites" "$pools"
printf 'saved vhost\n' >"$sites/example.com.off"
printf 'suspension page\n' >"$sites/example.com.conf"
cp "$test_root/systemctl.calls" "$test_root/before-rollback.calls"
assert_incompatible() {
  local output
  if output="$(activate --rollback --restore-db 2>&1)"; then
    echo "rollback accepted incompatible suspension state" >&2
    exit 1
  fi
  [[ "$output" == *"$1"* ]]
  [[ "$(readlink "$prefix/current")" == "$new" && "$(readlink "$prefix/previous")" == "$old" ]]
  [[ "$(db_value "$db")" == 'after update' ]]
  cmp "$test_root/systemctl.calls" "$test_root/before-rollback.calls"
}
assert_incompatible 'cannot restore suspended vhosts'
[[ "$(cat "$sites/example.com.conf")" == 'suspension page' ]]
rm "$sites/example.com.conf"
printf 'saved pool\n' >"$pools/lp-alice.off"
assert_incompatible 'cannot restore suspended PHP-FPM pools'
[[ "$(cat "$pools/lp-alice.off")" == 'saved pool' ]]
rm "$pools/lp-alice.off"

mv "$marker" "$marker.save"
if activate --rollback --restore-db; then
  echo "rollback accepted a missing protected backup marker" >&2
  exit 1
fi
[[ "$(readlink "$prefix/current")" == "$new" ]]
mv "$marker.save" "$marker"
activate --rollback --restore-db
[[ "$(readlink "$prefix/current")" == "$old" && "$(db_value "$db")" == 'before update' ]]
[[ "$(cat "$test_root/protected/last-switch-db")" == 'preserve this file' ]]
[[ "$(find "$test_root/protected" -mindepth 1 -printf '%f\n')" == last-switch-db ]]
[[ "$(cat "$sites/example.com.off")" == 'saved vhost' ]]

# Both releases can switch back when the target advertises format support.
printf 'suspension page\n' >"$sites/example.com.conf"
printf 'saved pool\n' >"$pools/lp-alice.off"
activate --rollback
[[ "$(readlink "$prefix/current")" == "$new" && "$(db_value "$db")" == 'before update' ]]
[[ "$(cat "$sites/example.com.conf")" == 'suspension page' && "$(cat "$pools/lp-alice.off")" == 'saved pool' ]]
printf 'Activation backup and suspension compatibility tests passed\n'
