#!/usr/bin/env bash
# Exercise the E2E runner with fixtures only.
set -Eeuo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=tests/e2e/run.sh
source "$root/tests/e2e/run.sh"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT

reject() {
  local expected="$1" output
  shift
  if output="$( "$@" 2>&1 )"; then
    echo "Expected rejection: $expected" >&2
    exit 1
  fi
  grep -Fq -- "$expected" <<<"$output" || { echo "$output" >&2; exit 1; }
}

# The sourced parse_args function populates these arrays.
declare -a media allow_unsigned
parse_args 'release 1' --allow-unsigned --release-key public --portal-key private \
  --log-dir logs -- 'release 2' 'release 3'
[[ "${media[*]}" == 'release 1 release 2 release 3' && "${#media[@]}" == 3 ]]
[[ "${allow_unsigned[0]}" == --allow-unsigned && "$release_key" == public &&
   "$portal_key" == private && "$log_dir" == logs ]]
parse_args n n1 n2
[[ ${#allow_unsigned[@]} == 0 && -z "$release_key$portal_key$log_dir" ]]
[[ "$(parse_args --help)" == Usage:* ]]
reject 'pass exactly three' parse_args n n1
reject 'pass exactly three' parse_args n n1 n2 extra
reject 'unknown option' parse_args --wrong n n1 n2
reject '--log-dir requires a value' parse_args n n1 n2 --log-dir --allow-unsigned

printf 'ID_LIKE=debian\nID=debian\n' >"$work/os-release"
touch "$work/marker"
reject 'run as root' guard_host 1000 "$work/os-release" "$work/marker"
reject 'refusing to run without' guard_host 0 "$work/os-release" "$work/missing"
ln -s "$work/marker" "$work/link"
reject 'refusing to run without' guard_host 0 "$work/os-release" "$work/link"
guard_host 0 "$work/os-release" "$work/marker"
printf 'ID="ubuntu"\n' >"$work/os-release"
guard_host 0 "$work/os-release" "$work/marker"
printf 'ID_LIKE=debian\nID=fedora\n' >"$work/os-release"
reject 'expected Debian or Ubuntu' guard_host 0 "$work/os-release" "$work/marker"

vm="$work/vm"
prefix="$vm/opt/lpanel"
mkdir -p "$prefix/releases/0.9.0" "$vm/etc/letsencrypt"
reject 'unrecognized Lpanel state' reset_early_install "$vm"
touch "$prefix/.e2e-install" "$prefix/unrelated"
reject 'unexpected files' reset_early_install "$vm"
[[ -f "$prefix/unrelated" ]]
rm "$prefix/unrelated"
ln -s releases/missing "$prefix/current"
reject 'installed or configured Lpanel' reset_early_install "$vm"
[[ -L "$prefix/current" ]]
rm "$prefix/current"
mkdir "$vm/etc/lpanel"
reject 'installed or configured Lpanel' reset_early_install "$vm"
rmdir "$vm/etc/lpanel"
reset_early_install "$vm"
[[ ! -e "$prefix" ]]

empty="$work/empty"
mkdir "$empty"
# An unguarded assignment also checks the helper's exit status under errexit.
leftovers="$(remaining_lpanel_paths "$empty")"
[[ -z "$leftovers" ]]
mkdir "$empty/etc"
mkdir "$empty/etc/lpanel"
leftovers="$(remaining_lpanel_paths "$empty")"
[[ "$leftovers" == "$empty/etc/lpanel" ]]

# Distro service files survive a purge and do not count as Lpanel state.
mkdir -p "$vm"/{etc/nginx/conf.d,etc/php/8.3/fpm/pool.d,var/lib/mysql,usr/lib/systemd/system}
touch "$vm/etc/php/8.3/fpm/pool.d/www.conf" "$vm/var/lib/mysql/ibdata1" \
  "$vm/usr/lib/systemd/system/"{nginx,mariadb,php8.3-fpm}.service
reset_early_install "$vm"
[[ -z "$(remaining_lpanel_paths "$vm")" ]]
mkdir "$vm/run" "$vm/run/lpanel-pma"
ln -s missing "$vm/etc/nginx/conf.d/lpanel-panel.conf"
[[ "$(remaining_lpanel_paths "$vm" | sort)" == "$vm/etc/nginx/conf.d/lpanel-panel.conf"$'\n'"$vm/run/lpanel-pma" ]]

# A filtered file query with no matches returns 1 on systemd.
(
  unit_file="" query_status=0
  systemctl() {
    case "$1" in
      list-units) return 0 ;;
      list-unit-files)
        if [[ "${!#}" == 'lpanel*' ]]; then return 1; fi
        if (( query_status != 0 )); then return "$query_status"; fi
        printf '%s\n' 'nginx.service enabled enabled' "$unit_file"
        ;;
      *) return 2 ;;
    esac
  }
  assert_no_lpanel_units
  unit_file='lpanel-api.service disabled enabled'
  reject "Lpanel unit files remain: $unit_file" assert_no_lpanel_units

  log_dir="$work/logs"
  mkdir "$log_dir"
  declare -A passed=()
  successes=0 failures=0 skipped=0
  query_status=7
  run_step query 'systemd query fails' '' assert_no_lpanel_units >"$work/console"
  [[ "$failures" == 1 && "${passed[query]:-}" != yes ]]
  for output in "$log_dir/query.log" "$work/console"; do
    grep -Eq 'line [0-9]+: .*systemctl list-unit-files.*\(exit 7\)' "$output"
  done

  fail_with_redirect() {
    false >"$work/redirected" 2>&1
    printf 'step continued after failure\n'
  }
  run_step redirected 'redirected command fails' '' fail_with_redirect >"$work/console"
  [[ "$failures" == 2 && "${passed[redirected]:-}" != yes && ! -s "$work/redirected" ]]
  for output in "$log_dir/redirected.log" "$work/console"; do
    grep -Eq 'line [0-9]+: false .*\(exit 1\)' "$output"
  done

  query_status=0
  run_step leftover 'unit file remains' '' assert_no_lpanel_units >"$work/console"
  [[ "$successes" == 0 && "$failures" == 3 && "$skipped" == 0 && "${passed[leftover]:-}" != yes ]]
  for output in "$log_dir/leftover.log" "$work/console"; do
    grep -Eq 'line [0-9]+: die: Lpanel unit files remain: lpanel-api\.service.*\(exit 1\)' "$output"
  done
)

admin=admin.lpanel.test panel=panel.lpanel.test mail=mail.lpanel.test
landing=lpanel.test site=site.lpanel-e2e.test
hosts_entry="127.0.0.1 $admin $panel $mail $landing $site"
server='server = https://127.0.0.1:14000/dir'
printf '%s\n' "$hosts_entry" '127.0.0.1 localhost' "$hosts_entry" >"$vm/etc/hosts"
printf '%s\n' '# Lpanel disposable VM' "$server" 'email = example@example.com' \
  '# Lpanel disposable VM' "$server" >"$vm/etc/letsencrypt/cli.ini"
for _ in 1 2; do
  configure_fixtures "$vm"
  diff -u <(printf '%s\n' '127.0.0.1 localhost' "$hosts_entry") "$vm/etc/hosts"
  diff -u <(printf '%s\n' 'email = example@example.com' '# Lpanel disposable VM' "$server") \
    "$vm/etc/letsencrypt/cli.ini"
done
printf '%s\n' 'server = https://unrelated.example/dir' >"$vm/etc/letsencrypt/cli.ini"
reject 'existing ACME server configured' configure_fixtures "$vm"
grep -Fxq 'server = https://unrelated.example/dir' "$vm/etc/letsencrypt/cli.ini"
printf '%s\n' 'unrelated drop-in' >"$vm/etc/systemd/system/lpanel-update.service.d/90-e2e.conf"
reject 'unrecognized updater drop-in' configure_fixtures "$vm"
grep -Fxq 'unrelated drop-in' "$vm/etc/systemd/system/lpanel-update.service.d/90-e2e.conf"

printf 'PASS E2E arguments, disposable VM guard, retry cleanup, purge checks, and failure logs\n'
