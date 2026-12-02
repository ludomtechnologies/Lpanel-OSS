#!/usr/bin/env bash
# Exercise argument validation and the VM guard with fixtures only.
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

printf 'PASS E2E argument parsing and disposable VM guard\n'
