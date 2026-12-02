#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
FIXTURES="$ROOT/docs/contract-fixtures/normalization.json"

# Exercise Unicode normalization when Bash parses the helpers in a C locale.
export LC_ALL=C
# Source the licensing helpers and alphabet only, excluding installer setup and main.
# shellcheck disable=SC1090
source <(sed -n '/^normalize_license_key()/,/^server_fingerprint()/ {
  /^server_fingerprint()/!p
}' "$ROOT/install.sh")
declare -F normalize_license_key valid_license_key >/dev/null

# The Python property tests supply already-normalized mutations in one batch.
if [[ "${1:-}" == --canonical-stdin ]]; then
  while IFS=$'\t' read -r expected_valid key; do
    actual_valid=false
    if valid_license_key "$key"; then actual_valid=true; fi
    if [[ "$actual_valid" != "$expected_valid" ]]; then
      printf 'Installer checksum mismatch for %s\n' "$key" >&2
      exit 1
    fi
  done
  exit 0
fi

# Parse first so a jq failure cannot silently truncate a process-substitution loop.
cases="$(jq -ce '.cases[]' "$FIXTURES")"
total=0
failures=0
while IFS= read -r fixture; do
  id="$(jq -r '.id' <<<"$fixture")"
  expected_valid="$(jq -r '.valid' <<<"$fixture")"
  expected_key="$(jq -r '.canonical // empty' <<<"$fixture")"
  # NUL-delimited decoding preserves tabs, newlines and trailing whitespace.
  IFS= read -r -d '' input < <(jq -j '.input, "\u0000"' <<<"$fixture")
  total=$((total + 1))

  if ! normalized="$(normalize_license_key "$input")"; then
    printf 'FAIL %s: normalize_license_key failed\n' "$id" >&2
    failures=$((failures + 1))
    continue
  fi
  actual_valid=false
  if valid_license_key "$normalized"; then actual_valid=true; fi

  if [[ "$actual_valid" != "$expected_valid" ]]; then
    printf 'FAIL %s: expected valid=%s, got %s\n' "$id" "$expected_valid" "$actual_valid" >&2
    failures=$((failures + 1))
  elif [[ "$expected_valid" == true && "$normalized" != "$expected_key" ]]; then
    printf 'FAIL %s: canonical output mismatch\n' "$id" >&2
    failures=$((failures + 1))
  else
    printf 'PASS %s\n' "$id"
  fi
done <<<"$cases"

printf '%d normalization cases checked; %d failed\n' "$total" "$failures"
[[ "$total" -gt 0 && "$failures" -eq 0 ]]

# Verify licensing request construction at the installer boundary.
(
  # shellcheck disable=SC1090
  source <(sed -n '/^license_activate()/,/^}$/p' "$ROOT/install.sh")
  info() { :; }
  ok() { :; }
  die() { printf '%s\n' "$*" >&2; exit 1; }
  server_fingerprint() { printf 'fixture-fingerprint\n'; }
  jq() {
    [[ " $* " != *"$LICENSE_KEY"* ]] || return 1
    command jq "$@"
  }
  curl() {
    [[ " $* " != *"$LICENSE_KEY"* && " $* " == *' --data-binary @- '* ]] || return 1
    [[ "${!#}" == https://account.example.test/api/v1/licenses/activate ]] || return 1
    [[ "$(command jq -r '.key + " " + .server_fingerprint')" == "$LICENSE_KEY fixture-fingerprint" ]] || return 1
    while [[ "$1" != -o ]]; do shift; done
    printf '{"license_token":"test.token.signature","plan":{"name":"test"}}\n' >"$2"
    printf '200'
  }
  LICENSE_KEY=LPK-01234-56789-ABCDE-FGHJS
  ACCOUNT_URL=https://account.example.test PUBLIC_IP='(unknown)' PANEL_DOMAIN=panel.example.test \
    REL_VERSION=1.2.3 OS_ID=debian OS_VER=12 ARCH=amd64 license_activate
  [[ "$LICENSE_TOKEN" == test.token.signature ]]
)
