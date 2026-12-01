#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
FIXTURES="$ROOT/docs/contract-fixtures/normalization.json"

# Source the licensing helpers and alphabet only, excluding installer setup and main.
# shellcheck disable=SC1090
source <(sed -n '/^normalize_license_key()/,/^server_fingerprint()/ {
  /^server_fingerprint()/!p
}' "$ROOT/install.sh")
declare -F normalize_license_key valid_license_key >/dev/null

# The Python property tests supply already-normalized mutations in one batch.
if [[ "${1:-}" == --canonical-stdin ]]; then
  export LC_ALL=C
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
