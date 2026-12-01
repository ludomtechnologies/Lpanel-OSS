#!/usr/bin/env bash
# The dynamically sourced installer reads the globals set by this test.
# shellcheck disable=SC2034
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
fixture="$ROOT/docs/contract-fixtures/activate.json"
mode="${1:-}"
if [[ "$mode" == --license-prompt ]]; then shift; fi

# Load the installer functions and error trap without running preflight or main.
# shellcheck disable=SC1090
source <(sed '/^main() {$/,$d' "$ROOT/install.sh")

valid_email 'admin.ops+recovery@example.test'
for email in 'joël@example.test' '.admin@example.test' 'admin.@example.test' 'admin..ops@example.test'; do
  if valid_email "$email"; then
    printf 'Installer accepted an invalid admin email: %s\n' "$email" >&2
    exit 1
  fi
done

ACCOUNT_URL="https://account.example.test"
ADMIN_DOMAIN="admin.example.test"
PANEL_DOMAIN="panel.example.test"
MAIL_HOST="mail.example.test"
LANDING_DOMAIN="www.example.test"
REL_VERSION="0.4.0"
OS_ID="debian"
OS_VER="12"
ARCH="amd64"
WITH_ACCOUNT=0
if [[ "$mode" == --license-prompt ]]; then
  TTY=/dev/stdin
  WEB_STACK=fpm
  ask_questions
  expected="$(jq -er '.cases[] | select(.id == "o-i-aliases").canonical' \
    "$ROOT/docs/contract-fixtures/normalization.json")"
  [[ "$LICENSE_KEY" == "$expected" ]]
  printf 'License prompt accepted input\n'
  exit
fi
LICENSE_KEY="$(jq -er '.cases[0].request.json.key' "$fixture")"
EXPECTED_ACTIVATION_URL="$ACCOUNT_URL/api/v1/licenses/activate"
EXPECTED_SOCKET=""

server_fingerprint() {
  jq -er '.cases[0].request.json.server_fingerprint' "$fixture"
}

getent() { return 2; }

ip() {
  if [[ -z "$ROUTE_IP" ]]; then
    return 2
  fi
  printf '1.1.1.1 dev eth0 src %s\n' "$ROUTE_IP"
}

curl() {
  if [[ "$*" == *https://api.ipify.org ]]; then
    [[ -n "$PROBE_IP" ]] || return 7
    printf '%s' "$PROBE_IP"
    return
  fi

  [[ "${!#}" == "$EXPECTED_ACTIVATION_URL" ]] || return 1
  local response_file="" socket=""
  while (( $# )); do
    case "$1" in
      -o) response_file="$2"; shift ;;
      --unix-socket) socket="$2"; shift ;;
    esac
    shift
  done
  [[ "$socket" == "$EXPECTED_SOCKET" ]] || return 1
  jq -e --argjson expected "$EXPECTED_IP" --arg key "$LICENSE_KEY" \
    '.public_ip == $expected and has("public_ip") and .key == $key' >/dev/null || return 1
  jq -e '.cases[0].response.body | .license_token = "aaa.bbb.ccc"' "$fixture" >"$response_file"
  printf '200'
}

PROBE_IP="203.0.113.10"
ROUTE_IP=""
EXPECTED_IP='"203.0.113.10"'
check_dns
license_activate

PROBE_IP=""
ROUTE_IP="192.0.2.20"
EXPECTED_IP='"192.0.2.20"'
check_dns
license_activate

ROUTE_IP=""
EXPECTED_IP='null'
check_dns
[[ "$PUBLIC_IP" == "(unknown)" ]]
license_activate

EXPECTED_ACTIVATION_URL="http://localhost/api/v1/licenses/activate"
EXPECTED_SOCKET=/run/lpanel-account/api.sock
license_activate "$ACCOUNT_API_SOCKET"

ASSUME_YES=1
summary="$(print_summary_and_confirm)"
[[ "$summary" == *"…${LICENSE_KEY: -5}"* && "$summary" != *"$LICENSE_KEY"* ]]

PREFIX="$(mktemp -d)"
trap 'rm -rf -- "$PREFIX"' EXIT
mkdir "$PREFIX/current"
printf '%s\n' "$REL_VERSION" >"$PREFIX/current/VERSION"
WITH_ACCOUNT=1
ACCOUNT_DOMAIN="account.example.test"
AUTHOR_EMAIL="author@example.test"
ADMIN_USER="admin"
ADMIN_PASS="test-password"
summary="$(print_done)"
[[ "$summary" == *"…${LICENSE_KEY: -5}"* && "$summary" != *"$LICENSE_KEY"* ]]

# Reinstall against an existing configuration with a privileged refusal.
ETC="$PREFIX/etc"
RELEASE_DIR="$PREFIX/current"
mkdir -p "$ETC" "$RELEASE_DIR/packaging/license-keys"
printf 'LPANEL_SECRET_KEY="retained"\nLPANEL_LICENSE_KEY="old"\n' >"$ETC/secrets.env"
printf 'old token\n' >"$ETC/license.token"
printf '{"state":"restricted","code":"suspended"}\n' >"$ETC/license-status.json"
# shellcheck source=scripts/lpanel-update-license
source "$ROOT/scripts/lpanel-update-license"
if publish_installer_license; then
  echo 'reinstall accepted an unverified token' >&2
  exit 1
fi
grep -Fxq 'old token' "$ETC/license.token"
jq -e '.code == "suspended"' "$ETC/license-status.json" >/dev/null
openssl genpkey -algorithm ED25519 -out "$PREFIX/signing.pem"
openssl pkey -in "$PREFIX/signing.pem" -pubout -out "$RELEASE_DIR/packaging/license-keys/test.pem"
jws_segment() { base64 -w0 | tr '+/' '-_' | tr -d '='; }
issued="$(date +%s)"
claims="$(jq -nc --arg fp "$SERVER_FP" --argjson iat "$issued" --argjson exp "$((issued + 3600))" \
  '{iss:"https://account.example.test",sub:"test",plan:"lifetime",max_servers:null,status:"active",fp:$fp,iat:$iat,exp:$exp}')"
printf '%s.%s' "$(printf '{"alg":"EdDSA","kid":"test"}' | jws_segment)" \
  "$(printf '%s' "$claims" | jws_segment)" >"$PREFIX/message"
LICENSE_TOKEN="$(cat "$PREFIX/message").$(openssl pkeyutl -sign -rawin -inkey "$PREFIX/signing.pem" -in "$PREFIX/message" | jws_segment)"
publish_installer_license
[[ "$(cat "$ETC/license.token")" == "$LICENSE_TOKEN" ]]
jq -e '. == {"state":"active"}' "$ETC/license-status.json" >/dev/null
[[ "$(stat -c %s "$ETC/license-status.json.next")" == 4096 && -f "$ETC/license.token.refused" ]]
grep -Fxq 'LPANEL_SECRET_KEY="retained"' "$ETC/secrets.env"
grep -Fxq "LPANEL_LICENSE_KEY=\"$LICENSE_KEY\"" "$ETC/secrets.env"

# A same-version reinstall stages the archive without replacing the files
# reached through current before the activator can authorize the switch.
(
  PREFIX="$PREFIX/reinstall"
  mkdir -p "$PREFIX/releases/$REL_VERSION" "$PREFIX/assets/lpanel"
  ln -s "$PREFIX/releases/$REL_VERSION" "$PREFIX/current"
  printf 'old bytes\n' >"$PREFIX/current/marker"
  printf 'new bytes\n' >"$PREFIX/assets/lpanel/marker"
  printf '%s\n' "$REL_VERSION" >"$PREFIX/assets/lpanel/VERSION"
  REL_TAG="v$REL_VERSION"
  REL_ASSET=release.tar.gz
  REL_TARBALL_URL=https://example.test/release.tar.gz
  REL_SUMS_URL=https://example.test/SHA256SUMS
  (
    cd "$PREFIX/assets"
    tar -czf "$REL_ASSET" lpanel
    sha256sum "$REL_ASSET" >SHA256SUMS
  )
  mktemp() {
    [[ "$*" != '-d /var/cache/lpanel/install.XXXXXX' ]] || set -- -d "$PREFIX/work.XXXXXX"
    command mktemp "$@"
  }
  install() {
    [[ "$*" != '-d -m 0755 /var/cache/lpanel' ]] || return 0
    command install "$@"
  }
  curl() {
    while [[ "$1" != -o ]]; do shift; done
    cp -- "$PREFIX/assets/${3##*/}" "$2"
  }
  ALLOW_UNSIGNED=1 download_and_verify
  publish_release
  [[ "$RELEASE_DIR" != "$PREFIX/releases/$REL_VERSION" ]]
  grep -Fxq 'old bytes' "$PREFIX/current/marker"
  grep -Fxq 'new bytes' "$RELEASE_DIR/marker"
)

# Send both inputs through a real terminal so an echo regression is observable.
python3 - "$ROOT" <<'PY'
import json
import os
import pty
import select
import subprocess
import sys
import termios
import time
from pathlib import Path

root = Path(sys.argv[1])
fixtures = json.loads((root / "docs/contract-fixtures/normalization.json").read_text())
inputs = {case["id"]: case["input"].encode() for case in fixtures["cases"]}
invalid, valid = inputs["bad-checksum"], inputs["o-i-aliases"]
master, terminal = pty.openpty()
with subprocess.Popen(
    ["bash", str(root / "tests/installer/activation_test.sh"), "--license-prompt"],
    stdin=terminal,
    stdout=terminal,
    stderr=terminal,
) as child:
    os.close(terminal)
    transcript = bytearray()

    def expect_output(marker, start):
        deadline = time.monotonic() + 5
        while transcript.find(marker, start) == -1:
            ready, _, _ = select.select([master], [], [], max(0, deadline - time.monotonic()))
            assert ready, f"Expected prompt missing: {marker!r}"
            transcript.extend(os.read(master, 4096))

    try:
        for value in (invalid, valid):
            expect_output(b"  : ", len(transcript))
            assert not termios.tcgetattr(master)[3] & termios.ECHO, "Terminal echo is enabled"
            os.write(master, value + b"\n")
        expect_output(b"License prompt accepted input", len(transcript))
        assert child.wait(timeout=5) == 0, "Installer rejected the valid license input"
        assert b"That key isn't valid" in transcript, "Installer did not report the bad checksum"
        assert invalid not in transcript and valid not in transcript, "License input was echoed"
    finally:
        if child.poll() is None:
            child.kill()
        os.close(master)
PY
