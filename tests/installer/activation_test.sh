#!/usr/bin/env bash
# The dynamically sourced installer reads the globals set by this test.
# shellcheck disable=SC2034
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
fixture="$ROOT/docs/contract-fixtures/activate.json"

# Load the installer functions and error trap without running preflight or main.
# shellcheck disable=SC1090
source <(sed '/^main() {$/,$d' "$ROOT/install.sh")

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
