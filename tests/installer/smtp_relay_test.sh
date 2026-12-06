#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
fixture="$(mktemp -d)"
trap 'rm -rf -- "$fixture"' EXIT
# shellcheck disable=SC1090
source <(sed -n '/^parse_smtp_relay()/,/^setup_postfix()/ { /^setup_postfix()/!p; }' "$ROOT/install.sh")
die() { printf '%s\n' "$*" >&2; exit 1; }
stat() {
  [[ $# -eq 4 && $1 == -c && $2 == '%u:%a' && $3 == -- && $4 == "$fixture/sasl" ]] || return 1
  printf '0:%s\n' "$(command stat -c '%a' -- "$fixture/sasl")"
}
ROLE=panel
PREFIX="$fixture"
SMTP_RELAY_HOST=''
SMTP_RELAY_PORT=587
SMTP_RELAY=''
SMTP_RELAY_USER=''
SMTP_RELAY_PASSWORD_FILE=''
parse_smtp_relay
apply_smtp_relay

SMTP_RELAY_PASSWORD_FILE="$fixture/sasl"
printf 'fixture-secret\n' >"$SMTP_RELAY_PASSWORD_FILE"
chmod 0600 "$SMTP_RELAY_PASSWORD_FILE"
# Read by the sourced apply_smtp_relay function.
# shellcheck disable=SC2034
SMTP_RELAY_USER=relay-login
SMTP_RELAY='smtp.example.test'
parse_smtp_relay
[[ "$SMTP_RELAY_HOST:$SMTP_RELAY_PORT" == smtp.example.test:587 ]]
SMTP_RELAY='[2001:db8::12]:465'
parse_smtp_relay
[[ "$SMTP_RELAY_HOST:$SMTP_RELAY_PORT" == 2001:db8::12:465 ]]
mkdir -p "$PREFIX/current/venv/bin"
cat >"$PREFIX/current/venv/bin/lpanel" <<'STUB'
#!/usr/bin/env bash
[[ $# -eq 12 ]] || exit 1
[[ "$*" == 'mail relay set --host 2001:db8::12 --port 465 --username relay-login --adopt-existing --password-file '* ]] || exit 1
[[ "$(cat -- "${!#}")" == fixture-secret ]]
STUB
chmod +x "$PREFIX/current/venv/bin/lpanel"
apply_smtp_relay
if (
  # Read by the sourced parse_smtp_relay function.
  # shellcheck disable=SC2034
  SMTP_RELAY='host.example.test:0'
  parse_smtp_relay
) 2>/dev/null; then exit 1; fi
if (
  # Read by the sourced parse_smtp_relay function.
  # shellcheck disable=SC2034
  ROLE=node
  parse_smtp_relay
) 2>/dev/null; then exit 1; fi
chmod 0644 "$SMTP_RELAY_PASSWORD_FILE"
if (parse_smtp_relay) 2>/dev/null; then exit 1; fi
