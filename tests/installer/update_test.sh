#!/usr/bin/env bash
# Exercise the updater with an isolated filesystem and a fake GitHub response.
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
test_root="$(mktemp -d)"
trap 'rm -rf -- "$test_root"' EXIT
mkdir -p "$test_root/var/lpanel" "$test_root/etc" "$test_root/opt/current/packaging/license-keys" "$test_root/bin"
fingerprint="$(printf '%064d' 0)"
printf 'LPANEL_ROLE=panel\nLPANEL_SERVER_FINGERPRINT=%s\n' "$fingerprint" >"$test_root/etc/lpanel.conf"
printf '1.2.3\n' >"$test_root/opt/current/VERSION"
status="$test_root/var/lpanel/update-status.json"
manual_status="$test_root/var/lpanel/manual-update-status.json"
attempt_id=0123456789abcdef0123456789abcdef
export UPDATE_TEST_ROOT="$test_root"
export PATH="$test_root/bin:$PATH"

# Redirect the fixed system paths and bypass the root check for unprivileged CI.
sed -e "s|^PREFIX=.*|PREFIX=$test_root/opt|" \
    -e "s|^ETC=.*|ETC=$test_root/etc|" \
    -e "s|^VAR=.*|VAR=$test_root/var/lpanel|" \
    -e "s|^LOCK=.*|LOCK=$test_root/update.lock|" \
    -e "s|/var/cache/lpanel|$test_root/cache|g" \
    -e '/^\[\[ \$EUID -eq 0 \]\]/d' \
    -e 's|/usr/bin/systemd-notify|systemd-notify|' \
    "$ROOT/scripts/lpanel-update" >"$test_root/update"
sed -e "s|^AGENT_STATE=.*|AGENT_STATE=$test_root/var/lpanel-agent|" \
    -e "s|/etc/nginx/lpanel/sites|$test_root/etc/nginx/lpanel/sites|" \
    -e "s|/etc/php|$test_root/etc/php|" \
    "$ROOT/scripts/lpanel-update-lock" >"$test_root/lpanel-update-lock"

cat >"$test_root/bin/curl" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
if [[ "${UPDATE_TEST_RELEASE:-}" == yes ]]; then
  if [[ "${!#}" == https://api.github.com/* ]]; then
    cat "$UPDATE_TEST_ROOT/release.json"
  else
    [[ "${UPDATE_TEST_FAIL_DOWNLOAD:-}" != yes ]] || exit 23
    url="${!#}"
    while [[ "$1" != -o ]]; do shift; done
    cp -- "$UPDATE_TEST_ROOT/assets/${url##*/}" "$2"
  fi
  exit 0
fi
printf '{"tag_name":"v1.2.3"}\n'
STUB
cat >"$test_root/bin/mktemp" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
if [[ "${UPDATE_TEST_BAD_STAGING:-}" == yes && "$2" == "$UPDATE_TEST_ROOT/var/lpanel/.lpanel-update-status.XXXXXX" ]]; then
  printf '%s\n' "$UPDATE_TEST_ROOT/var/lpanel/.lpanel-update-status.test"
  exit 0
fi
exec /usr/bin/mktemp "$@"
STUB
cat >"$test_root/bin/systemd-notify" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
[[ "$*" == --ready ]]
if flock -n "$UPDATE_TEST_ROOT/update.lock" true; then
  echo "updater notified systemd without holding the lock" >&2
  exit 1
fi
if flock -n "$UPDATE_TEST_ROOT/var/lpanel-agent/transactions" true; then
  echo "updater notified systemd without holding the configuration lock" >&2
  exit 1
fi
touch "$UPDATE_TEST_ROOT/ready"
STUB
chmod +x "$test_root/bin/"*

# Replace a hostile status entry without changing the file it points to.
printf 'preserve this file\n' >"$test_root/protected"
ln -s "$test_root/protected" "$status"
bash "$test_root/update" --check
[[ ! -L "$status" && "$(stat -c '%a' "$status")" == 644 ]]
[[ "$(cat "$test_root/protected")" == 'preserve this file' ]]
jq -e '.state == "up_to_date" and .current == "1.2.3"' "$status" >/dev/null

# Refuse an unsafe publication and remove only the trusted staging directory.
rm -- "$status"
mkdir -- "$status"
if bash "$test_root/update" --check; then
  echo "updater reported success after failing to publish status" >&2
  exit 1
fi
[[ -z "$(ls -A "$status")" ]]
[[ -z "$(find "$test_root/var/lpanel" -maxdepth 1 -name '.lpanel-update-status.*' -print -quit)" ]]
rmdir -- "$status"

# Refuse a staging entry that was exchanged for a symlink or a public directory.
staging="$test_root/var/lpanel/.lpanel-update-status.test"
mkdir -m 0700 "$test_root/elsewhere"
ln -s "$test_root/elsewhere" "$staging"
if UPDATE_TEST_BAD_STAGING=yes bash "$test_root/update" --check; then
  echo "updater accepted a symlink as a staging directory" >&2
  exit 1
fi
[[ ! -e "$status" && -z "$(ls -A "$test_root/elsewhere")" ]]
rm -- "$staging"
mkdir -m 0777 "$staging"
if UPDATE_TEST_BAD_STAGING=yes bash "$test_root/update" --check; then
  echo "updater accepted a public staging directory" >&2
  exit 1
fi
[[ ! -e "$status" ]]

# Contention must prevent readiness and must leave the status path alone.
(
  flock -n 7
  if bash "$test_root/update" --yes --notify-ready 7>&-; then
    echo "updater reported success while the lock was held" >&2
    exit 1
  fi
  [[ ! -e "$test_root/ready" && ! -e "$status" ]]
) 7>"$test_root/update.lock"

# An API-writable license status entry can never authorize an update.
printf '{"state":"active"}\n' >"$test_root/var/lpanel/license-status.json"
token="$test_root/etc/license.token"
assert_license_blocked() {
  if bash "$test_root/update" --yes --notify-ready; then
    echo "updater accepted an invalid license" >&2
    exit 1
  fi
  [[ ! -e "$test_root/ready" ]]
  jq -e '.state == "blocked"' "$status" >/dev/null
}
assert_license_blocked
printf 'invalid\n' >"$token"
assert_license_blocked

openssl genpkey -algorithm ED25519 -out "$test_root/signing.pem"
openssl pkey -in "$test_root/signing.pem" -pubout -out "$test_root/opt/current/packaging/license-keys/test.pem"
python3 - "$test_root" "$fingerprint" <<'PY'
import base64
import json
from pathlib import Path
import subprocess
import sys
import time

root = Path(sys.argv[1])
now = int(time.time())
claims = {"fp": sys.argv[2], "status": "active", "iat": now - 120, "exp": now + 3600}

def encode(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=")

def issue(name, overrides=None, header=None, tamper=False):
    payload = claims | (overrides or {})
    protected = {"alg": "EdDSA", "kid": "test"} | (header or {})
    prefix = encode(json.dumps(protected).encode()) + b"."
    message = prefix + encode(json.dumps(payload).encode())
    (root / "message").write_bytes(message)
    sig = subprocess.check_output(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey",
                                   root / "signing.pem", "-in", root / "message"])
    if tamper:
        message = prefix + encode(json.dumps(claims).encode())
    (root / f"{name}.token").write_bytes(message + b"." + encode(sig) + b"\n")

issue("valid")
issue("grace", {"plan": "yearly", "exp_sub": now - 60})
issue("expired", {"exp": now - 1})
issue("future", {"iat": now + 60})
issue("too-long", {"exp": now + 31 * 86400})
issue("wrong-fingerprint", {"fp": "1" * 64})
issue("suspended", {"status": "suspended"})
issue("forged", {"status": "suspended"}, tamper=True)
issue("bad-alg", header={"alg": "none"})
issue("unknown-key", header={"kid": "unshipped"})
issue("unsafe-key", header={"kid": "../test"})
PY
for name in expired future too-long wrong-fingerprint suspended forged bad-alg unknown-key unsafe-key; do
  cp "$test_root/$name.token" "$token"
  assert_license_blocked
done
rm "$token"
ln -s "$test_root/valid.token" "$token"
assert_license_blocked
rm "$token"
cp "$test_root/valid.token" "$token"
chmod 0666 "$token"
assert_license_blocked
chmod 0640 "$token"
printf '{"state":"restricted"}\n' >"$test_root/etc/license-status.json"
assert_license_blocked
printf 'invalid\n' >"$test_root/etc/license-status.json"
assert_license_blocked
rm "$test_root/etc/license-status.json"

# A restart holds the same flock through its systemd job, and a guard keeps
# activation blocked even after the restart process and its lock are gone.
journal="$test_root/var/lpanel-agent/transactions"
(
  flock -n 7
  if bash "$test_root/update" --yes --notify-ready 7<&-; then
    echo "updater accepted an in-flight restart" >&2
    exit 1
  fi
) 7<"$journal"
for extension in restart commit json; do
  touch "$journal/nginx.service.$extension"
  if bash "$test_root/update" --yes --notify-ready; then
    echo "updater accepted a retained $extension entry" >&2
    exit 1
  fi
  [[ ! -e "$test_root/ready" ]]
  rm "$journal/nginx.service.$extension"
done
if bash "$test_root/update" --yes --notify-ready --attempt-id=invalid; then
  echo "updater accepted an invalid attempt ID" >&2
  exit 1
fi
[[ ! -e "$test_root/ready" && ! -e "$manual_status" ]]
bash "$test_root/update" --yes --notify-ready "--attempt-id=$attempt_id"
[[ -f "$test_root/ready" ]]
jq -e '.state == "up_to_date"' "$status" >/dev/null
jq -e --arg id "$attempt_id" '.state == "up_to_date" and .attempt_id == $id' "$manual_status" >/dev/null
bash "$test_root/update" --check
jq -e --arg id "$attempt_id" '.state == "up_to_date" and .attempt_id == $id' "$manual_status" >/dev/null
cp "$test_root/grace.token" "$token"
bash "$test_root/update" --yes

# Force publication to fail after a successful release switch and rollback.
# Verify both operations preserve their result and report the status error.
mkdir -p "$test_root/assets" "$test_root/package/lpanel/scripts" "$test_root/opt/releases"
mv "$test_root/opt/current" "$test_root/opt/releases/1.2.3"
ln -s "$test_root/opt/releases/1.2.3" "$test_root/opt/current"
printf '1.2.4\n' >"$test_root/package/lpanel/VERSION"
asset="lpanel-1.2.4-linux-$(case "$(uname -m)" in x86_64|amd64) echo amd64 ;; *) echo arm64 ;; esac).tar.gz"
cat >"$test_root/package/lpanel/scripts/lpanel-activate" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
[[ "$1" == --update-lock-held ]]
[[ /proc/self/fd/8 -ef "$UPDATE_TEST_ROOT/var/lpanel-agent/transactions" ]]
flock -n 8
if flock -n "$UPDATE_TEST_ROOT/var/lpanel-agent/transactions" true; then exit 1; fi
if [[ "$2" == --rollback ]]; then
  ln -sfn "$UPDATE_TEST_ROOT/opt/releases/1.2.3" "$UPDATE_TEST_ROOT/opt/current"
else
  [[ "${UPDATE_TEST_ROLLBACK:-}" != preflight ]] || exit 1
  ln -sfn "$2" "$UPDATE_TEST_ROOT/opt/current"
fi
if [[ -n "${UPDATE_TEST_ROLLBACK:-}" ]]; then
  [[ "$(cat "$UPDATE_TEST_ROOT/opt/current/VERSION")" == 1.2.4 ]]
  jq -e '.state == "updating"' "$UPDATE_TEST_ROOT/var/lpanel/update-status.json" >/dev/null
  jq -e '.state != "updated"' "$UPDATE_TEST_ROOT/var/lpanel/manual-update-status.json" >/dev/null
  [[ "$UPDATE_TEST_ROLLBACK" != interrupted ]] || exit 1
  ln -sfn "$UPDATE_TEST_ROOT/opt/releases/1.2.3" "$UPDATE_TEST_ROOT/opt/current"
  case "$UPDATE_TEST_ROLLBACK" in
    verified) printf 'rolled_back 1.2.3\n' >"$LPANEL_ACTIVATION_RESULT" ;;
    mismatched) printf 'rolled_back 1.2.4\n' >"$LPANEL_ACTIVATION_RESULT" ;;
  esac
  exit 1
fi
status="$UPDATE_TEST_ROOT/var/lpanel/update-status.json"
rm -f "$status"
mkdir "$status"
STUB
chmod +x "$test_root/package/lpanel/scripts/lpanel-activate"
tar -czf "$test_root/assets/$asset" -C "$test_root/package" lpanel
(cd "$test_root/assets" && sha256sum "$asset" >SHA256SUMS)
jq -n --arg asset "$asset" '{tag_name:"v1.2.4", assets: [$asset,"SHA256SUMS"] | map({name:.,browser_download_url:("https://example.test/" + .)})}' >"$test_root/release.json"
pool_dir="$test_root/etc/php/8.3/fpm/pool.d"
mkdir -p "$pool_dir"
touch "$pool_dir/lp-alice.off"
if output="$(UPDATE_TEST_RELEASE=yes bash "$test_root/update" --yes 2>&1)"; then
  echo "updater activated a release that cannot restore a saved PHP-FPM pool" >&2
  exit 1
fi
[[ "$output" == *'cannot restore suspended PHP-FPM pools'* ]]
[[ "$(cat "$test_root/opt/current/VERSION")" == 1.2.3 && ! -e "$test_root/opt/releases/1.2.4" ]]
rm "$pool_dir/lp-alice.off"
download_attempt=1123456789abcdef0123456789abcdef
if UPDATE_TEST_RELEASE=yes UPDATE_TEST_FAIL_DOWNLOAD=yes bash "$test_root/update" --yes --notify-ready "--attempt-id=$download_attempt"; then
  echo "updater succeeded after a failed download" >&2
  exit 1
fi
jq -e --arg id "$download_attempt" '.state == "failed" and .attempt_id == $id' "$manual_status" >/dev/null
assert_failed_activation() {
  local scenario="$1" id="$2" current="$3" state="$4" message="$5"
  if UPDATE_TEST_RELEASE=yes UPDATE_TEST_ROLLBACK="$scenario" bash "$test_root/update" --yes --notify-ready "--attempt-id=$id"; then
    echo "updater succeeded after activation failed ($scenario)" >&2
    exit 1
  fi
  jq -e --arg id "$id" --arg current "$current" --arg state "$state" --arg message "$message" \
    '.state == $state and .attempt_id == $id and .current == $current and .message == $message' "$manual_status" >/dev/null
  jq -e --arg state "$state" --arg message "$message" '.state == $state and .message == $message' "$status" >/dev/null
}
unverified='update to 1.2.4 failed during activation. Rollback could not be verified and needs attention.'
assert_failed_activation verified 2123456789abcdef0123456789abcdef 1.2.3 rolled_back 'update to 1.2.4 failed and was rolled back (now on 1.2.3)'
assert_failed_activation preflight 4123456789abcdef0123456789abcdef 1.2.3 rollback_failed "$unverified"
assert_failed_activation unreported 5123456789abcdef0123456789abcdef 1.2.3 rollback_failed "$unverified"
assert_failed_activation mismatched 7123456789abcdef0123456789abcdef 1.2.3 rollback_failed "$unverified"
assert_failed_activation interrupted 6123456789abcdef0123456789abcdef 1.2.4 rollback_failed "$unverified"
ln -sfn "$test_root/opt/releases/1.2.3" "$test_root/opt/current"
success_attempt=3123456789abcdef0123456789abcdef
output="$(UPDATE_TEST_RELEASE=yes bash "$test_root/update" --yes --notify-ready "--attempt-id=$success_attempt" 2>&1)"
[[ "$output" == *'could not publish update status (updated)'* ]]
[[ "$(cat "$test_root/opt/current/VERSION")" == 1.2.4 ]]
jq -e --arg id "$success_attempt" '.state == "updated" and .attempt_id == $id and .current == "1.2.4"' "$manual_status" >/dev/null
rmdir "$status"
output="$(bash "$test_root/update" --rollback 2>&1)"
[[ "$output" == *'could not publish update status (rolled_back)'* ]]
[[ "$(cat "$test_root/opt/current/VERSION")" == 1.2.3 ]]
printf 'Updater status, license and lock tests passed\n'
