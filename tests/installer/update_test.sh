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
    -e "s|^UNINSTALL_STATE=.*|UNINSTALL_STATE=$test_root/var/lpanel-uninstall|" \
    -e "s|/var/cache/lpanel|$test_root/cache|g" \
    -e '/^\[\[ \$EUID -eq 0 \]\]/d' \
    -e 's|/usr/bin/systemd-notify|systemd-notify|' \
    "$ROOT/scripts/lpanel-update" >"$test_root/update"
sed -e "s|^AGENT_STATE=.*|AGENT_STATE=$test_root/var/lpanel-agent|" \
    -e "s|/etc/nginx/lpanel/sites|$test_root/etc/nginx/lpanel/sites|" \
    -e "s|/etc/php|$test_root/etc/php|" \
    "$ROOT/scripts/lpanel-update-lock" >"$test_root/lpanel-update-lock"
cp "$ROOT/scripts/lpanel-update-license" "$test_root/"
# shellcheck source=scripts/lpanel-update-license
source "$ROOT/scripts/lpanel-update-license"
license_decision --test-vectors "$ROOT/tests/fixtures/license_decisions.json"

cat >"$test_root/bin/curl" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
if [[ "${UPDATE_TEST_CHECK_AUTH:-}" == yes ]]; then
  [[ " $* " == *' --retry-max-time 12 --max-time 8 '* ]]
  [[ " $* " == *' -H @- '* && "$*" != *'sample-updater-token'* ]]
  [[ "$(cat)" == 'Authorization: Bearer sample-updater-token' ]]
fi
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
if [[ ! -p "$UPDATE_TEST_ROOT/update.live" || ! /proc/$PPID/fd/6 -ef "$UPDATE_TEST_ROOT/update.live" ]]; then
  echo "updater notified systemd without holding the liveness FIFO open" >&2
  exit 1
fi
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
cat >"$test_root/bin/rm" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
if [[ "${UPDATE_TEST_ROLLBACK:-}" == verified && "$1" == -rf &&
      -f "$UPDATE_TEST_ROOT/activation.candidate" &&
      "${!#}" == "$(cat "$UPDATE_TEST_ROOT/activation.candidate")" ]]; then
  [[ ! -L "$UPDATE_TEST_ROOT/opt/releases/.pending-update" ]]
  touch "$UPDATE_TEST_ROOT/marker-cleared-before-delete"
fi
exec /usr/bin/rm "$@"
STUB
chmod +x "$test_root/bin/"*

# Replace a hostile status entry without changing the file it points to.
printf 'preserve this file\n' >"$test_root/protected"
ln -s "$test_root/protected" "$status"
UPDATE_TEST_CHECK_AUTH=yes GITHUB_TOKEN=sample-updater-token bash "$test_root/update" --check
[[ ! -L "$status" && "$(stat -c '%a' "$status")" == 644 ]]
[[ -p "$test_root/update.live" && "$(stat -c '%a' "$test_root/update.live")" == 644 ]]
[[ "$(cat "$test_root/protected")" == 'preserve this file' ]]
jq -e '.state == "up_to_date" and .current == "1.2.3"' "$status" >/dev/null

mkdir -m 0700 "$test_root/var/lpanel-uninstall"
if bash "$test_root/update" --check >"$test_root/uninstall-block" 2>&1; then exit 1; fi
grep -Fq 'LUDOM PANEL uninstall is in progress' "$test_root/uninstall-block"
touch "$test_root/var/lpanel-uninstall/files.done"

# A failed publication does not change either result of a release check.
rm -- "$status"
mkdir -- "$status"
bash "$test_root/update" --check
printf '{"tag_name":"v1.2.4"}\n' >"$test_root/release.json"
check_result=0
UPDATE_TEST_RELEASE=yes bash "$test_root/update" --check || check_result=$?
[[ $check_result -eq 10 ]]
[[ -z "$(ls -A "$status")" ]]
[[ -z "$(find "$test_root/var/lpanel" -maxdepth 1 -name '.lpanel-update-status.*' -print -quit)" ]]
rmdir -- "$status"

# Refuse a staging entry that was exchanged for a symlink or a public directory.
staging="$test_root/var/lpanel/.lpanel-update-status.test"
mkdir -m 0700 "$test_root/elsewhere"
ln -s "$test_root/elsewhere" "$staging"
UPDATE_TEST_BAD_STAGING=yes bash "$test_root/update" --check
[[ ! -e "$status" && -z "$(ls -A "$test_root/elsewhere")" ]]
rm -- "$staging"
mkdir -m 0777 "$staging"
UPDATE_TEST_BAD_STAGING=yes bash "$test_root/update" --check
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
LPANEL_LICENSE_DEV=1 assert_license_blocked
printf 'dev\n' >"$test_root/opt/current/VERSION"
LPANEL_LICENSE_DEV=true assert_license_blocked
LPANEL_LICENSE_DEV=1 bash "$test_root/update" --yes
printf 'LPANEL_LICENSE_DEV=0\n' >>"$test_root/etc/lpanel.conf"
printf 'LPANEL_LICENSE_DEV=1\n' >"$test_root/etc/secrets.env"
bash "$test_root/update" --yes
printf '1.2.3\n' >"$test_root/opt/current/VERSION"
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
claims = {"iss": "https://account.example.test", "sub": "test", "plan": "lifetime",
          "max_servers": None, "fp": sys.argv[2], "status": "active", "iat": now - 120, "exp": now + 3600}

def encode(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=")

def issue(name, overrides=None, header=None, tamper=False, omit=None):
    payload = claims | (overrides or {})
    if omit:
        del payload[omit]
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
for name in ("iss", "sub", "plan", "max_servers"):
    issue("missing-" + name, omit=name)
issue("shortened", {"plan": "yearly", "exp_sub": now + 2400})
issue("grace", {"plan": "yearly", "exp_sub": now - 60})
issue("invalid-subscription", {"exp_sub": None})
issue("expired", {"exp": now - 1})
issue("future", {"iat": now + 60})
issue("too-long", {"exp": now + 31 * 86400})
issue("wrong-fingerprint", {"fp": "1" * 64})
issue("suspended", {"status": "suspended"})
issue("forged", {"status": "suspended"}, tamper=True)
issue("bad-alg", header={"alg": "none"})
issue("unknown-key", header={"kid": "unshipped"})
issue("unsafe-key", header={"kid": "../test"})
issue("remote-key", header={"jku": "https://example.test/key"})
PY
for name in expired future too-long wrong-fingerprint suspended forged bad-alg unknown-key unsafe-key remote-key invalid-subscription missing-iss missing-sub missing-plan missing-max_servers; do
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

# A quarantined token cannot authorize an update, even with a clear record.
printf '{"state":"active"}\n' >"$test_root/etc/license-status.json"
mv "$token" "$token.refused"
assert_license_blocked
cp "$test_root/valid.token" "$token"
bash "$test_root/update" --yes

# A verified 402 preserves grace, including when the portal shortened the
# subscription. Only the interval visible in the signed claims is available.
cp "$test_root/grace.token" "$token"
jq -n --argjson now "$(date +%s)" '{state:"restricted",code:"expired",checked_at:$now}' >"$test_root/etc/license-status.json"
bash "$test_root/update" --yes
cp "$test_root/shortened.token" "$token"
bash "$test_root/update" --yes
jq -n --argjson old "$(($(date +%s) - 1200))" '{state:"restricted",code:"expired",checked_at:$old}' >"$test_root/etc/license-status.json"
assert_license_blocked
rm "$test_root/etc/license-status.json"
cp "$test_root/valid.token" "$token"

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
printf '{"state":"restricted"}\n' >"$test_root/var/lpanel/license-status.json"
bash "$test_root/update" --yes

# Verify unavailable status publication cannot prevent a release switch or rollback.
mkdir -p "$test_root/assets" "$test_root/package/lpanel/scripts" "$test_root/opt/releases"
mv "$test_root/opt/current" "$test_root/opt/releases/1.2.3"
ln -s "$test_root/opt/releases/1.2.3" "$test_root/opt/current"
printf '1.2.4\n' >"$test_root/package/lpanel/VERSION"
asset="lpanel-1.2.4-linux-$(case "$(uname -m)" in x86_64|amd64) echo amd64 ;; *) echo arm64 ;; esac).tar.gz"
cat >"$test_root/package/lpanel/scripts/lpanel-activate" <<'STUB'
#!/usr/bin/env bash
# lpanel-pending-update-v1
set -euo pipefail
[[ "$1" == --update-lock-held ]]
[[ /proc/self/fd/8 -ef "$UPDATE_TEST_ROOT/var/lpanel-agent/transactions" ]]
flock -n 8
if flock -n "$UPDATE_TEST_ROOT/var/lpanel-agent/transactions" true; then exit 1; fi
if [[ "$2" == --rollback ]]; then
  ln -sfn "$UPDATE_TEST_ROOT/opt/releases/1.2.3" "$UPDATE_TEST_ROOT/opt/current"
else
  touch "$UPDATE_TEST_ROOT/activation.called"
  printf '%s\n' "$2" >"$UPDATE_TEST_ROOT/activation.candidate"
  [[ ! -e /proc/self/fd/7 ]]
  case "${UPDATE_TEST_ROLLBACK:-}" in
    preflight)
      printf 'blocked could not build production venv\n' >"$LPANEL_ACTIVATION_RESULT"
      exit 1 ;;
    license-preflight)
      printf 'license_blocked\n' >"$LPANEL_ACTIVATION_RESULT"
      exit 11 ;;
  esac
  [[ "$LPANEL_MANAGE_PENDING_UPDATE" == 1 ]]
  ln -sT "$2" "$UPDATE_TEST_ROOT/opt/releases/.pending-update"
  case "${UPDATE_TEST_ROLLBACK:-}" in
    license-verified|license-unverified)
      flock -n "$UPDATE_TEST_ROOT/var/lpanel-agent/license" true
      if [[ "$UPDATE_TEST_ROLLBACK" == license-verified ]]; then
        printf 'rolled_back 1.2.3\n' >"$LPANEL_ACTIVATION_RESULT"
      fi
      exit 11 ;;
  esac
  cp -a "$UPDATE_TEST_ROOT/opt/current/packaging" "$2/"
  ln -sfn "$2" "$UPDATE_TEST_ROOT/opt/current"
fi
if [[ -n "${UPDATE_TEST_ROLLBACK:-}" ]]; then
  [[ "$(cat "$UPDATE_TEST_ROOT/opt/current/VERSION")" == 1.2.4 ]]
  jq -e '.state == "updating"' "$UPDATE_TEST_ROOT/var/lpanel/update-status.json" >/dev/null
  jq -e '.state != "updated"' "$UPDATE_TEST_ROOT/var/lpanel/manual-update-status.json" >/dev/null
  [[ "$UPDATE_TEST_ROLLBACK" != interrupted ]] || exit 1
  if [[ "$UPDATE_TEST_ROLLBACK" == needs_attention ]]; then
    printf 'needs_attention 1.2.4\n' >"$LPANEL_ACTIVATION_RESULT"
    exit 1
  fi
  ln -sfn "$UPDATE_TEST_ROOT/opt/releases/1.2.3" "$UPDATE_TEST_ROOT/opt/current"
  case "$UPDATE_TEST_ROLLBACK" in
    verified) printf 'rolled_back 1.2.3\n' >"$LPANEL_ACTIVATION_RESULT" ;;
    mismatched) printf 'rolled_back 1.2.4\n' >"$LPANEL_ACTIVATION_RESULT" ;;
    referenced)
      ln -sfn "$2" "$UPDATE_TEST_ROOT/opt/previous"
      printf 'rolled_back 1.2.3\n' >"$LPANEL_ACTIVATION_RESULT"
      ;;
  esac
  exit 1
fi
status="$UPDATE_TEST_ROOT/var/lpanel/update-status.json"
if [[ ! -d "$status" ]]; then
  rm -f "$status"
  mkdir "$status"
fi
STUB
chmod +x "$test_root/package/lpanel/scripts/lpanel-activate"
cp "$ROOT/scripts/lpanel-update-license" "$test_root/package/lpanel/scripts/"
tar -czf "$test_root/assets/$asset" -C "$test_root/package" lpanel
(cd "$test_root/assets" && sha256sum "$asset" >SHA256SUMS)
printf 'test verification key\n' >"$test_root/etc/release.pub"
printf 'test signature\n' >"$test_root/assets/SHA256SUMS.minisig"
cat >"$test_root/bin/minisign" <<'STUB'
#!/usr/bin/env bash
[[ "$1" == -Vqm && "$3" == -p && "$4" == "$UPDATE_TEST_ROOT/etc/release.pub" ]] &&
  grep -Fxq 'test signature' "$2.minisig"
STUB
chmod +x "$test_root/bin/minisign"
jq -n --arg asset "$asset" '{tag_name:"v1.2.4", assets: [$asset,"SHA256SUMS","SHA256SUMS.minisig"] | map({name:.,browser_download_url:("https://example.test/" + .)})}' >"$test_root/release.json"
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

# A valid token cannot authorize a release whose activator lacks the final check.
if output="$(UPDATE_TEST_RELEASE=yes bash "$test_root/update" --yes 2>&1)"; then
  echo "updater accepted a legacy activator without a final license check" >&2
  exit 1
fi
[[ "$output" == *'target release cannot verify the license at the release switch'* ]]
[[ ! -e "$test_root/activation.called" && ! -e "$test_root/opt/releases/1.2.4" ]]
[[ ! -e "$test_root/opt/releases/1.2.4.tmp" ]]
[[ "$(cat "$test_root/opt/current/VERSION")" == 1.2.3 ]]
jq -e '.state == "blocked"' "$status" >/dev/null

mkdir -m 0700 "$test_root/var/lpanel-agent/license"
sed -i '2i# lpanel-license-switch-v1' "$test_root/package/lpanel/scripts/lpanel-activate"
tar -czf "$test_root/assets/$asset" -C "$test_root/package" lpanel
(cd "$test_root/assets" && sha256sum "$asset" >SHA256SUMS)

# A package compatible with MariaDB can still predate Percona support.
if output="$(LPANEL_MYSQL_PROVIDER=percona UPDATE_TEST_RELEASE=yes bash "$test_root/update" --yes 2>&1)"; then
  echo 'updater accepted a release without Percona support' >&2
  exit 1
fi
[[ "$output" == *'target release does not support the configured Percona Server'* ]]
[[ ! -e "$test_root/activation.called" && ! -e "$test_root/opt/releases/1.2.4" ]]
[[ "$(cat "$test_root/opt/current/VERSION")" == 1.2.3 ]]
jq -e '.state == "blocked"' "$status" >/dev/null

download_attempt=1123456789abcdef0123456789abcdef
if UPDATE_TEST_RELEASE=yes UPDATE_TEST_FAIL_DOWNLOAD=yes bash "$test_root/update" --yes --notify-ready "--attempt-id=$download_attempt"; then
  echo "updater succeeded after a failed download" >&2
  exit 1
fi
jq -e --arg id "$download_attempt" '.state == "blocked" and .attempt_id == $id' "$manual_status" >/dev/null
assert_failed_activation() {
  local scenario="$1" id="$2" current="$3" state="$4" message="$5" candidate output
  local pending="$test_root/opt/releases/.pending-update"
  if UPDATE_TEST_RELEASE=yes UPDATE_TEST_ROLLBACK="$scenario" bash "$test_root/update" --yes --notify-ready "--attempt-id=$id"; then
    echo "updater succeeded after activation failed ($scenario)" >&2
    exit 1
  fi
  jq -e --arg id "$id" --arg current "$current" --arg state "$state" --arg message "$message" \
    '.state == $state and .attempt_id == $id and .current == $current and .message == $message' "$manual_status" >/dev/null
  jq -e --arg state "$state" --arg message "$message" '.state == $state and .message == $message' "$status" >/dev/null
  candidate="$(cat "$test_root/activation.candidate")"
  if [[ "$state" == rollback_failed ]]; then
    [[ -d "$candidate" && "$(readlink -e -- "$pending")" == "$candidate" ]]
    rm -- "$test_root/activation.called"
    if output="$(UPDATE_TEST_RELEASE=yes bash "$test_root/update" --auto 2>&1)"; then
      echo "automatic retry proceeded despite pending recovery ($scenario)" >&2
      exit 1
    fi
    [[ "$output" == *'an earlier update needs recovery'* && ! -e "$test_root/activation.called" ]]
    [[ "$(readlink -e -- "$pending")" == "$candidate" ]]
    [[ -z "$(find "$test_root/opt/releases" -name '.update.*' -print -quit)" ]]
    # Resolve the simulated recovery before testing the next independent attempt.
    ln -sfn "$test_root/opt/releases/1.2.3" "$test_root/opt/current"
    rm -f -- "$test_root/opt/previous" "$pending"
    rm -rf -- "$candidate"
  else
    [[ ! -e "$candidate" && ! -L "$pending" ]]
  fi
}
unverified='update to 1.2.4 failed during activation. Rollback could not be verified and needs attention.'
verified='update to 1.2.4 failed and was rolled back (now on 1.2.3)'
assert_failed_activation verified 2123456789abcdef0123456789abcdef 1.2.3 rolled_back "$verified"
[[ -f "$test_root/marker-cleared-before-delete" ]]
assert_failed_activation preflight 4123456789abcdef0123456789abcdef 1.2.3 blocked 'could not build production venv'
assert_failed_activation unreported 5123456789abcdef0123456789abcdef 1.2.3 rollback_failed "$unverified"
assert_failed_activation mismatched 7123456789abcdef0123456789abcdef 1.2.3 rollback_failed "$unverified"
assert_failed_activation interrupted 6123456789abcdef0123456789abcdef 1.2.4 rollback_failed "$unverified"
assert_failed_activation referenced b123456789abcdef0123456789abcdef 1.2.3 rollback_failed \
  "rollback was verified but candidate cleanup failed (see $test_root/opt/releases/.pending-update)"

# A refusal before migration is blocked. A refusal at the switch takes the
# terminal status from verified recovery, including in auto mode.
assert_failed_activation license-preflight 8123456789abcdef0123456789abcdef 1.2.3 blocked 'license could not authorize the update'
assert_failed_activation license-verified 9123456789abcdef0123456789abcdef 1.2.3 rolled_back "$verified"
assert_failed_activation license-unverified a123456789abcdef0123456789abcdef 1.2.3 rollback_failed "$unverified"
for attempt in 1 2; do
  if UPDATE_TEST_RELEASE=yes UPDATE_TEST_ROLLBACK=verified bash "$test_root/update" --auto; then
    echo "automatic update attempt $attempt succeeded despite the injected failure" >&2
    exit 1
  fi
  jq -e '.state == "rolled_back"' "$status" >/dev/null
  [[ ! -e "$(cat "$test_root/activation.candidate")" && ! -L "$test_root/opt/releases/.pending-update" ]]
done
UPDATE_TEST_RELEASE=yes UPDATE_TEST_ROLLBACK=license-verified bash "$test_root/update" --auto
jq -e '.state == "rolled_back"' "$status" >/dev/null
[[ "$(cat "$test_root/opt/current/VERSION")" == 1.2.3 ]]

attention_attempt=c123456789abcdef0123456789abcdef
if UPDATE_TEST_RELEASE=yes UPDATE_TEST_ROLLBACK=needs_attention     bash "$test_root/update" --yes --notify-ready "--attempt-id=$attention_attempt"; then
  exit 1
fi
candidate="$(cat "$test_root/activation.candidate")"
[[ -d "$candidate" && "$(readlink -e -- "$test_root/opt/current")" == "$candidate" ]]
[[ ! -e "$test_root/opt/releases/.pending-update" ]]
jq -e --arg id "$attention_attempt"   '.state == "needs_attention" and .attempt_id == $id and .current == "1.2.4"' "$manual_status" >/dev/null
ln -sfn "$test_root/opt/releases/1.2.3" "$test_root/opt/current"
rm -r -- "$candidate"

# A regular upgrade must leave the DNS settings and published registry intact.
cp "$test_root/etc/lpanel.conf" "$test_root/config-without-dns"
mkdir -p "$test_root/etc/powerdns/lpanel"
printf 'published zone registry\n' >"$test_root/etc/powerdns/lpanel/named.conf"
printf '%s\n' 'LPANEL_DNS_ENABLED="true"' 'LPANEL_DNS_NAMESERVERS="ns1.example.net ns2.example.net"' >>"$test_root/etc/lpanel.conf"
cp "$test_root/etc/lpanel.conf" "$test_root/config-with-dns"

success_attempt=3123456789abcdef0123456789abcdef
rm -f -- "$status"
mkdir -- "$status"
output="$(UPDATE_TEST_RELEASE=yes bash "$test_root/update" --yes --notify-ready "--attempt-id=$success_attempt" 2>&1)"
[[ "$(grep -Fc 'could not publish update status (updating)' <<<"$output")" == 2 ]]
[[ "$output" == *'could not publish update status (updated)'* ]]
[[ "$(cat "$test_root/opt/current/VERSION")" == 1.2.4 ]]
jq -e --arg id "$success_attempt" '.state == "updated" and .attempt_id == $id and .current == "1.2.4"' "$manual_status" >/dev/null
output="$(bash "$test_root/update" --rollback 2>&1)"
[[ "$output" == *'could not publish update status (rolled_back)'* ]]
[[ "$(cat "$test_root/opt/current/VERSION")" == 1.2.3 ]]

cmp "$test_root/etc/lpanel.conf" "$test_root/config-with-dns"
[[ "$(cat "$test_root/etc/powerdns/lpanel/named.conf")" == "published zone registry" ]]
cp "$test_root/config-without-dns" "$test_root/etc/lpanel.conf"
rm -rf -- "$test_root/etc/powerdns"

# A version-pinned downgrade runs the outgoing phpMyAdmin-aware activator.
rmdir "$status"
rm "$test_root/activation.called"
ln -sfn "$test_root/opt/releases/1.2.4" "$test_root/opt/current"
mkdir -p "$test_root/opt/current/packaging/systemd/panel"
touch "$test_root/opt/current/packaging/systemd/panel/lpanel-phpmyadmin-cleanup.timer"
cat >"$test_root/opt/current/scripts/lpanel-activate" <<'STUB'
#!/usr/bin/env bash
# lpanel-phpmyadmin-revoke-v1
set -euo pipefail
[[ "$1" == --update-lock-held && "$2" == "$UPDATE_TEST_ROOT/opt/releases/1.2.2" ]]
[[ /proc/self/fd/8 -ef "$UPDATE_TEST_ROOT/var/lpanel-agent/transactions" ]]
[[ "$LPANEL_MANAGE_PENDING_UPDATE" == 0 ]]
[[ "$(readlink "$UPDATE_TEST_ROOT/opt/releases/.pending-update")" == "$2" ]]
[[ "$(cat "$2/VERSION")" == 1.2.2 ]]
[[ "$(cat "$UPDATE_TEST_ROOT/opt/current/VERSION")" == 1.2.4 ]]
touch "$UPDATE_TEST_ROOT/revocation-activator.called"
ln -sfn "$2" "$UPDATE_TEST_ROOT/opt/current"
STUB
printf '1.2.2\n' >"$test_root/package/lpanel/VERSION"
asset="${asset/1.2.4/1.2.2}"
tar -czf "$test_root/assets/$asset" -C "$test_root/package" lpanel
(cd "$test_root/assets" && sha256sum "$asset" >SHA256SUMS)
jq -n --arg asset "$asset" '{tag_name:"v1.2.2", assets: [$asset,"SHA256SUMS","SHA256SUMS.minisig"] | map({name:.,browser_download_url:("https://example.test/" + .)})}' >"$test_root/release.json"
if output="$(UPDATE_TEST_RELEASE=yes bash "$test_root/update" --yes --version 1.2.2 2>&1)"; then
  echo "updater accepted a revocation activator without the final license check" >&2
  exit 1
fi
[[ "$output" == *'installed activator cannot verify the license at the release switch'* ]]
[[ ! -e "$test_root/opt/releases/1.2.2" && ! -L "$test_root/opt/releases/.pending-update" ]]
sed -i '2i# lpanel-license-switch-v1' "$test_root/opt/current/scripts/lpanel-activate"
mkdir -m 0700 "$test_root/var/lpanel-agent/hosted-runtime"
hosted_record="$test_root/var/lpanel-agent/hosted-runtime/alice-app-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.json"
touch "$hosted_record"
if output="$(UPDATE_TEST_RELEASE=yes bash "$test_root/update" --yes --version 1.2.2 2>&1)"; then
  echo 'updater accepted a downgrade without hosted runtime support' >&2
  exit 1
fi
[[ "$output" == *'target release is incompatible with hosted runtimes'* ]]
[[ "$(cat "$test_root/opt/current/VERSION")" == 1.2.4 ]]
[[ ! -e "$test_root/opt/releases/1.2.2" && ! -L "$test_root/opt/releases/.pending-update" ]]
[[ ! -e "$test_root/revocation-activator.called" && ! -e "$test_root/activation.called" ]]
rm "$hosted_record"
UPDATE_TEST_RELEASE=yes bash "$test_root/update" --yes --version 1.2.2
[[ -f "$test_root/revocation-activator.called" && ! -e "$test_root/activation.called" ]]
[[ "$(cat "$test_root/opt/current/VERSION")" == 1.2.2 ]]
[[ ! -L "$test_root/opt/releases/.pending-update" ]]
cmp "$test_root/etc/lpanel.conf" "$test_root/config-without-dns"
[[ ! -e "$test_root/etc/powerdns" ]]
printf 'Updater status, license, lock and DNS preservation tests passed\n'
