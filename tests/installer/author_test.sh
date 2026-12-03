#!/usr/bin/env bash
# Globals below are also read by the dynamically loaded renderer and installer.
# shellcheck disable=SC2034
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
fixture="$(mktemp -d)"
trap 'rm -rf -- "$fixture"' EXIT
export fixture
mkdir -p "$fixture"/{bin,scripts,etc,log,portal,source}
chmod 0700 "$fixture/portal"
mkdir -p "$fixture/account/.git"
printf 'fixture-token\n' >"$fixture/portal/github.token"
printf 'LPANEL_ACCOUNT_PORTAL_UPSTREAM_WEB="unix:%s"\n' "$fixture/portal/web.sock" >"$fixture/portal-panel.conf"
mkdir -p "$fixture/account/deploy/cohost"
cat >"$fixture/account/deploy/cohost/update.sh" <<'STUB'
#!/usr/bin/env bash
printf 'migrated\n' >>"$fixture/portal-migrations"
STUB
chmod +x "$fixture/account/deploy/cohost/update.sh"
sed -e '/^\[\[ \$EUID -eq 0 \]\]/d' \
  -e "s|^SRC=.*|SRC=$fixture/account|" \
  -e "s|^ETC=.*|ETC=$fixture/portal|" \
  -e "s|^AUTHOR_ETC=.*|AUTHOR_ETC=$fixture/author-etc|" \
  -e "s|^LOG=.*|LOG=$fixture/log/portal-update.log|" \
  -e "s|^PANEL_CONF=.*|PANEL_CONF=$fixture/portal-panel.conf|" \
  -e "s|^WEB_SOCKET=.*|WEB_SOCKET=$fixture/portal/web.sock|" \
  "$ROOT/scripts/lpanel-account-update" >"$fixture/scripts/lpanel-account-update"
portal_update="$fixture/scripts/lpanel-account-update"
printf 'LPANEL_ROLE=panel\nLPANEL_ACCOUNT_PORTAL_DOMAIN=account.example.test\n' >"$fixture/etc/lpanel.conf"
cp "$ROOT/scripts/lpanel-update-lock" "$fixture/scripts/"
sed -e "s|^AUTHOR_ROOT=.*|AUTHOR_ROOT=$fixture/author|" \
  -e "s|^AUTHOR_ETC=.*|AUTHOR_ETC=$fixture/author-etc|" \
  -e "s|^ACCOUNT_ETC=.*|ACCOUNT_ETC=$fixture/portal|" \
  -e "s|^PANEL_CONF=.*|PANEL_CONF=$fixture/etc/lpanel.conf|" \
  -e "s|^AUTHOR_LOG=.*|AUTHOR_LOG=$fixture/log/author-deploy.log|" \
  -e "s|^PANEL_SYSTEM=.*|PANEL_SYSTEM=$fixture/bin/panel-system|" \
  -e "s|^PANEL_PYTHON=.*|PANEL_PYTHON=$fixture/bin/panel-python|" \
  "$ROOT/scripts/lpanel-author-common" >"$fixture/scripts/lpanel-author-common"
for name in install update; do
  sed -e '/^\[\[ \$EUID -eq 0 \]\]/d' \
    -e "s|\[\[ -S /run/lpanel-account/api.sock|[[ -S $fixture/portal/api.sock|" \
    "$ROOT/scripts/lpanel-author-$name" >"$fixture/scripts/lpanel-author-$name"
done
python3 - "$fixture/portal/api.sock" <<'PY'
import socket
import sys

with socket.socket(socket.AF_UNIX) as server:
    server.bind(sys.argv[1])
PY

cat >"$fixture/bin/panel-system" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
if [[ "$*" == 'check-author-domain author.example.test' ]]; then exit 0; fi
if [[ "$*" == check-author-ingress ]]; then
  [[ -f "$fixture/healthy" && ! -f "$fixture/no-certificate" && ! -f "$fixture/ingress-pending" &&
     ! -f "$fixture/author/src/ingress-unhealthy" ]]
  exit
fi
[[ "$*" == 'enable-author author.example.test' && -f "$fixture/healthy" ]]
if ! grep -Fxq 'LPANEL_AUTHOR_DOMAIN=author.example.test' "$fixture/etc/lpanel.conf"; then
  printf 'LPANEL_AUTHOR_DOMAIN=author.example.test\n' >>"$fixture/etc/lpanel.conf"
fi
STUB
cat >"$fixture/bin/panel-python" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
[[ "$*" == '-Im lpanel.services.author_host author.example.test' ]]
if [[ -f "$fixture/interrupt-before-verify" && -s "$fixture/author-etc/.pending-update/service" ]]; then
  kill -KILL "$PPID"
  exit 1
fi
[[ -f "$fixture/healthy" ]]
STUB

export real_git
real_git="$(command -v git)"
git -C "$fixture/source" init --quiet --initial-branch main
git -C "$fixture/source" config user.email fixture@example.test
git -C "$fixture/source" config user.name Fixture
ssh-keygen -q -t ed25519 -N '' -f "$fixture/trusted"
ssh-keygen -q -t ed25519 -N '' -f "$fixture/untrusted"
git -C "$fixture/source" config gpg.format ssh
git -C "$fixture/source" config user.signingkey "$fixture/trusted"
mkdir -p "$fixture/source/deploy/cohost"
cat >"$fixture/source/deploy/cohost/install.sh" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
[[ "$*" == "--domain author.example.test --config-dir $fixture/author-etc --api-socket /run/lpanel-author/api.sock --web-socket /run/lpanel-author/web.sock" ]]
[[ ! -v GIT_CONFIG_VALUE_0 && ! -v LPANEL_AUTHOR_GITHUB_TOKEN ]]
printf 'install\n' >>"$fixture/install-ran"
if [[ -f "$fixture/pause-installer" ]]; then
  touch "$fixture/installer-paused"
  while [[ -f "$fixture/pause-installer" ]]; do sleep 0.02; done
fi
if [[ -f "$fixture/author/src/unhealthy-install" ]]; then
  rm -f "$fixture/healthy"
else
  touch "$fixture/healthy"
fi
STUB
cat >"$fixture/source/deploy/cohost/update.sh" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
[[ "$*" == "--config-dir $fixture/author-etc" && ! -v GIT_CONFIG_VALUE_0 ]]
revision="$(git -C "$fixture/author/src" rev-parse HEAD)"
printf '%s\n' "$revision" >>"$fixture/deployments"
printf '%s\n' "$revision" >"$fixture/serving"
if [[ -f "$fixture/author/src/deploy-fails" ]]; then exit 1; fi
if [[ -f "$fixture/fail-rollback" ]]; then exit 1; fi
if [[ -f "$fixture/author/src/unhealthy" ]]; then
  rm -f "$fixture/healthy"
else
  touch "$fixture/healthy"
fi
STUB
printf '#!/usr/bin/env bash\nexit 0\n' >"$fixture/source/deploy/cohost/author.sh"
chmod +x "$fixture/source/deploy/cohost/"*.sh
git -C "$fixture/source" add .
git -C "$fixture/source" commit --no-gpg-sign -qm 'First deployment'

cat >"$fixture/bin/git" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
for arg; do [[ "$arg" != *github_pat_fixture* ]]; done
if [[ "${1:-}" == -c && "${2:-}" == core.hooksPath=/dev/null ]]; then shift 2; fi
if [[ "${1:-}" == -C && "${2:-}" == "$fixture/account" ]]; then
  case "$3" in
    fetch|merge) exit 0 ;;
    rev-parse) printf '%s\n' "$4"; exit 0 ;;
    *) exit 1 ;;
  esac
fi
if [[ -v GIT_CONFIG_VALUE_0 ]]; then
  [[ "$GIT_CONFIG_KEY_0" == http.https://github.com/.extraHeader && ! -v GIT_TRACE_CURL ]]
  [[ "$GIT_CONFIG_VALUE_0" == "Authorization: Basic $(printf 'x-access-token:github_pat_fixture' | base64 -w0)" ]]
  shift 4
  url=https://github.com/ludomtechnologies/LPanel-Author.git
  if [[ "$1" == clone ]]; then
    [[ "$*" == "clone --quiet --no-checkout --single-branch --branch main --no-tags $url "* ]]
    dest="${!#}"
    "$real_git" clone --quiet --no-checkout "$fixture/source" "$dest"
    exec "$real_git" -C "$dest" remote set-url origin "$url"
  elif [[ "$1" == -C && "${*:3}" == 'fetch --quiet --no-tags origin refs/heads/main:refs/remotes/origin/main' ]]; then
    exec "$real_git" -C "$2" fetch --quiet "$fixture/source" refs/heads/main:refs/remotes/origin/main
  fi
  exit 1
fi
exec "$real_git" "$@"
STUB
cat >"$fixture/bin/flock" <<'STUB'
#!/usr/bin/env bash
if [[ "$*" == "-x 6" && -f "$fixture/installer-paused" ]]; then
  touch "$fixture/installer-waiting"
fi
exec /usr/bin/flock "$@"
STUB
cat >"$fixture/bin/rm" <<'STUB'
#!/usr/bin/env bash
if [[ "$*" == "-- $fixture/author-etc/.pending-update/service" && -f "$fixture/deny-marker-removal" ]]; then
  exit 1
fi
exec /bin/rm "$@"
STUB
cat >"$fixture/bin/sync" <<'STUB'
#!/usr/bin/env bash
pending="$fixture/author-etc/.pending-update"
if [[ "$*" == "-- $pending" && -s "$pending/decision" && -f "$fixture/deny-decision-sync" ]]; then
  exit 1
fi
exec /usr/bin/sync "$@"
STUB
cat >"$fixture/bin/mv" <<'STUB'
#!/usr/bin/env bash
pending="$fixture/author-etc/.pending-update"
if [[ "$*" == "-fT -- $pending/commit-ready $pending/decision" && -f "$fixture/interrupt-before-commit" ]]; then
  kill -KILL "$PPID"
  exit 1
fi
if [[ "$*" == "-T -- $pending $pending.done" && -s "$pending/decision" &&
      -f "$fixture/deny-committed-cleanup" ]]; then
  exit 1
fi
exec /bin/mv "$@"
STUB
chmod +x "$fixture/bin/"*
export PATH="$fixture/bin:$PATH"
export GIT_TRACE_CURL="$fixture/unexpected-trace"
setup="$fixture/scripts/lpanel-author-install"
update="$fixture/scripts/lpanel-author-update"

if printf 'github_pat_fixture\n' | bash "$setup" author.example.test >"$fixture/missing-trust" 2>&1; then exit 1; fi
grep -Fq 'provision a trusted SSH allowed-signers file' "$fixture/missing-trust"
printf 'fixture@example.test namespaces="git" %s\n' "$(cat "$fixture/trusted.pub")" >"$fixture/author-etc/allowed_signers"
chmod 0600 "$fixture/author-etc/allowed_signers"
if printf '\n' | bash "$setup" author.example.test >"$fixture/missing-token" 2>&1; then exit 1; fi
grep -Fq 'could not clone' "$fixture/missing-token"
if printf 'github_pat_fixture\n' | bash "$setup" author.example.test >"$fixture/unsigned-install" 2>&1; then exit 1; fi
grep -Fq 'main revision has no trusted signature' "$fixture/unsigned-install"
[[ ! -e "$fixture/install-ran" && ! -e "$fixture/author/src" && ! -e "$fixture/author-etc/github.token" ]]
git -C "$fixture/source" commit --amend -q -S --no-edit
git -C "$fixture/source" mv deploy/cohost/author.sh deploy/cohost/misnamed.sh
git -C "$fixture/source" commit -q -S -m 'Signed revision without the author helper'
if printf 'github_pat_fixture\n' | bash "$setup" author.example.test >"$fixture/missing-helper" 2>&1; then exit 1; fi
grep -Fq 'missing deploy/cohost/author.sh' "$fixture/missing-helper"
[[ ! -e "$fixture/install-ran" && ! -e "$fixture/author/src" ]]

git -C "$fixture/source" mv deploy/cohost/misnamed.sh deploy/cohost/author.sh
touch "$fixture/source/unhealthy-install"
git -C "$fixture/source" add unhealthy-install
git -C "$fixture/source" commit -q -S -m 'Signed revision that fails initial health checks'
failed_install="$(git -C "$fixture/source" rev-parse HEAD)"
if printf 'github_pat_fixture\n' | bash "$setup" author.example.test >"$fixture/install-unhealthy" 2>&1; then exit 1; fi
grep -Fq 'author deployment health check failed' "$fixture/install-unhealthy"
[[ -f "$fixture/install-ran" && "$(git -C "$fixture/author/src" rev-parse HEAD)" == "$failed_install" ]]
if grep -q '^LPANEL_AUTHOR_DOMAIN=' "$fixture/etc/lpanel.conf"; then exit 1; fi

git -C "$fixture/source" rm -q unhealthy-install
git -C "$fixture/source" commit -q --no-gpg-sign -m 'Unsigned repair'
if printf '\n' | bash "$setup" author.example.test >"$fixture/unsigned-retry" 2>&1; then exit 1; fi
grep -Fq 'update has no trusted signature' "$fixture/unsigned-retry"
[[ "$(git -C "$fixture/author/src" rev-parse HEAD)" == "$failed_install" ]]
git -C "$fixture/source" commit -q -S --allow-empty -m 'Signed repair'
first="$(git -C "$fixture/source" rev-parse HEAD)"
touch "$fixture/pause-installer"
bash -x "$setup" author.example.test <<<"" >"$fixture/install-output" 2>&1 &
first_installer=$!
for ((attempt=0; attempt<200; attempt++)); do
  [[ ! -f "$fixture/installer-paused" ]] || break
  sleep 0.02
done
[[ -f "$fixture/installer-paused" ]]
bash "$setup" author.example.test <<<"" >"$fixture/concurrent-install" 2>&1 &
second_installer=$!
for ((attempt=0; attempt<200; attempt++)); do
  [[ ! -f "$fixture/installer-waiting" ]] || break
  sleep 0.02
done
rm "$fixture/pause-installer"
wait "$first_installer"
wait "$second_installer"
[[ -f "$fixture/installer-waiting" && $(wc -l <"$fixture/install-ran") -eq 2 ]]
[[ "$(git -C "$fixture/author/src" rev-parse HEAD)" == "$first" ]]
[[ "$(stat -c %a "$fixture/author-etc/github.token")" == 600 && ! -e "$fixture/unexpected-trace" ]]
[[ "$(git -C "$fixture/author/src" remote get-url origin)" == https://github.com/ludomtechnologies/LPanel-Author.git ]]
grep -Fxq 'LPANEL_AUTHOR_DOMAIN=author.example.test' "$fixture/etc/lpanel.conf"
if grep -RFq 'github_pat_fixture' "$fixture/install-output" "$fixture/log" "$fixture/author/src/.git/config"; then exit 1; fi
bash "$update" --check

printf 'release\n' >"$fixture/source/release"
git -C "$fixture/source" add release
git -C "$fixture/source" commit --no-gpg-sign -qm 'Unsigned release'
unsigned="$(git -C "$fixture/source" rev-parse HEAD)"
if bash "$update" --check >"$fixture/unsigned-check" 2>&1; then exit 1; fi
grep -Fq 'update has no trusted signature' "$fixture/unsigned-check"
git -C "$fixture/source" -c "user.signingkey=$fixture/untrusted" commit --allow-empty -q -S -m 'Untrusted release'
if bash "$update" >"$fixture/untrusted-update" 2>&1; then exit 1; fi
grep -Fq 'update has no trusted signature' "$fixture/untrusted-update"
[[ "$(git -C "$fixture/author/src" rev-parse HEAD)" == "$first" && ! -e "$fixture/deployments" ]]
git -C "$fixture/source" commit --allow-empty -q -S -m 'Successful release'
second="$(git -C "$fixture/source" rev-parse HEAD)"
status=0
bash "$update" --check || status=$?
[[ $status -eq 10 && "$(git -C "$fixture/author/src" rev-parse HEAD)" == "$first" ]]
for problem in no-certificate ingress-pending; do
  touch "$fixture/$problem"
  if bash "$update" >"$fixture/blocked-update" 2>&1; then exit 1; fi
  grep -Fq 'author ingress is not ready' "$fixture/blocked-update"
  [[ ! -e "$fixture/author-etc/.pending-update" && ! -e "$fixture/deployments" ]]
  rm "$fixture/$problem"
done
(
  # shellcheck source=scripts/lpanel-update-lock
  source "$ROOT/scripts/lpanel-update-lock"
  lock_cohost_deployment "$fixture/portal"
  if bash "$update" >"$fixture/locked" 2>&1; then exit 1; fi
  grep -Fq 'co-host deployment is locked' "$fixture/locked"
)
bash "$update"
[[ "$(git -C "$fixture/author/src" rev-parse HEAD)" == "$second" && -f "$fixture/healthy" ]]

touch "$fixture/source/unhealthy"
git -C "$fixture/source" add unhealthy
git -C "$fixture/source" commit -q -S -m 'Incompatible release'
third="$(git -C "$fixture/source" rev-parse HEAD)"
if bash "$update" >"$fixture/failed-update" 2>&1; then exit 1; fi
grep -Fq 'update failed and was rolled back' "$fixture/failed-update"
[[ "$(git -C "$fixture/author/src" rev-parse HEAD)" == "$second" && -f "$fixture/healthy" ]]
[[ ! -e "$fixture/author-etc/.pending-update" ]]
printf '%s\n' "$second" "$third" "$second" | cmp - "$fixture/deployments"

touch "$fixture/fail-rollback"
if bash "$update" >"$fixture/failed-rollback" 2>&1; then exit 1; fi
grep -Fq 'rollback redeploy failed' "$fixture/failed-rollback"
[[ "$(cat "$fixture/author-etc/.pending-update/previous")" == "$second" ]]
if bash "$portal_update" >"$fixture/portal-blocked" 2>&1; then exit 1; fi
grep -Fq 'author rollback is pending' "$fixture/portal-blocked"
[[ ! -e "$fixture/portal-migrations" ]]
rm "$fixture/fail-rollback"
git -C "$fixture/source" rm -q unhealthy
git -C "$fixture/source" commit -q -S -m 'Compatible replacement release'
bash "$update"
[[ "$(cat "$fixture/serving")" == "$second" && ! -e "$fixture/author-etc/.pending-update" && -f "$fixture/healthy" ]]
bash "$portal_update"
[[ -f "$fixture/portal-migrations" ]]
bash "$update"

# Simulate an interrupted checkout before Git committed its index. Recovery
# must handle both the dirty tree and stale index lock before checking status.
stable="$(git -C "$fixture/source" rev-parse HEAD)"
pending="$fixture/author-etc/.pending-update"
printf '%s\n' "$unsigned" >"$pending"
chmod 0600 "$pending"
cp "$fixture/deployments" "$fixture/prior-deployments"
if bash "$update" >"$fixture/unsigned-rollback" 2>&1; then exit 1; fi
grep -Fq 'rollback redeploy failed' "$fixture/unsigned-rollback"
cmp "$fixture/deployments" "$fixture/prior-deployments"
[[ "$(cat "$pending")" == "$unsigned" ]]
printf '%s\n' "$stable" >"$pending"
printf 'partial update\n' >>"$fixture/author/src/release"
touch "$fixture/author/src/partial-new-file" "$fixture/author/src/.git/index.lock"
if bash "$update" --check >"$fixture/pending-check" 2>&1; then exit 1; fi
grep -Fq 'interrupted update requires recovery' "$fixture/pending-check"
[[ -e "$pending" && -e "$fixture/author/src/.git/index.lock" ]]
bash "$update"
[[ ! -e "$pending" && ! -e "$fixture/author/src/partial-new-file" ]]
cmp "$fixture/author/src/release" "$fixture/source/release"
[[ "$(tail -n 1 "$fixture/deployments")" == "$stable" ]]

# A healthy direct socket check cannot mask a failed request through nginx.
touch "$fixture/source/ingress-unhealthy"
git -C "$fixture/source" add ingress-unhealthy
git -C "$fixture/source" commit -q -S -m 'Broken ingress release'
if bash "$update" >"$fixture/ingress-failure" 2>&1; then exit 1; fi
grep -Fq 'update failed and was rolled back' "$fixture/ingress-failure"
[[ ! -e "$pending" && -f "$fixture/healthy" ]]
[[ "$(git -C "$fixture/author/src" rev-parse HEAD)" == "$stable" ]]

# A deployment command can change the serving revision before it fails.
git -C "$fixture/source" rm -q ingress-unhealthy
touch "$fixture/source/deploy-fails"
git -C "$fixture/source" add deploy-fails
git -C "$fixture/source" commit -q -S -m 'Deployment fails after replacing the service'
if bash "$update" >"$fixture/deploy-failure" 2>&1; then exit 1; fi
grep -Fq 'update failed and was rolled back' "$fixture/deploy-failure"
[[ "$(cat "$fixture/serving")" == "$stable" && ! -e "$pending" ]]

git -C "$fixture/source" rm -q deploy-fails
git -C "$fixture/source" commit -q -S -m 'Healthy candidate for commit failure checks'
candidate="$(git -C "$fixture/source" rev-parse HEAD)"
for failure in deny-marker-removal deny-decision-sync; do
  touch "$fixture/$failure"
  if bash "$update" >"$fixture/commit-failure" 2>&1; then exit 1; fi
  grep -Fq 'update failed and was rolled back' "$fixture/commit-failure"
  if grep -Fq 'author site updated' "$fixture/commit-failure"; then exit 1; fi
  [[ "$(cat "$fixture/serving")" == "$stable" && ! -e "$pending" && -f "$fixture/healthy" ]]
  bash "$portal_update"
  rm "$fixture/$failure"
done

# Kill before verification and before publication of the commit decision.
for interruption in verify commit; do
  touch "$fixture/interrupt-before-$interruption"
  if { bash "$update"; } >"$fixture/interrupted" 2>&1; then exit 1; fi
  rm "$fixture/interrupt-before-$interruption"
  [[ "$(cat "$fixture/serving")" == "$candidate" && ! -s "$pending/decision" ]]
  if [[ "$interruption" == verify ]]; then
    [[ -s "$pending/service" && ! -e "$pending/verified" ]]
  else
    [[ -s "$pending/verified" && ! -e "$pending/service" ]]
  fi
  migrations="$(wc -l <"$fixture/portal-migrations")"
  if bash "$portal_update" >"$fixture/portal-interrupted" 2>&1; then exit 1; fi
  grep -Fq 'author rollback is pending' "$fixture/portal-interrupted"
  [[ $(wc -l <"$fixture/portal-migrations") -eq "$migrations" ]]
  bash "$update"
  [[ "$(cat "$fixture/serving")" == "$stable" && ! -e "$pending" && -f "$fixture/healthy" ]]
  bash "$portal_update"
done

# An error retiring an already committed journal leaves a verifiable decision.
touch "$fixture/deny-committed-cleanup"
bash "$update" >"$fixture/committed-update"
grep -Fq 'author site updated' "$fixture/committed-update"
[[ "$(cat "$fixture/serving")" == "$candidate" && "$(cat "$pending/decision")" == 1 ]]
bash "$portal_update"
rm "$fixture/deny-committed-cleanup"
deployments="$(wc -l <"$fixture/deployments")"
bash "$update"
[[ ! -e "$pending" && "$(cat "$fixture/serving")" == "$candidate" &&
   $(wc -l <"$fixture/deployments") -eq "$deployments" ]]

# The standalone installer must branch before the preflight that normally
# rejects already-installed panels. Supply just the author deployment helper.
mkdir -p "$fixture/panel/current/scripts"
cat >"$fixture/panel/current/scripts/lpanel-author-install" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
[[ "$*" == "author.example.test --yes" && ! -v LPANEL_AUTHOR_GITHUB_TOKEN ]]
IFS= read -r token
[[ "$token" == github_pat_fixture ]]
touch "$fixture/existing-panel-used-helper"
STUB
chmod +x "$fixture/panel/current/scripts/lpanel-author-install"
sed -e "s|^PREFIX=.*|PREFIX=$fixture/panel|" \
  -e '/^    \[\[ \$EUID -eq 0 \]\] || die "run as root/d' \
  "$ROOT/install.sh" >"$fixture/install.sh"
LPANEL_AUTHOR_GITHUB_TOKEN=github_pat_fixture bash "$fixture/install.sh" \
  --with-author --author-domain AUTHOR.EXAMPLE.TEST --skip-ssl --yes
[[ -f "$fixture/existing-panel-used-helper" ]]
if bash "$fixture/install.sh" --with-author --author-domain author.example.test \
    --role node --skip-ssl --yes >"$fixture/wrong-role" 2>&1; then exit 1; fi
grep -Fq 'only available on panel servers' "$fixture/wrong-role"

# Source the actual renderer without starting nginx. Check its emitted guards,
# exact upstream routing and overwrites as a single nginx server configuration.
# shellcheck disable=SC1090
source <(sed -n '/^# Keep these helpers/,/^case / { /^case /!p; }' "$ROOT/scripts/lpanel-system")
AUTHOR=author.example.test; ACCOUNT=account.example.test; PANEL=panel.example.test
ADMIN=admin.example.test; LANDING=example.test; MAIL=mail.example.test
ACME_ROOT="$fixture/acme"; SNAKE_CERT="$fixture/fallback.pem"; SNAKE_KEY="$fixture/fallback-key.pem"
LE="$fixture/le"; SYSTEM_SSL="$fixture/system-ssl"; NGINX_PROBE_CONFIG="$fixture/probe.conf"
generation=0123456789abcdef0123456789abcdef
render_author "$SNAKE_CERT" "$SNAKE_KEY" dns-only "$generation" >"$fixture/author-before-cert.conf"
grep -Fq 'return 503;' "$fixture/author-before-cert.conf"
if grep -q 'proxy_pass' "$fixture/author-before-cert.conf"; then exit 1; fi
mkdir -p "$LE/$AUTHOR"
printf 'fixture certificate\n' >"$LE/$AUTHOR/fullchain.pem"
printf 'fixture key\n' >"$LE/$AUTHOR/privkey.pem"
render_author "$LE/$AUTHOR/fullchain.pem" "$LE/$AUTHOR/privkey.pem" dns-only "$generation" >"$fixture/author.conf"
render_author "$LE/$AUTHOR/fullchain.pem" "$LE/$AUTHOR/privkey.pem" proxied "$generation" >"$fixture/author-proxied.conf"
render_default >"$fixture/default.conf"
python3 - "$fixture/author.conf" "$fixture/default.conf" "$fixture/author-proxied.conf" <<'PY'
import re
import sys
from pathlib import Path

http, tls = Path(sys.argv[1]).read_text().split("    listen 443 ssl http2;")
assert "/.well-known/acme-challenge/" in http
assert "return 308 https://author.example.test$request_uri" in http
assert "ssl_reject_handshake on;\n    return 444;" in Path(sys.argv[2]).read_text()
guards = re.findall(r'if \(\$(\w+) (\S+) "([^"]*)"\) \{ return 421; \}', tls)
assert {key for key, _, _ in guards} == {"host", "http_host", "ssl_server_name"}

def admitted(host, header, sni):
    values = dict(host=host, http_host=header, ssl_server_name=sni)
    return all(
        values[key] == pattern if operator == "!=" else re.search(pattern, values[key], re.I)
        for key, operator, pattern in guards
    )

author = "author.example.test"
assert admitted(author, author, author)
assert admitted(author, author.upper() + ":443", author.upper())
for header, sni in [("", author), ("panel.example.test", author), (author, ""),
                    (author, "panel.example.test"), (author + ".evil.test", author),
                    (author.replace(".", "x"), author), (author, author.replace(".", "x"))]:
    assert not admitted(author, header, sni), (header, sni)
assert not admitted("panel.example.test", author, author)

headers = dict(re.findall(r'proxy_set_header ([\w-]+) (.*);', tls))
assert headers["Host"] == headers["X-Forwarded-Host"] == author
assert headers["X-Forwarded-For"] == headers["X-Real-IP"] == "$lpanel_author_client_addr"
assert headers["X-Forwarded-Proto"] == "https" and headers["X-Forwarded-Port"] == "443"
for name in ("Forwarded", "CF-Connecting-IP", "True-Client-IP", "X-Forwarded-Server", "X-Forwarded-Prefix"):
    assert headers[name] == '""'
locations = dict(re.findall(r'location (.+?) \{(?:[^}]*?)proxy_pass http://unix:(\S+):;[^}]*\}', tls))
assert locations["/api/"] == locations["= /health"] == "/run/lpanel-author/api.sock"
assert locations["/"] == "/run/lpanel-author/web.sock"
assert locations["~ ^/api/v1/author/login(?:/|$)"] == locations["/api/"]
assert "limit_req_status 429;" in tls
assert "limit_req_zone $lpanel_author_client_addr zone=lpanel_author_login_ip:1m rate=5r/m;" in http
assert "limit_req zone=lpanel_author_login_ip burst=5 nodelay;" in tls
assert "map $remote_addr $lpanel_author_client_addr {\n    default $realip_remote_addr;\n}" in http
assert 'map $realip_remote_addr $lpanel_author_generation {\n    default "";\n    127.0.0.1 0123456789abcdef0123456789abcdef;' in http
assert "proxy_hide_header X-Lpanel-Author-Generation;" in tls
assert "add_header X-Lpanel-Author-Generation $lpanel_author_generation always;" in tls
proxied = Path(sys.argv[3]).read_text()
assert proxied == Path(sys.argv[1]).read_text().replace(
    "default $realip_remote_addr;", "default $remote_addr;"
)
PY

printf 'Author installation, deployment lock, update and rollback, and ingress renderer passed\n'
