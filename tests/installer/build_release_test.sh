#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
fixture="$(mktemp -d)"
trap 'rm -rf -- "$fixture"' EXIT
export fixture

case "$(uname -m)" in
  x86_64) arch=amd64; triple=x86_64-unknown-linux-musl ;;
  aarch64) arch=arm64; triple=aarch64-unknown-linux-musl ;;
  *) echo "Unsupported release test architecture" >&2; exit 1 ;;
esac

repo="$fixture/repo"
[[ -z "$(git -C "$ROOT" ls-files -- agent/target)" ]]
unset CARGO_TARGET_DIR
export WEB_DIST="$repo/web/dist"
export SOURCE_DATE_EPOCH=0
mkdir -p "$repo"/{scripts,agent,api,packaging/systemd/{panel,node}} "$WEB_DIST"/{admin,panel,landing}
mkdir -p "$repo/packaging/license-keys"
openssl genpkey -algorithm ED25519 -out "$fixture/license-key.pem"
openssl pkey -in "$fixture/license-key.pem" -pubout -out "$repo/packaging/license-keys/test.pem"
cp "$ROOT/scripts/build-release.sh" "$repo/scripts/"
cp "$ROOT/scripts/"lpanel-author-{common,install,update} "$repo/scripts/"
touch "$repo/install.sh" "$repo/packaging/systemd/panel/"lpanel-cloudflare-ips.{service,timer}
cp "$ROOT/uninstall.sh" "$repo/"
cp "$ROOT/packaging/mail-spam-policy-v1" "$repo/packaging/"
cp "$ROOT/packaging/mail-filters-v1" "$repo/packaging/"
cp "$ROOT/packaging/mail-lists-split-v1" "$repo/packaging/"
cp "$ROOT/packaging/mail-submission-v1" "$repo/packaging/"
touch "$repo/scripts/lpanel-test"
printf '#!/usr/bin/env bash\nexit 0\n' | tee "$repo/scripts/"lpanel-{update,node-firewall} >/dev/null
touch "$WEB_DIST/"{admin,panel,landing}/index.html
for unit in lpanel-agent.service lpanel-api.service lpanel-update.service lpanel-update.timer; do
  printf '# lpanel-api-maintenance-v1\n[Service]\n' >"$repo/packaging/systemd/panel/$unit"
done
cp "$ROOT/packaging/systemd/node/"* "$repo/packaging/systemd/node/"
# Exercise activation and license locking with fixture-local PHP and package detection.
mkdir -p "$fixture/bin"
ln -s /bin/false "$fixture/bin/git"
ln -s /bin/false "$fixture/bin/unzip"
sed -e 's|^PREFIX=.*|PREFIX="$TEST_RELEASE_PREFIX"|' \
    -e "s|^ETC=.*|ETC=$fixture/etc|" \
    -e 's|^SYSTEMD_DIR=.*|SYSTEMD_DIR="$TEST_RELEASE_PREFIX/systemd"|' \
    -e "s|^PHP_DIR=.*|PHP_DIR=$fixture/php|" \
    -e "s|^PHP_FPM_BIN_DIR=.*|PHP_FPM_BIN_DIR=$fixture/bin|" \
    -e "s|/usr/bin/git|$fixture/bin/git|g" \
    -e "s|/usr/bin/unzip|$fixture/bin/unzip|g" \
    -e "s|/usr/local/|$fixture/usr/local/|g" \
    -e '/^  switch_to "\$TARGET"$/i\  assert_release_permissions "$TARGET"' \
    -e '/^\[\[ \$EUID -eq 0 \]\]/d' \
    "$ROOT/scripts/lpanel-activate" >"$repo/scripts/lpanel-activate"
sed -e 's|^AGENT_STATE=.*|AGENT_STATE="$TEST_RELEASE_PREFIX/state"|' \
    -e "s|/etc/nginx/lpanel/sites|$fixture/nginx/sites|g" \
    -e "s|/etc/php|$fixture/php|g" \
    "$ROOT/scripts/lpanel-update-lock" >"$repo/scripts/lpanel-update-lock"
cp "$ROOT/scripts/lpanel-update-license" "$repo/scripts/"
cp "$repo/scripts/"lpanel-update-{lock,license} "$fixture/"
cat >"$repo/scripts/lpanel-system" <<'STUB'
#!/usr/bin/env bash
# lpanel-postfix-queue-v1
if [[ "$1" == update-postfix-queue ]]; then
  if [[ "${TEST_FAIL_POSTFIX_ROLLBACK:-0}" == 1 ]]; then
    transactions="$TEST_RELEASE_PREFIX/state/transactions"
    printf 'previous main.cf fixture\n' >"$transactions/system-postfix.restart"
    ln -s -- "$0" "$transactions/system-postfix.candidate"
    exit 1
  fi
  exit 0
fi
[[ "$1" == render || "$1" == check-panel-api || "$1" == commit-activation-nginx || "$1" == install-certbot-hook || "$1" == recover-nginx || "$1" == update-postfix-tls ]]
STUB

mkdir -p "$fixture/uv-$triple" "$fixture/wheel-index"
real_uv="$(type -P uv)"
test_python="$(readlink -e -- "$("$real_uv" python find --offline --no-python-downloads --managed-python 3.12)")"
export real_uv
tar() {
  if [[ "$1" == -xzf && "$2" == */cpython-*.tar.gz ]]; then
    touch "$fixture/python-extracted"
  fi
  command tar "$@"
}
python_asset="cpython-3.12.16+20261124-${triple%-musl}-gnu-install_only_stripped.tar.gz"
# Terminal data adds hundreds of links and is unused by the fixture CLI.
command tar -czf "$fixture/$python_asset" --exclude=./share/terminfo --transform='flags=r;s,^\.$,python,;s,^\./,python/,' \
  -C "${test_python%/bin/*}" .
cat >"$fixture/uv-$triple/uv" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
if [[ -n "${TEST_RELEASE_PREFIX:-}" ]]; then
  [[ " $* " == *' --offline '* && "$1" != python ]]
fi
exec "$real_uv" "$@"
STUB
chmod +x "$fixture/uv-$triple/uv"
( cd "$fixture"
  tar -czf "uv-$triple.tar.gz" "uv-$triple"
  sha256sum "uv-$triple.tar.gz" >"uv-$triple.tar.gz.sha256" )

wheel=lpanel_test_dep-1.0-py3-none-any.whl
wheel_path="$fixture/wheel-index/$wheel"
backend_path="$fixture/wheel-index/lpanel_test_backend-1.0-py3-none-any.whl"
"$test_python" - "$fixture" <<'PY'
import ensurepip
import sys
from importlib.resources import files
from pathlib import Path
from zipfile import ZipFile

fixture = Path(sys.argv[1])
index = fixture / "wheel-index"


def write_wheel(directory, name, contents, metadata=""):
    stem = f"{name.replace('-', '_')}-1.0"
    dist_info = f"{stem}.dist-info"
    with ZipFile(directory / f"{stem}-py3-none-any.whl", "w") as wheel:
        wheel.writestr(f"{dist_info}/METADATA", f"Metadata-Version: 2.1\nName: {name}\nVersion: 1.0\n{metadata}")
        wheel.writestr(f"{dist_info}/WHEEL", "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n")
        wheel.writestr(f"{dist_info}/RECORD", "")
        for path, content in contents.items():
            wheel.writestr(path.format(dist_info=dist_info), content)


write_wheel(index, "lpanel-test-dep", {})
write_wheel(index, "lpanel-test-backend", {"lpanel_test_backend.py": '''
import os
import shutil
from pathlib import Path

def build_wheel(wheel_directory, config_settings=None, metadata_directory=None):
    fixture = Path(os.environ["fixture"])
    (fixture / "backend-ran").touch()
    wheel = "lpanel-1.0-py3-none-any.whl"
    shutil.copyfile(fixture / wheel, Path(wheel_directory) / wheel)
    return wheel
'''})
write_wheel(fixture, "lpanel", {
    "{dist_info}/entry_points.txt": "[console_scripts]\nlpanel = lpanel:main\n",
    "lpanel.py": '''
import os
import sqlite3
import sys
from pathlib import Path

def main():
    if sys.argv[1:] == ["db", "heads"]:
        print("test_revision")
        return
    assert sys.argv[1:] == ["db", "migrate"]
    mode = os.environ.get("test_migration")
    if mode == "missing":
        sys.exit("No such command 'db'")
    if mode == "noop":
        return
    db = Path(os.environ["LPANEL_DB_URL"].removeprefix("sqlite:///"))
    if mode == "not-sqlite":
        db.write_text("not a database")
        return
    if mode == "rerun-fails" and db.exists():
        sys.exit("migration failed on existing database")
    with sqlite3.connect(db) as conn:
        conn.execute("CREATE TABLE IF NOT EXISTS alembic_version (version_num TEXT PRIMARY KEY)")
        revision = "wrong_revision" if mode == "wrong-revision" else "test_revision"
        conn.execute("INSERT OR IGNORE INTO alembic_version VALUES (?)", (revision,))
''',
}, "Requires-Dist: lpanel-test-dep==1.0\n")

pip_name = f"pip-{ensurepip.version()}-py3-none-any.whl"
pip_wheel = files(ensurepip).joinpath("_bundled", pip_name)
(index / pip_name).write_bytes(pip_wheel.read_bytes())
PY
cat >"$repo/api/pyproject.toml" <<'TOML'
[project]
name = "lpanel"
version = "1.0"

[build-system]
requires = ["lpanel-test-backend==1.0"]
build-backend = "lpanel_test_backend"
TOML

read -r wheel_hash _ < <(sha256sum "$wheel_path")
write_runtime_requirements() {
  printf '%s\n' --no-index "--find-links $fixture/wheel-index" "$1" >"$fixture/requirements.txt"
}
write_runtime_requirements "lpanel-test-dep==1.0 --hash=sha256:$wheel_hash"
read -r backend_hash _ < <(sha256sum "$backend_path")
pip_wheels=("$fixture/wheel-index/"pip-*-py3-none-any.whl)
pip_version="${pip_wheels[0]##*/pip-}"
pip_version="${pip_version%-py3-none-any.whl}"
read -r pip_hash _ < <(sha256sum "${pip_wheels[0]}")
write_build_requirements() {
  printf '%s\n' "$1" "pip==$pip_version --hash=sha256:$pip_hash" >"$fixture/build-requirements.txt"
}
write_build_requirements "lpanel-test-backend==1.0 --hash=sha256:$backend_hash"

# Stub the Rust build, uv and CPython downloads, and lock exports.
cargo() {
  [[ $# -eq 8 && "${*:1:7}" == "build --release --locked --workspace --target $triple --target-dir" ]] || return 1
  local target_dir="$8/$triple/release"
  mkdir -p "$target_dir"
  printf '#!/usr/bin/env bash\nexit 0\n' | tee "$target_dir/"{lpanel-agent,lpanel-node} >/dev/null
  chmod +x "$target_dir/"{lpanel-agent,lpanel-node}
}
export triple
curl() { cp "$fixture/${4##*/}" "$3"; }
uv() {
  case "$1" in
    export)
      local requirements=requirements.txt
      if [[ "$*" == *'--only-group release'* ]]; then requirements=build-requirements.txt; fi
      while [[ "$1" != -o ]]; do
        [[ "$1" != --no-hashes ]] || return 1
        shift
      done
      cp "$fixture/$requirements" "$2" ;;
    pip) "$real_uv" "$@" --no-index --find-links "$fixture/wheel-index" ;;
    *) "$real_uv" "$@" ;;
  esac
}
export -f cargo curl tar uv

assert_rejected() {
  local version="$1" expected="$2"
  shift 2
  if bash "$repo/scripts/build-release.sh" "$version" "$arch" "$@" >"$fixture/build.log" 2>&1; then
    echo "Release build accepted $version" >&2
    return 1
  fi
  if ! grep -Fq "$expected" "$fixture/build.log"; then
    cat "$fixture/build.log" >&2
    return 1
  fi
  [[ ! -e "$repo/dist/lpanel-$version-linux-$arch.tar.gz" ]]
}

version=0.0.1-beta
[[ ! -e "$repo/agent/target" && ! -L "$repo/agent/target" ]]
assert_rejected 0.0.1-bad-uv 'bundled uv checksum mismatch'
uv_digest="$(sha256sum "$fixture/uv-$triple.tar.gz")"
sed -Ei "s/^([[:blank:]]+UV_SHA256=)[0-9a-f]{64}$/\1${uv_digest%% *}/" "$repo/scripts/build-release.sh"
assert_rejected 0.0.1-bad-python 'bundled CPython checksum mismatch'
[[ ! -e "$fixture/python-extracted" ]]
python_digest="$(sha256sum "$fixture/$python_asset")"
sed -Ei "s/^([[:blank:]]+PYTHON_SHA256=)[0-9a-f]{64} ;;/\1${python_digest%% *} ;;/" "$repo/scripts/build-release.sh"
chmod 0777 "$WEB_DIST/admin" "$WEB_DIST/admin/index.html"
(umask 000; bash "$repo/scripts/build-release.sh" "$version" "$arch")
[[ -e "$fixture/python-extracted" ]]
name="lpanel-$version-linux-$arch"
for binary in lpanel-agent lpanel-node; do
  tar -xOf "$repo/dist/$name.tar.gz" "$name/bin/$binary" | cmp "$repo/agent/target/$triple/release/$binary" -
done
tar -xOf "$repo/dist/$name.tar.gz" "$name/api/wheels/$wheel" | cmp "$wheel_path" -
tar -xOf "$repo/dist/$name.tar.gz" "$name/uninstall.sh" | cmp "$ROOT/uninstall.sh" -
tar -xOf "$repo/dist/$name.tar.gz" "$name/packaging/mail-spam-policy-v1" | cmp "$ROOT/packaging/mail-spam-policy-v1" -
tar -xOf "$repo/dist/$name.tar.gz" "$name/packaging/mail-filters-v1" | cmp "$ROOT/packaging/mail-filters-v1" -
tar -xOf "$repo/dist/$name.tar.gz" "$name/packaging/mail-lists-split-v1" | cmp "$ROOT/packaging/mail-lists-split-v1" -
tar -xOf "$repo/dist/$name.tar.gz" "$name/packaging/mail-submission-v1" | cmp "$ROOT/packaging/mail-submission-v1" -
tar -tvzf "$repo/dist/$name.tar.gz" "$name/web/admin/index.html" >"$fixture/archive-mode"
grep -q '^-rwxr-xr-x ' "$fixture/archive-mode"

test_migration=missing assert_rejected 0.0.1-missing-migration "No such command 'db'" --check-activation
test_migration=noop assert_rejected 0.0.1-noop-migration 'did not create a database' --check-activation
test_migration=not-sqlite assert_rejected 0.0.1-not-sqlite 'Invalid SQLite database' --check-activation
test_migration=wrong-revision assert_rejected 0.0.1-wrong-revision 'expected Alembic revision test_revision' --check-activation
test_migration=rerun-fails assert_rejected 0.0.1-rerun-migration 'migration failed on existing database' --check-activation
mv "$repo/agent/target" "$fixture/default-target"
CARGO_TARGET_DIR='../external target' bash "$repo/scripts/build-release.sh" 0.0.1-activatable "$arch" --check-activation
[[ -s "$repo/dist/lpanel-0.0.1-activatable-linux-$arch.tar.gz" ]]
[[ -x "$repo/external target/$triple/release/lpanel-agent" && -x "$repo/external target/$triple/release/lpanel-node" ]]
[[ ! -e "$repo/agent/target" && ! -L "$repo/agent/target" ]]
test_migration=noop assert_rejected 0.0.1-activatable 'did not create a database' --check-activation

# A ZIP comment changes the hash while preserving a valid wheel of the same version.
tamper_wheel() {
  python3 - "$1" <<'PY'
import sys
from zipfile import ZipFile

with ZipFile(sys.argv[1], "a") as wheel:
    wheel.comment = b"changed"
PY
}
tamper_wheel "$wheel_path"
assert_rejected 0.0.1-bad-runtime-hash 'DO NOT MATCH THE HASHES'
write_runtime_requirements 'lpanel-test-dep==1.0'
assert_rejected 0.0.1-missing-runtime-hash 'Hashes are required in --require-hashes mode'
write_runtime_requirements "lpanel-test-dep==1.0 --hash=sha256:$wheel_hash"

rm "$fixture/backend-ran"
tamper_wheel "$backend_path"
assert_rejected 0.0.1-bad-build-hash 'Hash mismatch'
[[ ! -e "$fixture/backend-ran" ]]
write_build_requirements 'lpanel-test-backend==1.0'
assert_rejected 0.0.1-missing-build-hash 'require-hashes'
[[ ! -e "$fixture/backend-ran" ]]

# Exercise both entry points with the release builder's archive and stubbed host setup.
media="$fixture/local media"
mkdir -p "$media" "$fixture"/{cache,etc,nginx,usr/local/bin,usr/local/sbin}
asset="$name.tar.gz"
cp "$repo/dist/$asset" "$media/"
(cd "$media" && sha256sum "$asset" >SHA256SUMS)
cp "$media/SHA256SUMS" "$fixture/valid-sums"

[[ "$(tail -n 1 "$ROOT/install.sh")" == 'main "$@"' ]]
sed -e '$d' -e "s|/var/cache/lpanel|$fixture/cache|g" \
    "$ROOT/install.sh" >"$fixture/install.sh"
cat >>"$fixture/install.sh" <<'STUB'
preflight() {
  PREFIX="$TEST_RELEASE_PREFIX"; LOG="$fixture/log"; ETC="$fixture/etc"; ARCH="$TEST_RELEASE_ARCH"
  CF_CACHE="$fixture/var/cloudflare-ips.txt"
}
# This fixture represents a fresh server with no installed database packages.
dpkg-query() {
  if [[ "$#" -eq 3 && "$1" == -W && "$2" == '-f=${db:Status-Status}' ]]; then
    printf 'not-installed\n'
  else
    touch "$fixture/unexpected-package-query"
    return 1
  fi
}
ensure_bootstrap_tools() { :; }
ask_questions() { :; }
check_dns() { :; }
ask_cloudflare_token() { :; }
detect_private_ips() { :; }
print_summary_and_confirm() { :; }
license_activate() { :; }
install_packages() { touch "$fixture/panel-packages"; }
server_fingerprint() { :; }
setup_base() {
  assert_release_permissions "$RELEASE_DIR"
  mkdir -p "$PREFIX/systemd"
  write_panel_config "$PREFIX"
}
setup_pki() { :; }
setup_mariadb() { :; }
setup_postfix() { :; }
setup_nginx_base() { :; }
install_panel_license() { :; }
create_admin() { :; }
print_done() { :; }
node_ask_questions() { :; }
node_check_panel() { PANEL_VERSION="$TEST_RELEASE_VERSION"; }
node_summary_and_confirm() { :; }
node_install_packages() { touch "$fixture/node-packages"; }
node_setup_base() {
  rm -f -- "$fixture/nginx/default"
  printf 'lpanel apps include\n' >"$fixture/nginx/lpanel-apps.conf"
}
node_join() { touch "$fixture/node-join"; return 97; }
main "$@"
STUB

sed -e 's|^PREFIX=.*|PREFIX="$TEST_RELEASE_PREFIX"|' \
    -e "s|^ETC=.*|ETC=$fixture/etc|" \
    -e "s|^VAR=.*|VAR=$fixture/var|" \
    -e "s|^LOCK=.*|LOCK=$fixture/update.lock|" \
    -e "s|^UNINSTALL_STATE=.*|UNINSTALL_STATE=$fixture/uninstall|" \
    -e "s|/var/cache/lpanel|$fixture/cache|g" \
    -e '/^\[\[ \$EUID -eq 0 \]\]/d' \
    "$ROOT/scripts/lpanel-update" >"$fixture/update"
export TEST_RELEASE_ARCH="$arch" TEST_RELEASE_VERSION="$version"
export TEST_FINGERPRINT
TEST_FINGERPRINT="$(printf '%064d' 0)"
write_panel_config() {
  printf 'LPANEL_ROLE=panel\nLPANEL_SERVER_FINGERPRINT=%s\nLPANEL_DB_URL=sqlite:///%s/panel.db\n' \
    "$TEST_FINGERPRINT" "$1" >"$fixture/etc/lpanel.conf"
}
assert_release_permissions() {
  [[ "$(stat -c '%a' "$1/bin")" == 755 ]]
  [[ "$(stat -c '%u:%a' "$1/scripts/lpanel-activate")" == "$EUID:755" ]]
  if [[ $EUID -eq 0 ]]; then
    [[ -z "$(find "$1" \( ! -uid 0 -o ! -gid 0 \) -print -quit)" ]]
  fi
  [[ -z "$(find "$1" \( -type f -o -type d \) -perm /7022 -print -quit)" ]]
}
curl() {
  if [[ "${!#}" == http://localhost/api/health || "${!#}" == http://127.0.0.1:743/health ]]; then
    if [[ "${!#}" == http://localhost/api/health ]]; then
      [[ "$*" == *'--unix-socket /run/lpanel-api/proxy.sock'* ]]
      while [[ "$1" != --dump-header ]]; do shift; done
      : >"$2"
      if [[ -f "$TEST_RELEASE_PREFIX/systemd/lpanel-api.service.d/50-lpanel-db-rollback.conf" ]]; then
        printf 'X-Lpanel-Maintenance: 1\r\n' >"$2"
      fi
    fi
    jq -nc --arg version "$(cat "$TEST_RELEASE_PREFIX/current/VERSION")" '{ status: "ok", version: $version }'
  else
    touch "$fixture/unexpected-network"
    return 97
  fi
}
minisign() {
  [[ "$1" == -Vqm && "$3" == -p && "$4" == "$fixture/etc/release.pub" ]] &&
    cmp "$2" "$fixture/valid-sums" && grep -Fxq 'valid signature' "$2.minisig"
}
runuser() {
  [[ "$1" == -u && "$2" == lpanel && "$3" == -- ]] || return 98
  shift 3
  if [[ "${TEST_FAIL_BACKUP:-0}" == 1 && "$#" == 4 && "$1" == /usr/bin/python3 && "$3" == - ]]; then
    [[ ! -L "$TEST_RELEASE_PREFIX/releases/.pending-update" ]] || touch "$fixture/early-pending"
    return 17
  fi
  if [[ "$1" == /usr/bin/python3 && "$3" == -c && "$4" == *'os.replace(replacement, target)'* ]]; then
    "$1" -I -c '
import os
from pathlib import Path
import stat
import sys

script = sys.argv.pop(1)
db = Path(sys.argv[1])
original = db.stat()
fsync = os.fsync
directory_syncs = 0

def check_fsync(fd):
    global directory_syncs
    if stat.S_ISDIR(os.fstat(fd).st_mode):
        directory_syncs += 1
        if directory_syncs == 1:
            (stage,) = db.parent.glob(".lpanel-restore-*")
            assert os.path.samestat(os.fstat(fd), stage.stat())
            assert os.path.samestat(original, (stage / "0").stat())
        else:
            assert os.path.samestat(os.fstat(fd), db.parent.stat())
        if directory_syncs <= 2:
            assert os.path.samestat(original, db.stat())
        else:
            assert directory_syncs == 3
            assert not os.path.samestat(original, db.stat())
            assert all(not Path(str(db) + suffix).exists() for suffix in ("-wal", "-shm", "-journal"))
            assert len(list((db.parent / "state/update-backups").glob("panel-*.db"))) == 2
            with (Path(os.environ["fixture"]) / "db-directory-syncs").open("a") as log:
                log.write("synced\n")
    fsync(fd)

os.fsync = check_fsync
exec(compile(script, "<restore database>", "exec"))
' "${@:4}"
    return
  fi
  "$@"
}
getent() { [[ "$*" == 'group lpanel-proxy' ]]; }
id() { [[ "$*" == '-nG www-data' ]] && printf 'www-data lpanel-proxy\n'; }
apt-get() { printf 'Unexpected package manager call: apt-get %s\n' "$*" >&2; return 98; }
groupadd() { touch "$fixture/unexpected-user-change"; return 98; }
usermod() { touch "$fixture/unexpected-user-change"; return 98; }
nft() {
  printf '%s\n' "$*" >>"$fixture/nft.calls"
  case "$*" in
    '-n list table inet lpanel_node') return 1 ;;  # The fixture has no live node table.
    'list tables inet') return 0 ;;
    *) return 98 ;;
  esac
}
systemctl() {
  local guard="$TEST_RELEASE_PREFIX/systemd/lpanel-api.service.d/50-lpanel-db-rollback.conf"
  if [[ "${TEST_FAIL_SNAPSHOT:-0}" == 1 && "$1" == list-unit-files && "${!#}" == lpanel-update.timer ]]; then
    [[ ! -L "$TEST_RELEASE_PREFIX/releases/.pending-update" ]] || touch "$fixture/early-pending"
    return 17
  fi
  if [[ "${TEST_FAIL_ACTIVATION:-0}" == 1 && "$*" == 'restart lpanel-agent' ]]; then
    # Fail only after the update switched to its distinct candidate.
    [[ "$(cat "$TEST_RELEASE_PREFIX/current/VERSION")" == "$TEST_RELEASE_VERSION" ]]
    readlink -e -- "$TEST_RELEASE_PREFIX/current" >"$fixture/failed-candidate"
    [[ "$(readlink -e -- "$TEST_RELEASE_PREFIX/releases/.pending-update")" == "$(cat "$fixture/failed-candidate")" ]]
    return 1
  fi
  case "$*" in
    'show --property=DropInPaths --value lpanel-api.service')
      if [[ -f "$guard" ]]; then printf '%s\n' "$guard"; fi ;;
    'show --property=MainPID,ActiveState,SubState lpanel-api.service')
      printf 'MainPID=42\nActiveState=active\nSubState=running\n' ;;
    'start lpanel-api') : ;;
    'start --no-block lpanel-cloudflare-ips.service')
      [[ "$(cat "$TEST_RELEASE_PREFIX/current/VERSION")" == "$TEST_RELEASE_VERSION" ]] || return 1
      touch "$fixture/cloudflare-refresh-queued" ;;
  esac
}
export -f curl minisign runuser systemctl nft write_panel_config assert_release_permissions getent id apt-get groupadd usermod
export UV_CACHE_DIR="$fixture/activation-uv-cache" UV_PYTHON_INSTALL_DIR="$fixture/no-managed-python"
export UV_PYTHON_INSTALL_MIRROR=http://127.0.0.1:1 HTTPS_PROXY=http://127.0.0.1:1
unset NO_PROXY no_proxy

install_local() {
  TEST_RELEASE_PREFIX="$fixture/install" bash "$fixture/install.sh" --role panel --skip-ssl --yes \
    --local-release "local media/$asset" "$@"
}
install_node_local() {
  TEST_RELEASE_PREFIX="$fixture/install-node" bash "$fixture/install.sh" --role node --yes \
    --local-release "local media/$asset" "$@"
}
update_local() {
  TEST_RELEASE_PREFIX="$fixture/update-root" bash "$fixture/update" --yes --local "local media/$asset" "$@"
}
assert_release_rejected() {
  local expected="$1" command
  shift
  for command in install_local install_node_local update_local; do
    if "$command" "$@" >"$fixture/local.log" 2>&1; then
      echo "$command accepted a release expected to fail with: $expected" >&2
      exit 1
    fi
    if ! grep -Fq "$expected" "$fixture/local.log"; then
      printf '%s failed without the expected diagnostic: %s\n' "$command" "$expected" >&2
      cat "$fixture/local.log" >&2
      exit 1
    fi
  done
  [[ ! -e "$fixture/install" && ! -e "$fixture/install-node" ]]
  [[ ! -e "$fixture/log" ]]
  [[ ! -e "$fixture/panel-packages" && ! -e "$fixture/node-packages" && ! -e "$fixture/node-join" ]]
  cmp "$fixture/original-config" "$fixture/etc/lpanel.conf"
  [[ "$(readlink "$fixture/nginx/default")" == default.conf && ! -e "$fixture/nginx/lpanel-apps.conf" ]]
  [[ "$(cat "$fixture/update-root/current/VERSION")" == "$active_version" ]]
  [[ -z "$(find "$fixture/cache" "$fixture/update-root/releases" -mindepth 1 \
    \( -path "$fixture/cache/*" -o -name '.update.*' \) -print -quit)" ]]
  [[ ! -e "$fixture/unexpected-network" ]]
  jq -e '.state == "blocked"' "$fixture/var/update-status.json" >/dev/null
}

update_root="$fixture/update-root"
active_version="$version.tmp"
active="$update_root/releases/$active_version"
previous="$update_root/releases/$version"
marker="$update_root/state/update-backups/last-switch-db"
mkdir -p "$fixture/var" "$active" "$previous" "$update_root/systemd"
mkdir -m 0700 "$update_root/state" "${marker%/*}"
mkdir -p "$active/packaging/license-keys"
cp "$repo/packaging/license-keys/test.pem" "$active/packaging/license-keys/"
jws_encode() { base64 -w0 | tr '+/' '-_' | tr -d '='; }
now="$(date +%s)"
claims="$(jq -nc --arg fp "$TEST_FINGERPRINT" --argjson iat "$now" --argjson exp "$(( now + 3600 ))" \
  '{iss:"https://account.example.test",sub:"test",plan:"lifetime",max_servers:null,status:"active",fp:$fp,iat:$iat,exp:$exp}')"
printf '%s.%s' "$(printf '{"alg":"EdDSA","kid":"test"}' | jws_encode)" "$(jws_encode <<<"$claims")" >"$fixture/license-message"
printf '%s.%s\n' "$(cat "$fixture/license-message")" \
  "$(openssl pkeyutl -sign -rawin -inkey "$fixture/license-key.pem" -in "$fixture/license-message" | jws_encode)" \
  >"$fixture/etc/license.token"
printf '%s\n' "$active_version" >"$active/VERSION"
printf '%s\n' "$version" >"$previous/VERSION"
printf 'original rollback build\n' >"$previous/identity"
printf 'active build\n' >"$active/identity"
ln -s "releases/$active_version" "$update_root/current"
ln -s "releases/$version" "$update_root/previous"
ln -s default.conf "$fixture/nginx/default"
write_panel_config "$update_root"
cp "$fixture/etc/lpanel.conf" "$fixture/original-config"
"$test_python" - "$update_root/panel.db" "${marker%/*}/panel-previous.db" <<'PY'
import sqlite3
import sys

with sqlite3.connect(sys.argv[1]) as active, sqlite3.connect(sys.argv[2]) as previous:
    active.execute("CREATE TABLE active_data (value TEXT)")
    previous.execute("CREATE TABLE previous_data (value TEXT)")
PY
printf '%s\n' "${marker%/*}/panel-previous.db" >"$marker"
cp "$marker" "$fixture/original-marker"
cp "${marker%/*}/panel-previous.db" "$fixture/original-backup"
mkdir "$fixture/repack"
tar -xzf "$repo/dist/$asset" -C "$fixture/repack"
payload="$fixture/repack/$name"
pack_media() {
  tar "$@" -cf - -C "$fixture/repack" "$name" | gzip -1 >"$media/$asset"
  (cd "$media" && sha256sum "$asset" >SHA256SUMS)
}
(
  cd "$fixture"
  assert_release_rejected 'does not match requested version' --version 0.0.2
  rm "$media/SHA256SUMS"
  assert_release_rejected 'requires SHA256SUMS beside the tarball'
  awk '{ sub(/^./, substr($0, 1, 1) == "0" ? "1" : "0"); print }' \
    "$fixture/valid-sums" >"$media/SHA256SUMS"
  assert_release_rejected 'checksum mismatch' --allow-unsigned
  printf '%064d  other.tar.gz\n' 0 >"$media/SHA256SUMS"
  assert_release_rejected 'SHA256SUMS has no single entry' --allow-unsigned
  cat "$fixture/valid-sums" "$fixture/valid-sums" >"$media/SHA256SUMS"
  assert_release_rejected 'SHA256SUMS has no single entry' --allow-unsigned
  printf 'invalid archive\n' >"$media/$asset"
  (cd "$media" && sha256sum "$asset" >SHA256SUMS)
  assert_release_rejected 'archive is invalid' --allow-unsigned
  cp "$repo/dist/$asset" "$media/$asset"
  cp "$fixture/valid-sums" "$media/SHA256SUMS"
  printf 'trusted key\n' >"$fixture/etc/release.pub"
  assert_release_rejected 'signed releases are required'
  chmod g+w "$media"
  assert_release_rejected 'local media must be root-owned' --allow-unsigned
  chmod g-w "$media"
  printf 'invalid signature\n' >"$media/SHA256SUMS.minisig"
  assert_release_rejected 'signature check FAILED'

  rm -- "$fixture/etc/release.pub" "$media/SHA256SUMS.minisig"
  ln -s -- "$fixture/original-config" "$payload/external"
  pack_media
  assert_release_rejected 'contains a link outside the release' --allow-unsigned
  rm -- "$payload/external"

  # Exercise the node layout guards with both generations of activation scripts.
  printf 'LPANEL_ROLE=node\n' >"$fixture/etc/lpanel.conf"
  cp "$fixture/etc/lpanel.conf" "$fixture/node-config"
  mv "$payload/bin/lpanel-node" "$fixture/node-bin"
  cp "$payload/scripts/lpanel-activate" "$fixture/modern-activator"
  for protocol in modern legacy; do
    if [[ "$protocol" == legacy ]]; then
      sed -i '/^# lpanel-local-release-v2$/d; /^# lpanel-pending-update-v1$/d' "$payload/scripts/lpanel-activate"
    fi
    for binary in missing empty non-executable; do
      case "$binary" in
        empty) install -m 0755 /dev/null "$payload/bin/lpanel-node" ;;
        non-executable) install -m 0644 "$fixture/node-bin" "$payload/bin/lpanel-node" ;;
      esac
      pack_media --exclude="$name/api" --exclude="$name/web"
      for command in install_node_local update_local; do
        if "$command" --allow-unsigned >"$fixture/local.log" 2>&1; then exit 1; fi
        grep -F 'local node release is missing executable bin/lpanel-node' "$fixture/local.log"
      done
      [[ ! -e "$fixture/log" && ! -e "$fixture/node-packages" && ! -e "$fixture/node-join" && ! -e "$fixture/install-node" ]]
      [[ "$(readlink "$fixture/nginx/default")" == default.conf && ! -e "$fixture/nginx/lpanel-apps.conf" ]]
      [[ "$(readlink -e "$update_root/current")" == "$active" ]]
      cmp "$fixture/node-config" "$fixture/etc/lpanel.conf"
      jq -e '.state == "blocked"' "$fixture/var/update-status.json" >/dev/null
    done
    rm "$payload/bin/lpanel-node"
  done
  mv "$fixture/node-bin" "$payload/bin/lpanel-node"
  node_root="$fixture/legacy-node-update"
  mkdir -p "$node_root/releases/$active_version" "$node_root/systemd"
  printf '%s\n' "$active_version" >"$node_root/releases/$active_version/VERSION"
  ln -s "releases/$active_version" "$node_root/current"
  cp "$fixture/modern-activator" "$fixture/lpanel-activate"
  pack_media --exclude="$name/api" --exclude="$name/web"
  if TEST_FAIL_SNAPSHOT=1 TEST_RELEASE_PREFIX="$node_root" \
      bash "$fixture/update" --yes --allow-unsigned --local "$media/$asset" >"$fixture/local.log" 2>&1; then exit 1; fi
  jq -e '.state == "blocked" and .message == "could not snapshot the current systemd units"' \
    "$fixture/var/update-status.json" >/dev/null
  [[ ! -e "$fixture/early-pending" && ! -e "$node_root/releases/$version" ]]
  TEST_RELEASE_PREFIX="$node_root" bash "$fixture/update" --yes --allow-unsigned --local "$media/$asset"
  [[ "$(readlink -e "$node_root/current")" == "$node_root/releases/$version" ]]
  [[ "$(readlink -e "$node_root/previous")" == "$node_root/releases/$active_version" ]]
  [[ "$(<"$fixture/nft.calls")" == $'-n list table inet lpanel_node\nlist tables inet' ]]

  cp "$fixture/original-config" "$fixture/etc/lpanel.conf"
  cp "$fixture/modern-activator" "$payload/scripts/lpanel-activate"

  mv "$payload/api/python" "$fixture/correct-python"
  pack_media
  for command in install_local update_local; do
    if "$command" --allow-unsigned >"$fixture/local.log" 2>&1; then exit 1; fi
    grep -F 'bundled Python is missing' "$fixture/local.log"
  done
  [[ ! -e "$fixture/log" && ! -e "$fixture/panel-packages" && ! -e "$fixture/install" ]]
  cmp "$fixture/original-config" "$fixture/etc/lpanel.conf"
  mv "$fixture/correct-python" "$payload/api/python"

  mv -- "$payload/api/wheels" "$fixture/correct-wheels"
  mkdir "$payload/api/wheels"
  for wheels in empty missing-dependency; do
    if [[ "$wheels" == missing-dependency ]]; then
      cp "$fixture/correct-wheels"/lpanel-*.whl "$payload/api/wheels/"
    fi
    pack_media
    for command in install_local update_local; do
      if "$command" --allow-unsigned >"$fixture/local.log" 2>&1; then exit 1; fi
      grep -F 'invalid local ' "$fixture/local.log"
    done
    [[ ! -e "$fixture/log" && ! -e "$fixture/panel-packages" && ! -e "$fixture/install" ]]
    cmp "$fixture/original-config" "$fixture/etc/lpanel.conf"
    [[ "$(readlink -e "$update_root/current")" == "$active" ]]
  done
  rm -r -- "$payload/api/wheels"
  mv -- "$fixture/correct-wheels" "$payload/api/wheels"

  # Emulate media from an older builder that published permissive modes.
  chmod 0777 "$payload/bin"
  chmod 6777 "$payload/scripts/lpanel-activate"
  pack_media --numeric-owner --owner=1234 --group=1234
  cp "$media/SHA256SUMS" "$fixture/valid-sums"
  printf 'trusted key\n' >"$fixture/etc/release.pub"
  printf 'valid signature\n' >"$media/SHA256SUMS.minisig"
  umask 000
  if TEST_FAIL_POSTFIX_ROLLBACK=1 update_local >"$fixture/local.log" 2>&1; then exit 1; fi
  recovery_tool="$(readlink -e "$update_root/state/transactions/system-postfix.candidate")"
  [[ -x "$recovery_tool" && "$recovery_tool" == "$update_root/releases/"*/scripts/lpanel-system ]]
  [[ "$(readlink -e "$update_root/current")" == "$active" && ! -L "$update_root/releases/.pending-update" ]]
  grep -F "Use $recovery_tool update-postfix-queue." "$fixture/local.log"
  jq -e '.state == "rollback_failed"' "$fixture/var/update-status.json" >/dev/null
  rm -- "$update_root/state/transactions/"system-postfix.{restart,candidate}
  rm -r -- "${recovery_tool%/scripts/lpanel-system}"
  if TEST_FAIL_SNAPSHOT=1 update_local >"$fixture/local.log" 2>&1; then exit 1; fi
  jq -e '.state == "blocked" and .message == "could not snapshot the current systemd units"' \
    "$fixture/var/update-status.json" >/dev/null
  [[ ! -e "$fixture/early-pending" && ! -L "$update_root/releases/.pending-update" ]]
  if TEST_FAIL_BACKUP=1 update_local >"$fixture/local.log" 2>&1; then exit 1; fi
  jq -e '.state == "blocked" and .message == "could not back up the panel database"' \
    "$fixture/var/update-status.json" >/dev/null
  [[ ! -e "$fixture/early-pending" && ! -L "$update_root/releases/.pending-update" ]]
  [[ -z "$(find "$update_root/releases" -name '.update.*' -print -quit)" ]]
  for attempt in 1 2 3; do
    if TEST_FAIL_ACTIVATION=1 update_local --version "$version" >"$fixture/local.log" 2>&1; then
      echo "Local update attempt $attempt succeeded despite the injected service failure" >&2
      exit 1
    fi
    grep -F 'failed and was rolled back' "$fixture/local.log"
    failed="$(cat "$fixture/failed-candidate")"
    [[ "$failed" != "$active" && "$failed" != "$previous" && ! -e "$failed" ]]
    [[ "$(readlink -e "$update_root/current")" == "$active" && "$(readlink -e "$update_root/previous")" == "$previous" ]]
    grep -Fxq 'active build' "$active/identity"
    grep -Fxq 'original rollback build' "$previous/identity"
    cmp "$marker" "$fixture/original-marker"
    cmp "${marker%/*}/panel-previous.db" "$fixture/original-backup"
    [[ "$(find "${marker%/*}" -name 'panel-*.db' -printf '%f\n')" == panel-previous.db ]]
    [[ "$(wc -l <"$fixture/db-directory-syncs")" -eq "$attempt" ]]
    [[ -z "$(find "$update_root/releases" -name '.update.*' -o -name '.pending-update')" ]]
    jq -e --arg version "$active_version" '.state == "rolled_back" and .current == $version' "$fixture/var/update-status.json" >/dev/null
  done

  update_local --version "$version"
  [[ "$(readlink -e "$update_root/previous")" == "$active" ]]
  install_local --version "$version"

  first_build="$(readlink -e "$update_root/current")"
  printf 'same-version rebuild\n' >"$payload/identity"
  pack_media
  cp "$media/SHA256SUMS" "$fixture/valid-sums"
  update_local
  [[ "$(readlink -e "$update_root/current")" != "$first_build" ]]
  [[ "$(readlink -e "$update_root/previous")" == "$first_build" && ! -e "$first_build/identity" ]]
  grep -Fxq 'same-version rebuild' "$update_root/current/identity"
)
[[ "$(cat "$fixture/install/current/VERSION")" == "$version" ]]
[[ -f "$fixture/cloudflare-refresh-queued" ]]
[[ "$(cat "$update_root/current/VERSION")" == "$version" ]]
[[ -s "$fixture/install/panel.db" && ! -e "$UV_PYTHON_INSTALL_DIR" ]]
installed="$(readlink -e "$fixture/install/current")"
assert_release_permissions "$installed"
assert_release_permissions "$(readlink -e "$update_root/current")"
[[ "$("$installed/venv/bin/python" -Ic 'import sys; print(sys.base_prefix)')" == "$installed/api/python" ]]
jq -e --arg version "$version" '.state == "updated" and .current == $version' "$fixture/var/update-status.json" >/dev/null
[[ ! -e "$fixture/unexpected-network" && ! -e "$fixture/unexpected-user-change" && ! -e "$fixture/unexpected-package-query" ]]
printf 'Local release install and update tests passed\n'
