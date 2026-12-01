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
export WEB_DIST="$repo/web/dist"
mkdir -p "$repo"/{scripts,agent,api,packaging/systemd/panel} "$WEB_DIST"/{admin,panel,landing}
cp "$ROOT/scripts/build-release.sh" "$repo/scripts/"
touch "$repo/install.sh" "$repo/packaging/systemd/panel/"lpanel-cloudflare-ips.{service,timer}
cp "$ROOT/uninstall.sh" "$repo/"
touch "$repo/scripts/lpanel-test" "$WEB_DIST/"{admin,panel,landing}/index.html

mkdir -p "$fixture/uv-$triple" "$fixture/wheel-index"
real_uv="$(type -P uv)"
export real_uv
cp "$real_uv" "$fixture/uv-$triple/uv"
( cd "$fixture"
  tar -czf "uv-$triple.tar.gz" "uv-$triple"
  sha256sum "uv-$triple.tar.gz" >"uv-$triple.tar.gz.sha256" )

wheel=lpanel_test_dep-1.0-py3-none-any.whl
wheel_path="$fixture/wheel-index/$wheel"
backend_path="$fixture/wheel-index/lpanel_test_backend-1.0-py3-none-any.whl"
"$("$real_uv" python find --managed-python 3.12)" - "$fixture" <<'PY'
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
    assert sys.argv[1:] == ["db", "migrate"]
    mode = os.environ.get("test_migration")
    if mode == "missing":
        sys.exit("No such command 'db'")
    if mode == "noop":
        return
    db = Path(os.environ["LPANEL_DB_URL"].removeprefix("sqlite:///"))
    if mode == "rerun-fails" and db.exists():
        sys.exit("migration failed on existing database")
    with sqlite3.connect(db) as conn:
        conn.execute("CREATE TABLE IF NOT EXISTS version (id INTEGER PRIMARY KEY)")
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

# Substitute the Rust build, uv download and lock exports. Build and install from local wheels.
cargo() {
  local target_dir="target/${!#}/release"
  mkdir -p "$target_dir"
  touch "$target_dir/"{lpanel-agent,lpanel-node}
}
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
export -f cargo curl uv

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

bash "$repo/scripts/build-release.sh" 0.0.1 "$arch"
name="lpanel-0.0.1-linux-$arch"
tar -xOf "$repo/dist/$name.tar.gz" "$name/api/wheels/$wheel" | cmp "$wheel_path" -
tar -xOf "$repo/dist/$name.tar.gz" "$name/uninstall.sh" | cmp "$ROOT/uninstall.sh" -

test_migration=missing assert_rejected 0.0.1-missing-migration "No such command 'db'" --check-activation
test_migration=noop assert_rejected 0.0.1-noop-migration 'did not create a database' --check-activation
test_migration=rerun-fails assert_rejected 0.0.1-rerun-migration 'migration failed on existing database' --check-activation
bash "$repo/scripts/build-release.sh" 0.0.1-activatable "$arch" --check-activation
[[ -s "$repo/dist/lpanel-0.0.1-activatable-linux-$arch.tar.gz" ]]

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
