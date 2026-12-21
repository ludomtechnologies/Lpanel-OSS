#!/usr/bin/env bash
# Build one release tarball:  scripts/build-release.sh VERSION ARCH [--check-activation]
#   VERSION  semver without the leading v (e.g. 1.4.0 or 1.5.0-beta.1)
#   ARCH     amd64 | arm64 (must match the machine you build on)
#   --check-activation  required for publishing; smoke-test the packaged DB migration
#
# Env:
#   WEB_DIST     path to a prebuilt web/dist (with panel/ and landing/). If unset, the web app is built here.
#   CARGO_TARGET_DIR  Cargo output directory, relative to agent/ if it is not absolute.
#   PYTHON       if set, must match the pinned CPython version or its minor version
#
# Output: dist/lpanel-VERSION-linux-ARCH.tar.gz
set -Eeuo pipefail
umask 022

usage="usage: build-release.sh VERSION ARCH [--check-activation]"
VERSION="${1:?$usage}"
ARCH="${2:?$usage}"
CHECK_ACTIVATION="${3:-}"
if [[ $# -gt 3 || ( $# -eq 3 && "$CHECK_ACTIVATION" != --check-activation ) ]]; then
  echo "$usage" >&2
  exit 1
fi
case "${PYTHON:-3.12}" in
  3.12|3.12.16) PYTHON=3.12.16 ;;
  *) echo "this release builder pins CPython 3.12.16" >&2; exit 1 ;;
esac
PYTHON_BUILD=20261124
UV_RELEASE=0.9.21

[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] || { echo "VERSION must be semver without 'v'" >&2; exit 1; }
# Digests from the pinned Astral python-build-standalone release.
case "$ARCH" in
  amd64)
    TRIPLE=x86_64-unknown-linux-musl
    UV_SHA256=7abc29b3a06a99fb23564400fe884f5798a1786dc2ca05b6e0f70c53de748ab2
    PYTHON_SHA256=7e1adaea26c959d13aa1120be1ae62a1ea1bb52adcb382679fffe9217e22adff ;;
  arm64)
    TRIPLE=aarch64-unknown-linux-musl
    UV_SHA256=03a49fb609888032dbc3be9fd114b50fc9bce8b73b3df319746ae08d1fbdea83
    PYTHON_SHA256=518e24b37e356775d82d5609cd9d48e27e211381a39ae416381ba696bf76c25c ;;
  *) echo "ARCH must be amd64 or arm64" >&2; exit 1 ;;
esac
case "$(uname -m)" in
  x86_64)  [[ "$ARCH" == amd64 ]] || { echo "build arm64 on an arm64 machine" >&2; exit 1; } ;;
  aarch64) [[ "$ARCH" == arm64 ]] || { echo "build amd64 on an amd64 machine" >&2; exit 1; } ;;
esac

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
NAME="lpanel-$VERSION-linux-$ARCH"
STAGE="$ROOT/dist/$NAME"
ARCHIVE="$STAGE.tar.gz"
rm -f -- "$ARCHIVE"
rm -rf "$STAGE"; mkdir -p "$STAGE"/{bin,api/wheels,web}
step() { printf '\n== %s\n' "$*"; }

step "agent + node agent ($TRIPLE)"
cargo_target="${CARGO_TARGET_DIR:-target}"
[[ "$cargo_target" == /* ]] || cargo_target="$ROOT/agent/$cargo_target"
( cd "$ROOT/agent" && cargo build --release --locked --workspace --target "$TRIPLE" --target-dir "$cargo_target" )
install -m 0755 "$cargo_target/$TRIPLE/release/lpanel-agent" "$STAGE/bin/lpanel-agent"
install -m 0755 "$cargo_target/$TRIPLE/release/lpanel-node"  "$STAGE/bin/lpanel-node"

step "uv ($UV_RELEASE)"
UV_ASSET="uv-$TRIPLE.tar.gz"
UV_BASE="https://github.com/astral-sh/uv/releases/download/$UV_RELEASE"
TMP="$(mktemp -d)"
archive_tmp=""
trap 'rm -rf -- "$TMP"; if [[ -n "$archive_tmp" ]]; then rm -f -- "$archive_tmp"; fi' EXIT
curl -fsSL -o "$TMP/$UV_ASSET" "$UV_BASE/$UV_ASSET"
if ! (cd "$TMP" && sha256sum -c --quiet - <<<"$UV_SHA256  $UV_ASSET"); then
  echo "bundled uv checksum mismatch" >&2
  exit 1
fi
tar -xzf "$TMP/$UV_ASSET" -C "$TMP"
install -m 0755 "$TMP/uv-$TRIPLE/uv" "$STAGE/bin/uv"

step "bundled Python ($PYTHON)"
PYTHON_ASSET="cpython-$PYTHON+$PYTHON_BUILD-${TRIPLE%-musl}-gnu-install_only_stripped.tar.gz"
curl -fsSL -o "$TMP/$PYTHON_ASSET" \
  "https://github.com/astral-sh/python-build-standalone/releases/download/$PYTHON_BUILD/$PYTHON_ASSET"
if ! (cd "$TMP" && sha256sum -c --quiet - <<<"$PYTHON_SHA256  $PYTHON_ASSET"); then
  echo "bundled CPython checksum mismatch" >&2
  exit 1
fi
mkdir "$STAGE/api/python"
tar -xzf "$TMP/$PYTHON_ASSET" -C "$STAGE/api/python" --strip-components=1
BUNDLED_PYTHON="$STAGE/api/python/bin/python3"
[[ -s "$BUNDLED_PYTHON" && -x "$BUNDLED_PYTHON" ]]

step "api wheels (Python $PYTHON)"
BUILD_PYTHON="$TMP/build-venv/bin/python"
( cd "$ROOT/api"
  uv export --quiet --locked --only-group release --no-emit-project -o "$TMP/build-requirements.txt"
  uv export --quiet --locked --no-dev --no-emit-project -o "$TMP/requirements.txt"
  uv venv --offline --no-config --no-python-downloads --python "$BUNDLED_PYTHON" "$TMP/build-venv"
  uv pip sync --python "$BUILD_PYTHON" --no-cache --only-binary=:all: --require-hashes \
    "$TMP/build-requirements.txt"
  uv build --wheel --offline --no-build-isolation --python "$BUILD_PYTHON" --out-dir "$STAGE/api/wheels" )
"$BUILD_PYTHON" -Im pip --isolated download --quiet --no-cache-dir --only-binary=:all: --require-hashes \
    -r "$TMP/requirements.txt" -d "$STAGE/api/wheels"
printf '%s\n' "$PYTHON" >"$STAGE/api/PYTHON_VERSION"
find "$STAGE/api/wheels" -mindepth 1 -maxdepth 1 -name 'lpanel-*' -print -quit | grep -q . || { echo "project wheel 'lpanel' missing — check api/pyproject.toml name" >&2; exit 1; }

if [[ "$CHECK_ACTIVATION" == --check-activation ]]; then
  step "panel activation smoke test (lpanel db migrate)"
  "$STAGE/bin/uv" venv --offline --no-config --no-python-downloads --python "$BUNDLED_PYTHON" "$TMP/activation-venv"
  "$STAGE/bin/uv" pip install --python "$TMP/activation-venv/bin/python" --offline --no-cache \
    --no-index --find-links "$STAGE/api/wheels" --only-binary=:all: lpanel
  db="$TMP/panel.db"
  cli="$TMP/activation-venv/bin/lpanel"
  head="$(LPANEL_DB_URL="sqlite:///$db" "$cli" db heads)"
  [[ -n "$head" ]]
  for pass in first repeat; do
    LPANEL_DB_URL="sqlite:///$db" "$cli" db migrate
    [[ -s "$db" ]] || { echo "lpanel db migrate did not create a database" >&2; exit 1; }
    "$TMP/activation-venv/bin/python" -I - "$db" "$head" "$pass" <<'PY'
from contextlib import closing
from pathlib import Path
import sqlite3
import sys

path, head, migration_pass = sys.argv[1:]
try:
    with closing(sqlite3.connect(Path(path).as_uri() + "?mode=ro", uri=True)) as db:
        revision = db.execute("SELECT version_num FROM alembic_version").fetchall()
        integrity = db.execute("PRAGMA quick_check").fetchall()
    if revision != [(head,)] or integrity != [("ok",)]:
        raise ValueError(f"expected Alembic revision {head}, found {revision!r}")
except (sqlite3.Error, ValueError) as error:
    sys.exit(f"Invalid SQLite database after the {migration_pass} migration: {error}")
PY
  done
fi

step "web"
if [[ -z "${WEB_DIST:-}" ]]; then
  ( cd "$ROOT/web" && npm ci && npm run build )
  WEB_DIST="$ROOT/web/dist"
fi
for app in admin panel landing; do
  [[ -f "$WEB_DIST/$app/index.html" ]] || { echo "missing $WEB_DIST/$app/index.html" >&2; exit 1; }
  cp -a "$WEB_DIST/$app" "$STAGE/web/$app"
done

step "scripts + packaging"
for unit in lpanel-cloudflare-ips.service lpanel-cloudflare-ips.timer; do
  [[ -f "$ROOT/packaging/systemd/panel/$unit" ]] || { echo "missing Cloudflare unit $unit" >&2; exit 1; }
done
if grep -Eq '^Wants=.*\blpanel-terminal\.socket\b' "$ROOT/packaging/systemd/panel/lpanel-api.service"; then
  for unit in lpanel-terminal.socket lpanel-terminal@.service lpanel-terminal.slice; do
    [[ -s "$ROOT/packaging/systemd/panel/$unit" ]] || { echo "missing web terminal unit $unit" >&2; exit 1; }
  done
fi
cp -a "$ROOT/scripts" "$STAGE/scripts"
rm -f "$STAGE/scripts/build-release.sh"
chmod 0755 "$STAGE/scripts/"lpanel-*
[[ -x "$STAGE/scripts/lpanel-author-install" && -x "$STAGE/scripts/lpanel-author-update" &&
   -s "$STAGE/scripts/lpanel-author-common" ]]
[[ -f "$ROOT/packaging/mail-spam-policy-v1" ]] || { echo "missing mail spam policy capability" >&2; exit 1; }
[[ -f "$ROOT/packaging/mail-filters-v1" ]] || { echo "missing mailbox filters capability" >&2; exit 1; }
[[ -f "$ROOT/packaging/mail-lists-split-v1" ]] || { echo "missing mailing list and split delivery capability" >&2; exit 1; }
[[ -f "$ROOT/packaging/mail-submission-v1" ]] || { echo "missing SMTP submission capability" >&2; exit 1; }
cp -a "$ROOT/packaging" "$STAGE/packaging"
cp "$ROOT/install.sh" "$ROOT/uninstall.sh" "$STAGE/"
[[ -f "$ROOT/LICENSE" ]] && cp "$ROOT/LICENSE" "$STAGE/"
printf '%s\n' "$VERSION" >"$STAGE/VERSION"

step "tarball"
EPOCH="${SOURCE_DATE_EPOCH:-$(git -C "$ROOT" log -1 --format=%ct 2>/dev/null || date +%s)}"
archive_tmp="$(mktemp "$ROOT/dist/.$NAME.tar.gz.XXXXXX")"
tar --sort=name --owner=0 --group=0 --numeric-owner --mode='u-s,g-s,o-t,go=rX' --mtime="@$EPOCH" \
    -C "$ROOT/dist" -czf "$archive_tmp" "$NAME"
chmod 0644 "$archive_tmp"
mv -T -- "$archive_tmp" "$ARCHIVE"
archive_tmp=""
rm -rf "$STAGE"
ls -lh "$ARCHIVE"
