#!/usr/bin/env bash
# Build one release tarball:  scripts/build-release.sh VERSION ARCH
#   VERSION  semver without the leading v (e.g. 1.4.0 or 1.5.0-beta.1)
#   ARCH     amd64 | arm64 (must match the machine you build on)
#
# Env:
#   WEB_DIST     path to a prebuilt web/dist (with panel/ and landing/). If unset, the web app is built here.
#   PYTHON       Python version bundled into the venv on servers (default 3.12)
#   UV_RELEASE   uv release to bundle (default: latest)
#
# Output: dist/lpanel-VERSION-linux-ARCH.tar.gz
set -Eeuo pipefail

VERSION="${1:?usage: build-release.sh VERSION ARCH}"
ARCH="${2:?usage: build-release.sh VERSION ARCH}"
PYTHON="${PYTHON:-3.12}"
UV_RELEASE="${UV_RELEASE:-latest}"

[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] || { echo "VERSION must be semver without 'v'" >&2; exit 1; }
case "$ARCH" in
  amd64) TRIPLE=x86_64-unknown-linux-musl ;;
  arm64) TRIPLE=aarch64-unknown-linux-musl ;;
  *) echo "ARCH must be amd64 or arm64" >&2; exit 1 ;;
esac
case "$(uname -m)" in
  x86_64)  [[ "$ARCH" == amd64 ]] || { echo "build arm64 on an arm64 machine" >&2; exit 1; } ;;
  aarch64) [[ "$ARCH" == arm64 ]] || { echo "build amd64 on an amd64 machine" >&2; exit 1; } ;;
esac

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
NAME="lpanel-$VERSION-linux-$ARCH"
STAGE="$ROOT/dist/$NAME"
rm -rf "$STAGE"; mkdir -p "$STAGE"/{bin,api/wheels,web}
step() { printf '\n== %s\n' "$*"; }

step "agent + node agent ($TRIPLE)"
( cd "$ROOT/agent" && cargo build --release --locked --workspace --target "$TRIPLE" )
install -m 0755 "$ROOT/agent/target/$TRIPLE/release/lpanel-agent" "$STAGE/bin/lpanel-agent"
install -m 0755 "$ROOT/agent/target/$TRIPLE/release/lpanel-node"  "$STAGE/bin/lpanel-node"

step "uv ($UV_RELEASE)"
UV_ASSET="uv-$TRIPLE.tar.gz"
if [[ "$UV_RELEASE" == latest ]]; then UV_BASE="https://github.com/astral-sh/uv/releases/latest/download"
else UV_BASE="https://github.com/astral-sh/uv/releases/download/$UV_RELEASE"; fi
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
curl -fsSL -o "$TMP/$UV_ASSET" "$UV_BASE/$UV_ASSET"
curl -fsSL -o "$TMP/$UV_ASSET.sha256" "$UV_BASE/$UV_ASSET.sha256"
( cd "$TMP" && sha256sum -c "$UV_ASSET.sha256" )
tar -xzf "$TMP/$UV_ASSET" -C "$TMP"
install -m 0755 "$TMP/uv-$TRIPLE/uv" "$STAGE/bin/uv"

step "api wheels (Python $PYTHON)"
( cd "$ROOT/api"
  uv build --wheel --out-dir "$STAGE/api/wheels"
  uv export --frozen --no-dev --no-emit-project --no-hashes -o "$TMP/requirements.txt" )
if grep -qvE '^\s*(#|$)' "$TMP/requirements.txt"; then
  uvx --python "$PYTHON" pip download --quiet --only-binary=:all: \
      -r "$TMP/requirements.txt" -d "$STAGE/api/wheels"
fi
printf '%s\n' "$PYTHON" >"$STAGE/api/PYTHON_VERSION"
find "$STAGE/api/wheels" -mindepth 1 -maxdepth 1 -name 'lpanel-*' -print -quit | grep -q . || { echo "project wheel 'lpanel' missing — check api/pyproject.toml name" >&2; exit 1; }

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
cp -a "$ROOT/scripts" "$STAGE/scripts"
rm -f "$STAGE/scripts/build-release.sh"
chmod 0755 "$STAGE/scripts/"lpanel-*
cp -a "$ROOT/packaging" "$STAGE/packaging"
cp "$ROOT/install.sh" "$STAGE/install.sh"
[[ -f "$ROOT/LICENSE" ]] && cp "$ROOT/LICENSE" "$STAGE/"
printf '%s\n' "$VERSION" >"$STAGE/VERSION"

step "tarball"
EPOCH="${SOURCE_DATE_EPOCH:-$(git -C "$ROOT" log -1 --format=%ct 2>/dev/null || date +%s)}"
tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$EPOCH" \
    -C "$ROOT/dist" -czf "$ROOT/dist/$NAME.tar.gz" "$NAME"
rm -rf "$STAGE"
ls -lh "$ROOT/dist/$NAME.tar.gz"
