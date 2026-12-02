#!/usr/bin/env bash
# Build test media on the development host using the normal release builder.
set -Eeuo pipefail
umask 077

usage() {
  echo "Usage: $0 [--output DIR] [--version MAJOR.MINOR.PATCH]"
}
die() { echo "make-test-releases: $*" >&2; exit 1; }

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
output="$root/dist/e2e"
version=0.9.0
while (( $# )); do
  case "$1" in
    --output|--version)
      [[ -n "${2:-}" && "$2" != --* ]] || die "$1 requires a value"
      if [[ "$1" == --output ]]; then output="$2"; else version="$2"; fi
      shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done
[[ "$version" =~ ^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$ ]] ||
  die "expected a numeric MAJOR.MINOR.PATCH version"
base="${version%.*}"
patch="${version##*.}"
versions=("$version" "$base.$((patch + 1))" "$base.$((patch + 2))")
case "$(uname -m)" in
  x86_64|amd64) arch=amd64 ;;
  aarch64|arm64) arch=arm64 ;;
  *) die "unsupported build architecture" ;;
esac
for tool in minisign openssl python3; do
  command -v "$tool" >/dev/null || die "missing required tool: $tool"
done
output="$(realpath -m -- "$output")"
[[ ! -e "$output" ]] || die "output already exists: $output"
mkdir -p -- "$(dirname -- "$output")"
work="$(mktemp -d "$(dirname -- "$output")/.lpanel-e2e.XXXXXX")"
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/bundle"

# Use a fresh versioned build path to avoid replacing a pre-existing release.
name="lpanel-$version-linux-$arch"
[[ ! -e "$root/dist/$name.tar.gz" && ! -e "$root/dist/$name" ]] ||
  die "dist already contains $name; choose a different --version"
bash "$root/scripts/build-release.sh" "$version" "$arch"
mv -- "$root/dist/$name.tar.gz" "$work/base.tar.gz"
mkdir "$work/release"
tar -xzf "$work/base.tar.gz" --strip-components=1 -C "$work/release"

minisign -G -W -p "$work/bundle/release.pub" -s "$work/release.key"
# Embed the key using the same substitution as the release workflow.
key="$(sed -n '/^RW[A-Za-z0-9+/=]*$/p' "$work/bundle/release.pub")"
[[ "$key" =~ ^RW[A-Za-z0-9+/=]{54}$ ]] || die "invalid generated public key"
sed "s|^LPANEL_PUBKEY=\"\" .*|LPANEL_PUBKEY=\"$key\"|" "$root/install.sh" >"$work/bundle/install.sh"
grep -Fxq "LPANEL_PUBKEY=\"$key\"" "$work/bundle/install.sh" || die "could not embed test release key"
chmod 0700 "$work/bundle/install.sh"
install -m 0755 "$work/bundle/install.sh" "$work/release/install.sh"
openssl genpkey -algorithm ED25519 -out "$work/bundle/portal-signing.pem"
install -m 0644 "$work/bundle/release.pub" "$work/release/packaging/release.pub"
mkdir -p "$work/release/packaging/license-keys"
openssl pkey -in "$work/bundle/portal-signing.pem" -pubout \
  -out "$work/release/packaging/license-keys/test-portal.pem"
chmod 0644 "$work/release/packaging/license-keys/test-portal.pem"

break_health() {
  local wheels=("$1"/api/wheels/lpanel-*.whl)
  [[ ${#wheels[@]} == 1 && -f "${wheels[0]}" ]] || die "expected one Lpanel wheel"
  # Keep the wheel installable and break only its runtime health response.
  python3 - "${wheels[0]}" <<'PY'
import base64
import csv
import hashlib
import io
from pathlib import Path
import sys
from zipfile import ZipFile

wheel = Path(sys.argv[1])
temporary = wheel.with_suffix(".tmp")
module = "lpanel/main.py"
original = b'return {"status": "ok", "version": release_version()}'
broken = b'return {"status": "e2e-broken", "version": release_version()}'
with ZipFile(wheel) as source, ZipFile(temporary, "w") as target:
    code = source.read(module)
    if code.count(original) != 1:
        sys.exit("The wheel no longer has the expected health response.")
    code = code.replace(original, broken)
    digest = base64.urlsafe_b64encode(hashlib.sha256(code).digest()).decode().rstrip("=")
    record, = (name for name in source.namelist() if name.endswith(".dist-info/RECORD"))
    for entry in source.infolist():
        content = source.read(entry)
        if entry.filename == module:
            content = code
        elif entry.filename == record:
            rows = list(csv.reader(io.StringIO(content.decode())))
            row, = (row for row in rows if row[0] == module)
            row[1:] = [f"sha256={digest}", str(len(code))]
            result = io.StringIO(newline="")
            csv.writer(result).writerows(rows)
            content = result.getvalue().encode()
        target.writestr(entry, content)
temporary.replace(wheel)
PY
}

for i in "${!versions[@]}"; do
  release_version="${versions[i]}"
  name="lpanel-$release_version-linux-$arch"
  mv -- "$work/release" "$work/$name"
  printf '%s\n' "$release_version" >"$work/$name/VERSION"
  if [[ $i == 2 ]]; then break_health "$work/$name"; fi
  tar --sort=name --owner=0 --group=0 --numeric-owner --mode='u-s,g-s,o-t,go=rX' \
    -C "$work" -czf "$work/bundle/$name.tar.gz" "$name"
  mv -- "$work/$name" "$work/release"
  assets+=("$name.tar.gz")
done
(
  cd "$work/bundle"
  sha256sum -- "${assets[@]}" install.sh >SHA256SUMS
  minisign -Sm SHA256SUMS -s "$work/release.key" -t "Lpanel disposable VM test releases"
  minisign -Vm SHA256SUMS -p release.pub
  sha256sum -c SHA256SUMS
)
mv -T -- "$work/bundle" "$output"
printf 'Test release bundle: %s\n' "$output"
