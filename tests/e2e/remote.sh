#!/usr/bin/env bash
# Stage a committed checkout and one test release bundle on a disposable VM.
set -Eeuo pipefail
umask 077

usage() { echo "Usage: $0 HOST [BUNDLE_DIR] [--allow-unsigned]"; }
die() { echo "remote e2e: $*" >&2; exit 1; }

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
case "${1:-}" in
  -h|--help) usage; exit 0 ;;
  "") usage >&2; exit 1 ;;
esac
host="$1"
shift
[[ "$host" =~ ^[A-Za-z0-9][A-Za-z0-9.-]*$ ]] || die "use a DNS name, IPv4 address, or SSH alias"
bundle="" unsigned=()
while (( $# )); do
  case "$1" in
    --allow-unsigned) unsigned=(--allow-unsigned) ;;
    -*) die "unknown option: $1" ;;
    *) [[ -z "$bundle" ]] || die "pass only one bundle directory"; bundle="$1" ;;
  esac
  shift
done
bundle="$(realpath -e -- "${bundle:-$root/dist/e2e}")"
identity="$HOME/.ssh/lpanel_e2e_vm"
[[ -r "$identity" ]] || die "missing SSH identity $identity"
[[ -f "$bundle/SHA256SUMS" ]] || die "missing bundle SHA256SUMS"
files=("$bundle/SHA256SUMS")
if [[ -f "$bundle/SHA256SUMS.minisig" ]]; then
  files+=("$bundle/SHA256SUMS.minisig")
  [[ -f "$bundle/release.pub" && -f "$bundle/portal-signing.pem" ]] ||
    die "signed media needs release.pub and portal-signing.pem"
else
  (( ${#unsigned[@]} > 0 )) || die "missing bundle SHA256SUMS.minisig"
fi
for sidecar in release.pub portal-signing.pem; do
  if [[ -f "$bundle/$sidecar" ]]; then files+=("$bundle/$sidecar"); fi
done

shopt -s nullglob
archives=("$bundle"/lpanel-*-linux-*.tar.gz)
[[ ${#archives[@]} == 3 ]] || die "expected three release archives in $bundle"
assets=()
arch=""
for archive in "${archives[@]}"; do
  asset="${archive##*/}"
  [[ "$asset" =~ ^lpanel-[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?-linux-(amd64|arm64)\.tar\.gz$ ]] ||
    die "unexpected archive name: $asset"
  [[ -z "$arch" || "$arch" == "${BASH_REMATCH[2]}" ]] || die "bundle has mixed architectures"
  arch="${BASH_REMATCH[2]}"
  assets+=("$asset")
done
mapfile -t assets < <(printf '%s\n' "${assets[@]}" | sort -V)

options=(-i "$identity" -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=15
         -o ServerAliveInterval=30 -o ServerAliveCountMax=6)
destination="root@$host"
# Fail before uploading if the disposable VM marker is absent.
ssh "${options[@]}" "$destination" test -f /etc/lpanel-e2e-disposable ||
  die "could not find /etc/lpanel-e2e-disposable on $host"
remote="$(ssh "${options[@]}" "$destination" mktemp -d /root/lpanel-e2e.XXXXXXXX)"
[[ "$remote" =~ ^/root/lpanel-e2e\.[A-Za-z0-9]{8}$ ]] || die "unexpected remote staging path"
ssh "${options[@]}" "$destination" mkdir "$remote/checkout" "$remote/media"
git -C "$root" archive HEAD | ssh "${options[@]}" "$destination" tar -xf - -C "$remote/checkout"
scp "${options[@]}" "${files[@]}" "${archives[@]}" "$destination:$remote/media/"

mkdir -p -- "$root/dist"
logs="$(mktemp -d "$root/dist/e2e-logs.XXXXXXXX")"
printf 'VM workspace: %s:%s\nLocal logs: %s\n' "$destination" "$remote" "$logs"
status=0
ssh "${options[@]}" "$destination" bash "$remote/checkout/tests/e2e/run.sh" \
  --log-dir "$remote/logs" "${unsigned[@]}" \
  "$remote/media/${assets[0]}" "$remote/media/${assets[1]}" "$remote/media/${assets[2]}" \
  2>&1 | tee "$logs/run.log" || status=$?

if ! scp "${options[@]}" -r "$destination:$remote/logs" "$logs/"; then
  printf 'Could not retrieve VM logs from %s:%s/logs\n' "$destination" "$remote" >&2
  if (( status == 0 )); then status=1; fi
fi
exit "$status"
