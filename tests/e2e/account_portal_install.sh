#!/usr/bin/env bash
# Run on a fresh disposable Debian/Ubuntu VM with systemd.
set -Eeuo pipefail
umask 077

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
archive="$(realpath "${1:?Pass an Lpanel release tarball built for this VM}")"
python="$root/api/.venv/bin/python"
port="${LPANEL_TEST_PORT:-8443}"
[[ $EUID == 0 && -d /run/systemd/system && ! -e /etc/lpanel/lpanel.conf ]] || {
  echo "Run as root on a fresh systemd VM" >&2
  exit 1
}
[[ -x "$python" && -f "$archive" ]] || {
  echo "Prepare the API dev environment and pass an existing release tarball" >&2
  exit 1
}

work="$(mktemp -d /tmp/lpanel-portal-test.XXXXXX)"
cleanup() {
  if [[ -n "${portal_pid:-}" ]]; then
    kill "$portal_pid" 2>/dev/null || true
    wait "$portal_pid" 2>/dev/null || true
  fi
  rm -rf -- "$work"
}
trap cleanup EXIT

asset="$(basename "$archive")"
case "$(uname -m)" in
  x86_64) arch=amd64 ;;
  aarch64) arch=arm64 ;;
  *) echo "Unsupported VM architecture" >&2; exit 1 ;;
esac
pattern="^lpanel-([0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?)-linux-$arch\.tar\.gz$"
[[ "$asset" =~ $pattern ]] || { echo "Unexpected release archive name" >&2; exit 1; }
version="${BASH_REMATCH[1]}"
release="${asset%.tar.gz}"
tar -xzf "$archive" -C "$work" --no-same-owner
stage="$work/$release"
[[ "$(cat "$stage/VERSION")" == "$version" ]]
key_dir="$stage/packaging/license-keys"
mkdir -p "$key_dir"

openssl req -x509 -newkey rsa:2048 -noenc -days 1 \
  -subj '/CN=localhost' -addext 'subjectAltName=IP:127.0.0.1' \
  -keyout "$work/tls.key" -out "$work/tls.pem" 2>"$work/openssl.log"
account_url="https://127.0.0.1:$port"
"$python" "$root/tests/fakes/account_portal.py" --port "$port" \
  --ssl-certfile "$work/tls.pem" --ssl-keyfile "$work/tls.key" \
  --public-key "$key_dir/test-portal.pem" >"$work/portal.log" 2>&1 &
portal_pid=$!

cat /etc/ssl/certs/ca-certificates.crt "$work/tls.pem" >"$work/ca.pem"
export CURL_CA_BUNDLE="$work/ca.pem"
export NO_PROXY="${NO_PROXY:+$NO_PROXY,}127.0.0.1"
ready=0
for _ in {1..50}; do
  if [[ -s "$key_dir/test-portal.pem" ]] && \
    curl -fsS --max-time 1 "$account_url/openapi.json" >/dev/null 2>&1; then
    ready=1
    break
  fi
  kill -0 "$portal_pid" 2>/dev/null || break
  sleep 0.1
done
[[ $ready == 1 ]] || { cat "$work/portal.log" >&2; exit 1; }
chmod 0755 "$key_dir"
chmod 0644 "$key_dir/test-portal.pem"

# Only the temporary test archive carries the ephemeral trust anchor.
tar -czf "$work/$asset" -C "$work" "$release"
(cd "$work" && sha256sum "$asset" >SHA256SUMS)
jq -n --arg tag "v$version" --arg work "$work" --arg asset "$asset" '{
  tag_name: $tag,
  assets: [
    {name: $asset, browser_download_url: ("file://" + $work + "/" + $asset)},
    {name: "SHA256SUMS", browser_download_url: ("file://" + $work + "/SHA256SUMS")}
  ]
}' >"$work/release.json"

# Use local GitHub metadata. The real curl handles TLS activation and downloads.
mkdir "$work/bin"
LPANEL_TEST_CURL="$(type -P curl)"
export LPANEL_TEST_CURL
export LPANEL_TEST_METADATA="$work/release.json"
export LPANEL_TEST_RELEASE_URL="https://api.github.com/repos/lpanel-test/local/releases/tags/v$version"
cat >"$work/bin/curl" <<'BASH'
#!/usr/bin/env bash
if [[ "${!#}" == "$LPANEL_TEST_RELEASE_URL" ]]; then
  exec cat "$LPANEL_TEST_METADATA"
fi
exec "$LPANEL_TEST_CURL" "$@"
BASH
chmod +x "$work/bin/curl"

# This public fixture key is synthetic and has no production entitlement.
PATH="$work/bin:$PATH" bash "$root/install.sh" --role panel --web-stack fpm \
  --account-url "$account_url" --license-key lpk-oi234-56789-abcde-fghjs \
  --admin-domain admin.example.com --panel-domain panel.example.com \
  --mail-host mail.example.com --landing-domain example.com \
  --repo lpanel-test/local --version "$version" --allow-unsigned --yes --skip-ssl --no-auto-update

installed=/opt/lpanel/current
[[ "$(cat "$installed/VERSION")" == "$version" ]]
installed_key="$installed/packaging/license-keys/test-portal.pem"
cmp "$key_dir/test-portal.pem" "$installed_key"
[[ "$(stat -c '%U:%G:%a' /etc/lpanel/license.token)" == root:lpanel:640 ]]
grep -Fxq 'LPANEL_LICENSE_KEY="LPK-01234-56789-ABCDE-FGHJS"' /etc/lpanel/secrets.env
grep -Fxq "LPANEL_ACCOUNT_URL=\"$account_url\"" /etc/lpanel/lpanel.conf
"$python" - "$installed_key" "$account_url" <<'PY'
import hashlib
import json
import sys
import time
from base64 import urlsafe_b64decode
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key


def decode(segment):
    return urlsafe_b64decode(segment + "=" * (-len(segment) % 4))


key = load_pem_public_key(Path(sys.argv[1]).read_bytes())
assert isinstance(key, Ed25519PublicKey)
header, payload, signature = Path("/etc/lpanel/license.token").read_text().strip().split(".")
key.verify(decode(signature), f"{header}.{payload}".encode("ascii"))
assert json.loads(decode(header)) == {"alg": "EdDSA", "kid": "test-portal"}
claims = json.loads(decode(payload))
assert claims["iss"] == sys.argv[2]
conf = Path("/etc/lpanel/lpanel.conf").read_text().splitlines()
fingerprint, = (line.split("=", 1)[1].strip('"') for line in conf if line.startswith("LPANEL_SERVER_FINGERPRINT="))
machine_id = "".join(Path("/etc/machine-id").read_text().split())
assert machine_id
dmi_uuid = Path("/sys/class/dmi/id/product_uuid")
product_uuid = "".join(dmi_uuid.read_text().split()).lower() if dmi_uuid.is_file() else ""
expected_fingerprint = hashlib.sha256(f"lpanel:{machine_id}:{product_uuid}".encode()).hexdigest()
assert claims["fp"] == fingerprint == expected_fingerprint
assert claims["plan"] == "lifetime" and claims["status"] == "active"
assert claims["iat"] <= time.time() < claims["exp"]
assert claims["exp"] - claims["iat"] == 30 * 86400
assert "exp_sub" not in claims
PY
printf 'Installer HTTPS license activation and installed signature verified\n'
