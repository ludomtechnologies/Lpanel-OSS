#!/usr/bin/env bash
set -Eeuo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
export DNS_FIXTURE="$work"
export PATH="$work/bin:$PATH"
mkdir -p "$work/bin" "$work/etc" "$work/log"
sed -e 's|^PREFIX=.*|PREFIX="$DNS_FIXTURE/panel"|' \
    -e 's|^ETC=.*|ETC="$DNS_FIXTURE/etc"|' \
    -e 's|^LOG=.*|LOG="$DNS_FIXTURE/log"|' \
    -e '$d' "$repo/install.sh" >"$work/installer"
cat >>"$work/installer" <<'STUB'
preflight() { :; }
panel_main() {
  PUBLIC_IP="192.0.2.53"
  prepare_authoritative_dns
  mkdir -p "$PREFIX/current/venv/bin"
  ln -sfn "$DNS_FIXTURE/bin/lpanel" "$PREFIX/current/venv/bin/lpanel"
  install_authoritative_dns
  printf '%s\n' "$DNS_INSTALL_SUMMARY"
}
main "$@"
STUB
cat >"$work/bin/apt-get" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
[[ "$*" == "install pdns-server pdns-backend-bind bind9-dnsutils" ]]
printf '%s\n' "$*" >"$DNS_FIXTURE/packages"
STUB
cat >"$work/bin/lpanel" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
[[ "$#" == 4 && "$1 $2 $3" == "dns enable --nameservers" ]]
printf '%s\n' "$4" >"$DNS_FIXTURE/nameservers"
if [[ "${DNS_PROBE_FAIL:-}" == yes ]]; then
  echo "PowerDNS did not respond to a loopback SOA query." >&2
  exit 1
fi
apt-get install pdns-server pdns-backend-bind bind9-dnsutils
printf 'Nameservers %s\nCreate DNS-only A records at the parent provider pointing to 192.0.2.53.\nAllow UDP and TCP port 53.\n' "$4"
STUB
chmod +x "$work/bin/"*

run_fresh() {
  rm -rf -- "$work/panel" "$work/packages" "$work/nameservers"
  bash "$work/installer" --role panel "$@" >"$work/out" 2>"$work/err"
}
run_fresh --panel-domain panel.ludomhost.net
[[ "$(cat "$work/nameservers")" == "ns1.ludomhost.net ns2.ludomhost.net" ]]
grep -Fq 'pdns-server pdns-backend-bind bind9-dnsutils' "$work/packages"
grep -Fq 'DNS-only A records' "$work/out"
grep -Fq 'UDP and TCP port 53' "$work/out"

run_fresh --panel-domain panel.test --dns-nameservers 'ns.example.net ns2.example.net'
[[ "$(cat "$work/nameservers")" == "ns.example.net ns2.example.net" ]]
run_fresh --panel-domain panel.test
[[ ! -e "$work/packages" && ! -e "$work/nameservers" ]]
grep -Fq 'no usable parent domain' "$work/out"
run_fresh --panel-domain panel.example.net --no-dns
[[ ! -e "$work/packages" && ! -e "$work/nameservers" ]]
grep -Fq 'disabled by --no-dns' "$work/out"

export DNS_PROBE_FAIL=yes
run_fresh --panel-domain panel.example.net
grep -Fq 'Authoritative DNS setup failed' "$work/out"
grep -Fq 'PowerDNS did not respond' "$work/log/install.log"
[[ ! -e "$work/packages" ]]
unset DNS_PROBE_FAIL

# Reinstall must leave an existing server's DNS feature in its original state.
printf '%s\n' 'LPANEL_DNS_ENABLED=false' >"$work/etc/lpanel.conf"
rm -f "$work/nameservers"
rm -rf "$work/panel"
bash "$work/installer" --role panel --panel-domain panel.example.net
[[ ! -e "$work/nameservers" ]]
grep -Fxq 'LPANEL_DNS_ENABLED=false' "$work/etc/lpanel.conf"
