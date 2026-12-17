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
  PUBLIC_IP="${DNS_TEST_PUBLIC_IP:-192.0.2.53}"
  prepare_authoritative_dns
  if [[ $FRESH_PANEL -eq 1 ]]; then
    { printf 'LPANEL_PUBLIC_IP="%s"\n' "$PUBLIC_IP"; panel_dns_settings; } >"$ETC/lpanel.conf"
  fi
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
source "$DNS_FIXTURE/etc/lpanel.conf"
printf 'Nameservers %s\nCreate DNS-only A records at the parent provider pointing to %s.\n' "$4" "$LPANEL_PUBLIC_IP"
if [[ -n ${DNS_TEST_LOCAL_IP:-} ]]; then
  printf 'Listening on %s (public %s) - forward UDP/TCP 53 on your router\n' "$DNS_TEST_LOCAL_IP" "$LPANEL_PUBLIC_IP"
else
  printf 'Allow UDP and TCP port 53.\n'
fi
STUB
chmod +x "$work/bin/"*

run_fresh() {
  rm -rf -- "$work/panel" "$work/packages" "$work/nameservers"
  rm -f -- "$work/etc/lpanel.conf"
  bash "$work/installer" --role panel "$@" >"$work/out" 2>"$work/err"
}
run_fresh --panel-domain panel.ludomhost.net
[[ "$(cat "$work/nameservers")" == "ns1.ludomhost.net ns2.ludomhost.net" ]]
grep -Fq 'pdns-server pdns-backend-bind bind9-dnsutils' "$work/packages"
grep -Fq 'DNS-only A records' "$work/out"
grep -Fq 'UDP and TCP port 53' "$work/out"

DNS_TEST_PUBLIC_IP=180.191.125.148 DNS_TEST_LOCAL_IP=100.0.0.9 run_fresh --panel-domain panel.example.net
[[ "$(cat "$work/etc/lpanel.conf")" == $'LPANEL_PUBLIC_IP="180.191.125.148"\nLPANEL_DNS_ENABLED=false' ]]
grep -Fq 'DNS-only A records at the parent provider pointing to 180.191.125.148' "$work/out"
grep -Fxq 'Listening on 100.0.0.9 (public 180.191.125.148) - forward UDP/TCP 53 on your router' "$work/out"

LPANEL_DNS_LISTEN='fd00:0:0:0:0:0:0:53' run_fresh --panel-domain panel.example.net
grep -Fxq 'LPANEL_DNS_LISTEN="fd00::53"' "$work/etc/lpanel.conf"
if LPANEL_DNS_LISTEN='192.0.2.53/24' run_fresh --panel-domain panel.example.net; then
  echo 'Installer accepted an invalid listen address.' >&2
  exit 1
fi
grep -Fq 'LPANEL_DNS_LISTEN must be a usable unicast IP address' "$work/err"
[[ ! -e "$work/etc/lpanel.conf" && ! -e "$work/packages" ]]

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
