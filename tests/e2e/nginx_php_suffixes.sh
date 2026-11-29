#!/usr/bin/env bash
# Serve the vhost verified by the Rust snapshot test using a local nginx binary.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
snapshot="$root/agent/crates/agent/src/templates/snapshots/lpanel_agent__templates__tests__nginx_http_only.snap"
nginx_bin="${NGINX_BIN:-nginx}"
test_tmp="$(mktemp -d /tmp/lpanel-nginx-test.XXXXXX)"
cleanup() {
  if [[ -n "${nginx_pid:-}" ]]; then
    kill "$nginx_pid" 2>/dev/null || true
    wait "$nginx_pid" 2>/dev/null || true
  fi
  rm -rf -- "$test_tmp"
}
trap cleanup EXIT

chmod 0755 "$test_tmp"
mkdir -p "$test_tmp/public_html" "$test_tmp/acme/.well-known/acme-challenge"
sed -n '/^# managed-by: lpanel$/,$p' "$snapshot" | sed \
  -e "s|^    listen 80;|    listen unix:$test_tmp/http.sock;|" \
  -e '/^    listen \[::\]:80;$/d' \
  -e "s|/home/alice/web/example.com/public_html|$test_tmp/public_html|" \
  -e "s|/var/log/nginx/domains/|$test_tmp/|" \
  -e "s|/var/lib/lpanel/acme|$test_tmp/acme|" \
  -e "s|/run/php/lp-alice.sock|$test_tmp/unused-fpm.sock|" >"$test_tmp/site.conf"
printf '%s\n' 'fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;' >"$test_tmp/fastcgi.conf"
cat >"$test_tmp/nginx.conf" <<EOF
daemon off;
pid nginx.pid;
events {}
http {
    client_body_temp_path client_body;
    proxy_temp_path proxy;
    fastcgi_temp_path fastcgi;
    uwsgi_temp_path uwsgi;
    scgi_temp_path scgi;
    include site.conf;
}
EOF

suffixes=(php phtml phar phps pht phtm php5 PHTML PhAr)
for suffix in "${suffixes[@]}"; do
  printf 'private source fixture\n' >"$test_tmp/public_html/example.$suffix"
done
printf 'public fixture\n' >"$test_tmp/public_html/ok.txt"
printf 'acme fixture\n' >"$test_tmp/acme/.well-known/acme-challenge/token"
"$nginx_bin" -e stderr -p "$test_tmp/" -c nginx.conf -t -q
"$nginx_bin" -e stderr -p "$test_tmp/" -c nginx.conf &
nginx_pid=$!
request() {
  curl --silent --show-error --max-time 3 --unix-socket "$test_tmp/http.sock" "http://example.com$1" "${@:2}"
}
for _ in {1..50}; do
  [[ ! -S "$test_tmp/http.sock" ]] || break
  sleep 0.02
done
[[ "$(request /ok.txt)" == 'public fixture' ]]
[[ "$(request /.well-known/acme-challenge/token)" == 'acme fixture' ]]
for suffix in "${suffixes[@]:1}"; do
  [[ "$(request "/example.$suffix" -o /dev/null -w '%{http_code}')" == 404 ]]
done
# A missing FastCGI socket makes PHP return 502, proving the file was routed.
[[ "$(request /example.php -o /dev/null -w '%{http_code}')" == 502 ]]
printf 'nginx PHP suffix, static file and ACME tests passed\n'
