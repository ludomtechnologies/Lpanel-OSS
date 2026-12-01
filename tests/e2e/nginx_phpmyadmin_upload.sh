#!/usr/bin/env bash
# Run in a disposable Debian/Ubuntu VM with nginx and libnginx-mod-http-lua.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
test_tmp="$(mktemp -d /tmp/lpanel-pma-test.XXXXXX)"
cleanup() {
  if [[ -n "${nginx_pid:-}" ]]; then
    kill "$nginx_pid" 2>/dev/null || true
    wait "$nginx_pid" 2>/dev/null || true
  fi
  rm -rf -- "$test_tmp"
}
trap cleanup EXIT

# Render the production locations with a stub auth endpoint and FastCGI listener.
# Use one slot and a shorter absolute deadline to keep the test quick.
# shellcheck disable=SC1090
source <(sed -n '/^phpmyadmin_locations() {$/,/^}$/p' "$root/scripts/lpanel-system")
API="unix:$test_tmp/auth.sock" PREFIX="$test_tmp" phpmyadmin_locations 1 | sed \
  -e "s|/opt/lpanel/tools/phpmyadmin/current|$test_tmp/pma|g" \
  -e "s|/run/php/lpanel-pma.sock|$test_tmp/fpm.sock|" \
  -e 's/limit_conn lpanel_pma_conn 12;/limit_conn lpanel_pma_conn 1;/' \
  -e 's/local upload_timeout = 30/local upload_timeout = 2/' >"$test_tmp/pma.conf"
mkdir "$test_tmp/pma"
touch "$test_tmp/pma/index.php"
cp /etc/nginx/fastcgi_params "$test_tmp/fastcgi_params"
ln -s /usr/lib/nginx/modules "$test_tmp/modules"
cat >"$test_tmp/nginx.conf" <<EOF
include /etc/nginx/modules-enabled/*.conf;
daemon off;
master_process off;
pid nginx.pid;
events {}
http {
    client_body_buffer_size 1k;
    client_body_temp_path client_body;
    proxy_temp_path proxy;
    fastcgi_temp_path fastcgi;
    uwsgi_temp_path uwsgi;
    scgi_temp_path scgi;
    limit_req_zone \$binary_remote_addr zone=lpanel_pma_ip_rate:1m rate=5r/s;
    limit_req_zone \$binary_remote_addr zone=lpanel_pma_denied_rate:1m rate=1r/s;
    limit_req_zone \$server_name zone=lpanel_pma_rate:1m rate=20r/s;
    limit_req_zone \$lpanel_pma_user zone=lpanel_pma_user_rate:1m rate=2r/s;
    limit_conn_zone \$binary_remote_addr zone=lpanel_pma_ip_conn:1m;
    limit_conn_zone \$server_name zone=lpanel_pma_conn:1m;
    limit_conn_zone \$lpanel_pma_user zone=lpanel_pma_user_conn:1m;
    map \$pma_entry \$lpanel_pma_filename { default \$realpath_root/\$pma_entry; }
    server {
        listen unix:$test_tmp/auth.sock;
        location = /api/internal/phpmyadmin/session {
            add_header X-Lpanel-Pma-User 1;
            add_header X-Lpanel-Pma-Session stub-session;
            return 200;
        }
    }
    server {
        listen unix:$test_tmp/http.sock;
        server_name panel.example.test;
        include pma.conf;
    }
}
EOF
nginx -e stderr -p "$test_tmp/" -c nginx.conf -t -q
nginx -e stderr -p "$test_tmp/" -c nginx.conf &
nginx_pid=$!
for _ in {1..50}; do
  [[ ! -S "$test_tmp/http.sock" ]] || break
  sleep 0.02
done

python3 -I - "$test_tmp" <<'PY'
import http.client
import select
import socket
import struct
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

directory = Path(sys.argv[1])
headers = b"Host: panel.example.test\r\nConnection: close\r\n"


def connect():
    peer = socket.socket(socket.AF_UNIX)
    peer.settimeout(4)
    peer.connect(str(directory / "http.sock"))
    return peer


def request(message):
    with connect() as peer:
        peer.sendall(message)
        with http.client.HTTPResponse(peer) as response:
            response.begin()
            return response.status, response.read()


record_header = struct.Struct("!BBHHBB")


def fastcgi_record(kind, request_id, data):
    return record_header.pack(1, kind, request_id, len(data), 0, 0) + data


with socket.socket(socket.AF_UNIX) as fastcgi:
    fastcgi.bind(str(directory / "fpm.sock"))
    fastcgi.listen(1)
    fastcgi.settimeout(4)
    with connect() as peer, peer.makefile("rb") as response:
        peer.sendall(b"POST /phpmyadmin/ HTTP/1.1\r\n" + headers
                     + b"Content-Length: 8\r\nExpect: 100-continue\r\n\r\n")
        assert response.readline() == b"HTTP/1.1 100 Continue\r\n"
        assert response.readline() == b"\r\n"
        peer.sendall(b"a")
        assert request(b"GET /phpmyadmin/ HTTP/1.1\r\n" + headers + b"\r\n")[0] == 429
        assert not select.select([fastcgi], [], [], 0)[0]
        time.sleep(1)
        peer.sendall(b"b")
        status = response.readline()
        assert not status or status.startswith(b"HTTP/1.1 408 "), status
        assert not select.select([fastcgi], [], [], 0)[0]

    # A complete chunked upload now acquires the released slot. The FastCGI
    # backend receives the decoded body and its length, even when spooled.
    body = b"a" * 4096
    message = (b"POST /phpmyadmin/ HTTP/1.1\r\n" + headers + b"Transfer-Encoding: chunked\r\n\r\n"
               + b"1000\r\n" + body + b"\r\n0\r\n\r\n")
    with ThreadPoolExecutor(max_workers=1) as executor:
        result = executor.submit(request, message)
        connection, _ = fastcgi.accept()
        with connection, connection.makefile("rb") as stream:
            connection.settimeout(4)
            params = bytearray()
            received = bytearray()
            while True:
                version, kind, request_id, length, padding, _ = record_header.unpack(stream.read(8))
                assert version == 1
                data = stream.read(length)
                stream.read(padding)
                if kind == 4:
                    params.extend(data)
                if kind == 5:
                    if not data:
                        break
                    received.extend(data)
            assert received == body
            assert b"\x0e\x04CONTENT_LENGTH4096" in params
            connection.sendall(fastcgi_record(6, request_id, b"Content-Type: text/plain\r\n\r\nok")
                               + fastcgi_record(6, request_id, b"")
                               + fastcgi_record(3, request_id, b"\0" * 8))
        assert result.result() == (200, b"ok")

print("phpMyAdmin upload deadline, connection slot release and chunked body checks passed")
PY
