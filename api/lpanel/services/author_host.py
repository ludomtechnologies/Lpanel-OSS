"""Host checks shared by author deployment and lpanel doctor."""

import grp
import json
import os
import re
import socket
import ssl
import stat
import subprocess
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from http.client import HTTPException, HTTPResponse
from pathlib import Path
from typing import Literal

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

from lpanel.site_names import domain_key

_RUN = Path("/run/lpanel-author")
_PROC = Path("/proc")
_TIMEOUT = 5


def _socket_files() -> str:
    try:
        nginx_gid = grp.getgrnam("www-data").gr_gid
    except KeyError:
        raise ValueError("nginx group www-data does not exist.") from None
    directory = _RUN.lstat()
    if (
        not stat.S_ISDIR(directory.st_mode)
        or directory.st_uid != 0
        or directory.st_gid != nginx_gid
        or stat.S_IMODE(directory.st_mode) not in (0o750, 0o755)
    ):
        raise ValueError(f"Expected a protected root:www-data directory at {_RUN}.")
    for name in ("api.sock", "web.sock"):
        path = _RUN / name
        info = path.lstat()
        if (
            not stat.S_ISSOCK(info.st_mode)
            or info.st_uid != 0
            or info.st_gid != nginx_gid
            or stat.S_IMODE(info.st_mode) != 0o660
        ):
            raise ValueError(
                f"Expected a root:www-data Unix socket with mode 0660 at {path}."
            )
    return "API and web sockets have the expected ownership and permissions."


def _docker(*argv: str) -> list[str]:
    result = subprocess.run(
        ("/usr/bin/docker", "--host", "unix:///var/run/docker.sock", *argv),
        check=False,
        capture_output=True,
        text=True,
        timeout=_TIMEOUT,
    )
    if result.returncode:
        raise ValueError("Could not inspect the local author containers.")
    return result.stdout.splitlines()


def _listeners() -> str:
    if os.geteuid() != 0:
        raise ValueError("Run sudo lpanel doctor to inspect the author containers.")
    containers = _docker("ps", "--quiet")
    if not containers or any(
        not re.fullmatch(r"[0-9a-f]{12,64}", item) for item in containers
    ):
        raise ValueError("Could not find running author containers.")
    services: list[str] = []
    socket_paths = {str(_RUN / name) for name in ("", "api.sock", "web.sock")}
    for detail in _docker(
        "inspect",
        "--format",
        '{{.State.Pid}} {{json .HostConfig.NetworkMode}} {{json (index .Config.Labels "com.docker.compose.service")}} {{json .Mounts}}',
        *containers,
    ):
        pid, mode, label, mounts = detail.split(maxsplit=3)
        service = json.loads(label)
        if not any(
            mount.get("Source") in socket_paths for mount in json.loads(mounts) or []
        ):
            continue
        if service not in ("api", "web"):
            raise ValueError(
                "An unexpected container mounts the author socket directory."
            )
        if not pid.isdecimal() or int(pid) <= 0 or json.loads(mode) != "none":
            raise ValueError("Author containers must run with network_mode: none.")
        services.append(service)
        for name in ("tcp", "tcp6"):
            table = _PROC / pid / "net" / name
            try:
                rows = table.read_text(encoding="ascii").splitlines()
            except FileNotFoundError:
                if name == "tcp6" and table.parent.is_dir():
                    continue  # IPv6 can be disabled in the host kernel.
                raise
            if any(row.split()[3] == "0A" for row in rows[1:]):
                raise ValueError(f"Author {service} has a TCP listener.")
    if sorted(services) != ["api", "web"]:
        raise ValueError("Could not verify both author API and web containers.")
    return "Author containers have isolated networking and no TCP listeners."


def response(
    connection: socket.socket,
    domain: str,
    path: Literal["/", "/health"],
    *,
    generation: str | None = None,
) -> str:
    request = f"GET {path} HTTP/1.1\r\nHost: {domain_key(domain)}\r\nConnection: close\r\n\r\n"
    connection.sendall(request.encode("ascii"))
    with HTTPResponse(connection) as reply:
        reply.begin()
        if reply.status != 200:
            if path == "/health" and reply.status == 503:
                raise ValueError(
                    "Author API reports an unavailable or incompatible deployment (HTTP 503)."
                )
            raise ValueError(f"Author returned HTTP {reply.status}.")
        if generation is not None and reply.headers.get_all(
            "X-Lpanel-Author-Generation"
        ) != [generation]:
            raise ValueError("nginx did not serve this author ingress generation.")
        if path == "/":
            return "Author web returned HTTP 200."
        body = reply.read(4096)
        if len(body) == 4096 or reply.length not in (0, None):
            raise ValueError(
                "Author API returned an oversized or incomplete health response."
            )
        try:
            health = json.loads(body)
        except (ValueError, RecursionError):
            raise ValueError(
                "Author API returned an invalid health response."
            ) from None
        if (
            not isinstance(health, dict)
            or "code" not in health
            or health["code"] is not None
        ):
            raise ValueError("Author API did not report a healthy status.")
        author, portal = health.get("author_revision"), health.get("portal_revision")
        protocol = health.get("protocol_version")
        if (
            type(protocol) is not int
            or protocol != 1
            or not isinstance(author, str)
            or not isinstance(portal, str)
            or not re.fullmatch(r"[a-zA-Z0-9_]{1,64}", author)
            or not re.fullmatch(r"[a-zA-Z0-9_]{1,64}", portal)
            or health.get("operations_revision") != portal
        ):
            raise ValueError(
                "Author API did not report compatible schemas and operations protocol v1."
            )
        return f"Author revision {author}, portal revision {portal}, operations protocol v1."


def _upstream(domain: str, path: Literal["/", "/health"]) -> str:
    name = "api.sock" if path == "/health" else "web.sock"
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(_TIMEOUT)
        connection.connect(str(_RUN / name))
        return response(connection, domain, path)


@contextmanager
def origin_tls(domain: str) -> Iterator[ssl.SSLSocket]:
    # The local origin may use a private Cloudflare CA. Inspect the served
    # certificate directly so origin checks also work with that CA.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with (
        socket.create_connection(("127.0.0.1", 443), timeout=_TIMEOUT) as tcp,
        context.wrap_socket(tcp, server_hostname=domain) as tls,
    ):
        yield tls


def ingress_checks(
    domain: str, certificate: Path, generation: str | None = None
) -> Iterator[tuple[str, bool, str]]:
    name = domain_key(domain)
    expected = x509.load_pem_x509_certificate(certificate.read_bytes()).public_bytes(
        Encoding.DER
    )
    routes: tuple[tuple[str, Literal["/", "/health"]], ...] = (
        ("Author web through nginx", "/"),
        ("Author API through nginx", "/health"),
    )
    for label, path in routes:
        try:
            with origin_tls(name) as tls:
                if tls.getpeercert(binary_form=True) != expected:
                    raise ValueError(
                        "nginx did not present the configured author certificate."
                    )
                detail = response(tls, name, path, generation=generation)
        except (OSError, ValueError, HTTPException) as error:
            yield label, False, " ".join(str(error).splitlines())
        else:
            yield label, True, detail


def checks(domain: str) -> Iterator[tuple[str, bool, str]]:
    probes = (
        ("Author socket permissions", _socket_files),
        ("Author listener isolation", _listeners),
        ("Author web socket", lambda: _upstream(domain, "/")),
        ("Author API socket and schema", lambda: _upstream(domain, "/health")),
    )
    for name, probe in probes:
        try:
            detail = probe()
        except (OSError, ValueError, HTTPException, subprocess.TimeoutExpired) as error:
            yield name, False, " ".join(str(error).splitlines())
        else:
            yield name, True, detail


if __name__ == "__main__":
    if len(sys.argv) not in (2, 3, 4) or os.geteuid() != 0:
        sys.exit(
            "Usage (as root): python -m lpanel.services.author_host DOMAIN [CERTIFICATE [GENERATION]]"
        )
    probes = (
        checks(sys.argv[1])
        if len(sys.argv) == 2
        else ingress_checks(
            sys.argv[1], Path(sys.argv[2]), sys.argv[3] if len(sys.argv) == 4 else None
        )
    )
    healthy = True
    try:
        for label, passed, message in probes:
            print(f"{label} {'OK' if passed else 'check failed'}. {message}")
            healthy &= passed
    except (OSError, ValueError) as error:
        sys.exit(f"Author ingress check failed. {error}")
    sys.exit(0 if healthy else 1)
