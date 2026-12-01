import asyncio
import json
import os
import re
import socket
import ssl
import stat
import subprocess
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from functools import partial
from http.client import HTTPException, HTTPResponse
from ipaddress import (
    IPv4Address,
    IPv4Network,
    IPv6Address,
    IPv6Network,
    ip_address,
    ip_network,
)
from pathlib import Path
from typing import Literal

from cryptography import x509

from lpanel import db
from lpanel.agent import AgentClient, AgentError
from lpanel.config import Settings
from lpanel.services import system
from lpanel.site_names import domain_key

_TIMEOUT = 5
_SERVICES = ("lpanel-agent", "lpanel-api", "nginx", "mariadb")
_PHP_ROOT = Path("/etc/php")
_CLOUDFLARE_CACHE = Path("/var/lib/lpanel/cloudflare-ips.txt")
_CLOUDFLARE_CACHE_MAX_BYTES = 64 * 1024
_CLOUDFLARE_CACHE_UID = 0


def _run(*argv: str) -> str:
    result = subprocess.run(
        argv,
        check=False,
        capture_output=True,
        text=True,
        errors="replace",
        timeout=_TIMEOUT,
    )
    if result.returncode:
        detail = result.stderr.strip() or result.stdout.strip()
        raise ValueError(detail or f"Command exited with status {result.returncode}.")
    return result.stdout.strip()


def _agent_socket(path: Path) -> str:
    reply = asyncio.run(AgentClient(path, timeout=1).call("system.ping"))
    if not isinstance(reply, dict) or reply.get("pong") is not True:
        raise ValueError("Agent returned an invalid ping response.")
    return f"Agent responded at {path}."


def _service(name: str) -> str:
    return _run("/usr/bin/systemctl", "is-active", "--", f"{name}.service")


def _postfix() -> str:
    argv = ("/usr/bin/systemctl", "show", "--property=SubState", "--value", "--")
    unit = "postfix.service"
    state = _run(*argv, unit)
    if state == "exited":
        # On Debian 12, the umbrella service exits after starting its instances.
        unit = "postfix@-.service"
        state = _run(*argv, unit)
    if state != "running":
        raise ValueError(f"{unit} is {state or 'in an unknown state'}.")
    return f"{unit} is running."


def _nginx() -> str:
    _run("/usr/sbin/nginx", "-t")
    return "Configuration passes nginx -t."


def _dns_ip(value: str) -> IPv4Address | IPv6Address:
    address = ip_address(value)
    if isinstance(address, IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


def _cloudflare_networks() -> list[IPv4Network | IPv6Network]:
    # lpanel-system publishes the cache as root in an API-owned directory.
    with open(
        _CLOUDFLARE_CACHE,
        "rb",
        opener=lambda path, flags: os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK),
    ) as source:
        info = os.fstat(source.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != _CLOUDFLARE_CACHE_UID
            or info.st_mode & 0o022
        ):
            raise ValueError("Untrusted Cloudflare range cache.")
        data = source.read(_CLOUDFLARE_CACHE_MAX_BYTES + 1)
    if len(data) > _CLOUDFLARE_CACHE_MAX_BYTES:
        raise ValueError("Cloudflare range cache exceeds the size limit.")
    lines = data.decode("ascii").splitlines()
    if len(lines) > 1024 or any("/" not in line for line in lines):
        raise ValueError("Invalid Cloudflare range cache.")
    networks = [ip_network(line) for line in lines]
    if {network.version for network in networks} != {4, 6} or any(
        not network.network_address.is_global or not network.broadcast_address.is_global
        for network in networks
    ):
        raise ValueError("Cloudflare cache must contain public IPv4 and IPv6 ranges.")
    return networks


def _dns(domain: str, public_ip: str, *, allow_cloudflare: bool) -> str:
    records = socket.getaddrinfo(domain_key(domain), 443, type=socket.SOCK_STREAM)
    addresses = {_dns_ip(str(address[0])) for *_, address in records}
    if not addresses:
        raise ValueError("No IPv4 or IPv6 addresses found.")
    resolved = ", ".join(sorted(str(address) for address in addresses))
    try:
        origin = _dns_ip(public_ip)
    except ValueError:
        origin = None
    unexpected = addresses - {origin}
    if not unexpected:
        return resolved

    if allow_cloudflare:
        try:
            networks = _cloudflare_networks()
        except (OSError, ValueError):
            raise ValueError(
                f"Resolved to {resolved}. Some addresses differ from the panel IP "
                "and the Cloudflare range cache is unavailable or invalid."
            ) from None
        unexpected = {
            address
            for address in unexpected
            if not any(address in net for net in networks)
        }
        if not unexpected:
            return f"{resolved} (includes Cloudflare proxy addresses)."

    wrong = ", ".join(sorted(str(address) for address in unexpected))
    expected = str(origin) if origin is not None else "a valid LPANEL_PUBLIC_IP"
    if allow_cloudflare:
        expected += " or a cached Cloudflare proxy address"
    raise ValueError(f"Unexpected DNS addresses {wrong}. Expected {expected}.")


@contextmanager
def _origin_tls(domain: str) -> Iterator[ssl.SSLSocket]:
    # Inspect the local nginx certificate even for Cloudflare-proxied domains
    # using a private origin CA, and for expired certificates.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with (
        socket.create_connection(("127.0.0.1", 443), timeout=_TIMEOUT) as tcp,
        context.wrap_socket(tcp, server_hostname=domain) as tls,
    ):
        yield tls


def _certificate(domain: str) -> str:
    name = domain_key(domain)
    with _origin_tls(name) as tls:
        der = tls.getpeercert(binary_form=True)
    if der is None:
        raise ValueError("nginx did not present a certificate.")
    cert = x509.load_der_x509_certificate(der)
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    except x509.ExtensionNotFound:
        raise ValueError("Certificate has no DNS subject alternative names.") from None
    names = {item.lower() for item in san.value.get_values_for_type(x509.DNSName)}
    if name not in names and f"*.{name.split('.', 1)[1]}" not in names:
        raise ValueError("Certificate does not cover this domain.")
    now = datetime.now(UTC)
    expiry = cert.not_valid_after_utc.isoformat()
    if now >= cert.not_valid_after_utc:
        raise ValueError(f"Certificate expired at {expiry}.")
    if now < cert.not_valid_before_utc:
        raise ValueError("Certificate is not yet valid.")
    return f"Expires at {expiry}."


def _account_portal(domain: str, path: Literal["/", "/api/health"]) -> str:
    name = domain_key(domain)
    with _origin_tls(name) as tls:
        tls.sendall(
            f"GET {path} HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n".encode(
                "ascii"
            )
        )
        with HTTPResponse(tls) as response:
            response.begin()
            if response.status != 200:
                raise ValueError(f"Portal returned HTTP {response.status}.")
            if path == "/api/health":
                body = response.read(1024)
                if len(body) == 1024 or response.length not in (0, None):
                    raise ValueError(
                        "Portal API returned an oversized or incomplete health response."
                    )
                try:
                    payload = json.loads(body)
                except (ValueError, RecursionError):
                    raise ValueError(
                        "Portal API returned an invalid health response."
                    ) from None
                if not isinstance(payload, dict) or payload.get("status") != "ok":
                    raise ValueError("Portal API did not report a healthy status.")
            return "Portal returned HTTP 200."


def _disk_space(path: Path) -> str:
    stats = os.statvfs(path)
    if not stats.f_bavail:
        raise ValueError("No free blocks available.")
    space = f"{stats.f_bavail * stats.f_frsize:,} bytes"
    # Filesystems such as Btrfs allocate inodes dynamically.
    if stats.f_files:
        if not stats.f_favail:
            raise ValueError("No free inodes available.")
        space += f" and {stats.f_favail:,} inodes"
    return f"{space} available."


def _update_status() -> str:
    status = system.read_update_status(
        system.UPDATE_STATUS_FILE, system.UpdateStatus, require_updater_owner=True
    )
    if status is None:
        raise ValueError("Updater status is missing or unreadable.")
    detail = f"{status.state} ({status.checked_at}). {status.message}"
    if status.state not in {"available", "up_to_date", "updated", "updating"}:
        raise ValueError(detail)
    return detail


def _checks(settings: Settings) -> Iterator[tuple[str, Callable[[], str]]]:
    for name in _SERVICES:
        yield f"Service {name}", partial(_service, name)
    yield "Service postfix", _postfix
    php_versions = sorted(
        path.parent.name
        for path in _PHP_ROOT.glob("*/fpm")
        if path.is_dir() and re.fullmatch(r"[0-9]+\.[0-9]+", path.parent.name)
    )
    if php_versions:
        for version in php_versions:
            name = f"php{version}-fpm"
            yield f"Service {name}", partial(_service, name)
    else:
        yield "Service PHP-FPM", partial(_service, "php*-fpm")
    yield "nginx configuration", _nginx

    domains = {
        "admin": settings.admin_domain,
        "panel": settings.panel_domain,
        "landing": settings.landing_domain,
        "mail": settings.mail_host,
    }
    if settings.account_portal_domain:
        domains["account portal"] = settings.account_portal_domain
    for role, domain in domains.items():
        label = f"{role} ({domain})" if domain else role
        yield (
            f"DNS {label}",
            partial(_dns, domain, settings.public_ip, allow_cloudflare=role != "mail"),
        )
        yield f"Certificate {label}", partial(_certificate, domain)
    if settings.account_portal_domain:
        yield (
            "Account portal web",
            partial(_account_portal, settings.account_portal_domain, "/"),
        )
        yield (
            "Account portal API",
            partial(_account_portal, settings.account_portal_domain, "/api/health"),
        )

    yield "Disk space /", partial(_disk_space, Path("/"))
    yield "Disk space /opt/lpanel", partial(_disk_space, Path("/opt/lpanel"))
    yield "Disk space /home", partial(_disk_space, Path("/home"))
    yield (
        "Disk space for panel database",
        lambda: _disk_space(db.db_path(settings.db_url).parent),
    )
    yield "Update status", _update_status


def _check(name: str, probe: Callable[[], str]) -> tuple[str, bool, str]:
    try:
        detail = probe()
    except (
        AgentError,
        OSError,
        ValueError,
        HTTPException,
        subprocess.TimeoutExpired,
        x509.DuplicateExtension,
        x509.UnsupportedGeneralNameType,
    ) as exc:
        return name, False, " ".join(str(exc).splitlines())
    return name, True, detail


def agent_socket_check(settings: Settings) -> tuple[str, bool, str]:
    return _check("Agent socket", partial(_agent_socket, settings.agent_socket))


def checks(settings: Settings) -> Iterator[tuple[str, bool, str]]:
    for name, probe in _checks(settings):
        yield _check(name, probe)
