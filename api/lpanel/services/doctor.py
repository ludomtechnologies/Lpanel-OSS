import asyncio
import json
import os
import re
import socket
import stat
import subprocess
from collections.abc import Callable, Iterator
from contextlib import suppress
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
from lpanel.agent import AgentClient, AgentError, AgentProtocolError
from lpanel.config import Settings
from lpanel.services import author_host, backups, dns_setup, system, webmail
from lpanel.services.author_host import origin_tls as _origin_tls
from lpanel.site_names import domain_key

_TIMEOUT = 5
_SERVICES = ("lpanel-agent", "lpanel-api", "nginx")
_PHP_ROOT = Path("/etc/php")
_NGINX_PROXY_WARNING = Path("/var/lib/lpanel-agent/nginx-proxy-group.warning")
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


def _agent_health(path: Path) -> str:
    reply = asyncio.run(AgentClient(path, timeout=_TIMEOUT).call("system.info"))
    health = system.SystemHealth.model_validate(
        reply.get("health") if isinstance(reply, dict) else None
    )
    if health.recovery_errors:
        raise ValueError(
            " ".join(
                f"{issue.service} — {issue.message}" for issue in health.recovery_errors
            )
        )
    if health.status != "ok":
        raise ValueError("The agent reports degraded health.")
    message = "The agent reports healthy services."
    if isinstance(reply, dict) and reply.get("unmanaged_relayhost") is True:
        message += "\nOutbound SMTP relay info. Postfix has an unmanaged relayhost."
    return message


def _mail_storage(path: Path) -> str:
    reply = asyncio.run(AgentClient(path, timeout=_TIMEOUT).call("system.info"))
    status = reply.get("mail_storage") if isinstance(reply, dict) else None
    if not isinstance(status, dict):
        raise AgentProtocolError(
            "The agent did not report mail project quota enforcement."
        )
    if status.get("enforced") is not True:
        message = status.get("message")
        raise ValueError(
            message
            if isinstance(message, str)
            else "Mail project quotas are unavailable."
        )
    return "Mail filesystem enforces project block and inode quotas."


def _database_restore_quota(path: Path) -> tuple[str, bool | None, str]:
    name = "Database restore quota"
    try:
        status = asyncio.run(
            backups.database_restore_status(AgentClient(path, timeout=_TIMEOUT))
        )
    except (AgentError, OSError, ValueError) as exc:
        return name, False, " ".join(str(exc).splitlines())
    if status.reason is not None:
        return name, None, f"Database restore is unavailable because {status.reason}."
    return name, True, f"Enforced XFS project quota is configured for {status.datadir}."


def _service(name: str) -> str:
    return _run("/usr/bin/systemctl", "is-active", "--", f"{name}.service")


def _php_fpm_checks() -> Iterator[tuple[str, Callable[[], str]]]:
    units = _run(
        "/usr/bin/systemctl",
        "list-unit-files",
        "--type=service",
        "--no-legend",
        "--no-pager",
        "php*-fpm.service",
    )
    for line in units.splitlines():
        match = re.match(r"php([0-9]+\.[0-9]+)-fpm\.service\s", line)
        if match and (_PHP_ROOT / match[1] / "fpm").is_dir():
            name = f"php{match[1]}-fpm"
            yield f"Service {name}", partial(_service, name)


def _check_php_fpm() -> Iterator[tuple[str, bool, str]]:
    try:
        probes = list(_php_fpm_checks())
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        yield "Service PHP-FPM", False, " ".join(str(error).splitlines())
        return
    if not probes:
        yield "Service PHP-FPM", False, "No installed PHP-FPM service was found."
    for name, probe in probes:
        yield _check(name, probe)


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
    if os.geteuid() == 0:
        try:
            if _NGINX_PROXY_WARNING.stat().st_size:
                raise ValueError(
                    "nginx is valid. Rollback retained the lpanel-nginx proxy group grant."
                )
        except FileNotFoundError:
            pass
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


def _local_ipv6_addresses() -> set[IPv6Address]:
    interfaces = json.loads(
        _run("/usr/sbin/ip", "-j", "-6", "address", "show", "scope", "global")
    )
    return {
        IPv6Address(info["local"])
        for interface in interfaces
        for info in interface["addr_info"]
    }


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
    if (
        isinstance(origin, IPv4Address)
        and origin in addresses
        and any(isinstance(address, IPv6Address) for address in unexpected)
    ):
        with suppress(OSError, ValueError, subprocess.TimeoutExpired):
            unexpected = unexpected - _local_ipv6_addresses()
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


def _account_portal(domain: str, path: Literal["/terms", "/api/health"]) -> str:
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


def _author_site(domain: str, path: Literal["/", "/health"]) -> str:
    with _origin_tls(domain_key(domain)) as tls:
        return author_host.response(tls, domain, path)


def author_checks(settings: Settings) -> Iterator[tuple[str, bool, str]]:
    domain = settings.author_domain
    if not domain:
        return
    yield from author_host.checks(domain)
    yield _check("Author web through nginx", partial(_author_site, domain, "/"))
    yield _check("Author API through nginx", partial(_author_site, domain, "/health"))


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
        system.UPDATE_STATUS_FILE,
        system.UpdateStatus,
        require_updater_owner=True,
        raise_unreadable=True,
    )
    if status is None:
        return "The updater has not checked for updates yet."
    if status.state == "updating" and system.updater_running() is False:
        raise ValueError("The updater stopped before publishing a result.")
    # Releases publish a different message for an operator's explicit rollback.
    if (
        status.state == "rolled_back"
        and status.message == f"rolled back to {status.current}"
    ):
        return f"Manual rollback completed ({status.checked_at}). {status.message}"
    detail = f"{status.state} ({status.checked_at}). {status.message}"
    if status.state not in {"available", "up_to_date", "updated", "updating"}:
        raise ValueError(detail)
    return detail


def _checks(settings: Settings) -> Iterator[tuple[str, Callable[[], str]]]:
    mysql_unit = "mysql" if settings.mysql_provider == "percona" else "mariadb"
    for name in (*_SERVICES, mysql_unit):
        yield f"Service {name}", partial(_service, name)
    yield "Service postfix", _postfix

    domains = {
        "admin": settings.admin_domain,
        "panel": settings.panel_domain,
        "landing": settings.landing_domain,
        "mail": settings.mail_host,
    }
    if settings.account_portal_domain:
        domains["account portal"] = settings.account_portal_domain
    if settings.author_domain:
        domains["author"] = settings.author_domain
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
            partial(_account_portal, settings.account_portal_domain, "/terms"),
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


def nginx_check() -> tuple[str, bool, str]:
    return _check("nginx configuration", _nginx)


def _powerdns(path: Path) -> str:
    status = asyncio.run(
        system.call_agent(AgentClient(path), "dns.status", dns_setup.PowerDnsStatus)
    )
    failed = [
        name
        for name, passed in (
            ("pdns.service active", status.active),
            ("pdns_control ping", status.ping),
            ("managed path ownership and modes", status.paths_secure),
        )
        if not passed
    ]
    if failed:
        raise ValueError(f"Failed checks for {', '.join(failed)}.")
    return "PowerDNS is active, responds to ping, and has secure managed paths."


def _webmail(path: Path) -> str:
    status = asyncio.run(webmail.status(AgentClient(path)))
    if status.issue:
        raise ValueError(status.issue)
    if not status.enabled:
        return "Webmail is disabled."
    return f"Roundcube is running at https://{status.host}/."


def _cgroup_v2() -> str:
    path = Path("/sys/fs/cgroup/cgroup.controllers")
    available = set(path.read_text().split())
    missing = {"cpu", "memory", "io", "pids"} - available
    if missing:
        raise ValueError(f"Unavailable controllers: {', '.join(sorted(missing))}.")
    return "CPU, memory, I/O and PID controllers available."


def _mysql_listener() -> tuple[str, bool | None, str]:
    name = "MySQL TCP port 3306"

    def listening_remotely() -> str:
        output = _run(
            "/usr/bin/ss",
            "--no-header",
            "--listening",
            "--tcp",
            "--numeric",
            "sport = :3306",
        )
        for line in output.splitlines():
            fields = line.split()
            if len(fields) < 4:
                raise ValueError("Unexpected socket listing for TCP port 3306.")
            host = fields[3].rsplit(":", 1)[0].strip("[]")
            if host == "*" or not _dns_ip(host.partition("%")[0]).is_loopback:
                return host
        return ""

    _, passed, output = _check(name, listening_remotely)
    if not passed:
        return name, False, output
    if output:
        return (
            name,
            None,
            "Listening beyond loopback. Review the allowed remote MySQL sources.",
        )
    return name, True, "No listener beyond loopback."


def checks(settings: Settings) -> Iterator[tuple[str, bool | None, str]]:
    agent_socket = _check("Agent socket", partial(_agent_socket, settings.agent_socket))
    yield agent_socket
    if agent_socket[1]:
        yield _check("Agent health", partial(_agent_health, settings.agent_socket))
    if settings.dns_enabled:
        yield _check("Authoritative DNS", partial(_powerdns, settings.agent_socket))
    if settings.mail_hosting:
        yield _check("Mail storage", partial(_mail_storage, settings.agent_socket))
        yield _check("Webmail", partial(_webmail, settings.agent_socket))
    yield _database_restore_quota(settings.agent_socket)
    yield _check("Cgroup v2", _cgroup_v2)
    yield _mysql_listener()
    yield from _check_php_fpm()
    for name, probe in _checks(settings):
        yield _check(name, probe)
