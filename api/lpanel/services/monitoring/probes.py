import asyncio
import re
import socket
import ssl
from contextlib import suppress
from dataclasses import dataclass

from lpanel.agent import AgentClient, AgentError, AgentNotFoundError
from lpanel.services import system
from lpanel.services.public_network import PublicResolver as SiteResolver
from lpanel.services.public_network import public_destination
from lpanel.site_names import domain_key

__all__ = ["SiteResolver"]

SERVICES = ("nginx", "mariadb", "postfix")
HTTP_STATUS = re.compile(rb"HTTP/1\.[01] ([1-5][0-9]{2})(?: [^\r\n]*)?\r\n")
PROBE_TIMEOUT = 6
ADDRESS_TIMEOUT = 2


@dataclass(frozen=True)
class Outcome:
    up: bool | None
    reason: str


async def _status_at(
    domain: str, address: str, port: int, tls: ssl.SSLContext | None
) -> int:
    reader, writer = await asyncio.open_connection(
        address,
        port,
        flags=socket.AI_NUMERICHOST,
        ssl=tls,
        server_hostname=domain if tls else None,
        limit=1024,
    )
    try:
        writer.write(
            f"GET / HTTP/1.1\r\nHost: {domain}\r\nUser-Agent: Lpanel-Uptime\r\n"
            "Accept: */*\r\nConnection: close\r\n\r\n".encode("ascii")
        )
        await writer.drain()
        # Ignore informational responses, but cap work by line length and timeout.
        for _ in range(8):
            match = HTTP_STATUS.fullmatch(await reader.readline())
            if match is None:
                break
            status = int(match[1])
            if status >= 200:
                return status
            for _ in range(32):
                if await reader.readline() == b"\r\n":
                    break
            else:
                break
        raise ValueError("Invalid HTTP status.")
    finally:
        writer.close()
        # The probe only needs the status line. Do not wait for a peer's TLS shutdown.
        writer.transport.abort()


async def check_site(
    hostname: str,
    https: bool,
    tls: ssl.SSLContext,
    resolver: SiteResolver,
    owner_id: int,
) -> Outcome:
    try:
        domain = domain_key(hostname)
    except ValueError:
        return Outcome(None, "Site hostname is invalid.")
    port = 443 if https else 80
    loop = asyncio.get_running_loop()
    deadline = loop.time() + PROBE_TIMEOUT
    try:
        # Reserve time for at least one HTTP attempt within the probe budget.
        async with asyncio.timeout_at(deadline - ADDRESS_TIMEOUT):
            answers = await resolver.resolve(owner_id, domain, port)
    except socket.gaierror as error:
        if error.errno in (socket.EAI_NONAME, socket.EAI_NODATA):
            return Outcome(False, "The hostname could not be resolved.")
        return Outcome(None, "DNS lookup was unavailable.")
    except (OSError, TimeoutError):
        return Outcome(None, "DNS lookup was unavailable.")

    addresses = list(
        dict.fromkeys(address for address in answers if public_destination(address))
    )
    if not addresses:
        return Outcome(None, "No public destination is available to the probe.")
    if loop.time() >= deadline:
        return Outcome(None, "The probe had no time left after DNS resolution.")
    try:
        async with asyncio.timeout_at(deadline):
            for address in addresses[:4]:
                with suppress(OSError, TimeoutError, ValueError):
                    async with asyncio.timeout(ADDRESS_TIMEOUT):
                        status = await _status_at(
                            domain, address, port, tls if https else None
                        )
                    return Outcome(200 <= status < 400, f"HTTP {status}")
    except TimeoutError:
        pass
    return Outcome(False, "Could not verify an HTTP response.")


async def service_names(agent: AgentClient) -> list[str]:
    try:
        async with asyncio.timeout(PROBE_TIMEOUT):
            info = await system.call_agent(agent, "system.info", system.SystemInfo)
        return [
            *SERVICES,
            *(f"php{version}-fpm" for version in (info.php_versions or [])),
        ]
    except (AgentError, TimeoutError):
        return list(SERVICES)


async def check_service(agent: AgentClient, service: str) -> Outcome:
    try:
        async with asyncio.timeout(PROBE_TIMEOUT):
            result = await system.call_agent(
                agent, "service.status", system.ServiceStatus, {"service": service}
            )
    except AgentNotFoundError:
        return Outcome(False, "Service is missing.")
    except (AgentError, TimeoutError):
        return Outcome(None, "Service status could not be read.")
    return Outcome(result.status == "active", f"Service is {result.status}.")
