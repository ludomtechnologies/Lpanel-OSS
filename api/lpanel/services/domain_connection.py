import asyncio
import socket
from ipaddress import ip_address
from typing import Literal

from pydantic import BaseModel

from lpanel.services.monitoring.probes import ADDRESS_TIMEOUT, SiteResolver

resolver = SiteResolver(2)


class DomainConnection(BaseModel):
    address: str | None
    status: Literal["connected", "waiting", "unavailable"]


async def check(owner_id: int, domain: str, address: str) -> DomainConnection:
    try:
        expected = ip_address(address)
    except ValueError:
        return DomainConnection(address=None, status="unavailable")

    try:
        answers = await asyncio.wait_for(
            resolver.resolve(owner_id, domain, 443), ADDRESS_TIMEOUT
        )
        connected = {ip_address(answer) for answer in answers} == {expected}
    except TimeoutError:
        return DomainConnection(address=str(expected), status="unavailable")
    except socket.gaierror as error:
        if error.errno not in (socket.EAI_NONAME, socket.EAI_NODATA):
            return DomainConnection(address=str(expected), status="unavailable")
        connected = False
    except (OSError, ValueError):
        return DomainConnection(address=str(expected), status="unavailable")
    return DomainConnection(
        address=str(expected), status="connected" if connected else "waiting"
    )
