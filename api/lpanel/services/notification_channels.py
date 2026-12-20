import asyncio
import hmac
import json
import socket
import ssl
from dataclasses import dataclass
from ipaddress import IPv6Address, ip_address
from urllib.parse import urlsplit

import h11
import idna

from lpanel.services.public_network import PublicResolver, public_destination
from lpanel.site_names import domain_key

TELEGRAM_HOST = "api.telegram.org"
REQUEST_TIMEOUT = 8.0
ADDRESS_TIMEOUT = 2.0
MAX_RESPONSE_BYTES = 16 * 1024
MAX_REQUEST_BYTES = 8 * 1024


@dataclass(frozen=True)
class Endpoint:
    host: str
    port: int
    authority: str
    target: str
    address: str | None = None


class DeliveryError(Exception):
    def __init__(self, message: str, *, retry: bool = True) -> None:
        super().__init__(message)
        self.retry = retry


def webhook_endpoint(url: str) -> Endpoint:
    try:
        if not url.isascii() or any(
            char.isspace() or not char.isprintable() or char in "\\#" for char in url
        ):
            raise ValueError
        parts = urlsplit(url)
        hostname = parts.hostname
        if (
            parts.scheme != "https"
            or not hostname
            or parts.username is not None
            or "%" in hostname
        ):
            raise ValueError
        port = parts.port if parts.port is not None else 443
        if port == 0:
            raise ValueError
        ip = None
        try:
            ip = ip_address(hostname)
        except ValueError:
            host = domain_key(hostname)
            if idna.encode(host).decode("ascii") != host:
                raise ValueError
        else:
            host = str(ip)
            if not public_destination(host):
                raise ValueError
        # Brackets are valid only around an IPv6 literal.
        if parts.netloc.startswith("[") != isinstance(ip, IPv6Address):
            raise ValueError
        authority = f"[{host}]" if isinstance(ip, IPv6Address) else host
        if port != 443:
            authority = f"{authority}:{port}"
        target = parts.path or "/"
        if parts.query:
            target += f"?{parts.query}"
        return Endpoint(host, port, authority, target, host if ip is not None else None)
    except ValueError:
        raise ValueError(
            "Enter an HTTPS webhook URL with a public destination."
        ) from None


def webhook_signature(secret: str, body: bytes) -> str:
    return "sha256=" + hmac.digest(secret.encode(), body, "sha256").hex()


async def _request(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    endpoint: Endpoint,
    headers: list[tuple[str, str]],
    payload: bytes,
    *,
    telegram: bool,
) -> None:
    connection = h11.Connection(
        h11.CLIENT, max_incomplete_event_size=MAX_RESPONSE_BYTES
    )
    request = h11.Request(
        method="POST",
        target=endpoint.target,
        headers=[
            ("Host", endpoint.authority),
            ("Connection", "close"),
            ("Content-Type", "application/json"),
            ("Content-Length", str(len(payload))),
            ("User-Agent", "Lpanel-Notifications"),
            *headers,
        ],
    )
    for part in (request, h11.Data(data=payload), h11.EndOfMessage()):
        writer.write(connection.send(part) or b"")
    await writer.drain()

    received = 0
    body = bytearray()
    while True:
        event = connection.next_event()
        if event is h11.NEED_DATA:
            chunk = await reader.read(min(4096, MAX_RESPONSE_BYTES + 1 - received))
            received += len(chunk)
            if received > MAX_RESPONSE_BYTES:
                raise DeliveryError(
                    "The response exceeded the size limit.", retry=False
                )
            connection.receive_data(chunk)
        elif isinstance(event, h11.Response):
            status = event.status_code
            if not 200 <= status < 300:
                raise DeliveryError(
                    f"The destination returned HTTP {status}.",
                    retry=status in (408, 429) or status >= 500,
                )
            if not telegram:
                return
        elif isinstance(event, h11.Data):
            body.extend(event.data)
        elif isinstance(event, h11.EndOfMessage):
            result = json.loads(body)
            if not isinstance(result, dict) or result.get("ok") is not True:
                raise DeliveryError("Telegram rejected the message.", retry=False)
            return
        elif (
            not isinstance(event, h11.InformationalResponse) or event.status_code == 101
        ):
            raise DeliveryError("The destination returned an invalid HTTP response.")


async def post(
    endpoint: Endpoint,
    resolver: PublicResolver,
    tls: ssl.SSLContext,
    user_id: int,
    payload: bytes,
    headers: list[tuple[str, str]],
    *,
    telegram: bool = False,
    local_addresses: frozenset[str] = frozenset(),
) -> None:
    if len(payload) > MAX_REQUEST_BYTES:
        raise DeliveryError("The message exceeded the size limit.", retry=False)
    try:
        async with asyncio.timeout(REQUEST_TIMEOUT):
            addresses = (
                [endpoint.address]
                if endpoint.address is not None
                else await resolver.resolve(user_id, endpoint.host, endpoint.port)
            )
            if not addresses or any(
                not public_destination(address)
                or str(ip_address(address)) in local_addresses
                for address in addresses
            ):
                raise DeliveryError(
                    "The destination must resolve only to public addresses."
                )
            # Fall back across verified addresses during connect only. Once a POST
            # is sent, a retry keeps the same delivery ID.
            for address in list(dict.fromkeys(addresses))[:4]:
                try:
                    async with asyncio.timeout(ADDRESS_TIMEOUT):
                        reader, writer = await asyncio.open_connection(
                            address,
                            endpoint.port,
                            flags=socket.AI_NUMERICHOST,
                            ssl=tls,
                            server_hostname=endpoint.host,
                            limit=MAX_RESPONSE_BYTES,
                        )
                except (OSError, TimeoutError):
                    continue
                try:
                    await _request(
                        reader, writer, endpoint, headers, payload, telegram=telegram
                    )
                    return
                finally:
                    writer.transport.abort()
            raise DeliveryError("Could not connect securely to the destination.")
    except (OSError, TimeoutError, ValueError, RecursionError, h11.ProtocolError):
        raise DeliveryError("Could not deliver to the HTTPS destination.") from None
