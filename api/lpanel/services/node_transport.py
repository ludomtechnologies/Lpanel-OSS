import asyncio
import socket
import ssl
from contextlib import suppress
from hashlib import sha256
from http.client import HTTPException, parse_headers
from io import BytesIO
from secrets import compare_digest

from lpanel.config import Settings
from lpanel.models import Node

MAX_RESPONSE_BYTES = 4096


def tls_context(settings: Settings) -> ssl.SSLContext:
    pki = settings.node_pki
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.load_verify_locations(cafile=pki / "ca.pem")
    context.load_cert_chain(pki / "panel-client.pem", pki / "panel-client.key")
    return context


async def request(
    node: Node,
    context: ssl.SSLContext,
    method: bytes,
    path: bytes,
    *,
    body: bytes = b"",
    timeout: float = 4.0,
    max_body_bytes: int = MAX_RESPONSE_BYTES,
) -> bytes | None:
    try:
        async with asyncio.timeout(timeout):
            reader, writer = await asyncio.open_connection(
                node.address,
                node.port,
                ssl=context,
                server_hostname="",
                flags=socket.AI_NUMERICHOST,
                ssl_shutdown_timeout=1.0,
                limit=MAX_RESPONSE_BYTES,
            )
            try:
                tls = writer.get_extra_info("ssl_object")
                peer = tls.getpeercert(binary_form=True) if tls else None
                if not peer or not compare_digest(
                    sha256(peer).hexdigest(), node.cert_fingerprint
                ):
                    return None
                host = f"[{node.address}]" if ":" in node.address else node.address
                writer.write(
                    method
                    + b" "
                    + path
                    + b" HTTP/1.1\r\n"
                    + f"Host: {host}:{node.port}\r\nConnection: close\r\n".encode(
                        "ascii"
                    )
                    + (
                        f"Content-Type: application/json\r\nContent-Length: {len(body)}\r\n".encode(
                            "ascii"
                        )
                        if body
                        else b""
                    )
                    + b"\r\n"
                    + body
                )
                await writer.drain()
                head = await reader.readuntil(b"\r\n\r\n")
                status, _, raw_headers = head.partition(b"\r\n")
                if status.split(b" ", 2)[:2] != [b"HTTP/1.1", b"200"]:
                    return None
                headers = parse_headers(BytesIO(raw_headers))
                lengths = headers.get_all("Content-Length", [])
                if (
                    "Transfer-Encoding" in headers
                    or len(lengths) != 1
                    or not lengths[0].isascii()
                    or not lengths[0].isdigit()
                ):
                    return None
                length = int(lengths[0])
                if not 0 < length <= max_body_bytes:
                    return None
                return await reader.readexactly(length)
            finally:
                writer.close()
                with suppress(OSError):
                    await writer.wait_closed()
    except (
        OSError,
        EOFError,
        asyncio.LimitOverrunError,
        HTTPException,
        ValueError,
    ):
        return None
