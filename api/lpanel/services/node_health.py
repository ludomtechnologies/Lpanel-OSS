import asyncio
import logging
import socket
import ssl
from contextlib import suppress
from hashlib import sha256
from http.client import HTTPException, parse_headers
from io import BytesIO
from secrets import compare_digest
from typing import Literal

from pydantic import BaseModel, ValidationError
from sqlalchemy import Engine, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from lpanel.config import Settings
from lpanel.db import write_transaction
from lpanel.models import Node
from lpanel.services.auth import utcnow
from lpanel.services.nodes import HEARTBEAT_INTERVAL, NodeVersion

logger = logging.getLogger(__name__)
MAX_CONCURRENT_POLLS = 16
POLL_TIMEOUT = 4.0
MAX_RESPONSE_BYTES = 4096


class Heartbeat(BaseModel):
    status: Literal["ok"]
    version: NodeVersion


def _tls_context(settings: Settings) -> ssl.SSLContext:
    pki = settings.node_pki
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.load_verify_locations(cafile=pki / "ca.pem")
    context.load_cert_chain(pki / "panel-client.pem", pki / "panel-client.key")
    return context


async def read_heartbeat(node: Node, context: ssl.SSLContext) -> Heartbeat | None:
    try:
        async with asyncio.timeout(POLL_TIMEOUT):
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
                writer.write(
                    f"GET /v1/heartbeat HTTP/1.1\r\nHost: {node.address}:{node.port}\r\n"
                    "Connection: close\r\n\r\n".encode("ascii")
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
                if not 0 < length <= MAX_RESPONSE_BYTES:
                    return None
                return Heartbeat.model_validate_json(await reader.readexactly(length))
            finally:
                writer.close()
                with suppress(OSError):
                    await writer.wait_closed()
    except (
        OSError,
        EOFError,
        asyncio.LimitOverrunError,
        HTTPException,
        ValidationError,
    ):
        return None


def _load_nodes(engine: Engine) -> list[Node]:
    with Session(engine) as db:
        return list(db.scalars(select(Node).order_by(Node.id)))


def _record_results(
    engine: Engine, results: list[tuple[Node, Heartbeat | None]]
) -> None:
    with Session(engine) as db, write_transaction(db, busy_timeout_ms=1000):
        for target, heartbeat in results:
            node = db.get(Node, target.id)
            if node is None or node.cert_fingerprint != target.cert_fingerprint:
                continue
            if heartbeat is not None:
                node.version = heartbeat.version
                node.status = "online"
                node.last_seen_at = utcnow()
                node.missed_heartbeats = 0
            else:
                node.missed_heartbeats = min(node.missed_heartbeats + 1, 3)
                if node.missed_heartbeats >= 3:
                    node.status = "offline"
                elif node.last_seen_at is not None:
                    node.status = "degraded"


async def run(engine: Engine, settings: Settings, stop: asyncio.Event) -> None:
    while not stop.is_set():
        next_poll = asyncio.get_running_loop().time() + HEARTBEAT_INTERVAL
        try:
            nodes = await run_in_threadpool(_load_nodes, engine)
            if nodes and not stop.is_set():
                context = None
                try:
                    context = await run_in_threadpool(_tls_context, settings)
                except OSError:
                    logger.exception("Could not load the panel's node TLS credentials.")
                for offset in range(0, len(nodes), MAX_CONCURRENT_POLLS):
                    if stop.is_set():
                        break
                    batch = nodes[offset : offset + MAX_CONCURRENT_POLLS]
                    beats: list[Heartbeat | None] = (
                        await asyncio.gather(
                            *(read_heartbeat(node, context) for node in batch)
                        )
                        if context is not None
                        else [None] * len(batch)
                    )
                    await run_in_threadpool(
                        _record_results, engine, list(zip(batch, beats, strict=True))
                    )
        except (OSError, SQLAlchemyError):
            logger.exception("Could not check server heartbeats.")

        with suppress(TimeoutError):
            async with asyncio.timeout_at(next_poll):
                await stop.wait()
