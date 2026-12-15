import asyncio
import logging
import ssl
from contextlib import suppress
from time import time
from typing import Literal

from pydantic import BaseModel, ValidationError, field_validator
from sqlalchemy import Engine, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from lpanel.config import Settings
from lpanel.db import write_transaction
from lpanel.models import Node
from lpanel.services import node_transport
from lpanel.services.auth import utcnow
from lpanel.services.monitoring import metrics
from lpanel.services.nodes import HEARTBEAT_INTERVAL, NodeVersion

logger = logging.getLogger(__name__)
MAX_CONCURRENT_POLLS = 16
POLL_TIMEOUT = 4.0
_tls_context = node_transport.tls_context


class Heartbeat(BaseModel):
    status: Literal["ok"]
    version: NodeVersion
    monitoring: metrics.Sample | None = None

    @field_validator("monitoring", mode="before")
    @classmethod
    def valid_monitoring(cls, payload: object) -> metrics.Sample | None:
        if payload is None:
            return None
        try:
            return metrics.Sample.model_validate(payload)
        except ValidationError:
            # Optional telemetry must not affect the node's connectivity status.
            return None


async def read_heartbeat(node: Node, context: ssl.SSLContext) -> Heartbeat | None:
    raw = await node_transport.request(
        node,
        context,
        b"GET",
        b"/v1/heartbeat",
        timeout=POLL_TIMEOUT,
        max_body_bytes=1024 * 1024,
    )
    if raw is None:
        return None
    try:
        return Heartbeat.model_validate_json(raw)
    except ValidationError:
        return None


def _load_nodes(engine: Engine) -> list[Node]:
    with Session(engine) as db:
        return list(db.scalars(select(Node).order_by(Node.id)))


def _record_results(
    engine: Engine, settings: Settings, results: list[tuple[Node, Heartbeat | None]]
) -> None:
    now = int(time())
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
                if heartbeat.monitoring is not None:
                    metrics.record_server_sample(
                        db,
                        settings,
                        f"node:{node.id}",
                        node.name,
                        heartbeat.monitoring,
                        now=now,
                    )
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
                        _record_results,
                        engine,
                        settings,
                        list(zip(batch, beats, strict=True)),
                    )
        except (OSError, SQLAlchemyError):
            logger.exception("Could not check server heartbeats.")

        with suppress(TimeoutError):
            async with asyncio.timeout_at(next_poll):
                await stop.wait()
