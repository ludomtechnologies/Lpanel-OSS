import asyncio
import logging
from time import time
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy import Engine, delete, func, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from lpanel.agent import AgentClient, AgentError
from lpanel.config import Settings
from lpanel.db import write_transaction
from lpanel.models import MetricBucket, MonitoringServer, Node, OutboxEmail

log = logging.getLogger(__name__)
Window = Literal["1h", "24h", "7d", "30d"]
DashboardWindow = Literal["live", "1h", "24h", "7d", "30d"]
WINDOWS: dict[Window, tuple[int, int]] = {
    "1h": (15, 3600),
    "24h": (120, 86400),
    "7d": (900, 7 * 86400),
    "30d": (3600, 30 * 86400),
}
SAMPLE_MAX_AGE = 45
POLL_INTERVAL = 15
PRUNE_INTERVAL = 60
PANEL = "panel"
ROOT_DISK = "disk.space.root /.percent"
DASHBOARD_GAUGES = ("cpu.total", "memory.percent", "load.1m", ROOT_DISK)
DASHBOARD_LATEST = ("memory.used", "memory.total", "load.5m", "load.15m")
NETWORK_RATES = ("rx_bytes_per_s", "tx_bytes_per_s")
DISK_RATES = ("read_bytes_per_s", "write_bytes_per_s")
ALERTS = {
    "cpu": "CPU",
    "memory": "Memory",
    "swap": "Swap",
    "disk": "Disk space",
    "inodes": "Disk inodes",
}
MetricName = Annotated[
    str, Field(min_length=1, max_length=320, pattern=r"^[^\x00-\x1f\x7f]+$")
]
MetricValue = Annotated[float, Field(ge=0, le=2**64, allow_inf_nan=False)]


class Sample(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")

    at: Annotated[int, Field(gt=0)]
    values: Annotated[
        dict[MetricName, MetricValue], Field(min_length=1, max_length=8192)
    ]


class ServerView(BaseModel):
    key: str
    label: str
    sampled_at: int | None
    live: bool
    alerts: list[str]


class MetricPoint(BaseModel):
    at: int
    value: float


class MetricHistory(BaseModel):
    step: int
    start: int
    end: int
    metric: str | None
    latest: dict[str, float]
    points: list[MetricPoint]


class DashboardBucket(BaseModel):
    at: int
    values: dict[str, float]


class DashboardSamples(BaseModel):
    step: int
    start: int
    end: int
    sampled_at: int | None
    latest: dict[str, float]
    cores: int
    interfaces: list[str]
    disks: list[str]
    network: str | None
    disk: str | None
    buckets: list[DashboardBucket]


def _alert_values(values: dict[str, float]) -> dict[str, float | None]:
    return {
        "cpu": values.get("cpu.total"),
        "memory": values.get("memory.percent"),
        "swap": values.get(
            "swap.percent", 0.0 if values.get("swap.total") == 0 else None
        ),
        "disk": max(
            (
                v
                for k, v in values.items()
                if k.startswith("disk.space.") and k.endswith(".percent")
            ),
            default=None,
        ),
        "inodes": max(
            (
                v
                for k, v in values.items()
                if k.startswith("disk.inodes.") and k.endswith(".percent")
            ),
            default=None,
        ),
    }


def _alert(
    db: Session, server: MonitoringServer, sample: Sample, settings: Settings
) -> None:
    threshold = settings.monitoring_alert_percent
    consecutive = 0 < sample.at - server.sampled_at <= 30
    changes = []
    states = dict(server.alerts)
    for kind, value in _alert_values(sample.values).items():
        # Persist the threshold streak across restarts.
        previous = states.get(kind)
        active = isinstance(previous, list) and previous[0] is True
        streak = previous[1] if consecutive and isinstance(previous, list) else 0
        assert isinstance(streak, int)
        crossing = value is not None and (
            value <= threshold - 5 if active else value >= threshold
        )
        streak = streak + 1 if crossing else 0
        if streak >= 3:
            active = not active
            streak = 0
            assert value is not None
            state = "above threshold" if active else "recovered"
            changes.append(f"{ALERTS[kind]} {state} ({value:.1f}%).")
        states[kind] = [active, streak]
    server.alerts = states
    if changes and settings.admin_email:
        db.add(
            OutboxEmail(
                to=settings.admin_email,
                template="monitoring_threshold",
                context={"server": server.label, "changes": changes},
            )
        )


def record_server_sample(
    db: Session,
    settings: Settings,
    key: str,
    label: str,
    sample: Sample,
    *,
    now: int,
) -> None:
    """Record a local sample or a sample from an already authenticated node heartbeat.

    A node ID and label must come from the enrollment record, outside the payload.
    The caller owns the write transaction.
    """
    if not now - SAMPLE_MAX_AGE <= sample.at <= now + 5:
        return
    server = db.get(MonitoringServer, key)
    if server is None:
        server = MonitoringServer(
            key=key, label=label, sampled_at=0, alerts={}, latest={}
        )
        db.add(server)
        db.flush()
    if sample.at <= server.sampled_at:
        return
    server.label = label
    _alert(db, server, sample, settings)
    server.sampled_at = sample.at
    server.latest = sample.values
    for step, _ in WINDOWS.values():
        start = sample.at // step * step
        bucket = db.get(MetricBucket, (key, step, start))
        if bucket is None:
            db.add(
                MetricBucket(
                    server=key,
                    step=step,
                    start=start,
                    values={name: [value, 1] for name, value in sample.values.items()},
                )
            )
        else:
            values = dict(bucket.values)
            for name, value in sample.values.items():
                aggregate = values.get(name)
                if isinstance(aggregate, list):
                    total, count = aggregate
                    assert isinstance(total, (float, int)) and isinstance(count, int)
                    values[name] = [total + value, count + 1]
                elif len(values) < 8192:
                    values[name] = [value, 1]
            bucket.values = values


def prune(db: Session, now: int) -> None:
    for step, keep in WINDOWS.values():
        db.execute(
            delete(MetricBucket).where(
                MetricBucket.step == step, MetricBucket.start <= now - keep - step
            )
        )
    db.execute(
        delete(MonitoringServer).where(
            MonitoringServer.sampled_at <= now - WINDOWS["30d"][1]
        )
    )


def list_servers(db: Session, now: int) -> list[ServerView]:
    servers = [
        ServerView(
            key=row.key,
            label=row.label,
            sampled_at=row.sampled_at,
            live=row.sampled_at >= now - SAMPLE_MAX_AGE,
            alerts=[
                label
                for kind, label in ALERTS.items()
                if isinstance(state := row.alerts.get(kind), list) and state[0] is True
            ],
        )
        for row in db.scalars(select(MonitoringServer).order_by(MonitoringServer.label))
    ]
    if not any(server.key == PANEL for server in servers):
        servers.insert(
            0,
            ServerView(
                key=PANEL, label="Panel server", sampled_at=None, live=False, alerts=[]
            ),
        )
    return servers


def history(
    db: Session,
    server: str,
    window: Window,
    metric: str | None,
    now: int,
) -> MetricHistory | None:
    registered = db.get(MonitoringServer, server)
    if registered is None and server != PANEL:
        return None
    step, keep = WINDOWS[window]
    start = (now - keep) // step * step
    latest = registered.latest if registered else {}
    metric = metric or (
        "cpu.total" if "cpu.total" in latest else next(iter(latest), None)
    )
    points = []
    if metric:
        # Match the key as data, including dots, spaces, and quotes in mount names.
        entry = func.json_each(MetricBucket.values).table_valued(
            "key", "value", joins_implicitly=True
        )
        total = func.json_extract(entry.c.value, "$[0]")
        count = func.json_extract(entry.c.value, "$[1]")
        points = [
            MetricPoint(at=at, value=amount / weight)
            for at, amount, weight in db.execute(
                select(MetricBucket.start, total, count)
                .where(
                    MetricBucket.server == server,
                    MetricBucket.step == step,
                    MetricBucket.start >= start,
                    MetricBucket.start <= now,
                    entry.c.key == metric,
                )
                .order_by(MetricBucket.start)
            )
        ]
    return MetricHistory(
        step=step, start=start, end=now, metric=metric, latest=latest, points=points
    )


def _devices(
    latest: dict[str, float], prefix: str, rates: tuple[str, str]
) -> list[str]:
    available = {
        key.removeprefix(prefix).removesuffix(f".{rate}")
        for key in latest
        for rate in rates
        if key.startswith(prefix) and key.endswith(f".{rate}")
    }
    if prefix == "network.":
        available.discard("lo")
    return sorted(
        available,
        key=lambda device: (
            -sum(latest.get(f"{prefix}{device}.{rate}", 0.0) for rate in rates),
            device,
        ),
    )[:256]


def dashboard_samples(
    db: Session,
    server: str,
    window: DashboardWindow,
    now: int,
    after: int | None,
    network: str | None,
    disk: str | None,
    *,
    breakdown: bool = False,
) -> DashboardSamples | None:
    registered = db.get(MonitoringServer, server)
    if (
        registered is None
        and server != PANEL
        and (not server.startswith("node:") or db.get(Node, server[5:]) is None)
    ):
        return None
    latest = registered.latest if registered else {}
    interfaces = _devices(latest, "network.", NETWORK_RATES)
    disks = _devices(latest, "disk.io.", DISK_RATES)
    selected_network = (
        network if network in interfaces else next(iter(interfaces), None)
    )
    selected_disk = disk if disk in disks else next(iter(disks), None)
    step, keep = (15, 900) if window == "live" else WINDOWS[window]
    # Include the newest bucket plus the previous buckets within the window.
    end = max(now, registered.sampled_at if registered else 0) // step * step
    start = end - keep + step
    cursor = start
    if after is not None and network == selected_network and disk == selected_disk:
        # An open rollup bucket can change at the same timestamp.
        cursor = max(start, min(after, end))
    keys = [*DASHBOARD_GAUGES]
    if selected_network is not None:
        keys.extend(f"network.{selected_network}.{rate}" for rate in NETWORK_RATES)
    if selected_disk is not None:
        keys.extend(f"disk.io.{selected_disk}.{rate}" for rate in DISK_RATES)
    entry = func.json_each(MetricBucket.values).table_valued(
        "key", "value", joins_implicitly=True
    )
    rows: dict[int, dict[str, float]] = {}
    for at, key, amount, count in db.execute(
        select(
            MetricBucket.start,
            entry.c.key,
            func.json_extract(entry.c.value, "$[0]"),
            func.json_extract(entry.c.value, "$[1]"),
        )
        .where(
            MetricBucket.server == server,
            MetricBucket.step == step,
            MetricBucket.start.between(cursor, end),
            entry.c.key.in_(keys),
        )
        .order_by(MetricBucket.start)
    ):
        rows.setdefault(at, {})[key] = amount / count
    readings = {key: latest[key] for key in (*keys, *DASHBOARD_LATEST) if key in latest}
    if breakdown:
        readings.update(
            {
                key: latest[key]
                for prefix, devices, rates in (
                    ("disk.io.", disks, DISK_RATES),
                    ("network.", interfaces, NETWORK_RATES),
                )
                for device in devices
                for rate in rates
                if (key := f"{prefix}{device}.{rate}") in latest
            }
        )
        readings.update(
            {
                key: latest[key]
                for key in sorted(latest)
                if key.startswith(("disk.space.", "disk.inodes."))
                and key.endswith(".percent")
            }
        )
    return DashboardSamples(
        step=step,
        start=start,
        end=now,
        sampled_at=registered.sampled_at if registered else None,
        latest=readings,
        cores=sum(
            key.startswith("cpu.core.") and key[9:].isascii() and key[9:].isdigit()
            for key in latest
        ),
        interfaces=interfaces,
        disks=disks,
        network=selected_network,
        disk=selected_disk,
        buckets=[DashboardBucket(at=at, values=values) for at, values in rows.items()],
    )


def _save(
    engine: Engine, settings: Settings, sample: Sample | None, *, prune_due: bool
) -> None:
    now = int(time())
    with Session(engine) as db, write_transaction(db, busy_timeout_ms=1000):
        if prune_due:
            prune(db, now)
        if sample is not None:
            record_server_sample(db, settings, PANEL, "Panel server", sample, now=now)


async def run(
    engine: Engine, agent: AgentClient, settings: Settings, stop: asyncio.Event
) -> None:
    loop = asyncio.get_running_loop()
    next_poll = loop.time() + POLL_INTERVAL
    next_prune = 0.0
    while not stop.is_set():
        try:
            async with asyncio.timeout_at(next_poll):
                await stop.wait()
            return
        except TimeoutError:
            pass
        started = loop.time()
        next_poll = started + POLL_INTERVAL
        sample = None
        try:
            async with asyncio.timeout(4):
                result = await agent.call("monitoring.sample")
            if result is not None:
                sample = Sample.model_validate(result)
        except (AgentError, TimeoutError, ValidationError) as error:
            log.debug("Could not read monitoring sample (%s)", type(error).__name__)
        prune_due = started >= next_prune
        if sample is not None or prune_due:
            try:
                await asyncio.to_thread(
                    _save, engine, settings, sample, prune_due=prune_due
                )
            except SQLAlchemyError:
                log.warning("Could not update monitoring history")
            else:
                if prune_due:
                    next_prune = started + PRUNE_INTERVAL
