"""Reconcile PowerDNS replicas using the joined-node transport."""

import asyncio
import json
import logging
import re
from collections.abc import Sequence
from dataclasses import dataclass
from hashlib import sha256
from time import time, time_ns
from typing import Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, JsonValue, TypeAdapter
from sqlalchemy import Engine, or_, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from lpanel.agent import AgentClient, AgentError
from lpanel.config import Settings
from lpanel.db import write_transaction
from lpanel.models import DnsReplica, DnsZone, Node, Setting
from lpanel.services import dns_settings, node_transport
from lpanel.services.audit import audit
from lpanel.site_names import domain_key, proper_suffixes

logger = logging.getLogger(__name__)
GENERATION_KEY = "dns_replica_generation"
RETRY_SECONDS = 60
VERIFY_SECONDS = 300
LAG_SECONDS = 300
LEASE_SECONDS = 1800
SIGNATURE_MARGIN = 600
EXPIRY_SWEEP_GRACE = 120
NS_TTL = 300
DNSKEY_CACHE_SECONDS = 300
ZSK_OVERLAP_SECONDS = 2 * 86400
RPC_SECONDS = 40.0
BATCH_SIZE = 4


class ClusterConfiguration(ValueError):
    pass


def members(settings: Settings, primary: list[str] | None = None) -> dict[str, str]:
    targets: dict[str, str] = {}
    if primary is None:
        primary = [
            domain_key(value.removesuffix("."))
            for value in settings.dns_nameservers.split()
        ]
    try:
        for entry in settings.dns_cluster_nodes.split():
            node_id, name = entry.split("=", 1)
            if not re.fullmatch(r"nd_[a-f0-9]{32}", node_id) or node_id in targets:
                raise ValueError
            target = domain_key(name.removesuffix("."))
            if target in primary or target in targets.values():
                raise ValueError
            targets[node_id] = target
    except ValueError:
        raise ClusterConfiguration(
            "Configure one distinct nameserver for each joined DNS node."
        ) from None
    if len(primary) + len(targets) > 8:
        raise ClusterConfiguration(
            "Configure no more than eight authoritative nameservers."
        )
    return targets


def check_members(db: Session, targets: dict[str, str]) -> None:
    for node_id, nameserver in targets.items():
        if db.get(Node, node_id) is None:
            raise ClusterConfiguration(
                "A configured DNS node is not joined to this panel."
            )
        if db.scalar(
            select(DnsReplica.node_id)
            .where(DnsReplica.node_id == node_id, DnsReplica.nameserver != nameserver)
            .limit(1)
        ):
            raise ClusterConfiguration(
                "Drain the previous nameserver before renaming a DNS node."
            )
        if db.scalar(
            select(DnsReplica.node_id)
            .where(DnsReplica.node_id != node_id, DnsReplica.nameserver == nameserver)
            .limit(1)
        ):
            raise ClusterConfiguration(
                "Drain the previous node before reusing its nameserver."
            )
        domains = [nameserver, *proper_suffixes(nameserver)]
        if db.scalar(
            select(DnsZone.domain)
            .where(
                DnsZone.published.is_not(None),
                or_(
                    DnsZone.domain.in_(domains),
                    DnsZone.domain.endswith("." + nameserver),
                ),
            )
            .limit(1)
        ):
            raise ClusterConfiguration(
                "A DNS nameserver overlaps an existing hosted zone."
            )


ReplicaPhase = Literal["joining", "serving", "stale", "draining", "withdrawn"]


@dataclass(frozen=True)
class ReplicaState:
    """Interpret one persisted replica receipt and its advertisement history."""

    zone: DnsZone
    row: DnsReplica
    now: float

    @property
    def advertised(self) -> bool:
        servers = (self.zone.published or {}).get("nameservers")
        return isinstance(servers, list) and self.row.nameserver in servers

    @property
    def exposed(self) -> bool:
        # An in-flight publication can have reached PowerDNS without a receipt.
        # Keep it in the safety gates through verified withdrawal.
        return self.advertised or self.row.advertisement_epoch is not None

    @property
    def live_receipt(self) -> bool:
        row = self.row
        return (
            row.serial is not None
            and row.lease_until is not None
            and self.now < row.lease_until
            and row.dnskeys is not None
            and (
                not row.dnskeys
                or (
                    row.signature_expires_at is not None
                    and self.now < row.signature_expires_at - SIGNATURE_MARGIN
                )
            )
        )

    @property
    def current(self) -> bool:
        return self.row.serial == (self.zone.published or {}).get("serial")

    @property
    def fresh(self) -> bool:
        row = self.row
        return (
            self.live_receipt
            and row.lease_until is not None
            and row.lease_until > self.now + NS_TTL + RETRY_SECONDS
            and (
                self.current
                or (
                    self.advertised
                    and row.lag_deadline is not None
                    and self.now < row.lag_deadline
                )
            )
        )

    def phase(self, configured: bool) -> ReplicaPhase:
        if self.row.generation == 0 and not configured:
            return "withdrawn"
        if self.row.removal_epoch is not None or not configured or self.zone.retiring:
            return "draining"
        if self.fresh:
            return "serving"
        return "stale" if self.exposed or self.row.serial is not None else "joining"

    def may_advertise(self, configured: bool) -> bool:
        return configured and not self.zone.retiring and self.fresh

    def may_publish_nameserver(self, name: str) -> bool:
        until = (self.row.possible_nameservers or {}).get(name)
        return until is not None and self.now <= until + EXPIRY_SWEEP_GRACE

    def withdrawal_due(self, states: list["ReplicaState"]) -> bool:
        row = self.row
        if not self.exposed:
            return not self.advertised
        if row.removal_epoch is None or self.advertised:
            return False
        if any(state.may_publish_nameserver(row.nameserver) for state in states):
            row.retire_at = None
            return False
        if row.retire_at is None:
            row.retire_at = self.now + NS_TTL
        return self.now >= row.retire_at

    def reason(self, phase: ReplicaPhase) -> str | None:
        if self.row.error:
            return self.row.error
        if phase in ("stale", "draining") and not self.fresh:
            if self.row.signature_expires_at and (
                self.row.signature_expires_at
                <= self.now + SIGNATURE_MARGIN + NS_TTL + RETRY_SECONDS
            ):
                return "The verified DNSSEC signatures expire too soon."
            if not self.live_receipt:
                return "The replica has no unexpired serving receipt."
            if self.current:
                return "The replica's serving lease is too close to expiry."
            return "The replica did not verify the primary serial within the freshness deadline."
        return None


def zone_nameservers(
    zone: DnsZone, primary: list[str], targets: dict[str, str]
) -> list[str]:
    now = time()
    return [
        *primary,
        *(
            row.nameserver
            for row in sorted(zone.replicas, key=lambda replica: replica.nameserver)
            if ReplicaState(zone, row, now).may_advertise(
                targets.get(row.node_id) == row.nameserver
            )
        ),
    ]


def mark_advertisement(
    zone: DnsZone, nameservers: Sequence[JsonValue], epoch: int
) -> None:
    for row in zone.replicas:
        if row.nameserver in nameservers:
            row.advertisement_epoch = epoch
            row.removal_epoch = None
            row.retire_at = None


def primary_verified(
    db: Session,
    zone: DnsZone,
    previous: dict[str, JsonValue],
    nameservers: Sequence[JsonValue],
    serial: int | None,
    epoch: int,
) -> None:
    mark_advertisement(zone, nameservers, epoch)
    old = previous.get("nameservers")
    old = old if isinstance(old, list) else []
    now = time()
    for row in zone.replicas:
        was_advertised = row.nameserver in old
        advertised = row.nameserver in nameservers
        if was_advertised != advertised:
            audit(
                db,
                "dns.nameserver.advertise" if advertised else "dns.nameserver.remove",
                f"dns:{zone.domain}",
                details={
                    "node_id": row.node_id,
                    "nameserver": row.nameserver,
                    "epoch": str(epoch),
                    "serial": serial,
                    "error": row.error,
                },
            )
        if (
            row.advertisement_epoch is not None
            and row.nameserver not in nameservers
            and row.removal_epoch is None
        ):
            row.removal_epoch = epoch
            row.retire_at = None
        if row.serial != serial:
            if row.lag_deadline is None:
                row.lag_deadline = now + LAG_SECONDS
        else:
            row.lag_deadline = None


def ds_ready_at(zone: DnsZone, ds: str) -> int | None:
    published = zone.published or {}
    ready = published.get("ds_available_at")
    if not isinstance(ready, int):
        return None
    now = time()
    for row in zone.replicas:
        state = ReplicaState(zone, row, now)
        if state.exposed:
            if (
                not state.live_receipt
                or row.signing_ds != ds
                or row.ds_available_at is None
            ):
                return None
            ready = max(ready, row.ds_available_at)
    return ready


def published_rollover_id(published: dict[str, JsonValue]) -> str | None:
    signed = published.get("dnssec")
    value = signed.get("rollover_id") if isinstance(signed, dict) else None
    return value if isinstance(value, str) else None


def rollover_can_complete(zone: DnsZone, rollover_id: str, now: float) -> bool:
    published = zone.published or {}
    ready_at = published.get("rollover_ready_at")
    if (
        published_rollover_id(published) != rollover_id
        or not isinstance(ready_at, int)
        or now < ready_at
    ):
        return False
    for row in zone.replicas:
        state = ReplicaState(zone, row, now)
        if state.exposed or row.nameserver in zone.nameservers:
            seen = (row.dnskey_seen_at or {}).get(rollover_id)
            if (
                not state.live_receipt
                or seen is None
                or now < seen + ZSK_OVERLAP_SECONDS + 1
            ):
                return False
    return True


class ReplicaView(BaseModel):
    nameserver: str
    serial: int | None
    status: ReplicaPhase
    error: str | None = None


def replica_views(zone: DnsZone, settings: Settings) -> list[ReplicaView]:
    try:
        targets = members(settings)
    except ClusterConfiguration:
        targets = {row.node_id: row.nameserver for row in zone.replicas}
    now = time()
    result = []
    for row in sorted(zone.replicas, key=lambda replica: replica.nameserver):
        state = ReplicaState(zone, row, now)
        phase = state.phase(targets.get(row.node_id) == row.nameserver)
        result.append(
            ReplicaView(
                nameserver=row.nameserver,
                serial=row.serial,
                status=phase,
                error=state.reason(phase),
            )
        )
    return result


@dataclass(frozen=True)
class Dispatch:
    node: Node
    domain: str
    generation: int
    serial: int | None
    nameservers: list[str]
    records: list[JsonValue] | None
    signing_ds: str | None
    lease_until: int | None

    def audit(self, db: Session, suffix: str = "") -> None:
        action = "withdraw" if self.serial is None else "publish"
        audit(
            db,
            f"dns.replica.{action}{suffix}",
            f"dns:{self.domain}",
            details={
                "node_id": self.node.id,
                "generation": str(self.generation),
                "serial": self.serial,
            },
        )


def reserve_targets(zone: DnsZone, targets: dict[str, str]) -> bool:
    if zone.retiring or zone.published is None:
        return False
    present = {replica.node_id for replica in zone.replicas}
    added = [
        DnsReplica(node_id=node_id, nameserver=name)
        for node_id, name in targets.items()
        if node_id not in present
    ]
    zone.replicas.extend(added)
    return bool(added)


def claim(engine: Engine, settings: Settings) -> list[Dispatch]:
    targets = members(settings)
    now = time()
    with Session(engine, expire_on_commit=False) as db, write_transaction(db):
        check_members(db, targets)
        rows = db.execute(
            select(DnsReplica, DnsZone, Node)
            .join(DnsZone, DnsZone.domain == DnsReplica.domain)
            .join(Node, Node.id == DnsReplica.node_id)
            .where(DnsReplica.retry_at <= now)
            .order_by(DnsReplica.retry_at, DnsReplica.domain, DnsReplica.node_id)
            .limit(BATCH_SIZE)
        )
        jobs = []
        for replica, zone, node in rows:
            state = ReplicaState(zone, replica, now)
            configured = targets.get(node.id) == replica.nameserver
            published = zone.published
            if published is None and not (
                zone.retiring and zone.published_revision == zone.revision
            ):
                replica.retry_at = now + RETRY_SECONDS
                continue

            withdrawing = (
                not configured
                or zone.retiring
                or (state.phase(configured) == "draining" and not state.fresh)
            )
            if withdrawing and replica.generation == 0:
                db.delete(replica)
                continue
            serial = published["serial"] if published else None
            assert serial is None or type(serial) is int
            nameservers: list[str] = []
            records = None
            signed = (
                published.get("dnssec") if serial is not None and published else None
            )
            ds = signed.get("ds") if isinstance(signed, dict) else None
            rollover_id = published_rollover_id(published or {})
            if withdrawing and state.withdrawal_due(
                [ReplicaState(zone, row, now) for row in zone.replicas]
            ):
                serial, ds = None, None
            elif published is None or (
                withdrawing
                and (
                    published.get("nameservers_unverified")
                    or replica.nameserver in zone.nameservers
                    or state.advertised
                )
            ):
                replica.retry_at = now + RETRY_SECONDS
                continue
            elif published is not None:
                servers = published["nameservers"]
                records = published["records"]
                assert isinstance(servers, list) and isinstance(records, list)
                nameservers = [str(server) for server in servers]
                if (
                    withdrawing
                    and replica.served_nameservers is not None
                    and set(replica.served_nameservers) == set(nameservers)
                    and replica.signing_ds == ds
                    and (rollover_id is None or rollover_id in (replica.dnskeys or ()))
                ):
                    replica.retry_at = min(
                        replica.retire_at or (now + RETRY_SECONDS), now + RETRY_SECONDS
                    )
                    continue

            counter = db.get(Setting, GENERATION_KEY)
            if counter is None:
                counter = Setting(key=GENERATION_KEY, value=0)
                db.add(counter)
            assert isinstance(counter.value, int)
            generation = max(counter.value + 1, time_ns())
            counter.value = generation
            replica.generation = generation
            lease_until = int(now) + LEASE_SECONDS if serial is not None else None
            if lease_until is None:
                # Until the reply comes back, this replica may already be gone.
                replica.lease_until = None
            else:
                # A lost response may leave both generations possible. Renew
                # the possible lifetime only for names in the dispatched copy.
                sources = dict(replica.possible_nameservers or {})
                for name in nameservers:
                    sources[name] = max(sources.get(name, 0), lease_until)
                replica.possible_nameservers = sources
            if serial is not None and replica.signing_ds != ds:
                replica.ds_available_at = None
            replica.retry_at = now + RETRY_SECONDS
            job = Dispatch(
                node=node,
                domain=zone.domain,
                generation=generation,
                serial=serial,
                nameservers=nameservers,
                records=records,
                signing_ds=ds if isinstance(ds, str) else None,
                lease_until=lease_until,
            )
            job.audit(db, "_requested")
            jobs.append(job)
        return jobs


class SignatureRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")
    owner: str = Field(max_length=254)
    ttl: int = Field(strict=True, ge=0, le=86400)
    kind: int = Field(strict=True)
    hex: str = Field(max_length=700, pattern=r"^[0-9a-fA-F]+$")


SIGNATURES = TypeAdapter(list[SignatureRecord])


class ReplicaReceipt(BaseModel):
    model_config = ConfigDict(extra="forbid")
    generation: int = Field(strict=True, ge=1)
    serial: int | None = Field(strict=True, ge=0, le=2**32 - 1)
    dnskeys: list[str] = Field(max_length=3)
    signing_ds: str | None
    signature_expires_at: int | None = Field(strict=True, ge=1, le=2**32 - 1)
    lease_until: int | None = Field(strict=True, ge=1)


class NodeReply(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str
    ok: bool = Field(strict=True)
    result: ReplicaReceipt | None = None
    error: dict[str, str] | None = None


async def replicate(
    agent: AgentClient, settings: Settings, job: Dispatch
) -> ReplicaReceipt | str:
    params: dict[str, JsonValue] = {
        "node_id": job.node.id,
        "domain": job.domain,
        "generation": job.generation,
        "serial": job.serial,
        "nameservers": list(job.nameservers),
        "records": job.records,
        "lease_until": job.lease_until,
    }
    keys: list[str] = []
    expiry: int | None = None
    if job.signing_ds:
        try:
            export = await agent.call(
                "dns.export", {"domain": job.domain, "serial": job.serial}
            )
            signatures = SIGNATURES.validate_python(export)
        except (AgentError, ValueError):
            return "The panel could not export a complete signed zone."
        try:
            keys = sorted(
                sha256(bytes.fromhex(record.hex)).hexdigest()
                for record in signatures
                if record.kind == 48
            )
            expiry = min(
                (
                    int(record.hex[16:24], 16)
                    for record in signatures
                    if record.kind == 46
                ),
                default=None,
            )
        except ValueError:
            return "The panel returned an invalid signed zone."
        if not keys or expiry is None or job.lease_until is None:
            return "The panel returned an incomplete signed zone."
        if expiry <= time() + SIGNATURE_MARGIN + NS_TTL + RETRY_SECONDS:
            return "The panel's DNSSEC signatures expire too soon."
        params["signatures"] = [record.model_dump(mode="json") for record in signatures]
    request_id = uuid4().hex
    body = json.dumps(
        {"id": request_id, "op": "dns.replicate", "params": params}
    ).encode()
    try:
        context = await asyncio.to_thread(node_transport.tls_context, settings)
        response = await node_transport.request(
            job.node, context, b"POST", b"/v1/ops", body=body, timeout=RPC_SECONDS
        )
        if response is None:
            return "The joined node did not return a verified response."
        reply = NodeReply.model_validate_json(response)
    except (OSError, ValueError):
        return "The joined node is unavailable or returned an invalid response."
    if reply.id != request_id:
        return "The joined node returned an invalid receipt."
    if not reply.ok:
        code = (reply.error or {}).get("code")
        if code == "conflict":
            return "The joined node reported an authority or generation conflict."
        return "The joined node could not publish and verify this change."
    lease = job.lease_until
    if expiry is not None and lease is not None:
        lease = min(lease, expiry - SIGNATURE_MARGIN)
    receipt = reply.result
    if (
        reply.error is not None
        or receipt is None
        or receipt.generation != job.generation
        or receipt.serial != job.serial
        or receipt.signing_ds != job.signing_ds
        or receipt.signature_expires_at != expiry
        or receipt.dnskeys != keys
        or receipt.lease_until != lease
        or (lease is not None and lease <= time())
    ):
        return "The joined node returned an invalid receipt."
    return receipt


def finish(engine: Engine, job: Dispatch, result: ReplicaReceipt | str) -> None:
    with Session(engine) as db, write_transaction(db):
        replica = db.get(DnsReplica, (job.domain, job.node.id))
        if replica is None or replica.generation != job.generation:
            return
        now = time()
        if isinstance(result, str):
            replica.error = result
            replica.retry_at = now + RETRY_SECONDS
            return
        job.audit(db)
        zone = db.get(DnsZone, job.domain)
        assert zone is not None
        published = zone.published or {}
        state = ReplicaState(zone, replica, now)
        if result.serial is None:
            rollover = published_rollover_id(published)
            if rollover is not None and state.exposed:
                seen = (replica.dnskey_seen_at or {}).get(rollover)
                ready = int(now if seen is None else seen) + ZSK_OVERLAP_SECONDS + 1
                current = published.get("rollover_ready_at")
                zone.published = {
                    **published,
                    "rollover_ready_at": max(
                        current if isinstance(current, int) else 0, ready
                    ),
                }
            # Absence is the terminal withdrawn state. This releases the node
            # and domain reservations after the confirmed withdrawal is audited.
            db.delete(replica)
            return
        previous_keys = (replica.dnskey_seen_at or {}) if state.live_receipt else {}
        replica.dnskey_seen_at = {
            key: previous_keys.get(key, int(now)) for key in result.dnskeys
        }
        replica.error = None
        replica.serial = result.serial
        replica.served_nameservers = job.nameservers
        assert result.lease_until is not None
        replica.possible_nameservers = {
            name: result.lease_until for name in job.nameservers
        }
        replica.lease_until = result.lease_until
        replica.dnskeys = result.dnskeys
        replica.signature_expires_at = result.signature_expires_at
        if (
            replica.signing_ds != result.signing_ds
            or not previous_keys
            or replica.ds_available_at is None
        ):
            replica.ds_available_at = (
                int(now) + DNSKEY_CACHE_SECONDS + 1 if result.signing_ds else None
            )
        replica.signing_ds = result.signing_ds
        if state.current:
            replica.lag_deadline = None
        else:
            replica.lag_deadline = replica.lag_deadline or now + LAG_SECONDS
        replica.retry_at = now + (VERIFY_SECONDS if state.current else 0)
        for peer in zone.replicas:
            if peer.removal_epoch is not None and peer.retire_at is None:
                peer.retry_at = min(peer.retry_at, now)


async def reconcile(engine: Engine, agent: AgentClient, settings: Settings) -> None:
    jobs = await asyncio.to_thread(claim, engine, settings)

    async def apply(job: Dispatch) -> None:
        result = await replicate(agent, settings, job)
        if isinstance(result, str):
            logger.warning("DNS replica %s on %s: %s", job.domain, job.node.id, result)
        await asyncio.to_thread(finish, engine, job, result)

    await asyncio.gather(*(apply(job) for job in jobs))


async def run(
    engine: Engine, agent: AgentClient, settings: Settings, stop: asyncio.Event
) -> None:
    while not stop.is_set():
        try:
            current = await asyncio.to_thread(dns_settings.live, settings)
            if current.dns_enabled:
                await reconcile(engine, agent, current)
        except (OSError, ValueError, SQLAlchemyError) as error:
            logger.warning(
                "DNS replica reconciliation could not continue (%s)",
                type(error).__name__,
            )
        try:
            await asyncio.wait_for(stop.wait(), 5)
        except TimeoutError:
            pass
