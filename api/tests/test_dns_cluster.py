import asyncio
import json
from collections.abc import Callable
from hashlib import sha256
from ssl import SSLContext

import pytest
import test_sites
from conftest import FakeAgent
from pydantic import JsonValue
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session
from test_dns import DOMAIN
from test_sites import browser

from lpanel.agent import AgentClient, AgentError
from lpanel.config import Settings
from lpanel.models import AuditLog, DnsReplica, DnsZone, Node, Site
from lpanel.services import auth, dns, dns_cluster, node_transport

settings = test_sites.settings
engine = test_sites.engine

NODE = "nd_" + "a" * 32
PRIMARY = "ns1.dns.example.net"
SECONDARY = "ns2.dns.example.net"
DS = f"{DOMAIN}. IN DS 1 13 2 " + "A" * 64
KSK = "0101030d" + "11" * 64
ZSK = "0100030d" + "22" * 64
NEXT_ZSK = "0100030d" + "33" * 64
ROLLOVER_ID = sha256(bytes.fromhex(NEXT_ZSK)).hexdigest()


def signed_export(
    *, overlap: bool = False, remaining: int = 86400
) -> list[dict[str, JsonValue]]:
    keys = [KSK, ZSK, NEXT_ZSK] if overlap else [KSK, ZSK]
    return [
        {"owner": f"{DOMAIN}.", "kind": 48, "ttl": 300, "hex": key} for key in keys
    ] + [
        {
            "owner": f"{DOMAIN}.",
            "kind": 46,
            "ttl": 300,
            "hex": "00" * 8 + f"{int(dns.time()) + remaining:08x}",
        }
    ]


def configure(engine: Engine, settings: Settings) -> None:
    settings.dns_enabled = True
    settings.dns_nameservers = PRIMARY
    settings.dns_cluster_nodes = f"{NODE}={SECONDARY}"
    with Session(engine) as db, db.begin():
        db.add(
            Node(
                id=NODE,
                name="dns-node",
                types=["web"],
                network="private",
                address="192.0.2.8",
                port=7443,
                version="0.4.2",
                status="online",
                cert_fingerprint="a" * 64,
                install_secret_hash="b" * 64,
                install_expires_at=auth.utcnow(),
            )
        )
        db.add(Site(id=1, account_id=1, domain=DOMAIN, php_version="8.3"))


def publish(
    engine: Engine, settings: Settings, serial: int | None, ds: str | None = None
) -> None:
    job = dns.claim(engine, settings)
    assert job is not None and job.domain == DOMAIN
    keys = dns.DnssecReceipt(ds=ds, next_at=int(dns.time()) + 86400) if ds else None
    dns.finish(engine, job, dns.DnsReceipt(serial=serial, dnssec=keys))


class FakeNode:
    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.conflict = False
        self.bad_receipt = False
        self.wrong_keys = False
        self.generation = 0
        self.snapshot: dict[str, object] = {}
        monkeypatch.setattr(node_transport, "tls_context", lambda _: object())
        monkeypatch.setattr(node_transport, "request", self.request)

    async def request(
        self,
        node: Node,
        _context: SSLContext,
        method: bytes,
        path: bytes,
        *,
        body: bytes,
        timeout: float,
    ) -> bytes:
        assert node.id == NODE and node.cert_fingerprint == "a" * 64
        assert (method, path) == (b"POST", b"/v1/ops")
        assert timeout <= dns_cluster.RPC_SECONDS
        request = json.loads(body)
        assert request["op"] == "dns.replicate"
        params = request["params"]
        assert params["node_id"] == NODE and params["domain"] == DOMAIN
        assert params["generation"] > self.generation
        conflict = self.conflict and params["serial"] is not None
        reply: dict[str, object] = {"id": request["id"], "ok": not conflict}
        if conflict:
            reply["error"] = {
                "code": "conflict",
                "message": "local zone already exists",
            }
        else:
            self.generation = params["generation"]
            self.snapshot = params
            signatures = params.get("signatures", [])
            keys = sorted(
                sha256(bytes.fromhex(record["hex"])).hexdigest()
                for record in signatures
                if record["kind"] == 48
            )
            expiry = min(
                (
                    int(record["hex"][16:24], 16)
                    for record in signatures
                    if record["kind"] == 46
                ),
                default=None,
            )
            lease = params["lease_until"]
            reply["result"] = {
                "generation": self.generation,
                "serial": (params["serial"] or 0) + 1
                if self.bad_receipt
                else params["serial"],
                "dnskeys": keys[:2] if self.wrong_keys else keys,
                "signature_expires_at": expiry,
                "signing_ds": DS if keys else None,
                "lease_until": min(lease, expiry - dns_cluster.SIGNATURE_MARGIN)
                if expiry
                else lease,
            }
        return json.dumps(reply).encode()


@pytest.fixture
def advance(monkeypatch: pytest.MonkeyPatch) -> Callable[[float], None]:
    now = dns.time()
    monkeypatch.setattr(dns, "time", lambda: now)
    monkeypatch.setattr(dns_cluster, "time", lambda: now)

    def move(seconds: float) -> None:
        nonlocal now
        now += seconds

    return move


def test_membership_warms_up_and_drains_after_the_ns_ttl(
    engine: Engine,
    settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
    advance: Callable[[float], None],
) -> None:
    configure(engine, settings)
    node = FakeNode(monkeypatch)
    agent = AgentClient(settings.agent_socket)

    def replicate() -> None:
        asyncio.run(dns_cluster.reconcile(engine, agent, settings))

    async def remove() -> int:
        async with browser(settings) as client:
            return (await client.delete(f"/api/admin/nodes/{NODE}")).status_code

    dns.reconcile_inventory(engine, settings)
    publish(engine, settings, 1)
    dns.reconcile_inventory(engine, settings)
    node.conflict = True
    replicate()
    with Session(engine) as db:
        info = dns.admin_zone_view(dns.get_zone(db, DOMAIN), settings)
        assert info.nameservers == [PRIMARY]
        assert info.replicas[0].status == "joining"
        assert (
            info.replicas[0].error
            == "The joined node reported an authority or generation conflict."
        )
    assert asyncio.run(remove()) == 409

    node.conflict = False
    advance(dns_cluster.RETRY_SECONDS + 1)
    replicate()
    assert node.snapshot["serial"] == 1
    assert node.snapshot["nameservers"] == [PRIMARY]
    with Session(engine) as db:
        rows = list(
            db.scalars(
                select(AuditLog)
                .where(AuditLog.action.startswith("dns.replica."))
                .order_by(AuditLog.id)
            )
        )
        assert [row.action for row in rows] == [
            "dns.replica.publish_requested",
            "dns.replica.publish_requested",
            "dns.replica.publish",
        ]
        for row in rows[-2:]:
            assert row.target == f"dns:{DOMAIN}" and row.user_id is None
            assert row.details == {
                "node_id": NODE,
                "generation": str(node.generation),
                "serial": 1,
            }
    dns.reconcile_inventory(engine, settings)
    publish(engine, settings, 2)
    replicate()
    assert node.snapshot["serial"] == 2
    assert node.snapshot["nameservers"] == [PRIMARY, SECONDARY]

    settings.dns_cluster_nodes = ""
    dns.reconcile_inventory(engine, settings)
    publish(engine, settings, 3)
    replicate()
    assert node.snapshot["nameservers"] == [PRIMARY]
    replicate()
    assert asyncio.run(remove()) == 409
    with Session(engine) as db, db.begin():
        dns.enqueue(dns.get_zone(db, DOMAIN))
    publish(engine, settings, 4)
    advance(dns_cluster.NS_TTL - 1)
    replicate()
    assert node.snapshot["serial"] == 3
    advance(2)
    replicate()
    assert node.snapshot["serial"] is None
    assert node.snapshot["records"] is None
    with Session(engine) as db:
        events = list(
            db.scalars(
                select(AuditLog)
                .where(AuditLog.action.startswith("dns.replica.withdraw"))
                .order_by(AuditLog.id)
            )
        )
        assert [event.action for event in events] == [
            "dns.replica.withdraw_requested",
            "dns.replica.withdraw",
        ]
        for event in events:
            assert event.target == f"dns:{DOMAIN}" and event.user_id is None
            assert event.details == {
                "node_id": NODE,
                "generation": str(node.generation),
                "serial": None,
            }
    assert asyncio.run(remove()) == 204


@pytest.mark.parametrize("lost_receipt", [False, True])
def test_re_advertising_restarts_withdrawal_wait_even_when_replication_misses_it(
    engine: Engine,
    settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
    advance: Callable[[float], None],
    lost_receipt: bool,
) -> None:
    configure(engine, settings)
    node = FakeNode(monkeypatch)
    agent = AgentClient(settings.agent_socket)

    def replicate() -> None:
        asyncio.run(dns_cluster.reconcile(engine, agent, settings))

    dns.reconcile_inventory(engine, settings)
    publish(engine, settings, 1)
    dns.reconcile_inventory(engine, settings)
    replicate()
    dns.reconcile_inventory(engine, settings)
    publish(engine, settings, 2)
    replicate()
    member = settings.dns_cluster_nodes
    settings.dns_cluster_nodes = ""
    dns.reconcile_inventory(engine, settings)
    publish(engine, settings, 3)
    replicate()
    replicate()
    with Session(engine) as db:
        assert dns.get_zone(db, DOMAIN).replicas[0].retire_at is not None

    advance(dns_cluster.NS_TTL - 10)
    settings.dns_cluster_nodes = member
    dns.reconcile_inventory(engine, settings)
    re_advertise = dns.claim(engine, settings)
    assert re_advertise is not None
    assert re_advertise.params["nameservers"] == [PRIMARY, SECONDARY]
    if lost_receipt:
        dns.finish(engine, re_advertise, None)
        monkeypatch.setattr(dns, "monotonic_ns", lambda: re_advertise.deadline_ns + 1)
    else:
        dns.finish(engine, re_advertise, dns.DnsReceipt(serial=4))
    settings.dns_cluster_nodes = ""
    dns.reconcile_inventory(engine, settings)
    if lost_receipt:
        # The primary may still be advertising the replica. The cached NS wait
        # cannot begin until the primary confirms the latest removal.
        for _ in range(2):
            advance(dns_cluster.NS_TTL + 1)
            replicate()
            assert node.snapshot["serial"] == 3
    publish(engine, settings, 5)

    advance(11)
    replicate()
    assert node.snapshot["serial"] == 3
    advance(dns_cluster.NS_TTL - 1)
    replicate()
    assert node.snapshot["serial"] == 3
    advance(2)
    replicate()
    assert node.snapshot["serial"] is None


def test_lost_withdrawal_receipt_preserves_the_tenants_domain_reservation(
    engine: Engine,
    settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
    advance: Callable[[float], None],
) -> None:
    configure(engine, settings)
    node = FakeNode(monkeypatch)
    agent = AgentClient(settings.agent_socket)

    def replicate() -> None:
        asyncio.run(dns_cluster.reconcile(engine, agent, settings))

    dns.reconcile_inventory(engine, settings)
    publish(engine, settings, 1)
    dns.reconcile_inventory(engine, settings)
    replicate()

    with Session(engine) as db, db.begin():
        site = db.get(Site, 1)
        assert site is not None
        db.delete(site)
    dns.reconcile_inventory(engine, settings)
    publish(engine, settings, None)
    node.bad_receipt = True
    replicate()
    with Session(engine) as db:
        assert dns.reserves_names(db, {DOMAIN}, 3)
        assert dns.summarize(dns.get_zone(db, DOMAIN)).status == "withdrawing"
        [request] = db.scalars(
            select(AuditLog).where(AuditLog.action.startswith("dns.replica.withdraw"))
        )
        assert request.action == "dns.replica.withdraw_requested"
        assert request.details["generation"] == str(node.generation)
    generation = node.generation
    node.bad_receipt = False
    advance(dns_cluster.RETRY_SECONDS + 1)
    replicate()
    assert node.generation > generation
    with Session(engine) as db:
        assert not dns.reserves_names(db, {DOMAIN}, 3)
    dns.reconcile_inventory(engine, settings)
    with Session(engine) as db:
        assert db.get(DnsZone, DOMAIN) is None


def test_first_publish_conflict_can_be_withdrawn_and_node_removed(
    engine: Engine,
    settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
    advance: Callable[[float], None],
) -> None:
    configure(engine, settings)
    node = FakeNode(monkeypatch)
    node.conflict = True
    agent = AgentClient(settings.agent_socket)
    dns.reconcile_inventory(engine, settings)
    publish(engine, settings, 1)
    dns.reconcile_inventory(engine, settings)
    asyncio.run(dns_cluster.reconcile(engine, agent, settings))
    assert node.snapshot == {}

    with Session(engine) as db, db.begin():
        zone = dns.get_zone(db, DOMAIN)
        [replica] = zone.replicas
        rejected_generation = replica.generation
        assert rejected_generation > 0 and replica.error
        site = db.get(Site, 1)
        assert site is not None
        db.delete(site)

    settings.dns_cluster_nodes = ""
    dns.reconcile_inventory(engine, settings)
    publish(engine, settings, None)
    advance(dns_cluster.RETRY_SECONDS + 1)
    asyncio.run(dns_cluster.reconcile(engine, agent, settings))
    assert node.generation > rejected_generation
    assert node.snapshot["serial"] is None
    with Session(engine) as db:
        assert not dns.reserves_names(db, {DOMAIN}, 3)

    async def remove() -> None:
        async with browser(settings) as client:
            assert (await client.delete(f"/api/admin/nodes/{NODE}")).status_code == 204

    asyncio.run(remove())


@pytest.mark.parametrize(
    "bad_member", ["nd_" + "b" * 32 + "=ns3.dns.example.net", "invalid"]
)
def test_invalid_cluster_membership_does_not_stall_primary_worker(
    engine: Engine,
    settings: Settings,
    fake_agent: FakeAgent,
    bad_member: str,
) -> None:
    configure(engine, settings)
    settings.dnssec_enabled = True
    retiring = "withdraw.customer.test"
    rolling = "z-roll.customer.test"
    ds = f"{rolling}. IN DS 1 13 2 " + "A" * 64
    with Session(engine) as db, db.begin():
        for site_id, domain in [(2, retiring), (3, rolling)]:
            db.add(Site(id=site_id, account_id=1, domain=domain, php_version="8.3"))
    dns.reconcile_inventory(engine, settings)
    for domain in (DOMAIN, retiring, rolling):
        job = dns.claim(engine, settings)
        assert job is not None and job.domain == domain
        dns.finish(engine, job, dns.DnsReceipt(serial=1))
    with Session(engine) as db, db.begin():
        dns.enqueue(dns.get_zone(db, DOMAIN))
        site = db.get(Site, 2)
        assert site is not None
        db.delete(site)
        zone = dns.get_zone(db, rolling)
        zone.dnssec_enabled = True
        zone.dnssec_may_be_signed = True
        zone.dnssec_next_at = 1

    settings.dns_cluster_nodes += f" {bad_member}"

    async def exercise() -> None:
        stop = asyncio.Event()

        async def rollover() -> dict[str, JsonValue]:
            stop.set()
            return {
                "ok": True,
                "result": {
                    "serial": 2,
                    "dnssec": {"ds": ds, "next_at": int(dns.time()) + 86400},
                },
            }

        fake_agent.queue_result({"serial": None})
        fake_agent.queue_result({"serial": 2})
        fake_agent.queue_response(rollover())
        async with fake_agent.serve():
            await asyncio.wait_for(
                dns.run(engine, AgentClient(fake_agent.socket_path), settings, stop), 5
            )

    asyncio.run(exercise())
    withdrawal, update, rollover = [call["params"] for call in fake_agent.calls]
    assert withdrawal["domain"] == retiring and withdrawal["records"] is None
    assert update["domain"] == DOMAIN and update["nameservers"] == [PRIMARY]
    assert rollover["domain"] == rolling and rollover["dnssec"] == {"action": "enable"}
    with Session(engine) as db:
        assert dns.withdrawn(dns.get_zone(db, retiring))
        assert dns.summarize(dns.get_zone(db, DOMAIN)).status == "published"
        assert dns.get_zone(db, rolling).dnssec_next_at > dns.time()
        assert all(
            not zone.replicas
            for zone in (dns.get_zone(db, DOMAIN), dns.get_zone(db, rolling))
        )


@pytest.mark.parametrize("draining", [False, True])
def test_signed_zones_wait_for_replica_verification_and_dnskey_cache(
    engine: Engine,
    settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
    fake_agent: FakeAgent,
    advance: Callable[[float], None],
    draining: bool,
) -> None:
    configure(engine, settings)
    settings.dns_cluster_signed = True
    settings.dnssec_enabled = True
    node = FakeNode(monkeypatch)
    agent = AgentClient(settings.agent_socket)
    dns.reconcile_inventory(engine, settings)
    publish(engine, settings, 1)
    dns.reconcile_inventory(engine, settings)
    asyncio.run(dns_cluster.reconcile(engine, agent, settings))
    dns.reconcile_inventory(engine, settings)
    publish(engine, settings, 2)
    asyncio.run(dns_cluster.reconcile(engine, agent, settings))
    assert node.snapshot["nameservers"] == [PRIMARY, SECONDARY]

    serial = 3
    if draining:
        settings.dns_cluster_nodes = ""
        dns.reconcile_inventory(engine, settings)
        publish(engine, settings, serial)
        serial += 1

    with Session(engine) as db:
        zone = dns.get_zone(db, DOMAIN)
        revision = zone.revision
        db.rollback()
        dns.change_dnssec(
            db,
            DOMAIN,
            dns.DnssecEnable(action="enable", revision=revision),
            1,
            None,
            settings,
        )
    ds = DS
    publish(engine, settings, serial, ds)
    advance(dns.DNSKEY_CACHE_SECONDS + 2)
    with Session(engine) as db:
        zone = dns.get_zone(db, DOMAIN)
        assert zone.published is not None
        assert zone.published["nameservers"] == (
            [PRIMARY] if draining else [PRIMARY, SECONDARY]
        )
        state = dns.zone_view(zone, settings).dnssec
        assert state.ds is None and state.ds_available_at is None

    signatures = signed_export()
    fake_agent.queue_result(signatures)

    async def replicate() -> None:
        async with fake_agent.serve():
            await dns_cluster.reconcile(engine, agent, settings)

    asyncio.run(replicate())
    assert fake_agent.calls[-1]["op"] == "dns.export"
    assert node.snapshot["signatures"] == signatures
    with Session(engine) as db:
        state = dns.zone_view(dns.get_zone(db, DOMAIN), settings).dnssec
        assert state.ds is None
        assert state.ds_available_at == int(dns.time()) + dns.DNSKEY_CACHE_SECONDS + 1
    advance(dns.DNSKEY_CACHE_SECONDS)
    with Session(engine) as db:
        assert dns.zone_view(dns.get_zone(db, DOMAIN), settings).dnssec.ds is None
    advance(2)
    with Session(engine) as db:
        zone = dns.get_zone(db, DOMAIN)
        assert len(zone.replicas) == 1
        assert dns.zone_view(zone, settings).dnssec.ds == ds


def test_ds_waits_for_verified_withdrawal_of_unsigned_replica(
    engine: Engine,
    settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
    advance: Callable[[float], None],
) -> None:
    configure(engine, settings)
    settings.dns_cluster_signed = settings.dnssec_enabled = True
    node = FakeNode(monkeypatch)
    agent = AgentClient(settings.agent_socket)

    def replicate() -> None:
        asyncio.run(dns_cluster.reconcile(engine, agent, settings))

    dns.reconcile_inventory(engine, settings)
    publish(engine, settings, 1)
    dns.reconcile_inventory(engine, settings)
    replicate()
    dns.reconcile_inventory(engine, settings)
    publish(engine, settings, 2)
    replicate()
    assert node.snapshot["nameservers"] == [PRIMARY, SECONDARY]

    settings.dns_cluster_nodes = ""
    dns.reconcile_inventory(engine, settings)
    publish(engine, settings, 3)
    replicate()
    assert node.snapshot["nameservers"] == [PRIMARY]
    assert "signatures" not in node.snapshot

    with Session(engine) as db:
        dns.change_dnssec(
            db, DOMAIN, dns.DnssecEnable(action="enable", revision=3), 1, None, settings
        )
    ds = DS
    publish(engine, settings, 4, ds)
    advance(dns.DNSKEY_CACHE_SECONDS + 2)
    replicate()  # The replica's NS cache wait starts here.
    assert node.snapshot["serial"] == 3
    with Session(engine) as db:
        state = dns.admin_zone_view(dns.get_zone(db, DOMAIN), settings).dnssec
        assert state.ds is None and state.ds_available_at is None

    advance(dns_cluster.NS_TTL + 1)
    node.bad_receipt = True
    replicate()
    assert node.snapshot["serial"] is None
    with Session(engine) as db:
        zone = dns.get_zone(db, DOMAIN)
        assert zone.replicas[0].error == "The joined node returned an invalid receipt."
        state = dns.admin_zone_view(zone, settings).dnssec
        assert state.ds is None and state.ds_available_at is None

    advance(dns_cluster.RETRY_SECONDS + 1)
    node.bad_receipt = False
    replicate()
    with Session(engine) as db:
        zone = dns.get_zone(db, DOMAIN)
        assert not zone.replicas
        assert dns.admin_zone_view(zone, settings).dnssec.ds == ds


def test_rollover_waits_for_verified_overlap_on_the_advertised_replica(
    engine: Engine,
    settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
    fake_agent: FakeAgent,
    advance: Callable[[float], None],
) -> None:
    configure(engine, settings)
    settings.dnssec_enabled = settings.dns_cluster_signed = True
    node = FakeNode(monkeypatch)
    agent = AgentClient(fake_agent.socket_path)
    monkeypatch.setattr(dns_cluster, "ZSK_OVERLAP_SECONDS", 180)

    def replicate(*, signed: bool = False, overlap: bool = False) -> None:
        if signed:
            fake_agent.queue_result(signed_export(overlap=overlap))

        async def run() -> None:
            async with fake_agent.serve():
                await dns_cluster.reconcile(engine, agent, settings)

        asyncio.run(run())

    dns.reconcile_inventory(engine, settings)
    publish(engine, settings, 1)
    dns.reconcile_inventory(engine, settings)
    replicate()
    dns.reconcile_inventory(engine, settings)
    publish(engine, settings, 2)
    replicate()
    assert node.snapshot["nameservers"] == [PRIMARY, SECONDARY]

    with Session(engine) as db:
        dns.change_dnssec(
            db, DOMAIN, dns.DnssecEnable(action="enable", revision=2), 1, None, settings
        )
    ds = DS
    signed = dns.DnssecReceipt(ds=ds, next_at=int(dns.time()) + 10)
    job = dns.claim(engine, settings)
    assert job is not None
    dns.finish(engine, job, dns.DnsReceipt(serial=3, dnssec=signed))
    replicate(signed=True)

    advance(11)
    job = dns.claim(engine, settings)
    assert job is not None and job.params["dnssec"] == {"action": "enable"}
    rollover_id = ROLLOVER_ID
    overlap = dns.DnssecReceipt(
        ds=ds,
        next_at=int(dns.time()) + dns_cluster.ZSK_OVERLAP_SECONDS,
        rollover_id=rollover_id,
    )
    dns.finish(engine, job, dns.DnsReceipt(serial=4, dnssec=overlap))
    advance(dns_cluster.ZSK_OVERLAP_SECONDS + 2)
    assert dns.claim(engine, settings) is None

    node.wrong_keys = True
    replicate(signed=True, overlap=True)
    assert dns.claim(engine, settings) is None
    with Session(engine) as db:
        assert (
            dns.get_zone(db, DOMAIN).replicas[0].error
            == "The joined node returned an invalid receipt."
        )
    node.wrong_keys = False
    advance(dns_cluster.RETRY_SECONDS + 1)
    replicate(signed=True, overlap=True)
    advance(dns_cluster.ZSK_OVERLAP_SECONDS - 10)
    assert dns.claim(engine, settings) is None

    with Session(engine) as db, db.begin():
        dns.enqueue(dns.get_zone(db, DOMAIN))
    edit = dns.claim(engine, settings)
    assert edit is not None and edit.params["dnssec"] == {"action": "enable"}
    dns.finish(engine, edit, dns.DnsReceipt(serial=5, dnssec=overlap))
    replicate(signed=True, overlap=True)
    advance(12)
    retirement = dns.claim(engine, settings)
    assert retirement is not None and retirement.params["dnssec"] == {
        "action": "complete_rollover",
        "rollover_id": rollover_id,
    }

    with Session(engine) as db, db.begin():
        dns.get_zone(db, DOMAIN).replicas[0].lease_until = int(dns.time())
    rotated = dns.DnssecReceipt(ds=ds, next_at=int(dns.time()) + 90 * 86400)

    async def reject_retirement() -> None:
        fake_agent.queue_result({"serial": 6, "dnssec": rotated.model_dump()})
        async with fake_agent.serve():
            with pytest.raises(AgentError):
                await asyncio.to_thread(
                    dns.publish, engine, agent, settings, retirement
                )

    asyncio.run(reject_retirement())
    assert not fake_agent.dns_authorizations

    # An expired replica receipt must still allow recovery when a previous retirement
    # succeeded on the agent but the panel never finished recording the receipt.
    monkeypatch.setattr(dns, "monotonic_ns", lambda: retirement.deadline_ns + 1)
    recovery = dns.claim(engine, settings)
    assert recovery is not None and recovery.params["dnssec"] == {"action": "enable"}
    dns.finish(engine, recovery, dns.DnsReceipt(serial=6, dnssec=rotated))
    replicate(signed=True)
    assert node.snapshot["serial"] == 6
    assert dns.claim(engine, settings) is None


def test_rollover_waits_out_cached_signatures_from_a_withdrawn_replica(
    engine: Engine,
    settings: Settings,
    advance: Callable[[float], None],
) -> None:
    configure(engine, settings)
    settings.dns_cluster_nodes = ""
    dns.reconcile_inventory(engine, settings)
    publish(engine, settings, 1)
    with Session(engine) as db, db.begin():
        zone = dns.get_zone(db, DOMAIN)
        assert zone.published is not None
        zone.replicas.append(
            DnsReplica(
                node_id=NODE,
                nameserver=SECONDARY,
                serial=1,
                generation=1,
                advertisement_epoch=1,
                removal_epoch=2,
                served_nameservers=[PRIMARY],
            )
        )
        zone.dnssec_enabled = True
        dns.enqueue(zone)

    job = dns.claim(engine, settings)
    assert job is not None
    rollover_id = "c" * 64
    overlap = dns.DnssecReceipt(
        ds=f"{DOMAIN}. IN DS 1 13 2 " + "A" * 64,
        next_at=int(dns.time()) + dns_cluster.ZSK_OVERLAP_SECONDS,
        rollover_id=rollover_id,
    )
    dns.finish(engine, job, dns.DnsReceipt(serial=2, dnssec=overlap))
    [refresh] = dns_cluster.claim(engine, settings)
    assert refresh.serial == 2
    dns_cluster.finish(
        engine, refresh, "The panel could not export a complete signed zone."
    )
    advance(dns_cluster.ZSK_OVERLAP_SECONDS + 2)
    assert dns.claim(engine, settings) is None

    [withdrawal] = dns_cluster.claim(engine, settings)
    assert withdrawal.serial is None
    dns_cluster.finish(
        engine,
        withdrawal,
        dns_cluster.ReplicaReceipt(
            generation=withdrawal.generation,
            serial=None,
            dnskeys=[],
            signing_ds=None,
            signature_expires_at=None,
            lease_until=None,
        ),
    )
    assert dns.claim(engine, settings) is None
    advance(dns_cluster.ZSK_OVERLAP_SECONDS + 2)
    retirement = dns.claim(engine, settings)
    assert retirement is not None and retirement.params["dnssec"] == {
        "action": "complete_rollover",
        "rollover_id": rollover_id,
    }


def test_reachable_lagging_replica_ages_out_and_can_join_again(
    engine: Engine,
    settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
    advance: Callable[[float], None],
) -> None:
    configure(engine, settings)
    node = FakeNode(monkeypatch)
    agent = AgentClient(settings.agent_socket)

    def replicate() -> None:
        asyncio.run(dns_cluster.reconcile(engine, agent, settings))

    dns.reconcile_inventory(engine, settings)
    publish(engine, settings, 1)
    dns.reconcile_inventory(engine, settings)
    replicate()
    dns.reconcile_inventory(engine, settings)
    publish(engine, settings, 2)
    replicate()
    with Session(engine) as db, db.begin():
        zone = dns.get_zone(db, DOMAIN)
        assert dns.admin_zone_view(zone, settings).replicas[0].status == "serving"
        dns.enqueue(zone)
    publish(engine, settings, 3)
    node.conflict = True
    replicate()
    assert node.snapshot["serial"] == 2
    advance(dns_cluster.LAG_SECONDS - 1)
    dns.reconcile_inventory(engine, settings)
    with Session(engine) as db, db.begin():
        zone = dns.get_zone(db, DOMAIN)
        assert zone.nameservers == [PRIMARY, SECONDARY]
        dns.enqueue(zone)
    publish(
        engine, settings, 4
    )  # Further edits cannot extend the original lag deadline.
    advance(2)
    dns.reconcile_inventory(engine, settings)
    with Session(engine) as db:
        info = dns.admin_zone_view(dns.get_zone(db, DOMAIN), settings)
        assert info.nameservers == [PRIMARY]
        assert info.replicas[0].status == "stale"
        assert info.replicas[0].error
    publish(engine, settings, 5)
    replicate()
    with Session(engine) as db:
        info = dns.admin_zone_view(dns.get_zone(db, DOMAIN), settings)
        assert info.replicas[0].status == "draining"
        removal = db.scalar(
            select(AuditLog).where(AuditLog.action == "dns.nameserver.remove")
        )
        assert removal is not None and removal.details["error"]
        row = dns.get_zone(db, DOMAIN).replicas[0]
        assert row.possible_nameservers is not None
        possible_until = row.possible_nameservers[SECONDARY]
    advance(possible_until - dns.time() + dns_cluster.EXPIRY_SWEEP_GRACE + 1)
    replicate()  # No live copy can advertise this nameserver now.
    advance(dns_cluster.NS_TTL + 1)
    replicate()
    assert node.snapshot["serial"] is None
    with Session(engine) as db:
        assert not dns.get_zone(db, DOMAIN).replicas
    node.conflict = False
    dns.reconcile_inventory(engine, settings)
    replicate()
    dns.reconcile_inventory(engine, settings)
    publish(engine, settings, 6)
    assert node.snapshot["serial"] == 5
    with Session(engine) as db:
        assert dns.admin_zone_view(dns.get_zone(db, DOMAIN), settings).nameservers == [
            PRIMARY,
            SECONDARY,
        ]


@pytest.mark.parametrize("action", ["enable", "disable"])
def test_dnssec_change_and_audit_commit_before_admin_display(
    engine: Engine,
    settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
    action: str,
) -> None:
    configure(engine, settings)
    settings.dnssec_enabled = settings.dns_cluster_signed = True
    dns.reconcile_inventory(engine, settings)
    publish(engine, settings, 1)
    change: dns.DnssecEnable | dns.DnssecDisable
    if action == "enable":
        change = dns.DnssecEnable(action="enable", revision=1)
    else:
        with Session(engine) as db, db.begin():
            zone = dns.get_zone(db, DOMAIN)
            zone.dnssec_enabled = zone.dnssec_may_be_signed = True
        settings.dns_cluster_nodes += " malformed"
        change = dns.DnssecDisable(action="disable", revision=1, previous_ds_ttl=86400)

    def fail_display(*_args: object) -> None:
        raise ValueError("display failed")

    monkeypatch.setattr(dns, "admin_zone_view", fail_display)
    with Session(engine) as db, pytest.raises(ValueError, match="display failed"):
        dns.change_dnssec(db, DOMAIN, change, 1, None, settings)
    with Session(engine) as db:
        zone = dns.get_zone(db, DOMAIN)
        assert zone.dnssec_enabled == (action == "enable")
        assert zone.revision == 2
        event = db.scalar(
            select(AuditLog).where(AuditLog.action == f"dns.dnssec_{action}")
        )
        assert (
            event is not None and event.details["disable_at"] == zone.dnssec_disable_at
        )
        assert (zone.dnssec_disable_at is not None) == (action == "disable")
