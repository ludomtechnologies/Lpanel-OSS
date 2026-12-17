import asyncio
from collections.abc import AsyncIterator
from pathlib import Path

import pytest
import test_sites
from alembic import command
from conftest import FakeAgent
from pydantic import JsonValue
from sqlalchemy import Engine, select, text
from sqlalchemy.orm import Session
from test_sites import ADMIN_HEADERS, CLIENT_HEADERS, SITES, browser

from lpanel.agent import AgentClient, AgentConflictError
from lpanel.config import Settings
from lpanel.db import (
    migrate,
    migration_config,
    migration_transaction,
    write_transaction,
)
from lpanel.middleware import API_BODY_LIMIT, DNS_BODY_LIMIT
from lpanel.models import Account, AuditLog, DnsZone, Site, SiteDomainAssignment
from lpanel.services import dns, sites

settings = test_sites.settings
engine = test_sites.engine

CLIENT_ZONES = "/api/client/dns/zones"
ADMIN_ZONES = "/api/admin/dns/zones"
TEMPLATE = "/api/admin/dns/template"
DOMAIN = "shop.customer.test"
ALIAS = "shop.alias.test"
OTHER = "other.tenant.test"
RECORD = {"name": "www", "type": "AAAA", "ttl": 600, "value": "2001:db8::1"}


def seed(settings: Settings, engine: Engine) -> None:
    settings.dns_enabled = True
    settings.dns_nameservers = "ns1.dns.example.net ns2.dns.example.net"
    settings.public_ip = "192.0.2.2"
    settings.dns_ipv6 = "2001:db8::2"
    with Session(engine) as db, db.begin():
        db.add_all(
            [
                Site(
                    id=1,
                    account_id=1,
                    domain=DOMAIN,
                    aliases=[ALIAS],
                    php_version="8.3",
                ),
                Site(id=2, account_id=2, domain=OTHER, php_version="8.3"),
            ]
        )
    dns.reconcile_inventory(engine, settings)


def test_client_and_admin_dns_authorization_validation_and_audit(
    settings: Settings, engine: Engine, fake_agent: FakeAgent
) -> None:
    seed(settings, engine)

    async def exercise() -> None:
        async with fake_agent.serve(), browser(settings) as client:
            headers = {**CLIENT_HEADERS, "Host": settings.panel_domain}
            response = await client.get(CLIENT_ZONES, headers=headers)
            assert response.status_code == 200
            assert {row["domain"] for row in response.json()} == {DOMAIN, ALIAS}
            assert (
                await client.get(f"{CLIENT_ZONES}/{OTHER}", headers=headers)
            ).status_code == 404
            assert (
                await client.put(
                    f"{CLIENT_ZONES}/{OTHER}",
                    headers=headers,
                    json={"revision": 1, "records": [RECORD]},
                )
            ).status_code == 404
            assert (await client.get(ADMIN_ZONES, headers=headers)).status_code == 403
            assert (
                await client.get(
                    ADMIN_ZONES,
                    headers={**ADMIN_HEADERS, "Host": settings.panel_domain},
                )
            ).status_code == 403
            assert (
                await client.put(TEMPLATE, headers=headers, json={"records": []})
            ).status_code == 403
            assert fake_agent.calls == []

            response = await client.get(ADMIN_ZONES)
            assert {row["domain"] for row in response.json()["items"]} == {
                DOMAIN,
                ALIAS,
                OTHER,
            }
            original = (
                await client.get(f"{CLIENT_ZONES}/{DOMAIN}", headers=headers)
            ).json()
            assert {record["type"] for record in original["records"]} == {
                "A",
                "AAAA",
                "MX",
                "TXT",
                "CAA",
            }
            assert original["nameservers"] == [
                "ns1.dns.example.net",
                "ns2.dns.example.net",
            ]
            assert original["status"] == "pending"
            url = f"{CLIENT_ZONES}/{DOMAIN}"
            edit = {"revision": original["revision"], "records": [RECORD]}
            missing_csrf = {**headers, "X-CSRF-Token": ""}
            assert (
                await client.put(url, headers=missing_csrf, json=edit)
            ).status_code == 403
            assert (
                await client.put(
                    url, headers=headers, json={**edit, "records": [RECORD] * 101}
                )
            ).status_code == 422
            assert (
                await client.put(
                    url,
                    headers=headers,
                    json={**edit, "records": [{**RECORD, "type": "NS"}]},
                )
            ).status_code == 422
            assert fake_agent.calls == []

            fake_agent.queue_error("validation", "record 1: invalid record value")
            response = await client.put(url, headers=headers, json=edit)
            assert response.status_code == 422
            assert response.json()["detail"] == "record 1: invalid record value"
            assert (await client.get(url, headers=headers)).json() == original

            fake_agent.queue_result({})
            response = await client.put(url, headers=headers, json=edit)
            assert response.status_code == 200
            assert response.json()["records"] == [RECORD]
            assert response.json()["status"] == "pending"
            assert response.json()["revision"] == original["revision"] + 1
            assert (
                await client.put(url, headers=headers, json=edit)
            ).status_code == 409

            fake_agent.queue_result({})
            assert (
                await client.put(TEMPLATE, json={"records": [RECORD]})
            ).status_code == 200
            assert (await client.get(TEMPLATE)).json()["records"] == [RECORD]

    asyncio.run(exercise())
    assert [call["op"] for call in fake_agent.calls] == ["dns.validate"] * 3
    with Session(engine) as db, db.begin():
        logs = db.scalars(select(AuditLog).order_by(AuditLog.id)).all()
        assert [(log.action, log.user_id) for log in logs] == [
            ("dns.change", 2),
            ("dns.template_change", 1),
        ]
        db.add(Site(id=3, account_id=2, domain="new.customer.test", php_version="8.3"))
    dns.reconcile_inventory(engine, settings)
    with Session(engine) as db:
        new = db.get(DnsZone, "new.customer.test")
        assert new is not None and new.records == [RECORD]


def test_worker_publishes_and_retries_an_uncertain_revision(
    settings: Settings,
    engine: Engine,
    fake_agent: FakeAgent,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seed(settings, engine)
    cutoff = 100_000_000_000
    monkeypatch.setattr(dns, "monotonic_ns", lambda: cutoff)
    job = dns.claim(engine, settings)
    assert job is not None and job.domain == OTHER
    dns.finish(engine, job, None)
    with Session(engine) as db, db.begin():
        zone = db.get(DnsZone, OTHER)
        assert zone is not None and zone.failed
        zone.retry_at = 0
        for name in (DOMAIN, ALIAS):
            pending = db.get(DnsZone, name)
            assert pending is not None
            pending.published_revision = pending.revision
    assert dns.claim(engine, settings) is None
    cutoff += 20_000_000_000

    async def exercise() -> None:
        stop = asyncio.Event()

        async def reply() -> dict[str, JsonValue]:
            stop.set()
            return {"ok": True, "result": {"serial": 1}}

        fake_agent.queue_response(reply())
        async with fake_agent.serve():
            await asyncio.wait_for(
                dns.run(engine, AgentClient(fake_agent.socket_path), settings, stop), 5
            )

    asyncio.run(exercise())
    [call] = fake_agent.calls
    assert call["op"] == "dns.apply"
    assert call["params"]["domain"] == OTHER
    assert fake_agent.dns_authorizations == [call["params"]["ownership_generation"]]
    with Session(engine) as db:
        zone = db.get(DnsZone, OTHER)
        assert zone is not None and zone.published is not None
        assert zone.published["serial"] == 1
        assert dns.summarize(zone).status == "published"
    dns.finish(engine, job, dns.DnsReceipt(serial=2))
    with Session(engine) as db:
        zone = db.get(DnsZone, OTHER)
        assert zone is not None and zone.published is not None
        assert zone.published["serial"] == 1


@pytest.mark.parametrize("failed_at", [None, "dns", "acme"])
def test_tls_parked_domain_publishes_before_acme_and_withdraws_on_failure(
    settings: Settings,
    engine: Engine,
    fake_agent: FakeAgent,
    monkeypatch: pytest.MonkeyPatch,
    failed_at: str | None,
) -> None:
    seed(settings, engine)
    name = "parked.customer-dns.test"
    desired = {"aliases": [ALIAS], "pointers": [name]}
    now = dns.time()
    cutoff = dns.monotonic_ns()
    monkeypatch.setattr(dns, "time", lambda: now)
    monkeypatch.setattr(dns, "monotonic_ns", lambda: cutoff)
    with Session(engine) as db, db.begin():
        db.get_one(Site, 1).ssl_enabled = True
        db.add(SiteDomainAssignment(account_id=1, domain=name))

    async def dns_reply() -> dict[str, JsonValue]:
        # FakeAgent has received the publication authorization. The DNS apply
        # can still be in progress while another SQLite writer runs.
        with Session(engine) as db, write_transaction(db, busy_timeout_ms=100):
            zone = db.get_one(DnsZone, name)
            assert zone.published is None
            assert db.get_one(Site, 1).pointers == []
            assert {
                "name": "@",
                "type": "A",
                "ttl": 300,
                "value": "192.0.2.2",
            } in zone.records
        if failed_at == "dns":
            return {
                "ok": False,
                "error": {"code": "command_failed", "message": "DNS failed"},
            }
        return {"ok": True, "result": {"serial": 42}}

    async def acme_reply() -> dict[str, JsonValue]:
        with Session(engine) as db, write_transaction(db, busy_timeout_ms=100):
            zone = db.get_one(DnsZone, name)
            assert zone.published is not None and zone.published["serial"] == 42
            assert zone.published_revision == zone.revision
            assert db.get_one(Site, 1).pointers == []
            assert name not in {row.domain for row in dns.client_zones(db, 2)}
        if failed_at == "acme":
            return {
                "ok": False,
                "error": {"code": "command_failed", "message": "ACME failed"},
            }
        return {"ok": True, "result": desired}

    async def exercise() -> None:
        async with fake_agent.serve(), browser(settings) as client:
            fake_agent.queue_response(dns_reply())
            if failed_at != "dns":
                fake_agent.queue_response(acme_reply())
            response = await client.patch(
                f"https://{settings.panel_domain}/api/client/sites/1/domains",
                json=desired,
                headers=CLIENT_HEADERS,
            )
            assert response.status_code == (502 if failed_at else 200), response.text

    asyncio.run(exercise())
    assert [call["op"] for call in fake_agent.calls] == (
        ["dns.apply"] if failed_at == "dns" else ["dns.apply", "site.set_aliases"]
    )
    with Session(engine) as db:
        site = db.get_one(Site, 1)
        assert site.pending_operation is None
        assert site.pointers == ([] if failed_at else [name])
        assert db.get_one(DnsZone, name).retiring is bool(failed_at)
    if failed_at:
        now += dns.RETRY_SECONDS + 1
        cutoff += (dns.DISPATCH_SECONDS + 1) * 10**9
        job = dns.claim(engine, settings)
        assert job is not None and job.domain == name and job.params["records"] is None
        dns.finish(engine, job, dns.DnsReceipt(serial=None))
        dns.reconcile_inventory(engine, settings)
        with Session(engine) as db:
            assert db.get(DnsZone, name) is None


@pytest.mark.parametrize("template", [False, True])
def test_dns_writes_accept_large_record_sets_and_enforce_their_body_limit(
    settings: Settings, engine: Engine, fake_agent: FakeAgent, template: bool
) -> None:
    seed(settings, engine)
    records = [
        {"name": f"txt{i}", "type": "TXT", "ttl": 300, "value": "\\" * 1020}
        for i in range(dns.MAX_RECORDS)
    ]
    url = TEMPLATE if template else f"{CLIENT_ZONES}/{DOMAIN}"
    headers = (
        ADMIN_HEADERS if template else {**CLIENT_HEADERS, "Host": settings.panel_domain}
    )
    payload = {"records": records} if template else {"revision": 1, "records": records}

    async def chunks() -> AsyncIterator[bytes]:
        yield b" " * DNS_BODY_LIMIT
        yield b" "

    async def exercise() -> None:
        async with fake_agent.serve(), browser(settings) as client:
            fake_agent.queue_result({})
            saved = await client.put(url, headers=headers, json=payload)
            assert len(saved.request.content) > API_BODY_LIMIT
            assert saved.status_code == 200, saved.text
            assert saved.json()["records"] == records

            for oversized in (b" " * (DNS_BODY_LIMIT + 1), chunks()):
                response = await client.put(url, headers=headers, content=oversized)
                assert response.status_code == 413
                assert response.json()["detail"] == "DNS request too large."
            response = await client.post(url, headers=headers, json=payload)
            assert response.status_code == 413
            assert response.json()["detail"] == "API request too large."

    asyncio.run(exercise())
    [call] = fake_agent.calls
    assert call["op"] == "dns.validate"
    assert call["params"]["records"] == records


def test_dns_expansion_checks_license_per_record_set(
    settings: Settings, engine: Engine
) -> None:
    seed(settings, engine)

    def deny_expansion() -> None:
        raise PermissionError("license restricted")

    with Session(engine) as db:
        existing = dns.zone_view(dns.get_zone(db, DOMAIN, 2), settings)
        db.rollback()
        # Overall record count drops, but the apex A record set gains a member.
        addresses = [record for record in existing.records if record.type == "A"]
        expanded = [*addresses, addresses[0].model_copy(update={"value": "192.0.2.8"})]
        with pytest.raises(PermissionError, match="license restricted"):
            dns.change_zone(
                db,
                DOMAIN,
                dns.DnsChange(revision=existing.revision, records=expanded),
                2,
                None,
                settings=settings,
                authorize_add=deny_expansion,
            )
        changed = dns.change_zone(
            db,
            DOMAIN,
            dns.DnsChange(revision=existing.revision, records=expanded[1:]),
            2,
            None,
            settings=settings,
            authorize_add=deny_expansion,
        )
        assert changed.records == expanded[1:]


def test_withdraws_old_authority_before_publishing_a_different_tenants_child(
    settings: Settings, engine: Engine
) -> None:
    seed(settings, engine)
    child = f"other.{DOMAIN}"
    with Session(engine) as db, db.begin():
        db.add(Site(id=3, account_id=2, domain=child, php_version="8.3"))
        db.add(Site(id=4, account_id=2, domain="example.test", php_version="8.3"))
        for zone in db.scalars(select(DnsZone)):
            zone.published_revision = zone.revision
    dns.reconcile_inventory(engine, settings)
    withdrawal = dns.claim(engine, settings)
    assert withdrawal is not None and withdrawal.domain == DOMAIN
    assert withdrawal.params["records"] is None
    assert dns.claim(engine, settings) is None
    dns.finish(engine, withdrawal, dns.DnsReceipt(serial=None))
    child_zone = dns.claim(engine, settings)
    assert child_zone is not None and child_zone.domain == child
    dns.finish(engine, child_zone, dns.DnsReceipt(serial=1))
    assert dns.claim(engine, settings) is None

    with Session(engine) as db, db.begin():
        site = db.get(Site, 1)
        assert site is not None
        site.aliases = []
    dns.reconcile_inventory(engine, settings)
    withdrawal = dns.claim(engine, settings)
    assert withdrawal is not None and withdrawal.domain == ALIAS
    assert withdrawal.params["records"] is None
    dns.finish(engine, withdrawal, dns.DnsReceipt(serial=None))
    dns.reconcile_inventory(engine, settings)
    with Session(engine) as db:
        assert db.get(DnsZone, ALIAS) is None
        assert db.get(DnsZone, "example.test") is None


def test_domain_reuse_starts_with_a_new_tenants_template(
    settings: Settings, engine: Engine
) -> None:
    seed(settings, engine)
    with Session(engine) as db, db.begin():
        zone = db.get(DnsZone, DOMAIN)
        assert zone is not None
        zone.records = [
            {"name": "@", "type": "TXT", "ttl": 300, "value": "old verification"}
        ]
        for entry in db.scalars(select(DnsZone)):
            entry.published_revision = entry.revision
        dns.enqueue(zone)
        old = db.get(Site, 1)
        assert old is not None
        db.delete(old)
        db.flush()
        db.add(Site(id=5, account_id=2, domain=DOMAIN, php_version="8.3"))
    # A pending revision from the prior owner is ineligible even if inventory
    # reconciliation has not run since the reassignment.
    assert dns.claim(engine, settings) is None
    dns.reconcile_inventory(engine, settings)
    for expected in sorted([DOMAIN, ALIAS]):
        job = dns.claim(engine, settings)
        assert (
            job is not None and job.domain == expected and job.params["records"] is None
        )
        dns.finish(engine, job, dns.DnsReceipt(serial=None))
    dns.reconcile_inventory(engine, settings)
    dns.reconcile_inventory(engine, settings)
    job = dns.claim(engine, settings)
    assert job is not None and job.domain == DOMAIN
    assert all("old verification" not in str(value) for value in job.params.values())


@pytest.mark.parametrize("confirmed", [False, True])
def test_parked_zone_withdrawal_waits_for_confirmed_removal(
    settings: Settings, engine: Engine, fake_agent: FakeAgent, confirmed: bool
) -> None:
    seed(settings, engine)
    with Session(engine) as db, db.begin():
        site = db.get_one(Site, 1)
        site.aliases = []
        site.pointers = [ALIAS]
        site.ssl_enabled = True
        for zone in db.scalars(select(DnsZone)):
            zone.published_revision = zone.revision
        parked = db.get_one(DnsZone, ALIAS)
        parked.records = [RECORD]
        parked.published = {
            "serial": 1,
            "records": [RECORD],
            "nameservers": parked.nameservers,
        }
        dns.enqueue(parked)

    async def exercise() -> None:
        started, complete = asyncio.Event(), asyncio.Event()

        async def agent_reply() -> dict[str, JsonValue]:
            started.set()
            await complete.wait()
            if confirmed:
                return {"ok": True, "result": {"aliases": [], "pointers": []}}
            return {
                "ok": False,
                "error": {"code": "command_failed", "message": "ACME failed"},
            }

        async with fake_agent.serve(), browser(settings) as client:
            fake_agent.queue_response(agent_reply())
            edit = asyncio.create_task(
                client.patch(
                    f"https://{settings.panel_domain}/api/client/sites/1/domains",
                    json={"aliases": [], "pointers": []},
                    headers=CLIENT_HEADERS,
                )
            )
            try:
                await asyncio.wait_for(started.wait(), timeout=5)
                dns.reconcile_inventory(engine, settings)
                assert dns.claim(engine, settings) is None
                with Session(engine) as db:
                    parked = db.get_one(DnsZone, ALIAS)
                    assert not parked.retiring and parked.records == [RECORD]
                    assert parked.published is not None
            finally:
                complete.set()
                response = await edit
            assert response.status_code == (200 if confirmed else 502), response.text

    asyncio.run(exercise())

    dns.reconcile_inventory(engine, settings)
    job = dns.claim(engine, settings)
    assert job is not None and job.domain == ALIAS
    assert job.params["records"] == (None if confirmed else [RECORD])
    dns.finish(engine, job, dns.DnsReceipt(serial=None if confirmed else 2))
    dns.reconcile_inventory(engine, settings)
    with Session(engine) as db:
        parked = db.get(DnsZone, ALIAS)
        if confirmed:
            assert parked is None
        else:
            assert parked is not None and parked.records == [RECORD]
            assert db.get_one(Site, 1).pointers == [ALIAS]


@pytest.mark.parametrize("change", ["account", "wildcard", "canonical", "revision"])
def test_agent_dispatch_rechecks_ownership_after_claim(
    settings: Settings, engine: Engine, fake_agent: FakeAgent, change: str
) -> None:
    seed(settings, engine)
    with Session(engine) as db, db.begin():
        for zone in db.scalars(select(DnsZone).where(DnsZone.domain != DOMAIN)):
            zone.published_revision = zone.revision
    job = dns.claim(engine, settings)
    assert job is not None and job.domain == DOMAIN

    async def change_before_authorization() -> dict[str, JsonValue]:
        with Session(engine) as db, db.begin():
            if change == "account":
                site = db.get(Site, 1)
                assert site is not None
                site.account_id = 2
            elif change == "revision":
                zone = db.get(DnsZone, DOMAIN)
                assert zone is not None
                dns.enqueue(zone)
            else:
                other = db.get(Site, 2)
                assert other is not None
                other.aliases = [
                    f"*.{DOMAIN}"
                    if change == "wildcard"
                    else f"Legacy.{DOMAIN.upper()}."
                ]
        return {"ok": True, "result": {"serial": 1}}

    async def exercise() -> None:
        fake_agent.queue_response(change_before_authorization())
        async with fake_agent.serve():
            with pytest.raises(AgentConflictError, match="ownership changed"):
                await asyncio.to_thread(
                    dns.publish,
                    engine,
                    AgentClient(fake_agent.socket_path),
                    settings,
                    job,
                )

    asyncio.run(exercise())
    assert len(fake_agent.calls) == 1
    assert fake_agent.dns_authorizations == []
    with Session(engine) as db:
        zone = db.get(DnsZone, DOMAIN)
        assert zone is not None and dns.summarize(zone).status == "pending"


@pytest.mark.parametrize("source", ["legacy", "invalid", "pending", "mail", "account"])
def test_edit_and_template_creation_use_the_complete_account_namespace(
    settings: Settings, engine: Engine, source: str
) -> None:
    seed(settings, engine)
    child = f"Legacy.{DOMAIN.upper()}."
    with Session(engine) as db, db.begin():
        if source == "mail":
            db.execute(
                text("CREATE TABLE mail_domains (domain TEXT, account_id INTEGER)")
            )
            db.execute(
                text("INSERT INTO mail_domains VALUES (:domain, 2)"), {"domain": child}
            )
        elif source == "account":
            # Different hosting accounts can have the same panel user.
            account = db.get(Account, 2)
            assert account is not None
            account.owner_user_id = 2
            site = db.get(Site, 2)
            assert site is not None
            site.aliases = [child]
        else:
            site = db.get(Site, 2)
            assert site is not None
            if source == "pending":
                site.pending_operation = {"action": "set_aliases", "aliases": [child]}
            else:
                label = "Legacy" if source == "legacy" else "_historic"
                site.aliases = [f"{label}。{DOMAIN.upper().replace('.', '。')}。"]

    with Session(engine) as db:
        edit = dns.DnsChange(revision=1, records=[])
        with pytest.raises(dns.ZoneConflict, match="cannot currently publish"):
            dns.validate_change(db, DOMAIN, edit, 2, settings)
        with pytest.raises(dns.ZoneConflict, match="cannot currently publish"):
            dns.change_zone(
                db, DOMAIN, edit, 2, None, settings=settings, authorize_add=lambda: None
            )
        dns.change_template(
            db, dns.DnsRecords(records=[]), dns.nameservers(settings), 1, None
        )
        with db.begin():
            db.delete(dns.get_zone(db, DOMAIN))
    dns.reconcile_inventory(engine, settings)
    with Session(engine) as db:
        assert db.get(DnsZone, DOMAIN) is None


def test_dns_migration_refreshes_existing_web_namespace(
    settings: Settings, engine: Engine
) -> None:
    legacy = "*.CUSTOMER。TEST。"
    with migration_transaction(engine) as connection:
        config = migration_config()
        config.attributes["connection"] = connection
        command.downgrade(config, "0032")
        connection.execute(
            text("""
            INSERT INTO sites (id, account_id, domain, aliases, php_version)
            VALUES (2, 2, 'other.test', json_array(:alias), '8.3')
        """),
            {"alias": legacy},
        )
        connection.execute(
            text("""
            INSERT INTO site_names (site_id, kind, name, owner_user_id)
            VALUES (2, 'wildcard', :alias, 3)
        """),
            {"alias": legacy.lower()},
        )
    migrate(settings.db_url)
    with (
        Session(engine) as db,
        db.begin(),
        pytest.raises(sites.SiteConflict, match="hosted wildcard"),
    ):
        sites._check_names(db, 2, "child.customer.test", [], settings)


@pytest.mark.parametrize("existing_is_parent", [True, False])
def test_keeps_existing_zone_when_same_account_adds_an_overlapping_name(
    settings: Settings, engine: Engine, existing_is_parent: bool
) -> None:
    seed(settings, engine)
    other = f"child.{DOMAIN}" if existing_is_parent else "customer.test"
    with Session(engine) as db, db.begin():
        db.add(Site(id=3, account_id=1, domain=other, php_version="8.3"))
    dns.reconcile_inventory(engine, settings)
    with Session(engine) as db:
        assert db.get(DnsZone, other) is None
        assert not dns.get_zone(db, DOMAIN).retiring


@pytest.mark.parametrize(
    ("alias", "retiring"),
    [
        (f"*.{DOMAIN}", {DOMAIN}),
        (f"*.nested.{DOMAIN.upper()}", {DOMAIN}),
        ("*.customer.test", {DOMAIN}),
        (f".{DOMAIN}", {DOMAIN}),
        ("mail.*", {DOMAIN, ALIAS}),
    ],
)
def test_legacy_wildcard_blocks_dispatch_and_withdraws_overlapping_authority(
    settings: Settings, engine: Engine, alias: str, retiring: set[str]
) -> None:
    seed(settings, engine)
    with Session(engine) as db, db.begin():
        for zone in db.scalars(select(DnsZone)):
            zone.published_revision = zone.revision
            if zone.domain == DOMAIN:
                dns.enqueue(zone)
        other = db.get(Site, 2)
        assert other is not None
        other.aliases = [alias]

    assert dns.claim(engine, settings) is None
    dns.reconcile_inventory(engine, settings)
    for expected in sorted(retiring):
        withdrawal = dns.claim(engine, settings)
        assert withdrawal is not None and withdrawal.domain == expected
        assert withdrawal.params["records"] is None
        dns.finish(engine, withdrawal, dns.DnsReceipt(serial=None))
    dns.reconcile_inventory(engine, settings)
    assert dns.claim(engine, settings) is None
    with Session(engine) as db:
        assert {zone.domain for zone in db.scalars(select(DnsZone))} == {
            DOMAIN,
            ALIAS,
            OTHER,
        }
        assert {
            zone.domain for zone in db.scalars(select(DnsZone)) if dns.withdrawn(zone)
        } == retiring


def test_legacy_wildcard_filters_new_zones_by_label_boundary_and_tenant(
    settings: Settings, engine: Engine
) -> None:
    seed(settings, engine)
    with Session(engine) as db, db.begin():
        db.add_all(
            [
                Site(id=3, account_id=1, domain="example.net", php_version="8.3"),
                Site(
                    id=4,
                    account_id=1,
                    domain="sibling.example.net",
                    php_version="8.3",
                ),
                Site(
                    id=5,
                    account_id=2,
                    domain="wildcards.example.org",
                    aliases=["*.nested.example.net", "*.wildcards.example.org"],
                    php_version="8.3",
                ),
            ]
        )
    dns.reconcile_inventory(engine, settings)
    with Session(engine) as db:
        assert db.get(DnsZone, "example.net") is None
        assert db.get(DnsZone, "sibling.example.net") is not None
        assert db.get(DnsZone, "wildcards.example.org") is not None
        assert db.get(DnsZone, "*.nested.example.net") is None


@pytest.mark.parametrize("alias_only", [False, True])
def test_site_mutations_fence_dns_dispatch_and_reserve_names_until_withdrawal(
    settings: Settings,
    engine: Engine,
    fake_agent: FakeAgent,
    monkeypatch: pytest.MonkeyPatch,
    alias_only: bool,
) -> None:
    seed(settings, engine)
    name = ALIAS if alias_only else DOMAIN
    cutoff = 100_000_000_000
    monkeypatch.setattr(dns, "monotonic_ns", lambda: cutoff)
    with Session(engine) as db, db.begin():
        for zone in db.scalars(select(DnsZone).where(DnsZone.domain != name)):
            zone.published_revision = zone.revision
    publication = dns.claim(engine, settings)
    assert publication is not None and publication.domain == name

    def allow_retry() -> None:
        with Session(engine) as db, db.begin():
            zone = db.get(DnsZone, name)
            assert zone is not None
            zone.retry_at = 0

    async def exercise() -> None:
        nonlocal cutoff
        async with fake_agent.serve(), browser(settings) as client:

            async def release_name() -> int:
                response = (
                    await client.patch(f"{SITES}/1/aliases", json={"aliases": []})
                    if alias_only
                    else await client.delete(f"{SITES}/1")
                )
                return response.status_code

            async def assert_provision(domain: str, status: int) -> None:
                response = await client.post(
                    SITES,
                    json={"account_id": 2, "domain": domain, "php_version": "8.3"},
                )
                assert response.status_code == status, (domain, response.text)

            async def adopt_alias() -> int:
                response = await client.patch(
                    f"{SITES}/2/aliases", json={"aliases": [name]}
                )
                return response.status_code

            assert await release_name() == 409
            assert fake_agent.calls == []
            dns.finish(engine, publication, None)
            allow_retry()
            cutoff += dns.DISPATCH_SECONDS * 10**9

            async def confirm_site_change() -> dict[str, JsonValue]:
                # The old site still exists, and DNS must observe its pending
                # removal even when an earlier dispatch lease has expired.
                assert dns.claim(engine, settings) is None
                result: JsonValue = {"aliases": []} if alias_only else {"deleted": True}
                return {"ok": True, "result": result}

            fake_agent.queue_response(confirm_site_change())
            assert await release_name() == (200 if alias_only else 204)
            assert dns.claim(engine, settings) is None
            for candidate in (name, f"www.{name}", name.split(".", 1)[1]):
                await assert_provision(candidate, 409)
            assert await adopt_alias() == 409
            assert len(fake_agent.calls) == 1

            dns.reconcile_inventory(engine, settings)
            if not alias_only:
                retired_alias = dns.claim(engine, settings)
                assert retired_alias is not None and retired_alias.domain == ALIAS
                dns.finish(engine, retired_alias, dns.DnsReceipt(serial=None))
            withdrawal = dns.claim(engine, settings)
            assert withdrawal is not None and withdrawal.domain == name
            assert withdrawal.params["records"] is None
            dns.finish(engine, publication, dns.DnsReceipt(serial=1))
            with pytest.raises(ValueError, match="does not match"):
                dns.finish(engine, withdrawal, dns.DnsReceipt(serial=1))
            dns.finish(engine, withdrawal, None)
            await assert_provision(name, 409)
            assert await adopt_alias() == 409
            assert len(fake_agent.calls) == 1

            allow_retry()
            cutoff += dns.DISPATCH_SECONDS * 10**9
            retry = dns.claim(engine, settings)
            assert retry is not None and retry.domain == name
            assert retry.params["records"] is None
            dns.finish(engine, retry, dns.DnsReceipt(serial=None))

            if alias_only:
                fake_agent.queue_result({"aliases": [name]})
                assert await adopt_alias() == 200
            else:
                fake_agent.queue_result(
                    {"docroot": f"/home/other/web/{name}/public_html"}
                )
                await assert_provision(name, 201)
            assert len(fake_agent.calls) == 2

    asyncio.run(exercise())


def test_dnssec_authorization_rollover_and_delayed_zone_withdrawal(
    settings: Settings,
    engine: Engine,
    fake_agent: FakeAgent,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seed(settings, engine)
    now = 1_800_000_000
    monkeypatch.setattr(dns, "time", lambda: now)
    while publication := dns.claim(engine, settings):
        dns.finish(engine, publication, dns.DnsReceipt(serial=1))
    ds = f"{DOMAIN}. IN DS 12345 13 2 {'A' * 64}"
    url = f"{ADMIN_ZONES}/{DOMAIN}/dnssec"
    enable = {"action": "enable", "revision": 1}

    async def exercise() -> None:
        nonlocal now
        async with fake_agent.serve(), browser(settings) as browser_client:
            client_headers = {**CLIENT_HEADERS, "Host": settings.panel_domain}
            own_url = f"{CLIENT_ZONES}/{DOMAIN}"
            assert (
                await browser_client.put(
                    url,
                    headers={**ADMIN_HEADERS, "Host": settings.panel_domain},
                    json=enable,
                )
            ).status_code == 403
            assert (
                await browser_client.put(
                    url, headers={**ADMIN_HEADERS, "X-CSRF-Token": ""}, json=enable
                )
            ).status_code == 403
            assert (
                await browser_client.put(
                    f"{own_url}/dnssec", headers=client_headers, json=enable
                )
            ).status_code == 404
            assert (await browser_client.put(url, json=enable)).status_code == 503

            settings.dnssec_enabled = True
            enabled = await browser_client.put(url, json=enable)
            assert enabled.status_code == 200
            assert enabled.json()["dnssec"]["enabled"] is True
            assert enabled.json()["dnssec"]["ds"] is None
            assert (await browser_client.put(url, json=enable)).status_code == 409
            assert not fake_agent.calls

            job = dns.claim(engine, settings)
            assert job is not None and job.domain == DOMAIN
            assert job.params["dnssec"] == {"action": "enable"}
            with pytest.raises(ValueError, match="DNSSEC receipt"):
                dns.finish(engine, job, dns.DnsReceipt(serial=2))

            next_at = now + 90 * 86400
            signed = dns.DnssecReceipt(ds=ds, next_at=next_at)
            fake_agent.queue_result(
                {"serial": 2, "dnssec": signed.model_dump(mode="json")}
            )
            receipt = await asyncio.to_thread(
                dns.publish, engine, AgentClient(fake_agent.socket_path), settings, job
            )
            dns.finish(engine, job, receipt)
            assert fake_agent.dns_authorizations == [job.params["ownership_generation"]]

            view = (await browser_client.get(own_url, headers=client_headers)).json()
            assert view["dnssec"]["ds"] is None
            assert (
                view["dnssec"]["ds_available_at"] == now + dns.DNSKEY_CACHE_SECONDS + 1
            )
            now = view["dnssec"]["ds_available_at"]
            view = (await browser_client.get(own_url, headers=client_headers)).json()
            assert view["dnssec"]["ds"] == ds
            assert view["dnssec"]["next_rollover_at"] == next_at
            assert (
                await browser_client.get(
                    f"{CLIENT_ZONES}/{OTHER}", headers=client_headers
                )
            ).status_code == 404
            assert dns.claim(engine, settings) is None
            now = next_at
            rollover = dns.claim(engine, settings)
            assert rollover is not None and rollover.revision == job.revision
            assert rollover.params["dnssec"] == {"action": "enable"}
            dns.finish(
                engine,
                rollover,
                dns.DnsReceipt(
                    serial=3,
                    dnssec=signed.model_copy(update={"next_at": now + 2 * 86400}),
                ),
            )

            with Session(engine) as db, db.begin():
                db.delete(db.get_one(Site, 1))
            dns.reconcile_inventory(engine, settings)
            # The alias is unsigned and can withdraw immediately.
            alias = dns.claim(engine, settings)
            assert (
                alias is not None
                and alias.domain == ALIAS
                and alias.params["records"] is None
            )
            dns.finish(engine, alias, dns.DnsReceipt(serial=None))
            assert dns.claim(engine, settings) is None
            retiring = (await browser_client.get(f"{ADMIN_ZONES}/{DOMAIN}")).json()
            assert (
                retiring["status"] == "withdrawing" and retiring["dnssec"]["ds"] == ds
            )
            disable = {"action": "disable", "revision": retiring["revision"]}
            assert (await browser_client.put(url, json=disable)).status_code == 422
            response = await browser_client.put(
                url, json={**disable, "previous_ds_ttl": 3 * 86400}
            )
            assert response.status_code == 200
            safe_at = response.json()["dnssec"]["disable_at"]
            assert safe_at == now + 3 * 86400 + 1
            assert response.json()["dnssec"]["ds"] is None
            now = safe_at - 1
            assert dns.claim(engine, settings) is None
            now = safe_at
            withdrawal = dns.claim(engine, settings)
            assert withdrawal is not None and withdrawal.domain == DOMAIN
            assert withdrawal.params["dnssec"] == {
                "action": "disable",
                "after": safe_at,
            }
            assert withdrawal.params["records"] is None
            dns.finish(engine, withdrawal, dns.DnsReceipt(serial=None))

    asyncio.run(exercise())
    with Session(engine) as db:
        zone = db.get_one(DnsZone, DOMAIN)
        assert dns.withdrawn(zone)
        assert not zone.dnssec_may_be_signed
        assert zone.dnssec_disable_at is None and zone.dnssec_next_at is None
        assert db.scalars(select(AuditLog.action).order_by(AuditLog.id)).all() == [
            "dns.dnssec_enable",
            "dns.dnssec_disable",
        ]


@pytest.mark.parametrize("domain", [DOMAIN, ALIAS])
@pytest.mark.parametrize("dispatch", ["queued", "cancelled", "unconfirmed"])
def test_dnssec_withdrawal_waits_only_after_a_signing_claim(
    settings: Settings,
    engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
    domain: str,
    dispatch: str,
) -> None:
    seed(settings, engine)
    settings.dnssec_enabled = True
    now = 1_800_000_000
    cutoff = 100_000_000_000
    monkeypatch.setattr(dns, "time", lambda: now)
    monkeypatch.setattr(dns, "monotonic_ns", lambda: cutoff)
    while publication := dns.claim(engine, settings):
        dns.finish(engine, publication, dns.DnsReceipt(serial=1))

    with Session(engine) as db:
        dns.change_dnssec(
            db, domain, dns.DnssecEnable(action="enable", revision=1), 1, None, settings
        )

    if dispatch == "cancelled":
        with Session(engine) as db:
            cancelled = dns.change_dnssec(
                db,
                domain,
                dns.DnssecDisable(action="disable", revision=2, previous_ds_ttl=0),
                1,
                None,
                settings,
            )
        assert cancelled.dnssec.disable_at is None
    elif dispatch == "unconfirmed":
        signing = dns.claim(engine, settings)
        assert signing is not None and signing.domain == domain
        assert signing.params["dnssec"] == {"action": "enable"}
        # The worker loses its reply and the dispatch lease expires.
        dns.finish(engine, signing, None)
        cutoff = signing.deadline_ns

    with Session(engine) as db, db.begin():
        zone = db.get_one(DnsZone, domain)
        assert zone.published is not None and "dnssec" not in zone.published
        site = db.get_one(Site, 1)
        if domain == ALIAS:
            site.aliases = []
        else:
            db.delete(site)
    dns.reconcile_inventory(engine, settings)

    if domain == DOMAIN:
        alias = dns.claim(engine, settings)
        assert alias is not None and alias.domain == ALIAS
        dns.finish(engine, alias, dns.DnsReceipt(serial=None))

    if dispatch == "unconfirmed":
        assert dns.claim(engine, settings) is None
        with Session(engine) as db:
            revision = db.get_one(DnsZone, domain).revision
        with Session(engine) as db:
            disabled = dns.change_dnssec(
                db,
                domain,
                dns.DnssecDisable(
                    action="disable", revision=revision, previous_ds_ttl=0
                ),
                1,
                None,
                settings,
            )
        safe_at = disabled.dnssec.disable_at
        assert safe_at == now + dns.MIN_DS_WAIT + 1
        now = safe_at - 1
        assert dns.claim(engine, settings) is None
        now = safe_at

    withdrawal = dns.claim(engine, settings)
    assert withdrawal is not None and withdrawal.domain == domain
    assert withdrawal.params["records"] is None
    if dispatch == "unconfirmed":
        assert withdrawal.params["dnssec"] == {"action": "disable", "after": now}
    else:
        assert "dnssec" not in withdrawal.params
    dns.finish(engine, withdrawal, dns.DnsReceipt(serial=None))
    dns.reconcile_inventory(engine, settings)
    with Session(engine) as db:
        assert db.get(DnsZone, domain) is None


def test_admin_dns_setup_routes_require_a_browser_session_csrf_and_admin(
    settings: Settings, engine: Engine, fake_agent: FakeAgent
) -> None:
    async def exercise() -> None:
        async with fake_agent.serve(), browser(settings) as client:
            for action, data in (
                ("enable", {"nameservers": ["ns.example.net"]}),
                ("disable", None),
            ):
                url = f"/api/admin/dns/{action}"
                for headers, code in (
                    ({"Cookie": "", "X-CSRF-Token": ""}, 401),
                    ({**ADMIN_HEADERS, "X-CSRF-Token": ""}, 403),
                    (CLIENT_HEADERS, 401),
                    ({**ADMIN_HEADERS, "Host": settings.panel_domain}, 403),
                ):
                    response = await client.post(url, headers=headers, json=data)
                    assert response.status_code == code, (action, response.text)
            assert fake_agent.calls == []

    asyncio.run(exercise())
    with Session(engine) as db:
        assert db.scalar(select(AuditLog)) is None


def test_dns_setup_applies_live_config_and_audits_both_actions(
    settings: Settings,
    engine: Engine,
    fake_agent: FakeAgent,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from lpanel.models import Job
    from lpanel.services import dns_settings, dns_setup, jobs

    path = tmp_path / "lpanel.conf"
    path.write_text("LPANEL_DNS_ENABLED=false\n")
    monkeypatch.setattr(dns_settings, "PANEL_CONFIG", path)
    settings.panel_domain = "panel.example.net"
    settings.public_ip = "192.0.2.53"

    async def exercise() -> None:
        async with fake_agent.serve(), browser(settings) as client:
            base = "/api/admin/dns"
            disabled = (await client.get(f"{base}/status")).json()
            assert disabled["enabled"] is False
            assert disabled["nameservers"] == ["ns1.example.net", "ns2.example.net"]
            assert fake_agent.calls == []
            assert (await client.get(ADMIN_ZONES)).status_code == 503
            for names in (
                ["localhost"],
                ["ns.example.net", "NS.EXAMPLE.NET."],
                ["192.0.2.53"],
            ):
                assert (
                    await client.post(f"{base}/enable", json={"nameservers": names})
                ).status_code == 422

            change = {"nameservers": ["NS1.Example.NET.", "ns2.example.net"]}
            requested = await client.post(f"{base}/enable", json=change)
            assert requested.status_code == 202
            assert (
                await client.post(f"{base}/enable", json=change)
            ).json() == requested.json()
            assert (await client.post(f"{base}/disable")).status_code == 409
            job = jobs.claim_next_job(engine, include_kind=dns_setup.KIND)
            assert job is not None and job.id == int(requested.json()["job_id"])

            async def enabled() -> dict[str, JsonValue]:
                path.write_text(
                    'LPANEL_DNS_ENABLED="true"\n'
                    'LPANEL_DNS_SERVING="true"\n'
                    'LPANEL_DNS_NAMESERVERS="ns1.example.net ns2.example.net"\n'
                )
                return {
                    "ok": True,
                    "result": {"applied": True, "listen_ip": "100.0.0.9"},
                }

            fake_agent.queue_response(enabled())
            agent = AgentClient(fake_agent.socket_path)
            outcome = await dns_setup.run_job(engine, agent, job)
            assert outcome.error is None
            assert outcome.result == {"phases": [], "listen_ip": "100.0.0.9"}
            jobs.finish_job(engine, job.id, outcome)
            assert (await client.get(ADMIN_ZONES)).json() == {
                "items": [],
                "next_after": None,
            }
            fake_agent.queue_result(
                {
                    "active": True,
                    "ping": True,
                    "paths_secure": True,
                    "listen_ip": "100.0.0.9",
                }
            )
            status = (await client.get(f"{base}/status")).json()
            assert status["enabled"] is True and status["powerdns"]["active"] is True
            assert status["public_ip"] == "192.0.2.53"
            assert status["powerdns"]["listen_ip"] == "100.0.0.9"

            response = await client.post(f"{base}/disable")
            job = jobs.claim_next_job(engine, include_kind=dns_setup.KIND)
            assert response.status_code == 202 and job is not None

            async def disabled_again() -> dict[str, JsonValue]:
                path.write_text(
                    path.read_text().replace(
                        'LPANEL_DNS_ENABLED="true"', 'LPANEL_DNS_ENABLED="false"'
                    )
                )
                return {"ok": True, "result": {"applied": True}}

            fake_agent.queue_response(disabled_again())
            outcome = await dns_setup.run_job(engine, agent, job)
            assert outcome.error is None
            jobs.finish_job(engine, job.id, outcome)
            assert (await client.get(ADMIN_ZONES)).status_code == 503
            fake_agent.queue_result(
                {
                    "active": True,
                    "ping": True,
                    "paths_secure": True,
                    "listen_ip": "100.0.0.9",
                }
            )
            status = (await client.get(f"{base}/status")).json()
            assert status["enabled"] is False
            assert status["powerdns"]["listen_ip"] == "100.0.0.9"

    asyncio.run(exercise())
    assert [call["op"] for call in fake_agent.calls] == [
        "dns.enable",
        "dns.status",
        "dns.disable",
        "dns.status",
    ]
    assert fake_agent.calls[0]["params"] == {
        "nameservers": ["ns1.example.net", "ns2.example.net"]
    }
    with Session(engine) as db:
        assert db.scalars(select(Job.status).order_by(Job.id)).all() == ["ok", "ok"]
        assert db.execute(
            select(AuditLog.action, AuditLog.user_id)
            .where(AuditLog.action.in_(("dns.enable", "dns.disable")))
            .order_by(AuditLog.id)
        ).all() == [("dns.enable", 1), ("dns.disable", 1)]


def test_doctor_checks_powerdns_only_when_enabled(
    settings: Settings, fake_agent: FakeAgent, monkeypatch: pytest.MonkeyPatch
) -> None:
    from lpanel.services import doctor

    monkeypatch.setattr(doctor, "_checks", lambda _: iter(()))
    monkeypatch.setattr(doctor, "_check_php_fpm", lambda: iter(()))
    monkeypatch.setattr(doctor, "_agent_socket", lambda _: "connected")
    monkeypatch.setattr(doctor, "_agent_health", lambda _: "healthy")
    monkeypatch.setattr(
        doctor, "_database_restore_quota", lambda _: ("Quota", True, "")
    )

    async def exercise() -> None:
        async with fake_agent.serve():
            rows = await asyncio.to_thread(lambda: list(doctor.checks(settings)))
            assert all(row[0] != "Authoritative DNS" for row in rows)
            assert fake_agent.calls == []
            settings.dns_enabled = True
            fake_agent.queue_result(
                {"active": True, "ping": True, "paths_secure": True}
            )
            rows = await asyncio.to_thread(lambda: list(doctor.checks(settings)))
            assert next(row for row in rows if row[0] == "Authoritative DNS")[1] is True
            fake_agent.queue_result(
                {"active": False, "ping": False, "paths_secure": False}
            )
            rows = await asyncio.to_thread(lambda: list(doctor.checks(settings)))
            _, passed, detail = next(
                row for row in rows if row[0] == "Authoritative DNS"
            )
            assert passed is False
            assert "pdns.service active" in detail
            assert "pdns_control ping" in detail
            assert "managed path ownership and modes" in detail

    asyncio.run(exercise())
    assert [call["op"] for call in fake_agent.calls] == ["dns.status", "dns.status"]
