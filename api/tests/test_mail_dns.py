import asyncio
from ipaddress import ip_address
from time import time

import pytest
import test_client_api
from conftest import FakeAgent
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session
from test_client_api import ORIGIN, headers
from test_mail_hosting import authorize

from lpanel.config import Settings
from lpanel.models import (
    AuditLog,
    ClientOperationBudget,
    DnsZone,
    MailDns,
    MailSettings,
    MailSpamSettings,
    MailTrackingOwnership,
    Site,
)
from lpanel.routers.dependencies import CSRF_HEADER
from lpanel.services import dns, jobs, mail, mail_dns, mail_dns_check

client_app = test_client_api.app

DOMAIN = "bob.example.test"
HOST = "mail.example.test"
PATH = "/api/client/mail/2/dns"
FIRST = "lp" + "1" * 20
SECOND = "lp" + "2" * 20
FIRST_KEY = "A" * 392
SECOND_KEY = "B" * 392


def key_value(key: str) -> str:
    return f"v=DKIM1; k=rsa; p={key}"


class Resolver:
    def __init__(self) -> None:
        self.answers: dict[tuple[str, str], list[str] | Exception] = {}
        self.calls: list[tuple[str, str]] = []

    async def lookup(self, name: str, rrtype: str) -> list[str]:
        self.calls.append((name, rrtype))
        answer = self.answers.get((name, rrtype), [])
        if isinstance(answer, Exception):
            raise answer
        return answer


@pytest.fixture
def mail_app(client_app: FastAPI) -> FastAPI:
    settings = client_app.state.settings
    settings.mail_hosting = True
    settings.mail_host = HOST
    settings.public_ip = "8.8.4.4"
    authorize(client_app)
    config = {
        "mailboxes": [
            {
                "id": "a" * 32,
                "local": "hello",
                "quota_mb": 100,
                "password_hash": "test hash",
            }
        ]
    }
    with Session(client_app.state.db) as db, db.begin():
        db.add(
            MailSettings(
                site_id=2,
                revision=1,
                applied_revision=1,
                config=config,
                applied_config=config,
                job_id=0,
            )
        )
        db.add(
            MailSpamSettings(
                id=1,
                revision=1,
                applied_revision=1,
                applied_enabled=True,
                policy={"enabled": True},
                job_id=0,
            )
        )
    return client_app


def test_mail_dns_routes_scope_keys_checks_and_rotation_to_the_owner(
    mail_app: FastAPI, monkeypatch: pytest.MonkeyPatch
) -> None:
    resolver = Resolver()
    monkeypatch.setattr(mail_dns_check, "PublicResolver", lambda: resolver)
    with Session(mail_app.state.db) as db, db.begin():
        state = mail_dns.State(
            active=mail_dns.Key(selector=FIRST, public_key=FIRST_KEY)
        )
        db.add(
            MailDns(
                generation=mail.tracking_generation(db, 2),
                retry_at=0,
                state=state.model_dump(mode="json"),
            )
        )
    alice = TestClient(mail_app, base_url=ORIGIN, headers=headers("alice"))
    bob = TestClient(mail_app, base_url=ORIGIN, headers=headers("bob"))
    assert alice.get(PATH).status_code == 404
    assert alice.post(f"{PATH}/check").status_code == 404
    assert alice.post(f"{PATH}/rotate").status_code == 404
    assert resolver.calls == []
    assert bob.get(PATH).json()["active_selector"] == FIRST
    missing_csrf = {
        key: val for key, val in headers("bob").items() if key != CSRF_HEADER
    }
    csrf_less = TestClient(mail_app, base_url=ORIGIN, headers=missing_csrf)
    assert csrf_less.post(f"{PATH}/rotate").status_code == 403
    assert csrf_less.post(f"{PATH}/check").status_code == 403
    assert bob.get(f"{PATH}/check").status_code == 405
    with Session(mail_app.state.db) as db:
        assert db.get(ClientOperationBudget, (2, "mail_dns_check")) is None
        assert (
            db.scalar(select(AuditLog).where(AuditLog.action == "mail.dns.check"))
            is None
        )
    assert resolver.calls == []
    checked = bob.post(f"{PATH}/check")
    assert checked.status_code == 200
    assert {item["kind"] for item in checked.json()} == {
        "DKIM",
        "DMARC",
        "SPF",
        "MX",
        "PTR",
    }
    assert bob.post(f"{PATH}/rotate").status_code == 202
    assert bob.post(f"{PATH}/rotate").status_code == 409
    with Session(mail_app.state.db) as db:
        for action in ("mail.dns.check", "mail.dkim.rotate"):
            entry = db.scalar(select(AuditLog).where(AuditLog.action == action))
            assert (
                entry is not None
                and entry.user_id == 2
                and entry.target == "site:2"
                and entry.ip
            )
        budget = db.get(ClientOperationBudget, (2, "mail_dns_check"))
        assert budget is not None and len(budget.attempts) == 1


def test_rotation_publishes_before_switch_and_keeps_old_record_until_expiry(
    mail_app: FastAPI, fake_agent: FakeAgent, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine = mail_app.state.db
    settings = mail_app.state.settings
    settings.dns_enabled = True
    settings.dns_nameservers = "ns1.provider.test ns2.provider.test"
    resolver = Resolver()
    selectors = iter([FIRST[2:], SECOND[2:]])
    monkeypatch.setattr(mail_dns, "token_hex", lambda _: next(selectors))
    now = int(time())
    author_txt = {
        "name": "@",
        "type": "TXT",
        "ttl": 300,
        "value": "site-verification=keep",
    }
    with Session(engine) as db, db.begin():
        db.add(
            DnsZone(
                domain=DOMAIN,
                site_id=2,
                account_id=2,
                owner_user_id=2,
                revision=1,
                published_revision=1,
                record_sources=[dns.BUILTIN_SPF_SOURCE, None],
                nameservers=settings.dns_nameservers.split(),
                records=[dns.DEFAULT_SPF.model_dump(mode="json"), author_txt],
            )
        )

    def records() -> list[dict[str, object]]:
        with Session(engine) as db:
            zone = db.get(DnsZone, DOMAIN)
            assert zone is not None
            return list(zone.records)

    def view() -> mail_dns.View:
        with Session(engine) as db:
            return mail_dns.view(db, settings, 2, 2)

    async def run() -> None:
        async with fake_agent.serve():

            async def reconcile(after: int) -> None:
                await mail_dns.reconcile(
                    engine,
                    mail_app.state.agent,
                    resolver,
                    settings,
                    2,
                    "smtp.relay.test",
                    now + after,
                    require_license=mail_app.state.license.require_active,
                    relay_include=True,
                )

            fake_agent.queue_result({"available": True, "public_key": FIRST_KEY})
            fake_agent.queue_result({})
            assert mail_dns._claim(engine, now) == [2]
            await reconcile(0)
            assert [
                call["params"]["action"]
                for call in fake_agent.calls
                if call["op"] == "mail.dkim"
            ] == ["prepare"]
            assert view().active_selector is None
            assert view().pending_selector == FIRST
            assert view().dns_mode == "publishing"
            assert author_txt in records()
            assert dns.DEFAULT_SPF.model_dump(mode="json") not in records()
            assert {
                "name": "@",
                "type": "TXT",
                "ttl": 300,
                "value": "v=spf1 ip4:8.8.4.4 include:smtp.relay.test ~all",
            } in records()
            assert {
                "name": f"{FIRST}._domainkey",
                "type": "TXT",
                "ttl": 3600,
                "value": key_value(FIRST_KEY),
            } in records()
            with Session(engine) as db:
                assert db.get(DnsZone, DOMAIN).revision == 2

            resolver.answers[(f"{FIRST}._domainkey.{DOMAIN}.", "TXT")] = [
                key_value(FIRST_KEY)
            ]
            fake_agent.queue_result({"available": True, "public_key": FIRST_KEY})
            await reconcile(100)
            assert view().active_selector == FIRST
            with Session(engine) as db:
                mail_dns.rotate(
                    db,
                    settings,
                    2,
                    2,
                    None,
                    require_license=mail_app.state.license.require_active,
                )
            fake_agent.queue_result({"available": True, "public_key": SECOND_KEY})
            fake_agent.queue_result({})
            await reconcile(200)
            assert view().active_selector == FIRST
            assert (
                len(
                    [
                        record
                        for record in view().records
                        if "._domainkey." in record.name
                    ]
                )
                == 2
            )

            query = (f"{SECOND}._domainkey.{DOMAIN}.", "TXT")
            resolver.answers[query] = [key_value(SECOND_KEY) + "; h=sha1"]
            await reconcile(300)
            assert view().active_selector == FIRST
            assert [call for call in fake_agent.calls if call["op"] == "mail.dkim"][-1][
                "params"
            ]["action"] == "prepare"
            resolver.answers[query] = [f"v=DKIM1; k=ed25519; p={SECOND_KEY}"]
            await reconcile(390)
            assert view().active_selector == FIRST
            assert [call for call in fake_agent.calls if call["op"] == "mail.dkim"][-1][
                "params"
            ]["action"] == "prepare"
            resolver.answers[query] = [key_value(SECOND_KEY) + "; h=sha256"]
            fake_agent.queue_error("command_failed", "reload failed")
            await reconcile(480)
            assert view().active_selector == FIRST
            assert view().pending_selector == SECOND
            resolver.answers[(f"{SECOND}._domainkey.{DOMAIN}.", "TXT")] = []
            fake_agent.queue_result({"available": True, "active": False})
            await reconcile(570)
            assert view().active_selector == FIRST
            assert fake_agent.calls[-1]["params"]["action"] == "status"
            resolver.answers[(f"{SECOND}._domainkey.{DOMAIN}.", "TXT")] = [
                key_value(SECOND_KEY)
            ]
            fake_agent.queue_result({"available": True, "active": False})
            fake_agent.queue_result({"available": True, "public_key": SECOND_KEY})
            await reconcile(660)
            assert view().active_selector == SECOND
            retired = next(record for record in view().records if FIRST in record.name)
            assert retired.expires_at is not None
            assert not view().can_rotate
            assert any(record["name"] == f"{FIRST}._domainkey" for record in records())
            mail_dns._cleanup(engine, retired.expires_at)
            assert view().can_rotate
            assert not any(
                record["name"] == f"{FIRST}._domainkey" for record in records()
            )
            assert any(record["name"] == f"{SECOND}._domainkey" for record in records())
            assert [
                call["params"]["action"]
                for call in fake_agent.calls
                if call["op"] == "mail.dkim"
            ] == [
                "prepare",
                "activate",
                "prepare",
                "activate",
                "status",
                "status",
                "activate",
            ]
            assert [call for call in fake_agent.calls if call["op"] == "mail.dkim"][-1][
                "params"
            ]["public_key"] == SECOND_KEY

    asyncio.run(run())


def test_public_checker_reports_invalid_records_and_dns_timeouts() -> None:
    resolver = Resolver()
    address = ip_address("8.8.4.4")
    spf = "v=spf1 ip4:8.8.4.4 ~all"
    resolver.answers = {
        (DOMAIN + ".", "TXT"): [spf, "v=spf1 ~all"],
        ("_dmarc." + DOMAIN + ".", "TXT"): ["v=DMARC1; p=none"],
        (DOMAIN + ".", "MX"): [f"10 {HOST}."],
        (f"{FIRST}._domainkey.{DOMAIN}.", "TXT"): [key_value(FIRST_KEY) + "; h=sha1"],
        (address.reverse_pointer + ".", "PTR"): TimeoutError(),
    }
    results = asyncio.run(
        mail_dns_check.check(
            resolver, DOMAIN, HOST, address, spf, [(FIRST, FIRST_KEY)], True
        )
    )
    assert {result.kind: result.status for result in results} == {
        "SPF": "fail",
        "DKIM": "fail",
        "DMARC": "warn",
        "MX": "pass",
        "PTR": "warn",
    }
    assert len(resolver.calls) == 5


def test_external_records_include_relay_and_retirement_time() -> None:
    settings = Settings(mail_host=HOST, public_ip="2606:4700::1111")
    state = mail_dns.State(
        relay="smtp.relay.test",
        relay_include=True,
        retired=[
            mail_dns.RetiredKey(selector=FIRST, public_key=FIRST_KEY, expires_at=1234)
        ],
    )
    spf, dmarc, dkim = mail_dns._records(DOMAIN, settings, state)
    assert spf.value == "v=spf1 ip6:2606:4700::1111 include:smtp.relay.test ~all"
    assert (dmarc.name, dmarc.value) == ("_dmarc." + DOMAIN + ".", "v=DMARC1; p=none")
    assert (dkim.name, dkim.value, dkim.expires_at) == (
        f"{FIRST}._domainkey.{DOMAIN}.",
        key_value(FIRST_KEY),
        1234,
    )


def test_same_account_parent_zone_preserves_custom_spf(mail_app: FastAPI) -> None:
    settings = mail_app.state.settings
    settings.dns_enabled = True
    settings.dns_nameservers = "ns1.provider.test ns2.provider.test"
    custom = {
        "name": "child",
        "type": "TXT",
        "ttl": 3600,
        "value": "v=spf1 include:external.test -all",
    }
    with Session(mail_app.state.db) as db, db.begin():
        child = db.get(Site, 2)
        assert child is not None
        child.domain = "child.customer.test"
        db.add(
            Site(
                id=55,
                account_id=2,
                domain="customer.test",
                php_version=child.php_version,
            )
        )
        zone = DnsZone(
            domain="customer.test",
            site_id=55,
            account_id=2,
            owner_user_id=2,
            nameservers=settings.dns_nameservers.split(),
            records=[custom],
        )
        db.add(zone)
        db.flush()
        target = mail_dns._target(db, 2, 2)
        state = mail_dns.State(
            active=mail_dns.Key(selector=FIRST, public_key=FIRST_KEY)
        )
        mail_dns._sync_zone(
            db,
            target,
            settings,
            state,
            mail_app.state.license.require_active,
            lambda _: True,
        )
        assert state.mode == "conflict"
        assert custom in zone.records
        assert {record["name"] for record in zone.records} == {
            "child",
            "_dmarc.child",
            f"{FIRST}._domainkey.child",
        }


def test_dns_editor_can_restore_the_builtin_spf_value(
    mail_app: FastAPI, fake_agent: FakeAgent
) -> None:
    settings = mail_app.state.settings
    engine = mail_app.state.db
    settings.dns_enabled = True
    settings.dns_nameservers = "ns1.provider.test ns2.provider.test"
    require_license = mail_app.state.license.require_active
    with Session(engine) as db, db.begin():
        zone = DnsZone(
            domain=DOMAIN,
            site_id=2,
            account_id=2,
            owner_user_id=2,
            record_sources=[dns.BUILTIN_SPF_SOURCE],
            nameservers=settings.dns_nameservers.split(),
            records=dns.record_json([dns.DEFAULT_SPF]),
        )
        db.add(zone)
        db.flush()
        target = mail_dns._target(db, 2, 2)
        state = mail_dns.State(
            active=mail_dns.Key(selector=FIRST, public_key=FIRST_KEY)
        )
        mail_dns._sync_zone(
            db, target, settings, state, require_license, lambda _: True
        )
        assert dns.DEFAULT_SPF.model_dump() not in zone.records
        db.add(
            MailDns(generation=target.generation, retry_at=0, state=state.model_dump())
        )

    async def run() -> None:
        async with fake_agent.serve():
            with Session(engine) as db:
                zone = db.get(DnsZone, DOMAIN)
                assert zone is not None
                edit = dns.DnsChange(
                    revision=zone.revision,
                    records=[
                        record
                        for record in dns.RECORDS.validate_python(zone.records)
                        if record.name != "@"
                    ]
                    + [dns.DEFAULT_SPF],
                )
            fake_agent.queue_result({})
            bob = TestClient(mail_app, base_url=ORIGIN, headers=headers("bob"))
            response = await asyncio.to_thread(
                bob.put,
                f"/api/client/dns/zones/{DOMAIN}",
                json=edit.model_dump(mode="json"),
            )
            assert response.status_code == 200, response.text
            await mail_dns.reconcile(
                engine,
                mail_app.state.agent,
                Resolver(),
                settings,
                2,
                None,
                int(time()),
                require_license=require_license,
            )
            with Session(engine) as db:
                zone = db.get(DnsZone, DOMAIN)
                assert zone is not None
                assert zone.revision == edit.revision + 1
                assert zone.records == dns.record_json(edit.records)
                assert zone.record_sources == [None] * len(edit.records)
                assert mail_dns.view(db, settings, 2, 2).dns_mode == "conflict"
            assert [call["op"] for call in fake_agent.calls] == ["dns.validate"]

    asyncio.run(run())


def test_mail_dns_preflight_preserves_a_zone_at_its_txt_limit(
    mail_app: FastAPI, fake_agent: FakeAgent
) -> None:
    engine = mail_app.state.db
    settings = mail_app.state.settings
    settings.dns_enabled = True
    settings.dns_nameservers = "ns1.provider.test ns2.provider.test"
    domain_overhead = len(DOMAIN + ".") + 1 + 10
    limit = 60 * 1024
    records = [
        dns.DnsRecord(name="@", type="TXT", ttl=300, value=f"{index:02d}" + "a" * 1018)
        for index in range(limit // (domain_overhead + 1024))
    ]
    remaining = limit - len(records) * (domain_overhead + 1024)
    remaining -= domain_overhead + (remaining - domain_overhead + 254) // 255
    records.append(dns.DnsRecord(name="@", type="TXT", ttl=300, value="b" * remaining))
    now = int(time())
    with Session(engine) as db, db.begin():
        db.add(
            DnsZone(
                domain=DOMAIN,
                site_id=2,
                account_id=2,
                owner_user_id=2,
                revision=1,
                published_revision=1,
                nameservers=settings.dns_nameservers.split(),
                records=dns.record_json(records),
            )
        )
        target = mail_dns._target(db, 2, 2)
        state = mail_dns.State(
            active=mail_dns.Key(selector=FIRST, public_key=FIRST_KEY)
        )
        db.add(
            MailDns(generation=target.generation, retry_at=0, state=state.model_dump())
        )

    def apex_wire_size(zone_records: list[dns.DnsRecord]) -> int:
        return sum(
            domain_overhead + len(record.value) + (len(record.value) + 254) // 255
            for record in zone_records
            if record.name == "@" and record.type == "TXT"
        )

    async def run() -> None:
        async with fake_agent.serve():
            fake_agent.queue_error(
                "validation",
                "TXT records at this name exceed the DNS response size limit",
            )
            await mail_dns.reconcile(
                engine,
                mail_app.state.agent,
                Resolver(),
                settings,
                2,
                None,
                now,
                require_license=mail_app.state.license.require_active,
            )
            [call] = fake_agent.calls
            assert call["op"] == "dns.validate"
            attempted = dns.RECORDS.validate_python(call["params"]["records"])
            assert apex_wire_size(records) <= limit < apex_wire_size(attempted)
            with Session(engine) as db:
                zone = db.get(DnsZone, DOMAIN)
                assert zone is not None
                assert zone.records == dns.record_json(records)
                assert zone.revision == zone.published_revision == 1
                assert mail_dns.view(db, settings, 2, 2).dns_mode == "conflict"

    asyncio.run(run())


def test_mail_dns_reports_full_zone_without_queuing_a_revision(
    mail_app: FastAPI,
) -> None:
    settings = mail_app.state.settings
    settings.dns_enabled = True
    settings.dns_nameservers = "ns1.provider.test ns2.provider.test"
    records = [
        dns.DnsRecord(name=f"host{index}", type="A", ttl=300, value="8.8.8.8")
        for index in range(dns.MAX_RECORDS)
    ]
    with Session(mail_app.state.db) as db, db.begin():
        zone = DnsZone(
            domain=DOMAIN,
            site_id=2,
            account_id=2,
            owner_user_id=2,
            revision=1,
            published_revision=1,
            nameservers=settings.dns_nameservers.split(),
            records=dns.record_json(records),
        )
        db.add(zone)
        db.flush()
        state = mail_dns.State(
            active=mail_dns.Key(selector=FIRST, public_key=FIRST_KEY)
        )
        mail_dns._sync_zone(
            db,
            mail_dns._target(db, 2, 2),
            settings,
            state,
            mail_app.state.license.require_active,
            lambda _: pytest.fail("a full zone must not be staged for preflight"),
        )
        assert state.mode == "conflict"
        assert zone.revision == zone.published_revision == 1
        assert zone.records == dns.record_json(records)


def test_relay_endpoint_without_spf_uses_address_mechanism() -> None:
    resolver = Resolver()
    name = "smtp.relay.test"
    settings = Settings(mail_host=HOST, public_ip="8.8.4.4")
    assert asyncio.run(mail_dns._relay_has_spf(resolver, name)) is False
    state = mail_dns.State(relay=name)
    assert mail_dns._spf(settings, state) == "v=spf1 ip4:8.8.4.4 a:smtp.relay.test ~all"
    resolver.answers[(name + ".", "TXT")] = ["v=spf1 -all"]
    assert asyncio.run(mail_dns._relay_has_spf(resolver, name)) is False
    resolver.answers[(name + ".", "TXT")] = ["v=spf1 include:outbound.relay.test -all"]
    resolver.answers[("outbound.relay.test.", "TXT")] = ["v=spf1 ip4:8.8.8.0/24 -all"]
    assert asyncio.run(mail_dns._relay_has_spf(resolver, name)) is True


@pytest.mark.parametrize(
    ("tags", "expected"),
    [
        ("k=rsa; h=sha1:sha256", True),
        ("k=RSA; h=sha256", False),
        ("k=rsa; h=sha256:", False),
        ("k=rsa; h=SHA256", False),
        ("k=rsa; h=sha256;;", False),
    ],
)
def test_dkim_check_requires_usable_algorithm_tags(tags: str, expected: bool) -> None:
    assert (
        mail_dns_check.dkim_matches([f"v=DKIM1; p={FIRST_KEY}; {tags}"], FIRST_KEY)
        is expected
    )


@pytest.mark.parametrize(
    ("relay_policy", "mx", "spf_status", "mx_status"),
    [
        ("v=spf1 -all", [f"20 {HOST}.", "10 elsewhere.test."], "fail", "warn"),
        (
            "v=spf1 ip4:8.8.8.0/24 -all",
            [f"10 {HOST}.", "10 elsewhere.test."],
            "pass",
            "pass",
        ),
        ("v=spf1 include:relay.test -all", ["0 ."], "fail", "fail"),
        ("v=spf1 -all ip4:8.8.8.0/24", [], "fail", "fail"),
    ],
)
def test_public_checks_require_relay_senders_and_preferred_mx(
    relay_policy: str, mx: list[str], spf_status: str, mx_status: str
) -> None:
    resolver = Resolver()
    spf = "v=spf1 ip4:8.8.4.4 include:relay.test ~all"
    resolver.answers.update(
        {
            (DOMAIN + ".", "TXT"): [spf],
            (DOMAIN + ".", "MX"): mx,
            ("relay.test.", "TXT"): [relay_policy],
        }
    )
    result = asyncio.run(
        mail_dns_check.check(resolver, DOMAIN, HOST, None, spf, [], True)
    )
    statuses = {item.kind: item.status for item in result}
    assert statuses["SPF"] == spf_status
    assert statuses["MX"] == mx_status


def test_restricted_license_blocks_hosted_rotation_at_request_and_publication(
    mail_app: FastAPI, fake_agent: FakeAgent, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine = mail_app.state.db
    settings = mail_app.state.settings
    require_license = mail_app.state.license.require_active
    settings.dns_enabled = True
    settings.dns_nameservers = "ns1.provider.test ns2.provider.test"
    state = mail_dns.State(active=mail_dns.Key(selector=FIRST, public_key=FIRST_KEY))
    with Session(engine) as db, db.begin():
        target = mail_dns._target(db, 2, 2)
        db.add(
            DnsZone(
                domain=DOMAIN,
                site_id=2,
                account_id=2,
                owner_user_id=2,
                nameservers=settings.dns_nameservers.split(),
                records=[],
            )
        )
        db.flush()
        mail_dns._sync_zone(
            db, target, settings, state, require_license, lambda _: True
        )
        zone = db.get(DnsZone, DOMAIN)
        assert zone is not None
        baseline = zone.records.copy()
        original_revision = zone.revision
        db.add(
            MailDns(
                generation=target.generation,
                retry_at=0,
                state=state.model_dump(mode="json"),
            )
        )

    bob = TestClient(mail_app, base_url=ORIGIN, headers=headers("bob"))
    mail_app.state.license.dev = False
    response = bob.post(f"{PATH}/rotate")
    assert response.status_code == 402
    assert response.json()["code"] == "license_restricted"
    assert bob.get(PATH).json()["pending_selector"] is None

    monkeypatch.setattr(mail_dns, "token_hex", lambda _: SECOND[2:])
    mail_app.state.license.dev = True
    assert bob.post(f"{PATH}/rotate").status_code == 202
    mail_app.state.license.dev = False
    now = int(time())
    resolver = Resolver()

    async def run() -> None:
        async with fake_agent.serve():
            fake_agent.queue_result({"available": True, "public_key": SECOND_KEY})
            await mail_dns.reconcile(
                engine,
                mail_app.state.agent,
                resolver,
                settings,
                2,
                None,
                now,
                require_license=require_license,
            )
            assert [call["params"]["action"] for call in fake_agent.calls] == [
                "prepare"
            ]
            with Session(engine) as db:
                zone = db.get(DnsZone, DOMAIN)
                assert (
                    zone is not None
                    and zone.records == baseline
                    and zone.revision == original_revision
                )
                assert mail_dns.view(db, settings, 2, 2).active_selector == FIRST

            mail_app.state.license.dev = True
            fake_agent.queue_result({})
            await mail_dns.reconcile(
                engine,
                mail_app.state.agent,
                resolver,
                settings,
                2,
                None,
                now + mail_dns.RETRY,
                require_license=require_license,
            )
            with Session(engine) as db:
                zone = db.get(DnsZone, DOMAIN)
                assert zone is not None and zone.revision == original_revision + 1
                assert any(
                    record["name"] == f"{SECOND}._domainkey" for record in zone.records
                )

    asyncio.run(run())


@pytest.mark.parametrize("delete_site", [False, True])
def test_inactive_mail_dns_expires_selectors_in_surviving_parent_zone(
    mail_app: FastAPI, fake_agent: FakeAgent, delete_site: bool
) -> None:
    engine = mail_app.state.db
    settings = mail_app.state.settings
    settings.dns_enabled = True
    settings.dns_nameservers = "ns1.provider.test ns2.provider.test"
    now = int(time())
    parent = "customer.test"
    operator_txt = {
        "name": "child",
        "type": "TXT",
        "ttl": 3600,
        "value": "operator=keep",
    }
    with Session(engine) as db, db.begin():
        child = db.get(Site, 2)
        assert child is not None
        child.domain = f"child.{parent}"
        db.add(Site(id=55, account_id=2, domain=parent, php_version=child.php_version))
        db.flush()
        zone = DnsZone(
            domain=parent,
            site_id=55,
            account_id=2,
            owner_user_id=2,
            nameservers=settings.dns_nameservers.split(),
            records=[operator_txt],
        )
        db.add(zone)
        db.flush()
        target = mail_dns._target(db, 2, 2)
        state = mail_dns.State(
            active=mail_dns.Key(selector=SECOND, public_key=SECOND_KEY),
            retired=[
                mail_dns.RetiredKey(
                    selector=FIRST, public_key=FIRST_KEY, expires_at=now
                )
            ],
        )
        mail_dns._sync_zone(
            db,
            target,
            settings,
            state,
            mail_app.state.license.require_active,
            lambda _: True,
        )
        db.add(
            MailDns(
                generation=target.generation,
                retry_at=0,
                state=state.model_dump(mode="json"),
            )
        )
        assert len(zone.records) == 5
        if delete_site:
            db.delete(child)

    def zone_names() -> set[str]:
        with Session(engine) as db:
            zone = db.get(DnsZone, parent)
            assert zone is not None and operator_txt in zone.records
            return {record["name"] for record in zone.records}

    if not delete_site:
        with Session(engine) as db:
            mail.clear(db, 2, 1, actor_id=1, ip=None)
        assert mail_dns._claim(engine, now) == []
        mail_dns._cleanup(engine, now)
        assert f"{FIRST}._domainkey.child" not in zone_names()
        assert f"{SECOND}._domainkey.child" in zone_names()

        async def clear_mail() -> None:
            async with fake_agent.serve():
                job = jobs.claim_next_job(engine, include_kind=mail.APPLY)
                assert job is not None
                fake_agent.queue_result({"revision": 2})
                outcome = await mail.apply(
                    engine,
                    mail_app.state.agent,
                    mail_app.state.license.require_active,
                    job,
                )
                assert outcome.error is None
                jobs.finish_job(engine, job.id, outcome)

        asyncio.run(clear_mail())
    else:
        with Session(engine) as db:
            assert db.get(MailTrackingOwnership, target.generation) is None
            assert db.get(MailDns, target.generation) is not None

    mail_dns._cleanup(engine, now + mail_dns.RETRY)
    if delete_site:
        assert zone_names() == {"child"}
        with Session(engine) as db:
            assert db.get(MailDns, target.generation) is None
        return
    assert zone_names() == {"child", f"{SECOND}._domainkey.child"}
    with Session(engine) as db:
        row = db.get(MailDns, target.generation)
        assert row is not None
        state = mail_dns.State.model_validate(row.state)
        assert state.active is None and state.pending_selector is None
        assert len(state.retired) == 1
        expiry = state.retired[0].expires_at

    mail_dns._cleanup(engine, expiry)
    with Session(engine) as db:
        assert db.get(MailDns, target.generation) is None
    assert zone_names() == {"child"}
