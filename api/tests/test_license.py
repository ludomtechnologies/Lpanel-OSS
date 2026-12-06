import asyncio
import json
import sys
from base64 import urlsafe_b64encode
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fakes.account_portal import (
    TEST_KEY,
    TEST_KID,
    Activation,
    FakeAccountPortal,
    LicenseSeed,
    ScriptedResponse,
)
from fakes.account_portal import (
    Plan as PortalPlan,
)
from fakes.account_portal import (
    Settings as PortalSettings,
)
from fastapi import Depends
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import select
from sqlalchemy.orm import Session

from lpanel.agent import AgentConnectionError
from lpanel.config import Settings
from lpanel.db import create_db_engine, migrate
from lpanel.license import portal, service
from lpanel.license.decision import decide_license, parse_portal_status
from lpanel.license.token import DAY, Claims, InvalidToken, verify_token
from lpanel.main import create_app
from lpanel.models import Account, AuditLog, Plan, Site, User
from lpanel.routers.dependencies import CSRF_HEADER, require_license_active
from lpanel.services.admin import create_admin

FINGERPRINT = "a" * 64
NOW = datetime.now(UTC).replace(microsecond=0)
ISSUED = int(NOW.timestamp())
STATS = {"accounts": 1, "sites": 1, "apps": 0, "servers": 0}
CLAIMS = {
    "iss": "https://portal.example.test",
    "sub": "1",
    "fp": FINGERPRINT,
    "plan": "lifetime",
    "status": "active",
    "max_servers": None,
    "iat": ISSUED,
    "exp": ISSUED + 30 * DAY,
}


DECISIONS = json.loads(
    (
        Path(__file__).resolve().parents[2] / "tests/fixtures/license_decisions.json"
    ).read_text()
)


@pytest.mark.parametrize("case", DECISIONS, ids=lambda case: case["name"])
def test_license_decision(case: dict) -> None:
    claims = (
        Claims.model_validate(case["claims"]) if case["claims"] is not None else None
    )
    record = case["record"]
    portal_status = parse_portal_status(record) if record is not None else None
    assert (
        decide_license(claims, portal_status, case["now"], case["dev"])
        == case["expected"]
    )


def sign(
    key: Ed25519PrivateKey, claims: dict[str, object], header: dict[str, object]
) -> bytes:
    data = b".".join(
        urlsafe_b64encode(json.dumps(part).encode()).rstrip(b"=")
        for part in (header, claims)
    )
    return data + b"." + urlsafe_b64encode(key.sign(data)).rstrip(b"=")


def ship(keys: Path, kid: str) -> Ed25519PrivateKey:
    signing_key = Ed25519PrivateKey.generate()
    (keys / f"{kid}.pem").write_bytes(
        signing_key.public_key().public_bytes(
            Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
        )
    )
    return signing_key


@pytest.fixture
def config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Settings:
    monkeypatch.setattr("sys.prefix", str(tmp_path / "venv"))
    monkeypatch.setattr(service, "STATUS_FILE", tmp_path / "display.json")
    monkeypatch.setattr(service, "REFUSAL_FILE", tmp_path / "refusal.json")
    monkeypatch.setattr(service.random, "uniform", lambda start, stop: stop / 2)
    (tmp_path / "packaging/license-keys").mkdir(parents=True)
    return Settings(
        account_url="https://portal.example.test",
        license_key=SecretStr(TEST_KEY),
        server_fingerprint=FINGERPRINT,
        license_token_file=tmp_path / "token",
        db_url=f"sqlite:///{tmp_path / 'panel.db'}",
        admin_domain="admin.example.test",
        panel_domain="panel.example.test",
    )


@pytest.mark.parametrize(
    "header",
    [
        {"alg": "EdDSA"},
        {"alg": "none", "kid": "old"},
        {"alg": "EdDSA", "kid": "unknown"},
        {"alg": "EdDSA", "kid": "../old"},
        {"alg": "EdDSA", "kid": "old", "jku": "https://elsewhere.test"},
    ],
)
def test_rejects_invalid_headers(tmp_path: Path, header: dict[str, object]) -> None:
    old_key = ship(tmp_path, "old")
    with pytest.raises(InvalidToken):
        verify_token(sign(old_key, CLAIMS, header), tmp_path, FINGERPRINT)


def test_accepts_shipped_rotation_keys_and_rejects_invalid_claims(
    tmp_path: Path,
) -> None:
    old = ship(tmp_path, "old")
    new_id = "new." + "k" * 76
    new = ship(tmp_path, new_id)
    old_header = {"alg": "EdDSA", "kid": "old"}
    old_token = sign(old, CLAIMS, old_header)
    new_token = sign(new, CLAIMS, {"alg": "EdDSA", "kid": new_id})
    for token in (old_token, new_token):
        assert verify_token(token, tmp_path, FINGERPRINT).exp == ISSUED + 30 * DAY

    for token in (
        sign(new, CLAIMS, old_header),
        sign(old, CLAIMS | {"fp": "b" * 64}, old_header),
        sign(old, CLAIMS | {"exp": ISSUED + 30 * DAY + 1}, old_header),
        sign(
            old,
            CLAIMS | {"exp": ISSUED + 31 * DAY, "exp_sub": ISSUED + DAY},
            old_header,
        ),
        sign(old, CLAIMS | {"exp_sub": None}, old_header),
        sign(old, CLAIMS | {"iat": True}, old_header),
        *(
            sign(old, {k: v for k, v in CLAIMS.items() if k != name}, old_header)
            for name in ("iss", "sub", "plan", "max_servers")
        ),
    ):
        with pytest.raises(InvalidToken):
            verify_token(token, tmp_path, FINGERPRINT)

    (tmp_path / "old.pem").unlink()
    with pytest.raises(InvalidToken):
        verify_token(old_token, tmp_path, FINGERPRINT)
    assert verify_token(new_token, tmp_path, FINGERPRINT).fp == FINGERPRINT


@pytest.mark.parametrize(
    ("period_days", "grace_days", "expiry_days"),
    [(1, 3, 4), (29, 7, 30), (1, 0, 1), (1, 12, 13)],
)
def test_subscription_boundaries_and_portal_renewal(
    config: Settings,
    monkeypatch: pytest.MonkeyPatch,
    period_days: int,
    grace_days: int,
    expiry_days: int,
) -> None:
    app = create_app(config)
    licensing = app.state.license
    end = NOW + timedelta(days=period_days)
    account = FakeAccountPortal(
        license_seed=LicenseSeed(
            id="1",
            key=TEST_KEY,
            plan=PortalPlan(id="yearly", name="Yearly", period="yearly"),
            current_period_end=end,
        ),
        activation=Activation(FINGERPRINT),
        settings=PortalSettings(grace_days=grace_days),
        now=lambda: NOW,
    )
    (licensing.keys / f"{TEST_KID}.pem").write_bytes(account.public_key_pem())

    class Connection:
        def __init__(self, host: str, port: int | None, *, timeout: int) -> None:
            assert (host, port, timeout) == ("portal.example.test", None, 10)

        def request(
            self, method: str, path: str, *, body: str, headers: dict[str, str]
        ) -> None:
            self.response = client.request(method, path, content=body, headers=headers)

        def getresponse(self) -> SimpleNamespace:
            return SimpleNamespace(
                status=self.response.status_code,
                read=lambda limit: self.response.content[:limit],
            )

        def close(self) -> None:
            pass

    monkeypatch.setattr(portal.http.client, "HTTPSConnection", Connection)
    with TestClient(account.app) as client:
        version = "1.2.3-beta.1"
        result = portal.refresh(config, version, licensing.keys, STATS)
        assert result["outcome"] == "renewed"
        assert account.activation is not None
        assert account.activation.details == {"version": version, "stats": STATS}
        token = result["token"].encode()
        config.license_token_file.write_bytes(token + b"\n")
        assert (
            verify_token(token, licensing.keys, FINGERPRINT).exp
            == ISSUED + expiry_days * DAY
        )
        status = licensing.status(now=NOW)
        assert status.state == "active"
        assert status.expires_at == end
        assert status.token_expires_at == NOW + timedelta(days=expiry_days)
        assert licensing.status(now=end).state == (
            "grace" if grace_days else "restricted"
        )
        assert (
            licensing.status(now=NOW + timedelta(days=expiry_days)).state
            == "restricted"
        )

        service.REFUSAL_FILE.write_text(
            json.dumps(
                {
                    "state": "restricted",
                    "code": "expired",
                    "checked_at": int(end.timestamp()),
                }
            )
        )
        assert licensing.status(now=end).state == (
            "grace" if grace_days else "restricted"
        )
        assert (
            licensing.status(now=NOW + timedelta(days=expiry_days)).state
            == "restricted"
        )
        service.REFUSAL_FILE.unlink()

        account.queue_response(
            "refresh",
            ScriptedResponse(
                status=403, body={"code": "unexpected", "message": "invalid"}
            ),
        )
        assert portal.refresh(config, version, licensing.keys, STATS) == {
            "outcome": "unavailable"
        }
        account.queue_response(
            "refresh",
            ScriptedResponse(
                status=403, body={"code": "suspended", "message": "Suspended"}
            ),
        )
        assert portal.refresh(config, version, licensing.keys, STATS) == {
            "outcome": "refused",
            "code": "suspended",
        }
        for status, code in ((429, "rate_limited"), (503, "not_configured")):
            account.queue_response(
                "refresh",
                ScriptedResponse(
                    status=status, body={"code": code, "message": "Try later"}
                ),
            )
            assert portal.refresh(config, version, licensing.keys, STATS) == {
                "outcome": "unavailable"
            }
        account.queue_response(
            "refresh",
            ScriptedResponse(
                status=200, body={"status": "active", "license_token": "fake"}
            ),
        )
        assert portal.refresh(config, version, licensing.keys, STATS) == {
            "outcome": "unavailable"
        }
        config.account_url = "http://portal.example.test"
        assert portal.refresh(config, version, licensing.keys, STATS) == {
            "outcome": "unavailable"
        }


def test_lifetime_offline_refusal_and_admin_renewal(
    config: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    migrate(config.db_url)
    create_admin(config.db_url, "admin", "admin@example.test", "admin-password")
    engine = create_db_engine(config.db_url)
    with Session(engine) as db, db.begin():
        user = db.scalars(select(User)).one()
        plan = Plan(
            slug="starter",
            name="Starter",
            description="",
            price_cents=0,
            currency="USD",
            period="monthly",
            disk_mb=512,
            bandwidth_gb=1,
            max_sites=2,
            max_databases=1,
        )
        db.add(plan)
        db.flush()
        account = Account(owner_user_id=user.id, plan_id=plan.id, username="starter")
        db.add(account)
        db.flush()
        db.add(
            Site(account_id=account.id, domain="site.example.test", php_version="8.4")
        )

    app = create_app(config)
    licensing = app.state.license
    header = {"alg": "EdDSA", "kid": "old"}
    key = ship(licensing.keys, "old")
    config.license_token_file.write_bytes(sign(key, CLAIMS, header))
    outcomes = iter(["unavailable", "refused", "renewed", "restricted", "renewed"])

    async def agent_call(op: str, params: dict[str, object]) -> dict[str, str]:
        assert op == "license.store_token" and params == {"stats": STATS}
        outcome = next(outcomes)
        if outcome == "unavailable":
            service.REFUSAL_FILE.write_text('{"state":"grace"}')
        elif outcome == "refused":
            service.REFUSAL_FILE.write_text('{"state":"restricted","code":"suspended"}')
        elif outcome == "restricted":
            config.license_token_file.rename(
                config.license_token_file.with_suffix(".refused")
            )
        elif outcome == "renewed":
            config.license_token_file.write_bytes(
                sign(key, CLAIMS | {"plan": "renewed"}, header)
            )
            service.REFUSAL_FILE.write_text('{"state":"active"}')
        return {"outcome": outcome}

    monkeypatch.setattr(licensing.agent, "call", agent_call)

    @app.post("/test/create", dependencies=[Depends(require_license_active)])
    def create() -> dict[str, bool]:
        return {"created": True}

    with TestClient(app, base_url=f"https://{config.admin_domain}") as client:
        view = "/api/admin/license"
        endpoint = "/api/admin/license/check"
        key_endpoint = "/api/admin/license/key"
        assert client.get(view).status_code == 401
        assert client.post(key_endpoint).status_code == 401
        assert client.post(endpoint).status_code == 401
        assert (
            client.post(f"https://{config.panel_domain}{endpoint}").status_code == 403
        )
        csrf = client.get("/api/auth/csrf").json()["csrf_token"]
        login = client.post(
            "/api/auth/login",
            headers={CSRF_HEADER: csrf},
            json={"identifier": "admin", "password": "admin-password"},
        )
        assert login.status_code == 200
        headers = {CSRF_HEADER: login.json()["csrf_token"]}
        assert client.post(endpoint).status_code == 403
        assert client.post(key_endpoint).status_code == 403
        assert client.get(f"https://{config.panel_domain}{view}").status_code == 403
        assert (
            client.post(
                f"https://{config.panel_domain}{key_endpoint}", headers=headers
            ).status_code
            == 403
        )
        display = client.get(view)
        assert display.headers["Cache-Control"] == "no-store"
        assert TEST_KEY not in display.text
        assert display.json() == {
            **licensing.status().model_dump(mode="json"),
            "masked_key": f"LPK-•••••-•••••-•••••-{TEST_KEY[-5:]}",
            "account_url": "https://portal.example.test/",
            "token_expires_at": (NOW + timedelta(days=30))
            .isoformat()
            .replace("+00:00", "Z"),
        }
        disclosure = client.post(key_endpoint, headers=headers)
        assert disclosure.headers["Cache-Control"] == "no-store"
        assert disclosure.json() == {"key": TEST_KEY}
        assert licensing.status().state == "active"
        assert client.post("/test/create").status_code == 200

        offline = client.post(endpoint, headers=headers).json()
        assert offline["state"] == "grace" and offline["expires_at"] is None
        assert offline["checked_at"] is not None
        assert create_app(config).state.license.status().state == "grace"
        assert licensing.status(now=NOW + timedelta(days=30)).state == "restricted"
        assert client.post("/test/create").status_code == 200

        assert client.post(endpoint, headers=headers).json()["state"] == "restricted"
        assert client.get(view).json()["state"] == "restricted"
        blocked = client.post("/test/create")
        assert blocked.status_code == 402
        assert blocked.json() == {
            "code": "license_restricted",
            "message": service.REFUSAL_MESSAGES["suspended"],
        }
        assert client.get("/api/admin/me").status_code == 200

        renewed = client.post(endpoint, headers=headers).json()
        assert renewed["state"] == "active" and renewed["plan"] == "renewed"
        assert client.post("/test/create").status_code == 200
        assert json.loads(service.STATUS_FILE.read_bytes()) == renewed

        # The agent quarantines the live token when a verified refusal cannot
        # be written. Even a new API process sees the restricted state.
        assert client.post(endpoint, headers=headers).json()["state"] == "restricted"
        assert create_app(config).state.license.status().state == "restricted"
        assert client.post("/test/create").status_code == 402
        assert client.post(endpoint, headers=headers).json()["state"] == "active"
        assert client.post("/test/create").status_code == 200

    with Session(engine) as db:
        audits = db.scalars(
            select(AuditLog).where(AuditLog.action == "license.check")
        ).all()
        assert len(audits) == 5
        assert all(entry.user_id and entry.details == {} for entry in audits)
        disclosure_audit = db.scalars(
            select(AuditLog).where(AuditLog.action == "license.key_disclosed")
        ).one()
        assert disclosure_audit.user_id and disclosure_audit.details == {}

    config.license_token_file.write_bytes(
        sign(key, CLAIMS | {"status": "suspended"}, header)
    )
    assert licensing.status().state == "restricted"
    config.license_token_file.write_bytes(
        sign(key, CLAIMS | {"iat": ISSUED + DAY}, header)
    )
    assert licensing.status(now=NOW).state == "restricted"


def test_only_explicit_dev_opt_in_bypasses_licensing(
    config: Settings, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert create_app(config).state.license.status().state == "restricted"
    monkeypatch.setenv("LPANEL_LICENSE_DEV", "true")
    assert create_app().state.license.status().state == "restricted"
    monkeypatch.setenv("LPANEL_LICENSE_DEV", "1")
    assert create_app().state.license.status().state == "active"
    (tmp_path / "VERSION").write_text("1.0.0\n")
    assert create_app().state.license.status().state == "restricted"


def test_scheduled_check_uses_the_same_refresh(
    config: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    migrate(config.db_url)
    delays = []

    def random_delay(lower: int, upper: int) -> int:
        delays.append((lower, upper))
        return 0

    async def run() -> None:
        licensing = create_app(config).state.license
        stop = asyncio.Event()

        async def unavailable(op: str, params: dict[str, object]) -> dict[str, str]:
            assert op == "license.store_token"
            stop.set()
            return {"outcome": "unavailable"}

        monkeypatch.setattr(licensing.agent, "call", unavailable)
        monkeypatch.setattr(service.random, "uniform", random_delay)
        await asyncio.wait_for(licensing.run(stop), timeout=10)
        assert licensing.checked_at is not None
        assert licensing.next_check_at == licensing.checked_at + timedelta(seconds=DAY)

    asyncio.run(run())
    assert delays == [(0, DAY)]


def test_first_scheduled_check_survives_api_restart(
    config: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = NOW

    class Clock(datetime):
        @classmethod
        def now(cls, tz: object = None) -> datetime:
            assert tz is UTC
            return now

    monkeypatch.setattr(service, "datetime", Clock)
    deadline = NOW + timedelta(seconds=DAY / 2)

    async def run() -> None:
        nonlocal now
        licensing = create_app(config).state.license
        stop = asyncio.Event()
        publish = licensing.publish

        def save_and_stop() -> service.LicenseStatus:
            status = publish()
            stop.set()
            return status

        monkeypatch.setattr(licensing, "publish", save_and_stop)
        await asyncio.wait_for(licensing.run(stop), timeout=10)
        saved = service.SavedLicenseStatus.model_validate_json(
            service.STATUS_FILE.read_bytes()
        )
        assert saved.next_check_at == deadline
        assert saved.checked_at is None

        # After downtime past the original deadline, check at startup.
        now = deadline + timedelta(minutes=1)
        restarted = create_app(config).state.license
        stop.clear()

        def unexpected_jitter(*_args: object) -> float:
            pytest.fail("Restart chose a new first refresh time")

        async def refresh(*, automatic: bool) -> service.LicenseStatus:
            assert automatic
            stop.set()
            return restarted.status()

        monkeypatch.setattr(service.random, "uniform", unexpected_jitter)
        monkeypatch.setattr(restarted, "refresh", refresh)
        await asyncio.wait_for(restarted.run(stop), timeout=10)

    asyncio.run(run())


@pytest.mark.parametrize("wall_clock_shift", [-DAY, DAY])
def test_scheduled_check_ignores_wall_clock_jumps(
    config: Settings, monkeypatch: pytest.MonkeyPatch, wall_clock_shift: int
) -> None:
    wall_now = NOW
    elapsed = 0.0

    class Clock(datetime):
        @classmethod
        def now(cls, tz: object = None) -> datetime:
            assert tz is UTC
            return wall_now

    monkeypatch.setattr(service, "datetime", Clock)
    monkeypatch.setattr(service, "monotonic", lambda: elapsed)
    monkeypatch.setattr(service.random, "uniform", lambda _lower, _upper: 60)

    async def exercise() -> None:
        nonlocal wall_now, elapsed
        licensing = create_app(config).state.license
        stop = asyncio.Event()
        publish = licensing.publish

        def change_clocks() -> service.LicenseStatus:
            nonlocal wall_now
            wall_now = NOW + timedelta(seconds=wall_clock_shift)
            return publish()

        async def wait_for_deadline() -> bool:
            nonlocal elapsed
            if stop.is_set():
                return True
            assert elapsed == 0
            elapsed = 60
            return False

        async def refresh(*, automatic: bool) -> service.LicenseStatus:
            assert automatic and elapsed == 60
            stop.set()
            return licensing.status()

        monkeypatch.setattr(licensing, "publish", change_clocks)
        monkeypatch.setattr(licensing, "refresh", refresh)
        monkeypatch.setattr(stop, "wait", wait_for_deadline)
        await asyncio.wait_for(licensing.run(stop), timeout=10)
        assert licensing.next_check_at == NOW + timedelta(seconds=60)

    asyncio.run(exercise())


@pytest.mark.parametrize("failure", ["agent_error", "unavailable", "unknown"])
def test_failed_manual_check_preserves_automatic_deadline(
    config: Settings, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    now = NOW
    deadline = NOW + timedelta(minutes=5)

    class Clock(datetime):
        @classmethod
        def now(cls, tz: object = None) -> datetime:
            assert tz is UTC
            return now

    monkeypatch.setattr(service, "datetime", Clock)
    migrate(config.db_url)
    service._write_status(
        service.SavedLicenseStatus(
            state="restricted",
            message="A valid license token is required.",
            checked_at=deadline - timedelta(seconds=DAY),
        )
    )

    async def run() -> None:
        nonlocal now
        licensing = create_app(config).state.license
        assert licensing.next_check_at == deadline

        async def failed_call(op: str, params: dict[str, object]) -> dict[str, str]:
            if failure == "agent_error":
                raise AgentConnectionError("Agent unavailable")
            return {"outcome": failure}

        monkeypatch.setattr(licensing.agent, "call", failed_call)
        assert (await licensing.refresh()).checked_at == NOW
        assert licensing.next_check_at == deadline

        now = deadline
        restarted = create_app(config).state.license
        assert restarted.checked_at == NOW
        assert restarted.next_check_at == deadline
        stop = asyncio.Event()

        async def renew(op: str, params: dict[str, object]) -> dict[str, str]:
            assert op == "license.store_token"
            stop.set()
            return {"outcome": "renewed"}

        monkeypatch.setattr(restarted.agent, "call", renew)
        await asyncio.wait_for(restarted.run(stop), timeout=10)
        assert restarted.checked_at == deadline
        assert restarted.next_check_at == deadline + timedelta(seconds=DAY)

    asyncio.run(run())


def test_activation_uses_the_installer_request_and_verifies_the_token(
    config: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    key_dir = Path(sys.prefix).parent / "packaging/license-keys"
    signing_key = ship(key_dir, TEST_KID)
    signed = sign(signing_key, CLAIMS, {"alg": "EdDSA", "kid": TEST_KID}).decode()
    expected = {
        "key": "replacement",
        "server_fingerprint": FINGERPRINT,
        "hostname": "host.example.test",
        "public_ip": None,
        "panel_domain": config.panel_domain,
        "version": "1.2.3",
        "os": "debian 12",
        "arch": "amd64",
    }
    monkeypatch.setattr(
        portal.platform,
        "freedesktop_os_release",
        lambda: {"ID": "debian", "VERSION_ID": "12"},
    )
    monkeypatch.setattr(portal.platform, "machine", lambda: "x86_64")
    monkeypatch.setattr(portal.socket, "getfqdn", lambda: "host.example.test")

    class Connection:
        def __init__(self, host: str, port: int | None, timeout: int) -> None:
            assert (host, port, timeout) == ("portal.example.test", None, 10)

        def request(
            self, method: str, path: str, *, body: str, headers: dict[str, str]
        ) -> None:
            assert (method, path) == ("POST", "/api/v1/licenses/activate")
            assert json.loads(body) == expected
            assert headers["Content-Type"] == "application/json"

        def getresponse(self) -> SimpleNamespace:
            return SimpleNamespace(
                status=200,
                read=lambda _: json.dumps(
                    {"status": "active", "license_token": signed}
                ).encode(),
            )

        def close(self) -> None:
            pass

    monkeypatch.setattr(portal.http.client, "HTTPSConnection", Connection)
    assert portal.activate(config, "1.2.3", key_dir, "replacement") == {
        "outcome": "renewed",
        "token": signed,
    }
    config.server_fingerprint = "b" * 64
    expected["server_fingerprint"] = config.server_fingerprint
    assert portal.activate(config, "1.2.3", key_dir, "replacement") == {
        "outcome": "unavailable"
    }


def test_license_key_file_uses_complete_systemd_assignments_without_changing_other_lines() -> (
    None
):
    environment = (
        "# UTF-8 café\r\n"
        'MULTILINE="first\nLPANEL_LICENSE_KEY=inside-other-value\nlast"\n'
        '  LPANEL_LICENSE_KEY = "old"\r\n'
        'AFTER="keep as-is"\n'
        "LPANEL_LICENSE_KEY=new-current"
    )
    assert portal._refresh_key(environment) == "new-current"
    data = environment.encode()
    assert [data[start:end] for start, end in portal._key_spans(environment)] == [
        b'  LPANEL_LICENSE_KEY = "old"\r\n',
        b"LPANEL_LICENSE_KEY=new-current",
    ]
