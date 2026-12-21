from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta

import pyotp
import pytest
from alembic import command
from fastapi.testclient import TestClient
from httpx2 import Response
from pydantic import SecretStr
from sqlalchemy import select
from sqlalchemy.orm import Session
from starlette.websockets import WebSocketDisconnect
from test_api_keys import bearer, key_data
from test_auth import browser, csrf, login
from test_auth import settings as settings  # noqa: PLC0414 - pytest fixture re-export
from typer.testing import CliRunner

from lpanel import cli
from lpanel.config import Settings
from lpanel.db import create_db_engine, migration_config
from lpanel.models import AuditLog, LoginEvent, NotificationDelivery, User
from lpanel.models import Session as LoginSession
from lpanel.routers.auth import REMEMBERED_DEVICE_COOKIE
from lpanel.routers.dependencies import CSRF_HEADER, SESSION_COOKIE
from lpanel.services import api_keys, auth, notifications, terminal

FACTOR = "/api/auth/two-factor"
POLICY = "/api/admin/two-factor/policy"
KEYS = "/api/auth/api-keys"
ADMIN = ("administrator", "admin-password")
CLIENT = ("customer@example.test", "customer-password")
OTHER_CLIENT = ("neighbor@example.test", "neighbor-password")


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> list[datetime]:
    current = [auth.utcnow()]
    monkeypatch.setattr(auth, "utcnow", lambda: current[0])
    monkeypatch.setattr(api_keys, "utcnow", lambda: current[0])
    return current


@pytest.fixture
def neighbor(settings: Settings) -> None:
    with Session(create_db_engine(settings.db_url)) as db, db.begin():
        db.add(
            User(
                email=OTHER_CLIENT[0],
                password_hash=auth.password_hasher.hash(OTHER_CLIENT[1]),
                role="client",
                name="Neighbor",
                email_verified_at=auth.utcnow(),
            )
        )


def otp(seed: str) -> str:
    return pyotp.TOTP(seed).at(auth.utcnow().replace(tzinfo=UTC))


def change(client: TestClient, action: str, **data: object) -> Response:
    return client.post(f"{FACTOR}/{action}", json=data, headers=csrf(client))


def enroll(client: TestClient, password: str) -> tuple[str, list[str]]:
    response = change(client, "setup", password=password)
    assert response.status_code == 200, response.text
    assert response.headers["cache-control"] == "no-store"
    seed, qr = response.json()["secret"], response.json()["qr"]
    assert len(qr) >= 21 and all(len(row) == len(qr) for row in qr)
    assert all(pixel is False for pixel in qr[0])
    assert any(any(row) for row in qr)
    response = change(client, "confirm", code=otp(seed))
    assert response.status_code == 200, response.text
    codes = response.json()["recovery_codes"]
    assert len(codes) == len(set(codes)) == 10
    return seed, codes


@pytest.mark.parametrize(
    ("role", "credentials"), [("admin", ADMIN), ("client", CLIENT)]
)
def test_enroll_verify_and_rotate_challenge(
    settings: Settings,
    clock: list[datetime],
    role: auth.Role,
    credentials: tuple[str, str],
) -> None:
    with (
        browser(settings, role) as client,
        browser(settings, role, "192.0.2.5") as second,
    ):
        assert login(client, *credentials).status_code == 200
        assert login(second, *credentials).status_code == 200
        assert change(client, "setup", password="wrong").status_code == 401
        seed, codes = enroll(client, credentials[1])
        assert client.get("/api/auth/me").json()["two_factor_enabled"] is True
        assert second.get("/api/auth/me").status_code == 401
        with Session(create_db_engine(settings.db_url)) as db:
            user = db.scalar(select(User).where(User.role == role))
            assert user and user.totp_secret and seed not in user.totp_secret
            assert user.recovery_code_hashes == [
                auth.token_hash(code.replace("-", "")) for code in codes
            ]

        response = login(client, *credentials)
        assert response.json()["next_step"] == "verify"
        assert "user" not in response.json()
        pending_token = client.cookies[SESSION_COOKIE]
        denied = client.get("/api/auth/me")
        assert denied.status_code == 401
        assert denied.headers["X-Panel-Two-Factor-Step"] == "verify"
        assert change(client, "setup", password=credentials[1]).status_code in {
            401,
            403,
        }
        assert (
            client.post(f"{FACTOR}/verify", json={"code": otp(seed)}).status_code == 403
        )
        # The authenticator code already used to enroll cannot be replayed.
        assert change(client, "verify", code=otp(seed)).status_code == 401
        clock[0] += timedelta(seconds=30)
        result = change(client, "verify", code=otp(seed))
        assert result.status_code == 200
        assert REMEMBERED_DEVICE_COOKIE not in client.cookies
        assert client.cookies[SESSION_COOKIE] != pending_token
        assert client.get("/api/auth/me").status_code == 200
        second.cookies.set(SESSION_COOKIE, pending_token)
        assert second.get(FACTOR).status_code == 401

        assert login(client, *credentials).json()["next_step"] == "verify"
        assert change(client, "verify", code=otp(seed)).status_code == 401
        with Session(create_db_engine(settings.db_url)) as db:
            assert db.scalars(
                select(LoginEvent.two_factor_result)
                .where(LoginEvent.two_factor_result.is_not(None))
                .order_by(LoginEvent.id)
            ).all() == ["invalid", "verified", "invalid"]


def test_new_ip_alert_requires_completed_two_factor_sign_in(settings: Settings) -> None:
    owner = browser(settings, "client")
    new_ip = browser(settings, "client", "192.0.2.5")
    assert login(owner, *CLIENT).status_code == 200
    _, codes = enroll(owner, CLIENT[1])
    engine = create_db_engine(settings.db_url)
    with Session(engine) as db, db.begin():
        user = db.scalar(select(User).where(User.email == CLIENT[0]))
        assert user is not None
        notifications.save_preferences(
            db,
            user,
            notifications.PreferencesEdit(
                email=True, events={notifications.EventKind.LOGIN_NEW_IP: True}
            ),
            settings.secret_key.get_secret_value(),
            "192.0.2.1",
        )

    assert login(new_ip, *CLIENT).json()["next_step"] == "verify"
    with Session(engine) as db:
        assert db.scalar(select(NotificationDelivery.id)) is None

    assert change(new_ip, "verify", code=codes[0]).status_code == 200
    with Session(engine) as db:
        delivery = db.scalars(select(NotificationDelivery)).one()
        assert delivery.kind == notifications.EventKind.LOGIN_NEW_IP
        assert "192.0.2.5" in delivery.message


def test_recovery_codes_are_single_use_across_concurrent_challenges(
    settings: Settings,
) -> None:
    with browser(settings, "client") as owner:
        assert login(owner, *CLIENT).status_code == 200
        _, codes = enroll(owner, CLIENT[1])

    def attempt(index: int) -> int:
        with browser(settings, "client", f"192.0.2.{index + 4}") as client:
            assert login(client, *CLIENT).json()["next_step"] == "verify"
            return change(client, "verify", code=codes[0]).status_code

    with ThreadPoolExecutor(2) as pool:
        assert sorted(pool.map(attempt, range(2))) == [200, 401]


def test_code_lockout_follows_user_across_challenges_and_expires(
    settings: Settings, clock: list[datetime]
) -> None:
    with (
        browser(settings, "client") as owner,
        browser(settings, "client", "192.0.2.5") as second,
    ):
        login(owner, *CLIENT)
        _, codes = enroll(owner, CLIENT[1])
        assert login(owner, *CLIENT).json()["next_step"] == "verify"
        for _ in range(auth.TWO_FACTOR_SOURCE_LIMIT):
            assert change(owner, "verify", code="invalid").status_code == 401
        limited = change(owner, "verify", code=codes[0])
        assert limited.status_code == 429 and limited.headers["retry-after"] == "60"
        assert login(second, *CLIENT).json()["next_step"] == "verify"
        assert change(second, "verify", code="invalid").status_code == 401
        clock[0] += auth.TWO_FACTOR_SOURCE_WINDOW
        for _ in range(auth.ATTEMPT_LIMIT - auth.TWO_FACTOR_SOURCE_LIMIT - 1):
            assert change(owner, "verify", code="invalid").status_code == 401
        limited = change(second, "verify", code=codes[0])
        assert limited.status_code == 429 and limited.headers["retry-after"] == "900"
        assert second.get("/api/auth/me").status_code == 401
        clock[0] += auth.RATE_WINDOW + timedelta(seconds=1)
        assert second.get(FACTOR).status_code == 401
        assert login(second, *CLIENT).json()["next_step"] == "verify"
        assert change(second, "verify", code=codes[0]).status_code == 200


@pytest.mark.usefixtures("neighbor")
@pytest.mark.parametrize(
    "use_recovery", [False, True], ids=["authenticator", "recovery"]
)
def test_code_lockout_does_not_block_another_account_at_same_ip(
    settings: Settings, clock: list[datetime], use_recovery: bool
) -> None:
    with browser(settings, "client") as owner, browser(settings, "client") as other:
        assert login(owner, *CLIENT).status_code == 200
        _, owner_codes = enroll(owner, CLIENT[1])
        assert login(other, *OTHER_CLIENT).status_code == 200
        seed, other_codes = enroll(other, OTHER_CLIENT[1])
        assert login(owner, *CLIENT).json()["next_step"] == "verify"
        assert login(other, *OTHER_CLIENT).json()["next_step"] == "verify"

        for _ in range(auth.ATTEMPT_LIMIT - auth.TWO_FACTOR_SOURCE_LIMIT):
            assert change(owner, "verify", code="invalid").status_code == 401
        clock[0] += auth.TWO_FACTOR_SOURCE_WINDOW
        for _ in range(auth.TWO_FACTOR_SOURCE_LIMIT):
            assert change(owner, "verify", code="invalid").status_code == 401
        assert change(owner, "verify", code=owner_codes[0]).status_code == 429

        code = other_codes[0] if use_recovery else otp(seed)
        assert change(other, "verify", code=code).status_code == 200
        assert other.get("/api/auth/me").json()["email"] == OTHER_CLIENT[0]


@pytest.mark.usefixtures("neighbor")
def test_setup_password_limit_does_not_block_another_account_at_same_ip(
    settings: Settings,
) -> None:
    with browser(settings, "client") as owner, browser(settings, "client") as other:
        assert login(owner, *CLIENT).status_code == 200
        assert login(other, *OTHER_CLIENT).status_code == 200
        for _ in range(auth.ATTEMPT_LIMIT):
            assert change(owner, "setup", password="wrong").status_code == 401
        assert change(owner, "setup", password=CLIENT[1]).status_code == 429

        enroll(other, OTHER_CLIENT[1])
        assert other.get("/api/auth/me").json()["two_factor_enabled"] is True


def test_pending_cookie_gates_browser_entry_points_and_bearer_auth(
    settings: Settings,
) -> None:
    with (
        browser(settings, "client") as client,
        browser(settings, "client", "192.0.2.8") as script,
    ):
        login(client, *CLIENT)
        _, codes = enroll(client, CLIENT[1])
        key = client.post(
            KEYS, json=key_data({"identity": "read"}), headers=csrf(client)
        )
        assert key.status_code == 201, key.text
        assert script.get("/api/client/me", headers=bearer(key)).status_code == 200
        assert login(client, *CLIENT).json()["next_step"] == "verify"
        assert client.get("/api/client/me", headers=bearer(key)).status_code == 401
        assert (
            client.post(
                KEYS, json=key_data({"identity": "read"}), headers=csrf(client)
            ).status_code
            == 401
        )
        assert client.get("/api/client/accounts/1/webdav").status_code == 401
        assert (
            client.post(
                "/api/client/databases/1/phpmyadmin", headers=csrf(client)
            ).status_code
            == 401
        )
        assert client.get("/api/internal/phpmyadmin/session").status_code == 401
        token = csrf(client)[CSRF_HEADER]
        with (
            pytest.raises(WebSocketDisconnect) as error,
            client.websocket_connect(
                f"wss://{settings.panel_domain}/api/client/terminal/1",
                headers={"Origin": f"https://{settings.panel_domain}"},
                subprotocols=[terminal.PROTOCOL, f"csrf.{token}"],
            ),
        ):
            pytest.fail("Pending session admitted to the terminal")
        assert error.value.code == 1008
        assert change(client, "verify", code=codes[0]).status_code == 200
        assert client.get("/api/client/me", headers=bearer(key)).status_code == 200


@pytest.mark.parametrize(("role", "grace_days"), [("admin", 0), ("client", 7)])
def test_policy_rejects_enforcement_without_secret_key(
    settings: Settings, clock: list[datetime], role: auth.Role, grace_days: int
) -> None:
    settings.secret_key = SecretStr("")
    with browser(settings, "admin") as admin:
        assert login(admin, *ADMIN).status_code == 200
        original = admin.get(POLICY).json()
        response = admin.put(
            POLICY,
            json={
                "require_admins": role == "admin",
                "require_clients": role == "client",
                "grace_days": grace_days,
                "password": ADMIN[1],
            },
            headers=csrf(admin),
        )
        assert response.status_code == 503, response.text
        assert admin.get(POLICY).json() == original

    clock[0] += timedelta(days=grace_days)
    with browser(settings, role) as user:
        sign_in = login(user, *(ADMIN if role == "admin" else CLIENT))
        assert sign_in.status_code == 200
        assert user.get("/api/auth/me").status_code == 200

    with Session(create_db_engine(settings.db_url)) as db:
        assert (
            db.scalar(
                select(AuditLog).where(AuditLog.action == "auth.two_factor_policy")
            )
            is None
        )


def test_policy_can_remove_enforcement_without_secret_key(settings: Settings) -> None:
    options = {"grace_days": 7, "password": ADMIN[1]}
    with browser(settings, "admin") as admin:
        assert login(admin, *ADMIN).status_code == 200
        response = admin.put(
            POLICY,
            json=options | {"require_admins": True, "require_clients": True},
            headers=csrf(admin),
        )
        assert response.status_code == 200, response.text
        assert response.json()["admin_deadline"] is not None
        assert response.json()["client_deadline"] is not None

    settings.secret_key = SecretStr("")
    with browser(settings, "admin") as admin:
        assert login(admin, *ADMIN).status_code == 200
        response = admin.put(
            POLICY,
            json=options | {"require_admins": False, "require_clients": False},
            headers=csrf(admin),
        )
        assert response.status_code == 200, response.text
        assert response.json()["admin_deadline"] is None
        assert response.json()["client_deadline"] is None


def test_policy_deadline_gates_existing_sessions_keys_and_new_logins(
    settings: Settings, clock: list[datetime]
) -> None:
    with (
        browser(settings, "admin") as admin,
        browser(settings, "client") as client,
        browser(settings, "client", "192.0.2.6") as script,
    ):
        login(admin, *ADMIN)
        login(client, *CLIENT)
        key = client.post(
            KEYS,
            json=key_data(
                {"identity": "read"},
                expires_at=(clock[0] + timedelta(days=7))
                .replace(tzinfo=UTC)
                .isoformat(),
            ),
            headers=csrf(client),
        )
        options = {
            "require_admins": False,
            "require_clients": True,
            "grace_days": 2,
            "password": ADMIN[1],
        }
        response = admin.put(POLICY, json=options, headers=csrf(admin))
        assert response.status_code == 200, response.text
        assert response.json()["admin_deadline"] is None
        deadline = response.json()["client_deadline"]
        assert client.get(FACTOR).json() == {
            "state": "ready",
            "enabled": False,
            "deadline": deadline,
        }
        assert script.get("/api/client/me", headers=bearer(key)).status_code == 200

        clock[0] += timedelta(days=2, minutes=-1)
        assert login(client, *CLIENT).json()["user"]["two_factor_enabled"] is False
        assert client.get("/api/auth/me").status_code == 200
        clock[0] += timedelta(minutes=1)
        denied = client.get("/api/auth/me")
        assert denied.status_code == 401
        assert denied.headers["X-Panel-Two-Factor-Step"] == "enroll"
        assert client.get(FACTOR).json()["state"] == "enroll"
        login(admin, *ADMIN)
        resaved = admin.put(
            POLICY, json=options | {"grace_days": 60}, headers=csrf(admin)
        )
        assert resaved.json()["client_deadline"] == deadline
        assert script.get("/api/client/me", headers=bearer(key)).status_code == 403
        assert login(client, *CLIENT).json()["next_step"] == "enroll"
        assert client.get(FACTOR).json()["state"] == "enroll"
        assert client.get("/api/auth/me").status_code == 401
        assert change(client, "setup", password=CLIENT[1]).status_code == 200
        assert change(client, "confirm", code="invalid").status_code == 401
        seed, _ = enroll(client, CLIENT[1])
        assert client.get("/api/auth/me").status_code == 200
        with Session(create_db_engine(settings.db_url)) as db:
            assert db.scalars(
                select(LoginEvent.two_factor_result)
                .where(LoginEvent.two_factor_result.is_not(None))
                .order_by(LoginEvent.id)
            ).all() == ["invalid", "enrolled"]
        assert (
            change(client, "disable", password=CLIENT[1], code=otp(seed)).status_code
            == 409
        )

        immediate = options | {"require_admins": True, "grace_days": 0}
        assert admin.put(POLICY, json=immediate, headers=csrf(admin)).status_code == 200
        assert admin.get("/api/admin/me").status_code == 401
        assert admin.get(FACTOR).json()["state"] == "enroll"
        assert login(admin, *ADMIN).json()["next_step"] == "enroll"


def test_replacement_disable_and_remembered_device_revocation(
    settings: Settings, clock: list[datetime]
) -> None:
    with browser(settings, "client") as client:
        login(client, *CLIENT)
        seed, codes = enroll(client, CLIENT[1])
        login(client, *CLIENT)
        verify = change(client, "verify", code=codes[0], remember_device=True)
        assert verify.status_code == 200
        cookie = next(
            value
            for value in verify.headers.get_list("set-cookie")
            if value.startswith(REMEMBERED_DEVICE_COOKIE)
        )
        assert "Max-Age=2592000" in cookie and "Domain=" not in cookie
        assert all(flag in cookie for flag in ("HttpOnly", "Secure", "SameSite=lax"))
        remembered = client.cookies[REMEMBERED_DEVICE_COOKIE]
        assert login(client, *CLIENT).json()["user"]["two_factor_enabled"] is True

        replacement = change(client, "setup", password=CLIENT[1]).json()["secret"]
        assert change(client, "confirm", code=otp(replacement)).status_code == 401
        clock[0] += timedelta(seconds=30)
        assert (
            change(
                client, "confirm", code=otp(replacement), current_code=otp(seed)
            ).status_code
            == 200
        )
        client.cookies.set(REMEMBERED_DEVICE_COOKIE, remembered)
        assert login(client, *CLIENT).json()["next_step"] == "verify"
        assert change(client, "verify", code=codes[1]).status_code == 401
        clock[0] += timedelta(seconds=30)
        assert change(client, "verify", code=otp(replacement)).status_code == 200
        clock[0] += timedelta(seconds=30)
        assert (
            change(
                client, "disable", password="wrong", code=otp(replacement)
            ).status_code
            == 401
        )
        assert (
            change(
                client, "disable", password=CLIENT[1], code=otp(replacement)
            ).status_code
            == 204
        )
        assert client.get("/api/auth/me").json()["two_factor_enabled"] is False


def test_admin_and_cli_reset_are_audited_and_revoke_sessions(
    settings: Settings,
    clock: list[datetime],
    monkeypatch: pytest.MonkeyPatch,
    neighbor: None,
) -> None:
    client_id = 2**53 + 1
    with Session(create_db_engine(settings.db_url)) as db, db.begin():
        for email, user_id in (
            (CLIENT[0], client_id),
            (OTHER_CLIENT[0], client_id - 1),
        ):
            db.scalars(select(User).where(User.email == email)).one().id = user_id
    with (
        browser(settings, "admin") as admin,
        browser(settings, "client") as client,
        browser(settings, "client", "192.0.2.5") as other,
    ):
        admin_id = login(admin, *ADMIN).json()["user"]["id"]
        assert login(client, *CLIENT).json()["user"]["id"] == client_id
        assert login(other, *OTHER_CLIENT).json()["user"]["id"] == client_id - 1
        seed, _ = enroll(admin, ADMIN[1])
        enroll(client, CLIENT[1])
        enroll(other, OTHER_CLIENT[1])
        clock[0] += timedelta(seconds=30)
        directory = admin.get("/api/admin/clients")
        assert directory.status_code == 200
        ids = {item["email"]: item["id"] for item in directory.json()["items"]}
        assert ids == {CLIENT[0]: str(client_id), OTHER_CLIENT[0]: str(client_id - 1)}
        base = "/api/admin/two-factor/clients"
        route = f"{base}/{ids[CLIENT[0]]}/reset"
        data = {"password": ADMIN[1], "code": otp(seed)}
        assert client.post(route, headers=csrf(client), json=data).status_code == 403
        assert admin.post(route, json=data).status_code == 403
        headers = csrf(admin)
        for invalid_id in ("0", "-1", "1.0", "1e3", str(2**63)):
            assert (
                admin.post(
                    f"{base}/{invalid_id}/reset", headers=headers, json=data
                ).status_code
                == 422
            )
        assert (
            admin.post(
                f"{base}/{client_id + 1}/reset", headers=headers, json=data
            ).status_code
            == 404
        )
        assert (
            admin.post(
                route, headers=csrf(admin), json=data | {"code": "bad"}
            ).status_code
            == 401
        )
        assert admin.post(route, headers=csrf(admin), json=data).status_code == 204
        assert client.get("/api/auth/me").status_code == 401
        assert login(client, *CLIENT).json()["user"]["two_factor_enabled"] is False
        assert other.get("/api/auth/me").json()["two_factor_enabled"] is True

        monkeypatch.setenv("LPANEL_DB_URL", settings.db_url)
        monkeypatch.setattr(cli, "_prepare_db_access", lambda: None)
        result = CliRunner().invoke(cli.app, ["user", "2fa-reset", str(admin_id)])
        assert result.exit_code == 0, result.output
        assert admin.get("/api/auth/me").status_code == 401
        with Session(create_db_engine(settings.db_url)) as db:
            rows = db.scalars(
                select(AuditLog)
                .where(AuditLog.action == "auth.two_factor_reset")
                .order_by(AuditLog.id)
            ).all()
            assert [(row.user_id, row.target) for row in rows] == [
                (admin_id, f"user:{client_id}"),
                (None, f"user:{admin_id}"),
            ]


def test_downgrade_discards_password_only_challenges(settings: Settings) -> None:
    with browser(settings, "client") as client:
        login(client, *CLIENT)
        enroll(client, CLIENT[1])
        assert login(client, *CLIENT).json()["next_step"] == "verify"
        pending = client.cookies[SESSION_COOKIE]
    with Session(create_db_engine(settings.db_url)) as db:
        assert db.scalar(
            select(LoginSession).where(
                LoginSession.token_hash == auth.token_hash(pending)
            )
        )
    url = settings.db_url
    config = migration_config()
    with create_db_engine(url).begin() as connection:
        config.attributes["connection"] = connection
        command.downgrade(config, "0072")
        assert (
            connection.exec_driver_sql("SELECT COUNT(*) FROM sessions").scalar_one()
            == 0
        )
