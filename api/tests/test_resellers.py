from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, nullcontext
from datetime import UTC, datetime, timedelta
from email.message import EmailMessage
from pathlib import Path
from re import sub
from threading import Barrier, Event

import pytest
from alembic import command
from fastapi import FastAPI
from fastapi.testclient import TestClient
from httpx2 import Response
from pydantic import SecretStr
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from typer.testing import CliRunner

from lpanel import cli
from lpanel.config import Settings
from lpanel.db import (
    create_db_engine,
    migrate,
    migration_config,
    migration_transaction,
    write_transaction,
)
from lpanel.main import create_app
from lpanel.models import (
    Account,
    AccountIdSequence,
    AccountInvitation,
    AuditLog,
    OutboxEmail,
    PendingAccountCreate,
    Plan,
    Reseller,
    User,
)
from lpanel.models import Session as LoginSession
from lpanel.routers.dependencies import CSRF_COOKIE, CSRF_HEADER, SESSION_COOKIE
from lpanel.services import admin as administration
from lpanel.services import auth, mailer, orders, resellers

ADMIN = "/api/admin/resellers"
CLIENTS = "/api/reseller/clients"
PLANS = "/api/reseller/plans"
PRIVILEGES = "/api/reseller/privileges"
LIMITS = {
    "can_manage_clients": True,
    "can_manage_plans": True,
    "max_clients": 1,
    "max_plans": 1,
    "disk_mb": 512,
    "bandwidth_gb": 16,
    "inode_limit": None,
    "dedicated_ips": 0,
    "max_sites": 4,
    "max_databases": 2,
}
UNRESTRICTED_PHP: dict[str, list[str]] = {"php_allowed_versions": []}
PLAN = {
    "name": "Starter",
    "price_cents": 250,
    "currency": "USD",
    "period": "monthly",
    "disk_mb": 512,
    "bandwidth_gb": 8,
    "inode_limit": None,
    "dedicated_ips": 0,
    "max_sites": 2,
    "max_databases": 1,
}
PASSWORD = "invited example password"


@pytest.fixture
def app(tmp_path: Path) -> FastAPI:
    settings = Settings(
        db_url=f"sqlite:///{tmp_path / 'panel.db'}",
        admin_domain="admin.example.test",
        panel_domain="panel.example.test",
        landing_domain="www.example.test",
        mail_host="mail.example.test",
        smtp_from="no-reply@example.test",
        account_portal_domain="",
        secret_key=SecretStr("fixture-secret"),
        license_dev="1",
        agent_socket=tmp_path / "agent.sock",
    )
    migrate(settings.db_url)
    app = create_app(settings)
    # Requests use the real database; tests that need the mail worker run it directly.
    app.router.lifespan_context = lambda _app: nullcontext()
    with Session(app.state.db) as db, db.begin():
        for id, role, email in (
            (1, "admin", "admin@example.test"),
            (2, "reseller", "a@example.test"),
            (3, "reseller", "b@example.test"),
            (4, "client", "client@example.test"),
        ):
            db.add(
                User(
                    id=id,
                    name=email,
                    role=role,
                    email=email,
                    password_hash="",
                    username="admin" if role == "admin" else None,
                    email_verified_at=auth.utcnow(),
                )
            )
            db.flush()
            if role == "reseller":
                db.add(Reseller(user_id=id, **LIMITS))
            db.add(
                LoginSession(
                    user_id=id,
                    token_hash=auth.token_hash(f"token-{id}"),
                    csrf_token="csrf",
                    ip="192.0.2.4",
                    user_agent="test",
                    expires_at=auth.utcnow() + auth.SESSION_LIFETIME,
                )
            )
    return app


def browser(
    app: FastAPI,
    user: int | None = None,
    *,
    host: str = "panel",
    ip: str = "192.0.2.4",
) -> TestClient:
    return TestClient(
        app,
        base_url=f"https://{host}.example.test",
        follow_redirects=False,
        cookies={SESSION_COOKIE: f"token-{user}", CSRF_COOKIE: "csrf"}
        if user
        else None,
        headers={CSRF_HEADER: "csrf"},
        client=(ip, 52000),
    )


def test_invitations_owner_scope_and_account_assignment(app: FastAPI) -> None:
    with (
        browser(app, 2) as reseller,
        browser(app, 3) as other,
        browser(app, 1, host="admin") as admin,
        browser(app) as visitor,
    ):
        assert reseller.get(PRIVILEGES).json() == LIMITS | UNRESTRICTED_PHP
        assert reseller.get("/api/auth/me").json()["role"] == "reseller"
        result = reseller.post(
            CLIENTS, json={"name": "Owned", "email": "OWNED@example.test"}
        )
        assert (result.status_code, result.content) == (202, b"")
        assert reseller.get(CLIENTS).json() == []
        verify(app, visitor, "owned@example.test")
        [client] = reseller.get(CLIENTS).json()
        assert client["email_verified_at"] is not None
        assert reseller.get(CLIENTS).json() == [client]
        assert other.get(CLIENTS).json() == []
        edit = {"name": "Renamed", "status": "disabled"}
        assert other.put(f"{CLIENTS}/{client['id']}", json=edit).status_code == 404
        for id in (1, 2, 3, 4):
            assert reseller.put(f"{CLIENTS}/{id}", json=edit).status_code == 404
        existing = other.post(CLIENTS, json={"name": "Dup", "email": client["email"]})
        assert (existing.status_code, existing.content) == (202, b"")
        assert other.get(CLIENTS).json() == []
        assert (
            accept(visitor, invitation_token(app, client["email"])).status_code == 400
        )
        assert (
            reseller.put(
                f"{CLIENTS}/{client['id']}", json={**edit, "role": "admin"}
            ).status_code
            == 422
        )

        result = reseller.post(PLANS, json=PLAN)
        assert result.status_code == 201
        plan = result.json()
        plan_id = plan["id"]
        assert reseller.get(PLANS).json() == [plan]
        assert other.get(PLANS).json() == []
        update = {**PLAN, "name": "New terms", "revision": plan["revision"]}
        assert other.put(f"{PLANS}/{plan_id}", json=update).status_code == 404
        assert other.delete(f"{PLANS}/{plan_id}").status_code == 404
        assert (
            reseller.put(
                f"{PLANS}/{plan_id}", json={**update, "is_public": True}
            ).status_code
            == 422
        )
        assert (
            reseller.put(
                f"{PLANS}/{plan_id}", json={**update, "disk_mb": 513}
            ).status_code
            == 409
        )
        assert reseller.put(f"{PLANS}/{plan_id}", json=update).status_code == 200
        assert reseller.put(f"{PLANS}/{plan_id}", json=update).status_code == 409
        assert reseller.post(PLANS, json=PLAN).status_code == 409

        private = admin.get(f"/api/admin/plans/{plan_id}").json()
        assert private["reseller_id"] == 2
        assert (
            admin.patch(
                f"/api/admin/plans/{plan_id}",
                json={"revision": private["revision"], "is_public": True},
            ).status_code
            == 409
        )
        assert visitor.get("/api/public/plans").json() == []
        assert visitor.get(f"/api/public/plans/{private['slug']}").status_code == 404
        for user_id in (9999, 4):
            wrong_client = admin.post(
                "/api/admin/accounts",
                json={
                    "plan_id": int(plan_id),
                    "owner_user_id": user_id,
                    "username": "testowner",
                },
            )
            assert wrong_client.status_code == 422

        # The verified mailbox owner can now obtain an ordinary client session.
        csrf = visitor.get("/api/auth/csrf").json()["csrf_token"]
        login = visitor.post(
            "/api/auth/login",
            json={"identifier": client["email"], "password": PASSWORD},
            headers={CSRF_HEADER: csrf},
        )
        assert login.json()["user"]["role"] == "client"
        assert visitor.get(CLIENTS).status_code == 403
        assert reseller.put(f"{CLIENTS}/{client['id']}", json=edit).status_code == 200
        assert visitor.get("/api/auth/me").status_code == 401
        assert (
            reseller.put(
                f"{CLIENTS}/{client['id']}", json={**edit, "status": "active"}
            ).status_code
            == 200
        )
        assert reseller.put(f"{CLIENTS}/{client['id']}", json=edit).status_code == 200
        with Session(app.state.db) as db:
            administration.disable_user(db, client["id"])
        assert (
            reseller.put(
                f"{CLIENTS}/{client['id']}", json={**edit, "status": "active"}
            ).status_code
            == 403
        )

        # A plan used by one of this reseller's accounts cannot be deleted.
        with Session(app.state.db) as db, db.begin():
            db.add(
                Account(
                    owner_user_id=client["id"], plan_id=int(plan_id), username="owned"
                )
            )
        assert reseller.delete(f"{PLANS}/{plan_id}").status_code == 409


def invitation_token(app: FastAPI, email: str) -> str:
    with Session(app.state.db) as db:
        message = db.scalar(
            select(OutboxEmail)
            .where(OutboxEmail.to == email)
            .order_by(OutboxEmail.id.desc())
        )
        assert message is not None
        return auth.email_token_for_delivery(
            "fixture-secret", message.context["token_nonce"]
        )


def accept(web: TestClient, token: str, *, barrier: Barrier | None = None) -> Response:
    csrf = web.get("/api/auth/csrf").json()["csrf_token"]
    if barrier is not None:
        barrier.wait(timeout=5)
    return web.post(
        "/api/auth/verify-email",
        json={"token": token, "password": PASSWORD},
        headers={CSRF_HEADER: csrf},
    )


def verify(app: FastAPI, web: TestClient, email: str) -> None:
    result = accept(web, invitation_token(app, email))
    assert result.status_code == 204, result.text


def test_invitation_attempt_limit_is_atomic_per_ip(
    app: FastAPI, monkeypatch: pytest.MonkeyPatch
) -> None:
    tokens = []
    with browser(app, 2) as reseller:
        for number in range(2):
            email = f"invited-{number}@example.test"
            assert (
                reseller.post(CLIENTS, json={"name": "New", "email": email}).status_code
                == 202
            )
            tokens.append(invitation_token(app, email))

    barrier = Barrier(2)

    def redeem(token: str) -> int:
        with browser(app) as visitor:
            return accept(visitor, token, barrier=barrier).status_code

    with monkeypatch.context() as patch:
        patch.setattr(app.state.license, "dev", False)
        with browser(app) as visitor:
            for _ in range(auth.ATTEMPT_LIMIT - 1):
                assert accept(visitor, tokens[0]).status_code == 402
        with ThreadPoolExecutor(max_workers=2) as pool:
            statuses = list(pool.map(redeem, tokens))
        assert sorted(statuses) == [402, 429]

    with browser(app) as visitor:
        response = accept(visitor, tokens[1])
        assert response.status_code == 429
        assert response.headers["Retry-After"] == str(
            int(auth.RATE_WINDOW.total_seconds())
        )
        # Existing accounts can still verify their email with a regular token.
        with Session(app.state.db) as db:
            with write_transaction(db):
                client = db.get(User, 4)
                assert client is not None and client.email is not None
                client.email_verified_at = None
                client_email = client.email
            auth.request_email_token(
                db, app.state.settings, "client", client_email, "verify", "192.0.2.4"
            )
        verify(app, visitor, client_email)
    with browser(app, ip="192.0.2.5") as visitor:
        assert accept(visitor, tokens[1]).status_code == 204


def test_restricted_invitation_skips_argon2_and_limits_attempts_by_email(
    app: FastAPI, monkeypatch: pytest.MonkeyPatch
) -> None:
    email = "invited@example.test"
    payload = {"name": "New", "email": email}
    with browser(app, 2) as first:
        assert first.post(CLIENTS, json=payload).status_code == 202
        token = invitation_token(app, email)

    def unexpected_slot() -> None:
        pytest.fail("Restricted invitations must not acquire an Argon2 slot.")

    monkeypatch.setattr(auth, "password_hash_slot", unexpected_slot)
    monkeypatch.setattr(app.state.license, "dev", False)
    for attempt in range(auth.ATTEMPT_LIMIT):
        with browser(app, ip=f"192.0.2.{10 + attempt}") as visitor:
            response = accept(visitor, token)
            assert response.status_code == 402
            assert response.json()["code"] == "license_restricted"

    monkeypatch.setattr(app.state.license, "dev", True)
    with browser(app, 3) as second:
        assert second.post(CLIENTS, json=payload).status_code == 202
        other_token = invitation_token(app, email)
    monkeypatch.setattr(app.state.license, "dev", False)
    with browser(app, ip="192.0.2.100") as visitor:
        assert accept(visitor, other_token).status_code == 429
    with Session(app.state.db) as db:
        assert db.scalar(select(User.id).where(User.email == email)) is None
        assert db.scalar(select(func.count()).select_from(AccountInvitation)) == 1


def test_invitation_rechecks_license_after_hashing(
    app: FastAPI, monkeypatch: pytest.MonkeyPatch
) -> None:
    email = "invited@example.test"
    real_slot = auth.password_hash_slot

    with browser(app, 2) as reseller, browser(app) as visitor:
        assert (
            reseller.post(CLIENTS, json={"name": "New", "email": email}).status_code
            == 202
        )
        token = invitation_token(app, email)
        with monkeypatch.context() as patch:

            @contextmanager
            def restrict_after_hash() -> Iterator[None]:
                with real_slot():
                    yield
                patch.setattr(app.state.license, "dev", False)

            patch.setattr(auth, "password_hash_slot", restrict_after_hash)
            assert accept(visitor, token).status_code == 402
        with Session(app.state.db) as db:
            assert db.scalar(select(User.id).where(User.email == email)) is None
            assert db.scalar(select(AccountInvitation.email)) == email
        assert accept(visitor, token).status_code == 204


def test_reseller_activation_admin_privileges_and_revocation(app: FastAPI) -> None:
    email = "invited@example.test"
    with (
        browser(app, 1, host="admin") as admin,
        browser(app) as invited,
        browser(app, 2) as existing,
    ):
        result = admin.post(
            ADMIN, json={"name": "Invited", "email": email, "privileges": LIMITS}
        )
        assert (result.status_code, result.content) == (202, b"")
        assert {user["id"] for user in admin.get(ADMIN).json()["items"]} == {2, 3}
        verify(app, invited, email)
        reseller = next(
            row for row in admin.get(ADMIN).json()["items"] if row["email"] == email
        )
        login = {"identifier": email, "password": PASSWORD}
        admin_csrf = admin.get("/api/auth/csrf").json()["csrf_token"]
        assert (
            admin.post(
                "/api/auth/login", json=login, headers={CSRF_HEADER: admin_csrf}
            ).status_code
            == 401
        )
        csrf = invited.get("/api/auth/csrf").json()["csrf_token"]
        signed_in = invited.post(
            "/api/auth/login", json=login, headers={CSRF_HEADER: csrf}
        )
        assert signed_in.json()["user"]["role"] == "reseller"
        for cookie in signed_in.headers.get_list("set-cookie"):
            assert "Domain=" not in cookie
            assert all(
                attribute in cookie
                for attribute in ("Secure", "HttpOnly", "SameSite=lax")
            )
        headers = {CSRF_HEADER: signed_in.json()["csrf_token"]}
        assert invited.post(PLANS, json=PLAN).status_code == 403
        assert invited.post(PLANS, json=PLAN, headers=headers).status_code == 201
        assert existing.post(PLANS, json=PLAN).status_code == 201

        changes = {
            "name": "Restricted",
            "status": "active",
            "revision": reseller["revision"],
            "privileges": {
                **LIMITS,
                "can_manage_clients": False,
                "can_manage_plans": False,
            },
        }
        assert admin.put(f"{ADMIN}/4", json=changes).status_code == 404
        assert (
            admin.put(
                f"{ADMIN}/{reseller['id']}",
                json={
                    **changes,
                    "privileges": {**LIMITS, "disk_mb": 200},
                },
            ).status_code
            == 409
        )
        updated = admin.put(f"{ADMIN}/{reseller['id']}", json=changes)
        assert updated.status_code == 200
        assert (
            invited.get(PRIVILEGES).json() == changes["privileges"] | UNRESTRICTED_PHP
        )
        assert (
            invited.post(
                CLIENTS,
                json={"name": "New", "email": "new@example.test"},
                headers=headers,
            ).status_code
            == 403
        )
        plan = invited.get(PLANS).json()[0]
        assert (
            invited.delete(f"{PLANS}/{plan['id']}", headers=headers).status_code == 403
        )
        assert (
            invited.put(
                f"{PLANS}/{plan['id']}",
                json={**PLAN, "revision": plan["revision"]},
                headers=headers,
            ).status_code
            == 403
        )
        assert (
            admin.put(
                f"{ADMIN}/{reseller['id']}",
                json={
                    **changes,
                    "status": "disabled",
                    "revision": updated.json()["revision"],
                },
            ).status_code
            == 200
        )
        assert invited.get(PLANS).status_code == 401
        assert existing.get(PLANS).status_code == 200

    with Session(app.state.db) as db:
        rows = db.execute(select(AuditLog.action, AuditLog.user_id)).all()
        assert ("reseller.create", 1) in rows
        assert ("reseller.update", 1) in rows
        assert ("plan.create", reseller["id"]) in rows


def test_all_protected_route_classes_reject_cross_role_requests(app: FastAPI) -> None:
    with (
        browser(app, 2) as reseller,
        browser(app, 2, host="admin") as copied,
        browser(app, 4) as client,
        browser(app, 1, host="admin") as admin,
    ):
        for path, operations in app.openapi()["paths"].items():
            if path.startswith("/api/admin/"):
                actors = ((reseller, 403), (copied, 401))
            elif path.startswith(("/api/client/", "/api/auth/api-keys")):
                actors = ((reseller, 403),)
            elif path.startswith("/api/reseller/"):
                actors = ((client, 403), (admin, 403))
            else:
                continue
            for method in operations:
                for actor, status in actors:
                    response = actor.request(
                        method.upper(), sub(r"\{[^}]+\}", "1", path)
                    )
                    assert response.status_code == status, (method, path, response.text)
        assert reseller.get("/api/client/phpmyadmin-auth").status_code == 403
        assert reseller.get("/api/internal/phpmyadmin/session").status_code == 401
        assert (
            reseller.get(PLANS, headers={"Authorization": "Bearer invalid"}).status_code
            == 403
        )


@pytest.mark.parametrize("second_is_admin", [False, True])
def test_mailbox_owner_can_accept_a_competing_invitation(
    app: FastAPI, second_is_admin: bool
) -> None:
    address = {"name": "New", "email": "new@example.test"}
    with (
        browser(app, 2) as first,
        browser(
            app,
            1 if second_is_admin else 3,
            host="admin" if second_is_admin else "panel",
        ) as second,
        browser(app) as visitor,
    ):
        assert first.post(CLIENTS, json=address).status_code == 202
        first_token = invitation_token(app, address["email"])
        if second_is_admin:
            response = second.post(ADMIN, json={**address, "privileges": LIMITS})
        else:
            response = second.post(CLIENTS, json=address)
        assert (response.status_code, response.content) == (202, b"")
        second_token = invitation_token(app, address["email"])
        assert first_token != second_token
        with Session(app.state.db) as db:
            assert db.scalar(select(User).where(User.email == address["email"])) is None
        invalid = accept(visitor, "a" * 64)
        revoked = accept(visitor, first_token)
        assert revoked.status_code == invalid.status_code == 400
        assert revoked.json() == invalid.json()
        assert accept(visitor, second_token).status_code == 204
        assert accept(visitor, second_token).status_code == 400
        assert first.get(CLIENTS).json() == []
        if second_is_admin:
            assert any(
                row["email"] == address["email"]
                for row in second.get(ADMIN).json()["items"]
            )
        else:
            assert [row["email"] for row in second.get(CLIENTS).json()] == [
                address["email"]
            ]


def test_reinvite_uses_only_the_latest_privileges(app: FastAPI) -> None:
    email = "corrected@example.test"
    updated = {**LIMITS, "max_clients": 0, "can_manage_clients": False, "disk_mb": 128}
    with browser(app, 1, host="admin") as admin, browser(app) as visitor:
        assert (
            admin.post(
                ADMIN, json={"name": "Original", "email": email, "privileges": LIMITS}
            ).status_code
            == 202
        )
        old = invitation_token(app, email)
        assert (
            admin.post(
                ADMIN,
                json={
                    "name": "Corrected",
                    "email": email.upper(),
                    "privileges": updated,
                },
            ).status_code
            == 202
        )

        invalid = accept(visitor, "a" * 64)
        revoked = accept(visitor, old)
        assert revoked.status_code == invalid.status_code == 400
        assert revoked.json() == invalid.json()
        verify(app, visitor, email)
        created = next(
            row for row in admin.get(ADMIN).json()["items"] if row["email"] == email
        )
        assert created["name"] == "Corrected"
        assert created["privileges"] == updated | UNRESTRICTED_PHP


def test_concurrent_reinvites_leave_one_redeemable_token(app: FastAPI) -> None:
    email = "concurrent@example.test"
    barrier = Barrier(2)

    def invite(address: str) -> int:
        with browser(app, 1, host="admin") as admin:
            barrier.wait(timeout=5)
            return admin.post(
                ADMIN, json={"name": "New", "email": address, "privileges": LIMITS}
            ).status_code

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert list(pool.map(invite, (email, email.upper()))) == [202, 202]
    with Session(app.state.db) as db:
        messages = db.scalars(select(OutboxEmail).order_by(OutboxEmail.id)).all()
        tokens = [
            auth.email_token_for_delivery(
                "fixture-secret", message.context["token_nonce"]
            )
            for message in messages
        ]
        (old, latest) = tokens
        assert db.scalars(select(AccountInvitation.token_hash)).all() == [
            auth.token_hash(latest)
        ]
    with browser(app) as visitor:
        assert accept(visitor, old).status_code == 400
        assert accept(visitor, latest).status_code == 204


def test_rejected_reinvite_preserves_original_invitation(
    app: FastAPI, monkeypatch: pytest.MonkeyPatch
) -> None:
    email = "original@example.test"
    monkeypatch.setattr(mailer, "ADMIN_INVITATION_QUEUE_LIMIT", 1)
    with (
        browser(app, 2) as reseller,
        browser(app, 1, host="admin") as admin,
        browser(app) as visitor,
    ):
        payload = {"name": "New", "email": email}
        assert reseller.post(CLIENTS, json=payload).status_code == 202
        token = invitation_token(app, email)
        assert (
            admin.post(
                ADMIN,
                json={**payload, "email": "other@example.test", "privileges": LIMITS},
            ).status_code
            == 202
        )
        assert (
            admin.post(ADMIN, json={**payload, "privileges": LIMITS}).status_code == 503
        )
        with Session(app.state.db) as db:
            assert (
                db.scalar(select(OutboxEmail.status).where(OutboxEmail.to == email))
                == "queued"
            )
        assert accept(visitor, token).status_code == 204


def test_client_allocation_is_checked_atomically_when_accepting(app: FastAPI) -> None:
    tokens = []
    with browser(app, 2) as reseller:
        for number in range(2):
            email = f"client-{number}@example.test"
            assert (
                reseller.post(CLIENTS, json={"name": "New", "email": email}).status_code
                == 202
            )
            tokens.append(invitation_token(app, email))
        assert reseller.get(CLIENTS).json() == []

    barrier = Barrier(2)

    def redeem(token: str) -> int:
        with browser(app) as visitor:
            return accept(visitor, token, barrier=barrier).status_code

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(redeem, tokens)) == [204, 400]
    with browser(app, 2) as reseller:
        assert len(reseller.get(CLIENTS).json()) == 1
        assert (
            reseller.post(
                CLIENTS, json={"name": "Next", "email": "next@example.test"}
            ).status_code
            == 409
        )


def test_expired_invitation_does_not_block_reinvite(
    app: FastAPI, monkeypatch: pytest.MonkeyPatch
) -> None:
    email = "expired@example.test"
    payload = {"name": "New", "email": email}
    with browser(app, 2) as first, browser(app, 3) as second, browser(app) as visitor:
        assert first.post(CLIENTS, json=payload).status_code == 202
        expired = invitation_token(app, email)
        later = auth.utcnow() + auth.EMAIL_TOKEN_LIFETIME + timedelta(seconds=1)
        monkeypatch.setattr(auth, "utcnow", lambda: later)
        assert accept(visitor, expired).status_code == 400
        assert second.post(CLIENTS, json=payload).status_code == 202
        auth.purge_expired_credentials(app.state.db)
        with Session(app.state.db) as db:
            assert db.scalars(select(AccountInvitation.invited_by)).all() == [3]
        verify(app, visitor, email)
        assert second.get(CLIENTS).json()[0]["email"] == email
        assert first.get(CLIENTS).json() == []


def test_public_signup_can_claim_an_invited_address(app: FastAPI) -> None:
    email = "signup@example.test"
    with browser(app, 2) as reseller, browser(app) as visitor:
        assert (
            reseller.post(CLIENTS, json={"name": "New", "email": email}).status_code
            == 202
        )
        invite = invitation_token(app, email)
        with Session(app.state.db, expire_on_commit=False) as db:
            with db.begin():
                db.add(Plan(slug="public", description="", is_public=True, **PLAN))
            orders.signup(
                db,
                app.state.settings,
                name="Mailbox owner",
                email=email,
                plan_slug="public",
                plan_revision=None,
                domain="hosted.example.org",
                honeypot="",
                ip="192.0.2.4",
            )
            assert (
                orders.confirm_signup(
                    db,
                    app.state.settings,
                    invitation_token(app, email),
                    "192.0.2.4",
                    password=PASSWORD,
                    authorize=lambda: None,
                )
                == "confirmed"
            )
            user = db.scalar(select(User).where(User.email == email))
            assert (
                user is not None
                and user.reseller_id is None
                and user.status == "active"
            )
        assert accept(visitor, invite).status_code == 400
        assert reseller.get(CLIENTS).json() == []


def test_invitation_queue_has_atomic_role_and_per_inviter_limits(
    app: FastAPI, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(mailer, "INVITATION_QUEUE_LIMIT", 2)
    monkeypatch.setattr(mailer, "ADMIN_INVITATION_QUEUE_LIMIT", 1)
    monkeypatch.setattr(resellers, "PENDING_INVITATION_LIMIT", 1)
    with browser(app, 2) as first:
        payload = {"name": "New", "email": "client@example.test"}
        assert first.post(CLIENTS, json=payload).status_code == 202
        assert first.post(CLIENTS, json=payload).status_code == 202
        assert (
            first.post(
                CLIENTS, json={**payload, "email": "new@example.test"}
            ).status_code
            == 409
        )
        with Session(app.state.db) as db:
            assert db.scalars(
                select(OutboxEmail.status).order_by(OutboxEmail.id)
            ).all() == ["failed", "queued"]

    def submit(number: int) -> int:
        with browser(app, 3) as web:
            payload = {"name": "Second", "email": f"client-{number}@example.test"}
            return web.post(CLIENTS, json=payload).status_code

    # Allow two submissions by the second reseller to compete for the last slot.
    monkeypatch.setattr(resellers, "PENDING_INVITATION_LIMIT", 2)
    with Session(app.state.db) as db, db.begin():
        email = db.scalar(select(OutboxEmail).where(OutboxEmail.status == "queued"))
        assert email is not None
        email.status = "sending"
    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(submit, range(2))) == [202, 503]

    with browser(app, 1, host="admin") as admin:
        payload = {"name": "Next reseller", "privileges": LIMITS}
        assert (
            admin.post(
                ADMIN, json={**payload, "email": "next@example.test"}
            ).status_code
            == 202
        )
        assert (
            admin.post(
                ADMIN, json={**payload, "email": "later@example.test"}
            ).status_code
            == 503
        )
    with Session(app.state.db) as db:
        assert db.scalar(select(func.count()).select_from(OutboxEmail)) == 4
        assert db.scalar(select(func.count()).select_from(AccountInvitation)) == 3


@pytest.mark.parametrize(
    ("setting", "value"),
    [("smtp_host", "invalid host"), ("smtp_port", 0), ("smtp_from", "")],
)
def test_invalid_relay_rejects_invitations_without_writing_rows(
    app: FastAPI, monkeypatch: pytest.MonkeyPatch, setting: str, value: str | int
) -> None:
    monkeypatch.setattr(app.state.settings, setting, value)
    payload = {"name": "New", "email": "invited@example.test"}
    with browser(app, 1, host="admin") as admin, browser(app, 2) as reseller:
        assert (
            admin.post(ADMIN, json={**payload, "privileges": LIMITS}).status_code == 503
        )
        assert reseller.post(CLIENTS, json=payload).status_code == 503
    with Session(app.state.db) as db:
        assert db.scalar(select(OutboxEmail.id)) is None
        assert db.scalar(select(AccountInvitation.id)) is None
        assert (
            db.scalar(
                select(AuditLog.id).where(
                    AuditLog.action.in_(("reseller.invite", "reseller.client_invite"))
                )
            )
            is None
        )


@pytest.mark.parametrize("disable_via_cli", [False, True])
def test_stale_reseller_edit_cannot_restore_access(
    app: FastAPI, disable_via_cli: bool
) -> None:
    with browser(app, 1, host="admin") as admin, browser(app, 2) as reseller:
        endpoint = f"{ADMIN}/2"
        current = next(
            row for row in admin.get(ADMIN).json()["items"] if row["id"] == 2
        )
        changes = {"name": "Stale rename", "status": "active", "privileges": LIMITS}
        stale = {**changes, "revision": current["revision"]}
        assert admin.put(endpoint, json=changes).status_code == 422
        if disable_via_cli:
            with Session(app.state.db) as db:
                administration.disable_user(db, 2)
            expected_privileges = LIMITS
        else:
            expected_privileges = {
                **LIMITS,
                "can_manage_clients": False,
                "can_manage_plans": False,
            }
            updated = admin.put(
                endpoint,
                json={
                    **stale,
                    "name": current["name"],
                    "status": "disabled",
                    "privileges": expected_privileges,
                },
            )
            assert updated.status_code == 200
        assert admin.put(endpoint, json=stale).status_code == 409
        latest = next(row for row in admin.get(ADMIN).json()["items"] if row["id"] == 2)
        assert latest["status"] == "disabled"
        assert latest["name"] == current["name"]
        assert latest["privileges"] == expected_privileges | UNRESTRICTED_PHP
        assert latest["revision"] == current["revision"] + 1
        assert reseller.get(PRIVILEGES).status_code == 401


@pytest.mark.parametrize("role", ["admin", "reseller"])
def test_cli_disable_rejects_preexisting_credentials_after_reactivation(
    app: FastAPI, monkeypatch: pytest.MonkeyPatch, role: str
) -> None:
    user_id, host = (1, "admin") if role == "admin" else (2, "panel")
    address = "invited@example.test"
    invitation = {"name": "New", "email": address}
    monkeypatch.setattr(cli, "_prepare_db_access", lambda: None)
    monkeypatch.setattr(cli, "_read_command_settings", lambda: app.state.settings)

    with (
        browser(app, user_id, host=host) as owner,
        browser(app, host=host) as anonymous,
        browser(app) as invitee,
    ):
        assert owner.get("/api/auth/me").status_code == 200
        if role == "admin":
            assert (
                owner.post(ADMIN, json={**invitation, "privileges": LIMITS}).status_code
                == 202
            )
            key = owner.post(
                "/api/auth/api-keys",
                json={
                    "name": "Before disable",
                    "scopes": {"identity": "read"},
                    "expires_at": (datetime.now(UTC) + timedelta(days=1)).isoformat(),
                },
            )
            assert key.status_code == 201, key.text
            bearer = {"Authorization": f"Bearer {key.json()['token']}"}
            assert anonymous.get("/api/admin/me", headers=bearer).status_code == 200
        else:
            assert owner.post(CLIENTS, json=invitation).status_code == 202
        invited = invitation_token(app, address)

        with Session(app.state.db) as db, db.begin():
            user = db.get_one(User, user_id)
            assert user.email is not None
            email = user.email
            auth.queue_email_token(db, app.state.settings, user, "reset")
        reset = invitation_token(app, email)
        with Session(app.state.db) as db, db.begin():
            assert (
                auth.find_email_token(
                    db,
                    host if host == "admin" else "client",
                    reset,
                    "reset",
                    auth.utcnow(),
                )
                is not None
            )
            if role == "admin":
                user = db.get_one(User, user_id)
                user.email_verified_at = None
                auth.queue_email_token(db, app.state.settings, user, "verify")
        if role == "admin":
            verification = invitation_token(app, email)

        disabled = CliRunner().invoke(cli.app, ["user", "disable", str(user_id)])
        assert disabled.exit_code == 0, disabled.output
        with Session(app.state.db) as db:
            assert db.get_one(User, user_id).status == "disabled"
        if role == "reseller":
            with browser(app, 1, host="admin") as admin:
                current = next(
                    row
                    for row in admin.get(ADMIN).json()["items"]
                    if row["id"] == user_id
                )
                assert (
                    admin.put(
                        f"{ADMIN}/{user_id}",
                        json={
                            **{
                                field: current[field]
                                for field in ("name", "revision", "privileges")
                            },
                            "status": "active",
                        },
                    ).status_code
                    == 200
                )
        else:
            with Session(app.state.db) as db, db.begin():
                db.get_one(User, user_id).status = "active"

        assert owner.get("/api/auth/me").status_code == 401
        assert accept(invitee, invited).status_code == 400
        csrf = {CSRF_HEADER: anonymous.get("/api/auth/csrf").json()["csrf_token"]}
        assert (
            anonymous.post(
                "/api/auth/reset-password",
                json={"token": reset, "password": PASSWORD},
                headers=csrf,
            ).status_code
            == 400
        )
        if role == "admin":
            assert anonymous.get("/api/admin/me", headers=bearer).status_code == 401
            assert (
                anonymous.post(
                    "/api/auth/verify-email", json={"token": verification}, headers=csrf
                ).status_code
                == 400
            )


@pytest.mark.parametrize("state", ["revoked", "redeemed", "pending"])
def test_worker_claims_only_pending_invitations(
    app: FastAPI, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, state: str
) -> None:
    email = "mail@example.test"
    with browser(app, 2) as reseller:
        assert (
            reseller.post(CLIENTS, json={"email": email, "name": "New"}).status_code
            == 202
        )
    if state == "revoked":
        with Session(app.state.db) as writer:
            administration.disable_user(writer, 2)
    elif state == "redeemed":
        with browser(app) as visitor:
            verify(app, visitor, email)

    delivered: list[str] = []

    def send(_host: str, _port: int, message: EmailMessage) -> None:
        delivered.append(str(message["To"]))

    monkeypatch.setattr(mailer, "_send", send)
    lock_path = tmp_path / "mail.lock"
    assert mailer.process_next(app.state.db, app.state.settings, lock_path)
    assert not mailer.process_next(app.state.db, app.state.settings, lock_path)
    with Session(app.state.db) as db:
        message = db.scalars(select(OutboxEmail)).one()
        if state == "pending":
            assert delivered == [email]
            assert message.status == "sent"
        else:
            assert not delivered
            assert message.status == "failed"
            assert message.attempts == 0
            assert message.last_error == mailer.INVITATION_UNAVAILABLE


def test_slow_invitation_delivery_allows_concurrent_revocation(
    app: FastAPI, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    email = "mail@example.test"
    with browser(app, 2) as reseller:
        assert (
            reseller.post(CLIENTS, json={"email": email, "name": "New"}).status_code
            == 202
        )
    token = invitation_token(app, email)
    sending = Event()
    finish = Event()
    delivered: list[str] = []

    def slow_send(_host: str, _port: int, message: EmailMessage) -> None:
        sending.set()
        assert finish.wait(timeout=5)
        delivered.append(str(message["To"]))

    monkeypatch.setattr(mailer, "_send", slow_send)
    lock_path = tmp_path / "mail.lock"
    with ThreadPoolExecutor(max_workers=1) as pool:
        delivery = pool.submit(
            mailer.process_next, app.state.db, app.state.settings, lock_path
        )
        try:
            assert sending.wait(timeout=5)
            with (
                Session(app.state.db) as writer,
                write_transaction(writer, busy_timeout_ms=250),
            ):
                message = writer.scalars(select(OutboxEmail)).one()
                assert (message.status, message.attempts) == ("sending", 1)
                auth.revoke_invitations(writer, 2)
            assert not delivery.done()
        finally:
            finish.set()
        assert delivery.result(timeout=5)

    assert not mailer.process_next(app.state.db, app.state.settings, lock_path)
    assert delivered == [email]
    with Session(app.state.db) as db:
        assert db.scalars(select(OutboxEmail)).one().status == "sent"
    with browser(app) as visitor:
        assert accept(visitor, token).status_code == 400


def test_revoking_client_management_invalidates_pending_links(app: FastAPI) -> None:
    email = "revoked@example.test"
    with (
        browser(app, 2) as reseller,
        browser(app, 1, host="admin") as admin,
        browser(app) as visitor,
    ):
        assert (
            reseller.post(CLIENTS, json={"name": "New", "email": email}).status_code
            == 202
        )
        token = invitation_token(app, email)
        current = next(
            row for row in admin.get(ADMIN).json()["items"] if row["id"] == 2
        )
        edit = {
            "name": current["name"],
            "status": "active",
            "revision": current["revision"],
        }
        endpoint = f"{ADMIN}/2"
        updated = admin.put(
            endpoint,
            json={**edit, "privileges": {**LIMITS, "can_manage_clients": False}},
        )
        assert updated.status_code == 200
        assert accept(visitor, token).status_code == 400
        restored = admin.put(
            endpoint,
            json={**edit, "privileges": LIMITS, "revision": updated.json()["revision"]},
        )
        assert restored.status_code == 200
        assert accept(visitor, token).status_code == 400
        assert reseller.get(CLIENTS).json() == []


def test_migration_preserves_references_to_existing_users(tmp_path: Path) -> None:
    url = f"sqlite:///{tmp_path / 'installed.db'}"
    engine = create_db_engine(url, mode="rwc")
    with engine.begin() as connection:
        cfg = migration_config()
        cfg.attributes["connection"] = connection
        command.upgrade(cfg, "0064")
        connection.exec_driver_sql(
            "INSERT INTO users (id, email, role, name, password_hash) VALUES "
            "(1, 'client@example.test', 'client', 'Client', 'old-hash')"
        )
        connection.exec_driver_sql(
            "INSERT INTO sessions (user_id, token_hash, csrf_token, ip, user_agent, expires_at) "
            "VALUES (1, 'old-hash', 'csrf', '192.0.2.1', '', '2099-01-01')"
        )
        connection.exec_driver_sql(
            "INSERT INTO audit_log (user_id, target, action, details) VALUES (1, 'user:1', 'auth.login', '{}')"
        )
        connection.exec_driver_sql(
            "INSERT INTO email_tokens (user_id, kind, token_hash, expires_at) "
            "VALUES (1, 'reset', 'old-reset', '2099-01-01')"
        )
    migrate(url)
    migrate(url)
    with engine.connect() as connection:
        for table in ("sessions", "audit_log", "email_tokens"):
            assert (
                connection.exec_driver_sql(f"SELECT user_id FROM {table}").scalar_one()
                == 1
            )
        assert (
            connection.exec_driver_sql(
                "SELECT reseller_id FROM users WHERE id = 1"
            ).scalar_one()
            is None
        )
        assert connection.exec_driver_sql("PRAGMA foreign_keys").scalar_one() == 1
        assert connection.exec_driver_sql("PRAGMA foreign_key_check").all() == []


def test_migration_releases_legacy_invitation_placeholders(tmp_path: Path) -> None:
    url = f"sqlite:///{tmp_path / 'reseller-preview.db'}"
    engine = create_db_engine(url, mode="rwc")
    with migration_transaction(engine) as connection:
        cfg = migration_config()
        cfg.attributes["connection"] = connection
        command.upgrade(cfg, "0065")
        connection.exec_driver_sql(
            "INSERT INTO users (id, email, role, name, password_hash, email_verified_at) VALUES "
            "(1, 'active@example.test', 'reseller', 'Active', 'existing-hash', '2026-01-01'), "
            "(2, 'pending@example.test', 'reseller', 'Pending', '', NULL)"
        )
        connection.exec_driver_sql(
            "INSERT INTO resellers (user_id, can_manage_clients, can_manage_plans, "
            "max_clients, max_plans, disk_mb, bandwidth_gb, max_sites, max_databases) VALUES "
            "(1, 1, 1, 1, 1, 512, 16, 4, 2), (2, 1, 1, 1, 1, 512, 16, 4, 2)"
        )
        connection.exec_driver_sql(
            "INSERT INTO users (id, email, role, name, password_hash, reseller_id) VALUES "
            "(3, 'child@example.test', 'client', 'Child', '', 1)"
        )
        connection.exec_driver_sql(
            "INSERT INTO email_tokens (user_id, kind, token_hash, expires_at) VALUES "
            "(2, 'verify', 'old-invite', '2099-01-01')"
        )
        connection.exec_driver_sql(
            'INSERT INTO outbox_emails ("to", template, context) VALUES '
            "('pending@example.test', 'verify_email', '{\"invitation\":true}'), "
            "('active@example.test', 'password_reset', '{}')"
        )
    migrate(url)
    with Session(engine) as db:
        assert db.scalars(select(User.email)).all() == ["active@example.test"]
        assert db.scalars(select(Reseller.revision)).all() == [1]
        assert db.execute(
            select(OutboxEmail.template, OutboxEmail.status).order_by(OutboxEmail.id)
        ).all() == [
            ("verify_email", "failed"),
            ("password_reset", "queued"),
        ]


def test_migration_keeps_latest_invitation_and_enforces_uniqueness(
    tmp_path: Path,
) -> None:
    url = f"sqlite:///{tmp_path / 'duplicate-invites.db'}"
    engine = create_db_engine(url, mode="rwc")
    with migration_transaction(engine) as connection:
        cfg = migration_config()
        cfg.attributes["connection"] = connection
        command.upgrade(cfg, "0067")
        connection.exec_driver_sql(
            "INSERT INTO users (id, username, role, name, password_hash) VALUES "
            "(1, 'admin', 'admin', 'Admin', 'hash')"
        )
        connection.exec_driver_sql(
            "INSERT INTO account_invitations (invited_by, email, name, token_hash, expires_at) VALUES "
            "(1, 'new@example.test', 'Old', 'old-token', '2099-01-01'), "
            "(1, ' NEW@EXAMPLE.TEST ', 'Latest', 'latest-token', '2099-01-01'), "
            "(1, 'other@example.test', 'Other', 'other-token', '2099-01-01')"
        )
    migrate(url)
    with engine.begin() as connection:
        assert connection.exec_driver_sql(
            "SELECT email, token_hash FROM account_invitations ORDER BY id"
        ).all() == [
            ("new@example.test", "latest-token"),
            ("other@example.test", "other-token"),
        ]
        with pytest.raises(IntegrityError, match="UNIQUE constraint failed"):
            connection.exec_driver_sql(
                "INSERT INTO account_invitations (invited_by, email, name, token_hash, expires_at) VALUES "
                "(1, 'new@example.test', 'Duplicate', 'duplicate-token', '2099-01-01')"
            )


def test_allocation_sums_shared_plans_and_pending_accounts(app: FastAPI) -> None:
    with Session(app.state.db) as db, db.begin():
        db.get_one(User, 4).reseller_id = 2
        db.get_one(AccountIdSequence, 1).last_id = 21
        limit = db.get_one(Reseller, 2)
        limit.inode_limit = 100
        limit.dedicated_ips = 1
        plan = Plan(
            slug="dedicated",
            description="",
            reseller_id=2,
            **{
                **PLAN,
                "disk_mb": 256,
                "bandwidth_gb": 5,
                "inode_limit": 40,
                "dedicated_ips": 1,
            },
        )
        shared = Plan(
            slug="shared",
            description="",
            **{**PLAN, "disk_mb": 128, "bandwidth_gb": 3, "inode_limit": 20},
        )
        db.add_all([plan, shared])
        db.flush()
        dedicated_id, shared_id = plan.id, shared.id
        db.add(
            Account(
                id=20,
                username="suspended",
                owner_user_id=4,
                plan_id=shared_id,
                status="suspended",
            )
        )
        db.add(
            PendingAccountCreate(
                account_id=21,
                username="pending",
                owner_user_id=4,
                plan_id=dedicated_id,
                disk_mb=256,
                inode_limit=40,
            )
        )

    with (
        browser(app, 2) as reseller,
        browser(app, 3) as other,
        browser(app, 1, host="admin") as admin,
    ):
        allocated = reseller.get("/api/reseller/allocation")
        assert allocated.json() == {
            "accounts": 2,
            "disk_mb": 384,
            "bandwidth_gb": 8,
            "inode_limit": 60,
            "dedicated_ips": 1,
        }
        assert other.get("/api/reseller/allocation").json() == {
            "accounts": 0,
            "disk_mb": 0,
            "bandwidth_gb": 0,
            "inode_limit": 0,
            "dedicated_ips": 0,
        }
        assert admin.get("/api/reseller/allocation").status_code == 403
        create = admin.post(
            "/api/admin/accounts",
            json={"owner_user_id": 4, "plan_id": dedicated_id, "username": "extra"},
        )
        assert create.status_code == 409
        assert "disk allocation" in create.json()["detail"]

        update = admin.patch("/api/admin/accounts/20", json={"plan_id": dedicated_id})
        assert update.status_code == 409
        assert "dedicated IPs allocation" in update.json()["detail"]

        plan_change = admin.patch(
            f"/api/admin/plans/{shared_id}", json={"revision": 0, "bandwidth_gb": 15}
        )
        assert plan_change.status_code == 409
        assert "monthly bandwidth allocation" in plan_change.json()["detail"]
        decrease = admin.put(
            f"{ADMIN}/2",
            json={
                "name": "Reseller",
                "status": "active",
                "revision": 1,
                "privileges": {**LIMITS, "inode_limit": 50, "dedicated_ips": 1},
            },
        )
        assert decrease.status_code == 409
        assert "inodes allocation" in decrease.json()["detail"]
        assert reseller.get("/api/reseller/allocation").json() == allocated.json()


def test_reseller_cannot_grant_php_outside_admin_allocation(
    app: FastAPI, monkeypatch: pytest.MonkeyPatch
) -> None:
    from lpanel.services import php_policy

    async def installed(*_args: object, **_kwargs: object) -> tuple[list[str], str]:
        return ["8.3", "8.5", "8.6"], "8.3"

    monkeypatch.setattr(php_policy, "installed", installed)
    with Session(app.state.db) as db, db.begin():
        db.get_one(Reseller, 2).php_allowed_versions = ["8.5"]
    api = browser(app, 2)
    assert (
        api.post(PLANS, json={**PLAN, "php_allowed_versions": ["8.6"]}).status_code
        == 409
    )
    assert (
        api.post(PLANS, json={**PLAN, "php_default_version": "8.3"}).status_code == 409
    )
    created = api.post(
        PLANS,
        json={**PLAN, "php_allowed_versions": ["8.5"], "php_default_version": "8.5"},
    )
    assert created.status_code == 201, created.text
    row = created.json()
    assert row["php_allowed_versions"] == ["8.5"]
    path = f"{PLANS}/{row['id']}"
    forbidden = api.put(
        path,
        json={
            **PLAN,
            "revision": row["revision"],
            "php_allowed_versions": ["8.5", "8.6"],
        },
    )
    assert forbidden.status_code == 409, forbidden.text
    assert (
        browser(app, 3)
        .put(path, json={**PLAN, "revision": row["revision"]})
        .status_code
        == 404
    )
    with Session(app.state.db) as db:
        stored = db.get_one(Plan, int(row["id"]))
        assert stored.php_allowed_versions == ["8.5"]
