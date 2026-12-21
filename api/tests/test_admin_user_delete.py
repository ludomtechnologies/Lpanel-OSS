import pytest
import test_client_api
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session
from test_client_api import ORIGIN, headers

from lpanel.models import (
    AccountInvitation,
    ApiKey,
    AuditLog,
    EmailToken,
    LoginEvent,
    Order,
    PendingSignup,
    User,
)
from lpanel.models import Session as LoginSession
from lpanel.routers.dependencies import CSRF_HEADER
from lpanel.services import admin, auth
from lpanel.services.audit import audit

app = test_client_api.app

ADMIN = "https://admin.example.test"
USERS = "/api/admin/users/"


def test_deleting_a_user_requires_admin_host_and_browser_csrf(app: FastAPI) -> None:
    client = TestClient(app, base_url=ADMIN)
    no_csrf = headers("admin")
    del no_csrf[CSRF_HEADER]
    assert client.delete(USERS + "1", headers=no_csrf).status_code == 403
    assert client.delete(USERS + "1", headers=headers()).status_code == 401
    assert (
        client.delete(ORIGIN + USERS + "1", headers=headers("admin")).status_code == 403
    )
    assert (
        client.delete(
            USERS + "1", headers={"Authorization": "Bearer example"}
        ).status_code
        == 403
    )


def test_deleting_a_user_refuses_self_and_owned_resources(app: FastAPI) -> None:
    client = TestClient(app, base_url=ADMIN, headers=headers("admin"))
    self_delete = client.delete(USERS + "3")
    assert self_delete.status_code == 409
    assert "your own" in self_delete.json()["detail"]
    account_delete = client.delete(USERS + "1")
    assert account_delete.status_code == 409
    assert "owns hosting accounts" in account_delete.json()["detail"]
    with Session(app.state.db) as db, db.begin():
        db.add(
            User(
                id=4,
                role="client",
                name="Buyer",
                email="buyer@example.test",
                password_hash="unused",
            )
        )
        db.flush()
        db.add(
            Order(
                user_id=4,
                plan_id=1,
                plan_snapshot={},
                primary_domain="buyer.example.test",
            )
        )
    order_delete = client.delete(USERS + "4")
    assert order_delete.status_code == 409
    assert "still has orders" in order_delete.json()["detail"]
    with Session(app.state.db) as db:
        assert (
            db.scalar(select(AuditLog).where(AuditLog.action == "user.deleted")) is None
        )


def test_deleting_user_rechecks_the_session_inside_the_write_transaction(
    app: FastAPI,
) -> None:
    with Session(app.state.db) as db, pytest.raises(admin.AdminSessionExpired):
        admin.delete_user(db, 1, actor_id=3, session_token="revoked")


def test_user_deletion_revokes_credentials_keeps_history_and_retires_id(
    app: FastAPI,
) -> None:
    now = auth.utcnow()
    email = "retired@example.test"
    user_id = 2**53 + 1
    with Session(app.state.db) as db, db.begin():
        db.add(
            User(
                id=user_id,
                name="Retired",
                email=email,
                role="client",
                password_hash="unused",
            )
        )
        db.flush()
        db.add_all(
            [
                LoginSession(
                    user_id=user_id,
                    token_hash=auth.token_hash("retired"),
                    csrf_token="retired-csrf",
                    ip="192.0.2.1",
                    user_agent="",
                    expires_at=now + auth.SESSION_LIFETIME,
                ),
                ApiKey(
                    id="retired-key",
                    user_id=user_id,
                    role="client",
                    name="Automation",
                    token_hash="retired-key-hash",
                    scopes={},
                    allowed_ips=[],
                    created_at=now,
                    expires_at=now + auth.SESSION_LIFETIME,
                ),
                EmailToken(
                    user_id=user_id,
                    kind="reset",
                    token_hash="retired-reset",
                    expires_at=now + auth.EMAIL_TOKEN_LIFETIME,
                ),
                AccountInvitation(
                    invited_by=3,
                    email=email,
                    name="Retired",
                    token_hash="old-invitation",
                    expires_at=now + auth.EMAIL_TOKEN_LIFETIME,
                ),
                PendingSignup(
                    email=email,
                    name="Retired",
                    primary_domain="retired.example.test",
                    plan_snapshot={},
                    confirm_only=False,
                    token_hash="old-signup",
                    expires_at=now + auth.EMAIL_TOKEN_LIFETIME,
                ),
                LoginEvent(
                    user_id=user_id,
                    principal=email,
                    source="panel",
                    external=False,
                    occurred_at=now,
                    success=True,
                ),
            ]
        )
        audit(db, "auth.login", f"user:{user_id}", user_id=user_id)

    client = TestClient(app, base_url=ADMIN, headers=headers("admin"))
    listing = client.get("/api/admin/clients").json()["items"]
    directory_id = next(item["id"] for item in listing if item["email"] == email)
    assert directory_id == str(user_id)
    assert client.delete(USERS + directory_id).status_code == 204
    assert client.delete(USERS + directory_id).status_code == 404
    assert (
        client.get(ORIGIN + "/api/auth/me", headers=headers("retired")).status_code
        == 401
    )
    with Session(app.state.db) as db, db.begin():
        assert db.get(User, user_id) is None
        assert db.get(ApiKey, "retired-key") is None
        assert db.get(PendingSignup, email) is None
        assert (
            db.scalar(select(AccountInvitation).where(AccountInvitation.email == email))
            is None
        )
        assert (
            db.scalar(select(LoginSession).where(LoginSession.user_id == user_id))
            is None
        )
        assert (
            db.scalar(select(EmailToken).where(EmailToken.user_id == user_id)) is None
        )
        login = db.scalars(
            select(LoginEvent).where(LoginEvent.principal == email)
        ).one()
        assert login.user_id is None
        previous = db.scalars(
            select(AuditLog).where(AuditLog.action == "auth.login")
        ).one()
        assert previous.user_id is None
        entry = db.scalars(
            select(AuditLog).where(AuditLog.action == "user.deleted")
        ).one()
        assert entry.user_id == 3 and entry.target == f"user:{user_id}"
        assert entry.details == {"user_id": user_id, "email": email}
        replacement = User(
            name="Replacement", email=email, role="client", password_hash="unused"
        )
        db.add(replacement)
        db.flush()
        assert replacement.id > user_id
