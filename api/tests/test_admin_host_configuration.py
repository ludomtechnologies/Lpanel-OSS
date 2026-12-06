from pathlib import Path

import pytest
import test_client_api
from conftest import FakeAgent
from fastapi import FastAPI
from httpx2 import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.orm import Session
from test_client_api import ORIGIN, headers

from lpanel.license import service
from lpanel.models import AuditLog, User
from lpanel.routers.dependencies import CSRF_HEADER
from lpanel.services import auth

client_app = test_client_api.app

ADMIN = "https://admin.example.test"
RELAY = "/api/v1/admin/mail/relay"
REPLACE = "/api/v1/admin/license/replace"
SECRET = "smtp-example-secret-value"
KEY = "LPK-01234-56789-ABCDE-FGHJS"


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.mark.anyio
async def test_relay_auth_adoption_password_omission_audit_and_test_limit(
    client_app: FastAPI, fake_agent: FakeAgent
) -> None:
    view = {
        "host": "smtp.example.com",
        "port": 587,
        "username": "operator",
        "password_set": True,
        "enabled": True,
        "unmanaged_relay_detected": False,
    }
    settings = {"host": "smtp.example.com", "username": "operator"}
    async with (
        fake_agent.serve(),
        AsyncClient(transport=ASGITransport(app=client_app), base_url=ADMIN) as client,
    ):
        assert (
            await client.get(ORIGIN + RELAY, headers=headers("admin"))
        ).status_code == 403
        assert (await client.get(RELAY, headers=headers())).status_code == 401
        assert (
            await client.get(RELAY, headers={"Authorization": "Bearer some-key"})
        ).status_code == 403
        no_csrf = headers("admin")
        del no_csrf[CSRF_HEADER]
        assert (
            await client.put(RELAY, headers=no_csrf, json=settings)
        ).status_code == 403
        assert not fake_agent.calls

        fake_agent.queue_result(view)
        response = await client.get(RELAY, headers=headers("admin"))
        assert (
            response.json() == view and response.headers["cache-control"] == "no-store"
        )
        fake_agent.queue_error(
            "conflict", "Confirm adoption to replace existing settings."
        )
        denied = await client.put(
            RELAY, headers=headers("admin"), json={**settings, "password": SECRET}
        )
        assert denied.status_code == 409 and SECRET not in denied.text
        fake_agent.queue_result(view)
        adopted = await client.put(
            RELAY,
            headers=headers("admin"),
            json={**settings, "password": SECRET, "adopt_existing": True},
        )
        assert adopted.json() == view and SECRET not in adopted.text
        assert fake_agent.calls[-1]["params"]["adopt_existing"] is True
        fake_agent.queue_result(view)
        assert (
            await client.put(RELAY, headers=headers("admin"), json=settings)
        ).status_code == 200
        assert fake_agent.calls[-1]["params"]["password"] is None

        for _ in range(5):
            fake_agent.queue_result(
                {"queue_id": "6F09760102", "status": "sent", "dsn": "2.0.0 Accepted"}
            )
            response = await client.post(
                RELAY + "/test",
                headers=headers("admin"),
                json={"to": "owner@example.com"},
            )
            assert response.json()["status"] == "sent"
        assert (
            await client.post(
                RELAY + "/test",
                headers=headers("admin"),
                json={"to": "owner@example.com"},
            )
        ).status_code == 429

        fake_agent.queue_result({**view, "enabled": False, "password_set": False})
        assert (await client.delete(RELAY, headers=headers("admin"))).json()[
            "enabled"
        ] is False

    with Session(client_app.state.db) as db:
        entries = list(
            db.scalars(select(AuditLog).where(AuditLog.target == "mail.relay"))
        )
        assert len(entries) == 9
        assert all(row.user_id == 3 and row.details == {} for row in entries)


@pytest.mark.anyio
async def test_replace_license_requires_reauthentication_and_discloses_only_the_suffix(
    client_app: FastAPI,
    fake_agent: FakeAgent,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secrets = tmp_path / "secrets.env"
    secrets.write_text("LPANEL_LICENSE_KEY=LPK-12345-12345-12345-12345\n")
    monkeypatch.setattr(service, "SECRETS_FILE", secrets)
    monkeypatch.setattr(service, "STATUS_FILE", tmp_path / "display.json")
    monkeypatch.setattr(service, "REFUSAL_FILE", tmp_path / "refusal.json")
    password = "current-admin-secret"
    with Session(client_app.state.db) as db, db.begin():
        user = db.get(User, 3)
        assert user is not None
        user.password_hash = auth.password_hasher.hash(password)
    body = {"key": KEY, "current_password": password}
    async with (
        fake_agent.serve(),
        AsyncClient(transport=ASGITransport(app=client_app), base_url=ADMIN) as client,
    ):
        assert (
            await client.post(ORIGIN + REPLACE, headers=headers("admin"), json=body)
        ).status_code == 403
        assert (
            await client.post(REPLACE, headers=headers(), json=body)
        ).status_code == 401
        no_csrf = headers("admin")
        del no_csrf[CSRF_HEADER]
        assert (
            await client.post(REPLACE, headers=no_csrf, json=body)
        ).status_code == 403
        wrong_password = await client.post(
            REPLACE,
            headers=headers("admin"),
            json={**body, "current_password": "incorrect"},
        )
        assert wrong_password.json()["code"] == "invalid_password"
        assert not fake_agent.calls

        fake_agent.queue_result({"outcome": "refused", "code": "fingerprint_mismatch"})
        refusal = await client.post(REPLACE, headers=headers("admin"), json=body)
        assert (
            refusal.status_code == 409
            and refusal.json()["code"] == "fingerprint_mismatch"
        )
        assert KEY not in refusal.text and password not in refusal.text
        assert (
            (await client.get("/api/admin/license", headers=headers("admin")))
            .json()["masked_key"]
            .endswith("12345")
        )

        next_file = secrets.with_suffix(".next")
        next_file.write_text(f'OTHER=unchanged\nLPANEL_LICENSE_KEY="{KEY}"\n')
        next_file.replace(secrets)
        fake_agent.queue_result({"outcome": "replaced", "state": "active"})
        replaced = await client.post(REPLACE, headers=headers("admin"), json=body)
        assert replaced.status_code == 200 and replaced.json()["masked_key"].endswith(
            "FGHJS"
        )
        assert KEY not in replaced.text and password not in replaced.text
        assert fake_agent.calls[-1]["params"] == {"key": KEY}
        copied = await client.post("/api/admin/license/key", headers=headers("admin"))
        assert copied.json() == {"key": KEY}

    with Session(client_app.state.db) as db:
        entries = list(
            db.scalars(
                select(AuditLog)
                .where(
                    AuditLog.action.in_(
                        ("license.key_replaced", "license.key_replace_failed")
                    )
                )
                .order_by(AuditLog.id)
            )
        )
        assert [row.action for row in entries] == [
            "license.key_replace_failed",
            "license.key_replace_failed",
            "license.key_replaced",
        ]
        assert all(row.details == {"key_last5": "FGHJS"} for row in entries)


def test_sensitive_attempts_are_limited_by_admin_and_ip(client_app: FastAPI) -> None:
    with Session(client_app.state.db) as db:
        for _ in range(5):
            auth.charge_admin_attempt(db, "sample", 3, "198.51.100.11")
        with pytest.raises(auth.RateLimited):
            auth.charge_admin_attempt(db, "sample", 3, "198.51.100.12")
        with pytest.raises(auth.RateLimited):
            auth.charge_admin_attempt(db, "sample", 4, "198.51.100.11")
        auth.charge_admin_attempt(db, "sample", 4, "198.51.100.12")
