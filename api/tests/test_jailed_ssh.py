from base64 import b64encode

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session
from test_client_api import ORIGIN, headers
from test_client_api import app as app  # noqa: PLC0414 - pytest fixture re-export

from lpanel.models import Account, AccountSshKey, AuditLog, Job
from lpanel.routers.dependencies import CSRF_HEADER
from lpanel.services import accounts, ssh

PREFIX = "/api/client/ssh"
PLAN = "/api/admin/plans/1"
PUBLIC_KEY = "ssh-ed25519 " + b64encode(ssh.ED25519_HEADER + b"\x03" * 32).decode()
BODY = {"label": "Laptop", "public_key": PUBLIC_KEY + " just a comment\n"}


@pytest.mark.parametrize(
    "key",
    [
        "command=ls " + PUBLIC_KEY,
        PUBLIC_KEY + "\n" + PUBLIC_KEY,
        PUBLIC_KEY + "\x00comment",
        PUBLIC_KEY.replace("ssh-ed25519", "ssh-rsa"),
        "ssh-ed25519 AAAA",
    ],
)
def test_rejects_invalid_or_option_bearing_keys(key: str) -> None:
    with pytest.raises(accounts.AccountValidationError):
        ssh.canonical_key(key)


def test_activation_is_an_audited_admin_job(app: FastAPI) -> None:
    route = "/api/admin/tools/ssh/enable"
    admin = TestClient(
        app, base_url="https://admin.example.test", headers=headers("admin")
    )
    assert admin.post(route, headers={CSRF_HEADER: ""}).status_code == 403
    wrong_host = TestClient(app, base_url=ORIGIN, headers=headers("admin"))
    assert wrong_host.post(route).status_code == 403
    response = admin.post(route)
    assert response.status_code == 202
    assert admin.post(route).json() == response.json()
    with Session(app.state.db) as session:
        job = session.get_one(Job, int(response.json()["job_id"]))
        assert (job.kind, job.status, job.params) == ("ssh.enable", "queued", {})
        entry = session.scalar(
            select(AuditLog).where(
                AuditLog.action == "job.enqueue", AuditLog.target == f"job:{job.id}"
            )
        )
        assert entry is not None and entry.user_id == 3


def test_plan_policy_and_key_management_are_scoped_and_audited(app: FastAPI) -> None:
    alice = TestClient(app, base_url=ORIGIN, headers=headers())
    bob = TestClient(app, base_url=ORIGIN, headers=headers("bob"))
    admin = TestClient(
        app, base_url="https://admin.example.test", headers=headers("admin")
    )
    assert admin.get(PLAN).json()["ssh_enabled"] is False
    assert alice.get(PREFIX).json()["accounts"] == [
        {
            "id": "1",
            "username": "alice",
            "available": True,
            "enabled": False,
            "keys": [],
        }
    ]
    assert alice.post(f"{PREFIX}/1/keys", json=BODY).status_code == 409
    assert (
        alice.patch(PLAN, json={"revision": 0, "ssh_enabled": True}).status_code == 403
    )
    wrong_host = TestClient(app, base_url=ORIGIN, headers=headers("admin"))
    assert (
        wrong_host.patch(PLAN, json={"revision": 0, "ssh_enabled": True}).status_code
        == 403
    )
    response = admin.patch(PLAN, json={"revision": 0, "ssh_enabled": True})
    assert response.status_code == 200
    assert response.json()["ssh_enabled"] is True
    assert bob.post(f"{PREFIX}/1/keys", json=BODY).status_code == 404
    assert (
        alice.post(f"{PREFIX}/1/keys", json=BODY, headers={CSRF_HEADER: ""}).status_code
        == 403
    )

    response = alice.post(f"{PREFIX}/1/keys", json=BODY)
    assert response.status_code == 201, response.text
    key = response.json()
    fingerprint = key["fingerprint"]
    revoke_path = f"{PREFIX}/1/keys/{key['id']}"
    assert key["label"] == "Laptop"
    assert alice.get(PREFIX).json()["accounts"][0]["keys"] == [key]
    assert alice.post(f"{PREFIX}/1/keys", json=BODY).status_code == 409
    assert bob.get(PREFIX).json()["accounts"][0]["keys"] == []
    assert bob.delete(revoke_path).status_code == 404
    assert bob.delete(f"{PREFIX}/2/keys/{key['id']}").status_code == 404

    def key_for(username: str) -> str | None:
        with Session(app.state.db) as session:
            return ssh.authorized_key(session, username, fingerprint)

    assert key_for("alice") == PUBLIC_KEY
    assert key_for("bob") is None
    assert (
        admin.patch(PLAN, json={"revision": 1, "ssh_enabled": False}).status_code == 200
    )
    assert key_for("alice") is None
    assert (
        admin.patch(PLAN, json={"revision": 2, "ssh_enabled": True}).status_code == 200
    )
    assert key_for("alice") == PUBLIC_KEY

    with Session(app.state.db) as session, session.begin():
        account = session.get_one(Account, 1)
        account.status = "suspended"
    assert key_for("alice") is None
    assert alice.post(f"{PREFIX}/1/keys", json=BODY).status_code == 409
    with Session(app.state.db) as session, session.begin():
        account = session.get_one(Account, 1)
        account.status = "active"
        account.deletion_pending = True
    assert key_for("alice") is None

    assert alice.delete(revoke_path, headers={CSRF_HEADER: ""}).status_code == 403
    assert alice.delete(revoke_path).status_code == 204
    with Session(app.state.db) as session, session.begin():
        session.get_one(Account, 1).deletion_pending = False
        assert session.get(AccountSshKey, key["id"]) is None
        logs = session.scalars(
            select(AuditLog)
            .where(AuditLog.action.like("ssh.key.%"))
            .order_by(AuditLog.id)
        ).all()
        assert [(entry.action, entry.user_id) for entry in logs] == [
            ("ssh.key.add", 1),
            ("ssh.key.revoke", 1),
        ]
    assert key_for("alice") is None
