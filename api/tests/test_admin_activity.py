import csv
import io
from datetime import timedelta

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session
from test_client_api import ORIGIN, headers
from test_client_api import app as client_app

from lpanel.db import write_transaction
from lpanel.models import AuditLog, Job, LoginEvent, User
from lpanel.routers.dependencies import CSRF_HEADER
from lpanel.services import auth, guard

activity_app = client_app
ADMIN = "https://admin.example.test"


@pytest.mark.parametrize(
    "path", ["/audit-log/export", "/login-logs/summary", "/guard/dashboard"]
)
def test_admin_reads_require_admin_host_and_session(
    activity_app: FastAPI, path: str
) -> None:
    route = f"/api/admin{path}"
    client = TestClient(activity_app, base_url=ORIGIN, headers=headers())
    admin = TestClient(activity_app, base_url=ADMIN, headers=headers("admin"))
    assert client.get(route).status_code == 403
    assert admin.get(route, headers={"Host": "panel.example.test"}).status_code == 403
    assert TestClient(activity_app, base_url=ADMIN).get(route).status_code == 401
    assert (
        admin.get(route, headers={"Authorization": "Bearer unsupported"}).status_code
        == 403
    )
    response = admin.get(route, headers={CSRF_HEADER: "wrong"})
    assert response.status_code == 200, response.text
    assert response.headers["cache-control"] == "no-store"
    assert admin.post(route).status_code == 405


def test_audit_filters_redaction_and_csv_formula_protection(
    activity_app: FastAPI,
) -> None:
    with Session(activity_app.state.db) as db, write_transaction(db):
        actor = db.scalars(select(User).where(User.role == "admin")).one()
        action = AuditLog(
            user_id=actor.id,
            action="site.create.failed",
            target=" =1+1",
            details={
                "before": {"password": "hidden-value"},
                "after": {"status": "failed"},
            },
            ip="192.0.2.5",
        )
        db.add_all(
            [action, AuditLog(action="site.create", target="site:15", details={})]
        )
    admin = TestClient(activity_app, base_url=ADMIN, headers=headers("admin"))
    params = {
        "category": "site",
        "result": "failed",
        "q": "192.0.2",
        "since": "2020-01-01T00:00:00Z",
    }
    filtered = admin.get("/api/admin/audit-log", params=params)
    assert filtered.status_code == 200, filtered.text
    [item] = filtered.json()["items"]
    assert item["result"] == "failed"
    assert item["details"]["before"]["password"] == "[Redacted]"
    assert item["details"]["after"]["status"] == "failed"
    assert item["actor"]
    assert "hidden-value" not in filtered.text
    export = admin.get("/api/admin/audit-log/export", params=params)
    assert export.status_code == 200, export.text
    [entry] = csv.DictReader(io.StringIO(export.text))
    assert entry["Target"] == "' =1+1"
    assert entry["Action"] == "site.create.failed"
    assert "hidden-value" not in export.text
    assert admin.get("/api/admin/audit-log", params={"q": "%"}).json()["items"] == []
    assert (
        admin.get(
            "/api/admin/audit-log", params={"before_id": "9999999999999999999"}
        ).status_code
        == 422
    )


def test_login_summary_filters_and_ip_failure_counts(activity_app: FastAPI) -> None:
    with Session(activity_app.state.db) as db, write_transaction(db):
        alice = db.get_one(User, 1)
        for _ in range(3):
            auth.record_login_result(
                db,
                alice,
                "192.0.2.1",
                success=False,
                user_agent="Firefox/130.0 " + "x" * 600,
            )
        auth.record_login_result(db, alice, "192.0.2.2", success=True)
        db.add(
            LoginEvent(
                source="panel",
                external=False,
                occurred_at=auth.utcnow(),
                ip="192.0.2.3",
                success=False,
                throttle_scope="pair",
                attempt_count=1,
            )
        )
    admin = TestClient(activity_app, base_url=ADMIN, headers=headers("admin"))
    summary = admin.get("/api/admin/login-logs/summary")
    assert summary.json() == {
        "failed": 4,
        "unique_ips": 3,
        "throttled": 1,
        "approximate": False,
    }
    failed = admin.get(
        "/api/admin/login-logs", params={"result": "failed", "ip": "192.0.2.1"}
    )
    assert failed.status_code == 200, failed.text
    assert len(failed.json()["items"]) == 3
    assert all(
        item["recent_ip_failures"] == 3 and len(item["user_agent"]) == 512
        for item in failed.json()["items"]
    )
    locked = admin.get("/api/admin/login-logs", params={"result": "locked"})
    assert [item["ip"] for item in locked.json()["items"]] == ["192.0.2.3"]


def test_guard_dashboard_reports_saved_checkpoints_and_guard_events(
    activity_app: FastAPI,
) -> None:
    now = auth.utcnow()
    with Session(activity_app.state.db) as db, write_transaction(db):
        db.add_all(
            [
                Job(
                    account_id=1,
                    kind=guard.SCAN,
                    status="ok",
                    params={},
                    result={"scanned": 80},
                    created_at=now - timedelta(minutes=30),
                    finished_at=now - timedelta(minutes=29),
                ),
                Job(
                    account_id=2,
                    kind=guard.SCAN,
                    status="ok",
                    params={},
                    result={"scanned": 30},
                    created_at=now - timedelta(days=2),
                    finished_at=now - timedelta(days=2),
                ),
                Job(
                    account_id=1,
                    kind=guard.SCAN,
                    status="running",
                    params={},
                    created_at=now,
                    result={
                        "scanned": 20,
                        "last_path": "/home/alice/web/site/index.php",
                        "files_per_second": 10,
                    },
                ),
                Job(
                    account_id=2,
                    kind=guard.SCAN,
                    status="queued",
                    params={},
                    created_at=now,
                ),
            ]
        )
        db.flush()
        running = db.scalars(select(Job).where(Job.status == "running")).one()
        db.add_all(
            [
                AuditLog(
                    action="job.start",
                    target=f"job:{running.id}",
                    details={},
                    created_at=now,
                ),
                AuditLog(
                    action="guard.detect",
                    target="guard:a",
                    details={"account_id": 1, "rules": ["yara:test"]},
                    created_at=now,
                ),
                AuditLog(
                    action="guard.auto_quarantine",
                    target="guard:a",
                    details={"account_id": 1},
                    created_at=now,
                ),
                AuditLog(
                    action="guard.quarantine",
                    target="guard:a",
                    details={"account_id": 1},
                    created_at=now,
                ),
                AuditLog(
                    action="guard.restore",
                    target="guard:a",
                    details={"account_id": 1},
                    created_at=now,
                ),
            ]
        )
    admin = TestClient(activity_app, base_url=ADMIN, headers=headers("admin"))
    response = admin.get("/api/admin/guard/dashboard")
    assert response.status_code == 200, response.text
    data = response.json()
    assert (
        data["files_24h"],
        data["files_7d"],
        data["threats"],
        data["quarantined"],
        data["restored"],
    ) == (80, 110, 1, 1, 1)
    assert data["queued"] == 1
    assert data["active"][0]["job"]["result"]["last_path"].endswith("index.php")
    assert data["active"][0]["findings"] == 1
    assert data["rules"] == [{"label": "yara:test", "count": 1}]
    assert data["accounts"] == [{"label": "alice", "count": 1}]
    assert sum(day["count"] for day in data["days"]) == 1
    assert {"scan.started", "scan.finished", "guard.detect", "guard.restore"} <= {
        item["action"] for item in data["activity"]
    }
    assert (
        admin.post(
            "/api/admin/guard/accounts/1/scan", headers={CSRF_HEADER: "wrong"}
        ).status_code
        == 403
    )
    assert admin.post("/api/admin/guard/accounts/1/scan").status_code == 202
