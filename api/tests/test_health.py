from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from lpanel.main import create_app


@pytest.mark.parametrize(
    ("version_file", "expected"),
    [("1.5.0-beta.1\n", "1.5.0-beta.1"), (None, "dev")],
)
def test_health_version(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    version_file: str | None,
    expected: str,
) -> None:
    monkeypatch.setattr("sys.prefix", str(tmp_path / "venv"))
    monkeypatch.setenv("LPANEL_DB_URL", f"sqlite:///{tmp_path / 'missing.db'}")
    if version_file is not None:
        (tmp_path / "VERSION").write_text(version_file, encoding="utf-8")

    with TestClient(create_app()) as client:
        response = client.get("/api/health")

    assert response.status_code == 200
    assert response.json() == {"status": "ok", "version": expected}


def test_maintenance_serves_reads_without_starting_workers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from lpanel import db

    db_url = f"sqlite:///{tmp_path / 'panel.db'}"
    db.migrate(db_url)

    def unexpected_worker(*_args: object, **_kwargs: object) -> None:
        pytest.fail("API maintenance started a background worker")

    for worker in (
        "run_worker",
        "mailer.supervise_worker",
        "LicenseService.run",
        "orders.run_signup_cleanup",
        "phpmyadmin.run_schedule",
    ):
        monkeypatch.setattr(f"lpanel.main.{worker}", unexpected_worker)

    monkeypatch.setenv("LPANEL_DB_URL", db_url)
    monkeypatch.setenv("LPANEL_MAINTENANCE", "1")
    app = create_app()
    with TestClient(app) as client:
        assert client.get("/api/health").headers["X-Lpanel-Maintenance"] == "1"
        assert client.get("/api/public/plans").status_code == 200
        for method, path in (
            ("POST", "/api/auth/login"),
            ("POST", "/api/public/signup"),
            ("PATCH", "/api/client/profile"),
            ("DELETE", "/api/admin/sites/1"),
        ):
            assert client.request(method, path).status_code == 503
