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
