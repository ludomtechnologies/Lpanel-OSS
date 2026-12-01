import json
import socket
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from typer.testing import CliRunner

from lpanel.cli import app


@pytest.mark.parametrize("status, exit_code", [("renewed", 0), ("failed", 1)])
def test_ssl_renew_reports_agent_results(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, status: str, exit_code: int
) -> None:
    path = str(tmp_path / "agent.sock")
    monkeypatch.setenv("LPANEL_AGENT_SOCKET", path)
    entry = {"domain": "example.com", "status": status}
    if status == "failed":
        entry["error"] = {"code": "command_failed", "message": "CA rejected the order"}
    else:
        entry["expires_at"] = "2099-06-15T12:34:56Z"
    results = {"results": [entry]}

    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.bind(path)
        listener.listen()
        listener.settimeout(5)

        def reply() -> None:
            client, _ = listener.accept()
            with client, client.makefile("rb") as stream:
                client.settimeout(5)
                line = stream.readline()
                assert line.endswith(b"\n")
                assert json.loads(line) == {
                    "id": "ssl-renew",
                    "op": "ssl.renew_due",
                    "params": {},
                }
                response = {"id": "ssl-renew", "ok": True, "result": results}
                client.sendall(json.dumps(response).encode() + b"\n")

        with ThreadPoolExecutor() as workers:
            pending = workers.submit(reply)
            result = CliRunner().invoke(app, ["ssl", "renew"])
            pending.result()

    assert result.exit_code == exit_code
    assert json.loads(result.stdout) == results
