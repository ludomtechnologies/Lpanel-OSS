import asyncio
import json
import socket
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Event

import pytest
from conftest import FakeAgent
from typer.testing import CliRunner, Result

from lpanel import cli
from lpanel.cli import app


@pytest.mark.parametrize("status, exit_code", [("renewed", 0), ("failed", 1)])
def test_ssl_renew_reports_agent_results(
    fake_agent: FakeAgent,
    monkeypatch: pytest.MonkeyPatch,
    status: str,
    exit_code: int,
) -> None:
    config = fake_agent.socket_path.with_name("etc")
    config.mkdir()
    (config / "lpanel.conf").write_text("LPANEL_AGENT_SOCKET=/missing/agent.sock\n")
    (config / "secrets.env").write_text(
        f'LPANEL_AGENT_SOCKET="{fake_agent.socket_path}"\n'
    )
    monkeypatch.setattr(cli, "_PANEL_CONFIG_DIR", config)
    monkeypatch.setenv("LPANEL_AGENT_SOCKET", "/also/missing/agent.sock")
    monkeypatch.setenv("LPANEL_LICENSE_DEV", "0")
    monkeypatch.setenv(
        "LPANEL_LICENSE_TOKEN_FILE",
        str(fake_agent.socket_path.with_name("missing.token")),
    )
    entry = (
        {
            "domain": "example.com",
            "status": status,
            "error": {"code": "command_failed", "message": "CA rejected the order"},
        }
        if status == "failed"
        else {
            "domain": "example.com",
            "status": status,
            "expires_at": "2099-06-15T12:34:56Z",
        }
    )
    results = {"results": [entry]}
    fake_agent.queue_result(results)

    async def run() -> Result:
        async with fake_agent.serve():
            return await asyncio.to_thread(CliRunner().invoke, app, ["ssl", "renew"])

    result = asyncio.run(run())
    assert result.exit_code == exit_code, result.output
    assert json.loads(result.stdout) == results
    (call,) = fake_agent.calls
    assert (call["op"], call["params"]) == ("ssl.renew_due", {})


def test_ssl_renew_exits_when_an_agent_accepts_a_request_but_never_replies(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = str(tmp_path / "agent.sock")
    monkeypatch.setenv("LPANEL_AGENT_SOCKET", path)
    monkeypatch.setattr(cli, "SSL_RENEW_REPLY_TIMEOUT_SECONDS", 0.05)
    close = Event()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.bind(path)
        listener.listen()
        listener.settimeout(5)

        def hold_reply() -> None:
            client, _ = listener.accept()
            with client, client.makefile("rb") as stream:
                client.settimeout(5)
                assert json.loads(stream.readline())["op"] == "ssl.renew_due"
                close.wait(5)

        with ThreadPoolExecutor() as workers:
            pending = workers.submit(hold_reply)
            try:
                result = CliRunner().invoke(app, ["ssl", "renew"])
            finally:
                close.set()
            pending.result()

    assert result.exit_code == 1
    assert "timed out" in result.stderr
