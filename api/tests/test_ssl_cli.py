import asyncio
import json

import pytest
from conftest import FakeAgent
from typer.testing import CliRunner, Result

from lpanel.cli import app


@pytest.mark.parametrize("status, exit_code", [("renewed", 0), ("failed", 1)])
def test_ssl_renew_reports_agent_results(
    fake_agent: FakeAgent,
    monkeypatch: pytest.MonkeyPatch,
    status: str,
    exit_code: int,
) -> None:
    monkeypatch.setenv("LPANEL_AGENT_SOCKET", str(fake_agent.socket_path))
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
