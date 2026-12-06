from __future__ import annotations

import asyncio
import json
import socket
from typing import TYPE_CHECKING
from uuid import UUID

import pytest
from pydantic import JsonValue

from lpanel.agent import (
    AgentClient,
    AgentCommandFailedError,
    AgentConfigTestFailedError,
    AgentConflictError,
    AgentConnectionError,
    AgentError,
    AgentInternalError,
    AgentNotFoundError,
    AgentProtocolError,
    AgentTimeoutError,
    AgentValidationError,
)
from lpanel.main import create_app

if TYPE_CHECKING:
    from pathlib import Path

    from conftest import FakeAgent


def test_app_client_sends_json_lines_with_unique_ids(
    fake_agent: FakeAgent, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("LPANEL_AGENT_SOCKET", str(fake_agent.socket_path))
    app = create_app()
    assert not fake_agent.socket_path.exists()
    client: AgentClient = app.state.agent
    fake_agent.queue_result({"pong": True})
    fake_agent.queue_result(["bücher.example", None])

    async def exercise() -> None:
        async with fake_agent.serve():
            assert await client.call("system.ping") == {"pong": True}
            assert await client.call(
                "site.set_aliases",
                {"domain": "example.com", "aliases": ["bücher.example"]},
            ) == ["bücher.example", None]

    asyncio.run(exercise())

    first, second = fake_agent.calls
    assert (first["op"], first["params"]) == ("system.ping", {})
    assert (second["op"], second["params"]) == (
        "site.set_aliases",
        {"domain": "example.com", "aliases": ["bücher.example"]},
    )
    assert UUID(first["id"]) != UUID(second["id"])


@pytest.mark.parametrize(
    ("code", "error_type"),
    [
        ("validation", AgentValidationError),
        ("not_found", AgentNotFoundError),
        ("conflict", AgentConflictError),
        ("config_test_failed", AgentConfigTestFailedError),
        ("command_failed", AgentCommandFailedError),
        ("internal", AgentInternalError),
    ],
)
def test_maps_agent_error_codes(
    fake_agent: FakeAgent, code: str, error_type: type[AgentError]
) -> None:
    fake_agent.queue_error(code, "Scripted agent failure.")

    async def exercise() -> None:
        async with fake_agent.serve():
            client = AgentClient(fake_agent.socket_path)
            with pytest.raises(error_type) as error:
                await client.call("system.ping")
            assert error.value.code == code
            assert error.value.message == str(error.value) == "Scripted agent failure."

    asyncio.run(exercise())


@pytest.mark.parametrize("stale_socket", [False, True])
def test_waits_for_agent_socket_on_startup(
    fake_agent: FakeAgent, stale_socket: bool
) -> None:
    if stale_socket:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.bind(str(fake_agent.socket_path))
    fake_agent.queue_result({"pong": True})

    async def exercise() -> None:
        client = AgentClient(fake_agent.socket_path, timeout=10)
        async with asyncio.TaskGroup() as tasks:
            call = tasks.create_task(client.call("system.ping"))
            await asyncio.wait({call}, timeout=0.01)
            assert not call.done()
            fake_agent.socket_path.unlink(missing_ok=True)
            async with fake_agent.serve():
                assert await call == {"pong": True}

    asyncio.run(exercise())
    assert len(fake_agent.calls) == 1


def test_startup_retries_preserve_mutation_reply_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    socket_path = tmp_path / "agent.sock"

    async def exercise() -> None:
        client = AgentClient(socket_path, timeout=60)
        loop = asyncio.get_running_loop()
        connection = loop.create_future()
        real_time = loop.time
        advance = 0.0
        monkeypatch.setattr(loop, "time", lambda: real_time() + advance)
        attempted = asyncio.Event()
        open_socket = asyncio.open_unix_connection

        async def observe_connection(*args, **kwargs):
            try:
                return await open_socket(*args, **kwargs)
            except FileNotFoundError:
                attempted.set()
                raise

        monkeypatch.setattr(asyncio, "open_unix_connection", observe_connection)

        def accept(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            connection.set_result((reader, writer))

        async with asyncio.TaskGroup() as tasks:
            call = tasks.create_task(
                client.call("site.delete", {"domain": "example.com"})
            )
            await asyncio.wait_for(attempted.wait(), timeout=10)
            advance += 40
            async with await asyncio.start_unix_server(accept, socket_path):
                reader, writer = await connection
                try:
                    request = json.loads(await reader.readline())
                    assert request["op"] == "site.delete"
                    # The two phases fit their own budgets and exceed a shared one.
                    advance += 40
                    # Let overdue timers run before sending the response.
                    await asyncio.sleep(0)
                    await asyncio.sleep(0)
                    reply = {"id": request["id"], "ok": True, "result": None}
                    writer.write(json.dumps(reply).encode() + b"\n")
                    await writer.drain()
                    assert await call is None
                finally:
                    writer.close()
                    await writer.wait_closed()

    asyncio.run(exercise())


def test_times_out_if_socket_never_becomes_ready(fake_agent: FakeAgent) -> None:
    client = AgentClient(fake_agent.socket_path, timeout=0.1)
    with pytest.raises(AgentTimeoutError) as error:
        asyncio.run(client.call("system.ping"))
    assert error.value.before_dispatch


def test_times_out_waiting_for_reply_without_replaying(fake_agent: FakeAgent) -> None:
    fake_agent.queue_response(None)
    fake_agent.queue_result({"pong": True})

    async def exercise() -> None:
        async with fake_agent.serve():
            client = AgentClient(fake_agent.socket_path)
            with pytest.raises(AgentTimeoutError) as error:
                await client.call("site.delete", response_timeout=0.1)
            assert not error.value.before_dispatch
            assert await client.call("system.ping") == {"pong": True}

    asyncio.run(exercise())
    assert [call["op"] for call in fake_agent.calls] == ["site.delete", "system.ping"]


@pytest.mark.parametrize(
    ("reply", "error_type", "message"),
    [
        (b"", AgentConnectionError, "without a response"),
        (b"{}", AgentProtocolError, "missing its newline"),
        (b"{bad}\n", AgentProtocolError, "invalid JSON"),
        (b'{"result": NaN}\n', AgentProtocolError, "invalid JSON"),
        (
            {"id": None, "ok": True, "result": {}},
            AgentProtocolError,
            "ID does not match",
        ),
        ({"ok": 1, "result": {}}, AgentProtocolError, "invalid envelope"),
        ({"ok": True}, AgentProtocolError, "invalid envelope"),
        (
            {"ok": False, "error": {"code": "internal"}},
            AgentProtocolError,
            "invalid envelope",
        ),
        (
            {"ok": False, "error": {"code": "new_code", "message": "new error"}},
            AgentProtocolError,
            "unknown error code",
        ),
    ],
)
def test_rejects_invalid_replies(
    fake_agent: FakeAgent,
    reply: dict[str, JsonValue] | bytes,
    error_type: type[AgentError],
    message: str,
) -> None:
    fake_agent.queue_response(reply)

    async def exercise() -> None:
        async with fake_agent.serve():
            client = AgentClient(fake_agent.socket_path)
            with pytest.raises(error_type, match=message):
                await client.call("system.ping")

    asyncio.run(exercise())


@pytest.mark.parametrize(
    ("code", "message", "error_type"),
    [
        ("validation", "request line exceeds 1 MiB", AgentValidationError),
        ("internal", "request timed out", AgentInternalError),
        ("internal", "unrelated error", AgentProtocolError),
    ],
)
def test_agent_only_accepts_known_unframed_errors(
    fake_agent: FakeAgent, code: str, message: str, error_type: type[AgentError]
) -> None:
    fake_agent.queue_response(
        {"id": None, "ok": False, "error": {"code": code, "message": message}}
    )

    async def exercise() -> None:
        async with fake_agent.serve():
            with pytest.raises(error_type) as failure:
                await AgentClient(fake_agent.socket_path).call("system.ping")
            if error_type is not AgentProtocolError:
                assert failure.value.before_dispatch
                assert (failure.value.code, failure.value.message) == (code, message)

    asyncio.run(exercise())


def test_request_limit_and_large_response(fake_agent: FakeAgent) -> None:
    large_result = "x" * (1024 * 1024)
    fake_agent.queue_result(large_result)

    async def exercise() -> None:
        async with fake_agent.serve():
            client = AgentClient(fake_agent.socket_path)
            with pytest.raises(
                AgentValidationError, match="request line exceeds 1 MiB"
            ):
                await client.call("system.rebuild", {"state": large_result})
            assert await client.call("system.rebuild") == large_result

    asyncio.run(exercise())
    assert len(fake_agent.calls) == 1


def test_appinstall_streams_progress_and_sends_password_separately(
    tmp_path: Path,
) -> None:
    password = "example secure password"
    socket_path = tmp_path / "agent.sock"
    events: list[tuple[int, str]] = []

    async def progress(step: int, kind: str) -> None:
        events.append((step, kind))

    async def exercise() -> None:
        connection: asyncio.Future[
            tuple[asyncio.StreamReader, asyncio.StreamWriter]
        ] = asyncio.get_running_loop().create_future()

        def accept(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            connection.set_result((reader, writer))

        async with (
            await asyncio.start_unix_server(accept, socket_path),
            asyncio.TaskGroup() as tasks,
        ):
            call = tasks.create_task(
                AgentClient(socket_path).call(
                    "appinstall.run",
                    {"app": "wordpress"},
                    stdin=password,
                    on_progress=progress,
                )
            )
            reader, writer = await connection
            try:
                request = json.loads(await reader.readline())
                assert request["params"] == {"app": "wordpress"}
                assert await reader.readline() == password.encode() + b"\n"
                request_id = request["id"]
                event = {
                    "id": request_id,
                    "event": "progress",
                    "step": 1,
                    "kind": "run",
                }
                reply = {"id": request_id, "ok": True, "result": {"app": "wordpress"}}
                writer.write(json.dumps(event).encode() + b"\n")
                await writer.drain()
                writer.write(json.dumps(reply).encode() + b"\n")
                await writer.drain()
                assert await call == {"app": "wordpress"}
            finally:
                writer.close()
                await writer.wait_closed()

    asyncio.run(exercise())
    assert events == [(1, "run")]
