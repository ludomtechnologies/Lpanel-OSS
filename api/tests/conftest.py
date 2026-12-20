import asyncio
import json
from collections import deque
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from threading import Condition
from types import SimpleNamespace
from typing import TypedDict

import pytest
from pydantic import JsonValue
from sqlalchemy import Engine

from lpanel import main
from lpanel.services import jobs


@pytest.fixture
def lifespan_polling() -> bool:
    """Override to exercise metrics, uptime and login history through the lifespan."""
    return False


@pytest.fixture(autouse=True)
def isolate_lifespan_polling(
    monkeypatch: pytest.MonkeyPatch, lifespan_polling: bool
) -> None:
    if lifespan_polling:
        return

    async def skip_polling(*_args: object) -> None:
        pass

    # Replace only the lifespan's references so direct worker tests run normally.
    for name in ("metrics", "uptime", "login_events"):
        monkeypatch.setattr(main, name, SimpleNamespace(run=skip_polling))


@pytest.fixture
def wait_for_job_completion(monkeypatch: pytest.MonkeyPatch) -> Callable[[int], None]:
    finished: set[int] = set()
    committed = Condition()
    finish_job = jobs.finish_job

    def record_completion(
        engine: Engine, job_id: int, outcome: jobs.JobOutcome
    ) -> None:
        finish_job(engine, job_id, outcome)
        with committed:
            finished.add(job_id)
            committed.notify_all()

    def wait(job_id: int) -> None:
        with committed:
            assert committed.wait_for(lambda: job_id in finished, timeout=30), (
                f"Job {job_id} did not finish."
            )

    monkeypatch.setattr(jobs, "finish_job", record_completion)
    return wait


class AgentCall(TypedDict):
    id: str
    op: str
    params: dict[str, JsonValue]


AgentReply = dict[str, JsonValue] | bytes | None


class FakeAgent:
    """Script replies in order and record requests on a temporary Unix socket."""

    def __init__(self, socket_path: Path) -> None:
        self.socket_path = socket_path
        self.calls: list[AgentCall] = []
        self.file_transfers: list[bytes] = []
        self.git_transfers: list[bytes] = []
        self.dns_authorizations: list[str] = []
        self.script_guard_audit = False
        self.script_guard_alert = False
        self._responses: deque[AgentReply | Awaitable[AgentReply]] = deque()

    def queue_result(self, result: JsonValue) -> None:
        self.queue_response({"ok": True, "result": result})

    def queue_error(self, code: str, message: str) -> None:
        self.queue_response({"ok": False, "error": {"code": code, "message": message}})

    def queue_response(self, response: AgentReply | Awaitable[AgentReply]) -> None:
        """Queue an immediate or awaitable reply. None waits for the client to close."""
        self._responses.append(response)

    @asynccontextmanager
    async def serve(self) -> AsyncIterator[None]:
        connections: set[asyncio.Task[None]] = set()
        writers: set[asyncio.StreamWriter] = set()

        def accept(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            writers.add(writer)
            task = asyncio.create_task(self._handle_connection(reader, writer))
            connections.add(task)
            task.add_done_callback(connections.discard)
            task.add_done_callback(lambda _: writers.discard(writer))

        server = await asyncio.start_unix_server(
            accept, self.socket_path, limit=1024 * 1024
        )
        try:
            yield
        finally:
            server.close()
            for writer in writers:
                writer.close()
            for task in connections:
                task.cancel()
            await asyncio.gather(*connections, return_exceptions=True)
            await asyncio.gather(
                *(writer.wait_closed() for writer in writers), return_exceptions=True
            )
            await server.wait_closed()
            self.socket_path.unlink(missing_ok=True)

    async def _handle_connection(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            line = await reader.readline()
            if not line:
                return
            call: AgentCall = json.loads(line)
            # Lifespan workers poll even when upload scanning is disabled.
            # Keep empty polls from consuming replies scripted for other RPCs.
            if (
                call["op"] == "guard.audit"
                and not call["params"]
                and not self.script_guard_audit
            ):
                writer.write(
                    json.dumps(
                        {"id": call["id"], "ok": True, "result": {"event": None}}
                    ).encode()
                    + b"\n"
                )
                await writer.drain()
                return
            if (
                call["op"] == "guard.upload_alert_pending"
                and not self.script_guard_alert
            ):
                writer.write(
                    json.dumps(
                        {"id": call["id"], "ok": True, "result": {"alert": None}}
                    ).encode()
                    + b"\n"
                )
                await writer.drain()
                return
            self.calls.append(call)
            if call["op"] in {"files.manage", "files.upload", "git.repository"}:
                writer.write(
                    json.dumps(
                        {"id": call["id"], "ok": True, "result": {"ready": True}}
                    ).encode()
                    + b"\n"
                )
                await writer.drain()
                transfer = await reader.read()
                if call["op"] == "git.repository":
                    self.git_transfers.append(transfer)
                else:
                    self.file_transfers.append(transfer)
                size = call["params"].get("size", 0)
                if not isinstance(size, int) or (
                    len(transfer) != size + 2
                    or transfer[:1] != b"\x01"
                    or transfer[-1:] != b"\x01"
                ):
                    return
            reply = self._responses.popleft() if self._responses else b""
            if isinstance(reply, Awaitable):
                reply = await reply
            if reply is None:
                await reader.read()
                return
            if (
                call["op"] == "dns.apply"
                and isinstance(reply, dict)
                and reply.get("ok")
            ):
                generation = call["params"]["ownership_generation"]
                assert isinstance(generation, str)
                event = {
                    "id": call["id"],
                    "event": "dns_authorize",
                    "generation": generation,
                }
                writer.write(json.dumps(event).encode() + b"\n")
                await writer.drain()
                if await reader.readline() != json.dumps(generation).encode() + b"\n":
                    return
                self.dns_authorizations.append(generation)
            if isinstance(reply, dict):
                reply = json.dumps({"id": call["id"], **reply}).encode() + b"\n"
            writer.write(reply)
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()


@pytest.fixture
def fake_agent(tmp_path: Path) -> FakeAgent:
    return FakeAgent(tmp_path / "agent.sock")
