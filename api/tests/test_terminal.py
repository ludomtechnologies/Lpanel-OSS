import asyncio
from collections.abc import Iterator
from contextlib import contextmanager, nullcontext
from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session
from starlette.websockets import WebSocketDisconnect
from test_client_api import ORIGIN, headers
from test_client_api import app as app  # noqa: PLC0414 - pytest fixture re-export

from lpanel.db import write_transaction
from lpanel.models import (
    Account,
    AuditLog,
    ClientOperationBudget,
    Plan,
    TerminalOwnerBudget,
    User,
)
from lpanel.models import Session as LoginSession
from lpanel.routers.dependencies import CSRF_COOKIE, SESSION_COOKIE
from lpanel.services import client_budgets, terminal

WS_ORIGIN = ORIGIN.replace("https:", "wss:")
PATH = f"{WS_ORIGIN}/api/client/terminal/1"
PROTOCOLS = [terminal.PROTOCOL, "csrf.alice-csrf"]
WS_HEADERS = {"Origin": ORIGIN, **headers()}


@pytest.fixture
def enabled(app: FastAPI) -> FastAPI:
    with Session(app.state.db) as db, db.begin():
        db.get_one(Plan, 1).ssh_enabled = True
    return app


@pytest.mark.parametrize(
    ("route", "request_headers", "protocols"),
    [
        (PATH, headers(), PROTOCOLS),
        (PATH, {**WS_HEADERS, "Origin": "https://evil.example.test"}, PROTOCOLS),
        (PATH, {**WS_HEADERS, "Origin": "http://panel.example.test"}, PROTOCOLS),
        (PATH, {**WS_HEADERS, "Host": "admin.example.test"}, PROTOCOLS),
        (PATH, {"Origin": ORIGIN}, PROTOCOLS),
        (
            PATH,
            {"Origin": ORIGIN, **headers("admin")},
            [terminal.PROTOCOL, "csrf.admin-csrf"],
        ),
        (PATH, WS_HEADERS, [terminal.PROTOCOL]),
        (PATH, WS_HEADERS, [terminal.PROTOCOL, "csrf.other-csrf"]),
        (
            PATH,
            {
                **WS_HEADERS,
                "Cookie": f"{SESSION_COOKIE}=alice; {CSRF_COOKIE}=other-csrf",
            },
            [terminal.PROTOCOL, "csrf.other-csrf"],
        ),
        (f"{WS_ORIGIN}/api/client/terminal/2", WS_HEADERS, PROTOCOLS),
        (f"{WS_ORIGIN}/api/admin/terminal/1", WS_HEADERS, PROTOCOLS),
        (f"{WS_ORIGIN}/api/client/terminal/9223372036854775808", WS_HEADERS, PROTOCOLS),
    ],
)
def test_upgrade_rejects_unauthorized_requests(
    enabled: FastAPI,
    route: str,
    request_headers: dict[str, str],
    protocols: list[str],
) -> None:
    client = TestClient(enabled, base_url=ORIGIN)
    with (
        pytest.raises(WebSocketDisconnect),
        client.websocket_connect(
            route, headers=dict(request_headers), subprotocols=protocols
        ),
    ):
        pytest.fail("unauthorized upgrade accepted")


@pytest.mark.parametrize("condition", ["plan", "suspended", "deleting"])
def test_upgrade_requires_live_account_entitlement(
    enabled: FastAPI, condition: str
) -> None:
    with Session(enabled.state.db) as db, db.begin():
        account = db.get_one(Account, 1)
        if condition == "plan":
            db.get_one(Plan, 1).ssh_enabled = False
        elif condition == "suspended":
            account.status = "suspended"
        else:
            account.deletion_pending = True
    client = TestClient(enabled, base_url=ORIGIN)
    with (
        pytest.raises(WebSocketDisconnect),
        client.websocket_connect(
            PATH, headers=dict(WS_HEADERS), subprotocols=PROTOCOLS
        ),
    ):
        pytest.fail("disabled account upgraded")


class TerminalWorker:
    def __init__(self) -> None:
        self.requests: list[bytes] = []
        self.launches: list[bytes] = []
        self.input: list[bytes] = []
        self.active: set[bytes] = set()
        self.launch_status = b"\x00"

    async def serve(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        name = await reader.readexactly((await reader.readexactly(1))[0])
        self.requests.append(name)
        try:
            if name in self.active:
                writer.write(b"\x02")
                await writer.drain()
                return
            self.active.add(name)
            try:
                writer.write(b"\x00")
                await writer.drain()
                if await reader.read(1) != b"\x01":
                    return
                self.launches.append(name)
                if self.launch_status != b"\x00":
                    writer.write(self.launch_status)
                    await writer.drain()
                    return
                writer.write(b"\x00prompt$ ")
                await writer.drain()
                try:
                    while True:
                        size = await reader.readexactly(2)
                        data = await reader.readexactly(int.from_bytes(size, "big"))
                        self.input.append(data)
                        if data == b"\x00exit\n":
                            return
                        writer.write(b"reply")
                        await writer.drain()
                except asyncio.IncompleteReadError as error:
                    assert not error.partial
            finally:
                self.active.remove(name)
        finally:
            writer.close()
            await writer.wait_closed()


@pytest.fixture
def ssh_status(enabled: FastAPI, monkeypatch: pytest.MonkeyPatch) -> AsyncMock:
    call = AsyncMock(
        return_value={"available": True, "enabled": True, "recovery_pending": False}
    )
    monkeypatch.setattr(enabled.state.agent, "call", call)
    return call


@pytest.fixture
def transport(
    enabled: FastAPI,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    ssh_status: AsyncMock,
) -> Iterator[tuple[TestClient, TerminalWorker]]:
    worker = TerminalWorker()
    path = tmp_path / "terminal.sock"
    monkeypatch.setattr(terminal, "SOCKET", str(path))
    monkeypatch.setattr(terminal, "RECHECK_SECONDS", 0.025)

    async def start() -> asyncio.AbstractServer:
        return await asyncio.start_unix_server(worker.serve, path)

    async def stop(server: asyncio.AbstractServer) -> None:
        server.close()
        await server.wait_closed()

    # The client portal hosts the fake terminal worker and the WebSocket requests.
    enabled.router.lifespan_context = lambda _app: nullcontext()
    with TestClient(enabled, base_url=ORIGIN) as client:
        assert client.portal is not None
        server = client.portal.call(start)
        try:
            yield client, worker
        finally:
            client.portal.call(stop, server)


@pytest.fixture
def more_accounts(enabled: FastAPI) -> None:
    with Session(enabled.state.db) as db, db.begin():
        db.add_all(
            Account(
                id=account_id, owner_user_id=1, plan_id=1, username=f"alice{account_id}"
            )
            for account_id in (3, 4)
        )


def open_and_exit(client: TestClient, account_id: int, token: str) -> None:
    with client.websocket_connect(
        f"{WS_ORIGIN}/api/client/terminal/{account_id}",
        headers={"Origin": ORIGIN, **headers(token)},
        subprotocols=[terminal.PROTOCOL, f"csrf.{token}-csrf"],
    ) as socket:
        assert socket.receive_bytes() == b"prompt$ "
        socket.send_bytes(b"\x02")
        socket.send_bytes(b"\x00exit\n")
        with pytest.raises(WebSocketDisconnect) as closed:
            socket.receive_bytes()
        assert closed.value.code == 1000


def expect_terminal_denial(
    client: TestClient, account_id: int, code: int, reason: str
) -> None:
    with client.websocket_connect(
        f"{WS_ORIGIN}/api/client/terminal/{account_id}",
        headers=dict(WS_HEADERS),
        subprotocols=PROTOCOLS,
    ) as socket:
        with pytest.raises(WebSocketDisconnect) as closed:
            socket.receive_bytes()
        assert closed.value.code == code
        assert reason in closed.value.reason


def test_open_budget_limits_accounts_and_owners_without_auditing_denials(
    enabled: FastAPI,
    transport: tuple[TestClient, TerminalWorker],
    more_accounts: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client, worker = transport
    now = 100_000.0
    monkeypatch.setattr(client_budgets, "time", lambda: now)
    for _ in range(4):
        open_and_exit(client, 1, "alice")
    # The owner still has capacity, but this account has used its burst.
    expect_terminal_denial(client, 1, 4429, "Too many terminal opens")
    for _ in range(2):
        open_and_exit(client, 3, "other")  # A second session belonging to Alice.
    for _ in range(8):
        expect_terminal_denial(client, 4, 4429, "Too many terminal opens")
    open_and_exit(client, 2, "bob")

    assert (
        worker.requests
        == worker.launches
        == [b"alice"] * 4 + [b"alice3"] * 2 + [b"bob"]
    )
    with Session(enabled.state.db) as db:
        assert len(db.scalars(select(AuditLog)).all()) == 7
        assert db.get_one(TerminalOwnerBudget, 1).attempts == [now] * 6
        assert db.get_one(ClientOperationBudget, (1, "terminal")).attempts == [now] * 4
        assert db.get(ClientOperationBudget, (4, "terminal")) is None

    now += 61
    open_and_exit(client, 1, "alice")


@pytest.mark.parametrize(
    ("status", "code", "reason"),
    [
        (b"\x03", 4503, "The hosting account has reached its task limit."),
        (b"\x04", 4429, "SSH and terminal session capacity is full."),
    ],
)
def test_shell_admission_reports_the_resource_that_refused_the_session(
    transport: tuple[TestClient, TerminalWorker],
    status: bytes,
    code: int,
    reason: str,
) -> None:
    client, worker = transport
    worker.launch_status = status
    expect_terminal_denial(client, 1, code, reason)


def test_owner_concurrency_limit_leaves_slots_for_other_clients(
    transport: tuple[TestClient, TerminalWorker],
    more_accounts: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The slot test synchronizes through WebSocket frames. Keep periodic
    # access checks and output timeouts outside its observation window.
    monkeypatch.setattr(terminal, "RECHECK_SECONDS", 300)
    monkeypatch.setattr(terminal, "ACK_SECONDS", 300)
    client, worker = transport
    with client.websocket_connect(
        PATH, headers=dict(WS_HEADERS), subprotocols=PROTOCOLS
    ) as first:
        assert first.receive_bytes() == b"prompt$ "
        first.send_bytes(b"\x02")
        with client.websocket_connect(
            f"{WS_ORIGIN}/api/client/terminal/3",
            headers={"Origin": ORIGIN, **headers("other")},
            subprotocols=[terminal.PROTOCOL, "csrf.other-csrf"],
        ) as second:
            assert second.receive_bytes() == b"prompt$ "
            second.send_bytes(b"\x02")
            expect_terminal_denial(client, 4, 4409, "two open terminals")
            open_and_exit(client, 2, "bob")
            assert worker.requests == [b"alice", b"alice3", b"bob"]
            second.send_bytes(b"\x00exit\n")
            with pytest.raises(WebSocketDisconnect) as closed:
                second.receive_bytes()
            assert closed.value.code == 1000
        open_and_exit(client, 4, "alice")


@pytest.mark.parametrize("available", [False, True])
def test_live_terminal_closes_when_ssh_component_is_removed_or_disabled(
    transport: tuple[TestClient, TerminalWorker],
    ssh_status: AsyncMock,
    available: bool,
) -> None:
    client, worker = transport
    with client.websocket_connect(
        PATH, headers=dict(WS_HEADERS), subprotocols=PROTOCOLS
    ) as socket:
        assert socket.receive_bytes() == b"prompt$ "
        socket.send_bytes(b"\x02")
        ssh_status.return_value = {
            "available": available,
            "enabled": False,
            "recovery_pending": False,
        }
        with pytest.raises(WebSocketDisconnect) as closed:
            socket.receive_bytes()
        assert closed.value.code == 4403
    ssh_status.assert_called_with("ssh.status", None, response_timeout=None)
    expect_terminal_denial(client, 1, 4503, "unavailable")
    assert worker.requests == [b"alice"]


@pytest.mark.parametrize("revocation", ["logout", "disabled", "entitlement"])
@pytest.mark.parametrize("timing", ["before_audit", "after_audit"])
def test_revocation_during_admission_prevents_shell_launch(
    enabled: FastAPI,
    transport: tuple[TestClient, TerminalWorker],
    monkeypatch: pytest.MonkeyPatch,
    revocation: str,
    timing: str,
) -> None:
    client, worker = transport
    original = terminal.write_transaction
    revoked = False

    def revoke() -> None:
        nonlocal revoked
        with Session(enabled.state.db) as db, write_transaction(db):
            if revocation == "logout":
                session = db.scalars(
                    select(LoginSession).where(LoginSession.csrf_token == "alice-csrf")
                ).one()
                db.delete(session)
            elif revocation == "disabled":
                db.get_one(User, 1).status = "disabled"
            else:
                db.get_one(Plan, 1).ssh_enabled = False
        revoked = True

    @contextmanager
    def transaction(
        db: Session, *, busy_timeout_ms: int | None = None
    ) -> Iterator[None]:
        if not revoked and timing == "before_audit":
            revoke()
        with original(db, busy_timeout_ms=busy_timeout_ms):
            yield
        if not revoked and timing == "after_audit":
            revoke()

    monkeypatch.setattr(terminal, "write_transaction", transaction)
    with (
        pytest.raises(WebSocketDisconnect) as closed,
        client.websocket_connect(
            PATH, headers=dict(WS_HEADERS), subprotocols=PROTOCOLS
        ),
    ):
        pytest.fail("revoked admission reached the browser")

    assert closed.value.code == 1008
    assert revoked
    assert worker.requests == [b"alice"]
    assert worker.launches == []
    with Session(enabled.state.db) as db:
        entries = db.scalars(
            select(AuditLog).where(AuditLog.action == "terminal.open")
        ).all()
    assert len(entries) == (1 if timing == "after_audit" else 0)


def test_relay_audit_limits_and_session_revocation(
    enabled: FastAPI, transport: tuple[TestClient, TerminalWorker]
) -> None:
    client, worker = transport
    with client.websocket_connect(
        PATH, headers=dict(WS_HEADERS), subprotocols=PROTOCOLS
    ) as socket:
        assert socket.accepted_subprotocol == terminal.PROTOCOL
        assert socket.receive_bytes() == b"prompt$ "
        socket.send_bytes(b"\x02")
        socket.send_bytes(b"\x00input")
        assert socket.receive_bytes() == b"reply"
        socket.send_bytes(b"\x02")
        with client.websocket_connect(
            PATH, headers=dict(WS_HEADERS), subprotocols=PROTOCOLS
        ) as second:
            with pytest.raises(WebSocketDisconnect) as closed:
                second.receive_bytes()
            assert closed.value.code == 4409
        with client.websocket_connect(
            f"{WS_ORIGIN}/api/client/terminal/2",
            headers={"Origin": ORIGIN, **headers("bob")},
            subprotocols=[terminal.PROTOCOL, "csrf.bob-csrf"],
        ) as bob:
            assert bob.receive_bytes() == b"prompt$ "
            bob.send_bytes(b"\x02")
            bob.send_bytes(b"\x00exit\n")
            with pytest.raises(WebSocketDisconnect) as closed:
                bob.receive_bytes()
            assert closed.value.code == 1000
        assert worker.requests == [b"alice", b"bob"]
        assert worker.input == [b"\x00input", b"\x00exit\n"]
        with Session(enabled.state.db) as db, write_transaction(db):
            entries = db.scalars(
                select(AuditLog)
                .where(AuditLog.action == "terminal.open")
                .order_by(AuditLog.id)
            ).all()
            assert [(entry.target, entry.user_id) for entry in entries] == [
                ("account:1", 1),
                ("account:2", 2),
            ]
            session = db.scalar(
                select(LoginSession).where(LoginSession.csrf_token == "alice-csrf")
            )
            assert session is not None
            db.delete(session)
        with pytest.raises(WebSocketDisconnect) as closed:
            socket.receive_bytes()
        assert closed.value.code == 4403


@pytest.mark.anyio
@pytest.mark.parametrize("anyio_backend", ["asyncio"])
async def test_duplicate_opens_are_rejected_while_connecting(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    connecting = asyncio.Event()
    finish = asyncio.Event()
    attempts = 0

    async def connect(*args: object, **kwargs: object) -> None:
        nonlocal attempts
        attempts += 1
        connecting.set()
        await finish.wait()
        raise ConnectionRefusedError

    monkeypatch.setattr(asyncio, "open_unix_connection", connect)

    async def try_open() -> int:
        with pytest.raises(terminal.TerminalUnavailable) as closed:
            async with terminal.open_terminal("alice", 1):
                pytest.fail("unexpected worker connection")
        return closed.value.close[0]

    first = asyncio.create_task(try_open())
    try:
        await asyncio.wait_for(connecting.wait(), timeout=10)
        duplicates = await asyncio.wait_for(
            asyncio.gather(*(try_open() for _ in range(16))), timeout=10
        )
        assert duplicates == [4409] * 16
        assert attempts == 1
    finally:
        finish.set()
        assert await first == 4503
    assert await try_open() == 4503
    assert attempts == 2


@pytest.mark.parametrize(
    "frame",
    [
        b"",
        b"\x00",
        b"\xff",
        b"\x01\x00\x00\x00\x1b",
        b"\x00" * (terminal.MAX_MESSAGE + 1),
    ],
)
def test_relay_rejects_invalid_frames(
    transport: tuple[TestClient, TerminalWorker], frame: bytes
) -> None:
    client, worker = transport
    with client.websocket_connect(
        PATH, headers=dict(WS_HEADERS), subprotocols=PROTOCOLS
    ) as socket:
        socket.receive_bytes()
        socket.send_bytes(frame)
        with pytest.raises(WebSocketDisconnect) as closed:
            socket.receive_bytes()
        assert closed.value.code == 1008
    assert worker.input == []


def test_relay_closes_when_the_browser_stops_acknowledging_output(
    transport: tuple[TestClient, TerminalWorker], monkeypatch: pytest.MonkeyPatch
) -> None:
    client, worker = transport
    monkeypatch.setattr(terminal, "ACK_SECONDS", 0.025)
    with client.websocket_connect(
        PATH, headers=dict(WS_HEADERS), subprotocols=PROTOCOLS
    ) as socket:
        assert socket.receive_bytes() == b"prompt$ "
        with pytest.raises(WebSocketDisconnect) as closed:
            socket.receive_bytes()
        assert closed.value.code == 4408
    assert worker.input == []
