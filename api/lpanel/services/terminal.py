import asyncio
from collections import Counter
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager

from anyio import CancelScope, from_thread
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session
from starlette.websockets import WebSocket

from lpanel.agent import AgentClient, AgentError
from lpanel.db import write_transaction
from lpanel.models import Account, Plan
from lpanel.services import ssh, system
from lpanel.services.audit import audit
from lpanel.services.auth import find_session_in_transaction

PROTOCOL = "lpanel-terminal-v1"
SOCKET = "/run/lpanel-terminal/connection"
CHUNK = 16 * 1024
MAX_MESSAGE = CHUNK + 1
RECHECK_SECONDS = 15
ACK_SECONDS = 30
ADMISSION_BUSY_TIMEOUT_MS = 1000
MAX_TERMINALS_PER_OWNER = 2
COMPONENT_STATUS_TIMEOUT = 3

Close = tuple[int, str]
SessionCheck = Callable[[], Awaitable[bool]]

# The panel API serves WebSockets on one event loop. Reserve both slots
# before any await so concurrent opens cannot bypass either cap.
_open_accounts: set[str] = set()
_open_by_owner: Counter[int] = Counter()


class TerminalUnavailable(Exception):
    def __init__(self, code: int, message: str) -> None:
        super().__init__(message)
        self.close = (code, message)


async def component_enabled(agent: AgentClient) -> bool:
    try:
        async with asyncio.timeout(COMPONENT_STATUS_TIMEOUT):
            status = await system.call_agent(agent, "ssh.status", ssh.ComponentStatus)
    except (AgentError, TimeoutError):
        return False
    return status.available and status.enabled and not status.recovery_pending


def eligible_account(db: Session, account_id: int, user_id: int) -> str | None:
    return db.scalar(
        select(Account.username)
        .join(Plan, Plan.id == Account.plan_id)
        .where(
            Account.id == account_id,
            Account.owner_user_id == user_id,
            Account.status == "active",
            Account.deletion_pending.is_(False),
            Plan.ssh_enabled.is_(True),
        )
    )


def still_allowed(
    engine: Engine, account_id: int, token: str, user_id: int, username: str
) -> bool:
    with Session(engine) as db, db.begin():
        return allowed_in_transaction(db, account_id, token, user_id, username)


def allowed_in_transaction(
    db: Session, account_id: int, token: str, user_id: int, username: str
) -> bool:
    current = find_session_in_transaction(db, "client", token)
    return (
        current is not None
        and current[1].id == user_id
        and eligible_account(db, account_id, user_id) == username
    )


def grant_launch(
    engine: Engine,
    account_id: int,
    token: str,
    user_id: int,
    username: str,
    ip: str,
    writer: asyncio.StreamWriter,
) -> bool:
    with Session(engine) as db:
        with write_transaction(db, busy_timeout_ms=ADMISSION_BUSY_TIMEOUT_MS):
            if not allowed_in_transaction(db, account_id, token, user_id, username):
                return False
            audit(db, "terminal.open", f"account:{account_id}", user_id=user_id, ip=ip)

        # A revocation can commit after the audit. Serialize the final check
        # and launch byte with revocation, then release the lock before the ACK.
        with write_transaction(db, busy_timeout_ms=ADMISSION_BUSY_TIMEOUT_MS):
            if not allowed_in_transaction(db, account_id, token, user_id, username):
                return False
            from_thread.run_sync(writer.write, b"\x01")
        return True


@asynccontextmanager
async def open_terminal(
    username: str,
    user_id: int,
) -> AsyncIterator[tuple[asyncio.StreamReader, asyncio.StreamWriter]]:
    if username in _open_accounts:
        raise TerminalUnavailable(4409, "This account already has an open terminal.")
    if _open_by_owner[user_id] >= MAX_TERMINALS_PER_OWNER:
        raise TerminalUnavailable(4409, "You already have two open terminals.")
    _open_accounts.add(username)
    _open_by_owner[user_id] += 1
    writer = None
    try:
        try:
            async with asyncio.timeout(5):
                reader, writer = await asyncio.open_unix_connection(SOCKET, limit=CHUNK)
                name = username.encode("ascii")
                writer.write(bytes([len(name)]) + name)
                await writer.drain()
                status = await reader.readexactly(1)
        except (OSError, asyncio.IncompleteReadError, UnicodeError) as error:
            raise TerminalUnavailable(
                4503, "Jailed terminal is unavailable."
            ) from error
        if status == b"\x02":
            raise TerminalUnavailable(
                4409, "This account already has an open terminal."
            )
        if status != b"\x00":
            raise TerminalUnavailable(4503, "Jailed terminal is unavailable.")
        yield reader, writer
    finally:
        if writer is not None:
            writer.transport.abort()
        _open_accounts.remove(username)
        _open_by_owner[user_id] -= 1
        if _open_by_owner[user_id] == 0:
            del _open_by_owner[user_id]


async def wait_for_shell(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter
) -> None:
    try:
        async with asyncio.timeout(5):
            await writer.drain()
            status = await reader.readexactly(1)
    except (OSError, asyncio.IncompleteReadError, TimeoutError) as error:
        raise TerminalUnavailable(4503, "Jailed terminal is unavailable.") from error
    if status == b"\x00":
        return
    if status == b"\x03":
        raise TerminalUnavailable(
            4503, "The hosting account has reached its task limit."
        )
    if status == b"\x04":
        raise TerminalUnavailable(4429, "SSH and terminal session capacity is full.")
    raise TerminalUnavailable(4503, "Jailed terminal is unavailable.")


async def relay(
    socket: WebSocket,
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    check: SessionCheck,
) -> Close | None:
    acknowledged = asyncio.Event()
    waiting_for_ack = False

    async def receive_input() -> Close | None:
        while True:
            message = await socket.receive()
            if message["type"] == "websocket.disconnect":
                return None
            frame: bytes | None = message.get("bytes")
            if not frame or len(frame) > MAX_MESSAGE:
                return 1008, "Invalid terminal frame."
            if frame == b"\x02" and waiting_for_ack:
                acknowledged.set()
                continue
            if not valid_input(frame):
                return 1008, "Invalid terminal frame."
            writer.write(len(frame).to_bytes(2, "big") + frame)
            await writer.drain()

    async def send_output() -> Close:
        nonlocal waiting_for_ack
        while data := await reader.read(CHUNK):
            acknowledged.clear()
            waiting_for_ack = True
            await socket.send_bytes(data)
            try:
                await asyncio.wait_for(acknowledged.wait(), ACK_SECONDS)
            except TimeoutError:
                return 4408, "Terminal stopped receiving output."
            finally:
                waiting_for_ack = False
        return 1000, "Terminal session ended."

    async def recheck_access() -> Close:
        while True:
            await asyncio.sleep(RECHECK_SECONDS)
            if not await check():
                return 4403, "Terminal access expired."

    tasks = (
        asyncio.create_task(receive_input()),
        asyncio.create_task(send_output()),
        asyncio.create_task(recheck_access()),
    )
    try:
        done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        return next(task for task in tasks if task in done).result()
    finally:
        for task in tasks:
            task.cancel()
        # Shield cleanup so the caller's cancellation reaches the connection
        # with its original reason.
        with CancelScope(shield=True):
            await asyncio.shield(asyncio.gather(*tasks, return_exceptions=True))


def valid_input(frame: bytes) -> bool:
    if frame[0] == 0:
        return len(frame) > 1
    return (
        frame[0] == 1
        and len(frame) == 5
        and 1 <= int.from_bytes(frame[1:3], "big") <= 512
        and 1 <= int.from_bytes(frame[3:5], "big") <= 512
    )
