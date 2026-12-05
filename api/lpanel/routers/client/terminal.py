from dataclasses import dataclass

from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from lpanel.db import write_transaction
from lpanel.routers.admin.accounts import AccountId
from lpanel.routers.dependencies import (
    SESSION_COOKIE,
    Agent,
    client_ip,
    get_settings,
    has_host,
    valid_csrf,
)
from lpanel.services import client_budgets, terminal
from lpanel.services.auth import find_session_in_transaction

router = APIRouter()


@dataclass(frozen=True)
class Admission:
    token: str
    user_id: int
    username: str


def authorize(socket: WebSocket, account_id: int) -> Admission | None:
    domain = get_settings(socket).panel_domain.lower()
    protocols = socket.scope.get("subprotocols", [])
    token = socket.cookies.get(SESSION_COOKIE)
    if (
        not has_host(socket, domain)
        or socket.headers.getlist("origin") != [f"https://{domain}"]
        or len(protocols) != 2
        or protocols[0] != terminal.PROTOCOL
        or not protocols[1].startswith("csrf.")
        or not token
    ):
        return None
    with Session(socket.app.state.db) as db:
        with db.begin():
            current = find_session_in_transaction(db, "client", token)
            if current is None or not valid_csrf(
                socket, protocols[1][5:], current[0].csrf_token
            ):
                return None
            user_id = current[1].id
            username = terminal.eligible_account(db, account_id, user_id)
            if username is None:
                return None
            # Exhausted budgets can reject repeat attempts without a writer lock.
            client_budgets.reserve_terminal(db, account_id, user_id, check_only=True)
        with write_transaction(db, busy_timeout_ms=terminal.ADMISSION_BUSY_TIMEOUT_MS):
            client_budgets.reserve_terminal(db, account_id, user_id)
        return Admission(token, user_id, username)


@router.websocket("/terminal/{account_id}")
async def connect(socket: WebSocket, account_id: AccountId, agent: Agent) -> None:
    engine = socket.app.state.db

    async def check(admission: Admission) -> bool:
        allowed = await run_in_threadpool(
            terminal.still_allowed,
            engine,
            account_id,
            admission.token,
            admission.user_id,
            admission.username,
        )
        return allowed and await terminal.component_enabled(agent)

    try:
        try:
            admission = await run_in_threadpool(authorize, socket, account_id)
            if admission is None:
                await socket.close(code=1008)
                return
            if not await terminal.component_enabled(agent):
                raise terminal.TerminalUnavailable(
                    4503, "Jailed terminal is unavailable."
                )
            async with terminal.open_terminal(
                admission.username, admission.user_id
            ) as (
                reader,
                writer,
            ):
                if not await run_in_threadpool(
                    terminal.grant_launch,
                    engine,
                    account_id,
                    admission.token,
                    admission.user_id,
                    admission.username,
                    client_ip(socket),
                    writer,
                ):
                    await socket.close(code=1008)
                    return
                await terminal.wait_for_shell(reader, writer)
                await socket.accept(subprotocol=terminal.PROTOCOL)
                close = await terminal.relay(
                    socket, reader, writer, lambda: check(admission)
                )
        except client_budgets.RateLimited:
            await socket.accept(subprotocol=terminal.PROTOCOL)
            close = (4429, "Too many terminal opens. Wait before trying again.")
        except terminal.TerminalUnavailable as error:
            await socket.accept(subprotocol=terminal.PROTOCOL)
            close = error.close
        except (OSError, SQLAlchemyError):
            close = (1011, "Terminal connection lost.")
        if close is not None:
            await socket.close(code=close[0], reason=close[1])
    except WebSocketDisconnect:
        return
