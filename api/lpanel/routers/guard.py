import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Annotated, Literal
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import (
    BaseModel,
    ConfigDict,
    JsonValue,
    StringConstraints,
    ValidationError,
)
from sqlalchemy import Engine
from sqlalchemy.orm import Session

from lpanel.agent import AgentProtocolError
from lpanel.db import write_transaction
from lpanel.models import Account, User
from lpanel.routers.dependencies import (
    Agent,
    Authenticated,
    Db,
    PanelUser,
    client_ip,
    require_admin,
    require_client,
)
from lpanel.services import guard, guard_dashboard
from lpanel.services.audit import audit
from lpanel.services.auth import utcnow
from lpanel.services.jobs import run_db_operation

admin_router = APIRouter(prefix="/guard", dependencies=[Depends(require_admin)])
client_router = APIRouter(prefix="/guard", dependencies=[Depends(require_client)])

AccountKey = Annotated[str, StringConstraints(pattern=r"^[1-9][0-9]{0,18}$")]
Admin = Annotated[User, Depends(require_admin)]


class GuardAccount(BaseModel):
    id: str
    username: str


class GuardAccountsPage(BaseModel):
    items: list[GuardAccount]
    next_after: str | None


class GuardAccountFindings(guard.GuardPage):
    last_scan: guard.GuardScanJob | None


class GuardAction(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action: Literal[
        "quarantine",
        "restore",
        "recover",
        "delete",
        "allow_hash",
        "allow_path",
        "unallow",
    ]
    id: guard.GuardId


def _owner(user: User) -> int | None:
    return user.id if user.role == "client" else None


def _account_id(value: str) -> int:
    account_id = int(value)
    if account_id > 2**63 - 1:
        raise HTTPException(404, "Guard account not found.")
    return account_id


def _account(db: Session, account_id: int, owner_id: int | None) -> Account:
    target = guard.account(db, account_id, owner_id)
    if target is None:
        raise HTTPException(404, "Guard account not found.")
    return target


class GuardRequestLimits:
    def __init__(self) -> None:
        self._client_slots = asyncio.Semaphore(guard.HTTP_RPC_LIMIT)
        self._admin_reads = asyncio.Semaphore(1)
        self._admin_actions = asyncio.Semaphore(1)
        self._active_clients: set[int] = set()

    @asynccontextmanager
    async def slot(
        self, owner_id: int | None, *, remediation: bool = False
    ) -> AsyncIterator[None]:
        if owner_id is None:
            slots = self._admin_actions if remediation else self._admin_reads
        else:
            slots = self._client_slots
        if slots.locked() or owner_id in self._active_clients:
            raise HTTPException(
                503, "Guard is busy. Try again shortly.", headers={"Retry-After": "1"}
            )
        async with slots:
            if owner_id is not None:
                self._active_clients.add(owner_id)
            try:
                yield
            finally:
                if owner_id is not None:
                    self._active_clients.remove(owner_id)


@admin_router.get("/dashboard")
def dashboard(
    db: Db, response: Response, _current: Authenticated
) -> guard_dashboard.GuardDashboard:
    response.headers["Cache-Control"] = "no-store"
    return guard_dashboard.dashboard(db, utcnow())


@admin_router.get("/policy")
def policy(db: Db) -> guard.GuardPolicy:
    return guard.policy(db)


@admin_router.put("/policy")
def save_policy(
    value: guard.GuardPolicy, request: Request, db: Db, admin: Admin
) -> guard.GuardPolicy:
    return guard.save_policy(db, value, admin.id, client_ip(request))


@admin_router.get("/accounts")
@client_router.get("/accounts")
def accounts(
    db: Db, user: PanelUser, after: AccountKey | None = None
) -> GuardAccountsPage:
    rows = guard.accounts(db, _owner(user), _account_id(after) if after else 0)
    return GuardAccountsPage(
        items=[
            GuardAccount(id=str(row.id), username=row.username) for row in rows[:100]
        ],
        next_after=str(rows[99].id) if len(rows) > 100 else None,
    )


@admin_router.get("/accounts/{id}/findings")
@client_router.get("/accounts/{id}/findings")
async def findings(
    id: AccountKey,
    request: Request,
    db: Db,
    agent: Agent,
    user: PanelUser,
    before: guard.GuardId | None = None,
    quarantined: bool = False,
) -> GuardAccountFindings:
    account_id, owner_id = _account_id(id), _owner(user)
    if quarantined and owner_id is not None:
        raise HTTPException(403, "Only administrators can filter the quarantine.")
    username = _account(db, account_id, owner_id).username
    db.rollback()
    limits: GuardRequestLimits = request.app.state.guard_request_limits
    async with limits.slot(owner_id):
        page = await guard.findings(
            agent, account_id, username, before, quarantined=quarantined
        )
    # The username can be reused after account deletion. Revalidate the SQL
    # account identity in a fresh transaction before releasing paths.
    if _account(db, account_id, owner_id).username != username:
        raise HTTPException(404, "Guard account not found.")
    job = guard.latest_scan(db, account_id)
    return GuardAccountFindings(
        **page.model_dump(),
        last_scan=guard.GuardScanJob.from_job(job, checkpoint=owner_id is None)
        if job is not None
        else None,
    )


@admin_router.post("/accounts/{id}/scan", status_code=202)
@client_router.post("/accounts/{id}/scan", status_code=202)
def scan(
    id: AccountKey, request: Request, db: Db, user: PanelUser
) -> guard.GuardScanJob:
    try:
        job = guard.request_scan(
            db,
            _account_id(id),
            user.id,
            client_ip(request),
            client=user.role == "client",
        )
    except guard.ScanRateLimited:
        raise HTTPException(429, "Run one Guard scan per account per hour.") from None
    if job is None:
        raise HTTPException(404, "Guard account not found.")
    return job


@admin_router.post("/accounts/{id}/actions", status_code=204)
@client_router.post("/accounts/{id}/actions", status_code=204)
async def change(
    id: AccountKey,
    data: GuardAction,
    request: Request,
    db: Db,
    agent: Agent,
    user: PanelUser,
) -> Response:
    account_id, owner_id, actor_id = _account_id(id), _owner(user), user.id
    if data.action == "recover" and owner_id is not None:
        raise HTTPException(403, "Only administrators can recover a displaced entry.")
    db.rollback()
    engine: Engine = request.app.state.db
    limits: GuardRequestLimits = request.app.state.guard_request_limits
    event = f"guard.{data.action}"
    target_id = f"guard:{data.id}"
    ip = client_ip(request)
    details: dict[str, object] = {"account_id": account_id}

    def record_request() -> str:
        with Session(engine) as audit_db, write_transaction(audit_db):
            username = _account(audit_db, account_id, owner_id).username
            audit(
                audit_db,
                f"{event}.requested",
                target_id,
                user_id=actor_id,
                ip=ip,
                details=details,
                dispatch=True,
            )
        return username

    def record_completion(username: str) -> None:
        with Session(engine) as audit_db, write_transaction(audit_db):
            audit(audit_db, event, target_id, user_id=actor_id, ip=ip, details=details)
            path = details.get("path")
            if data.action == "quarantine" and isinstance(path, str):
                current = guard.account(audit_db, account_id, owner_id)
                if current is not None and current.username == username:
                    guard.notify_quarantine(
                        audit_db, current, f"{data.id}:{uuid4().hex}", path
                    )

    async with limits.slot(owner_id, remediation=True):
        username = await run_db_operation(record_request)
        # Guard resolves the opaque ID in this account's current Unix identity.
        params: dict[str, JsonValue] = {
            "user": username,
            "account_id": account_id,
            "id": data.id,
        }
        if data.action in ("allow_hash", "allow_path"):
            op = "guard.allow"
            params["kind"] = "hash" if data.action == "allow_hash" else "path"
        else:
            op = event
        result = await agent.call(op, params)
        if data.action in ("quarantine", "restore", "recover", "delete"):
            try:
                finding = guard.GuardFinding.model_validate(result)
            except ValidationError:
                raise AgentProtocolError(
                    "Guard returned an invalid action response."
                ) from None
            if finding.id != data.id or finding.account != username:
                raise AgentProtocolError("Guard returned a different finding.")
            if data.action == "recover" and (
                finding.status != "recovered" or finding.recovered_path is None
            ):
                raise AgentProtocolError("Guard did not confirm recovery.")
            details.update(account=username, path=finding.path, status=finding.status)
            if finding.recovered_path is not None:
                details["recovered_path"] = finding.recovered_path
        await run_db_operation(record_completion, username)
    return Response(status_code=204)
