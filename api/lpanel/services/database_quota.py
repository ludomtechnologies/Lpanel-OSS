import asyncio
import logging
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy import Engine, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from lpanel.agent import AgentClient, AgentError, AgentProtocolError
from lpanel.db import write_transaction
from lpanel.models import Account, OutboxEmail, Plan
from lpanel.services import accounts, client_budgets
from lpanel.services.audit import actor_key_id, audit

log = logging.getLogger(__name__)
SCAN_INTERVAL = 120
PAGE_SIZE = 64
CONCURRENT_REFRESHES = 4
Bytes = Annotated[int, Field(ge=0, le=2**64 - 1)]


class QuotaReading(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")

    database_bytes: Bytes
    database_complete: bool
    file_bytes: Bytes | None


class DatabaseQuotaView(QuotaReading):
    disk_mb: int
    status: Literal["unknown", "within_quota", "over_quota"]
    checked_at: datetime = Field(strict=False)
    last_verified_at: datetime | None = Field(default=None, strict=False)


def refresh(
    db: Session,
    agent: AgentClient,
    database_path: Path,
    account_id: int,
    *,
    admin_email: str,
    owner_user_id: int | None = None,
    user_id: int | None = None,
    ip: str | None = None,
) -> DatabaseQuotaView:
    with accounts.lock_existing(
        db, database_path, account_id, owner_user_id=owner_user_id
    ):
        with write_transaction(db) if user_id is not None else db.begin():
            account = accounts.get(db, account_id, owner_user_id=owner_user_id)
            accounts.require_available(account)
            username = account.username
            if owner_user_id is not None:
                client_budgets.reserve(db, account_id, "database_quota")
            if user_id is not None:
                audit(
                    db,
                    "db.quota_refresh",
                    f"account:{account_id}",
                    user_id=user_id,
                    ip=ip,
                    dispatch=True,
                )
        result = asyncio.run(agent.call("db.quota_refresh", {"user": username}))
        try:
            reading = QuotaReading.model_validate(result)
        except ValidationError:
            raise AgentProtocolError("Invalid database quota reading.") from None
        checked_at = datetime.now(UTC)
        with write_transaction(db):
            account = accounts.get(db, account_id, owner_user_id=owner_user_id)
            disk_mb = db.scalars(
                select(Plan.disk_mb).where(Plan.id == account.plan_id)
            ).one()
            previous = (
                DatabaseQuotaView.model_validate(account.database_quota)
                if account.database_quota is not None
                else None
            )
            previous_status = previous.status if previous else "unknown"
            verified = reading.database_complete and reading.file_bytes is not None
            measured_bytes = reading.database_bytes + (reading.file_bytes or 0)
            # A partial reading can prove an overage. Only a complete one can clear it.
            status = previous_status
            if measured_bytes > disk_mb * 2**20:
                status = "over_quota"
            elif verified:
                status = "within_quota"
            last_verified_at = previous.last_verified_at if previous else None
            view = DatabaseQuotaView(
                database_bytes=reading.database_bytes,
                database_complete=reading.database_complete,
                file_bytes=reading.file_bytes,
                status=status,
                disk_mb=disk_mb,
                checked_at=checked_at,
                last_verified_at=checked_at if verified else last_verified_at,
            )
            account.database_quota = view.model_dump(mode="json")
            # Commit the transition and its notification together so retrying a
            # refresh cannot lose or duplicate the queued crossing notice.
            crossed = (previous_status == "over_quota") != (status == "over_quota")
            if not crossed and actor_key_id(user_id) is not None:
                audit(
                    db,
                    "db.quota_refresh",
                    f"account:{account_id}",
                    user_id=user_id,
                    ip=ip,
                )
            if crossed:
                audit(
                    db,
                    "db.quota_status",
                    f"account:{account_id}",
                    user_id=user_id,
                    ip=ip,
                    details={"status": view.status},
                )
                if admin_email:
                    db.add(
                        OutboxEmail(
                            to=admin_email,
                            template=(
                                "disk_quota_exceeded"
                                if status == "over_quota"
                                else "disk_quota_recovered"
                            ),
                            context={"username": username, "disk_mb": disk_mb},
                        )
                    )
        return view


def _next_page(engine: Engine, after: int) -> list[int]:
    with Session(engine) as db:
        return list(
            db.scalars(
                select(Account.id)
                .where(Account.id > after, Account.deletion_pending.is_(False))
                .order_by(Account.id)
                .limit(PAGE_SIZE)
            )
        )


def _refresh_scheduled(
    engine: Engine,
    agent: AgentClient,
    database_path: Path,
    admin_email: str,
    account_id: int,
) -> None:
    with Session(engine) as db:
        try:
            refresh(db, agent, database_path, account_id, admin_email=admin_email)
        except (accounts.AccountConflict, accounts.AccountNotFound):
            return
        except (AgentError, OSError, SQLAlchemyError):
            log.warning("Could not refresh database quota for account %d", account_id)


async def run(
    engine: Engine,
    agent: AgentClient,
    database_path: Path,
    admin_email: str,
    stop: asyncio.Event,
) -> None:
    while not stop.is_set():
        try:
            async with asyncio.timeout(SCAN_INTERVAL):
                await stop.wait()
            return
        except TimeoutError:
            pass
        try:
            after = 0
            while not stop.is_set():
                page = await asyncio.to_thread(_next_page, engine, after)
                if not page:
                    break
                for start in range(0, len(page), CONCURRENT_REFRESHES):
                    if stop.is_set():
                        return
                    await asyncio.gather(
                        *(
                            asyncio.to_thread(
                                _refresh_scheduled,
                                engine,
                                agent,
                                database_path,
                                admin_email,
                                account_id,
                            )
                            for account_id in page[start : start + CONCURRENT_REFRESHES]
                        )
                    )
                after = page[-1]
        except SQLAlchemyError:
            log.warning("Could not list accounts for database quota monitoring")
