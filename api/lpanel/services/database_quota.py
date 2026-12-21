import asyncio
import logging
from collections.abc import Sequence
from contextlib import ExitStack
from datetime import UTC, datetime
from pathlib import Path
from time import monotonic_ns
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, JsonValue, ValidationError
from sqlalchemy import Engine, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from lpanel.agent import (
    BOOT_ID_PATH,
    AgentClient,
    AgentConnectionError,
    AgentError,
    AgentProtocolError,
    AgentTimeoutError,
)
from lpanel.db import write_transaction
from lpanel.models import Account, OutboxEmail, Plan
from lpanel.services import (
    accounts,
    client_budgets,
    hosted_config,
    hosting_quota,
    resellers,
)
from lpanel.services.audit import actor_key_id, audit

log = logging.getLogger(__name__)
SCAN_INTERVAL = 120
PAGE_SIZE = 64
QUOTA_BATCH_SIZE = 4
HOSTING_DISPATCH_NS = 50_000_000_000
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


class HostingQuotaResult(hosting_quota.QuotaReading):
    resource_limits_error: str | None = None
    resource_errors: dict[hosting_quota.QuotaResource, str] = Field(
        default_factory=dict
    )


def refresh_hosting(
    db: Session,
    agent: AgentClient,
    database_path: Path,
    admin_email: str,
    account_id: int,
) -> None:
    _refresh_hosting_batch(db, agent, database_path, admin_email, [account_id])


def _refresh_hosting_batch(
    db: Session,
    agent: AgentClient,
    database_path: Path,
    admin_email: str,
    account_ids: Sequence[int],
) -> None:
    with hosted_config.lock(db, database_path), ExitStack() as locks:
        locked = []
        for account_id in sorted(account_ids):
            try:
                locks.enter_context(
                    accounts.lock_existing(db, database_path, account_id)
                )
            except (accounts.AccountNotFound, accounts.AccountConflict):
                if len(account_ids) == 1:
                    raise
            else:
                locked.append(account_id)

        boot_id = BOOT_ID_PATH.read_text().strip()
        policies: dict[int, dict[str, JsonValue]] = {}
        previous: dict[int, dict[str, object] | None] = {}
        deferred_ips = set[int]()
        with write_transaction(db):
            available = []
            for account_id in locked:
                account = accounts.get(db, account_id)
                try:
                    accounts.require_available(account)
                    accounts.require_quota_dispatch_settled(account, boot_id)
                except accounts.AccountConflict:
                    if len(account_ids) == 1:
                        raise
                    continue
                plan = db.get_one(Plan, account.plan_id)
                if plan.bandwidth_gb < 0:
                    log.warning("Invalid hosting quota plan for account %d", account_id)
                    continue
                try:
                    hosting_quota.reserve_dedicated_ip(db, account)
                except accounts.AccountConflict:
                    deferred_ips.add(account_id)
                policies[account_id] = hosting_quota.params(account, plan)
                previous[account_id] = account.hosting_quota_reservation
                desired = resellers.AllocatedCapacity.model_validate(plan)
                # Either the confirmed settings or this dispatch may be in effect.
                account.hosting_quota_reservation = resellers.effective_capacity(
                    account, desired
                ).model_dump()
                available.append(account)
            deadline = monotonic_ns() + HOSTING_DISPATCH_NS
            for account in available:
                account.hosting_quota_dispatch = {
                    "boot_id": boot_id,
                    "deadline_ns": deadline,
                }
        if not policies:
            return

        single = len(policies) == 1
        dispatched: list[JsonValue] = [
            {**policy, "defer_dedicated_ip": True}
            if account_id in deferred_ips
            else policy
            for account_id, policy in policies.items()
        ]
        payload: JsonValue = dispatched[0] if single else {"accounts": dispatched}
        assert isinstance(payload, dict)
        try:
            result = asyncio.run(
                agent.call(
                    "account.sync_quota" if single else "account.sync_quota_batch",
                    {**payload, "dispatch_deadline_ns": deadline},
                )
            )
        except AgentError as error:
            if error.before_dispatch or not isinstance(
                error, (AgentConnectionError, AgentProtocolError, AgentTimeoutError)
            ):
                with write_transaction(db):
                    for account_id in policies:
                        account = accounts.get(db, account_id)
                        account.hosting_quota_dispatch = None
                        if error.before_dispatch:
                            account.hosting_quota_reservation = previous[account_id]
            raise

        if not single and not isinstance(result, dict):
            raise AgentProtocolError("Invalid hosting quota batch reading.")
        invalid = []
        with write_transaction(db):
            for account_id, policy in policies.items():
                account = accounts.get(db, account_id)
                value = result
                if not single and isinstance(result, dict):
                    entry = result.get(account.username)
                    if isinstance(entry, dict) and set(entry) == {"Err"}:
                        account.hosting_quota_dispatch = None
                        log.warning(
                            "Agent could not refresh hosting quotas for account %d",
                            account_id,
                        )
                        continue
                    value = entry.get("Ok") if isinstance(entry, dict) else None
                try:
                    reading = HostingQuotaResult.model_validate(value)
                    if (
                        "dedicated_ip" not in reading.resource_errors
                        and reading.dedicated_ip != policy["dedicated_ip"]
                    ):
                        raise ValueError(
                            "Agent did not confirm the dedicated IP policy."
                        )
                except ValueError:
                    invalid.append(account_id)
                    continue

                errors = reading.resource_errors
                if reading.resource_limits_error:
                    errors.setdefault("limits", reading.resource_limits_error)
                for resource, message in errors.items():
                    log.warning(
                        "Account %d quota %s: %s", account_id, resource, message
                    )
                plan = db.get_one(Plan, account.plan_id)
                account.hosting_quota_dispatch = None
                if "dedicated_ip" not in errors:
                    hosting_quota.confirm_dedicated_ip(
                        db, account.id, reading.dedicated_ip
                    )
                if policy == hosting_quota.params(account, plan):
                    hosting_quota.save_reading(
                        db, account, plan, reading, admin_email, errors
                    )
        if invalid:
            raise AgentProtocolError(
                f"Invalid hosting quota reading for accounts {invalid}."
            )


def _refresh_scheduled_hosting(
    engine: Engine,
    agent: AgentClient,
    database_path: Path,
    admin_email: str,
    account_ids: Sequence[int],
) -> None:
    with Session(engine) as db:
        try:
            _refresh_hosting_batch(db, agent, database_path, admin_email, account_ids)
        except (accounts.AccountConflict, accounts.AccountNotFound):
            return
        except (AgentError, OSError, SQLAlchemyError):
            log.warning("Could not refresh hosting quotas for accounts %s", account_ids)


def _refresh_scheduled_database(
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
                for start in range(0, len(page), QUOTA_BATCH_SIZE):
                    if stop.is_set():
                        return
                    batch = page[start : start + QUOTA_BATCH_SIZE]
                    await asyncio.to_thread(
                        _refresh_scheduled_hosting,
                        engine,
                        agent,
                        database_path,
                        admin_email,
                        batch,
                    )
                    await asyncio.gather(
                        *(
                            asyncio.to_thread(
                                _refresh_scheduled_database,
                                engine,
                                agent,
                                database_path,
                                admin_email,
                                account_id,
                            )
                            for account_id in batch
                        )
                    )
                after = page[-1]
        except SQLAlchemyError:
            log.warning("Could not list accounts for database quota monitoring")
