import asyncio
import fcntl
import logging
import os
import re
from collections.abc import Callable, Iterator, Sequence
from contextlib import ExitStack, contextmanager
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from time import monotonic, monotonic_ns, sleep
from typing import Literal

from pydantic import BaseModel, ConfigDict, JsonValue, ValidationError
from sqlalchemy import and_, func, or_, select
from sqlalchemy import delete as sql_delete
from sqlalchemy import update as sql_update
from sqlalchemy.orm import Session
from sqlalchemy.sql.elements import ColumnElement
from sqlalchemy.sql.selectable import ScalarSelect

from lpanel.agent import (
    BOOT_ID_PATH,
    AgentAccountDeleteRefusedError,
    AgentBandwidthDrainPendingError,
    AgentClient,
    AgentConflictError,
    AgentError,
    AgentNotFoundError,
    AgentProtocolError,
)
from lpanel.config import Settings
from lpanel.db import write_transaction
from lpanel.models import (
    Account,
    AccountCreateFence,
    AccountIdSequence,
    Database,
    Job,
    PendingAccountCreate,
    Plan,
    ResellerBandwidthUsage,
    Site,
    User,
)
from lpanel.services import hosted_config, resellers, webdav_auth
from lpanel.services.audit import audit

log = logging.getLogger(__name__)

USERNAME_PATTERN = r"^[a-z][a-z0-9]{2,31}$"


class AccountNotFound(Exception):
    pass


class AccountConflict(Exception):
    pass


class AccountValidationError(Exception):
    pass


def list_accounts(db: Session) -> Sequence[Account]:
    return db.scalars(select(Account).order_by(Account.id)).all()


def get(db: Session, account_id: int, *, owner_user_id: int | None = None) -> Account:
    if owner_user_id is None:
        account = db.get(Account, account_id, populate_existing=True)
    else:
        account = db.scalar(
            select(Account)
            .where(Account.id == account_id, Account.owner_user_id == owner_user_id)
            .execution_options(populate_existing=True)
        )
    if account is None:
        raise AccountNotFound("Account not found.")
    return account


def resource_count(resource: type[Site] | type[Database]) -> ScalarSelect[int]:
    # Pending creations and deletions still reserve a slot until reconciled.
    return (
        select(func.count())
        .select_from(resource)
        .where(resource.account_id == Account.id)
        .correlate(Account)
        .scalar_subquery()
    )


def has_capacity(
    db: Session, account_id: int, resource: type[Site] | type[Database]
) -> bool:
    limit = Plan.max_sites if resource is Site else Plan.max_databases
    maximum, used = (
        db.execute(
            select(limit, resource_count(resource))
            .select_from(Account)
            .join(Plan)
            .where(Account.id == account_id)
        )
        .tuples()
        .one()
    )
    return used < maximum


def valid_disk_quota(disk_mb: int) -> bool:
    return 1 <= disk_mb <= resellers.MAX_DISK_MB


def _get_plan(db: Session, plan_id: int) -> Plan:
    plan = db.get(Plan, plan_id, populate_existing=True)
    if plan is None:
        raise AccountNotFound("Plan not found.")
    return plan


def _next_account_id(db: Session) -> int:
    # Preserve the high-water mark, including when the largest account is deleted.
    highest_existing_id = select(
        func.coalesce(func.max(Account.id), 0)
    ).scalar_subquery()
    last_id = func.max(AccountIdSequence.last_id, highest_existing_id)
    account_id = db.scalar(
        sql_update(AccountIdSequence)
        .where(AccountIdSequence.id == 1, last_id < 2**63 - 1)
        .values(last_id=last_id + 1)
        .returning(AccountIdSequence.last_id)
    )
    if account_id is None:
        raise AccountConflict("No more account IDs are available.")
    return account_id


def apply_database_connection_limits(
    db: Session, agent: AgentClient, *filters: ColumnElement[bool]
) -> None:
    with db.begin():
        # The agent also owns quick-app logins without a SQLite database row.
        limits = db.execute(
            select(Account.username, Plan.max_db_user_connections)
            .join(Plan, Plan.id == Account.plan_id)
            .where(
                Account.deletion_pending.is_(False),
                *filters,
            )
            .order_by(Account.id)
        ).all()
    if not limits:
        return

    for user, limit in limits:
        _set_database_connection_limit(db, agent, user, limit)


class _ConnectionLimits(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")

    mariadb: dict[str, int]
    postgresql: dict[str, int]


@contextmanager
def _database_limit_reply(
    db: Session, agent: AgentClient, params: dict[str, JsonValue]
) -> Iterator[JsonValue]:
    with hosted_config.dispatch(db, agent.timeout) as deadline:
        yield asyncio.run(
            agent.call(
                "db.set_connection_limit", {**params, "dispatch_deadline_ns": deadline}
            )
        )


def _set_database_connection_limit(
    db: Session,
    agent: AgentClient,
    user: str,
    limit: int,
    *,
    capture_previous: bool = False,
) -> _ConnectionLimits | None:
    expected: dict[str, JsonValue] = {"user": user, "max_user_connections": limit}
    params = {**expected, "capture_previous": True} if capture_previous else expected
    with _database_limit_reply(db, agent, params) as result:
        if capture_previous and isinstance(result, dict):
            try:
                previous = _ConnectionLimits.model_validate(result.get("previous"))
            except ValidationError:
                raise AgentProtocolError(
                    "Agent did not return previous database connection limits."
                ) from None
            if {
                key: value for key, value in result.items() if key != "previous"
            } == expected:
                return previous
        elif result == expected:
            return None
        raise AgentProtocolError("Agent did not confirm the database connection limit.")


def _restore_database_connection_limits(
    db: Session, agent: AgentClient, user: str, previous: _ConnectionLimits
) -> None:
    with _database_limit_reply(
        db, agent, {"user": user, "previous": previous.model_dump(mode="json")}
    ) as result:
        if result != {"restored": True}:
            raise AgentProtocolError(
                "Agent did not restore previous database connection limits."
            )


@contextmanager
def change_database_connection_limits(
    db: Session, agent: AgentClient, limit: int | None, *filters: ColumnElement[bool]
) -> Iterator[None]:
    if limit is None:
        yield
        return
    with db.begin():
        eligible = (Account.deletion_pending.is_(False), *filters)
        users = list(
            db.scalars(select(Account.username).where(*eligible).order_by(Account.id))
        )
        postgres: list[JsonValue] = list(
            db.scalars(
                select(Account.username)
                .join(Database, Database.account_id == Account.id)
                .where(*eligible, Database.engine == "postgresql")
                .distinct()
                .order_by(Account.username)
            )
        )
    if postgres:
        try:
            result = asyncio.run(
                agent.call(
                    "postgresql.validate_connection_limits",
                    {"users": postgres, "max_user_connections": limit},
                )
            )
        except AgentConflictError as exc:
            raise AccountConflict(str(exc)) from exc
        if result != {"available": True}:
            raise AgentProtocolError(
                "Agent did not confirm PostgreSQL connection capacity."
            )

    applied: list[tuple[str, _ConnectionLimits]] = []
    try:
        for user in users:
            previous = _set_database_connection_limit(
                db, agent, user, limit, capture_previous=True
            )
            assert previous is not None
            applied.append((user, previous))
        yield
    except Exception as original:
        failed = False
        for user, previous in reversed(applied):
            try:
                _restore_database_connection_limits(db, agent, user, previous)
            except AgentError:
                log.exception(
                    "Could not restore database connection limit for %s", user
                )
                failed = True
        if failed:
            raise AgentProtocolError(
                "Could not restore all previous database connection limits."
            ) from original
        if isinstance(original, AgentConflictError):
            raise AccountConflict(str(original)) from original
        raise


@contextmanager
def _lock_file(path: Path, *, shared: bool = False, wait: float = 0) -> Iterator[None]:
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        deadline = monotonic() + wait
        mode = fcntl.LOCK_SH if shared else fcntl.LOCK_EX
        while True:
            try:
                fcntl.flock(fd, mode | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                remaining = deadline - monotonic()
                if remaining <= 0:
                    raise AccountConflict(
                        "An operation for this account is in progress."
                    ) from None
                sleep(min(remaining, 0.01))
        # The file stays in place so all API processes lock the same inode.
        yield
    finally:
        os.close(fd)


@contextmanager
def _account_lock(
    database_path: Path,
    username: str,
    *,
    shared: bool = False,
    webdav: Literal["request", "revoke"] | None = None,
) -> Iterator[None]:
    database_path = database_path.resolve()
    key = sha256(
        os.fsencode(database_path.name) + b"\0" + username.encode()
    ).hexdigest()
    path = database_path.with_name(f".lpanel-account-{key}.lock")
    gate = path.with_suffix(".webdav.lock")
    active = path.with_suffix(".webdav-active.lock")
    with ExitStack() as locks:
        if webdav == "revoke":
            # Close admission while waiting for requests that already hold
            # the account lock. Allow the 35-second request budget to expire.
            locks.enter_context(_lock_file(gate, wait=1))
            locks.enter_context(_lock_file(active, wait=40))
        if webdav == "request":
            with _lock_file(gate, shared=True):
                # Hold the drain lock until the account lock has been released.
                locks.enter_context(_lock_file(active, shared=True))
                locks.enter_context(_lock_file(path, shared=shared))
        else:
            # Keep the immediate conflict for unrelated account operations.
            locks.enter_context(_lock_file(path, shared=shared))
        yield


@contextmanager
def lock_existing(
    db: Session,
    database_path: Path,
    account_id: int,
    *,
    owner_user_id: int | None = None,
    shared: bool = False,
    webdav: Literal["request", "revoke"] | None = None,
) -> Iterator[None]:
    with db.begin():
        query = select(Account.username).where(Account.id == account_id)
        if owner_user_id is not None:
            query = query.where(Account.owner_user_id == owner_user_id)
        username = db.scalar(query)
        if username is None:
            raise AccountNotFound("Account not found.")
    with _account_lock(database_path, username, shared=shared, webdav=webdav):
        # Callers must reload the account after locking. Its ID is never reused.
        yield


def require_available(account: Account) -> None:
    if account.deletion_pending:
        raise AccountConflict(
            "Account deletion is pending. Retry deletion to continue."
        )


def require_quota_dispatch_settled(account: Account, boot_id: str) -> None:
    dispatch = account.hosting_quota_dispatch
    if dispatch is not None and dispatch["boot_id"] == boot_id:
        deadline = dispatch["deadline_ns"]
        if not isinstance(deadline, int) or monotonic_ns() < deadline:
            raise AccountConflict(
                "A previous hosting quota sync may still be applying."
            )


def create(
    db: Session,
    agent: AgentClient,
    *,
    database_path: Path,
    owner_user_id: int,
    plan_id: int,
    username: str,
    user_id: int | None,
    ip: str | None,
    provision_job_id: int | None = None,
    reserved_account_id: int | None = None,
    publish_job_account: bool = True,
    authorize_creation: Callable[[], None] | None = None,
) -> Account:
    if username == "postgres" or re.fullmatch(USERNAME_PATTERN, username) is None:
        raise AccountValidationError("Invalid account username.")
    with hosted_config.lock(db, database_path), _account_lock(database_path, username):
        with write_transaction(db):
            if authorize_creation is not None:
                authorize_creation()
            fence = db.get(AccountCreateFence, username)
            if fence is not None:
                if (
                    fence.boot_id == BOOT_ID_PATH.read_text().strip()
                    and monotonic_ns() < fence.deadline_ns
                ):
                    raise AccountConflict(
                        "A database request for this username may still be in flight. "
                        "Retry account creation shortly."
                    )
                db.delete(fence)
            job = (
                db.get(Job, provision_job_id) if provision_job_id is not None else None
            )
            if provision_job_id is not None and job is None:
                raise AccountConflict("Provisioning job not found.")
            if reserved_account_id is not None:
                assert job is not None
                account = db.get(Account, reserved_account_id)
                if account is not None:
                    if (account.username, account.owner_user_id, account.plan_id) != (
                        username,
                        owner_user_id,
                        plan_id,
                    ):
                        raise AccountConflict(
                            "The recorded account no longer matches the order."
                        )
                    require_available(account)
                    if publish_job_account:
                        job.account_id = account.id
                    return account
            pending = db.get(PendingAccountCreate, username)
            new_intent = pending is None
            if (
                job is not None
                and (pending.account_id if pending else None) != reserved_account_id
            ):
                raise AccountConflict(
                    "Account username is reserved for another operation."
                )
            if pending is not None and (owner_user_id, plan_id) != (
                pending.owner_user_id,
                pending.plan_id,
            ):
                raise AccountConflict(
                    "Retry account creation with the original owner and plan."
                )
            owner = db.get(User, owner_user_id)
            if owner is None or owner.role != "client":
                raise AccountValidationError(
                    "Account owner must be an existing client."
                )
            if owner.reseller_id is not None and owner.email_verified_at is None:
                raise AccountValidationError(
                    "The client must accept their invitation before provisioning."
                )
            if (
                db.scalar(select(Account.id).where(Account.username == username))
                is not None
            ):
                raise AccountConflict("Account username already exists.")

            if pending is None or job is not None:
                plan = _get_plan(db, plan_id)
                if (
                    plan.reseller_id is not None
                    and plan.reseller_id != owner.reseller_id
                ):
                    raise AccountValidationError(
                        "This plan belongs to a different reseller."
                    )
                disk_mb = plan.disk_mb
                inode_limit = plan.inode_limit
                if job is not None and plan.max_sites < 1:
                    raise AccountConflict("The plan must allow at least one site.")
                if not valid_disk_quota(disk_mb):
                    raise AccountValidationError(
                        "Plan disk quota must be 1–4,294,967,295 MiB."
                    )
                if pending is not None and pending.disk_mb != disk_mb:
                    # The agent binds retries to the original quota. A different
                    # request cannot safely reconcile an uncertain first attempt.
                    raise AccountConflict(
                        "The plan disk quota changed after account creation was reserved."
                    )
            if pending is None:
                pending = PendingAccountCreate(
                    username=username,
                    account_id=_next_account_id(db),
                    owner_user_id=owner_user_id,
                    plan_id=plan_id,
                    disk_mb=disk_mb,
                    inode_limit=inode_limit,
                )
                db.add(pending)
            if new_intent and owner.reseller_id is not None:
                db.flush()
                try:
                    resellers.require_account_capacity(db, owner.reseller_id)
                except resellers.ResellerConflict as exc:
                    raise AccountConflict(str(exc)) from exc
            account_id = pending.account_id
            disk_mb = pending.disk_mb
            inode_limit = pending.inode_limit
            resource_limits = _get_plan(db, plan_id).resource_limits
            if job is not None:
                # Keep the reservation even if the host changes but the reply is lost.
                job.params = {**job.params, "account_id": account_id}
            details = {
                "username": username,
                "owner_user_id": owner_user_id,
                "plan_id": plan_id,
                "disk_mb": disk_mb,
            }
            audit(
                db,
                "account.create_requested",
                f"account:{account_id}",
                user_id=user_id,
                ip=ip,
                details=details,
            )

        try:
            result = asyncio.run(
                agent.call(
                    "account.create",
                    {
                        "user": username,
                        "disk_mb": disk_mb,
                        **(
                            {"inode_limit": inode_limit}
                            if inode_limit is not None
                            else {}
                        ),
                        **(
                            {"resource_limits": resource_limits}
                            if resource_limits
                            else {}
                        ),
                    },
                )
            )
        except AgentError as error:
            if new_intent and error.before_dispatch:
                with write_transaction(db):
                    db.delete(pending)
                    if job is not None:
                        job.params = {**job.params, "account_id": None}
            raise
        if not isinstance(result, dict) or result.get("user") != username:
            raise AgentProtocolError("Agent did not confirm account creation.")

        with write_transaction(db):
            account = Account(
                id=account_id,
                owner_user_id=pending.owner_user_id,
                plan_id=pending.plan_id,
                provisioned_disk_mb=pending.disk_mb,
                username=pending.username,
            )
            if owner.reseller_id is not None:
                resellers.remember_applied_capacity(
                    account, resellers.provisioning_capacity(pending)
                )
            db.add(account)
            db.delete(pending)
            if job is not None and publish_job_account:
                db.flush()
                # Record the account's identity in the same commit that makes it available.
                job.account_id = account.id
            audit(
                db,
                "account.create",
                f"account:{account_id}",
                user_id=user_id,
                ip=ip,
                details=details,
            )
            return account


def update(
    db: Session,
    account_id: int,
    *,
    agent: AgentClient,
    database_path: Path,
    plan_id: int | None,
    user_id: int,
    ip: str,
    settings: Settings,
    dedicated_ip: str | None = None,
    change_dedicated_ip: bool = False,
) -> Account:
    from lpanel.services import databases, remote_mysql

    def require_plan_owner(plan: Plan, owner: User | None) -> None:
        if plan.reseller_id is not None and (
            owner is None or plan.reseller_id != owner.reseller_id
        ):
            raise AccountValidationError("This plan belongs to a different reseller.")

    with (
        hosted_config.lock(db, database_path),
        lock_existing(db, database_path, account_id),
    ):
        with db.begin():
            account = get(db, account_id)
            require_available(account)
            plan = _get_plan(db, account.plan_id if plan_id is None else plan_id)
            owner = db.get(User, account.owner_user_id)
            require_plan_owner(plan, owner)
            previous_plan_id = account.plan_id
            previous_plan = _get_plan(db, previous_plan_id)
            remote_limit = plan.remote_mysql_source_limit
            check_remote = remote_limit < previous_plan.remote_mysql_source_limit
            username = account.username
            # Reapplying the same plan reconciles an earlier uncertain response.
            limit = (
                plan.max_db_user_connections
                if previous_plan_id == plan_id
                or previous_plan.max_db_user_connections != plan.max_db_user_connections
                else None
            )
        if check_remote:
            try:
                remote_mysql.check_source_limit(agent, [username], remote_limit)
            except databases.DatabaseConflict as error:
                raise AccountConflict(str(error)) from None
        with (
            change_database_connection_limits(
                db, agent, limit, Account.id == account_id
            ),
            write_transaction(db),
        ):
            account = get(db, account_id)
            require_available(account)
            plan = _get_plan(db, account.plan_id if plan_id is None else plan_id)
            owner = db.get(User, account.owner_user_id, populate_existing=True)
            require_plan_owner(plan, owner)
            previous_ip = account.dedicated_ip
            from lpanel.services.hosting_quota import (
                dedicated_address,
                reserve_dedicated_ip,
            )

            if change_dedicated_ip:
                address = dedicated_address(settings, dedicated_ip)
                if (
                    address is not None
                    and db.scalar(
                        select(Account.id).where(
                            Account.dedicated_ip == address, Account.id != account.id
                        )
                    )
                    is not None
                ):
                    raise AccountConflict(
                        "This dedicated IP address is assigned or awaiting release."
                    )
                account.dedicated_ip = address
            if account.dedicated_ip is not None and not plan.dedicated_ips:
                raise AccountConflict(
                    "The account plan does not permit a dedicated IP address."
                )
            reserved_ip = change_dedicated_ip and reserve_dedicated_ip(db, account)
            account.plan_id = plan.id
            if owner is not None and owner.reseller_id is not None:
                previous = resellers.AllocatedCapacity.model_validate(previous_plan)
                desired = resellers.AllocatedCapacity.model_validate(plan)
                if plan.id != previous_plan_id:
                    resellers.remember_applied_capacity(account, previous)
                increases = desired.increases_from(previous)
                if reserved_ip:
                    increases.add("dedicated_ips")
                if increases:
                    db.flush()
                    try:
                        resellers.require_account_capacity(
                            db, owner.reseller_id, increases=increases
                        )
                    except resellers.ResellerConflict as exc:
                        raise AccountConflict(str(exc)) from exc
            audit(
                db,
                "account.update",
                f"account:{account.id}",
                user_id=user_id,
                ip=ip,
                details={
                    "previous_plan_id": previous_plan_id,
                    "plan_id": plan.id,
                    **(
                        {
                            "previous_dedicated_ip": previous_ip,
                            "dedicated_ip": account.dedicated_ip,
                        }
                        if change_dedicated_ip
                        else {}
                    ),
                },
            )
    return account


async def _finalize_bandwidth(agent: AgentClient, username: str) -> JsonValue:
    try:
        return await agent.call("account.finalize_bandwidth", {"user": username})
    except AgentBandwidthDrainPendingError:
        # Give the drain a fresh RPC budget before moving the account to deletion.
        await asyncio.sleep(0.25)
        return await agent.call("account.finalize_bandwidth", {"user": username})


def delete(
    db: Session,
    agent: AgentClient,
    account_id: int,
    *,
    database_path: Path,
    user_id: int | None,
    ip: str | None,
) -> None:
    from lpanel.services import auth, billing, checkout_attempts
    from lpanel.services.hosting_quota import BandwidthReading

    pending_action = Database.pending_operation["action"].as_string()
    unconfirmed_create = or_(
        pending_action == "create",
        and_(
            pending_action == "delete",
            Database.pending_operation["request_id"].as_string().is_not(None),
        ),
    )
    with (
        hosted_config.lock(db, database_path),
        lock_existing(db, database_path, account_id, webdav="revoke"),
    ):
        with write_transaction(db):
            account = get(db, account_id)
            require_quota_dispatch_settled(account, BOOT_ID_PATH.read_text().strip())
            if (
                db.scalar(select(Site.id).where(Site.account_id == account_id).limit(1))
                is not None
                or db.scalar(
                    select(Database.id)
                    .where(
                        Database.account_id == account_id,
                        ~func.coalesce(unconfirmed_create, False),
                    )
                    .limit(1)
                )
                is not None
            ):
                raise AccountConflict(
                    "Remove the account's sites and databases before deleting it."
                )
            username = account.username
            was_pending = account.deletion_pending
            owner = db.get_one(User, account.owner_user_id)
            reseller_id = owner.reseller_id
            if billing.subscription(db, account_id) is not None:
                raise AccountConflict(
                    "Cancel the PayPal subscription before deleting this account."
                )
            if account.billing_cancel_requested_at is None:
                account.billing_cancel_requested_at = auth.utcnow()
            waiting_for_checkout = checkout_attempts.has_active_renewal(
                db, account_id
            ) or any(
                billing.paypal_blocks_payment(db, invoice)
                for invoice in db.scalars(billing.unpaid_renewals(account_id))
            )
            details: dict[str, object] = {"username": username}
            if waiting_for_checkout:
                details["waiting_for_checkout"] = True
            audit(
                db,
                "account.delete_requested",
                f"account:{account_id}",
                user_id=user_id,
                ip=ip,
                details=details,
            )
        if waiting_for_checkout:
            raise AccountConflict(
                "Wait for the account's checkout to settle or expire."
            )

        bandwidth = None
        if reseller_id is not None and not was_pending:
            result = asyncio.run(_finalize_bandwidth(agent, username))
            try:
                bandwidth = BandwidthReading.model_validate(result)
            except ValidationError:
                raise AgentProtocolError(
                    "Invalid final account bandwidth reading."
                ) from None

        with write_transaction(db):
            account = get(db, account_id)
            if reseller_id is not None and bandwidth is not None:
                resellers.record_bandwidth(
                    db,
                    account_id,
                    reseller_id,
                    bandwidth.bandwidth_month,
                    bandwidth.bandwidth_bytes,
                )
            account.deletion_pending = True

        try:
            result = asyncio.run(agent.call("account.delete", {"user": username}))
        except AgentAccountDeleteRefusedError:
            # The agent confirmed preflight refused deletion of a ready account.
            with write_transaction(db):
                get(db, account_id).deletion_pending = False
            raise
        except AgentNotFoundError:
            # The agent confirms the managed account is absent. This also lets
            # a retry finish after the agent completed a delete but lost its reply.
            pass
        except AgentError as error:
            if error.before_dispatch and not was_pending:
                with write_transaction(db):
                    get(db, account_id).deletion_pending = False
            raise
        else:
            if (
                not isinstance(result, dict)
                or result.get("user") != username
                or result.get("deleted") is not True
            ):
                raise AgentProtocolError("Agent did not confirm account deletion.")

        with write_transaction(db):
            # account.delete owns the whole agent database namespace. Keep
            # uncertain reservations until the agent confirms that cleanup.
            boot_id = BOOT_ID_PATH.read_text().strip()
            last_dispatch = db.scalar(
                select(
                    func.max(Database.pending_operation["deadline_ns"].as_integer())
                ).where(
                    Database.account_id == account_id,
                    pending_action == "create",
                    Database.pending_operation["boot_id"].as_string() == boot_id,
                )
            )
            if last_dispatch is not None and monotonic_ns() < last_dispatch:
                # Delayed db.create requests identify the account by username.
                # Keep them from reaching a replacement account after deletion.
                db.add(
                    AccountCreateFence(
                        username=username, boot_id=boot_id, deadline_ns=last_dispatch
                    )
                )
            db.execute(
                sql_delete(Database).where(
                    Database.account_id == account_id, unconfirmed_create
                )
            )
            account = get(db, account_id)
            if (
                reseller_id is not None
                and db.get(ResellerBandwidthUsage, account_id) is None
            ):
                # A deletion already pending at upgrade may have lost its logs.
                # Charge its allowance for this month if no final reading exists.
                capacity = resellers.effective_capacity(
                    account,
                    resellers.AllocatedCapacity.model_validate(
                        db.get_one(Plan, account.plan_id)
                    ),
                )
                resellers.record_bandwidth(
                    db,
                    account_id,
                    reseller_id,
                    datetime.now(UTC).strftime("%Y-%m"),
                    capacity.bandwidth_gb * resellers.GIGABYTE,
                )
            for invoice in db.scalars(billing.unpaid_renewals(account_id)):
                billing.void_invoice(db, invoice, user_id, ip)
            db.delete(account)
            audit(
                db,
                "account.delete",
                f"account:{account_id}",
                user_id=user_id,
                ip=ip,
                details={"username": username},
            )


def suspend(
    db: Session,
    agent: AgentClient,
    account_id: int,
    *,
    database_path: Path,
    user_id: int | None,
    ip: str | None,
) -> Account:
    return _set_suspended(
        db,
        agent,
        account_id,
        database_path=database_path,
        suspended=True,
        user_id=user_id,
        ip=ip,
    )


def unsuspend(
    db: Session,
    agent: AgentClient,
    account_id: int,
    *,
    database_path: Path,
    user_id: int,
    ip: str,
) -> Account:
    return _set_suspended(
        db,
        agent,
        account_id,
        database_path=database_path,
        suspended=False,
        user_id=user_id,
        ip=ip,
    )


def reconcile_billing_suspension(
    db: Session,
    agent: AgentClient,
    account_id: int,
    database_path: Path,
    decide: Callable[[Session, Account], bool | None],
) -> None:
    _set_suspended(
        db,
        agent,
        account_id,
        database_path=database_path,
        suspended=False,
        user_id=None,
        ip=None,
        billing_decision=decide,
    )


def _recover_billing_suspension(
    db: Session, agent: AgentClient, account_id: int
) -> None:
    with db.begin():
        account = get(db, account_id)
        pending = account.billing_suspension
        if pending not in ("suspending", "resuming"):
            return
        username = account.username

    result = asyncio.run(agent.call("account.status", {"user": username}))
    suspended = result.get("suspended") if isinstance(result, dict) else None
    if not isinstance(suspended, bool):
        raise AgentProtocolError("Invalid account suspension state.")

    with write_transaction(db):
        account = get(db, account_id)
        account.status = "suspended" if suspended else "active"
        account.billing_suspension = "suspended" if suspended else None
        audit(
            db,
            "billing.account_suspension_reconciled",
            f"account:{account_id}",
            details={"pending": pending, "suspended": suspended},
        )
    if suspended:
        webdav_auth.invalidate(account_id)


def _set_suspended(
    db: Session,
    agent: AgentClient,
    account_id: int,
    *,
    database_path: Path,
    suspended: bool,
    user_id: int | None,
    ip: str | None,
    billing_decision: Callable[[Session, Account], bool | None] | None = None,
) -> Account:
    with (
        hosted_config.lock(db, database_path),
        lock_existing(
            db,
            database_path,
            account_id,
            webdav="revoke" if suspended or billing_decision is not None else None,
        ),
    ):
        if billing_decision is not None:
            _recover_billing_suspension(db, agent, account_id)
        with write_transaction(db):
            account = get(db, account_id)
            require_available(account)
            if billing_decision is not None:
                desired = billing_decision(db, account)
                if desired is None:
                    return account
                suspended = desired
                account.billing_suspension = "suspending" if suspended else "resuming"
            op = "account.suspend" if suspended else "account.unsuspend"
            username = account.username
            details: dict[str, object] = (
                {"reason": "nonpayment"} if billing_decision is not None else {}
            )
            audit(
                db,
                f"{op}_requested",
                f"account:{account_id}",
                user_id=user_id,
                ip=ip,
                details=details,
            )

        asyncio.run(agent.call(op, {"user": username}))

        with write_transaction(db):
            account = get(db, account_id)
            account.status = "suspended" if suspended else "active"
            # A confirmed manual change takes ownership from billing.
            account.billing_suspension = (
                "suspended" if suspended and billing_decision is not None else None
            )
            audit(
                db, op, f"account:{account_id}", user_id=user_id, ip=ip, details=details
            )
        if suspended:
            webdav_auth.invalidate(account_id)
        return account
