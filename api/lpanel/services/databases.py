import asyncio
import hmac
import re
import secrets
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path
from time import monotonic_ns
from typing import Literal

from pydantic import JsonValue
from sqlalchemy import Exists, func, literal, or_, select
from sqlalchemy.orm import Session

from lpanel.agent import (
    BOOT_ID_PATH,
    AgentClient,
    AgentConflictError,
    AgentError,
    AgentNotFoundError,
    AgentProtocolError,
    AgentValidationError,
)
from lpanel.db import write_transaction
from lpanel.models import Account, Database, DatabaseEngine, Job, Plan
from lpanel.services import accounts, client_budgets, hosted_config
from lpanel.services.audit import audit

_SUFFIX = re.compile(r"[a-z0-9]{1,16}")
Action = Literal["create", "delete", "set_password"]
PendingAction = Literal[Action, "appinstall"]


class DatabaseNotFound(Exception):
    pass


class DatabaseConflict(Exception):
    pass


class DatabaseValidationError(Exception):
    pass


def list_databases(db: Session) -> Sequence[Database]:
    return db.scalars(select(Database).order_by(Database.id)).all()


def get(db: Session, database_id: int) -> Database:
    database = db.get(Database, database_id)
    if database is None:
        raise DatabaseNotFound("Database not found.")
    return database


def cpanel_import_reserved() -> Exists:
    # The reservation and publication checkpoint are both recorded in the job.
    # This also protects databases created by imports before this check existed.
    restored = func.json_each(Job.params, "$.restored").table_valued("value")
    return (
        select(Job.id)
        .where(
            Job.kind == "cpanel.import",
            Job.status.in_(("queued", "running", "failed")),
            func.json_extract(Job.params, literal("$.database_ids.") + Database.name)
            == Database.id,
            ~select(restored.c.value)
            .where(restored.c.value == Database.name)
            .correlate(Database, Job)
            .exists(),
        )
        .correlate(Database)
        .exists()
    )


def require_published(db: Session, database: Database) -> None:
    reserved = db.scalar(
        select(cpanel_import_reserved()).where(Database.id == database.id)
    )
    if reserved:
        raise DatabaseConflict(
            "The database is reserved by an unfinished cPanel import."
        )


@contextmanager
def _lock_database(
    db: Session,
    database_path: Path,
    database_id: int,
    *,
    owner_user_id: int | None = None,
) -> Iterator[int]:
    with db.begin():
        query = select(Database.account_id).where(Database.id == database_id)
        if owner_user_id is not None:
            query = query.join(Account).where(Account.owner_user_id == owner_user_id)
        account_id = db.scalar(query)
        if account_id is None:
            raise DatabaseNotFound("Database not found.")
    with (
        hosted_config.lock(db, database_path),
        accounts.lock_existing(
            db, database_path, account_id, owner_user_id=owner_user_id
        ),
    ):
        yield account_id


def _check_identifier(value: str, username: str) -> None:
    prefix = f"{username}_"
    if (
        len(value) > 64
        or not value.startswith(prefix)
        or not _SUFFIX.fullmatch(value[len(prefix) :])
    ):
        raise DatabaseValidationError(
            "Database names and logins must use the account prefix followed by 1–16 "
            "lowercase ASCII letters or digits."
        )


def _check_password(password: str | None) -> None:
    if password is not None and (
        not 16 <= len(password) <= 128
        or any(not " " <= char <= "~" or char in "'\"\\" for char in password)
    ):
        raise DatabaseValidationError(
            "Use 16–128 printable ASCII characters without quotes or backslashes."
        )


def _record_operation(
    database: Database,
    action: Action,
    agent: AgentClient,
    *,
    nonce: str | None = None,
    request_id: str | None = None,
) -> None:
    previous = database.pending_operation
    boot_id = BOOT_ID_PATH.read_text().strip()
    now = monotonic_ns()
    if previous is not None:
        previous_action = previous.get("action")
        if previous_action == "create" and action != "create":
            if action != "delete" or request_id is None:
                raise DatabaseConflict(
                    "Retry or reconcile the pending database creation first."
                )
        elif previous_action not in {action, "set_password"}:
            raise DatabaseConflict("Retry the pending database operation first.")
        _require_settled(previous, boot_id, now)
    database.pending_operation = {
        "action": action,
        "boot_id": boot_id,
        "deadline_ns": now + int(agent.timeout * 1_000_000_000),
        "nonce": nonce,
    }
    if request_id is not None:
        database.pending_operation["request_id"] = request_id


def _require_settled(pending: dict[str, JsonValue], boot_id: str, now: int) -> None:
    if (
        pending.get("boot_id") == boot_id
        and isinstance(deadline := pending.get("deadline_ns"), int)
        and now < deadline
    ):
        raise DatabaseConflict(
            "The previous database operation may still be running. Retry shortly."
        )


def _create_request_id(pending: dict[str, JsonValue]) -> str | None:
    request_id = pending.get("request_id")
    if request_id is not None and not isinstance(request_id, str):
        raise DatabaseConflict(
            "The pending database creation has an invalid request ID."
        )
    return request_id


def _operation(database: Database, action: str) -> str:
    engine = "postgresql" if database.engine == "postgresql" else "db"
    return f"{engine}.{action}"


def _apply(
    db: Session,
    agent: AgentClient,
    database: Database,
    action: Action,
    username: str,
    *,
    previous: dict[str, JsonValue] | None,
    password: str | None = None,
    max_user_connections: int | None = None,
    provision_job_id: int | None = None,
    privileges: list[str] | None = None,
) -> None:
    assert database.pending_operation is not None
    params: dict[str, JsonValue] = {
        "user": username,
        "name": database.name,
        "db_user": database.db_user,
        "dispatch_deadline_ns": database.pending_operation["deadline_ns"],
    }
    if password is not None:
        params["password"] = password
    if max_user_connections is not None:
        params["max_user_connections"] = max_user_connections
    if privileges is not None:
        params["privileges"] = list(privileges)
    if (request_id := _create_request_id(database.pending_operation)) is not None:
        params["request_id"] = request_id
    try:
        result = asyncio.run(agent.call(_operation(database, action), params))
    except AgentError as error:
        if error.before_dispatch or isinstance(
            error, (AgentValidationError, AgentNotFoundError, AgentConflictError)
        ):
            # Preserve an earlier operation whose outcome is still uncertain.
            with write_transaction(db):
                if action == "create" and previous is None:
                    if provision_job_id is not None:
                        job = db.get_one(Job, provision_job_id)
                        reservations = job.params.get("database_ids")
                        if isinstance(reservations, dict):
                            job.params = {
                                **job.params,
                                "database_ids": {
                                    name: id
                                    for name, id in reservations.items()
                                    if name != database.name or id != database.id
                                },
                            }
                    db.delete(database)
                else:
                    database.pending_operation = previous
        raise

    if action == "delete":
        confirmed = isinstance(result, dict) and result.get("deleted") is True
    else:
        confirmed = result == {"name": database.name, "db_user": database.db_user}
    if not confirmed:
        raise AgentProtocolError(
            "Agent did not confirm the requested database operation."
        )


def _audit(
    db: Session,
    database: Database,
    action: str,
    user_id: int | None,
    ip: str | None,
    *,
    dispatch: bool = False,
) -> None:
    audit(
        db,
        f"db.{action}",
        f"database:{database.id}",
        user_id=user_id,
        ip=ip,
        details={
            "account_id": database.account_id,
            "name": database.name,
            "db_user": database.db_user,
            **({"engine": database.engine} if database.engine == "postgresql" else {}),
        },
        dispatch=dispatch,
    )


def create(
    db: Session,
    agent: AgentClient,
    *,
    database_path: Path,
    account_id: int,
    name: str,
    db_user: str,
    password: str | None,
    secret_key: str,
    user_id: int | None,
    ip: str | None,
    owner_user_id: int | None = None,
    engine: DatabaseEngine = "mariadb",
    provision_job_id: int | None = None,
    provision_plan_id: int | None = None,
    privileges: list[str] | None = None,
) -> tuple[Database, str | None]:
    _check_password(password)
    if privileges is not None and (engine != "mariadb" or not privileges):
        raise DatabaseValidationError("Invalid MySQL-compatible database privileges.")
    generated = password is None
    with (
        hosted_config.lock(db, database_path),
        accounts.lock_existing(
            db, database_path, account_id, owner_user_id=owner_user_id
        ),
    ):
        with write_transaction(db):
            account = accounts.get(db, account_id, owner_user_id=owner_user_id)
            accounts.require_available(account)
            if account.status == "suspended":
                raise DatabaseConflict("Reactivate the account to create a database.")
            username = account.username
            max_user_connections = db.get_one(
                Plan, account.plan_id
            ).max_db_user_connections
            _check_identifier(name, username)
            _check_identifier(db_user, username)
            job = (
                db.get(Job, provision_job_id) if provision_job_id is not None else None
            )
            if provision_job_id is not None and (
                job is None
                or job.status != "running"
                or account.plan_id != provision_plan_id
            ):
                raise DatabaseConflict("The database provisioning target changed.")
            reservations = job.params.get("database_ids", {}) if job is not None else {}
            if not isinstance(reservations, dict):
                raise DatabaseConflict("Invalid database provisioning state.")
            reserved_id = reservations.get(name)

            matches = db.scalars(
                select(Database).where(
                    or_(Database.name == name, Database.db_user == db_user)
                )
            ).all()
            nonce: str | None = None
            if matches:
                database = matches[0]
                previous = database.pending_operation
                if (
                    len(matches) != 1
                    or database.engine != engine
                    or database.account_id != account_id
                    or database.name != name
                    or database.db_user != db_user
                    or (job is not None and reserved_id != database.id)
                ):
                    raise DatabaseConflict("Database name or login is already in use.")
                if previous is None and job is not None:
                    return database, None
                if previous is None or previous.get("action") != "create":
                    raise DatabaseConflict("Database name or login is already in use.")
                stored_nonce = previous.get("nonce")
                if generated != isinstance(stored_nonce, str):
                    raise DatabaseConflict(
                        "Retry creation with the original password or with password "
                        "generation if originally requested."
                    )
                if isinstance(stored_nonce, str):
                    nonce = stored_nonce
                request_id = _create_request_id(previous)
            else:
                if reserved_id is not None:
                    raise DatabaseConflict("The reserved database was removed.")
                if (
                    owner_user_id is not None
                    or engine == "postgresql"
                    or job is not None
                ) and not accounts.has_capacity(db, account_id, Database):
                    raise DatabaseConflict(
                        "The account has reached its plan's database limit."
                    )
                database = Database(
                    account_id=account_id,
                    name=name,
                    db_user=db_user,
                    engine=engine,
                    password_reset_required=provision_job_id is not None,
                )
                db.add(database)
                previous = None
                request_id = secrets.token_hex(16)
                if generated:
                    nonce = secrets.token_hex(32)

            if nonce is not None:
                if not secret_key:
                    raise DatabaseConflict(
                        "Panel secret key is required to generate a password."
                    )
                # Reproduce the credential for the same pending creation on retry.
                # Store the nonce in place of the password and clear it on completion.
                password = hmac.digest(
                    secret_key.encode(), f"lpanel-db-create:{nonce}".encode(), "sha256"
                ).hex()
            _record_operation(
                database, "create", agent, nonce=nonce, request_id=request_id
            )
            if owner_user_id is not None:
                client_budgets.reserve(db, account_id, "databases")
            db.flush()
            if job is not None and reserved_id is None:
                job.params = {
                    **job.params,
                    "database_ids": {**reservations, name: database.id},
                }
            _audit(db, database, "create_requested", user_id, ip, dispatch=True)

        _apply(
            db,
            agent,
            database,
            "create",
            username,
            previous=previous,
            password=password,
            max_user_connections=max_user_connections,
            provision_job_id=provision_job_id,
            privileges=privileges,
        )

        with write_transaction(db):
            database.pending_operation = None
            _audit(db, database, "create", user_id, ip)
        return database, password if generated else None


def reconcile(
    db: Session,
    agent: AgentClient,
    database_id: int,
    *,
    database_path: Path,
    user_id: int,
    ip: str,
) -> Database | None:
    with _lock_database(db, database_path, database_id) as account_id:
        with write_transaction(db):
            database = get(db, database_id)
            require_published(db, database)
            pending = database.pending_operation
            if pending is None:
                return database
            if pending.get("action") != "create":
                raise DatabaseConflict(
                    "Only pending database creations can be reconciled."
                )
            account = accounts.get(db, account_id)
            accounts.require_available(account)
            now = monotonic_ns()
            _require_settled(pending, BOOT_ID_PATH.read_text().strip(), now)
            pair = {"name": database.name, "db_user": database.db_user}
            params: dict[str, JsonValue] = {
                "user": account.username,
                **pair,
                "dispatch_deadline_ns": now + int(agent.timeout * 1_000_000_000),
            }
            if (request_id := _create_request_id(pending)) is not None:
                params["request_id"] = request_id
            _audit(db, database, "reconcile_requested", user_id, ip, dispatch=True)

        result = asyncio.run(agent.call(_operation(database, "reconcile"), params))
        created = result.get("created") if isinstance(result, dict) else None
        if not isinstance(created, bool) or result != {**pair, "created": created}:
            raise AgentProtocolError(
                "Agent did not confirm the database creation outcome."
            )
        if created and request_id is None:
            raise AgentProtocolError(
                "Agent confirmed creation without a provisioning request ID."
            )

        with write_transaction(db):
            _audit(
                db,
                database,
                "reconcile_created" if created else "reconcile_absent",
                user_id,
                ip,
            )
            if created:
                database.pending_operation = None
                # Reconciliation proves provisioning; it never verifies or returns
                # the credential. A successful rotation clears this requirement.
                database.password_reset_required = True
                return database
            db.delete(database)
            return None


def delete(
    db: Session,
    agent: AgentClient,
    database_id: int,
    *,
    database_path: Path,
    user_id: int | None,
    ip: str | None,
    owner_user_id: int | None = None,
) -> None:
    with _lock_database(
        db, database_path, database_id, owner_user_id=owner_user_id
    ) as account_id:
        with write_transaction(db):
            database = get(db, database_id)
            account = accounts.get(db, account_id, owner_user_id=owner_user_id)
            accounts.require_available(account)
            username = account.username
            previous = database.pending_operation
            request_id = _create_request_id(previous) if previous is not None else None
            require_published(db, database)
            _record_operation(database, "delete", agent, request_id=request_id)
            if owner_user_id is not None:
                client_budgets.reserve(db, account_id, "databases")
            _audit(db, database, "delete_requested", user_id, ip, dispatch=True)

        _apply(db, agent, database, "delete", username, previous=previous)

        with write_transaction(db):
            db.delete(database)
            _audit(db, database, "delete", user_id, ip)


def set_password(
    db: Session,
    agent: AgentClient,
    database_id: int,
    *,
    database_path: Path,
    password: str | None,
    user_id: int,
    ip: str,
    owner_user_id: int | None = None,
) -> tuple[Database, str | None]:
    _check_password(password)
    generated = password is None
    if generated:
        password = secrets.token_urlsafe(32)
    with _lock_database(
        db, database_path, database_id, owner_user_id=owner_user_id
    ) as account_id:
        with write_transaction(db):
            database = get(db, database_id)
            account = accounts.get(db, account_id)
            accounts.require_available(account)
            username = account.username
            previous = database.pending_operation
            require_published(db, database)
            _record_operation(database, "set_password", agent)
            max_user_connections = db.get_one(
                Plan, account.plan_id
            ).max_db_user_connections
            if owner_user_id is not None:
                client_budgets.reserve(db, account_id, "databases")
            _audit(db, database, "set_password_requested", user_id, ip, dispatch=True)

        _apply(
            db,
            agent,
            database,
            "set_password",
            username,
            previous=previous,
            password=password,
            max_user_connections=max_user_connections,
        )

        with write_transaction(db):
            database.pending_operation = None
            database.password_reset_required = False
            _audit(db, database, "set_password", user_id, ip)
        return database, password if generated else None
