import asyncio
from collections.abc import Collection
from ipaddress import IPv4Network, IPv6Address, IPv6Network, ip_address, ip_network
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, JsonValue, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from lpanel.agent import AgentClient, AgentConflictError, AgentValidationError
from lpanel.db import write_transaction
from lpanel.license.service import LicenseService
from lpanel.models import Account, Database, Plan
from lpanel.services import accounts, client_budgets, databases, hosted_config, system
from lpanel.services.audit import audit


class Status(BaseModel):
    supported: bool
    enabled: bool


class Inventory(Status):
    accounts: dict[str, int]


class Setting(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    enabled: bool


class SourceChange(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    source: str = Field(min_length=1, max_length=49)
    add: bool
    expected_revision: int = Field(ge=0, le=2**64 - 1)

    @field_validator("source")
    @classmethod
    def normalize(cls, value: str) -> str:
        return _source(value)


class Grants(BaseModel):
    enabled: bool
    revision: int
    sources: list[str]
    host: str | None
    certificate: str | None
    used: int


class DatabaseAccess(Grants):
    limit: int
    can_add: bool


def _source(value: str) -> str:
    host, slash, bits = value.partition("/")
    try:
        if slash and (not bits.isascii() or not bits.isdecimal()):
            raise ValueError
        address = ip_address(host)
        if isinstance(address, IPv6Address) and address.ipv4_mapped is not None:
            if slash:
                bits = str(int(bits) - 96)
            address = address.ipv4_mapped
        if (
            "%" in host
            or address.is_unspecified
            or address.is_loopback
            or address.is_multicast
            or str(address) == "255.255.255.255"
        ):
            raise ValueError
        if slash:
            network = ip_network(f"{address}/{bits}", strict=False)
            if isinstance(network, IPv6Network) and network.prefixlen != 128:
                raise ValueError
            if isinstance(network, IPv4Network) and any(
                ip_address(reserved) in network
                for reserved in ("0.0.0.0", "127.0.0.1", "224.0.0.0")
            ):
                raise ValueError
            if network.prefixlen != network.max_prefixlen:
                return str(network)
        return str(address)
    except ValueError:
        raise ValueError("Enter a unicast IP address or an IPv4 CIDR.") from None


async def status(agent: AgentClient) -> Status:
    return await system.call_agent(agent, "db.remote_status", Status)


def check_source_limit(agent: AgentClient, users: Collection[str], limit: int) -> None:
    if not users:
        return
    inventory = asyncio.run(system.call_agent(agent, "db.remote_status", Inventory))
    if any(inventory.accounts.get(user, 0) > limit for user in users):
        raise databases.DatabaseConflict(
            "Remove existing remote MySQL sources before lowering the allowed limit."
        )


def _call_grants(agent: AgentClient, op: str, params: dict[str, JsonValue]) -> Grants:
    try:
        return asyncio.run(system.call_agent(agent, op, Grants, params))
    except AgentConflictError as error:
        raise databases.DatabaseConflict(error.message) from None
    except AgentValidationError as error:
        raise databases.DatabaseValidationError(error.message) from None


def set_enabled(
    db: Session,
    agent: AgentClient,
    path: Path,
    enabled: bool,
    actor: int,
    ip: str,
) -> Status:
    with hosted_config.lock(db, path):
        with write_transaction(db):
            audit(
                db,
                "db.remote_enable_requested",
                "mariadb",
                user_id=actor,
                ip=ip,
                details={"enabled": enabled},
                dispatch=True,
            )
        with hosted_config.dispatch(db, agent.timeout) as deadline:
            try:
                result = asyncio.run(
                    system.call_agent(
                        agent,
                        "db.remote_enable",
                        Status,
                        {"enabled": enabled, "dispatch_deadline_ns": deadline},
                    )
                )
            except AgentConflictError as error:
                raise databases.DatabaseConflict(error.message) from None
        with write_transaction(db):
            audit(
                db,
                "db.remote_enable",
                "mariadb",
                user_id=actor,
                ip=ip,
                details={"enabled": result.enabled},
            )
        return result


def _target(
    db: Session, database_id: int, owner: int
) -> tuple[Database, Account, Plan]:
    row = db.execute(
        select(Database, Account, Plan)
        .join(Account, Account.id == Database.account_id)
        .join(Plan, Plan.id == Account.plan_id)
        .where(Database.id == database_id, Account.owner_user_id == owner)
    ).one_or_none()
    if row is None:
        raise databases.DatabaseNotFound("Database not found.")
    database, account, plan = row
    if database.engine != "mariadb":
        raise databases.DatabaseConflict("Remote MySQL access requires MariaDB.")
    return database, account, plan


def database_access(
    db: Session,
    agent: AgentClient,
    database_id: int,
    owner: int,
) -> DatabaseAccess:
    with db.begin():
        database, account, plan = _target(db, database_id, owner)
        params: dict[str, JsonValue] = {
            "user": account.username,
            "name": database.name,
            "db_user": database.db_user,
        }
        limit = plan.remote_mysql_source_limit
        active = (
            account.status == "active"
            and not account.deletion_pending
            and database.pending_operation is None
            and not database.password_reset_required
        )
    grants = _call_grants(agent, "db.remote_get", params)
    return DatabaseAccess(
        **grants.model_dump(),
        limit=limit,
        can_add=grants.enabled and active and grants.used < limit,
    )


def edit_source(
    db: Session,
    agent: AgentClient,
    path: Path,
    database_id: int,
    owner: int,
    ip: str,
    change: SourceChange,
    license_service: LicenseService,
) -> DatabaseAccess:
    with databases._lock_database(db, path, database_id, owner_user_id=owner):
        with db.begin():
            database, account, plan = _target(db, database_id, owner)
            accounts.require_available(account)
            if database.pending_operation is not None:
                raise databases.DatabaseConflict(
                    "Resolve the pending database operation first."
                )
            params: dict[str, JsonValue] = {
                "user": account.username,
                "name": database.name,
                "db_user": database.db_user,
            }
            limit = plan.remote_mysql_source_limit
            active = account.status == "active" and not database.password_reset_required
            account_id = account.id
        previous = _call_grants(agent, "db.remote_get", params)
        if previous.revision != change.expected_revision:
            raise databases.DatabaseConflict(
                "Remote MySQL sources changed. Review the current sources and try again."
            )
        if change.add and change.source not in previous.sources:
            license_service.require_active()
            if not previous.enabled or not active or not limit:
                raise databases.DatabaseConflict(
                    "Remote MySQL access is unavailable for this database."
                )
            if previous.used >= limit:
                raise databases.DatabaseConflict(
                    f"This hosting plan allows {limit} remote MySQL source rules per account."
                )
        params.update(
            source=change.source,
            add=change.add,
            expected_revision=change.expected_revision,
            max_sources=limit,
        )
        target = f"database:{database_id}"
        with write_transaction(db):
            client_budgets.reserve(db, account_id, "databases")
            audit(
                db,
                "db.remote_set_requested",
                target,
                user_id=owner,
                ip=ip,
                details={"source": change.source, "add": change.add},
                dispatch=True,
            )
        with hosted_config.dispatch(db, agent.timeout) as deadline:
            result = _call_grants(
                agent, "db.remote_set", {**params, "dispatch_deadline_ns": deadline}
            )
        with write_transaction(db):
            audit(
                db,
                "db.remote_set",
                target,
                user_id=owner,
                ip=ip,
                details={"sources": result.sources},
            )
        return DatabaseAccess(
            **result.model_dump(),
            limit=limit,
            can_add=result.enabled and active and result.used < limit,
        )
