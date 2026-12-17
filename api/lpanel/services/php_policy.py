from asyncio import run
from collections.abc import Sequence
from typing import Annotated

from pydantic import AfterValidator, BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from lpanel.agent import AgentClient, AgentProtocolError
from lpanel.db import write_transaction
from lpanel.models import Account, Plan, Reseller
from lpanel.services.audit import audit

PhpVersion = Annotated[str, Field(max_length=7, pattern=r"^[0-9]+\.[0-9]+$")]


def _unique(values: list[str]) -> list[str]:
    if len(values) != len(set(values)):
        raise ValueError("Select each PHP version only once.")
    return values


PhpAllowlist = Annotated[
    list[PhpVersion], Field(max_length=32), AfterValidator(_unique)
]
POLICY_FIELDS = {"php_allowed_versions", "php_default_version"}


class PhpPolicyError(ValueError):
    pass


async def installed(
    agent: AgentClient, *, cli: bool = False
) -> tuple[list[str], str | None]:
    result = await agent.call("system.info")
    versions = None
    if isinstance(result, dict):
        versions = result.get("php_versions")
        if cli:
            versions = result.get("php_cli_versions", versions)
    default = result.get("php_default") if isinstance(result, dict) else None
    if versions is None:
        return [], None
    if not isinstance(versions, list) or not all(isinstance(v, str) for v in versions):
        raise AgentProtocolError("Invalid installed PHP versions.")
    return [v for v in versions if isinstance(v, str)], (
        default if isinstance(default, str) else None
    )


def restrictions(db: Session, plan: Plan) -> set[str] | None:
    allowed = set(plan.php_allowed_versions or ())
    if plan.reseller_id is None:
        return allowed or None
    allocation = db.get(Reseller, plan.reseller_id)
    if allocation is None:
        return set()
    ceiling = set(allocation.php_allowed_versions or ())
    if not ceiling:
        return allowed or None
    return allowed & ceiling if allowed else ceiling


def for_plan(db: Session, plan: Plan, versions: Sequence[str]) -> list[str]:
    allowed = restrictions(db, plan)
    return [version for version in versions if allowed is None or version in allowed]


def default_for(
    plan: Plan, versions: Sequence[str], server_default: str | None
) -> str | None:
    if plan.php_default_version in versions:
        return plan.php_default_version
    if server_default in versions:
        return server_default
    return max(versions, key=lambda v: tuple(map(int, v.split("."))), default=None)


def require_allowed(db: Session, account: Account, version: str) -> None:
    plan = db.get_one(Plan, account.plan_id)
    allowed = restrictions(db, plan)
    if allowed is not None and version not in allowed:
        raise PhpPolicyError(f"PHP {version} is unavailable on this hosting plan.")


def validate_policy(
    db: Session,
    plan: Plan,
    installed_versions: Sequence[str],
    *,
    check_installed: set[str],
) -> None:
    allowed = set(plan.php_allowed_versions or ())
    default = plan.php_default_version
    if check_installed - set(installed_versions):
        raise PhpPolicyError("Choose installed PHP versions.")
    if allowed and default is not None and default not in allowed:
        raise PhpPolicyError("The default PHP version must be allowed by the plan.")
    if plan.reseller_id is not None:
        allocation = db.get_one(Reseller, plan.reseller_id)
        ceiling = set(allocation.php_allowed_versions or ())
        if ceiling and (
            allowed - ceiling or (default is not None and default not in ceiling)
        ):
            raise PhpPolicyError("PHP versions exceed the reseller's allocation.")


def account_plans(db: Session, owner_id: int) -> Sequence[tuple[Account, Plan]]:
    rows = db.execute(
        select(Account, Plan)
        .join(Plan, Plan.id == Account.plan_id)
        .where(Account.owner_user_id == owner_id, Account.deletion_pending.is_(False))
        .order_by(Account.id)
    )
    return [(account, plan) for account, plan in rows]


class CliChoice(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: PhpVersion | None


class CliView(BaseModel):
    versions: list[str]
    selected_version: str | None
    effective_version: str | None


class CliPolicy(BaseModel):
    allowed: list[str] | None
    preferred: str | None
    plan_default: str | None


def cli_policy(db: Session, username: str) -> CliPolicy:
    with db.begin():
        row = db.execute(
            select(Account, Plan)
            .join(Plan, Plan.id == Account.plan_id)
            .where(
                Account.username == username,
                Account.status == "active",
                Account.deletion_pending.is_(False),
            )
        ).one_or_none()
        if row is None:
            return CliPolicy(allowed=[], preferred=None, plan_default=None)
        account, plan = row
        allowed = restrictions(db, plan)
        return CliPolicy(
            allowed=sorted(allowed) if allowed is not None else None,
            preferred=account.php_cli_version,
            plan_default=plan.php_default_version,
        )


def _cli_view(
    db: Session, account: Account, inventory: tuple[list[str], str | None]
) -> CliView:
    plan = db.get_one(Plan, account.plan_id)
    installed_versions, default = inventory
    versions = for_plan(db, plan, installed_versions)
    return CliView(
        versions=versions,
        selected_version=account.php_cli_version,
        effective_version=(
            account.php_cli_version
            if account.php_cli_version in versions
            else default_for(plan, versions, default)
        ),
    )


def cli_view(
    db: Session, agent: AgentClient, account_id: int, owner_id: int | None
) -> CliView:
    from lpanel.services import accounts

    with db.begin():
        account = accounts.get(db, account_id, owner_user_id=owner_id)
        accounts.require_available(account)
    inventory = run(installed(agent, cli=True))
    with db.begin():
        account = accounts.get(
            db,
            account_id,
            owner_user_id=owner_id,
        )
        accounts.require_available(account)
        return _cli_view(db, account, inventory)


def set_cli(
    db: Session,
    agent: AgentClient,
    account_id: int,
    choice: CliChoice,
    actor: int,
    ip: str,
    *,
    owner_id: int | None = None,
) -> CliView:
    from lpanel.agent import AgentValidationError
    from lpanel.services import accounts

    with db.begin():
        account = accounts.get(db, account_id, owner_user_id=owner_id)
        accounts.require_available(account)
    inventory = run(installed(agent, cli=True))
    with write_transaction(db):
        account = accounts.get(db, account_id, owner_user_id=owner_id)
        accounts.require_available(account)
        view = _cli_view(db, account, inventory)
        if choice.version is not None and choice.version not in view.versions:
            raise AgentValidationError(
                "Choose an installed PHP CLI version allowed on this plan."
            )
        account.php_cli_version = choice.version
        audit(
            db,
            "account.php_cli.update",
            f"account:{account_id}",
            user_id=actor,
            ip=ip,
            details={"version": choice.version},
        )
        return _cli_view(db, account, inventory)
