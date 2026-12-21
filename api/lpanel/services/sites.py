import asyncio
import json
import logging
import re
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from time import monotonic_ns
from uuid import uuid4

from idna import IDNAError
from idna import encode as idna_encode
from pydantic import BaseModel, ConfigDict, Field, JsonValue, ValidationError
from sqlalchemy import ColumnElement, Engine, func, select
from sqlalchemy import delete as sql_delete
from sqlalchemy import update as sql_update
from sqlalchemy.orm import Session

from lpanel.agent import (
    AgentClient,
    AgentCommandFailedError,
    AgentConfigTestFailedError,
    AgentConflictError,
    AgentError,
    AgentNotFoundError,
    AgentProtocolError,
    AgentTimeoutError,
    AgentValidationError,
)
from lpanel.config import Settings
from lpanel.db import write_transaction
from lpanel.license.service import LicenseRestricted
from lpanel.models import (
    Account,
    Certificate,
    Plan,
    Site,
    SiteDomainAssignment,
    SiteIdSequence,
    SiteName,
)
from lpanel.services import (
    accounts,
    app_store_domains,
    appinstall,
    client_budgets,
    dns,
    hosted_config,
    mail,
    php_policy,
)
from lpanel.services.audit import audit
from lpanel.services.ssl import (
    ISSUE_RESPONSE_TIMEOUT,
    find_target,
    finish_client_domain_order,
    parse_timestamp,
    record_outcome,
    reserve_client_domain_order,
)
from lpanel.site_names import domain_key, proper_suffixes, stored_name, wildcard_keys

_PHP_VERSION = re.compile(r"[0-9]+\.[0-9]+")
_BOOT_ID = Path("/proc/sys/kernel/random/boot_id")
log = logging.getLogger(__name__)


class SiteNotFound(Exception):
    pass


class SiteConflict(Exception):
    pass


class SiteValidationError(Exception):
    pass


class SiteNameReserved(SiteValidationError):
    pass


class SiteDomainUnassigned(Exception):
    pass


class _AgentSite(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    aliases: list[str]
    pointers: list[str] = Field(default_factory=list)
    php: str
    request_id: str | None
    expires_at: str | None = None
    page_cache_mb: int = 0


class _SiteInspection(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    site: _AgentSite | None


def list_sites(db: Session) -> Sequence[Site]:
    return db.scalars(select(Site).order_by(Site.id)).all()


def get(db: Session, site_id: int) -> Site:
    site = db.get(Site, site_id)
    if site is None:
        raise SiteNotFound("Site not found.")
    return site


def _domain(value: str) -> str:
    try:
        return domain_key(value)
    except (IDNAError, ValueError):
        raise SiteValidationError("Invalid hosted domain or alias.") from None


def check_system_names(names: set[str], settings: Settings) -> None:
    reserved = {
        stored_name(domain)
        for domain in (
            settings.admin_domain,
            settings.panel_domain,
            settings.mail_host,
            settings.landing_domain,
            settings.account_portal_domain,
            settings.author_domain,
        )
        if domain
    }
    if any(
        name == system or name.endswith("." + system)
        for name in names
        for system in reserved
    ):
        raise SiteNameReserved("Domain or alias is reserved for the panel.")


def check_author_domain_available(db: Session, domain: str) -> None:
    name = _domain(domain)
    if app_store_domains.overlaps(db, {name}):
        raise SiteConflict("Author domain overlaps an app store domain.")
    wildcards = set(wildcard_keys(name, list(proper_suffixes(name))))
    # The namespace index contains primary names, current aliases, and
    # pending alias changes, including names on suspended sites.
    conflict = db.scalar(
        select(Site.domain)
        .join(SiteName)
        .where(
            ((SiteName.name == name) & SiteName.kind.in_(("name", "descendant")))
            | _indexed_names("wildcard", wildcards)
            | (
                (SiteName.kind == "wildcard")
                & SiteName.name.endswith("." + name, autoescape=True)
            )
        )
        .limit(1)
    )
    if conflict is not None:
        raise SiteConflict(
            f"Author domain overlaps an existing name on hosted site {conflict}."
        )


def set_domain_assignment(
    db: Session,
    *,
    settings: Settings,
    account_id: int,
    domain: str,
    approved: bool,
    user_id: int,
    ip: str,
) -> None:
    domain = _domain(domain)
    with write_transaction(db):
        account = accounts.get(db, account_id)
        assignment = db.get(SiteDomainAssignment, (account_id, domain))
        if approved:
            accounts.require_available(account)
            check_system_names({domain}, settings)
            if assignment is not None:
                return
            db.add(SiteDomainAssignment(account_id=account_id, domain=domain))
        else:
            if assignment is None:
                return
            db.delete(assignment)
        audit(
            db,
            "site.domain_assign" if approved else "site.domain_revoke",
            f"account:{account_id}",
            user_id=user_id,
            ip=ip,
            details={"domain": domain},
        )


def _require_domain_assignment(db: Session, account_id: int, domain: str) -> None:
    assigned = db.scalar(
        select(SiteDomainAssignment.domain).where(
            SiteDomainAssignment.account_id == account_id,
            SiteDomainAssignment.domain == domain,
        )
    )
    if assigned is None:
        raise SiteDomainUnassigned(
            "An administrator must approve this exact domain for the account."
        )


def primary_domain(value: str, settings: Settings) -> str:
    domain = _domain(value)
    try:
        # The agent permits ordinary ASCII labels with internal double hyphens.
        # A-labels still need IDNA validation, including their decoded form.
        for label in domain.split("."):
            if label.startswith("xn--"):
                idna_encode(label)
    except IDNAError:
        raise SiteValidationError("Invalid hosted domain.") from None
    check_system_names({domain}, settings)
    return domain


def check_primary_domain_available(
    db: Session, owner_id: int, domain: str, settings: Settings
) -> str:
    normalized = _domain(domain)
    _check_names(db, owner_id, normalized, [], settings)
    return normalized


def check_app_store_domain_available(
    db: Session, owner_id: int, domain: str, app: str, settings: Settings
) -> str:
    normalized = primary_domain(domain, settings)
    _check_names(db, owner_id, normalized, [], settings, installing_app=app)
    return normalized


def _check_names(
    db: Session,
    owner_id: int,
    domain: str,
    aliases: list[str],
    settings: Settings,
    *,
    account_id: int | None = None,
    site_id: int | None = None,
    retained_names: Sequence[str] = (),
    installing_app: str | None = None,
) -> None:
    names = {domain, *aliases}
    if len(names) != 1 + len(aliases):
        raise SiteValidationError("The domain and aliases must be distinct.")
    check_system_names(names, settings)
    introduced = names.difference(map(stored_name, retained_names))
    if introduced and app_store_domains.overlaps(
        db, introduced, installing_app=installing_app
    ):
        raise SiteConflict("Domain or alias overlaps an app store domain.")
    query = select(SiteName.name).limit(1)
    if site_id is not None:
        query = query.where(SiteName.site_id != site_id)

    if db.scalar(query.where(_indexed_names("name", names))) is not None:
        raise SiteConflict("Domain or alias is already in use.")

    suffixes: set[str] = set()
    wildcards: set[str] = set()
    for name in names:
        parts = list(proper_suffixes(name))
        suffixes.update(parts)
        wildcards.update(wildcard_keys(name, parts))
    if db.scalar(query.where(_indexed_names("wildcard", wildcards))) is not None:
        raise SiteConflict("Domain or alias is already covered by a hosted wildcard.")

    if (
        installing_app is not None
        and db.scalar(
            query.where(
                _indexed_names("name", suffixes)
                | _indexed_names("descendant", names)
                | (
                    (SiteName.kind == "wildcard")
                    & SiteName.name.endswith("." + domain, autoescape=True)
                )
            )
        )
        is not None
    ):
        raise SiteConflict("App store domain overlaps an existing hosted name.")

    # Two indexed ranges skip matches owned by this client, even when many
    # of their sites share the same suffix.
    for kind, keys in (("name", suffixes), ("descendant", names)):
        overlap = query.where(_indexed_names(kind, keys))
        if (
            db.scalar(overlap.where(SiteName.owner_user_id < owner_id)) is not None
            or db.scalar(overlap.where(SiteName.owner_user_id > owner_id)) is not None
        ):
            raise SiteConflict(
                "Domain or alias overlaps a different client's hosted name."
            )
    if account_id is not None:
        introduced_suffixes = {
            suffix for name in introduced for suffix in proper_suffixes(name)
        }
        if (
            db.scalar(
                query.join(Site).where(
                    SiteName.owner_user_id == owner_id,
                    Site.account_id != account_id,
                    _indexed_names("name", introduced_suffixes)
                    | _indexed_names("descendant", introduced),
                )
            )
            is not None
        ):
            raise SiteConflict(
                "Domain or alias overlaps another account's hosted name."
            )
    if dns.reserves_names(
        db,
        names,
        owner_id,
        account_id=account_id,
        site_id=site_id,
        retained_names=retained_names,
    ):
        raise SiteConflict(
            "Wait for DNS withdrawal before reusing this domain or alias."
        )


def _indexed_names(kind: str, names: set[str]) -> ColumnElement[bool]:
    # A single bound JSON array avoids SQLite's parameter limit on large lists.
    requested = func.json_each(json.dumps(list(names))).table_valued("value")
    return (SiteName.kind == kind) & SiteName.name.in_(select(requested.c.value))


def _next_id(db: Session) -> int:
    highest = db.scalar(
        select(
            func.max(
                SiteIdSequence.last_id,
                select(func.coalesce(func.max(Site.id), 0)).scalar_subquery(),
            )
        )
    )
    assert highest is not None
    if highest >= 2**63 - 1:
        raise SiteConflict("Site IDs have been exhausted.")
    db.execute(sql_update(SiteIdSequence).values(last_id=highest + 1))
    return highest + 1


def _require_no_pending(
    db: Session, account_id: int, site_id: int | None = None
) -> None:
    query = select(Site.id).where(
        Site.account_id == account_id, Site.pending_operation.is_not(None)
    )
    if site_id is not None:
        query = query.where(Site.id != site_id)
    if db.scalar(query.limit(1)) is not None:
        raise SiteConflict(
            "Retry or reconcile the account's pending site operation first."
        )


@contextmanager
def lock_site(
    db: Session, database_path: Path, site_id: int, *, owner_user_id: int | None = None
) -> Iterator[None]:
    with db.begin():
        query = select(Site.account_id).where(Site.id == site_id)
        if owner_user_id is not None:
            query = query.join(Account).where(Account.owner_user_id == owner_user_id)
        account_id = db.scalar(query)
        if account_id is None:
            raise SiteNotFound("Site not found.")
    with (
        hosted_config.lock(db, database_path),
        accounts.lock_existing(
            db, database_path, account_id, owner_user_id=owner_user_id
        ),
    ):
        yield


def _check_php_version(php_version: str) -> None:
    if len(php_version) > 255 or not _PHP_VERSION.fullmatch(php_version):
        raise SiteValidationError("PHP version must use major.minor format.")


def _require_creation_capacity(db: Session, account: Account) -> None:
    if not accounts.has_capacity(db, account.id, Site):
        raise SiteConflict("The account has reached its plan's site limit.")


def _php_for_account(
    db: Session,
    agent: AgentClient,
    account_id: int,
    owner_user_id: int | None,
    domain: str,
) -> tuple[str, bool]:
    with write_transaction(db):
        account = accounts.get(db, account_id, owner_user_id=owner_user_id)
        accounts.require_available(account)
        if owner_user_id is not None:
            _require_domain_assignment(db, account_id, domain)
        php = db.scalar(
            select(Site.php_version)
            .where(Site.account_id == account_id)
            .order_by(Site.id)
            .limit(1)
        )
        if php is not None:
            return php, False
        if account.status == "suspended":
            raise SiteConflict("Reactivate the account before creating a site.")
        if owner_user_id is not None:
            _require_creation_capacity(db, account)
            # PHP discovery itself uses the agent configuration lock.
            client_budgets.reserve(db, account_id, "sites")
        username = account.username
        plan = db.get_one(Plan, account.plan_id)
        restricted = (
            php_policy.restrictions(db, plan) is not None
            or plan.php_default_version is not None
        )
    if restricted:
        installed, default = asyncio.run(php_policy.installed(agent))
        with db.begin():
            versions = php_policy.for_plan(db, plan, installed)
        version = php_policy.default_for(plan, versions, default)
        if version is None:
            raise SiteValidationError(
                "No PHP version is available on this hosting plan."
            )
        return version, owner_user_id is not None
    result = asyncio.run(agent.call("site.php_pool", {"user": username}))
    pool_php = result.get("php") if isinstance(result, dict) else None
    if not isinstance(pool_php, str) or not _PHP_VERSION.fullmatch(pool_php):
        raise AgentProtocolError(
            "Agent did not report a valid account PHP-FPM version."
        )
    return pool_php, owner_user_id is not None


def _require_settled(pending: dict[str, JsonValue], boot_id: str) -> None:
    # Pending rows written before the cutoff was introduced survive upgrades.
    # Requests from the previous agent process cannot survive its replacement.
    if "dispatch" not in pending:
        return
    dispatch = pending["dispatch"]
    if (
        not isinstance(dispatch, dict)
        or not isinstance(cutoff := dispatch.get("deadline_ns"), int)
        or not isinstance(dispatch.get("boot_id"), str)
    ):
        raise SiteConflict("The previous site operation has invalid dispatch state.")
    if dispatch["boot_id"] == boot_id and monotonic_ns() < cutoff:
        raise SiteConflict(
            "The previous site operation may still be running. Retry shortly."
        )


def _record_operation(
    site: Site, pending: dict[str, JsonValue], agent: AgentClient
) -> tuple[dict[str, JsonValue] | None, int]:
    previous = site.pending_operation
    boot_id = _BOOT_ID.read_text().strip()
    if previous is not None:
        if {
            key: value
            for key, value in previous.items()
            if key not in ("dispatch", "dns_preflight")
        } != pending:
            raise SiteConflict(
                "Retry the site's pending operation with the same values or reconcile it first."
            )
        _require_settled(previous, boot_id)
    cutoff = monotonic_ns() + int(agent.timeout * 1_000_000_000)
    site.pending_operation = {
        **pending,
        "dispatch": {"boot_id": boot_id, "deadline_ns": cutoff},
    }
    if previous is not None and "dns_preflight" in previous:
        site.pending_operation = {
            **site.pending_operation,
            "dns_preflight": previous["dns_preflight"],
        }
    return previous, cutoff


def _confirmed_rejection(error: AgentError) -> bool:
    return error.before_dispatch or isinstance(
        error,
        (
            AgentNotFoundError,
            AgentConflictError,
            AgentValidationError,
            AgentConfigTestFailedError,
            AgentCommandFailedError,
        ),
    )


def _call(
    db: Session,
    agent: AgentClient,
    op: str,
    params: dict[str, JsonValue],
    site_id: int,
    *,
    previous: dict[str, JsonValue] | None,
    cutoff: int,
) -> JsonValue:
    try:
        return asyncio.run(
            agent.call(
                op,
                {**params, "dispatch_deadline_ns": cutoff},
                response_timeout=ISSUE_RESPONSE_TIMEOUT
                if op == "site.set_aliases"
                else None,
            )
        )
    except AgentError as error:
        if op == "site.delete" and isinstance(error, AgentNotFoundError):
            return {"deleted": True}
        if _confirmed_rejection(error):
            # Restore any earlier unresolved intent when this attempt is
            # known to have made no changes. Failed rollback is an internal error.
            with write_transaction(db):
                site = get(db, site_id)
                if op == "site.create" and previous is None:
                    db.delete(site)
                else:
                    if previous is None:
                        dns.retire_staged_zones(db, site)
                    site.pending_operation = previous
        if (
            isinstance(error, AgentValidationError)
            and error.message == "site request dispatch deadline has passed"
        ):
            raise AgentTimeoutError(error.message) from error
        raise


@dataclass(frozen=True)
class ImportedSite:
    domain: str
    aliases: list[str]
    tools: dict[str, JsonValue] | None
    protected_paths: list[str] | None
    hold_dns: bool


def reserve_cpanel_sites(
    db: Session,
    settings: Settings,
    account_id: int,
    import_id: int,
    php: str,
    entries: list[ImportedSite],
    actor_id: int,
    ip: str,
) -> None:
    """Reserve hosted names before publishing any files into their document roots."""
    with write_transaction(db):
        account = accounts.get(db, account_id)
        accounts.require_available(account)
        _require_plan_php(db, account, php)
        if account.status != "active":
            raise SiteConflict("Reactivate the account before importing sites.")
        entries_by_domain = {entry.domain: entry for entry in entries}
        current = list(db.scalars(select(Site).where(Site.account_id == account_id)))
        for site in current:
            if site.php_version != php:
                raise SiteConflict("Sites on this account share a PHP version.")
            if site.cpanel_import_id == import_id:
                entries_by_domain.pop(site.domain, None)
            elif site.pending_operation is not None:
                raise SiteConflict("Reconcile pending site changes before importing.")
        if not entries_by_domain:
            return
        plan = db.get_one(Plan, account.plan_id)
        if len(current) + len(entries_by_domain) > plan.max_sites:
            raise SiteConflict("The plan's site limit has been reached.")
        for entry in entries_by_domain.values():
            _check_names(
                db,
                account.owner_user_id,
                entry.domain,
                entry.aliases,
                settings,
                account_id=account.id,
            )
            db.add(
                Site(
                    id=_next_id(db),
                    account_id=account.id,
                    domain=entry.domain,
                    aliases=entry.aliases,
                    php_version=php,
                    cpanel_import_id=import_id,
                    dns_import_hold=sorted(
                        {stored_name(name) for name in (entry.domain, *entry.aliases)}
                    )
                    if entry.hold_dns
                    else None,
                    site_tools=entry.tools,
                    protected_paths=entry.protected_paths,
                    pending_operation={"action": "create", "request_id": uuid4().hex},
                )
            )
            db.flush()
        audit(
            db,
            "cpanel.sites_reserved",
            f"job:{import_id}",
            user_id=actor_id,
            ip=ip,
            details={"domains": list(entries_by_domain)},
        )


def create(
    db: Session,
    agent: AgentClient,
    *,
    database_path: Path,
    settings: Settings,
    account_id: int,
    domain: str,
    aliases: list[str],
    php_version: str | None,
    user_id: int | None,
    ip: str | None,
    owner_user_id: int | None = None,
    provision_plan_id: int | None = None,
    authorize_creation: Callable[[], None] | None = None,
    parent_site_id: int | None = None,
    cpanel_import_id: int | None = None,
) -> Site:
    domain = _domain(domain)
    aliases = [_domain(alias) for alias in aliases]
    if php_version is not None:
        _check_php_version(php_version)
    with (
        hosted_config.lock(db, database_path),
        accounts.lock_existing(
            db, database_path, account_id, owner_user_id=owner_user_id
        ),
    ):
        if owner_user_id is not None:
            license_restriction: LicenseRestricted | None = None
            with write_transaction(db):
                account = accounts.get(db, account_id, owner_user_id=owner_user_id)
                accounts.require_available(account)
                if parent_site_id is not None:
                    parent = db.scalar(
                        select(Site).where(
                            Site.id == parent_site_id, Site.account_id == account_id
                        )
                    )
                    if parent is None or parent.pending_operation is not None:
                        raise SiteNotFound("Parent site not found.")
                    if not domain.endswith("." + stored_name(parent.domain)):
                        raise SiteValidationError(
                            "Use a subdomain of the selected site."
                        )
                retained = None
                try:
                    if authorize_creation is not None:
                        authorize_creation()
                    _require_domain_assignment(db, account_id, domain)
                except (LicenseRestricted, SiteDomainUnassigned) as error:
                    # A verified receipt can settle the existing row even when
                    # a new site.create request is prohibited.
                    retained = db.scalar(
                        select(Site).where(
                            Site.account_id == account_id, Site.domain == domain
                        )
                    )
                    pending = (
                        retained.pending_operation if retained is not None else None
                    )
                    if (
                        retained is None
                        or pending is None
                        or pending.get("action") != "create"
                        or not isinstance(request_id := pending.get("request_id"), str)
                        or not request_id
                        or retained.aliases != aliases
                        or (
                            php_version is not None
                            and retained.php_version != php_version
                        )
                    ):
                        raise
                    _require_settled(pending, _BOOT_ID.read_text().strip())
                    if isinstance(error, LicenseRestricted):
                        license_restriction = error
                    client_budgets.reserve(db, account_id, "sites")
                    audit(
                        db,
                        "site.inspect_requested",
                        f"site:{retained.id}",
                        user_id=user_id,
                        ip=ip,
                        details={"domain": domain},
                        dispatch=True,
                    )
                    username = account.username
            if retained is not None:
                observed = _inspect_site(agent, username, domain)
                with write_transaction(db):
                    assert retained.pending_operation is not None
                    if not _observed_outcome(
                        retained, retained.pending_operation, observed
                    ):
                        if license_restriction is not None:
                            raise license_restriction
                        raise SiteDomainUnassigned(
                            "The domain assignment was revoked before creation completed."
                        )
                    retained.pending_operation = None
                    audit(
                        db,
                        "site.create",
                        f"site:{retained.id}",
                        user_id=user_id,
                        ip=ip,
                        details={"domain": domain, "receipt_only": True},
                    )
                    return retained
        reserved = False
        initial_tools = None
        if php_version is None:
            php_version, reserved = _php_for_account(
                db, agent, account_id, owner_user_id, domain
            )
        with write_transaction(db):
            account = accounts.get(db, account_id, owner_user_id=owner_user_id)
            accounts.require_available(account)
            if owner_user_id is not None:
                for name in (domain, *aliases):
                    _require_domain_assignment(db, account_id, name)
            site = db.scalar(
                select(Site)
                .where(Site.domain == domain)
                .execution_options(populate_existing=True)
            )
            matching_site = (
                site is not None
                and site.account_id == account_id
                and site.aliases == aliases
                and site.php_version == php_version
            )
            if (
                cpanel_import_id is not None
                and site is not None
                and site.cpanel_import_id != cpanel_import_id
            ):
                raise SiteConflict("A different site already uses the imported domain.")
            pending = site.pending_operation if site is not None else None
            retrying = (
                matching_site
                and pending is not None
                and pending.get("action") == "create"
            )
            if provision_plan_id is not None:
                plan = db.get(Plan, account.plan_id, populate_existing=True)
                if plan is None or plan.id != provision_plan_id:
                    raise SiteConflict("The account plan changed during provisioning.")
                if account.status == "suspended":
                    raise SiteConflict("Reactivate the account before provisioning.")
                if matching_site and pending is None:
                    assert site is not None
                    return site
                site_count = (
                    select(func.count())
                    .select_from(Site)
                    .where(Site.account_id == account_id)
                )
                if retrying:
                    assert site is not None
                    site_count = site_count.where(Site.id != site.id)
                if db.scalars(site_count).one() >= plan.max_sites:
                    raise SiteConflict("The plan's site limit has been reached.")
            username = account.username
            if owner_user_id is not None or provision_plan_id is not None:
                _require_plan_php(db, account, php_version)
            if retrying:
                assert site is not None and pending is not None
                request_id = pending["request_id"]
                site_id = site.id
                if (
                    site.cpanel_import_id is not None
                    and cpanel_import_id != site.cpanel_import_id
                ):
                    raise SiteConflict("Resume creation from the cPanel import.")
                if cpanel_import_id is not None:
                    initial_tools = site.site_tools
            else:
                if cpanel_import_id is not None:
                    raise SiteConflict(
                        "The reserved cPanel site changed during import."
                    )
                _require_no_pending(db, account_id)
                if account.status == "suspended":
                    raise SiteConflict("Reactivate the account before creating a site.")
                if owner_user_id is not None:
                    _require_creation_capacity(db, account)
                _check_names(
                    db,
                    account.owner_user_id,
                    domain,
                    aliases,
                    settings,
                    account_id=account.id,
                )
                other_php = db.scalar(
                    select(Site.id)
                    .where(
                        Site.account_id == account_id, Site.php_version != php_version
                    )
                    .limit(1)
                )
                if other_php is not None:
                    raise SiteConflict("Sites on this account share a PHP version.")
                site_id = _next_id(db)
                request_id = uuid4().hex
                site = Site(
                    id=site_id,
                    account_id=account_id,
                    domain=domain,
                    aliases=aliases,
                    php_version=php_version,
                )
                db.add(site)
            previous, cutoff = _record_operation(
                site, {"action": "create", "request_id": request_id}, agent
            )
            if owner_user_id is not None and not reserved:
                client_budgets.reserve(db, account_id, "sites")
            target = f"site:{site_id}"
            details: dict[str, object] = {
                "account_id": account_id,
                "domain": domain,
                "aliases": aliases,
                "php_version": php_version,
            }
            audit(
                db,
                "site.create_requested",
                target,
                user_id=user_id,
                ip=ip,
                details=details,
                dispatch=True,
            )

        params: dict[str, JsonValue] = {
            "user": username,
            "domain": domain,
            "aliases": list(aliases),
            "php": php_version,
            "request_id": request_id,
        }
        if initial_tools is not None:
            params["initial_tools"] = initial_tools
        if owner_user_id is not None:
            params["graceful_php"] = True
        result = _call(
            db,
            agent,
            "site.create",
            params,
            site_id,
            previous=previous,
            cutoff=cutoff,
        )
        if (
            not isinstance(result, dict)
            or not isinstance(result.get("docroot"), str)
            or not result["docroot"]
        ):
            raise AgentProtocolError("Agent did not confirm site creation.")
        with write_transaction(db):
            site = get(db, site_id)
            site.pending_operation = None
            audit(db, "site.create", target, user_id=user_id, ip=ip, details=details)
            return site


def delete(
    db: Session,
    agent: AgentClient,
    site_id: int,
    *,
    database_path: Path,
    user_id: int | None,
    ip: str | None,
    owner_user_id: int | None = None,
) -> None:
    op = "site.delete"
    target = f"site:{site_id}"
    with lock_site(db, database_path, site_id, owner_user_id=owner_user_id):
        with write_transaction(db):
            site = get(db, site_id)
            account = accounts.get(db, site.account_id, owner_user_id=owner_user_id)
            accounts.require_available(account)
            _require_no_pending(db, account.id, site_id)
            if mail.blocks_site_deletion(db, site.id):
                raise SiteConflict(
                    "Apply empty mail settings before deleting this site."
                )
            if appinstall.pending_for_site(db, account.id, site_id):
                raise SiteConflict(
                    "Wait for the app installation to finish before deleting this site."
                )
            _require_dns_settled(db, (site.domain, *site.aliases, *site.pointers))
            pending: dict[str, JsonValue] = {"action": "delete"}
            previous, cutoff = _record_operation(site, pending, agent)
            params: dict[str, JsonValue] = {
                "user": account.username,
                "domain": site.domain,
            }
            if owner_user_id is not None:
                client_budgets.reserve(db, account.id, "sites")
                params["graceful_php"] = True
            audit(
                db,
                f"{op}_requested",
                target,
                user_id=user_id,
                ip=ip,
                details=dict(params),
                dispatch=True,
            )

        result = _call(db, agent, op, params, site_id, previous=previous, cutoff=cutoff)
        if not isinstance(result, dict) or result.get("deleted") is not True:
            raise AgentProtocolError("Agent did not confirm site deletion.")
        with write_transaction(db):
            _delete_site(db, get(db, site_id))
            audit(db, op, target, user_id=user_id, ip=ip, details=dict(params))


def _delete_site(db: Session, site: Site) -> None:
    for staging in db.scalars(
        select(Site).where(
            Site.account_id == site.account_id,
            Site.staging_copy["live_site_id"].as_integer() == site.id,
        )
    ):
        staging.staging_copy = None
    db.execute(sql_delete(Certificate).where(Certificate.site_id == site.id))
    db.delete(site)


def _require_dns_settled(db: Session, names: Sequence[str]) -> None:
    # Claim and intent recording share the SQLite write lock. After the cutoff
    # the agent rejects delayed dispatches, and its config lock orders any RPC
    # already applying before the site operation.
    if dns.publication_in_flight(db, names):
        raise SiteConflict("A DNS change may still be applying. Retry shortly.")


def _require_plan_php(db: Session, account: Account, version: str) -> None:
    try:
        php_policy.require_allowed(db, account, version)
    except php_policy.PhpPolicyError as exc:
        raise SiteValidationError(str(exc)) from exc


def set_php(
    db: Session,
    agent: AgentClient,
    site_id: int,
    *,
    database_path: Path,
    php_version: str,
    user_id: int,
    ip: str,
    owner_user_id: int | None = None,
) -> Site:
    _check_php_version(php_version)
    return _edit(
        db,
        agent,
        site_id,
        database_path=database_path,
        value=php_version,
        user_id=user_id,
        ip=ip,
        owner_user_id=owner_user_id,
    )


def set_aliases(
    db: Session,
    agent: AgentClient,
    site_id: int,
    *,
    database_path: Path,
    settings: Settings,
    aliases: list[str],
    user_id: int,
    ip: str,
    pointers: list[str] | None = None,
    owner_user_id: int | None = None,
    authorize_creation: Callable[[], None] | None = None,
) -> Site:
    return _edit(
        db,
        agent,
        site_id,
        database_path=database_path,
        value=[_domain(alias) for alias in aliases],
        pointers=[_domain(pointer) for pointer in pointers]
        if pointers is not None
        else None,
        settings=settings,
        user_id=user_id,
        ip=ip,
        owner_user_id=owner_user_id,
        authorize_creation=authorize_creation,
    )


def _check_attachment_limit(
    db: Session, account: Account, site_id: int, new_site_count: int
) -> None:
    limit = db.scalar(
        select(Plan.max_domain_attachments).where(Plan.id == account.plan_id)
    )
    other_count = db.scalar(
        select(
            func.coalesce(
                func.sum(
                    func.json_array_length(Site.aliases)
                    + func.json_array_length(Site.pointers)
                ),
                0,
            )
        ).where(Site.account_id == account.id, Site.id != site_id)
    )
    assert limit is not None and other_count is not None
    if other_count + new_site_count > limit:
        raise SiteConflict(
            "The plan's combined alias and parked domain limit has been reached."
        )


def _edit(
    db: Session,
    agent: AgentClient,
    site_id: int,
    *,
    database_path: Path,
    value: str | list[str],
    user_id: int,
    ip: str,
    settings: Settings | None = None,
    owner_user_id: int | None = None,
    pointers: list[str] | None = None,
    authorize_creation: Callable[[], None] | None = None,
) -> Site:
    key = "php" if isinstance(value, str) else "aliases"
    action = f"set_{key}"
    op = f"site.{action}"
    agent_value: JsonValue = value if isinstance(value, str) else list(value)
    changes: dict[str, JsonValue] = {key: agent_value}
    if pointers is not None:
        changes["pointers"] = list(pointers)
    target = f"site:{site_id}"
    domain_order = None
    staged: list[str] = []
    with lock_site(db, database_path, site_id, owner_user_id=owner_user_id):
        with write_transaction(db):
            site = get(db, site_id)
            account = accounts.get(db, site.account_id, owner_user_id=owner_user_id)
            accounts.require_available(account)
            account_id = account.id
            _require_no_pending(db, account_id, site_id)
            params: dict[str, JsonValue] = {
                "user": account.username,
                "domain": site.domain,
                **changes,
            }
            if isinstance(value, list):
                assert settings is not None
                desired_names = [
                    *value,
                    *(site.pointers if pointers is None else pointers),
                ]
                current_names = [*site.aliases, *site.pointers]
                current_name_set = set(map(stored_name, current_names))
                desired_name_set = set(desired_names)
                current_pointers = set(map(stored_name, site.pointers))
                desired_pointers = (
                    current_pointers if pointers is None else set(pointers)
                )
                added = desired_name_set - current_name_set
                _check_names(
                    db,
                    account.owner_user_id,
                    _domain(site.domain),
                    desired_names,
                    settings,
                    account_id=account.id,
                    site_id=site_id,
                    retained_names=(
                        site.domain,
                        *current_names,
                        *dns.staged_zones(site),
                    ),
                )
                _require_dns_settled(
                    db,
                    [
                        name
                        for name in current_names
                        if stored_name(name) not in desired_names
                    ],
                )
                if owner_user_id is not None:
                    if account.status == "suspended":
                        raise SiteConflict(
                            "Reactivate the account before changing domain names."
                        )
                    if added:
                        if authorize_creation is not None:
                            authorize_creation()
                        for name in sorted(added):
                            _require_domain_assignment(db, account.id, name)
                        _check_attachment_limit(
                            db, account, site.id, len(desired_names)
                        )
                    client_budgets.reserve(db, account_id, "sites")
                    if site.ssl_enabled and added:
                        domain_order = reserve_client_domain_order(
                            db, user_id, site_id, ip
                        )
                    # The agent checks live TLS state and rejects edits that
                    # require an order when reissuance is disabled.
                    params["allow_reissue"] = domain_order is not None
                elif desired_pointers - current_pointers:
                    raise SiteValidationError(
                        "The admin editor can only remove parked domains."
                    )
                elif desired_name_set < current_name_set:
                    params["allow_reissue"] = False
            previous, cutoff = _record_operation(
                site, {"action": action, **changes}, agent
            )
            if domain_order is not None:
                assert settings is not None
                try:
                    staged = dns.stage_parked_zones(
                        db, settings, site, account, desired_pointers - current_name_set
                    )
                except dns.DnsUnavailable as error:
                    raise SiteConflict(str(error)) from error
                if staged:
                    site.pending_operation = {
                        **(site.pending_operation or {}),
                        "dns_preflight": list(staged),
                    }
            if owner_user_id is not None and isinstance(value, str):
                _require_plan_php(db, account, value)
                if account.status == "suspended":
                    raise SiteConflict("Reactivate the account before changing PHP.")
                client_budgets.reserve(db, account_id, "php")
                params["graceful_php"] = True
            audit(
                db,
                f"{op}_requested",
                target,
                user_id=user_id,
                ip=ip,
                details=dict(params),
                dispatch=True,
            )

        settled = False
        try:
            if staged:
                assert settings is not None
                engine = db.get_bind()
                assert isinstance(engine, Engine)
                try:
                    dns.publish_staged(engine, agent, settings, staged)
                except (AgentError, ValueError) as error:
                    # No site RPC has started. An uncertain DNS apply keeps its
                    # lease and name reservation until verified withdrawal.
                    with write_transaction(db):
                        site = get(db, site_id)
                        if previous is None:
                            dns.retire_staged_zones(db, site)
                        site.pending_operation = previous
                    settled = True
                    raise AgentCommandFailedError(
                        "Unable to publish DNS for the parked domain."
                    ) from error
                with write_transaction(db):
                    site = get(db, site_id)
                    cutoff = monotonic_ns() + int(agent.timeout * 1_000_000_000)
                    site.pending_operation = {
                        **(site.pending_operation or {}),
                        "dispatch": {
                            "boot_id": _BOOT_ID.read_text().strip(),
                            "deadline_ns": cutoff,
                        },
                    }
            result = _call(
                db, agent, op, params, site_id, previous=previous, cutoff=cutoff
            )
            settled = True
        except AgentError as error:
            settled = settled or _confirmed_rejection(error)
            raise
        finally:
            if domain_order is not None and settled:
                finish_client_domain_order(db, domain_order, user_id, ip)
        if not isinstance(result, dict) or any(
            result.get(k) != v for k, v in changes.items()
        ):
            raise AgentProtocolError("Agent did not confirm the site change.")
        expiry = (
            parse_timestamp(result, "expires_at") if "expires_at" in result else None
        )
        with write_transaction(db):
            site = get(db, site_id)
            _apply_edit(db, site, value)
            if pointers is not None:
                site.pointers = pointers
            if (
                expiry is not None
                and (tls_target := find_target(db, site_id)) is not None
            ):
                record_outcome(db, tls_target, expiry, None)
            site.pending_operation = None
            audit(db, op, target, user_id=user_id, ip=ip, details=dict(params))
            return site


def _apply_edit(db: Session, site: Site, value: str | list[str]) -> None:
    if isinstance(value, str):
        db.execute(
            sql_update(Site)
            .where(Site.account_id == site.account_id)
            .values(php_version=value)
        )
    else:
        site.aliases = value


def configure_page_cache(
    db: Session,
    agent: AgentClient,
    database_path: Path,
    site_id: int,
    *,
    enabled: bool,
    wordpress: bool,
    user_id: int,
    owner_user_id: int | None,
    ip: str,
) -> None:
    with lock_site(db, database_path, site_id, owner_user_id=owner_user_id):
        with write_transaction(db):
            site = get(db, site_id)
            account = accounts.get(db, site.account_id, owner_user_id=owner_user_id)
            accounts.require_available(account)
            if account.status != "active":
                raise SiteConflict(
                    "Reactivate the account before changing its page cache."
                )
            _require_no_pending(db, account.id, site_id)
            if owner_user_id is not None:
                client_budgets.reserve(db, account.id, "page_cache")
            site.page_cache_enabled = enabled
            site.page_cache_wordpress = wordpress
            site.page_cache_pending = True
            site.page_cache_token_id = (
                (site.page_cache_token_id or uuid4().hex) if enabled else None
            )
            audit(
                db,
                "site.configure_page_cache",
                f"site:{site_id}",
                user_id=user_id,
                ip=ip,
                details={"enabled": enabled, "wordpress": wordpress},
                dispatch=True,
            )
        _apply_desired_page_cache(db, agent, site_id)


def _apply_desired_page_cache(db: Session, agent: AgentClient, site_id: int) -> None:
    with db.begin():
        site = get(db, site_id)
        account = accounts.get(db, site.account_id)
        if account.deletion_pending or site.pending_operation is not None:
            return
        size_mb = (
            page_cache_capacity(db.get_one(Plan, account.plan_id).disk_mb)
            if site.page_cache_enabled
            else 0
        )
        params: dict[str, JsonValue] = {
            "user": account.username,
            "domain": site.domain,
            "size_mb": size_mb,
            "wordpress": bool(size_mb) and site.page_cache_wordpress,
            "dispatch_deadline_ns": monotonic_ns() + int(agent.timeout * 1_000_000_000),
        }

    error_message = None
    try:
        result = asyncio.run(agent.call("site.configure_page_cache", params))
        if not isinstance(result, dict) or result.get("size_mb") != size_mb:
            raise AgentProtocolError("Agent did not confirm the page cache change.")
    except AgentError as error:
        log.warning(
            "Page cache reconciliation failed for site %s", site_id, exc_info=True
        )
        error_message = (
            error.message
            if isinstance(error, AgentConflictError)
            else "Could not apply page cache settings. The panel will retry."
        )

    with write_transaction(db):
        site = get(db, site_id)
        site.page_cache_pending = error_message is not None
        site.page_cache_error = error_message


def page_cache_capacity(disk_mb: int) -> int:
    return max(1, min(256, disk_mb // 20))


def reconcile(
    db: Session,
    agent: AgentClient,
    site_id: int,
    *,
    database_path: Path,
    user_id: int,
    ip: str,
) -> Site | None:
    with lock_site(db, database_path, site_id):
        with db.begin():
            site = get(db, site_id)
            pending = site.pending_operation
            if pending is None:
                return site
            account = accounts.get(db, site.account_id)
            accounts.require_available(account)
            _require_settled(pending, _BOOT_ID.read_text().strip())
            params: dict[str, JsonValue] = {
                "user": account.username,
                "domain": site.domain,
            }

        observed = _inspect_site(agent, account.username, site.domain)

        with write_transaction(db):
            site = get(db, site_id)
            action = pending["action"]
            applied = _observed_outcome(site, pending, observed)
            audit(
                db,
                "site.reconcile",
                f"site:{site_id}",
                user_id=user_id,
                ip=ip,
                details={**params, "action": action, "applied": applied},
            )
            if action == "create" and not applied and site.cpanel_import_id is not None:
                raise SiteConflict(
                    "Resume the cPanel import to complete site creation."
                )
            if (action == "create" and not applied) or (action == "delete" and applied):
                _delete_site(db, site)
                return None
            if applied and observed is not None:
                if action == "set_php":
                    _apply_edit(db, site, observed.php)
                elif action == "set_aliases":
                    _apply_edit(db, site, observed.aliases)
                    site.pointers = observed.pointers
                    if (
                        observed.expires_at is not None
                        and (tls_target := find_target(db, site_id)) is not None
                    ):
                        expiry = parse_timestamp(
                            {"expires_at": observed.expires_at}, "expires_at"
                        )
                        record_outcome(db, tls_target, expiry, None)
            if not applied:
                dns.retire_staged_zones(db, site)
            site.pending_operation = None
            return site


def _inspect_site(agent: AgentClient, user: str, domain: str) -> _AgentSite | None:
    result = asyncio.run(agent.call("site.inspect", {"user": user, "domain": domain}))
    try:
        return _SiteInspection.model_validate(result).site
    except ValidationError:
        raise AgentProtocolError(
            "Agent did not return the site's configuration."
        ) from None


def _observed_outcome(
    site: Site, pending: dict[str, JsonValue], observed: _AgentSite | None
) -> bool:
    action = pending["action"]
    if observed is None:
        if action in ("create", "delete"):
            return action == "delete"
    else:
        before_matches = _matches_configuration(
            observed, aliases=site.aliases, pointers=site.pointers, php=site.php_version
        )
        if action == "create":
            if before_matches and observed.request_id == pending["request_id"]:
                return True
        else:
            if action == "set_php" and _matches_configuration(
                observed,
                aliases=site.aliases,
                pointers=site.pointers,
                php=pending["php"],
            ):
                return True
            if action == "set_aliases" and _matches_configuration(
                observed,
                aliases=pending["aliases"],
                pointers=pending.get("pointers", site.pointers),
                php=site.php_version,
            ):
                return True
            if before_matches and action in ("delete", "set_php", "set_aliases"):
                return False
    raise SiteConflict(
        "The agent configuration does not match the pending site operation."
    )


def _matches_configuration(
    observed: _AgentSite, *, aliases: object, pointers: object, php: object
) -> bool:
    return (
        observed.php == php
        and _names_match(aliases, observed.aliases)
        and _names_match(pointers, observed.pointers)
    )


def _names_match(expected_names: object, observed: list[str]) -> bool:
    if not isinstance(expected_names, list) or len(expected_names) != len(observed):
        return False
    try:
        # Legacy nginx names such as wildcards can also match literally.
        return all(
            isinstance(expected, str)
            and (expected == reported or domain_key(expected) == domain_key(reported))
            for expected, reported in zip(expected_names, observed, strict=True)
        )
    except (IDNAError, ValueError):
        return False
