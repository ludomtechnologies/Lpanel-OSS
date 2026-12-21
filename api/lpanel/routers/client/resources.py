from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from typing import Annotated, Literal, cast

from fastapi import APIRouter, HTTPException, Query, Request, Response
from pydantic import BaseModel, ConfigDict, Field, computed_field
from sqlalchemy import select

from lpanel.models import (
    Account,
    Certificate,
    Database,
    DatabaseEngine,
    Job,
    Plan,
    Site,
)
from lpanel.routers.account_errors import account_errors
from lpanel.routers.admin.accounts import AccountId, ReferenceId
from lpanel.routers.admin.databases import DatabaseId, database_errors
from lpanel.routers.admin.sites import SiteId, SitePhp, site_errors
from lpanel.routers.dependencies import (
    Agent,
    Client,
    DatabasePath,
    Db,
    LicenseRestrictionResponse,
    client_ip,
    get_license,
    get_settings,
    require_license_active,
)
from lpanel.services import (
    accounts,
    appinstall,
    database_quota,
    databases,
    domain_connection,
    hosting_quota,
    php_policy,
    php_versions,
    phpmyadmin,
    postgresql,
    remote_mysql,
    resource_usage,
    site_copy,
    sites,
    ssl,
)
from lpanel.services.client_budgets import RateLimited
from lpanel.services.database_quota import DatabaseQuotaView
from lpanel.services.hosting_quota import QuotaView as HostingQuotaView

router = APIRouter()
RATE_LIMITED = {"description": "Operation limit reached. See Retry-After."}


@router.get("/accounts/{id}/resource-usage")
async def account_resource_usage(
    id: AccountId, db: Db, agent: Agent, user: Client
) -> resource_usage.ResourceUsage:
    try:
        return await resource_usage.report(db, agent, id, user.id)
    except accounts.AccountNotFound as error:
        raise HTTPException(404, str(error)) from None


@router.get("/sites/php-versions")
async def site_php_versions(
    agent: Agent,
    db: Db,
    user: Client,
    account_id: Annotated[int, Query(ge=1, le=2**63 - 1)] | None = None,
) -> php_versions.SitePhpVersions:
    catalog = await php_versions.site_versions(agent)
    with db.begin(), account_errors():
        if account_id is not None:
            account = accounts.get(db, account_id, owner_user_id=user.id)
            plan = db.get_one(Plan, account.plan_id)
            versions = php_policy.for_plan(db, plan, catalog.versions)
            return php_versions.SitePhpVersions(
                versions=versions,
                default_version=php_policy.default_for(
                    plan, versions, catalog.default_version
                ),
            )
        plans = php_policy.plans_for_owner(db, user.id)
        if not plans:
            return php_versions.SitePhpVersions(versions=[], default_version=None)
        eligible = catalog.versions
        for plan in plans:
            eligible = php_policy.for_plan(db, plan, eligible)
        default = (
            php_policy.default_for(plans[0], eligible, catalog.default_version)
            if len(plans) == 1
            else catalog.default_version
            if catalog.default_version in eligible
            else None
        )
        return php_versions.SitePhpVersions(versions=eligible, default_version=default)


@contextmanager
def client_budget_errors() -> Iterator[None]:
    try:
        yield
    except RateLimited as error:
        raise HTTPException(
            429, str(error), headers={"Retry-After": str(error.retry_after)}
        ) from None


class ClientPlanLimits(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    slug: str
    name: str
    disk_mb: int
    bandwidth_gb: int
    max_sites: int
    max_domain_attachments: int
    max_databases: int


class ClientAccountView(BaseModel):
    id: int
    id_exact: str | None = Field(
        default=None,
        exclude_if=lambda value: value is None,
        description="Exact decimal ID when it exceeds JavaScript's safe integer range.",
    )
    username: str
    status: Literal["active", "suspended", "deleting"]
    plan: ClientPlanLimits
    site_count: int
    database_count: int
    disk_used_mb: float | None = None
    bandwidth_used_gb: float | None = None
    database_quota: DatabaseQuotaView | None = None
    hosting_quota: HostingQuotaView | None = None


class ClientSslJob(BaseModel):
    id: str
    pending: bool


SiteAction = Literal[
    "create", "delete", "set_php", "set_aliases", "configure_page_cache"
]


class SiteView(BaseModel):
    id: int
    account_id: int
    domain: str
    aliases: list[str]
    pointers: list[str]
    php_version: str
    ssl_enabled: bool
    pending_action: SiteAction | None
    certificate_expires_at: datetime | None
    ssl_job: ClientSslJob | None = None
    ssl_issue_pending: bool = False
    app_install_job_id: str | None = None
    staging_for_site_id: int | None = None
    staging_push_parts: list[site_copy.Parts] = Field(default_factory=list)

    @computed_field
    def ssl_pending(self) -> bool:
        return self.ssl_issue_pending

    @classmethod
    def from_site(
        cls,
        site: Site,
        expires_at: datetime | None = None,
        ssl_job: Job | None = None,
        issue_pending: bool = False,
        app_install_job_id: int | None = None,
    ) -> "SiteView":
        client_issue_pending = (
            ssl_job is not None and ssl_job.status in ssl.PENDING_STATUSES
        )
        association = (
            site_copy.StagingCopy.model_validate(site.staging_copy)
            if site.staging_copy
            else None
        )
        return cls(
            id=site.id,
            account_id=site.account_id,
            staging_push_parts=(
                association.push_parts
                or (["both", "database"] if association.databases else [])
                if association is not None
                else []
            ),
            staging_for_site_id=cast(
                int | None, (site.staging_copy or {}).get("live_site_id")
            ),
            domain=site.domain,
            aliases=site.aliases,
            pointers=site.pointers,
            php_version=site.php_version,
            ssl_enabled=site.ssl_enabled,
            pending_action=cast(SiteAction | None, site.pending_action),
            certificate_expires_at=expires_at.replace(tzinfo=UTC)
            if expires_at
            else None,
            ssl_job=ClientSslJob(id=str(ssl_job.id), pending=client_issue_pending)
            if ssl_job is not None
            else None,
            ssl_issue_pending=issue_pending,
            app_install_job_id=str(app_install_job_id)
            if app_install_job_id is not None
            else None,
        )


class ClientDatabaseView(BaseModel):
    engine: DatabaseEngine
    id: int
    id_exact: str | None = Field(
        default=None,
        exclude_if=lambda value: value is None,
        description="Exact decimal ID when it exceeds JavaScript's safe integer range.",
    )
    account_id: int
    name: str
    db_user: str
    account_username: str
    phpmyadmin_available: bool
    pending_action: databases.PendingAction | None
    password_reset_required: bool


class ClientSiteCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    account_id: ReferenceId
    domain: str
    parent_site_id: ReferenceId | None = None
    php_version: php_policy.PhpVersion | None = None


AttachmentDomain = Annotated[str, Field(min_length=1, max_length=253)]


class ClientSiteDomains(BaseModel):
    model_config = ConfigDict(extra="forbid")

    aliases: list[AttachmentDomain] = Field(max_length=50)
    pointers: list[AttachmentDomain] = Field(max_length=50)


class ClientDatabaseCreate(BaseModel):
    engine: DatabaseEngine = "mariadb"

    model_config = ConfigDict(extra="forbid")

    account_id: ReferenceId
    name: str = Field(max_length=64)
    db_user: str = Field(max_length=64)


class DatabaseCredential(BaseModel):
    password: str


class ClientQueuedJob(BaseModel):
    job_id: str


@router.get("/accounts")
def list_accounts(user: Client, db: Db) -> list[ClientAccountView]:
    rows = db.execute(
        select(
            Account,
            Plan,
            accounts.resource_count(Site),
            accounts.resource_count(Database),
        )
        .join(Plan)
        .where(Account.owner_user_id == user.id)
        .order_by(Account.id)
    )
    views = []
    for account, plan, site_count, database_count in rows:
        quota = (
            DatabaseQuotaView.model_validate(account.database_quota)
            if account.database_quota is not None
            else None
        )
        disk_used_mb = (
            (quota.database_bytes + quota.file_bytes) / 2**20
            if quota and quota.database_complete and quota.file_bytes is not None
            else None
        )
        hosting = (
            hosting_quota.QuotaView.model_validate(account.hosting_quota)
            if account.hosting_quota is not None
            else None
        )
        views.append(
            ClientAccountView.model_validate(
                {
                    "id": account.id,
                    "id_exact": str(account.id) if account.id >= 2**53 else None,
                    "username": account.username,
                    "status": account.lifecycle_status,
                    "plan": plan,
                    "site_count": site_count,
                    "database_count": database_count,
                    "database_quota": quota,
                    "disk_used_mb": disk_used_mb,
                    "bandwidth_used_gb": hosting_quota.current_bandwidth(hosting),
                    "hosting_quota": hosting,
                }
            )
        )
    return views


@router.post("/accounts/{id}/database-quota/refresh", responses={429: RATE_LIMITED})
def refresh_database_quota(
    id: AccountId,
    request: Request,
    user: Client,
    db: Db,
    agent: Agent,
    database_path: DatabasePath,
) -> database_quota.DatabaseQuotaView:
    with account_errors(), client_budget_errors():
        return database_quota.refresh(
            db,
            agent,
            database_path,
            id,
            admin_email=get_settings(request).admin_email,
            owner_user_id=user.id,
            user_id=user.id,
            ip=client_ip(request),
        )


@router.get("/accounts/{id}/retained-app-files")
def retained_app_files(
    id: AccountId, user: Client, db: Db, agent: Agent, database_path: DatabasePath
) -> list[appinstall.RetainedTree]:
    with account_errors():
        return appinstall.list_retained(db, agent, database_path, id, user.id)


@router.delete("/accounts/{id}/retained-app-files/{tree_id}", status_code=204)
def delete_retained_app_files(
    id: AccountId,
    tree_id: appinstall.RetainedTreeId,
    request: Request,
    user: Client,
    db: Db,
    agent: Agent,
    database_path: DatabasePath,
) -> Response:
    with account_errors():
        appinstall.delete_retained(
            db, agent, database_path, id, user.id, client_ip(request), tree_id
        )
    return Response(status_code=204)


@router.get("/sites")
def list_sites(user: Client, db: Db) -> list[SiteView]:
    rows = db.execute(
        select(
            Site,
            Certificate.expires_at,
            Job,
            ssl.pending_issue(),
            appinstall.latest_job_id(),
        )
        .select_from(Site)
        .join(Account, Account.id == Site.account_id)
        .outerjoin(Certificate)
        .outerjoin(Job, Job.id == ssl.latest_client_job())
        .where(Account.owner_user_id == user.id)
        .order_by(Site.id)
    )
    return [
        SiteView.from_site(site, expires_at, job, issue_pending, install_id)
        for site, expires_at, job, issue_pending, install_id in rows
    ]


@router.get("/sites/{id}/domain-connection")
async def check_domain_connection(
    id: SiteId, request: Request, user: Client, db: Db
) -> domain_connection.DomainConnection:
    row = db.execute(
        select(Site.domain, Account.dedicated_ip)
        .join(Account, Account.id == Site.account_id)
        .where(Site.id == id, Account.owner_user_id == user.id)
    ).one_or_none()
    if row is None:
        raise HTTPException(404, "Site not found.")
    domain, dedicated_ip = row
    owner_id = user.id
    db.rollback()
    return await domain_connection.check(
        owner_id, domain, dedicated_ip or get_settings(request).public_ip
    )


@router.get("/databases/postgresql")
async def postgresql_status(user: Client, agent: Agent) -> postgresql.PostgresqlStatus:
    with database_errors():
        return await postgresql.status(agent)


@router.get("/databases")
def list_databases(user: Client, db: Db) -> list[ClientDatabaseView]:
    available = phpmyadmin.installed()
    rows = db.execute(
        select(Database, Account)
        .join(Account)
        .where(Account.owner_user_id == user.id, ~databases.cpanel_import_reserved())
        .order_by(Database.id)
    )
    return [
        ClientDatabaseView(
            id=database.id,
            id_exact=str(database.id) if database.id >= 2**53 else None,
            account_id=account.id,
            name=database.name,
            db_user=database.db_user,
            engine=database.engine,
            account_username=account.username,
            pending_action=cast(
                databases.PendingAction | None, database.pending_action
            ),
            password_reset_required=database.password_reset_required,
            phpmyadmin_available=(
                available
                and database.engine == "mariadb"
                and account.status == "active"
                and not account.deletion_pending
                and database.pending_operation is None
            ),
        )
        for database, account in rows
    ]


def require_owned_account(db: Db, account_id: int, owner_user_id: int) -> None:
    # Respond with 404 for foreign accounts even when provisioning is restricted.
    with db.begin():
        accounts.get(db, account_id, owner_user_id=owner_user_id)


@router.post(
    "/sites",
    status_code=201,
    responses={
        402: {"model": LicenseRestrictionResponse},
        403: {"description": "An administrator must approve the exact domain."},
        429: RATE_LIMITED,
    },
)
def create_site(
    data: ClientSiteCreate,
    request: Request,
    user: Client,
    db: Db,
    agent: Agent,
    database_path: DatabasePath,
) -> SiteView:
    with site_errors(), client_budget_errors():
        require_owned_account(db, data.account_id, user.id)
        site = sites.create(
            db,
            agent,
            database_path=database_path,
            settings=get_settings(request),
            account_id=data.account_id,
            domain=data.domain,
            aliases=[],
            php_version=data.php_version,
            user_id=user.id,
            ip=client_ip(request),
            owner_user_id=user.id,
            authorize_creation=lambda: require_license_active(request),
            parent_site_id=data.parent_site_id,
        )
        return SiteView.from_site(site)


@router.patch(
    "/sites/{id}/domains",
    responses={
        402: {"model": LicenseRestrictionResponse},
        403: {"description": "An administrator must approve each new domain."},
        429: RATE_LIMITED,
    },
)
def set_site_domains(
    id: SiteId,
    data: ClientSiteDomains,
    request: Request,
    user: Client,
    db: Db,
    agent: Agent,
    database_path: DatabasePath,
) -> SiteView:
    with site_errors(), client_budget_errors():
        site = sites.set_aliases(
            db,
            agent,
            id,
            database_path=database_path,
            settings=get_settings(request),
            aliases=data.aliases,
            pointers=data.pointers,
            user_id=user.id,
            ip=client_ip(request),
            owner_user_id=user.id,
            authorize_creation=lambda: require_license_active(request),
        )
        expires_at = db.scalar(
            select(Certificate.expires_at).where(Certificate.site_id == id)
        )
        return SiteView.from_site(site, expires_at)


@router.delete("/sites/{id}", status_code=204, responses={429: RATE_LIMITED})
def delete_site(
    id: SiteId,
    request: Request,
    user: Client,
    db: Db,
    agent: Agent,
    database_path: DatabasePath,
) -> Response:
    with site_errors(), client_budget_errors():
        sites.delete(
            db,
            agent,
            id,
            database_path=database_path,
            user_id=user.id,
            ip=client_ip(request),
            owner_user_id=user.id,
        )
    return Response(status_code=204)


@router.patch("/sites/{id}/php", responses={429: RATE_LIMITED})
def set_site_php(
    id: SiteId,
    data: SitePhp,
    request: Request,
    user: Client,
    db: Db,
    agent: Agent,
    database_path: DatabasePath,
) -> SiteView:
    with site_errors(), client_budget_errors():
        site = sites.set_php(
            db,
            agent,
            id,
            database_path=database_path,
            php_version=data.php_version,
            user_id=user.id,
            ip=client_ip(request),
            owner_user_id=user.id,
        )
        row = db.execute(
            select(Certificate.expires_at, ssl.pending_issue())
            .select_from(Site)
            .outerjoin(Certificate)
            .where(Site.id == id)
        ).one_or_none()
        expires_at, issue_pending = row if row is not None else (None, False)
        return SiteView.from_site(site, expires_at, issue_pending=issue_pending)


@router.post(
    "/databases",
    status_code=201,
    responses={402: {"model": LicenseRestrictionResponse}, 429: RATE_LIMITED},
)
def create_database(
    data: ClientDatabaseCreate,
    request: Request,
    user: Client,
    db: Db,
    agent: Agent,
    database_path: DatabasePath,
) -> DatabaseCredential:
    with database_errors(), client_budget_errors():
        require_owned_account(db, data.account_id, user.id)
        require_license_active(request)
        _, password = databases.create(
            db,
            agent,
            database_path=database_path,
            account_id=data.account_id,
            name=data.name,
            db_user=data.db_user,
            engine=data.engine,
            password=None,
            secret_key=get_settings(request).secret_key.get_secret_value(),
            user_id=user.id,
            ip=client_ip(request),
            owner_user_id=user.id,
        )
        assert password is not None
        return DatabaseCredential(password=password)


@router.get("/databases/{id}/remote-mysql")
def database_remote_mysql(
    id: DatabaseId, response: Response, user: Client, db: Db, agent: Agent
) -> remote_mysql.DatabaseAccess:
    response.headers["Cache-Control"] = "no-store"
    with database_errors():
        return remote_mysql.database_access(db, agent, id, user.id)


@router.put(
    "/databases/{id}/remote-mysql",
    responses={
        402: {"model": LicenseRestrictionResponse},
        409: {
            "description": "Remote MySQL sources changed or the edit conflicts with current settings"
        },
        429: RATE_LIMITED,
    },
)
def set_database_remote_mysql(
    id: DatabaseId,
    data: remote_mysql.SourceChange,
    request: Request,
    response: Response,
    user: Client,
    db: Db,
    agent: Agent,
    database_path: DatabasePath,
) -> remote_mysql.DatabaseAccess:
    response.headers["Cache-Control"] = "no-store"
    with database_errors(), client_budget_errors():
        return remote_mysql.edit_source(
            db,
            agent,
            database_path,
            id,
            user.id,
            client_ip(request),
            data,
            get_license(request),
        )


@router.delete("/databases/{id}", status_code=204, responses={429: RATE_LIMITED})
def delete_database(
    id: DatabaseId,
    request: Request,
    user: Client,
    db: Db,
    agent: Agent,
    database_path: DatabasePath,
) -> Response:
    with database_errors(), client_budget_errors():
        databases.delete(
            db,
            agent,
            id,
            database_path=database_path,
            user_id=user.id,
            ip=client_ip(request),
            owner_user_id=user.id,
        )
    return Response(status_code=204)


@router.post("/databases/{id}/reset-password", responses={429: RATE_LIMITED})
def reset_database_password(
    id: DatabaseId,
    request: Request,
    response: Response,
    user: Client,
    db: Db,
    agent: Agent,
    database_path: DatabasePath,
) -> DatabaseCredential:
    with database_errors(), client_budget_errors():
        _, password = databases.set_password(
            db,
            agent,
            id,
            database_path=database_path,
            password=None,
            user_id=user.id,
            ip=client_ip(request),
            owner_user_id=user.id,
        )
        assert password is not None
    response.headers["Cache-Control"] = "no-store"
    return DatabaseCredential(password=password)


@router.post(
    "/sites/{id}/ssl",
    status_code=202,
    responses={
        402: {"model": LicenseRestrictionResponse},
        429: {"description": "Certificate issuance limit reached. See Retry-After."},
    },
)
def request_ssl(id: SiteId, request: Request, user: Client, db: Db) -> ClientQueuedJob:
    with db.begin():
        if ssl.find_target(db, id, owner_user_id=user.id) is None:
            raise HTTPException(404, "Site not found.")
    require_license_active(request)
    with client_budget_errors():
        job = ssl.enqueue_issue(db, id, user, client_ip(request))
    if job is None:
        raise HTTPException(404, "Site not found.")
    return ClientQueuedJob(job_id=str(job.id))
