import asyncio
import logging
from asyncio import run
from collections.abc import Callable
from hmac import compare_digest, digest
from pathlib import Path
from re import fullmatch
from time import monotonic_ns
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, JsonValue
from sqlalchemy import Engine, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from lpanel.agent import AgentClient, AgentConflictError, AgentError, AgentProtocolError
from lpanel.config import Settings
from lpanel.db import write_transaction
from lpanel.models import Account, Plan, Site
from lpanel.services import accounts, client_budgets, hosted_config, sites, system
from lpanel.services.audit import audit

log = logging.getLogger(__name__)


class PageCacheSettings(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    enabled: bool
    wordpress: bool = False


class PageCacheView(PageCacheSettings):
    wordpress: bool
    size_mb: int
    plan_size_mb: int
    available: bool
    pending: bool
    error: str | None
    paused_for_protection: bool


class PageCachePurge(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    url: str | None = Field(default=None, min_length=1, max_length=2048)


class WordPressPurge(PageCachePurge):
    site_id: int = Field(ge=1, le=2**63 - 1)


class InvalidWordPressCredential(Exception):
    pass


async def maintain_capacity(
    engine: Engine, agent: AgentClient, database_path: Path, stop: asyncio.Event
) -> None:
    while not stop.is_set():
        try:
            await asyncio.wait_for(stop.wait(), timeout=60)
        except TimeoutError:
            try:
                await asyncio.to_thread(
                    _reconcile_capacity, engine, agent, database_path, stop.is_set
                )
            except SQLAlchemyError:
                log.exception("Could not load page cache capacities")


def _reconcile_capacity(
    engine: Engine,
    agent: AgentClient,
    database_path: Path,
    stopping: Callable[[], bool],
) -> None:
    with Session(engine) as db:
        plan_ids = db.scalars(
            select(Account.plan_id)
            .join(Site)
            .where(
                Account.deletion_pending.is_(False),
                Site.page_cache_enabled | Site.page_cache_pending,
            )
            .distinct()
            .order_by(Account.plan_id)
        ).all()
    for plan_id in plan_ids:
        if stopping():
            return
        try:
            with (
                Session(engine, expire_on_commit=False) as db,
                hosted_config.lock(db, database_path, rebuild=True),
            ):
                _reconcile_plan(db, agent, plan_id)
        except hosted_config.HostedConfigConflict:
            log.debug("Page cache reconciliation deferred for plan %s", plan_id)


def _reconcile_plan(db: Session, agent: AgentClient, plan_id: int) -> None:
    with db.begin():
        plan = db.get(Plan, plan_id)
        if plan is None:
            return
        rows = db.execute(
            select(Site, Account.username)
            .join(Account, Site.account_id == Account.id)
            .where(
                Account.plan_id == plan_id,
                Account.deletion_pending.is_(False),
                Site.page_cache_enabled | Site.page_cache_pending,
            )
            .order_by(Site.id)
        ).all()
        entries: list[JsonValue] = [
            {
                "user": username,
                "domain": site.domain,
                "php": site.php_version,
                "page_cache_mb": sites.page_cache_capacity(plan.disk_mb)
                if site.page_cache_enabled
                else 0,
                "page_cache_wordpress": site.page_cache_enabled
                and site.page_cache_wordpress,
            }
            for site, username in rows
        ]
    if not entries:
        return
    error_message = None
    try:
        if any(site.pending_operation is not None for site, _ in rows):
            raise AgentConflictError(
                "A site has a pending operation. The panel will retry."
            )
        asyncio.run(system.apply_page_cache_batch(db, agent, entries))
    except AgentError as error:
        log.warning(
            "Page cache reconciliation failed for plan %s", plan_id, exc_info=True
        )
        error_message = (
            error.message
            if isinstance(error, AgentConflictError)
            else "Could not apply the plan's page cache settings. The panel will retry."
        )
    with write_transaction(db):
        for site, _ in rows:
            site.page_cache_pending = error_message is not None
            site.page_cache_error = error_message


def _site(db: Session, site_id: int, owner_user_id: int | None) -> tuple[Site, Account]:
    site = sites.get(db, site_id)
    try:
        account = accounts.get(db, site.account_id, owner_user_id=owner_user_id)
    except accounts.AccountNotFound:
        raise sites.SiteNotFound("Site not found.") from None
    return site, account


def _available(settings: Settings, account: Account) -> bool:
    return (
        settings.web_stack == "fpm"
        and account.status == "active"
        and not account.deletion_pending
    )


def view(
    db: Session, settings: Settings, site_id: int, owner_user_id: int | None
) -> PageCacheView:
    with db.begin():
        site, account = _site(db, site_id, owner_user_id)
        plan = db.get_one(Plan, account.plan_id)
        return PageCacheView(
            enabled=site.page_cache_enabled,
            wordpress=site.page_cache_wordpress,
            size_mb=sites.page_cache_capacity(plan.disk_mb)
            if site.page_cache_enabled
            else 0,
            plan_size_mb=sites.page_cache_capacity(plan.disk_mb),
            pending=site.page_cache_pending,
            error=site.page_cache_error,
            available=_available(settings, account),
            paused_for_protection=bool(site.protected_paths),
        )


def url_path(site: Site, url: str | None) -> str | None:
    if url is None:
        return None
    message = "Enter a path or a site URL without a query string or fragment."
    if any(character.isspace() or ord(character) < 32 for character in url):
        raise sites.SiteValidationError(message)
    if "?" in url or "#" in url or url.startswith("//"):
        raise sites.SiteValidationError(message)
    if url.startswith("/"):
        path = url
    else:
        try:
            parts = urlsplit(url)
            host = parts.hostname
            if (
                parts.scheme not in ("http", "https")
                or host not in {site.domain, *site.aliases}
                or parts.netloc.lower() != host
            ):
                raise ValueError
        except ValueError:
            raise sites.SiteValidationError(message) from None
        path = parts.path or "/"
    if (
        len(path) > 1024
        or not fullmatch(r"/(?:[a-zA-Z0-9/_.~!&()*+,;=:@-]|%[0-9a-fA-F]{2})*", path)
        or path.startswith("//")
    ):
        raise sites.SiteValidationError(message)
    return path


def purge(
    db: Session,
    agent: AgentClient,
    database_path: Path,
    site_id: int,
    url: str | None,
    *,
    actor_id: int | None,
    owner_user_id: int | None,
    ip: str,
    wordpress_token_id: str | None = None,
) -> None:
    operation = "site.purge_page_cache"
    target = f"site:{site_id}"
    with sites.lock_site(db, database_path, site_id, owner_user_id=owner_user_id):
        with write_transaction(db):
            site, account = _site(db, site_id, owner_user_id)
            if (
                wordpress_token_id is not None
                and site.page_cache_token_id != wordpress_token_id
            ):
                raise InvalidWordPressCredential
            accounts.require_available(account)
            if account.status != "active" or site.pending_operation is not None:
                raise sites.SiteConflict(
                    "The site must be active and settled before purging."
                )
            if not site.page_cache_enabled:
                raise sites.SiteConflict("Enable the page cache first.")
            path = url_path(site, url)
            details: dict[str, object] = {
                "path": path,
                "source": "wordpress" if actor_id is None else "panel",
            }
            if owner_user_id is not None or actor_id is None:
                client_budgets.reserve(db, account.id, "page_cache")
            audit(
                db,
                f"{operation}_requested",
                target,
                user_id=actor_id,
                ip=ip,
                details=details,
                dispatch=True,
            )
        result = run(
            agent.call(
                operation,
                {
                    "user": account.username,
                    "domain": site.domain,
                    "path": path,
                    "dispatch_deadline_ns": monotonic_ns() + int(agent.timeout * 1e9),
                },
            )
        )
        if not isinstance(result, dict) or result.get("purged") is not True:
            raise AgentProtocolError("Agent did not confirm the page cache purge.")
        with write_transaction(db):
            audit(db, operation, target, user_id=actor_id, ip=ip, details=details)


def _wordpress_token(settings: Settings, site: Site) -> str | None:
    secret = settings.secret_key.get_secret_value()
    if not secret or not site.page_cache_token_id:
        return None
    return digest(
        secret.encode(),
        f"lpanel-page-cache:{site.id}:{site.page_cache_token_id}".encode(),
        "sha256",
    ).hex()


def wordpress_helper_token(
    db: Session, settings: Settings, site_id: int, owner_user_id: int | None
) -> str | None:
    with db.begin():
        site, account = _site(db, site_id, owner_user_id)
        if not _available(settings, account) or not site.page_cache_enabled:
            raise sites.SiteConflict("Enable the page cache first.")
        return _wordpress_token(settings, site)


def purge_from_wordpress(
    db: Session,
    agent: AgentClient,
    database_path: Path,
    settings: Settings,
    body: WordPressPurge,
    authorization: str,
    ip: str,
) -> None:
    with db.begin():
        site = db.get(Site, body.site_id)
        if site is None or (token_id := site.page_cache_token_id) is None:
            raise InvalidWordPressCredential
        token = _wordpress_token(settings, site)
        if token is None or not compare_digest(
            authorization.encode(), f"Bearer {token}".encode()
        ):
            raise InvalidWordPressCredential
    purge(
        db,
        agent,
        database_path,
        body.site_id,
        body.url,
        actor_id=None,
        owner_user_id=None,
        ip=ip,
        wordpress_token_id=token_id,
    )
