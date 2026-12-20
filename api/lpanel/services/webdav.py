import asyncio
from collections.abc import AsyncIterable, Callable, Iterator
from contextlib import contextmanager
from hmac import digest as hmac_digest
from pathlib import Path
from re import fullmatch
from time import monotonic
from typing import Annotated

from anyio import from_thread
from argon2.exceptions import InvalidHashError, VerificationError
from pydantic import BaseModel, ConfigDict, Field, JsonValue, SecretStr
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from lpanel.agent import AgentClient, AgentProtocolError, AgentTimeoutError
from lpanel.db import write_transaction
from lpanel.models import Account, Site, User, WebdavLogin
from lpanel.services import (
    accounts,
    auth,
    client_budgets,
    files,
    hosted_config,
    sites,
    two_factor_policy,
    webdav_auth,
)
from lpanel.services.audit import audit

PREFIX = "/.well-known/lpanel-webdav/"
PROXY_HEADER = "x-lpanel-webdav"
NAME_PATTERN = r"^[a-z][a-z0-9-]{0,23}$"
PASSWORD_PATTERN = r"[!-~]{16,128}"
MAX_LOGINS = 10
AUTH_ACTION = "webdav"


class WebdavEdit(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    read_only: bool
    password: SecretStr | None = Field(default=None, min_length=16, max_length=128)


class WebdavCreate(WebdavEdit):
    name: Annotated[str, Field(pattern=NAME_PATTERN, max_length=24)]
    site_id: int = Field(ge=1, le=2**63 - 1)
    password: SecretStr = Field(min_length=16, max_length=128)


class WebdavLoginView(BaseModel):
    name: str
    site_id: int
    url: str
    directory: str
    read_only: bool
    available: bool
    csrf_token: str | None


class WebdavSite(BaseModel):
    id: int
    domain: str


class WebdavList(BaseModel):
    logins: list[WebdavLoginView]
    sites: list[WebdavSite]
    limit: int


def csrf_token(login: WebdavLogin, key: SecretStr) -> str | None:
    secret = key.get_secret_value()
    if not secret or login.read_only:
        return None
    message = (
        f"lpanel-webdav-csrf:{login.account_id}:{login.site_id}:"
        f"{login.name}:{login.password_hash}"
    )
    return hmac_digest(secret.encode(), message.encode(), "sha256").hex()


def view(
    login: WebdavLogin, site: Site, account: Account, key: SecretStr
) -> WebdavLoginView:
    return WebdavLoginView(
        name=login.name,
        site_id=site.id,
        url=f"https://{site.domain}{PREFIX}{login.name}/",
        directory=f".lpanel-webdav-{login.name}",
        read_only=login.read_only,
        csrf_token=csrf_token(login, key),
        available=(
            account.status == "active"
            and site.ssl_enabled
            and site.pending_operation is None
        ),
    )


def list_logins(db: Session, account_id: int, owner: int, key: SecretStr) -> WebdavList:
    with db.begin():
        account = accounts.get(db, account_id, owner_user_id=owner)
        accounts.require_available(account)
        rows = db.execute(
            select(WebdavLogin, Site)
            .join(Site, WebdavLogin.site_id == Site.id)
            .where(WebdavLogin.account_id == account_id, Site.account_id == account_id)
            .order_by(WebdavLogin.name)
        )
        logins = [view(login, site, account, key) for login, site in rows]
        eligible = db.scalars(
            select(Site)
            .where(
                Site.account_id == account_id,
                Site.ssl_enabled.is_(True),
                Site.pending_operation.is_(None),
            )
            .order_by(Site.domain)
        )
        return WebdavList(
            logins=logins,
            sites=[WebdavSite(id=site.id, domain=site.domain) for site in eligible],
            limit=MAX_LOGINS,
        )


def hash_password(password: SecretStr | None, *, priority: bool = False) -> str | None:
    if password is None:
        return None
    value = password.get_secret_value()
    if fullmatch(PASSWORD_PATTERN, value) is None:
        raise sites.SiteValidationError(
            "Use 16–128 printable ASCII characters without spaces."
        )
    with webdav_auth.hash_slot(wait=5 if priority else 0):
        return auth.password_hasher.hash(value)


def find_login(db: Session, account_id: int, name: str) -> WebdavLogin | None:
    return db.scalar(
        select(WebdavLogin)
        .where(WebdavLogin.account_id == account_id, WebdavLogin.name == name)
        .execution_options(populate_existing=True)
    )


async def _prepare(
    db: Session, agent: AgentClient, username: str, domain: str, name: str
) -> None:
    with hosted_config.dispatch(db, agent.timeout) as cutoff:
        result = await agent.call(
            "site.webdav",
            {"user": username, "domain": domain, "dispatch_deadline_ns": cutoff},
        )
        if result != {"enabled": True}:
            raise AgentProtocolError("The agent did not confirm the WebDAV endpoint.")
    await file_call(agent, username, name, False, {"action": "dav_provision"})


def create(
    db: Session,
    agent: AgentClient,
    database_path: Path,
    account_id: int,
    owner: int,
    ip: str,
    data: WebdavCreate,
    key: SecretStr,
) -> WebdavLoginView:
    with (
        hosted_config.lock(db, database_path),
        accounts.lock_existing(db, database_path, account_id, owner_user_id=owner),
    ):
        with write_transaction(db):
            account = files.require_active_account(db, account_id, owner)
            site = db.scalar(
                select(Site).where(
                    Site.id == data.site_id, Site.account_id == account_id
                )
            )
            if site is None:
                raise sites.SiteNotFound("Site not found.")
            if not site.ssl_enabled or site.pending_operation is not None:
                raise sites.SiteConflict(
                    "WebDAV requires an available site with HTTPS."
                )
            if find_login(db, account_id, data.name) is not None:
                raise sites.SiteConflict("That WebDAV account name is already in use.")
            count = db.scalar(
                select(func.count())
                .select_from(WebdavLogin)
                .where(WebdavLogin.account_id == account_id)
            )
            if count is not None and count >= MAX_LOGINS:
                raise sites.SiteConflict("The WebDAV account limit has been reached.")
            client_budgets.reserve(db, account_id, "webdav")
            record(db, "create_requested", account_id, owner, ip, data.name)
        digest = hash_password(data.password)
        assert digest is not None
        asyncio.run(_prepare(db, agent, account.username, site.domain, data.name))
        with write_transaction(db):
            login = WebdavLogin(
                name=data.name,
                site_id=site.id,
                account_id=account_id,
                password_hash=digest,
                read_only=data.read_only,
            )
            db.add(login)
            record(db, "create", account_id, owner, ip, data.name)
            return view(login, site, account, key)


def change(
    db: Session,
    agent: AgentClient,
    database_path: Path,
    account_id: int,
    owner: int,
    ip: str,
    name: str,
    data: WebdavEdit | None,
    key: SecretStr,
) -> WebdavLoginView | None:
    with accounts.lock_existing(
        db, database_path, account_id, owner_user_id=owner, webdav="revoke"
    ):
        with db.begin():
            account = accounts.get(db, account_id, owner_user_id=owner)
            accounts.require_available(account)
            login = find_login(db, account_id, name)
            if login is None:
                raise sites.SiteNotFound("WebDAV account not found.")
            site = db.get(Site, login.site_id)
            if site is None or site.account_id != account_id:
                raise sites.SiteNotFound("Site not found.")
        digest = hash_password(data.password, priority=True) if data else None
        # A timed-out file RPC may still be running at the agent. The gate
        # stays closed until the agent confirms that worker has exited.
        drained = asyncio.run(agent.call("files.drain", {"user": account.username}))
        if (
            not isinstance(drained, dict)
            or drained.keys() != {"drained"}
            or drained["drained"] is not True
        ):
            raise AgentProtocolError(
                "The agent did not confirm that file work drained."
            )
        with write_transaction(db):
            if data is None:
                db.delete(login)
                record(db, "delete", account_id, owner, ip, name)
                result = None
            else:
                login.read_only = data.read_only
                if digest is not None:
                    login.password_hash = digest
                record(db, "update", account_id, owner, ip, name)
                result = view(login, site, account, key)
        if data is None or digest is not None:
            webdav_auth.invalidate(account_id, name)
        return result


def record(
    db: Session, action: str, account_id: int, actor: int, ip: str, name: str
) -> None:
    # Keep paths, credentials and content out of the audit log.
    audit(
        db,
        f"webdav.{action}",
        f"account:{account_id}",
        user_id=actor,
        ip=ip,
        details={"login": name},
    )


def lookup(db: Session, host: str, name: str) -> tuple[WebdavLogin, Account] | None:
    current = (
        db.execute(
            select(WebdavLogin, Account, User)
            .join(Site, WebdavLogin.site_id == Site.id)
            .join(Account, WebdavLogin.account_id == Account.id)
            .join(User, Account.owner_user_id == User.id)
            .where(
                Site.domain == host,
                Site.account_id == Account.id,
                Site.ssl_enabled.is_(True),
                Site.pending_operation.is_(None),
                WebdavLogin.name == name,
                Account.status == "active",
                Account.deletion_pending.is_(False),
                User.status == "active",
                User.role == "client",
            )
            .execution_options(populate_existing=True)
        )
        .tuples()
        .one_or_none()
    )
    if current is None:
        return None
    login, account, owner = current
    if two_factor_policy.enrollment_required(db, owner, auth.utcnow()):
        return None
    return login, account


class AccessDenied(Exception):
    pass


@contextmanager
def authenticated(
    db: Session,
    database_path: Path,
    host: str,
    name: str,
    password: str | None,
    ip: str,
    *,
    read_request: bool,
    admit: Callable[[int], None],
) -> Iterator[tuple[WebdavLogin, Account]]:
    with db.begin():
        found = lookup(db, host, name)
        if found is None:
            raise AccessDenied
        login, account = found
        webdav_auth.account_budget.charge(str(account.id))
        if password is None:
            raise AccessDenied
        admit(account.id)
        epoch = login.password_hash
        site_id = login.site_id
        auth.check_attempt(db, AUTH_ACTION, "client", ip, None, auth.utcnow())
    proof = webdav_auth.proof(account.id, site_id, name, epoch, password)
    verified = not webdav_auth.cached(proof)
    if verified:
        with webdav_auth.hash_slot(wait=0.01):
            try:
                auth.password_hasher.verify(epoch, password)
            except (VerificationError, InvalidHashError):
                with write_transaction(db):
                    auth.charge_attempt(
                        db, AUTH_ACTION, "client", ip, None, auth.utcnow()
                    )
                raise AccessDenied from None
    with accounts.lock_existing(
        db,
        database_path,
        account.id,
        owner_user_id=account.owner_user_id,
        shared=read_request,
        webdav="request",
    ):
        with db.begin():
            current = lookup(db, host, name)
            if (
                current is None
                or current[1].id != account.id
                or current[0].site_id != site_id
                or current[0].password_hash != epoch
            ):
                raise AccessDenied
        # Publish only under the account lock after rechecking the live row.
        if verified:
            webdav_auth.remember(proof, account.id, name)
        yield current


async def file_call(
    agent: AgentClient,
    username: str,
    name: str,
    read_only: bool,
    params: dict[str, JsonValue],
    chunks: AsyncIterable[bytes] | None = None,
) -> dict[str, JsonValue]:
    response = await agent.call(
        "files.manage" if chunks is None else "files.upload",
        {**params, "user": username, "webdav": {"name": name, "read_only": read_only}},
        file_chunks=chunks,
    )
    if not isinstance(response, dict) or (
        params["action"] == "dav_provision" and response
    ):
        raise AgentProtocolError("The agent returned an invalid WebDAV file response.")
    return response


def file_operation(
    agent: AgentClient,
    login: WebdavLogin,
    account: Account,
    action: str,
    deadline: float,
    chunks: AsyncIterable[bytes] | None = None,
    **params: JsonValue,
) -> dict[str, JsonValue]:
    async def call() -> dict[str, JsonValue]:
        remaining = deadline - monotonic()
        if remaining <= 0:
            raise AgentTimeoutError("WebDAV request timed out.", before_dispatch=True)
        try:
            async with asyncio.timeout(remaining):
                return await file_call(
                    agent,
                    account.username,
                    login.name,
                    login.read_only,
                    {"action": action, **params},
                    chunks,
                )
        except TimeoutError:
            raise AgentTimeoutError("WebDAV request timed out.") from None

    return from_thread.run(call)
