import asyncio
import fcntl
import hmac
import http.client
import json
import logging
import math
import os
import re
import secrets
from collections import OrderedDict, deque
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from functools import partial
from pathlib import Path
from threading import Lock
from time import monotonic, monotonic_ns

from pydantic import BaseModel, ConfigDict, ValidationError
from sqlalchemy import Engine, delete, or_, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from lpanel.agent import (
    BOOT_ID_PATH,
    AgentClient,
    AgentConflictError,
    AgentError,
    AgentProtocolError,
    AgentTimeoutError,
)
from lpanel.db import write_transaction
from lpanel.models import (
    Account,
    Database,
    Job,
    PhpMyAdminToken,
    PhpMyAdminUpdate,
    User,
)
from lpanel.models import Session as LoginSession
from lpanel.services import accounts, databases
from lpanel.services.audit import audit
from lpanel.services.auth import full_session, token_hash, utcnow
from lpanel.services.jobs import JobOutcome, enqueue, run_db_operation

logger = logging.getLogger(__name__)
CURRENT_LINK = Path("/opt/lpanel/tools/phpmyadmin/current")
FEED_HOST = "www.phpmyadmin.net"
FEED_PATH = "/home_page/version.json"
FEED_LIMIT = 64 * 1024
INSTALL = "tools.phpmyadmin.install"
STATUS = "tools.phpmyadmin.status"
CHECK = "tools.phpmyadmin.check"
CHECK_INTERVAL = timedelta(weeks=1)
SCHEDULE_POLL_INTERVAL = 60
# The installer has 180 seconds plus time to roll back and send its reply.
INSTALL_RESPONSE_TIMEOUT = 240.0
INSTALL_UNCONFIRMED = "The agent did not confirm the phpMyAdmin installation."
VERSION_PATTERN = r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"


class FeedUnavailable(Exception):
    pass


class PhpMyAdminStatus(BaseModel):
    installed_version: str | None
    latest_version: str | None
    update_available: bool
    auto_update: bool
    checked_at: datetime | None
    check_failed: bool
    pending_job_id: str | None


def version_key(version: str) -> tuple[int, int, int]:
    match = re.fullmatch(VERSION_PATTERN, version) if len(version) <= 32 else None
    if match is None:
        raise ValueError("Expected a stable phpMyAdmin release version.")
    major, minor, patch = match.groups()
    return int(major), int(minor), int(patch)


def installed_version() -> str | None:
    # The agent publishes a relative version symlink under the root-owned tools tree.
    try:
        version = os.readlink(CURRENT_LINK)
    except FileNotFoundError:
        return None
    except OSError:
        raise AgentProtocolError(
            "Could not read the phpMyAdmin current link."
        ) from None
    try:
        version_key(version)
        (CURRENT_LINK.parent / version / "index.php").stat()
    except (OSError, ValueError):
        raise AgentProtocolError(
            "Could not read the installed phpMyAdmin version."
        ) from None
    return version


def fetch_versions() -> list[str]:
    connection = http.client.HTTPSConnection(FEED_HOST, timeout=10)
    try:
        connection.request("GET", FEED_PATH, headers={"Accept": "application/json"})
        response = connection.getresponse()
        if response.status != 200:
            raise FeedUnavailable
        data = response.read(FEED_LIMIT + 1)
        if len(data) > FEED_LIMIT:
            raise FeedUnavailable
        feed = json.loads(data)
        if not isinstance(feed, dict) or not isinstance(feed.get("version"), str):
            raise FeedUnavailable
        releases = feed.get("releases", [])
        if not isinstance(releases, list):
            raise FeedUnavailable
        versions: set[str] = {feed["version"]}
        versions.update(
            release["version"]
            for release in releases
            if isinstance(release, dict) and isinstance(release.get("version"), str)
        )
        return sorted(versions, key=version_key, reverse=True)
    except (OSError, http.client.HTTPException, ValueError, RecursionError):
        raise FeedUnavailable from None
    finally:
        connection.close()


@contextmanager
def operation_lock(database_path: Path) -> Iterator[None]:
    # Serialize admin requests without holding a SQLite transaction across a feed fetch.
    database_path = database_path.resolve()
    path = database_path.with_name(f".{database_path.name}.phpmyadmin.lock")
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise AgentConflictError("A phpMyAdmin operation is in progress.") from None
        yield
    finally:
        os.close(fd)


def _state(db: Session) -> PhpMyAdminUpdate:
    return db.get_one(PhpMyAdminUpdate, 1)


def _pending_job(db: Session, kind: str) -> Job | None:
    return db.scalar(
        select(Job)
        .where(Job.kind == kind, Job.status.in_(("queued", "running")))
        .order_by(Job.id)
        .limit(1)
    )


def _require_idle(db: Session) -> None:
    if _pending_job(db, INSTALL) is not None:
        raise AgentConflictError("A phpMyAdmin installation is pending.")


def status(db: Session) -> PhpMyAdminStatus:
    with db.begin():
        state = _state(db)
        installed = installed_version()
        latest = next(iter(state.versions), None)
        pending = _pending_job(db, INSTALL)
        return PhpMyAdminStatus(
            installed_version=installed,
            latest_version=latest,
            update_available=latest is not None
            and (installed is None or version_key(latest) > version_key(installed)),
            auto_update=state.auto_update,
            checked_at=state.checked_at,
            check_failed=state.check_failed,
            pending_job_id=str(pending.id) if pending is not None else None,
        )


def set_auto_update(db: Session, enabled: bool, actor_id: int, ip: str) -> None:
    with write_transaction(db):
        _require_idle(db)
        _state(db).auto_update = enabled
        audit(
            db,
            "tools.phpmyadmin.settings",
            "phpmyadmin",
            user_id=actor_id,
            ip=ip,
            details={"auto_update": enabled},
        )


def _read_feed() -> tuple[datetime, list[str] | None]:
    checked_at = utcnow()
    try:
        return checked_at, fetch_versions()
    except FeedUnavailable:
        return checked_at, None


def _save_feed(
    state: PhpMyAdminUpdate, checked_at: datetime, versions: list[str] | None
) -> None:
    # A manual check may have fetched newer data while the scheduled job was running.
    if state.checked_at is not None and state.checked_at > checked_at:
        return
    if versions is not None:
        state.versions = versions
    state.checked_at = checked_at
    state.check_failed = versions is None


def check(db: Session, actor_id: int, ip: str) -> None:
    with db.begin():
        _require_idle(db)
    checked_at, versions = _read_feed()
    with write_transaction(db):
        _save_feed(_state(db), checked_at, versions)
        audit(db, CHECK, "phpmyadmin", user_id=actor_id, ip=ip)


def _record_update(
    db: Session, version: str, actor_id: int | None, ip: str | None
) -> None:
    audit(
        db,
        INSTALL,
        "phpmyadmin",
        user_id=actor_id,
        ip=ip,
        details={"version": version, "automatic": actor_id is None},
    )


def enqueue_update(db: Session, version: str, actor_id: int, ip: str) -> str:
    with write_transaction(db):
        pending = _pending_job(db, INSTALL)
        if pending is not None:
            if pending.params.get("version") == version:
                return str(pending.id)
            raise AgentConflictError("A phpMyAdmin installation is pending.")
        latest = next(iter(_state(db).versions), None)
        installed = installed_version()
        if latest != version or (
            installed is not None and version_key(version) <= version_key(installed)
        ):
            raise AgentConflictError(
                "The available phpMyAdmin version changed. Refresh Tools and try again."
            )
        _record_update(db, version, actor_id, ip)
        job = enqueue(db, INSTALL, {"version": version}, user_id=actor_id, ip=ip)
        return str(job.id)


def _job_version(job: Job) -> str | None:
    version = job.params.get("version")
    if not isinstance(version, str):
        return None
    try:
        version_key(version)
    except ValueError:
        return None
    return version


def _record_dispatch(
    engine: Engine, job_id: int, version: str, boot_id: str, timeout: float
) -> int:
    with Session(engine) as db, write_transaction(db):
        job = db.get_one(Job, job_id)
        cutoff = monotonic_ns() + int(timeout * 1_000_000_000)
        job.params = {"version": version, "boot_id": boot_id, "deadline_ns": cutoff}
    return cutoff


async def run_install(agent: AgentClient, engine: Engine, job: Job) -> JobOutcome:
    version = _job_version(job)
    if version is None:
        return JobOutcome(error="Invalid phpMyAdmin job parameters.")
    # Persist the dispatch window before sending so recovery can also rule out
    # an unread request still waiting on the original agent connection.
    boot_id = BOOT_ID_PATH.read_text().strip()
    cutoff = await run_db_operation(
        _record_dispatch, engine, job.id, version, boot_id, agent.timeout
    )
    job.params = {"version": version, "boot_id": boot_id, "deadline_ns": cutoff}
    try:
        result = await agent.call(
            INSTALL,
            {"version": version, "dispatch_deadline_ns": cutoff},
            response_timeout=INSTALL_RESPONSE_TIMEOUT,
        )
        if (
            not isinstance(result, dict)
            or result.get("version") != version
            or result.get("installed") is not True
        ):
            raise AgentProtocolError(INSTALL_UNCONFIRMED)
    except AgentError as exc:
        if not exc.before_dispatch:
            if exc.code in {"connection", "timeout", "protocol"}:
                return JobOutcome(error=INSTALL_UNCONFIRMED, reconcile=True)
            if exc.code == "internal":
                # The transaction may still require recovery. Keep the agent's
                # diagnostic in case status confirms that it did not install.
                return JobOutcome(error=exc.message, reconcile=True)
        return JobOutcome(error=exc.message)
    return JobOutcome(result={"version": version})


async def recover_install(agent: AgentClient, job: Job) -> JobOutcome | None:
    version = _job_version(job)
    if version is None:
        return JobOutcome(error="Invalid phpMyAdmin job parameters.")
    cutoff = job.params.get("deadline_ns")
    if (
        isinstance(cutoff, int)
        and monotonic_ns() < cutoff
        and job.params.get("boot_id") == BOOT_ID_PATH.read_text().strip()
    ):
        return None
    try:
        result = await agent.call(STATUS)
        if isinstance(result, dict) and set(result) == {"version"}:
            current = result["version"]
            if isinstance(current, str):
                version_key(current)
            elif current is not None:
                return None
            if current == version:
                return JobOutcome(result={"version": version})
            return JobOutcome(error=job.error or INSTALL_UNCONFIRMED)
    except (AgentError, ValueError):
        # The install or journal recovery may still be running.
        pass
    return None


def _complete_scheduled_check(
    checked_at: datetime, versions: list[str] | None, db: Session
) -> bool:
    # The job worker holds a write_transaction through feed state, candidate
    # selection, audit and enqueue, so a concurrent manual request is serialized.
    state = _state(db)
    _save_feed(state, checked_at, versions)
    state.next_check_at = utcnow() + CHECK_INTERVAL
    if (
        state.check_failed
        or not state.auto_update
        or _pending_job(db, INSTALL) is not None
    ):
        return True
    try:
        installed = installed_version()
    except AgentProtocolError:
        logger.warning("Could not inspect phpMyAdmin for an automatic update")
        return True
    if installed is not None:
        current = version_key(installed)
        for version in state.versions:
            candidate = version_key(version)
            if candidate[:2] == current[:2] and candidate > current:
                _record_update(db, version, None, None)
                enqueue(db, INSTALL, {"version": version})
                break
    return True


async def run_check(_job: Job) -> JobOutcome:
    checked_at, versions = await asyncio.to_thread(_read_feed)
    return JobOutcome(
        error="Could not check the phpMyAdmin version feed."
        if versions is None
        else None,
        persist=partial(_complete_scheduled_check, checked_at, versions),
    )


def _enqueue_due_check(engine: Engine) -> None:
    now = utcnow()
    with Session(engine) as db:
        with db.begin():
            next_check = _state(db).next_check_at
            if next_check is not None and next_check > now:
                return
        with write_transaction(db):
            next_check = _state(db).next_check_at
            if (next_check is None or next_check <= now) and _pending_job(
                db, CHECK
            ) is None:
                enqueue(db, CHECK, {})


async def run_schedule(engine: Engine, stop: asyncio.Event) -> None:
    while not stop.is_set():
        try:
            await run_db_operation(_enqueue_due_check, engine)
        except SQLAlchemyError as exc:
            logger.warning(
                "Could not schedule a phpMyAdmin check (%s)", type(exc).__name__
            )
        try:
            await asyncio.wait_for(stop.wait(), timeout=SCHEDULE_POLL_INTERVAL)
        except TimeoutError:
            continue


TOKEN_LIFETIME = timedelta(seconds=30)
TOKEN_PATTERN = r"^[A-Za-z0-9_-]{43}\.[a-f0-9]{64}$"
ADMIN_GRANT_COOKIE = "__Secure-lpanel-pma-admin"
ADMIN_GRANT_PATTERN = r"([1-9][0-9]{0,18})\.([0-9]{1,12})\.([a-f0-9]{64})"
PROVISION_TIMEOUT = 8
LAUNCH_LIMIT = 6
DATABASE_LAUNCH_LIMIT = 12
LAUNCH_WINDOW = 60
PMA_INDEX = Path("/opt/lpanel/tools/phpmyadmin/current/index.php")


def installed() -> bool:
    return PMA_INDEX.is_file()


def session_binding(session: LoginSession) -> str:
    return token_hash(f"phpmyadmin:{session.token_hash}")


def _token_proof(session: LoginSession, nonce: str) -> str:
    return hmac.digest(
        session_binding(session).encode(), nonce.encode(), "sha256"
    ).hex()


def _admin_grant(session: LoginSession, expiry: int) -> str:
    payload = f"{session.id}.{expiry}"
    proof = hmac.digest(
        session.token_hash.encode(), f"phpmyadmin-admin:{payload}".encode(), "sha256"
    ).hex()
    return f"{payload}.{proof}"


def admin_grant_session(db: Session, grant: str) -> LoginSession | None:
    parsed = re.fullmatch(ADMIN_GRANT_PATTERN, grant)
    if parsed is None:
        return None
    session_id, expiry = int(parsed[1]), int(parsed[2])
    now = utcnow()
    if session_id > 2**63 - 1 or expiry <= now.replace(tzinfo=UTC).timestamp():
        return None
    with db.begin():
        current = db.execute(
            select(LoginSession, User)
            .join(User)
            .where(
                LoginSession.id == session_id,
                LoginSession.expires_at > now,
                User.role == "admin",
                User.status == "active",
            )
        ).one_or_none()
        if current is None or not full_session(db, current[0], current[1], now):
            return None
        session: LoginSession = current[0]
    if not hmac.compare_digest(grant, _admin_grant(session, expiry)):
        return None
    return session


def _launch_details(
    db: Session, token: str
) -> tuple[int, str | None, LoginSession, User]:
    now = utcnow()
    row = db.execute(
        select(
            PhpMyAdminToken.database_id, PhpMyAdminToken.launch_ip, LoginSession, User
        )
        .join(LoginSession, LoginSession.id == PhpMyAdminToken.session_id)
        .join(User, User.id == LoginSession.user_id)
        .where(
            PhpMyAdminToken.token_hash == token_hash(token),
            PhpMyAdminToken.expires_at > now,
            LoginSession.expires_at > now,
            User.status == "active",
        )
    ).one_or_none()
    if row is None or not full_session(db, row[2], row[3], now):
        raise InvalidToken
    database_id, launch_ip, session, user = row
    nonce, _, proof = token.partition(".")
    if not hmac.compare_digest(proof, _token_proof(session, nonce)):
        raise InvalidToken
    return database_id, launch_ip, session, user


def admin_launch_session(db: Session, token: str) -> LoginSession | None:
    if re.fullmatch(TOKEN_PATTERN, token) is None:
        return None
    with db.begin():
        try:
            _, _, session, user = _launch_details(db, token)
        except InvalidToken:
            return None
        return session if user.role == "admin" else None


class LaunchLimiter:
    def __init__(self) -> None:
        self._lock = Lock()
        self._attempts: OrderedDict[tuple[str, int], deque[float]] = OrderedDict()

    def retry_after(self, user: User, database_id: int) -> int | None:
        with self._lock:
            now = monotonic()
            cutoff = now - LAUNCH_WINDOW
            # Entries are ordered by their latest admitted attempt. Remove
            # idle users without scanning active users on every request.
            while self._attempts:
                oldest, oldest_attempts = next(iter(self._attempts.items()))
                if oldest_attempts[-1] > cutoff:
                    break
                del self._attempts[oldest]

            keys = (("user", user.id), (user.role, database_id))
            retry = 0
            for key, limit in zip(
                keys, (LAUNCH_LIMIT, DATABASE_LAUNCH_LIMIT), strict=True
            ):
                attempts = self._attempts.get(key)
                if attempts is None:
                    continue
                while attempts and attempts[0] <= cutoff:
                    attempts.popleft()
                if len(attempts) >= limit:
                    retry = max(retry, math.ceil(attempts[0] + LAUNCH_WINDOW - now))
            if retry:
                return retry
            for key in keys:
                self._attempts.setdefault(key, deque()).append(now)
                self._attempts.move_to_end(key)
            return None


class InvalidToken(Exception):
    pass


class LaunchRateLimited(Exception):
    def __init__(self, retry_after: int) -> None:
        self.retry_after = retry_after


class TemporaryLogin(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str
    password: str
    database: str
    expires_at: int


class ExchangeLogin(TemporaryLogin):
    admin_grant: str | None = None


def _available_database(
    db: Session, database_id: int, user: User
) -> tuple[Database, Account]:
    query = (
        select(Database, Account)
        .join(Account, Database.account_id == Account.id)
        .where(Database.id == database_id, Database.engine == "mariadb")
        .execution_options(populate_existing=True)
    )
    if user.role == "client":
        query = query.where(Account.owner_user_id == user.id)
    row = db.execute(query).one_or_none()
    if row is None:
        raise databases.DatabaseNotFound("Database not found.")
    database, account = row
    accounts.require_available(account)
    if account.status != "active" or database.pending_operation is not None:
        raise databases.DatabaseConflict("The database is unavailable for phpMyAdmin.")
    databases.require_published(db, database)
    return database, account


def issue(
    db: Session,
    current: tuple[LoginSession, User],
    database_id: int,
    ip: str,
    limiter: LaunchLimiter,
) -> str:
    session, user = current
    with db.begin():
        _available_database(db, database_id, user)
    retry_after = limiter.retry_after(user, database_id)
    if retry_after is not None:
        raise LaunchRateLimited(retry_after)
    nonce = secrets.token_urlsafe(32)
    token = f"{nonce}.{_token_proof(session, nonce)}"
    with write_transaction(db):
        _available_database(db, database_id, user)
        now = utcnow()
        db.execute(
            delete(PhpMyAdminToken).where(
                or_(
                    PhpMyAdminToken.expires_at <= now,
                    PhpMyAdminToken.session_id == session.id,
                )
            )
        )
        db.add(
            PhpMyAdminToken(
                token_hash=token_hash(token),
                session_id=session.id,
                database_id=database_id,
                expires_at=now + TOKEN_LIFETIME,
                launch_ip=ip,
            )
        )
        audit(
            db, "db.phpmyadmin.issue", f"database:{database_id}", user_id=user.id, ip=ip
        )
    return token


def exchange(
    db: Session,
    agent: AgentClient,
    database_path: Path,
    token: str,
) -> ExchangeLogin:
    with write_transaction(db):
        database_id, launch_ip, session, user = _launch_details(db, token)
        account_id = _available_database(db, database_id, user)[1].id
        db.execute(
            delete(PhpMyAdminToken).where(
                PhpMyAdminToken.token_hash == token_hash(token)
            )
        )
        audit(
            db,
            "db.phpmyadmin.exchange",
            f"database:{database_id}",
            user_id=user.id,
            ip=launch_ip if launch_ip is not None else session.ip,
        )
    with accounts.lock_existing(db, database_path, account_id):
        with db.begin():
            now = utcnow()
            current = db.execute(
                select(LoginSession, User)
                .join(User, User.id == LoginSession.user_id)
                .where(
                    LoginSession.id == session.id,
                    LoginSession.token_hash == session.token_hash,
                    LoginSession.expires_at > now,
                    User.status == "active",
                    User.role == user.role,
                )
                .execution_options(populate_existing=True)
            ).one_or_none()
            if current is None or not full_session(db, current[0], current[1], now):
                raise InvalidToken
            database, account = _available_database(db, database_id, user)
        # Keep the account locked through provisioning so the schema cannot
        # be deleted and recreated under the same name during the exchange.
        try:
            result = asyncio.run(
                asyncio.wait_for(
                    agent.call(
                        "db.temp_user_create",
                        {
                            "user": account.username,
                            "name": database.name,
                            "db_user": database.db_user,
                            "browser": session_binding(session),
                            "admin": user.role == "admin",
                            "dispatch_deadline_ns": monotonic_ns()
                            + PROVISION_TIMEOUT * 1_000_000_000,
                        },
                    ),
                    timeout=PROVISION_TIMEOUT + 1,
                )
            )
        except TimeoutError:
            raise AgentTimeoutError(
                "phpMyAdmin login provisioning timed out."
            ) from None
    try:
        login = TemporaryLogin.model_validate(result)
    except ValidationError:
        raise AgentProtocolError("Agent did not return a database login.") from None
    if (
        login.database != database.name
        or not re.fullmatch(
            r"(?:pma_[0-9]{10}_[a-f0-9]{32}_[xy][a-f0-9]{31}|pma\$[a-f0-9]{28})",
            login.username,
        )
        or not re.fullmatch(r"[a-f0-9]{32}", login.password)
    ):
        raise AgentProtocolError("Agent did not return a valid database login.")
    return ExchangeLogin(
        **login.model_dump(),
        admin_grant=_admin_grant(session, login.expires_at)
        if user.role == "admin"
        else None,
    )
