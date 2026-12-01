import asyncio
import hmac
import math
import re
import secrets
from collections import OrderedDict, deque
from datetime import timedelta
from pathlib import Path
from threading import Lock
from time import monotonic, monotonic_ns

from pydantic import BaseModel, ConfigDict, ValidationError
from sqlalchemy import delete, or_, select
from sqlalchemy.orm import Session

from lpanel.agent import AgentClient, AgentProtocolError, AgentTimeoutError
from lpanel.db import write_transaction
from lpanel.models import Account, Database, PhpMyAdminToken, User
from lpanel.models import Session as LoginSession
from lpanel.services import accounts, databases
from lpanel.services.audit import audit
from lpanel.services.auth import token_hash, utcnow

TOKEN_LIFETIME = timedelta(seconds=30)
TOKEN_PATTERN = r"^[A-Za-z0-9_-]{43}\.[a-f0-9]{64}$"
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


def _available_database(
    db: Session, database_id: int, user: User
) -> tuple[Database, Account]:
    query = (
        select(Database, Account)
        .join(Account, Database.account_id == Account.id)
        .where(Database.id == database_id)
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
) -> TemporaryLogin:
    with write_transaction(db):
        digest = token_hash(token)
        row = db.execute(
            select(PhpMyAdminToken.database_id, LoginSession, User)
            .join(LoginSession, LoginSession.id == PhpMyAdminToken.session_id)
            .join(User, User.id == LoginSession.user_id)
            .where(
                PhpMyAdminToken.token_hash == digest,
                PhpMyAdminToken.expires_at > utcnow(),
                LoginSession.expires_at > utcnow(),
                User.status == "active",
            )
        ).one_or_none()
        if row is None:
            raise InvalidToken
        database_id, session, user = row
        nonce, _, proof = token.partition(".")
        if not hmac.compare_digest(proof, _token_proof(session, nonce)):
            raise InvalidToken
        account_id = _available_database(db, database_id, user)[1].id
        db.execute(delete(PhpMyAdminToken).where(PhpMyAdminToken.token_hash == digest))
        audit(
            db,
            "db.phpmyadmin.exchange",
            f"database:{database_id}",
            user_id=user.id,
            ip=session.ip,
        )
    with accounts.lock_existing(db, database_path, account_id):
        with db.begin():
            if (
                db.scalar(
                    select(LoginSession.id)
                    .join(User, User.id == LoginSession.user_id)
                    .where(
                        LoginSession.id == session.id,
                        LoginSession.token_hash == session.token_hash,
                        LoginSession.expires_at > utcnow(),
                        User.status == "active",
                        User.role == user.role,
                    )
                )
                is None
            ):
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
            r"pma_[0-9]{10}_[a-f0-9]{32}_[xy][a-f0-9]{31}", login.username
        )
        or not re.fullmatch(r"[a-f0-9]{32}", login.password)
    ):
        raise AgentProtocolError("Agent did not return a valid database login.")
    return login
