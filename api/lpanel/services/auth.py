import asyncio
import hashlib
import hmac
import logging
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, suppress
from datetime import UTC, datetime, timedelta
from secrets import token_urlsafe
from threading import BoundedSemaphore, Condition
from typing import Literal

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError
from sqlalchemy import Engine, delete, func, select, update
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from lpanel.config import Settings
from lpanel.db import write_transaction
from lpanel.models import AuthAttempt, EmailToken, OutboxEmail, User
from lpanel.models import Session as LoginSession
from lpanel.services.audit import audit

Role = Literal["admin", "client"]
EmailPurpose = Literal["verify", "reset"]
SESSION_LIFETIME = timedelta(hours=12)
EMAIL_TOKEN_LIFETIME = timedelta(hours=1)
RATE_WINDOW = timedelta(minutes=15)
ATTEMPT_LIMIT = 5
CREDENTIAL_CLEANUP_INTERVAL = 60
CREDENTIAL_CLEANUP_BATCH = 500
LOGIN_HASH_WAIT = 0.25
LOGIN_WORKER_LIMIT = 8
logger = logging.getLogger(__name__)
password_hasher = PasswordHasher(type=Type.ID)
# Bound submissions before handing work to the executor's unbounded queue.
_login_capacity = BoundedSemaphore(LOGIN_WORKER_LIMIT)
_login_workers = ThreadPoolExecutor(
    max_workers=LOGIN_WORKER_LIMIT, thread_name_prefix="lpanel-login"
)
# The API runs in one process. Keep concurrent Argon2 work to about 128 MiB.
_password_hash_slots = Condition()
_available_hash_slots = 2
_priority_hash_waiters = 0
# Do comparable work when an identifier does not match a user.
DUMMY_HASH = (
    "$argon2id$v=19$m=65536,t=3,p=4$/WwhioI3LISWL1Hhoqs1cQ"
    "$+Q4xQsrPw8mj0v69FUsSM1yUu1kwcuS1W1nOwTMcDOA"
)


class RateLimited(Exception):
    pass


class PasswordHashBusy(Exception):
    pass


def utcnow() -> datetime:
    # SQLite's DateTime columns store naive UTC.
    return datetime.now(UTC).replace(tzinfo=None)


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def check_attempt(
    db: Session, action: str, role: Role, ip: str, identity: str | None, now: datetime
) -> list[tuple[str, str]]:
    cutoff = now - RATE_WINDOW
    buckets = [(f"{role}:{action}:ip", ip)]
    if identity is not None:
        buckets.append((f"{role}:{action}:identity", token_hash(identity)))
    for scope, subject in buckets:
        count = db.scalar(
            select(func.count())
            .select_from(AuthAttempt)
            .where(
                AuthAttempt.scope == scope,
                AuthAttempt.subject == subject,
                AuthAttempt.attempted_at > cutoff,
            )
        )
        if count is not None and count >= ATTEMPT_LIMIT:
            raise RateLimited
    return buckets


def charge_attempt(
    db: Session, action: str, role: Role, ip: str, identity: str | None, now: datetime
) -> None:
    # The caller holds SQLite's write lock across the checks and all inserts.
    buckets = check_attempt(db, action, role, ip, identity, now)
    db.execute(delete(AuthAttempt).where(AuthAttempt.attempted_at <= now - RATE_WINDOW))
    db.add_all(
        AuthAttempt(scope=scope, subject=subject, attempted_at=now)
        for scope, subject in buckets
    )
    audit(db, f"auth.{action}_attempt", f"auth:{role}", ip=ip)


@contextmanager
def password_hash_slot(*, wait: float = 0, priority: bool = False) -> Iterator[None]:
    global _available_hash_slots, _priority_hash_waiters

    def available() -> bool:
        return _available_hash_slots > 0 and (priority or _priority_hash_waiters == 0)

    with _password_hash_slots:
        if priority:
            _priority_hash_waiters += 1
        try:
            if not _password_hash_slots.wait_for(available, timeout=wait):
                raise PasswordHashBusy
            _available_hash_slots -= 1
        finally:
            if priority:
                _priority_hash_waiters -= 1
                _password_hash_slots.notify_all()
    try:
        yield
    finally:
        with _password_hash_slots:
            _available_hash_slots += 1
            _password_hash_slots.notify_all()


def purge_expired_credentials(engine: Engine) -> None:
    now = utcnow()
    with Session(engine) as db:
        for model in (LoginSession, EmailToken):
            expired = (
                select(model.id)
                .where(model.expires_at <= now)
                .order_by(model.expires_at, model.id)
                .limit(CREDENTIAL_CLEANUP_BATCH)
            )
            with db.begin():
                due = db.scalar(expired.limit(1))
            if due is not None:
                with write_transaction(db):
                    db.execute(delete(model).where(model.id.in_(expired)))


async def run_credential_cleanup(engine: Engine, stop: asyncio.Event) -> None:
    while not stop.is_set():
        try:
            await asyncio.to_thread(purge_expired_credentials, engine)
        except SQLAlchemyError:
            logger.warning("Could not purge expired credentials.")
        with suppress(TimeoutError):
            await asyncio.wait_for(stop.wait(), timeout=CREDENTIAL_CLEANUP_INTERVAL)


def cancel_sessions(
    db: Session, user_id: int, *, keep_session_id: int | None = None
) -> None:
    statement = delete(LoginSession).where(LoginSession.user_id == user_id)
    if keep_session_id is not None:
        statement = statement.where(LoginSession.id != keep_session_id)
    db.execute(statement)


def replace_password(
    db: Session, user: User, password_hash: str, now: datetime
) -> None:
    user.password_hash = password_hash
    cancel_sessions(db, user.id)
    consume_email_tokens(db, user.id, "reset", now)


def record_auth_action(db: Session, action: str, user_id: int, ip: str) -> None:
    audit(db, action, f"user:{user_id}", user_id=user_id, ip=ip)


def update_client_name(db: Session, user_id: int, name: str, ip: str) -> User | None:
    with write_transaction(db):
        user = db.get(User, user_id, populate_existing=True)
        if user is None or user.role != "client" or user.status != "active":
            return None
        user.name = name
        record_auth_action(db, "client.profile.update", user_id, ip)
        return user


def change_client_password(
    db: Session,
    user: User,
    session: LoginSession,
    current_password: str,
    new_password: str,
    ip: str,
) -> bool:
    user_id, stored_hash = user.id, user.password_hash
    with password_hash_slot():
        with write_transaction(db):
            charge_attempt(db, "password_change", "client", ip, str(user_id), utcnow())
        try:
            password_hasher.verify(stored_hash, current_password)
        except (VerificationError, InvalidHashError):
            return False
        new_hash = password_hasher.hash(new_password)

    with write_transaction(db):
        now = utcnow()
        current = db.scalar(
            select(User)
            .join(LoginSession, LoginSession.user_id == User.id)
            .where(
                User.id == user_id,
                User.role == "client",
                User.status == "active",
                User.password_hash == stored_hash,
                LoginSession.id == session.id,
                LoginSession.token_hash == session.token_hash,
                LoginSession.expires_at > now,
            )
            .execution_options(populate_existing=True)
        )
        if current is None:
            return False
        current.password_hash = new_hash
        cancel_sessions(db, user_id, keep_session_id=session.id)
        consume_email_tokens(db, user_id, "reset", now)
        record_auth_action(db, "auth.password_change", user_id, ip)
    return True


async def login(
    engine: Engine,
    role: Role,
    identifier: str,
    password: str,
    ip: str,
    user_agent: str,
    previous_token: str | None,
) -> tuple[User, str, str] | None:
    def authenticate() -> tuple[User, str, str] | None:
        with Session(engine, expire_on_commit=False) as db:
            return _login(
                db, role, identifier, password, ip, user_agent, previous_token
            )

    if not _login_capacity.acquire(blocking=False):
        raise PasswordHashBusy
    try:
        work = _login_workers.submit(authenticate)
    except BaseException:
        _login_capacity.release()
        raise
    work.add_done_callback(lambda _: _login_capacity.release())
    result = asyncio.wrap_future(work)
    try:
        # A cancelled request must still count against capacity until work ends.
        return await asyncio.shield(result)
    except asyncio.CancelledError:
        result.add_done_callback(lambda completed: completed.exception())
        raise


def _login(
    db: Session,
    role: Role,
    identifier: str,
    password: str,
    ip: str,
    user_agent: str,
    previous_token: str | None,
) -> tuple[User, str, str] | None:
    identifier = identifier.strip().casefold()
    field = User.email if "@" in identifier else User.username
    lookup = select(User).where(field == identifier, User.role == role)
    with db.begin():
        identity = db.scalar(lookup.with_only_columns(User.email)) or identifier
        check_attempt(db, "login", role, ip, identity, utcnow())

    # Check the cookie against a live session for this role before granting
    # priority. Keep the admission wait outside SQLite transactions.
    priority = find_session(db, role, previous_token) is not None
    with password_hash_slot(wait=LOGIN_HASH_WAIT, priority=priority):
        with write_transaction(db):
            user = db.scalar(lookup.execution_options(populate_existing=True))
            identity = user.email if user and user.email else identifier
            charge_attempt(db, "login", role, ip, identity, utcnow())

        if user is not None and (
            user.status != "active"
            or (role == "client" and user.email_verified_at is None)
        ):
            user = None
        stored_hash = user.password_hash if user else DUMMY_HASH
        try:
            password_hasher.verify(stored_hash, password)
        except (VerificationError, InvalidHashError):
            return None
    if user is None:
        return None

    # Recheck under the write lock in case a reset or disable raced verification.
    with write_transaction(db):
        current = db.get(User, user.id, populate_existing=True)
        if (
            current is None
            or current.password_hash != stored_hash
            or current.status != "active"
            or current.role != role
            or (role == "client" and current.email_verified_at is None)
        ):
            return None
        if previous_token:
            db.execute(
                delete(LoginSession).where(
                    LoginSession.token_hash == token_hash(previous_token)
                )
            )
        session_token, csrf_token = token_urlsafe(32), token_urlsafe(32)
        db.add(
            LoginSession(
                user_id=current.id,
                token_hash=token_hash(session_token),
                csrf_token=csrf_token,
                ip=ip,
                user_agent=user_agent,
                expires_at=utcnow() + SESSION_LIFETIME,
            )
        )
        record_auth_action(db, "auth.login", current.id, ip)
    return current, session_token, csrf_token


def find_session(
    db: Session, role: Role, token: str | None
) -> tuple[LoginSession, User] | None:
    if not token:
        return None
    with db.begin():
        row = db.execute(
            select(LoginSession, User)
            .join(User, LoginSession.user_id == User.id)
            .where(
                LoginSession.token_hash == token_hash(token),
                LoginSession.expires_at > utcnow(),
                User.status == "active",
                User.role == role,
            )
        ).one_or_none()
        return (row[0], row[1]) if row else None


def logout(db: Session, session: LoginSession, ip: str) -> None:
    with db.begin():
        user_id = db.scalar(
            delete(LoginSession)
            .where(
                LoginSession.id == session.id,
                LoginSession.token_hash == session.token_hash,
            )
            .returning(LoginSession.user_id)
        )
        if user_id is not None:
            record_auth_action(db, "auth.logout", user_id, ip)


def email_token_for_delivery(secret_key: str, nonce: str) -> str:
    return hmac.digest(
        secret_key.encode(), f"lpanel-email-token:{nonce}".encode(), "sha256"
    ).hex()


def queue_token_message(
    db: Session,
    settings: Settings,
    email: str,
    domain: str,
    purpose: EmailPurpose,
    context: dict[str, object],
) -> tuple[str, datetime]:
    secret_key = settings.secret_key.get_secret_value()
    if not secret_key or not domain:
        raise ValueError("Email token delivery is not configured for this user.")
    nonce = token_urlsafe(32)
    expires = utcnow() + EMAIL_TOKEN_LIFETIME
    # The mail worker can derive the bearer from the nonce and the panel secret.
    db.add(
        OutboxEmail(
            to=email,
            template="verify_email" if purpose == "verify" else "password_reset",
            context={
                **context,
                "panel_url": f"https://{domain}",
                "token_nonce": nonce,
                "expires_at": expires.replace(tzinfo=UTC).isoformat(),
            },
        )
    )
    return token_hash(email_token_for_delivery(secret_key, nonce)), expires


def queue_email_token(
    db: Session, settings: Settings, user: User, purpose: EmailPurpose
) -> None:
    if user.email is None:
        raise ValueError("Email token delivery is not configured for this user.")
    digest, expires = queue_token_message(
        db,
        settings,
        user.email,
        settings.admin_domain if user.role == "admin" else settings.panel_domain,
        purpose,
        {
            "name": user.name,
            "set_password": purpose == "verify"
            and user.role == "client"
            and user.email_verified_at is None,
        },
    )
    db.add(
        EmailToken(user_id=user.id, kind=purpose, token_hash=digest, expires_at=expires)
    )


def request_email_token(
    db: Session,
    settings: Settings,
    role: Role,
    email: str,
    purpose: EmailPurpose,
    ip: str,
) -> None:
    email = email.strip().casefold()
    with write_transaction(db):
        charge_attempt(db, f"request_{purpose}", role, ip, email, utcnow())
        user = db.scalar(
            select(User).where(
                User.email == email, User.role == role, User.status == "active"
            )
        )
        eligible = user is not None and (
            (user.email_verified_at is None)
            if purpose == "verify"
            else (role == "admin" or user.email_verified_at is not None)
        )
        if user is not None and eligible:
            queue_email_token(db, settings, user, purpose)
            record_auth_action(db, f"auth.request_{purpose}", user.id, ip)


def find_email_token(
    db: Session,
    role: Role,
    token: str,
    purpose: EmailPurpose,
    now: datetime,
) -> tuple[User, EmailToken] | None:
    query = (
        select(User, EmailToken)
        .join(EmailToken, EmailToken.user_id == User.id)
        .where(
            EmailToken.token_hash == token_hash(token),
            EmailToken.kind == purpose,
            EmailToken.signup_details.is_(None),
            EmailToken.used_at.is_(None),
            EmailToken.expires_at > now,
            User.role == role,
            User.status == "active",
        )
    )
    if purpose == "verify":
        query = query.where(User.email_verified_at.is_(None))
    elif role == "client":
        query = query.where(User.email_verified_at.is_not(None))
    row = db.execute(query).one_or_none()
    return (row[0], row[1]) if row else None


def invalidate_client_credentials(db: Session, user_id: int, now: datetime) -> None:
    cancel_sessions(db, user_id)
    db.execute(
        update(EmailToken)
        .where(EmailToken.user_id == user_id, EmailToken.used_at.is_(None))
        .values(used_at=now)
    )


def redeem_email_token(
    db: Session,
    role: Role,
    token: str,
    ip: str,
    *,
    purpose: EmailPurpose,
    password: str | None,
) -> bool:
    requires_password = purpose == "reset" or role == "client"
    if requires_password != (password is not None):
        return False
    # Release the read transaction before hashing or acquiring the write lock.
    with db.begin():
        if find_email_token(db, role, token, purpose, utcnow()) is None:
            return False
    new_hash = None
    if password is not None:
        with password_hash_slot():
            new_hash = password_hasher.hash(password)

    with write_transaction(db):
        now = utcnow()
        found = find_email_token(db, role, token, purpose, now)
        if found is None:
            return False
        user, _ = found
        if purpose == "verify":
            user.email_verified_at = now
            consume_email_tokens(db, user.id, purpose, now)
        if new_hash is not None:
            replace_password(db, user, new_hash, now)
        record_auth_action(db, f"auth.{purpose}", user.id, ip)
    return True


def consume_email_tokens(
    db: Session, user_id: int, purpose: EmailPurpose, now: datetime
) -> None:
    db.execute(
        update(EmailToken)
        .where(
            EmailToken.user_id == user_id,
            EmailToken.kind == purpose,
            EmailToken.used_at.is_(None),
        )
        .values(used_at=now)
    )
