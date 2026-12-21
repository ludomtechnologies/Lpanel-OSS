import asyncio
import hashlib
import hmac
import logging
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from secrets import token_urlsafe
from threading import BoundedSemaphore, Condition
from typing import Literal

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError
from sqlalchemy import Engine, Select, delete, select, update
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from lpanel.config import Settings
from lpanel.db import write_transaction
from lpanel.models import (
    AccountInvitation,
    ApiKey,
    AuthAttempt,
    EmailToken,
    LoginEvent,
    NotificationPreference,
    OutboxEmail,
    RememberedDevice,
    TwoFactorResult,
    User,
)
from lpanel.models import Session as LoginSession
from lpanel.services import login_history, notifications, two_factor_policy
from lpanel.services.audit import audit

Role = Literal["admin", "client"]
UserRole = Literal["admin", "client", "reseller"]
EmailPurpose = Literal["verify", "reset"]
SESSION_LIFETIME = timedelta(hours=12)
CHALLENGE_LIFETIME = timedelta(minutes=10)
REMEMBERED_DEVICE_LIFETIME = timedelta(days=30)
EMAIL_TOKEN_LIFETIME = timedelta(hours=1)
RATE_WINDOW = timedelta(minutes=15)
ATTEMPT_LIMIT = 5
TWO_FACTOR_SOURCE_WINDOW = timedelta(minutes=1)
TWO_FACTOR_SOURCE_LIMIT = 3
THROTTLE_LOG_BUSY_TIMEOUT_MS = 100
MIN_NEW_PASSWORD_LENGTH = 12
MAX_NEW_PASSWORD_LENGTH = 128
CREDENTIAL_CLEANUP_INTERVAL = 60
CREDENTIAL_CLEANUP_BATCH = 500
LOGIN_HASH_WAIT = 0.25
LOGIN_WORKER_LIMIT = 8
PRIORITY_LOGIN_WORKER_LIMIT = 2
logger = logging.getLogger(__name__)
ip_bucket = login_history.ip_bucket
password_hasher = PasswordHasher(type=Type.ID)
# Bound submissions before handing work to the executor's unbounded queue.
_login_capacity = BoundedSemaphore(LOGIN_WORKER_LIMIT)
_login_workers = ThreadPoolExecutor(
    max_workers=LOGIN_WORKER_LIMIT, thread_name_prefix="lpanel-login"
)
_priority_login_capacity = BoundedSemaphore(PRIORITY_LOGIN_WORKER_LIMIT)
_priority_login_workers = ThreadPoolExecutor(
    max_workers=PRIORITY_LOGIN_WORKER_LIMIT, thread_name_prefix="lpanel-priority-login"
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


@dataclass(frozen=True)
class SignIn:
    user: User
    token: str
    csrf_token: str
    pending: Literal["verify", "enroll"] | None


def _host_roles(role: Role) -> tuple[UserRole, ...]:
    return ("client", "reseller") if role == "client" else ("admin",)


class RateLimited(Exception):
    def __init__(self, scope: str = "", window: timedelta = RATE_WINDOW) -> None:
        self.scope = scope
        self.window = window


class PasswordHashBusy(Exception):
    pass


def utcnow() -> datetime:
    # SQLite's DateTime columns store naive UTC.
    return datetime.now(UTC).replace(tzinfo=None)


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _check_buckets(
    db: Session,
    buckets: list[tuple[str, str]],
    now: datetime,
    *,
    window: timedelta = RATE_WINDOW,
    limit: int | None = None,
) -> None:
    attempt_limit = ATTEMPT_LIMIT if limit is None else limit
    for scope, subject in buckets:
        recent = (
            select(AuthAttempt.id)
            .where(
                AuthAttempt.scope == scope,
                AuthAttempt.subject == subject,
                AuthAttempt.attempted_at > now - window,
            )
            .offset(attempt_limit - 1)
            .limit(1)
        )
        if db.scalar(recent) is not None:
            raise RateLimited(scope, window)


def expired_attempts(now: datetime) -> Select[tuple[int]]:
    return (
        select(AuthAttempt.id)
        .where(AuthAttempt.attempted_at <= now - RATE_WINDOW)
        .order_by(AuthAttempt.attempted_at, AuthAttempt.id)
        .limit(CREDENTIAL_CLEANUP_BATCH)
    )


def _record_attempt(db: Session, buckets: list[tuple[str, str]], now: datetime) -> None:
    db.add_all(
        AuthAttempt(scope=scope, subject=subject, attempted_at=now)
        for scope, subject in buckets
    )


def _charge_attempt(
    db: Session,
    action: str,
    role: Role,
    ip: str,
    buckets: list[tuple[str, str]],
    now: datetime,
) -> None:
    _check_buckets(db, buckets, now)
    _record_charged_attempt(db, action, role, ip, buckets, now)


def _record_charged_attempt(
    db: Session,
    action: str,
    role: Role,
    ip: str,
    buckets: list[tuple[str, str]],
    now: datetime,
) -> None:
    db.execute(delete(AuthAttempt).where(AuthAttempt.id.in_(expired_attempts(now))))
    _record_attempt(db, buckets, now)
    audit(db, f"auth.{action}_attempt", f"auth:{role}", ip=ip)


def _attempt_buckets(
    action: str, role: Role, ip: str, identity: str | None
) -> list[tuple[str, str]]:
    buckets = [(f"{role}:{action}:ip", ip_bucket(ip))]
    if identity is not None:
        buckets.append((f"{role}:{action}:identity", token_hash(identity)))
    return buckets


def check_attempt(
    db: Session, action: str, role: Role, ip: str, identity: str | None, now: datetime
) -> None:
    _check_buckets(db, _attempt_buckets(action, role, ip, identity), now)


def charge_attempt(
    db: Session, action: str, role: Role, ip: str, identity: str | None, now: datetime
) -> None:
    # The caller holds SQLite's write lock across the checks and all inserts.
    _charge_attempt(
        db, action, role, ip, _attempt_buckets(action, role, ip, identity), now
    )


def _two_factor_code_buckets(
    role: Role, ip: str, user_id: int
) -> tuple[tuple[str, str], tuple[str, str]]:
    identity = token_hash(str(user_id))
    return (
        (f"{role}:two_factor_code:identity", identity),
        (f"{role}:two_factor_code:pair:{identity}", ip_bucket(ip)),
    )


def check_two_factor_code(
    db: Session, role: Role, ip: str, user_id: int, now: datetime
) -> None:
    identity, pair = _two_factor_code_buckets(role, ip, user_id)
    _check_buckets(db, [identity], now)
    _check_buckets(
        db, [pair], now, window=TWO_FACTOR_SOURCE_WINDOW, limit=TWO_FACTOR_SOURCE_LIMIT
    )


def record_two_factor_code_failure(
    db: Session, role: Role, ip: str, user_id: int, now: datetime
) -> None:
    # Verification and failure accounting share the write transaction that checked the buckets.
    _record_charged_attempt(
        db,
        "two_factor_code",
        role,
        ip,
        list(_two_factor_code_buckets(role, ip, user_id)),
        now,
    )


def charge_two_factor_password_attempt(
    db: Session, role: Role, ip: str, user_id: int, now: datetime
) -> None:
    buckets = [(f"{role}:two_factor_password:identity", token_hash(str(user_id)))]
    _charge_attempt(db, "two_factor_password", role, ip, buckets, now)


def charge_admin_attempt(
    db: Session, action: str, user_id: int, ip: str | None = None
) -> None:
    buckets = [(f"admin:{action}:identity", token_hash(str(user_id)))]
    if ip is not None:
        buckets.append((f"admin:{action}:ip", ip_bucket(ip)))
    # The request's authentication lookup may already hold a reader snapshot.
    db.rollback()
    with write_transaction(db):
        now = utcnow()
        _check_buckets(db, buckets, now, window=timedelta(minutes=10))
        _record_attempt(db, buckets, now)


@contextmanager
def password_hash_slot(*, wait: float = 0, priority: bool = False) -> Iterator[None]:
    global _available_hash_slots, _priority_hash_waiters

    def available() -> bool:
        return _available_hash_slots > 0 and (
            priority or wait == 0 or _priority_hash_waiters == 0
        )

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
        for model, primary_key in (
            (LoginSession, LoginSession.id),
            (EmailToken, EmailToken.id),
            (AccountInvitation, AccountInvitation.id),
            (RememberedDevice, RememberedDevice.token_hash),
        ):
            expired = (
                select(primary_key)
                .where(model.expires_at <= now)
                .order_by(model.expires_at, primary_key)
                .limit(CREDENTIAL_CLEANUP_BATCH)
            )
            with db.begin():
                due = db.scalar(expired.limit(1))
            if due is not None:
                with write_transaction(db):
                    db.execute(delete(model).where(primary_key.in_(expired)))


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
        db.execute(
            update(LoginSession)
            .where(LoginSession.id == keep_session_id, LoginSession.user_id == user_id)
            .values(totp_setup_secret=None, totp_setup_expires_at=None)
        )
    db.execute(statement)
    db.execute(delete(RememberedDevice).where(RememberedDevice.user_id == user_id))


def replace_password(
    db: Session,
    user: User,
    password_hash: str,
    now: datetime,
    *,
    keep_session_id: int | None = None,
) -> None:
    user.password_hash = password_hash
    cancel_sessions(db, user.id, keep_session_id=keep_session_id)
    db.execute(delete(ApiKey).where(ApiKey.user_id == user.id))
    consume_email_tokens(db, user.id, "reset", now)
    clear_login_attempts(db, user)


def clear_login_attempts(db: Session, user: User) -> None:
    role = "admin" if user.role == "admin" else "client"
    for identity in {user.email, user.username} - {None}:
        assert identity is not None
        digest = token_hash(identity)
        db.execute(
            delete(AuthAttempt).where(
                AuthAttempt.scope == f"{role}:login:identity",
                AuthAttempt.subject == digest,
            )
        )
        db.execute(
            delete(AuthAttempt).where(
                AuthAttempt.scope == f"{role}:login:pair:{digest}"
            )
        )


def validate_new_password(password: str) -> None:
    if not MIN_NEW_PASSWORD_LENGTH <= len(password) <= MAX_NEW_PASSWORD_LENGTH:
        raise ValueError(
            f"Use {MIN_NEW_PASSWORD_LENGTH} to {MAX_NEW_PASSWORD_LENGTH} characters."
        )


def record_auth_action(db: Session, action: str, user_id: int, ip: str) -> None:
    audit(db, action, f"user:{user_id}", user_id=user_id, ip=ip)


def record_login_result(
    db: Session,
    user: User | None,
    ip: str,
    *,
    success: bool,
    user_agent: str = "",
    two_factor_result: TwoFactorResult | None = None,
) -> None:
    if success and user is not None:
        _notify_new_login_ip(db, user, ip)
    now = utcnow()
    login_history.record(
        db,
        LoginEvent(
            user_id=user.id if user else None,
            principal=(user.email or user.username) if user else None,
            user_agent=user_agent[:512] or None,
            source="panel",
            external=False,
            occurred_at=now,
            ip=None if ip == "unknown" else ip,
            success=success,
            two_factor_used=two_factor_result
            in {"verified", "recovery", "remembered", "enrolled"},
            two_factor_result=two_factor_result,
        ),
        now,
    )


def _record_login_throttle(
    db: Session,
    role: Role,
    ip: str,
    normalized_ip: str,
    scope: Literal["ip", "pair"],
    user_agent: str,
) -> None:
    try:
        with write_transaction(db, busy_timeout_ms=THROTTLE_LOG_BUSY_TIMEOUT_MS):
            now = utcnow()
            sampled = login_history.record(
                db,
                LoginEvent(
                    source="panel",
                    external=False,
                    occurred_at=now,
                    ip=None if ip == "unknown" else ip,
                    success=False,
                    two_factor_used=False,
                    throttle_bucket=f"{role}:{normalized_ip}",
                    throttle_scope=scope,
                    user_agent=user_agent[:512] or None,
                ),
                now,
            )
            if sampled:
                audit(
                    db,
                    "auth.login_throttled",
                    f"auth:{role}",
                    ip=ip,
                    details={"scope": scope},
                )
    except SQLAlchemyError:
        logger.warning("Could not record a throttled login attempt.")


def update_client_name(db: Session, user_id: int, name: str, ip: str) -> User | None:
    with write_transaction(db):
        user = db.get(User, user_id, populate_existing=True)
        if user is None or user.role != "client" or user.status != "active":
            return None
        user.name = name
        record_auth_action(db, "client.profile.update", user_id, ip)
        return user


def verify_current_password(stored_hash: str, password: str) -> bool:
    with password_hash_slot():
        try:
            return password_hasher.verify(stored_hash, password)
        except (VerificationError, InvalidHashError):
            return False


def change_client_password(
    db: Session,
    user: User,
    session: LoginSession,
    current_password: str,
    new_password: str,
    ip: str,
) -> bool:
    validate_new_password(new_password)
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
        replace_password(db, current, new_hash, now, keep_session_id=session.id)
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
    remembered_token: str | None = None,
) -> SignIn | None:
    def authenticate(*, priority: bool = False) -> SignIn | None:
        with Session(engine, expire_on_commit=False) as db:
            return _login(
                db,
                role,
                identifier,
                password,
                ip,
                user_agent,
                previous_token,
                remembered_token,
                priority=priority,
            )

    if previous_token:

        def authenticate_priority() -> tuple[bool, SignIn | None]:
            with Session(engine) as db:
                live = (
                    find_session(db, role, previous_token, include_reseller=True)
                    is not None
                )
            return live, authenticate(priority=True) if live else None

        live, result = await _run_login_work(
            _priority_login_workers, _priority_login_capacity, authenticate_priority
        )
        if live:
            return result
    return await _run_login_work(_login_workers, _login_capacity, authenticate)


async def _run_login_work[T](
    executor: ThreadPoolExecutor, capacity: BoundedSemaphore, work: Callable[[], T]
) -> T:
    if not capacity.acquire(blocking=False):
        raise PasswordHashBusy
    try:
        future = executor.submit(work)
    except BaseException:
        capacity.release()
        raise
    future.add_done_callback(lambda _: capacity.release())
    result = asyncio.wrap_future(future)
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
    remembered_token: str | None,
    *,
    priority: bool,
) -> SignIn | None:
    identifier = identifier.strip().casefold()
    field = User.email if "@" in identifier else User.username
    lookup = select(User).where(field == identifier, User.role.in_(_host_roles(role)))
    normalized_ip = ip_bucket(ip)

    def buckets(user: User | None) -> tuple[list[tuple[str, str]], tuple[str, str]]:
        identity = (user.email or user.username or identifier) if user else identifier
        digest = token_hash(identity)
        return [
            (f"{role}:login:ip", normalized_ip),
            (f"{role}:login:pair:{digest}", normalized_ip),
        ], (f"{role}:login:identity", digest)

    try:
        with db.begin():
            ip_buckets, _ = buckets(db.scalar(lookup))
            _check_buckets(db, ip_buckets, utcnow())
        with password_hash_slot(wait=LOGIN_HASH_WAIT, priority=priority):
            with write_transaction(db):
                user = db.scalar(lookup.execution_options(populate_existing=True))
                ip_buckets, identity_bucket = buckets(user)
                _charge_attempt(db, "login", role, ip, ip_buckets, utcnow())

            eligible = (
                user is not None
                and user.status == "active"
                and (role == "admin" or user.email_verified_at is not None)
            )
            stored_hash = (
                user.password_hash if user is not None and eligible else DUMMY_HASH
            )
            try:
                password_hasher.verify(stored_hash, password)
            except (VerificationError, InvalidHashError):
                eligible = False
    except RateLimited as error:
        scope: Literal["ip", "pair"] = (
            "ip" if error.scope == f"{role}:login:ip" else "pair"
        )
        _record_login_throttle(db, role, ip, normalized_ip, scope, user_agent)
        raise
    if user is None or not eligible:
        limited = False
        observed_hash = user.password_hash if user else None
        with write_transaction(db):
            current = db.scalar(lookup.execution_options(populate_existing=True))
            if (current.password_hash if current else None) == observed_hash:
                now = utcnow()
                try:
                    _check_buckets(db, [identity_bucket], now)
                except RateLimited:
                    limited = True
                else:
                    _record_attempt(db, [identity_bucket], now)
            rejected = current if current and user and current.id == user.id else None
            record_login_result(db, rejected, ip, success=False, user_agent=user_agent)
        if limited:
            raise RateLimited
        return None

    # Recheck under the write lock in case a reset or disable raced verification.
    with write_transaction(db):
        current = db.get(User, user.id, populate_existing=True)
        if (
            current is None
            or current.password_hash != stored_hash
            or current.status != "active"
            or current.role not in _host_roles(role)
            or (role == "client" and current.email_verified_at is None)
        ):
            record_login_result(
                db,
                current if current and current.role == role else None,
                ip,
                success=False,
                user_agent=user_agent,
            )
            return None
        if previous_token:
            db.execute(
                delete(LoginSession).where(
                    LoginSession.token_hash == token_hash(previous_token),
                    LoginSession.user_id.in_(
                        select(User.id).where(User.role.in_(_host_roles(role)))
                    ),
                )
            )
        now = utcnow()
        remembered = (
            current.two_factor_enabled
            and remembered_token
            and db.scalar(
                select(RememberedDevice.token_hash).where(
                    RememberedDevice.token_hash == token_hash(remembered_token),
                    RememberedDevice.user_id == current.id,
                    RememberedDevice.expires_at > now,
                )
            )
        )
        pending: Literal["verify", "enroll"] | None = None
        if current.two_factor_enabled and not remembered:
            pending = "verify"
        elif two_factor_policy.enrollment_required(db, current, now):
            pending = "enroll"
        result = issue_session(db, current, ip, user_agent, pending=pending)
        if pending is None:
            record_auth_action(db, "auth.login", current.id, ip)
            record_login_result(
                db,
                current,
                ip,
                success=True,
                user_agent=user_agent,
                two_factor_result="remembered" if remembered else None,
            )
        else:
            record_auth_action(db, "auth.two_factor_challenge", current.id, ip)
    return result


def issue_session(
    db: Session,
    user: User,
    ip: str,
    user_agent: str,
    *,
    pending: Literal["verify", "enroll"] | None = None,
) -> SignIn:
    token, csrf_token = token_urlsafe(32), token_urlsafe(32)
    db.add(
        LoginSession(
            user_id=user.id,
            token_hash=token_hash(token),
            csrf_token=csrf_token,
            ip=ip,
            user_agent=user_agent,
            two_factor_pending=pending,
            expires_at=utcnow() + (CHALLENGE_LIFETIME if pending else SESSION_LIFETIME),
        )
    )
    return SignIn(user, token, csrf_token, pending)


def _notify_new_login_ip(db: Session, user: User, ip: str) -> None:
    if ip == "unknown" or user.role not in ("admin", "client"):
        return
    kind = notifications.EventKind.LOGIN_NEW_IP
    if not notifications.enabled(
        db.get(NotificationPreference, user.id), notifications.defaults(db), kind
    ):
        return
    recent = select(LoginEvent.id).where(
        LoginEvent.user_id == user.id,
        LoginEvent.source == "panel",
        LoginEvent.success.is_(True),
        LoginEvent.ip.is_not(None),
        LoginEvent.occurred_at >= utcnow() - login_history.RETENTION,
    )
    if (
        db.scalar(recent.limit(1)) is not None
        and db.scalar(recent.where(LoginEvent.ip == ip).limit(1)) is None
    ):
        notifications.publish(
            db,
            kind,
            f"user:{user.id}",
            f"{ip}:{utcnow().date().isoformat()}",
            f"Your panel account signed in from {ip}, an IP not seen in the last 30 days.",
            user=user,
        )


def find_session(
    db: Session,
    role: Role,
    token: str | None,
    *,
    include_reseller: bool = False,
    allow_pending: bool = False,
) -> tuple[LoginSession, User] | None:
    if not token:
        return None
    with db.begin():
        return find_session_in_transaction(
            db,
            role,
            token,
            include_reseller=include_reseller,
            allow_pending=allow_pending,
        )


def find_session_in_transaction(
    db: Session,
    role: Role,
    token: str,
    *,
    include_reseller: bool = False,
    allow_pending: bool = False,
) -> tuple[LoginSession, User] | None:
    now = utcnow()
    row = db.execute(
        select(LoginSession, User)
        .join(User, LoginSession.user_id == User.id)
        .where(
            LoginSession.token_hash == token_hash(token),
            LoginSession.expires_at > now,
            User.status == "active",
            User.role.in_(_host_roles(role) if include_reseller else (role,)),
        )
        .execution_options(populate_existing=True)
    ).one_or_none()
    if row is None or (not allow_pending and not full_session(db, row[0], row[1], now)):
        return None
    return row[0], row[1]


def session_two_factor_step(
    db: Session, session: LoginSession, user: User, now: datetime
) -> Literal["verify", "enroll"] | None:
    if session.two_factor_pending:
        return session.two_factor_pending
    if two_factor_policy.enrollment_required(db, user, now):
        return "enroll"
    return None


def full_session(db: Session, session: LoginSession, user: User, now: datetime) -> bool:
    return session_two_factor_step(db, session, user, now) is None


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
            and user.role != "admin"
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
                User.email == email,
                User.role.in_(_host_roles(role)),
                User.status == "active",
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
            User.role.in_(_host_roles(role)),
            User.status == "active",
        )
    )
    if purpose == "verify":
        query = query.where(User.email_verified_at.is_(None))
    elif role == "client":
        query = query.where(User.email_verified_at.is_not(None))
    row = db.execute(query).one_or_none()
    return (row[0], row[1]) if row else None


def invalidate_user_credentials(db: Session, user_id: int, now: datetime) -> None:
    cancel_sessions(db, user_id)
    db.execute(delete(ApiKey).where(ApiKey.user_id == user_id))
    db.execute(
        update(EmailToken)
        .where(EmailToken.user_id == user_id, EmailToken.used_at.is_(None))
        .values(used_at=now)
    )
    revoke_invitations(db, user_id)


def revoke_invitations(db: Session, user_id: int) -> None:
    db.execute(delete(AccountInvitation).where(AccountInvitation.invited_by == user_id))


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
        validate_new_password(password)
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
