import hashlib
import hmac
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from secrets import token_urlsafe
from threading import BoundedSemaphore
from typing import Literal

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError
from pydantic import BaseModel, ConfigDict, ValidationError
from sqlalchemy import delete, func, select, update
from sqlalchemy.orm import Session

from lpanel.config import Settings
from lpanel.db import write_transaction
from lpanel.models import AuthAttempt, EmailToken, Order, OutboxEmail, Plan, User
from lpanel.models import Session as LoginSession
from lpanel.services.audit import audit

Role = Literal["admin", "client"]
EmailPurpose = Literal["verify", "reset"]
SESSION_LIFETIME = timedelta(hours=12)
EMAIL_TOKEN_LIFETIME = timedelta(hours=1)
RATE_WINDOW = timedelta(minutes=15)
ATTEMPT_LIMIT = 5
password_hasher = PasswordHasher(type=Type.ID)
# The API runs in one process. Keep concurrent Argon2 work to about 128 MiB.
_password_hash_slots = BoundedSemaphore(2)
# Do comparable work when an identifier does not match a user.
DUMMY_HASH = (
    "$argon2id$v=19$m=65536,t=3,p=4$/WwhioI3LISWL1Hhoqs1cQ"
    "$+Q4xQsrPw8mj0v69FUsSM1yUu1kwcuS1W1nOwTMcDOA"
)


class RateLimited(Exception):
    pass


class PasswordHashBusy(Exception):
    pass


class SignupDetails(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    order_id: int
    name: str
    plan_id: int
    primary_domain: str
    plan_name: str | None = None
    confirm_only: bool = False


def utcnow() -> datetime:
    # SQLite's DateTime columns store naive UTC.
    return datetime.now(UTC).replace(tzinfo=None)


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def charge_attempt(
    db: Session, action: str, role: Role, ip: str, identity: str, now: datetime
) -> None:
    # The caller holds SQLite's write lock across the checks and all inserts.
    cutoff = now - RATE_WINDOW
    buckets = (
        (f"{role}:{action}:ip", ip),
        (f"{role}:{action}:identity", token_hash(identity)),
    )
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
    db.execute(delete(AuthAttempt).where(AuthAttempt.attempted_at <= cutoff))
    db.add_all(
        AuthAttempt(scope=scope, subject=subject, attempted_at=now)
        for scope, subject in buckets
    )
    audit(db, f"auth.{action}_attempt", f"auth:{role}", ip=ip)


@contextmanager
def password_hash_slot() -> Iterator[None]:
    if not _password_hash_slots.acquire(blocking=False):
        raise PasswordHashBusy
    try:
        yield
    finally:
        _password_hash_slots.release()


def cancel_sessions(db: Session, user_id: int) -> None:
    db.execute(delete(LoginSession).where(LoginSession.user_id == user_id))


def record_auth_action(db: Session, action: str, user_id: int, ip: str) -> None:
    audit(db, action, f"user:{user_id}", user_id=user_id, ip=ip)


def login(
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
    with password_hash_slot():
        with write_transaction(db):
            user = db.scalar(select(User).where(field == identifier, User.role == role))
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


def queue_email_token(
    db: Session,
    settings: Settings,
    user: User,
    purpose: EmailPurpose,
    *,
    signup: SignupDetails | None = None,
) -> None:
    secret_key = settings.secret_key.get_secret_value()
    domain = settings.admin_domain if user.role == "admin" else settings.panel_domain
    if not secret_key or not domain or user.email is None:
        raise ValueError("Email token delivery is not configured for this user.")
    nonce = token_urlsafe(32)
    expires = utcnow() + EMAIL_TOKEN_LIFETIME
    db.add(
        EmailToken(
            user_id=user.id,
            kind=purpose,
            token_hash=token_hash(email_token_for_delivery(secret_key, nonce)),
            expires_at=expires,
            signup_details=signup.model_dump() if signup is not None else None,
        )
    )
    # The mail worker can derive the bearer from the nonce and the panel secret.
    db.add(
        OutboxEmail(
            to=user.email,
            template="verify_email" if purpose == "verify" else "password_reset",
            context={
                "name": signup.name if signup is not None else user.name,
                "primary_domain": signup.primary_domain if signup is not None else None,
                "plan_name": signup.plan_name if signup is not None else None,
                "confirm_order": signup is not None and signup.confirm_only,
                "set_password": purpose == "verify"
                and user.role == "client"
                and user.email_verified_at is None,
                "panel_url": f"https://{domain}",
                "token_nonce": nonce,
                "expires_at": expires.replace(tzinfo=UTC).isoformat(),
            },
        )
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
    *,
    confirm_order: bool,
) -> tuple[User, EmailToken] | None:
    query = (
        select(User, EmailToken)
        .join(EmailToken, EmailToken.user_id == User.id)
        .where(
            EmailToken.token_hash == token_hash(token),
            EmailToken.kind == purpose,
            EmailToken.used_at.is_(None),
            EmailToken.expires_at > now,
            User.role == role,
            User.status == "active",
        )
    )
    if purpose == "verify" and not confirm_order:
        query = query.where(User.email_verified_at.is_(None))
    elif role == "client":
        query = query.where(User.email_verified_at.is_not(None))
    row = db.execute(query).one_or_none()
    if row is None:
        return None
    user, stored_token = row
    signup = stored_token.signup_details
    if confirm_order != (
        isinstance(signup, dict) and signup.get("confirm_only") is True
    ):
        return None
    return user, stored_token


def _apply_signup(
    db: Session, user: User, data: dict[str, object], now: datetime, ip: str
) -> bool:
    try:
        signup = SignupDetails.model_validate(data)
    except ValidationError:
        return False
    order = db.get(Order, signup.order_id)
    if order is None or order.user_id != user.id:
        return False
    if order.status == "rejected" or not signup.plan_name:
        # Rejected orders and older links that did not identify a plan can only
        # verify a mailbox.
        return not signup.confirm_only
    if order.status != "pending" or order.confirmed_at is not None:
        return False
    plan = db.get(Plan, signup.plan_id)
    if plan is None or not plan.is_public:
        return False
    order.plan_id = signup.plan_id
    order.primary_domain = signup.primary_domain
    order.confirmed_at = now
    if not signup.confirm_only:
        user.name = signup.name
    audit(db, "order.confirm", f"order:{order.id}", user_id=user.id, ip=ip)
    return True


def redeem_email_token(
    db: Session,
    role: Role,
    token: str,
    ip: str,
    *,
    purpose: EmailPurpose,
    password: str | None,
    confirm_order: bool = False,
) -> bool:
    if confirm_order and (role != "client" or purpose != "verify"):
        return False
    requires_password = purpose == "reset" or (role == "client" and not confirm_order)
    if requires_password != (password is not None):
        return False
    # Release the read transaction before hashing or acquiring the write lock.
    with db.begin():
        if (
            find_email_token(
                db, role, token, purpose, utcnow(), confirm_order=confirm_order
            )
            is None
        ):
            return False
    new_hash = None
    if password is not None:
        with password_hash_slot():
            new_hash = password_hasher.hash(password)

    with write_transaction(db):
        now = utcnow()
        found = find_email_token(
            db, role, token, purpose, now, confirm_order=confirm_order
        )
        if found is None:
            return False
        user, stored_token = found
        if purpose == "verify":
            if stored_token.signup_details is not None and not _apply_signup(
                db, user, stored_token.signup_details, now, ip
            ):
                return False
            if not confirm_order:
                user.email_verified_at = now
        if new_hash is not None:
            user.password_hash = new_hash
            cancel_sessions(db, user.id)
        kinds = (
            ("verify", "reset")
            if purpose == "verify" and role == "client" and not confirm_order
            else (purpose,)
        )
        db.execute(
            update(EmailToken)
            .where(
                EmailToken.user_id == user.id,
                EmailToken.kind.in_(kinds),
                EmailToken.used_at.is_(None),
            )
            .values(used_at=now)
        )
        if not confirm_order:
            record_auth_action(db, f"auth.{purpose}", user.id, ip)
    return True
