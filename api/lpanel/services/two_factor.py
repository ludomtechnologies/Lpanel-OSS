import base64
import hmac
import re
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from secrets import token_hex, token_urlsafe
from typing import Literal

import pyotp
from cryptography.fernet import Fernet, InvalidToken
from pyotp.exceptions import OTPVerificationError
from qrcode import QRCode  # type: ignore[import-untyped]
from sqlalchemy import delete, or_, select
from sqlalchemy.orm import Session

from lpanel.db import write_transaction
from lpanel.models import ApiKey, AuthAttempt, RememberedDevice, User
from lpanel.models import Session as LoginSession
from lpanel.services import auth, two_factor_policy
from lpanel.services.audit import audit


class SessionExpired(Exception):
    pass


class InvalidCredentials(Exception):
    pass


class FactorConflict(ValueError):
    pass


class Unavailable(Exception):
    pass


class UserNotFound(ValueError):
    pass


def require_configured(secret_key: str) -> None:
    if not secret_key:
        raise Unavailable


def _cipher(secret: str) -> Fernet:
    require_configured(secret)
    key = hmac.digest(secret.encode(), b"lpanel-authenticator-secret", "sha256")
    return Fernet(base64.urlsafe_b64encode(key))


def _step(cipher: Fernet, seed: str, code: str, now: datetime) -> int | None:
    if re.fullmatch(r"[0-9]{6}", code) is None:
        return None
    try:
        totp = pyotp.TOTP(cipher.decrypt(seed.encode()).decode("ascii"))
    except (InvalidToken, UnicodeError):
        raise Unavailable from None
    try:
        return totp.verify_and_get_timecode(
            code, for_time=now.replace(tzinfo=UTC), valid_window=1
        )
    except OTPVerificationError:
        return None


def _use_authenticator(user: User, cipher: Fernet, code: str, now: datetime) -> bool:
    if user.totp_secret is None:
        return False
    step = _step(cipher, user.totp_secret, code, now)
    if step is None or (
        user.totp_last_step is not None and step <= user.totp_last_step
    ):
        return False
    user.totp_last_step = step
    return True


def _use_recovery_code(user: User, code: str) -> bool:
    normalized = code.replace("-", "").upper()
    if re.fullmatch(r"[0-9A-F]{32}", normalized) is None:
        return False
    digest = auth.token_hash(normalized)
    hashes = user.recovery_code_hashes or []
    remaining = [stored for stored in hashes if not hmac.compare_digest(stored, digest)]
    if len(hashes) == len(remaining):
        return False
    user.recovery_code_hashes = remaining
    return True


def _recovery_codes(user: User) -> list[str]:
    values = [token_hex(16).upper() for _ in range(10)]
    user.recovery_code_hashes = [auth.token_hash(value) for value in values]
    return ["-".join(value[i : i + 8] for i in range(0, 32, 8)) for value in values]


def _current(
    db: Session, role: auth.Role, token: str, *, allow_pending: bool
) -> tuple[LoginSession, User]:
    current = auth.find_session_in_transaction(
        db, role, token, allow_pending=allow_pending
    )
    if current is None:
        raise SessionExpired
    return current


@contextmanager
def password_checked(
    db: Session,
    role: auth.Role,
    token: str,
    password: str,
    ip: str,
    *,
    allow_enrollment: bool = False,
) -> Iterator[tuple[LoginSession, User]]:
    with write_transaction(db):
        session, user = _current(db, role, token, allow_pending=allow_enrollment)
        if session.two_factor_pending == "verify":
            raise SessionExpired
        password_hash = user.password_hash
        auth.charge_two_factor_password_attempt(db, role, ip, user.id, auth.utcnow())
    if not auth.verify_current_password(password_hash, password):
        raise InvalidCredentials
    with write_transaction(db):
        session, user = _current(db, role, token, allow_pending=allow_enrollment)
        if (
            session.two_factor_pending == "verify"
            or user.password_hash != password_hash
        ):
            raise SessionExpired
        yield session, user


def start_setup(
    db: Session,
    role: auth.Role,
    token: str,
    password: str,
    ip: str,
    secret_key: str,
    host: str,
) -> tuple[str, list[list[bool]]]:
    cipher = _cipher(secret_key)
    seed = pyotp.random_base32()
    with password_checked(db, role, token, password, ip, allow_enrollment=True) as (
        session,
        user,
    ):
        session.totp_setup_secret = cipher.encrypt(seed.encode()).decode("ascii")
        session.totp_setup_expires_at = auth.utcnow() + auth.CHALLENGE_LIFETIME
        name = user.email or user.username or str(user.id)
        auth.record_auth_action(db, "auth.two_factor_setup", user.id, ip)
    qr = QRCode()
    qr.add_data(
        pyotp.TOTP(seed).provisioning_uri(
            name=name, issuer_name=f"LUDOM PANEL ({host})"
        )
    )
    matrix: list[list[bool]] = qr.get_matrix()
    return seed, matrix


def _revoke_factor_credentials(db: Session, user: User) -> None:
    auth.cancel_sessions(db, user.id)
    db.execute(delete(ApiKey).where(ApiKey.user_id == user.id))


def finish_setup(
    db: Session,
    role: auth.Role,
    token: str,
    code: str,
    current_code: str | None,
    ip: str,
    secret_key: str,
) -> tuple[auth.SignIn, list[str]]:
    cipher = _cipher(secret_key)
    with write_transaction(db):
        session, user = _current(db, role, token, allow_pending=True)
        now = auth.utcnow()
        if session.two_factor_pending == "verify":
            raise SessionExpired
        seed = session.totp_setup_secret
        if (
            seed is None
            or session.totp_setup_expires_at is None
            or session.totp_setup_expires_at <= now
        ):
            raise FactorConflict(
                "Start authenticator setup again. The setup has expired."
            )
        auth.check_two_factor_code(db, role, ip, user.id, now)
        step = _step(cipher, seed, code, now)
        if step is None or (
            user.two_factor_enabled
            and not _use_authenticator(user, cipher, current_code or "", now)
        ):
            auth.record_two_factor_code_failure(db, role, ip, user.id, now)
            if session.two_factor_pending == "enroll":
                auth.record_login_result(
                    db,
                    user,
                    ip,
                    success=False,
                    user_agent=session.user_agent,
                    two_factor_result="invalid",
                )
        else:
            action = "replace" if user.two_factor_enabled else "enroll"
            user.totp_secret = seed
            user.totp_last_step = step
            codes = _recovery_codes(user)
            _revoke_factor_credentials(db, user)
            result = auth.issue_session(db, user, ip, session.user_agent)
            auth.record_auth_action(db, f"auth.two_factor_{action}", user.id, ip)
            if session.two_factor_pending == "enroll":
                auth.record_auth_action(db, "auth.login", user.id, ip)
                auth.record_login_result(
                    db,
                    user,
                    ip,
                    success=True,
                    user_agent=session.user_agent,
                    two_factor_result="enrolled",
                )
            return result, codes
    raise InvalidCredentials


def verify(
    db: Session,
    role: auth.Role,
    token: str,
    code: str,
    ip: str,
    secret_key: str,
    *,
    remember: bool,
) -> tuple[auth.SignIn, str | None]:
    with write_transaction(db):
        session, user = _current(db, role, token, allow_pending=True)
        if session.two_factor_pending != "verify" or not user.two_factor_enabled:
            raise SessionExpired
        now = auth.utcnow()
        auth.check_two_factor_code(db, role, ip, user.id, now)
        method: Literal["verified", "recovery"] | None = None
        if _use_recovery_code(user, code):
            method = "recovery"
        elif _use_authenticator(user, _cipher(secret_key), code, now):
            method = "verified"
        if method is None:
            auth.record_two_factor_code_failure(db, role, ip, user.id, now)
            auth.record_login_result(
                db,
                user,
                ip,
                success=False,
                user_agent=session.user_agent,
                two_factor_result="invalid",
            )
        else:
            db.delete(session)
            remembered = _remember_device(db, user, now) if remember else None
            result = auth.issue_session(db, user, ip, session.user_agent)
            auth.record_auth_action(db, "auth.login", user.id, ip)
            auth.record_login_result(
                db,
                user,
                ip,
                success=True,
                user_agent=session.user_agent,
                two_factor_result=method,
            )
            return result, remembered
    raise InvalidCredentials


def _remember_device(db: Session, user: User, now: datetime) -> str:
    # Keep only the newest ten browser grants for each user.
    old = (
        select(RememberedDevice.token_hash)
        .where(RememberedDevice.user_id == user.id)
        .order_by(RememberedDevice.expires_at.desc(), RememberedDevice.token_hash)
        .offset(9)
        .limit(-1)
    )
    db.execute(delete(RememberedDevice).where(RememberedDevice.token_hash.in_(old)))
    token = token_urlsafe(32)
    db.add(
        RememberedDevice(
            token_hash=auth.token_hash(token),
            user_id=user.id,
            expires_at=now + auth.REMEMBERED_DEVICE_LIFETIME,
        )
    )
    return token


def _clear_factor(db: Session, user: User) -> None:
    user.totp_secret = None
    user.totp_last_step = None
    user.recovery_code_hashes = None
    _revoke_factor_credentials(db, user)
    role = "admin" if user.role == "admin" else "client"
    identity = auth.token_hash(str(user.id))
    db.execute(
        delete(AuthAttempt).where(
            or_(
                AuthAttempt.scope.in_(
                    {
                        f"{role}:two_factor_code:identity",
                        f"{role}:two_factor_password:identity",
                    }
                )
                & (AuthAttempt.subject == identity),
                AuthAttempt.scope == f"{role}:two_factor_code:pair:{identity}",
            )
        )
    )


def disable(
    db: Session,
    role: auth.Role,
    token: str,
    password: str,
    code: str,
    ip: str,
    secret_key: str,
) -> auth.SignIn:
    with password_checked(db, role, token, password, ip) as (session, user):
        if not user.two_factor_enabled:
            raise FactorConflict("Two-factor sign-in is already disabled.")
        now = auth.utcnow()
        deadline = two_factor_policy.enrollment_deadline(db, user)
        if deadline is not None and deadline <= now.replace(tzinfo=UTC):
            raise FactorConflict("Two-factor sign-in is required for this account.")
        auth.check_two_factor_code(db, role, ip, user.id, now)
        if not _use_authenticator(user, _cipher(secret_key), code, now):
            auth.record_two_factor_code_failure(db, role, ip, user.id, now)
        else:
            _clear_factor(db, user)
            auth.record_auth_action(db, "auth.two_factor_disable", user.id, ip)
            return auth.issue_session(db, user, ip, session.user_agent)
    raise InvalidCredentials


def reset(
    db: Session,
    user_id: int,
    *,
    actor_id: int | None = None,
    ip: str | None = None,
) -> None:
    user = db.get(User, user_id, populate_existing=True)
    if user is None or (actor_id is not None and user.role != "client"):
        raise UserNotFound("User not found.")
    _clear_factor(db, user)
    audit(db, "auth.two_factor_reset", f"user:{user.id}", user_id=actor_id, ip=ip)


def reset_client(
    db: Session,
    token: str,
    password: str,
    code: str,
    user_id: int,
    ip: str,
    secret_key: str,
) -> None:
    with password_checked(db, "admin", token, password, ip) as (_, actor):
        if not actor.two_factor_enabled:
            raise FactorConflict(
                "Set up two-factor sign-in on your administrator account first."
            )
        now = auth.utcnow()
        auth.check_two_factor_code(db, "admin", ip, actor.id, now)
        if not _use_authenticator(actor, _cipher(secret_key), code, now):
            auth.record_two_factor_code_failure(db, "admin", ip, actor.id, now)
        else:
            reset(db, user_id, actor_id=actor.id, ip=ip)
            return
    raise InvalidCredentials
