import math
import re
import sqlite3
from datetime import UTC, datetime
from ipaddress import IPv6Address, ip_address, ip_network
from secrets import token_hex, token_urlsafe
from threading import Lock
from time import monotonic

from sqlalchemy import delete, func, select
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from lpanel.db import write_transaction
from lpanel.models import ApiKey, AuditLog, User
from lpanel.models import Session as LoginSession
from lpanel.services.api_key_scopes import (
    PERMISSIONS,
    READ_METHODS,
    Access,
    Area,
    permits,
)
from lpanel.services.audit import audit
from lpanel.services.auth import Role, ip_bucket, token_hash, utcnow

TOKEN_PATTERN = re.compile(r"lpk_[A-Za-z0-9_-]{43}", re.ASCII)
MAX_KEYS = 20
KEY_REQUEST_LIMIT = 120
SOURCE_REQUEST_LIMIT = 600
SOURCE_BUCKET_LIMIT = 4096
WINDOW_SECONDS = 60
AUTH_BUSY_TIMEOUT_MS = 1000
READ_AUDIT_LIMIT = 1000
READ_AUDIT_ACTION = "api_key.read"


class InvalidKey(Exception):
    pass


class InvalidSession(Exception):
    pass


class PermissionDenied(Exception):
    pass


class InvalidKeySettings(Exception):
    pass


class KeyLimit(Exception):
    pass


class AuthenticationBusy(Exception):
    pass


class RateLimited(Exception):
    def __init__(self, retry_after: int) -> None:
        self.retry_after = retry_after


class SourceLimiter:
    """Bound bearer attempts before looking up any credential in SQLite."""

    def __init__(self) -> None:
        self._lock = Lock()
        self._window = -1
        self._counts: dict[str, int] = {}
        self._overflow = 0

    def charge(self, ip: str) -> None:
        subject = ip_bucket(ip)
        with self._lock:
            now = monotonic()
            window = int(now) // WINDOW_SECONDS
            if self._window != window:
                self._window = window
                self._counts.clear()
                self._overflow = 0
            count = self._counts.get(subject)
            overflow = count is None and len(self._counts) >= SOURCE_BUCKET_LIMIT
            # Keep a shared budget for new sources after the table fills.
            if count is None:
                count = self._overflow if overflow else 0
            if count >= SOURCE_REQUEST_LIMIT:
                raise RateLimited(math.ceil((window + 1) * WINDOW_SECONDS - now))
            if overflow:
                self._overflow = count + 1
            else:
                self._counts[subject] = count + 1


def normalize_networks(values: list[str]) -> list[str]:
    result = []
    for value in values:
        try:
            if "%" in value:
                raise ValueError
            network = ip_network(value.strip())
        except ValueError:
            raise InvalidKeySettings(
                "Enter valid IP addresses or CIDR networks with host bits cleared."
            ) from None
        if (
            isinstance(network.network_address, IPv6Address)
            and network.network_address.ipv4_mapped is not None
        ):
            network = ip_network(
                (network.network_address.ipv4_mapped, network.prefixlen - 96)
            )
        result.append(str(network))
    return list(dict.fromkeys(result))


def _ip_allowed(source: str, networks: list[str]) -> bool:
    if not networks:
        return True
    try:
        address = ip_address(source)
    except ValueError:
        return False
    if isinstance(address, IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return any(address in ip_network(network) for network in networks)


def list_keys(db: Session, user: User, role: Role) -> list[ApiKey]:
    with db.begin():
        return list(
            db.scalars(
                select(ApiKey)
                .where(ApiKey.user_id == user.id, ApiKey.role == role)
                .order_by(ApiKey.created_at.desc(), ApiKey.id)
            )
        )


def create_key(
    db: Session,
    session: LoginSession,
    role: Role,
    ip: str,
    *,
    name: str,
    scopes: dict[Area, Access],
    expires_at: datetime,
    allowed_ips: list[str],
) -> tuple[ApiKey, str]:
    available = PERMISSIONS[role]
    for area, access in scopes.items():
        if access not in available.get(area, set()):
            raise InvalidKeySettings("That permission is unavailable in this panel.")

    token = f"lpk_{token_urlsafe(32)}"
    try:
        expiry = expires_at.astimezone(UTC).replace(tzinfo=None)
    except (OverflowError, ValueError):
        raise InvalidKeySettings("Enter a valid expiry time.") from None
    networks = normalize_networks(allowed_ips)
    with write_transaction(db):
        now = utcnow()
        # Password recovery deletes sessions and keys under the same write lock.
        user_id = db.scalar(
            select(LoginSession.user_id)
            .join(User, User.id == LoginSession.user_id)
            .where(
                LoginSession.id == session.id,
                LoginSession.token_hash == session.token_hash,
                LoginSession.expires_at > now,
                User.role == role,
                User.status == "active",
            )
        )
        if user_id is None:
            raise InvalidSession
        if expiry <= now:
            raise InvalidKeySettings("Set an expiry time in the future.")
        # Keep personal key inventory bounded, including expired records.
        db.execute(
            delete(ApiKey).where(ApiKey.user_id == user_id, ApiKey.expires_at <= now)
        )
        count = db.scalar(
            select(func.count()).select_from(ApiKey).where(ApiKey.user_id == user_id)
        )
        if count is not None and count >= MAX_KEYS:
            raise KeyLimit
        key = ApiKey(
            id=token_hex(16),
            user_id=user_id,
            role=role,
            name=name,
            token_hash=token_hash(token),
            scopes=dict(scopes),
            allowed_ips=networks,
            created_at=now,
            expires_at=expiry,
        )
        db.add(key)
        audit(db, "api_key.create", f"api_key:{key.id}", user_id=user_id, ip=ip)
    return key, token


def revoke_key(db: Session, user: User, role: Role, key_id: str, ip: str) -> bool:
    with write_transaction(db):
        revoked = db.scalar(
            delete(ApiKey)
            .where(ApiKey.id == key_id, ApiKey.user_id == user.id, ApiKey.role == role)
            .returning(ApiKey.id)
        )
        if revoked is None:
            return False
        audit(db, "api_key.revoke", f"api_key:{revoked}", user_id=user.id, ip=ip)
    return True


def authenticate(
    db: Session,
    token: str,
    role: Role,
    area: Area,
    method: str,
    route: str,
    ip: str,
) -> tuple[User, Access]:
    query = (
        select(ApiKey, User)
        .join(User, User.id == ApiKey.user_id)
        .where(
            ApiKey.token_hash == token_hash(token),
            ApiKey.role == role,
            User.role == role,
            User.status == "active",
        )
        .execution_options(populate_existing=True)
    )

    def authorized(now: datetime) -> tuple[ApiKey, User, Access, int]:
        row = db.execute(query).one_or_none()
        if (
            row is None
            or row[0].expires_at <= now
            or not _ip_allowed(ip, row[0].allowed_ips)
        ):
            raise InvalidKey
        key, user = row
        access = key.scopes.get(area)
        if not permits(access, method):
            raise PermissionDenied
        epoch = now.replace(tzinfo=UTC).timestamp()
        window = int(epoch) // WINDOW_SECONDS
        if key.rate_window == window and key.rate_count >= KEY_REQUEST_LIMIT:
            raise RateLimited(math.ceil((window + 1) * WINDOW_SECONDS - epoch))
        return key, user, access, window

    # Rejected requests need no write lock. Recheck under the write lock so a
    # committed revocation, role change or rate charge cannot be missed.
    try:
        with db.begin():
            db.connection(
                execution_options={"sqlite_busy_timeout_ms": AUTH_BUSY_TIMEOUT_MS}
            )
            authorized(utcnow())
        with write_transaction(db, busy_timeout_ms=AUTH_BUSY_TIMEOUT_MS):
            now = utcnow()
            key, user, access, window = authorized(now)
            key.rate_count = key.rate_count + 1 if key.rate_window == window else 1
            key.rate_window = window
            key.last_used_at = now
            is_read = method in READ_METHODS
            if is_read:
                # Make room in this actor's read history under the SQLite write lock.
                actor_reads = (AuditLog.user_id == user.id) & (
                    AuditLog.action == READ_AUDIT_ACTION
                )
                cutoff = (
                    select(AuditLog.id)
                    .where(actor_reads)
                    .order_by(AuditLog.id.desc())
                    .offset(READ_AUDIT_LIMIT - 1)
                    .limit(1)
                    .scalar_subquery()
                )
                db.execute(delete(AuditLog).where(actor_reads, AuditLog.id <= cutoff))
            audit(
                db,
                READ_AUDIT_ACTION if is_read else "api_key.use",
                f"api_key:{key.id}",
                user_id=user.id,
                ip=ip,
                details={"method": method, "route": route},
            )
    except OperationalError as error:
        if isinstance(error.orig, sqlite3.Error) and (
            getattr(error.orig, "sqlite_errorcode", 0) & 0xFF
        ) in {sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED}:
            raise AuthenticationBusy from None
        raise
    return user, access
