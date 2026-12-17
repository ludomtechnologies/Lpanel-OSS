from collections.abc import Callable, Sequence
from datetime import datetime
from typing import Annotated, Literal

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    field_validator,
)
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from lpanel.config import Settings
from lpanel.db import write_transaction
from lpanel.models import (
    Account,
    AccountInvitation,
    DedicatedIpReservation,
    PendingAccountCreate,
    Plan,
    Reseller,
    ResellerBandwidthUsage,
    User,
)
from lpanel.services import auth, mailer, php_policy
from lpanel.services.audit import audit

Status = Literal["active", "disabled"]
MAX_DISK_MB = 2**32 - 1
MEBIBYTE = 2**20
GIGABYTE = 10**9
MAX_BANDWIDTH_BYTES = 2**63 - 1
DiskMb = Annotated[int, Field(ge=1, le=MAX_DISK_MB)]
Capacity = Annotated[int, Field(ge=0, le=2**31 - 1)]
InodeLimit = Annotated[int, Field(ge=1, le=2**31 - 1)]
DedicatedIpLimit = Annotated[int, Field(ge=0, le=1)]
PENDING_INVITATION_LIMIT = 20


class PlanCapacity(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    disk_mb: DiskMb
    bandwidth_gb: Capacity
    inode_limit: InodeLimit | None = None
    dedicated_ips: DedicatedIpLimit = 0
    max_sites: Capacity
    max_databases: Capacity


class ResellerPrivileges(PlanCapacity):
    dedicated_ips: Capacity = 0
    php_allowed_versions: php_policy.PhpAllowlist = Field(default_factory=list)
    can_manage_clients: bool
    can_manage_plans: bool
    max_clients: Annotated[int, Field(ge=0, le=1000)]
    max_plans: Annotated[int, Field(ge=0, le=100)]

    @field_validator("php_allowed_versions", mode="before")
    @classmethod
    def legacy_php_policy(cls, value: object) -> object:
        return [] if value is None else value


def _printable_name(name: str) -> str:
    if not name.isprintable():
        raise ValueError("Enter a name using printable characters.")
    return name


Name = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=1, max_length=128),
    AfterValidator(_printable_name),
]


class UserEdit(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    name: Name
    status: Status


class ResellerEdit(UserEdit):
    privileges: ResellerPrivileges
    revision: Annotated[int, Field(ge=1, le=2**53 - 1)]


class ResellerError(Exception):
    pass


class ResellerNotFound(ResellerError):
    pass


class ResellerForbidden(ResellerError):
    pass


class ResellerConflict(ResellerError):
    pass


class InvitationsUnavailable(ResellerError):
    pass


def allocation(db: Session, reseller_id: int) -> Reseller:
    reseller = db.get(Reseller, reseller_id, populate_existing=True)
    if reseller is None:
        raise ResellerNotFound("Reseller not found.")
    return reseller


def require_management(
    db: Session, reseller_id: int, area: Literal["clients", "plans"]
) -> Reseller:
    reseller = allocation(db, reseller_id)
    active = db.scalar(
        select(User.id).where(
            User.id == reseller_id, User.status == "active", User.role == "reseller"
        )
    )
    allowed = (
        reseller.can_manage_clients if area == "clients" else reseller.can_manage_plans
    )
    if active is None or not allowed:
        raise ResellerForbidden(f"Permission to manage {area} is required.")
    return reseller


def client_count(db: Session, reseller_id: int) -> int:
    return (
        db.scalar(
            select(func.count())
            .select_from(User)
            .where(User.reseller_id == reseller_id)
        )
        or 0
    )


def plan_count(db: Session, reseller_id: int) -> int:
    return (
        db.scalar(
            select(func.count())
            .select_from(Plan)
            .where(Plan.reseller_id == reseller_id)
        )
        or 0
    )


def require_plan_capacity(
    plan: Plan, limit: Reseller | ResellerPrivileges, *, checks: set[str] | None = None
) -> None:
    for field in PlanCapacity.model_fields:
        if checks is not None and field not in checks:
            continue
        allowed = getattr(limit, field)
        value = getattr(plan, field)
        if (allowed is not None and (value is None or value > allowed)) or (
            field == "disk_mb" and value < 1
        ):
            raise ResellerConflict(
                "Plan resources exceed the reseller's per-plan allocation."
            )


class AllocatedCapacity(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", from_attributes=True)

    disk_mb: int
    bandwidth_gb: int
    inode_limit: int | None
    dedicated_ips: int

    def increases_from(self, previous: "AllocatedCapacity") -> set[str]:
        higher = self.maximum(previous)
        return {
            field
            for field in AllocatedCapacity.model_fields
            if getattr(higher, field) != getattr(previous, field)
        }

    def maximum(self, other: "AllocatedCapacity") -> "AllocatedCapacity":
        return AllocatedCapacity(
            disk_mb=max(self.disk_mb, other.disk_mb),
            bandwidth_gb=max(self.bandwidth_gb, other.bandwidth_gb),
            inode_limit=(
                None
                if self.inode_limit is None or other.inode_limit is None
                else max(self.inode_limit, other.inode_limit)
            ),
            dedicated_ips=max(self.dedicated_ips, other.dedicated_ips),
        )


def effective_capacity(
    account: Account, desired: AllocatedCapacity
) -> AllocatedCapacity:
    if account.hosting_quota_reservation is None:
        return desired
    return desired.maximum(
        AllocatedCapacity.model_validate(account.hosting_quota_reservation)
    )


def remember_applied_capacity(account: Account, previous: AllocatedCapacity) -> None:
    if account.hosting_quota_reservation is None:
        # Legacy invalid plan values never reached the kernel.
        if not 1 <= previous.disk_mb <= MAX_DISK_MB:
            previous = previous.model_copy(
                update={"disk_mb": account.provisioned_disk_mb or 0}
            )
        account.hosting_quota_reservation = previous.model_dump()


class AccountAllocation(AllocatedCapacity):
    accounts: int


def allocated_capacity(db: Session, reseller_id: int) -> AccountAllocation:
    assigned = (
        select(Account, Plan)
        .select_from(Account)
        .join(Plan, Plan.id == Account.plan_id)
        .join(User, User.id == Account.owner_user_id)
        .where(User.reseller_id == reseller_id)
    )
    pending = (
        select(PendingAccountCreate, Plan)
        .select_from(PendingAccountCreate)
        .join(Plan, Plan.id == PendingAccountCreate.plan_id)
        .join(User, User.id == PendingAccountCreate.owner_user_id)
        .where(User.reseller_id == reseller_id)
    )
    # Include suspended and deleting accounts until their resources are released.
    traffic = dict(
        db.execute(
            select(
                ResellerBandwidthUsage.account_id, ResellerBandwidthUsage.bytes_used
            ).where(
                ResellerBandwidthUsage.reseller_id == reseller_id,
                ResellerBandwidthUsage.month == auth.utcnow().strftime("%Y-%m"),
            )
        )
        .tuples()
        .all()
    )
    addresses = dict(
        db.execute(
            select(DedicatedIpReservation.account_id, func.count())
            .join(Account, Account.id == DedicatedIpReservation.account_id)
            .join(User, User.id == Account.owner_user_id)
            .where(User.reseller_id == reseller_id)
            .group_by(DedicatedIpReservation.account_id)
        )
        .tuples()
        .all()
    )
    capacities = []
    disk_bytes = 0
    bandwidth_bytes = 0
    for account, plan in db.execute(assigned):
        capacity = effective_capacity(account, AllocatedCapacity.model_validate(plan))
        usage = account.hosting_quota or {}
        file_bytes = usage.get("verified_file_bytes", usage.get("file_bytes"))
        inodes = usage.get("verified_inodes", usage.get("inodes"))
        disk_bytes += max(
            capacity.disk_mb * MEBIBYTE,
            file_bytes if isinstance(file_bytes, int) else 0,
        )
        if isinstance(inodes, int) and capacity.inode_limit is not None:
            capacity.inode_limit = max(capacity.inode_limit, inodes)
        capacity.dedicated_ips = max(
            capacity.dedicated_ips, addresses.get(account.id, 0)
        )
        capacities.append(capacity)
        bandwidth_bytes += max(
            capacity.bandwidth_gb * GIGABYTE, traffic.pop(account.id, 0)
        )
    pending_capacities = [
        AllocatedCapacity.model_validate(plan).maximum(provisioning_capacity(request))
        for request, plan in db.execute(pending)
    ]
    disk_bytes += sum(capacity.disk_mb * MEBIBYTE for capacity in pending_capacities)
    # Readings left over after matching assigned accounts survive their deletion.
    bandwidth_bytes += sum(traffic.values())
    bandwidth_bytes += sum(
        capacity.bandwidth_gb * GIGABYTE for capacity in pending_capacities
    )
    capacities.extend(pending_capacities)
    inode_limits = [capacity.inode_limit for capacity in capacities]
    return AccountAllocation(
        accounts=len(capacities),
        disk_mb=(disk_bytes + MEBIBYTE - 1) // MEBIBYTE,
        bandwidth_gb=(bandwidth_bytes + GIGABYTE - 1) // GIGABYTE,
        inode_limit=(
            None
            if None in inode_limits
            else sum(limit for limit in inode_limits if limit is not None)
        ),
        dedicated_ips=sum(capacity.dedicated_ips for capacity in capacities),
    )


def record_bandwidth(
    db: Session, account_id: int, reseller_id: int, month: str, bytes_used: int
) -> None:
    usage = db.get(ResellerBandwidthUsage, account_id)
    bytes_used = min(bytes_used, MAX_BANDWIDTH_BYTES)
    if usage is None:
        db.add(
            ResellerBandwidthUsage(
                account_id=account_id,
                reseller_id=reseller_id,
                month=month,
                bytes_used=bytes_used,
            )
        )
    elif month > usage.month:
        usage.month = month
        usage.bytes_used = bytes_used
    elif month == usage.month:
        usage.bytes_used = max(usage.bytes_used, bytes_used)


def provisioning_capacity(pending: PendingAccountCreate) -> AllocatedCapacity:
    return AllocatedCapacity(
        disk_mb=pending.disk_mb,
        inode_limit=pending.inode_limit,
        bandwidth_gb=0,
        dedicated_ips=0,
    )


def require_account_capacity(
    db: Session,
    reseller_id: int,
    limit: Reseller | ResellerPrivileges | None = None,
    *,
    increases: set[str] | None = None,
) -> None:
    if increases is not None and not increases:
        return
    ceiling = limit if limit is not None else allocation(db, reseller_id)
    used = allocated_capacity(db, reseller_id)
    for field, resource in (
        ("disk_mb", "disk"),
        ("bandwidth_gb", "monthly bandwidth"),
        ("inode_limit", "inodes"),
        ("dedicated_ips", "dedicated IPs"),
    ):
        if increases is not None and field not in increases:
            continue
        allowed = getattr(ceiling, field)
        reserved = getattr(used, field)
        if allowed is not None and (reserved is None or reserved > allowed):
            raise ResellerConflict(
                f"The reseller's accounts exceed the {resource} allocation."
            )


def require_plan_account_capacity(
    db: Session, plan_id: int, increases: set[str]
) -> None:
    if not increases:
        return
    assigned = (
        select(User.reseller_id)
        .join(Account, Account.owner_user_id == User.id)
        .where(Account.plan_id == plan_id, User.reseller_id.is_not(None))
    )
    pending = (
        select(User.reseller_id)
        .join(PendingAccountCreate, PendingAccountCreate.owner_user_id == User.id)
        .where(PendingAccountCreate.plan_id == plan_id, User.reseller_id.is_not(None))
    )
    for reseller_id in db.scalars(assigned.union(pending)):
        if reseller_id is not None:
            require_account_capacity(db, reseller_id, increases=increases)


def _queue_invitation(
    db: Session,
    settings: Settings,
    inviter: User,
    email: str,
    name: str,
    privileges: ResellerPrivileges | None,
    ip: str,
) -> None:
    if not settings.secret_key.get_secret_value() or not settings.panel_domain:
        raise InvitationsUnavailable("Email invitations are unavailable.")
    try:
        mailer.validate_relay(settings)
    except mailer.RelayConfigError:
        raise InvitationsUnavailable("Invitation email is unavailable.") from None
    # The unique index covers the canonical (ASCII, lowercase) email address.
    email = email.strip().lower()
    revoked = db.scalar(
        delete(AccountInvitation)
        .where(AccountInvitation.email == email)
        .returning(AccountInvitation.id)
    )
    if revoked is not None:
        mailer.cancel_invitation_mail(db, email)
    pending = select(AccountInvitation.id).where(
        AccountInvitation.invited_by == inviter.id,
        AccountInvitation.expires_at > auth.utcnow(),
    )
    if db.scalar(pending.offset(PENDING_INVITATION_LIMIT - 1).limit(1)) is not None:
        raise ResellerConflict("Too many pending invitations. Try again later.")
    if mailer.invitation_queue_full(db, admin_invite=privileges is not None):
        raise InvitationsUnavailable("The invitation queue is full. Try again later.")

    # Neither the response nor the queue budget depends on global registration.
    # Only the mailbox owner can present a token to claim an available address.
    digest, expires = auth.queue_token_message(
        db,
        settings,
        email,
        settings.panel_domain,
        "verify",
        {
            "name": name,
            "invitation": True,
            "reseller_invitation": privileges is not None,
            "reseller_name": inviter.name,
            "set_password": True,
        },
    )
    invitation = AccountInvitation(
        invited_by=inviter.id,
        email=email,
        name=name,
        reseller_privileges=privileges.model_dump() if privileges is not None else None,
        token_hash=digest,
        expires_at=expires,
    )
    db.add(invitation)
    db.flush()
    audit(
        db,
        "reseller.invite" if privileges is not None else "reseller.client_invite",
        f"invitation:{invitation.id}",
        user_id=inviter.id,
        ip=ip,
    )


def invite_reseller(
    db: Session,
    settings: Settings,
    email: str,
    name: str,
    privileges: ResellerPrivileges,
    actor_id: int,
    ip: str,
) -> None:
    with write_transaction(db):
        actor = db.get(User, actor_id, populate_existing=True)
        if actor is None or actor.role != "admin" or actor.status != "active":
            raise ResellerForbidden("Administrator access required.")
        _queue_invitation(db, settings, actor, email, name, privileges, ip)


def _update_user(db: Session, user: User, data: UserEdit) -> None:
    user.name = data.name
    if user.status != data.status:
        user.status = data.status
        if data.status == "disabled":
            auth.invalidate_user_credentials(db, user.id, auth.utcnow())


def update_reseller(
    db: Session, reseller_id: int, data: ResellerEdit, actor_id: int, ip: str
) -> tuple[User, Reseller]:
    with write_transaction(db):
        reseller = allocation(db, reseller_id)
        user = db.get(User, reseller_id, populate_existing=True)
        if user is None or user.role != "reseller":
            raise ResellerNotFound("Reseller not found.")
        if data.revision != reseller.revision:
            raise ResellerConflict("This reseller changed. Reload before editing.")
        limit = ResellerPrivileges.model_validate(
            reseller, from_attributes=True
        ).model_copy(update=data.privileges.model_dump(exclude_unset=True))
        if (
            client_count(db, reseller_id) > limit.max_clients
            or plan_count(db, reseller_id) > limit.max_plans
        ):
            raise ResellerConflict(
                "Existing clients or plans exceed the new allocation."
            )
        for plan in db.scalars(select(Plan).where(Plan.reseller_id == reseller_id)):
            require_plan_capacity(plan, limit)
        if (
            limit.disk_mb < reseller.disk_mb
            or limit.bandwidth_gb < reseller.bandwidth_gb
            or limit.dedicated_ips < reseller.dedicated_ips
            or (
                limit.inode_limit is not None
                and (
                    reseller.inode_limit is None
                    or limit.inode_limit < reseller.inode_limit
                )
            )
        ):
            require_account_capacity(db, reseller_id, limit)
        if data.status == "active" and not limit.can_manage_clients:
            auth.revoke_invitations(db, reseller_id)
        for field, value in limit.model_dump().items():
            setattr(reseller, field, value)
        reseller.revision += 1
        _update_user(db, user, data)
        audit(
            db,
            "reseller.update",
            f"user:{user.id}",
            user_id=actor_id,
            ip=ip,
            details={
                "status": data.status,
                "privileges": limit.model_dump(),
                "revision": reseller.revision,
            },
        )
    return user, reseller


def list_clients(db: Session, reseller_id: int) -> Sequence[User]:
    return db.scalars(
        select(User)
        .where(User.role == "client", User.reseller_id == reseller_id)
        .order_by(User.id)
    ).all()


def invite_client(
    db: Session, settings: Settings, reseller_id: int, email: str, name: str, ip: str
) -> None:
    with write_transaction(db):
        reseller = require_management(db, reseller_id, "clients")
        if client_count(db, reseller_id) >= reseller.max_clients:
            raise ResellerConflict("The reseller's client allocation is full.")
        inviter = db.get(User, reseller_id)
        assert inviter is not None
        _queue_invitation(db, settings, inviter, email, name, None, ip)


def _available_invitation(
    db: Session, digest: str, now: datetime
) -> AccountInvitation | None:
    invitation = db.scalar(
        select(AccountInvitation).where(
            AccountInvitation.token_hash == digest,
            AccountInvitation.expires_at > now,
        )
    )
    if invitation is None:
        return None
    inviter = db.get(User, invitation.invited_by, populate_existing=True)
    if inviter is None or inviter.status != "active":
        return None
    if invitation.reseller_privileges is None:
        if inviter.role != "reseller":
            return None
        reseller = db.get(Reseller, inviter.id, populate_existing=True)
        if (
            reseller is None
            or not reseller.can_manage_clients
            or client_count(db, inviter.id) >= reseller.max_clients
        ):
            return None
    elif inviter.role != "admin":
        return None
    if db.scalar(select(User.id).where(User.email == invitation.email)) is not None:
        return None
    return invitation


def redeem_invitation(
    db: Session, token: str, password: str, ip: str, *, authorize: Callable[[], None]
) -> bool:
    digest = auth.token_hash(token)
    with db.begin():
        now = auth.utcnow()
        invitation = _available_invitation(db, digest, now)
        if invitation is None:
            return False
        auth.check_attempt(db, "redeem_invitation", "client", ip, invitation.email, now)
    # Reserve the attempt atomically and commit it before the license check.
    with write_transaction(db):
        now = auth.utcnow()
        invitation = _available_invitation(db, digest, now)
        if invitation is None:
            return False
        auth.charge_attempt(
            db, "redeem_invitation", "client", ip, invitation.email, now
        )
    authorize()
    auth.validate_new_password(password)
    with auth.password_hash_slot():
        password_hash = auth.password_hasher.hash(password)
    with write_transaction(db):
        now = auth.utcnow()
        invitation = _available_invitation(db, digest, now)
        if invitation is None:
            return False
        authorize()
        privileges = invitation.reseller_privileges
        user = User(
            email=invitation.email,
            name=invitation.name,
            role="client" if privileges is None else "reseller",
            reseller_id=invitation.invited_by if privileges is None else None,
            password_hash=password_hash,
            email_verified_at=now,
        )
        db.add(user)
        db.flush()
        if privileges is not None:
            db.add(
                Reseller(
                    user_id=user.id,
                    **ResellerPrivileges.model_validate(privileges).model_dump(),
                )
            )
        audit(
            db,
            "reseller.client_create" if privileges is None else "reseller.create",
            f"user:{user.id}",
            user_id=invitation.invited_by,
            details={"invitation_id": invitation.id},
        )
        auth.clear_login_attempts(db, user)
        auth.record_auth_action(db, "auth.verify", user.id, ip)
        db.delete(invitation)
    return True


def update_client(
    db: Session, reseller_id: int, client_id: int, data: UserEdit, ip: str
) -> User:
    with write_transaction(db):
        require_management(db, reseller_id, "clients")
        client = db.scalar(
            select(User).where(
                User.id == client_id,
                User.role == "client",
                User.reseller_id == reseller_id,
            )
        )
        if client is None:
            raise ResellerNotFound("Client not found.")
        if data.status != client.status:
            if data.status == "active" and not client.reseller_disabled:
                raise ResellerForbidden("An administrator disabled this client.")
            client.reseller_disabled = data.status == "disabled"
        _update_user(db, client, data)
        audit(
            db,
            "reseller.client_update",
            f"user:{client.id}",
            user_id=reseller_id,
            ip=ip,
            details={"status": data.status},
        )
    return client
