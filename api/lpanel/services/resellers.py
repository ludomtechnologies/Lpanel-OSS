from collections.abc import Callable, Sequence
from datetime import datetime
from typing import Annotated, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, StringConstraints
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from lpanel.config import Settings
from lpanel.db import write_transaction
from lpanel.models import AccountInvitation, Plan, Reseller, User
from lpanel.services import auth, mailer
from lpanel.services.audit import audit

Status = Literal["active", "disabled"]
DiskMb = Annotated[int, Field(ge=1, le=2**32 - 1)]
Capacity = Annotated[int, Field(ge=0, le=2**31 - 1)]
PENDING_INVITATION_LIMIT = 20


class PlanCapacity(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    disk_mb: DiskMb
    bandwidth_gb: Capacity
    max_sites: Capacity
    max_databases: Capacity


class ResellerPrivileges(PlanCapacity):
    can_manage_clients: bool
    can_manage_plans: bool
    max_clients: Annotated[int, Field(ge=0, le=1000)]
    max_plans: Annotated[int, Field(ge=0, le=100)]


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


def require_plan_capacity(plan: Plan, limit: Reseller | ResellerPrivileges) -> None:
    if (
        plan.disk_mb > limit.disk_mb
        or plan.disk_mb < 1
        or plan.bandwidth_gb > limit.bandwidth_gb
        or plan.max_sites > limit.max_sites
        or plan.max_databases > limit.max_databases
    ):
        raise ResellerConflict(
            "Plan resources exceed the reseller's per-plan allocation."
        )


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
    pending = select(AccountInvitation.id).where(
        AccountInvitation.invited_by == inviter.id,
        AccountInvitation.expires_at > auth.utcnow(),
    )
    if db.scalar(pending.where(AccountInvitation.email == email).limit(1)) is not None:
        return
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
        limit = data.privileges
        if (
            client_count(db, reseller_id) > limit.max_clients
            or plan_count(db, reseller_id) > limit.max_plans
        ):
            raise ResellerConflict(
                "Existing clients or plans exceed the new allocation."
            )
        for plan in db.scalars(select(Plan).where(Plan.reseller_id == reseller_id)):
            require_plan_capacity(plan, limit)
        if data.status == "disabled" or not limit.can_manage_clients:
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
