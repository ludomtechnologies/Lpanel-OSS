import re
from collections.abc import Sequence

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from lpanel.db import create_db_engine, write_transaction
from lpanel.models import (
    Account,
    AccountInvitation,
    Order,
    PendingAccountCreate,
    PendingSignup,
    Plan,
    Reseller,
    ResellerBandwidthUsage,
    User,
)
from lpanel.services.audit import audit
from lpanel.services.auth import (
    find_session_in_transaction,
    invalidate_user_credentials,
    password_hasher,
    replace_password,
    utcnow,
    validate_new_password,
)
from lpanel.services.mailer import MailError, mailbox_address


def _admin_username(username: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", username):
        raise ValueError("Invalid admin username.")
    return username.lower()


def _hash_password(password: str) -> str:
    validate_new_password(password)
    return password_hasher.hash(password)


def create_admin(db_url: str, username: str, email: str | None, password: str) -> None:
    username = _admin_username(username)
    if email is not None:
        email = email.strip()
        invalid_email = "Invalid admin email address. Use an ASCII mailbox address."
        if (
            len(email) > 254
            or not email.isascii()
            or not re.fullmatch(r"[^@\s]+@[^@\s]+", email)
        ):
            raise ValueError(invalid_email)
        try:
            address = mailbox_address(email, "Admin email")
        except MailError:
            raise ValueError(invalid_email) from None
        if address.addr_spec != email:
            raise ValueError(invalid_email)
        email = email.lower()
    password_hash = _hash_password(password)

    engine = create_db_engine(db_url)
    with Session(engine) as session, session.begin():
        user = User(
            username=username,
            email=email,
            password_hash=password_hash,
            role="admin",
            name=username,
        )
        session.add(user)
        session.flush()
        audit(session, "admin.create", f"user:{user.id}")


def reset_password(db: Session, username: str, password: str) -> None:
    username = _admin_username(username)
    password_hash = _hash_password(password)
    with write_transaction(db):
        user = db.scalar(
            select(User).where(User.username == username, User.role == "admin")
        )
        if user is None:
            raise ValueError("Administrator not found.")
        replace_password(db, user, password_hash, utcnow())
        audit(db, "admin.reset_password", f"user:{user.id}")


def list_users(db: Session) -> Sequence[User]:
    return db.scalars(select(User).order_by(User.id)).all()


def disable_user(db: Session, user_id: int) -> None:
    with write_transaction(db):
        user = db.get(User, user_id)
        if user is None:
            raise ValueError("User not found.")
        invalidate_user_credentials(db, user_id, utcnow())
        if user.status == "disabled" and not user.reseller_disabled:
            return
        user.status = "disabled"
        user.reseller_disabled = False
        reseller = db.get(Reseller, user_id) if user.role == "reseller" else None
        if reseller is not None:
            reseller.revision += 1
        audit(db, "user.disable", f"user:{user_id}")


class UserNotFound(ValueError):
    pass


class UserDeletionConflict(ValueError):
    pass


class AdminSessionExpired(ValueError):
    pass


def delete_user(
    db: Session,
    user_id: int,
    *,
    actor_id: int | None = None,
    session_token: str | None = None,
    ip: str | None = None,
) -> None:
    with write_transaction(db):
        if actor_id is not None:
            actor = (
                find_session_in_transaction(db, "admin", session_token)
                if session_token
                else None
            )
            if actor is None or actor[1].id != actor_id:
                raise AdminSessionExpired(
                    "The administrator session is no longer active."
                )
        user = db.get(User, user_id, populate_existing=True)
        if user is None:
            raise UserNotFound("User not found.")
        if user_id == actor_id:
            raise UserDeletionConflict("You cannot delete your own user.")
        if (
            user.role == "admin"
            and user.status == "active"
            and db.scalar(
                select(User.id)
                .where(
                    User.role == "admin", User.status == "active", User.id != user_id
                )
                .limit(1)
            )
            is None
        ):
            raise UserDeletionConflict(
                "You cannot delete the last active administrator."
            )

        blockers = (
            (Account.owner_user_id, "This user still owns hosting accounts."),
            (
                PendingAccountCreate.owner_user_id,
                "This user has pending hosting account provisioning.",
            ),
            (Order.user_id, "This user still has orders."),
            (User.reseller_id, "This reseller still has clients."),
            (Plan.reseller_id, "This reseller still owns hosting plans."),
            (
                ResellerBandwidthUsage.reseller_id,
                "This reseller still has bandwidth usage records.",
            ),
        )
        for owner, message in blockers:
            if db.scalar(select(owner).where(owner == user_id).limit(1)) is not None:
                raise UserDeletionConflict(message)

        reseller = db.get(Reseller, user_id)
        if reseller is not None:
            db.delete(reseller)
            db.flush()
        if user.email is not None:
            # These links are keyed by email and could create a new user once
            # this address is available again.
            email = user.email.lower()
            db.execute(
                delete(AccountInvitation).where(AccountInvitation.email == email)
            )
            db.execute(delete(PendingSignup).where(PendingSignup.email == email))
        # Foreign keys remove credentials and clear the user link on history rows.
        db.delete(user)
        audit(
            db,
            "user.deleted",
            f"user:{user_id}",
            user_id=actor_id,
            ip=ip,
            details={"user_id": user_id, "email": user.email},
        )
