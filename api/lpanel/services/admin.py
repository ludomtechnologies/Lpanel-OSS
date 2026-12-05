import re
from collections.abc import Sequence

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from lpanel.db import create_db_engine, write_transaction
from lpanel.models import Reseller, User
from lpanel.models import Session as LoginSession
from lpanel.services.audit import audit
from lpanel.services.auth import (
    password_hasher,
    replace_password,
    revoke_invitations,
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
        if user.status == "disabled" and not user.reseller_disabled:
            return
        user.status = "disabled"
        user.reseller_disabled = False
        reseller = db.get(Reseller, user_id) if user.role == "reseller" else None
        if reseller is not None:
            reseller.revision += 1
        if user.role in ("admin", "reseller"):
            revoke_invitations(db, user_id)
        db.execute(delete(LoginSession).where(LoginSession.user_id == user_id))
        audit(db, "user.disable", f"user:{user_id}")
