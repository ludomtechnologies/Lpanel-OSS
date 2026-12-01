import re

from sqlalchemy.orm import Session

from lpanel.db import create_db_engine
from lpanel.models import User
from lpanel.services.audit import audit
from lpanel.services.auth import password_hasher
from lpanel.services.mailer import MailError, mailbox_address


def create_admin(db_url: str, username: str, email: str | None, password: str) -> None:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", username):
        raise ValueError("Invalid admin username.")
    username = username.lower()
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
    if not 1 <= len(password) <= 1024:
        raise ValueError("The password must contain between 1 and 1024 characters.")

    engine = create_db_engine(db_url)
    with Session(engine) as session, session.begin():
        user = User(
            username=username,
            email=email,
            password_hash=password_hasher.hash(password),
            role="admin",
            name=username,
        )
        session.add(user)
        session.flush()
        audit(session, "admin.create", f"user:{user.id}")
