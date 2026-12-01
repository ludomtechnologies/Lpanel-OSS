import re
from typing import Annotated

from idna import encode as encode_idna
from pydantic import BaseModel, ConfigDict, StringConstraints
from sqlalchemy import select
from sqlalchemy.orm import Session

from lpanel.config import Settings
from lpanel.db import write_transaction
from lpanel.models import Order, PanelSetting, User
from lpanel.services import auth, mailer, plans, sites
from lpanel.services.audit import audit


class SignupRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    name: Annotated[
        str, StringConstraints(strip_whitespace=True, min_length=1, max_length=128)
    ]
    email: Annotated[
        str, StringConstraints(strip_whitespace=True, min_length=1, max_length=254)
    ]
    plan_slug: plans.Slug
    primary_domain: Annotated[
        str, StringConstraints(strip_whitespace=True, min_length=1, max_length=253)
    ]
    honeypot: str = ""


class SignupsClosed(Exception):
    pass


class SignupPlanUnavailable(Exception):
    pass


class SignupUnavailable(Exception):
    pass


class InvalidSignup(Exception):
    pass


def signups_open(db: Session) -> bool:
    return (
        db.scalar(select(PanelSetting.value).where(PanelSetting.key == "signups_open"))
        is True
    )


def _require_open(db: Session) -> None:
    if not signups_open(db):
        raise SignupsClosed


def signup(db: Session, settings: Settings, data: SignupRequest, ip: str) -> None:
    if not data.email.isascii():
        raise InvalidSignup
    email = data.email.lower()
    with write_transaction(db):
        _require_open(db)
        auth.charge_attempt(db, "signup", "client", ip, email, auth.utcnow())
    if data.honeypot:
        return

    try:
        data.name.encode()
        if not re.fullmatch(r"[^@\s]+@[^@\s]+", email):
            raise InvalidSignup
        if mailer.mailbox_address(email, "Signup email").addr_spec != email:
            raise InvalidSignup
        domain = sites.validate_primary_domain(data.primary_domain, settings)
        encode_idna(domain)
    except (UnicodeError, mailer.MailError, sites.SiteValidationError):
        raise InvalidSignup from None
    if not settings.secret_key.get_secret_value() or not settings.panel_domain:
        raise SignupUnavailable

    with write_transaction(db):
        _require_open(db)
        plan = plans.find_public_plan(db, data.plan_slug)
        if plan is None:
            raise SignupPlanUnavailable
        # Keep retries and existing accounts indistinguishable in the response.
        if db.scalar(select(User.id).where(User.email == email)) is not None:
            return
        # The mailbox owner sets the first usable hash when redeeming the token.
        user = User(email=email, name=data.name, role="client", password_hash="!")
        db.add(user)
        db.flush()
        order = Order(user_id=user.id, plan_id=plan.id, primary_domain=domain)
        db.add(order)
        db.flush()
        auth.queue_email_token(db, settings, user, "verify")
        audit(db, "order.signup", f"order:{order.id}", user_id=user.id, ip=ip)
