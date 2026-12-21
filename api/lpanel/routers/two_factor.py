from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field, SecretStr

from lpanel.routers.auth import (
    REMEMBERED_DEVICE_COOKIE,
    AuthHost,
    LoginResponse,
    UserView,
    password_hash_busy,
    set_auth_cookie,
    set_session,
    too_many_attempts,
)
from lpanel.routers.dependencies import (
    SESSION_COOKIE,
    Authenticated,
    Db,
    check_csrf,
    client_ip,
    get_settings,
)
from lpanel.routers.user_ids import UserIdPath
from lpanel.services import auth, two_factor, two_factor_policy
from lpanel.services.audit import audit

router = APIRouter(prefix="/api/auth/two-factor", tags=["auth"])
admin_router = APIRouter(prefix="/two-factor")


class TwoFactorStatus(BaseModel):
    state: Literal["ready", "verify", "enroll"]
    enabled: bool
    deadline: datetime | None


class PasswordInput(BaseModel):
    password: SecretStr = Field(min_length=1, max_length=1024)


Code = Annotated[SecretStr, Field(min_length=1, max_length=64)]


class CredentialInput(PasswordInput):
    code: Code


class VerifyInput(BaseModel):
    code: Code
    remember_device: bool = False


class SetupView(BaseModel):
    secret: str
    qr: list[list[bool]]


class ConfirmSetupInput(BaseModel):
    code: Code
    current_code: Code | None = None


class RecoveryCodesView(BaseModel):
    recovery_codes: list[str]


class UpdatePolicy(two_factor_policy.PolicyInput, PasswordInput):
    pass


@contextmanager
def factor_errors() -> Iterator[None]:
    try:
        yield
    except auth.RateLimited as error:
        raise too_many_attempts(error.window) from None
    except auth.PasswordHashBusy:
        raise password_hash_busy() from None
    except two_factor.SessionExpired:
        raise HTTPException(401, "This sign-in expired. Sign in again.") from None
    except two_factor.InvalidCredentials:
        raise HTTPException(401, "Invalid password or verification code.") from None
    except two_factor.FactorConflict as error:
        raise HTTPException(409, str(error)) from None
    except two_factor.Unavailable:
        raise HTTPException(
            503, "The authenticator is unavailable. Contact your panel administrator."
        ) from None


def browser_token(request: Request, role: AuthHost, db: Db) -> str:
    token = request.cookies.get(SESSION_COOKIE)
    if not token or "authorization" in request.headers:
        raise HTTPException(401, "Authentication required.")
    current = auth.find_session(db, role, token, allow_pending=True)
    if current is None:
        raise HTTPException(401, "This sign-in expired. Sign in again.")
    if request.method != "GET":
        check_csrf(request, current[0].csrf_token)
    return token


BrowserToken = Annotated[str, Depends(browser_token)]


@router.get("")
def status(role: AuthHost, token: BrowserToken, db: Db) -> TwoFactorStatus:
    with db.begin(), factor_errors():
        current = auth.find_session_in_transaction(db, role, token, allow_pending=True)
        if current is None:
            raise two_factor.SessionExpired
        session, user = current
        return TwoFactorStatus(
            state=auth.session_two_factor_step(db, session, user, auth.utcnow())
            or "ready",
            enabled=user.two_factor_enabled,
            deadline=two_factor_policy.enrollment_deadline(db, user),
        )


@router.post("/setup")
def setup(
    data: PasswordInput, request: Request, role: AuthHost, token: BrowserToken, db: Db
) -> SetupView:
    settings = get_settings(request)
    with factor_errors():
        seed, qr = two_factor.start_setup(
            db,
            role,
            token,
            data.password.get_secret_value(),
            client_ip(request),
            settings.secret_key.get_secret_value(),
            settings.admin_domain if role == "admin" else settings.panel_domain,
        )
    return SetupView(secret=seed, qr=qr)


@router.post("/confirm")
def confirm_setup(
    data: ConfirmSetupInput,
    request: Request,
    response: Response,
    role: AuthHost,
    token: BrowserToken,
    db: Db,
) -> RecoveryCodesView:
    with factor_errors():
        result, codes = two_factor.finish_setup(
            db,
            role,
            token,
            data.code.get_secret_value(),
            data.current_code.get_secret_value() if data.current_code else None,
            client_ip(request),
            get_settings(request).secret_key.get_secret_value(),
        )
    set_session(response, result)
    response.delete_cookie(
        REMEMBERED_DEVICE_COOKIE, secure=True, httponly=True, samesite="lax"
    )
    return RecoveryCodesView(recovery_codes=codes)


@router.post("/verify")
def verify(
    data: VerifyInput,
    request: Request,
    response: Response,
    role: AuthHost,
    token: BrowserToken,
    db: Db,
) -> LoginResponse:
    with factor_errors():
        result, remembered = two_factor.verify(
            db,
            role,
            token,
            data.code.get_secret_value(),
            client_ip(request),
            get_settings(request).secret_key.get_secret_value(),
            remember=data.remember_device,
        )
    set_session(response, result)
    if remembered:
        set_auth_cookie(
            response,
            REMEMBERED_DEVICE_COOKIE,
            remembered,
            max_age=int(auth.REMEMBERED_DEVICE_LIFETIME.total_seconds()),
        )
    return LoginResponse(
        user=UserView.model_validate(result.user), csrf_token=result.csrf_token
    )


@router.post("/disable", status_code=204)
def disable(
    data: CredentialInput,
    request: Request,
    response: Response,
    role: AuthHost,
    token: BrowserToken,
    db: Db,
) -> None:
    with factor_errors():
        result = two_factor.disable(
            db,
            role,
            token,
            data.password.get_secret_value(),
            data.code.get_secret_value(),
            client_ip(request),
            get_settings(request).secret_key.get_secret_value(),
        )
    set_session(response, result)
    response.delete_cookie(
        REMEMBERED_DEVICE_COOKIE, secure=True, httponly=True, samesite="lax"
    )


@admin_router.get("/policy")
def policy(db: Db, current: Authenticated) -> two_factor_policy.Policy:
    with db.begin():
        return two_factor_policy.read_policy(db)


@admin_router.put("/policy")
def update_policy(
    data: UpdatePolicy,
    request: Request,
    token: BrowserToken,
    db: Db,
    current: Authenticated,
) -> two_factor_policy.Policy:
    ip = client_ip(request)
    with (
        factor_errors(),
        two_factor.password_checked(
            db, "admin", token, data.password.get_secret_value(), ip
        ) as (_, user),
    ):
        if data.require_admins or data.require_clients:
            two_factor.require_configured(
                get_settings(request).secret_key.get_secret_value()
            )
        saved = two_factor_policy.save_policy(db, data, auth.utcnow())
        audit(
            db,
            "auth.two_factor_policy",
            "auth:policy",
            user_id=user.id,
            ip=ip,
            details=saved.model_dump(mode="json"),
        )
        return saved


@admin_router.post("/clients/{user_id}/reset", status_code=204)
def reset_client(
    user_id: UserIdPath,
    data: CredentialInput,
    request: Request,
    token: BrowserToken,
    db: Db,
    current: Authenticated,
) -> None:
    try:
        with factor_errors():
            two_factor.reset_client(
                db,
                token,
                data.password.get_secret_value(),
                data.code.get_secret_value(),
                int(user_id),
                client_ip(request),
                get_settings(request).secret_key.get_secret_value(),
            )
    except two_factor.UserNotFound as error:
        raise HTTPException(404, str(error)) from None
