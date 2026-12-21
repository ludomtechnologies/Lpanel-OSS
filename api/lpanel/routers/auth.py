from datetime import datetime, timedelta
from secrets import token_urlsafe
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field, SecretStr

from lpanel.routers.dependencies import (
    CSRF_COOKIE,
    CSRF_HEADER,
    SESSION_COOKIE,
    Authenticated,
    Db,
    check_csrf,
    client_ip,
    get_settings,
    require_auth_host,
    require_csrf,
    require_license_active,
)
from lpanel.services import auth, locales, mail_lists, orders, resellers
from lpanel.services.auth import (
    MAX_NEW_PASSWORD_LENGTH,
    MIN_NEW_PASSWORD_LENGTH,
    EmailPurpose,
    Role,
    UserRole,
)

router = APIRouter(prefix="/api/auth", tags=["auth"])
AuthHost = Annotated[Role, Depends(require_auth_host)]
CsrfCheck = Depends(require_csrf)
REMEMBERED_DEVICE_COOKIE = "__Host-lpanel-remembered"
NewPassword = Annotated[
    SecretStr,
    Field(min_length=MIN_NEW_PASSWORD_LENGTH, max_length=MAX_NEW_PASSWORD_LENGTH),
]


class UserProfile(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    username: str | None
    email: str | None
    role: UserRole
    name: str
    email_verified_at: datetime | None
    two_factor_enabled: bool = False


class UserView(UserProfile):
    id: int
    locale: locales.Locale | None = None


class LoginRequest(BaseModel):
    identifier: str = Field(min_length=1, max_length=254)
    password: SecretStr = Field(min_length=1, max_length=1024)


class CsrfResponse(BaseModel):
    csrf_token: str


class LoginResponse(CsrfResponse):
    user: UserView


class TwoFactorPendingResponse(CsrfResponse):
    next_step: Literal["verify", "enroll"]


class EmailRequest(BaseModel):
    email: str = Field(min_length=1, max_length=254)


class TokenRequest(BaseModel):
    token: SecretStr = Field(min_length=1, max_length=128)


class PasswordResetRequest(TokenRequest):
    password: NewPassword


class VerifyEmailRequest(TokenRequest):
    password: NewPassword | None = None
    signup: bool = False


def set_auth_cookie(
    response: Response,
    key: str,
    value: str,
    *,
    max_age: int = int(auth.SESSION_LIFETIME.total_seconds()),
) -> None:
    response.set_cookie(
        key,
        value,
        max_age=max_age,
        secure=True,
        httponly=True,
        samesite="lax",
    )


def set_session(response: Response, result: auth.SignIn) -> None:
    lifetime = auth.CHALLENGE_LIFETIME if result.pending else auth.SESSION_LIFETIME
    for key, value in (
        (SESSION_COOKIE, result.token),
        (CSRF_COOKIE, result.csrf_token),
    ):
        set_auth_cookie(response, key, value, max_age=int(lifetime.total_seconds()))


def too_many_attempts(window: timedelta = auth.RATE_WINDOW) -> HTTPException:
    return HTTPException(
        429,
        "Too many attempts. Try again later.",
        headers={"Retry-After": str(int(window.total_seconds()))},
    )


def password_hash_busy() -> HTTPException:
    return HTTPException(
        503,
        "Password processing is busy. Try again shortly.",
        headers={"Retry-After": "1"},
    )


@router.get("/csrf")
def csrf(request: Request, response: Response, role: AuthHost, db: Db) -> CsrfResponse:
    current = auth.find_session(
        db,
        role,
        request.cookies.get(SESSION_COOKIE),
        include_reseller=True,
        allow_pending=True,
    )
    token = (
        current[0].csrf_token
        if current
        else request.cookies.get(CSRF_COOKIE) or token_urlsafe(32)
    )
    set_auth_cookie(response, CSRF_COOKIE, token)
    return CsrfResponse(csrf_token=token)


@router.post("/confirm-mail-list", status_code=204, dependencies=[CsrfCheck])
def confirm_mail_list(
    data: TokenRequest, request: Request, role: AuthHost, db: Db
) -> None:
    if role != "client":
        raise HTTPException(403, "Confirmation requires the client panel hostname.")
    if not mail_lists.confirm(db, data.token.get_secret_value(), client_ip(request)):
        raise HTTPException(
            400, "The invitation expired, was removed, or was already used."
        )


async def login_role(request: Request) -> Role:
    require_csrf(request)
    return require_auth_host(request)


@router.post("/login")
async def login(
    data: LoginRequest,
    request: Request,
    response: Response,
    role: Annotated[Role, Depends(login_role)],
) -> LoginResponse | TwoFactorPendingResponse:
    try:
        result = await auth.login(
            request.app.state.db,
            role,
            data.identifier,
            data.password.get_secret_value(),
            client_ip(request),
            request.headers.get("user-agent", "")[:1024],
            request.cookies.get(SESSION_COOKIE),
            request.cookies.get(REMEMBERED_DEVICE_COOKIE),
        )
    except auth.RateLimited:
        raise too_many_attempts() from None
    except auth.PasswordHashBusy:
        raise password_hash_busy() from None
    if result is None:
        raise HTTPException(401, "Invalid credentials.")
    set_session(response, result)
    if result.pending:
        return TwoFactorPendingResponse(
            next_step=result.pending, csrf_token=result.csrf_token
        )
    return LoginResponse(
        user=UserView.model_validate(result.user), csrf_token=result.csrf_token
    )


@router.get("/me")
def me(current: Authenticated, response: Response) -> UserView:
    response.headers[CSRF_HEADER] = current[0].csrf_token
    return UserView.model_validate(current[1])


@router.put("/me/locale")
def update_locale(
    data: locales.LocalePreference, request: Request, current: Authenticated, db: Db
) -> UserView:
    user = locales.save_user_locale(db, current[1].id, data.locale, client_ip(request))
    if user is None:
        raise HTTPException(401, "Authentication required.")
    return UserView.model_validate(user)


@router.post("/logout", status_code=204)
def logout(request: Request, role: AuthHost, db: Db) -> Response:
    if "authorization" in request.headers:
        raise HTTPException(403, "A browser session is required.")
    current = auth.find_session(
        db,
        role,
        request.cookies.get(SESSION_COOKIE),
        include_reseller=True,
        allow_pending=True,
    )
    if current is None:
        raise HTTPException(401, "Authentication required.")
    check_csrf(request, current[0].csrf_token)
    auth.logout(db, current[0], client_ip(request))
    response = Response(status_code=204)
    for key in (SESSION_COOKIE, CSRF_COOKIE):
        response.delete_cookie(key, secure=True, httponly=True, samesite="lax")
    return response


def request_token(
    data: EmailRequest, request: Request, role: Role, db: Db, purpose: EmailPurpose
) -> None:
    settings = get_settings(request)
    if not settings.secret_key.get_secret_value():
        raise HTTPException(503, "Email token delivery is unavailable.")
    try:
        auth.request_email_token(
            db, settings, role, data.email, purpose, client_ip(request)
        )
    except auth.RateLimited:
        raise too_many_attempts() from None


@router.post("/request-verification", status_code=202, dependencies=[CsrfCheck])
def request_verification(
    data: EmailRequest, request: Request, role: AuthHost, db: Db
) -> Response:
    request_token(data, request, role, db, "verify")
    return Response(status_code=202)


@router.post("/forgot-password", status_code=202, dependencies=[CsrfCheck])
def forgot_password(
    data: EmailRequest, request: Request, role: AuthHost, db: Db
) -> Response:
    request_token(data, request, role, db, "reset")
    return Response(status_code=202)


@router.post("/verify-email", status_code=204, dependencies=[CsrfCheck])
def verify_email(
    data: VerifyEmailRequest, request: Request, role: AuthHost, db: Db
) -> Response:
    if role == "client" and data.password is None:
        raise HTTPException(422, "Set a password to verify your email.")
    token = data.token.get_secret_value()
    password = data.password.get_secret_value() if data.password else None
    if role == "client" and (data.signup or orders.has_pending_signup(db, token)):
        if redeem_signup(db, request, token, password):
            return Response(status_code=204)
        raise HTTPException(400, "Invalid or expired signup link. Sign up again.")
    try:
        if (
            role == "client"
            and password is not None
            and resellers.redeem_invitation(
                db,
                token,
                password,
                client_ip(request),
                authorize=lambda: require_license_active(request),
            )
        ):
            return Response(status_code=204)
        redeemed = auth.redeem_email_token(
            db,
            role,
            token,
            client_ip(request),
            purpose="verify",
            password=password,
        )
    except auth.RateLimited:
        raise too_many_attempts() from None
    except auth.PasswordHashBusy:
        raise password_hash_busy() from None
    if not redeemed:
        raise HTTPException(400, "Invalid or expired email token.")
    return Response(status_code=204)


def redeem_signup(db: Db, request: Request, token: str, password: str | None) -> bool:
    try:
        result = orders.confirm_signup(
            db,
            get_settings(request),
            token,
            client_ip(request),
            password=password,
            authorize=lambda: require_license_active(request),
        )
    except auth.RateLimited:
        raise too_many_attempts() from None
    except auth.PasswordHashBusy:
        raise password_hash_busy() from None
    except orders.OrderConflict as exc:
        raise HTTPException(409, str(exc)) from None
    if result == "changed":
        raise HTTPException(
            409, "This plan is unavailable or its terms changed. Sign up again."
        )
    if result == "invalid":
        raise HTTPException(400, "Invalid or expired signup link. Sign up again.")
    return result == "confirmed"


@router.post("/signup-details", dependencies=[CsrfCheck])
def signup_details(data: TokenRequest, role: AuthHost, db: Db) -> orders.SignupReview:
    review = (
        orders.signup_review(db, data.token.get_secret_value())
        if role == "client"
        else None
    )
    if review is None:
        raise HTTPException(400, "Invalid or expired signup link. Sign up again.")
    return review


@router.post("/confirm-order", status_code=204, dependencies=[CsrfCheck])
def confirm_order(
    data: TokenRequest, request: Request, role: AuthHost, db: Db
) -> Response:
    if role != "client" or not redeem_signup(
        db, request, data.token.get_secret_value(), None
    ):
        raise HTTPException(400, "Invalid or expired signup link. Sign up again.")
    return Response(status_code=204)


@router.post("/reset-password", status_code=204, dependencies=[CsrfCheck])
def reset_password(
    data: PasswordResetRequest, request: Request, role: AuthHost, db: Db
) -> Response:
    try:
        redeemed = auth.redeem_email_token(
            db,
            role,
            data.token.get_secret_value(),
            client_ip(request),
            purpose="reset",
            password=data.password.get_secret_value(),
        )
    except auth.PasswordHashBusy:
        raise password_hash_busy() from None
    if not redeemed:
        raise HTTPException(400, "Invalid or expired email token.")
    return Response(status_code=204)
