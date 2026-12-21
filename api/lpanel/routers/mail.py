import asyncio
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request, Response
from pydantic import BaseModel, BeforeValidator, ConfigDict, Field

from lpanel.agent import AgentError
from lpanel.config import Settings
from lpanel.models import User
from lpanel.routers.admin.accounts import AccountId
from lpanel.routers.admin.sites import SiteId
from lpanel.routers.auth import password_hash_busy
from lpanel.routers.dependencies import (
    Agent,
    Client,
    Db,
    client_ip,
    get_license,
    get_settings,
    require_admin,
    require_license_active,
)
from lpanel.services import (
    auth,
    client_budgets,
    dns_settings,
    mail,
    mail_delivery,
    mail_dns,
    mail_dns_check,
    mail_lists,
    mail_spam,
    webmail,
)

client_router = APIRouter(prefix="/mail")
admin_router = APIRouter(prefix="/mail")
Admin = Annotated[User, Depends(require_admin)]


class MailOverview(BaseModel):
    enabled: bool
    host: str
    domains: list[mail.MailView]


class SubmissionSettings(BaseModel):
    starttls_port: Literal[587]
    implicit_tls_port: Literal[465]


class ClientMailOverview(MailOverview):
    webmail_url: str | None
    submission: SubmissionSettings | None


@client_router.get("")
async def client_domains(
    request: Request, user: Client, db: Db, agent: Agent
) -> ClientMailOverview:
    settings = get_settings(request)
    ready = False
    if settings.mail_hosting and settings.mail_host:
        try:
            async with asyncio.timeout(2):
                result = await agent.call("mail.submission", {}, response_timeout=2)
            ready = (
                isinstance(result, dict) and result.get("host") == settings.mail_host
            )
        except (AgentError, TimeoutError):
            pass
    return ClientMailOverview(
        enabled=settings.mail_hosting,
        host=settings.mail_host,
        domains=mail.list_domains(db, user.id),
        webmail_url=webmail.client_url(db, settings),
        submission=(
            SubmissionSettings(starttls_port=587, implicit_tls_port=465)
            if ready
            else None
        ),
    )


class AdminMailOverview(MailOverview):
    spam_policy: mail_spam.PolicyView


@admin_router.get("")
def admin_domains(request: Request, db: Db) -> AdminMailOverview:
    settings = get_settings(request)
    return AdminMailOverview(
        spam_policy=mail_spam.view(db),
        enabled=settings.mail_hosting,
        host=settings.mail_host,
        domains=mail.list_domains(db),
    )


@admin_router.get("/queue")
async def mail_queue(
    agent: Agent, after: Annotated[mail_delivery.QueueId | None, Query()] = None
) -> mail_delivery.QueueList:
    return await mail_delivery.list_queue(agent, after)


@admin_router.get("/queue/{queue_id}/headers")
async def queue_headers(
    queue_id: mail_delivery.QueueId, token: mail_delivery.QueueToken, agent: Agent
) -> mail_delivery.QueueHeaders:
    return await mail_delivery.read_headers(agent, queue_id, token)


@admin_router.post("/queue/{queue_id}", status_code=204)
def change_queue(
    queue_id: mail_delivery.QueueId,
    data: mail_delivery.QueueChange,
    request: Request,
    user: Admin,
    db: Db,
    agent: Agent,
) -> None:
    try:
        mail_delivery.change_queue(
            db, agent, queue_id, data, user.id, client_ip(request)
        )
    except mail.MailConflict as exc:
        raise HTTPException(409, str(exc)) from None


@admin_router.put("/spam-policy", status_code=202)
def set_spam_policy(
    data: mail_spam.PolicyEdit, request: Request, user: Admin, db: Db
) -> mail_spam.PolicyView:
    if not get_settings(request).mail_hosting:
        raise HTTPException(409, "Mail hosting is disabled on this server.")
    try:
        return mail_spam.save(db, data, user.id, client_ip(request))
    except mail.MailConflict as exc:
        raise HTTPException(409, str(exc)) from None


def require_confirmation(value: object) -> Literal[True]:
    if value is not True:
        raise ValueError("Explicit confirmation is required.")
    return True


Confirmation = Annotated[Literal[True], BeforeValidator(require_confirmation)]


class DomainAction(BaseModel):
    model_config = ConfigDict(extra="forbid")

    revision: int = Field(ge=0, strict=True)


class AuthorizeMail(DomainAction):
    confirm_local_delivery: Confirmation


class ClearAccountMail(BaseModel):
    model_config = ConfigDict(extra="forbid")

    confirm_delete_messages: Confirmation


class ClearMail(DomainAction):
    confirm_delete_messages: Confirmation


@admin_router.post("/{site_id}/authorize")
def authorize_mail(
    site_id: SiteId, data: AuthorizeMail, request: Request, user: Admin, db: Db
) -> mail.MailView:
    settings = get_settings(request)
    if not settings.mail_hosting:
        raise HTTPException(409, "Mail hosting is disabled on this server.")
    try:
        return mail.authorize(
            db,
            site_id,
            data.revision,
            settings=settings,
            actor_id=user.id,
            ip=client_ip(request),
            require_license=lambda: require_license_active(request),
        )
    except mail.MailSiteNotFound as exc:
        raise HTTPException(404, str(exc)) from None
    except mail.MailConflict as exc:
        raise HTTPException(409, str(exc)) from None


@admin_router.post("/{site_id}/clear", status_code=202)
def clear_mail(
    site_id: SiteId, data: ClearMail, request: Request, user: Admin, db: Db
) -> mail.MailView:
    try:
        return mail.clear(
            db, site_id, data.revision, actor_id=user.id, ip=client_ip(request)
        )
    except mail.MailSiteNotFound as exc:
        raise HTTPException(404, str(exc)) from None
    except mail.MailConflict as exc:
        raise HTTPException(409, str(exc)) from None


@admin_router.post("/accounts/{account_id}/clear", status_code=202)
def clear_account_mail(
    account_id: AccountId, data: ClearAccountMail, request: Request, user: Admin, db: Db
) -> list[mail.MailView]:
    try:
        return mail.clear_account(
            db, account_id, actor_id=user.id, ip=client_ip(request)
        )
    except mail.MailSiteNotFound as exc:
        raise HTTPException(404, str(exc)) from None
    except mail.MailConflict as exc:
        raise HTTPException(409, str(exc)) from None


@client_router.put("/{site_id}", status_code=202)
def save_mail(
    site_id: SiteId, data: mail.MailEdit, request: Request, user: Client, db: Db
) -> mail.MailView:
    if not get_settings(request).mail_hosting:
        raise HTTPException(409, "Mail hosting is disabled on this server.")
    try:
        return mail.save(
            db,
            site_id,
            data,
            owner_user_id=user.id,
            ip=client_ip(request),
            require_license=get_license(request).require_active,
        )
    except mail.MailSiteNotFound as exc:
        raise HTTPException(404, str(exc)) from None
    except mail.MailConflict as exc:
        raise HTTPException(409, str(exc)) from None
    except mail.InvalidMail as exc:
        raise HTTPException(422, str(exc)) from None
    except auth.PasswordHashBusy:
        raise password_hash_busy() from None
    except client_budgets.RateLimited as exc:
        raise rate_limit(exc) from None


@admin_router.put("/{site_id}/split-delivery", status_code=202)
def split_delivery(
    site_id: SiteId, data: mail.SplitDeliveryEdit, request: Request, user: Admin, db: Db
) -> mail.MailView:
    settings = get_settings(request)
    if not settings.mail_hosting:
        raise HTTPException(409, "Mail hosting is disabled on this server.")
    with mail_action_errors():
        return mail.save_split_delivery(
            db,
            site_id,
            data,
            settings=settings,
            actor_id=user.id,
            ip=client_ip(request),
            require_license=get_license(request).require_active,
        )


@contextmanager
def mail_action_errors() -> Iterator[None]:
    try:
        yield
    except mail.MailSiteNotFound as exc:
        raise HTTPException(404, str(exc)) from None
    except mail.MailConflict as exc:
        raise HTTPException(409, str(exc)) from None
    except mail.InvalidMail as exc:
        raise HTTPException(422, str(exc)) from None
    except (mail_lists.SubmissionFailed, dns_settings.DnsSettingsUnavailable) as exc:
        raise HTTPException(503, str(exc)) from None
    except client_budgets.RateLimited as exc:
        raise rate_limit(exc) from None


QueuePostId = Annotated[
    str, Path(min_length=5, max_length=64, pattern=r"^[A-Za-z0-9]+$")
]


@client_router.get("/{site_id}/lists/{local}")
def list_details(
    site_id: SiteId, local: mail.LocalPart, user: Client, db: Db
) -> mail_lists.ListView:
    with mail_action_errors():
        return mail_lists.view(db, site_id, local, user.id)


@client_router.post("/{site_id}/lists/{local}/members", status_code=204)
def invite_member(
    site_id: SiteId,
    local: mail.LocalPart,
    data: mail_lists.MemberEdit,
    request: Request,
    user: Client,
    db: Db,
) -> None:
    settings = get_settings(request)
    if not settings.mail_hosting:
        raise HTTPException(409, "Mail hosting is disabled on this server.")
    require_license_active(request)
    with mail_action_errors():
        mail_lists.invite(
            db, settings, site_id, local, user.id, client_ip(request), data.address
        )


@client_router.post("/{site_id}/lists/{local}/members/remove", status_code=204)
def remove_member(
    site_id: SiteId,
    local: mail.LocalPart,
    data: mail_lists.MemberEdit,
    request: Request,
    user: Client,
    db: Db,
) -> None:
    with mail_action_errors():
        mail_lists.remove(db, site_id, local, user.id, client_ip(request), data.address)


class ListPostPreview(BaseModel):
    text: str


@client_router.get("/{site_id}/lists/{local}/posts/{queue_id}")
def preview_post(
    site_id: SiteId,
    local: mail.LocalPart,
    queue_id: QueuePostId,
    user: Client,
    db: Db,
) -> ListPostPreview:
    with mail_action_errors():
        content = mail_lists.post_content(db, site_id, local, user.id, queue_id)
        return ListPostPreview(text=mail_lists.preview(content))


@client_router.get("/{site_id}/lists/{local}/posts/{queue_id}/download")
def download_post(
    site_id: SiteId,
    local: mail.LocalPart,
    queue_id: QueuePostId,
    user: Client,
    db: Db,
) -> Response:
    with mail_action_errors():
        content = mail_lists.post_content(db, site_id, local, user.id, queue_id)
    return Response(
        content,
        media_type="application/octet-stream",
        headers={
            "Content-Disposition": 'attachment; filename="pending-post.eml"',
            "Cache-Control": "private, no-store",
        },
    )


@client_router.post("/{site_id}/lists/{local}/posts/{queue_id}")
def moderate_post(
    site_id: SiteId,
    local: mail.LocalPart,
    queue_id: QueuePostId,
    data: mail_lists.ModeratePost,
    request: Request,
    user: Client,
    db: Db,
) -> mail_lists.ModerationResult:
    if data.action == "approve" and not get_settings(request).mail_hosting:
        raise HTTPException(409, "Mail hosting is disabled on this server.")
    with mail_action_errors():
        return mail_lists.moderate(
            db,
            site_id,
            local,
            user.id,
            client_ip(request),
            queue_id,
            data.action == "approve",
        )


def rate_limit(exc: client_budgets.RateLimited) -> HTTPException:
    return HTTPException(429, str(exc), headers={"Retry-After": str(exc.retry_after)})


@client_router.get("/{site_id}/dns")
def mail_dns_records(
    site_id: SiteId, request: Request, user: Client, db: Db
) -> mail_dns.View:
    settings = _mail_dns_settings(request)
    with mail_action_errors():
        return mail_dns.view(db, settings, site_id, user.id)


@client_router.post("/{site_id}/dns/rotate", status_code=202)
def rotate_mail_dkim(
    site_id: SiteId, request: Request, user: Client, db: Db
) -> mail_dns.View:
    settings = _mail_dns_settings(request)
    with mail_action_errors():
        return mail_dns.rotate(
            db,
            settings,
            site_id,
            user.id,
            client_ip(request),
            require_license=get_license(request).require_active,
        )


@client_router.post("/{site_id}/dns/check")
def check_mail_dns(
    site_id: SiteId, request: Request, user: Client, db: Db
) -> list[mail_dns_check.Check]:
    settings = _mail_dns_settings(request)
    with mail_action_errors():
        return asyncio.run(
            mail_dns.check(
                db,
                settings,
                site_id,
                user.id,
                mail_dns_check.PublicResolver(),
                ip=client_ip(request),
            )
        )


def _mail_dns_settings(request: Request) -> Settings:
    settings = get_settings(request)
    if not settings.mail_hosting or not settings.mail_host:
        raise HTTPException(409, "Mail hosting is disabled on this server.")
    return settings


def quota(
    site_id: int, local: str, db: Db, agent: Agent, owner_user_id: int | None
) -> mail.MailUsage:
    try:
        target = mail.usage_target(db, site_id, local, owner_user_id)
    except mail.MailSiteNotFound as exc:
        raise HTTPException(404, str(exc)) from None
    except mail.MailConflict as exc:
        raise HTTPException(409, str(exc)) from None
    except client_budgets.RateLimited as exc:
        raise rate_limit(exc) from None
    return asyncio.run(mail.read_usage(agent, target))


@client_router.get("/{site_id}/usage/{local}")
def client_usage(
    site_id: SiteId, local: str, user: Client, db: Db, agent: Agent
) -> mail.MailUsage:
    return quota(site_id, local, db, agent, user.id)


@admin_router.get("/{site_id}/usage/{local}")
def admin_usage(site_id: int, local: str, db: Db, agent: Agent) -> mail.MailUsage:
    return quota(site_id, local, db, agent, None)


@client_router.get("/{site_id}/tracking")
def delivery_history(
    site_id: SiteId, request: Request, user: Client, db: Db, agent: Agent
) -> mail_delivery.DeliveryHistory:
    if not get_settings(request).mail_hosting:
        raise HTTPException(409, "Mail hosting is disabled on this server.")
    try:
        target = mail_delivery.tracking_target(db, site_id, user.id)
    except mail.MailSiteNotFound as exc:
        raise HTTPException(404, str(exc)) from None
    except client_budgets.RateLimited as exc:
        raise rate_limit(exc) from None
    return asyncio.run(mail_delivery.read_tracking(agent, target))
