import asyncio
import base64
import socket
from typing import Literal
from uuid import NAMESPACE_URL, uuid5

from httpx2 import URL, AsyncClient, HTTPError, InvalidURL
from pydantic import BaseModel, ConfigDict, JsonValue
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from lpanel.agent import (
    AgentClient,
    AgentConflictError,
    AgentConnectionError,
    AgentError,
    AgentProtocolError,
    AgentTimeoutError,
)
from lpanel.config import Settings
from lpanel.db import write_transaction
from lpanel.models import Job, Setting
from lpanel.services import jobs, system
from lpanel.services.monitoring.probes import public_destination
from lpanel.site_names import domain_key

CONFIGURE = "webmail.configure"
PUBLISHED_HOST = "webmail_published_host"
Action = Literal["enable", "disable", "refresh"]


class WebmailStatus(BaseModel):
    installed: bool
    enabled: bool
    host: str | None
    issue: str | None


class AgentWebmailStatus(WebmailStatus):
    configured_host: str | None
    generation: str | None


class WebmailSettings(WebmailStatus):
    mail_hosting: bool
    pending_job_id: str | None
    url: str | None


class WebmailChange(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    enabled: bool


class WebmailJob(BaseModel):
    job_id: str


def pending_job(db: Session, *, explicit: bool = False) -> Job | None:
    query = (
        select(Job)
        .where(
            Job.kind == CONFIGURE,
            Job.status.in_(("queued", "running")),
        )
        .order_by(Job.id)
        .limit(1)
    )
    if explicit:
        query = query.where(Job.params["action"].as_string().in_(("enable", "disable")))
    return db.scalar(query)


def enqueue(db: Session, enabled: bool, actor: int, ip: str) -> WebmailJob:
    action: Action = "enable" if enabled else "disable"
    with write_transaction(db):
        pending = pending_job(db, explicit=True)
        params: dict[str, object] = {"action": action}
        if pending is not None:
            if pending.params == params:
                return WebmailJob(job_id=str(pending.id))
            raise AgentConflictError("A webmail settings change is already pending.")
        job = jobs.enqueue(
            db, CONFIGURE, params, user_id=actor, ip=ip, audit_details=params
        )
        return WebmailJob(job_id=str(job.id))


def refresh_branding(db: Session, actor: int, ip: str) -> None:
    # A running job may already have read the old branding. Coalesce only
    # refresh jobs that the worker has not claimed.
    queued = db.scalar(
        select(Job.id).where(Job.kind == CONFIGURE, Job.status == "queued").limit(1)
    )
    if queued is not None:
        return
    running = pending_job(db)
    if db.get(Setting, PUBLISHED_HOST) is not None or (
        running is not None and running.params.get("action") == "enable"
    ):
        params: dict[str, object] = {"action": "refresh"}
        jobs.enqueue(db, CONFIGURE, params, user_id=actor, ip=ip, audit_details=params)


async def status(agent: AgentClient) -> AgentWebmailStatus:
    return await system.call_agent(agent, "webmail.status", AgentWebmailStatus)


def client_url(db: Session, config: Settings) -> str | None:
    if not config.mail_hosting or not config.mail_host:
        return None
    setting = db.get(Setting, PUBLISHED_HOST)
    if setting is None or not isinstance(setting.value, str):
        return None
    return url_for_host(setting.value, config)


def url_for_host(host: str | None, config: Settings) -> str | None:
    if not config.mail_hosting or not config.mail_host or host is None:
        return None
    try:
        intended_host = domain_key(f"webmail.{config.mail_host}")
    except ValueError:
        return None
    return f"https://{intended_host}/" if host == intended_host else None


async def _import_logo(value: str | None) -> str | None:
    if value is None:
        return None
    # Copy a small raster image into the webmail origin. Pin the HTTP
    # connection to a validated public address, keeping the original TLS
    # name. Never follow redirects or apply environment proxies.
    try:
        url = URL(value)
        if url.scheme != "https" or url.username or url.password or not url.host:
            return None
        port = url.port or 443
        async with asyncio.timeout(5):
            answers = await asyncio.get_running_loop().getaddrinfo(
                url.raw_host.decode("ascii"), port, type=socket.SOCK_STREAM
            )
            address = next(
                (
                    address
                    for *_, addr in answers
                    if isinstance(address := addr[0], str)
                    and public_destination(address)
                ),
                None,
            )
            if address is None:
                return None
            async with (
                AsyncClient(trust_env=False) as client,
                client.stream(
                    "GET",
                    url.copy_with(host=address),
                    headers={
                        "Host": url.netloc.decode("ascii"),
                        "Accept-Encoding": "identity",
                    },
                    extensions={"sni_hostname": url.raw_host.decode("ascii")},
                ) as response,
            ):
                if response.status_code != 200:
                    return None
                content = bytearray()
                async for chunk in response.aiter_raw(chunk_size=8192):
                    if len(content) + len(chunk) > 96 * 1024:
                        return None
                    content.extend(chunk)
        if content.startswith(
            (b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff", b"GIF87a", b"GIF89a")
        ) or (content.startswith(b"RIFF") and content[8:12] == b"WEBP"):
            return base64.b64encode(content).decode("ascii")
    except (HTTPError, InvalidURL, OSError, TimeoutError, ValueError):
        pass
    return None


def _reconciled(
    current: AgentWebmailStatus, error: str | None = None
) -> jobs.JobOutcome:
    def publish(db: Session) -> bool:
        host = current.host if current.enabled else None
        setting = db.get(Setting, PUBLISHED_HOST)
        if host is not None:
            if setting is None:
                db.add(Setting(key=PUBLISHED_HOST, value=host))
            elif setting.value != host:
                setting.value = host
        elif setting is not None:
            db.delete(setting)
        return True

    return jobs.JobOutcome(result=current.model_dump(), error=error, persist=publish)


def _generation(job: Job) -> str:
    # The operation keeps its ID across retries. A restored database can
    # reuse numeric job IDs while the host still has a newer publication.
    return uuid5(
        NAMESPACE_URL, f"lpanel.webmail:{job.id}:{job.created_at.isoformat()}"
    ).hex


async def run_job(
    agent: AgentClient, engine: Engine, config: Settings, job: Job
) -> jobs.JobOutcome:
    from lpanel.services.site_settings import brand_color, read_public_settings

    action = job.params.get("action")
    if action not in ("enable", "disable", "refresh"):
        return jobs.JobOutcome(error="Invalid webmail change.")
    change: dict[str, JsonValue] = {"action": action}
    if action != "disable":
        if not config.mail_hosting:
            return jobs.JobOutcome(error="Hosted mail is disabled on this server.")
        with Session(engine) as db:
            branding = read_public_settings(db, config)
            color = brand_color(db)
        change["branding"] = {
            "name": branding.brand_name,
            "logo": await _import_logo(branding.logo_url),
            "color": color,
        }
    error_message = None
    try:
        await agent.call(CONFIGURE, {"generation": _generation(job), "change": change})
    except (AgentConnectionError, AgentProtocolError, AgentTimeoutError) as error:
        return jobs.JobOutcome(error=str(error), reconcile=True)
    except AgentError as error:
        error_message = str(error)
    try:
        current = await status(agent)
    except AgentError as error:
        return jobs.JobOutcome(error=error_message or str(error), reconcile=True)
    return _reconciled(current, error_message)


async def recover_job(
    agent: AgentClient, engine: Engine, config: Settings, job: Job
) -> jobs.JobOutcome | None:
    try:
        current = await status(agent)
    except AgentError:
        return None
    if current.generation == _generation(job) or (
        job.params.get("action") == "disable" and not current.enabled
    ):
        return _reconciled(current)
    outcome = await run_job(agent, engine, config, job)
    return None if outcome.reconcile else outcome
