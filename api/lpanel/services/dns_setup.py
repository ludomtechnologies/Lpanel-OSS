import asyncio
from ipaddress import ip_address
from typing import Annotated, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    IPvAnyAddress,
    JsonValue,
    ValidationError,
)
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from lpanel.agent import AgentClient, AgentError
from lpanel.config import Settings
from lpanel.db import write_transaction
from lpanel.models import Job
from lpanel.services import dns, dns_settings, jobs, system
from lpanel.services.audit import audit
from lpanel.site_names import domain_key

KIND = "dns.configure"
# The agent allows ten minutes to apply and a separate rollback deadline.
RESPONSE_TIMEOUT = 735
Hostname = Annotated[str, Field(min_length=1, max_length=254)]


class EnableDns(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    nameservers: list[Hostname] = Field(min_length=1, max_length=8)


class Accepted(BaseModel):
    job_id: str


class PowerDnsStatus(BaseModel):
    active: bool
    ping: bool
    paths_secure: bool
    listen_ip: str | None = None


class DnsSetupStatus(BaseModel):
    enabled: bool
    nameservers: list[str]
    public_ip: str | None
    powerdns: PowerDnsStatus | None
    pending_job_id: str | None
    configuration_error: str | None


class Progress(BaseModel):
    phase: Literal["apt_plan", "apt_install", "dns_configure", "dns_verify"] | None


class Applied(BaseModel):
    applied: Literal[True]
    listen_ip: IPvAnyAddress | None = None


def default_nameservers(settings: Settings) -> list[str]:
    _, _, base = settings.panel_domain.removesuffix(".").partition(".")
    try:
        base = domain_key(base)
        return dns.normalize_nameservers([f"ns1.{base}", f"ns2.{base}"])
    except (ValueError, dns.DnsUnavailable):
        return []


def public_ip(settings: Settings) -> str | None:
    try:
        address = ip_address(settings.public_ip)
    except ValueError:
        return None
    if address.is_unspecified or address.is_loopback or address.is_multicast:
        return None
    return str(address)


def listener_guidance(listen_ip: str, public: str | None) -> str:
    if public and listen_ip != public:
        return f"Listening on {listen_ip} (public {public}) - forward UDP/TCP 53 on your router"
    return f"Listening on {listen_ip}"


def pending(db: Session) -> Job | None:
    return db.scalar(
        select(Job)
        .where(Job.kind == KIND, Job.status.in_(("queued", "running")))
        .limit(1)
    )


def queue(
    db: Session,
    settings: Settings,
    data: EnableDns | None,
    user_id: int | None,
    ip: str | None,
) -> Accepted:
    params: dict[str, object] = {"action": "disable"}
    if data is not None:
        if public_ip(settings) is None:
            raise dns.ZoneConflict(
                "Configure a usable server public IP before enabling DNS."
            )
        params = {
            "action": "enable",
            "nameservers": dns.normalize_nameservers(data.nameservers),
        }
    with write_transaction(db):
        current = pending(db)
        if current is not None:
            if current.params != params:
                raise dns.ZoneConflict(
                    "An authoritative DNS change is already in progress."
                )
            return Accepted(job_id=str(current.id))
        job = jobs.enqueue(
            db, KIND, params, user_id=user_id, ip=ip, audit_details=params
        )
        audit(
            db,
            f"dns.{params['action']}",
            "powerdns",
            user_id=user_id,
            ip=ip,
            details={"job_id": str(job.id), **params},
        )
        return Accepted(job_id=str(job.id))


def status(settings: Settings, db: Session, agent: AgentClient) -> DnsSetupStatus:
    settings = dns_settings.live(settings)
    issue = None
    names = []
    if settings.dns_nameservers or settings.dns_enabled:
        try:
            names = dns.nameservers(settings)
        except dns.DnsUnavailable as error:
            issue = str(error)

    powerdns = None
    if settings.dns_enabled or settings.dns_serving:
        try:
            powerdns = asyncio.run(
                system.call_agent(agent, "dns.status", PowerDnsStatus)
            )
        except AgentError:
            # Keep the settings and controls available while the agent is down.
            pass
    job = pending(db)
    return DnsSetupStatus(
        enabled=settings.dns_enabled,
        nameservers=names
        or (default_nameservers(settings) if not settings.dns_enabled else []),
        public_ip=public_ip(settings),
        powerdns=powerdns,
        pending_job_id=str(job.id) if job is not None else None,
        configuration_error=issue,
    )


async def run_job(engine: Engine, agent: AgentClient, job: Job) -> jobs.JobOutcome:
    action = job.params.get("action")
    params: dict[str, JsonValue] = {}
    if action == "enable":
        try:
            data = EnableDns.model_validate(
                {"nameservers": job.params.get("nameservers")}
            )
        except ValidationError:
            return jobs.JobOutcome(error="Invalid authoritative DNS nameservers.")
        params = {"nameservers": list(data.nameservers)}
    elif action != "disable":
        return jobs.JobOutcome(error="Invalid authoritative DNS change.")

    phases: list[str] = []
    task = asyncio.create_task(
        system.call_agent(
            agent,
            f"dns.{action}",
            Applied,
            params,
            response_timeout=RESPONSE_TIMEOUT,
            package_job_id=job.id,
        )
    )
    try:
        while action == "enable":
            done, _ = await asyncio.wait([task], timeout=1)
            if done:
                break
            try:
                progress = await system.call_agent(
                    agent, "dns.setup_progress", Progress, response_timeout=3
                )
            except AgentError:
                continue
            if progress.phase is not None and progress.phase not in phases:
                phases.append(progress.phase)
                await jobs.run_db_operation(
                    jobs.save_progress, engine, job.id, {"phases": phases.copy()}
                )
        applied = await task
    except AgentError as error:
        return jobs.JobOutcome(result={"phases": phases}, error=error.message)
    finally:
        if not task.done():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
    result: dict[str, object] = {"phases": phases}
    if applied.listen_ip is not None:
        result["listen_ip"] = str(applied.listen_ip)
    return jobs.JobOutcome(result=result)
