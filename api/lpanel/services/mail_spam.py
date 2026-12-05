from __future__ import annotations

from typing import Annotated, Literal
from uuid import uuid4

from idna import IDNAError
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    JsonValue,
    StringConstraints,
    field_validator,
    model_validator,
)
from sqlalchemy.orm import Session

from lpanel.agent import AgentClient, AgentConflictError, AgentError
from lpanel.db import write_transaction
from lpanel.models import Job, MailSpamSettings
from lpanel.services import jobs
from lpanel.services.mail import MailConflict
from lpanel.site_names import domain_key

CONFIGURE = "mail.configure_spam"
_POLICY_ROW = 1


class SpamPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool = Field(default=False, strict=True)
    require_helo: bool = Field(default=False, strict=True)
    check_sender: bool = Field(default=False, strict=True)
    check_recipient: bool = Field(default=False, strict=True)
    rbls: list[Annotated[str, StringConstraints(max_length=253)]] = Field(
        default_factory=list, max_length=16
    )
    account_rate: int | None = Field(default=None, ge=1, le=60_000, strict=True)

    @field_validator("rbls")
    @classmethod
    def normalize_rbls(cls, values: list[str]) -> list[str]:
        try:
            names = [domain_key(value) for value in values]
        except (IDNAError, ValueError):
            raise ValueError("Enter DNS blocklist hostnames.") from None
        if any("." not in name for name in names) or len(set(names)) != len(names):
            raise ValueError("Enter unique DNS blocklist hostnames.")
        return names

    @model_validator(mode="after")
    def require_scanner_for_rate_limit(self) -> SpamPolicy:
        if self.account_rate is not None and not self.enabled:
            raise ValueError("Enable rspamd to set an account rate limit.")
        return self


class PolicyEdit(BaseModel):
    model_config = ConfigDict(extra="forbid")

    revision: int = Field(ge=0, strict=True)
    policy: SpamPolicy


class PolicyJob(PolicyEdit):
    reset_id: str | None = None


class PolicyView(PolicyEdit):
    state: Literal["applied", "pending", "failed"]
    applied_enabled: bool
    error: str | None = None


def _view(record: MailSpamSettings | None, job: Job | None) -> PolicyView:
    if record is None:
        return PolicyView(
            revision=0, policy=SpamPolicy(), state="applied", applied_enabled=False
        )
    failed = job is not None and job.status == "failed"
    return PolicyView(
        revision=record.revision,
        policy=SpamPolicy.model_validate(record.policy),
        applied_enabled=record.applied_enabled,
        state="applied"
        if record.revision == record.applied_revision
        else ("failed" if failed else "pending"),
        error=job.error if failed and job is not None else None,
    )


def view(db: Session) -> PolicyView:
    record = db.get(MailSpamSettings, _POLICY_ROW)
    return _view(record, db.get(Job, record.job_id) if record else None)


def save(db: Session, edit: PolicyEdit, actor_id: int, ip: str) -> PolicyView:
    db.rollback()
    with write_transaction(db):
        record = db.get(MailSpamSettings, _POLICY_ROW)
        job = db.get(Job, record.job_id) if record else None
        current = _view(record, job)
        if edit.revision != current.revision or current.state == "pending":
            raise MailConflict("The SMTP policy changed or is still being applied.")
        if (
            current.state == "applied"
            and edit.policy == current.policy
            and (
                edit.policy != SpamPolicy()
                or record is None
                or (
                    job is not None
                    and job.result == {"revision": edit.revision, "reset": True}
                )
            )
        ):
            return current
        revision = current.revision + 1
        policy = edit.policy.model_dump(mode="json")
        params = PolicyJob(
            revision=revision,
            policy=edit.policy,
            reset_id=uuid4().hex if edit.policy == SpamPolicy() else None,
        )
        job = jobs.enqueue(
            db,
            CONFIGURE,
            params.model_dump(mode="json"),
            user_id=actor_id,
            ip=ip,
            audit_details={"action": "mail.configure_spam", "revision": revision},
        )
        if record is None:
            record = MailSpamSettings(
                id=_POLICY_ROW, applied_revision=0, applied_enabled=False
            )
            db.add(record)
        record.revision = revision
        record.policy = policy
        record.job_id = job.id
        return _view(record, job)


def _completed(job: Job, response: JsonValue) -> jobs.JobOutcome | None:
    edit = PolicyJob.model_validate(job.params)
    reset = edit.policy == SpamPolicy()
    if (
        not isinstance(response, dict)
        or type(response.get("revision")) is not int
        or response["revision"] != edit.revision
        or (response.get("reset") is True) != reset
        or (
            reset
            and (edit.reset_id is None or response.get("reset_id") != edit.reset_id)
        )
    ):
        return None

    def persist(db: Session) -> bool:
        record = db.get(MailSpamSettings, _POLICY_ROW)
        if record is None or record.job_id != job.id:
            return False
        record.applied_revision = edit.revision
        record.applied_enabled = edit.policy.enabled
        return True

    result: dict[str, object] = {"revision": edit.revision}
    if reset:
        result["reset"] = True
    return jobs.JobOutcome(result=result, persist=persist)


async def configure_spam(agent: AgentClient, job: Job) -> jobs.JobOutcome:
    edit = PolicyJob.model_validate(job.params)
    try:
        response = await agent.call(CONFIGURE, edit.model_dump(mode="json"))
    except AgentConflictError as exc:
        return jobs.JobOutcome(error=exc.message)
    except AgentError:
        return jobs.JobOutcome(
            error="SMTP policy could not be applied.", reconcile=True
        )
    return _completed(job, response) or jobs.JobOutcome(
        error="The agent did not confirm the SMTP policy change.", reconcile=True
    )


async def recover(agent: AgentClient, job: Job) -> jobs.JobOutcome | None:
    try:
        response = await agent.call("mail.spam_status", {})
    except AgentError:
        return None
    return _completed(job, response) or jobs.JobOutcome(
        error="The agent did not apply this SMTP policy revision."
    )
