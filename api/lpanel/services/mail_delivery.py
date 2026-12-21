import asyncio
from typing import Annotated, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    JsonValue,
    StringConstraints,
    ValidationError,
)
from sqlalchemy.orm import Session

from lpanel.agent import AgentClient, AgentProtocolError
from lpanel.db import write_transaction
from lpanel.models import (
    MailDomainAuthorization,
    MailSettings,
    MailSubmissionReservation,
)
from lpanel.services import client_budgets, mail
from lpanel.services.audit import audit

QueueId = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9]{5,64}$")]
QueueToken = Annotated[str, StringConstraints(pattern=r"^[a-f0-9]{64}$")]
QueueOperation = Literal["retry", "hold", "release", "delete"]


class DeliveryEvent(BaseModel):
    timestamp: int
    queue_id: QueueId
    recipient: str
    status: Literal["sent", "deferred", "bounced"]
    dsn: str


class DeliveryHistory(BaseModel):
    events: list[DeliveryEvent]
    truncated: bool


class AgentDeliveryEvent(DeliveryEvent):
    ownership_generation: int | None = Field(default=None, strict=True, exclude=True)


class AgentDeliveryHistory(BaseModel):
    events: list[AgentDeliveryEvent]
    truncated: bool


def tracking_target(
    db: Session, site_id: int, owner_user_id: int
) -> dict[str, JsonValue]:
    db.rollback()
    with write_transaction(db):
        site, account = mail._site(db, site_id, owner_user_id)
        if db.get(MailDomainAuthorization, site_id) is None:
            raise mail.MailSiteNotFound("Published mail domain not found.")
        record = db.get(MailSettings, site_id)
        if record is None or not mail.PublishedMail.from_record(record).mailboxes:
            raise mail.MailSiteNotFound("Published mail domain not found.")
        client_budgets.reserve(db, account.id, "mail_tracking")
        return {
            "user": account.username,
            "domain": site.domain,
            "ownership_generation": mail.tracking_generation(db, site_id),
        }


async def read_tracking(
    agent: AgentClient, target: dict[str, JsonValue]
) -> DeliveryHistory:
    result = await agent.call("mail.tracking", target)
    try:
        history = AgentDeliveryHistory.model_validate(result)
    except ValidationError:
        raise AgentProtocolError("Agent returned invalid delivery history.") from None
    # Keep the response scoped even if the agent returns an unexpected event.
    domain = target["domain"]
    generation = target["ownership_generation"]
    assert isinstance(domain, str) and isinstance(generation, int)
    return DeliveryHistory(
        events=[
            event
            for event in history.events
            if event.recipient.lower().endswith(f"@{domain}")
            and event.ownership_generation == generation
        ],
        truncated=history.truncated,
    )


class QueueRecipient(BaseModel):
    address: str
    delay_reason: str | None


class QueuedMessage(BaseModel):
    id: QueueId
    queue: Literal["incoming", "active", "deferred", "hold"]
    arrival_time: int
    size_bytes: int
    sender: str
    recipients: list[QueueRecipient]
    recipient_count: int
    token: QueueToken


class QueueList(BaseModel):
    messages: list[QueuedMessage]
    truncated: bool
    next_cursor: QueueId | None


class QueueHeaders(BaseModel):
    headers: str
    truncated: bool


class QueueChange(BaseModel):
    model_config = ConfigDict(extra="forbid")

    operation: QueueOperation
    token: QueueToken


async def list_queue(agent: AgentClient, after: str | None) -> QueueList:
    result = await agent.call("mail.queue", {"action": "list", "after": after})
    try:
        return QueueList.model_validate(result)
    except ValidationError:
        raise AgentProtocolError("Agent returned an invalid mail queue.") from None


async def read_headers(agent: AgentClient, queue_id: str, token: str) -> QueueHeaders:
    result = await agent.call(
        "mail.queue", {"action": "headers", "id": queue_id, "token": token}
    )
    try:
        return QueueHeaders.model_validate(result)
    except ValidationError:
        raise AgentProtocolError("Agent returned invalid message headers.") from None


def change_queue(
    db: Session,
    agent: AgentClient,
    queue_id: str,
    change: QueueChange,
    actor_id: int,
    ip: str,
) -> None:
    # Commit the request before dispatch. A worker timeout or disconnect can
    # occur after Postfix has already processed the command.
    db.rollback()
    with write_transaction(db):
        if db.get(MailSubmissionReservation, queue_id) is not None:
            raise mail.MailConflict(
                "Postfix is finishing admission for this message. Refresh the queue."
            )
        audit(
            db,
            f"mail.queue.{change.operation}",
            f"queue:{queue_id}",
            user_id=actor_id,
            ip=ip,
            details={"status": "requested"},
        )
    asyncio.run(
        agent.call(
            "mail.queue",
            {
                "action": "change",
                "id": queue_id,
                "token": change.token,
                "operation": change.operation,
            },
        )
    )
