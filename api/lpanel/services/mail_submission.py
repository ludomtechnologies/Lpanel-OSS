"""Settle SMTP admission when Postfix publishes the held queue file."""

import asyncio
import logging
from contextlib import suppress
from time import time

from sqlalchemy import delete, select
from sqlalchemy.engine import Engine
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from lpanel.agent import AgentClient, AgentError
from lpanel.db import write_transaction
from lpanel.mail_submission import record_usage
from lpanel.models import MailListPost, MailSubmissionReservation
from lpanel.services.mail_delivery import QueuedMessage, list_queue

logger = logging.getLogger(__name__)
# Allow the Milter and cleanup process to finish before treating an absent
# queue ID as rejected. A successful queue scan is required to expire a hold.
PUBLISH_GRACE = 120


def settle(db: Session, queue_id: str, queued: bool, cutoff: int) -> bool:
    with write_transaction(db, busy_timeout_ms=1000):
        reservation = db.get(MailSubmissionReservation, queue_id)
        if reservation is None:
            return False
        if queued:
            if not reservation.confirmed:
                record_usage(
                    db,
                    reservation.login,
                    reservation.account,
                    reservation.recipients,
                    reservation.second,
                )
                reservation.confirmed = True
            return True
        if reservation.confirmed or reservation.second <= cutoff:
            if not reservation.confirmed:
                db.execute(
                    delete(MailListPost).where(
                        MailListPost.queue_id == queue_id,
                        MailListPost.state == "reserved",
                    )
                )
            db.delete(reservation)
        return False


async def reconcile(engine: Engine, agent: AgentClient) -> None:
    # Snapshot pending IDs before reading Postfix to rule out admissions
    # created during the queue scan.
    cutoff = int(time()) - PUBLISH_GRACE
    with Session(engine) as db:
        pending = {
            queue_id: (second, confirmed)
            for queue_id, second, confirmed in db.execute(
                select(
                    MailSubmissionReservation.queue_id,
                    MailSubmissionReservation.second,
                    MailSubmissionReservation.confirmed,
                ).order_by(
                    MailSubmissionReservation.second, MailSubmissionReservation.queue_id
                )
            )
        }
    if not pending:
        return
    held: dict[str, QueuedMessage] = {}
    after = None
    while True:
        page = await list_queue(agent, after)
        for entry in page.messages:
            if entry.id in pending and entry.queue == "hold":
                held[entry.id] = entry
        after = page.next_cursor
        if after is None or pending.keys() <= held.keys():
            break
    for queue_id, (second, confirmed) in pending.items():
        message = held.get(queue_id)
        if message is None:
            if not confirmed:
                if second > cutoff:
                    continue
                status = await agent.call(
                    "mail.queue", {"action": "submission_pending", "id": queue_id}
                )
                if not isinstance(status, dict) or status.get("missing") is not True:
                    continue
            with Session(engine) as db:
                settle(db, queue_id, False, cutoff)
            continue
        with Session(engine) as db:
            release = settle(db, queue_id, True, cutoff)
        if release:
            await agent.call(
                "mail.queue",
                {
                    "action": "change",
                    "operation": "release",
                    "id": queue_id,
                    "token": message.token,
                },
            )
            with Session(engine) as db:
                settle(db, queue_id, False, cutoff)


async def run(engine: Engine, agent: AgentClient, stop: asyncio.Event) -> None:
    while not stop.is_set():
        try:
            await reconcile(engine, agent)
        except (AgentError, SQLAlchemyError, OSError, TimeoutError):
            logger.warning(
                "Could not reconcile SMTP submission with the Postfix queue."
            )
        with suppress(TimeoutError):
            await asyncio.wait_for(stop.wait(), timeout=2)
