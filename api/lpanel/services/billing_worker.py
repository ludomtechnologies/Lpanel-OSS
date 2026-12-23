import asyncio
import logging
from contextlib import suppress
from pathlib import Path

from sqlalchemy import Engine, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from lpanel.agent import AgentClient
from lpanel.config import Settings
from lpanel.db import write_transaction
from lpanel.license.service import LicenseRestricted, LicenseService
from lpanel.models import BillingInvoice, CheckoutAttempt, Order, User
from lpanel.services import (
    auth,
    billing,
    billing_dunning,
    billing_maya,
    billing_paypal,
    checkout_attempts,
    orders,
    stripe,
)
from lpanel.services.audit import audit

logger = logging.getLogger(__name__)


def process_paid_orders(
    engine: Engine,
    settings: Settings,
    agent: AgentClient,
    database_path: Path,
    licensing: LicenseService,
) -> None:
    with Session(engine, expire_on_commit=False) as db:
        with db.begin():
            if billing.policy(db).require_approval:
                return
            pending = db.execute(
                select(Order.id, Order.revision, BillingInvoice.id)
                .join(BillingInvoice, BillingInvoice.order_id == Order.id)
                .join(User, User.id == Order.user_id)
                .where(
                    Order.status == "pending",
                    Order.billing_closing_at.is_(None),
                    User.status == "active",
                    BillingInvoice.auto_approve.is_(True),
                    BillingInvoice.cancel_requested_at.is_(None),
                    BillingInvoice.voided_at.is_(None),
                    BillingInvoice.paid_needs_refund.is_(False),
                    BillingInvoice.paid_at.is_not(None),
                    BillingInvoice.test_mode == settings.stripe_test_mode,
                    BillingInvoice.domain_verified_at
                    > auth.utcnow() - billing.DOMAIN_PROOF_AGE,
                )
                .order_by(BillingInvoice.id)
                .limit(20)
            ).all()
        for order_id, revision, invoice_id in pending:
            try:
                orders.approve(
                    db,
                    order_id,
                    revision,
                    None,
                    None,
                    None,
                    settings=settings,
                    agent=agent,
                    database_path=database_path,
                    authorize_provisioning=licensing.require_active,
                    automatic_payment=True,
                )
            except LicenseRestricted:
                # A later license refresh can make queued paid orders eligible.
                return
            except (
                orders.OrderConflict,
                orders.OrderForbidden,
                orders.OrderNotFound,
            ) as exc:
                with write_transaction(db):
                    order = db.get(Order, order_id, populate_existing=True)
                    invoice = db.get(BillingInvoice, invoice_id, populate_existing=True)
                    if (
                        order is not None
                        and order.status == "pending"
                        and order.revision == revision
                        and invoice is not None
                        and invoice.auto_approve
                        and not billing.policy(db).require_approval
                        and billing.verified_domain(invoice, auth.utcnow())
                    ):
                        invoice.auto_approve = False
                        audit(
                            db,
                            "billing.approval_requires_review",
                            f"order:{order_id}",
                            details={"reason": str(exc)},
                        )


def _recover_checkout(engine: Engine, settings: Settings, after_id: int) -> int:
    now = auth.utcnow()
    with Session(engine) as db, db.begin():
        due = db.execute(
            select(
                CheckoutAttempt.invoice_id,
                CheckoutAttempt.token,
                CheckoutAttempt.test_mode,
            )
            .where(
                CheckoutAttempt.invoice_id > after_id,
                CheckoutAttempt.provider == "stripe",
                CheckoutAttempt.outcome.is_(None),
                CheckoutAttempt.started_at
                <= now - stripe.CHECKOUT_DURATION - stripe.SIGNATURE_WINDOW,
            )
            .order_by(CheckoutAttempt.invoice_id)
            .limit(1)
        ).one_or_none()
    if due is None:
        return 0
    invoice_id, token, test_mode = due._tuple()
    if stripe.api_key(settings, test_mode):
        try:
            with checkout_attempts.dispatch_lock(settings, invoice_id):
                checkout_attempts.reconcile(engine, settings, token, now)
        except checkout_attempts.DispatchBusy:
            pass
        except (stripe.StripeError, stripe.InvalidWebhook):
            logger.warning(
                "Could not reconcile Stripe checkout for invoice %s", invoice_id
            )
    return invoice_id


async def run(
    engine: Engine,
    settings: Settings,
    agent: AgentClient,
    database_path: Path,
    licensing: LicenseService,
    stop: asyncio.Event,
) -> None:
    async with asyncio.TaskGroup() as workers:
        workers.create_task(
            _run_dunning_worker(engine, settings, agent, database_path, stop)
        )
        await _run_invoice_worker(
            engine, settings, agent, database_path, licensing, stop
        )


async def _run_invoice_worker(
    engine: Engine,
    settings: Settings,
    agent: AgentClient,
    database_path: Path,
    licensing: LicenseService,
    stop: asyncio.Event,
) -> None:
    after_id = after_account_id = after_paypal = after_maya = 0
    while not stop.is_set():
        try:
            after_account_id = await asyncio.to_thread(
                _run_cycle,
                engine,
                settings,
                agent,
                database_path,
                licensing,
                after_account_id,
            )
            after_paypal = await asyncio.to_thread(
                billing_paypal.recover, engine, settings, after_paypal
            )
            after_id = await asyncio.to_thread(
                _recover_checkout, engine, settings, after_id
            )
            after_maya = await asyncio.to_thread(
                billing_maya.recover, engine, settings, after_maya
            )
        except SQLAlchemyError:
            logger.warning("Could not process billing work")
        with suppress(TimeoutError):
            await asyncio.wait_for(stop.wait(), timeout=15)


async def _run_dunning_worker(
    engine: Engine,
    settings: Settings,
    agent: AgentClient,
    database_path: Path,
    stop: asyncio.Event,
) -> None:
    after_id = 0
    while not stop.is_set():
        try:
            after_id = await asyncio.to_thread(
                _run_dunning,
                engine,
                settings,
                agent,
                database_path,
                after_id,
            )
        except SQLAlchemyError:
            logger.warning("Could not process overdue renewals")
        with suppress(TimeoutError):
            await asyncio.wait_for(stop.wait(), timeout=15)


def _run_cycle(
    engine: Engine,
    settings: Settings,
    agent: AgentClient,
    database_path: Path,
    licensing: LicenseService,
    after_account_id: int,
) -> int:
    with Session(engine) as db:
        after_account_id = billing.generate_renewals(
            db, settings, auth.utcnow(), after_account_id
        )
    process_paid_orders(engine, settings, agent, database_path, licensing)
    return after_account_id


def _run_dunning(
    engine: Engine,
    settings: Settings,
    agent: AgentClient,
    database_path: Path,
    after_id: int,
) -> int:
    today = auth.utcnow().date()
    with Session(engine) as db:
        billing_dunning.queue_reminders(db, settings, today)
        return billing_dunning.reconcile(
            db, agent, settings, database_path, today, after_id
        )
