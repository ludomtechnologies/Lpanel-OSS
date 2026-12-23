from datetime import date, datetime
from typing import Literal

from pydantic import JsonValue
from sqlalchemy import (
    JSON,
    CheckConstraint,
    Computed,
    Connection,
    Enum,
    ForeignKey,
    Index,
    String,
    UniqueConstraint,
    delete,
    event,
    func,
    insert,
    inspect,
    literal_column,
    select,
    text,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, Mapper, mapped_column, relationship

from lpanel.site_names import namespace_entries, pending_names

TwoFactorResult = Literal["verified", "recovery", "remembered", "enrolled", "invalid"]


class Base(DeclarativeBase):
    pass


class Setting(Base):
    __tablename__ = "settings"

    key: Mapped[str] = mapped_column(primary_key=True)
    value: Mapped[JsonValue] = mapped_column(JSON, nullable=False)


class NotificationPreference(Base):
    __tablename__ = "notification_preferences"

    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    email: Mapped[bool | None]
    events: Mapped[dict[str, bool]] = mapped_column(JSON)
    telegram: Mapped[str | None]
    webhook: Mapped[str | None]


class NotificationDelivery(Base):
    __tablename__ = "notification_deliveries"
    __table_args__ = (
        Index(
            "ix_notification_delivery_event",
            "user_id",
            "channel",
            "kind",
            "subject",
            "event_key",
            unique=True,
            sqlite_where=text(
                "kind != 'update_available' OR status NOT IN ('failed', 'cancelled')"
            ),
        ),
        Index(
            "ix_notification_delivery_subject",
            "user_id",
            "channel",
            "kind",
            "subject",
        ),
        Index("ix_notification_delivery_user", "user_id", "id"),
        Index("ix_notification_delivery_due", "due_at", "id"),
        Index("ix_notification_delivery_age", "created_at"),
        {"sqlite_autoincrement": True},
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    account_id: Mapped[int | None]
    role: Mapped[str]
    channel: Mapped[str]
    kind: Mapped[str]
    subject: Mapped[str]
    event_key: Mapped[str]
    message: Mapped[str]
    status: Mapped[str]
    attempts: Mapped[int]
    created_at: Mapped[datetime]
    due_at: Mapped[datetime | None]
    finished_at: Mapped[datetime | None]
    last_error: Mapped[str | None]


class Node(Base):
    __tablename__ = "nodes"

    id: Mapped[str] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(unique=True)
    types: Mapped[list[str]] = mapped_column(JSON)
    network: Mapped[str]
    address: Mapped[str]
    port: Mapped[int]
    version: Mapped[str]
    status: Mapped[str]
    last_seen_at: Mapped[datetime | None]
    missed_heartbeats: Mapped[int] = mapped_column(default=0)
    cert_fingerprint: Mapped[str] = mapped_column(unique=True)
    install_secret_hash: Mapped[str] = mapped_column(unique=True)
    install_expires_at: Mapped[datetime]


class NodeJoinToken(Base):
    __tablename__ = "node_join_tokens"

    secret_hash: Mapped[str] = mapped_column(primary_key=True)
    expires_at: Mapped[datetime] = mapped_column(index=True)


class NodeJoinReceipt(Base):
    __tablename__ = "node_join_receipts"

    secret_hash: Mapped[str] = mapped_column(primary_key=True)
    node_id: Mapped[str] = mapped_column(ForeignKey("nodes.id", ondelete="CASCADE"))
    request_hash: Mapped[str]
    cert_pem: Mapped[str]
    expires_at: Mapped[datetime] = mapped_column(index=True)


class DnsZone(Base):
    __tablename__ = "dns_zones"

    domain: Mapped[str] = mapped_column(primary_key=True)
    # These IDs survive site deletion until the daemon confirms withdrawal.
    site_id: Mapped[int]
    account_id: Mapped[int]
    owner_user_id: Mapped[int] = mapped_column(index=True)
    records: Mapped[list[JsonValue]] = mapped_column(JSON)
    record_sources: Mapped[list[str | None]] = mapped_column(
        JSON, default=list, server_default="[]"
    )
    nameservers: Mapped[list[str]] = mapped_column(JSON)
    revision: Mapped[int] = mapped_column(default=1)
    published_revision: Mapped[int] = mapped_column(default=0)
    published: Mapped[dict[str, JsonValue] | None] = mapped_column(
        JSON(none_as_null=True)
    )
    retiring: Mapped[bool] = mapped_column(default=False)
    failed: Mapped[bool] = mapped_column(default=False)
    retry_at: Mapped[float] = mapped_column(default=0.0)
    boot_id: Mapped[str | None]
    deadline_ns: Mapped[int] = mapped_column(default=0)
    dnssec_enabled: Mapped[bool] = mapped_column(default=False, server_default="0")
    dnssec_may_be_signed: Mapped[bool] = mapped_column(
        default=False, server_default="0"
    )
    dnssec_disable_at: Mapped[int | None]
    dnssec_next_at: Mapped[int | None]
    replicas: Mapped[list["DnsReplica"]] = relationship(passive_deletes=True)


class DnsReplica(Base):
    __tablename__ = "dns_replicas"

    domain: Mapped[str] = mapped_column(
        ForeignKey("dns_zones.domain", ondelete="RESTRICT"), primary_key=True
    )
    node_id: Mapped[str] = mapped_column(
        ForeignKey("nodes.id", ondelete="RESTRICT"), primary_key=True, index=True
    )
    nameserver: Mapped[str]
    generation: Mapped[int] = mapped_column(default=0)
    serial: Mapped[int | None]
    served_nameservers: Mapped[list[str] | None] = mapped_column(
        JSON(none_as_null=True)
    )
    retry_at: Mapped[float] = mapped_column(default=0.0)
    advertisement_epoch: Mapped[int | None]
    removal_epoch: Mapped[int | None]
    retire_at: Mapped[float | None]
    lag_deadline: Mapped[float | None]
    lease_until: Mapped[int | None]
    possible_nameservers: Mapped[dict[str, int] | None] = mapped_column(
        JSON(none_as_null=True)
    )
    dnskeys: Mapped[list[str] | None] = mapped_column(JSON(none_as_null=True))
    signature_expires_at: Mapped[int | None]
    dnskey_seen_at: Mapped[dict[str, int] | None] = mapped_column(
        JSON(none_as_null=True)
    )
    error: Mapped[str | None]
    signing_ds: Mapped[str | None]
    ds_available_at: Mapped[int | None]


class User(Base):
    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint(
            "role != 'admin' OR username IS NOT NULL", name="admin_username"
        ),
        CheckConstraint("role != 'client' OR email IS NOT NULL", name="client_email"),
        CheckConstraint(
            "role != 'reseller' OR email IS NOT NULL", name="reseller_email"
        ),
        CheckConstraint(
            "reseller_id IS NULL OR role = 'client'", name="reseller_client"
        ),
        CheckConstraint(
            "reseller_disabled = 0 OR (reseller_id IS NOT NULL AND status = 'disabled')",
            name="reseller_client_disable",
        ),
        {"sqlite_autoincrement": True},
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str | None] = mapped_column(unique=True)
    email: Mapped[str | None] = mapped_column(unique=True)
    password_hash: Mapped[str]
    role: Mapped[str] = mapped_column(
        Enum("admin", "client", "reseller", name="user_role", create_constraint=True)
    )
    name: Mapped[str]
    locale: Mapped[str | None]
    email_verified_at: Mapped[datetime | None]
    totp_secret: Mapped[str | None]
    totp_last_step: Mapped[int | None]
    recovery_code_hashes: Mapped[list[str] | None] = mapped_column(
        JSON(none_as_null=True)
    )
    reseller_id: Mapped[int | None] = mapped_column(
        ForeignKey("resellers.user_id", name="fk_users_reseller"), index=True
    )
    reseller_disabled: Mapped[bool] = mapped_column(server_default="0")
    status: Mapped[str] = mapped_column(
        Enum("active", "disabled", name="user_status", create_constraint=True),
        server_default="active",
    )
    created_at: Mapped[datetime] = mapped_column(
        server_default=func.current_timestamp()
    )

    @property
    def two_factor_enabled(self) -> bool:
        return self.totp_secret is not None


class Reseller(Base):
    __tablename__ = "resellers"

    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), primary_key=True)
    can_manage_clients: Mapped[bool]
    can_manage_plans: Mapped[bool]
    max_clients: Mapped[int]
    max_plans: Mapped[int]
    disk_mb: Mapped[int]
    bandwidth_gb: Mapped[int]
    inode_limit: Mapped[int | None]
    dedicated_ips: Mapped[int] = mapped_column(server_default="0")
    max_sites: Mapped[int]
    max_databases: Mapped[int]
    php_allowed_versions: Mapped[list[str] | None] = mapped_column(JSON)
    revision: Mapped[int] = mapped_column(server_default="1")


class AccountInvitation(Base):
    __tablename__ = "account_invitations"
    __table_args__ = {"sqlite_autoincrement": True}  # noqa: RUF012

    id: Mapped[int] = mapped_column(primary_key=True)
    invited_by: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True
    )
    email: Mapped[str] = mapped_column(unique=True, index=True)
    name: Mapped[str]
    reseller_privileges: Mapped[dict[str, int | bool] | None] = mapped_column(
        JSON(none_as_null=True)
    )
    token_hash: Mapped[str] = mapped_column(unique=True)
    expires_at: Mapped[datetime] = mapped_column(index=True)


class Session(Base):
    __tablename__ = "sessions"

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True
    )
    token_hash: Mapped[str] = mapped_column(unique=True)
    csrf_token: Mapped[str]
    ip: Mapped[str]
    user_agent: Mapped[str]
    expires_at: Mapped[datetime] = mapped_column(index=True)

    two_factor_pending: Mapped[Literal["verify", "enroll"] | None] = mapped_column(
        String
    )
    totp_setup_secret: Mapped[str | None]
    totp_setup_expires_at: Mapped[datetime | None]


class RememberedDevice(Base):
    __tablename__ = "remembered_devices"

    token_hash: Mapped[str] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True
    )
    expires_at: Mapped[datetime] = mapped_column(index=True)


class ApiKey(Base):
    __tablename__ = "api_keys"

    id: Mapped[str] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True
    )
    role: Mapped[str]
    name: Mapped[str]
    token_hash: Mapped[str] = mapped_column(unique=True)
    scopes: Mapped[dict[str, str]] = mapped_column(JSON)
    allowed_ips: Mapped[list[str]] = mapped_column(JSON)
    created_at: Mapped[datetime]
    expires_at: Mapped[datetime]
    last_used_at: Mapped[datetime | None]
    rate_window: Mapped[int] = mapped_column(default=0)
    rate_count: Mapped[int] = mapped_column(default=0)


class EmailToken(Base):
    __tablename__ = "email_tokens"

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True
    )
    kind: Mapped[str] = mapped_column(
        Enum("verify", "reset", name="email_token_kind", create_constraint=True)
    )
    token_hash: Mapped[str] = mapped_column(unique=True)
    expires_at: Mapped[datetime] = mapped_column(index=True)
    used_at: Mapped[datetime | None]
    signup_details: Mapped[dict[str, object] | None] = mapped_column(
        JSON(none_as_null=True)
    )


class PendingSignup(Base):
    __tablename__ = "pending_signups"

    email: Mapped[str] = mapped_column(primary_key=True)
    name: Mapped[str]
    primary_domain: Mapped[str]
    plan_snapshot: Mapped[dict[str, object]] = mapped_column(JSON)
    confirm_only: Mapped[bool]
    token_hash: Mapped[str] = mapped_column(unique=True)
    expires_at: Mapped[datetime] = mapped_column(index=True)


class AuthAttempt(Base):
    __tablename__ = "auth_attempts"
    __table_args__ = (Index("ix_auth_attempts_bucket", "scope", "subject"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    scope: Mapped[str]
    subject: Mapped[str]
    attempted_at: Mapped[datetime] = mapped_column(index=True)


class LoginEvent(Base):
    __tablename__ = "login_events"
    __table_args__ = (
        Index("ix_login_events_time", "occurred_at", "id"),
        Index("ix_login_events_user_time", "user_id", "occurred_at", "id"),
        Index(
            "ix_login_events_retention",
            "user_id",
            "success",
            "occurred_at",
            "id",
            sqlite_where=text("aggregate_day IS NULL"),
        ),
        Index(
            "ix_login_events_aggregate",
            "aggregate_day",
            "source",
            "aggregate_key",
            unique=True,
            sqlite_where=text("aggregate_day IS NOT NULL"),
        ),
        Index(
            "ix_login_events_throttle_time",
            "throttle_bucket",
            "occurred_at",
            sqlite_where=text("throttle_bucket IS NOT NULL"),
        ),
        {"sqlite_autoincrement": True},
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    principal: Mapped[str | None]
    user_agent: Mapped[str | None] = mapped_column(String(512))
    source: Mapped[Literal["panel", "ssh", "ftp", "mail"]] = mapped_column(String)
    external: Mapped[bool]
    occurred_at: Mapped[datetime]
    ip: Mapped[str | None]
    success: Mapped[bool]
    two_factor_used: Mapped[bool | None]
    two_factor_result: Mapped[TwoFactorResult | None] = mapped_column(String)
    journal_cursor: Mapped[str | None] = mapped_column(unique=True)
    throttle_bucket: Mapped[str | None]
    throttle_scope: Mapped[Literal["ip", "pair"] | None] = mapped_column(String)
    aggregate_day: Mapped[date | None]
    aggregate_key: Mapped[str | None]
    first_seen_at: Mapped[datetime | None]
    attempt_count: Mapped[int] = mapped_column(server_default="1")


class LoginJournalCheckpoint(Base):
    __tablename__ = "login_journal_checkpoint"

    id: Mapped[int] = mapped_column(primary_key=True)
    cursor: Mapped[str]
    updated_at: Mapped[datetime]


class PhpMyAdminUpdate(Base):
    __tablename__ = "phpmyadmin_update"
    __table_args__ = (CheckConstraint("id = 1", name="phpmyadmin_update_singleton"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    auto_update: Mapped[bool] = mapped_column(server_default="1")
    versions: Mapped[list[str]] = mapped_column(JSON)
    checked_at: Mapped[datetime | None]
    check_failed: Mapped[bool] = mapped_column(server_default="0")
    next_check_at: Mapped[datetime | None]


class Plan(Base):
    __tablename__ = "plans"
    __table_args__ = (
        CheckConstraint(
            "reseller_id IS NULL OR is_public = 0", name="private_reseller_plan"
        ),
        {"sqlite_autoincrement": True},
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    reseller_id: Mapped[int | None] = mapped_column(
        ForeignKey("resellers.user_id"), index=True
    )
    slug: Mapped[str] = mapped_column(unique=True)
    name: Mapped[str]
    description: Mapped[str]
    price_cents: Mapped[int]
    currency: Mapped[str]
    period: Mapped[str] = mapped_column(
        Enum("monthly", "yearly", name="plan_period", create_constraint=True)
    )
    disk_mb: Mapped[int]
    mail_quota_mb: Mapped[int | None]
    bandwidth_gb: Mapped[int]
    inode_limit: Mapped[int | None]
    dedicated_ips: Mapped[int] = mapped_column(server_default="0")
    max_sites: Mapped[int]
    max_domain_attachments: Mapped[int] = mapped_column(server_default="10")
    max_databases: Mapped[int]
    max_cron_jobs: Mapped[int] = mapped_column(server_default="5")
    max_db_user_connections: Mapped[int] = mapped_column(server_default="20")
    allow_remote_mysql: Mapped[bool] = mapped_column(server_default="0")
    max_remote_mysql_sources: Mapped[int] = mapped_column(server_default="5")
    laravel_limits: Mapped[dict[str, JsonValue] | None] = mapped_column(
        JSON(none_as_null=True)
    )
    runtime_limits: Mapped[dict[str, JsonValue] | None] = mapped_column(
        JSON(none_as_null=True)
    )
    resource_limits: Mapped[dict[str, JsonValue] | None] = mapped_column(
        JSON(none_as_null=True)
    )
    allow_node: Mapped[bool] = mapped_column(server_default="1")
    allow_python: Mapped[bool] = mapped_column(server_default="1")
    allow_redis: Mapped[bool] = mapped_column(server_default="1")
    ssh_enabled: Mapped[bool] = mapped_column(server_default="0")
    php_allowed_versions: Mapped[list[str] | None] = mapped_column(JSON)
    php_default_version: Mapped[str | None]
    revision: Mapped[int] = mapped_column(server_default="0")
    features: Mapped[list[str]] = mapped_column(JSON, default=list)
    is_public: Mapped[bool] = mapped_column(server_default="0")
    sort_order: Mapped[int] = mapped_column(server_default="0")
    created_at: Mapped[datetime] = mapped_column(
        server_default=func.current_timestamp()
    )

    @property
    def remote_mysql_source_limit(self) -> int:
        return self.max_remote_mysql_sources if self.allow_remote_mysql else 0


class Order(Base):
    __tablename__ = "orders"

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    plan_id: Mapped[int | None] = mapped_column(
        ForeignKey("plans.id", name="fk_orders_plan_id_plans", ondelete="SET NULL"),
        index=True,
    )
    plan_snapshot: Mapped[dict[str, object]] = mapped_column(JSON)
    primary_domain: Mapped[str]
    # Keep the historical target after deletion. Account IDs are never reused.
    upgrade_account_id: Mapped[int | None]
    status: Mapped[str] = mapped_column(
        Enum(
            "pending",
            "approved",
            "rejected",
            "provisioned",
            "failed",
            name="order_status",
            create_constraint=True,
        ),
        server_default="pending",
    )
    admin_note: Mapped[str | None]
    provision_error: Mapped[str | None]
    confirmed_at: Mapped[datetime | None]
    revision: Mapped[int] = mapped_column(server_default="1")
    created_at: Mapped[datetime] = mapped_column(
        server_default=func.current_timestamp()
    )
    decided_at: Mapped[datetime | None]
    billing_closing_at: Mapped[datetime | None]

    __mapper_args__ = {"version_id_col": revision}  # noqa: RUF012 - SQLAlchemy mapper config


class Account(Base):
    __tablename__ = "accounts"
    __table_args__ = (Index("uq_accounts_dedicated_ip", "dedicated_ip", unique=True),)

    id: Mapped[int] = mapped_column(primary_key=True)
    owner_user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    plan_id: Mapped[int] = mapped_column(ForeignKey("plans.id"), index=True)
    provisioned_disk_mb: Mapped[int | None]
    php_cli_version: Mapped[str | None]
    username: Mapped[str] = mapped_column(unique=True)
    status: Mapped[str] = mapped_column(
        Enum("active", "suspended", name="account_status", create_constraint=True),
        server_default="active",
    )
    deletion_pending: Mapped[bool] = mapped_column(server_default="0")
    billing_cancel_requested_at: Mapped[datetime | None]
    billing_suspension: Mapped[str | None]
    database_quota: Mapped[dict[str, object] | None] = mapped_column(JSON)
    hosting_quota: Mapped[dict[str, object] | None] = mapped_column(JSON)
    hosting_quota_reservation: Mapped[dict[str, object] | None] = mapped_column(
        JSON(none_as_null=True)
    )
    hosting_quota_dispatch: Mapped[dict[str, object] | None] = mapped_column(
        JSON(none_as_null=True)
    )
    dedicated_ip: Mapped[str | None]
    created_at: Mapped[datetime] = mapped_column(
        server_default=func.current_timestamp()
    )

    @property
    def lifecycle_status(self) -> str:
        return "deleting" if self.deletion_pending else self.status


class BillingInvoice(Base):
    __tablename__ = "billing_invoices"
    __table_args__ = (
        Index(
            "uq_billing_current_order",
            "order_id",
            unique=True,
            sqlite_where=text("voided_at IS NULL"),
        ),
        Index(
            "uq_billing_current_renewal",
            "account_id",
            "renewal_due_on",
            unique=True,
            sqlite_where=text("voided_at IS NULL"),
        ),
        Index("ix_billing_invoices_owner_id_id", "owner_id", "id"),
        Index("ix_billing_invoices_paid_at_due_on", "paid_at", "due_on"),
        {"sqlite_autoincrement": True},
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    # Keep issued invoices when an account or customer is deleted.
    owner_id: Mapped[int]
    account_id: Mapped[int | None]
    order_id: Mapped[int | None]
    issuer_name: Mapped[str]
    customer_name: Mapped[str]
    customer_email: Mapped[str]
    description: Mapped[str]
    currency: Mapped[str]
    subtotal_cents: Mapped[int]
    tax_basis_points: Mapped[int]
    tax_cents: Mapped[int]
    total_cents: Mapped[int]
    issued_at: Mapped[datetime]
    due_on: Mapped[date]
    billing_period: Mapped[str]
    period_start: Mapped[date | None]
    period_end: Mapped[date | None]
    renewal_due_on: Mapped[date | None]
    test_mode: Mapped[bool]
    paid_at: Mapped[datetime | None]
    voided_at: Mapped[datetime | None]
    cancel_requested_at: Mapped[datetime | None]
    paid_needs_refund: Mapped[bool] = mapped_column(server_default="0")
    auto_approve: Mapped[bool] = mapped_column(server_default="0")
    domain_token: Mapped[str | None]
    domain_verified_at: Mapped[datetime | None]
    domain_checked_at: Mapped[datetime | None]


class CheckoutAttempt(Base):
    __tablename__ = "checkout_attempts"
    __table_args__ = (
        Index(
            "uq_checkout_active_invoice",
            "invoice_id",
            unique=True,
            sqlite_where=text("outcome IS NULL"),
        ),
        Index("ix_checkout_recovery", "outcome", "started_at"),
        CheckConstraint(
            "outcome IS NULL OR outcome IN ('paid', 'expired', 'refused')",
            name="ck_checkout_outcome",
        ),
        CheckConstraint(
            "outcome NOT IN ('paid', 'expired') OR session_id IS NOT NULL",
            name="ck_checkout_session",
        ),
    )

    token: Mapped[str] = mapped_column(primary_key=True)
    invoice_id: Mapped[int] = mapped_column(ForeignKey("billing_invoices.id"))
    test_mode: Mapped[bool]
    started_at: Mapped[datetime]
    return_url: Mapped[str | None]
    provider: Mapped[str] = mapped_column(server_default="stripe")
    checkout_url: Mapped[str | None]
    session_id: Mapped[str | None] = mapped_column(unique=True)
    outcome: Mapped[str | None]
    late_paid_at: Mapped[datetime | None]


class MayaSettings(Base):
    __tablename__ = "maya_settings"
    __table_args__ = (
        Index(
            "uq_maya_selected",
            "selected",
            unique=True,
            sqlite_where=text("selected = 1"),
        ),
    )

    test_mode: Mapped[bool] = mapped_column(primary_key=True)
    selected: Mapped[bool]
    enabled: Mapped[bool]
    public_key: Mapped[str | None]
    secret_key_ciphertext: Mapped[str | None]
    secret_key_last4: Mapped[str | None]


class BillingSchedule(Base):
    __tablename__ = "billing_schedules"

    account_id: Mapped[int] = mapped_column(
        ForeignKey("accounts.id", ondelete="CASCADE"), primary_key=True
    )
    anchor_day: Mapped[int]
    next_due_on: Mapped[date] = mapped_column(index=True)


class StripeCustomer(Base):
    __tablename__ = "stripe_customers"
    __table_args__ = (UniqueConstraint("test_mode", "customer_id"),)

    owner_id: Mapped[int] = mapped_column(primary_key=True)
    test_mode: Mapped[bool] = mapped_column(primary_key=True)
    request_id: Mapped[str]
    customer_id: Mapped[str | None]


class StripeEvent(Base):
    __tablename__ = "stripe_events"

    id: Mapped[str] = mapped_column(primary_key=True)
    invoice_id: Mapped[int] = mapped_column(ForeignKey("billing_invoices.id"))
    received_at: Mapped[datetime]


class PayPalCheckout(Base):
    __tablename__ = "paypal_checkouts"
    __table_args__ = (
        UniqueConstraint("test_mode", "provider_id"),
        Index(
            "uq_paypal_open_invoice",
            "invoice_id",
            unique=True,
            sqlite_where=text("state != 'closed'"),
        ),
        Index(
            "uq_paypal_open_subscription",
            "subscription_account_id",
            unique=True,
            sqlite_where=text("state != 'closed'"),
        ),
    )

    token: Mapped[str] = mapped_column(primary_key=True)
    invoice_id: Mapped[int] = mapped_column(
        ForeignKey("billing_invoices.id"), index=True
    )
    subscription_account_id: Mapped[int | None]
    test_mode: Mapped[bool]
    started_at: Mapped[datetime]
    state: Mapped[str]
    provider_id: Mapped[str | None]
    approval_url: Mapped[str | None]
    plan_id: Mapped[str | None]
    order_client_id: Mapped[str | None]
    capture_id: Mapped[str | None]
    subscription_status_at: Mapped[datetime | None]


class PayPalEvent(Base):
    __tablename__ = "paypal_events"

    id: Mapped[str] = mapped_column(primary_key=True)
    test_mode: Mapped[bool] = mapped_column(primary_key=True)
    received_at: Mapped[datetime]


class BillingEntry(Base):
    __tablename__ = "billing_entries"
    __table_args__ = (UniqueConstraint("method", "kind", "reference", "test_mode"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    invoice_id: Mapped[int] = mapped_column(
        ForeignKey("billing_invoices.id"), index=True
    )
    kind: Mapped[str]
    method: Mapped[str]
    reference: Mapped[str]
    test_mode: Mapped[bool]
    currency: Mapped[str]
    amount_cents: Mapped[int]
    created_at: Mapped[datetime]
    needs_review: Mapped[bool] = mapped_column(server_default="0")
    note: Mapped[str | None]
    related_reference: Mapped[str | None]
    resolved_at: Mapped[datetime | None]


class BillingReminder(Base):
    __tablename__ = "billing_reminders"

    invoice_id: Mapped[int] = mapped_column(
        ForeignKey("billing_invoices.id"), primary_key=True
    )
    phase: Mapped[str] = mapped_column(primary_key=True)


class AccountSshKey(Base):
    __tablename__ = "account_ssh_keys"
    __table_args__ = (UniqueConstraint("account_id", "fingerprint"),)

    id: Mapped[str] = mapped_column(primary_key=True)
    account_id: Mapped[int] = mapped_column(
        ForeignKey("accounts.id", ondelete="CASCADE"), index=True
    )
    label: Mapped[str]
    public_key: Mapped[str]
    fingerprint: Mapped[str]


class AccountIdSequence(Base):
    __tablename__ = "account_id_sequence"
    __table_args__ = (CheckConstraint("id = 1", name="account_id_sequence_singleton"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    last_id: Mapped[int]


class DedicatedIpReservation(Base):
    __tablename__ = "dedicated_ip_reservations"

    address: Mapped[str] = mapped_column(primary_key=True)
    account_id: Mapped[int] = mapped_column(
        ForeignKey("accounts.id", ondelete="CASCADE"), index=True
    )


class ResellerBandwidthUsage(Base):
    __tablename__ = "reseller_bandwidth_usage"

    # Account IDs are never reused. The usage survives deletion of the account.
    account_id: Mapped[int] = mapped_column(primary_key=True, autoincrement=False)
    reseller_id: Mapped[int] = mapped_column(ForeignKey("resellers.user_id"))
    month: Mapped[str]
    bytes_used: Mapped[int]

    __table_args__ = (
        Index("ix_reseller_bandwidth_usage_period", "reseller_id", "month"),
    )


class PendingAccountCreate(Base):
    __tablename__ = "pending_account_creates"

    username: Mapped[str] = mapped_column(primary_key=True)
    account_id: Mapped[int] = mapped_column(unique=True)
    owner_user_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    plan_id: Mapped[int] = mapped_column(ForeignKey("plans.id"))
    disk_mb: Mapped[int]
    inode_limit: Mapped[int | None]


class AccountCreateFence(Base):
    __tablename__ = "account_create_fences"

    username: Mapped[str] = mapped_column(primary_key=True)
    boot_id: Mapped[str]
    deadline_ns: Mapped[int]


class SiteDomainAssignment(Base):
    __tablename__ = "site_domain_assignments"

    account_id: Mapped[int] = mapped_column(
        ForeignKey("accounts.id", ondelete="CASCADE"), primary_key=True
    )
    domain: Mapped[str] = mapped_column(primary_key=True)


class RebuildDispatch(Base):
    __tablename__ = "rebuild_dispatch"

    id: Mapped[int] = mapped_column(primary_key=True)
    boot_id: Mapped[str]
    deadline_ns: Mapped[int]


class Site(Base):
    __tablename__ = "sites"

    id: Mapped[int] = mapped_column(primary_key=True)
    account_id: Mapped[int] = mapped_column(ForeignKey("accounts.id"), index=True)
    domain: Mapped[str] = mapped_column(unique=True)
    aliases: Mapped[list[str]] = mapped_column(JSON, default=list)
    pointers: Mapped[list[str]] = mapped_column(JSON, server_default="[]")
    php_version: Mapped[str]
    cpanel_import_id: Mapped[int | None]
    dns_import_hold: Mapped[list[str] | None] = mapped_column(JSON(none_as_null=True))
    ssl_enabled: Mapped[bool] = mapped_column(server_default="0")
    page_cache_enabled: Mapped[bool] = mapped_column(server_default="0")
    page_cache_wordpress: Mapped[bool] = mapped_column(server_default="0")
    page_cache_pending: Mapped[bool] = mapped_column(server_default="0")
    page_cache_error: Mapped[str | None]
    page_cache_token_id: Mapped[str | None]
    staging_copy: Mapped[dict[str, JsonValue] | None] = mapped_column(
        JSON(none_as_null=True)
    )
    protected_paths: Mapped[list[str] | None] = mapped_column(JSON(none_as_null=True))
    site_tools: Mapped[dict[str, JsonValue] | None] = mapped_column(
        JSON(none_as_null=True)
    )
    pending_site_tools: Mapped[dict[str, JsonValue] | None] = mapped_column(
        JSON(none_as_null=True)
    )
    waf: Mapped[dict[str, JsonValue] | None] = mapped_column(JSON(none_as_null=True))
    pending_waf: Mapped[dict[str, JsonValue] | None] = mapped_column(
        JSON(none_as_null=True)
    )
    pending_operation: Mapped[dict[str, JsonValue] | None] = mapped_column(
        JSON(none_as_null=True), active_history=True
    )
    created_at: Mapped[datetime] = mapped_column(
        server_default=func.current_timestamp()
    )

    @property
    def pending_action(self) -> JsonValue:
        return (self.pending_operation or {}).get("action")


class WebdavLogin(Base):
    __tablename__ = "webdav_logins"
    __table_args__ = (UniqueConstraint("account_id", "name"),)

    site_id: Mapped[int] = mapped_column(
        ForeignKey("sites.id", ondelete="CASCADE"), primary_key=True
    )
    name: Mapped[str] = mapped_column(primary_key=True)
    account_id: Mapped[int] = mapped_column(
        ForeignKey("accounts.id", ondelete="CASCADE")
    )
    password_hash: Mapped[str]
    read_only: Mapped[bool]


class GitRepository(Base):
    __tablename__ = "git_repositories"
    __table_args__ = (
        UniqueConstraint("site_id", "name"),
        CheckConstraint("status IN ('initializing', 'ready', 'retiring')"),
    )

    id: Mapped[str] = mapped_column(primary_key=True)
    site_id: Mapped[int] = mapped_column(ForeignKey("sites.id", ondelete="CASCADE"))
    name: Mapped[str]
    status: Mapped[Literal["initializing", "ready", "retiring"]] = mapped_column(String)
    https_enabled: Mapped[bool]
    deploy_on_push: Mapped[bool]
    deployed_revision: Mapped[str | None]
    deploy_error: Mapped[str | None]
    pending_deployment: Mapped[str | None]


class GitDeployKey(Base):
    __tablename__ = "git_deploy_keys"

    id: Mapped[str] = mapped_column(primary_key=True)
    repository_id: Mapped[str] = mapped_column(
        ForeignKey("git_repositories.id", ondelete="CASCADE"), index=True
    )
    label: Mapped[str]
    secret_hash: Mapped[str]
    can_push: Mapped[bool]
    can_deploy: Mapped[bool] = mapped_column(server_default="0")


class MonitoringServer(Base):
    __tablename__ = "monitoring_servers"

    key: Mapped[str] = mapped_column(primary_key=True)
    label: Mapped[str]
    sampled_at: Mapped[int] = mapped_column(index=True)
    alerts: Mapped[dict[str, JsonValue]] = mapped_column(JSON)
    latest: Mapped[dict[str, float]] = mapped_column(JSON)


class MetricBucket(Base):
    __tablename__ = "monitoring_buckets"
    __table_args__ = (Index("ix_monitoring_buckets_retention", "step", "start"),)

    server: Mapped[str] = mapped_column(
        ForeignKey("monitoring_servers.key", ondelete="CASCADE"), primary_key=True
    )
    step: Mapped[int] = mapped_column(primary_key=True)
    start: Mapped[int] = mapped_column(primary_key=True)
    values: Mapped[dict[str, list[float]]] = mapped_column(JSON)


class MonitorTarget(Base):
    __tablename__ = "monitoring_targets"

    key: Mapped[str] = mapped_column(primary_key=True)
    site_id: Mapped[int | None] = mapped_column(
        ForeignKey("sites.id", ondelete="CASCADE"), unique=True
    )
    checked_at: Mapped[int]
    up: Mapped[bool | None]
    last_confirmed_up: Mapped[bool | None]
    reason: Mapped[str]
    incident_start: Mapped[int | None]


class UptimeMonth(Base):
    __tablename__ = "monitoring_months"
    __table_args__ = (Index("ix_monitoring_months_month", "month"),)

    target: Mapped[str] = mapped_column(
        ForeignKey("monitoring_targets.key", ondelete="CASCADE"), primary_key=True
    )
    month: Mapped[str] = mapped_column(primary_key=True)
    up_seconds: Mapped[int]
    observed_seconds: Mapped[int]


class MonitorIncident(Base):
    __tablename__ = "monitoring_incidents"
    __table_args__ = (Index("ix_monitoring_incidents_end", "ended_at"),)

    target: Mapped[str] = mapped_column(
        ForeignKey("monitoring_targets.key", ondelete="CASCADE"), primary_key=True
    )
    started_at: Mapped[int] = mapped_column(primary_key=True)
    ended_at: Mapped[int | None]
    recovery_observed: Mapped[bool | None]
    reason: Mapped[str]


class MailSubmissionUsage(Base):
    __tablename__ = "mail_submission_usage"

    scope: Mapped[str] = mapped_column(primary_key=True)
    identity: Mapped[str] = mapped_column(primary_key=True)
    second: Mapped[int] = mapped_column(primary_key=True, index=True)
    recipients: Mapped[int]


class MailSubmissionReservation(Base):
    __tablename__ = "mail_submission_reservations"

    queue_id: Mapped[str] = mapped_column(primary_key=True)
    login: Mapped[str] = mapped_column(index=True)
    account: Mapped[str] = mapped_column(index=True)
    second: Mapped[int]
    recipients: Mapped[int]
    confirmed: Mapped[bool]


class MailDomainAuthorization(Base):
    __tablename__ = "mail_domain_authorizations"

    site_id: Mapped[int] = mapped_column(
        ForeignKey("sites.id", ondelete="CASCADE"), primary_key=True
    )


class MailSettings(Base):
    __tablename__ = "mail_settings"

    site_id: Mapped[int] = mapped_column(
        ForeignKey("sites.id", ondelete="CASCADE"), primary_key=True
    )
    revision: Mapped[int]
    applied_revision: Mapped[int]
    applied_config: Mapped[dict[str, JsonValue]] = mapped_column(JSON)
    config: Mapped[dict[str, JsonValue]] = mapped_column(JSON)
    job_id: Mapped[int]


class MailDns(Base):
    __tablename__ = "mail_dns"

    # Keep cleanup state after the mail ownership generation disappears.
    generation: Mapped[int] = mapped_column(primary_key=True, autoincrement=False)
    state: Mapped[dict[str, JsonValue]] = mapped_column(JSON)
    retry_at: Mapped[int]


class WordPressUpdateRule(Base):
    __tablename__ = "wordpress_update_rules"

    site_id: Mapped[int] = mapped_column(
        ForeignKey("sites.id", ondelete="CASCADE"), primary_key=True
    )
    installation_id: Mapped[str] = mapped_column(primary_key=True)
    kind: Mapped[str] = mapped_column(primary_key=True)
    slug: Mapped[str] = mapped_column(primary_key=True)
    mode: Mapped[str]
    next_run_at: Mapped[datetime] = mapped_column(index=True)


class MailTrackingOwnership(Base):
    __tablename__ = "mail_tracking_ownership"
    __table_args__ = {"sqlite_autoincrement": True}  # noqa: RUF012

    generation: Mapped[int] = mapped_column(primary_key=True)
    site_id: Mapped[int] = mapped_column(
        ForeignKey("sites.id", ondelete="CASCADE"), unique=True
    )


class MailListMember(Base):
    __tablename__ = "mail_list_members"

    generation: Mapped[int] = mapped_column(
        ForeignKey("mail_tracking_ownership.generation", ondelete="CASCADE"),
        primary_key=True,
    )
    list_id: Mapped[str] = mapped_column(primary_key=True)
    address: Mapped[str] = mapped_column(primary_key=True)
    # Confirmed members have no token or expiration.
    token_digest: Mapped[str | None] = mapped_column(unique=True)
    expires_at: Mapped[int | None]


class MailListPost(Base):
    __tablename__ = "mail_list_posts"
    __table_args__ = (Index("ix_mail_list_posts_received_at", "received_at"),)

    generation: Mapped[int] = mapped_column(
        ForeignKey("mail_tracking_ownership.generation", ondelete="CASCADE"),
        primary_key=True,
    )
    list_id: Mapped[str] = mapped_column(primary_key=True)
    queue_id: Mapped[str] = mapped_column(primary_key=True)
    received_at: Mapped[int]
    subject: Mapped[str]
    state: Mapped[str]
    message: Mapped[bytes | None]


class MailSpamSettings(Base):
    __tablename__ = "mail_spam_settings"

    id: Mapped[int] = mapped_column(primary_key=True)
    revision: Mapped[int]
    applied_revision: Mapped[int]
    applied_enabled: Mapped[bool]
    policy: Mapped[dict[str, JsonValue]] = mapped_column(JSON)
    job_id: Mapped[int]


class SiteName(Base):
    __tablename__ = "site_names"
    __table_args__ = (
        Index("ix_site_names_lookup", "kind", "name", "owner_user_id", "site_id"),
    )

    site_id: Mapped[int] = mapped_column(
        ForeignKey("sites.id", ondelete="CASCADE"), primary_key=True
    )
    kind: Mapped[str] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(primary_key=True)
    owner_user_id: Mapped[int]


@event.listens_for(Site, "after_insert")
def _insert_site_names(
    _mapper: Mapper[Site], connection: Connection, site: Site
) -> None:
    owner_id = connection.execute(
        select(Account.owner_user_id).where(Account.id == site.account_id)
    ).scalar_one()
    connection.execute(
        insert(SiteName),
        [
            {"site_id": site.id, "owner_user_id": owner_id, "kind": kind, "name": name}
            for kind, name in namespace_entries(
                site.domain, [*site.aliases, *site.pointers], site.pending_operation
            )
        ],
    )


@event.listens_for(Site, "after_update")
def _update_site_names(
    mapper: Mapper[Site], connection: Connection, site: Site
) -> None:
    attrs = inspect(site).attrs
    history = attrs.pending_operation.history
    if (
        attrs.domain.history.has_changes()
        or attrs.aliases.history.has_changes()
        or attrs.pointers.history.has_changes()
        or attrs.account_id.history.has_changes()
        or (
            history.has_changes()
            and pending_names(next(iter(history.deleted), None))
            != pending_names(site.pending_operation)
        )
    ):
        connection.execute(delete(SiteName).where(SiteName.site_id == site.id))
        _insert_site_names(mapper, connection, site)


class SiteIdSequence(Base):
    __tablename__ = "site_id_sequence"
    __table_args__ = (CheckConstraint("id = 1", name="site_id_sequence_singleton"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    last_id: Mapped[int]


DatabaseEngine = Literal["mariadb", "postgresql"]


class Database(Base):
    __tablename__ = "databases"
    __table_args__ = {"sqlite_autoincrement": True}  # noqa: RUF012

    id: Mapped[int] = mapped_column(primary_key=True)
    account_id: Mapped[int] = mapped_column(ForeignKey("accounts.id"), index=True)
    name: Mapped[str] = mapped_column(unique=True)
    db_user: Mapped[str] = mapped_column(unique=True)
    engine: Mapped[DatabaseEngine] = mapped_column(
        Enum(
            "mariadb",
            "postgresql",
            native_enum=False,
            create_constraint=True,
            name="database_engine",
        ),
        server_default="mariadb",
    )
    password_reset_required: Mapped[bool] = mapped_column(server_default="0")
    pending_operation: Mapped[dict[str, JsonValue] | None] = mapped_column(
        JSON(none_as_null=True)
    )
    created_at: Mapped[datetime] = mapped_column(
        server_default=func.current_timestamp()
    )

    @property
    def pending_action(self) -> JsonValue:
        return (self.pending_operation or {}).get("action")


class PhpMyAdminToken(Base):
    __tablename__ = "phpmyadmin_tokens"

    token_hash: Mapped[str] = mapped_column(primary_key=True)
    session_id: Mapped[int] = mapped_column(
        ForeignKey("sessions.id", ondelete="CASCADE"), index=True
    )
    database_id: Mapped[int] = mapped_column(
        ForeignKey("databases.id", ondelete="CASCADE"), index=True
    )
    expires_at: Mapped[datetime] = mapped_column(index=True)
    launch_ip: Mapped[str | None]


class Certificate(Base):
    __tablename__ = "certificates"

    id: Mapped[int] = mapped_column(primary_key=True)
    site_id: Mapped[int] = mapped_column(ForeignKey("sites.id"), unique=True)
    expires_at: Mapped[datetime | None]
    last_error: Mapped[str | None]


class Job(Base):
    __tablename__ = "jobs"
    __table_args__ = (
        Index("ix_jobs_kind_finished_at", "kind", "finished_at"),
        Index("ix_jobs_kind_status", "kind", "status"),
        Index("ix_jobs_account_kind", "account_id", "kind"),
        Index(
            "ix_jobs_ssl_pending",
            "kind",
            "status",
            sqlite_where=text("kind = 'ssl.issue' AND status IN ('queued', 'running')"),
        ),
        Index(
            "ix_jobs_ssl_site_latest",
            "account_id",
            "ssl_site_id",
            "ssl_domain",
            literal_column("(status IN ('queued', 'running')) DESC"),
            literal_column("id DESC"),
            sqlite_where=text("account_id IS NOT NULL AND ssl_site_id IS NOT NULL"),
        ),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    account_id: Mapped[int | None] = mapped_column(
        ForeignKey("accounts.id", ondelete="SET NULL")
    )
    kind: Mapped[str]
    params: Mapped[dict[str, object]] = mapped_column(JSON)
    ssl_site_id: Mapped[int | None] = mapped_column(
        Computed(
            "CASE WHEN kind = 'ssl.issue' AND json_valid(params) "
            "THEN json_extract(params, '$.site_id') END",
            persisted=False,
        ),
        deferred=True,
    )
    ssl_domain: Mapped[str | None] = mapped_column(
        Computed(
            "CASE WHEN kind = 'ssl.issue' AND json_valid(params) "
            "THEN json_extract(params, '$.domain') END",
            persisted=False,
        ),
        deferred=True,
    )
    app_install_credential: Mapped[str | None]
    app_install_handoff: Mapped[str | None]
    app_install_handoff_expires_at: Mapped[datetime | None]
    status: Mapped[str] = mapped_column(
        Enum(
            "queued",
            "running",
            "ok",
            "failed",
            name="job_status",
            create_constraint=True,
        ),
        server_default="queued",
        index=True,
    )
    result: Mapped[dict[str, object] | None] = mapped_column(JSON(none_as_null=True))
    error: Mapped[str | None]
    created_at: Mapped[datetime] = mapped_column(
        server_default=func.current_timestamp()
    )
    finished_at: Mapped[datetime | None]


class GuardAlert(Base):
    __tablename__ = "guard_alerts"

    finding_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    account_id: Mapped[int] = mapped_column(
        ForeignKey("accounts.id", ondelete="CASCADE"), index=True
    )


class OutboxEmail(Base):
    __tablename__ = "outbox_emails"

    id: Mapped[int] = mapped_column(primary_key=True)
    to: Mapped[str]
    template: Mapped[str]
    context: Mapped[dict[str, object]] = mapped_column(JSON)
    status: Mapped[str] = mapped_column(server_default="queued", index=True)
    attempts: Mapped[int] = mapped_column(server_default="0")
    last_error: Mapped[str | None]
    next_attempt_at: Mapped[datetime | None]
    created_at: Mapped[datetime] = mapped_column(
        server_default=func.current_timestamp()
    )
    sent_at: Mapped[datetime | None]


class ClientOperationBudget(Base):
    __tablename__ = "client_operation_budgets"

    account_id: Mapped[int] = mapped_column(
        ForeignKey("accounts.id", ondelete="CASCADE"), primary_key=True
    )
    operation: Mapped[str] = mapped_column(primary_key=True)
    attempts: Mapped[list[float]] = mapped_column(JSON)


class TerminalOwnerBudget(Base):
    __tablename__ = "terminal_owner_budgets"

    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    attempts: Mapped[list[float]] = mapped_column(JSON)


class AuditLog(Base):
    __tablename__ = "audit_log"
    __table_args__ = (
        Index("ix_audit_log_action_target", "action", "target"),
        Index("ix_audit_log_created_at", "created_at"),
        Index(
            "ix_audit_log_api_key_reads",
            "user_id",
            "id",
            sqlite_where=text("action = 'api_key.read'"),
        ),
        Index(
            "ix_audit_log_api_key_attempts",
            "user_id",
            "id",
            sqlite_where=text("action = 'api_key.attempt'"),
        ),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), index=True
    )
    action: Mapped[str]
    target: Mapped[str]
    details: Mapped[dict[str, object]] = mapped_column(JSON, default=dict)
    ip: Mapped[str | None]
    created_at: Mapped[datetime] = mapped_column(
        server_default=func.current_timestamp()
    )


class AccountBackup(Base):
    __tablename__ = "account_backups"

    id: Mapped[str] = mapped_column(primary_key=True)
    # Keep this identifier after account deletion so retention can remove the archive.
    account_id: Mapped[int] = mapped_column(index=True)
    job_id: Mapped[int] = mapped_column(ForeignKey("jobs.id"), unique=True)
    size_bytes: Mapped[int | None]
    base_archive: Mapped[str | None]
    databases: Mapped[list[dict[str, JsonValue]]] = mapped_column(JSON)
    remote_status: Mapped[str]
    remote_attempted: Mapped[bool] = mapped_column(server_default="0")
    remote_attempts: Mapped[int] = mapped_column(server_default="0")
    remote_retry_at: Mapped[datetime | None]
    remote_upload_until: Mapped[datetime | None]
    removing: Mapped[bool] = mapped_column(server_default="0")


class RemoteBackupCopy(Base):
    __tablename__ = "remote_backup_copies"
    __table_args__ = (
        Index("ix_remote_backup_copies_account", "destination", "account_id", "job_id"),
        Index("ix_remote_backup_copies_base", "destination", "base_archive"),
    )

    destination: Mapped[str] = mapped_column(primary_key=True)
    archive_id: Mapped[str] = mapped_column(primary_key=True)
    account_id: Mapped[int]
    job_id: Mapped[int]
    base_archive: Mapped[str | None]
    file_id: Mapped[str | None]
    verified: Mapped[bool] = mapped_column(server_default="0")
    retry_at: Mapped[datetime | None]


class AccountBackupSchedule(Base):
    __tablename__ = "account_backup_schedules"
    __table_args__ = (
        CheckConstraint("frequency IN ('disabled', 'daily', 'weekly')"),
        CheckConstraint("keep BETWEEN 1 AND 30"),
    )

    account_id: Mapped[int] = mapped_column(
        ForeignKey("accounts.id", ondelete="CASCADE"), primary_key=True
    )
    frequency: Mapped[str]
    keep: Mapped[int]
    next_run_at: Mapped[datetime | None] = mapped_column(index=True)
