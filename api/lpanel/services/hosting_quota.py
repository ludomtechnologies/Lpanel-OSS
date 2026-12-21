from datetime import UTC, datetime
from ipaddress import IPv4Address, IPv6Address, ip_address
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, JsonValue
from sqlalchemy import delete
from sqlalchemy.orm import Session

from lpanel.config import Settings
from lpanel.models import Account, DedicatedIpReservation, OutboxEmail, Plan, User
from lpanel.services import accounts, notifications, resellers
from lpanel.services.audit import audit

Count = Annotated[int, Field(ge=0, le=2**64 - 1)]


class BandwidthReading(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")

    bandwidth_bytes: Count
    bandwidth_month: str = Field(pattern=r"^[0-9]{4}-(0[1-9]|1[0-2])$")


class QuotaReading(BandwidthReading):
    file_bytes: Count | None
    inodes: Count | None
    filesystem_enforced: bool
    bandwidth_blocked: bool
    bandwidth_pending: bool
    dedicated_ip: str | None


class QuotaView(QuotaReading):
    model_config = ConfigDict(strict=True, extra="ignore")

    disk_mb: int
    inode_limit: int | None
    bandwidth_gb: int
    checked_at: datetime = Field(strict=False)


QuotaResource = Literal["disk", "bandwidth", "dedicated_ip", "limits"]


class AdminQuotaView(QuotaView):
    resource_errors: dict[QuotaResource, str] = Field(default_factory=dict)


def dedicated_address(settings: Settings, value: str | None) -> str | None:
    from lpanel.services.accounts import AccountValidationError

    if value is None:
        return None
    try:
        address = ip_address(value)
    except ValueError as exc:
        raise AccountValidationError("Enter a valid dedicated IP address.") from exc
    if (
        address.is_unspecified
        or address.is_multicast
        or address.is_loopback
        or address.is_link_local
        or (
            isinstance(address, IPv4Address)
            and (address.packed[0] == 0 or int(address) == 2**32 - 1)
        )
        or (
            isinstance(address, IPv6Address)
            and (address.scope_id or address.ipv4_mapped)
        )
    ):
        raise AccountValidationError(
            "Enter a unicast address configured for dedicated hosting."
        )

    def contains(configured: str) -> bool:
        for entry in configured.split():
            try:
                if ip_address(entry) == address:
                    return True
            except ValueError:
                continue
        return False

    if (
        not contains(settings.dedicated_ips)
        or contains(settings.public_ip)
        or contains(settings.private_ips)
    ):
        raise AccountValidationError("This address is outside the dedicated IP pool.")
    return str(address)


def params(account: Account, plan: Plan) -> dict[str, JsonValue]:
    return {
        "user": account.username,
        "disk_mb": plan.disk_mb if accounts.valid_disk_quota(plan.disk_mb) else None,
        "inode_limit": plan.inode_limit,
        "bandwidth_bytes": min(
            plan.bandwidth_gb * resellers.GIGABYTE, resellers.MAX_BANDWIDTH_BYTES
        ),
        "dedicated_ip": account.dedicated_ip,
        **({"resource_limits": plan.resource_limits} if plan.resource_limits else {}),
    }


def current_bandwidth(view: QuotaView | None) -> float | None:
    if view is None or view.bandwidth_month != datetime.now(UTC).strftime("%Y-%m"):
        return None
    return view.bandwidth_bytes / resellers.GIGABYTE


def reserve_dedicated_ip(db: Session, account: Account) -> bool:
    if account.dedicated_ip is None:
        return False
    reservation = db.get(DedicatedIpReservation, account.dedicated_ip)
    if reservation is None:
        db.add(
            DedicatedIpReservation(address=account.dedicated_ip, account_id=account.id)
        )
        return True
    if reservation.account_id != account.id:
        raise accounts.AccountConflict(
            "This dedicated IP address is assigned or awaiting release."
        )
    return False


def confirm_dedicated_ip(db: Session, account_id: int, address: str | None) -> None:
    released = delete(DedicatedIpReservation).where(
        DedicatedIpReservation.account_id == account_id
    )
    if address is not None:
        released = released.where(DedicatedIpReservation.address != address)
    db.execute(released)


def quota_alerts(view: QuotaView) -> set[str]:
    alerts = set()
    if (
        accounts.valid_disk_quota(view.disk_mb)
        and view.file_bytes is not None
        and view.file_bytes >= view.disk_mb * 2**20
    ):
        alerts.add("disk")
    if (
        view.inode_limit is not None
        and view.inodes is not None
        and view.inodes >= view.inode_limit
    ):
        alerts.add("inodes")
    if view.bandwidth_blocked and view.bandwidth_bytes >= min(
        view.bandwidth_gb * resellers.GIGABYTE, resellers.MAX_BANDWIDTH_BYTES
    ):
        alerts.add("bandwidth")
    return alerts


def save_reading(
    db: Session,
    account: Account,
    plan: Plan,
    reading: QuotaReading,
    admin_email: str,
    errors: dict[QuotaResource, str],
) -> None:
    # Keep the last definitive crossing state when a filesystem reading is unavailable.
    previous = account.hosting_quota
    stored_alerts = previous.get("alerts") if previous else None
    old_alerts = (
        {item for item in stored_alerts if isinstance(item, str)}
        if isinstance(stored_alerts, list)
        else set()
    )
    values = reading.model_dump()
    old = QuotaView.model_validate(previous) if previous else None
    if "bandwidth" in errors and old is not None:
        values.update(
            bandwidth_bytes=old.bandwidth_bytes,
            bandwidth_month=old.bandwidth_month,
            bandwidth_blocked=old.bandwidth_blocked,
        )
    if "dedicated_ip" in errors and old is not None:
        values["dedicated_ip"] = old.dedicated_ip
    view = QuotaView(
        **values,
        disk_mb=plan.disk_mb,
        inode_limit=plan.inode_limit,
        bandwidth_gb=plan.bandwidth_gb,
        checked_at=datetime.now(UTC),
    )
    owner = db.get(User, account.owner_user_id)
    if (
        "bandwidth" not in errors
        and owner is not None
        and owner.reseller_id is not None
    ):
        resellers.record_bandwidth(
            db,
            account.id,
            owner.reseller_id,
            view.bandwidth_month,
            view.bandwidth_bytes,
        )
    alerts = quota_alerts(view)
    if "bandwidth" in errors:
        alerts.discard("bandwidth")
        alerts.update(old_alerts & {"bandwidth"})
    if view.file_bytes is None and "disk" in old_alerts:
        alerts.add("disk")
    if view.inode_limit is not None and view.inodes is None and "inodes" in old_alerts:
        alerts.add("inodes")
    new_alerts = alerts - old_alerts
    if (
        "bandwidth" in alerts
        and previous
        and previous.get("bandwidth_month") != view.bandwidth_month
    ):
        new_alerts.add("bandwidth")
    if alerts != old_alerts or new_alerts:
        audit(
            db,
            "account.quota_status",
            f"account:{account.id}",
            details={
                "resources": sorted(alerts),
                "bandwidth_month": view.bandwidth_month,
            },
        )
    if "bandwidth" in new_alerts:
        recipients = {admin_email}
        if owner is not None and owner.email and owner.email_verified_at is not None:
            recipients.add(owner.email)
        for recipient in sorted(recipients - {""}):
            db.add(
                OutboxEmail(
                    to=recipient,
                    template="hosting_quota_reached",
                    context={"username": account.username, "resources": "bandwidth"},
                )
            )
    stored_warnings = previous.get("notification_warnings") if previous else None
    old_warnings = (
        {item for item in stored_warnings if isinstance(item, str)}
        if isinstance(stored_warnings, list)
        else set()
    )
    warnings = set()
    for kind, used, limit in (
        (
            notifications.EventKind.DISK_QUOTA,
            view.file_bytes,
            view.disk_mb * 2**20 if accounts.valid_disk_quota(view.disk_mb) else None,
        ),
        (notifications.EventKind.INODE_QUOTA, view.inodes, view.inode_limit),
    ):
        if limit is None:
            continue
        if used is None:
            if kind in old_warnings:
                warnings.add(kind)
            continue
        if used * 10 >= limit * 9:
            warnings.add(kind)
            if kind not in old_warnings:
                notifications.publish(
                    db,
                    kind,
                    f"account:{account.id}",
                    view.checked_at.isoformat(),
                    f"{account.username} is using at least 90% of its "
                    f"{'disk quota' if kind == notifications.EventKind.DISK_QUOTA else 'inode quota'}.",
                    account=account,
                )
    old_usage = previous or {}
    account.hosting_quota = {
        **view.model_dump(mode="json"),
        "alerts": sorted(alerts),
        "notification_warnings": sorted(warnings),
        "resource_errors": errors,
        "verified_file_bytes": (
            view.file_bytes
            if view.file_bytes is not None
            else old_usage.get("verified_file_bytes", old_usage.get("file_bytes"))
        ),
        "verified_inodes": (
            view.inodes
            if view.inodes is not None
            else old_usage.get("verified_inodes", old_usage.get("inodes"))
        ),
    }
    desired = resellers.AllocatedCapacity.model_validate(plan)
    applied = (
        resellers.AllocatedCapacity.model_validate(account.hosting_quota_reservation)
        if account.hosting_quota_reservation is not None
        else desired
    )
    if reading.filesystem_enforced and accounts.valid_disk_quota(plan.disk_mb):
        applied.disk_mb = desired.disk_mb
        applied.inode_limit = desired.inode_limit
    if not reading.bandwidth_pending:
        applied.bandwidth_gb = desired.bandwidth_gb
    if "dedicated_ip" not in errors:
        applied.dedicated_ips = desired.dedicated_ips
    account.hosting_quota_reservation = applied.model_dump()
