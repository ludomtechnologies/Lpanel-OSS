from dataclasses import dataclass
from typing import Literal

from lpanel.license.token import MAX_TIMESTAMP, Claims

State = Literal["active", "grace", "restricted"]
HARD_REFUSALS = ("suspended", "unknown_key", "fingerprint_mismatch", "not_activated")


@dataclass(frozen=True)
class PortalStatus:
    code: str
    checked_at: int | None = None


def parse_portal_status(record: dict[str, object]) -> PortalStatus | None:
    if record == {"state": "active"}:
        return None
    if record == {"state": "grace"}:
        return PortalStatus("offline")
    code, checked_at = record.get("code"), record.get("checked_at")
    if record.get("state") == "restricted":
        if isinstance(code, str) and code in HARD_REFUSALS:
            return PortalStatus(code)
        if (
            code == "expired"
            and type(checked_at) is int
            and 0 <= checked_at <= MAX_TIMESTAMP
        ):
            return PortalStatus("expired", checked_at)
    return PortalStatus("unreadable")


def decide_license(
    claims: Claims | None, portal: PortalStatus | None, now: float, dev: bool
) -> State:
    if dev:
        return "active"
    if (
        claims is None
        or claims.status != "active"
        or not claims.iat <= now < claims.exp
    ):
        return "restricted"

    end = claims.exp_sub
    if portal is not None and portal.code != "offline":
        if portal.code != "expired" or portal.checked_at is None or end is None:
            return "restricted"
        # exp may be capped by the token lifetime. Only the interval visible
        # in the signed dates can establish grace after an earlier end.
        effective_end = min(end, portal.checked_at)
        signed_grace = claims.exp - end
        if signed_grace <= 0 or now >= effective_end + signed_grace:
            return "restricted"
        return "grace"
    if (end is not None and now >= end) or (
        portal is not None and portal.code == "offline"
    ):
        return "grace"
    return "active"
