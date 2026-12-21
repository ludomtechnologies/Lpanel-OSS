from math import ceil
from threading import Lock
from time import monotonic, time
from typing import Literal

from sqlalchemy.orm import Session

from lpanel.models import ClientOperationBudget, TerminalOwnerBudget

Operation = Literal[
    "sites",
    "databases",
    "php",
    "database_quota",
    "app_login",
    "wordpress_inspect",
    "wordpress_manage",
    "runtime",
    "runtime_status",
    "site_tools",
    "page_cache",
    "images",
    "waf_settings",
    "waf_audit",
    "dns",
    "mail",
    "ftp",
    "webdav",
    "webdav_write",
    "mail_usage",
    "mail_tracking",
    "mail_dns_check",
    "mail_list_invite",
    "mail_list_approve",
    "mail_list_reject",
    "terminal",
    "billing",
]
# (rolling window in seconds, maximum dispatches)
LIMITS: dict[Operation, tuple[tuple[int, int], ...]] = {
    "sites": ((60, 4), (3600, 12)),
    "databases": ((60, 4), (3600, 12)),
    "php": ((60, 2), (3600, 4)),
    "database_quota": ((30, 1), (3600, 12)),
    "app_login": ((60, 6), (3600, 30)),
    "wordpress_inspect": ((60, 15), (3600, 120)),
    "wordpress_manage": ((60, 10), (3600, 60)),
    "site_tools": ((60, 4), (3600, 20)),
    "page_cache": ((60, 3), (3600, 20)),
    "images": ((60, 4), (3600, 20)),
    "waf_settings": ((60, 4), (3600, 20)),
    "waf_audit": ((60, 30),),
    "dns": ((60, 10), (3600, 60)),
    "runtime": ((60, 8), (3600, 40)),
    "runtime_status": ((60, 30),),
    "mail": ((60, 4), (3600, 20)),
    "ftp": ((60, 4), (3600, 20)),
    "webdav": ((60, 4), (3600, 20)),
    "webdav_write": ((60, 120),),
    "mail_usage": ((60, 30), (3600, 120)),
    "mail_tracking": ((60, 10), (3600, 60)),
    "mail_dns_check": ((60, 4), (3600, 30)),
    "mail_list_invite": ((60, 5), (86400, 100)),
    "mail_list_approve": ((60, 3), (86400, 20)),
    "mail_list_reject": ((60, 20), (86400, 200)),
    "terminal": ((60, 4), (3600, 24)),
    "billing": ((60, 12), (3600, 60)),
}
TERMINAL_OWNER_LIMITS = ((60, 6), (3600, 60))


class RateLimited(Exception):
    def __init__(self, message: str, retry_after: int) -> None:
        super().__init__(message)
        self.retry_after = retry_after


def _check_limits(
    attempts: list[float], limits: tuple[tuple[int, int], ...], now: float
) -> list[float]:
    cutoff = now - max(window for window, _ in limits)
    recent = sorted(attempt for attempt in attempts if attempt > cutoff)
    retry_at = now
    for window, limit in limits:
        in_window = [attempt for attempt in recent if attempt > now - window]
        if len(in_window) >= limit:
            retry_at = max(retry_at, in_window[-limit] + window)
    if retry_at > now:
        raise RateLimited(
            "Shared-resource operation limit reached. Retry later.",
            ceil(retry_at - now),
        )
    return [*recent, now]


class ReadBudget:
    """Apply the shared rolling-window policy without writing panel state."""

    def __init__(self, operation: Operation = "wordpress_inspect") -> None:
        self._limits = LIMITS[operation]
        self._attempts: dict[int, list[float]] = {}
        self._lock = Lock()
        self._sweep_at = 0.0

    def reserve(self, resource_id: int) -> None:
        with self._lock:
            now = monotonic()
            if now >= self._sweep_at:
                cutoff = now - max(window for window, _ in self._limits)
                self._attempts = {
                    account: attempts
                    for account, attempts in self._attempts.items()
                    if attempts[-1] > cutoff
                }
                self._sweep_at = now + 60
            self._attempts[resource_id] = _check_limits(
                self._attempts.get(resource_id, []), self._limits, now
            )


def reserve(
    db: Session, account_id: int, operation: Operation, *, check_only: bool = False
) -> None:
    """Check the account budget, or charge it inside a SQLite write transaction."""
    budget = db.get(ClientOperationBudget, (account_id, operation))
    attempts = _check_limits(
        budget.attempts if budget else [], LIMITS[operation], time()
    )
    if check_only:
        return
    if budget is None:
        db.add(
            ClientOperationBudget(
                account_id=account_id, operation=operation, attempts=attempts
            )
        )
    else:
        budget.attempts = attempts


def reserve_terminal(
    db: Session, account_id: int, user_id: int, *, check_only: bool = False
) -> None:
    owner = db.get(TerminalOwnerBudget, user_id)
    attempts = _check_limits(
        owner.attempts if owner else [], TERMINAL_OWNER_LIMITS, time()
    )
    reserve(db, account_id, "terminal", check_only=check_only)
    if check_only:
        return
    if owner is None:
        db.add(TerminalOwnerBudget(user_id=user_id, attempts=attempts))
    else:
        owner.attempts = attempts
