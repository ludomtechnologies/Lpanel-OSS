from math import ceil
from threading import Lock
from time import monotonic, time
from typing import Literal

from sqlalchemy.orm import Session

from lpanel.models import ClientOperationBudget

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
    "waf_settings",
    "waf_audit",
    "dns",
    "mail",
    "ftp",
    "webdav",
    "webdav_write",
    "mail_usage",
    "mail_tracking",
    "mail_list_invite",
    "mail_list_approve",
    "mail_list_reject",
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
    "mail_list_invite": ((60, 5), (86400, 100)),
    "mail_list_approve": ((60, 3), (86400, 20)),
    "mail_list_reject": ((60, 20), (86400, 200)),
}


class RateLimited(Exception):
    def __init__(self, message: str, retry_after: int) -> None:
        super().__init__(message)
        self.retry_after = retry_after


def _reserve_attempt(
    attempts: list[float], operation: Operation, now: float
) -> list[float]:
    limits = LIMITS[operation]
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

    def __init__(self) -> None:
        self._attempts: dict[int, list[float]] = {}
        self._lock = Lock()
        self._sweep_at = 0.0

    def reserve(self, account_id: int) -> None:
        operation: Operation = "wordpress_inspect"
        with self._lock:
            now = monotonic()
            if now >= self._sweep_at:
                cutoff = now - max(window for window, _ in LIMITS[operation])
                self._attempts = {
                    account: attempts
                    for account, attempts in self._attempts.items()
                    if attempts[-1] > cutoff
                }
                self._sweep_at = now + 60
            self._attempts[account_id] = _reserve_attempt(
                self._attempts.get(account_id, []), operation, now
            )


def reserve(db: Session, account_id: int, operation: Operation) -> None:
    """Reserve an attempt inside the caller's SQLite write transaction."""
    budget = db.get(ClientOperationBudget, (account_id, operation))
    attempts = _reserve_attempt(budget.attempts if budget else [], operation, time())
    if budget is None:
        db.add(
            ClientOperationBudget(
                account_id=account_id, operation=operation, attempts=attempts
            )
        )
    else:
        budget.attempts = attempts
