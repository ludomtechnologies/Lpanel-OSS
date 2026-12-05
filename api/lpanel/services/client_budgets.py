from math import ceil
from time import time
from typing import Literal

from sqlalchemy.orm import Session

from lpanel.models import ClientOperationBudget

Operation = Literal[
    "sites",
    "databases",
    "php",
    "database_quota",
    "app_login",
    "runtime",
    "runtime_status",
    "site_tools",
    "dns",
    "mail",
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
    "site_tools": ((60, 4), (3600, 20)),
    "dns": ((60, 10), (3600, 60)),
    "runtime": ((60, 8), (3600, 40)),
    "runtime_status": ((60, 30),),
    "mail": ((60, 4), (3600, 20)),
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


def reserve(db: Session, account_id: int, operation: Operation) -> None:
    """Reserve an attempt inside the caller's SQLite write transaction."""
    now = time()
    limits = LIMITS[operation]
    budget = db.get(ClientOperationBudget, (account_id, operation))
    cutoff = now - max(window for window, _ in limits)
    recent = sorted(
        attempt for attempt in (budget.attempts if budget else []) if attempt > cutoff
    )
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
    if budget is None:
        db.add(
            ClientOperationBudget(
                account_id=account_id, operation=operation, attempts=[now]
            )
        )
    else:
        budget.attempts = [*recent, now]
