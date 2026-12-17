import csv
import io
import re
from datetime import UTC, datetime
from itertools import islice
from typing import Annotated, Literal
from typing import cast as type_cast

from fastapi import APIRouter, Query, Response
from pydantic import AwareDatetime, BaseModel, Field, JsonValue
from sqlalchemy import Select, String, case, cast, func, or_, select

from lpanel.models import AuditLog, User
from lpanel.routers.admin.pagination import PAGE_SIZE, BeforeId, Page
from lpanel.routers.dependencies import Authenticated, BrowserAuth, Db

router = APIRouter()
AuditResult = Literal["recorded", "requested", "success", "failed"]
TextFilter = Annotated[str, Field(min_length=1, max_length=160)]
EXPORT_LIMIT = 2000
SECRET = re.compile(
    r"password|passwd|passphrase|secret|token|credential|private.?key|authorization|cookie|(?:api|license)[_-]?key(?![_-]?id)",
    re.IGNORECASE,
)
RESULT = case(
    (
        or_(
            AuditLog.action.endswith(".failed"),
            AuditLog.action.endswith(".error"),
            func.json_extract(AuditLog.details, "$.status").in_(("failed", "error")),
        ),
        "failed",
    ),
    (
        or_(
            AuditLog.action.endswith(".requested"),
            func.json_extract(AuditLog.details, "$.status").in_(
                ("queued", "requested")
            ),
        ),
        "requested",
    ),
    (
        or_(
            AuditLog.action.endswith(".ok"),
            func.json_extract(AuditLog.details, "$.status").in_(
                ("ok", "success", "succeeded")
            ),
        ),
        "success",
    ),
    else_="recorded",
)


class AuditFilters(BaseModel):
    q: TextFilter | None = None
    actor: TextFilter | None = None
    action: TextFilter | None = None
    category: Annotated[str, Field(pattern=r"^[a-zA-Z0-9_-]{1,40}$")] | None = None
    result: AuditResult | None = None
    since: AwareDatetime | None = None
    until: AwareDatetime | None = None


class AuditEntry(BaseModel):
    id: int
    user_id: int | None
    action: str
    target: str
    ip: str | None
    created_at: datetime
    actor: str | None = None
    result: AuditResult = "recorded"
    details: dict[str, JsonValue] | None = None


def _utc_naive(value: datetime) -> datetime:
    return value.astimezone(UTC).replace(tzinfo=None)


def _query(filters: AuditFilters) -> Select[tuple[AuditLog, str | None, str]]:
    actor = func.coalesce(User.name, User.username, User.email)
    query = select(AuditLog, actor, RESULT).outerjoin(User, User.id == AuditLog.user_id)
    if filters.q:
        query = query.where(
            or_(
                AuditLog.action.icontains(filters.q, autoescape=True),
                AuditLog.target.icontains(filters.q, autoescape=True),
                AuditLog.ip.icontains(filters.q, autoescape=True),
                actor.icontains(filters.q, autoescape=True),
            )
        )
    if filters.actor and filters.actor.casefold() == "system":
        query = query.where(AuditLog.user_id.is_(None))
    elif filters.actor:
        query = query.where(
            or_(
                User.name.icontains(filters.actor, autoescape=True),
                User.username.icontains(filters.actor, autoescape=True),
                User.email.icontains(filters.actor, autoescape=True),
                cast(AuditLog.user_id, String) == filters.actor,
            )
        )
    if filters.action:
        query = query.where(AuditLog.action.icontains(filters.action, autoescape=True))
    if filters.category:
        query = query.where(
            AuditLog.action.startswith(filters.category + ".", autoescape=True)
        )
    if filters.result:
        query = query.where(RESULT == filters.result)
    if filters.since:
        query = query.where(AuditLog.created_at >= _utc_naive(filters.since))
    if filters.until:
        query = query.where(AuditLog.created_at < _utc_naive(filters.until))
    return query.order_by(AuditLog.id.desc())


def _metadata(details: dict[str, object]) -> dict[str, JsonValue]:
    remaining = 64

    def trim(value: object, depth: int = 0) -> JsonValue:
        nonlocal remaining
        remaining -= 1
        if remaining < 0 or depth >= 4:
            return "[Truncated]"
        if isinstance(value, dict):
            return {
                str(key)[:128]: "[Redacted]"
                if SECRET.search(str(key))
                else trim(item, depth + 1)
                for key, item in islice(value.items(), 20)
            }
        if isinstance(value, list):
            return [trim(item, depth + 1) for item in value[:12]]
        if isinstance(value, str):
            return value[:512] + ("…" if len(value) > 512 else "")
        return (
            value
            if value is None or isinstance(value, (int, float, bool))
            else str(value)[:128]
        )

    detail = trim(details)
    return detail if isinstance(detail, dict) else {}


def _entry(row: AuditLog, actor: str | None, result: str, browser: bool) -> AuditEntry:
    entry = AuditEntry(
        id=row.id,
        user_id=row.user_id,
        action=row.action,
        target=row.target,
        ip=row.ip,
        created_at=row.created_at.replace(tzinfo=UTC) if browser else row.created_at,
    )
    if browser:
        entry.actor = actor
        entry.details = _metadata(row.details)
        entry.result = type_cast(AuditResult, result)
    return entry


class AuditPageFilters(AuditFilters):
    before_id: BeforeId | None = None


@router.get("/audit-log", response_model_exclude_unset=True)
def audit_log(
    db: Db,
    response: Response,
    current: BrowserAuth,
    filters: Annotated[AuditPageFilters, Query()],
) -> Page[AuditEntry]:
    response.headers["Cache-Control"] = "no-store"
    query = _query(filters)
    if filters.before_id is not None:
        query = query.where(AuditLog.id < int(filters.before_id))
    rows = db.execute(query.limit(PAGE_SIZE + 1)).all()
    return Page[AuditEntry](
        items=[
            _entry(row, actor, result, current is not None)
            for row, actor, result in rows[:PAGE_SIZE]
        ],
        next_before_id=str(rows[PAGE_SIZE - 1][0].id)
        if len(rows) > PAGE_SIZE
        else None,
    )


def _csv_cell(value: str | int | None) -> str | int | None:
    if isinstance(value, str) and (
        value.lstrip().startswith(("=", "+", "-", "@"))
        or value.startswith(("\t", "\r", "\n"))
    ):
        return "'" + value
    return value


@router.get(
    "/audit-log/export",
    response_class=Response,
    responses={200: {"content": {"text/csv": {}}}},
)
def export_audit_log(
    db: Db,
    _current: Authenticated,
    filters: Annotated[AuditFilters, Query()],
) -> Response:
    output = io.StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow(
        (
            "ID",
            "Timestamp (UTC)",
            "Actor",
            "Actor ID",
            "Action",
            "Target",
            "Result",
            "IP address",
        )
    )
    rows = db.execute(_query(filters).limit(EXPORT_LIMIT)).all()
    for row, actor, result in rows:
        writer.writerow(
            _csv_cell(value)
            for value in (
                row.id,
                row.created_at.replace(tzinfo=UTC).isoformat(),
                actor,
                row.user_id,
                row.action,
                row.target,
                result,
                row.ip,
            )
        )
    return Response(
        output.getvalue(),
        media_type="text/csv",
        headers={
            "Cache-Control": "no-store",
            "Content-Disposition": 'attachment; filename="audit-log.csv"',
        },
    )
