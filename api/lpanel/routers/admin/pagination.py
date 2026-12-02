from collections.abc import Callable
from typing import Annotated, Protocol

from fastapi import Query
from pydantic import BaseModel
from sqlalchemy import Select
from sqlalchemy.orm import InstrumentedAttribute, Session

BeforeId = Annotated[int, Query(ge=1, le=2**63 - 1)]
PAGE_SIZE = 50


class Page[T: BaseModel](BaseModel):
    items: list[T]
    next_before_id: str | None


class Identified(Protocol):
    @property
    def id(self) -> int: ...


def page[Row: Identified, T: BaseModel](
    db: Session,
    query: Select[tuple[Row]],
    id_column: InstrumentedAttribute[int],
    before_id: int | None,
    view: Callable[[Row], T],
    *,
    limit: int | None = None,
) -> Page[T]:
    if limit is None:
        limit = PAGE_SIZE
    if before_id is not None:
        query = query.where(id_column < before_id)
    rows = list(db.scalars(query.order_by(id_column.desc()).limit(limit + 1)))
    return Page[T](
        items=[view(row) for row in rows[:limit]],
        next_before_id=str(rows[limit - 1].id) if len(rows) > limit else None,
    )
