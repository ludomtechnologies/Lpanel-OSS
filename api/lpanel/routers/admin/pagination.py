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
) -> Page[T]:
    if before_id is not None:
        query = query.where(id_column < before_id)
    rows = list(db.scalars(query.order_by(id_column.desc()).limit(PAGE_SIZE + 1)))
    return Page[T](
        items=[view(row) for row in rows[:PAGE_SIZE]],
        next_before_id=str(rows[PAGE_SIZE - 1].id) if len(rows) > PAGE_SIZE else None,
    )
