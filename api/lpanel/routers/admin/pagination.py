from typing import Annotated, Protocol

from fastapi import Query
from pydantic import AfterValidator, BaseModel
from sqlalchemy import Select
from sqlalchemy.orm import InstrumentedAttribute, Session


def validate_cursor(value: str) -> str:
    if int(value) > 2**63 - 1:
        raise ValueError("Cursor exceeds the largest supported ID.")
    return value


BeforeId = Annotated[
    str, Query(pattern=r"^[1-9][0-9]{0,18}$"), AfterValidator(validate_cursor)
]
PAGE_SIZE = 50


class Page[T: BaseModel](BaseModel):
    items: list[T]
    next_cursor: str | None


class HasId(Protocol):
    @property
    def id(self) -> int: ...


def page_rows[Row: HasId](
    db: Session,
    query: Select[tuple[Row]],
    id_column: InstrumentedAttribute[int],
    before_id: str | None,
) -> tuple[list[Row], str | None]:
    if before_id is not None:
        query = query.where(id_column < int(before_id))
    rows = list(db.scalars(query.order_by(id_column.desc()).limit(PAGE_SIZE + 1)))
    cursor = str(rows[PAGE_SIZE - 1].id) if len(rows) > PAGE_SIZE else None
    return rows[:PAGE_SIZE], cursor
