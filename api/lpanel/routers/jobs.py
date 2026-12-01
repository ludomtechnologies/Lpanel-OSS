from datetime import datetime
from typing import Annotated, Literal

from fastapi import Path
from pydantic import BaseModel, ConfigDict

JobId = Annotated[int, Path(ge=1, le=2**63 - 1)]


class JobView(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    kind: str
    status: Literal["queued", "running", "ok", "failed"]
    result: dict[str, object] | None
    error: str | None
    created_at: datetime
    finished_at: datetime | None
