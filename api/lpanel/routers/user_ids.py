from typing import Annotated

from fastapi import Path
from pydantic import AfterValidator, StringConstraints


def _check_range(value: str) -> str:
    if int(value) > 2**63 - 1:
        raise ValueError("User ID exceeds the largest supported ID.")
    return value


UserId = Annotated[
    str, StringConstraints(pattern=r"^[1-9][0-9]{0,18}$"), AfterValidator(_check_range)
]
UserIdPath = Annotated[UserId, Path()]
