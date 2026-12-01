import fcntl
import os
from collections.abc import Iterator
from contextlib import contextmanager
from hashlib import sha256
from pathlib import Path
from time import monotonic_ns

from sqlalchemy.orm import Session

from lpanel.agent import BOOT_ID_PATH, AgentConflictError
from lpanel.db import write_transaction
from lpanel.models import RebuildDispatch


class HostedConfigConflict(AgentConflictError):
    pass


@contextmanager
def lock(db: Session, database_path: Path, *, rebuild: bool = False) -> Iterator[None]:
    """Serialize rebuilds with configuration mutations across CLI and API processes."""
    database_path = database_path.resolve()
    key = sha256(os.fsencode(database_path.name)).hexdigest()
    path = database_path.with_name(f".lpanel-hosted-config-{key}.lock")
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(
                fd, (fcntl.LOCK_EX if rebuild else fcntl.LOCK_SH) | fcntl.LOCK_NB
            )
        except BlockingIOError:
            raise HostedConfigConflict(
                "A rebuild or hosted configuration change is in progress. Retry shortly."
            ) from None
        with db.begin():
            dispatch = db.get(RebuildDispatch, 1)
            if (
                dispatch is not None
                and dispatch.boot_id == BOOT_ID_PATH.read_text().strip()
                and monotonic_ns() < dispatch.deadline_ns
            ):
                raise HostedConfigConflict(
                    "A previous rebuild may still be applying. Retry shortly."
                )
        # Keep the inode in place so all processes continue to share it.
        yield
    finally:
        os.close(fd)


def record_dispatch(db: Session, timeout: float) -> int:
    # The file lock is released if this process dies. Persist a cutoff before
    # sending the request so a queued rebuild cannot overtake a later mutation.
    boot_id = BOOT_ID_PATH.read_text().strip()
    with write_transaction(db):
        deadline_ns = monotonic_ns() + int(timeout * 1_000_000_000)
        db.merge(RebuildDispatch(id=1, boot_id=boot_id, deadline_ns=deadline_ns))
    return deadline_ns


def clear_dispatch(db: Session) -> None:
    with write_transaction(db):
        dispatch = db.get_one(RebuildDispatch, 1)
        db.delete(dispatch)
