"""Postfix pipe entry point, invoked by the agent's managed transport as lpanel."""

import fcntl
import os
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from lpanel.cli import ProvisioningSettings
from lpanel.db import create_db_engine
from lpanel.services import mail_lists

CONFIG_DIR = Path("/etc/lpanel")
MAINTENANCE = CONFIG_DIR / "activation-maintenance.env"


@contextmanager
def delivery_session(*, allow_disabled: bool = False) -> Iterator[Session]:
    lock = os.open(CONFIG_DIR, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
        # The persistent guard also covers interruption before a rollback.
        if MAINTENANCE.exists(follow_symlinks=False):
            raise mail_lists.DeliveryDeferred
        settings = ProvisioningSettings()
        if not settings.mail_hosting and not allow_disabled:
            raise mail_lists.DeliveryDeferred
        engine = create_db_engine(settings.db_url)
        try:
            with Session(engine) as db:
                yield db
        finally:
            engine.dispose()
    finally:
        os.close(lock)


def main() -> int:
    if len(sys.argv) != 4 or os.geteuid() == 0:
        return os.EX_TEMPFAIL
    _, recipient, _sender, queue_id = sys.argv
    try:
        # The milter saved the validated message and reserved its slot before
        # queueing. Postfix may add headers or change line endings on delivery.
        while sys.stdin.buffer.read(65536):
            pass
        with delivery_session() as db:
            mail_lists.receive(db, recipient, queue_id)
    except (
        mail_lists.DeliveryDeferred,
        SQLAlchemyError,
        OSError,
        ValueError,
    ):
        print("Mailing list intake is temporarily unavailable.", file=sys.stderr)
        return os.EX_TEMPFAIL
    return os.EX_OK


if __name__ == "__main__":
    raise SystemExit(main())
