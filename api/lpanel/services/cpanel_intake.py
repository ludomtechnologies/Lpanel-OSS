import asyncio
import fcntl
import os
import re
import shutil
import stat
import time
from collections.abc import (
    AsyncGenerator,
    AsyncIterable,
    AsyncIterator,
    Callable,
    Iterator,
)
from contextlib import asynccontextmanager, contextmanager
from pathlib import Path
from uuid import uuid4

from lpanel.services.jobs import run_db_operation

DIRECTORY = Path("/var/lib/lpanel/cpanel-imports")
INBOX = Path("/var/lib/lpanel/cpanel-inbox")
_INBOX_OWNER = 0
MAX_ARCHIVE = 2 * 1024**3
MAX_INTAKE = 8 * 1024**3
RETENTION = 7 * 24 * 60 * 60
FILENAME = r"^(?:cpmove|backup)-[A-Za-z0-9_.-]{1,180}\.tar\.gz$"
ARCHIVE_ID = r"^[0-9a-f]{32}$"
_CHUNK = 1024**2


class IntakeError(Exception):
    pass


class ArchiveTooLarge(IntakeError):
    pass


def _path(archive: str) -> Path:
    if re.fullmatch(ARCHIVE_ID, archive) is None:
        raise IntakeError("Invalid cPanel archive reference.")
    return DIRECTORY / f"{archive}.tar.gz"


@contextmanager
def lease(archive: str) -> Iterator[None]:
    try:
        file = _path(archive).open("rb")
    except FileNotFoundError as exc:
        raise IntakeError("The cPanel archive is no longer available.") from exc
    with file:
        fcntl.flock(file, fcntl.LOCK_SH)
        if os.fstat(file.fileno()).st_nlink == 0:
            raise IntakeError("The cPanel archive is no longer available.")
        yield


def _intake_usage(record_expiry: Callable[[str, int], None]) -> int:
    usage = 0
    for path in DIRECTORY.iterdir():
        if path.suffix == ".part" and re.fullmatch(ARCHIVE_ID, path.stem):
            # Holding the intake lock means no upload can own a partial file.
            path.unlink()
            continue
        if not path.name.endswith(".tar.gz") or not re.fullmatch(
            ARCHIVE_ID, path.name[:-7]
        ):
            continue
        with path.open("rb") as file:
            info = os.fstat(file.fileno())
            if info.st_mtime < time.time() - RETENTION:
                try:
                    fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    pass
                else:
                    # Commit the audit before unlinking. A failed or cancelled
                    # upload cannot roll back an archive already removed here.
                    record_expiry(path.name[:-7], info.st_size)
                    path.unlink()
                    continue
            usage += info.st_size
    return usage


@asynccontextmanager
async def _upload_slot() -> AsyncIterator[None]:
    DIRECTORY.mkdir(mode=0o700, exist_ok=True)
    fd = os.open(
        DIRECTORY / ".upload.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600
    )
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise IntakeError("Another cPanel archive upload is in progress.") from exc
        yield
    finally:
        os.close(fd)


async def store(
    filename: str,
    chunks: AsyncIterable[bytes],
    record: Callable[[str, int], None],
    record_expiry: Callable[[str, int], None],
    declared_size: int | None = None,
) -> str:
    if not re.fullmatch(FILENAME, filename):
        raise IntakeError("Use a cpmove-*.tar.gz or backup-*.tar.gz archive.")
    async with _upload_slot():
        archive = uuid4().hex
        pending = DIRECTORY / f"{archive}.part"
        ready = _path(archive)
        size = 0

        def publish() -> None:
            pending.rename(ready)
            try:
                directory = os.open(DIRECTORY, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(directory)
                finally:
                    os.close(directory)
                record(archive, size)
            except Exception:
                ready.unlink(missing_ok=True)
                raise

        limit = min(
            MAX_ARCHIVE,
            MAX_INTAKE - await run_db_operation(_intake_usage, record_expiry),
            shutil.disk_usage(DIRECTORY).free - MAX_ARCHIVE,
        )
        if limit <= 0:
            raise IntakeError(
                "The cPanel intake directory has reached its storage limit."
            )
        if declared_size is not None and declared_size > limit:
            raise ArchiveTooLarge("The cPanel archive exceeds the intake size limit.")
        try:
            async with asyncio.timeout(20 * 60):
                fd = os.open(pending, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                with os.fdopen(fd, "wb") as file:
                    async for chunk in chunks:
                        size += len(chunk)
                        if size > limit:
                            raise ArchiveTooLarge(
                                "The cPanel archive exceeds the intake size limit."
                            )
                        await run_db_operation(file.write, chunk)
                    if not size:
                        raise IntakeError("The cPanel archive is empty.")
                    await run_db_operation(file.flush)
                    await run_db_operation(os.fsync, file.fileno())
                # Keep publication and its audit together if the client disconnects.
                await run_db_operation(publish)
        except TimeoutError as exc:
            raise IntakeError("The cPanel archive upload timed out.") from exc
        finally:
            pending.unlink(missing_ok=True)
    return archive


async def local_archive(filename: str) -> AsyncGenerator[bytes]:
    if not re.fullmatch(FILENAME, filename):
        raise IntakeError("Use a cpmove-*.tar.gz or backup-*.tar.gz archive.")
    try:
        directory = os.open(INBOX, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            info = os.fstat(directory)
            if info.st_uid != _INBOX_OWNER or info.st_mode & 0o027:
                raise IntakeError("The cPanel inbox must be private and root-owned.")
            fd = os.open(
                filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory
            )
        finally:
            os.close(directory)
    except OSError as exc:
        raise IntakeError(
            "The archive could not be opened in the cPanel inbox."
        ) from exc
    try:
        before = os.fstat(fd)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_nlink != 1
            or before.st_uid != _INBOX_OWNER
            or before.st_mode & 0o027
        ):
            raise IntakeError("The cPanel inbox requires a private regular archive.")
        while chunk := await run_db_operation(os.read, fd, _CHUNK):
            yield chunk
        after = os.fstat(fd)
        if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
            after.st_size,
            after.st_mtime_ns,
            after.st_ctime_ns,
        ):
            raise IntakeError("The cPanel inbox archive changed while it was copied.")
    finally:
        os.close(fd)
