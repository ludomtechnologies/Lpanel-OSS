import asyncio
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from typing import Annotated

from anyio import create_task_group
from fastapi import APIRouter, HTTPException, Path, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
from starlette.concurrency import iterate_in_threadpool
from starlette.types import Receive, Scope, Send

from lpanel.db import write_transaction
from lpanel.routers.account_errors import account_errors
from lpanel.routers.admin.accounts import AccountId
from lpanel.routers.dependencies import (
    Agent,
    Client,
    Db,
    LicenseRestrictionResponse,
    client_ip,
    get_settings,
    require_license_active,
)
from lpanel.services import accounts, backups

router = APIRouter(prefix="/backups")
ArchiveId = Annotated[str, Path(pattern=r"^[a-f0-9]{32}$")]
DOWNLOAD_TIMEOUT = 15 * 60.0


class ArchiveDownload(StreamingResponse):
    def __init__(
        self,
        account_id: int,
        archive_id: str,
        size: int,
        limiter: backups.DownloadLimiter,
        user_id: int,
    ) -> None:
        name = backups.filename(account_id, archive_id)
        super().__init__(
            (),
            media_type="application/gzip",
            headers={
                "Content-Disposition": f'attachment; filename="{name}"',
                "Content-Length": str(size),
                "X-Accel-Buffering": "no",
            },
        )
        self.account_id = account_id
        self.archive_id = archive_id
        self.size = size
        self.limiter = limiter
        self.user_id = user_id

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        with backup_errors(), ExitStack() as resources:
            try:
                resources.enter_context(self.limiter.slot(self.user_id))
            except backups.DownloadLimit as error:
                raise HTTPException(
                    error.status_code,
                    "Too many active backup downloads. Try again shortly.",
                    headers={"Retry-After": "30"},
                ) from None
            source = resources.enter_context(
                backups.open_archive(self.account_id, self.archive_id, self.size)
            )
            self.body_iterator = iterate_in_threadpool(backups.stream(source))
            async with asyncio.timeout(DOWNLOAD_TIMEOUT), create_task_group() as group:

                async def send_archive() -> None:
                    try:
                        await self.stream_response(send)
                    except OSError:
                        pass  # The ASGI server closed the connection.
                    group.cancel_scope.cancel()

                group.start_soon(send_archive)
                await self.listen_for_disconnect(receive)
                group.cancel_scope.cancel()


class QueuedBackup(BaseModel):
    job_id: str


@contextmanager
def backup_errors() -> Iterator[None]:
    with account_errors():
        try:
            yield
        except backups.ArchiveNotFound as error:
            raise HTTPException(404, str(error)) from None
        except backups.BackupConflict as error:
            raise HTTPException(409, str(error)) from None


@router.get("")
def inventory(db: Db, user: Client) -> list[backups.BackupAccountView]:
    return backups.inventory(db, user.id)


@router.get("/database-restore-status")
async def database_restore_status(
    agent: Agent, _user: Client
) -> backups.DatabaseRestoreStatus:
    with account_errors():
        return await backups.database_restore_status(agent)


@router.post(
    "/{account_id}",
    status_code=202,
    responses={402: {"model": LicenseRestrictionResponse}},
)
def create(
    account_id: AccountId, request: Request, db: Db, user: Client
) -> QueuedBackup:
    with backup_errors(), write_transaction(db):
        account = accounts.get(db, account_id, owner_user_id=user.id)
        require_license_active(request)
        job = backups.queue_backup(db, account, user.id, client_ip(request))
        return QueuedBackup(job_id=str(job.id))


@router.get(
    "/{account_id}/{archive_id}/download",
    response_class=StreamingResponse,
    responses={
        200: {
            "content": {
                "application/gzip": {"schema": {"type": "string", "format": "binary"}}
            }
        }
    },
)
def download(
    account_id: AccountId, archive_id: ArchiveId, request: Request, db: Db, user: Client
) -> StreamingResponse:
    with backup_errors(), db.begin():
        accounts.get(db, account_id, owner_user_id=user.id)
        archive = backups.ready_archive(db, account_id, archive_id)
        assert archive.size_bytes is not None
        size = archive.size_bytes

    limiter: backups.DownloadLimiter = request.app.state.backup_downloads
    return ArchiveDownload(account_id, archive_id, size, limiter, user.id)


@router.post("/{account_id}/{archive_id}/restore", status_code=202)
def restore(
    account_id: AccountId,
    archive_id: ArchiveId,
    data: backups.RestoreInput,
    request: Request,
    db: Db,
    user: Client,
) -> QueuedBackup:
    with backup_errors(), write_transaction(db):
        account = accounts.get(db, account_id, owner_user_id=user.id)
        job = backups.queue_restore(
            db,
            account,
            archive_id,
            data,
            get_settings(request).secret_key.get_secret_value(),
            user.id,
            client_ip(request),
        )
        return QueuedBackup(job_id=str(job.id))
