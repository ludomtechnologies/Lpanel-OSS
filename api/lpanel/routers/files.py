from base64 import b64decode
from binascii import Error as Base64Error
from collections.abc import AsyncIterator, Iterator
from typing import Annotated, Literal
from urllib.parse import quote

from fastapi import (
    APIRouter,
    Body,
    Depends,
    HTTPException,
    Path,
    Query,
    Request,
    Response,
)
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import StreamingResponse
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    JsonValue,
    ValidationError,
    field_validator,
)
from starlette.requests import ClientDisconnect

from lpanel.routers.account_errors import account_errors
from lpanel.routers.dependencies import (
    Agent,
    Authenticated,
    DatabasePath,
    Db,
    client_ip,
)
from lpanel.services import files

router = APIRouter(prefix="/files")
AccountFileId = Annotated[int, Path(ge=1, le=2**63 - 1)]
FilePath = Annotated[str, Field(min_length=1, max_length=2048)]
FileRevision = Annotated[
    str, Field(min_length=64, max_length=64, pattern=r"^[0-9a-f]{64}$")
]
ArchiveFormat = Literal["zip", "tar_gz"]
TRANSFER_QUERY = {
    "content": {
        "application/octet-stream": {"schema": {"type": "string", "format": "binary"}}
    }
}


class FileAccountView(BaseModel):
    id: str
    username: str


class FileEntryView(BaseModel):
    name: str
    kind: Literal["directory", "file", "symlink", "other"]
    size: int
    mode: int
    can_chmod: bool


class FilePage(BaseModel):
    entries: list[FileEntryView]
    next: str | None


class FileText(BaseModel):
    text: str
    revision: FileRevision


class FileMutation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    path: FilePath


class FileCreate(FileMutation):
    action: Literal["create"]
    directory: bool


class FileTransfer(FileMutation):
    action: Literal["move", "copy"]
    destination: FilePath


class FileDelete(FileMutation):
    action: Literal["delete"]


class FileChmod(FileMutation):
    action: Literal["chmod"]
    mode: int = Field(ge=0, le=0o777, strict=True)

    @field_validator("mode")
    @classmethod
    def allowed_mode(cls, mode: int) -> int:
        if mode & 0o022:
            raise ValueError("Group and other write permissions are not allowed.")
        return mode


class FileArchive(FileMutation):
    action: Literal["extract", "compress"]
    destination: FilePath
    format: ArchiveFormat


class FileEdit(FileMutation):
    action: Literal["write_text"]
    text: str = Field(max_length=files.TEXT_LIMIT)
    revision: FileRevision


FileChange = Annotated[
    FileCreate | FileTransfer | FileDelete | FileChmod | FileArchive | FileEdit,
    Body(discriminator="action"),
]


@router.get("/accounts")
def list_file_accounts(current: Authenticated, db: Db) -> list[FileAccountView]:
    return [
        FileAccountView(id=str(account.id), username=account.username)
        for account in files.list_accounts(db, current[1])
    ]


@router.get("/{account_id}/entries")
def browse_files(
    account_id: AccountFileId,
    request: Request,
    current: Authenticated,
    db: Db,
    agent: Agent,
    database_path: DatabasePath,
    path: Annotated[str, Query(max_length=2048)] = "",
    after: Annotated[str | None, Query(max_length=255)] = None,
) -> FilePage:
    with account_errors():
        result = files.execute(
            db,
            agent,
            database_path,
            account_id,
            current[1],
            client_ip(request),
            {"action": "browse", "path": path, "after": after},
        )
        try:
            return FilePage.model_validate(result)
        except ValidationError as error:
            raise files.invalid_response(error) from None


@router.get("/{account_id}/text")
def read_file_text(
    account_id: AccountFileId,
    request: Request,
    response: Response,
    current: Authenticated,
    db: Db,
    agent: Agent,
    database_path: DatabasePath,
    path: Annotated[str, Query(min_length=1, max_length=2048)],
) -> FileText:
    with account_errors():
        result = files.execute(
            db,
            agent,
            database_path,
            account_id,
            current[1],
            client_ip(request),
            {"action": "read_text", "path": path},
        )
        try:
            text = FileText.model_validate(result)
        except ValidationError as error:
            raise files.invalid_response(error) from None
    response.headers["Cache-Control"] = "no-store"
    return text


def download_reservation(
    account_id: AccountFileId, current: Authenticated, db: Db
) -> Iterator[files.DownloadReservation]:
    user = current[1]
    with account_errors(), db.begin():
        files.require_active_account(
            db, account_id, user.id if user.role == "client" else None
        )
    try:
        with files.reserve_download(account_id) as reservation:
            yield reservation
    except files.DownloadsBusy:
        raise HTTPException(
            429, "Download capacity is busy. Try again shortly."
        ) from None


async def download_chunks(content: bytes) -> AsyncIterator[memoryview]:
    view = memoryview(content)
    for offset in range(0, len(view), 64 * 1024):
        yield view[offset : offset + 64 * 1024]


def decode_download(result: dict[str, JsonValue]) -> bytes:
    encoded = result.get("data")
    try:
        if (
            not isinstance(encoded, str)
            or len(encoded) > ((files.TRANSFER_LIMIT + 2) // 3) * 4
        ):
            raise ValueError
        content = b64decode(encoded, validate=True)
        if len(content) > files.TRANSFER_LIMIT:
            raise ValueError
        return content
    except (Base64Error, ValueError) as error:
        raise files.invalid_response(error) from None


@router.get(
    "/{account_id}/download",
    response_class=StreamingResponse,
    responses={200: TRANSFER_QUERY, 429: {"description": "Download capacity exceeded"}},
)
def download_file(
    account_id: AccountFileId,
    request: Request,
    current: Authenticated,
    db: Db,
    agent: Agent,
    database_path: DatabasePath,
    reservation: Annotated[
        files.DownloadReservation, Depends(download_reservation, scope="request")
    ],
    path: Annotated[str, Query(min_length=1, max_length=2048)],
) -> Response:
    with account_errors():
        content = decode_download(
            files.execute(
                db,
                agent,
                database_path,
                account_id,
                current[1],
                client_ip(request),
                {"action": "download", "path": path},
            )
        )
    reservation.set_size(len(content))
    name = quote(path.rsplit("/", 1)[-1], safe="")
    return StreamingResponse(
        download_chunks(content),
        media_type="application/octet-stream",
        headers={
            "Content-Disposition": f"attachment; filename*=UTF-8''{name}",
            "Content-Length": str(len(content)),
            "Cache-Control": "no-store",
            "X-Accel-Buffering": "no",
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.post("/{account_id}/changes", status_code=204)
def change_files(
    account_id: AccountFileId,
    change: FileChange,
    request: Request,
    current: Authenticated,
    db: Db,
    agent: Agent,
    database_path: DatabasePath,
) -> Response:
    params: dict[str, JsonValue] = change.model_dump()
    with account_errors():
        files.execute(
            db,
            agent,
            database_path,
            account_id,
            current[1],
            client_ip(request),
            params,
            mutate=True,
        )
    return Response(status_code=204)


async def upload_chunks(request: Request, size: int) -> AsyncIterator[bytes]:
    received = 0
    try:
        async for chunk in request.stream():
            received += len(chunk)
            if received > size:
                raise HTTPException(413, "Upload exceeds the declared size.")
            for offset in range(0, len(chunk), 64 * 1024):
                yield chunk[offset : offset + 64 * 1024]
    except ClientDisconnect:
        raise HTTPException(400, "Upload was interrupted.") from None
    if received != size:
        raise HTTPException(400, "Upload does not match the declared size.")


@router.put(
    "/{account_id}/upload",
    status_code=204,
    openapi_extra={"requestBody": {"required": True, **TRANSFER_QUERY}},
)
async def upload_file(
    account_id: AccountFileId,
    request: Request,
    current: Authenticated,
    db: Db,
    agent: Agent,
    database_path: DatabasePath,
    path: Annotated[str, Query(min_length=1, max_length=2048)],
    size: Annotated[int, Query(ge=0, le=files.TRANSFER_LIMIT)],
) -> Response:
    if request.headers.getlist("content-type") != ["application/octet-stream"]:
        raise HTTPException(415, "Expected application/octet-stream.")
    lengths = request.headers.getlist("content-length")
    if lengths and lengths != [str(size)]:
        raise HTTPException(400, "Content length does not match the declared size.")
    with account_errors():
        await run_in_threadpool(
            files.execute,
            db,
            agent,
            database_path,
            account_id,
            current[1],
            client_ip(request),
            {"action": "upload", "path": path, "size": size},
            mutate=True,
            chunks=upload_chunks(request, size),
        )
    return Response(status_code=204)
