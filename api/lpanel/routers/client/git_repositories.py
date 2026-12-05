import asyncio
import zlib
from collections.abc import Iterator
from contextlib import contextmanager
from secrets import compare_digest
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Path, Request, Response
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from starlette.concurrency import run_in_threadpool

from lpanel.routers.admin.sites import SiteId, site_errors
from lpanel.routers.dependencies import (
    CSRF_HEADER,
    Agent,
    Client,
    DatabasePath,
    Db,
    LicenseRestrictionResponse,
    client_ip,
    get_settings,
    has_host,
    require_license_active,
)
from lpanel.services import git_repositories as git

router = APIRouter(prefix="/sites/{site_id}/git")
transport_router = APIRouter(prefix="/api/git", include_in_schema=False)
GitId = Annotated[str, Path(pattern=git.ID_PATTERN)]
GitService = Literal["git-upload-pack", "git-receive-pack"]
Credentials = Annotated[
    HTTPBasicCredentials | None, Depends(HTTPBasic(auto_error=False))
]
_transfer_clients: set[int] = set()
_TRANSFER_SLOTS = 4


def repository_service(
    request: Request, db: Db, agent: Agent, database_path: DatabasePath
) -> git.RepositoryService:
    return git.RepositoryService(
        db, agent, database_path, get_settings(request).panel_domain, client_ip(request)
    )


Repositories = Annotated[git.RepositoryService, Depends(repository_service)]


@router.get("")
def repositories(
    site_id: SiteId, user: Client, repos: Repositories
) -> list[git.GitRepositoryView]:
    with site_errors():
        return repos.list(site_id, user.id)


@router.post(
    "", status_code=201, responses={402: {"model": LicenseRestrictionResponse}}
)
def create_repository(
    site_id: SiteId,
    data: git.GitRepositoryInput,
    request: Request,
    user: Client,
    repos: Repositories,
) -> git.GitRepositoryView:
    require_license_active(request)
    with site_errors():
        return repos.create(site_id, user.id, data)


@router.patch("/{repo_id}")
def configure_repository(
    site_id: SiteId,
    repo_id: GitId,
    data: git.GitSettings,
    user: Client,
    repos: Repositories,
) -> git.GitRepositoryView:
    with site_errors():
        return repos.configure(site_id, repo_id, user.id, data)


@router.delete("/{repo_id}", status_code=204)
def retire_repository(
    site_id: SiteId, repo_id: GitId, user: Client, repos: Repositories
) -> Response:
    with site_errors():
        repos.retire(site_id, repo_id, user.id)
    return Response(status_code=204)


@router.post("/{repo_id}/deploy")
def deploy_repository(
    site_id: SiteId, repo_id: GitId, user: Client, repos: Repositories
) -> git.GitRepositoryView:
    with site_errors():
        return repos.deploy(site_id, repo_id, user.id)


@router.post(
    "/{repo_id}/keys",
    status_code=201,
    responses={402: {"model": LicenseRestrictionResponse}},
)
def add_deploy_key(
    site_id: SiteId,
    repo_id: GitId,
    data: git.GitKeyInput,
    request: Request,
    user: Client,
    repos: Repositories,
) -> git.GitKeyCreated:
    require_license_active(request)
    with site_errors():
        return repos.add_key(site_id, repo_id, user.id, data)


@router.delete("/{repo_id}/keys/{key_id}", status_code=204)
def revoke_deploy_key(
    site_id: SiteId, repo_id: GitId, key_id: GitId, user: Client, repos: Repositories
) -> Response:
    with site_errors():
        repos.revoke_key(site_id, repo_id, key_id, user.id)
    return Response(status_code=204)


@contextmanager
def transfer_slot(user_id: int) -> Iterator[None]:
    if user_id in _transfer_clients or len(_transfer_clients) >= _TRANSFER_SLOTS:
        raise HTTPException(
            429, "Git transfer capacity reached.", headers={"Retry-After": "5"}
        )
    _transfer_clients.add(user_id)
    try:
        yield
    finally:
        _transfer_clients.remove(user_id)


@transport_router.get("/{repo_id}.git/info/refs")
async def advertise(
    repo_id: GitId,
    service: GitService,
    request: Request,
    credentials: Credentials,
    repos: Repositories,
) -> Response:
    return await _transfer(
        repo_id, service, request, credentials, repos, advertise_refs=True
    )


@transport_router.post("/{repo_id}.git/{service}")
async def transfer(
    repo_id: GitId,
    service: GitService,
    request: Request,
    credentials: Credentials,
    repos: Repositories,
) -> Response:
    return await _transfer(
        repo_id, service, request, credentials, repos, advertise_refs=False
    )


async def _transfer(
    repo_id: str,
    service: GitService,
    request: Request,
    credentials: HTTPBasicCredentials | None,
    repos: git.RepositoryService,
    *,
    advertise_refs: bool,
) -> Response:
    if request.url.scheme != "https" or not has_host(
        request, get_settings(request).panel_domain
    ):
        raise HTTPException(404, "Git repository not found.")
    if "origin" in request.headers or "sec-fetch-site" in request.headers:
        raise HTTPException(403, "Use a Git client with a deploy key.")
    receive = service == "git-receive-pack"
    try:
        if credentials is None or credentials.username != "lpanel":
            raise git.InvalidDeployKey
        token = credentials.password
        with site_errors():
            account_id, user_id = await run_in_threadpool(
                repos.authenticate, repo_id, token, receive
            )
            if receive and not advertise_refs:
                supplied = request.headers.getlist(CSRF_HEADER)
                expected = git.push_csrf_token(repo_id, token).encode()
                if len(supplied) != 1 or not compare_digest(
                    supplied[0].encode(), expected
                ):
                    raise HTTPException(403, "Valid Git push CSRF token required.")
            with transfer_slot(user_id):
                body = b"" if advertise_refs else await _body(request, service)
                result = await run_in_threadpool(
                    repos.transfer,
                    repo_id,
                    token,
                    receive,
                    advertise_refs,
                    body,
                    account_id,
                    user_id,
                )
    except git.InvalidDeployKey:
        raise HTTPException(
            401,
            "Valid repository deploy key required.",
            headers={"WWW-Authenticate": 'Basic realm="Lpanel Git"'},
        ) from None
    if advertise_refs:
        service_line = f"# service={service}\n".encode("ascii")
        preamble = (
            f"{4 + len(service_line):04x}".encode("ascii") + service_line + b"0000"
        )
        return Response(
            preamble + result, media_type=f"application/x-{service}-advertisement"
        )
    return Response(result, media_type=f"application/x-{service}-result")


async def _body(request: Request, service: GitService) -> bytes:
    if request.headers.getlist("content-type") != [f"application/x-{service}-request"]:
        raise HTTPException(415, "Invalid Git content type.")
    encoding = request.headers.getlist("content-encoding")
    if encoding not in ([], ["identity"], ["gzip"]):
        raise HTTPException(415, "Unsupported Git content encoding.")
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS) if encoding == ["gzip"] else None
    body = bytearray()
    received = 0
    try:
        async with asyncio.timeout(15):
            async for chunk in request.stream():
                received += len(chunk)
                if received > git.TRANSFER_LIMIT:
                    raise HTTPException(413, "Git transfers are limited to 16 MiB.")
                if decoder is not None:
                    chunk = decoder.decompress(
                        chunk, git.TRANSFER_LIMIT - len(body) + 1
                    )
                body.extend(chunk)
                if len(body) > git.TRANSFER_LIMIT:
                    raise HTTPException(413, "Git transfers are limited to 16 MiB.")
    except TimeoutError:
        raise HTTPException(408, "Git transfer took too long.") from None
    except zlib.error:
        raise HTTPException(400, "Invalid compressed Git request.") from None
    if not body or (decoder is not None and (not decoder.eof or decoder.unused_data)):
        raise HTTPException(400, "Invalid Git request body.")
    return bytes(body)
