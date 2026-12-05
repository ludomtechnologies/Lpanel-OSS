from base64 import b64decode
from binascii import Error as Base64Error
from collections.abc import AsyncIterable, Callable, Iterator, Mapping
from contextlib import ExitStack, contextmanager
from email.utils import formatdate
from hmac import compare_digest
from re import fullmatch, search
from threading import BoundedSemaphore, Lock
from time import monotonic
from typing import Annotated, Protocol
from unicodedata import category
from urllib.parse import quote, unquote_to_bytes, urlsplit
from xml.etree import ElementTree as ET

from anyio import fail_after, from_thread
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field, JsonValue, ValidationError
from starlette.concurrency import run_in_threadpool
from starlette.requests import ClientDisconnect

from lpanel.agent import (
    AgentConflictError,
    AgentConnectionError,
    AgentError,
    AgentNotFoundError,
    AgentProtocolError,
    AgentTimeoutError,
    AgentValidationError,
)
from lpanel.db import write_transaction
from lpanel.routers.dependencies import (
    CSRF_HEADER,
    Agent,
    DatabasePath,
    Db,
    client_ip,
    get_settings,
)
from lpanel.routers.files import decode_download, upload_chunks
from lpanel.services import accounts, auth, client_budgets, files, webdav, webdav_auth

router = APIRouter(include_in_schema=False)
DAV = "{DAV:}"
READ = ("OPTIONS", "PROPFIND", "GET", "HEAD")
WRITE = ("PUT", "MKCOL", "DELETE", "MOVE", "COPY", "PROPPATCH")
XML_LIMIT = 32 * 1024
XML_TIMEOUT = 5
LIST_LIMIT = 2048
REQUEST_TIMEOUT = 35
UPLOAD_BODY_TIMEOUT = 15
REQUEST_SLOTS = BoundedSemaphore(8)
ACCOUNT_SLOT_LIMIT = 2
_account_slots: dict[int, int] = {}
_account_slots_lock = Lock()
SAFE_HEADERS = {
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": "sandbox",
    "X-Frame-Options": "DENY",
}


class Entry(BaseModel):
    name: str
    kind: str
    size: int = Field(ge=0)
    modified: int


class Page(BaseModel):
    entries: list[Entry] = Field(max_length=256)
    next: str | None


class FileCall(Protocol):
    def __call__(
        self,
        action: str,
        chunks: AsyncIterable[bytes] | None = None,
        **params: JsonValue,
    ) -> dict[str, JsonValue]: ...


def response_stack() -> Iterator[ExitStack]:
    with ExitStack() as stack:
        yield stack


@contextmanager
def request_slot(account_id: int) -> Iterator[None]:
    with _account_slots_lock:
        used = _account_slots.get(account_id, 0)
        if used >= ACCOUNT_SLOT_LIMIT:
            raise HTTPException(429, headers={"Retry-After": "1"})
        if not REQUEST_SLOTS.acquire(blocking=False):
            raise HTTPException(503, headers={"Retry-After": "1"})
        _account_slots[account_id] = used + 1
    try:
        yield
    finally:
        with _account_slots_lock:
            remaining = _account_slots[account_id] - 1
            if remaining:
                _account_slots[account_id] = remaining
            else:
                del _account_slots[account_id]
            REQUEST_SLOTS.release()


def single_header(request: Request, key: str, default: str = "") -> str:
    values = request.headers.getlist(key)
    if len(values) > 1:
        raise HTTPException(400)
    return values[0] if values else default


def denied(name: str) -> HTTPException:
    return HTTPException(
        401, headers={"WWW-Authenticate": f'Basic realm="Lpanel WebDAV {name}"'}
    )


def password(request: Request, name: str) -> str | None:
    scheme, _, encoded = single_header(request, "authorization").partition(" ")
    if scheme.lower() != "basic" or len(encoded) > 208:
        return None
    try:
        username, _, secret = (
            b64decode(encoded, validate=True).decode("ascii").partition(":")
        )
    except (Base64Error, UnicodeError):
        return None
    if username != name or fullmatch(webdav.PASSWORD_PATTERN, secret) is None:
        return None
    return secret


def valid_part(part: str) -> bool:
    return (
        0 < len(part.encode()) <= 255
        and part not in {".", ".."}
        and not part.startswith((".lpanel-files-", "lpanel-file-recovery-"))
        and not any(c in "/\\:\ufffe\uffff" or category(c) == "Cc" for c in part)
    )


def parse_path(raw: str) -> tuple[str, str]:
    if not raw.startswith(webdav.PREFIX) or len(raw) > 8192:
        raise HTTPException(404)
    name, _, path = raw.removeprefix(webdav.PREFIX).partition("/")
    if fullmatch(webdav.NAME_PATTERN, name) is None:
        raise HTTPException(404)
    if not path:
        return name, ""
    raw_parts = path.removesuffix("/").split("/")
    if len(raw_parts) > 32:
        raise HTTPException(400)
    parts = []
    for raw_part in raw_parts:
        if search(r"%(?![a-fA-F0-9]{2})", raw_part):
            raise HTTPException(400)
        try:
            part = unquote_to_bytes(raw_part).decode("utf-8")
        except UnicodeError:
            raise HTTPException(400) from None
        if not valid_part(part):
            raise HTTPException(400)
        parts.append(part)
    path = "/".join(parts)
    if len(path.encode()) > 2048:
        raise HTTPException(400)
    return name, path


def destination(request: Request, host: str, name: str) -> str:
    raw = single_header(request, "destination")
    if not raw or len(raw) > 8448 or any(ord(c) <= 32 or ord(c) == 127 for c in raw):
        raise HTTPException(400)
    try:
        target = urlsplit(raw)
    except ValueError:
        raise HTTPException(400) from None
    if (target.scheme or target.netloc) and (
        target.scheme != "https" or target.netloc.lower() not in {host, f"{host}:443"}
    ):
        raise HTTPException(403)
    if target.query or target.fragment:
        raise HTTPException(400)
    target_name, path = parse_path(target.path)
    if target_name != name or not path:
        raise HTTPException(403)
    return path


async def xml_body(request: Request) -> bytes:
    body = bytearray()
    try:
        with fail_after(XML_TIMEOUT):
            async for chunk in request.stream():
                if len(body) + len(chunk) > XML_LIMIT:
                    raise HTTPException(413)
                body.extend(chunk)
    except TimeoutError:
        raise HTTPException(408) from None
    return bytes(body)


async def buffered_upload(request: Request) -> bytearray:
    # The file worker needs a length. Buffer lengthless uploads only after
    # authentication and while holding a bounded request slot.
    body = bytearray()
    try:
        with fail_after(UPLOAD_BODY_TIMEOUT):
            async for chunk in request.stream():
                if len(body) + len(chunk) > files.TRANSFER_LIMIT:
                    raise HTTPException(413)
                body.extend(chunk)
    except TimeoutError:
        raise HTTPException(408) from None
    return body


async def upload_buffer_chunks(body: bytearray) -> AsyncIterable[bytes]:
    for offset in range(0, len(body), 64 * 1024):
        yield bytes(body[offset : offset + 64 * 1024])


def dav_xml(body: bytes) -> ET.Element:
    encoding = "utf-16" if body.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
    xml = body.decode(encoding)
    if "<!DOCTYPE" in xml or "\0" in xml:
        raise ValueError
    return ET.fromstring(xml)


def requested_properties(body: bytes) -> tuple[str, list[str]]:
    if not body.strip():
        return "allprop", []
    try:
        root = dav_xml(body)
        if root.tag != f"{DAV}propfind" or len(root) not in {1, 2}:
            raise ValueError
        main = root[0]
        mode = main.tag.removeprefix(DAV)
        if not main.tag.startswith(DAV) or mode not in {"allprop", "propname", "prop"}:
            raise ValueError
        selection = main
        if len(root) == 2:
            if mode != "allprop" or root[1].tag != f"{DAV}include":
                raise ValueError
            selection = root[1]
        if (
            len(selection) > 32
            or (mode == "propname" and len(selection))
            or any(len(str(child.tag).encode()) > 256 for child in selection)
        ):
            raise ValueError
        return mode, list(dict.fromkeys(str(child.tag) for child in selection))
    except (ValueError, ET.ParseError):
        raise HTTPException(400) from None


def propstat(
    node: ET.Element,
    properties: Mapping[str, str | None],
    status: str,
    *,
    collection: bool,
    error: str | None = None,
) -> None:
    if not properties:
        return
    propstat = ET.SubElement(node, f"{DAV}propstat")
    prop = ET.SubElement(propstat, f"{DAV}prop")
    for key, value in properties.items():
        element = ET.SubElement(prop, key)
        if value == "collection" and collection and key == f"{DAV}resourcetype":
            ET.SubElement(element, f"{DAV}collection")
        else:
            element.text = value
    ET.SubElement(propstat, f"{DAV}status").text = f"HTTP/1.1 {status}"
    if error is not None:
        ET.SubElement(ET.SubElement(propstat, f"{DAV}error"), f"{DAV}{error}")


def multistatus(element: ET.Element) -> Response:
    return Response(
        ET.tostring(element, encoding="utf-8", xml_declaration=True),
        status_code=207,
        media_type="application/xml",
    )


def protected_properties(href: str, body: bytes) -> Response:
    try:
        root = dav_xml(body)
        if root.tag != f"{DAV}propertyupdate" or not len(root):
            raise ValueError
        properties: dict[str, None] = {}
        for operation in root:
            if (
                operation.tag not in {f"{DAV}set", f"{DAV}remove"}
                or len(operation) != 1
                or operation[0].tag != f"{DAV}prop"
                or not len(operation[0])
            ):
                raise ValueError
            for element in operation[0]:
                properties[element.tag] = None
        if len(properties) > 32:
            raise ValueError
    except (ValueError, ET.ParseError):
        raise HTTPException(400) from None
    listing = ET.Element(f"{DAV}multistatus")
    node = ET.SubElement(listing, f"{DAV}response")
    ET.SubElement(node, f"{DAV}href").text = href
    propstat(
        node,
        properties,
        "403 Forbidden",
        collection=False,
        error="cannot-modify-protected-property",
    )
    return multistatus(listing)


def property_response(
    base: str, entries: list[tuple[str, Entry]], mode: str, requested: list[str]
) -> Response:
    listing = ET.Element(f"{DAV}multistatus")
    for path, entry in entries:
        collection = entry.kind == "directory"
        node = ET.SubElement(listing, f"{DAV}response")
        href = base + quote(path, safe="/")
        ET.SubElement(node, f"{DAV}href").text = href + (
            "/" if path and collection else ""
        )
        props: dict[str, str | None] = {
            f"{DAV}displayname": entry.name,
            f"{DAV}resourcetype": "collection" if collection else None,
        }
        try:
            props[f"{DAV}getlastmodified"] = formatdate(entry.modified, usegmt=True)
        except (ValueError, OSError, OverflowError):
            pass
        if not collection:
            props[f"{DAV}getcontentlength"] = str(entry.size)
            props[f"{DAV}getcontenttype"] = "application/octet-stream"
        if mode == "prop":
            selected = {key: props[key] for key in requested if key in props}
        elif mode == "propname":
            selected = dict.fromkeys(props)
        else:
            selected = props
        propstat(node, selected, "200 OK", collection=collection)
        propstat(
            node,
            dict.fromkeys(key for key in requested if key not in props),
            "404 Not Found",
            collection=False,
        )
    return multistatus(listing)


def properties(
    base: str,
    path: str,
    name: str,
    depth: str,
    body: bytes,
    call: FileCall,
) -> Response:
    mode, requested = requested_properties(body)
    entry = Entry.model_validate(call("stat", path=path))
    if not path:
        entry.name = name
    entries = [(path, entry)]
    if depth == "1" and entry.kind == "directory":
        after = None
        for _ in range(LIST_LIMIT // 256 + 1):
            page = Page.model_validate(call("dav_browse", path=path, after=after))
            entries.extend(
                (f"{path}/{child.name}" if path else child.name, child)
                for child in page.entries
                if child.kind in {"file", "directory"} and valid_part(child.name)
            )
            if len(entries) > LIST_LIMIT + 1:
                raise HTTPException(507)
            if page.next is None:
                break
            if (after is not None and page.next <= after) or not valid_part(page.next):
                raise AgentProtocolError("The agent returned an invalid WebDAV cursor.")
            after = page.next
        else:
            raise HTTPException(507)
    return property_response(base, entries, mode, requested)


def download(
    method: str,
    path: str,
    stack: ExitStack,
    account_id: int,
    call: FileCall,
) -> Response:
    entry = Entry.model_validate(call("stat", path=path))
    if entry.kind != "file":
        if method == "HEAD":
            return Response()
        raise HTTPException(405)
    if entry.size > files.TRANSFER_LIMIT and method == "GET":
        raise HTTPException(413)
    headers = {
        "Content-Disposition": f"attachment; filename*=UTF-8''{quote(entry.name, safe='')}"
    }
    if method == "HEAD":
        headers["Content-Length"] = str(entry.size)
        return Response(media_type="application/octet-stream", headers=headers)
    reservation = stack.enter_context(files.reserve_download(account_id))
    content = decode_download(call("download", path=path))
    reservation.set_size(len(content))
    return Response(content, media_type="application/octet-stream", headers=headers)


def transfer_status(result: dict[str, JsonValue]) -> Response:
    created = result.get("created")
    if not isinstance(created, bool):
        raise AgentProtocolError(
            "The agent returned an invalid WebDAV transfer status."
        )
    return Response(status_code=201 if created else 204)


def execute(
    request: Request,
    db: Db,
    agent: Agent,
    database_path: DatabasePath,
    stack: ExitStack,
    host: str,
    name: str,
    path: str,
    secret: str | None,
    ip: str,
) -> Response:
    base = f"{webdav.PREFIX}{name}/"
    method = request.method

    def admit(account_id: int) -> None:
        stack.enter_context(request_slot(account_id))

    with webdav.authenticated(
        db,
        database_path,
        host,
        name,
        secret,
        ip,
        read_request=method in READ,
        admit=admit,
    ) as (login, account):
        deadline = monotonic() + REQUEST_TIMEOUT
        expected = webdav.csrf_token(login, get_settings(request).secret_key)
        if method == "OPTIONS":
            allowed = READ if expected is None else READ + WRITE
            return Response(headers={"DAV": "1", "Allow": ", ".join(allowed)})
        if method in WRITE:
            tokens = request.headers.getlist(CSRF_HEADER)
            if (
                expected is None
                or len(tokens) != 1
                or fullmatch(r"[0-9a-f]{64}", tokens[0]) is None
                or not compare_digest(expected, tokens[0])
            ):
                raise HTTPException(403)
        if method == "PROPFIND":
            depth = single_header(request, "depth", "infinity")
            if depth == "infinity":
                return Response(
                    b'<D:error xmlns:D="DAV:"><D:propfind-finite-depth/></D:error>',
                    status_code=403,
                    media_type="application/xml",
                )
            if depth not in {"0", "1"}:
                raise HTTPException(400)

        def call(
            action: str,
            chunks: AsyncIterable[bytes] | None = None,
            **params: JsonValue,
        ) -> dict[str, JsonValue]:
            return webdav.file_operation(
                agent, login, account, action, deadline, chunks, **params
            )

        if method == "PROPFIND":
            return properties(
                base, path, name, depth, from_thread.run(xml_body, request), call
            )
        if method in {"GET", "HEAD"}:
            return download(method, path, stack, account.id, call)
        if method == "PROPPATCH":
            body = from_thread.run(xml_body, request)
            entry = Entry.model_validate(call("stat", path=path))
            href = base + quote(path, safe="/")
            if path and entry.kind == "directory":
                href += "/"
            return protected_properties(href, body)
        if not path:
            raise HTTPException(403)

        # Conditional writes with unsupported validators fail before dispatch.
        if any(
            request.headers.getlist(h)
            for h in ("if", "if-match", "if-unmodified-since")
        ):
            raise HTTPException(412)
        create_only = single_header(request, "if-none-match")
        if create_only and (method != "PUT" or create_only != "*"):
            raise HTTPException(412)

        def dispatch(
            action: str,
            operation: Callable[[], Response],
            *,
            precondition: bool = False,
            missing_parent: bool = False,
        ) -> Response:
            with write_transaction(db):
                client_budgets.reserve(db, account.id, "webdav_write")
                webdav.record(
                    db, action, account.id, account.owner_user_id, ip, login.name
                )
            try:
                return operation()
            except AgentNotFoundError:
                if missing_parent:
                    raise HTTPException(409) from None
                raise
            except AgentConflictError as error:
                if (
                    precondition
                    and error.message
                    == "destination already exists or directory is not empty"
                ):
                    raise HTTPException(412) from None
                raise

        if method == "PUT":
            if request.scope["path"].endswith("/"):
                raise HTTPException(405)
            if "content-range" in request.headers:
                raise HTTPException(400)
            length = single_header(request, "content-length")
            if length and fullmatch(r"[0-9]{1,9}", length) is None:
                raise HTTPException(400)
            size = int(length) if length else None
            if size is not None and size > files.TRANSFER_LIMIT:
                raise HTTPException(413)

            def put() -> Response:
                if size is None:
                    body = from_thread.run(buffered_upload, request)
                    upload_size = len(body)
                    chunks = upload_buffer_chunks(body)
                else:
                    upload_size = size
                    chunks = upload_chunks(request, size)
                return transfer_status(
                    call(
                        "dav_put",
                        chunks,
                        path=path,
                        size=upload_size,
                        create_only=bool(create_only),
                    )
                )

            return dispatch(
                "put",
                put,
                precondition=bool(create_only),
                missing_parent=True,
            )
        if method == "MKCOL":
            if from_thread.run(xml_body, request):
                raise HTTPException(415)

            def mkdir() -> Response:
                call("create", path=path, directory=True)
                return Response(status_code=201)

            return dispatch("mkcol", mkdir, missing_parent=True)
        if method == "DELETE":
            if single_header(request, "depth", "infinity") != "infinity":
                raise HTTPException(400)

            def delete() -> Response:
                call("delete", path=path)
                return Response(status_code=204)

            return dispatch("file_delete", delete)

        target = destination(request, host, name)
        overwrite = single_header(request, "overwrite", "T")
        depth = single_header(request, "depth", "infinity")
        if overwrite not in {"T", "F"} or depth not in (
            {"0", "infinity"} if method == "COPY" else {"infinity"}
        ):
            raise HTTPException(400)
        if (
            target == path
            or target.startswith(f"{path}/")
            or path.startswith(f"{target}/")
        ):
            raise HTTPException(403)
        call("stat", path=path)
        return dispatch(
            method.lower(),
            lambda: transfer_status(
                call(
                    "dav_transfer",
                    path=path,
                    destination=target,
                    copy=method == "COPY",
                    shallow=depth == "0",
                    overwrite=overwrite == "T",
                ),
            ),
            precondition=overwrite == "F",
            missing_parent=True,
        )


@router.api_route(f"{webdav.PREFIX}{{resource:path}}", methods=[*READ, *WRITE])
async def serve_webdav(
    request: Request,
    db: Db,
    agent: Agent,
    database_path: DatabasePath,
    stack: Annotated[ExitStack, Depends(response_stack, scope="request")],
) -> Response:
    try:
        proxy_socket = get_settings(request).api_proxy_socket
        if (
            proxy_socket is None
            or request.scope.get("server") != (str(proxy_socket), None)
            or request.scope["scheme"] != "https"
            or request.headers.getlist(webdav.PROXY_HEADER) != ["1"]
        ):
            raise HTTPException(404)
        # Native clients send explicit Basic credentials. Refuse browser
        # fetches and navigations, including same-origin requests from a site.
        if "origin" in request.headers or any(
            h.startswith("sec-fetch-") for h in request.headers
        ):
            raise HTTPException(403)
        raw = request.scope.get("raw_path", b"").decode("ascii")
        name, path = parse_path(raw)
        host = single_header(request, "host").lower()
        ip = client_ip(request)
        webdav_auth.charge_source(ip)
        secret = password(request, name)
        try:
            result = await run_in_threadpool(
                execute,
                request,
                db,
                agent,
                database_path,
                stack,
                host,
                name,
                path,
                secret,
                ip,
            )
        except webdav.AccessDenied:
            raise denied(name) from None
    except HTTPException as error:
        result = Response(status_code=error.status_code, headers=error.headers)
    except (UnicodeError, ClientDisconnect):
        result = Response(status_code=400)
    except (accounts.AccountConflict, AgentConflictError):
        result = Response(status_code=409)
    except (accounts.AccountNotFound, AgentNotFoundError):
        result = Response(status_code=404)
    except AgentValidationError:
        result = Response(status_code=403)
    except auth.RateLimited:
        result = Response(
            status_code=429,
            headers={"Retry-After": str(int(auth.RATE_WINDOW.total_seconds()))},
        )
    except client_budgets.RateLimited as error:
        result = Response(
            status_code=429, headers={"Retry-After": str(error.retry_after)}
        )
    except (auth.PasswordHashBusy, files.DownloadsBusy, AgentConnectionError):
        result = Response(status_code=503, headers={"Retry-After": "1"})
    except AgentTimeoutError:
        result = Response(status_code=504)
    except (AgentError, ValidationError):
        result = Response(status_code=502)
    result.headers.update(SAFE_HEADERS)
    return result
