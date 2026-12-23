from ipaddress import ip_address
from pathlib import Path
from re import compile as regex_compile

from sqlalchemy import Engine
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import Headers, MutableHeaders
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from lpanel.routers.dependencies import has_host
from lpanel.services import maya, site_settings, webdav

API_BODY_LIMIT = 64 * 1024
# JSON may escape each byte of the configured maximum-length vacation text.
MAIL_BODY_LIMIT = 640 * 1024
AUTH_BODY_LIMIT = 16 * 1024
ACCOUNT_BODY_LIMIT = 16 * 1024
DATABASE_BODY_LIMIT = 16 * 1024
PLAN_BODY_LIMIT = 16 * 1024
PLAN_ORDER_BODY_LIMIT = 256 * 1024
PLAN_REORDER_BODY_LIMIT = 1024 * 1024
REBUILD_BODY_LIMIT = 1024
FILE_CHANGES_BODY_LIMIT = 400 * 1024
GIT_TRANSFER = regex_compile(r"/api/git/[a-f0-9]{32}\.git/git-(?:receive|upload)-pack")
FILE_ROUTE = regex_compile(r"/api/(?:admin|client)/files/[^/]+/(upload|changes)")
# Up to 100 records with a 253-character name and a 1020-character
# value, allowing six-byte JSON escapes and room for fields and revision.
DNS_BODY_LIMIT = 768 * 1024
DNS_TEMPLATE_PATH = "/api/admin/dns/template"
CLIENT_DNS_ZONES_PATH = "/api/client/dns/zones"
PLANS_PATH = "/api/admin/plans"
PLAN_ORDER_PATH = f"{PLANS_PATH}/order"
PLAN_REORDER_PATH = f"{PLANS_PATH}/reorder"
REBUILD_PATH = "/api/admin/system/rebuild"
SIGNUP_PATH = "/api/public/signup"
PMA_EXCHANGE_LIMIT = 1024
PMA_EXCHANGE_PATH = "/api/internal/phpmyadmin/exchange"
PMA_EXCHANGE_SOCKET = "/run/lpanel-pma/exchange.sock"
PAGE_CACHE_PURGE_PATH = "/api/internal/page-cache/purge"


def from_panel_proxy(scope: Scope, path: Path) -> bool:
    return scope.get("server") == (str(path), None) and scope.get("client") is None


def proxy_ip(headers: Headers) -> str:
    forwarded = headers.getlist("x-real-ip")
    if len(forwarded) != 1 or "%" in forwarded[0]:
        raise ValueError("Invalid proxy IP")
    return str(ip_address(forwarded[0]))


def require_signups_open(engine: Engine) -> JSONResponse | None:
    with Session(engine) as db:
        if site_settings.signups_open(db):
            return None
    return JSONResponse(
        {"detail": "Signups are currently closed."},
        status_code=403,
        headers={"Cache-Control": "no-store"},
    )


class PanelApiHeaders:
    def __init__(self, app: ASGIApp, admin_domain: str) -> None:
        self.app = app
        self.admin_domain = admin_domain

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path = scope["path"]
        if (
            path in {"/api/admin", "/api/v1/admin"}
            or path.startswith(("/api/admin/", "/api/v1/admin/"))
        ) and not has_host(Request(scope), self.admin_domain):
            await JSONResponse(
                {"detail": "Administrator host required."}, status_code=403
            )(scope, receive, send)
            return
        if path.startswith(
            (
                "/api/auth/",
                "/api/admin/",
                "/api/v1/admin/",
                "/api/client/",
                "/api/git/",
                "/api/reseller/",
                "/api/public/",
                "/api/internal/phpmyadmin/",
                "/api/internal/page-cache/",
                "/api/nodes/",
            )
        ):
            # Forward body sends directly so response-scoped dependencies
            # stay live while the transport is backpressured.
            async def send_with_headers(message: Message) -> None:
                if message["type"] == "http.response.start":
                    MutableHeaders(scope=message)["Cache-Control"] = "no-store"
                await send(message)

            await self.app(scope, receive, send_with_headers)
        else:
            await self.app(scope, receive, send)


class PanelIngress:
    def __init__(
        self,
        app: ASGIApp,
        proxy_socket: Path | None,
        engine: Engine,
        maintenance: bool = False,
    ) -> None:
        self.maintenance = maintenance
        self.app = app
        self.proxy_socket = proxy_socket
        self.engine = engine

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "websocket":
            if self.maintenance:
                await send({"type": "websocket.close", "code": 1008})
                return
            if self.proxy_socket is not None:
                try:
                    if not from_panel_proxy(scope, self.proxy_socket):
                        raise ValueError("Panel proxy required")
                    address = proxy_ip(Headers(scope=scope))
                except ValueError:
                    await send({"type": "websocket.close", "code": 1008})
                    return
                scope = {**scope, "client": (address, 0), "scheme": "wss"}
            await self.app(scope, receive, send)
            return
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        if self.maintenance and scope["method"] not in {"GET", "HEAD", "OPTIONS"}:
            await self.reject(
                scope, receive, send, 503, "Panel maintenance in progress."
            )
            return

        path = scope["path"]
        headers = Headers(scope=scope)
        if webdav.PROXY_HEADER in headers and not path.startswith(webdav.PREFIX):
            await self.reject(scope, receive, send, 404, "WebDAV endpoint required.")
            return
        exchange_socket = (
            scope.get("server") == (PMA_EXCHANGE_SOCKET, None)
            and scope.get("client") is None
        )
        if exchange_socket or path.rstrip("/") == PMA_EXCHANGE_PATH:
            if not exchange_socket or path != PMA_EXCHANGE_PATH:
                await self.reject(
                    scope, receive, send, 403, "Exchange socket required."
                )
                return
        elif self.proxy_socket is not None:
            # Uvicorn reports the Unix listener as (path, None), with no IP peer.
            if from_panel_proxy(scope, self.proxy_socket):
                try:
                    address = proxy_ip(headers)
                except ValueError:
                    await self.reject(scope, receive, send, 400, "Invalid proxy IP.")
                    return
                scope = {**scope, "client": (address, 0), "scheme": "https"}
                if (
                    path == PAGE_CACHE_PURGE_PATH
                    and address == "127.0.0.1"
                    and headers.getlist("x-lpanel-page-cache-local") == ["1"]
                ):
                    scope = {
                        **scope,
                        "state": {**scope.get("state", {}), "page_cache_local": True},
                    }
                if path.startswith("/api/admin/firewall"):
                    peers = headers.getlist("x-lpanel-ingress-ip")
                    if len(peers) == 1 and "%" not in peers[0]:
                        try:
                            peer = str(ip_address(peers[0]))
                        except ValueError:
                            pass
                        else:
                            scope["state"] = {
                                **scope.get("state", {}),
                                "firewall_ingress_ip": peer,
                            }
            elif path != "/api/health":
                await self.reject(scope, receive, send, 403, "Panel proxy required.")
                return

        if path != "/api" and not path.startswith("/api/"):
            await self.app(scope, receive, send)
            return

        method = scope["method"]
        if method not in {"GET", "HEAD", "OPTIONS"} and "cross-site" in headers.getlist(
            "sec-fetch-site"
        ):
            await self.reject(
                scope, receive, send, 403, "Cross-site API request denied."
            )
            return
        route_path = path.removesuffix("/")
        if method == "POST" and route_path == maya.WEBHOOK_PATH:
            # The webhook authenticates the source and caps its stream itself.
            await self.app(scope, receive, send)
            return
        file_route = FILE_ROUTE.fullmatch(route_path)
        if (
            method == "PUT"
            and file_route
            and file_route[1] == "upload"
            or method == "POST"
            and route_path == "/api/admin/cpanel-imports/archives"
        ):
            # The upload route authenticates first and checks the declared
            # size and each streamed chunk before committing the transfer.
            await self.app(scope, receive, send)
            return
        if method == "POST" and GIT_TRANSFER.fullmatch(route_path):
            # Git authenticates before reading its bounded binary request body.
            await self.app(scope, receive, send)
            return
        if method == "POST" and route_path == SIGNUP_PATH:
            rejection = await run_in_threadpool(require_signups_open, self.engine)
            if rejection is not None:
                await rejection(scope, receive, send)
                return
        if path == PMA_EXCHANGE_PATH:
            limit, too_large = (
                PMA_EXCHANGE_LIMIT,
                "phpMyAdmin exchange request too large.",
            )
        elif path == "/api/auth" or path.startswith("/api/auth/"):
            limit, too_large = AUTH_BODY_LIMIT, "Auth request too large."
        elif method == "POST" and route_path == SIGNUP_PATH:
            content_types = headers.getlist("content-type")
            if (
                len(content_types) != 1
                or content_types[0].partition(";")[0].strip().lower()
                != "application/json"
            ):
                await self.reject(
                    scope, receive, send, 415, "Expected application/json."
                )
                return
            limit, too_large = AUTH_BODY_LIMIT, "Signup request too large."
        elif path == "/api/admin/accounts" or path.startswith("/api/admin/accounts/"):
            limit, too_large = ACCOUNT_BODY_LIMIT, "Account request too large."
        elif path == "/api/admin/sites" or path.startswith("/api/admin/sites/"):
            limit, too_large = API_BODY_LIMIT, "Site request too large."
        elif path == "/api/admin/databases" or path.startswith("/api/admin/databases/"):
            limit, too_large = DATABASE_BODY_LIMIT, "Database request too large."
        elif method == "PUT" and route_path.rpartition("/")[0] == "/api/client/mail":
            limit, too_large = MAIL_BODY_LIMIT, "Mail settings request too large."
        elif route_path == PAGE_CACHE_PURGE_PATH:
            limit, too_large = 4096, "Page cache purge request too large."
        elif route_path == REBUILD_PATH:
            limit, too_large = REBUILD_BODY_LIMIT, "Rebuild request too large."
        elif method == "POST" and file_route and file_route[1] == "changes":
            limit, too_large = FILE_CHANGES_BODY_LIMIT, "File change request too large."
        elif method == "PUT" and route_path == PLAN_ORDER_PATH:
            limit, too_large = PLAN_ORDER_BODY_LIMIT, "Content Too Large"
        elif method == "PUT" and route_path == PLAN_REORDER_PATH:
            limit, too_large = PLAN_REORDER_BODY_LIMIT, "Plan order request too large."
        elif method == "PUT" and (
            route_path == DNS_TEMPLATE_PATH
            or (
                route_path.startswith("/api/admin/dns/zones/")
                and route_path.endswith("/import-review")
            )
            or (
                route_path.rpartition("/")[0] == CLIENT_DNS_ZONES_PATH
                and not route_path.endswith("/")
            )
        ):
            limit, too_large = DNS_BODY_LIMIT, "DNS request too large."
        elif (method == "POST" and route_path == PLANS_PATH) or (
            method == "PATCH" and route_path.rpartition("/")[0] == PLANS_PATH
        ):
            limit, too_large = PLAN_BODY_LIMIT, "Content Too Large"
        else:
            limit, too_large = API_BODY_LIMIT, "API request too large."
        await self.with_body_limit(scope, receive, send, headers, limit, too_large)

    async def with_body_limit(
        self,
        scope: Scope,
        receive: Receive,
        send: Send,
        headers: Headers,
        limit: int,
        too_large: str,
    ) -> None:
        lengths = headers.getlist("content-length")
        if lengths:
            try:
                if (
                    len(lengths) != 1
                    or not lengths[0].isascii()
                    or not lengths[0].isdigit()
                ):
                    raise ValueError
                length = int(lengths[0])
            except ValueError:
                await self.reject(scope, receive, send, 400, "Invalid content length.")
                return
            if length > limit:
                await self.reject(scope, receive, send, 413, too_large)
                return

        body = bytearray()
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            chunk = message.get("body", b"")
            if len(body) + len(chunk) > limit:
                await self.reject(scope, receive, send, 413, too_large)
                return
            body.extend(chunk)
            if not message.get("more_body", False):
                break

        body_message: Message | None = {"type": "http.request", "body": bytes(body)}

        async def receive_body() -> Message:
            nonlocal body_message
            if body_message is None:
                return await receive()
            result, body_message = body_message, None
            return result

        await self.app(scope, receive_body, send)

    @staticmethod
    async def reject(
        scope: Scope, receive: Receive, send: Send, status: int, detail: str
    ) -> None:
        response = JSONResponse(
            {"detail": detail},
            status_code=status,
            headers={"Cache-Control": "no-store"},
        )
        await response(scope, receive, send)
