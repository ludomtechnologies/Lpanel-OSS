import asyncio
from collections.abc import AsyncIterator, Mapping
from contextlib import asynccontextmanager
from functools import partial

from fastapi import FastAPI, Request, Response
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.middleware.base import RequestResponseEndpoint

from lpanel.agent import AgentClient, AgentError
from lpanel.config import Settings
from lpanel.db import create_db_engine, db_path
from lpanel.license import release_version
from lpanel.license.service import LicenseService
from lpanel.middleware import SIGNUP_PATH, PanelIngress
from lpanel.routers import admin, auth, client, public
from lpanel.routers.dependencies import (
    LicenseRestricted,
    LicenseRestrictionResponse,
    has_host,
)
from lpanel.services import mailer, orders, ssl
from lpanel.services.jobs import JobHandler, run_worker

JOB_SHUTDOWN_GRACE = 5.0


def create_app(
    settings: Settings | None = None,
    *,
    job_handlers: Mapping[str, JobHandler] | None = None,
) -> FastAPI:
    settings = Settings() if settings is None else settings
    engine = create_db_engine(settings.db_url)
    database_path = db_path(settings.db_url)
    agent = AgentClient(settings.agent_socket)
    recovery_agent = AgentClient(settings.agent_socket, timeout=2.0)
    licensing = LicenseService(settings, engine, agent)
    handlers: dict[str, JobHandler] = {
        ssl.ISSUE: partial(ssl.issue, agent, engine),
        orders.PROVISION: partial(
            orders.provision, agent, engine, database_path, settings, licensing
        ),
    }
    handlers.update(job_handlers or {})

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        stop = asyncio.Event()
        worker = asyncio.create_task(
            run_worker(
                engine,
                database_path,
                handlers,
                stop,
                recovery_handlers={
                    ssl.ISSUE: partial(ssl.recover, recovery_agent, engine),
                    orders.PROVISION: partial(orders.recover, engine),
                },
            )
        )
        mail_worker = asyncio.create_task(
            mailer.supervise_worker(engine, database_path, settings, stop)
        )
        license_worker = asyncio.create_task(licensing.run(stop))
        signup_cleanup = asyncio.create_task(orders.run_signup_cleanup(engine, stop))
        try:
            yield
        finally:
            stop.set()
            # Give the current job time to finish. A cancelled job that is
            # still marked running is reconciled at startup.
            grace = asyncio.timeout(JOB_SHUTDOWN_GRACE)
            try:
                async with grace:
                    await worker
            except TimeoutError:
                if not grace.expired():
                    raise
            finally:
                await asyncio.gather(mail_worker, license_worker, signup_cleanup)

    app = FastAPI(title="Lpanel", lifespan=lifespan)
    app.state.settings = settings
    app.state.agent = agent
    app.state.db = engine
    app.state.license = licensing
    app.include_router(auth.router)
    app.include_router(admin.router)
    app.include_router(client.router)
    app.include_router(public.router)

    @app.middleware("http")
    async def protect_panel_api(
        request: Request, call_next: RequestResponseEndpoint
    ) -> Response:
        path = request.scope["path"]
        if (path == "/api/admin" or path.startswith("/api/admin/")) and not has_host(
            request, settings.admin_domain
        ):
            return JSONResponse(
                {"detail": "Administrator host required."}, status_code=403
            )
        response = await call_next(request)
        if (
            path.removesuffix("/") == SIGNUP_PATH
            or path == "/api/public/plans"
            or path.startswith(
                ("/api/auth/", "/api/admin/", "/api/client/", "/api/public/plans/")
            )
        ):
            response.headers["Cache-Control"] = "no-store"
        return response

    app.add_middleware(PanelIngress, proxy_socket=settings.api_proxy_socket)

    @app.exception_handler(LicenseRestricted)
    async def license_restricted(
        _request: Request, error: LicenseRestricted
    ) -> JSONResponse:
        return JSONResponse(
            LicenseRestrictionResponse(
                code="license_restricted", message=str(error)
            ).model_dump(),
            status_code=402,
        )

    @app.exception_handler(RequestValidationError)
    async def validation_error(
        _request: Request, error: RequestValidationError
    ) -> JSONResponse:
        # Auth request bodies can contain passwords and bearer tokens.
        details = [
            {key: value for key, value in item.items() if key in {"loc", "msg", "type"}}
            for item in error.errors()
        ]
        return JSONResponse({"detail": jsonable_encoder(details)}, status_code=422)

    @app.exception_handler(AgentError)
    async def agent_error(_request: Request, error: AgentError) -> JSONResponse:
        status_code = {
            "validation": 422,
            "not_found": 404,
            "conflict": 409,
            "config_test_failed": 409,
            "connection": 503,
            "timeout": 504,
        }.get(error.code, 502)
        return JSONResponse(
            {"detail": error.message, "code": error.code}, status_code=status_code
        )

    @app.get("/api/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "version": release_version()}

    return app
