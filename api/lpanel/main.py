import asyncio
from collections.abc import AsyncIterator, Mapping
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.middleware.base import RequestResponseEndpoint

from lpanel.agent import AgentClient
from lpanel.config import Settings
from lpanel.db import create_db_engine, db_path
from lpanel.license import release_version
from lpanel.license.service import LicenseService
from lpanel.middleware import PanelIngress
from lpanel.routers import admin, auth, client
from lpanel.routers.dependencies import LicenseRestricted, has_host
from lpanel.services import mailer
from lpanel.services.jobs import JobHandler, run_worker


def create_app(
    settings: Settings | None = None,
    *,
    job_handlers: Mapping[str, JobHandler] | None = None,
) -> FastAPI:
    settings = Settings() if settings is None else settings
    engine = create_db_engine(settings.db_url)
    database_path = db_path(settings.db_url)
    handlers = dict(job_handlers or {})
    agent = AgentClient(settings.agent_socket)
    licensing = LicenseService(settings, engine, agent)

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        stop = asyncio.Event()
        worker = asyncio.create_task(run_worker(engine, database_path, handlers, stop))
        mail_worker = asyncio.create_task(
            mailer.run_worker(engine, database_path, settings, stop)
        )
        license_worker = asyncio.create_task(licensing.run(stop))
        try:
            yield
        finally:
            stop.set()
            await asyncio.gather(worker, mail_worker, license_worker)

    app = FastAPI(title="Lpanel", lifespan=lifespan)
    app.state.settings = settings
    app.state.agent = agent
    app.state.db = engine
    app.state.license = licensing
    app.include_router(auth.router)
    app.include_router(admin.router)
    app.include_router(client.router)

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
        if path.startswith(("/api/auth/", "/api/admin/", "/api/client/")):
            response.headers["Cache-Control"] = "no-store"
        return response

    app.add_middleware(PanelIngress, proxy_socket=settings.api_proxy_socket)

    @app.exception_handler(LicenseRestricted)
    async def license_restricted(
        _request: Request, error: LicenseRestricted
    ) -> JSONResponse:
        return JSONResponse(
            {"code": "license_restricted", "message": str(error)}, status_code=402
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

    @app.get("/api/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "version": release_version()}

    return app
