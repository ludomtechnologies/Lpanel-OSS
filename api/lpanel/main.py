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
from lpanel.license.service import LicenseRestricted, LicenseService
from lpanel.middleware import PanelIngress
from lpanel.routers import admin, auth, client, public
from lpanel.routers import phpmyadmin as phpmyadmin_routes
from lpanel.routers.dependencies import LicenseRestrictionResponse, has_host
from lpanel.services import (
    appinstall,
    backups,
    database_quota,
    mailer,
    orders,
    phpmyadmin,
    ssl,
    wordpress,
)
from lpanel.services.auth import run_credential_cleanup
from lpanel.services.jobs import JobHandler, run_worker
from lpanel.services.phpmyadmin import LaunchLimiter

JOB_SHUTDOWN_GRACE = 5.0


def create_app(
    settings: Settings | None = None,
    *,
    job_handlers: Mapping[str, JobHandler] | None = None,
) -> FastAPI:
    settings = Settings() if settings is None else settings
    engine = create_db_engine(
        settings.db_url, mode="ro" if settings.maintenance else "rw"
    )
    database_path = db_path(settings.db_url)
    agent = AgentClient(settings.agent_socket)
    recovery_agent = AgentClient(settings.agent_socket, timeout=2.0)
    licensing = LicenseService(settings, engine, agent)
    wordpress_job = partial(wordpress.run_job, engine, agent)
    backup_secret = settings.secret_key.get_secret_value()
    backup_args = (
        engine,
        agent,
        database_path,
        backup_secret,
        licensing,
    )
    handlers: dict[str, JobHandler] = {
        backups.KIND: partial(backups.run_job, *backup_args),
        ssl.ISSUE: partial(ssl.issue, agent, engine),
        orders.PROVISION: partial(
            orders.provision, agent, engine, database_path, settings, licensing
        ),
        phpmyadmin.INSTALL: partial(phpmyadmin.run_install, agent, engine),
        phpmyadmin.CHECK: phpmyadmin.run_check,
        wordpress.UPDATE: wordpress_job,
        wordpress.SET_SCHEDULE: wordpress_job,
        appinstall.INSTALL: partial(
            appinstall.run_job,
            engine,
            agent,
            settings.secret_key.get_secret_value(),
            licensing,
        ),
    }
    handlers.update(job_handlers or {})

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        if settings.maintenance:
            yield
            return
        stop = asyncio.Event()
        worker = asyncio.create_task(
            run_worker(
                engine,
                database_path,
                handlers,
                stop,
                dedicated_workers={
                    wordpress.UPDATE: 4,
                    appinstall.INSTALL: 1,
                    backups.KIND: 1,
                },
                recovery_handlers={
                    backups.KIND: partial(backups.recover, *backup_args),
                    ssl.ISSUE: partial(ssl.recover, recovery_agent, engine),
                    orders.PROVISION: partial(orders.recover, engine),
                    phpmyadmin.INSTALL: partial(
                        phpmyadmin.recover_install, recovery_agent
                    ),
                    phpmyadmin.CHECK: phpmyadmin.run_check,
                    appinstall.INSTALL: partial(
                        appinstall.recover, engine, recovery_agent
                    ),
                },
            )
        )
        mail_worker = asyncio.create_task(
            mailer.supervise_worker(engine, database_path, settings, stop)
        )
        license_worker = asyncio.create_task(licensing.run(stop))
        signup_cleanup = asyncio.create_task(orders.run_signup_cleanup(engine, stop))
        credential_cleanup = asyncio.create_task(run_credential_cleanup(engine, stop))
        app_password_cleanup = asyncio.create_task(
            appinstall.run_password_cleanup(engine, stop)
        )
        phpmyadmin_schedule = asyncio.create_task(phpmyadmin.run_schedule(engine, stop))
        quota_worker = asyncio.create_task(
            database_quota.run(engine, agent, database_path, settings.admin_email, stop)
        )
        backup_schedule = asyncio.create_task(
            backups.run_schedule(engine, agent, licensing, stop)
        )
        backup_remote = asyncio.create_task(backups.run_remote(engine, backup_secret))
        try:
            yield
        finally:
            stop.set()
            backup_remote.cancel()
            # Give the current job time to finish. Cancellation closes the
            # active RPC and leaves the running job for startup reconciliation.
            grace = asyncio.timeout(JOB_SHUTDOWN_GRACE)
            try:
                async with grace:
                    await worker
            except TimeoutError:
                if not grace.expired():
                    raise
            finally:
                await asyncio.gather(backup_remote, return_exceptions=True)
                await asyncio.gather(
                    mail_worker,
                    license_worker,
                    signup_cleanup,
                    credential_cleanup,
                    app_password_cleanup,
                    phpmyadmin_schedule,
                    quota_worker,
                    backup_schedule,
                )

    app = FastAPI(title="Lpanel", lifespan=lifespan)
    app.state.settings = settings
    app.state.agent = agent
    app.state.db = engine
    app.state.license = licensing
    app.state.phpmyadmin_launches = LaunchLimiter()
    app.state.backup_downloads = backups.DownloadLimiter()
    app.include_router(auth.router)
    app.include_router(admin.router)
    app.include_router(client.router)
    app.include_router(public.router)
    app.include_router(phpmyadmin_routes.router)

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
        if path.startswith(
            (
                "/api/auth/",
                "/api/admin/",
                "/api/client/",
                "/api/public/",
                "/api/internal/phpmyadmin/",
            )
        ):
            response.headers["Cache-Control"] = "no-store"
        return response

    app.add_middleware(
        PanelIngress,
        proxy_socket=settings.api_proxy_socket,
        engine=engine,
        maintenance=settings.maintenance,
    )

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
    def health(response: Response) -> dict[str, str]:
        if settings.maintenance:
            response.headers["X-Lpanel-Maintenance"] = "1"
        return {"status": "ok", "version": release_version()}

    return app
