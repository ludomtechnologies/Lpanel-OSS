import asyncio
from collections.abc import AsyncIterator, Mapping
from contextlib import asynccontextmanager
from functools import partial

from fastapi import Depends, FastAPI, Request, Response
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from lpanel.agent import AgentClient, AgentError
from lpanel.config import Settings
from lpanel.db import create_db_engine, db_path
from lpanel.license import release_version
from lpanel.license.service import LicenseRestricted, LicenseService
from lpanel.middleware import PanelApiHeaders, PanelIngress
from lpanel.models import Job
from lpanel.routers import (
    admin,
    api_keys,
    auth,
    billing,
    client,
    nodes,
    page_cache,
    public,
    resellers,
    two_factor,
    webdav,
)
from lpanel.routers import phpmyadmin as phpmyadmin_routes
from lpanel.routers.client.git_repositories import transport_router as git_transport
from lpanel.routers.dependencies import (
    LicenseRestrictionResponse,
    require_admin,
    require_client,
)
from lpanel.routers.guard import GuardRequestLimits
from lpanel.services import (
    app_store,
    appinstall,
    backups,
    billing_worker,
    client_budgets,
    cpanel_imports,
    database_quota,
    dns,
    dns_cluster,
    dns_setup,
    ftp,
    git_repositories,
    guard,
    images,
    login_events,
    mail,
    mail_dns,
    mail_lists,
    mail_spam,
    mail_submission,
    mailer,
    node_health,
    notification_worker,
    orders,
    php_versions,
    phpmyadmin,
    postgresql,
    runtime_jobs,
    site_copy,
    ssh,
    ssl,
    system,
    waf,
    webmail,
    wordpress,
)
from lpanel.services import (
    page_cache as page_cache_service,
)
from lpanel.services.api_keys import SourceLimiter
from lpanel.services.auth import run_credential_cleanup
from lpanel.services.jobs import JobHandler, JobOutcome, run_db_operation, run_worker
from lpanel.services.monitoring import metrics, uptime
from lpanel.services.nodes import JoinAdmission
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
    node_joins = JoinAdmission()
    wordpress_job = partial(wordpress.run_job, engine, agent)
    waf_enable_job = partial(waf.run_enable, agent)
    guard_scan = partial(guard.run_scan, engine, agent)
    backup_secret = settings.secret_key.get_secret_value()
    backup_args = (
        engine,
        agent,
        database_path,
        backup_secret,
        licensing,
    )

    async def cpanel_preview(job: Job) -> JobOutcome:
        return await run_db_operation(
            cpanel_imports.preview_job, engine, agent, settings, job
        )

    async def cpanel_import(job: Job) -> JobOutcome:
        return await run_db_operation(
            cpanel_imports.import_job,
            engine,
            agent,
            settings,
            database_path,
            licensing,
            job,
        )

    handlers: dict[str, JobHandler] = {
        cpanel_imports.PREVIEW: cpanel_preview,
        cpanel_imports.IMPORT: cpanel_import,
        backups.KIND: partial(backups.run_job, *backup_args),
        site_copy.KIND: partial(site_copy.run_job, engine, agent, licensing),
        ssl.ISSUE: partial(ssl.issue, agent, engine),
        orders.PROVISION: partial(
            orders.provision, agent, engine, database_path, settings, licensing
        ),
        phpmyadmin.INSTALL: partial(phpmyadmin.run_install, agent, engine),
        phpmyadmin.CHECK: phpmyadmin.run_check,
        ssh.ENABLE: partial(ssh.enable_component, agent),
        php_versions.MANAGE: partial(
            php_versions.run_job, agent, engine, database_path
        ),
        postgresql.ENABLE: partial(postgresql.run_job, agent, licensing),
        waf.ENABLE: waf_enable_job,
        mail.APPLY: partial(mail.apply, engine, agent, licensing.require_active),
        mail_spam.CONFIGURE: partial(mail_spam.configure_spam, agent),
        wordpress.UPDATE: wordpress_job,
        wordpress.SET_SCHEDULE: wordpress_job,
        wordpress.MANAGE: partial(
            wordpress.run_job,
            engine,
            agent,
            require_active_license=licensing.require_active,
        ),
        guard.SCAN: guard_scan,
        images.KIND: partial(images.run_job, engine, agent, database_path),
        system.NGINX_RESTART: partial(system.run_service_control, agent, engine),
        system.NGINX_STOP: partial(system.run_service_control, agent, engine),
        system.SERVICE_CONTROL: partial(system.run_service_control, agent, engine),
        ftp.CONFIGURE: partial(ftp.run_job, agent),
        webmail.CONFIGURE: partial(webmail.run_job, agent, engine, settings),
        dns_setup.KIND: partial(dns_setup.run_job, engine, agent),
        app_store.KIND: partial(app_store.run_job, agent),
        runtime_jobs.INSTALL: partial(runtime_jobs.install, engine, agent),
        runtime_jobs.BUILD: partial(runtime_jobs.build, engine, agent, database_path),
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
        if database_path.is_file():
            await node_joins.load(engine)
        stop = asyncio.Event()
        worker = asyncio.create_task(
            run_worker(
                engine,
                database_path,
                handlers,
                stop,
                dedicated_workers={
                    wordpress.UPDATE: 4,
                    wordpress.MANAGE: 2,
                    appinstall.INSTALL: 1,
                    phpmyadmin.CHECK: 1,
                    site_copy.KIND: 1,
                    php_versions.MANAGE: 1,
                    dns_setup.KIND: 1,
                    app_store.KIND: 1,
                    runtime_jobs.INSTALL: 1,
                    runtime_jobs.BUILD: 4,
                    ftp.CONFIGURE: 1,
                    webmail.CONFIGURE: 1,
                    postgresql.ENABLE: 1,
                    waf.ENABLE: 1,
                    ssh.ENABLE: 1,
                    guard.SCAN: 1,
                    images.KIND: 2,
                    mail.APPLY: 1,
                    mail_spam.CONFIGURE: 1,
                    backups.KIND: 1,
                    cpanel_imports.PREVIEW: 1,
                    cpanel_imports.IMPORT: 1,
                    system.NGINX_RESTART: 1,
                    system.NGINX_STOP: 1,
                    system.SERVICE_CONTROL: 1,
                },
                recovery_handlers={
                    app_store.KIND: partial(app_store.run_job, recovery_agent),
                    cpanel_imports.PREVIEW: cpanel_preview,
                    cpanel_imports.IMPORT: cpanel_import,
                    dns_setup.KIND: partial(dns_setup.run_job, engine, agent),
                    runtime_jobs.BUILD: partial(
                        runtime_jobs.build, engine, agent, database_path, recover=True
                    ),
                    system.NGINX_STOP: partial(
                        system.reconcile_service_control, recovery_agent
                    ),
                    system.NGINX_RESTART: partial(
                        system.reconcile_service_control, recovery_agent
                    ),
                    system.SERVICE_CONTROL: partial(
                        system.reconcile_service_control, recovery_agent
                    ),
                    ftp.CONFIGURE: partial(ftp.run_job, agent),
                    webmail.CONFIGURE: partial(
                        webmail.recover_job, agent, engine, settings
                    ),
                    waf.ENABLE: waf_enable_job,
                    backups.KIND: partial(backups.recover, *backup_args),
                    site_copy.KIND: partial(site_copy.recover, engine, recovery_agent),
                    ssl.ISSUE: partial(ssl.recover, recovery_agent, engine),
                    orders.PROVISION: partial(orders.recover, engine, settings),
                    phpmyadmin.INSTALL: partial(
                        phpmyadmin.recover_install, recovery_agent
                    ),
                    phpmyadmin.CHECK: phpmyadmin.run_check,
                    guard.SCAN: partial(guard.resume_scan, engine, agent),
                    mail.APPLY: partial(mail.recover, engine, agent),
                    mail_spam.CONFIGURE: partial(mail_spam.recover, recovery_agent),
                    appinstall.INSTALL: partial(
                        appinstall.recover, engine, recovery_agent
                    ),
                    wordpress.MANAGE: partial(
                        wordpress.recover, engine, recovery_agent
                    ),
                },
            )
        )
        mail_worker = asyncio.create_task(
            mailer.supervise_worker(engine, database_path, settings, stop)
        )
        notification_delivery = asyncio.create_task(
            notification_worker.run(engine, settings, stop)
        )
        license_worker = asyncio.create_task(licensing.run(stop))
        signup_cleanup = asyncio.create_task(orders.run_signup_cleanup(engine, stop))
        billing_jobs = asyncio.create_task(
            billing_worker.run(engine, settings, agent, database_path, licensing, stop)
        )
        mail_list_cleanup = asyncio.create_task(mail_lists.run_cleanup(engine, stop))
        submission_worker = asyncio.create_task(
            mail_submission.run(engine, recovery_agent, stop)
        )
        mail_dns_worker = asyncio.create_task(
            mail_dns.run(
                engine, recovery_agent, settings, stop, licensing.require_active
            )
        )
        credential_cleanup = asyncio.create_task(run_credential_cleanup(engine, stop))
        login_event_worker = asyncio.create_task(
            login_events.run(engine, recovery_agent, stop)
        )
        app_password_cleanup = asyncio.create_task(
            appinstall.run_password_cleanup(engine, stop)
        )
        phpmyadmin_schedule = asyncio.create_task(phpmyadmin.run_schedule(engine, stop))
        wordpress_schedule = asyncio.create_task(wordpress.run_schedule(engine, stop))
        quota_worker = asyncio.create_task(
            database_quota.run(engine, agent, database_path, settings.admin_email, stop)
        )
        node_worker = asyncio.create_task(node_health.run(engine, settings, stop))
        dns_worker = asyncio.create_task(dns.run(engine, agent, settings, stop))
        dns_replication = asyncio.create_task(
            dns_cluster.run(engine, agent, settings, stop)
        )
        git_recovery = asyncio.create_task(
            git_repositories.run_deployment_recovery(
                engine, recovery_agent, database_path, stop
            )
        )
        guard_schedule = asyncio.create_task(guard.run_schedule(engine, agent, stop))
        guard_uploads = asyncio.create_task(guard.run_uploads(engine, agent, stop))
        guard_audits = asyncio.create_task(
            guard.run_quarantine_audits(engine, agent, stop)
        )
        guard_upload_alerts = asyncio.create_task(
            guard.run_upload_alerts(engine, agent, stop)
        )
        metrics_worker = asyncio.create_task(
            metrics.run(engine, recovery_agent, settings, stop)
        )
        uptime_worker = asyncio.create_task(uptime.run(engine, recovery_agent, stop))
        cache_capacity = asyncio.create_task(
            page_cache_service.maintain_capacity(engine, agent, database_path, stop)
        )
        backup_schedule = asyncio.create_task(
            backups.run_schedule(engine, agent, licensing, stop)
        )
        backup_remote = asyncio.create_task(
            backups.run_remote(engine, database_path, backup_secret)
        )
        try:
            async with ssl.renewal_listener(settings.ssl_renew_socket, engine, agent):
                yield
        finally:
            stop.set()
            dns_worker.cancel()
            dns_replication.cancel()
            await asyncio.gather(dns_worker, dns_replication, return_exceptions=True)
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
                submission_worker.cancel()
                mail_dns_worker.cancel()
                guard_schedule.cancel()
                login_event_worker.cancel()
                guard_uploads.cancel()
                guard_audits.cancel()
                guard_upload_alerts.cancel()
                billing_jobs.cancel()
                await asyncio.gather(backup_remote, return_exceptions=True)
                await asyncio.gather(
                    mail_worker,
                    notification_delivery,
                    license_worker,
                    signup_cleanup,
                    mail_list_cleanup,
                    credential_cleanup,
                    app_password_cleanup,
                    phpmyadmin_schedule,
                    wordpress_schedule,
                    quota_worker,
                    node_worker,
                    git_recovery,
                    metrics_worker,
                    uptime_worker,
                    cache_capacity,
                    backup_schedule,
                )
                await asyncio.gather(
                    submission_worker,
                    mail_dns_worker,
                    guard_schedule,
                    guard_uploads,
                    guard_audits,
                    guard_upload_alerts,
                    login_event_worker,
                    billing_jobs,
                    return_exceptions=True,
                )

    app = FastAPI(title="LUDOM PANEL", lifespan=lifespan)
    app.state.settings = settings
    app.state.agent = agent
    app.state.db = engine
    app.state.license = licensing
    app.state.node_joins = node_joins
    app.state.phpmyadmin_launches = LaunchLimiter()
    app.state.guard_request_limits = GuardRequestLimits()
    app.state.wordpress_reads = client_budgets.ReadBudget()
    app.state.billing_requests = client_budgets.ReadBudget("billing")
    app.state.backup_downloads = backups.DownloadLimiter()
    app.state.api_key_sources = {"admin": SourceLimiter(), "client": SourceLimiter()}
    app.include_router(page_cache.local_router)
    app.include_router(
        page_cache.admin_router,
        prefix="/api/admin",
        tags=["admin"],
        dependencies=[Depends(require_admin)],
    )
    app.include_router(page_cache.client_router, prefix="/api/client", tags=["client"])
    app.include_router(auth.router)
    app.include_router(two_factor.router)
    app.include_router(api_keys.router)
    app.include_router(admin.router)
    app.include_router(admin.versioned_router)
    app.include_router(resellers.router)
    app.include_router(client.router)
    app.include_router(
        billing.admin_router,
        prefix="/api/admin",
        tags=["admin"],
        dependencies=[Depends(require_admin)],
    )
    app.include_router(
        billing.client_router,
        prefix="/api/client",
        tags=["client"],
        dependencies=[Depends(require_client)],
    )
    app.include_router(billing.webhook_router)
    app.include_router(git_transport)
    app.include_router(public.router)
    app.include_router(nodes.router)
    app.include_router(phpmyadmin_routes.router)
    app.include_router(webdav.router)

    app.add_middleware(PanelApiHeaders, admin_domain=settings.admin_domain)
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
        request: Request, error: RequestValidationError
    ) -> JSONResponse:
        if request.url.path.rstrip("/") in {
            "/api/v1/admin/mail/relay",
            "/api/v1/admin/license/replace",
        }:
            return JSONResponse(
                {
                    "code": "validation_error",
                    "message": "Invalid configuration request.",
                },
                status_code=422,
            )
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
