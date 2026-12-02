"""Adapt the pre-maintenance panel API while a legacy release is selected."""

import os
from contextlib import asynccontextmanager, nullcontext

try:
    import uvicorn
    from starlette.responses import JSONResponse, Response

    from lpanel import main

    if not os.environ.get("LPANEL_API_PROXY_SOCKET"):
        raise RuntimeError("The legacy panel API requires its nginx proxy socket")

    # Older installed panels bind TCP before starting the Unix listener.
    original_run = uvicorn.Server.run

    def unix_only(server, sockets=None):
        listeners = [listener for listener in (sockets or []) if listener is not None]
        if not listeners:
            raise RuntimeError("The legacy panel API did not configure its proxy socket")
        return original_run(server, sockets=listeners)

    uvicorn.Config.bind_socket = lambda _: nullcontext()
    uvicorn.Server.run = unix_only

    from lpanel.routers.dependencies import Client

    maintenance_enabled = os.environ.get("LPANEL_MAINTENANCE") == "1"
    original_create_app = main.create_app
    if maintenance_enabled:
        original_engine = main.create_db_engine
        main.create_db_engine = lambda url: original_engine(url, mode="ro")

    @asynccontextmanager
    async def without_workers(_app):
        yield

    def legacy_app(*args, **kwargs):
        app = original_create_app(*args, **kwargs)

        @app.get("/api/client/phpmyadmin-auth", include_in_schema=False)
        def phpmyadmin_auth(user: Client):
            return Response(status_code=204, headers={"X-Lpanel-Client": str(user.id)})

        if not maintenance_enabled:
            return app
        app.router.lifespan_context = without_workers

        @app.middleware("http")
        async def maintenance(request, call_next):
            if request.method not in {"GET", "HEAD", "OPTIONS"}:
                return JSONResponse(
                    {"detail": "Panel maintenance in progress."},
                    status_code=503,
                    headers={"Cache-Control": "no-store"},
                )
            response = await call_next(request)
            if request.url.path == "/api/health":
                response.headers["X-Lpanel-Maintenance"] = "1"
            return response

        return app

    main.create_app = legacy_app
except BaseException as error:
    # Python normally continues startup when sitecustomize raises.
    os.write(2, f"Lpanel legacy API compatibility failed: {error}\n".encode())
    os._exit(1)
