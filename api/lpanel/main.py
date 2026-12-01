import sys
from pathlib import Path

from fastapi import FastAPI

from lpanel.config import Settings


def create_app(settings: Settings | None = None) -> FastAPI:
    app = FastAPI(title="Lpanel")
    app.state.settings = Settings() if settings is None else settings

    @app.get("/api/health")
    def health() -> dict[str, str]:
        version_file = Path(sys.prefix).parent / "VERSION"
        try:
            version = version_file.read_text(encoding="utf-8").removesuffix("\n")
        except FileNotFoundError:
            version = "dev"
        return {"status": "ok", "version": version}

    return app
