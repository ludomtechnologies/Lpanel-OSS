import sys
from pathlib import Path

from fastapi import FastAPI


def create_app() -> FastAPI:
    app = FastAPI(title="Lpanel")

    @app.get("/api/health")
    def health() -> dict[str, str]:
        version_file = Path(sys.prefix).parent / "VERSION"
        try:
            version = version_file.read_text(encoding="utf-8").removesuffix("\n")
        except FileNotFoundError:
            version = "dev"
        return {"status": "ok", "version": version}

    return app
