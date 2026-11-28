import typer
import uvicorn
from pydantic_settings import BaseSettings, SettingsConfigDict

from lpanel.main import create_app


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="LPANEL_")

    api_listen: str = "127.0.0.1:8090"


app = typer.Typer(help="Lpanel control panel commands.")


@app.callback()
def main() -> None:
    """Manage the Lpanel API."""


@app.command()
def serve() -> None:
    """Start the Lpanel API."""
    host, _, port = Settings().api_listen.rpartition(":")
    if not host or not port.isascii() or not port.isdecimal() or int(port) > 65535:
        raise typer.BadParameter("LPANEL_API_LISTEN must be a host and port")
    uvicorn.run(
        create_app(), host=host.removeprefix("[").removesuffix("]"), port=int(port)
    )
