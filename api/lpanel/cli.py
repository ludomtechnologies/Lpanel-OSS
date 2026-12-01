import json
import socket
from time import monotonic, sleep

import typer
import uvicorn
from pydantic_settings import BaseSettings, SettingsConfigDict

from lpanel.main import create_app


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="LPANEL_")

    api_listen: str = "127.0.0.1:8090"
    agent_socket: str = "/run/lpanel/agent.sock"


app = typer.Typer(help="Lpanel control panel commands.")
ssl = typer.Typer(help="Manage hosted-site certificates.")
app.add_typer(ssl, name="ssl")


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


@ssl.command()
def renew() -> None:
    """Renew hosted-site certificates due within 30 days."""
    request_id = "ssl-renew"
    request = {"id": request_id, "op": "ssl.renew_due", "params": {}}
    socket_path = Settings().agent_socket
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(30)
            deadline = monotonic() + 30
            while True:
                try:
                    client.connect(socket_path)
                    break
                except (FileNotFoundError, ConnectionRefusedError):
                    # systemd can start this command before the agent binds its socket.
                    if monotonic() >= deadline:
                        raise
                    sleep(0.25)
            client.sendall(json.dumps(request).encode() + b"\n")
            # The agent bounds each order independently and replies after the batch.
            client.settimeout(None)
            with client.makefile("rb") as stream:
                line = stream.readline()
            if not line.endswith(b"\n"):
                raise ValueError("incomplete agent response")
            reply: object = json.loads(line)
    except (OSError, ValueError) as error:
        typer.echo(f"Certificate renewal failed: {error}", err=True)
        raise typer.Exit(1) from error

    if isinstance(reply, dict) and reply.get("id") == request_id:
        if reply.get("ok") is False and isinstance(
            agent_error := reply.get("error"), dict
        ):
            typer.echo(
                f"Certificate renewal failed: {agent_error.get('message')}", err=True
            )
            raise typer.Exit(1)
        if reply.get("ok") is True and isinstance(result := reply.get("result"), dict):
            results = result.get("results")
            if isinstance(results, list) and all(
                isinstance(item, dict) and item.get("status") in ("renewed", "failed")
                for item in results
            ):
                typer.echo(json.dumps(result))
                if any(item["status"] == "failed" for item in results):
                    raise typer.Exit(1)
                return
    typer.echo("Certificate renewal failed: invalid agent response", err=True)
    raise typer.Exit(1)
