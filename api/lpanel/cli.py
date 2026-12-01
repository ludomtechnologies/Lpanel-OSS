import grp
import json
import os
import pwd
import socket
import sys
from contextlib import ExitStack
from time import monotonic, sleep

import typer
import uvicorn
from alembic.util import CommandError
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from lpanel import db
from lpanel.config import Settings
from lpanel.main import create_app
from lpanel.middleware import PMA_EXCHANGE_SOCKET
from lpanel.services import mailer
from lpanel.services.admin import create_admin

app = typer.Typer(help="Lpanel control panel commands.")
db_app = typer.Typer(help="Manage the panel database.")
admin_app = typer.Typer(help="Manage panel administrators.")
ssl = typer.Typer(help="Manage hosted-site certificates.")
mail_app = typer.Typer(help="Check the panel mail relay.")
app.add_typer(db_app, name="db")
app.add_typer(admin_app, name="admin")
app.add_typer(ssl, name="ssl")
app.add_typer(mail_app, name="mail")


class MailCommandSettings(Settings):
    # Interactive CLI invocations do not get systemd's EnvironmentFile.
    model_config = SettingsConfigDict(
        env_file="/etc/lpanel/lpanel.conf", extra="ignore"
    )


def _prepare_db_access() -> None:
    if os.geteuid() == 0:
        try:
            user = pwd.getpwnam("lpanel")
        except KeyError:
            raise RuntimeError("The lpanel service user is missing.") from None
        if user.pw_uid == 0:
            raise RuntimeError("The lpanel service user must be unprivileged.")
        os.initgroups(user.pw_name, user.pw_gid)
        os.setgid(user.pw_gid)
        os.setuid(user.pw_uid)
    os.umask(0o077)


def _fail(message: str) -> typer.Exit:
    typer.echo(message, err=True)
    return typer.Exit(1)


@app.callback()
def main() -> None:
    """Manage the Lpanel API."""


@app.command()
def serve() -> None:
    """Start the Lpanel API."""
    try:
        _prepare_db_access()
    except (OSError, RuntimeError) as exc:
        raise _fail(f"Could not start the API. {exc}") from None
    settings = Settings()
    host, _, port = settings.api_listen.rpartition(":")
    if not host or not port.isascii() or not port.isdecimal() or int(port) > 65535:
        raise typer.BadParameter("LPANEL_API_LISTEN must be a host and port")
    host = host.removeprefix("[").removesuffix("]")
    application = create_app(settings)
    proxy_path = settings.api_proxy_socket
    if proxy_path is None:
        uvicorn.run(application, host=host, port=int(port), proxy_headers=False)
        return
    if not proxy_path.is_absolute():
        raise typer.BadParameter("LPANEL_API_PROXY_SOCKET must be an absolute path")

    config = uvicorn.Config(application, host=host, port=int(port), proxy_headers=False)
    with ExitStack() as stack:
        tcp = stack.enter_context(config.bind_socket())
        proxy = stack.enter_context(socket.socket(socket.AF_UNIX))
        listeners = [proxy, tcp]
        if os.environ.get("LISTEN_PID") == str(os.getpid()):
            if (os.environ.get("LISTEN_FDS"), os.environ.get("LISTEN_FDNAMES")) != (
                "1",
                "pma-exchange",
            ):
                raise _fail("Unexpected systemd socket descriptors.")
            exchange = stack.enter_context(socket.socket(fileno=3))
            os.set_inheritable(3, False)
            if exchange.getsockname() != PMA_EXCHANGE_SOCKET:
                raise _fail("Unexpected phpMyAdmin exchange socket.")
            listeners.append(exchange)
        # The service owns the runtime directory. Start with an owner-only
        # socket and grant nginx workers access before starting either listener.
        old_umask = os.umask(0o177)
        try:
            proxy.bind(os.fspath(proxy_path))
        finally:
            os.umask(old_umask)
        try:
            os.chown(proxy_path, -1, grp.getgrnam("lpanel-proxy").gr_gid)
            proxy_path.chmod(0o660)
            uvicorn.Server(config).run(sockets=listeners)
        finally:
            proxy_path.unlink(missing_ok=True)


@db_app.command("migrate")
def db_migrate() -> None:
    """Upgrade the panel database to the current release's schema."""
    try:
        _prepare_db_access()
        db.migrate(Settings().db_url)
    except (CommandError, OSError, RuntimeError, SQLAlchemyError, ValueError) as exc:
        raise _fail(f"Database migration failed. {exc}") from None


@db_app.command("current")
def db_current() -> None:
    """Print the database's installed revision."""
    try:
        _prepare_db_access()
        typer.echo(db.current_revision(Settings().db_url))
    except (CommandError, OSError, RuntimeError, SQLAlchemyError, ValueError) as exc:
        raise _fail(f"Could not read the database revision. {exc}") from None


@db_app.command("heads")
def db_heads() -> None:
    """Print the schema revision shipped with this release."""
    try:
        typer.echo(db.head_revision())
    except CommandError as exc:
        raise _fail(str(exc)) from None


@admin_app.command("create")
def admin_create(
    username: str = typer.Option(..., "--username"),
    email: str | None = typer.Option(None, "--email"),
    password_stdin: bool = typer.Option(False, "--password-stdin"),
) -> None:
    """Create an administrator account."""
    if not password_stdin:
        raise typer.BadParameter("Use --password-stdin to provide the password.")
    try:
        _prepare_db_access()
        password = sys.stdin.readline(1026).removesuffix("\n").removesuffix("\r")
        create_admin(Settings().db_url, username, email, password)
    except IntegrityError:
        raise _fail("An account already uses that username or email address.") from None
    except (OSError, RuntimeError, SQLAlchemyError, ValueError) as exc:
        raise _fail(f"Could not create the administrator. {exc}") from None
    typer.echo("Administrator created.")


@mail_app.command("test")
def mail_test(to: str = typer.Option(..., "--to")) -> None:
    """Send a diagnostic message through the configured SMTP relay."""
    uid = os.geteuid()
    if uid != 0:
        try:
            username = pwd.getpwuid(uid).pw_name
        except KeyError:
            username = None
        if username != "lpanel":
            raise _fail("Run this command as root or the lpanel service user.")
    try:
        settings = MailCommandSettings()
    except (OSError, ValueError):
        raise _fail("Could not load the panel configuration.") from None
    try:
        mailer.send_test(settings, to)
    except mailer.MailError as exc:
        raise _fail(f"Test email failed. {exc}") from None
    typer.echo("Test email accepted by the SMTP relay.")


@app.command()
def doctor() -> None:
    """Check the panel database revision and local agent socket."""
    settings = Settings()
    healthy = True
    try:
        _prepare_db_access()
        current = db.current_revision(settings.db_url)
        head = db.head_revision()
        if current != head:
            healthy = False
            typer.echo(
                f"Database needs migration (installed {current}, expected {head})."
            )
        else:
            typer.echo(f"Database OK (revision {current}).")
    except (CommandError, OSError, RuntimeError, SQLAlchemyError, ValueError) as exc:
        healthy = False
        typer.echo(f"Database check failed. {exc}")

    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as agent:
            agent.settimeout(1)
            agent.connect(os.fspath(settings.agent_socket))
        typer.echo("Agent socket OK.")
    except OSError as exc:
        healthy = False
        typer.echo(f"Agent socket check failed. {exc}")
    if not healthy:
        raise typer.Exit(1)


class _RenewalSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="LPANEL_")

    agent_socket: str = "/run/lpanel/agent.sock"


@ssl.command()
def renew() -> None:
    """Renew hosted-site certificates due within 30 days."""
    request_id = "ssl-renew"
    request = {"id": request_id, "op": "ssl.renew_due", "params": {}}
    socket_path = _RenewalSettings().agent_socket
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
