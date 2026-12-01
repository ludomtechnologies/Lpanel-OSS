import grp
import os
import pwd
import socket
import sys

import typer
import uvicorn
from alembic.util import CommandError
from pydantic_settings import SettingsConfigDict
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from lpanel import db
from lpanel.config import Settings
from lpanel.main import create_app
from lpanel.services import mailer
from lpanel.services.admin import create_admin

app = typer.Typer(help="Lpanel control panel commands.")
db_app = typer.Typer(help="Manage the panel database.")
admin_app = typer.Typer(help="Manage panel administrators.")
mail_app = typer.Typer(help="Check the panel mail relay.")
app.add_typer(db_app, name="db")
app.add_typer(admin_app, name="admin")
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
    with config.bind_socket() as tcp, socket.socket(socket.AF_UNIX) as proxy:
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
            uvicorn.Server(config).run(sockets=[proxy, tcp])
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
