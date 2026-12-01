import grp
import json
import os
import pwd
import socket
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from time import monotonic, sleep
from typing import Annotated, cast

import typer
import uvicorn
from alembic.util import CommandError
from pydantic_settings import (
    BaseSettings,
    PydanticBaseSettingsSource,
    SettingsConfigDict,
)
from sqlalchemy import Engine
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from lpanel import db
from lpanel.agent import AgentClient
from lpanel.config import Settings
from lpanel.license.service import LicenseService
from lpanel.main import create_app
from lpanel.services import admin, mailer, orders
from lpanel.services import doctor as diagnostics
from lpanel.services.admin import create_admin

app = typer.Typer(help="Lpanel control panel commands.")
db_app = typer.Typer(help="Manage the panel database.")
admin_app = typer.Typer(help="Manage panel administrators.")
ssl = typer.Typer(help="Manage hosted-site certificates.")
mail_app = typer.Typer(help="Check the panel mail relay.")
user_app = typer.Typer(help="Manage panel users.")
order_app = typer.Typer(help="Review and decide hosting orders.")
app.add_typer(db_app, name="db")
app.add_typer(admin_app, name="admin")
app.add_typer(ssl, name="ssl")
app.add_typer(mail_app, name="mail")
app.add_typer(user_app, name="user")
app.add_typer(order_app, name="order")


class CommandSettings(Settings):
    # Interactive CLI invocations do not get systemd's EnvironmentFile.
    model_config = SettingsConfigDict(
        env_file=("/etc/lpanel/lpanel.conf", "/etc/lpanel/secrets.env"), extra="ignore"
    )

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        # Systemd applies EnvironmentFile values over the inherited environment.
        return init_settings, dotenv_settings, env_settings, file_secret_settings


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


def _read_command_settings() -> Settings:
    try:
        return CommandSettings()
    except (OSError, ValueError):
        raise ValueError("Could not load the panel configuration.") from None


@contextmanager
def _command_session(
    *,
    read_only: bool = False,
) -> Iterator[tuple[Settings, Session]]:
    _prepare_db_access()
    settings = _read_command_settings()
    engine = db.create_db_engine(settings.db_url, mode="ro" if read_only else "rw")
    with Session(engine, expire_on_commit=False) as session:
        yield settings, session


RecordId = Annotated[int, typer.Argument(min=1, max=2**53 - 1)]
OrderRevision = Annotated[
    int, typer.Option(min=1, max=2**53 - 1, help="Revision shown by order list.")
]
_ORDER_ERRORS = (
    OSError,
    RuntimeError,
    SQLAlchemyError,
    ValueError,
    orders.OrderConflict,
    orders.OrderNotFound,
)


def _check_admin_note(note: str | None) -> str | None:
    if note is not None and len(note) > 4096:
        raise typer.BadParameter("An admin note can contain up to 4096 characters.")
    return note


AdminNote = Annotated[str | None, typer.Option(callback=_check_admin_note)]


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


@user_app.command("list")
def user_list() -> None:
    """List panel users and their IDs and status as JSON lines."""
    try:
        with _command_session(read_only=True) as (_, session):
            for user in admin.list_users(session):
                typer.echo(
                    json.dumps(
                        {
                            "id": user.id,
                            "username": user.username,
                            "email": user.email,
                            "name": user.name,
                            "role": user.role,
                            "status": user.status,
                        }
                    )
                )
    except (OSError, RuntimeError, SQLAlchemyError, ValueError) as exc:
        raise _fail(f"Could not list users. {exc}") from None


@user_app.command("disable")
def user_disable(user_id: RecordId) -> None:
    """Disable a panel user and revoke their login sessions."""
    try:
        with _command_session() as (_, session):
            admin.disable_user(session, user_id)
    except (OSError, RuntimeError, SQLAlchemyError, ValueError) as exc:
        raise _fail(f"Could not disable user. {exc}") from None
    typer.echo(f"User {user_id} disabled.")


@order_app.command("list")
def order_list() -> None:
    """List orders and the revisions to use for decisions as JSON lines."""
    try:
        with _command_session(read_only=True) as (_, session):
            for order in orders.list_orders(session):
                typer.echo(
                    json.dumps(
                        {
                            "id": order.id,
                            "user_id": order.user_id,
                            "primary_domain": order.primary_domain,
                            "plan_snapshot": order.plan_snapshot,
                            "revision": order.revision,
                            "status": order.status,
                            "confirmed_at": (
                                order.confirmed_at.isoformat()
                                if order.confirmed_at
                                else None
                            ),
                            "admin_note": order.admin_note,
                            "provision_error": order.provision_error,
                        }
                    )
                )
    except (OSError, RuntimeError, SQLAlchemyError, ValueError) as exc:
        raise _fail(f"Could not list orders. {exc}") from None


@order_app.command("approve")
def order_approve(
    order_id: RecordId, revision: OrderRevision, admin_note: AdminNote = None
) -> None:
    """Approve a reviewed order and queue its provisioning job."""
    try:
        with _command_session() as (settings, session):
            license_status = LicenseService(
                settings,
                cast(Engine, session.get_bind()),
                AgentClient(settings.agent_socket),
            ).status()
            if license_status.state == "restricted":
                raise ValueError(
                    f"License restriction prevents approval. {license_status.message}"
                )
            job = orders.approve(session, order_id, revision, admin_note, None, None)
    except _ORDER_ERRORS as exc:
        raise _fail(f"Could not approve order. {exc}") from None
    typer.echo(f"Order {order_id} approved. Provisioning job {job.id} queued.")


@order_app.command("reject")
def order_reject(
    order_id: RecordId, revision: OrderRevision, admin_note: AdminNote = None
) -> None:
    """Reject a reviewed order and queue a notification for the client."""
    try:
        with _command_session() as (_, session):
            orders.reject(session, order_id, revision, admin_note, None, None)
    except _ORDER_ERRORS as exc:
        raise _fail(f"Could not reject order. {exc}") from None
    typer.echo(f"Order {order_id} rejected.")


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
        settings = _read_command_settings()
    except ValueError as exc:
        raise _fail(str(exc)) from None
    try:
        mailer.send_test(settings, to)
    except mailer.MailError as exc:
        raise _fail(f"Test email failed. {exc}") from None
    typer.echo("Test email accepted by the SMTP relay.")


@app.command()
def doctor() -> None:
    """Report panel health and exit with an error if any check fails."""
    try:
        settings = _read_command_settings()
    except ValueError as exc:
        raise _fail(str(exc)) from None

    healthy = True
    for name, passed, detail in diagnostics.checks(settings):
        outcome = "OK" if passed else "check failed"
        typer.echo(f"{name} {outcome}. {detail}")
        healthy &= passed

    # nginx -t can require root to read TLS keys. Drop privileges after the
    # system checks and before opening the SQLite database.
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

    if not healthy:
        raise typer.Exit(1)


class _RenewalSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="LPANEL_")

    agent_socket: str = "/run/lpanel/agent.sock"


SSL_RENEW_REPLY_TIMEOUT_SECONDS = 6 * 60 * 60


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
            client.settimeout(SSL_RENEW_REPLY_TIMEOUT_SECONDS)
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
