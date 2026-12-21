import asyncio
import grp
import json
import os
import pwd
import socket
import stat
import sys
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path
from time import monotonic, sleep
from typing import Annotated

import typer
import uvicorn
from alembic.util import CommandError
from pydantic import SecretStr, ValidationError
from pydantic_settings import (
    BaseSettings,
    EnvSettingsSource,
    PydanticBaseSettingsSource,
)
from sqlalchemy.engine import Engine
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from lpanel import db
from lpanel.agent import AgentClient, AgentError
from lpanel.config import Settings
from lpanel.environment import read_environment_file
from lpanel.license.service import (
    REPLACEMENT_MESSAGES,
    LicenseRestricted,
    LicenseService,
    replacement_refusal,
)
from lpanel.main import create_app
from lpanel.middleware import PMA_EXCHANGE_SOCKET
from lpanel.models import Job
from lpanel.services import (
    accounts,
    admin,
    databases,
    dns,
    dns_setup,
    mail,
    mail_relay,
    mailer,
    orders,
    plans,
    sites,
    ssh,
    ssl,
    system,
    terminal,
    two_factor,
)
from lpanel.services import doctor as diagnostics
from lpanel.services.admin import create_admin, reset_password
from lpanel.services.hosted_config import HostedConfigConflict

app = typer.Typer(
    help="LUDOM PANEL control panel commands.", pretty_exceptions_show_locals=False
)
dns_app = typer.Typer(help="Manage authoritative DNS.")
db_app = typer.Typer(help="Manage panel schema and hosted databases.")
admin_app = typer.Typer(help="Manage panel administrators.")
plan_app = typer.Typer(help="Manage hosting plans.")
account_app = typer.Typer(help="Manage hosting accounts.")
site_app = typer.Typer(help="Manage hosted sites.")
ssl_app = typer.Typer(help="Manage hosted-site certificates.")
mail_app = typer.Typer(help="Manage hosted mail and panel email delivery.")
relay_app = typer.Typer(help="Manage Postfix outbound relay settings.")
mail_app.add_typer(relay_app, name="relay")
user_app = typer.Typer(help="Manage panel users.")
order_app = typer.Typer(help="Review and decide hosting orders.")
license_app = typer.Typer(help="Manage the panel license.")
app.add_typer(db_app, name="db")
app.add_typer(dns_app, name="dns")
app.add_typer(admin_app, name="admin")
app.add_typer(plan_app, name="plan")
app.add_typer(account_app, name="account")
app.add_typer(site_app, name="site")
app.add_typer(ssl_app, name="ssl")
app.add_typer(mail_app, name="mail")
app.add_typer(user_app, name="user")
app.add_typer(order_app, name="order")
app.add_typer(license_app, name="license")

ResourceId = Annotated[int, typer.Argument(min=1, max=2**63 - 1)]
ReferenceId = Annotated[int, typer.Option(min=1, max=2**63 - 1)]
_PANEL_CONFIG_DIR = Path("/etc/lpanel")


class ProvisioningSettings(Settings):
    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        try:
            _PANEL_CONFIG_DIR.lstat()
        except FileNotFoundError:
            return (init_settings, env_settings)

        # Follow the API unit's EnvironmentFile order. An interactive shell
        # must not override the installed panel's database or agent socket.
        installed = read_environment_file(_PANEL_CONFIG_DIR / "lpanel.conf")
        installed.update(read_environment_file(_PANEL_CONFIG_DIR / "secrets.env"))
        variables: dict[str, str] = {}
        for key, value in installed.items():
            name = key.lower()
            if name.startswith("lpanel_"):
                if name in variables:
                    raise ValueError("Ambiguous panel setting name")
                variables[name] = value
        if "lpanel_db_url" in variables:
            db.db_path(variables["lpanel_db_url"], require_absolute=True)

        source = EnvSettingsSource(settings_cls)
        source.env_vars = variables
        return (init_settings, source)


@dataclass(frozen=True)
class _Panel:
    settings: Settings
    session: Session
    agent: AgentClient
    database_path: Path
    engine: Engine


def _service_user() -> pwd.struct_passwd:
    try:
        user = pwd.getpwnam("lpanel")
    except KeyError:
        raise RuntimeError("The lpanel service user is missing.") from None
    if user.pw_uid == 0:
        raise RuntimeError("The lpanel service user must be unprivileged.")
    return user


def _prepare_db_access() -> None:
    if os.geteuid() == 0:
        user = _service_user()
        os.initgroups(user.pw_name, user.pw_gid)
        os.setgid(user.pw_gid)
        os.setuid(user.pw_uid)
    os.umask(0o077)


def _fail(message: str) -> typer.Exit:
    typer.echo(message, err=True)
    return typer.Exit(1)


def _read_command_settings() -> Settings:
    try:
        return ProvisioningSettings()
    except (OSError, SQLAlchemyError, ValueError):
        raise ValueError("Could not load the panel configuration.") from None


@app.command("ssh-authorized-key", hidden=True)
def ssh_authorized_key(username: str, fingerprint: str) -> None:
    with _panel_session(read_only=True) as panel:
        key = ssh.authorized_key(panel.session, username, fingerprint)
        if key is not None:
            typer.echo(key)


@app.command("php-cli-policy", hidden=True)
def php_cli_policy(username: str) -> None:
    from lpanel.services import php_policy

    with _panel_session(read_only=True) as panel:
        typer.echo(php_policy.cli_policy(panel.session, username).model_dump_json())


@contextmanager
def _panel_session(
    *, creating: bool = False, read_only: bool = False
) -> Iterator[_Panel]:
    try:
        _prepare_db_access()
        settings = _read_command_settings()
        engine = db.create_db_engine(settings.db_url, mode="ro" if read_only else "rw")
        agent = AgentClient(settings.agent_socket)
        if creating:
            LicenseService(settings, engine, agent).require_active()
        with Session(engine, expire_on_commit=False) as session:
            yield _Panel(settings, session, agent, db.db_path(settings.db_url), engine)
    except LicenseRestricted as exc:
        raise _fail(f"license_restricted: {exc}") from None
    except ValidationError as exc:
        for error in exc.errors(include_input=False):
            field = ".".join(map(str, error["loc"]))
            typer.echo(f"{field}: {error['msg']}", err=True)
        raise typer.Exit(1) from None
    except HostedConfigConflict as exc:
        raise _fail(str(exc)) from None
    except AgentError as exc:
        raise _fail(
            f"The agent could not complete the operation ({exc.code})."
        ) from None
    except SQLAlchemyError:
        raise _fail("The panel database operation failed.") from None
    except (
        OSError,
        RuntimeError,
        ValueError,
        accounts.AccountNotFound,
        accounts.AccountConflict,
        accounts.AccountValidationError,
        sites.SiteNotFound,
        sites.SiteConflict,
        sites.SiteValidationError,
        databases.DatabaseNotFound,
        databases.DatabaseConflict,
        databases.DatabaseValidationError,
        orders.OrderConflict,
        orders.OrderNotFound,
        plans.PlanConflict,
    ) as exc:
        raise _fail(str(exc)) from None


def _read_admin_password(password_stdin: bool) -> str:
    if not password_stdin:
        raise typer.BadParameter("Use --password-stdin to provide the password.")
    return sys.stdin.readline(1026).removesuffix("\n").removesuffix("\r")


RecordId = Annotated[int, typer.Argument(min=1, max=2**53 - 1)]
OrderRevision = Annotated[
    int, typer.Option(min=1, max=2**53 - 1, help="Revision shown by order list.")
]


def _check_admin_note(note: str | None) -> str | None:
    if note is not None and len(note) > 4096:
        raise typer.BadParameter("An admin note can contain up to 4096 characters.")
    return note


AdminNote = Annotated[str | None, typer.Option(callback=_check_admin_note)]


@app.callback()
def main() -> None:
    """Manage the LUDOM PANEL API."""


@app.command()
def serve() -> None:
    """Start the LUDOM PANEL API."""
    try:
        _prepare_db_access()
    except (OSError, RuntimeError) as exc:
        raise _fail(f"Could not start the API. {exc}") from None
    settings = Settings()
    application = create_app(settings)
    proxy_path = settings.api_proxy_socket
    if proxy_path is None:
        host, _, port = settings.api_listen.rpartition(":")
        if not host or not port.isascii() or not port.isdecimal() or int(port) > 65535:
            raise typer.BadParameter("LPANEL_API_LISTEN must be a host and port")
        host = host.removeprefix("[").removesuffix("]")
        uvicorn.run(
            application,
            host=host,
            port=int(port),
            proxy_headers=False,
            ws="wsproto",
            ws_max_size=terminal.MAX_MESSAGE,
            ws_per_message_deflate=False,
        )
        return
    if not proxy_path.is_absolute():
        raise typer.BadParameter("LPANEL_API_PROXY_SOCKET must be an absolute path")

    config = uvicorn.Config(
        application,
        proxy_headers=False,
        ws="wsproto",
        ws_max_size=terminal.MAX_MESSAGE,
        ws_per_message_deflate=False,
    )
    with ExitStack() as stack:
        proxy = stack.enter_context(socket.socket(socket.AF_UNIX))
        listeners = [proxy]
        if os.environ.get("LISTEN_PID") == str(os.getpid()):
            if (os.environ.get("LISTEN_FDS"), os.environ.get("LISTEN_FDNAMES")) != (
                "1",
                "pma-exchange",
            ):
                raise _fail("Unexpected systemd socket descriptors.")
            exchange = stack.enter_context(socket.socket(fileno=3))
            exchange.set_inheritable(False)
            if exchange.getsockname() != PMA_EXCHANGE_SOCKET:
                raise _fail("Unexpected phpMyAdmin exchange socket.")
            listeners.append(exchange)
        # The service owns the runtime directory. Start with an owner-only
        # socket and grant nginx workers access before starting the listener.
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
    try:
        _prepare_db_access()
        settings = _read_command_settings()
        LicenseService(
            settings,
            db.create_db_engine(settings.db_url),
            AgentClient(settings.agent_socket),
        ).require_active()
        create_admin(
            settings.db_url, username, email, _read_admin_password(password_stdin)
        )
    except LicenseRestricted as exc:
        raise _fail(f"license_restricted: {exc}") from None
    except IntegrityError:
        raise _fail("An account already uses that username or email address.") from None
    except (OSError, RuntimeError, SQLAlchemyError, ValueError) as exc:
        raise _fail(f"Could not create the administrator. {exc}") from None
    typer.echo("Administrator created.")


@admin_app.command("reset-password")
def admin_reset_password(
    username: str = typer.Option(..., "--username"),
    password_stdin: bool = typer.Option(False, "--password-stdin"),
) -> None:
    """Replace an administrator password and revoke sessions, API keys, and reset links."""
    with _panel_session() as panel:
        reset_password(panel.session, username, _read_admin_password(password_stdin))
    typer.echo("Administrator password reset. API keys were revoked.")


@plan_app.command("list")
def plan_list() -> None:
    """List hosting plans and their IDs."""
    with _panel_session() as panel:
        for plan in plans.list_plans(panel.session):
            name = (
                plan.name.replace("\\", "\\\\")
                .replace("\t", "\\t")
                .replace("\r", "\\r")
                .replace("\n", "\\n")
            )
            typer.echo(f"{plan.id}\t{plan.slug}\t{name}")


@plan_app.command("add")
def plan_add(
    slug: Annotated[str, typer.Option()],
    name: Annotated[str, typer.Option()],
    price_cents: Annotated[int, typer.Option()],
    currency: Annotated[str, typer.Option()],
    period: Annotated[str, typer.Option(help="monthly or yearly")],
    disk_mb: Annotated[int, typer.Option()],
    bandwidth_gb: Annotated[int, typer.Option()],
    max_sites: Annotated[int, typer.Option()],
    max_databases: Annotated[int, typer.Option()],
    description: Annotated[str, typer.Option()] = "",
    feature: Annotated[
        list[str] | None, typer.Option(help="Repeat for each feature.")
    ] = None,
    public: Annotated[bool, typer.Option("--public")] = False,
    sort_order: Annotated[int, typer.Option()] = 0,
) -> None:
    """Create a hosting plan."""
    with _panel_session(creating=True) as panel:
        data = plans.PlanCreate.model_validate(
            {
                "slug": slug,
                "name": name,
                "price_cents": price_cents,
                "currency": currency,
                "period": period,
                "disk_mb": disk_mb,
                "bandwidth_gb": bandwidth_gb,
                "max_sites": max_sites,
                "max_databases": max_databases,
                "description": description,
                "features": feature or [],
                "is_public": public,
                "sort_order": sort_order,
            }
        )
        plan = plans.create_plan(panel.session, data, None, None)
        typer.echo(f"Plan {plan.id} created.")


@account_app.command("add")
def account_add(
    username: Annotated[str, typer.Option()],
    owner_user_id: ReferenceId,
    plan_id: ReferenceId,
) -> None:
    """Provision a hosting account for an existing client."""
    with _panel_session(creating=True) as panel:
        account = accounts.create(
            panel.session,
            panel.agent,
            database_path=panel.database_path,
            owner_user_id=owner_user_id,
            plan_id=plan_id,
            username=username,
            user_id=None,
            ip=None,
        )
        typer.echo(f"Account {account.id} created.")


@account_app.command("list")
def account_list() -> None:
    """List hosting accounts and their IDs."""
    with _panel_session() as panel:
        for account in accounts.list_accounts(panel.session):
            typer.echo(f"{account.id}\t{account.username}\t{account.lifecycle_status}")


@account_app.command("suspend")
def account_suspend(account_id: ResourceId) -> None:
    """Suspend a hosting account."""
    with _panel_session() as panel:
        accounts.suspend(
            panel.session,
            panel.agent,
            account_id,
            database_path=panel.database_path,
            user_id=None,
            ip=None,
        )
    typer.echo(f"Account {account_id} suspended.")


@account_app.command("delete")
def account_delete(account_id: ResourceId) -> None:
    """Delete a hosting account and its resources."""
    with _panel_session() as panel:
        accounts.delete(
            panel.session,
            panel.agent,
            account_id,
            database_path=panel.database_path,
            user_id=None,
            ip=None,
        )
    typer.echo(f"Account {account_id} deleted.")


@site_app.command("check-author-domain", hidden=True)
def site_check_author_domain(domain: str) -> None:
    """Verify the author reservation against the hosted-site namespace."""
    with _panel_session(read_only=True) as panel:
        sites.check_author_domain_available(panel.session, domain)


@site_app.command("add")
def site_add(
    account_id: ReferenceId,
    domain: Annotated[str, typer.Option()],
    php_version: Annotated[
        str | None,
        typer.Option(help="Use the account pool or server default when omitted."),
    ] = None,
    alias: Annotated[
        list[str] | None, typer.Option(help="Repeat for each alias.")
    ] = None,
) -> None:
    """Create a hosted site."""
    with _panel_session(creating=True) as panel:
        site = sites.create(
            panel.session,
            panel.agent,
            database_path=panel.database_path,
            settings=panel.settings,
            account_id=account_id,
            domain=domain,
            aliases=alias or [],
            php_version=php_version,
            user_id=None,
            ip=None,
        )
        typer.echo(f"Site {site.id} created.")


@site_app.command("list")
def site_list() -> None:
    """List hosted sites and their IDs."""
    with _panel_session() as panel:
        for site in sites.list_sites(panel.session):
            typer.echo(
                f"{site.id}\t{site.domain}\t{site.account_id}\t{site.php_version}"
            )


@site_app.command("delete")
def site_delete(site_id: ResourceId) -> None:
    """Delete a hosted site."""
    with _panel_session() as panel:
        sites.delete(
            panel.session,
            panel.agent,
            site_id,
            database_path=panel.database_path,
            user_id=None,
            ip=None,
        )
    typer.echo(f"Site {site_id} deleted.")


@db_app.command("add")
def database_add(
    account_id: ReferenceId,
    name: Annotated[str, typer.Option(help="Full database name with account prefix.")],
    db_user: Annotated[
        str, typer.Option(help="Full database login with account prefix.")
    ],
    password_stdin: Annotated[
        bool, typer.Option(help="Read the password from stdin.")
    ] = False,
) -> None:
    """Create a hosted database and generate its password by default."""
    with _panel_session(creating=True) as panel:
        password = (
            sys.stdin.readline(130).removesuffix("\n").removesuffix("\r")
            if password_stdin
            else None
        )
        database, generated_password = databases.create(
            panel.session,
            panel.agent,
            database_path=panel.database_path,
            account_id=account_id,
            name=name,
            db_user=db_user,
            password=password,
            secret_key=panel.settings.secret_key.get_secret_value(),
            user_id=None,
            ip=None,
        )
        typer.echo(f"Database {database.id} created.")
        if generated_password is not None:
            typer.echo(f"Password: {generated_password}")


@db_app.command("list")
def database_list() -> None:
    """List hosted databases and their IDs."""
    with _panel_session() as panel:
        for database in databases.list_databases(panel.session):
            typer.echo(
                f"{database.id}\t{database.name}\t{database.db_user}\t{database.account_id}"
            )


@db_app.command("delete")
def database_delete(database_id: ResourceId) -> None:
    """Delete a hosted database and its login."""
    with _panel_session() as panel:
        databases.delete(
            panel.session,
            panel.agent,
            database_id,
            database_path=panel.database_path,
            user_id=None,
            ip=None,
        )
    typer.echo(f"Database {database_id} deleted.")


@ssl_app.command("issue")
def ssl_issue(site_id: ResourceId) -> None:
    """Queue certificate issuance for a hosted site."""
    with _panel_session(creating=True) as panel:
        job = ssl.enqueue_issue(panel.session, site_id, None, None)
        if job is None:
            raise _fail("Site not found or unavailable for certificate issuance.")
        typer.echo(f"Certificate issuance queued as job {job.id}.")


@app.command()
def rebuild(dry_run: Annotated[bool, typer.Option("--dry-run")] = False) -> None:
    """Rebuild hosted-site configuration from the panel database."""
    with _panel_session() as panel:
        result = system.rebuild(
            panel.session,
            panel.agent,
            database_path=panel.database_path,
            dry_run=dry_run,
            user_id=None,
            ip=None,
        )
    typer.echo(result.model_dump_json())


@user_app.command("list")
def user_list() -> None:
    """List panel users and their IDs and status as JSON lines."""
    with _panel_session(read_only=True) as panel:
        for user in admin.list_users(panel.session):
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


@user_app.command("disable")
def user_disable(user_id: RecordId) -> None:
    """Disable a panel user and revoke their login sessions."""
    with _panel_session() as panel:
        admin.disable_user(panel.session, user_id)
    typer.echo(f"User {user_id} disabled.")


@user_app.command("delete")
def user_delete(user_id: ResourceId) -> None:
    """Delete a panel user without hosting resources or orders."""
    with _panel_session() as panel:
        admin.delete_user(panel.session, user_id)
    typer.echo(f"User {user_id} deleted.")


@user_app.command("2fa-reset")
def user_two_factor_reset(user_id: RecordId) -> None:
    """Reset a user's two-factor sign-in and revoke their panel credentials."""
    with _panel_session() as panel, db.write_transaction(panel.session):
        two_factor.reset(panel.session, user_id)
    typer.echo(f"Two-factor sign-in reset for user {user_id}.")


@order_app.command("list")
def order_list() -> None:
    """List orders and the revisions to use for decisions as JSON lines."""
    with _panel_session(read_only=True) as panel:
        for order in orders.list_orders(panel.session):
            typer.echo(
                json.dumps(
                    {
                        "id": order.id,
                        "user_id": order.user_id,
                        "primary_domain": order.primary_domain,
                        "upgrade_account_id": order.upgrade_account_id,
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


@order_app.command("approve")
def order_approve(
    order_id: RecordId, revision: OrderRevision, admin_note: AdminNote = None
) -> None:
    """Approve a reviewed hosting or upgrade order."""
    with _panel_session() as panel:
        licensing = LicenseService(panel.settings, panel.engine, panel.agent)
        job = orders.approve(
            panel.session,
            order_id,
            revision,
            admin_note,
            None,
            None,
            settings=panel.settings,
            agent=panel.agent,
            database_path=panel.database_path,
            authorize_provisioning=licensing.require_active,
        )
    if job.kind == "order.upgrade":
        typer.echo(f"Order {order_id} upgraded. Job {job.id} completed.")
        return
    typer.echo(f"Order {order_id} approved. Provisioning job {job.id} queued.")


@order_app.command("reject")
def order_reject(
    order_id: RecordId, revision: OrderRevision, admin_note: AdminNote = None
) -> None:
    """Reject a reviewed order and queue a notification for the client."""
    with _panel_session() as panel:
        orders.reject(panel.session, order_id, revision, admin_note, None, None)
    typer.echo(f"Order {order_id} rejected.")


def _host_config_agent() -> AgentClient:
    if os.geteuid() != 0:
        raise _fail("Run this command as root.")
    try:
        return AgentClient(_read_command_settings().agent_socket)
    except ValueError:
        raise _fail("Could not load the panel configuration.") from None


def _read_relay_password(path: str) -> SecretStr:
    try:
        if path == "-":
            data = sys.stdin.buffer.read(514)
        else:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as source:
                attributes = os.fstat(source.fileno())
                if (
                    not stat.S_ISREG(attributes.st_mode)
                    or stat.S_IMODE(attributes.st_mode) != 0o600
                    or attributes.st_uid != 0
                ):
                    raise ValueError
                data = source.read(514)
        data = data.removesuffix(b"\n").removesuffix(b"\r")
        if not 1 <= len(data) <= 512 or any(c in data for c in (b"\0", b"\r", b"\n")):
            raise ValueError
        return SecretStr(data.decode())
    except (OSError, ValueError):
        raise _fail(
            "Read the SMTP password from stdin or a root-owned regular file with mode 0600."
        ) from None


@relay_app.command("show")
def relay_show() -> None:
    """Show outbound SMTP relay settings."""
    try:
        status = asyncio.run(mail_relay.show(_host_config_agent()))
    except AgentError as exc:
        raise _fail(exc.message) from None
    typer.echo(status.model_dump_json())


@relay_app.command("set")
def relay_set(
    host: Annotated[str, typer.Option()],
    username: Annotated[str, typer.Option()],
    port: Annotated[int, typer.Option(min=1, max=65535)] = 587,
    password_file: Annotated[
        str | None, typer.Option(help="Root-owned 0600 file, or - for stdin.")
    ] = None,
    adopt_existing: Annotated[
        bool, typer.Option(help="Replace unmanaged Postfix relay settings.")
    ] = False,
) -> None:
    """Enable or update the relay. Omit the password file to keep its password."""
    client = _host_config_agent()
    password = (
        _read_relay_password(password_file) if password_file is not None else None
    )
    try:
        config = mail_relay.RelaySettings(
            host=host,
            port=port,
            username=username,
            password=password,
            adopt_existing=adopt_existing,
        )
        status = asyncio.run(mail_relay.save(client, config))
    except AgentError as exc:
        raise _fail(exc.message) from None
    except ValidationError:
        raise _fail("Invalid SMTP relay settings.") from None
    typer.echo(
        f"SMTP relay enabled at {status.host}:{status.port} for {status.username}."
    )


@relay_app.command("disable")
def relay_disable() -> None:
    """Disable the managed outbound relay."""
    try:
        asyncio.run(mail_relay.disable(_host_config_agent()))
    except AgentError as exc:
        raise _fail(exc.message) from None
    typer.echo("Managed SMTP relay disabled.")


@relay_app.command("test")
def relay_test(to: Annotated[str, typer.Option()]) -> None:
    """Queue a test email and report the observed delivery status."""
    try:
        result = asyncio.run(mail_relay.test(_host_config_agent(), to))
    except AgentError as exc:
        raise _fail(exc.message) from None
    typer.echo(result.model_dump_json())


@mail_app.command("clear")
def mail_clear(site_id: ResourceId) -> None:
    """Clear a site's mail settings and permanently delete its stored messages."""
    with _panel_session() as panel:
        # Select the current revision under the same write lock as the clear.
        target = mail.clear(panel.session, site_id, None, actor_id=None, ip=None)
    if target.state == "pending":
        typer.echo(
            f"Mail clear for site {site_id} queued at revision {target.revision}."
        )
    else:
        typer.echo(f"Mail is clear for site {site_id}.")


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


@license_app.command("replace-key")
def replace_license_key() -> None:
    """Activate a new key using a hidden prompt or standard input."""
    client = _host_config_agent()
    key = (
        typer.prompt("New license key", hide_input=True)
        if sys.stdin.isatty()
        else sys.stdin.read(4097)
    )
    if not key.strip() or len(key) > 4096:
        raise _fail("Supply the new license key through standard input.")
    try:
        result = asyncio.run(client.call("license.replace_key", {"key": key}))
    except AgentError as exc:
        raise _fail(
            "The panel could not replace the license key."
            if exc.code != "validation"
            else REPLACEMENT_MESSAGES["validation_error"]
        ) from None
    refusal = replacement_refusal(result)
    if refusal:
        raise _fail(REPLACEMENT_MESSAGES[refusal])
    typer.echo("License state: active")


def _change_dns(panel: _Panel, data: dns_setup.EnableDns | None) -> str | None:
    job = dns_setup.queue(panel.session, panel.settings, data, None, None)
    until = monotonic() + dns_setup.RESPONSE_TIMEOUT + 15
    while monotonic() < until:
        with panel.session.begin():
            row = panel.session.get(Job, int(job.job_id), populate_existing=True)
            if row is not None and row.status == "ok":
                address = (row.result or {}).get("listen_ip")
                return address if isinstance(address, str) else None
            if row is not None and row.status == "failed":
                raise _fail(row.error or "The authoritative DNS change failed.")
        sleep(0.5)
    raise _fail(
        f"DNS job {job.job_id} is still pending. Check its status in Admin → Domain settings."
    )


@dns_app.command("enable")
def dns_enable(
    nameservers: Annotated[
        str | None, typer.Option(help="Space-separated nameserver hostnames.")
    ] = None,
) -> None:
    """Provision PowerDNS and enable DNS publishing."""
    with _panel_session() as panel:
        configured = (
            nameservers if nameservers is not None else panel.settings.dns_nameservers
        )
        if configured or nameservers is not None:
            names = dns.normalize_nameservers(configured.split())
        else:
            names = dns_setup.default_nameservers(panel.settings)
            if not names:
                raise _fail(
                    "Specify --nameservers. The panel hostname has no usable parent domain."
                )
        listener = _change_dns(panel, dns_setup.EnableDns(nameservers=names))
        address = dns_setup.public_ip(panel.settings)
    typer.echo(f"Authoritative DNS enabled. Nameservers: {' '.join(names)}")
    record = "AAAA" if address and ":" in address else "A"
    typer.echo(
        f"Create DNS-only {record} records for these names at their parent domain's DNS provider, pointing to {address}."
    )
    if listener:
        typer.echo(dns_setup.listener_guidance(listener, address))
    if not listener or listener == address:
        typer.echo("Allow inbound UDP and TCP port 53 to reach the server.")


@dns_app.command("status")
def dns_status() -> None:
    """Show DNS publication and PowerDNS listener status."""
    with _panel_session(read_only=True) as panel:
        status = dns_setup.status(panel.settings, panel.session, panel.agent)
    typer.echo(
        f"Authoritative DNS publication {'enabled' if status.enabled else 'disabled'}."
    )
    if status.configuration_error:
        typer.echo(status.configuration_error)
    if status.powerdns and status.powerdns.listen_ip:
        typer.echo(
            dns_setup.listener_guidance(status.powerdns.listen_ip, status.public_ip)
        )
    elif status.powerdns and not status.powerdns.active:
        typer.echo("PowerDNS inactive.")
    elif status.enabled or status.powerdns:
        typer.echo("PowerDNS listener address unavailable.")


@dns_app.command("disable")
def dns_disable() -> None:
    """Disable DNS publishing while keeping existing zones online."""
    with _panel_session() as panel:
        _change_dns(panel, None)
    typer.echo(
        "Authoritative DNS editing and publication disabled. Published zones continue serving."
    )


@app.command()
def doctor() -> None:
    """Report LUDOM PANEL health and exit with an error if any check fails."""
    try:
        settings = _read_command_settings()
    except ValueError as exc:
        raise _fail(str(exc)) from None

    typer.echo("LUDOM PANEL health check")
    name, healthy, detail = diagnostics.nginx_check()
    outcome = "OK" if healthy else "check failed"
    typer.echo(f"{name} {outcome}. {detail}")

    for name, author_passed, detail in diagnostics.author_checks(settings):
        outcome = "OK" if author_passed else "check failed"
        typer.echo(f"{name} {outcome}. {detail}")
        healthy &= author_passed

    # nginx -t can require root to read TLS keys. Check SQLite and the agent
    # socket with the same privileges as the API.
    try:
        _prepare_db_access()
        if _PANEL_CONFIG_DIR.is_dir() and os.geteuid() != _service_user().pw_uid:
            raise RuntimeError("Run doctor as root or the lpanel service user.")
    except (OSError, RuntimeError) as exc:
        raise _fail(f"Could not switch to the panel service user. {exc}") from None

    for name, passed, detail in diagnostics.checks(settings):
        if passed is None:
            typer.echo(f"{name} warning. {detail}")
            continue
        outcome = "OK" if passed else "check failed"
        typer.echo(f"{name} {outcome}. {detail}")
        healthy &= passed

    try:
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


SSL_RENEW_REPLY_TIMEOUT_SECONDS = ssl.RENEWAL_RESPONSE_TIMEOUT


def _renew_through_api(path: Path) -> ssl.RenewalBatch | None:
    with socket.socket(socket.AF_UNIX) as connection:
        connection.settimeout(SSL_RENEW_REPLY_TIMEOUT_SECONDS)
        try:
            connection.connect(os.fspath(path))
        except (FileNotFoundError, ConnectionRefusedError, PermissionError):
            return None
        with connection.makefile("rb") as response:
            # Allow the agent's 64 MiB payload plus the local response envelope.
            data = response.read(65 * 1024 * 1024)
    return ssl.RenewalBatch.model_validate_json(data)


@ssl_app.command()
def renew() -> None:
    """Renew hosted-site certificates due within 30 days."""
    engine: Engine | None = None
    try:
        renew_socket = os.environ.get("LPANEL_SSL_RENEW_SOCKET")
        batch = _renew_through_api(Path(renew_socket)) if renew_socket else None
        if batch is None:
            settings = _read_command_settings()
            try:
                _prepare_db_access()
                engine = db.create_db_engine(settings.db_url)
            except (OSError, RuntimeError, ValueError, SQLAlchemyError):
                # The agent performs this scheduled maintenance independently.
                # Never open SQLite as root if switching to lpanel failed.
                engine = None
            agent = AgentClient(settings.agent_socket, timeout=30)
            batch = asyncio.run(
                ssl.renew_and_record(
                    agent,
                    engine,
                    source="cli",
                    response_timeout=SSL_RENEW_REPLY_TIMEOUT_SECONDS,
                )
            )
    except (OSError, ValueError, AgentError) as exc:
        raise _fail(f"Certificate renewal failed: {exc}") from None
    finally:
        if engine is not None:
            engine.dispose()
    if batch.error is not None:
        raise _fail(f"Certificate renewal failed: {batch.error}")
    if batch.result is None:
        raise _fail("Certificate renewal failed: the API returned no result.")
    typer.echo(json.dumps(batch.result))
    if batch.persistence_failed:
        typer.echo(
            "Could not record certificate renewal results in the panel database.",
            err=True,
        )
    if batch.failed or batch.persistence_failed:
        raise typer.Exit(1)
