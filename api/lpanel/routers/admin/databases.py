from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Path, Request, Response
from pydantic import BaseModel, ConfigDict, Field, SecretStr
from starlette.concurrency import run_in_threadpool

from lpanel.agent import (
    AgentConflictError,
    AgentConnectionError,
    AgentError,
    AgentInternalError,
    AgentNotFoundError,
    AgentTimeoutError,
    AgentValidationError,
)
from lpanel.config import Settings
from lpanel.models import Database, DatabaseEngine, User
from lpanel.routers.dependencies import (
    Agent,
    DatabasePath,
    Db,
    LicenseRestrictionResponse,
    client_ip,
    get_settings,
    require_admin,
    require_license_active,
)
from lpanel.services import accounts, databases, postgresql, remote_mysql
from lpanel.services.phpmyadmin import installed

router = APIRouter(prefix="/databases")
DatabaseId = Annotated[int, Path(ge=1, le=2**63 - 1)]
Admin = Annotated[User, Depends(require_admin)]
PanelSettings = Annotated[Settings, Depends(get_settings)]


class DatabasePassword(BaseModel):
    model_config = ConfigDict(extra="forbid")

    password: SecretStr | None = None

    def supplied_password(self) -> str | None:
        return self.password.get_secret_value() if self.password is not None else None


class DatabaseCreate(DatabasePassword):
    engine: DatabaseEngine = "mariadb"
    account_id: int = Field(strict=True, ge=1, le=2**63 - 1)
    name: str = Field(
        max_length=64, description="Full database name with the account prefix."
    )
    db_user: str = Field(
        max_length=64, description="Full database login with the account prefix."
    )


class DatabaseView(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    account_id: int
    name: str
    db_user: str
    engine: DatabaseEngine
    pending_action: databases.PendingAction | None
    password_reset_required: bool
    created_at: datetime


class DatabaseCredentials(DatabaseView):
    password: str | None = Field(
        default=None, description="Present only when generated."
    )


class DatabaseListItem(DatabaseView):
    phpmyadmin_available: bool


def _credentials(database: Database, password: str | None) -> DatabaseCredentials:
    result = DatabaseCredentials.model_validate(database)
    if password is not None:
        result.password = password
    return result


@contextmanager
def database_errors() -> Iterator[None]:
    try:
        yield
    except (databases.DatabaseNotFound, accounts.AccountNotFound) as error:
        raise HTTPException(404, str(error)) from None
    except (databases.DatabaseConflict, accounts.AccountConflict) as error:
        raise HTTPException(409, str(error)) from None
    except databases.DatabaseValidationError as error:
        raise HTTPException(422, str(error)) from None
    except AgentNotFoundError:
        raise HTTPException(
            404, "The agent could not find the database or account."
        ) from None
    except AgentConflictError:
        raise HTTPException(409, "The agent reported a database conflict.") from None
    except AgentValidationError:
        raise HTTPException(422, "The agent rejected the database request.") from None
    except AgentConnectionError:
        raise HTTPException(503, "The agent is unavailable.") from None
    except AgentTimeoutError:
        raise HTTPException(504, "The agent call timed out.") from None
    except AgentInternalError as error:
        if error.message in {
            "request timed out",
            "request timed out; database creation recovery is pending",
        }:
            raise HTTPException(504, "The agent call timed out.") from None
        raise HTTPException(
            502, "The agent could not complete the database operation."
        ) from None
    except AgentError:
        raise HTTPException(
            502, "The agent could not complete the database operation."
        ) from None


@router.get("", dependencies=[Depends(require_admin)])
def list_databases(db: Db) -> list[DatabaseListItem]:
    available = installed()
    return [
        DatabaseListItem(
            **DatabaseView.model_validate(database).model_dump(),
            phpmyadmin_available=(
                available
                and database.engine == "mariadb"
                and database.pending_operation is None
            ),
        )
        for database in databases.list_databases(db)
    ]


@router.get("/postgresql")
async def postgresql_status(agent: Agent, db: Db) -> postgresql.PostgresqlAdminStatus:
    with database_errors():
        status = await postgresql.status(agent)
    pending = await run_in_threadpool(postgresql.pending_job, db)
    return postgresql.PostgresqlAdminStatus(
        **status.model_dump(), pending_job_id=str(pending.id) if pending else None
    )


@router.post(
    "/postgresql",
    status_code=202,
    dependencies=[Depends(require_license_active)],
    responses={402: {"model": LicenseRestrictionResponse}},
)
def enable_postgresql(
    request: Request, user: Admin, db: Db
) -> postgresql.PostgresqlEnableAccepted:
    return postgresql.PostgresqlEnableAccepted(
        job_id=postgresql.enqueue(db, user.id, client_ip(request))
    )


@router.get("/remote-mysql")
async def remote_mysql_status(user: Admin, agent: Agent) -> remote_mysql.Status:
    with database_errors():
        return await remote_mysql.status(agent)


@router.put("/remote-mysql", responses={402: {"model": LicenseRestrictionResponse}})
def set_remote_mysql(
    data: remote_mysql.Setting,
    request: Request,
    user: Admin,
    db: Db,
    agent: Agent,
    database_path: DatabasePath,
) -> remote_mysql.Status:
    if data.enabled:
        require_license_active(request)
    with database_errors():
        return remote_mysql.set_enabled(
            db, agent, database_path, data.enabled, user.id, client_ip(request)
        )


@router.get("/{id}", dependencies=[Depends(require_admin)])
def get_database(id: DatabaseId, db: Db) -> DatabaseView:
    with database_errors():
        return DatabaseView.model_validate(databases.get(db, id))


@router.post(
    "",
    status_code=201,
    response_model_exclude_unset=True,
    dependencies=[Depends(require_license_active)],
    responses={402: {"model": LicenseRestrictionResponse}},
)
def create_database(
    data: DatabaseCreate,
    request: Request,
    user: Admin,
    db: Db,
    agent: Agent,
    database_path: DatabasePath,
    settings: PanelSettings,
) -> DatabaseCredentials:
    with database_errors():
        database, password = databases.create(
            db,
            agent,
            database_path=database_path,
            account_id=data.account_id,
            name=data.name,
            db_user=data.db_user,
            engine=data.engine,
            password=data.supplied_password(),
            secret_key=settings.secret_key.get_secret_value(),
            user_id=user.id,
            ip=client_ip(request),
        )
        return _credentials(database, password)


@router.post("/{id}/reconcile")
def reconcile_database(
    id: DatabaseId,
    request: Request,
    user: Admin,
    db: Db,
    agent: Agent,
    database_path: DatabasePath,
) -> DatabaseView | None:
    with database_errors():
        database = databases.reconcile(
            db,
            agent,
            id,
            database_path=database_path,
            user_id=user.id,
            ip=client_ip(request),
        )
        return DatabaseView.model_validate(database) if database is not None else None


@router.delete("/{id}", status_code=204)
def delete_database(
    id: DatabaseId,
    request: Request,
    user: Admin,
    db: Db,
    agent: Agent,
    database_path: DatabasePath,
) -> Response:
    with database_errors():
        databases.delete(
            db,
            agent,
            id,
            database_path=database_path,
            user_id=user.id,
            ip=client_ip(request),
        )
    return Response(status_code=204)


@router.post("/{id}/reset-password", response_model_exclude_unset=True)
def reset_database_password(
    id: DatabaseId,
    request: Request,
    user: Admin,
    db: Db,
    agent: Agent,
    database_path: DatabasePath,
    data: DatabasePassword | None = None,
) -> DatabaseCredentials:
    with database_errors():
        database, password = databases.set_password(
            db,
            agent,
            id,
            database_path=database_path,
            password=data.supplied_password() if data is not None else None,
            user_id=user.id,
            ip=client_ip(request),
        )
        return _credentials(database, password)
