from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy import select

from lpanel.models import Account, Database
from lpanel.routers import phpmyadmin
from lpanel.routers.dependencies import Authenticated, Db, require_client
from lpanel.services.phpmyadmin import installed

router = APIRouter(prefix="/databases", dependencies=[Depends(require_client)])
router.add_api_route("/{id}/phpmyadmin", phpmyadmin.launch, methods=["POST"])


class ClientDatabaseView(BaseModel):
    id: int
    account_id: int
    name: str
    db_user: str
    account_username: str
    phpmyadmin_available: bool


@router.get("")
def list_databases(db: Db, current: Authenticated) -> list[ClientDatabaseView]:
    available = installed()
    rows = db.execute(
        select(Database, Account)
        .join(Account, Database.account_id == Account.id)
        .where(Account.owner_user_id == current[1].id)
        .order_by(Database.id)
    )
    return [
        ClientDatabaseView(
            id=database.id,
            account_id=account.id,
            name=database.name,
            db_user=database.db_user,
            account_username=account.username,
            phpmyadmin_available=(
                available
                and account.status == "active"
                and not account.deletion_pending
                and database.pending_operation is None
            ),
        )
        for database, account in rows
    ]
