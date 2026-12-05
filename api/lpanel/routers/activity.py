from fastapi import APIRouter

from lpanel.routers.account_errors import account_errors
from lpanel.routers.admin.accounts import AccountId
from lpanel.routers.admin.pagination import BeforeId
from lpanel.routers.dependencies import Agent, Client, DatabasePath, Db
from lpanel.services import disk_usage, login_events

admin_router = APIRouter()
client_router = APIRouter()


@admin_router.get("/disk-usage/accounts")
def admin_disk_usage_accounts(db: Db) -> list[disk_usage.DiskUsageAccount]:
    return disk_usage.list_accounts(db, None)


@client_router.get("/disk-usage/accounts")
def client_disk_usage_accounts(
    db: Db, user: Client
) -> list[disk_usage.DiskUsageAccount]:
    return disk_usage.list_accounts(db, user.id)


@admin_router.get("/disk-usage/accounts/{id}")
def admin_disk_usage(
    id: AccountId, db: Db, agent: Agent, database_path: DatabasePath
) -> disk_usage.UsageTotal:
    with account_errors():
        return disk_usage.measure(db, agent, database_path, id, None)


@client_router.get("/disk-usage/accounts/{id}")
def client_disk_usage(
    id: AccountId, db: Db, user: Client, agent: Agent, database_path: DatabasePath
) -> disk_usage.UsageBrowse:
    with account_errors():
        return disk_usage.measure(db, agent, database_path, id, user.id)


@admin_router.get("/login-logs")
def admin_login_logs(
    db: Db, before_id: BeforeId | None = None
) -> login_events.LoginPage:
    return login_events.list_events(db, None, before_id)


@client_router.get("/login-logs")
def client_login_logs(
    db: Db, user: Client, before_id: BeforeId | None = None
) -> login_events.LoginPage:
    return login_events.list_events(db, user.id, before_id)
