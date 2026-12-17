from typing import Annotated

from fastapi import APIRouter, Path, Request
from pydantic import BaseModel, ConfigDict, StringConstraints

from lpanel.routers.account_errors import account_errors
from lpanel.routers.admin.accounts import AccountId
from lpanel.routers.dependencies import Agent, Client, Db, client_ip, get_settings
from lpanel.services import php_policy, ssh

router = APIRouter(prefix="/ssh")
KeyId = Annotated[str, Path(pattern=r"^[a-f0-9]{32}$")]


class SshKeyInput(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    label: Annotated[
        str, StringConstraints(strip_whitespace=True, min_length=1, max_length=80)
    ]
    public_key: Annotated[str, StringConstraints(min_length=1, max_length=512)]


class SshKeyView(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    label: str
    fingerprint: str


class SshAccountView(BaseModel):
    id: str
    username: str
    enabled: bool
    available: bool
    keys: list[SshKeyView]


class SshView(BaseModel):
    host: str
    port: int
    accounts: list[SshAccountView]


@router.get("", response_model=SshView)
def list_keys(request: Request, db: Db, user: Client) -> SshView:
    settings = get_settings(request)
    with db.begin():
        return SshView(
            host=settings.public_ip or settings.panel_domain,
            port=2222,
            accounts=[
                SshAccountView(
                    id=str(account.id),
                    username=account.username,
                    enabled=enabled,
                    available=account.status == "active"
                    and not account.deletion_pending,
                    keys=[SshKeyView.model_validate(key) for key in keys],
                )
                for account, enabled, keys in ssh.list_accounts(db, user.id)
            ],
        )


@router.post("/{account_id}/keys", status_code=201, max_body_size=2048)
def add_key(
    account_id: AccountId, data: SshKeyInput, request: Request, db: Db, user: Client
) -> SshKeyView:
    with account_errors():
        key = ssh.add_key(
            db, account_id, user.id, data.label, data.public_key, client_ip(request)
        )
        return SshKeyView.model_validate(key)


@router.delete("/{account_id}/keys/{key_id}", status_code=204)
def revoke_key(
    account_id: AccountId, key_id: KeyId, request: Request, db: Db, user: Client
) -> None:
    with account_errors():
        ssh.revoke_key(db, account_id, user.id, key_id, client_ip(request))


@router.get("/{account_id}/php")
def get_cli_php(
    account_id: AccountId, db: Db, user: Client, agent: Agent
) -> php_policy.CliView:
    with account_errors():
        return php_policy.cli_view(db, agent, account_id, user.id)


@router.patch("/{account_id}/php")
def set_cli_php(
    account_id: AccountId,
    data: php_policy.CliChoice,
    request: Request,
    db: Db,
    user: Client,
    agent: Agent,
) -> php_policy.CliView:
    with account_errors():
        return php_policy.set_cli(
            db, agent, account_id, data, user.id, client_ip(request), owner_id=user.id
        )
