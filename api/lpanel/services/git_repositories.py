import asyncio
import logging
from base64 import b64decode
from collections.abc import Iterator, Sequence
from contextlib import contextmanager, suppress
from hashlib import sha256
from hmac import digest
from pathlib import Path
from re import fullmatch
from secrets import compare_digest, token_urlsafe
from typing import Literal, Self
from uuid import uuid4

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    JsonValue,
    TypeAdapter,
    ValidationError,
    model_validator,
)
from sqlalchemy import select
from sqlalchemy.engine import Engine
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from lpanel.agent import AgentClient, AgentError, AgentProtocolError
from lpanel.db import write_transaction
from lpanel.models import Account, GitDeployKey, GitRepository, Site, User
from lpanel.services import accounts, quick_apps, sites
from lpanel.services.audit import audit

ID_PATTERN = r"^[a-f0-9]{32}$"
TRANSFER_LIMIT = 16 * 1024 * 1024
logger = logging.getLogger(__name__)


class GitSettings(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    https_enabled: bool = False
    deploy_on_push: bool = False


class GitRepositoryInput(GitSettings):
    name: str = Field(pattern=r"^[a-z][a-z0-9-]{0,47}$")


class GitKeyInput(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, str_strip_whitespace=True)

    label: str = Field(min_length=1, max_length=64)
    can_push: bool = False
    can_deploy: bool = False

    @model_validator(mode="after")
    def require_push_permission(self) -> Self:
        if self.can_deploy and not self.can_push:
            raise ValueError("Deployment permission requires push permission.")
        return self


class GitKeyView(GitKeyInput):
    model_config = ConfigDict(from_attributes=True)

    id: str


class GitKeyCreated(GitKeyView):
    token: str
    csrf_token: str | None


class GitRepositoryView(GitRepositoryInput):
    id: str
    status: Literal["initializing", "ready", "retiring"]
    deploy_url: str
    clone_url: str
    keys: list[GitKeyView]
    deployed_revision: str | None
    deploy_error: str | None


class DeploymentOutcome(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    revision: str | None = Field(
        default=None, pattern=r"^(?:[a-f0-9]{40}|[a-f0-9]{64})$"
    )
    error: str | None = None


class TransferOutcome(BaseModel):
    data: str
    deployment: DeploymentOutcome | None = None


class InvalidDeployKey(Exception):
    pass


def push_csrf_token(repo_id: str, token: str) -> str:
    return digest(
        token.encode(), f"lpanel-git-push-csrf:{repo_id}".encode(), "sha256"
    ).hex()


class RepositoryService:
    def __init__(
        self,
        db: Session,
        agent: AgentClient,
        database_path: Path,
        panel_domain: str,
        ip: str | None,
    ) -> None:
        self.db = db
        self.agent = agent
        self.database_path = database_path
        self.panel_domain = panel_domain
        self.ip = ip

    def _site(
        self, site_id: int, user_id: int, *, active: bool = True
    ) -> tuple[Site, Account]:
        target = quick_apps.owned_site(self.db, site_id, user_id)
        if target is None:
            raise sites.SiteNotFound("Site not found.")
        site, account = target
        if active:
            accounts.require_available(account)
            if site.pending_operation is not None or account.status != "active":
                raise sites.SiteConflict("The site and its account must be active.")
        return site, account

    @contextmanager
    def locked_site(self, site_id: int, user_id: int) -> Iterator[None]:
        with self.db.begin():
            _, account = self._site(site_id, user_id, active=False)
            account_id = account.id
        with accounts.lock_existing(
            self.db, self.database_path, account_id, owner_user_id=user_id
        ):
            yield

    def _repo(self, site_id: int, repo_id: str) -> GitRepository:
        repo = self.db.get(GitRepository, repo_id)
        if repo is None or repo.site_id != site_id:
            raise sites.SiteNotFound("Repository not found.")
        return repo

    def _keys(self, repo_id: str) -> list[GitDeployKey]:
        return list(
            self.db.scalars(
                select(GitDeployKey)
                .where(GitDeployKey.repository_id == repo_id)
                .order_by(GitDeployKey.label, GitDeployKey.id)
            )
        )

    def _view(self, site: Site, repo: GitRepository) -> GitRepositoryView:
        scheme = "https" if site.ssl_enabled else "http"
        return GitRepositoryView(
            id=repo.id,
            name=repo.name,
            status=repo.status,
            https_enabled=repo.https_enabled,
            deploy_on_push=repo.deploy_on_push,
            deployed_revision=repo.deployed_revision,
            deploy_error=(
                "Deployment confirmation is pending."
                if repo.pending_deployment is not None
                else repo.deploy_error
            ),
            deploy_url=f"{scheme}://{site.domain}/git-{repo.name}/",
            clone_url=f"https://{self.panel_domain}/api/git/{repo.id}.git",
            keys=[GitKeyView.model_validate(key) for key in self._keys(repo.id)],
        )

    def _audit(
        self,
        action: str,
        repo_id: str,
        user_id: int,
        *,
        details: dict[str, object] | None = None,
    ) -> None:
        audit(
            self.db,
            f"git.{action}",
            f"repository:{repo_id}",
            user_id=user_id,
            ip=self.ip,
            details=details,
        )

    def _call[Result](
        self,
        repo_id: str,
        username: str,
        operation: dict[str, JsonValue],
        result_type: TypeAdapter[Result],
        body: bytes = b"",
        *,
        response_timeout: float | None = None,
    ) -> Result:
        response = asyncio.run(
            self.agent.call(
                "git.repository",
                {
                    "id": repo_id,
                    "user": username,
                    "operation": operation,
                    "size": len(body),
                },
                git_data=body,
                response_timeout=response_timeout,
            )
        )
        try:
            return result_type.validate_python(response)
        except ValidationError:
            raise AgentProtocolError("Invalid Git worker response.") from None

    def list(self, site_id: int, user_id: int) -> list[GitRepositoryView]:
        with self.db.begin():
            site, _ = self._site(site_id, user_id, active=False)
            return [self._view(site, repo) for repo in self._site_repos(site_id)]

    def reconcile(self, site_id: int, repo_id: str, user_id: int) -> None:
        with self.locked_site(site_id, user_id):
            self._reconcile(site_id, repo_id, user_id)

    def _site_repos(self, site_id: int) -> Sequence[GitRepository]:
        return self.db.scalars(
            select(GitRepository)
            .where(GitRepository.site_id == site_id)
            .order_by(GitRepository.name)
        ).all()

    def create(
        self, site_id: int, user_id: int, data: GitRepositoryInput
    ) -> GitRepositoryView:
        with self.locked_site(site_id, user_id):
            with write_transaction(self.db):
                site, account = self._site(site_id, user_id)
                repos = self._site_repos(site_id)
                repo = next((item for item in repos if item.name == data.name), None)
                if repo is None:
                    if len(repos) >= 20:
                        raise sites.SiteConflict(
                            "This site has reached its Git repository limit."
                        )
                    repo = GitRepository(
                        id=uuid4().hex,
                        site_id=site.id,
                        name=data.name,
                        status="initializing",
                    )
                    self.db.add(repo)
                elif repo.status != "initializing":
                    raise sites.SiteConflict("A repository already uses this name.")
                repo.https_enabled = data.https_enabled
                repo.deploy_on_push = data.deploy_on_push
                repo_id, username = repo.id, account.username
                self._audit("initialize_requested", repo_id, user_id)
            self._call(
                repo_id,
                username,
                {"action": "initialize"},
                TypeAdapter(dict[str, JsonValue]),
            )
            with write_transaction(self.db):
                repo.status = "ready"
                self._audit("initialized", repo_id, user_id)
                return self._view(site, repo)

    def configure(
        self, site_id: int, repo_id: str, user_id: int, data: GitSettings
    ) -> GitRepositoryView:
        with self.locked_site(site_id, user_id), write_transaction(self.db):
            site, _ = self._site(site_id, user_id)
            repo = self._repo(site_id, repo_id)
            if repo.status != "ready":
                raise sites.SiteConflict("The repository is unavailable.")
            if "https_enabled" in data.model_fields_set:
                repo.https_enabled = data.https_enabled
            if "deploy_on_push" in data.model_fields_set:
                repo.deploy_on_push = data.deploy_on_push
            self._audit(
                "configured",
                repo_id,
                user_id,
                details=data.model_dump(exclude_unset=True),
            )
            return self._view(site, repo)

    def retire(self, site_id: int, repo_id: str, user_id: int) -> None:
        with self.locked_site(site_id, user_id):
            self._require_reconciled(site_id, repo_id, user_id)
            with write_transaction(self.db):
                _, account = self._site(site_id, user_id)
                repo = self._repo(site_id, repo_id)
                repo.status = "retiring"
                repo.https_enabled = False
                username = account.username
                self._audit("retire_requested", repo_id, user_id)
            self._call(
                repo_id,
                username,
                {"action": "retire"},
                TypeAdapter(dict[str, JsonValue]),
            )
            with write_transaction(self.db):
                self.db.delete(repo)
                self._audit("retired", repo_id, user_id)

    def add_key(
        self, site_id: int, repo_id: str, user_id: int, data: GitKeyInput
    ) -> GitKeyCreated:
        with self.locked_site(site_id, user_id), write_transaction(self.db):
            self._site(site_id, user_id)
            repo = self._repo(site_id, repo_id)
            if repo.status != "ready" or len(self._keys(repo_id)) >= 20:
                raise sites.SiteConflict(
                    "The repository is unavailable or has reached its key limit."
                )
            secret = token_urlsafe(32)
            key = GitDeployKey(
                id=uuid4().hex,
                repository_id=repo_id,
                label=data.label,
                can_push=data.can_push,
                can_deploy=data.can_deploy,
                secret_hash=sha256(secret.encode()).hexdigest(),
            )
            self.db.add(key)
            self._audit(
                "key_created",
                repo_id,
                user_id,
                details={
                    "key_id": key.id,
                    "can_push": key.can_push,
                    "can_deploy": key.can_deploy,
                },
            )
            token = f"{key.id}.{secret}"
            return GitKeyCreated(
                id=key.id,
                label=key.label,
                can_push=key.can_push,
                can_deploy=key.can_deploy,
                token=token,
                csrf_token=push_csrf_token(repo_id, token) if key.can_push else None,
            )

    def revoke_key(self, site_id: int, repo_id: str, key_id: str, user_id: int) -> None:
        with self.locked_site(site_id, user_id), write_transaction(self.db):
            self._site(site_id, user_id, active=False)
            self._repo(site_id, repo_id)
            key = self.db.get(GitDeployKey, key_id)
            if key is None or key.repository_id != repo_id:
                raise sites.SiteNotFound("Deploy key not found.")
            self.db.delete(key)
            self._audit("key_revoked", repo_id, user_id, details={"key_id": key.id})

    def deploy(self, site_id: int, repo_id: str, user_id: int) -> GitRepositoryView:
        with self.locked_site(site_id, user_id):
            self._require_reconciled(site_id, repo_id, user_id)
            with write_transaction(self.db):
                site, account = self._site(site_id, user_id)
                repo = self._repo(site_id, repo_id)
                if repo.status != "ready":
                    raise sites.SiteConflict(
                        "Initialize the repository before deploying."
                    )
                repo.pending_deployment = uuid4().hex
                target = self._target(site, repo, repo.pending_deployment)
                username = account.username
                self._audit("deploy_requested", repo_id, user_id)
            try:
                outcome = self._call(
                    repo_id,
                    username,
                    {"action": "deploy", "target": target},
                    TypeAdapter(DeploymentOutcome),
                )
                if outcome.revision is None or outcome.error is not None:
                    raise AgentProtocolError("Invalid Git deployment result.")
            except AgentError as error:
                if not self._recover_error(site_id, repo_id, user_id, error):
                    raise
                with self.db.begin():
                    return self._view(site, repo)
            with write_transaction(self.db):
                self._record_deployment(repo, outcome, user_id)
                return self._view(site, repo)

    @staticmethod
    def _target(site: Site, repo: GitRepository, attempt: str) -> dict[str, JsonValue]:
        return {"name": repo.name, "domain": site.domain, "attempt": attempt}

    def _reconcile(
        self,
        site_id: int,
        repo_id: str,
        user_id: int,
        message: str = "Git deployment was interrupted before publication.",
    ) -> bool | None:
        # The account lock serializes recovery with requests that could replace
        # the marker. None means the outstanding attempt remains unconfirmed.
        with self.db.begin():
            site, account = self._site(site_id, user_id, active=False)
            repo = self.db.get(GitRepository, repo_id)
            if (
                repo is None
                or repo.site_id != site_id
                or repo.pending_deployment is None
            ):
                return False
            target = self._target(site, repo, repo.pending_deployment)
            username = account.username
        try:
            outcome = self._call(
                repo_id,
                username,
                {"action": "deployment_status", "target": target},
                TypeAdapter(DeploymentOutcome),
                response_timeout=8,
            )
        except AgentError:
            return None
        if outcome.revision is not None and outcome.error is not None:
            return None
        # A status error payload describes a definitive obstruction at the live path.
        if outcome.revision is None and outcome.error is None:
            outcome = DeploymentOutcome(error=message)
        with write_transaction(self.db):
            self._record_deployment(repo, outcome, user_id)
        return outcome.revision is not None

    def _require_reconciled(self, site_id: int, repo_id: str, user_id: int) -> None:
        if self._reconcile(site_id, repo_id, user_id) is None:
            raise sites.SiteConflict(
                "A previous Git deployment is awaiting confirmation."
            )

    def _recover_error(
        self, site_id: int, repo_id: str, user_id: int, error: AgentError
    ) -> bool | None:
        if error.before_dispatch:
            with write_transaction(self.db):
                self._record_deployment(
                    self._repo(site_id, repo_id),
                    DeploymentOutcome(error=error.message),
                    user_id,
                )
            return False
        return self._reconcile(site_id, repo_id, user_id, error.message)

    def _record_deployment(
        self, repo: GitRepository, outcome: DeploymentOutcome, user_id: int
    ) -> None:
        if outcome.revision is not None:
            repo.deployed_revision = outcome.revision
        repo.pending_deployment = None
        repo.deploy_error = outcome.error
        self._audit(
            "deployment_result",
            repo.id,
            user_id,
            details={
                "revision": outcome.revision,
                "error": outcome.error,
            },
        )

    def _authorize(
        self, repo_id: str, token: str, receive: bool
    ) -> tuple[GitDeployKey, GitRepository, Site, Account]:
        if not fullmatch(r"[a-f0-9]{32}\.[a-zA-Z0-9_-]{43}", token):
            raise InvalidDeployKey
        key_id, secret = token.split(".", 1)
        key = self.db.get(GitDeployKey, key_id)
        if (
            key is None
            or key.repository_id != repo_id
            or (receive and not key.can_push)
            or not compare_digest(key.secret_hash, sha256(secret.encode()).hexdigest())
        ):
            raise InvalidDeployKey
        row = (
            self.db.execute(
                select(GitRepository, Site, Account)
                .join(Site, Site.id == GitRepository.site_id)
                .join(Account, Account.id == Site.account_id)
                .join(User, User.id == Account.owner_user_id)
                .where(
                    GitRepository.id == repo_id,
                    GitRepository.status == "ready",
                    GitRepository.https_enabled.is_(True),
                    Account.status == "active",
                    User.status == "active",
                    User.role == "client",
                    Site.pending_operation.is_(None),
                )
            )
            .tuples()
            .one_or_none()
        )
        if row is None:
            raise InvalidDeployKey
        repo, site, account = row
        accounts.require_available(account)
        return key, repo, site, account

    def authenticate(self, repo_id: str, token: str, receive: bool) -> tuple[int, int]:
        with self.db.begin():
            _, _, _, account = self._authorize(repo_id, token, receive)
            return account.id, account.owner_user_id

    def transfer(
        self,
        repo_id: str,
        token: str,
        receive: bool,
        advertise: bool,
        body: bytes,
        account_id: int,
        user_id: int,
    ) -> bytes:
        with accounts.lock_existing(
            self.db, self.database_path, account_id, owner_user_id=user_id
        ):
            with self.db.begin():
                key, repo, site, account = self._authorize(repo_id, token, receive)
                if account.id != account_id or account.owner_user_id != user_id:
                    raise InvalidDeployKey
                username = account.username
                key_id = key.id
                site_id = site.id
                auto_deploy = (
                    receive and not advertise and repo.deploy_on_push and key.can_deploy
                )
            operation: dict[str, JsonValue]
            if advertise:
                operation = {"action": "advertise", "receive": receive}
            elif receive:
                if auto_deploy:
                    self._require_reconciled(site_id, repo_id, user_id)
                with write_transaction(self.db):
                    target = None
                    if auto_deploy:
                        repo.pending_deployment = uuid4().hex
                        target = self._target(site, repo, repo.pending_deployment)
                    self._audit(
                        "push_requested", repo_id, user_id, details={"key_id": key_id}
                    )
                operation = {"action": "push", "deploy": target}
            else:
                operation = {"action": "fetch"}
            try:
                result = self._call(
                    repo_id, username, operation, TypeAdapter(TransferOutcome), body
                )
            except AgentError as error:
                if auto_deploy:
                    self._recover_error(site_id, repo_id, user_id, error)
                raise
            if receive and not advertise:
                deployment = result.deployment if auto_deploy else None
                with write_transaction(self.db):
                    self._audit(
                        "push_processed", repo_id, user_id, details={"key_id": key_id}
                    )
                    if auto_deploy and deployment is None:
                        repo.pending_deployment = None
                    elif deployment is not None and deployment.revision is not None:
                        self._record_deployment(repo, deployment, user_id)
                if deployment is not None and deployment.error is not None:
                    self._reconcile(site_id, repo_id, user_id, deployment.error)
            try:
                return b64decode(result.data, validate=True)
            except ValueError:
                raise AgentProtocolError("Invalid Git transfer response.") from None


def _pending_deployments(engine: Engine) -> list[tuple[int, str, int]]:
    with Session(engine) as db, db.begin():
        return list(
            db.execute(
                select(Site.id, GitRepository.id, Account.owner_user_id)
                .join(GitRepository, GitRepository.site_id == Site.id)
                .join(Account, Account.id == Site.account_id)
                .where(
                    GitRepository.pending_deployment.is_not(None),
                    Account.status == "active",
                    Account.deletion_pending.is_(False),
                    Site.pending_operation.is_(None),
                )
                .order_by(Site.id, GitRepository.id)
            ).tuples()
        )


def _recover_pending(
    engine: Engine,
    agent: AgentClient,
    database_path: Path,
    target: tuple[int, str, int],
) -> None:
    with (
        Session(engine) as db,
        suppress(
            accounts.AccountConflict, accounts.AccountNotFound, sites.SiteNotFound
        ),
    ):
        RepositoryService(db, agent, database_path, "", None).reconcile(*target)


async def run_deployment_recovery(
    engine: Engine, agent: AgentClient, database_path: Path, stop: asyncio.Event
) -> None:
    while not stop.is_set():
        try:
            for target in await asyncio.to_thread(_pending_deployments, engine):
                if stop.is_set():
                    return
                await asyncio.to_thread(
                    _recover_pending, engine, agent, database_path, target
                )
        except (OSError, SQLAlchemyError):
            logger.warning(
                "Could not recover interrupted Git deployments.", exc_info=True
            )
        with suppress(TimeoutError):
            await asyncio.wait_for(stop.wait(), timeout=15)
