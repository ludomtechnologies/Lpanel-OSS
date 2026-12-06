import asyncio
import logging
import os
import random
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from time import monotonic

from pydantic import BaseModel, Field, JsonValue
from sqlalchemy import Engine, func, select
from sqlalchemy.exc import SQLAlchemyError

from lpanel.agent import (
    AgentClient,
    AgentConnectionError,
    AgentError,
    AgentTimeoutError,
    AgentValidationError,
)
from lpanel.config import Settings
from lpanel.environment import read_environment_file
from lpanel.license import release_directory, release_version
from lpanel.license.decision import (
    PortalStatus,
    State,
    decide_license,
    parse_portal_status,
)
from lpanel.license.token import (
    DAY,
    MAX_TOKEN_BYTES,
    json_object,
    read_bounded,
    verify_token,
)
from lpanel.models import Account, Site

SECRETS_FILE = Path("/etc/lpanel/secrets.env")
STATUS_FILE = Path("/var/lib/lpanel/license-status.json")
REFUSAL_FILE = Path("/etc/lpanel/license-status.json")
CHECK_INTERVAL = timedelta(seconds=DAY)
OFFLINE = "The account portal could not verify the license. Using the current token."
REFUSAL_MESSAGES = {
    "expired": "The subscription has expired. Renew it at the account portal.",
    "suspended": "The license is suspended. Contact support through the account portal.",
    "unknown_key": "The account portal does not recognize the license key.",
    "fingerprint_mismatch": "The license is bound to another server.",
    "not_activated": "The license is no longer activated on this server.",
    "revoked": "The license was revoked. Contact support through the account portal.",
    "unreadable": "The installed license restriction must be cleared by a successful check.",
}
REPLACEMENT_MESSAGES = {
    **REFUSAL_MESSAGES,
    "validation_error": "The license key or activation request is invalid.",
    "rate_limited": "The account portal is limiting activation attempts. Try again later.",
    "not_configured": "The account portal has not configured license signing.",
    "unavailable": "The account portal could not verify the replacement key. Try again later.",
    "local_error": "The panel could not publish the replacement license. Check the agent status.",
}
logger = logging.getLogger(__name__)


def replacement_refusal(value: JsonValue) -> str | None:
    if isinstance(value, dict):
        if value.get("outcome") == "replaced" and value.get("state") == "active":
            return None
        code = value.get("code")
        if isinstance(code, str) and code in REPLACEMENT_MESSAGES:
            return code
    return "unavailable"


class LicenseStatus(BaseModel):
    state: State
    max_servers: int | None = Field(default=None, exclude=True)
    plan: str | None = None
    expires_at: datetime | None = None
    token_expires_at: datetime | None = Field(default=None, exclude=True)
    checked_at: datetime | None = None
    message: str


class SavedLicenseStatus(LicenseStatus):
    next_check_at: datetime | None = None


class LicenseRestricted(Exception):
    pass


class LicenseService:
    def __init__(self, settings: Settings, engine: Engine, agent: AgentClient) -> None:
        self.settings = settings
        self.engine = engine
        self.agent = agent
        self.keys = release_directory() / "packaging/license-keys"
        self.dev = settings.license_dev == "1" and release_version() == "dev"
        self.lock = asyncio.Lock()
        self.checked_at: datetime | None = None
        self.next_check_at: datetime | None = None
        self.next_check_monotonic: float | None = None
        self.published: SavedLicenseStatus | None = None
        now = datetime.now(UTC)
        try:
            previous = SavedLicenseStatus.model_validate_json(
                read_bounded(STATUS_FILE, 4096)
            )
            if previous.checked_at and previous.checked_at.utcoffset() is not None:
                self.checked_at = min(previous.checked_at, now)
            if (
                previous.next_check_at
                and previous.next_check_at.utcoffset() is not None
            ):
                self.next_check_at = min(previous.next_check_at, now + CHECK_INTERVAL)
            elif self.checked_at is not None:
                self.next_check_at = self.checked_at + CHECK_INTERVAL
        except (OSError, ValueError):
            pass
        if self.next_check_at is not None:
            self.next_check_monotonic = monotonic() + max(
                0, (self.next_check_at - now).total_seconds()
            )

    def current_key(self) -> str:
        # Atomic replacement lets running workers read the complete current
        # assignment each time, including after an out-of-band change.
        try:
            return read_environment_file(SECRETS_FILE).get("LPANEL_LICENSE_KEY", "")
        except FileNotFoundError:
            if not SECRETS_FILE.parent.is_dir():
                return self.settings.license_key.get_secret_value()
        except (OSError, ValueError):
            pass
        return ""

    @property
    def configured(self) -> bool:
        return bool(self.settings.account_url and self.current_key())

    async def replace_key(self, key: str) -> str | None:
        async with self.lock:
            try:
                reply = await self.agent.call("license.replace_key", {"key": key})
            except AgentValidationError:
                return "validation_error"
            except (AgentConnectionError, AgentTimeoutError):
                return "unavailable"
            except AgentError:
                return "local_error"
            refusal = replacement_refusal(reply)
            if refusal is None:
                self.checked_at = datetime.now(UTC)
                self._schedule_check(self.checked_at, CHECK_INTERVAL.total_seconds())
                self.publish()
            return refusal

    def _schedule_check(self, now: datetime, delay: float) -> None:
        self.next_check_at = now + timedelta(seconds=delay)
        self.next_check_monotonic = monotonic() + delay

    def status(self, now: datetime | None = None) -> LicenseStatus:
        now = now or datetime.now(UTC)
        portal = _portal_status()
        try:
            claims = verify_token(
                read_bounded(
                    self.settings.license_token_file, MAX_TOKEN_BYTES + 1
                ).strip(),
                self.keys,
                self.settings.server_fingerprint,
            )
        except (OSError, ValueError):
            claims = None

        timestamp = now.timestamp()
        state = decide_license(claims, portal, timestamp, self.dev)
        end = claims.exp_sub if claims is not None else None
        if end is not None and portal is not None and portal.checked_at is not None:
            end = min(end, portal.checked_at)
        portal_message = REFUSAL_MESSAGES.get(portal.code) if portal else None

        if self.dev:
            message = "Development license bypass is enabled."
        elif state == "active":
            message = "The license is active."
        elif state == "grace":
            if end is not None and (end <= timestamp or portal_message):
                message = "The subscription has ended. Renew it at the account portal."
            else:
                message = OFFLINE
        elif portal_message:
            message = portal_message
        elif claims is None:
            message = "A valid license token is required."
        elif claims.status == "suspended":
            message = REFUSAL_MESSAGES["suspended"]
        elif timestamp < claims.iat:
            message = "The license token is not yet valid."
        else:
            message = "The license token has expired. Check the license at the account portal."

        return LicenseStatus(
            state=state,
            max_servers=claims.max_servers
            if claims is not None and not self.dev
            else None,
            plan=claims.plan if claims is not None else None,
            expires_at=datetime.fromtimestamp(end, UTC) if end is not None else None,
            token_expires_at=datetime.fromtimestamp(claims.exp, UTC)
            if claims is not None
            else None,
            checked_at=self.checked_at,
            message=message,
        )

    def require_active(self) -> None:
        status = self.status()
        if status.state == "restricted":
            raise LicenseRestricted(status.message)

    def publish(self) -> LicenseStatus:
        status = self.status()
        next_check_at = self.next_check_at
        if (
            self.checked_at is not None
            and next_check_at == self.checked_at + CHECK_INTERVAL
        ):
            next_check_at = None
        saved = SavedLicenseStatus(
            **status.model_dump(),
            next_check_at=next_check_at,
        )
        if saved != self.published:
            try:
                _write_status(saved)
            except OSError:
                logger.warning("Could not publish license status")
            else:
                self.published = saved
        return status

    async def refresh(self, *, automatic: bool = False) -> LicenseStatus:
        async with self.lock:
            if not self.dev and self.configured:
                completed = False
                try:
                    stats = await asyncio.to_thread(_stats, self.engine)
                    result = await self.agent.call(
                        "license.store_token", {"stats": stats}
                    )
                    completed = isinstance(result, dict) and result.get("outcome") in (
                        "renewed",
                        "refused",
                        "restricted",
                    )
                except (AgentError, SQLAlchemyError):
                    logger.warning("Could not complete license refresh")
                self.checked_at = datetime.now(UTC)
                if automatic or completed:
                    self._schedule_check(
                        self.checked_at, CHECK_INTERVAL.total_seconds()
                    )
            return self.publish()

    async def run(self, stop: asyncio.Event) -> None:
        # Persist the randomized first deadline before the first check, too.
        while not stop.is_set():
            configured = self.configured
            scheduled = configured and not self.dev
            if scheduled and self.next_check_monotonic is None:
                self._schedule_check(datetime.now(UTC), random.uniform(0, DAY))
            if self.dev or configured or STATUS_FILE.parent.is_dir():
                self.publish()
            if (
                scheduled
                and self.next_check_monotonic is not None
                and monotonic() >= self.next_check_monotonic
            ):
                await self.refresh(automatic=True)
            try:
                await asyncio.wait_for(stop.wait(), timeout=60)
            except TimeoutError:
                continue


def _stats(engine: Engine) -> dict[str, JsonValue]:
    with engine.connect() as db:
        return {
            "accounts": db.scalar(select(func.count()).select_from(Account)) or 0,
            "sites": db.scalar(select(func.count()).select_from(Site)) or 0,
            "apps": 0,
            "servers": 0,
        }


def _portal_status() -> PortalStatus | None:
    try:
        return parse_portal_status(json_object(read_bounded(REFUSAL_FILE, 4096)))
    except FileNotFoundError:
        return None
    except (OSError, ValueError, RecursionError):
        return PortalStatus("unreadable")


def _write_status(status: SavedLicenseStatus) -> None:
    exclude = {"next_check_at"} if status.next_check_at is None else None
    with tempfile.NamedTemporaryFile(dir=STATUS_FILE.parent, delete=False) as staged:
        try:
            staged.write(status.model_dump_json(exclude=exclude).encode() + b"\n")
            staged.flush()
            os.fsync(staged.fileno())
            staged.close()
            os.replace(staged.name, STATUS_FILE)
        finally:
            Path(staged.name).unlink(missing_ok=True)
