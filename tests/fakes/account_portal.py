"""In-memory licensing portal for contract and installer tests."""

import argparse
import hmac
import json
import re
import secrets
from base64 import urlsafe_b64encode
from collections import Counter, defaultdict, deque
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from ipaddress import ip_address
from pathlib import Path
from typing import Annotated, Literal

import uvicorn
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
    load_pem_private_key,
)
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    IPvAnyAddress,
    JsonValue,
    TypeAdapter,
    ValidationError,
    field_validator,
    model_validator,
)

ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
TEST_KEY = "LPK-01234-56789-ABCDE-FGHJS"
TEST_KID = "test-portal"
ISSUER = "https://account.sampleLpanel.com"
DAY = 86400
Operation = Literal["activate", "refresh", "deactivate"]


def check_symbol(payload: str) -> str:
    total = 0
    for position, symbol in enumerate(reversed(payload)):
        factor = 2 if position % 2 == 0 else 1
        carry, digit = divmod(factor * ALPHABET.index(symbol), len(ALPHABET))
        total += carry + digit
    return ALPHABET[-total % len(ALPHABET)]


def format_key(body: str) -> str:
    return "LPK-" + "-".join(body[start : start + 5] for start in range(0, 20, 5))


def normalize_key(raw: str) -> str:
    body = "".join(raw.strip().split()).replace("-", "").upper().removeprefix("LPK")
    body = body.translate(str.maketrans("OIL", "011"))
    if (
        len(body) != 20
        or any(symbol not in ALPHABET for symbol in body)
        or check_symbol(body[:-1]) != body[-1]
    ):
        raise ValueError("Invalid license key")
    return format_key(body)


def _validate_text(value: str) -> str:
    if "\x00" in value:
        raise ValueError("Invalid text")
    return value


class LicenseRequest(BaseModel):
    model_config = ConfigDict(hide_input_in_errors=True)

    key: str = Field(max_length=1024, repr=False)
    server_fingerprint: str = Field(pattern=r"^[0-9a-fA-F]{64}$")

    _normalize = field_validator("key")(normalize_key)


class ActivateRequest(LicenseRequest):
    hostname: str = Field(min_length=1, max_length=253)
    public_ip: IPvAnyAddress | None
    panel_domain: str = Field(min_length=1, max_length=253)
    version: str = Field(min_length=1, max_length=100)
    os: str = Field(min_length=1, max_length=128)
    arch: str = Field(min_length=1, max_length=64)

    _validate_details = field_validator(
        "hostname", "panel_domain", "version", "os", "arch"
    )(_validate_text)

    @field_validator("public_ip", mode="before")
    @classmethod
    def validate_public_ip(cls, value: object) -> object:
        if value is not None and (not isinstance(value, str) or "%" in value):
            raise ValueError("Invalid public IP")
        return value


StatCount = Annotated[int, Field(ge=0, le=2**63 - 1)]


class Stats(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")

    accounts: StatCount
    sites: StatCount
    apps: StatCount
    servers: StatCount


class RefreshRequest(LicenseRequest):
    version: str = Field(min_length=1, max_length=100)
    stats: Stats

    _validate_version = field_validator("version")(_validate_text)


class Settings(BaseModel):
    model_config = ConfigDict(frozen=True)

    token_lifetime_days: int = Field(default=30, ge=1, le=30)
    grace_days: int = Field(default=7, ge=0)


class Plan(BaseModel):
    id: str
    name: str
    period: Literal["monthly", "yearly", "lifetime"]


class LicenseSeed(BaseModel):
    id: str
    key: str = Field(repr=False)
    status: Literal["active", "suspended"] = "active"
    current_period_end: AwareDatetime | None = None
    plan: Plan
    max_servers: int | None = None


@dataclass
class License:
    id: str
    status: Literal["active", "suspended"]
    current_period_end: datetime | None
    plan: Plan
    max_servers: int | None


@dataclass
class Activation:
    server_fingerprint: str
    released_at: datetime | None = None
    last_seen_at: datetime | None = None
    details: dict[str, JsonValue] = field(default_factory=dict, repr=False)

    def snapshot(self) -> dict[str, JsonValue]:
        return {
            "fingerprint": self.server_fingerprint,
            "released_at": self.released_at.isoformat() if self.released_at else None,
            "last_seen_at": self.last_seen_at.isoformat()
            if self.last_seen_at
            else None,
        }


class ScriptedResponse(BaseModel):
    model_config = ConfigDict(hide_input_in_errors=True, revalidate_instances="always")

    status: int = Field(ge=200, le=599)
    body: JsonValue

    @model_validator(mode="after")
    def validate_error_body(self) -> "ScriptedResponse":
        if self.status >= 400 and (
            not isinstance(self.body, dict)
            or self.body.keys() != {"code", "message"}
            or not all(isinstance(value, str) for value in self.body.values())
        ):
            raise ValueError(
                "Scripted errors require exactly 'code' and 'message' strings"
            )
        return self


def _segment(value: dict[str, JsonValue]) -> bytes:
    return urlsafe_b64encode(json.dumps(value, separators=(",", ":")).encode()).rstrip(
        b"="
    )


def _error(status: int, code: str, message: str) -> JSONResponse:
    return JSONResponse({"code": code, "message": message}, status_code=status)


def _client_ip(address: str | None) -> str | None:
    try:
        return str(ip_address(address)) if address and "%" not in address else None
    except ValueError:
        return None


class FakeAccountPortal:
    """One isolated portal state with an optional signer and queued HTTP overrides."""

    def __init__(
        self,
        *,
        license_seed: LicenseSeed | None = None,
        activation: Activation | None = None,
        settings: Settings | None = None,
        kid: str | None = TEST_KID,
        signing_key: Ed25519PrivateKey | None = None,
        now: Callable[[], datetime] = lambda: datetime.now(UTC),
        issuer: str = ISSUER,
    ) -> None:
        if kid is not None and re.fullmatch(r"[A-Za-z0-9_-]{1,64}", kid) is None:
            raise ValueError("Invalid signing key ID")
        self.kid = kid
        if signing_key is not None and kid is None:
            raise ValueError("A signing key requires a key ID")
        self._signer = (
            (signing_key or Ed25519PrivateKey.generate()) if kid is not None else None
        )
        self._pepper = secrets.token_bytes(32)
        self.license: License | None = None
        self._license_digest: bytes | None = None
        if license_seed is not None:
            self.license = License(
                license_seed.id,
                license_seed.status,
                license_seed.current_period_end,
                license_seed.plan,
                license_seed.max_servers,
            )
            self._license_digest = self._digest(normalize_key(license_seed.key))
        self.activation = activation
        self.settings = settings if settings is not None else Settings()
        self.now = now
        self.issuer = issuer
        self.audit: list[dict[str, JsonValue]] = []
        self.events: list[dict[str, JsonValue]] = []
        self._ip_counts: Counter[tuple[int, str | None]] = Counter()
        self._key_counts: Counter[tuple[int, bytes]] = Counter()
        self._script: dict[Operation, deque[ScriptedResponse]] = defaultdict(deque)

        self.app = FastAPI()
        self._register("activate", ActivateRequest)
        self._register("refresh", RefreshRequest)
        self._register("deactivate", LicenseRequest)

    def _digest(self, canonical: str) -> bytes:
        return hmac.digest(self._pepper, canonical.encode("ascii"), "sha256")

    def seed_rate_limits(
        self, ip: str, key: str, *, ip_count: int, key_count: int
    ) -> None:
        timestamp = int(self.now().timestamp())
        self._ip_counts[(timestamp // 60, _client_ip(ip))] = ip_count
        self._key_counts[(timestamp // 3600, self._digest(normalize_key(key)))] = (
            key_count
        )

    def queue_response(self, operation: Operation, response: ScriptedResponse) -> None:
        """Override the next reply for an endpoint without mutating portal state."""
        self._script[operation].append(ScriptedResponse.model_validate(response))

    def public_key_pem(self) -> bytes:
        if self._signer is None:
            raise ValueError("License signing is not configured")
        return self._signer.public_key().public_bytes(
            Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
        )

    def _register(self, operation: Operation, model: type[LicenseRequest]) -> None:
        path = f"/api/v1/licenses/{operation}"

        @self.app.post(path, name=operation)
        async def handle(request: Request) -> JSONResponse:
            if self._signer is None:
                return _error(
                    503, "not_configured", "License signing is not configured"
                )
            if self._script[operation]:
                reply = self._script[operation].popleft()
                return JSONResponse(reply.body, status_code=reply.status)

            ip = _client_ip(request.client.host if request.client else None)
            timestamp = int(self.now().timestamp())
            ip_bucket = (timestamp // 60, ip)
            if self._ip_counts[ip_bucket] >= 10:
                return _error(429, "rate_limited", "Try again in a few minutes")
            self._ip_counts[ip_bucket] += 1
            try:
                body = model.model_validate_json(await request.body())
            except ValidationError:
                return _error(422, "validation_error", "Invalid request")

            digest = self._digest(body.key)
            key_bucket = (int(self.now().timestamp()) // 3600, digest)
            if self._key_counts[key_bucket] >= 30:
                return _error(429, "rate_limited", "Try again in a few minutes")
            self._key_counts[key_bucket] += 1

            if self.license is None or digest != self._license_digest:
                self.audit.append(
                    {
                        "action": "license_activation_failed",
                        "endpoint": path,
                        "ip": ip,
                        "key_last5": body.key[-5:],
                    }
                )
                return _error(404, "unknown_key", "Copy the key again")
            return self._decide(operation, body, ip)

    def _record(
        self, action: str, ip: str | None, before: JsonValue, after: JsonValue
    ) -> None:
        assert self.license is not None
        event: dict[str, JsonValue] = {
            "action": action,
            "license_id": self.license.id,
            "ip": ip,
            "before": before,
            "after": after,
        }
        self.events.append(event)
        self.audit.append(event.copy())

    def _decide(
        self, operation: Operation, body: LicenseRequest, ip: str | None
    ) -> JSONResponse:
        assert self.license is not None
        now = self.now()
        fingerprint = body.server_fingerprint.lower()
        license_status = self.license.status
        period_end = self.license.current_period_end
        binding = self.activation
        if binding is not None and binding.released_at is not None:
            binding = None

        denial = None
        if operation != "deactivate" and license_status == "suspended":
            denial = (403, "suspended", "Contact support")
        elif operation != "deactivate" and period_end is not None and period_end < now:
            denial = (402, "expired", "Renew at the portal, the key stays the same")
        elif operation != "activate" and binding is None:
            denial = (409, "not_activated", "Activate the license first")
        elif binding is not None and binding.server_fingerprint.lower() != fingerprint:
            denial = (409, "fingerprint_mismatch", "Release it in the portal first")
        if denial is not None:
            if operation != "deactivate":
                action = (
                    "activation_denied" if operation == "activate" else "refresh_denied"
                )
                self._record(
                    action,
                    ip,
                    {"status": license_status},
                    {"status": license_status, "code": denial[1]},
                )
            return _error(*denial)

        before = binding.snapshot() if binding else None
        if operation == "deactivate":
            assert binding is not None
            binding.released_at = now
            self._record("deactivated", ip, before, binding.snapshot())
            return JSONResponse({"status": "released"})

        reply = self._issue(now, fingerprint)
        self.activation = binding or Activation(fingerprint)
        self.activation.last_seen_at = now
        self.activation.details.update(
            body.model_dump(mode="json", exclude={"key", "server_fingerprint"})
        )
        action = "activated" if operation == "activate" else "refreshed"
        self._record(action, ip, before, self.activation.snapshot())
        return reply

    def _issue(self, now: datetime, fingerprint: str) -> JSONResponse:
        assert self._signer is not None and self.license is not None
        iat = int(now.timestamp())
        expires = iat + self.settings.token_lifetime_days * DAY
        plan = self.license.plan
        period_end = self.license.current_period_end
        claims: dict[str, JsonValue] = {
            "iss": self.issuer,
            "sub": self.license.id,
            "fp": fingerprint,
            "plan": plan.id,
            "status": "active",
            "max_servers": self.license.max_servers,
            "iat": iat,
        }
        if period_end is not None:
            exp_sub = int(period_end.timestamp())
            claims["exp_sub"] = exp_sub
            expires = min(expires, exp_sub + self.settings.grace_days * DAY)
        claims["exp"] = expires
        signed = _segment({"alg": "EdDSA", "kid": self.kid}) + b"." + _segment(claims)
        signature = urlsafe_b64encode(self._signer.sign(signed)).rstrip(b"=")
        return JSONResponse(
            {
                "status": "active",
                "license_token": (signed + b"." + signature).decode("ascii"),
                "plan": plan.model_dump(mode="json"),
                "expires_at": period_end.astimezone(UTC)
                .isoformat()
                .replace("+00:00", "Z")
                if period_end
                else None,
                "max_servers": self.license.max_servers,
            }
        )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8443)
    parser.add_argument("--ssl-certfile", type=Path, required=True)
    parser.add_argument("--ssl-keyfile", type=Path, required=True)
    signer = parser.add_mutually_exclusive_group(required=True)
    signer.add_argument(
        "--public-key", type=Path, help=f"Export the ephemeral {TEST_KID} PEM"
    )
    signer.add_argument(
        "--signing-key",
        type=Path,
        help="Use the Ed25519 key from a test release bundle",
    )
    signer.add_argument(
        "--no-signer",
        action="store_true",
        help="Respond with 503 before input processing",
    )
    parser.add_argument(
        "--script", type=Path, help="JSON object of endpoint names to response queues"
    )
    args = parser.parse_args()

    signing_key = None
    if args.signing_key:
        try:
            signing_key = load_pem_private_key(args.signing_key.read_bytes(), None)
        except (OSError, ValueError, TypeError) as error:
            parser.error(f"Cannot read the test signing key: {error}")
        if not isinstance(signing_key, Ed25519PrivateKey):
            parser.error("The test signing key must be Ed25519.")

    portal = FakeAccountPortal(
        license_seed=LicenseSeed(
            id="test-license",
            key=TEST_KEY,
            plan=Plan(id="lifetime", name="Lifetime", period="lifetime"),
        ),
        kid=None if args.no_signer else TEST_KID,
        signing_key=signing_key,
        issuer=f"https://127.0.0.1:{args.port}",
    )
    if args.script:
        try:
            scripts = TypeAdapter(
                dict[Operation, list[ScriptedResponse]]
            ).validate_json(args.script.read_bytes())
        except ValidationError:
            parser.error(
                "Invalid response script. Error replies require exactly 'code' and 'message' strings."
            )
        for operation, replies in scripts.items():
            for reply in replies:
                portal.queue_response(operation, reply)
    if args.public_key:
        with args.public_key.open("xb") as public_key:
            public_key.write(portal.public_key_pem())
    uvicorn.run(
        portal.app,
        host="127.0.0.1",
        port=args.port,
        ssl_certfile=args.ssl_certfile,
        ssl_keyfile=args.ssl_keyfile,
        proxy_headers=False,
    )


if __name__ == "__main__":
    main()
