import re
import sqlite3
from base64 import urlsafe_b64encode
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from hmac import digest as hmac_digest
from ipaddress import IPv4Address
from pathlib import Path
from secrets import compare_digest, token_urlsafe
from time import monotonic
from typing import Annotated, Literal
from uuid import uuid4

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.hashes import SHA256
from fastapi import HTTPException
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SecretStr,
    StringConstraints,
    field_validator,
)
from sqlalchemy import Engine, delete, func, select, union_all
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from lpanel.agent import AgentClient, AgentProtocolError
from lpanel.config import Settings
from lpanel.db import write_transaction
from lpanel.license import release_version
from lpanel.license.service import LicenseRestricted, LicenseService
from lpanel.license.token import read_bounded
from lpanel.models import DnsReplica, Node, NodeJoinReceipt, NodeJoinToken
from lpanel.services import dns_cluster
from lpanel.services.audit import audit
from lpanel.services.auth import (
    ATTEMPT_LIMIT,
    RATE_WINDOW,
    ip_bucket,
    token_hash,
    utcnow,
)
from lpanel.services.system import call_agent
from lpanel.site_names import domain_key

HEARTBEAT_INTERVAL = 15
TOKEN_LIFETIME = timedelta(hours=1)
JOIN_TOKEN = re.compile(r"LPN1\.([A-Za-z0-9_-]{43})\.([A-Za-z0-9_-]{32,128})")
INSTALL_SECRET = re.compile(r"[A-Za-z0-9_-]{43}")
REPOSITORY = re.compile(r"(?!\.{1,2}/)[A-Za-z0-9_.-]+/(?!\.{1,2}$)[A-Za-z0-9_.-]+")
RELEASE_VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?")
RELEASE_PUBLIC_KEY = Path("/etc/lpanel/release.pub")
JOIN_BUSY_TIMEOUT_MS = 100
JOIN_CONCURRENCY = 4
JOIN_IP_BUCKETS = 4096
NodeType = Literal["app", "web", "lb"]
NodeNetwork = Literal["private", "public"]
NodeHealth = Literal["pending", "online", "degraded", "offline"]
NodeVersion = Annotated[
    str, StringConstraints(pattern=r"^[0-9A-Za-z][0-9A-Za-z.+-]{0,63}$")
]


class NodeView(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    types: list[NodeType]
    network: NodeNetwork
    address: str
    port: int
    version: NodeVersion
    status: NodeHealth
    last_seen_at: datetime | None


class NodeTokenView(BaseModel):
    token: str
    expires_at: datetime
    install_command: str


class NodeDirectory(BaseModel):
    items: list[NodeView]
    documentation_url: str | None


class CaPin(BaseModel):
    pin: str = Field(pattern=r"^[A-Za-z0-9_-]{43}$")


class SignedCertificate(BaseModel):
    cert_pem: str
    fingerprint: str = Field(pattern=r"^[a-f0-9]{64}$")


class NodeJoinRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    token: SecretStr = Field(max_length=177)
    csr_pem: str = Field(min_length=1, max_length=16 * 1024)
    name: str = Field(pattern=r"^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?$")
    hostname: str = Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,252}$")
    types: list[NodeType] = Field(min_length=1, max_length=3)
    network: NodeNetwork
    address: IPv4Address
    port: Literal[7443]
    proxy_port: Literal[8088]
    ingress: Literal["via-panel", "direct"]
    public_ip: IPv4Address | Literal[""]
    private_ips: list[IPv4Address] = Field(max_length=64)
    os: str = Field(pattern=r"^[a-zA-Z0-9._-]+ [a-zA-Z0-9._-]+$", max_length=80)
    arch: Literal["amd64", "arm64"]
    version: NodeVersion
    cpus: int = Field(strict=True, ge=1, le=2**31 - 1)
    memory_mb: int = Field(strict=True, ge=1, le=2**31 - 1)

    @field_validator("types")
    @classmethod
    def unique_types(cls, types: list[NodeType]) -> list[NodeType]:
        if len(set(types)) != len(types):
            raise ValueError("Server types must be unique.")
        return types

    @field_validator("address")
    @classmethod
    def usable_address(cls, address: IPv4Address) -> IPv4Address:
        if (
            address.is_loopback
            or address.is_link_local
            or address.is_multicast
            or address.is_reserved
            or address.packed[0] == 0
        ):
            raise ValueError("Expected a routable server address.")
        return address


class NodeJoined(BaseModel):
    node_id: str
    node_cert_pem: str
    ca_cert_pem: str
    panel_source_ips: list[str]
    proxy_source_ips: list[str]
    web_stack: Literal["fpm", "ols"]
    install_secret: str
    heartbeat_interval: int


class NodeJoinStatus(BaseModel):
    status: Literal["pending", "online", "unreachable"]
    last_error: str


def _active_join_credentials(engine: Engine) -> dict[str, datetime]:
    now = utcnow()
    with Session(engine) as db:
        rows = db.execute(
            union_all(
                select(NodeJoinToken.secret_hash, NodeJoinToken.expires_at).where(
                    NodeJoinToken.expires_at > now
                ),
                select(NodeJoinReceipt.secret_hash, NodeJoinReceipt.expires_at).where(
                    NodeJoinReceipt.expires_at > now
                ),
            )
        )
        return {digest: expires for digest, expires in rows}


class JoinAdmission:
    """Admission state owned by the single API process and its event loop."""

    def __init__(self) -> None:
        self._credentials: dict[str, datetime] = {}
        self._unknown: dict[str, int] = {}
        self._known: dict[tuple[str, str], int] = {}
        self._window = -1
        self._in_flight = 0

    async def load(self, engine: Engine) -> None:
        self._credentials = await run_in_threadpool(_active_join_credentials, engine)

    def remember(self, secret: str, expires_at: datetime) -> None:
        self._credentials[token_hash(secret)] = expires_at.replace(tzinfo=None)

    @contextmanager
    def reserve(self, raw_token: str, ip: str) -> Iterator[tuple[str, str]]:
        now = utcnow()
        window = int(monotonic() // RATE_WINDOW.total_seconds())
        if window != self._window:
            self._window = window
            self._unknown.clear()
            self._known.clear()
            self._credentials = {
                digest: expires
                for digest, expires in self._credentials.items()
                if expires > now
            }

        token = JOIN_TOKEN.fullmatch(raw_token)
        bucket = ip_bucket(ip)
        if token is not None:
            pin, secret = token.groups()
            digest = token_hash(secret)
            if self._credentials.get(digest, now) > now:
                key = (bucket, digest)
                attempts = self._known.get(key, 0)
                if attempts >= ATTEMPT_LIMIT or (
                    attempts == 0 and len(self._known) >= JOIN_IP_BUCKETS
                ):
                    raise _join_rate_limited()
                if self._in_flight >= JOIN_CONCURRENCY:
                    raise _join_unavailable()
                self._known[key] = attempts + 1
                self._in_flight += 1
                try:
                    yield pin, secret
                finally:
                    self._in_flight -= 1
                return

        attempts = self._unknown.get(bucket, 0)
        if attempts >= ATTEMPT_LIMIT or (
            attempts == 0 and len(self._unknown) >= JOIN_IP_BUCKETS
        ):
            raise _join_rate_limited()
        self._unknown[bucket] = attempts + 1
        raise _invalid_token()


def list_nodes(db: Session, settings: Settings) -> NodeDirectory:
    items = [
        NodeView.model_validate(node)
        for node in db.scalars(select(Node).order_by(Node.name))
    ]
    version = release_version()
    ref = f"v{version}" if RELEASE_VERSION.fullmatch(version) else "main"
    docs = (
        f"https://github.com/{settings.repo}/blob/{ref}/docs/NODES.md"
        if REPOSITORY.fullmatch(settings.repo)
        else None
    )
    return NodeDirectory(items=items, documentation_url=docs)


def _install_command(settings: Settings) -> str:
    try:
        domain = domain_key(settings.panel_domain)
    except ValueError:
        raise HTTPException(503, "The client panel domain is not configured.") from None
    repo = settings.repo
    if not REPOSITORY.fullmatch(repo):
        raise HTTPException(503, "The release repository is invalid.")
    version = release_version()
    if version == "dev":
        release = "latest/download"
    elif RELEASE_VERSION.fullmatch(version):
        release = f"download/v{version}"
    else:
        raise HTTPException(503, "The panel release version is invalid.")
    try:
        comment, key = read_bounded(RELEASE_PUBLIC_KEY, 4096).splitlines()
        # The 42-byte minisign public key packet starts with b"Ed".
        if not comment.startswith(b"untrusted comment: ") or not re.fullmatch(
            rb"RW[Q-T][A-Za-z0-9+/]{53}", key
        ):
            raise ValueError("Invalid minisign public key")
    except (OSError, ValueError):
        raise HTTPException(
            503, "The panel's trusted release signing key is unavailable or invalid."
        ) from None

    base = f"https://github.com/{repo}/releases/{release}"
    curl = "curl -q -fsSL --proto '=https' --proto-redir '=https'"
    return f"""(
  work=$(mktemp -d /tmp/lpanel-install.XXXXXXXXXX) &&
  trap 'rm -rf -- "$work"' EXIT &&
  cd -- "$work" &&
  {curl} -o SHA256SUMS '{base}/SHA256SUMS' &&
  {curl} -o SHA256SUMS.minisig '{base}/SHA256SUMS.minisig' &&
  minisign -Vm SHA256SUMS -P '{key.decode("ascii")}' &&
  awk '$2 == "install.sh" {{ print; count++ }} END {{ if (count != 1) exit 1 }}' SHA256SUMS > installer.sha256 &&
  {curl} -o install.sh '{base}/install.sh' &&
  sha256sum --check --strict installer.sha256 &&
  sudo bash "$work/install.sh" --role node --panel-url https://{domain} --repo {repo}
)"""


def _store_token(db: Session, secret: str, user_id: int, ip: str) -> datetime:
    db.rollback()  # End the administrator session lookup before taking the write lock.
    with write_transaction(db):
        now = utcnow()
        expires = now + TOKEN_LIFETIME
        db.execute(delete(NodeJoinToken).where(NodeJoinToken.expires_at <= now))
        db.execute(delete(NodeJoinReceipt).where(NodeJoinReceipt.expires_at <= now))
        db.add(NodeJoinToken(secret_hash=token_hash(secret), expires_at=expires))
        audit(db, "nodes.token_create", "nodes", user_id=user_id, ip=ip)
    return expires.replace(tzinfo=UTC)


async def create_token(
    db: Session,
    settings: Settings,
    agent: AgentClient,
    user_id: int,
    ip: str,
    admission: JoinAdmission,
) -> NodeTokenView:
    command = _install_command(settings)
    pin = await call_agent(agent, "pki.ca_pin", CaPin)
    secret = token_urlsafe(32)
    expires = await run_in_threadpool(_store_token, db, secret, user_id, ip)
    admission.remember(secret, expires)
    return NodeTokenView(
        token=f"LPN1.{pin.pin}.{secret}", expires_at=expires, install_command=command
    )


def remove_node(
    db: Session, node_id: str, user_id: int, ip: str, settings: Settings
) -> None:
    db.rollback()
    with write_transaction(db):
        node = db.get(Node, node_id)
        if node is None:
            raise HTTPException(404, "Server not found.")
        try:
            targets = (
                dns_cluster.members(settings) if settings.dns_cluster_nodes else {}
            )
        except ValueError as error:
            raise HTTPException(
                503, "Check the DNS cluster configuration first."
            ) from error
        if node.id in targets or db.scalar(
            select(DnsReplica.node_id).where(DnsReplica.node_id == node.id).limit(1)
        ):
            raise HTTPException(
                409, "Withdraw the server's DNS replicas before removing it."
            )
        db.delete(node)
        audit(
            db,
            "nodes.remove",
            node_id,
            user_id=user_id,
            ip=ip,
            details={"name": node.name},
        )


def _join_rate_limited() -> HTTPException:
    return HTTPException(429, "Too many server join attempts. Try again later.")


def _join_unavailable() -> HTTPException:
    return HTTPException(503, "Server enrollment is busy. Try again shortly.")


def _invalid_token() -> HTTPException:
    return HTTPException(401, "Invalid, expired, or already used join token.")


def _check_token(db: Session, digest: str, now: datetime) -> NodeJoinToken:
    token = db.get(NodeJoinToken, digest)
    if (
        token is None
        or not compare_digest(token.secret_hash, digest)
        or token.expires_at <= now
    ):
        raise _invalid_token()
    return token


def _check_enrollment(db: Session, name: str, license: LicenseService) -> None:
    status = license.status()
    if status.state == "restricted":
        raise LicenseRestricted(status.message)
    if db.scalar(select(Node.id).where(Node.name == name)) is not None:
        raise HTTPException(409, "A server already uses that name.")
    if status.max_servers is not None:
        count = db.scalar(select(func.count()).select_from(Node)) or 0
        if count >= status.max_servers:
            raise HTTPException(
                409, "The license limit for linked servers has been reached."
            )


def _read_ca(settings: Settings, expected_pin: str) -> tuple[str, x509.Certificate]:
    try:
        pem = read_bounded(settings.node_pki / "ca.pem", 16 * 1024).decode("ascii")
        ca = x509.load_pem_x509_certificate(pem.encode("ascii"))
    except (OSError, ValueError, UnsupportedAlgorithm):
        raise HTTPException(
            503, "The panel certificate authority is unavailable."
        ) from None
    pin = urlsafe_b64encode(ca.fingerprint(SHA256())).decode("ascii").rstrip("=")
    if not compare_digest(pin, expected_pin):
        raise _invalid_token()
    return pem, ca


def _panel_source_ips(settings: Settings) -> list[str]:
    try:
        ips = [
            str(IPv4Address(address))
            for address in (settings.private_ips + " " + settings.public_ip).split()
        ]
    except ValueError:
        ips = []
    if not ips:
        raise HTTPException(503, "The panel has no usable source IPs configured.")
    return list(dict.fromkeys(ips))


def _recover_join(
    db: Session, digest: str, request_hash: str, now: datetime
) -> tuple[str, str] | None:
    receipt = db.get(NodeJoinReceipt, digest)
    if receipt is None:
        return None
    if receipt.expires_at <= now or not compare_digest(
        receipt.request_hash, request_hash
    ):
        raise _invalid_token()
    node = db.get(Node, receipt.node_id)
    if node is None or node.install_expires_at <= now:
        raise _invalid_token()
    return receipt.node_id, receipt.cert_pem


def _install_secret(secret: str, node_id: str, request_hash: str) -> str:
    # Reproduce the status credential without retaining it or the token in the DB.
    mac = hmac_digest(
        secret.encode("ascii"),
        f"lpanel-node-install:{node_id}:{request_hash}".encode("ascii"),
        "sha256",
    )
    return urlsafe_b64encode(mac).decode("ascii").rstrip("=")


def _complete_join(
    engine: Engine,
    request: NodeJoinRequest,
    secret: str,
    request_hash: str,
    signed: SignedCertificate,
    license: LicenseService,
    ip: str,
) -> tuple[str, str]:
    with (
        Session(engine) as db,
        write_transaction(db, busy_timeout_ms=JOIN_BUSY_TIMEOUT_MS),
    ):
        now = utcnow()
        digest = token_hash(secret)
        recovered = _recover_join(db, digest, request_hash, now)
        if recovered is not None:
            return recovered
        token = _check_token(db, digest, now)
        _check_enrollment(db, request.name, license)
        node_id = f"nd_{uuid4().hex}"
        db.add(
            Node(
                id=node_id,
                name=request.name,
                types=list(request.types),
                network=request.network,
                address=str(request.address),
                port=request.port,
                version=request.version,
                status="pending",
                cert_fingerprint=signed.fingerprint,
                install_secret_hash=token_hash(
                    _install_secret(secret, node_id, request_hash)
                ),
                install_expires_at=now + TOKEN_LIFETIME,
            )
        )
        db.flush()
        db.add(
            NodeJoinReceipt(
                secret_hash=digest,
                node_id=node_id,
                request_hash=request_hash,
                cert_pem=signed.cert_pem,
                expires_at=token.expires_at,
            )
        )
        db.delete(token)
        audit(db, "nodes.join", node_id, ip=ip, details={"name": request.name})
    return node_id, signed.cert_pem


async def join_node(
    request: NodeJoinRequest,
    engine: Engine,
    settings: Settings,
    agent: AgentClient,
    license: LicenseService,
    ip: str,
    admission: JoinAdmission,
) -> NodeJoined:
    with admission.reserve(request.token.get_secret_value(), ip) as (pin, secret):
        try:
            return await _join_node(
                request, engine, settings, agent, license, ip, pin, secret
            )
        except OperationalError as error:
            if isinstance(error.orig, sqlite3.Error) and (
                getattr(error.orig, "sqlite_errorcode", 0) & 0xFF
            ) in {sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED}:
                raise _join_unavailable() from None
            raise


async def _join_node(
    request: NodeJoinRequest,
    engine: Engine,
    settings: Settings,
    agent: AgentClient,
    license: LicenseService,
    ip: str,
    pin: str,
    secret: str,
) -> NodeJoined:
    digest = token_hash(secret)
    # A retry must present the original signed CSR and enrollment settings.
    request_hash = token_hash(
        request.model_dump_json(exclude={"token", "version", "cpus", "memory_mb"})
    )

    def preflight() -> tuple[str, str] | None:
        with Session(engine) as db, db.begin():
            db.connection(
                execution_options={"sqlite_busy_timeout_ms": JOIN_BUSY_TIMEOUT_MS}
            )
            now = utcnow()
            recovered = _recover_join(db, digest, request_hash, now)
            if recovered is None:
                _check_token(db, digest, now)
                _check_enrollment(db, request.name, license)
            return recovered

    enrollment = await run_in_threadpool(preflight)
    pem, ca = await run_in_threadpool(_read_ca, settings, pin)
    source_ips = _panel_source_ips(settings)
    if enrollment is None:
        signed = await call_agent(
            agent,
            "pki.sign_node_csr",
            SignedCertificate,
            {"name": request.name, "csr_pem": request.csr_pem},
        )
        # The signer and installer must agree on the CA pinned in the token.
        try:
            cert = x509.load_pem_x509_certificate(signed.cert_pem.encode("ascii"))
            cert.verify_directly_issued_by(ca)
            if not compare_digest(cert.fingerprint(SHA256()).hex(), signed.fingerprint):
                raise ValueError
        except (ValueError, TypeError, InvalidSignature, UnsupportedAlgorithm):
            raise AgentProtocolError(
                "The agent returned an invalid node certificate."
            ) from None

        enrollment = await run_in_threadpool(
            _complete_join, engine, request, secret, request_hash, signed, license, ip
        )
    node_id, cert_pem = enrollment

    def proxy_source_ips() -> list[str]:
        with Session(engine) as db, db.begin():
            db.connection(
                execution_options={"sqlite_busy_timeout_ms": JOIN_BUSY_TIMEOUT_MS}
            )
            peers = db.scalars(select(Node).where(Node.id != node_id))
            return list(
                dict.fromkeys(
                    [
                        *source_ips,
                        *(node.address for node in peers if "lb" in node.types),
                    ]
                )
            )

    return NodeJoined(
        node_id=node_id,
        node_cert_pem=cert_pem,
        ca_cert_pem=pem,
        panel_source_ips=source_ips,
        proxy_source_ips=await run_in_threadpool(proxy_source_ips),
        web_stack=settings.web_stack,
        install_secret=_install_secret(secret, node_id, request_hash),
        heartbeat_interval=HEARTBEAT_INTERVAL,
    )


def join_status(db: Session, headers: list[str]) -> NodeJoinStatus:
    scheme, _, secret = headers[0].partition(" ") if len(headers) == 1 else ("", "", "")
    if scheme.lower() != "bearer" or not INSTALL_SECRET.fullmatch(secret):
        raise HTTPException(401, "Invalid or expired install secret.")
    digest = token_hash(secret)
    node = db.scalar(select(Node).where(Node.install_secret_hash == digest))
    if (
        node is None
        or not compare_digest(node.install_secret_hash, digest)
        or node.install_expires_at <= utcnow()
    ):
        raise HTTPException(401, "Invalid or expired install secret.")
    if node.status == "online":
        return NodeJoinStatus(status="online", last_error="")
    if node.missed_heartbeats:
        return NodeJoinStatus(
            status="unreachable",
            last_error="The panel could not verify the server heartbeat.",
        )
    return NodeJoinStatus(status="pending", last_error="")
