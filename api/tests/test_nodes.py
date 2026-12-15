import asyncio
import json
import os
import ssl
import subprocess
from base64 import b64encode, urlsafe_b64encode
from contextlib import closing, suppress
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path
from time import time

import pytest
from conftest import AgentReply, FakeAgent
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.hashes import SHA256
from httpx2 import ASGITransport, AsyncClient, ReadError, Request, Response
from sqlalchemy import event, select, update
from sqlalchemy.orm import Session

from lpanel.config import Settings
from lpanel.db import create_db_engine, migrate
from lpanel.license.service import LicenseStatus
from lpanel.main import create_app
from lpanel.models import AuditLog, Node, NodeJoinReceipt, NodeJoinToken, User
from lpanel.models import Session as LoginSession
from lpanel.routers.dependencies import CSRF_COOKIE, CSRF_HEADER, SESSION_COOKIE
from lpanel.services import node_health, nodes
from lpanel.services.auth import token_hash, utcnow
from lpanel.services.monitoring.metrics import Sample

ADMIN_URL = "https://admin.example.test"
PANEL_URL = "https://panel.example.test"
TOKENS = "/api/admin/nodes/tokens"
LIST = "/api/admin/nodes"
JOIN = "/api/nodes/join"
RELEASE_KEY = b64encode(b"Ed" + bytes(range(40))).decode()
ADMIN_HEADERS = {
    "Cookie": f"{SESSION_COOKIE}=admin-session; {CSRF_COOKIE}=admin-csrf",
    CSRF_HEADER: "admin-csrf",
}
JOIN_PAYLOAD = {
    "name": "web-01",
    "csr_pem": "fixture CSR",
    "hostname": "web-01.internal",
    "types": ["app", "web"],
    "network": "private",
    "address": "10.0.0.5",
    "port": 7443,
    "proxy_port": 8088,
    "ingress": "via-panel",
    "public_ip": "",
    "private_ips": ["10.0.0.5"],
    "os": "debian 12",
    "arch": "amd64",
    "version": "0.4.0",
    "cpus": 4,
    "memory_mb": 7940,
}


def certificate(
    name: str,
    key: ec.EllipticCurvePrivateKey,
    issuer_key: ec.EllipticCurvePrivateKey,
    issuer: str,
    *,
    ca: bool = False,
) -> x509.Certificate:
    now = datetime.now(UTC)
    return (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, name)]))
        .issuer_name(x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, issuer)]))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(True, False, False, False, False, ca, ca, False, False),
            critical=True,
        )
        .sign(issuer_key, SHA256())
    )


def write_pair(
    path: Path, name: str, cert: x509.Certificate, key: ec.EllipticCurvePrivateKey
) -> None:
    (path / f"{name}.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (path / f"{name}.key").write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )


@pytest.fixture
def release_key(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    path = tmp_path / "release.pub"
    path.write_text(f"untrusted comment: fixture key\n{RELEASE_KEY}\n")
    monkeypatch.setattr(nodes, "RELEASE_PUBLIC_KEY", path)
    return path


@pytest.fixture
def settings(tmp_path: Path, fake_agent: FakeAgent, release_key: Path) -> Settings:
    settings = Settings(
        db_url=f"sqlite:///{tmp_path / 'panel.db'}",
        admin_domain="admin.example.test",
        panel_domain="panel.example.test",
        agent_socket=fake_agent.socket_path,
        node_pki=tmp_path,
        license_dev="1",
        private_ips="10.0.0.2",
        public_ip="203.0.113.2",
    )
    migrate(settings.db_url)
    with Session(create_db_engine(settings.db_url)) as db, db.begin():
        db.add_all(
            [
                User(
                    id=1,
                    role="admin",
                    name="Admin",
                    username="operator",
                    password_hash="unused",
                ),
                User(
                    id=2,
                    role="client",
                    name="Client",
                    email="client@example.test",
                    password_hash="unused",
                ),
            ]
        )
        db.flush()
        for user_id, role in [(1, "admin"), (2, "client")]:
            db.add(
                LoginSession(
                    user_id=user_id,
                    token_hash=token_hash(f"{role}-session"),
                    csrf_token=f"{role}-csrf",
                    ip="192.0.2.1",
                    user_agent="test",
                    expires_at=utcnow() + timedelta(hours=1),
                )
            )
    return settings


@pytest.fixture
def pki(settings: Settings) -> tuple[str, dict[str, str]]:
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca = certificate("CA", ca_key, ca_key, "CA", ca=True)
    (settings.node_pki / "ca.pem").write_bytes(
        ca.public_bytes(serialization.Encoding.PEM)
    )
    node_key = ec.generate_private_key(ec.SECP256R1())
    node = certificate("lpanel-node-web-01", node_key, ca_key, "CA")
    write_pair(settings.node_pki, "node", node, node_key)
    panel_key = ec.generate_private_key(ec.SECP256R1())
    panel = certificate("lpanel-panel", panel_key, ca_key, "CA")
    write_pair(settings.node_pki, "panel-client", panel, panel_key)
    pin = urlsafe_b64encode(ca.fingerprint(SHA256())).decode().rstrip("=")
    return pin, {
        "cert_pem": node.public_bytes(serialization.Encoding.PEM).decode(),
        "fingerprint": node.fingerprint(SHA256()).hex(),
    }


def test_server_token_lifecycle_and_revocation(
    settings: Settings,
    fake_agent: FakeAgent,
    pki: tuple[str, dict[str, str]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(nodes, "release_version", lambda: "0.4.0-beta.1")

    async def scenario() -> None:
        pin, signed_cert = pki
        app = create_app(settings)
        async with (
            fake_agent.serve(),
            AsyncClient(transport=ASGITransport(app=app), base_url=ADMIN_URL) as admin,
            AsyncClient(transport=ASGITransport(app=app), base_url=PANEL_URL) as node,
        ):
            assert (await admin.get(LIST, headers=ADMIN_HEADERS)).json() == {
                "items": [],
                "documentation_url": "https://github.com/ludomtechnologies/Lpanel-OSS/blob/v0.4.0-beta.1/docs/NODES.md",
            }
            fake_agent.queue_result({"pin": pin})
            issue = await admin.post(TOKENS, headers=ADMIN_HEADERS)
            assert issue.status_code == 201, issue.text
            assert issue.headers["Cache-Control"] == "no-store"
            issued = issue.json()
            token = issued["token"]
            assert token.startswith(f"LPN1.{pin}.")
            assert datetime.fromisoformat(issued["expires_at"]) > datetime.now(UTC)
            command = issued["install_command"]
            assert "/releases/download/v0.4.0-beta.1/install.sh" in command
            assert "--role node --panel-url https://panel.example.test" in command
            assert token not in command
            with Session(app.state.db) as db:
                stored = db.scalar(select(NodeJoinToken))
                assert stored.secret_hash == token_hash(token.rsplit(".", 1)[1])
            assert token not in (await admin.get(LIST, headers=ADMIN_HEADERS)).text
            assert (await admin.get(TOKENS, headers=ADMIN_HEADERS)).status_code == 405

            payload = {**JOIN_PAYLOAD, "token": token}
            invalid = await node.post(
                JOIN, json={**payload, "address": "169.254.169.254"}
            )
            assert invalid.status_code == 422
            assert token not in invalid.text
            fake_agent.queue_error("validation", "Invalid CSR.")
            assert (await node.post(JOIN, json=payload)).status_code == 422
            fake_agent.queue_result(signed_cert)
            joined = await node.post(JOIN, json=payload)
            assert joined.status_code == 201, joined.text
            assert joined.headers["Cache-Control"] == "no-store"
            result = joined.json()
            node_id, install_secret = result["node_id"], result["install_secret"]
            assert result["panel_source_ips"] == ["10.0.0.2", "203.0.113.2"]
            assert result["proxy_source_ips"] == result["panel_source_ips"]
            assert result["heartbeat_interval"] == 15
            assert result["web_stack"] == "fpm"
            assert result["node_cert_pem"] == signed_cert["cert_pem"]
            changed_csr = {**payload, "csr_pem": "Different CSR"}
            assert (await node.post(JOIN, json=changed_csr)).status_code == 401
            assert [call["op"] for call in fake_agent.calls] == [
                "pki.ca_pin",
                "pki.sign_node_csr",
                "pki.sign_node_csr",
            ]
            assert (
                await node.get(
                    f"{JOIN}/status", headers={"Authorization": "Bearer " + "a" * 43}
                )
            ).status_code == 401
            status_headers = {"Authorization": f"Bearer {install_secret}"}
            status = await node.get(f"{JOIN}/status", headers=status_headers)
            assert status.json() == {"status": "pending", "last_error": ""}
            with Session(app.state.db) as db:
                server = db.get(Node, node_id)
                assert server.install_secret_hash == token_hash(install_secret)
                db.expunge(server)

            listing = await admin.get(LIST, headers=ADMIN_HEADERS)
            assert listing.json()["items"] == [
                {
                    "id": node_id,
                    "name": "web-01",
                    "types": ["app", "web"],
                    "network": "private",
                    "address": "10.0.0.5",
                    "port": 7443,
                    "status": "pending",
                    "last_seen_at": None,
                    "version": "0.4.0",
                }
            ]
            assert all(
                secret not in listing.text
                for secret in (install_secret, token, signed_cert["fingerprint"])
            )
            readings_url = f"/api/admin/monitoring/servers/node:{node_id}/samples"
            no_data = await admin.get(readings_url, headers=ADMIN_HEADERS)
            assert no_data.status_code == 200 and no_data.json()["sampled_at"] is None
            stop = asyncio.Event()
            sampled_at = int(time())

            async def respond(
                target: Node, _context: ssl.SSLContext
            ) -> node_health.Heartbeat:
                assert target.id == node_id
                stop.set()
                return node_health.Heartbeat(
                    status="ok",
                    version="0.4.1",
                    monitoring=Sample(at=sampled_at, values={"cpu.total": 42.0}),
                )

            with monkeypatch.context() as patch:
                patch.setattr(node_health, "read_heartbeat", respond)
                await node_health.run(app.state.db, settings, stop)
            readings = (await admin.get(readings_url, headers=ADMIN_HEADERS)).json()
            assert readings["sampled_at"] == sampled_at
            assert readings["buckets"][-1]["values"] == {"cpu.total": 42.0}
            assert (await node.get(f"{JOIN}/status", headers=status_headers)).json()[
                "status"
            ] == "online"
            # A node can report a heartbeat before its local activation commits.
            assert (await node.post(JOIN, json=payload)).json() == result
            for expected in ("degraded", "degraded", "offline"):
                node_health._record_results(app.state.db, settings, [(server, None)])
                row = (await admin.get(LIST, headers=ADMIN_HEADERS)).json()["items"][0]
                assert row["status"] == expected
                assert row["version"] == "0.4.1"
                assert row["last_seen_at"]

            remove_path = f"{LIST}/{node_id}"
            assert (
                await admin.delete(
                    remove_path, headers={"Cookie": ADMIN_HEADERS["Cookie"]}
                )
            ).status_code == 403
            assert (
                await admin.delete(remove_path, headers=ADMIN_HEADERS)
            ).status_code == 204
            node_health._record_results(
                app.state.db,
                settings,
                [(server, node_health.Heartbeat(status="ok", version="0.4.2"))],
            )
            assert (await admin.get(LIST, headers=ADMIN_HEADERS)).json()["items"] == []
            assert (
                await node.get(f"{JOIN}/status", headers=status_headers)
            ).status_code == 401
            assert (await node.post(JOIN, json=payload)).status_code == 401
            assert (
                await admin.delete(remove_path, headers=ADMIN_HEADERS)
            ).status_code == 404
            with Session(app.state.db) as db:
                records = list(db.scalars(select(AuditLog).order_by(AuditLog.id)))
                assert [(entry.action, entry.user_id) for entry in records] == [
                    ("nodes.token_create", 1),
                    ("nodes.join", None),
                    ("nodes.remove", 1),
                ]
                assert all(
                    secret not in str(entry.details)
                    for entry in records
                    for secret in (token, install_secret)
                )

    asyncio.run(scenario())


def test_lost_join_response_can_be_recovered_at_the_server_limit(
    settings: Settings,
    fake_agent: FakeAgent,
    pki: tuple[str, dict[str, str]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    lost: nodes.NodeJoined | None = None

    class DropJoinResponse(ASGITransport):
        async def handle_async_request(self, request: Request) -> Response:
            nonlocal lost
            response = await super().handle_async_request(request)
            if request.url.path == JOIN and lost is None:
                assert response.status_code == 201
                lost = nodes.NodeJoined.model_validate_json(await response.aread())
                raise ReadError("connection closed after enrollment committed")
            return response

    async def scenario() -> None:
        app = create_app(settings)
        monkeypatch.setattr(
            app.state.license,
            "status",
            lambda: LicenseStatus(state="active", message="Active", max_servers=1),
        )
        async with (
            fake_agent.serve(),
            AsyncClient(transport=DropJoinResponse(app=app)) as client,
        ):
            fake_agent.queue_result({"pin": pki[0]})
            issued = await client.post(ADMIN_URL + TOKENS, headers=ADMIN_HEADERS)
            token = issued.json()["token"]
            payload = {**JOIN_PAYLOAD, "token": token}
            fake_agent.queue_result(pki[1])
            with pytest.raises(ReadError):
                await client.post(PANEL_URL + JOIN, json=payload)
            assert lost is not None
            with Session(app.state.db) as db:
                assert db.scalar(select(NodeJoinToken)) is None
                receipt = db.scalar(select(NodeJoinReceipt))
                assert receipt.secret_hash == token_hash(token.rsplit(".", 1)[1])
                assert receipt.node_id == lost.node_id

            for change in ({"csr_pem": "Different CSR"}, {"address": "10.0.0.6"}):
                denied = await client.post(PANEL_URL + JOIN, json={**payload, **change})
                assert denied.status_code == 401
                assert lost.install_secret not in denied.text
            recovered = await client.post(PANEL_URL + JOIN, json=payload)
            assert recovered.status_code == 201, recovered.text
            assert recovered.json() == lost.model_dump(mode="json")
            assert recovered.headers["Cache-Control"] == "no-store"
            assert [call["op"] for call in fake_agent.calls] == [
                "pki.ca_pin",
                "pki.sign_node_csr",
            ]
            with Session(app.state.db) as db, db.begin():
                assert list(db.scalars(select(Node.id))) == [lost.node_id]
                assert (
                    len(
                        list(
                            db.scalars(
                                select(AuditLog).where(AuditLog.action == "nodes.join")
                            )
                        )
                    )
                    == 1
                )
                db.execute(update(NodeJoinReceipt).values(expires_at=utcnow()))
            assert (
                await client.post(PANEL_URL + JOIN, json=payload)
            ).status_code == 401

    asyncio.run(scenario())


def test_node_join_limits_invalid_tokens_without_database_access_or_nat_lockout(
    settings: Settings,
    fake_agent: FakeAgent,
    pki: tuple[str, dict[str, str]],
) -> None:
    async def scenario() -> None:
        app = create_app(settings)
        async with (
            fake_agent.serve(),
            AsyncClient(transport=ASGITransport(app=app), base_url=ADMIN_URL) as admin,
            AsyncClient(transport=ASGITransport(app=app), base_url=PANEL_URL) as node,
        ):
            fake_agent.queue_result({"pin": pki[0]})
            issued = await admin.post(TOKENS, headers=ADMIN_HEADERS)
            assert issued.status_code == 201
            token = issued.json()["token"]
            # Active issued digests remain eligible after an API restart.
            app.state.node_joins = nodes.JoinAdmission()
            await app.state.node_joins.load(app.state.db)

            def fail_on_connect(*_: object) -> None:
                pytest.fail("Invalid or over-quota joins must not connect to SQLite")

            event.listen(app.state.db, "connect", fail_on_connect)
            try:
                nonexistent = f"LPN1.{pki[0]}.{'x' * 43}"
                for invalid in ["malformed", *([nonexistent] * 4)]:
                    response = await node.post(
                        JOIN, json={**JOIN_PAYLOAD, "token": invalid}
                    )
                    assert response.status_code == 401
                for invalid in ["malformed", nonexistent]:
                    response = await node.post(
                        JOIN, json={**JOIN_PAYLOAD, "token": invalid}
                    )
                    assert response.status_code == 429
            finally:
                event.remove(app.state.db, "connect", fail_on_connect)

            fake_agent.queue_result(pki[1])
            assert (
                await node.post(JOIN, json={**JOIN_PAYLOAD, "token": token})
            ).status_code == 201
            for _ in range(4):
                assert (
                    await node.post(JOIN, json={**JOIN_PAYLOAD, "token": token})
                ).status_code == 201
            event.listen(app.state.db, "connect", fail_on_connect)
            assert (
                await node.post(JOIN, json={**JOIN_PAYLOAD, "token": token})
            ).status_code == 429

    asyncio.run(scenario())


def test_node_join_returns_fast_503_during_database_write_contention(
    settings: Settings,
    fake_agent: FakeAgent,
    pki: tuple[str, dict[str, str]],
) -> None:
    async def scenario() -> None:
        app = create_app(settings)
        async with (
            fake_agent.serve(),
            AsyncClient(transport=ASGITransport(app=app)) as client,
        ):
            fake_agent.queue_result({"pin": pki[0]})
            issued = await client.post(ADMIN_URL + TOKENS, headers=ADMIN_HEADERS)
            assert issued.status_code == 201
            payload = {**JOIN_PAYLOAD, "token": issued.json()["token"]}
            fake_agent.queue_result(pki[1])
            engine = create_db_engine(settings.db_url)
            busy_timeouts: list[int] = []

            @event.listens_for(app.state.db, "before_cursor_execute")
            def record_write_timeout(connection, _cursor, statement, *_args) -> None:
                if statement == "BEGIN IMMEDIATE":
                    raw_connection = connection.connection.driver_connection
                    with closing(
                        raw_connection.execute("PRAGMA busy_timeout")
                    ) as cursor:
                        busy_timeouts.append(cursor.fetchone()[0])

            with (
                engine.connect().execution_options(sqlite_begin_immediate=True) as lock,
                lock.begin(),
            ):
                response = await asyncio.wait_for(
                    client.post(PANEL_URL + JOIN, json=payload), timeout=10
                )
                assert response.status_code == 503
                assert busy_timeouts == [100]
                assert [call["op"] for call in fake_agent.calls] == [
                    "pki.ca_pin",
                    "pki.sign_node_csr",
                ]
            fake_agent.queue_result(pki[1])
            assert (
                await client.post(PANEL_URL + JOIN, json=payload)
            ).status_code == 201

    asyncio.run(scenario())


@pytest.mark.parametrize("key_contents", [None, "invalid key\n"])
def test_token_issuance_requires_a_trusted_release_key(
    settings: Settings,
    fake_agent: FakeAgent,
    release_key: Path,
    key_contents: str | None,
) -> None:
    if key_contents is None:
        release_key.unlink()
    else:
        release_key.write_text(key_contents)

    async def scenario() -> None:
        app = create_app(settings)
        async with AsyncClient(
            transport=ASGITransport(app=app), base_url=ADMIN_URL
        ) as client:
            response = await client.post(TOKENS, headers=ADMIN_HEADERS)
        assert response.status_code == 503
        assert "trusted release signing key" in response.json()["detail"]
        assert not fake_agent.calls
        with Session(app.state.db) as db:
            assert db.scalar(select(NodeJoinToken)) is None

    asyncio.run(scenario())


@pytest.mark.parametrize(
    "case",
    [
        "valid",
        "missing_signature",
        "bad_signature",
        "missing_checksum",
        "modified_installer",
    ],
)
def test_install_command_runs_only_verified_installer(
    settings: Settings, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    monkeypatch.setattr(nodes, "release_version", lambda: "0.4.0-beta.1")
    bin_dir = tmp_path / "bin"
    assets = tmp_path / "assets"
    bin_dir.mkdir()
    assets.mkdir()
    installer = 'touch "$FIXTURE/installer-ran"\n'
    digest = sha256(installer.encode()).hexdigest()
    manifest = f"{digest}  lpanel-0.4.0-beta.1-linux-amd64.tar.gz\n"
    if case != "missing_checksum":
        manifest += f"{digest}  install.sh\n"
    (tmp_path / "signed-manifest").write_text(manifest)
    (assets / "SHA256SUMS").write_text(manifest)
    if case != "missing_signature":
        signature = (
            "invalid" if case == "bad_signature" else "trusted fixture signature"
        )
        (assets / "SHA256SUMS.minisig").write_text(signature)
    (assets / "install.sh").write_text(
        installer + "# changed after signing\n"
        if case == "modified_installer"
        else installer
    )

    # Stub downloads, release signature verification, and sudo. The verified
    # manifest still has to pass the real checksum checker before sudo runs.
    for name, script in {
        "curl": """\
[[ $# == 9 && "$7" == -o && "$9" == "$RELEASE_URL/$8" ]] || exit 1
cp -- "$FIXTURE/assets/$8" "$8"
""",
        "minisign": """\
[[ "$*" == "-Vm SHA256SUMS -P $RELEASE_KEY" ]] &&
cmp SHA256SUMS "$FIXTURE/signed-manifest" &&
[[ "$(cat SHA256SUMS.minisig)" == 'trusted fixture signature' ]]
""",
        "sudo": """\
touch "$FIXTURE/sudo-ran"
cd "$FIXTURE" || exit 1
exec "$@"
""",
    }.items():
        path = bin_dir / name
        path.write_text(f"#!/usr/bin/env bash\n{script}")
        path.chmod(0o755)

    command = tmp_path / "run-installer.sh"
    command.write_text(nodes._install_command(settings))
    result = subprocess.run(
        ["bash", str(command)],
        cwd=tmp_path,
        env={
            **os.environ,
            "PATH": f"{bin_dir}:{os.environ['PATH']}",
            "FIXTURE": str(tmp_path),
            "RELEASE_KEY": RELEASE_KEY,
            "RELEASE_URL": "https://github.com/ludomtechnologies/Lpanel-OSS/releases/download/v0.4.0-beta.1",
        },
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    assert (result.returncode == 0) == (case == "valid"), result.stderr
    assert (tmp_path / "sudo-ran").exists() == (case == "valid")
    assert (tmp_path / "installer-ran").exists() == (case == "valid")
    assert not (tmp_path / "install.sh").exists()


def test_node_routes_enforce_host_csrf_limit_and_expiry(
    settings: Settings,
    fake_agent: FakeAgent,
    pki: tuple[str, dict[str, str]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def scenario() -> None:
        app = create_app(settings)
        async with (
            fake_agent.serve(),
            AsyncClient(transport=ASGITransport(app=app), base_url=ADMIN_URL) as admin,
            AsyncClient(transport=ASGITransport(app=app), base_url=PANEL_URL) as node,
        ):
            assert (await node.get(LIST, headers=ADMIN_HEADERS)).status_code == 403
            assert (await admin.get(LIST)).status_code == 401
            client_headers = {"Cookie": f"{SESSION_COOKIE}=client-session"}
            assert (await admin.get(LIST, headers=client_headers)).status_code in {
                401,
                403,
            }
            assert (
                await admin.post(TOKENS, headers={"Cookie": ADMIN_HEADERS["Cookie"]})
            ).status_code == 403
            fake_agent.queue_result({"pin": pki[0]})
            token = (await admin.post(TOKENS, headers=ADMIN_HEADERS)).json()["token"]
            payload = {**JOIN_PAYLOAD, "token": token}
            assert (await admin.post(JOIN, json=payload)).status_code == 404
            with monkeypatch.context() as patch:
                patch.setattr(
                    app.state.license,
                    "status",
                    lambda: LicenseStatus(
                        state="active", message="Active", max_servers=0
                    ),
                )
                assert (await node.post(JOIN, json=payload)).status_code == 409
            with Session(app.state.db) as db, db.begin():
                db.execute(
                    update(NodeJoinToken).values(
                        expires_at=utcnow() - timedelta(seconds=1)
                    )
                )
            for _ in range(4):
                assert (await node.post(JOIN, json=payload)).status_code == 401
            assert (await node.post(JOIN, json=payload)).status_code == 429
            assert [call["op"] for call in fake_agent.calls] == ["pki.ca_pin"]

    asyncio.run(scenario())


@pytest.mark.parametrize("names", [("first", "second"), ("first", "first")])
def test_concurrent_joins_create_one_enrollment(
    settings: Settings,
    fake_agent: FakeAgent,
    pki: tuple[str, dict[str, str]],
    names: tuple[str, str],
) -> None:
    async def scenario() -> None:
        app = create_app(settings)
        async with (
            fake_agent.serve(),
            AsyncClient(transport=ASGITransport(app=app)) as client,
        ):
            fake_agent.queue_result({"pin": pki[0]})
            issued = await client.post(ADMIN_URL + TOKENS, headers=ADMIN_HEADERS)
            token = issued.json()["token"]
            release_signatures = asyncio.Event()
            requests = 0

            async def sign() -> AgentReply:
                nonlocal requests
                requests += 1
                if requests == 2:
                    release_signatures.set()
                await asyncio.wait_for(release_signatures.wait(), 5)
                return {
                    "ok": True,
                    "result": {
                        "cert_pem": pki[1]["cert_pem"],
                        "fingerprint": pki[1]["fingerprint"],
                    },
                }

            for _ in range(2):
                fake_agent.queue_response(sign())

            async def join(name: str) -> Response:
                return await client.post(
                    PANEL_URL + JOIN,
                    json={**JOIN_PAYLOAD, "token": token, "name": name},
                )

            responses = await asyncio.gather(*(join(name) for name in names))
            assert requests == 2
            # A contending request may hit the short SQLite lock timeout.
            # Retry once both requests have settled, as the installer does.
            for index, response in enumerate(responses):
                if response.status_code == 503:
                    assert response.json()["detail"] == (
                        "Server enrollment is busy. Try again shortly."
                    )
                    responses[index] = await join(names[index])
            if names[0] == names[1]:
                assert [response.status_code for response in responses] == [201, 201]
                assert responses[0].json() == responses[1].json()
            else:
                assert sorted(response.status_code for response in responses) == [
                    201,
                    401,
                ]
            listed = await client.get(ADMIN_URL + LIST, headers=ADMIN_HEADERS)
            assert len(listed.json()["items"]) == 1

    asyncio.run(scenario())


def test_heartbeat_checks_pin_before_sending_http(
    settings: Settings, pki: tuple[str, dict[str, str]]
) -> None:
    async def scenario() -> None:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(
            settings.node_pki / "node.pem", settings.node_pki / "node.key"
        )
        context.load_verify_locations(cafile=settings.node_pki / "ca.pem")
        context.verify_mode = ssl.CERT_REQUIRED
        requests = []
        values = {f"cpu.core.{core}": 33.5 for core in range(256)}
        readings = {"at": int(time()), "values": values}

        async def heartbeat(
            reader: asyncio.StreamReader, writer: asyncio.StreamWriter
        ) -> None:
            try:
                data = await reader.readuntil(b"\r\n\r\n")
                requests.append(data.splitlines()[0])
                result = json.dumps(
                    {"status": "ok", "version": "0.4.2", "monitoring": readings}
                ).encode()
                assert len(result) > 4096
                writer.write(
                    b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(result)
                    + result
                )
                await writer.drain()
            except asyncio.IncompleteReadError:
                pass
            finally:
                writer.close()
                with suppress(OSError):
                    await writer.wait_closed()

        async with await asyncio.start_server(
            heartbeat, "127.0.0.1", 0, ssl=context
        ) as server:
            port = server.sockets[0].getsockname()[1]
            node = Node(address="127.0.0.1", port=port, cert_fingerprint="0" * 64)
            panel = node_health._tls_context(settings)
            assert await node_health.read_heartbeat(node, panel) is None
            assert requests == []
            node.cert_fingerprint = pki[1]["fingerprint"]
            result = await node_health.read_heartbeat(node, panel)
            assert result is not None and result.version == "0.4.2"
            assert result.monitoring is not None and result.monitoring.values == values
            assert requests == [b"GET /v1/heartbeat HTTP/1.1"]

    asyncio.run(scenario())
