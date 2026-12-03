import json
import socket
import ssl
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
)

from lpanel.services import author_host

HEALTH_FIXTURE = (
    Path(__file__).resolve().parents[2] / "docs" / "author-health-fixture.json"
).read_bytes()
HEALTH: dict[str, object] = json.loads(HEALTH_FIXTURE)


@pytest.mark.parametrize(
    ("status", "payload", "expected"),
    [
        (200, {"status": "ok", "operations_protocol": "v1"}, "healthy status"),
        (200, {**HEALTH, "code": "incompatible_schema"}, "healthy status"),
        (200, {**HEALTH, "protocol_version": 2}, "compatible schemas"),
        (200, {**HEALTH, "protocol_version": True}, "compatible schemas"),
        (200, {**HEALTH, "protocol_version": 1.0}, "compatible schemas"),
        (200, {**HEALTH, "portal_revision": ["0013", "0014"]}, "compatible schemas"),
        (200, {**HEALTH, "operations_revision": "0014"}, "compatible schemas"),
        (503, HEALTH, "HTTP 503"),
        (
            200,
            HEALTH,
            (
                f"Author revision {HEALTH['author_revision']}, "
                f"portal revision {HEALTH['portal_revision']}, operations protocol v1."
            ),
        ),
    ],
)
def test_author_schema_health(
    status: int, payload: dict[str, object], expected: str
) -> None:
    client, server = socket.socketpair()
    with client, server:
        body = json.dumps(payload).encode()
        server.sendall(
            f"HTTP/1.1 {status} Fixture\r\nContent-Length: {len(body)}\r\n\r\n".encode()
            + body
        )
        if expected.startswith("Author revision"):
            assert (
                author_host.response(client, "author.example.test", "/health")
                == expected
            )
        else:
            with pytest.raises(ValueError, match=expected):
                author_host.response(client, "author.example.test", "/health")
        assert b"Host: author.example.test\r\n" in server.recv(1024)


def test_author_listener_check_requires_isolated_services_without_tcp(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    apinet = tmp_path / "101" / "net"
    webnet = tmp_path / "102" / "net"
    for directory in (apinet, webnet):
        directory.mkdir(parents=True)
        (directory / "tcp").write_text("  sl  local_address rem_address st\n")
    monkeypatch.setattr(author_host, "_PROC", tmp_path)
    monkeypatch.setattr(author_host.os, "geteuid", lambda: 0)

    def docker(*argv: str) -> list[str]:
        if argv[0] == "ps":
            return ["a" * 12, "b" * 12, "c" * 12]
        return [
            '101 "none" "api" [{"Source":"/run/lpanel-author"}]',
            '102 "none" "web" [{"Source":"/run/lpanel-author/web.sock"}]',
            '103 "host" "api" [{"Source":"/run/lpanel-account"},{"Type":"tmpfs"}]',
        ]

    monkeypatch.setattr(author_host, "_docker", docker)
    assert "no TCP listeners" in author_host._listeners()
    (webnet / "tcp6").write_text(
        "  sl  local_address rem_address st\n 0: 0:2020 0:0 0A\n"
    )
    with pytest.raises(ValueError, match="web has a TCP listener"):
        author_host._listeners()


@pytest.mark.parametrize(
    ("broken_path", "stale_path"),
    [(None, None), ("/", None), ("/health", None), (None, "/health")],
)
def test_ingress_requires_both_local_https_routes(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    broken_path: str | None,
    stale_path: str | None,
) -> None:
    domain = "author.example.test"
    generation = "a" * 32
    key = Ed25519PrivateKey.generate()
    subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, domain)])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .sign(key, algorithm=None)
    )
    certificate = tmp_path / "origin.pem"
    certificate.write_bytes(cert.public_bytes(Encoding.PEM))
    private_key = tmp_path / "key.pem"
    private_key.write_bytes(
        key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    )
    sni: list[str | None] = []
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate, private_key)
    context.sni_callback = lambda _, name, __: sni.append(name)
    create_connection = socket.create_connection
    with socket.socket() as listener, ThreadPoolExecutor(max_workers=1) as pool:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(5)

        def connect(target: tuple[str, int], *, timeout: float) -> socket.socket:
            assert target == ("127.0.0.1", 443)
            return create_connection(listener.getsockname(), timeout=timeout)

        def serve() -> None:
            for path in ("/", "/health"):
                conn, _ = listener.accept()
                with conn, context.wrap_socket(conn, server_side=True) as tls:
                    tls.settimeout(5)
                    with tls.makefile("rb") as request:
                        assert request.readline() == f"GET {path} HTTP/1.1\r\n".encode()
                        assert request.readline() == f"Host: {domain}\r\n".encode()
                        assert request.readline() == b"Connection: close\r\n"
                        assert request.readline() == b"\r\n"
                    status = 502 if path == broken_path else 200
                    body = HEALTH_FIXTURE if path == "/health" else b"Author site"
                    served_generation = "0" * 32 if path == stale_path else generation
                    tls.sendall(
                        (
                            f"HTTP/1.1 {status} Fixture\r\n"
                            f"X-Lpanel-Author-Generation: {served_generation}\r\n"
                            f"Content-Length: {len(body)}\r\n\r\n"
                        ).encode()
                        + body
                    )

        monkeypatch.setattr(socket, "create_connection", connect)
        served = pool.submit(serve)
        results = list(author_host.ingress_checks(domain, certificate, generation))
        served.result(timeout=5)
    assert sni == [domain, domain]
    assert [passed for _, passed, _ in results] == [
        broken_path != "/",
        broken_path != "/health" and stale_path != "/health",
    ]
