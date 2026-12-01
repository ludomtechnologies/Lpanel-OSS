import importlib.util
import json
import os
import subprocess
import sys
from base64 import urlsafe_b64decode
from collections.abc import Callable, Iterator
from datetime import datetime, timedelta
from itertools import permutations
from pathlib import Path
from random import Random
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from fakes.account_portal import (
    ALPHABET,
    Activation,
    FakeAccountPortal,
    LicenseSeed,
    ScriptedResponse,
    Settings,
    check_symbol,
    format_key,
    normalize_key,
)
from fastapi.testclient import TestClient
from pydantic import ValidationError

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "docs" / "contract-fixtures"


def load_cases(name: str) -> list[dict[str, Any]]:
    document = json.loads((FIXTURES / f"{name}.json").read_text())
    assert document["schema_version"] == 1
    if name != "normalization":
        assert document["endpoint"] == f"/api/v1/licenses/{name}"
        assert all(
            case["request"]["path"] == document["endpoint"]
            for case in document["cases"]
        )
    return document["cases"]


ENDPOINT_CASES = [
    case for name in ("activate", "refresh", "deactivate") for case in load_cases(name)
]
NORMALIZATION_CASES = load_cases("normalization")
ACTIVATE_SUCCESS = next(
    case for case in ENDPOINT_CASES if case["id"] == "activate-success"
)


def verify_token(token: str, public_key: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    def decode(segment: str) -> bytes:
        return urlsafe_b64decode(segment + "=" * (-len(segment) % 4))

    header, claims, signature = token.split(".")
    key = load_pem_public_key(public_key.read_bytes())
    assert isinstance(key, Ed25519PublicKey)
    key.verify(decode(signature), f"{header}.{claims}".encode("ascii"))
    return json.loads(decode(header)), json.loads(decode(claims))


def fixture_portal(case: dict[str, Any]) -> FakeAccountPortal:
    setup = case["setup"]
    now = datetime.fromisoformat(setup["now"])
    signer = setup["signing_key"]
    portal = FakeAccountPortal(
        license_seed=LicenseSeed.model_validate(setup["license"])
        if setup["license"]
        else None,
        activation=Activation(**setup["activation"]) if setup["activation"] else None,
        settings=Settings.model_validate(setup["settings"]),
        kid=signer["kid"] if signer["configured"] else None,
        now=lambda: now,
    )
    limits = setup["rate_limits"]
    if limits["ip_count_current_minute"] or limits["key_count_current_hour"]:
        portal.seed_rate_limits(
            case["request"]["ip"],
            case["request"]["json"]["key"],
            ip_count=limits["ip_count_current_minute"],
            key_count=limits["key_count_current_hour"],
        )
    return portal


@pytest.mark.parametrize("case", ENDPOINT_CASES, ids=lambda case: case["id"])
def test_portal_contract(case: dict[str, Any], tmp_path: Path) -> None:
    portal = fixture_portal(case)
    initial_binding = portal.activation.snapshot() if portal.activation else None
    request = case["request"]
    with TestClient(portal.app, client=(request["ip"], 12345)) as client:
        response = client.request(
            request["method"],
            request["path"],
            headers={"Content-Type": request["content_type"]},
            **(
                {"json": request["json"]}
                if "json" in request
                else {"content": request["raw_body"]}
            ),
        )
        if portal.kid is None:
            # The shared 503 examples have valid bodies. Check the precedence too.
            malformed = client.post(request["path"], content="{")
            assert malformed.status_code == 503
            assert malformed.json() == case["response"]["body"]

    assert response.status_code == case["response"]["status"]
    actual = response.json()
    expected = case["response"]["body"].copy()
    if expected.get("license_token") == "{{license_token}}":
        key_dir = tmp_path / "test-release" / "packaging" / "license-keys"
        key_dir.mkdir(parents=True)
        key_path = key_dir / f"{case['expected_token']['header']['kid']}.pem"
        key_path.write_bytes(portal.public_key_pem())
        token = actual["license_token"]
        header, claims = verify_token(token, key_path)
        assert header == case["expected_token"]["header"]
        assert claims == case["expected_token"]["claims"]
        expected["license_token"] = token
    assert actual == expected

    if "expected_audit" in case:
        audit = case["expected_audit"].copy()
        assert len(portal.events) == audit.pop("license_event_count")
        assert portal.audit == [audit]
    elif response.status_code == 200 and actual["status"] == "released":
        assert portal.activation is not None
        assert portal.activation.released_at == portal.now()
        assert [event["action"] for event in portal.events] == ["deactivated"]
    elif response.status_code == 200:
        assert portal.activation is not None
        assert portal.activation.released_at is None
        assert (
            portal.activation.server_fingerprint
            == request["json"]["server_fingerprint"]
        )
        assert portal.activation.last_seen_at == portal.now()
        action = "activated" if request["path"].endswith("/activate") else "refreshed"
        assert [event["action"] for event in portal.events] == [action]
        assert portal.activation.details == {
            field: value
            for field, value in request["json"].items()
            if field not in ("key", "server_fingerprint")
        }
    else:
        assert (
            portal.activation.snapshot() if portal.activation else None
        ) == initial_binding
        events = []
        if response.status_code in (402, 403, 409):
            if request["path"].endswith("/activate"):
                events = ["activation_denied"]
            elif request["path"].endswith("/refresh"):
                events = ["refresh_denied"]
        assert [event["action"] for event in portal.events] == events
        assert portal.audit == portal.events
    for secret in (
        request.get("json", {}).get("key"),
        (case["setup"]["license"] or {}).get("key"),
    ):
        if secret:
            assert secret not in response.text
            assert secret not in json.dumps([portal.audit, portal.events])


def test_scripted_response_preserves_binding_and_uses_endpoint_queue() -> None:
    case = ACTIVATE_SUCCESS
    portal = fixture_portal(case)
    request = case["request"]["json"]
    request_path = case["request"]["path"]
    failure = {"code": "suspended", "message": "Contact support"}
    portal.queue_response("activate", ScriptedResponse(status=403, body=failure))
    with TestClient(portal.app) as client:
        refresh = client.post(
            "/api/v1/licenses/refresh",
            json={
                **request,
                "stats": {"accounts": 0, "sites": 0, "apps": 0, "servers": 0},
            },
        )
        assert refresh.status_code == 409
        assert refresh.json()["code"] == "not_activated"
        denied = client.post(request_path, json=request)
        assert denied.status_code == 403
        assert denied.json() == failure
        assert portal.activation is None
        assert client.post(request_path, json=request).status_code == 200
        assert (
            client.post(
                "/api/v1/licenses/refresh",
                json={
                    **request,
                    "stats": {"accounts": 0, "sites": 0, "apps": 0, "servers": 0},
                },
            ).status_code
            == 200
        )
        release = {name: request[name] for name in ("key", "server_fingerprint")}
        assert client.post("/api/v1/licenses/deactivate", json=release).json() == {
            "status": "released"
        }
        assert (
            client.post("/api/v1/licenses/deactivate", json=release).json()["code"]
            == "not_activated"
        )
        assert client.post(request_path, json=request).status_code == 200


@pytest.mark.parametrize(
    "body",
    [
        {"detail": "Denied"},
        {"code": "suspended"},
        {"message": "Denied"},
        {"code": "suspended", "message": "Denied", "detail": "extra"},
        {"code": 403, "message": "Denied"},
        {"code": "suspended", "message": None},
        ["suspended", "Denied"],
    ],
)
def test_scripted_errors_require_exact_string_envelope(body: Any) -> None:
    with pytest.raises(ValidationError, match="Scripted errors require"):
        ScriptedResponse(status=403, body=body)


def test_cli_rejects_invalid_script_without_echoing_its_body(tmp_path: Path) -> None:
    script = tmp_path / "script.json"
    key = ACTIVATE_SUCCESS["request"]["json"]["key"]
    script.write_text(
        json.dumps({"activate": [{"status": 403, "body": {"detail": key}}]})
    )
    public_key = tmp_path / "public.pem"
    result = subprocess.run(
        [
            sys.executable,
            str(ROOT / "tests" / "fakes" / "account_portal.py"),
            "--ssl-certfile",
            str(tmp_path / "tls.pem"),
            "--ssl-keyfile",
            str(tmp_path / "tls.key"),
            "--public-key",
            str(public_key),
            "--script",
            str(script),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 2
    assert "Invalid response script" in result.stderr
    assert key not in result.stderr
    assert not public_key.exists()


def test_queue_rejects_a_scripted_error_mutated_before_enqueue() -> None:
    case = ACTIVATE_SUCCESS
    portal = fixture_portal(case)
    reply = ScriptedResponse(
        status=403, body={"code": "suspended", "message": "Denied"}
    )
    assert isinstance(reply.body, dict)
    del reply.body["message"]
    with pytest.raises(ValidationError, match="Scripted errors require"):
        portal.queue_response("activate", reply)

    request = case["request"]
    with TestClient(portal.app) as client:
        assert client.post(request["path"], json=request["json"]).status_code == 200


def test_queued_scripted_error_keeps_validated_status_and_body() -> None:
    case = ACTIVATE_SUCCESS
    portal = fixture_portal(case)
    failure = {"code": "suspended", "message": "Denied"}
    reply = ScriptedResponse(status=403, body=failure)
    portal.queue_response("activate", reply)
    reply.status = 500
    assert isinstance(reply.body, dict)
    del reply.body["message"]

    request = case["request"]
    with TestClient(portal.app) as client:
        denied = client.post(request["path"], json=request["json"])
    assert denied.status_code == 403
    assert denied.json() == failure


def test_rate_buckets_use_canonical_keys_and_roll_over() -> None:
    case = ACTIVATE_SUCCESS
    portal = fixture_portal(case)
    request = case["request"]["json"]
    ip = case["request"]["ip"]
    path = case["request"]["path"]
    now = portal.now()
    portal.now = lambda: now
    portal.seed_rate_limits(ip, request["key"], ip_count=9, key_count=30)
    with TestClient(portal.app, client=(ip, 12345)) as client:
        request = {**request, "key": " -l-p-k-oI234-56789-abcde-fghjs "}
        assert client.post(path, json=request).status_code == 429
        now += timedelta(minutes=1)
        assert client.post(path, json=request).status_code == 429
        now += timedelta(hours=1)
        assert client.post(path, json=request).status_code == 200


def test_token_lifetime_setting_has_a_hard_30_day_cap() -> None:
    with pytest.raises(ValidationError):
        Settings(token_lifetime_days=31)


def test_token_lifetime_cannot_exceed_cap_after_portal_setup(tmp_path: Path) -> None:
    case = ACTIVATE_SUCCESS
    portal = fixture_portal(case)
    with pytest.raises(ValidationError, match="Instance is frozen"):
        portal.settings.token_lifetime_days = 31

    request = case["request"]
    with TestClient(portal.app) as client:
        response = client.post(request["path"], json=request["json"])
    assert response.status_code == 200
    key_path = tmp_path / f"{portal.kid}.pem"
    key_path.write_bytes(portal.public_key_pem())
    _, claims = verify_token(response.json()["license_token"], key_path)
    assert claims["exp"] - claims["iat"] == int(timedelta(days=30).total_seconds())


def assert_normalization(
    normalize: Callable[[str], str], raw: str, expected: str | None
) -> None:
    if expected is None:
        with pytest.raises(ValueError):
            normalize(raw)
    else:
        assert normalize(raw) == expected
        assert normalize(expected) == expected


@pytest.mark.parametrize("case", NORMALIZATION_CASES, ids=lambda case: case["id"])
def test_normalization_contract(case: dict[str, Any]) -> None:
    assert case["valid"] == (case["canonical"] is not None)
    assert_normalization(normalize_key, case["input"], case["canonical"])


def body_with_symbols(position: int, symbols: str) -> str:
    body = ("0" * position + symbols).ljust(20, "0")
    if position + len(symbols) <= 19:
        return body[:-1] + check_symbol(body[:-1])
    # To test mutations involving the last character, fix the desired check
    # symbol and vary the first payload symbol until the checksum matches it.
    for first in ALPHABET:
        candidate = first + body[1:]
        if check_symbol(candidate[:-1]) == candidate[-1]:
            return candidate
    raise AssertionError("No payload produces the requested check symbol")


def checksum_cases() -> Iterator[tuple[str, bool]]:
    random = Random(123)
    for _ in range(128):
        payload = "".join(random.choices(ALPHABET, k=19))
        yield format_key(payload + check_symbol(payload)), True
    for position in range(20):
        for original in ALPHABET:
            body = body_with_symbols(position, original)
            yield format_key(body), True
            for replacement in ALPHABET:
                if replacement != original:
                    yield (
                        format_key(
                            body[:position] + replacement + body[position + 1 :]
                        ),
                        False,
                    )
    for position in range(19):
        for left, right in permutations(ALPHABET, 2):
            body = body_with_symbols(position, left + right)
            yield format_key(body), True
            swapped = body[:position] + right + left + body[position + 2 :]
            yield format_key(swapped), {left, right} == {"0", "Z"}


def test_checksum_properties_match_installer() -> None:
    candidates = []
    for canonical, valid in checksum_cases():
        # Run the Python normalization path with formatting and case variations.
        assert_normalization(
            normalize_key, "  " + canonical.lower() + "\t", canonical if valid else None
        )
        candidates.append(f"{str(valid).lower()}\t{canonical}\n")
    subprocess.run(
        [
            "bash",
            str(ROOT / "tests" / "installer" / "normalization_test.sh"),
            "--canonical-stdin",
        ],
        input="".join(candidates),
        text=True,
        check=True,
    )


def test_account_reference_agrees_with_shared_cases_and_checksum_properties() -> None:
    checkout = Path(
        os.environ.get("LPANEL_ACCOUNT_CHECKOUT", str(ROOT.parent / "Lpanel-Account"))
    )
    reference = checkout / "tools" / "license_key_reference.py"
    if not reference.is_file() and "LPANEL_ACCOUNT_CHECKOUT" not in os.environ:
        pytest.skip("Private account checkout unavailable")
    spec = importlib.util.spec_from_file_location(
        "account_license_key_reference", reference
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    assert (ROOT / "docs" / "LICENSING.md").read_bytes() == (
        checkout / "docs" / "CONTRACT.md"
    ).read_bytes()
    mirrored = checkout / "docs" / "contract-fixtures"
    assert {path.name for path in FIXTURES.iterdir()} == {
        path.name for path in mirrored.iterdir()
    }
    for path in FIXTURES.iterdir():
        assert path.read_bytes() == (mirrored / path.name).read_bytes()
    for case in NORMALIZATION_CASES:
        assert_normalization(module.normalize, case["input"], case["canonical"])
    for canonical, valid in checksum_cases():
        assert_normalization(module.normalize, canonical, canonical if valid else None)
