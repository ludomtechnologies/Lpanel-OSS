"""Fetch portal decisions from an isolated, privileged subprocess."""

import http.client
import json
import platform
import socket
import sys
import time
from ipaddress import ip_address
from pathlib import Path
from typing import Literal, TypedDict
from urllib.parse import urlsplit

from lpanel.config import Settings
from lpanel.environment import environment_assignments
from lpanel.license import release_directory, release_version
from lpanel.license.token import FINGERPRINT, MAX_TOKEN_BYTES, json_object, verify_token

REFUSALS = {
    (402, "expired"),
    (403, "suspended"),
    (404, "unknown_key"),
    (409, "fingerprint_mismatch"),
    (409, "not_activated"),
}
ACTIVATION_REFUSALS = REFUSALS | {
    (403, "revoked"),
    (422, "validation_error"),
    (429, "rate_limited"),
    (503, "not_configured"),
}
_MAX_REPLY_BYTES = 2 * MAX_TOKEN_BYTES


class Renewed(TypedDict):
    outcome: Literal["renewed"]
    token: str


class Refused(TypedDict):
    outcome: Literal["refused"]
    code: str


class Unavailable(TypedDict):
    outcome: Literal["unavailable"]


def _request(
    settings: Settings,
    keys: Path,
    endpoint: Literal["activate", "refresh"],
    key: str,
    details: dict[str, object],
) -> Renewed | Refused | Unavailable:
    unavailable: Unavailable = {"outcome": "unavailable"}
    fingerprint = settings.server_fingerprint
    if not key or FINGERPRINT.fullmatch(fingerprint) is None:
        return unavailable

    try:
        portal = urlsplit(settings.account_url)
        if (
            portal.scheme != "https"
            or not portal.hostname
            or portal.username is not None
            or portal.query
            or portal.fragment
        ):
            return unavailable
        body = json.dumps({"key": key, "server_fingerprint": fingerprint, **details})
        connection = http.client.HTTPSConnection(
            portal.hostname, portal.port, timeout=10
        )
        try:
            connection.request(
                "POST",
                portal.path.rstrip("/") + "/api/v1/licenses/" + endpoint,
                body=body,
                headers={
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                },
            )
            response = connection.getresponse()
            status = response.status
            data = response.read(_MAX_REPLY_BYTES + 1)
        finally:
            connection.close()
        if len(data) > _MAX_REPLY_BYTES:
            return unavailable

        reply = json_object(data)
        if status == 200 or (status == 201 and endpoint == "activate"):
            token = reply.get("license_token")
            if reply.get("status") != "active" or not isinstance(token, str):
                return unavailable
            claims = verify_token(token.encode("ascii"), keys, fingerprint)
            if claims.status == "active" and claims.iat <= time.time() < claims.exp:
                return {"outcome": "renewed", "token": token}
        elif reply.keys() == {"code", "message"}:
            code, message = reply["code"], reply["message"]
            refusals = REFUSALS if endpoint == "refresh" else ACTIVATION_REFUSALS
            if (
                isinstance(code, str)
                and isinstance(message, str)
                and (status, code) in refusals
            ):
                return {"outcome": "refused", "code": code}
    except (OSError, http.client.HTTPException, ValueError, RecursionError):
        pass
    return unavailable


def refresh(
    settings: Settings,
    version: str,
    keys: Path,
    stats: dict[str, int],
    *,
    key: str | None = None,
) -> Renewed | Refused | Unavailable:
    return _request(
        settings,
        keys,
        "refresh",
        settings.license_key.get_secret_value() if key is None else key,
        {"version": version, "stats": stats},
    )


def activate(
    settings: Settings,
    version: str,
    keys: Path,
    key: str,
) -> Renewed | Refused | Unavailable:
    try:
        release = platform.freedesktop_os_release()
    except OSError:
        release = {}
    architecture = platform.machine()
    try:
        public_ip = str(ip_address(settings.public_ip))
    except ValueError:
        public_ip = None
    return _request(
        settings,
        keys,
        "activate",
        key,
        {
            "hostname": socket.getfqdn(),
            "public_ip": public_ip,
            "panel_domain": settings.panel_domain,
            "version": version,
            "os": (
                release.get("ID", "linux") + " " + release.get("VERSION_ID", "")
            ).strip(),
            "arch": {"x86_64": "amd64", "aarch64": "arm64"}.get(
                architecture, architecture
            ),
        },
    )


def _refresh_key(environment: str) -> str:
    key = ""
    for name, value, _, _ in environment_assignments(environment):
        if name == "LPANEL_LICENSE_KEY":
            key = value
    return key


def _key_spans(environment: str) -> list[tuple[int, int]]:
    spans = []
    previous_char = previous_byte = 0
    for name, _, start, end in environment_assignments(environment):
        if name == "LPANEL_LICENSE_KEY":
            offset = previous_byte + len(environment[previous_char:start].encode())
            previous_byte = offset + len(environment[start:end].encode())
            previous_char = end
            spans.append((offset, previous_byte))
    return spans


def _main() -> None:
    settings = Settings()
    keys = release_directory() / "packaging/license-keys"
    version = release_version()
    data = sys.stdin.buffer.read(6 * 1024 * 1024 + 1)
    if len(data) > 6 * 1024 * 1024:
        raise ValueError("Invalid license checker input")
    if sys.argv[1] == "activate":
        payload = json_object(data)
        key, environment = payload.get("key"), payload.get("environment")
        if not isinstance(key, str) or not isinstance(environment, str):
            raise ValueError("Invalid activation input")
        spans = _key_spans(environment)
        response = activate(settings, version, keys, key)
        if response["outcome"] == "renewed":
            print(json.dumps({**response, "key_spans": spans}))
            return
    else:
        response = refresh(
            settings,
            version,
            keys,
            json.loads(sys.argv[1]),
            key=_refresh_key(data.decode("utf-8")),
        )
    print(json.dumps(response))


if __name__ == "__main__":
    try:
        _main()
    except (OSError, ValueError, RecursionError):
        # Exceptions from environment and JSON parsing may retain secret input.
        print('{"outcome":"unavailable"}')
