"""Fetch the portal decision from the agent's isolated, privileged subprocess."""

import http.client
import json
import sys
import time
from pathlib import Path
from typing import Literal, TypedDict
from urllib.parse import urlsplit

from lpanel.config import Settings
from lpanel.license import release_directory, release_version
from lpanel.license.token import FINGERPRINT, MAX_TOKEN_BYTES, json_object, verify_token

REFUSALS = {
    (402, "expired"),
    (403, "suspended"),
    (404, "unknown_key"),
    (409, "fingerprint_mismatch"),
    (409, "not_activated"),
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


def refresh(
    settings: Settings, version: str, keys: Path, stats: dict[str, int]
) -> Renewed | Refused | Unavailable:
    unavailable: Unavailable = {"outcome": "unavailable"}
    key = settings.license_key.get_secret_value()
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
        body = json.dumps(
            {
                "key": key,
                "server_fingerprint": fingerprint,
                "version": version,
                "stats": stats,
            }
        )
        connection = http.client.HTTPSConnection(
            portal.hostname, portal.port, timeout=10
        )
        try:
            connection.request(
                "POST",
                portal.path.rstrip("/") + "/api/v1/licenses/refresh",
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
        if status == 200:
            token = reply.get("license_token")
            if reply.get("status") != "active" or not isinstance(token, str):
                return unavailable
            claims = verify_token(token.encode("ascii"), keys, fingerprint)
            if claims.status == "active" and claims.iat <= time.time() < claims.exp:
                return {"outcome": "renewed", "token": token}
        elif reply.keys() == {"code", "message"}:
            code, message = reply["code"], reply["message"]
            if (
                isinstance(code, str)
                and isinstance(message, str)
                and (status, code) in REFUSALS
            ):
                return {"outcome": "refused", "code": code}
    except (OSError, http.client.HTTPException, ValueError, RecursionError):
        # Transport and protocol errors preserve the previous token. The caller
        # computes offline grace from its signed expiration.
        pass
    return unavailable


if __name__ == "__main__":
    print(
        json.dumps(
            refresh(
                Settings(),
                release_version(),
                release_directory() / "packaging/license-keys",
                json.loads(sys.argv[1]),
            )
        )
    )
