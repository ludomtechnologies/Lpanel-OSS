import base64
import json
import os
import re
import stat
from pathlib import Path
from typing import Literal, Never

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from pydantic import BaseModel, ConfigDict, Field, model_validator

DAY = 86400
MAX_TOKEN_BYTES = 16384
MAX_TIMESTAMP = 253402300799  # 9999-12-31T23:59:59Z
FINGERPRINT = re.compile(r"[a-f0-9]{64}")
KID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}")


class InvalidToken(ValueError):
    pass


class Claims(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", hide_input_in_errors=True)

    iss: str = Field(min_length=1)
    sub: str = Field(min_length=1)
    fp: str
    plan: str = Field(min_length=1)
    status: Literal["active", "suspended"]
    exp_sub: int | None = Field(default=None, ge=0, le=MAX_TIMESTAMP)
    max_servers: int | None = Field(ge=0)
    iat: int = Field(ge=0, le=MAX_TIMESTAMP)
    exp: int = Field(ge=0, le=MAX_TIMESTAMP)

    @model_validator(mode="after")
    def check_expiration(self) -> "Claims":
        if not 0 < self.exp - self.iat <= 30 * DAY:
            raise ValueError("Invalid token lifetime")
        if self.exp_sub is None and "exp_sub" in self.model_fields_set:
            raise ValueError("Lifetime tokens omit subscription expiry")
        return self


def read_bounded(path: Path, limit: int) -> bytes:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
            raise ValueError("Expected a regular file")
        content = source.read(limit + 1)
    if len(content) > limit:
        raise ValueError("File exceeds size limit")
    return content


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    obj: dict[str, object] = {}
    for name, value in pairs:
        if name in obj:
            raise ValueError("Duplicate JSON field")
        obj[name] = value
    return obj


def _reject_constant(_constant: str) -> Never:
    raise ValueError("Invalid JSON constant")


def json_object(content: bytes) -> dict[str, object]:
    obj = json.loads(
        content.decode("utf-8"),
        object_pairs_hook=_unique_object,
        parse_constant=_reject_constant,
    )
    if type(obj) is not dict:
        raise ValueError("Expected a JSON object")
    return obj


def _decode_segment(segment: bytes) -> bytes:
    decoded = base64.b64decode(
        segment + b"=" * (-len(segment) % 4), altchars=b"-_", validate=True
    )
    if not segment or base64.urlsafe_b64encode(decoded).rstrip(b"=") != segment:
        raise ValueError("Invalid JWS encoding")
    return decoded


def verify_token(token: bytes, keys: Path, fingerprint: str) -> Claims:
    """Authenticate claims and their bounds. The caller checks the current time."""
    try:
        if len(token) > MAX_TOKEN_BYTES or FINGERPRINT.fullmatch(fingerprint) is None:
            raise ValueError("Invalid token length or fingerprint")
        header, payload, signature = token.split(b".")
        protected = json_object(_decode_segment(header))
        kid = protected.get("kid")
        if (
            protected.keys() != {"alg", "kid"}
            or protected["alg"] != "EdDSA"
            or not isinstance(kid, str)
            or KID.fullmatch(kid) is None
        ):
            raise ValueError("Invalid protected header")

        key = load_pem_public_key(read_bounded(keys / f"{kid}.pem", 4096))
        if not isinstance(key, Ed25519PublicKey):
            raise InvalidToken("Ed25519 public key required")
        key.verify(_decode_segment(signature), header + b"." + payload)
        claims = Claims.model_validate(json_object(_decode_segment(payload)))
        if claims.fp != fingerprint:
            raise ValueError("Token belongs to another server")
    except (
        OSError,
        ValueError,
        InvalidSignature,
        UnsupportedAlgorithm,
        RecursionError,
    ):
        raise InvalidToken("Invalid license token") from None
    return claims
