"""Maya Checkout HTTPS transport and webhook verification."""

import base64
import json
import re
from contextlib import closing
from datetime import UTC, datetime, timedelta
from decimal import Decimal, InvalidOperation
from functools import lru_cache
from http.client import HTTPException, HTTPSConnection
from math import isfinite
from typing import Any
from urllib.parse import urlsplit
from uuid import uuid4

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from lpanel.services.maya_webhook_keys import WEBHOOK_KEYS

BASE_URLS = {True: "https://pg-sandbox.paymaya.com", False: "https://pg.paymaya.com"}
MANAGER_URLS = {
    True: "https://manager-sandbox.paymaya.com",
    False: "https://pbm.paymaya.com",
}
CHECKOUT_HOSTS = {
    True: {"payments-web-sandbox.paymaya.com"},
    False: {"payments.maya.ph", "payments.paymaya.com"},
}
WEBHOOK_IPS = {
    True: {"13.229.160.234", "3.1.199.75"},
    False: {"18.138.50.235", "3.1.207.200"},
}
WEBHOOK_PATH = "/api/billing/maya/webhook"
WEBHOOKS = "/payments/v1/webhooks"
PAYMENTS = "/payments/v1/payments"
SUCCESS = "PAYMENT_SUCCESS"
UNPAID = ("PAYMENT_FAILED", "PAYMENT_EXPIRED", "PAYMENT_CANCELLED")
EVENTS = (SUCCESS, *UNPAID)
CHECKOUT_DURATION = timedelta(hours=1)
SIGNATURE_WINDOW = timedelta(minutes=5)
MAX_WEBHOOK_BYTES = 32 * 1024
MAX_RESPONSE_BYTES = 256 * 1024
_ID = re.compile(r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}")
REFERENCE = re.compile(r"[a-f0-9]{32}")


class InvalidEvent(Exception):
    pass


class Unavailable(Exception):
    pass


class Refused(Unavailable):
    def __init__(self, status: int) -> None:
        super().__init__("Maya rejected the request.")
        self.status = status


class InvalidKeys(Exception):
    pass


def provider_id(value: object) -> str:
    if not isinstance(value, str) or not _ID.fullmatch(value):
        raise InvalidEvent("payment_id")
    return value


def amount(cents: int) -> str:
    return f"{cents // 100}.{cents % 100:02d}"


def amount_matches(value: object, cents: int) -> bool:
    if isinstance(value, str) and re.fullmatch(r"[0-9]{1,24}(?:\.[0-9]{1,8})?", value):
        value = Decimal(value)
    return type(value) in (int, Decimal) and value == Decimal(amount(cents))


def checkout_url(value: object, test_mode: bool) -> str:
    if not isinstance(value, str) or any(ord(char) <= 32 for char in value):
        raise InvalidEvent("checkout_url")
    try:
        parsed = urlsplit(value)
    except ValueError:
        raise InvalidEvent("checkout_url") from None
    if parsed.scheme != "https" or parsed.netloc not in CHECKOUT_HOSTS[test_mode]:
        raise InvalidEvent("checkout_url")
    return value


def _unique_fields(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise InvalidEvent("json")
        result[key] = value
    return result


def _invalid_constant(_value: str) -> None:
    raise InvalidEvent("json")


def parse_json(raw: bytes) -> object:
    try:
        return json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_unique_fields,
            parse_constant=_invalid_constant,
            parse_float=Decimal,
        )
    except (ValueError, RecursionError, InvalidOperation):
        raise InvalidEvent("json") from None


def _number(value: int | Decimal) -> str:
    # Maya's sample canonicalizes scalar numbers with JavaScript String().
    number = float(value)
    if not isfinite(number):
        raise InvalidEvent("json")
    if number == 0:
        return "0"
    normalized = Decimal(repr(number)).normalize()
    if 1e-6 <= abs(number) < 1e21:
        return format(normalized, "f")
    return format(normalized, "e")


def _flatten(value: Any, key: str, result: dict[str, str], depth: int = 0) -> None:
    if depth > 32:
        raise InvalidEvent("json")
    if isinstance(value, (dict, list)):
        fields = value.items() if isinstance(value, dict) else enumerate(value)
        for field, child in fields:
            prefix = f"{key}.{field}" if depth else str(field)
            _flatten(child, prefix, result, depth + 1)
    elif value is not None and value != "":
        if key in result:
            raise InvalidEvent("json")
        if isinstance(value, bool):
            result[key] = "true" if value else "false"
        elif isinstance(value, (int, Decimal)):
            result[key] = _number(value)
        else:
            result[key] = value


@lru_cache
def verification_key(pem: bytes) -> rsa.RSAPublicKey:
    key = serialization.load_pem_public_key(pem)
    if not isinstance(key, rsa.RSAPublicKey):
        raise TypeError("Maya webhook key must be RSA.")
    return key


def verified_payload(
    raw: bytes, signature: str, timestamp: str, now: datetime, test_mode: bool
) -> dict[str, Any]:
    if (
        not re.fullmatch(r"[0-9]{13}", timestamp)
        or abs(int(timestamp) - int(now.replace(tzinfo=UTC).timestamp() * 1000))
        > SIGNATURE_WINDOW.total_seconds() * 1000
    ):
        raise InvalidEvent("timestamp")
    fields: dict[str, str] = {}
    for part in signature.split(","):
        key, sep, value = part.strip().partition("=")
        if not sep or key in fields:
            raise InvalidEvent("headers")
        fields[key] = value
    nonce, digest = fields.get("nonce", ""), fields.get("v1", "")
    if not re.fullmatch(r"[a-zA-Z0-9_-]{1,128}", nonce) or not re.fullmatch(
        r"(?:[a-fA-F0-9]{2}){128,512}", digest
    ):
        raise InvalidEvent("headers")
    payload = parse_json(raw)
    if not isinstance(payload, dict):
        raise InvalidEvent("json")
    flattened: dict[str, str] = {}
    try:
        _flatten(payload, "", flattened)
        pairs = sorted(
            (f"{key}={value}" for key, value in flattened.items()),
            key=lambda pair: pair.encode("utf-16-be"),
        )
        signed = ("&".join(pairs) + f"&nonce={nonce}").encode()
    except (UnicodeError, OverflowError):
        raise InvalidEvent("json") from None
    signature_bytes = bytes.fromhex(digest)
    for pem in WEBHOOK_KEYS[test_mode]:
        try:
            verification_key(pem).verify(
                signature_bytes, signed, padding.PKCS1v15(), hashes.SHA256()
            )
        except InvalidSignature:
            continue
        return payload
    raise InvalidEvent("signature")


def event_status(payload: dict[str, Any]) -> str | None:
    status = payload.get("status", payload.get("paymentStatus"))
    if not isinstance(status, str):
        return None
    if payload.get("paymentStatus", status) != status:
        raise InvalidEvent("status")
    return status


class Maya:
    def __init__(self, test_mode: bool, *, secret: str, public: str = "") -> None:
        self.test_mode = test_mode
        self.secret = secret
        self.public = public

    def request(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        *,
        public: bool = False,
        missing: bool = False,
    ) -> object:
        key = self.public if public else self.secret
        basic = base64.b64encode(f"{key}:".encode()).decode("ascii")
        host = urlsplit(BASE_URLS[self.test_mode]).netloc
        headers = {
            "Authorization": f"Basic {basic}",
            "Content-Type": "application/json",
        }
        encoded = json.dumps(body).encode() if body is not None else None
        try:
            with closing(HTTPSConnection(host, timeout=2)) as connection:
                connection.request(method, path, encoded, headers)
                with connection.getresponse() as response:
                    status = response.status
                    if status == 404 and missing:
                        return None
                    if status in (400, 401, 403, 404, 422):
                        raise Refused(status)
                    if not 200 <= status < 300:
                        raise Unavailable("Maya is temporarily unavailable.")
                    if method != "GET" and path != "/checkout/v1/checkouts":
                        return None
                    raw = response.read(MAX_RESPONSE_BYTES + 1)
            if len(raw) > MAX_RESPONSE_BYTES:
                raise Unavailable("Maya returned an oversized response.")
            result = parse_json(raw)
            if result is None:
                raise InvalidEvent("api_response")
            return result
        except (OSError, HTTPException, InvalidEvent):
            raise Unavailable(
                "Maya returned an unavailable or invalid response."
            ) from None

    def webhooks(self) -> list[dict[str, Any]]:
        rows = self.request("GET", WEBHOOKS)
        if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
            raise Unavailable("Maya returned an invalid webhook list.")
        return rows

    def validate_keys(self) -> None:
        try:
            self.webhooks()
        except Refused as exc:
            if exc.status in (401, 403):
                raise InvalidKeys(
                    "Maya rejected the secret key for the selected environment."
                ) from None
            raise
        try:
            # A nonexistent payment lets the public key authenticate without a write.
            self.request(
                "GET", f"{PAYMENTS}/{uuid4()}/status", public=True, missing=True
            )
        except Refused as exc:
            if exc.status in (401, 403):
                raise InvalidKeys(
                    "Maya rejected the public key for the selected environment."
                ) from None
            raise

    def create(
        self,
        reference: str,
        number: str,
        email: str,
        total: int,
        tax: int,
        return_url: str,
    ) -> tuple[str, str]:
        money = amount(total)
        result = self.request(
            "POST",
            "/checkout/v1/checkouts",
            {
                "totalAmount": {
                    "value": money,
                    "currency": "PHP",
                    "details": {"subtotal": amount(total - tax), "tax": amount(tax)},
                },
                "items": [
                    {
                        "name": f"Invoice {number}",
                        "quantity": "1",
                        "amount": {"value": money},
                        "totalAmount": {"value": money},
                    }
                ],
                "requestReferenceNumber": reference,
                "buyer": {"contact": {"email": email}},
                "redirectUrl": dict.fromkeys(
                    ("success", "failure", "cancel"), return_url
                ),
            },
            public=True,
        )
        if not isinstance(result, dict):
            raise InvalidEvent("checkout_response")
        return provider_id(result.get("checkoutId")), checkout_url(
            result.get("redirectUrl"), self.test_mode
        )

    def payment(self, identifier: str) -> object:
        return self.request(
            "GET", f"{PAYMENTS}/{provider_id(identifier)}", missing=True
        )

    def by_reference(self, reference: str) -> list[object]:
        if not REFERENCE.fullmatch(reference):
            raise InvalidEvent("reference")
        rows = self.request(
            "GET", f"/payments/v1/payment-rrns/{reference}", missing=True
        )
        if rows is None:
            return []
        if not isinstance(rows, list):
            raise InvalidEvent("payment_response")
        return rows
