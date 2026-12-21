"""PayPal's HTTPS APIs. Keep provider and customer-supplied URLs out of requests."""

import base64
import json
import re
from contextlib import closing
from datetime import UTC, date, datetime, time
from http.client import HTTPException, HTTPSConnection
from typing import Any, Literal, Self
from urllib.parse import urlencode, urlsplit

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from lpanel.config import Settings

CURRENCIES = frozenset(
    [
        "AUD",
        "BRL",
        "CAD",
        "CHF",
        "CNY",
        "CZK",
        "DKK",
        "EUR",
        "GBP",
        "HKD",
        "HUF",
        "ILS",
        "JPY",
        "MYR",
        "MXN",
        "NOK",
        "NZD",
        "PHP",
        "PLN",
        "SEK",
        "SGD",
        "THB",
        "TWD",
        "USD",
    ]
)
WHOLE_UNITS = frozenset({"HUF", "JPY", "TWD"})
SIGNATURE_HEADERS = (
    "auth-algo",
    "cert-url",
    "transmission-id",
    "transmission-sig",
    "transmission-time",
)
MAX_WEBHOOK_BYTES = 256 * 1024


class Unavailable(Exception):
    pass


class Refused(Unavailable):
    def __init__(self, issues: set[str], status: int | None = None) -> None:
        super().__init__("PayPal declined the request.")
        self.issues = issues
        self.status = status


class InvalidEvent(Exception):
    pass


class Event(BaseModel):
    model_config = ConfigDict(strict=True)
    id: str = Field(pattern=r"^[A-Za-z0-9_-]{1,128}$")
    event_type: str = Field(max_length=100)
    resource: dict[str, Any]
    create_time: str | None = None


def configured(settings: Settings) -> bool:
    return bool(
        settings.panel_domain
        and settings.paypal_client_id
        and settings.paypal_client_secret.get_secret_value()
        and settings.paypal_webhook_id
    )


def provider_id(value: object) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9-]{1,128}", value):
        raise InvalidEvent
    return value


def timestamp(value: object) -> datetime:
    if isinstance(value, str):
        try:
            when = datetime.fromisoformat(value)
            if when.tzinfo is not None:
                return when.astimezone(UTC).replace(tzinfo=None)
        except (ValueError, OverflowError):
            pass
    raise InvalidEvent


def amount(value: int, currency: str) -> dict[str, str]:
    units, fraction = divmod(value, 100)
    if (
        currency not in CURRENCIES
        or value <= 0
        or (currency in WHOLE_UNITS and fraction)
    ):
        raise ValueError("PayPal does not support this invoice currency or amount.")
    return {
        "currency_code": currency,
        "value": str(units) if currency in WHOLE_UNITS else f"{units}.{fraction:02d}",
    }


def parse_amount(value: object, *, sale: bool = False) -> tuple[int, str]:
    if not isinstance(value, dict):
        raise InvalidEvent
    raw = value.get("total" if sale else "value")
    currency = value.get("currency" if sale else "currency_code")
    if (
        not isinstance(raw, str)
        or not re.fullmatch(r"[0-9]{1,14}(?:\.[0-9]{1,2})?", raw)
        or not isinstance(currency, str)
        or currency not in CURRENCIES
    ):
        raise InvalidEvent
    whole, _, fraction = raw.partition(".")
    cents = int(whole) * 100 + int(fraction.ljust(2, "0"))
    if cents <= 0 or (currency in WHOLE_UNITS and cents % 100):
        raise InvalidEvent
    return cents, currency


def approval_url(payload: dict[str, Any], *, sandbox: bool) -> str:
    for link in payload.get("links", []):
        if not isinstance(link, dict) or link.get("rel") not in (
            "approve",
            "payer-action",
        ):
            continue
        url = link.get("href")
        if not isinstance(url, str) or any(ord(ch) < 33 or ch == "\\" for ch in url):
            break
        try:
            parsed = urlsplit(url)
            host = "www.sandbox.paypal.com" if sandbox else "www.paypal.com"
            if parsed.scheme == "https" and parsed.netloc == host:
                return url
        except ValueError:
            break
    raise Unavailable("PayPal did not return a valid approval URL.")


def _unique_fields(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("Duplicate JSON field.")
    return obj


def _reject_constant(_value: str) -> None:
    raise ValueError("Invalid JSON constant.")


class PayPal:
    def __init__(self, settings: Settings) -> None:
        if not configured(settings):
            raise Unavailable("PayPal is unavailable.")
        self.settings = settings
        self.sandbox = settings.stripe_test_mode
        self.host = "api-m.sandbox.paypal.com" if self.sandbox else "api-m.paypal.com"
        self.access_token = ""

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_args: object) -> None:
        self.access_token = ""

    def _request(
        self,
        method: Literal["GET", "POST"],
        path: str,
        body: bytes | None,
        headers: dict[str, str],
    ) -> dict[str, Any]:
        try:
            with closing(HTTPSConnection(self.host, timeout=8)) as connection:
                connection.request(method, path, body, headers)
                with connection.getresponse() as response:
                    status = response.status
                    raw = response.read(MAX_WEBHOOK_BYTES + 1)
            payload = (
                (json.loads(raw) if raw else {})
                if len(raw) <= MAX_WEBHOOK_BYTES
                else None
            )
        except (HTTPException, OSError, ValueError, RecursionError):
            raise Unavailable("PayPal is temporarily unavailable.") from None
        if not isinstance(payload, dict):
            raise Unavailable("PayPal returned an invalid response.")
        if status in (400, 404, 422):
            details = payload.get("details")
            issues = (
                {
                    item["issue"]
                    for item in details
                    if isinstance(item, dict) and isinstance(item.get("issue"), str)
                }
                if isinstance(details, list)
                else set()
            )
            name = payload.get("name")
            if isinstance(name, str):
                issues.add(name)
            raise Refused(issues, status)
        if not 200 <= status < 300:
            raise Unavailable("PayPal is temporarily unavailable.")
        return payload

    def request(
        self,
        method: Literal["GET", "POST"],
        path: str,
        payload: dict[str, Any] | bytes | None = None,
        *,
        key: str | None = None,
    ) -> dict[str, Any]:
        if not self.access_token:
            credentials = f"{self.settings.paypal_client_id}:{self.settings.paypal_client_secret.get_secret_value()}"
            encoded = base64.b64encode(credentials.encode()).decode()
            token = self._request(
                "POST",
                "/v1/oauth2/token",
                urlencode({"grant_type": "client_credentials"}).encode(),
                {
                    "Authorization": f"Basic {encoded}",
                    "Content-Type": "application/x-www-form-urlencoded",
                },
            ).get("access_token")
            if not isinstance(token, str) or not re.fullmatch(
                r"[A-Za-z0-9._~+/=-]{1,4096}", token
            ):
                raise Unavailable("PayPal authorization failed.")
            self.access_token = token
        headers = {
            "Authorization": f"Bearer {self.access_token}",
            "Prefer": "return=representation",
            "Content-Type": "application/json",
        }
        if key is not None:
            headers["PayPal-Request-Id"] = key
        body = json.dumps(payload).encode() if isinstance(payload, dict) else payload
        return self._request(method, path, body, headers)

    def verify(self, raw: bytes, headers: dict[str, str]) -> Event:
        try:
            payload = json.loads(
                raw.decode("utf-8"),
                object_pairs_hook=_unique_fields,
                parse_constant=_reject_constant,
            )
            event = Event.model_validate(payload)
            cert = urlsplit(headers["cert-url"])
        except (ValueError, UnicodeError, RecursionError, ValidationError):
            raise InvalidEvent from None
        if (
            cert.scheme != "https"
            or cert.netloc
            not in {
                "api.paypal.com",
                "api-m.paypal.com",
                "api.sandbox.paypal.com",
                "api-m.sandbox.paypal.com",
            }
            or not re.fullmatch(r"/v1/notifications/certs/[A-Za-z0-9_-]+", cert.path)
            or cert.query
            or cert.fragment
        ):
            raise InvalidEvent
        signature = {name.replace("-", "_"): value for name, value in headers.items()}
        signature["webhook_id"] = self.settings.paypal_webhook_id
        # Keep PayPal's original event bytes inside the verification request.
        wrapper = json.dumps(signature).encode()
        verification = wrapper[:-1] + b', "webhook_event": ' + raw + b"}"
        try:
            verified = self.request(
                "POST", "/v1/notifications/verify-webhook-signature", verification
            )
        except Refused:
            raise InvalidEvent from None
        if verified.get("verification_status") != "SUCCESS":
            raise InvalidEvent
        return event

    def return_url(self, invoice_id: int, result: str) -> str:
        return f"https://{self.settings.panel_domain}/billing?payment={result}&invoice={invoice_id}"

    def order(
        self, invoice_id: int, money: dict[str, str], token: str
    ) -> dict[str, Any]:
        return self.request(
            "POST",
            "/v2/checkout/orders",
            {
                "intent": "CAPTURE",
                "purchase_units": [{"custom_id": token, "amount": money}],
                "payment_source": {
                    "paypal": {
                        "experience_context": {
                            "shipping_preference": "NO_SHIPPING",
                            "user_action": "PAY_NOW",
                            "return_url": self.return_url(
                                invoice_id, "paypal-approved"
                            ),
                            "cancel_url": self.return_url(invoice_id, "cancelled"),
                        }
                    }
                },
            },
            key=f"o-{token}",
        )

    def subscription_plan(self, money: dict[str, str], period: str, token: str) -> str:
        plan = self.request(
            "POST",
            "/v1/billing/plans",
            {
                "product_id": self.settings.paypal_product_id,
                "name": "Hosting renewal",
                "billing_cycles": [
                    {
                        "frequency": {
                            "interval_unit": "MONTH" if period == "monthly" else "YEAR",
                            "interval_count": 1,
                        },
                        "tenure_type": "REGULAR",
                        "sequence": 1,
                        "total_cycles": 0,
                        "pricing_scheme": {"fixed_price": money},
                    }
                ],
                "payment_preferences": {
                    "auto_bill_outstanding": False,
                    "payment_failure_threshold": 1,
                },
            },
            key=f"p-{token}",
        )
        return provider_id(plan.get("id"))

    def subscription(
        self, invoice_id: int, plan: str, due_on: date, token: str
    ) -> dict[str, Any]:
        start = datetime.combine(due_on, time(12), UTC).isoformat()
        return self.request(
            "POST",
            "/v1/billing/subscriptions",
            {
                "plan_id": plan,
                "start_time": start,
                "custom_id": token,
                "application_context": {
                    "shipping_preference": "NO_SHIPPING",
                    "user_action": "CONTINUE",
                    "return_url": self.return_url(invoice_id, "paypal-subscription"),
                    "cancel_url": self.return_url(invoice_id, "cancelled"),
                },
            },
            key=f"s-{token}",
        )
