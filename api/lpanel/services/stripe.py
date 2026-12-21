import json
import re
from contextlib import closing
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from fractions import Fraction
from hmac import compare_digest, digest
from http.client import HTTPException, HTTPSConnection
from typing import Literal
from urllib.parse import urlencode, urlsplit

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from lpanel.config import Settings


@dataclass(frozen=True)
class Currency:
    price_step: int = 1
    minor_per_cent: Fraction = Fraction(1)
    minimum: int = 1
    maximum: int = 99_999_999


# Lpanel stores prices in hundredths. Use Stripe's published currency limits
# as admission bounds. Settlement FX and network-specific limits can vary.
CURRENCIES = {
    code: Currency()
    for code in """
    AFN ALL AMD ANG AOA AWG AZN BAM BBD BDT BGN BMD BND BOB BSD BWP BYN BZD CDF
    CNY CRC CVE DOP DZD EGP ETB FJD FKP GEL GIP GMD GTQ GYD HNL HTG JMD KES
    KGS KHR KYD KZT LAK LKR LRD LSL MAD MDL MKD MMK MNT MOP MUR MVR MWK MZN
    NAD NGN NIO NPR PAB PEN PGK PKR QAR RSD SAR SBD SCR SHP SLE SOS SRD
    STD SZL TJS TOP TRY TTD TWD TZS UAH UYU UZS WST XCD XCG YER ZMW
    """.split()  # noqa: SIM905
}
CURRENCIES.update(
    {
        code: Currency(price_step=100, minor_per_cent=Fraction(1, 100))
        for code in [
            "BIF",
            "CLP",
            "DJF",
            "GNF",
            "KMF",
            "MGA",
            "PYG",
            "RWF",
            "VND",
            "VUV",
            "XAF",
            "XOF",
            "XPF",
        ]
    }
)
CURRENCIES.update(
    {
        code: Currency(minor_per_cent=Fraction(10), minimum=10)
        for code in ["BHD", "JOD", "KWD", "OMR", "TND"]
    }
)
CURRENCIES.update(
    {
        code: Currency(minimum=minimum)
        for code, minimum in {
            "AED": 200,
            "ARS": 50,
            "AUD": 50,
            "BRL": 50,
            "CAD": 50,
            "CHF": 50,
            "CZK": 1500,
            "DKK": 250,
            "EUR": 50,
            "GBP": 30,
            "HKD": 400,
            "ILS": 50,
            "MXN": 1000,
            "MYR": 200,
            "NOK": 300,
            "NZD": 50,
            "PHP": 50,
            "PLN": 200,
            "RON": 200,
            "RUB": 50,
            "SEK": 300,
            "SGD": 50,
            "THB": 1000,
            "USD": 50,
            "ZAR": 50,
        }.items()
    }
)
CURRENCIES.update(
    {
        "ISK": Currency(price_step=100, minimum=100),
        "UGX": Currency(price_step=100, minimum=100),
        "JPY": Currency(price_step=100, minor_per_cent=Fraction(1, 100), minimum=50),
        "KRW": Currency(price_step=100, minor_per_cent=Fraction(1, 100), minimum=50),
        "COP": Currency(minimum=50, maximum=9_999_999_999),
        "HUF": Currency(minimum=17_500, maximum=999_999_999_999),
        "IDR": Currency(minimum=50, maximum=999_999_999_999),
        "INR": Currency(minimum=50, maximum=999_999_999),
        "LBP": Currency(maximum=999_999_999_999),
    }
)

STRIPE_VERSION = "2025-02-24.acacia"
API_RESPONSE_LIMIT = 512 * 1024
SIGNATURE_WINDOW = timedelta(minutes=5)
CHECKOUT_DURATION = timedelta(hours=1)
CREATE_WINDOW = timedelta(minutes=20)


class StripeError(Exception):
    pass


class InvalidWebhook(Exception):
    pass


class StripeUnavailable(StripeError):
    pass


class StripeRequestRefused(StripeError):
    pass


class StripeSession(BaseModel):
    model_config = ConfigDict(strict=True)

    id: str = Field(pattern=r"^cs_(test|live)_[A-Za-z0-9]{1,180}$")
    object: Literal["checkout.session"]
    livemode: bool
    customer: str = Field(pattern=r"^cus_[A-Za-z0-9]{1,180}$")
    mode: Literal["payment"]
    status: Literal["open", "complete", "expired"]
    payment_status: Literal["paid", "unpaid", "no_payment_required"]
    amount_total: int
    currency: str
    client_reference_id: str
    metadata: dict[str, str]
    url: str | None = None


class WebhookEvent(BaseModel):
    model_config = ConfigDict(strict=True)

    id: str = Field(pattern=r"^evt_[A-Za-z0-9]{1,180}$")
    type: str
    livemode: bool
    data: dict[str, object]


def api_key(settings: Settings, test_mode: bool) -> str:
    mode = "test" if test_mode else "live"
    if test_mode == settings.stripe_test_mode:
        secret = settings.stripe_secret_key
    elif test_mode:
        secret = settings.stripe_test_reconciliation_key
    else:
        secret = settings.stripe_live_reconciliation_key
    key = secret.get_secret_value()
    return key if re.fullmatch(rf"(sk|rk)_{mode}_[A-Za-z0-9]+", key) else ""


def webhook_secret(settings: Settings, test_mode: bool) -> str:
    secret = (
        settings.stripe_test_webhook_secret
        if test_mode
        else settings.stripe_live_webhook_secret
    )
    value = secret.get_secret_value()
    if not value and test_mode == settings.stripe_test_mode:
        value = settings.stripe_webhook_secret.get_secret_value()
    return value if re.fullmatch(r"whsec_[A-Za-z0-9]+", value) else ""


def configured(settings: Settings) -> bool:
    mode = settings.stripe_test_mode
    return bool(
        settings.panel_domain
        and api_key(settings, mode)
        and webhook_secret(settings, mode)
    )


def currency_rules(currency: str) -> Currency:
    rules = CURRENCIES.get(currency)
    if rules is None:
        raise StripeError(f"{currency} is unavailable for Stripe card payments.")
    return rules


def stripe_amount(cents: int, currency: str) -> int:
    rules = currency_rules(currency)
    if cents % rules.price_step:
        raise StripeError(f"{currency} requires whole-unit invoice amounts.")
    return int(cents * rules.minor_per_cent)


def checkout_amount(cents: int, currency: str) -> int:
    rules = currency_rules(currency)
    amount = stripe_amount(cents, currency)
    if not rules.minimum <= amount <= rules.maximum:
        minor_per_unit = int(rules.minor_per_cent * 100)
        minimum = Decimal(rules.minimum) / minor_per_unit
        maximum = Decimal(rules.maximum) / minor_per_unit
        raise StripeError(
            f"Stripe requires a {currency} invoice total between {minimum:,} and {maximum:,}."
        )
    return amount


def verified_mode_event(
    raw: bytes, header: str, settings: Settings, now: datetime
) -> WebhookEvent:
    for test_mode in (True, False):
        secret = webhook_secret(settings, test_mode)
        if secret:
            try:
                event = verified_event(raw, header, secret, now)
            except InvalidWebhook:
                continue
            if event.livemode != test_mode:
                return event
    raise InvalidWebhook


def verified_event(raw: bytes, header: str, secret: str, now: datetime) -> WebhookEvent:
    # Check the signature over the exact bytes before parsing Stripe's JSON.
    if len(header) > 4096:
        raise InvalidWebhook
    fields = [part.strip().partition("=") for part in header.split(",")]
    timestamps = [value for key, sep, value in fields if key == "t" and sep]
    if len(timestamps) != 1 or not re.fullmatch(r"[0-9]{1,12}", timestamps[0]):
        raise InvalidWebhook
    timestamp = timestamps[0]
    if abs(epoch(now) - int(timestamp)) > SIGNATURE_WINDOW.total_seconds():
        raise InvalidWebhook
    expected = digest(secret.encode(), timestamp.encode() + b"." + raw, "sha256").hex()
    if not any(
        compare_digest(expected, value)
        for key, sep, value in fields
        if key == "v1" and sep and re.fullmatch(r"[a-f0-9]{64}", value)
    ):
        raise InvalidWebhook
    try:
        return WebhookEvent.model_validate_json(raw)
    except ValidationError as exc:
        raise InvalidWebhook from exc


def epoch(when: datetime) -> int:
    return int(when.replace(tzinfo=UTC).timestamp())


def hosted_url(value: object, host: str) -> str:
    if isinstance(value, str) and value.startswith(f"https://{host}/"):
        try:
            parsed = urlsplit(value)
        except ValueError:
            pass
        else:
            if parsed.netloc == host and not any(ord(char) <= 32 for char in value):
                return value
    raise StripeUnavailable("Stripe did not return a valid hosted page.")


class Stripe:
    def __init__(
        self, settings: Settings, *, reconcile_mode: bool | None = None
    ) -> None:
        self.test_mode = (
            settings.stripe_test_mode if reconcile_mode is None else reconcile_mode
        )
        self.key = api_key(settings, self.test_mode)
        self.read_only = reconcile_mode is not None
        if not self.key or (not self.read_only and not configured(settings)):
            raise StripeUnavailable("Stripe payments are unavailable.")
        self.settings = settings
        self.return_url = f"https://{settings.panel_domain}/billing"

    def request(
        self,
        method: Literal["GET", "POST"],
        path: str,
        fields: dict[str, str],
        key: str | None = None,
    ) -> dict[str, object]:
        if self.read_only and method != "GET":
            raise StripeUnavailable("Stripe reconciliation credentials are read-only.")
        headers = {
            "Authorization": f"Bearer {self.key}",
            "Stripe-Version": STRIPE_VERSION,
            "Content-Type": "application/x-www-form-urlencoded",
        }
        if key:
            headers["Idempotency-Key"] = key
        form = urlencode(fields)
        if method == "GET" and form:
            path = f"{path}?{form}"
        reserving = method == "POST" and path in ("checkout/sessions", "customers")
        try:
            with closing(HTTPSConnection("api.stripe.com", timeout=8)) as conn:
                conn.request(
                    method, f"/v1/{path}", form if method == "POST" else None, headers
                )
                with conn.getresponse() as response:
                    status = response.status
                    definitive_status = 400 <= status < 500 and status not in (
                        408,
                        409,
                        425,
                        429,
                    )
                    if status != 200 and not definitive_status:
                        raise StripeUnavailable("Stripe is temporarily unavailable.")
                    should_retry = response.getheader("Stripe-Should-Retry") == "true"
                    raw = response.read(API_RESPONSE_LIMIT + 1)
            value = json.loads(raw) if len(raw) <= API_RESPONSE_LIMIT else None
        except (OSError, HTTPException, ValueError) as exc:
            raise StripeUnavailable("Stripe is temporarily unavailable.") from exc
        if not isinstance(value, dict):
            raise StripeUnavailable("Stripe returned an invalid response.")
        if status != 200:
            error = value.get("error")
            if (
                not should_retry
                and isinstance(error, dict)
                and error.get("type") not in (None, "idempotency_error", "api_error")
                and error.get("code")
                not in ("idempotency_key_in_use", "lock_timeout", "request_timeout")
                and error.get("payment_intent") is None
                and error.get("charge") is None
            ):
                refusal = StripeRequestRefused if reserving else StripeError
                raise refusal("Stripe could not accept this payment request.")
            raise StripeUnavailable("Stripe is temporarily unavailable.")
        return value

    def customer(self, request_id: str) -> str:
        result = self.request("POST", "customers", {}, f"lpanel-customer-{request_id}")
        customer = result.get("id")
        if (
            not isinstance(customer, str)
            or not re.fullmatch(r"cus_[A-Za-z0-9]{1,180}", customer)
            or result.get("livemode") is not (not self.settings.stripe_test_mode)
        ):
            raise StripeUnavailable("Stripe returned an invalid customer.")
        return customer

    def portal(self, customer: str) -> str:
        result = self.request(
            "POST",
            "billing_portal/sessions",
            {"customer": customer, "return_url": self.return_url},
        )
        if result.get("customer") != customer or result.get("livemode") is not (
            not self.settings.stripe_test_mode
        ):
            raise StripeUnavailable("Stripe returned an invalid portal session.")
        return hosted_url(result.get("url"), "billing.stripe.com")

    def checkout(
        self,
        *,
        invoice_id: int,
        customer: str,
        currency: str,
        amount: int,
        number: str,
        token: str,
        started: datetime,
        return_url: str | None = None,
    ) -> StripeSession:
        result = self.request(
            "POST",
            "checkout/sessions",
            {
                "mode": "payment",
                "adaptive_pricing[enabled]": "false",
                "payment_method_types[0]": "card",
                "saved_payment_method_options[payment_method_save]": "enabled",
                "customer": customer,
                "client_reference_id": str(invoice_id),
                "metadata[lpanel_attempt]": token,
                "line_items[0][price_data][currency]": currency.lower(),
                "line_items[0][price_data][unit_amount]": str(amount),
                "line_items[0][price_data][product_data][name]": number,
                "line_items[0][quantity]": "1",
                "expires_at": str(epoch(started + CHECKOUT_DURATION)),
                "success_url": (
                    f"{return_url}?payment=submitted&invoice={invoice_id}"
                    if return_url
                    else f"{self.return_url}?payment=submitted"
                ),
                "cancel_url": return_url or self.return_url,
            },
            f"lpanel-checkout-{token}",
        )
        return self.parse_session(result)

    def retrieve(self, session_id: str) -> StripeSession:
        return self.parse_session(
            self.request("GET", f"checkout/sessions/{session_id}", {})
        )

    def recover(
        self, customer: str, token: str, started: datetime
    ) -> StripeSession | None:
        # A lost creation response is indeterminate. After the creation window,
        # list this customer's sessions before permitting a replacement.
        result = self.request(
            "GET",
            "checkout/sessions",
            {
                "customer": customer,
                "created[gte]": str(epoch(started - SIGNATURE_WINDOW)),
                "created[lte]": str(epoch(started + CREATE_WINDOW + SIGNATURE_WINDOW)),
                "limit": "100",
            },
        )
        data = result.get("data")
        if not isinstance(data, list):
            raise StripeUnavailable("Stripe returned an invalid session list.")
        matches = [
            entry
            for entry in data
            if isinstance(entry, dict)
            and isinstance(entry.get("metadata"), dict)
            and entry["metadata"].get("lpanel_attempt") == token
        ]
        if len(matches) == 1:
            return self.parse_session(matches[0])
        if matches or result.get("has_more") is not False:
            raise StripeUnavailable(
                "Stripe could not confirm the previous payment session."
            )
        return None

    @staticmethod
    def parse_session(result: object) -> StripeSession:
        try:
            return StripeSession.model_validate(result)
        except ValidationError as exc:
            raise StripeUnavailable(
                "Stripe returned an invalid checkout session."
            ) from exc
