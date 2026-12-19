# -*- coding: utf-8 -*-
#
# MIT License
#
# Copyright (c) 2026 Paymos Labs
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in all
# copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.

"""Canonical Paymos product catalog, Hosted Checkout URL allowlist, and amount validators.

Zero-drift alignment against the Paymos Merchant API contract:
- Single shared API host ``https://api.paymos.io`` (Production & Sandbox).
- 4 stablecoins (``USDT``, ``USDC``, ``USD1``, ``DAI``; 2 invoice decimals)
  strictly separate from gold-backed ``XAUT`` (6 invoice decimals).
- 13 mainnet invoice deposit networks and 11 Payment Channel / withdrawal
  networks (``NEAR`` and ``SUI`` are deposit-only).
- 45 ISO 4217 fiat invoicing currencies with exact minor units.
- 9 canonical ``InvoiceStatus`` values and 18 canonical webhook event types.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from decimal import Decimal, InvalidOperation
from enum import Enum
from types import MappingProxyType
from typing import Any
from urllib.parse import urlsplit

from .redaction import contains_secret_material

__all__ = (
    "API_BASE_URL",
    "AUTHORIZATION_SCHEME",
    "CHECKOUT_HOSTS",
    "CHECKOUT_INVOICE_PREFIX",
    "CRYPTO_CURRENCIES",
    "CRYPTO_MINOR_UNITS",
    "DEFAULT_BASE_DELAY_SECONDS",
    "DEFAULT_MAX_PAGES",
    "DEFAULT_MAX_RETRIES",
    "DEFAULT_TIMEOUT_SECONDS",
    "DEFAULT_WEBHOOK_TOLERANCE_SECONDS",
    "DEPOSIT_NETWORKS",
    "DEPOSIT_ONLY_NETWORKS",
    "ERROR_STATUS_CATEGORIES",
    "FIAT_CURRENCIES",
    "FIAT_MINOR_UNITS",
    "GOLD_BACKED_ASSETS",
    "HTTP_STATUS_TITLES",
    "INVOICE_STATUSES",
    "INVOICE_WEBHOOK_EVENTS",
    "LIBRARY_VERSION",
    "MAX_PAGE_LIMIT",
    "MAX_RESPONSE_BYTES",
    "MAX_RETRY_DELAY_SECONDS",
    "MAX_TIMEOUT_SECONDS",
    "MAX_UNIX_TIMESTAMP",
    "MAX_WEBHOOK_TOLERANCE_SECONDS",
    "MIN_PAGE_LIMIT",
    "MIN_TIMEOUT_SECONDS",
    "MIN_WEBHOOK_TOLERANCE_SECONDS",
    "PAYMENT_CHANNEL_NETWORKS",
    "PAYMENT_CHANNEL_WEBHOOK_EVENTS",
    "PAY_INVOICE_PREFIX",
    "PROBLEM_CONTENT_TYPE",
    "PROBLEM_TYPE_PREFIX",
    "REFUND_MODES",
    "REQUEST_TIMESTAMP_HEADER",
    "SANDBOX_PAYMENT_STAGES",
    "STABLECOINS",
    "SUPPORTED_CURRENCIES",
    "SUPPORTED_CURRENCY_MINOR_UNITS",
    "USER_AGENT",
    "WEBHOOK_EVENTS",
    "WEBHOOK_SIGNATURE_HEADER",
    "WITHDRAWAL_NETWORKS",
    "WITHDRAWAL_WEBHOOK_EVENTS",
    "InvoiceStatus",
    "build_hosted_checkout_url",
    "is_crypto_currency",
    "is_deposit_network",
    "is_fiat_currency",
    "is_gold_backed_asset",
    "is_invoice_status",
    "is_payment_channel_network",
    "is_stablecoin",
    "is_supported_currency",
    "is_valid_hosted_checkout_url",
    "is_webhook_event",
    "is_withdrawal_network",
    "validate_currency",
    "validate_hosted_checkout_url",
    "validate_invoice_amount",
    "validate_invoice_id",
    "validate_refund_invoice_id",
    "validate_withdrawal_amount",
)

LIBRARY_VERSION = "1.0.0"
USER_AGENT = f"paymos-robotframework/{LIBRARY_VERSION}"

# Single API host shared by Production (pk_live_*/rk_live_*) and Sandbox (pk_test_*/rk_test_*).
API_BASE_URL = "https://api.paymos.io"

CHECKOUT_HOSTS: tuple[str, ...] = ("checkout.paymos.io", "pay.paymos.io")
CHECKOUT_INVOICE_PREFIX = "https://checkout.paymos.io/invoice/"
PAY_INVOICE_PREFIX = "https://pay.paymos.io/i/"

AUTHORIZATION_SCHEME = "HMAC-SHA256"
REQUEST_TIMESTAMP_HEADER = "X-Request-Timestamp"
WEBHOOK_SIGNATURE_HEADER = "X-Webhook-Signature"

PROBLEM_CONTENT_TYPE = "application/problem+json; charset=utf-8"
PROBLEM_TYPE_PREFIX = "https://paymos.io/docs/errors/codes#"

DEFAULT_TIMEOUT_SECONDS = 30.0
MIN_TIMEOUT_SECONDS = 0.05
MAX_TIMEOUT_SECONDS = 300.0
DEFAULT_MAX_RETRIES = 2
DEFAULT_BASE_DELAY_SECONDS = 0.15
MAX_RETRY_DELAY_SECONDS = 30.0
MAX_RESPONSE_BYTES = 4 * 1024 * 1024  # 4 MiB
DEFAULT_MAX_PAGES = 100
MIN_PAGE_LIMIT = 1
MAX_PAGE_LIMIT = 100

DEFAULT_WEBHOOK_TOLERANCE_SECONDS = 300
MIN_WEBHOOK_TOLERANCE_SECONDS = 0
MAX_WEBHOOK_TOLERANCE_SECONDS = 86_400
MAX_UNIX_TIMESTAMP = 999_999_999_999
_MAX_URL_LENGTH = 2048

# 4 supported stablecoins (2 invoice decimal places).
STABLECOINS: tuple[str, ...] = ("USDT", "USDC", "USD1", "DAI")

# 1 supported gold-backed asset (6 invoice decimal places; strictly separate from stablecoins).
GOLD_BACKED_ASSETS: tuple[str, ...] = ("XAUT",)

# All 5 supported crypto assets.
CRYPTO_CURRENCIES: tuple[str, ...] = STABLECOINS + GOLD_BACKED_ASSETS

CRYPTO_MINOR_UNITS: Mapping[str, int] = MappingProxyType(
    {
        "USDT": 2,
        "USDC": 2,
        "USD1": 2,
        "DAI": 2,
        "XAUT": 6,
    }
)

# Canonical 45 ISO 4217 fiat invoicing currencies mapped to exact minor units:
# - 4 zero-decimal currencies: JPY, KRW, VND, CLP
# - 2 three-decimal currencies: BHD, KWD
# - 39 two-decimal currencies
FIAT_MINOR_UNITS: Mapping[str, int] = MappingProxyType(
    {
        # 0 decimals (4)
        "JPY": 0,
        "KRW": 0,
        "VND": 0,
        "CLP": 0,
        # 3 decimals (2)
        "BHD": 3,
        "KWD": 3,
        # 2 decimals (39)
        "USD": 2,
        "EUR": 2,
        "GBP": 2,
        "CHF": 2,
        "CAD": 2,
        "AUD": 2,
        "NZD": 2,
        "PLN": 2,
        "CZK": 2,
        "DKK": 2,
        "SEK": 2,
        "NOK": 2,
        "HUF": 2,
        "RUB": 2,
        "UAH": 2,
        "GEL": 2,
        "CNY": 2,
        "HKD": 2,
        "INR": 2,
        "IDR": 2,
        "MYR": 2,
        "PHP": 2,
        "THB": 2,
        "PKR": 2,
        "SGD": 2,
        "BRL": 2,
        "MXN": 2,
        "ARS": 2,
        "TRY": 2,
        "AED": 2,
        "ILS": 2,
        "NGN": 2,
        "ZAR": 2,
        "BDT": 2,
        "BMD": 2,
        "LKR": 2,
        "MMK": 2,
        "SAR": 2,
        "TWD": 2,
    }
)

FIAT_CURRENCIES: tuple[str, ...] = tuple(FIAT_MINOR_UNITS.keys())
SUPPORTED_CURRENCY_MINOR_UNITS: Mapping[str, int] = MappingProxyType(
    {**FIAT_MINOR_UNITS, **CRYPTO_MINOR_UNITS}
)
SUPPORTED_CURRENCIES: tuple[str, ...] = FIAT_CURRENCIES + CRYPTO_CURRENCIES

# 13 mainnet invoice deposit networks.
DEPOSIT_NETWORKS: tuple[str, ...] = (
    "TRC20",
    "ERC20",
    "BEP20",
    "POLYGON",
    "ARBITRUM",
    "OPTIMISM",
    "BASE",
    "TON",
    "AVAX",
    "SOL",
    "NEAR",
    "SUI",
    "PLASMA",
)

# 11 mainnet Payment Channel and withdrawal networks (NEAR and SUI are deposit-only).
WITHDRAWAL_NETWORKS: tuple[str, ...] = (
    "TRC20",
    "ERC20",
    "BEP20",
    "POLYGON",
    "ARBITRUM",
    "OPTIMISM",
    "BASE",
    "TON",
    "AVAX",
    "SOL",
    "PLASMA",
)
PAYMENT_CHANNEL_NETWORKS: tuple[str, ...] = WITHDRAWAL_NETWORKS
DEPOSIT_ONLY_NETWORKS: tuple[str, ...] = ("NEAR", "SUI")


class InvoiceStatus(str, Enum):
    """Canonical 9 Paymos invoice lifecycle statuses."""

    AWAITING_CLIENT = "awaiting_client"
    AWAITING_PAYMENT = "awaiting_payment"
    CONFIRMING = "confirming"
    UNDERPAID_WAITING = "underpaid_waiting"
    PAID = "paid"
    PAID_OVER = "paid_over"
    UNDERPAID = "underpaid"
    EXPIRED = "expired"
    CANCELLED = "cancelled"


INVOICE_STATUSES: tuple[str, ...] = tuple(status.value for status in InvoiceStatus)
REFUND_MODES: tuple[str, ...] = ("full", "overpayment")
SANDBOX_PAYMENT_STAGES: tuple[str, ...] = ("paid", "overpaid", "underpay", "cancel", "paid_late")

# Exact closed set of 18 canonical Paymos webhook event types:
# 9 invoice events + 3 payment channel deposit events + 6 withdrawal events.
INVOICE_WEBHOOK_EVENTS: tuple[str, ...] = (
    "invoice.awaiting_payment",
    "invoice.confirming",
    "invoice.underpaid_waiting",
    "invoice.paid",
    "invoice.paid_over",
    "invoice.underpaid",
    "invoice.expired",
    "invoice.cancelled",
    "invoice.paid_late",
)

PAYMENT_CHANNEL_WEBHOOK_EVENTS: tuple[str, ...] = (
    "payment_channel.deposit.confirming",
    "payment_channel.deposit.confirmed",
    "payment_channel.deposit.reorged",
)

WITHDRAWAL_WEBHOOK_EVENTS: tuple[str, ...] = (
    "withdrawal.created",
    "withdrawal.processing",
    "withdrawal.completed",
    "withdrawal.failed",
    "withdrawal.cancelled",
    "withdrawal.completion_rewound",
)

WEBHOOK_EVENTS: tuple[str, ...] = (
    INVOICE_WEBHOOK_EVENTS + PAYMENT_CHANNEL_WEBHOOK_EVENTS + WITHDRAWAL_WEBHOOK_EVENTS
)

ERROR_STATUS_CATEGORIES: Mapping[int, str] = MappingProxyType(
    {
        400: "validation",
        401: "authentication",
        403: "permission",
        404: "not_found",
        409: "conflict",
        410: "gone",
        429: "rate_limit",
        500: "server",
        503: "unavailable",
    }
)

HTTP_STATUS_TITLES: Mapping[int, str] = MappingProxyType(
    {
        400: "Bad Request",
        401: "Unauthorized",
        403: "Forbidden",
        404: "Not Found",
        405: "Method Not Allowed",
        409: "Conflict",
        410: "Gone",
        413: "Payload Too Large",
        415: "Unsupported Media Type",
        422: "Unprocessable Content",
        429: "Too Many Requests",
        500: "Internal Server Error",
        502: "Bad Gateway",
        503: "Service Unavailable",
    }
)

_STABLECOIN_SET = frozenset(STABLECOINS)
_GOLD_BACKED_SET = frozenset(GOLD_BACKED_ASSETS)
_CRYPTO_SET = frozenset(CRYPTO_CURRENCIES)
_FIAT_SET = frozenset(FIAT_CURRENCIES)
_DEPOSIT_NETWORK_SET = frozenset(DEPOSIT_NETWORKS)
_WITHDRAWAL_NETWORK_SET = frozenset(WITHDRAWAL_NETWORKS)
_INVOICE_STATUS_SET = frozenset(INVOICE_STATUSES)
_WEBHOOK_EVENT_SET = frozenset(WEBHOOK_EVENTS)

_CHECKOUT_URL_RE = re.compile(
    r"^https://(?:checkout\.paymos\.io/invoice|pay\.paymos\.io/i)/([A-Za-z0-9_-]{1,128})\Z",
    re.ASCII,
)
_INVOICE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}\Z", re.ASCII)
_REFUND_INVOICE_ID_RE = re.compile(r"^inv_[A-Za-z0-9_-]{1,124}\Z", re.ASCII)
_INVOICE_AMOUNT_RE = re.compile(r"^(?:0|[1-9][0-9]{0,11})(?:\.[0-9]+)?\Z", re.ASCII)
_WITHDRAWAL_AMOUNT_RE = re.compile(r"^(?:0|[1-9][0-9]{0,19})(?:\.[0-9]{1,18})?\Z", re.ASCII)
_CONTROL_OR_LINE_SEP_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")


def is_stablecoin(currency: Any) -> bool:
    """Return ``True`` iff ``currency`` is one of the 4 Paymos stablecoins (never XAUT)."""
    return isinstance(currency, str) and currency in _STABLECOIN_SET


def is_gold_backed_asset(currency: Any) -> bool:
    """Return ``True`` iff ``currency`` is Paymos's gold-backed asset (``XAUT``)."""
    return isinstance(currency, str) and currency in _GOLD_BACKED_SET


def is_crypto_currency(currency: Any) -> bool:
    """Return ``True`` iff ``currency`` is one of the 5 supported crypto assets."""
    return isinstance(currency, str) and currency in _CRYPTO_SET


def is_fiat_currency(currency: Any) -> bool:
    """Return ``True`` iff ``currency`` is one of the 45 supported ISO 4217 fiat codes."""
    return isinstance(currency, str) and currency in _FIAT_SET


def is_supported_currency(currency: Any) -> bool:
    """Return ``True`` iff ``currency`` is in Paymos's 50-currency allowlist."""
    return isinstance(currency, str) and currency in SUPPORTED_CURRENCY_MINOR_UNITS


def is_deposit_network(network: Any) -> bool:
    """Return ``True`` iff ``network`` is one of the 13 mainnet invoice deposit networks."""
    return isinstance(network, str) and network in _DEPOSIT_NETWORK_SET


def is_withdrawal_network(network: Any) -> bool:
    """Return ``True`` iff ``network`` is one of the 11 mainnet withdrawal networks."""
    return isinstance(network, str) and network in _WITHDRAWAL_NETWORK_SET


def is_payment_channel_network(network: Any) -> bool:
    """Return ``True`` iff ``network`` is one of the 11 Payment Channel networks."""
    return is_withdrawal_network(network)


def is_invoice_status(status: Any) -> bool:
    """Return ``True`` iff ``status`` is one of the 9 canonical ``InvoiceStatus`` values."""
    return isinstance(status, str) and status in _INVOICE_STATUS_SET


def is_webhook_event(event_type: Any) -> bool:
    """Return ``True`` iff ``event_type`` is one of the 18 canonical webhook event types."""
    return isinstance(event_type, str) and event_type in _WEBHOOK_EVENT_SET


def validate_invoice_id(invoice_id: str) -> str:
    """Strictly validate a Paymos invoice identifier (1-128 ASCII ``[A-Za-z0-9_-]``)."""
    if not isinstance(invoice_id, str) or not _INVOICE_ID_RE.fullmatch(invoice_id):
        raise ValueError(
            "invoice_id must be 1 to 128 ASCII letters, digits, underscores, or hyphens."
        )
    if invoice_id.lower().startswith("wgt_"):
        raise ValueError("invoice_id must never use the reserved 'wgt_' widget key prefix.")
    if contains_secret_material(invoice_id):
        raise ValueError("invoice_id must never contain Paymos API or webhook credentials.")
    return invoice_id


def validate_refund_invoice_id(invoice_id: str) -> str:
    """Strictly validate an invoice identifier for ``POST /v1/refunds`` (must start with ``inv_``)."""
    if not isinstance(invoice_id, str) or not _REFUND_INVOICE_ID_RE.fullmatch(invoice_id):
        raise ValueError(
            "Refund invoice_id must start with 'inv_' followed by 1 to 124 ASCII letters, "
            "digits, underscores, or hyphens."
        )
    if contains_secret_material(invoice_id):
        raise ValueError("invoice_id must never contain Paymos API or webhook credentials.")
    return invoice_id


def build_hosted_checkout_url(invoice_id: str, *, short: bool = False) -> str:
    """Build an allowlisted Paymos Hosted Checkout URL from a validated ``invoice_id``."""
    clean_id = validate_invoice_id(invoice_id)
    prefix = PAY_INVOICE_PREFIX if short else CHECKOUT_INVOICE_PREFIX
    return f"{prefix}{clean_id}"


def validate_hosted_checkout_url(url: str) -> str:
    """Strictly allowlist Paymos Hosted Checkout URLs.

    Permitted canonical forms ONLY:
    - ``https://checkout.paymos.io/invoice/{id}``
    - ``https://pay.paymos.io/i/{id}``
    """
    if not isinstance(url, str) or not url or len(url) > _MAX_URL_LENGTH:
        raise ValueError(
            "Checkout URL must be a non-empty Paymos Hosted Checkout HTTPS URL "
            "(https://checkout.paymos.io/invoice/{id} or https://pay.paymos.io/i/{id})."
        )
    if not url.isascii() or _CONTROL_OR_LINE_SEP_RE.search(url):
        raise ValueError("Checkout URL must be printable ASCII without whitespace or controls.")

    match = _CHECKOUT_URL_RE.fullmatch(url)
    if match is None:
        raise ValueError(
            "Checkout URL must strictly match https://checkout.paymos.io/invoice/{id} "
            "or https://pay.paymos.io/i/{id} with no query, fragment, port, userinfo, "
            "percent-encoding, or path traversal."
        )

    invoice_id = match.group(1)
    validate_invoice_id(invoice_id)

    parsed = urlsplit(url)
    if (
        parsed.scheme != "https"
        or parsed.netloc not in CHECKOUT_HOSTS
        or parsed.username is not None
        or parsed.password is not None
        or parsed.port is not None
        or parsed.query != ""
        or parsed.fragment != ""
    ):
        raise ValueError("Checkout URL failed structural Hosted Checkout host validation.")

    return url


def is_valid_hosted_checkout_url(url: Any) -> bool:
    """Return ``True`` iff ``url`` is an allowlisted Paymos Hosted Checkout URL (never raises)."""
    if not isinstance(url, str):
        return False
    try:
        validate_hosted_checkout_url(url)
    except ValueError:
        return False
    return True


def validate_currency(currency: str) -> str:
    """Validate currency against Paymos's 45 ISO 4217 fiats, 4 stablecoins, and gold-backed XAUT."""
    if not isinstance(currency, str) or currency not in SUPPORTED_CURRENCY_MINOR_UNITS:
        raise ValueError(
            "currency must be one of Paymos's 45 uppercase ISO 4217 fiat codes, "
            "4 stablecoins (USDT, USDC, USD1, DAI), or gold-backed XAUT."
        )
    return currency


def validate_invoice_amount(amount: str, currency: str) -> str:
    """Validate a positive finite invoice amount against the currency's exact minor units."""
    clean_currency = validate_currency(currency)
    minor_units = SUPPORTED_CURRENCY_MINOR_UNITS[clean_currency]

    if not isinstance(amount, str) or not _INVOICE_AMOUNT_RE.fullmatch(amount):
        raise ValueError(
            f"amount must be a positive finite decimal string matching {clean_currency} precision."
        )

    if "." in amount:
        _, frac_part = amount.split(".", 1)
        if minor_units == 0:
            raise ValueError(
                f"{clean_currency} is a zero-decimal currency and does not permit fractional digits."
            )
        if len(frac_part) > minor_units:
            raise ValueError(f"{clean_currency} allows at most {minor_units} decimal places.")

    try:
        dec = Decimal(amount)
    except InvalidOperation as exc:
        raise ValueError("amount must be a valid decimal number.") from exc

    if not dec.is_finite() or dec <= 0:
        raise ValueError("amount must be strictly greater than zero.")

    return amount


def validate_withdrawal_amount(amount: str, currency: str) -> str:
    """Validate a positive finite withdrawal amount allowing full token precision (>2dp up to 18dp)."""
    if not is_crypto_currency(currency):
        raise ValueError(
            "Withdrawal currency must be one of the 4 stablecoins (USDT, USDC, USD1, DAI) "
            "or gold-backed XAUT."
        )
    if not isinstance(amount, str) or not _WITHDRAWAL_AMOUNT_RE.fullmatch(amount):
        raise ValueError(
            "Withdrawal amount must be a positive finite decimal string (up to 18 decimal places)."
        )
    try:
        dec = Decimal(amount)
    except InvalidOperation as exc:
        raise ValueError("Withdrawal amount must be a valid decimal number.") from exc
    if not dec.is_finite() or dec <= 0:
        raise ValueError("Withdrawal amount must be strictly greater than zero.")
    return amount
