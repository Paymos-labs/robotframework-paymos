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

"""Robot Framework keyword library for Paymos Merchant API v1 and webhooks."""

from __future__ import annotations

import os
import time
from collections.abc import Mapping, Sequence
from typing import Any, Optional, Union

from robot.api import logger
from robot.api.deco import keyword, library

try:
    from robot.api.types import Secret as _RFSecret
except ImportError:  # pragma: no cover - Robot Framework 7.0..7.3
    _RFSecret = None  # type: ignore[assignment,misc]

from .catalog import (
    API_BASE_URL,
    DEFAULT_MAX_RETRIES,
    DEFAULT_TIMEOUT_SECONDS,
    DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    LIBRARY_VERSION,
    MAX_RESPONSE_BYTES,
    validate_hosted_checkout_url,
)
from .client import PaymosClient
from .errors import PaymosConfigurationError, WebhookVerificationError
from .redaction import mask_api_key, redact_and_truncate, redact_secrets
from .webhooks import (
    build_webhook_signature_header,
    extract_webhook_signature_header,
    parse_webhook_event,
    validate_webhook_secret,
    verify_webhook_signature_detailed,
)

__all__ = ("PaymosLibrary",)

if _RFSecret is not None:
    SecretOrStr = Union[_RFSecret, str]
else:  # pragma: no cover - Robot Framework 7.0..7.3
    SecretOrStr = str  # type: ignore[misc]


def _unwrap_secret(value: Any, field_name: str) -> Optional[str]:
    if value is None:
        return None
    if _RFSecret is not None and isinstance(value, _RFSecret):
        raw = value.value
        if not isinstance(raw, str):
            raise PaymosConfigurationError(f"{field_name} Secret must wrap a string value.")
        return raw
    if isinstance(value, str):
        return value
    raise PaymosConfigurationError(f"{field_name} must be a string or Robot Framework Secret.")


def _env_or_explicit(explicit: Any, env_name: str, field_name: str) -> Optional[str]:
    if explicit is not None:
        return _unwrap_secret(explicit, field_name)
    env_val = os.environ.get(env_name)
    if env_val is None or env_val == "":
        return None
    return env_val


@library(scope="SUITE", version=LIBRARY_VERSION, doc_format="ROBOT", auto_keywords=False)
class PaymosLibrary:
    """Official zero-dependency Robot Framework library for Paymos Merchant API v1.

    ``PaymosLibrary`` provides Robot Framework keywords for end-to-end payment,
    sandbox simulation, refund, payment-channel, balance, withdrawal, and
    ``X-Webhook-Signature`` verification testing against Paymos
    (``https://api.paymos.io``).

    = Security Defaults =

    - Single canonical API origin ``https://api.paymos.io`` shared by Production
      (``pk_live_*`` / ``rk_live_*``) and Sandbox (``pk_test_*`` / ``rk_test_*``).
      Plain HTTP is disabled by default and permitted solely for explicit
      loopback test servers (``allow_loopback_http=True``).
    - HTTP redirects (3xx) are never followed so signed ``Authorization``
      headers cannot leak to another origin.
    - Prefer environment variables (``PAYMOS_API_KEY``, ``PAYMOS_API_SECRET``,
      ``PAYMOS_WEBHOOK_SECRET``, ``PAYMOS_WEBHOOK_PREVIOUS_SECRET``) or Robot
      Framework ``Secret`` values so credentials never appear in ``log.html``.
    - All library log lines and raised exceptions pass through Paymos's
      multi-pass linear-time secret redactor.

    = Quick Start =

    | *** Settings ***
    | Library    PaymosLibrary
    |
    | *** Test Cases ***
    | Simulate Sandbox Invoice Payment
    |     Configure Paymos
    |     ${time}=    Get Paymos Server Time
    |     ${invoice}=    Create Paymos Invoice    prj_demo    47.00    USD    order-1001
    |     Validate Paymos Checkout Url    ${invoice}[payment_url]
    |     ${paid}=    Simulate Paymos Sandbox Payment    ${invoice}[invoice_id]    stage=paid
    |     Should Be Equal    ${paid}[status]    paid
    """

    def __init__(
        self,
        base_url: str = API_BASE_URL,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        max_retries: int = DEFAULT_MAX_RETRIES,
        max_response_bytes: int = MAX_RESPONSE_BYTES,
        allow_loopback_http: bool = False,
    ) -> None:
        """Initialize ``PaymosLibrary`` with non-secret transport defaults.

        Credentials are loaded when ``Configure Paymos`` is called (or lazily
        from ``PAYMOS_*`` environment variables on first use).
        """
        self._default_base_url = base_url
        self._default_timeout_seconds = timeout_seconds
        self._default_max_retries = max_retries
        self._default_max_response_bytes = max_response_bytes
        self._default_allow_loopback_http = allow_loopback_http
        self._client: Optional[PaymosClient] = None
        self._webhook_secret: Optional[str] = None
        self._webhook_previous_secret: Optional[str] = None
        self._configured = False

    def _active_secrets(self) -> tuple[str, ...]:
        secrets: list[str] = []
        if self._client is not None:
            secrets.extend(self._client._secrets())
        if self._webhook_secret:
            secrets.append(self._webhook_secret)
        if self._webhook_previous_secret:
            secrets.append(self._webhook_previous_secret)
        return tuple(secrets)

    def _ensure_client(self, *, require_credentials: bool) -> PaymosClient:
        if not self._configured or self._client is None:
            if not require_credentials:
                return PaymosClient(
                    base_url=self._default_base_url,
                    timeout_seconds=self._default_timeout_seconds,
                    max_retries=self._default_max_retries,
                    max_response_bytes=self._default_max_response_bytes,
                    allow_loopback_http=self._default_allow_loopback_http,
                )
            self.configure_paymos()
        assert self._client is not None
        if require_credentials and not self._client.has_credentials:
            raise PaymosConfigurationError(
                "Paymos API credentials (PAYMOS_API_KEY and PAYMOS_API_SECRET) are not configured."
            )
        return self._client

    def _log_safe(self, message: str) -> None:
        logger.info(redact_secrets(message, self._active_secrets()))

    @keyword("Configure Paymos")
    def configure_paymos(
        self,
        api_key: Optional[SecretOrStr] = None,
        api_secret: Optional[SecretOrStr] = None,
        webhook_secret: Optional[SecretOrStr] = None,
        webhook_previous_secret: Optional[SecretOrStr] = None,
        base_url: Optional[str] = None,
        timeout_seconds: Optional[float] = None,
        max_retries: Optional[int] = None,
        max_response_bytes: Optional[int] = None,
        allow_loopback_http: Optional[bool] = None,
    ) -> dict[str, Any]:
        """Configure Paymos API credentials, webhook signing secrets, and transport options.

        Reads ``PAYMOS_API_KEY``, ``PAYMOS_API_SECRET``, ``PAYMOS_WEBHOOK_SECRET``,
        and ``PAYMOS_WEBHOOK_PREVIOUS_SECRET`` from environment variables whenever
        the corresponding argument is omitted. Unspecified transport options inherit
        the library initialization defaults. Prefer environment variables or Robot
        Framework ``Secret`` objects so credentials never appear in ``log.html``.

        Returns a non-secret configuration summary dictionary.
        """
        resolved_key = _env_or_explicit(api_key, "PAYMOS_API_KEY", "api_key")
        resolved_secret = _env_or_explicit(api_secret, "PAYMOS_API_SECRET", "api_secret")
        resolved_wh = _env_or_explicit(webhook_secret, "PAYMOS_WEBHOOK_SECRET", "webhook_secret")
        resolved_prev_wh = _env_or_explicit(
            webhook_previous_secret,
            "PAYMOS_WEBHOOK_PREVIOUS_SECRET",
            "webhook_previous_secret",
        )

        eff_base_url = self._default_base_url if base_url is None else base_url
        eff_timeout = self._default_timeout_seconds if timeout_seconds is None else timeout_seconds
        eff_retries = self._default_max_retries if max_retries is None else max_retries
        eff_max_bytes = (
            self._default_max_response_bytes if max_response_bytes is None else max_response_bytes
        )
        eff_loopback = (
            self._default_allow_loopback_http
            if allow_loopback_http is None
            else allow_loopback_http
        )

        if resolved_wh is not None:
            try:
                validate_webhook_secret(resolved_wh)
            except ValueError as exc:
                raise PaymosConfigurationError(str(exc)) from None
        if resolved_prev_wh is not None:
            try:
                validate_webhook_secret(resolved_prev_wh)
            except ValueError as exc:
                raise PaymosConfigurationError(str(exc)) from None

        client = PaymosClient(
            api_key=resolved_key,
            api_secret=resolved_secret,
            base_url=eff_base_url,
            timeout_seconds=eff_timeout,
            max_retries=eff_retries,
            max_response_bytes=eff_max_bytes,
            allow_loopback_http=eff_loopback,
        )

        self._client = client
        self._webhook_secret = resolved_wh
        self._webhook_previous_secret = resolved_prev_wh
        self._configured = True

        summary: dict[str, Any] = {
            "base_url": client.base_url,
            "has_api_credentials": client.has_credentials,
            "masked_api_key": mask_api_key(resolved_key) if resolved_key else None,
            "key_type": client.key_type,
            "environment": client.environment,
            "has_webhook_secret": resolved_wh is not None,
            "has_webhook_previous_secret": resolved_prev_wh is not None,
            "timeout_seconds": float(eff_timeout),
            "max_retries": int(eff_retries),
        }
        self._log_safe(
            f"Configured PaymosLibrary: base_url={client.base_url} "
            f"key_type={client.key_type} environment={client.environment} "
            f"webhook_secret_configured={resolved_wh is not None}"
        )
        return summary

    @keyword("Get Paymos Server Time")
    def get_paymos_server_time(self) -> dict[str, Any]:
        """Fetch canonical Paymos server time from ``GET /v1/time`` (strictly unsigned).

        Sends no ``Authorization`` or ``X-Request-Timestamp`` headers and works
        without API credentials configured (even if an incomplete ambient
        ``PAYMOS_API_KEY`` variable is present).
        """
        client = self._ensure_client(require_credentials=False)
        return client.get_server_time()

    @keyword("Create Paymos Invoice")
    def create_paymos_invoice(
        self,
        project_id: str,
        amount: str,
        currency: str,
        external_order_id: str,
        network: Optional[str] = None,
        customer_fee_percent: Optional[int] = None,
        client_id: Optional[str] = None,
        products: Optional[Sequence[Mapping[str, Any]]] = None,
    ) -> dict[str, Any]:
        """Create an invoice via ``POST /v1/invoices`` using a Payment key (``pk_*``).

        Enforces Paymos's strict 8-field allowlist (``project_id``, ``amount``,
        ``currency``, ``external_order_id``, optional ``network``,
        ``customer_fee_percent``, ``client_id``, and ``products``) and verifies
        that any returned ``payment_url`` matches the Paymos Hosted Checkout
        allowlist (``https://checkout.paymos.io/invoice/{id}`` or
        ``https://pay.paymos.io/i/{id}``).
        """
        client = self._ensure_client(require_credentials=True)
        return client.create_invoice(
            project_id=project_id,
            amount=amount,
            currency=currency,
            external_order_id=external_order_id,
            network=network,
            customer_fee_percent=customer_fee_percent,
            client_id=client_id,
            products=products,
        )

    @keyword("Get Paymos Invoice")
    def get_paymos_invoice(self, invoice_id: str) -> dict[str, Any]:
        """Retrieve an invoice by ID via ``GET /v1/invoices/{invoice_id}`` (``pk_*`` required)."""
        client = self._ensure_client(require_credentials=True)
        return client.get_invoice(invoice_id)

    @keyword("List Paymos Invoices")
    def list_paymos_invoices(
        self,
        project_id: Optional[str] = None,
        limit: Optional[int] = None,
        cursor: Optional[str] = None,
        status: Optional[Union[str, Sequence[str]]] = None,
        external_order_id: Optional[str] = None,
        created_from: Optional[int] = None,
        created_to: Optional[int] = None,
    ) -> dict[str, Any]:
        """List invoices via ``GET /v1/invoices`` with RFC 3986 sorted query parameters (``pk_*``)."""
        client = self._ensure_client(require_credentials=True)
        return client.list_invoices(
            project_id=project_id,
            limit=limit,
            cursor=cursor,
            status=status,
            external_order_id=external_order_id,
            created_from=created_from,
            created_to=created_to,
        )

    @keyword("Cancel Paymos Invoice")
    def cancel_paymos_invoice(self, invoice_id: str, reason: str) -> dict[str, Any]:
        """Cancel an invoice via ``POST /v1/invoices/{invoice_id}/cancel`` (``pk_*`` required).

        ``reason`` is required (1 to 500 non-blank characters) and serialized as
        ``{"reason": "..."}``.
        """
        client = self._ensure_client(require_credentials=True)
        return client.cancel_invoice(invoice_id, reason)

    @keyword("Create Paymos Payment Channel")
    def create_paymos_payment_channel(
        self,
        project_id: str,
        external_id: str,
    ) -> dict[str, Any]:
        """Create or fetch a Payment Channel via ``POST /v1/payment-channels`` (``pk_*``).

        Sends strictly ``{"project_id": ..., "external_id": ...}`` with no
        ``network`` field (Paymos provisions all eligible channel networks
        server-side).
        """
        client = self._ensure_client(require_credentials=True)
        return client.create_payment_channel(project_id=project_id, external_id=external_id)

    @keyword("Get Paymos Balances")
    def get_paymos_balances(self) -> list[dict[str, Any]]:
        """Fetch unified merchant balances via ``GET /v1/balances`` (Payout key ``rk_*`` required)."""
        client = self._ensure_client(require_credentials=True)
        return client.get_balances()

    @keyword("Create Paymos Withdrawal")
    def create_paymos_withdrawal(
        self,
        destination_address: str,
        network: str,
        currency: str,
        amount: str,
        external_order_id: str,
    ) -> dict[str, Any]:
        """Create a payout withdrawal via ``POST /v1/withdrawals`` (Payout key ``rk_*`` required).

        Validates ``network`` against Paymos's 11 mainnet withdrawal networks
        (``NEAR`` and ``SUI`` are deposit-only) and allows full token decimal
        precision (more than 2 decimal places, up to 18 decimals).
        """
        client = self._ensure_client(require_credentials=True)
        return client.create_withdrawal(
            destination_address=destination_address,
            network=network,
            currency=currency,
            amount=amount,
            external_order_id=external_order_id,
        )

    @keyword("Create Paymos Refund")
    def create_paymos_refund(
        self,
        invoice_id: str,
        mode: str,
        external_order_id: str,
    ) -> dict[str, Any]:
        """Create a server-calculated invoice refund via ``POST /v1/refunds`` (``pk_*`` required).

        ``invoice_id`` must start with ``inv_``, and ``mode`` must be ``full`` or
        ``overpayment``. Amount, asset, network, and sender destination are
        calculated server-side by Paymos.
        """
        client = self._ensure_client(require_credentials=True)
        return client.create_refund(
            invoice_id=invoice_id,
            mode=mode,
            external_order_id=external_order_id,
        )

    @keyword("Simulate Paymos Sandbox Payment")
    def simulate_paymos_sandbox_payment(
        self,
        invoice_id: str,
        stage: str = "paid",
    ) -> dict[str, Any]:
        """Simulate a Sandbox invoice payment via ``POST /v1/sandbox/invoices/{invoice_id}/simulate-payment``.

        Requires a Sandbox payment key (``pk_test_*``). Live keys are refused
        before any request leaves the client. ``stage`` must be one of ``paid``,
        ``overpaid``, ``underpay``, ``cancel``, or ``paid_late``.
        """
        client = self._ensure_client(require_credentials=True)
        return client.simulate_sandbox_payment(invoice_id, stage=stage)

    @keyword("Sign Paymos Webhook")
    def sign_paymos_webhook(
        self,
        raw_body: Union[str, bytes],
        secret: Optional[SecretOrStr] = None,
        timestamp: Optional[int] = None,
        secondary_secret: Optional[SecretOrStr] = None,
    ) -> str:
        """Build a canonical ``X-Webhook-Signature`` header (``t={unix},v1={hex}[,v1=...]``).

        Uses ``secret`` if provided, otherwise falls back to the configured
        webhook secret or ``PAYMOS_WEBHOOK_SECRET``. Never logs secret material.
        """
        resolved_secret = (
            _unwrap_secret(secret, "secret")
            if secret is not None
            else (self._webhook_secret or _env_or_explicit(None, "PAYMOS_WEBHOOK_SECRET", "secret"))
        )
        if not resolved_secret:
            raise PaymosConfigurationError(
                "A valid 'whsec_' webhook signing secret is required (pass secret or set PAYMOS_WEBHOOK_SECRET)."
            )
        resolved_secondary = (
            _unwrap_secret(secondary_secret, "secondary_secret")
            if secondary_secret is not None
            else None
        )
        ts = int(time.time()) if timestamp is None else timestamp
        return build_webhook_signature_header(
            resolved_secret,
            ts,
            raw_body,
            secondary_secret=resolved_secondary,
        )

    @keyword("Verify Paymos Webhook Signature")
    def verify_paymos_webhook_signature(
        self,
        raw_body: Union[str, bytes],
        signature_header: Optional[Union[str, Mapping[str, Any]]] = None,
        secret: Optional[SecretOrStr] = None,
        previous_secret: Optional[SecretOrStr] = None,
        tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
        now_seconds: Optional[int] = None,
        headers: Optional[Mapping[str, Any]] = None,
        parse_payload: bool = True,
    ) -> dict[str, Any]:
        """Verify ``X-Webhook-Signature`` in constant time across ALL ``(secret, v1)`` pairs.

        Accepts either a raw ``signature_header`` string (``t=...,v1=...``) or an
        HTTP ``headers`` mapping validated against RFC 9110 header name grammar
        (strictly reading ``X-Webhook-Signature`` only). Passing both raises
        ``PaymosConfigurationError``.

        Supports multi-``v1`` headers, primary + rotated ``previous_secret``
        (``PAYMOS_WEBHOOK_PREVIOUS_SECRET`` — inherited from suite/environment
        ONLY when both ``secret`` and ``previous_secret`` are omitted), and
        replay tolerance bounded to ``0..86400`` seconds. Returns the parsed
        webhook event dict when ``parse_payload`` is ``True`` (default) or the
        verification metadata dict when ``parse_payload`` is ``False``.
        """
        if signature_header is not None and headers is not None:
            raise PaymosConfigurationError(
                "Pass either signature_header or headers to Verify Paymos Webhook Signature, not both."
            )

        resolved_header: Optional[str]
        if headers is not None:
            resolved_header = extract_webhook_signature_header(headers)
        elif isinstance(signature_header, Mapping):
            resolved_header = extract_webhook_signature_header(signature_header)
        else:
            resolved_header = signature_header

        if secret is not None:
            resolved_secret = _unwrap_secret(secret, "secret")
            resolved_prev = (
                _unwrap_secret(previous_secret, "previous_secret")
                if previous_secret is not None
                else None
            )
        else:
            resolved_secret = self._webhook_secret or _env_or_explicit(
                None, "PAYMOS_WEBHOOK_SECRET", "secret"
            )
            resolved_prev = (
                _unwrap_secret(previous_secret, "previous_secret")
                if previous_secret is not None
                else (
                    self._webhook_previous_secret
                    or _env_or_explicit(None, "PAYMOS_WEBHOOK_PREVIOUS_SECRET", "previous_secret")
                )
            )

        if parse_payload:
            return parse_webhook_event(
                raw_body,
                resolved_header,
                resolved_secret,
                previous_secret=resolved_prev,
                tolerance_seconds=tolerance_seconds,
                now_seconds=now_seconds,
            )

        result = verify_webhook_signature_detailed(
            raw_body,
            resolved_header,
            resolved_secret,
            previous_secret=resolved_prev,
            tolerance_seconds=tolerance_seconds,
            now_seconds=now_seconds,
        )
        if not result.valid:
            raise WebhookVerificationError(
                result.message or "Webhook signature verification failed.",
                reason=result.reason or "invalid_signature",
            )
        return result.to_dict()

    @keyword("Validate Paymos Checkout Url")
    def validate_paymos_checkout_url(self, url: str) -> str:
        """Validate ``url`` against Paymos's strict Hosted Checkout URL allowlist.

        Permits ONLY ``https://checkout.paymos.io/invoice/{id}`` and
        ``https://pay.paymos.io/i/{id}``. Raises ``ValueError`` on any other host,
        scheme, query, fragment, port, userinfo, percent-encoding, traversal, or
        embedded credential.
        """
        return validate_hosted_checkout_url(url)

    @keyword("Redact Paymos Secrets")
    def redact_paymos_secrets(
        self,
        text: str,
        extra_secrets: Optional[Union[SecretOrStr, Sequence[SecretOrStr]]] = None,
        max_length: Optional[int] = None,
    ) -> str:
        """Redact raw and encoded Paymos credentials from ``text`` in linear O(N) time.

        Accepts ``extra_secrets`` as either a single secret string / ``Secret`` or
        a sequence of secrets. When ``max_length`` is provided, safely truncates
        without ever splitting a ``[REDACTED]`` placeholder.
        """
        unwrapped: list[str] = list(self._active_secrets())
        if extra_secrets is not None:
            if isinstance(extra_secrets, str) or (
                _RFSecret is not None and isinstance(extra_secrets, _RFSecret)
            ):
                items: Sequence[Any] = (extra_secrets,)
            elif isinstance(extra_secrets, Sequence) and not isinstance(
                extra_secrets, (bytes, bytearray)
            ):
                items = extra_secrets
            else:
                raise PaymosConfigurationError(
                    "extra_secrets must be a string, Robot Framework Secret, or sequence of secrets."
                )
            for item in items:
                val = _unwrap_secret(item, "extra_secrets")
                if val:
                    unwrapped.append(val)
        if max_length is not None:
            return redact_and_truncate(text, max_length, unwrapped)
        return redact_secrets(text, unwrapped)
