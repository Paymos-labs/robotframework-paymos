# -*- coding: utf-8 -*-
#
# MIT License
#
# Copyright (c) 2026 Paymos Labs

"""End-to-end loopback HTTP client & security tests for ``PaymosClient``."""

from __future__ import annotations

import http.server
import json
import ssl
import threading
import time
from collections.abc import Iterator
from typing import Any

import pytest

from PaymosLibrary import (
    API_BASE_URL,
    PaymosApiError,
    PaymosClient,
    PaymosConfigurationError,
    PaymosRedirectError,
    PaymosResponseError,
    PaymosResponseTooLargeError,
    PaymosTimeoutError,
    validate_base_url,
    validate_request_path,
    validate_route_authorization,
    validate_ssl_context,
)


def _dyn_cred(prefix: str, suffix: str) -> str:
    return prefix + "_" + suffix


class _MockPaymosState:
    def __init__(self) -> None:
        self.requests: list[dict[str, Any]] = []
        self.retry_counts: dict[str, int] = {}
        self.lock = threading.Lock()


def _make_handler(state: _MockPaymosState) -> type[http.server.BaseHTTPRequestHandler]:
    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return None

        def _record(self, raw_body: bytes) -> dict[str, Any]:
            rec = {
                "method": self.command,
                "path": self.path,
                "headers": {k.lower(): v for k, v in self.headers.items()},
                "body": raw_body.decode("utf-8", errors="replace"),
            }
            with state.lock:
                state.requests.append(rec)
            return rec

        def _send_json(
            self,
            status: int,
            payload: Any,
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Connection", "close")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def _handle(self) -> None:
            length = int(self.headers.get("Content-Length", "0") or "0")
            raw_body = self.rfile.read(length) if length > 0 else b""
            self._record(raw_body)
            path_only = self.path.split("?", 1)[0]

            if self.command == "GET" and path_only == "/v1/time":
                self._send_json(200, {"server_time": 1700000000})
                return

            if self.command == "POST" and path_only == "/v1/invoices":
                body = json.loads(raw_body.decode("utf-8"))
                if body.get("external_order_id") == "evil-url":
                    self._send_json(
                        201,
                        {
                            "invoice_id": "inv_evil",
                            "status": "awaiting_client",
                            "payment_url": "https://evil.example/invoice/inv_evil",
                        },
                    )
                    return
                if body.get("external_order_id") == "rate-limited":
                    with state.lock:
                        n = state.retry_counts.get("post_429", 0) + 1
                        state.retry_counts["post_429"] = n
                    if n == 1:
                        self._send_json(
                            429,
                            {
                                "type": "https://paymos.io/docs/errors/codes#rate_limited",
                                "title": "Too Many Requests",
                                "status": 429,
                                "detail": "Slow down.",
                                "code": "rate_limited",
                            },
                            extra_headers={"Retry-After": "0"},
                        )
                        return
                if body.get("external_order_id") == "retry-after-long":
                    self._send_json(
                        429,
                        {
                            "type": "https://paymos.io/docs/errors/codes#rate_limited",
                            "title": "Too Many Requests",
                            "status": 429,
                            "detail": "Try again later.",
                            "code": "rate_limited",
                        },
                        extra_headers={"Retry-After": "30"},
                    )
                    return
                if body.get("external_order_id") == "server-500":
                    self._send_json(
                        500,
                        {
                            "type": "about:blank",
                            "title": "Internal Server Error",
                            "status": 500,
                            "detail": "Upstream error",
                            "code": "internal_error",
                        },
                    )
                    return
                self._send_json(
                    201,
                    {
                        "invoice_id": "inv_test_01",
                        "project_id": body["project_id"],
                        "status": "awaiting_client",
                        "is_final": False,
                        "is_test": True,
                        "payment_url": "https://checkout.paymos.io/invoice/inv_test_01",
                        "order": {
                            "external_id": body["external_order_id"],
                            "amount": body["amount"],
                            "currency": body["currency"],
                        },
                        "created_at": 1700000000,
                        "updated_at": 1700000000,
                    },
                )
                return

            if self.command == "GET" and path_only == "/v1/invoices":
                self._send_json(
                    200,
                    {
                        "items": [
                            {
                                "invoice_id": "inv_test_01",
                                "status": "paid",
                                "payment_url": "https://pay.paymos.io/i/inv_test_01",
                            }
                        ],
                        "next_cursor": None,
                    },
                )
                return

            if self.command == "GET" and path_only == "/v1/invoices/inv_redirect":
                self.send_response(302)
                self.send_header("Location", "https://evil.example/steal-auth")
                self.send_header("Content-Length", "0")
                self.send_header("Connection", "close")
                self.end_headers()
                return

            if self.command == "GET" and path_only == "/v1/invoices/inv_slow_headers":
                try:
                    self.connection.sendall(b"HTTP/1.1 200 OK\r\n")
                    for idx in range(30):
                        time.sleep(0.05)
                        self.connection.sendall(f"X-Slow-{idx}: a\r\n".encode("ascii"))
                    self.connection.sendall(b"Content-Length: 2\r\n\r\n{}")
                except OSError:
                    pass
                return

            if self.command == "GET" and path_only == "/v1/invoices/inv_slow_chunked":
                try:
                    self.connection.sendall(
                        b"HTTP/1.1 200 OK\r\n"
                        b"Content-Type: application/json\r\n"
                        b"Transfer-Encoding: chunked\r\n"
                        b"Connection: close\r\n\r\n"
                    )
                    self.connection.sendall(b"1\r\n{\r\n")
                    for _ in range(30):
                        time.sleep(0.05)
                        self.connection.sendall(b"1\r\n \r\n")
                    self.connection.sendall(b"1\r\n}\r\n0\r\n\r\n")
                except OSError:
                    pass
                return

            if self.command == "GET" and path_only == "/v1/invoices/inv_huge_chunked":
                try:
                    self.connection.sendall(
                        b"HTTP/1.1 200 OK\r\n"
                        b"Content-Type: application/json\r\n"
                        b"Transfer-Encoding: chunked\r\n"
                        b"Connection: close\r\n\r\n"
                    )
                    chunk = b"a" * 2048
                    header_hex = f"{len(chunk):x}\r\n".encode("ascii")
                    for _ in range(10):
                        self.connection.sendall(header_hex + chunk + b"\r\n")
                    self.connection.sendall(b"0\r\n\r\n")
                except OSError:
                    pass
                return

            if self.command == "GET" and path_only == "/v1/invoices/inv_flaky_503":
                with state.lock:
                    n = state.retry_counts.get("get_503", 0) + 1
                    state.retry_counts["get_503"] = n
                if n == 1:
                    self._send_json(503, {"title": "Service Unavailable", "status": 503})
                    return
                self._send_json(
                    200,
                    {
                        "invoice_id": "inv_flaky_503",
                        "status": "paid",
                        "payment_url": "https://checkout.paymos.io/invoice/inv_flaky_503",
                    },
                )
                return

            if self.command == "GET" and path_only == "/v1/invoices/inv_problem":
                secret_echo = self.headers.get("Authorization", "")
                self._send_json(
                    400,
                    {
                        "type": "https://paymos.io/docs/errors/codes#validation_failed",
                        "title": "Bad Request",
                        "status": 400,
                        "detail": f"Validation failed for {secret_echo}",
                        "code": "validation_failed",
                        "errors": [
                            {
                                "code": "field_required",
                                "field": "address",
                                "message": "Required.",
                            }
                        ],
                    },
                )
                return

            if self.command == "GET" and path_only == "/v1/invoices/inv_bad_utf8":
                raw = b'{"invoice_id":"\xff\xfe"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(raw)
                return

            if self.command == "GET" and path_only.startswith("/v1/invoices/"):
                inv_id = path_only.rsplit("/", 1)[-1]
                self._send_json(
                    200,
                    {
                        "invoice_id": inv_id,
                        "status": "awaiting_payment",
                        "payment_url": f"https://checkout.paymos.io/invoice/{inv_id}",
                    },
                )
                return

            if self.command == "POST" and path_only.endswith("/cancel"):
                body = json.loads(raw_body.decode("utf-8"))
                inv_id = path_only.split("/")[3]
                self._send_json(
                    200,
                    {
                        "invoice_id": inv_id,
                        "status": "cancelled",
                        "reason": body["reason"],
                    },
                )
                return

            if self.command == "POST" and path_only == "/v1/payment-channels":
                body = json.loads(raw_body.decode("utf-8"))
                self._send_json(
                    201,
                    {
                        "id": "pch_test_1",
                        "project_id": body["project_id"],
                        "external_id": body["external_id"],
                        "status": "active",
                        "received_keys": sorted(body.keys()),
                    },
                )
                return

            if self.command == "GET" and path_only == "/v1/balances":
                if "bad_shape=1" in self.path:
                    self._send_json(200, {"balances": []})
                    return
                self._send_json(
                    200,
                    [
                        {"currency": "USDT", "available": "125.500000"},
                        {"currency": "XAUT", "available": "0.250000"},
                    ],
                )
                return

            if self.command == "POST" and path_only == "/v1/withdrawals":
                body = json.loads(raw_body.decode("utf-8"))
                self._send_json(
                    201,
                    {
                        "withdrawal_id": "wdr_test_1",
                        "status": "created",
                        "currency": body["currency"],
                        "network": body["network"],
                        "amount": body["amount"],
                        "destination_address": body["destination_address"],
                        "external_order_id": body["external_order_id"],
                    },
                )
                return

            if self.command == "POST" and path_only == "/v1/refunds":
                body = json.loads(raw_body.decode("utf-8"))
                self._send_json(
                    201,
                    {
                        "withdrawal_id": "wdr_ref_1",
                        "invoice_id": body["invoice_id"],
                        "mode": body["mode"],
                        "external_order_id": body["external_order_id"],
                        "status": "created",
                        "type": "refund",
                    },
                )
                return

            if self.command == "POST" and path_only.startswith("/v1/sandbox/invoices/"):
                body = json.loads(raw_body.decode("utf-8"))
                inv_id = path_only.split("/")[4]
                self._send_json(
                    200,
                    {
                        "invoice_id": inv_id,
                        "status": "paid" if body["stage"] == "paid" else body["stage"],
                        "is_test": True,
                        "payment_url": f"https://checkout.paymos.io/invoice/{inv_id}",
                    },
                )
                return

            self._send_json(404, {"title": "Not Found", "status": 404, "code": "not_found"})

        def do_GET(self) -> None:  # noqa: N802
            self._handle()

        def do_POST(self) -> None:  # noqa: N802
            self._handle()

    return Handler


@pytest.fixture()
def mock_server() -> Iterator[tuple[str, _MockPaymosState]]:
    state = _MockPaymosState()
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(state))
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}", state
    finally:
        server.shutdown()
        server.server_close()


def test_locked_origin_and_explicit_loopback_opt_in() -> None:
    assert validate_base_url(API_BASE_URL) == API_BASE_URL
    assert validate_base_url("https://api.paymos.io/") == API_BASE_URL

    # Loopback HTTP is refused unless explicitly opted in.
    with pytest.raises(PaymosConfigurationError):
        validate_base_url("http://127.0.0.1:8080")
    assert validate_base_url("http://127.0.0.1:8080", allow_loopback_http=True) == (
        "http://127.0.0.1:8080"
    )
    assert validate_base_url("http://[::1]:8080", allow_loopback_http=True) == "http://[::1]:8080"

    # Non-loopback or tampered origins are always refused even with allow_loopback_http=True.
    for bad in (
        "http://api.paymos.io",
        "https://api.paymos.io:8443",
        "https://user@api.paymos.io",
        "https://evil.example",
        "http://192.168.1.10:8080",
        "http://127.0.0.1:8080/v1",
        "https://api.paymos.io/v1",
        "https://api.paymos.io?x=1",
        "https://api.paymos.io#frag",
        "https://api.paymos.io\\evil",
        "https://api.paymos.io%2f",
        "http://127.0.0.1:08080",
        "http://localhost.:8080",
    ):
        with pytest.raises(PaymosConfigurationError):
            validate_base_url(bad, allow_loopback_http=True)

    # L-2: Custom ssl_context validation rejects weak or unverified TLS contexts.
    no_verify = ssl.create_default_context()
    no_verify.check_hostname = False
    no_verify.verify_mode = ssl.CERT_NONE
    with pytest.raises(PaymosConfigurationError):
        validate_ssl_context(no_verify)

    no_hostname = ssl.create_default_context()
    no_hostname.check_hostname = False
    with pytest.raises(PaymosConfigurationError):
        validate_ssl_context(no_hostname)

    if hasattr(ssl, "TLSVersion"):
        old_tls = ssl.create_default_context()
        old_tls.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
        with pytest.raises(PaymosConfigurationError):
            validate_ssl_context(old_tls)

    with pytest.raises(PaymosConfigurationError):
        validate_ssl_context("not-an-ssl-context")


def test_unsigned_server_time_sends_no_auth_headers(
    mock_server: tuple[str, _MockPaymosState],
) -> None:
    base_url, state = mock_server
    # Works with zero credentials configured!
    client = PaymosClient(base_url=base_url, allow_loopback_http=True)
    data = client.get_server_time()
    assert data == {"server_time": 1700000000}
    last = state.requests[-1]
    assert "authorization" not in last["headers"]
    assert "x-request-timestamp" not in last["headers"]

    # Even when credentials ARE configured, GET /v1/time stays strictly unsigned.
    pk_client = PaymosClient(
        _dyn_cred("pk_test", "time"),
        _dyn_cred("sk_test", "time"),
        base_url=base_url,
        allow_loopback_http=True,
    )
    pk_client.get_server_time()
    last2 = state.requests[-1]
    assert "authorization" not in last2["headers"]
    assert "x-request-timestamp" not in last2["headers"]


def test_route_vs_role_and_env_encoded_bypass_defense() -> None:
    # Payment key blocked on payout routes (raw, uppercase, single & double percent-encoded).
    for bad_payout_path in (
        "/v1/balances",
        "/V1/BALANCES",
        "/v1/%62alances",
        "/v1/%2562alances",
        "/v1/withdrawals",
        "/v1/%77ithdrawals",
    ):
        with pytest.raises(PaymosConfigurationError):
            validate_route_authorization(
                bad_payout_path, key_type="payment", environment="test", authenticated=True
            )

    # Payout key blocked on payment routes (raw & percent-encoded).
    for bad_pay_path in (
        "/v1/invoices",
        "/v1/%69nvoices",
        "/v1/payment-channels",
        "/v1/refunds",
        "/V1/%72efunds",
    ):
        with pytest.raises(PaymosConfigurationError):
            validate_route_authorization(
                bad_pay_path, key_type="payout", environment="test", authenticated=True
            )

    # Live key blocked on Sandbox simulation routes (raw, uppercase, double percent-encoded).
    for sandbox_path in (
        "/v1/sandbox/invoices/inv_1/simulate-payment",
        "/V1/SANDBOX/invoices/inv_1/simulate-payment",
        "/v1/%73andbox/invoices/inv_1/simulate-payment",
        "/v1/%2573andbox/invoices/inv_1/simulate-payment",
    ):
        with pytest.raises(PaymosConfigurationError):
            validate_route_authorization(
                sandbox_path, key_type="payment", environment="live", authenticated=True
            )
        with pytest.raises(PaymosConfigurationError):
            validate_route_authorization(
                sandbox_path, key_type="payout", environment="test", authenticated=True
            )

    # Wrong API prefix rejected.
    bad_prefix = "/" + "api" + "/v1/invoices"
    with pytest.raises(PaymosConfigurationError):
        validate_route_authorization(
            bad_prefix, key_type="payment", environment="test", authenticated=True
        )

    # H-4: /v1/time/extra rejected; non-/v1/time unsigned rejected; unknown sandbox sub-path rejected.
    with pytest.raises(PaymosConfigurationError):
        validate_route_authorization(
            "/v1/time/extra", key_type=None, environment=None, authenticated=False
        )
    with pytest.raises(PaymosConfigurationError):
        validate_route_authorization(
            "/v1/invoices", key_type="payment", environment="test", authenticated=False
        )
    with pytest.raises(PaymosConfigurationError):
        validate_route_authorization(
            "/v1/sandbox/unknown/action", key_type="payment", environment="test", authenticated=True
        )
    with pytest.raises(ValueError):
        validate_request_path("/v1/%25252525252573andbox/invoices/inv_1/simulate-payment")


def test_invoices_payment_channel_refund_and_sandbox(
    mock_server: tuple[str, _MockPaymosState],
) -> None:
    base_url, state = mock_server
    client = PaymosClient(
        _dyn_cred("pk_test", "pay"),
        _dyn_cred("sk_test", "pay"),
        base_url=base_url,
        allow_loopback_http=True,
        base_delay_seconds=0.0,
    )

    inv = client.create_invoice(
        project_id="prj_1",
        amount="47.00",
        currency="USD",
        external_order_id="ord-1",
        customer_fee_percent=50,
        client_id="cli_1",
        products=[{"title": "Studio Pro", "quantity": 2, "unit_amount": "24.50"}],
    )
    assert inv["invoice_id"] == "inv_test_01"
    sent_body = json.loads(state.requests[-1]["body"])
    assert set(sent_body.keys()) <= {
        "project_id",
        "amount",
        "currency",
        "external_order_id",
        "network",
        "customer_fee_percent",
        "client_id",
        "products",
    }

    # Tampered payment_url outside Hosted Checkout allowlist is rejected fail-closed.
    with pytest.raises(PaymosResponseError):
        client.create_invoice(
            project_id="prj_1",
            amount="10.00",
            currency="USD",
            external_order_id="evil-url",
        )

    # Rejects network on fiat invoice, extra fields on products, wgt_/secret external_order_id, and >200 client_id.
    with pytest.raises(PaymosConfigurationError):
        client.create_invoice(
            project_id="prj_1",
            amount="10.00",
            currency="USD",
            external_order_id="ord-fiat-net",
            network="TRC20",
        )
    for bad_ext in ("wgt_order_1", "WGT_order_2", f"ord_{_dyn_cred('sk_test', 'leak')}"):
        with pytest.raises(PaymosConfigurationError):
            client.create_invoice(
                project_id="prj_1",
                amount="10.00",
                currency="USD",
                external_order_id=bad_ext,
            )
    with pytest.raises(PaymosConfigurationError):
        client.create_invoice(
            project_id="prj_1",
            amount="10.00",
            currency="USD",
            external_order_id="ord-long-cli",
            client_id="c" * 201,
        )
    with pytest.raises(PaymosConfigurationError):
        client.create_invoice(
            project_id="prj_1",
            amount="10.00",
            currency="USD",
            external_order_id="ord-bad-prod",
            products=[{"title": "A", "quantity": 1, "unit_amount": "10.00", "extra": 1}],
        )

    # Get, List, Cancel (requires reason 1..500).
    fetched = client.get_invoice("inv_test_01")
    assert fetched["invoice_id"] == "inv_test_01"

    listed = client.list_invoices(
        project_id="prj/a",
        limit=50,
        status=["paid_over", "paid"],
    )
    assert state.requests[-1]["path"] == "/v1/invoices?limit=50&project_id=prj%2Fa&status=paid&status=paid_over"
    assert len(listed["items"]) == 1

    cancelled = client.cancel_invoice("inv_test_01", "Customer requested cancel")
    assert cancelled["status"] == "cancelled"
    assert json.loads(state.requests[-1]["body"]) == {"reason": "Customer requested cancel"}
    with pytest.raises(PaymosConfigurationError):
        client.cancel_invoice("inv_test_01", "   ")
    with pytest.raises(PaymosConfigurationError):
        client.cancel_invoice("inv_test_01", "x" * 501)

    # Payment channel: strictly project_id & external_id ONLY (NO network).
    ch = client.create_payment_channel(project_id="prj_1", external_id="user_42")
    assert ch["received_keys"] == ["external_id", "project_id"]

    # Refund: requires inv_* prefix and pk_*.
    ref = client.create_refund(
        invoice_id="inv_74BPZFhr9qy9Uz2fbRkdJX",
        mode="full",
        external_order_id="refund-1",
    )
    assert ref["type"] == "refund"
    with pytest.raises(PaymosConfigurationError):
        client.create_refund(invoice_id="ord_not_inv", mode="full", external_order_id="refund-2")

    # Sandbox payment simulation: requires pk_test_*.
    sim = client.simulate_sandbox_payment("inv_test_01", stage="paid")
    assert sim["status"] == "paid"

    live_client = PaymosClient(
        _dyn_cred("pk_live", "pay"),
        _dyn_cred("sk_live", "pay"),
        base_url=base_url,
        allow_loopback_http=True,
    )
    with pytest.raises(PaymosConfigurationError):
        live_client.simulate_sandbox_payment("inv_test_01", stage="paid")

    # Payment key refused on balances & withdrawals.
    with pytest.raises(PaymosConfigurationError):
        client.get_balances()


def test_payout_balances_and_withdrawals_full_decimals(
    mock_server: tuple[str, _MockPaymosState],
) -> None:
    base_url, _ = mock_server
    rk_client = PaymosClient(
        _dyn_cred("rk_test", "payout"),
        _dyn_cred("sk_test", "payout"),
        base_url=base_url,
        allow_loopback_http=True,
    )

    balances = rk_client.get_balances()
    assert len(balances) == 2

    # Allows >2dp full token decimals for USDT & XAUT.
    wdr = rk_client.create_withdrawal(
        destination_address="TXyz1234567890",
        network="TRC20",
        currency="USDT",
        amount="10.12345678",
        external_order_id="wdr-ord-1",
    )
    assert wdr["amount"] == "10.12345678"

    # Rejects deposit-only NEAR and SUI networks and >200 external_order_id.
    for dep_only in ("NEAR", "SUI"):
        with pytest.raises(PaymosConfigurationError):
            rk_client.create_withdrawal(
                destination_address="addr1",
                network=dep_only,
                currency="USDT",
                amount="5.00",
                external_order_id="wdr-dep-only",
            )
    with pytest.raises(PaymosConfigurationError):
        rk_client.create_withdrawal(
            destination_address="TXyz1234567890",
            network="TRC20",
            currency="USDT",
            amount="5.00",
            external_order_id="x" * 201,
        )

    # M-4: non-list balance shape (or list with non-dict elements) rejected fail-closed.
    orig_req = rk_client.request
    for bad_shape in ({"balances": []}, ["not-a-dict"]):
        rk_client.request = lambda *a, _bs=bad_shape, **kw: _bs  # type: ignore[method-assign]
        try:
            with pytest.raises(PaymosResponseError):
                rk_client.get_balances()
        finally:
            rk_client.request = orig_req  # type: ignore[method-assign]


def test_redirects_slowloris_oversized_retries_and_problem_details(
    mock_server: tuple[str, _MockPaymosState],
) -> None:
    base_url, state = mock_server
    client = PaymosClient(
        _dyn_cred("pk_test", "sec"),
        _dyn_cred("sk_test", "sec"),
        base_url=base_url,
        allow_loopback_http=True,
        timeout_seconds=0.25,
        max_retries=1,
        base_delay_seconds=0.0,
    )

    # 302 redirect refused fail-closed without following.
    with pytest.raises(PaymosRedirectError) as exc_redir:
        client.get_invoice("inv_redirect")
    assert exc_redir.value.status == 302

    # Slowloris stalled headers defeated by monotonic wall-clock deadline.
    no_retry_client = PaymosClient(
        _dyn_cred("pk_test", "slow"),
        _dyn_cred("sk_test", "slow"),
        base_url=base_url,
        allow_loopback_http=True,
        timeout_seconds=0.25,
        max_retries=0,
    )
    t0 = time.monotonic()
    with pytest.raises(PaymosTimeoutError):
        no_retry_client.get_invoice("inv_slow_headers")
    assert time.monotonic() - t0 < 1.0

    # Slowloris stalled chunked body defeated by single overall_deadline even WITH max_retries=2!
    retry_slow_client = PaymosClient(
        _dyn_cred("pk_test", "slow2"),
        _dyn_cred("sk_test", "slow2"),
        base_url=base_url,
        allow_loopback_http=True,
        timeout_seconds=0.25,
        max_retries=2,
        base_delay_seconds=0.05,
    )
    t1 = time.monotonic()
    with pytest.raises(PaymosTimeoutError):
        retry_slow_client.get_invoice("inv_slow_chunked")
    assert time.monotonic() - t1 < 0.7

    # H-3: Retry-After: 30 NEVER overshoots timeout_seconds=0.25 (aborts retry immediately).
    t2 = time.monotonic()
    with pytest.raises(PaymosApiError) as exc_429_long:
        retry_slow_client.create_invoice(
            project_id="prj_1",
            amount="10.00",
            currency="USD",
            external_order_id="retry-after-long",
        )
    assert time.monotonic() - t2 < 0.5
    assert exc_429_long.value.status == 429
    assert exc_429_long.value.retry_after_seconds == 30.0

    # L-3: Invalid UTF-8 in 200 OK response raises PaymosResponseError.
    with pytest.raises(PaymosResponseError):
        no_retry_client.get_invoice("inv_bad_utf8")

    # Oversized chunked response rejected by max_response_bytes ceiling.
    small_cap_client = PaymosClient(
        _dyn_cred("pk_test", "cap"),
        _dyn_cred("sk_test", "cap"),
        base_url=base_url,
        allow_loopback_http=True,
        max_response_bytes=4096,
        max_retries=0,
    )
    with pytest.raises(PaymosResponseTooLargeError):
        small_cap_client.get_invoice("inv_huge_chunked")

    # GET retries 503 and succeeds on attempt 2.
    flaky = client.get_invoice("inv_flaky_503")
    assert flaky["status"] == "paid"
    assert state.retry_counts["get_503"] == 2

    # POST retries 429 and succeeds, but NEVER retries 500.
    retried_post = client.create_invoice(
        project_id="prj_1",
        amount="10.00",
        currency="USD",
        external_order_id="rate-limited",
    )
    assert retried_post["invoice_id"] == "inv_test_01"
    assert state.retry_counts["post_429"] == 2

    before_500 = len(state.requests)
    with pytest.raises(PaymosApiError) as exc_500:
        client.create_invoice(
            project_id="prj_1",
            amount="10.00",
            currency="USD",
            external_order_id="server-500",
        )
    assert exc_500.value.status == 500
    assert len(state.requests) == before_500 + 1  # Zero retries on POST 500!

    # RFC 9457 ProblemDetails parsing & automatic secret redaction.
    with pytest.raises(PaymosApiError) as exc_prob:
        client.get_invoice("inv_problem")
    assert exc_prob.value.status == 400
    assert exc_prob.value.category == "validation"
    assert exc_prob.value.code == "validation_failed"
    assert "pk_test_sec" not in str(exc_prob.value)
    assert "HMAC-SHA256 [REDACTED]" in (exc_prob.value.detail or "")
    first_err = next(iter(exc_prob.value.errors), None)
    assert first_err is not None
    assert first_err["field"] == "address"
