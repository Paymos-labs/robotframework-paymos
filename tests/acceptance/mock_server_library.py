# -*- coding: utf-8 -*-
#
# MIT License
#
# Copyright (c) 2026 Paymos Labs

"""Test-only Robot Framework helper library providing a local loopback Paymos mock HTTP server."""

from __future__ import annotations

import http.server
import json
import threading
import time
from typing import Any

from robot.api.deco import keyword, library


class _MockServerHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    last_headers: dict[str, str] = {}
    last_body: str = ""

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return None

    def _send_json(self, status: int, payload: Any) -> None:
        raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(raw)

    def _handle(self) -> None:
        length = int(self.headers.get("Content-Length", "0") or "0")
        raw_body = self.rfile.read(length) if length > 0 else b""
        type(self).last_headers = {k.lower(): v for k, v in self.headers.items()}
        type(self).last_body = raw_body.decode("utf-8", errors="replace")
        path_only = self.path.split("?", 1)[0]

        if self.command == "GET" and path_only == "/v1/time":
            self._send_json(200, {"server_time": 1700000000})
            return

        if self.command == "POST" and path_only == "/v1/invoices":
            body = json.loads(raw_body.decode("utf-8"))
            self._send_json(
                201,
                {
                    "invoice_id": "inv_rf_001",
                    "project_id": body["project_id"],
                    "status": "awaiting_client",
                    "is_final": False,
                    "is_test": True,
                    "payment_url": "https://checkout.paymos.io/invoice/inv_rf_001",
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
                            "invoice_id": "inv_rf_001",
                            "status": "paid",
                            "payment_url": "https://pay.paymos.io/i/inv_rf_001",
                        }
                    ],
                    "next_cursor": None,
                },
            )
            return

        if self.command == "GET" and path_only == "/v1/invoices/inv_redirect":
            self.send_response(302)
            self.send_header("Location", "https://evil.example/redirect")
            self.send_header("Content-Length", "0")
            self.send_header("Connection", "close")
            self.end_headers()
            return

        if self.command == "GET" and path_only == "/v1/invoices/inv_slowloris":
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
                {"invoice_id": inv_id, "status": "cancelled", "reason": body["reason"]},
            )
            return

        if self.command == "POST" and path_only == "/v1/payment-channels":
            body = json.loads(raw_body.decode("utf-8"))
            self._send_json(
                201,
                {
                    "id": "pch_rf_001",
                    "project_id": body["project_id"],
                    "external_id": body["external_id"],
                    "status": "active",
                    "keys": sorted(body.keys()),
                },
            )
            return

        if self.command == "GET" and path_only == "/v1/balances":
            self._send_json(
                200,
                [{"currency": "USDT", "available": "250.123456"}],
            )
            return

        if self.command == "POST" and path_only == "/v1/withdrawals":
            body = json.loads(raw_body.decode("utf-8"))
            self._send_json(
                201,
                {
                    "withdrawal_id": "wdr_rf_001",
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
                    "withdrawal_id": "wdr_ref_rf_001",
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


@library(scope="SUITE", auto_keywords=False)
class MockPaymosServerLibrary:
    """Suite-scoped local loopback mock HTTP server for Robot Framework acceptance tests."""

    def __init__(self) -> None:
        self._server: http.server.ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @keyword("Start Mock Paymos Server")
    def start_mock_paymos_server(self) -> str:
        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockServerHandler)
        port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return f"http://127.0.0.1:{port}"

    @keyword("Stop Mock Paymos Server")
    def stop_mock_paymos_server(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None

    @keyword("Get Last Mock Request Headers")
    def get_last_mock_request_headers(self) -> dict[str, str]:
        return dict(_MockServerHandler.last_headers)
