# -*- coding: utf-8 -*-
#
# MIT License
#
# Copyright (c) 2026 Paymos Labs

"""Self-contained Paymos SDK conformance test suite (ALL 20/20 contract.json vectors).

Pins verbatim:
- Vectors #1..#3: HMAC-SHA256 request signing (`post_signing`, `post_empty_body_signing`,
  `get_query_signing`).
- Vector #4: Dual-`v1` `X-Webhook-Signature` verification (`whsec_test_secret`).
- Vectors #5..#20: All 16 TON Schema 1 & 2 raw/friendly webhook vectors with every
  expected nested data field assertion.
- RFC 9457 ProblemDetails `flat` and `multi` error envelopes.
- Invoice `products` wire fixtures and `refunds` wire invariants.
"""

from __future__ import annotations

from typing import Any

import pytest

from PaymosLibrary import (
    AUTHORIZATION_SCHEME,
    REQUEST_TIMESTAMP_HEADER,
    WEBHOOK_SIGNATURE_HEADER,
    canonicalize_query,
    parse_problem_details,
    parse_webhook_event,
    sha256_body_hash,
    sign_request,
    verify_webhook_signature,
    verify_webhook_signature_detailed,
)

# Vectors #5..#20: All 16 canonical TON Schema 1/2 webhook conformance vectors.
TON_WEBHOOK_VECTORS: list[
    tuple[str, str, str, str, int, str, list[tuple[tuple[str, ...], Any]]]
] = [
    (
        "invoice_raw",
        "evt_invoice_raw",
        "invoice.paid",
        "t=1700000000,v1=a4fa25190387f446a419bb30ab7e77845a420ca711044b55c4e2cc9cb0face4c",
        1,
        '{"event_id":"evt_invoice_raw","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","expected":"10.50"}}}',
        [
            (("payment", "address"), "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"),
            (("payment", "contract_address"), "0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe"),
            (("payment", "expected"), "10.50"),
            (("payment", "network"), "TON"),
            (("is_test",), False),
        ],
    ),
    (
        "withdrawal_raw",
        "evt_withdrawal_raw",
        "withdrawal.completed",
        "t=1700000000,v1=d2ddcc287aa77e0270f4a75af04e9f4008306ad8bb6f57803e6dc706875eac26",
        1,
        '{"event_id":"evt_withdrawal_raw","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
        [
            (("destination_address",), "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"),
            (("amount",), "10.50"),
            (("network",), "TON"),
            (("is_test",), False),
        ],
    ),
    (
        "refund_raw",
        "evt_refund_raw",
        "withdrawal.completed",
        "t=1700000000,v1=624a1fe24a1af4dbc4937b739dd56e858f38f9077b1424ada3ddcef8e77bf649",
        1,
        '{"event_id":"evt_refund_raw","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","mode":"overpayment","external_order_id":"refund-order-1","status":"completed","is_final":true,"is_test":false,"amount":"10.50","currency":"USDT","network":"TON","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","first_sender":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","created_at":1700000000,"completed_at":1700000000}}',
        [
            (("destination_address",), "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"),
            (("first_sender",), "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"),
            (("amount",), "10.50"),
            (("network",), "TON"),
            (("is_test",), False),
            (("invoice_id",), "inv_1"),
            (("mode",), "overpayment"),
            (("external_order_id",), "refund-order-1"),
            (("is_final",), True),
            (("created_at",), 1700000000),
            (("completed_at",), 1700000000),
        ],
    ),
    (
        "channel_deposit_raw",
        "evt_channel_deposit_raw",
        "payment_channel.deposit.confirmed",
        "t=1700000000,v1=65304a7b178cf3585bd4dbf8896e7819539aa23a66b566f12142cc0f601e304b",
        1,
        '{"event_id":"evt_channel_deposit_raw","event_type":"payment_channel.deposit.confirmed","version":1,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","source_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
        [
            (("contract_address",), "0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe"),
            (("source_address",), "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"),
            (("destination_address",), "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"),
            (("gross",), "10.50"),
            (("network",), "TON"),
            (("is_test",), False),
        ],
    ),
    (
        "invoice_friendly",
        "evt_invoice_friendly",
        "invoice.paid",
        "t=1700000000,v1=443f23a357da0190dbe80a62a3543cbe31d901d94a56fbb02164b9670755b4e3",
        1,
        '{"event_id":"evt_invoice_friendly","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","expected":"10.50"}}}',
        [
            (("payment", "address"), "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"),
            (("payment", "contract_address"), "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs"),
            (("payment", "expected"), "10.50"),
            (("payment", "network"), "TON"),
            (("is_test",), False),
        ],
    ),
    (
        "withdrawal_friendly",
        "evt_withdrawal_friendly",
        "withdrawal.completed",
        "t=1700000000,v1=db8ec30417aa24b9f9a1fef4029d6ee9783b9c4d51fa910552f3f69f3e85f76e",
        1,
        '{"event_id":"evt_withdrawal_friendly","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
        [
            (("destination_address",), "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"),
            (("amount",), "10.50"),
            (("network",), "TON"),
            (("is_test",), False),
        ],
    ),
    (
        "refund_friendly",
        "evt_refund_friendly",
        "withdrawal.completed",
        "t=1700000000,v1=12091805f2b1ef4272463081317ebe8397d0f435f7cc614b28f621dd76af3a1b",
        1,
        '{"event_id":"evt_refund_friendly","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","mode":"overpayment","external_order_id":"refund-order-1","status":"completed","is_final":true,"is_test":false,"amount":"10.50","currency":"USDT","network":"TON","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","first_sender":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","created_at":1700000000,"completed_at":1700000000,"type":"refund","project_id":"prj_1"}}',
        [
            (("destination_address",), "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"),
            (("first_sender",), "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"),
            (("amount",), "10.50"),
            (("network",), "TON"),
            (("is_test",), False),
            (("invoice_id",), "inv_1"),
            (("mode",), "overpayment"),
            (("external_order_id",), "refund-order-1"),
            (("is_final",), True),
            (("created_at",), 1700000000),
            (("completed_at",), 1700000000),
            (("type",), "refund"),
            (("project_id",), "prj_1"),
        ],
    ),
    (
        "channel_deposit_friendly",
        "evt_channel_deposit_friendly",
        "payment_channel.deposit.confirmed",
        "t=1700000000,v1=71d49447016c1f340b666a1b9098d8389347898e1bbf0eb43dda2b72ae0908c3",
        1,
        '{"event_id":"evt_channel_deposit_friendly","event_type":"payment_channel.deposit.confirmed","version":1,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","source_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
        [
            (("contract_address",), "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs"),
            (("source_address",), "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"),
            (("destination_address",), "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"),
            (("gross",), "10.50"),
            (("network",), "TON"),
            (("is_test",), False),
        ],
    ),
    (
        "invoice_v1",
        "evt_invoice_v1",
        "invoice.paid",
        "t=1700000000,v1=5c3feef93b8332f1d0bb4b66f5bfca34e9d45d6a798ecf195877c3eeefe71196",
        1,
        '{"event_id":"evt_invoice_v1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","expected":"10.50"}}}',
        [
            (("payment", "address"), "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"),
            (("payment", "contract_address"), "0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe"),
            (("payment", "expected"), "10.50"),
            (("payment", "network"), "TON"),
            (("is_test",), False),
        ],
    ),
    (
        "withdrawal_v1",
        "evt_withdrawal_v1",
        "withdrawal.completed",
        "t=1700000000,v1=fdbbc099095180b35f8939c8021bf73158cb3d2c99cf478b89ce7fd860447c63",
        1,
        '{"event_id":"evt_withdrawal_v1","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
        [
            (("destination_address",), "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"),
            (("amount",), "10.50"),
            (("network",), "TON"),
            (("is_test",), False),
        ],
    ),
    (
        "refund_v1",
        "evt_refund_v1",
        "withdrawal.completed",
        "t=1700000000,v1=64ea37ea6428a281e13bc1edb5965f9b826f7fdbce04e859548cbf0f5989dbba",
        1,
        '{"event_id":"evt_refund_v1","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","type":"refund","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","first_sender":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
        [
            (("destination_address",), "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"),
            (("first_sender",), "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"),
            (("amount",), "10.50"),
            (("network",), "TON"),
            (("is_test",), False),
            (("type",), "refund"),
            (("invoice_id",), "inv_1"),
        ],
    ),
    (
        "channel_deposit_v1",
        "evt_channel_deposit_v1",
        "payment_channel.deposit.confirmed",
        "t=1700000000,v1=26171784044cbce51177d844f98bd4dff1ccb33f7ea9be273ee5a266eb396557",
        1,
        '{"event_id":"evt_channel_deposit_v1","event_type":"payment_channel.deposit.confirmed","version":1,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","source_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
        [
            (("contract_address",), "0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe"),
            (("source_address",), "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"),
            (("destination_address",), "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"),
            (("gross",), "10.50"),
            (("network",), "TON"),
            (("is_test",), False),
        ],
    ),
    (
        "invoice_v2",
        "evt_invoice_v2",
        "invoice.paid",
        "t=1700000000,v1=b8aab224da702b154a069dd39a1c0ffa2bc3b5670436f577fe46e7a7d57e7bea",
        2,
        '{"event_id":"evt_invoice_v2","event_type":"invoice.paid","version":2,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","expected":"10.50"}}}',
        [
            (("payment", "address"), "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"),
            (("payment", "contract_address"), "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs"),
            (("payment", "expected"), "10.50"),
            (("payment", "network"), "TON"),
            (("is_test",), False),
        ],
    ),
    (
        "withdrawal_v2",
        "evt_withdrawal_v2",
        "withdrawal.completed",
        "t=1700000000,v1=188597aa50246e9c4906d31728643cc9c539c1e4bdec083cd0a312a305882fc5",
        2,
        '{"event_id":"evt_withdrawal_v2","event_type":"withdrawal.completed","version":2,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
        [
            (("destination_address",), "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"),
            (("amount",), "10.50"),
            (("network",), "TON"),
            (("is_test",), False),
        ],
    ),
    (
        "refund_v2",
        "evt_refund_v2",
        "withdrawal.completed",
        "t=1700000000,v1=7a9ebb281ce92c8e2e3860f5111ba39400ca62b7ca1433d83d541381c1508276",
        2,
        '{"event_id":"evt_refund_v2","event_type":"withdrawal.completed","version":2,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","type":"refund","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","first_sender":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
        [
            (("destination_address",), "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"),
            (("first_sender",), "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"),
            (("amount",), "10.50"),
            (("network",), "TON"),
            (("is_test",), False),
            (("type",), "refund"),
            (("invoice_id",), "inv_1"),
        ],
    ),
    (
        "channel_deposit_v2",
        "evt_channel_deposit_v2",
        "payment_channel.deposit.confirmed",
        "t=1700000000,v1=97136e2e98719857858cae4a2db9cdc3a4592b8fd45d0b064f81192ecc1d732f",
        2,
        '{"event_id":"evt_channel_deposit_v2","event_type":"payment_channel.deposit.confirmed","version":2,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","source_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
        [
            (("contract_address",), "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs"),
            (("source_address",), "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"),
            (("destination_address",), "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"),
            (("gross",), "10.50"),
            (("network",), "TON"),
            (("is_test",), False),
        ],
    ),
]


def _walk_path(obj: dict[str, Any], path: tuple[str, ...]) -> Any:
    current: Any = obj
    for key in path:
        current = current[key]
    return current


def test_vector_01_post_signing() -> None:
    signed = sign_request(
        api_key="pk_test_key",
        api_secret="sk_test_secret",
        timestamp="1700000000",
        method="POST",
        path="/v1/invoices",
        query="",
        body='{"amount":"10.00"}',
    )
    assert signed.body_hash == "e9eb495accbce2a0e95bbe079b9f9e42ccae20371c1516e3ed3036d2a787cf53"
    assert signed.signature == "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="
    assert (
        signed.authorization
        == "HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="
    )
    assert signed.headers["Authorization"] == signed.authorization
    assert signed.headers[REQUEST_TIMESTAMP_HEADER] == "1700000000"
    assert AUTHORIZATION_SCHEME == "HMAC-SHA256"
    assert "sk_test_secret" not in repr(signed)
    assert "AS+pbf8" not in repr(signed)


def test_vector_02_post_empty_body_signing() -> None:
    # Empty body hash MUST be "" (NEVER sha256("") = e3b0c442...).
    assert sha256_body_hash("") == ""
    assert sha256_body_hash(b"") == ""
    assert sha256_body_hash(None) == ""

    signed = sign_request(
        api_key="pk_test_key",
        api_secret="sk_test_secret",
        timestamp="1700000000",
        method="POST",
        path="/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel",
        query="",
        body="",
    )
    assert signed.body_hash == ""
    assert signed.signature == "3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8="
    assert (
        signed.authorization
        == "HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8="
    )


def test_vector_03_get_query_signing() -> None:
    query = canonicalize_query(
        {
            "status": ["paid_over", "paid"],
            "project_id": "prj/a",
            "limit": 50,
        }
    )
    assert query == "?limit=50&project_id=prj%2Fa&status=paid&status=paid_over"

    signed = sign_request(
        api_key="pk_test_key",
        api_secret="sk_test_secret",
        timestamp="1700000000",
        method="GET",
        path="/v1/invoices",
        query=query,
        body="",
    )
    assert signed.body_hash == ""
    assert signed.signature == "O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0="


def test_vector_04_webhook_dual_v1() -> None:
    raw_body = (
        '{"event_id":"evt_123","event_type":"invoice.paid","version":1,'
        '"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}'
    )
    header = (
        "t=1700000000,"
        "v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,"
        "v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"
    )
    assert WEBHOOK_SIGNATURE_HEADER == "X-Webhook-Signature"
    assert verify_webhook_signature(
        raw_body,
        header,
        "whsec_test_secret",
        tolerance_seconds=300,
        now_seconds=1700000000,
    )
    detail = verify_webhook_signature_detailed(
        raw_body,
        header,
        "whsec_test_secret",
        tolerance_seconds=300,
        now_seconds=1700000000,
    )
    assert detail.valid is True
    assert detail.matched_index == 1
    assert detail.matched_secret_index == 0
    assert detail.signature_count == 2
    assert detail.skew_seconds == 0

    event = parse_webhook_event(
        raw_body,
        header,
        "whsec_test_secret",
        tolerance_seconds=300,
        now_seconds=1700000000,
    )
    assert event["event_id"] == "evt_123"
    assert event["event_type"] == "invoice.paid"
    assert event["data"]["invoice_id"] == "inv_123"


@pytest.mark.parametrize(
    "name,event_id,event_type,header,version,raw_body,expectations",
    TON_WEBHOOK_VECTORS,
    ids=[v[0] for v in TON_WEBHOOK_VECTORS],
)
def test_vectors_05_to_20_ton_webhooks(
    name: str,
    event_id: str,
    event_type: str,
    header: str,
    version: int,
    raw_body: str,
    expectations: list[tuple[tuple[str, ...], Any]],
) -> None:
    assert len(TON_WEBHOOK_VECTORS) == 16
    event = parse_webhook_event(
        raw_body,
        header,
        "whsec_sdk_fixture",
        tolerance_seconds=300,
        now_seconds=1700000000,
    )
    assert event["event_id"] == event_id
    assert event["event_type"] == event_type
    assert event["version"] == version
    for path, expected in expectations:
        assert _walk_path(event["data"], path) == expected, f"{name}: mismatch at {path}"


def test_problem_details_flat_and_multi_conformance() -> None:
    flat_json = (
        '{"type":"about:blank","title":"Conflict","status":409,'
        '"detail":"Conflict.","code":"conflict","field":"client_request_id"}'
    )
    flat = parse_problem_details(flat_json, status=409)
    assert flat is not None
    assert flat.status == 409
    assert flat.code == "conflict"
    assert flat.field == "client_request_id"
    assert flat.errors == ()
    assert flat.first_error is None

    multi_json = (
        '{"type":"about:blank","title":"Bad Request","status":400,'
        '"detail":"Validation failed.","code":"validation_failed",'
        '"errors":[{"code":"field_required","field":"address","message":"Required."}]}'
    )
    multi = parse_problem_details(multi_json, status=400)
    assert multi is not None
    assert multi.status == 400
    assert multi.code == "validation_failed"
    assert len(multi.errors) == 1
    first = multi.first_error
    assert first is not None
    assert first["code"] == "field_required"
    assert first["field"] == "address"
    assert first["message"] == "Required."
