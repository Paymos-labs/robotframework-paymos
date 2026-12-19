# -*- coding: utf-8 -*-
#
# MIT License
#
# Copyright (c) 2026 Paymos Labs

"""Real Robot Framework CLI execution & ``robot.libdoc`` validation tests."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
ROBOT_SUITE = REPO_ROOT / "tests" / "acceptance" / "paymos.robot"

EXPECTED_KEYWORDS = {
    "Cancel Paymos Invoice",
    "Configure Paymos",
    "Create Paymos Invoice",
    "Create Paymos Payment Channel",
    "Create Paymos Refund",
    "Create Paymos Withdrawal",
    "Get Paymos Balances",
    "Get Paymos Invoice",
    "Get Paymos Server Time",
    "List Paymos Invoices",
    "Redact Paymos Secrets",
    "Sign Paymos Webhook",
    "Simulate Paymos Sandbox Payment",
    "Validate Paymos Checkout Url",
    "Verify Paymos Webhook Signature",
}


def test_real_robot_acceptance_suite_and_zero_secret_logs(tmp_path: Path) -> None:
    out_dir = tmp_path / "rf-out"
    out_dir.mkdir(parents=True, exist_ok=True)

    env = os.environ.copy()
    env["PYTHONPATH"] = str(REPO_ROOT)
    # Remove any ambient PAYMOS_* variables so the suite runs deterministically.
    for key in list(env.keys()):
        if key.startswith("PAYMOS_"):
            del env[key]

    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "robot",
            "--outputdir",
            str(out_dir),
            "--log",
            "log.html",
            "--report",
            "report.html",
            "--output",
            "output.xml",
            str(ROBOT_SUITE),
        ],
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
        check=False,
    )
    assert proc.returncode == 0, f"robot failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"

    # Verify PaymosLibrary NEVER logged secret material into log.html or output.xml.
    # (Note: Robot logs Set Environment Variable arguments on those built-in lines,
    # so verify PaymosLibrary keyword messages in output.xml contain ZERO secrets.)
    output_xml = (out_dir / "output.xml").read_text(encoding="utf-8")
    assert "Configured PaymosLibrary:" in output_xml
    assert "pk_test_****" in output_xml

    # Specifically verify that Configure Paymos / Sign Paymos Webhook / Verify Paymos
    # Webhook Signature messages never emit raw secrets.
    import xml.etree.ElementTree as ET

    root = ET.fromstring(output_xml)
    for kw in root.iter("kw"):
        owner = kw.attrib.get("owner", "")
        if owner == "PaymosLibrary":
            kw_text = ET.tostring(kw, encoding="unicode")
            for forbidden in (
                "sk_test_rf_suite",
                "sk_test_rf_payout",
                "sk_test_rf_guard",
                "whsec_rf_current#1",
                "whsec_rf_prev!2",
                "pk_test_rf_suite",
                "rk_test_rf_payout",
            ):
                assert forbidden not in kw_text, (
                    f"Secret {forbidden!r} leaked in PaymosLibrary keyword XML: {kw.attrib.get('name')}"
                )


def test_robot_libdoc_generates_list_libspec_and_html(tmp_path: Path) -> None:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(REPO_ROOT)

    list_proc = subprocess.run(
        [sys.executable, "-m", "robot.libdoc", "PaymosLibrary", "list"],
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
        check=False,
    )
    assert list_proc.returncode == 0, list_proc.stderr
    discovered = {line.strip() for line in list_proc.stdout.splitlines() if line.strip()}
    assert discovered == EXPECTED_KEYWORDS

    libspec_path = tmp_path / "PaymosLibrary.libspec"
    html_path = tmp_path / "PaymosLibrary.html"

    spec_proc = subprocess.run(
        [sys.executable, "-m", "robot.libdoc", "PaymosLibrary", str(libspec_path)],
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
        check=False,
    )
    assert spec_proc.returncode == 0, spec_proc.stderr
    assert libspec_path.is_file() and libspec_path.stat().st_size > 1000

    html_proc = subprocess.run(
        [sys.executable, "-m", "robot.libdoc", "PaymosLibrary", str(html_path)],
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
        check=False,
    )
    assert html_proc.returncode == 0, html_proc.stderr
    assert html_path.is_file() and html_path.stat().st_size > 2000


def test_secret_wrapper_support_in_library() -> None:
    from PaymosLibrary import PaymosLibrary

    try:
        from robot.api.types import Secret
    except ImportError:  # pragma: no cover
        pytest.skip("robot.api.types.Secret requires Robot Framework >= 7.4")

    lib = PaymosLibrary()
    summary = lib.configure_paymos(
        api_key=Secret("pk_test_secret_obj"),
        api_secret=Secret("sk_test_secret_obj"),
        webhook_secret=Secret("whsec_secret_obj#1"),
    )
    assert summary["key_type"] == "payment"
    assert summary["environment"] == "test"
    assert summary["masked_api_key"] == "pk_test_****"
    assert summary["has_webhook_secret"] is True

    sig = lib.sign_paymos_webhook(
        '{"event_id":"evt_s","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}',
        timestamp=1700000000,
    )
    event = lib.verify_paymos_webhook_signature(
        '{"event_id":"evt_s","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}',
        sig,
        now_seconds=1700000000,
    )
    assert event["event_id"] == "evt_s"


def test_library_round1_regressions(monkeypatch: pytest.MonkeyPatch) -> None:
    from PaymosLibrary import (
        PaymosConfigurationError,
        PaymosLibrary,
        WebhookVerificationError,
        build_webhook_signature_header,
    )

    body = (
        '{"event_id":"evt_h1","event_type":"invoice.paid","version":1,'
        '"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}'
    )
    cur_sec = "whsec_curr#1"
    prev_sec = "whsec_prev!2"

    # M-3: configure_paymos inherits __init__ transport defaults when omitted.
    lib = PaymosLibrary(
        base_url="http://127.0.0.1:9999",
        timeout_seconds=7.5,
        max_retries=1,
        allow_loopback_http=True,
    )
    cfg = lib.configure_paymos(webhook_secret=cur_sec, webhook_previous_secret=prev_sec)
    assert cfg["base_url"] == "http://127.0.0.1:9999"
    assert cfg["timeout_seconds"] == 7.5
    assert cfg["max_retries"] == 1

    # H-1: Explicit secret MUST NOT inherit suite-ambient previous_secret.
    prev_sig = build_webhook_signature_header(prev_sec, 1700000000, body)
    # Omitting both secret and previous_secret uses suite defaults (passes via prev_sec):
    evt_ambient = lib.verify_paymos_webhook_signature(body, prev_sig, now_seconds=1700000000)
    assert evt_ambient["event_id"] == "evt_h1"
    # Passing explicit secret=cur_sec with previous_secret=None MUST reject prev_sig:
    with pytest.raises(WebhookVerificationError):
        lib.verify_paymos_webhook_signature(
            body, prev_sig, secret=cur_sec, now_seconds=1700000000
        )

    # L-6: Passing BOTH signature_header and headers raises PaymosConfigurationError.
    with pytest.raises(PaymosConfigurationError):
        lib.verify_paymos_webhook_signature(
            body,
            signature_header=prev_sig,
            headers={"X-Webhook-Signature": prev_sig},
            now_seconds=1700000000,
        )

    # M-5: Single string extra_secrets in redact_paymos_secrets does NOT split char-by-char.
    red = lib.redact_paymos_secrets("hello mysecret world", extra_secrets="mysecret")
    assert red == "hello [REDACTED] world"

    # L-5: Unsigned Get Paymos Server Time works even when PAYMOS_API_KEY is set without secret.
    monkeypatch.setenv("PAYMOS_API_KEY", "pk_test_orphan_only")
    monkeypatch.delenv("PAYMOS_API_SECRET", raising=False)
    unconfigured = PaymosLibrary(
        base_url="http://127.0.0.1:9999",
        allow_loopback_http=True,
    )
    client = unconfigured._ensure_client(require_credentials=False)
    assert client.has_credentials is False
    assert client.base_url == "http://127.0.0.1:9999"
