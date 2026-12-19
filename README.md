# robotframework-paymos (`PaymosLibrary`)

[![CI](https://github.com/Paymos-labs/robotframework-paymos/actions/workflows/ci.yml/badge.svg)](https://github.com/Paymos-labs/robotframework-paymos/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://github.com/Paymos-labs/robotframework-paymos/blob/main/LICENSE)

Official, zero-dependency **Robot Framework** library (`PaymosLibrary`) for testing [Paymos](https://paymos.io) custodial crypto payments, Sandbox invoice simulations, Payment Channels, unified balances, payouts, server-calculated refunds, and constant-time `X-Webhook-Signature` verification.

- **Zero extra runtime dependencies:** Pure Python 3.10+ standard library (`http.client`, `ssl`, `hmac`, `hashlib`, `json`) plus `robotframework>=7.0`.
- **Single API host for Production & Sandbox:** Targets `https://api.paymos.io` with HMAC-SHA256 request signing (`Authorization: HMAC-SHA256 {api_key}:{base64_hmac_sha256}` + `X-Request-Timestamp`). Production (`pk_live_*` / `rk_live_*`) vs Sandbox (`pk_test_*` / `rk_test_*`) is selected strictly by key prefix.
- **Built for acceptance testing and CI:** Full `robot.libdoc` documentation, native environment-variable and Robot Framework `Secret` support so credentials never appear in `log.html`, and strict fail-closed transport and webhook security invariants.

## About Paymos

[Paymos](https://paymos.io) is a custodial crypto payment processor with unified double-entry merchant balances per asset and self-serve onboarding with no KYC/KYB gating Sandbox or Production at sign-up:

- **Supported crypto assets:** 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`, 2 invoice decimal places) and gold-backed `XAUT` (6 invoice decimal places).
- **Supported fiat invoicing currencies:** 45 ISO 4217 currencies (0 decimals for `JPY`, `KRW`, `VND`, `CLP`; 3 decimals for `BHD`, `KWD`; 2 decimals for the remaining 39 currencies). See [Supported Currencies](https://paymos.io/docs/supported-currencies).
- **Mainnet networks:** 13 invoice deposit networks (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`) and 11 Payment Channel and withdrawal networks (`NEAR` and `SUI` are deposit-only).
- **Pricing:** 1.0% standard incoming processing fee (configurable 0–100% payer pass-through; reduced down to 0.3% on request for high-volume merchants) and no Paymos withdrawal commission (disclosed subsidised network fee only). See [Pricing](https://paymos.io/pricing).

## Installation

```bash
pip install robotframework-paymos
```

Requires **Python 3.10+** and **Robot Framework 7.0+**.

## Configuration & Secret Safety

Set credentials via environment variables so raw secrets are never written into Robot Framework test files or `log.html`:

| Environment Variable | Purpose |
| --- | --- |
| `PAYMOS_API_KEY` | Payment key (`pk_test_*` / `pk_live_*`) or Payout key (`rk_test_*` / `rk_live_*`) |
| `PAYMOS_API_SECRET` | Paired signing secret (`sk_test_*` / `sk_live_*`, matching environment) |
| `PAYMOS_WEBHOOK_SECRET` | Primary webhook signing secret (`whsec_*`) |
| `PAYMOS_WEBHOOK_PREVIOUS_SECRET` | Optional rotated previous webhook signing secret (`whsec_*`) |

On Robot Framework 7.4+, `Configure Paymos`, `Sign Paymos Webhook`, and `Verify Paymos Webhook Signature` also accept native `robot.api.types.Secret` objects.

## Quick Start

```robotframework
*** Settings ***
Library    PaymosLibrary

*** Test Cases ***
Create And Simulate Sandbox Invoice Payment
    Configure Paymos
    ${server_time}=    Get Paymos Server Time
    Should Not Be Empty    ${server_time}

    ${invoice}=    Create Paymos Invoice
    ...    project_id=prj_demo
    ...    amount=47.00
    ...    currency=USD
    ...    external_order_id=order-rf-1001
    Validate Paymos Checkout Url    ${invoice}[payment_url]

    ${paid}=    Simulate Paymos Sandbox Payment    ${invoice}[invoice_id]    stage=paid
    Should Be Equal    ${paid}[status]    paid

Verify Signed Paymos Webhook Delivery
    Configure Paymos
    ${payload}=    Set Variable    {"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}
    ${sig_header}=    Sign Paymos Webhook    ${payload}    timestamp=1700000000
    &{headers}=    Create Dictionary    X-Webhook-Signature=${sig_header}
    ${event}=    Verify Paymos Webhook Signature
    ...    ${payload}
    ...    headers=${headers}
    ...    tolerance_seconds=300
    ...    now_seconds=1700000000
    Should Be Equal    ${event}[event_type]    invoice.paid
```

## Keywords

Inspect full keyword signatures and documentation locally with `robot.libdoc`:

```bash
python -m robot.libdoc PaymosLibrary list
python -m robot.libdoc PaymosLibrary PaymosLibrary.html
```

| Keyword | Route / Operation | Key / Auth Requirement |
| --- | --- | --- |
| `Configure Paymos` | Configure credentials, webhook secrets, timeout, retries | Env vars, `Secret`, or explicit args |
| `Get Paymos Server Time` | `GET /v1/time` | Strictly unsigned (no auth headers) |
| `Create Paymos Invoice` | `POST /v1/invoices` (strict 8-field allowlist + `payment_url` check) | Payment key (`pk_*`) |
| `Get Paymos Invoice` | `GET /v1/invoices/{invoice_id}` | Payment key (`pk_*`) |
| `List Paymos Invoices` | `GET /v1/invoices` (RFC 3986 sorted query) | Payment key (`pk_*`) |
| `Cancel Paymos Invoice` | `POST /v1/invoices/{invoice_id}/cancel` (`reason` 1..500 chars) | Payment key (`pk_*`) |
| `Create Paymos Payment Channel` | `POST /v1/payment-channels` (`project_id` + `external_id` only) | Payment key (`pk_*`) |
| `Get Paymos Balances` | `GET /v1/balances` | Payout key (`rk_*`) |
| `Create Paymos Withdrawal` | `POST /v1/withdrawals` (11 networks, full token decimals) | Payout key (`rk_*`) |
| `Create Paymos Refund` | `POST /v1/refunds` (`inv_*` prefix, server-calculated amount) | Payment key (`pk_*`) |
| `Simulate Paymos Sandbox Payment` | `POST /v1/sandbox/invoices/{invoice_id}/simulate-payment` | Sandbox payment key (`pk_test_*`) |
| `Sign Paymos Webhook` | Build `X-Webhook-Signature` (`t={unix},v1={hex}[,v1=...]`) | `whsec_*` |
| `Verify Paymos Webhook Signature` | Constant-time verify across all `(secret, v1)` pairs + RFC 9110 header check | `whsec_*` (+ optional rotated previous secret) |
| `Validate Paymos Checkout Url` | Strict `checkout.paymos.io/invoice/{id}` and `pay.paymos.io/i/{id}` allowlist | None |
| `Redact Paymos Secrets` | Multi-pass O(N) secret redaction + non-splitting truncation | None |

## Security Highlights

- **Locked API origin:** Strictly `https://api.paymos.io` over TLS 1.2+ by default; plain HTTP is permitted solely for explicit loopback test servers (`allow_loopback_http=True`).
- **No redirects followed:** HTTP `3xx` responses fail closed with `PaymosRedirectError` so signed `Authorization` headers never leave the origin.
- **Monotonic wall-clock deadline & bounded reads:** Protects against stalled/Slowloris headers and chunked bodies across the full request lifecycle, paired with a strict byte cap (`max_response_bytes`, default 4 MiB).
- **Route-vs-role and environment checks:** Enforced across both raw and multi-pass percent-decoded lowercase paths so `pk_*`, `rk_*`, and Sandbox routes (`/v1/sandbox/...`) cannot be mixed.
- **RFC 9457 `ProblemDetails`:** Parses structured Paymos API errors with automatic secret redaction.

See [SECURITY.md](https://github.com/Paymos-labs/robotframework-paymos/blob/main/SECURITY.md) for responsible disclosure (`security@paymos.io`).

## Documentation & Resources

- [Paymos Testing & Sandbox Guide](https://paymos.io/docs/testing)
- [Paymos API Overview](https://paymos.io/docs/overview)
- [Paymos Webhooks Guide](https://paymos.io/docs/webhooks)
- [Paymos Webhook Verification Guide](https://paymos.io/docs/webhooks/verify)
- [Paymos Error Codes (RFC 9457)](https://paymos.io/docs/errors/codes)
- [Paymos Server SDKs](https://paymos.io/docs/server-sdks)
- [Source Repository](https://github.com/Paymos-labs/robotframework-paymos)
- [Changelog](https://github.com/Paymos-labs/robotframework-paymos/blob/main/CHANGELOG.md)
- [MIT License](https://github.com/Paymos-labs/robotframework-paymos/blob/main/LICENSE)
