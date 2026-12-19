# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `robotframework-paymos`, please report it privately to Paymos Labs:

- **Email:** `security@paymos.io`
- **API & Testing Documentation:** <https://paymos.io/docs/testing>
- **Webhook Verification Guide:** <https://paymos.io/docs/webhooks/verify>

Please do not disclose security issues in public GitHub issues before coordinated triage and remediation.

## Security Guarantees

1. **Single locked API origin:** All HTTP traffic targets strictly `https://api.paymos.io` over TLS 1.2+ (both Production `pk_live_*`/`rk_live_*` and Sandbox `pk_test_*`/`rk_test_*` share this single host). Plain HTTP is refused by default and permitted solely for explicit loopback test servers (`127.0.0.1`, `localhost`, `[::1]`) when `allow_loopback_http=True`.
2. **Fail-closed redirect refusal:** HTTP `3xx` redirects are never followed so signed `Authorization: HMAC-SHA256 ...` headers can never be forwarded to another origin.
3. **Monotonic wall-clock deadline & bounded responses:** Every request enforces a single monotonic wall-clock deadline across TCP connect, TLS handshake, request write, response headers, and chunked/stalled response body reads, paired with a strict byte ceiling (`max_response_bytes`, default 4 MiB).
4. **Route-vs-role and environment enforcement:** Request paths are validated against traversal and checked across both raw and multi-pass percent-decoded lowercase variants so payment keys (`pk_*`), payout keys (`rk_*`), and Sandbox simulation routes (`/v1/sandbox/...`, requiring `pk_test_*` / `rk_test_*`) cannot be misused.
5. **Constant-time `X-Webhook-Signature` verification:** Signatures are verified using `hmac.compare_digest` across all `(secret, v1)` pairs with zero early exit, supporting multi-`v1` headers, primary plus rotated `previous_secret` (`whsec_*`), replay tolerance (`0..86400` seconds), and RFC 9110 header-name validation. Only the canonical `X-Webhook-Signature` header is accepted.
6. **Zero secret leakage in Robot Framework logs:** Prefer `PAYMOS_API_KEY`, `PAYMOS_API_SECRET`, `PAYMOS_WEBHOOK_SECRET`, and `PAYMOS_WEBHOOK_PREVIOUS_SECRET` environment variables or Robot Framework `Secret` objects. All internal log lines and raised exceptions pass through a linear-time O(N) multi-pass secret redactor that defeats raw, percent-encoded, JSON/Unicode `\u{...}`-escaped, and header-encoded leaks without ever splitting `[REDACTED]` on truncation.
7. **Strict Hosted Checkout URL allowlist:** `Validate Paymos Checkout Url` and invoice response validation accept only `https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}`.
