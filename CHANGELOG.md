# Changelog

All notable changes to `robotframework-paymos` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-19

### Added
- Initial stable release of `robotframework-paymos` (`PaymosLibrary`) for Robot Framework 7+.
- Zero third-party runtime dependencies beyond `robotframework>=7.0` (pure Python 3.10+ standard library HTTP, TLS, HMAC-SHA256, and JSON).
- 15 `libdoc`-compatible Robot Framework keywords covering configuration, unsigned server time (`GET /v1/time`), invoices (create, get, list, cancel), Payment Channels, unified balances, withdrawals, server-calculated refunds, Sandbox payment simulation, webhook signing and constant-time `X-Webhook-Signature` verification, Hosted Checkout URL allowlist validation, and multi-pass secret redaction.
- Full conformance against all 20/20 canonical Paymos SDK signing and webhook test vectors, RFC 9457 `ProblemDetails` parsing, and canonical Paymos product catalog constants (4 stablecoins `USDT`, `USDC`, `USD1`, `DAI` separate from gold-backed `XAUT`, 13 deposit / 11 withdrawal networks, 45 ISO 4217 fiats, 9 invoice statuses, and 18 webhook event types).
- Hardened transport defenses: single locked `https://api.paymos.io` origin with explicit loopback opt-in, fail-closed redirect refusal, monotonic wall-clock deadline across headers and chunked/stalled bodies, bounded response bytes, route-vs-role/env validation on multi-pass percent-decoded lowercase paths, and linear-time O(N) secret redaction.
