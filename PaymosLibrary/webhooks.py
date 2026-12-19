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

"""Strict constant-time Paymos ``X-Webhook-Signature`` signer, verifier, and event parser.

Security invariants:
- Strictly accepts ONLY the canonical ``X-Webhook-Signature`` header (validated
  against RFC 9110 header field-name syntax); NEVER accepts non-canonical aliases.
- Constant-time HMAC-SHA256 verification across ALL ``(secret, v1)`` pairs with
  zero early exit.
- Supports multi-``v1`` headers and primary + rotated ``previous_secret``
  (``whsec_*``) verification.
- Enforces configurable replay tolerance bounded to ``0..86400`` seconds.
- Strictly validates UTF-8, JSON depth, duplicate JSON keys, non-standard JSON
  constants (``NaN``/``Infinity``), and canonical Paymos webhook envelopes.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Optional, Union

from .catalog import (
    DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    MAX_UNIX_TIMESTAMP,
    MAX_WEBHOOK_TOLERANCE_SECONDS,
    MIN_WEBHOOK_TOLERANCE_SECONDS,
    WEBHOOK_SIGNATURE_HEADER,
)
from .errors import WebhookPayloadError, WebhookVerificationError, reject_json_constant
from .signing import RawBodyInput

__all__ = (
    "ParsedWebhookHeader",
    "SecretInput",
    "WebhookVerificationResult",
    "build_webhook_signature_header",
    "extract_webhook_signature_header",
    "parse_webhook_event",
    "parse_webhook_signature_header",
    "sign_webhook_payload",
    "validate_rfc9110_header_name",
    "validate_webhook_secret",
    "verify_webhook_signature",
    "verify_webhook_signature_detailed",
)

SecretInput = Union[str, Sequence[str]]

_MAX_WEBHOOK_HEADER_LENGTH = 8192
_MAX_WEBHOOK_SIGNATURES = 16
_MAX_WEBHOOK_SECRETS = 8
_MAX_WEBHOOK_JSON_DEPTH = 32

_WEBHOOK_SECRET_RE = re.compile(r"^whsec_[\x21-\x7e]+\Z", re.ASCII)
_RFC9110_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+\-.^_`|~]+\Z", re.ASCII)
_CANONICAL_POSITIVE_INT_RE = re.compile(r"^[1-9][0-9]*\Z", re.ASCII)
_LOWER_HEX_64_RE = re.compile(r"^[0-9a-f]{64}\Z", re.ASCII)
_NON_VISIBLE_ASCII_RE = re.compile(r"[^\x21-\x7e]")
_CONTROL_OR_LINE_SEP_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")


@dataclass(frozen=True)
class ParsedWebhookHeader:
    """Parsed Paymos ``X-Webhook-Signature`` header."""

    timestamp: int
    timestamp_str: str
    signatures: tuple[str, ...]


@dataclass(frozen=True)
class WebhookVerificationResult:
    """Structured fail-closed webhook signature verification result."""

    valid: bool
    reason: Optional[str] = None
    message: str = ""
    timestamp: Optional[int] = None
    matched_index: Optional[int] = None
    matched_secret_index: Optional[int] = None
    signature_count: int = 0
    skew_seconds: Optional[int] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "reason": self.reason,
            "message": self.message,
            "timestamp": self.timestamp,
            "matched_index": self.matched_index,
            "matched_secret_index": self.matched_secret_index,
            "signature_count": self.signature_count,
            "skew_seconds": self.skew_seconds,
        }


def _contains_lone_surrogate(text: str) -> bool:
    return any(0xD800 <= ord(ch) <= 0xDFFF for ch in text)


def _encode_utf8_or_none(value: str) -> Optional[bytes]:
    if _contains_lone_surrogate(value):
        return None
    try:
        return value.encode("utf-8")
    except UnicodeEncodeError:
        return None


def _to_required_webhook_bytes(body: Any) -> Optional[bytes]:
    if isinstance(body, (bytes, bytearray, memoryview)):
        return bytes(body)
    if isinstance(body, str):
        return _encode_utf8_or_none(body)
    return None


def validate_rfc9110_header_name(name: Any) -> str:
    """Validate an HTTP header field name strictly against RFC 9110 token syntax."""
    if not isinstance(name, str) or not _RFC9110_HEADER_NAME_RE.fullmatch(name):
        raise WebhookVerificationError(
            "Invalid HTTP header name (must conform to RFC 9110 token grammar).",
            reason="invalid_header_name",
        )
    return name


def extract_webhook_signature_header(headers: Mapping[str, Any]) -> str:
    """Extract the single canonical ``X-Webhook-Signature`` header after RFC 9110 validation."""
    if not isinstance(headers, Mapping):
        raise WebhookVerificationError(
            "Webhook headers must be a mapping.",
            reason="invalid_headers",
        )

    matched_values: list[str] = []
    for raw_name, raw_value in headers.items():
        clean_name = validate_rfc9110_header_name(raw_name)
        if clean_name.lower() == WEBHOOK_SIGNATURE_HEADER.lower():
            if not isinstance(raw_value, str) or not raw_value:
                raise WebhookVerificationError(
                    f"Header {WEBHOOK_SIGNATURE_HEADER} must be a non-empty string.",
                    reason="malformed_header",
                )
            matched_values.append(raw_value)

    if len(matched_values) == 0:
        raise WebhookVerificationError(
            f"Missing canonical {WEBHOOK_SIGNATURE_HEADER} header.",
            reason="missing_signature",
        )
    if len(matched_values) > 1:
        raise WebhookVerificationError(
            f"Duplicate {WEBHOOK_SIGNATURE_HEADER} headers are not permitted.",
            reason="duplicate_signature_header",
        )
    return matched_values[0]


def validate_webhook_secret(secret: Any) -> str:
    """Strictly validate a Paymos webhook signing secret (``whsec_<printable-ascii>``)."""
    if not isinstance(secret, str) or not _WEBHOOK_SECRET_RE.fullmatch(secret):
        raise ValueError("Webhook secret must match whsec_<printable-ascii>.")
    return secret


def _validate_single_webhook_secret_bytes(secret: object) -> Optional[bytes]:
    if not isinstance(secret, str) or not _WEBHOOK_SECRET_RE.fullmatch(secret):
        return None
    return _encode_utf8_or_none(secret)


def _normalize_webhook_secrets(
    secret: Optional[SecretInput],
    previous_secret: Optional[str] = None,
) -> Optional[list[bytes]]:
    candidates: list[Any] = []
    if secret is None:
        return None
    if isinstance(secret, str):
        candidates.append(secret)
    elif isinstance(secret, Sequence) and not isinstance(secret, (bytes, bytearray, memoryview)):
        candidates.extend(secret)
    else:
        return None

    if previous_secret is not None:
        if not isinstance(previous_secret, str):
            return None
        if previous_secret != "":
            candidates.append(previous_secret)

    if not candidates or len(candidates) > _MAX_WEBHOOK_SECRETS:
        return None

    encoded: list[bytes] = []
    seen: set[bytes] = set()
    for item in candidates:
        key_bytes = _validate_single_webhook_secret_bytes(item)
        if key_bytes is None:
            return None
        if key_bytes not in seen:
            seen.add(key_bytes)
            encoded.append(key_bytes)
    return encoded if encoded else None


def parse_webhook_signature_header(header: Optional[str]) -> Optional[ParsedWebhookHeader]:
    """Strictly parse ``X-Webhook-Signature: t={unix},v1={64-lower-hex}[,v1=...]``."""
    if (
        not isinstance(header, str)
        or not header
        or len(header) > _MAX_WEBHOOK_HEADER_LENGTH
        or _NON_VISIBLE_ASCII_RE.search(header)
    ):
        return None

    timestamp: Optional[int] = None
    timestamp_str = ""
    timestamp_count = 0
    signatures: list[str] = []

    for part in header.split(","):
        if not part:
            return None
        key, sep, value = part.partition("=")
        if not sep or not key or not value or "=" in value:
            return None

        if key == "t":
            timestamp_count += 1
            if timestamp_count > 1 or not _CANONICAL_POSITIVE_INT_RE.fullmatch(value):
                return None
            if len(value) > 12:
                return None
            parsed_ts = int(value)
            if parsed_ts <= 0 or parsed_ts > MAX_UNIX_TIMESTAMP:
                return None
            timestamp = parsed_ts
            timestamp_str = value
        elif key == "v1":
            if not _LOWER_HEX_64_RE.fullmatch(value) or len(signatures) >= _MAX_WEBHOOK_SIGNATURES:
                return None
            signatures.append(value)
        else:
            return None

    if timestamp is None or timestamp_count != 1 or not signatures:
        return None

    return ParsedWebhookHeader(
        timestamp=timestamp,
        timestamp_str=timestamp_str,
        signatures=tuple(signatures),
    )


def sign_webhook_payload(secret: str, timestamp: int, raw_body: RawBodyInput) -> str:
    """Compute lowercase hex HMAC-SHA256 webhook signature over ``{timestamp}.{raw_body}``."""
    secret_bytes = _validate_single_webhook_secret_bytes(secret)
    if secret_bytes is None:
        raise ValueError("Webhook secret must match whsec_<printable-ascii>.")
    if (
        isinstance(timestamp, bool)
        or not isinstance(timestamp, int)
        or timestamp <= 0
        or timestamp > MAX_UNIX_TIMESTAMP
    ):
        raise ValueError(
            f"Webhook timestamp must be an integer between 1 and {MAX_UNIX_TIMESTAMP}."
        )
    raw_bytes = _to_required_webhook_bytes(raw_body)
    if raw_bytes is None:
        raise ValueError("Webhook raw_body must be bytes or valid UTF-8 string.")
    payload = f"{timestamp}.".encode("ascii") + raw_bytes
    return hmac.new(secret_bytes, payload, hashlib.sha256).hexdigest()


def build_webhook_signature_header(
    secret: str,
    timestamp: int,
    raw_body: RawBodyInput,
    *,
    secondary_secret: Optional[str] = None,
) -> str:
    """Build a canonical ``X-Webhook-Signature`` header with optional dual-``v1`` rotation."""
    primary = sign_webhook_payload(secret, timestamp, raw_body)
    parts = [f"t={timestamp}", f"v1={primary}"]
    if secondary_secret is not None and secondary_secret != "":
        secondary = sign_webhook_payload(secondary_secret, timestamp, raw_body)
        parts.append(f"v1={secondary}")
    return ",".join(parts)


def verify_webhook_signature_detailed(
    raw_body: RawBodyInput,
    signature_header: Optional[str],
    secret: Optional[SecretInput],
    *,
    previous_secret: Optional[str] = None,
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    now_seconds: Optional[int] = None,
) -> WebhookVerificationResult:
    """Verify ``X-Webhook-Signature`` in constant time across ALL ``(secret, v1)`` pairs."""
    secret_bytes_list = _normalize_webhook_secrets(secret, previous_secret=previous_secret)
    if secret_bytes_list is None:
        return WebhookVerificationResult(
            valid=False,
            reason="invalid_secret",
            message="At least one valid 'whsec_' webhook signing secret is required.",
        )

    raw_bytes = _to_required_webhook_bytes(raw_body)
    if raw_bytes is None:
        return WebhookVerificationResult(
            valid=False,
            reason="invalid_body",
            message="Webhook body must be bytes or valid UTF-8 string.",
        )

    if (
        isinstance(tolerance_seconds, bool)
        or not isinstance(tolerance_seconds, int)
        or tolerance_seconds < MIN_WEBHOOK_TOLERANCE_SECONDS
        or tolerance_seconds > MAX_WEBHOOK_TOLERANCE_SECONDS
    ):
        return WebhookVerificationResult(
            valid=False,
            reason="invalid_tolerance",
            message=(
                f"Webhook tolerance must be an integer between "
                f"{MIN_WEBHOOK_TOLERANCE_SECONDS} and {MAX_WEBHOOK_TOLERANCE_SECONDS} seconds."
            ),
        )

    if now_seconds is None:
        current = int(time.time())
    else:
        if (
            isinstance(now_seconds, bool)
            or not isinstance(now_seconds, int)
            or now_seconds <= 0
            or now_seconds > MAX_UNIX_TIMESTAMP
        ):
            return WebhookVerificationResult(
                valid=False,
                reason="invalid_timestamp",
                message="Reference Unix timestamp must be a positive integer.",
            )
        current = now_seconds

    if not isinstance(signature_header, str) or not signature_header:
        return WebhookVerificationResult(
            valid=False,
            reason="missing_signature",
            message=f"Missing {WEBHOOK_SIGNATURE_HEADER} header.",
        )

    parsed = parse_webhook_signature_header(signature_header)
    if parsed is None:
        return WebhookVerificationResult(
            valid=False,
            reason="malformed_header",
            message=f"Malformed {WEBHOOK_SIGNATURE_HEADER} header.",
        )

    skew = abs(current - parsed.timestamp)
    if skew > tolerance_seconds:
        return WebhookVerificationResult(
            valid=False,
            reason="timestamp_skew",
            message="Webhook timestamp is outside the allowed replay tolerance window.",
            timestamp=parsed.timestamp,
            signature_count=len(parsed.signatures),
            skew_seconds=skew,
        )

    signed_payload = parsed.timestamp_str.encode("ascii") + b"." + raw_bytes
    expected_digests = [
        hmac.new(key_bytes, signed_payload, hashlib.sha256).digest()
        for key_bytes in secret_bytes_list
    ]
    candidate_digests = [bytes.fromhex(sig_hex) for sig_hex in parsed.signatures]

    # Constant-time comparison across ALL (secret, v1) pairs with zero early exit.
    matched = 0
    matched_index: Optional[int] = None
    matched_secret_index: Optional[int] = None
    for secret_idx, expected_digest in enumerate(expected_digests):
        for sig_idx, candidate_digest in enumerate(candidate_digests):
            if hmac.compare_digest(candidate_digest, expected_digest):
                matched |= 1
                if matched_index is None:
                    matched_index = sig_idx
                    matched_secret_index = secret_idx

    if matched == 1 and matched_index is not None:
        return WebhookVerificationResult(
            valid=True,
            timestamp=parsed.timestamp,
            matched_index=matched_index,
            matched_secret_index=matched_secret_index,
            signature_count=len(parsed.signatures),
            skew_seconds=skew,
        )

    return WebhookVerificationResult(
        valid=False,
        reason="signature_mismatch",
        message="Webhook signature did not match payload.",
        timestamp=parsed.timestamp,
        signature_count=len(parsed.signatures),
        skew_seconds=skew,
    )


def verify_webhook_signature(
    raw_body: RawBodyInput,
    signature_header: Optional[str],
    secret: Optional[SecretInput],
    *,
    previous_secret: Optional[str] = None,
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    now_seconds: Optional[int] = None,
) -> bool:
    """Return ``True`` iff ``X-Webhook-Signature`` verifies in constant time."""
    return verify_webhook_signature_detailed(
        raw_body,
        signature_header,
        secret,
        previous_secret=previous_secret,
        tolerance_seconds=tolerance_seconds,
        now_seconds=now_seconds,
    ).valid


def _check_json_depth(text: str, max_depth: int) -> None:
    depth = 0
    in_string = False
    escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
        else:
            if ch == '"':
                in_string = True
            elif ch in ("{", "["):
                depth += 1
                if depth > max_depth:
                    raise ValueError("JSON nesting depth exceeded.")
            elif ch in ("}", "]"):
                if depth > 0:
                    depth -= 1


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, val in pairs:
        if key in obj:
            raise ValueError("Duplicate JSON object key.")
        obj[key] = val
    return obj


def _strict_json_loads(text: str, *, max_depth: int = _MAX_WEBHOOK_JSON_DEPTH) -> Any:
    if not isinstance(text, str) or _contains_lone_surrogate(text):
        raise ValueError("Invalid JSON text.")
    _check_json_depth(text, max_depth)
    parsed = json.loads(
        text,
        object_pairs_hook=_reject_duplicate_json_keys,
        parse_constant=reject_json_constant,
    )
    stack: list[tuple[Any, int]] = [(parsed, 0)]
    while stack:
        node, depth = stack.pop()
        if isinstance(node, str):
            if _contains_lone_surrogate(node):
                raise ValueError("Lone UTF-16 surrogate in JSON string.")
        elif isinstance(node, dict):
            next_depth = depth + 1
            if next_depth > max_depth:
                raise ValueError("JSON nesting depth exceeded.")
            for k, v in node.items():
                if isinstance(k, str) and _contains_lone_surrogate(k):
                    raise ValueError("Lone UTF-16 surrogate in JSON key.")
                stack.append((v, next_depth))
        elif isinstance(node, list):
            next_depth = depth + 1
            if next_depth > max_depth:
                raise ValueError("JSON nesting depth exceeded.")
            for item in node:
                stack.append((item, next_depth))
    return parsed


def parse_webhook_event(
    raw_body: RawBodyInput,
    signature_header: Optional[str],
    secret: Optional[SecretInput],
    *,
    previous_secret: Optional[str] = None,
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    now_seconds: Optional[int] = None,
) -> dict[str, Any]:
    """Verify ``X-Webhook-Signature`` over exact raw bytes, then parse & validate event JSON."""
    result = verify_webhook_signature_detailed(
        raw_body,
        signature_header,
        secret,
        previous_secret=previous_secret,
        tolerance_seconds=tolerance_seconds,
        now_seconds=now_seconds,
    )
    if not result.valid:
        raise WebhookVerificationError(
            result.message or "Webhook signature verification failed.",
            reason=result.reason or "invalid_signature",
        )

    raw_bytes = _to_required_webhook_bytes(raw_body)
    if raw_bytes is None:
        raise WebhookPayloadError("Webhook body must be valid UTF-8.", reason="invalid_utf8")

    try:
        body_text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise WebhookPayloadError("Webhook body is not valid UTF-8.", reason="invalid_utf8") from None

    json_text = body_text[1:] if body_text.startswith("\ufeff") else body_text
    try:
        parsed = _strict_json_loads(json_text, max_depth=_MAX_WEBHOOK_JSON_DEPTH)
    except (json.JSONDecodeError, ValueError, RecursionError):
        raise WebhookPayloadError("Webhook body is not valid JSON.", reason="invalid_json") from None

    if not isinstance(parsed, dict):
        raise WebhookPayloadError("Webhook payload must be a JSON object.", reason="invalid_payload")

    event_id = parsed.get("event_id")
    event_type = parsed.get("event_type")
    version = parsed.get("version")
    occurred_at = parsed.get("occurred_at")
    data = parsed.get("data")

    if (
        not isinstance(event_id, str)
        or not event_id
        or len(event_id) > 256
        or event_id != event_id.strip()
        or _CONTROL_OR_LINE_SEP_RE.search(event_id)
    ):
        raise WebhookPayloadError(
            "Webhook event_id must be a non-empty string without controls or outer whitespace."
        )
    if (
        not isinstance(event_type, str)
        or not event_type
        or len(event_type) > 128
        or not event_type.isascii()
        or event_type != event_type.strip()
        or any(ch.isspace() for ch in event_type)
        or _CONTROL_OR_LINE_SEP_RE.search(event_type)
    ):
        raise WebhookPayloadError(
            "Webhook event_type must be a non-empty ASCII string without whitespace or controls."
        )
    if isinstance(version, bool) or not isinstance(version, int) or version < 1:
        raise WebhookPayloadError("Webhook version must be a positive integer.")
    if (
        isinstance(occurred_at, bool)
        or not isinstance(occurred_at, int)
        or occurred_at <= 0
        or occurred_at > MAX_UNIX_TIMESTAMP
    ):
        raise WebhookPayloadError("Webhook occurred_at must be a positive Unix timestamp.")
    if not isinstance(data, dict):
        raise WebhookPayloadError("Webhook data must be a JSON object.")

    return parsed
