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

"""Canonical Paymos HMAC-SHA256 request signing and route-vs-role/env validation."""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Optional, Union
from urllib.parse import quote, unquote

from .catalog import AUTHORIZATION_SCHEME, MAX_UNIX_TIMESTAMP, REQUEST_TIMESTAMP_HEADER
from .errors import PaymosConfigurationError
from .redaction import redact_secrets

__all__ = (
    "RawBodyInput",
    "SignedRequest",
    "build_string_to_sign",
    "canonicalize_query",
    "decode_path_variants_lowercase",
    "encode_path_segment",
    "normalize_signing_query",
    "rfc3986_encode",
    "sha256_body_hash",
    "sign_request",
    "validate_api_key",
    "validate_api_key_secret_pair",
    "validate_api_secret",
    "validate_request_path",
    "validate_route_authorization",
)

RawBodyInput = Union[bytes, bytearray, memoryview, str]

_MAX_DECODE_PASSES = 6
_API_KEY_RE = re.compile(r"^(pk|rk)_(live|test)_([\x21-\x39\x3b-\x7e]+)\Z", re.ASCII)
_API_SECRET_RE = re.compile(r"^sk_(live|test)_([\x21-\x7e]+)\Z", re.ASCII)
_FORBIDDEN_SECRET_PREFIX_RE = re.compile(r"^(?:pk|rk|whsec|rs)_", re.IGNORECASE | re.ASCII)
_ASCII_METHOD_RE = re.compile(r"^[A-Za-z]+\Z", re.ASCII)
_CANONICAL_POSITIVE_INT_RE = re.compile(r"^[1-9][0-9]*\Z", re.ASCII)
_PRINTABLE_ASCII_PATH_RE = re.compile(r"^/[\x21-\x7e]*\Z", re.ASCII)
_BAD_PERCENT_ESCAPE_RE = re.compile(r"%(?![0-9A-Fa-f]{2})", re.ASCII)
_ENCODED_TRAVERSAL_RE = re.compile(r"%(?:2e|2f|5c|00|0a|0d|3f|23)", re.IGNORECASE | re.ASCII)
_ENCODED_CONTROL_RE = re.compile(r"%(?:0[0-9a-f]|1[0-9a-f]|7f)", re.IGNORECASE | re.ASCII)
_INVALID_QUERY_RE = re.compile(r"[\x00-\x1f\x7f\s#]")
_CONTROL_OR_LINE_SEP_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
_CONTROL_OR_C1_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")

_PAYMENT_ROUTE_PREFIXES: tuple[str, ...] = (
    "/v1/invoices",
    "/v1/payment-channels",
    "/v1/payment-channel-deposits",
    "/v1/refunds",
)
_PAYOUT_ROUTE_PREFIXES: tuple[str, ...] = (
    "/v1/balances",
    "/v1/withdrawals",
)
_SANDBOX_PAYMENT_PREFIXES: tuple[str, ...] = (
    "/v1/sandbox/invoices",
    "/v1/sandbox/refunds",
    "/v1/sandbox/payment-channels",
)
_SANDBOX_PAYOUT_PREFIXES: tuple[str, ...] = ("/v1/sandbox/withdrawals",)


@dataclass(frozen=True)
class SignedRequest:
    """Canonical Paymos HMAC-SHA256 signed request with redacted ``repr``/``str``."""

    timestamp: str
    body_hash: str
    string_to_sign: str
    signature: str
    authorization: str
    headers: Mapping[str, str]

    def __post_init__(self) -> None:
        if not isinstance(self.headers, MappingProxyType):
            object.__setattr__(self, "headers", MappingProxyType(dict(self.headers)))

    def __repr__(self) -> str:
        safe_headers = {
            k: ("HMAC-SHA256 [REDACTED]" if k.lower() == "authorization" else redact_secrets(v))
            for k, v in self.headers.items()
        }
        return (
            f"SignedRequest(timestamp={self.timestamp!r}, body_hash={self.body_hash!r}, "
            f"signature='[REDACTED]', authorization='HMAC-SHA256 [REDACTED]', "
            f"headers={safe_headers!r})"
        )

    def __str__(self) -> str:
        return repr(self)


def _contains_lone_surrogate(text: str) -> bool:
    return any(0xD800 <= ord(ch) <= 0xDFFF for ch in text)


def _encode_utf8_or_none(value: str) -> Optional[bytes]:
    if _contains_lone_surrogate(value):
        return None
    try:
        return value.encode("utf-8")
    except UnicodeEncodeError:
        return None


def _unquote_strict_or_none(value: str) -> Optional[str]:
    try:
        return unquote(value, errors="strict")
    except UnicodeDecodeError:
        return None


def _to_optional_bytes(body: Optional[RawBodyInput]) -> bytes:
    if body is None:
        return b""
    if isinstance(body, (bytes, bytearray, memoryview)):
        return bytes(body)
    if isinstance(body, str):
        raw = _encode_utf8_or_none(body)
        if raw is None:
            raise ValueError("Request body string must be valid UTF-8.")
        return raw
    raise TypeError("Request body must be bytes, bytearray, memoryview, str, or None.")


def rfc3986_encode(value: str) -> str:
    """RFC 3986 percent-encode a URI component (unreserved ``-._~`` only)."""
    if not isinstance(value, str):
        raise TypeError("URI component must be a string.")
    if _encode_utf8_or_none(value) is None:
        raise ValueError("URI component must be valid UTF-8.")
    return quote(value, safe="-._~")


def encode_path_segment(segment: str, field_name: str = "id") -> str:
    """Validate and RFC 3986 percent-encode a single API path segment."""
    if (
        not isinstance(segment, str)
        or not segment
        or segment != segment.strip()
        or segment in (".", "..")
        or any(ch in segment for ch in ("/", "\\", "?", "#", "%"))
        or _CONTROL_OR_LINE_SEP_RE.search(segment)
        or not segment.isascii()
    ):
        raise PaymosConfigurationError(
            f"{field_name} must be a non-empty ASCII path segment without '/', '\\', '?', '#', '%', traversal, or controls."
        )
    return rfc3986_encode(segment)


def sha256_body_hash(body: Optional[RawBodyInput] = None) -> str:
    """Return lowercase hex SHA-256 of exact body bytes, or ``""`` when body is empty."""
    raw = _to_optional_bytes(body)
    if len(raw) == 0:
        return ""
    return hashlib.sha256(raw).hexdigest()


def validate_request_path(path: str) -> str:
    """Validate a Paymos API request path against traversal and delimiter smuggling."""
    if (
        not isinstance(path, str)
        or not _PRINTABLE_ASCII_PATH_RE.fullmatch(path)
        or "//" in path
        or any(ch in path for ch in ("?", "#", "\\"))
        or _BAD_PERCENT_ESCAPE_RE.search(path)
        or _ENCODED_TRAVERSAL_RE.search(path)
    ):
        raise ValueError(
            "Request path must start with '/' and contain only printable ASCII characters "
            "without duplicate slashes, traversal segments, backslashes, '?', '#', or whitespace."
        )
    for segment in path.split("/"):
        if segment in (".", ".."):
            raise ValueError("Request path must not contain dot traversal segments.")
        current = segment
        stabilized = False
        for _ in range(_MAX_DECODE_PASSES):
            if _BAD_PERCENT_ESCAPE_RE.search(current):
                raise ValueError("Request path contains malformed percent-encoding.")
            decoded = _unquote_strict_or_none(current)
            if decoded is None:
                raise ValueError("Request path contains invalid UTF-8 percent-encoding.")
            if (
                decoded in (".", "..")
                or "/" in decoded
                or "\\" in decoded
                or "?" in decoded
                or "#" in decoded
                or "\x00" in decoded
                or _CONTROL_OR_LINE_SEP_RE.search(decoded)
            ):
                raise ValueError("Request path contains disallowed percent-encoded characters.")
            if decoded == current:
                stabilized = True
                break
            current = decoded
        if not stabilized:
            if _BAD_PERCENT_ESCAPE_RE.search(current):
                raise ValueError("Request path contains malformed percent-encoding.")
            next_decoded = _unquote_strict_or_none(current)
            if next_decoded is None or next_decoded != current or "%25" in current.lower():
                raise ValueError("Request path exceeds maximum percent-encoding depth.")
    return path


def decode_path_variants_lowercase(path: str) -> tuple[str, ...]:
    """Return raw + multi-pass percent-decoded ASCII-lowercase path variants for route validation."""
    clean = validate_request_path(path)
    variants: list[str] = []
    seen: set[str] = set()
    current = clean
    for _ in range(_MAX_DECODE_PASSES + 1):
        lower = current.lower()
        if lower not in seen:
            seen.add(lower)
            variants.append(lower)
        if _BAD_PERCENT_ESCAPE_RE.search(current):
            break
        decoded = _unquote_strict_or_none(current)
        if decoded is None or decoded == current:
            break
        current = decoded
    return tuple(variants)


def _matches_route_prefix(lower_path: str, prefix: str) -> bool:
    return lower_path == prefix or lower_path.startswith(f"{prefix}/")


def validate_route_authorization(
    path: str,
    *,
    key_type: Optional[str],
    environment: Optional[str],
    authenticated: bool,
) -> None:
    """Enforce Paymos route-vs-role/env rules across raw and multi-pass percent-decoded lowercase paths."""
    try:
        variants = decode_path_variants_lowercase(path)
    except ValueError as exc:
        raise PaymosConfigurationError(str(exc)) from None

    for variant in variants:
        if not variant.startswith("/v1/"):
            raise PaymosConfigurationError(
                "Invalid Paymos API path prefix; canonical Paymos routes must start with '/v1/'."
            )

    if any(v.startswith("/v1/time/") for v in variants):
        raise PaymosConfigurationError(
            "Invalid Paymos system time path; exact canonical route is '/v1/time'."
        )

    if any(v == "/v1/time" for v in variants):
        if authenticated:
            raise PaymosConfigurationError(
                "GET /v1/time is an unsigned system endpoint and must be called without authentication headers."
            )
        return

    if not authenticated:
        raise PaymosConfigurationError(
            "All Paymos API routes other than GET /v1/time require HMAC-SHA256 authentication."
        )

    if key_type not in ("payment", "payout") or environment not in ("test", "live"):
        raise PaymosConfigurationError(
            "Valid Paymos API credentials ('pk_'/'rk_' paired with 'sk_') are required for authenticated routes."
        )

    for variant in variants:
        if _matches_route_prefix(variant, "/v1/sandbox"):
            if environment != "test":
                raise PaymosConfigurationError(
                    "Sandbox routes (/v1/sandbox/...) require Sandbox test credentials ('pk_test_' or 'rk_test_'); live keys are refused."
                )
            if any(_matches_route_prefix(variant, p) for p in _SANDBOX_PAYMENT_PREFIXES):
                if key_type != "payment":
                    raise PaymosConfigurationError(
                        "Sandbox invoice, refund, and payment-channel simulation routes require a Sandbox payment key ('pk_test_')."
                    )
            elif any(_matches_route_prefix(variant, p) for p in _SANDBOX_PAYOUT_PREFIXES):
                if key_type != "payout":
                    raise PaymosConfigurationError(
                        "Sandbox withdrawal simulation routes require a Sandbox payout key ('rk_test_')."
                    )
            else:
                raise PaymosConfigurationError(
                    "Unsupported Paymos Sandbox route; must target a canonical sandbox invoices, "
                    "refunds, payment-channels, or withdrawals endpoint."
                )

        if any(_matches_route_prefix(variant, p) for p in _PAYOUT_ROUTE_PREFIXES):
            if key_type != "payout":
                raise PaymosConfigurationError(
                    "Balances and withdrawal routes (/v1/balances, /v1/withdrawals) require a payout API key ('rk_test_' or 'rk_live_')."
                )

        if any(_matches_route_prefix(variant, p) for p in _PAYMENT_ROUTE_PREFIXES):
            if key_type != "payment":
                raise PaymosConfigurationError(
                    "Invoice, payment-channel, and refund routes require a payment API key ('pk_test_' or 'pk_live_')."
                )


def canonicalize_query(params: Optional[Union[Mapping[str, Any], str]]) -> str:
    """Build a canonical Paymos query string (RFC 3986, sorted keys & repeated values, leading ``?``)."""
    if params is None or params == "" or params == "?":
        return ""

    if isinstance(params, str):
        if not params.isascii() or _INVALID_QUERY_RE.search(params):
            raise ValueError("Query string must be ASCII without '#', whitespace, or controls.")
        raw_query = params[1:] if params.startswith("?") else params
        if not raw_query:
            return ""
        if "?" in raw_query:
            raise ValueError("Query string must not contain multiple '?' characters.")
        encoded_pairs: list[tuple[str, str]] = []
        for pair in raw_query.split("&"):
            if not pair or "=" not in pair:
                raise ValueError("Each query parameter must be formatted as key=value.")
            raw_key, raw_val = pair.split("=", 1)
            if not raw_key or not raw_val:
                raise ValueError("Query parameters must have non-empty keys and values.")
            if _BAD_PERCENT_ESCAPE_RE.search(raw_key) or _BAD_PERCENT_ESCAPE_RE.search(raw_val):
                raise ValueError("Query string contains malformed percent-encoding.")
            dec_key = _unquote_strict_or_none(raw_key)
            dec_val = _unquote_strict_or_none(raw_val)
            if (
                dec_key is None
                or dec_val is None
                or not dec_key
                or not dec_val
                or _CONTROL_OR_C1_RE.search(dec_key)
                or _CONTROL_OR_C1_RE.search(dec_val)
            ):
                raise ValueError("Query parameters contain invalid UTF-8 or control characters.")
            encoded_pairs.append((rfc3986_encode(dec_key), rfc3986_encode(dec_val)))
        encoded_pairs.sort()
        return "?" + "&".join(f"{k}={v}" for k, v in encoded_pairs)

    if not isinstance(params, Mapping):
        raise TypeError("Query parameters must be a mapping, string, or None.")

    encoded_pairs = []
    for key, raw_value in params.items():
        if not isinstance(key, str) or not key or _CONTROL_OR_C1_RE.search(key):
            raise ValueError("Query parameter keys must be non-empty strings without controls.")
        if raw_value is None:
            continue
        enc_key = rfc3986_encode(key)
        if isinstance(raw_value, Sequence) and not isinstance(raw_value, (str, bytes, bytearray)):
            if len(raw_value) == 0:
                raise ValueError(f"Query filter '{key}' cannot be empty.")
            for item in raw_value:
                if isinstance(item, bool) or not isinstance(item, (str, int)):
                    raise ValueError(f"Invalid query filter value for '{key}'.")
                item_str = str(item)
                if not item_str or _CONTROL_OR_C1_RE.search(item_str):
                    raise ValueError(f"Invalid query filter value for '{key}'.")
                encoded_pairs.append((enc_key, rfc3986_encode(item_str)))
        else:
            if isinstance(raw_value, bool) or not isinstance(raw_value, (str, int)):
                raise ValueError(f"Invalid query filter value for '{key}'.")
            val_str = str(raw_value)
            if not val_str or _CONTROL_OR_C1_RE.search(val_str):
                raise ValueError(f"Invalid query filter value for '{key}'.")
            encoded_pairs.append((enc_key, rfc3986_encode(val_str)))

    if not encoded_pairs:
        return ""
    encoded_pairs.sort()
    return "?" + "&".join(f"{k}={v}" for k, v in encoded_pairs)


def normalize_signing_query(query: Optional[Union[Mapping[str, Any], str]]) -> str:
    """Normalize a query mapping or raw query string for Paymos request signing."""
    if query is None or query == "" or query == "?":
        return ""
    if isinstance(query, Mapping):
        return canonicalize_query(query)
    if isinstance(query, str):
        if not query.isascii() or _INVALID_QUERY_RE.search(query):
            raise ValueError("Request query must be ASCII without '#', whitespace, or controls.")
        raw_q = query[1:] if query.startswith("?") else query
        if "?" in raw_q:
            raise ValueError("Request query must not contain multiple '?' characters.")
        if _BAD_PERCENT_ESCAPE_RE.search(raw_q):
            raise ValueError("Request query contains malformed percent-encoding.")
        if _ENCODED_CONTROL_RE.search(raw_q):
            raise ValueError("Request query must not contain percent-encoded controls.")
        decoded_q = _unquote_strict_or_none(raw_q)
        if decoded_q is None or _CONTROL_OR_C1_RE.search(decoded_q):
            raise ValueError("Request query contains invalid UTF-8 or control characters.")
        return f"?{raw_q}" if raw_q else ""
    raise TypeError("Request query must be a string, mapping, or None.")


def _normalize_signing_timestamp(timestamp: Union[int, str]) -> str:
    if isinstance(timestamp, bool):
        raise ValueError("Request timestamp must be a positive integer Unix timestamp.")
    if isinstance(timestamp, int):
        if timestamp <= 0 or timestamp > MAX_UNIX_TIMESTAMP:
            raise ValueError(f"Request timestamp must be between 1 and {MAX_UNIX_TIMESTAMP}.")
        return str(timestamp)
    if isinstance(timestamp, str):
        if not _CANONICAL_POSITIVE_INT_RE.fullmatch(timestamp) or len(timestamp) > 12:
            raise ValueError("Request timestamp must be a canonical positive Unix integer string.")
        parsed = int(timestamp)
        if parsed <= 0 or parsed > MAX_UNIX_TIMESTAMP:
            raise ValueError(f"Request timestamp must be between 1 and {MAX_UNIX_TIMESTAMP}.")
        return timestamp
    raise TypeError("Request timestamp must be an int or str.")


def validate_api_key(api_key: Any) -> tuple[str, str, str]:
    """Validate Paymos API key and return ``(key, key_type, environment)``."""
    if not isinstance(api_key, str) or not api_key:
        raise PaymosConfigurationError(
            "api_key must be a Paymos API key starting with 'pk_live_', 'pk_test_', 'rk_live_', or 'rk_test_'."
        )
    match = _API_KEY_RE.fullmatch(api_key)
    if match is None:
        raise PaymosConfigurationError(
            "api_key must start with 'pk_live_', 'pk_test_', 'rk_live_', or 'rk_test_' "
            "followed by printable ASCII characters without whitespace or ':'."
        )
    prefix, env = match.group(1), match.group(2)
    key_type = "payment" if prefix == "pk" else "payout"
    return api_key, key_type, env


def validate_api_secret(api_secret: Any, expected_env: str) -> str:
    """Validate Paymos API signing secret (``sk_test_*`` or ``sk_live_*``) matching environment."""
    if not isinstance(api_secret, str) or not api_secret or api_secret != api_secret.strip():
        raise PaymosConfigurationError(
            "api_secret must be a non-empty Paymos API secret starting with 'sk_test_' or 'sk_live_' "
            "without leading or trailing whitespace."
        )
    if _FORBIDDEN_SECRET_PREFIX_RE.match(api_secret):
        raise PaymosConfigurationError(
            "api_secret must be a Paymos API secret starting with 'sk_test_' or 'sk_live_', "
            "never 'pk_', 'rk_', or 'whsec_'."
        )
    match = _API_SECRET_RE.fullmatch(api_secret)
    if match is None:
        raise PaymosConfigurationError(
            "api_secret must start with 'sk_live_' or 'sk_test_' "
            "(printable ASCII without whitespace or controls)."
        )
    secret_env = match.group(1)
    if secret_env != expected_env:
        raise PaymosConfigurationError(
            f"Environment mismatch: api_key is '{expected_env}' but api_secret is '{secret_env}'."
        )
    return api_secret


def validate_api_key_secret_pair(api_key: str, api_secret: str) -> tuple[str, str, str, str]:
    """Validate paired ``(api_key, api_secret)`` and return ``(key, secret, key_type, env)``."""
    clean_key, key_type, env = validate_api_key(api_key)
    clean_secret = validate_api_secret(api_secret, env)
    return clean_key, clean_secret, key_type, env


def build_string_to_sign(
    timestamp: Union[int, str],
    method: str,
    path: str,
    query: Optional[Union[Mapping[str, Any], str]] = "",
    body: Optional[RawBodyInput] = None,
) -> str:
    """Build canonical Paymos string-to-sign: ``'{ts}\\n{METHOD}\\n{path}\\n{query}\\n{body_hash}'``."""
    ts_str = _normalize_signing_timestamp(timestamp)
    if not isinstance(method, str) or not _ASCII_METHOD_RE.fullmatch(method):
        raise ValueError("HTTP method must be a non-empty ASCII alphabetic token.")
    upper_method = method.upper()
    clean_path = validate_request_path(path)
    query_str = normalize_signing_query(query)
    body_hash = sha256_body_hash(body)
    return f"{ts_str}\n{upper_method}\n{clean_path}\n{query_str}\n{body_hash}"


def sign_request(
    api_key: str,
    api_secret: str,
    timestamp: Union[int, str],
    method: str,
    path: str,
    query: Optional[Union[Mapping[str, Any], str]] = "",
    body: Optional[RawBodyInput] = None,
) -> SignedRequest:
    """Compute canonical Paymos HMAC-SHA256 request signing headers for ``https://api.paymos.io``."""
    clean_key, clean_secret, _, _ = validate_api_key_secret_pair(api_key, api_secret)
    ts_str = _normalize_signing_timestamp(timestamp)
    if not isinstance(method, str) or not _ASCII_METHOD_RE.fullmatch(method):
        raise ValueError("HTTP method must be a non-empty ASCII alphabetic token.")
    upper_method = method.upper()
    clean_path = validate_request_path(path)
    query_str = normalize_signing_query(query)
    body_hash = sha256_body_hash(body)

    canonical = f"{ts_str}\n{upper_method}\n{clean_path}\n{query_str}\n{body_hash}"
    digest = hmac.new(
        clean_secret.encode("utf-8"),
        canonical.encode("utf-8"),
        hashlib.sha256,
    ).digest()
    signature = base64.b64encode(digest).decode("ascii")
    authorization = f"{AUTHORIZATION_SCHEME} {clean_key}:{signature}"
    headers = MappingProxyType(
        {
            "Authorization": authorization,
            REQUEST_TIMESTAMP_HEADER: ts_str,
        }
    )
    return SignedRequest(
        timestamp=ts_str,
        body_hash=body_hash,
        string_to_sign=canonical,
        signature=signature,
        authorization=authorization,
        headers=headers,
    )
