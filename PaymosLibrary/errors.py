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

"""Canonical RFC 9457 Problem Details parser/builder and redacted Paymos exception hierarchy."""

from __future__ import annotations

import json
import math
import re
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import timezone
from email.utils import parsedate_to_datetime
from typing import Any, NoReturn, Optional

from .catalog import (
    ERROR_STATUS_CATEGORIES,
    HTTP_STATUS_TITLES,
    MAX_RETRY_DELAY_SECONDS,
    PROBLEM_CONTENT_TYPE,
    PROBLEM_TYPE_PREFIX,
)
from .redaction import REDACTED, redact_and_truncate, redact_secrets

__all__ = (
    "PaymosApiError",
    "PaymosConfigurationError",
    "PaymosError",
    "PaymosRedirectError",
    "PaymosResponseError",
    "PaymosResponseTooLargeError",
    "PaymosTimeoutError",
    "ProblemDetails",
    "WebhookPayloadError",
    "WebhookVerificationError",
    "build_problem_details",
    "parse_problem_details",
    "parse_retry_after_seconds",
    "problem_response_headers",
    "reject_json_constant",
    "sanitize_headers",
)

_PROBLEM_CODE_RE = re.compile(r"^[a-z0-9][a-z0-9_]{0,63}\Z", re.ASCII)
_RFC9110_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+\-.^_`|~]+\Z", re.ASCII)
_CONTROL_OR_LINE_SEP_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
_SENSITIVE_HEADER_RE = re.compile(
    r"^(?:authorization|proxy-authorization|cookie|set-cookie|"
    r"x-webhook-signature|x-.*(?:secret|token|key|signature))\Z",
    re.IGNORECASE | re.ASCII,
)
_MAX_PARSED_RETRY_AFTER_SECONDS = 86_400.0
_MAX_DETAIL_LEN = 512


def reject_json_constant(token: str) -> NoReturn:
    """Reject non-standard JSON constants (NaN, Infinity, -Infinity)."""
    raise ValueError(f"Non-standard JSON constant not allowed: {token}")


def sanitize_headers(
    headers: Optional[Mapping[str, str]],
    secrets: Sequence[str] = (),
) -> dict[str, str]:
    """Return a copy of HTTP headers with sensitive values and secret tokens redacted."""
    safe: dict[str, str] = {}
    if not headers:
        return safe
    for key, value in headers.items():
        lower_key = str(key).lower()
        if _SENSITIVE_HEADER_RE.match(lower_key):
            safe[lower_key] = REDACTED
        else:
            safe[redact_secrets(lower_key, secrets)] = redact_secrets(str(value), secrets)
    return safe


def parse_retry_after_seconds(
    headers: Optional[Mapping[str, str]],
    *,
    now: Optional[float] = None,
    max_delay_seconds: float = MAX_RETRY_DELAY_SECONDS,
) -> Optional[float]:
    """Parse HTTP ``Retry-After`` (delta-seconds or HTTP-date) into bounded non-negative seconds."""
    if not headers:
        return None
    raw_value: Optional[str] = None
    for key, val in headers.items():
        if str(key).lower() == "retry-after":
            raw_value = str(val).strip()
            break
    if not raw_value:
        return None

    cap = (
        max(0.0, float(max_delay_seconds))
        if math.isfinite(max_delay_seconds)
        else MAX_RETRY_DELAY_SECONDS
    )

    if raw_value.isascii() and raw_value.isdigit():
        significant = raw_value.lstrip("0") or "0"
        if len(significant) > 10:
            return min(_MAX_PARSED_RETRY_AFTER_SECONDS, cap)
        try:
            seconds = float(int(significant))
        except (ValueError, OverflowError):
            return None
        return min(max(0.0, seconds), cap)

    try:
        dt = parsedate_to_datetime(raw_value)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        now_ts = time.time() if now is None else float(now)
        if not math.isfinite(now_ts):
            return None
        delta = max(0.0, dt.timestamp() - now_ts)
        return min(delta, cap)
    except (TypeError, ValueError, OverflowError):
        return None


def problem_response_headers(
    extra_headers: Optional[Mapping[str, str]] = None,
) -> dict[str, str]:
    """Return mandatory RFC 9457 ProblemDetails HTTP response headers."""
    headers: dict[str, str] = {
        "Content-Type": PROBLEM_CONTENT_TYPE,
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "no-store",
    }
    if extra_headers:
        for key, value in extra_headers.items():
            if not isinstance(key, str) or not isinstance(value, str):
                continue
            if not _RFC9110_HEADER_NAME_RE.fullmatch(key):
                continue
            if _CONTROL_OR_LINE_SEP_RE.search(value):
                continue
            lower_key = key.lower()
            if lower_key in ("content-type", "x-content-type-options", "cache-control"):
                continue
            if _SENSITIVE_HEADER_RE.match(lower_key):
                continue
            headers[key] = redact_secrets(value)
    return headers


@dataclass(frozen=True)
class ProblemDetails:
    """RFC 9457 Paymos Problem Details payload with automatic fail-closed secret redaction."""

    type: Optional[str] = None
    title: Optional[str] = None
    status: Optional[int] = None
    detail: Optional[str] = None
    code: Optional[str] = None
    field: Optional[str] = None
    instance: Optional[str] = None
    trace_id: Optional[str] = None
    errors: tuple[dict[str, Any], ...] = ()

    @property
    def first_error(self) -> Optional[dict[str, Any]]:
        """Return the first normalized field validation item without direct indexing, or ``None``."""
        return next(iter(self.errors), None)

    def to_dict(self, *, omit_none: bool = True) -> dict[str, Any]:
        result: dict[str, Any] = {}
        fields = (
            ("type", self.type),
            ("title", self.title),
            ("status", self.status),
            ("detail", self.detail),
            ("code", self.code),
            ("field", self.field),
            ("instance", self.instance),
            ("trace_id", self.trace_id),
        )
        for key, value in fields:
            if value is not None or not omit_none:
                result[key] = value
        if self.errors or not omit_none:
            result["errors"] = [dict(item) for item in self.errors]
        return result

    def to_json(self) -> str:
        return json.dumps(self.to_dict(omit_none=True), separators=(",", ":"), ensure_ascii=False)

    def to_http_response(
        self,
        *,
        extra_headers: Optional[Mapping[str, str]] = None,
    ) -> tuple[str, int, dict[str, str]]:
        """Serialize to ``(body_json, status_code, headers)`` with RFC 9457 security headers."""
        status_code = (
            self.status
            if isinstance(self.status, int)
            and not isinstance(self.status, bool)
            and 100 <= self.status <= 599
            else 500
        )
        return (self.to_json(), status_code, problem_response_headers(extra_headers))


def build_problem_details(
    status: int,
    code: str,
    detail: str,
    *,
    title: Optional[str] = None,
    field: Optional[str] = None,
    instance: Optional[str] = None,
    errors: Sequence[Mapping[str, Any]] = (),
    secrets: Sequence[str] = (),
    max_detail_len: int = _MAX_DETAIL_LEN,
) -> ProblemDetails:
    """Build a fail-closed RFC 9457 ``ProblemDetails`` with canonical Paymos error type URI."""
    if isinstance(status, bool) or not isinstance(status, int) or status < 400 or status > 599:
        raise ValueError("ProblemDetails status must be an integer between 400 and 599.")
    if not isinstance(code, str) or not _PROBLEM_CODE_RE.fullmatch(code):
        raise ValueError("ProblemDetails code must match ^[a-z0-9][a-z0-9_]{0,63}$.")
    if not isinstance(detail, str):
        raise ValueError("ProblemDetails detail must be a string.")
    resolved_title = (
        title if isinstance(title, str) and title else HTTP_STATUS_TITLES.get(status, "Error")
    )

    safe_errors: list[dict[str, Any]] = []
    for item in errors:
        if not isinstance(item, Mapping):
            continue
        entry: dict[str, Any] = {}
        if isinstance(item.get("code"), str):
            entry["code"] = redact_secrets(item["code"], secrets)
        if isinstance(item.get("field"), str):
            entry["field"] = redact_secrets(item["field"], secrets)
        if isinstance(item.get("message"), str):
            entry["message"] = redact_and_truncate(item["message"], max_detail_len, secrets)
        if entry:
            safe_errors.append(entry)

    return ProblemDetails(
        type=f"{PROBLEM_TYPE_PREFIX}{code}",
        title=redact_secrets(resolved_title, secrets),
        status=status,
        detail=redact_and_truncate(detail, max_detail_len, secrets),
        code=code,
        field=redact_secrets(field, secrets) if isinstance(field, str) and field else None,
        instance=redact_secrets(instance, secrets) if isinstance(instance, str) and instance else None,
        errors=tuple(safe_errors),
    )


def parse_problem_details(
    raw_body: str,
    status: Optional[int] = None,
    *,
    secrets: Sequence[str] = (),
    max_detail_len: int = _MAX_DETAIL_LEN,
) -> Optional[ProblemDetails]:
    """Parse RFC 9457 ``ProblemDetails`` from an API response body with fail-closed redaction."""
    if not isinstance(raw_body, str) or not raw_body.strip():
        return None
    try:
        parsed = json.loads(raw_body, parse_constant=reject_json_constant)
    except (json.JSONDecodeError, ValueError, RecursionError):
        return None
    if not isinstance(parsed, dict):
        return None

    parsed_status = parsed.get("status")
    if status is not None and parsed_status is not None:
        if (
            isinstance(parsed_status, bool)
            or not isinstance(parsed_status, int)
            or parsed_status != status
        ):
            return None

    has_marker = any(
        isinstance(parsed.get(k), str) for k in ("type", "title", "detail", "code")
    ) or isinstance(parsed.get("errors"), list)
    if not has_marker:
        return None

    safe_errors: list[dict[str, Any]] = []
    raw_errors = parsed.get("errors")
    if isinstance(raw_errors, list):
        for item in raw_errors:
            if not isinstance(item, dict):
                continue
            item_code = (
                redact_secrets(item["code"], secrets)
                if isinstance(item.get("code"), str)
                else ""
            )
            item_message = (
                redact_and_truncate(item["message"], max_detail_len, secrets)
                if isinstance(item.get("message"), str)
                else ""
            )
            entry: dict[str, Any] = {"code": item_code, "message": item_message}
            if isinstance(item.get("field"), str):
                entry["field"] = redact_secrets(item["field"], secrets)
            elif item.get("field") is None and "field" in item:
                entry["field"] = None
            if item_code or item_message:
                safe_errors.append(entry)

    resolved_status = (
        parsed_status
        if isinstance(parsed_status, int) and not isinstance(parsed_status, bool)
        else status
    )

    return ProblemDetails(
        type=(
            redact_secrets(parsed["type"], secrets)
            if isinstance(parsed.get("type"), str)
            else None
        ),
        title=(
            redact_secrets(parsed["title"], secrets)
            if isinstance(parsed.get("title"), str)
            else None
        ),
        status=resolved_status,
        detail=(
            redact_and_truncate(parsed["detail"], max_detail_len, secrets)
            if isinstance(parsed.get("detail"), str)
            else None
        ),
        code=(
            redact_secrets(parsed["code"], secrets)
            if isinstance(parsed.get("code"), str)
            else None
        ),
        field=(
            redact_secrets(parsed["field"], secrets)
            if isinstance(parsed.get("field"), str)
            else None
        ),
        instance=(
            redact_secrets(parsed["instance"], secrets)
            if isinstance(parsed.get("instance"), str)
            else None
        ),
        trace_id=(
            redact_secrets(parsed["trace_id"], secrets)
            if isinstance(parsed.get("trace_id"), str)
            else None
        ),
        errors=tuple(safe_errors),
    )


class PaymosError(Exception):
    """Base exception for ``robotframework-paymos`` with automatic secret redaction."""

    def __init__(
        self,
        message: str,
        *,
        secrets: Sequence[str] = (),
        cause: Optional[BaseException] = None,
    ) -> None:
        self.message = redact_and_truncate(str(message), _MAX_DETAIL_LEN, secrets)
        self.cause_message: Optional[str] = (
            redact_and_truncate(str(cause), _MAX_DETAIL_LEN, secrets) if cause is not None else None
        )
        super().__init__(self.message)

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "name": type(self).__name__,
            "message": self.message,
        }
        if self.cause_message is not None:
            payload["cause"] = self.cause_message
        return payload

    def __str__(self) -> str:
        return self.message

    def __repr__(self) -> str:
        return f"{type(self).__name__}(message={self.message!r})"


class PaymosConfigurationError(PaymosError):
    """Raised when API credentials, base URL, key role/environment, or arguments are invalid."""


class PaymosRedirectError(PaymosError):
    """Raised when an HTTP 3xx redirect is refused fail-closed."""

    def __init__(
        self,
        status: int,
        message: str = "",
        *,
        secrets: Sequence[str] = (),
    ) -> None:
        self.status = int(status)
        text = (
            message
            if message
            else f"Refused HTTP {self.status} redirect from Paymos API to protect signed headers."
        )
        super().__init__(text, secrets=secrets)


class PaymosResponseError(PaymosError):
    """Raised when an HTTP response body is malformed or violates security allowlists."""


class PaymosResponseTooLargeError(PaymosResponseError):
    """Raised when an HTTP response exceeds the configured ``max_response_bytes`` ceiling."""


class PaymosTimeoutError(PaymosError):
    """Raised when a request exceeds its monotonic wall-clock deadline."""


class WebhookVerificationError(PaymosError):
    """Raised when ``X-Webhook-Signature`` verification fails."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "invalid_signature",
        secrets: Sequence[str] = (),
    ) -> None:
        self.reason = reason
        super().__init__(message, secrets=secrets)


class WebhookPayloadError(PaymosError):
    """Raised when a verified webhook payload is invalid UTF-8, JSON, or event envelope."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "invalid_payload",
        secrets: Sequence[str] = (),
    ) -> None:
        self.reason = reason
        super().__init__(message, secrets=secrets)


class PaymosApiError(PaymosError):
    """Sanitized RFC 9457 API error raised on non-2xx Paymos HTTP responses."""

    def __init__(
        self,
        status: int,
        raw_body: str = "",
        headers: Optional[Mapping[str, str]] = None,
        *,
        secrets: Sequence[str] = (),
    ) -> None:
        self.status = int(status)
        self.category: str = ERROR_STATUS_CATEGORIES.get(self.status, "api_error")
        self.headers: dict[str, str] = sanitize_headers(headers, secrets)
        self.retry_after_seconds: Optional[float] = parse_retry_after_seconds(headers)
        self.problem: Optional[ProblemDetails] = parse_problem_details(
            raw_body,
            self.status,
            secrets=secrets,
        )

        if self.problem is not None:
            self.code: Optional[str] = self.problem.code
            self.title: Optional[str] = self.problem.title
            self.detail: Optional[str] = self.problem.detail
            self.field: Optional[str] = self.problem.field
            self.trace_id: Optional[str] = self.problem.trace_id
            self.errors: tuple[dict[str, Any], ...] = self.problem.errors

            summary_parts: list[str] = []
            for item in self.problem.errors:
                item_field = item.get("field")
                item_msg = item.get("message") or item.get("code") or ""
                if item_field and item_msg:
                    summary_parts.append(f"{item_field}: {item_msg}")
                elif item_msg:
                    summary_parts.append(str(item_msg))

            base_msg = (
                self.problem.detail
                or self.problem.title
                or f"Paymos API error (HTTP {self.status})"
            )
            if summary_parts:
                full_msg = f"HTTP {self.status} ({self.category}): {base_msg} ({'; '.join(summary_parts)})"
            else:
                full_msg = f"HTTP {self.status} ({self.category}): {base_msg}"
        else:
            self.code = None
            self.title = HTTP_STATUS_TITLES.get(self.status)
            self.detail = None
            self.field = None
            self.trace_id = None
            self.errors = ()
            full_msg = f"Paymos API returned HTTP {self.status} ({self.category})."

        super().__init__(full_msg, secrets=secrets)

    def to_dict(self) -> dict[str, Any]:
        payload = super().to_dict()
        payload["status"] = self.status
        payload["category"] = self.category
        if self.code is not None:
            payload["code"] = self.code
        if self.title is not None:
            payload["title"] = self.title
        if self.detail is not None:
            payload["detail"] = self.detail
        if self.field is not None:
            payload["field"] = self.field
        if self.trace_id is not None:
            payload["trace_id"] = self.trace_id
        if self.errors:
            payload["errors"] = [dict(item) for item in self.errors]
        if self.retry_after_seconds is not None:
            payload["retry_after_seconds"] = self.retry_after_seconds
        return payload
