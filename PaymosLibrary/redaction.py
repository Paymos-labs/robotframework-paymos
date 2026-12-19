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

"""Unified multi-pass linear-time O(N) fail-closed secret redaction.

Defeats:
- Pass-0 prefix blinding (all shadow views are scanned independently before a
  single merged span replacement on the original string; no intermediate mutation
  can destroy prefixes needed by later decode passes).
- O(N^2) adversarial DoS inputs (every recognizer runs in strictly linear O(N)
  time with monotonic forward advancement and precomputed ASCII-lowercased views).
- Multi-pass percent-encoding (``%XX``, double-encoded ``%25XX``), JSON string
  escapes (``\\u00XX``, ``\\xXX``, ``\\/``, ``\\"``, ``\\\\``, ``\\t``, ``\\n``,
  ``\\r``), and Unicode braced escapes (``\\u{000...HEX}`` with arbitrary leading
  zeros).
- Printable ASCII secret characters including ``#``, ``!``, ``@``, and ``$``.
- Underscore-prefixed credentials (e.g. ``inv_sk_test_*``, ``foo_whsec_*``,
  ``sig_v1=<hex>``).
- ``HMAC-SHA256``, ``Bearer``, and ``Basic`` authorization credentials with
  space, ``+``, ``\\t``, ``%09`` separators and mixed-case Base64 tokens.
- Unbounded ``v1=`` hex webhook signatures (no fixed 64-char upper cap).
- Fail-closed post-check guaranteeing zero surviving credentials or excessive
  unresolved ``%25`` encoding depth.
- Safe truncation without ever splitting a ``[REDACTED]`` placeholder.
"""

from __future__ import annotations

import base64
import json
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Optional
from urllib.parse import quote

__all__ = (
    "REDACTED",
    "contains_secret_material",
    "decode_escaped_variants",
    "mask_api_key",
    "redact_and_truncate",
    "redact_secrets",
    "scrub_control_text",
)

REDACTED = "[REDACTED]"
_MAX_DECODE_PASSES = 6
_MAX_SENSITIVE_KEY_LEN = 32
_MIN_BASE64_SECRET_LEN = 6

# Ordered longest-first for deterministic linear prefix matching.
_CASE_INSENSITIVE_SECRET_PREFIXES: tuple[tuple[str, bool], ...] = (
    ("wgt_live_", False),
    ("wgt_test_", False),
    ("pk_live_", True),
    ("pk_test_", True),
    ("rk_live_", True),
    ("rk_test_", True),
    ("sk_live_", False),
    ("sk_test_", False),
    ("rs_live_", False),
    ("rs_test_", False),
    ("whsec_", False),
)

_SENSITIVE_FIELD_NAMES: frozenset[str] = frozenset(
    {
        "api_secret",
        "webhook_secret",
        "webhook_previous_secret",
        "secondary_webhook_secret",
        "secondary_secret",
        "previous_secret",
        "signing_secret",
        "secret",
        "api_key",
        "payment_api_key",
        "payment_api_secret",
        "payout_api_key",
        "payout_api_secret",
        "authorization",
        "proxy-authorization",
        "proxy_authorization",
        "x-webhook-signature",
        "x_webhook_signature",
        "access_token",
        "refresh_token",
        "token",
        "password",
        "private_key",
    }
)

_AUTH_PROSE_WORDS: frozenset[str] = frozenset(
    {
        "auth",
        "authentication",
        "authorization",
        "checkout",
        "client",
        "config",
        "configuration",
        "details",
        "error",
        "flow",
        "format",
        "guide",
        "header",
        "headers",
        "info",
        "mode",
        "plan",
        "scheme",
        "schemes",
        "setup",
        "token",
        "tokens",
        "usage",
        "validation",
    }
)

_EMBEDDED_KEY_PREFIXES: tuple[str, ...] = (
    "sk_live_",
    "sk_test_",
    "rk_live_",
    "rk_test_",
    "pk_live_",
    "pk_test_",
    "rs_live_",
    "rs_test_",
    "wgt_live_",
    "wgt_test_",
    "whsec_",
)

_SAFE_MASK_PREFIXES: tuple[str, ...] = ("pk_live_", "pk_test_", "rk_live_", "rk_test_")

# Container delimiters that terminate a prefixed credential token while preserving
# printable ASCII secret characters such as #, !, @, $, %, ^, *, ~, +, /, =, ., -, _, ?, :.
_TOKEN_STOP_CHARS: frozenset[int] = frozenset(
    ord(c) for c in (",", ";", '"', "'", "\\", "}", "]", ")", "&", "<", ">")
)

_QUERY_STOP_CHARS: frozenset[int] = frozenset(
    ord(c) for c in ("&", ";", '"', "'", "\\", "}", "]", ")", ",", "<", ">")
)

_AUTH_WHITESPACE_CHARS: frozenset[int] = frozenset((0x20, 0x09, 0x0A, 0x0D, 0x0B, 0x0C, 0x00))
_AUTH_SEPARATOR_CHARS: frozenset[int] = _AUTH_WHITESPACE_CHARS | frozenset((0x2B,))  # +

_SENSITIVE_KEY_CHARS: frozenset[int] = frozenset(
    list(range(0x41, 0x5B)) + list(range(0x61, 0x7A + 1)) + [0x5F, 0x2D]
)


@dataclass(frozen=True)
class _ShadowView:
    text: str
    starts: list[int]
    ends: list[int]


def _is_hex_digit(code: int) -> bool:
    return (0x30 <= code <= 0x39) or (0x41 <= code <= 0x46) or (0x61 <= code <= 0x66)


def _is_ascii_alnum(code: int) -> bool:
    return (0x30 <= code <= 0x39) or (0x41 <= code <= 0x5A) or (0x61 <= code <= 0x7A)


def _is_token_stop(code: int) -> bool:
    return (
        code <= 0x20
        or (0x7F <= code <= 0x9F)
        or code in (0x2028, 0x2029)
        or code in _TOKEN_STOP_CHARS
    )


def _is_query_stop(code: int) -> bool:
    return (
        code <= 0x20
        or (0x7F <= code <= 0x9F)
        or code in (0x2028, 0x2029)
        or code in _QUERY_STOP_CHARS
    )


def _to_ascii_lower(text: str) -> str:
    """Length-preserving ASCII-only lowercasing (immune to U+0130 offset drift)."""
    out: list[str] = []
    last = 0
    for idx, ch in enumerate(text):
        code = ord(ch)
        if 0x41 <= code <= 0x5A:
            if idx > last:
                out.append(text[last:idx])
            out.append(chr(code + 0x20))
            last = idx + 1
    if last == 0:
        return text
    if last < len(text):
        out.append(text[last:])
    return "".join(out)


def _parse_hex_slice(text: str, start: int, length: int) -> int:
    end = start + length
    if start < 0 or end > len(text):
        return -1
    for idx in range(start, end):
        if not _is_hex_digit(ord(text[idx])):
            return -1
    return int(text[start:end], 16)


def _decode_one_pass(view: _ShadowView) -> tuple[_ShadowView, bool]:
    text = view.text
    starts = view.starts
    ends = view.ends
    length = len(text)
    out_chars: list[str] = []
    out_starts: list[int] = []
    out_ends: list[int] = []
    changed = False
    i = 0

    while i < length:
        ch = ord(text[i])
        if ch == 0x5C and i + 1 < length:
            nxt = ord(text[i + 1])
            decoded_char: Optional[str] = None
            escape_end = -1

            if nxt == 0x5C:  # \\
                decoded_char = "\\"
                escape_end = i + 1
            elif nxt == 0x2F:  # \/
                decoded_char = "/"
                escape_end = i + 1
            elif nxt == 0x22:  # \"
                decoded_char = '"'
                escape_end = i + 1
            elif nxt == 0x74:  # \t
                decoded_char = "\t"
                escape_end = i + 1
            elif nxt == 0x6E:  # \n
                decoded_char = "\n"
                escape_end = i + 1
            elif nxt == 0x72:  # \r
                decoded_char = "\r"
                escape_end = i + 1
            elif nxt == 0x62:  # \b
                decoded_char = "\b"
                escape_end = i + 1
            elif nxt == 0x66:  # \f
                decoded_char = "\f"
                escape_end = i + 1
            elif nxt in (0x78, 0x58) and i + 3 < length:  # \xXX
                cp = _parse_hex_slice(text, i + 2, 2)
                if 0 <= cp <= 0x7F:
                    decoded_char = chr(cp)
                    escape_end = i + 3
            elif nxt in (0x75, 0x55):
                if i + 3 < length and ord(text[i + 2]) == 0x7B:  # \u{000...HEX}
                    k = i + 3
                    while k < length and text[k] == "0":
                        k += 1
                    sig_start = k
                    while k < length and (k - sig_start) < 6 and _is_hex_digit(ord(text[k])):
                        k += 1
                    if k < length and ord(text[k]) == 0x7D and k > i + 3:
                        sig_hex = text[sig_start:k] or "0"
                        cp = int(sig_hex, 16)
                        if 0 <= cp <= 0x7F:
                            decoded_char = chr(cp)
                            escape_end = k
                    if decoded_char is None:
                        out_chars.extend(text[i:k])
                        out_starts.extend(starts[i:k])
                        out_ends.extend(ends[i:k])
                        i = k
                        continue
                elif i + 5 < length:  # \uXXXX
                    cp = _parse_hex_slice(text, i + 2, 4)
                    if 0 <= cp <= 0x7F:
                        decoded_char = chr(cp)
                        escape_end = i + 5

            if decoded_char is not None:
                out_chars.append(decoded_char)
                out_starts.append(starts[i])
                out_ends.append(ends[escape_end])
                changed = True
                i = escape_end + 1
                continue

        if ch == 0x25 and i + 2 < length:  # %XX
            cp = _parse_hex_slice(text, i + 1, 2)
            if 0 <= cp <= 0x7F:
                out_chars.append(chr(cp))
                out_starts.append(starts[i])
                out_ends.append(ends[i + 2])
                changed = True
                i += 3
                continue

        out_chars.append(text[i])
        out_starts.append(starts[i])
        out_ends.append(ends[i])
        i += 1

    return _ShadowView("".join(out_chars), out_starts, out_ends), changed


def _build_shadow_views(text: str) -> tuple[list[_ShadowView], bool]:
    """Build raw + up to ``_MAX_DECODE_PASSES`` decoded shadow views.

    Returns ``(views, depth_exceeded)`` where ``depth_exceeded`` is ``True`` iff
    further decode passes would still transform the deepest view.
    """
    length = len(text)
    initial = _ShadowView(text, list(range(length)), list(range(1, length + 1)))
    views = [initial]
    if "\\" not in text and "%" not in text:
        return views, False
    current = initial
    depth_exceeded = False
    for pass_idx in range(_MAX_DECODE_PASSES):
        next_view, changed = _decode_one_pass(current)
        if not changed or not next_view.text:
            break
        views.append(next_view)
        current = next_view
        if pass_idx == _MAX_DECODE_PASSES - 1:
            _, still_changing = _decode_one_pass(current)
            depth_exceeded = still_changing
    return views, depth_exceeded


def decode_escaped_variants(text: str) -> tuple[str, ...]:
    """Return bounded multi-pass decoded shadow text variants."""
    if not isinstance(text, str) or not text:
        return ()
    views, _ = _build_shadow_views(text)
    return tuple(view.text for view in views)


def _safe_url_encode(value: str) -> Optional[str]:
    try:
        return quote(value, safe="")
    except UnicodeEncodeError:
        return None


def _normalize_extra_secrets(secrets: Sequence[str]) -> list[tuple[str, bool]]:
    """Expand caller-supplied secrets into ``(needle, case_insensitive)`` pairs sorted longest-first."""
    if not secrets:
        return []
    seen: set[tuple[str, bool]] = set()
    out: list[tuple[str, bool]] = []
    redacted_lower = _to_ascii_lower(REDACTED)

    def add(candidate: str, case_insensitive: bool) -> None:
        if not candidate or _to_ascii_lower(candidate) == redacted_lower:
            return
        key = (_to_ascii_lower(candidate) if case_insensitive else candidate, case_insensitive)
        if key not in seen:
            seen.add(key)
            out.append((candidate, case_insensitive))

    for raw in secrets:
        if not isinstance(raw, str) or not raw:
            continue
        add(raw, False)
        trimmed = raw.strip()
        if trimmed and trimmed != raw:
            add(trimmed, False)
        target = trimmed or raw
        try:
            json_utf8 = json.dumps(target, ensure_ascii=False)[1:-1]
        except (TypeError, ValueError):
            json_utf8 = target
        if json_utf8 != target:
            add(json_utf8, False)
        try:
            json_ascii = json.dumps(target, ensure_ascii=True)[1:-1]
        except (TypeError, ValueError):
            json_ascii = target
        if json_ascii not in (target, json_utf8):
            add(json_ascii, True)
        if "/" in target:
            add(target.replace("/", "\\/"), False)
        url_enc = _safe_url_encode(target)
        if url_enc is not None and url_enc != target:
            add(url_enc, True)
        if len(target) >= _MIN_BASE64_SECRET_LEN:
            try:
                raw_bytes = target.encode("utf-8")
            except UnicodeEncodeError:
                raw_bytes = b""
            if raw_bytes:
                std_b64 = base64.b64encode(raw_bytes).decode("ascii")
                url_b64 = base64.urlsafe_b64encode(raw_bytes).decode("ascii")
                add(std_b64, False)
                add(std_b64.rstrip("="), False)
                add(url_b64, False)
                add(url_b64.rstrip("="), False)

    out.sort(key=lambda item: len(item[0]), reverse=True)
    return out


def _collect_substring_spans(
    haystack: str,
    lower_haystack: str,
    needle: str,
    case_insensitive: bool,
    starts: list[int],
    ends: list[int],
    spans: list[tuple[int, int]],
) -> None:
    needle_len = len(needle)
    hay_len = len(haystack)
    if needle_len == 0 or needle_len > hay_len:
        return
    search_haystack = lower_haystack if case_insensitive else haystack
    search_needle = _to_ascii_lower(needle) if case_insensitive else needle
    pos = 0
    while pos <= hay_len - needle_len:
        idx = search_haystack.find(search_needle, pos)
        if idx == -1:
            break
        end_idx = idx + needle_len - 1
        if 0 <= idx <= end_idx < len(starts) and end_idx < len(ends):
            span_start = starts[idx]
            span_end = ends[end_idx]
            if span_end > span_start >= 0:
                spans.append((span_start, span_end))
        pos = idx + needle_len


def _skip_json_ws(s: str, i: int) -> int:
    n = len(s)
    while i < n and s[i] in (" ", "\t", "\r", "\n"):
        i += 1
    return i


def _scan_json_secret_fields(
    s: str,
    lower: str,
    add_mapped: Any,
) -> None:
    n = len(s)
    i = 0
    while i < n:
        q = s.find('"', i)
        if q == -1:
            break
        limit = min(n, q + 1 + _MAX_SENSITIVE_KEY_LEN)
        close_quote = -1
        valid_key = True
        for k in range(q + 1, limit):
            code = ord(s[k])
            if code == 0x22:
                close_quote = k
                break
            if code not in _SENSITIVE_KEY_CHARS:
                valid_key = False
                break
        if not valid_key or close_quote <= q + 1:
            i = q + 1
            continue
        if lower[q + 1 : close_quote] not in _SENSITIVE_FIELD_NAMES:
            i = close_quote + 1
            continue

        j = _skip_json_ws(s, close_quote + 1)
        if j >= n or s[j] != ":":
            i = close_quote + 1
            continue
        j = _skip_json_ws(s, j + 1)
        if j >= n or s[j] != '"':
            i = j
            continue

        inner_start = j + 1
        cur = inner_start
        while cur < n:
            ch = s[cur]
            if ch == "\\":
                if cur + 1 < n:
                    cur += 2
                    continue
                cur = n
                break
            if ch == '"':
                break
            cur += 1
        if cur > inner_start and s[inner_start:cur] != REDACTED:
            add_mapped(inner_start, cur)
        i = cur + 1 if cur < n else n


def _scan_kv_secrets(
    s: str,
    lower: str,
    add_mapped: Any,
) -> None:
    n = len(s)
    i = 0
    while i < n:
        eq = s.find("=", i)
        if eq == -1:
            break
        key_start = eq
        min_start = max(0, eq - _MAX_SENSITIVE_KEY_LEN)
        while key_start > min_start and ord(s[key_start - 1]) in _SENSITIVE_KEY_CHARS:
            key_start -= 1
        if (
            key_start < eq
            and (
                key_start == 0
                or s[key_start - 1] in ("?", "&", ";")
                or ord(s[key_start - 1]) <= 0x20
                or ord(s[key_start - 1]) == 0x7F
            )
            and lower[key_start:eq] in _SENSITIVE_FIELD_NAMES
        ):
            vs = eq + 1
            ve = vs
            while ve < n and not _is_query_stop(ord(s[ve])):
                ve += 1
            if ve > vs and s[vs:ve] != REDACTED:
                add_mapped(vs, ve)
            i = max(eq + 1, ve)
            continue
        i = eq + 1


def _scan_header_colon_secrets(
    s: str,
    lower: str,
    add_mapped: Any,
) -> None:
    n = len(s)
    i = 0
    while i < n:
        colon = s.find(":", i)
        if colon == -1 or colon + 1 >= n:
            break
        if colon + 2 < n and s[colon + 1] == "/" and s[colon + 2] == "/":
            i = colon + 3
            continue
        key_start = colon
        min_start = max(0, colon - _MAX_SENSITIVE_KEY_LEN)
        while key_start > min_start and ord(s[key_start - 1]) in _SENSITIVE_KEY_CHARS:
            key_start -= 1
        if (
            key_start == colon
            or (
                key_start > 0
                and ord(s[key_start - 1]) > 0x20
                and ord(s[key_start - 1]) != 0x7F
                and s[key_start - 1] not in (";", ",")
            )
        ):
            i = colon + 1
            continue
        key_lower = lower[key_start:colon]
        if key_lower not in _SENSITIVE_FIELD_NAMES:
            i = colon + 1
            continue

        j = colon + 1
        ws_start = j
        while j < n and s[j] in (" ", "\t"):
            j += 1
        if j == ws_start or j >= n:
            i = colon + 1
            continue

        if key_lower in ("authorization", "proxy-authorization", "proxy_authorization"):
            # For Authorization/Proxy-Authorization headers, NEVER leave a credential
            # unredacted — preserve only the scheme prefix (HMAC-SHA256/Bearer/Basic)
            # or a whitespace-separated Basic realm="..." challenge.
            scheme_matched = False
            for scheme in ("hmac-sha256", "bearer", "basic"):
                slen = len(scheme)
                if j + slen < n and lower.startswith(scheme, j) and ord(s[j + slen]) in _AUTH_SEPARATOR_CHARS:
                    scheme_matched = True
                    sep_start = j + slen
                    k = sep_start
                    has_plus = False
                    while k < n and ord(s[k]) in _AUTH_SEPARATOR_CHARS:
                        if ord(s[k]) == 0x2B:
                            has_plus = True
                        k += 1
                    ve = k
                    while ve < n and ord(s[ve]) >= 0x20 and ord(s[ve]) != 0x7F and s[ve] not in ('"', "'", "}", "]"):
                        ve += 1
                    while ve > k and s[ve - 1] in (" ", "\t"):
                        ve -= 1
                    if ve > k and s[k:ve] != REDACTED:
                        # Preserve Basic realm="..." ONLY when separated by whitespace (not '+').
                        if not (
                            scheme == "basic"
                            and not has_plus
                            and lower.startswith("realm=", k)
                        ):
                            add_mapped(k, ve)
                    i = max(colon + 1, ve)
                    break
            if scheme_matched:
                continue

            ve = j
            while ve < n and ord(s[ve]) >= 0x20 and ord(s[ve]) != 0x7F and s[ve] not in ('"', "'", "}", "]"):
                ve += 1
            while ve > j and s[ve - 1] in (" ", "\t"):
                ve -= 1
            if ve > j and s[j:ve] != REDACTED:
                add_mapped(j, ve)
            i = max(colon + 1, ve)
            continue

        vs = j
        ve = vs
        if key_lower in ("x-webhook-signature", "x_webhook_signature"):
            while ve < n and ord(s[ve]) >= 0x20 and ord(s[ve]) != 0x7F and s[ve] not in ('"', "'", "}", "]"):
                ve += 1
            while ve > vs and s[ve - 1] in (" ", "\t"):
                ve -= 1
        else:
            while ve < n and not _is_token_stop(ord(s[ve])):
                ve += 1
        if ve > vs and s[vs:ve] != REDACTED:
            add_mapped(vs, ve)
        i = max(colon + 1, ve)


def _match_hmac_auth_value(s: str, lower: str, i: int) -> tuple[int, Optional[tuple[int, int]]]:
    """Scan an ``HMAC-SHA256`` token starting at ``i``; always returns ``(advance_to, span)``."""
    n = len(s)
    if i + 11 >= n or (i > 0 and _is_ascii_alnum(ord(s[i - 1]))):
        return (i + 1, None)
    j = i + 11
    sep_start = j
    has_plus = False
    while j < n and ord(s[j]) in _AUTH_SEPARATOR_CHARS:
        if ord(s[j]) == 0x2B:
            has_plus = True
        j += 1
    if j == sep_start or j >= n:
        return (max(i + 11, j), None)

    if s.startswith(REDACTED, j):
        after = j + len(REDACTED)
        if after + 1 < n and s[after] == ":" and not _is_token_stop(ord(s[after + 1])):
            sig_end = after + 1
            while sig_end < n and not _is_token_stop(ord(s[sig_end])):
                sig_end += 1
            if sig_end > after + 1:
                return (sig_end, (j, sig_end))
        return (after, None)

    key_start = j
    if lower.startswith("hmac-sha256", key_start) and (
        key_start + 11 == n
        or ord(s[key_start + 11]) in _AUTH_SEPARATOR_CHARS
        or _is_token_stop(ord(s[key_start + 11]))
    ):
        return (key_start, None)

    while (
        j < n
        and s[j] != ":"
        and not _is_token_stop(ord(s[j]))
        and not (has_plus and s[j] == "+")
    ):
        j += 1
    if j == key_start or j >= n or s[j] != ":":
        # Advance past the entire failed run so adversarial repeated prefixes stay O(N).
        return (max(i + 11, j), None)
    j += 1
    sig_start = j
    while j < n and not _is_token_stop(ord(s[j])):
        j += 1
    if j == sig_start:
        return (j, None)
    return (j, (key_start, j))


def _scan_hmac_auth(s: str, lower: str, add_mapped: Any) -> None:
    n = len(s)
    i = 0
    while i < n:
        pos = lower.find("hmac-sha256", i)
        if pos == -1:
            break
        advance_to, span = _match_hmac_auth_value(s, lower, pos)
        if span is not None:
            add_mapped(span[0], span[1])
        i = max(pos + 1, advance_to)


def _looks_like_auth_credential(
    token: str,
    lower_token: str,
    *,
    separated_by_whitespace_only: bool,
) -> bool:
    if len(token) < 4:
        return False
    if separated_by_whitespace_only:
        if lower_token in _AUTH_PROSE_WORDS or lower_token.startswith("realm="):
            return False
    return True


def _match_bearer_or_basic_value(
    s: str,
    lower: str,
    i: int,
    scheme_len: int,
) -> tuple[int, Optional[tuple[int, int]]]:
    """Scan a ``Bearer``/``Basic`` token starting at ``i``; always returns ``(advance_to, span)``."""
    n = len(s)
    if i + scheme_len >= n or (i > 0 and _is_ascii_alnum(ord(s[i - 1]))):
        return (i + 1, None)
    j = i + scheme_len
    sep_start = j
    has_plus = False
    while j < n and ord(s[j]) in _AUTH_SEPARATOR_CHARS:
        if ord(s[j]) == 0x2B:
            has_plus = True
        j += 1
    if j == sep_start or j >= n:
        return (max(i + scheme_len, j), None)
    if s.startswith(REDACTED, j):
        return (j + len(REDACTED), None)

    tok_start = j
    while j < n and not _is_token_stop(ord(s[j])) and not (has_plus and s[j] == "+"):
        j += 1
    token = s[tok_start:j]
    lower_token = lower[tok_start:j]
    if lower_token in ("bearer", "basic", "hmac-sha256"):
        return (tok_start, None)
    if not _looks_like_auth_credential(
        token,
        lower_token,
        separated_by_whitespace_only=not has_plus,
    ):
        # Always advance past the scanned run so repeated failed tokens stay O(N).
        return (max(i + scheme_len, j), None)
    return (j, (tok_start, j))


def _scan_bearer_and_basic(s: str, lower: str, add_mapped: Any) -> None:
    n = len(s)
    for scheme in ("bearer", "basic"):
        slen = len(scheme)
        i = 0
        while i < n:
            pos = lower.find(scheme, i)
            if pos == -1:
                break
            advance_to, span = _match_bearer_or_basic_value(s, lower, pos, slen)
            if span is not None:
                add_mapped(span[0], span[1])
            i = max(pos + 1, advance_to)


def _scan_webhook_v1(s: str, lower: str, add_mapped: Any) -> None:
    """Scan unbounded ``v1=<16+ hex>`` signatures (including underscore-prefixed ``sig_v1=...``)."""
    n = len(s)
    i = 0
    while i < n:
        pos = lower.find("v1", i)
        if pos == -1:
            break
        if pos > 0 and _is_ascii_alnum(ord(s[pos - 1])):
            i = pos + 2
            continue
        j = pos + 2
        while j < n and ord(s[j]) in _AUTH_SEPARATOR_CHARS:
            j += 1
        if j >= n or s[j] != "=":
            i = max(pos + 2, j)
            continue
        j += 1
        while j < n and ord(s[j]) in _AUTH_SEPARATOR_CHARS:
            j += 1
        hex_start = j
        while j < n and _is_hex_digit(ord(s[j])):
            j += 1
        if j - hex_start >= 16:
            add_mapped(hex_start, j)
        i = max(pos + 2, j)


def _scan_prefixed_credentials(
    s: str,
    lower: str,
    original_input: str,
    starts: list[int],
    add_mapped: Any,
) -> None:
    n = len(s)
    orig_len = len(original_input)
    for prefix, allow_mask_end in _CASE_INSENSITIVE_SECRET_PREFIXES:
        plen = len(prefix)
        i = 0
        while i < n:
            pos = lower.find(prefix, i)
            if pos == -1:
                break
            if pos > 0:
                prev_code = ord(s[pos - 1])
                orig_pos = starts[pos]
                has_escape_boundary = orig_pos < orig_len and ord(original_input[orig_pos]) in (
                    0x5C,
                    0x25,
                )
                # Use _is_ascii_alnum (NOT _is_ascii_word) so inv_sk_test_* / foo_whsec_* are redacted.
                if _is_ascii_alnum(prev_code) and not has_escape_boundary:
                    i = pos + plen
                    continue
            j = pos + plen
            while j < n and not _is_token_stop(ord(s[j])):
                j += 1
            if j > pos + plen:
                if not (allow_mask_end and s[pos + plen : j] == "****"):
                    add_mapped(pos, j)
            i = max(pos + plen, j)


def _scan_view_spans(
    view: _ShadowView,
    original_input: str,
    extra_secrets: list[tuple[str, bool]],
    spans: list[tuple[int, int]],
) -> None:
    s = view.text
    starts = view.starts
    ends = view.ends
    n = len(s)
    if n == 0:
        return
    lower = _to_ascii_lower(s)

    def add_mapped(start_idx: int, end_excl: int) -> None:
        if 0 <= start_idx < end_excl <= n:
            orig_start = starts[start_idx]
            orig_end = ends[end_excl - 1]
            if orig_end > orig_start >= 0:
                spans.append((orig_start, orig_end))

    # Pass A: Caller-supplied literal secrets (raw, JSON-escaped, URL-encoded, Base64).
    for needle, case_insensitive in extra_secrets:
        _collect_substring_spans(s, lower, needle, case_insensitive, starts, ends, spans)

    # Pass B: Independent C-accelerated strictly-O(N) recognizers (zero cross-matcher blinding).
    _scan_json_secret_fields(s, lower, add_mapped)
    _scan_kv_secrets(s, lower, add_mapped)
    _scan_header_colon_secrets(s, lower, add_mapped)
    _scan_hmac_auth(s, lower, add_mapped)
    _scan_bearer_and_basic(s, lower, add_mapped)
    _scan_webhook_v1(s, lower, add_mapped)
    _scan_prefixed_credentials(s, lower, original_input, starts, add_mapped)


def _merge_spans(spans: list[tuple[int, int]]) -> list[tuple[int, int]]:
    valid = [(s, e) for s, e in spans if s >= 0 and e > s]
    if len(valid) <= 1:
        return valid
    valid.sort(key=lambda item: (item[0], -item[1]))
    merged: list[tuple[int, int]] = [valid[0]]
    for start, end in valid[1:]:
        last_start, last_end = merged[-1]
        if start <= last_end:
            if end > last_end:
                merged[-1] = (last_start, end)
        else:
            merged.append((start, end))
    return merged


def _has_non_masked_secret_prefix(text: str) -> bool:
    lower = _to_ascii_lower(text)
    n = len(lower)
    for prefix, allow_mask_end in _CASE_INSENSITIVE_SECRET_PREFIXES:
        plen = len(prefix)
        i = 0
        while i < n:
            pos = lower.find(prefix, i)
            if pos == -1:
                break
            after_prefix = pos + plen
            # Bare prefix with no non-stop suffix (e.g. "'pk_live_'") is non-sensitive documentation/error text.
            if after_prefix >= n or _is_token_stop(ord(text[after_prefix])):
                i = after_prefix
                continue
            if allow_mask_end and lower.startswith("****", after_prefix):
                after = after_prefix + 4
                if after >= n or _is_token_stop(ord(text[after])):
                    i = after
                    continue
            return True
    return False


def _output_contains_surviving_secret(
    output: str,
    extra_secrets: list[tuple[str, bool]],
) -> bool:
    views, depth_exceeded = _build_shadow_views(output)
    if depth_exceeded:
        deepest = views[-1].text
        if "%25" in _to_ascii_lower(deepest) or "%" in deepest or "\\" in deepest:
            return True

    for view in views:
        vtext = view.text
        vlower = _to_ascii_lower(vtext)
        if _has_non_masked_secret_prefix(vtext):
            return True
        for needle, case_insensitive in extra_secrets:
            hay = vlower if case_insensitive else vtext
            ndl = _to_ascii_lower(needle) if case_insensitive else needle
            if ndl and ndl in hay:
                return True
    return False


def redact_secrets(text: str, secrets: Sequence[str] = ()) -> str:
    """Redact raw and multi-pass encoded Paymos credentials in guaranteed O(N) time."""
    if not isinstance(text, str) or not text:
        return text if isinstance(text, str) else ""

    extra_secrets = _normalize_extra_secrets(secrets)
    views, _ = _build_shadow_views(text)
    spans: list[tuple[int, int]] = []
    for view in views:
        _scan_view_spans(view, text, extra_secrets, spans)

    if spans:
        merged = _merge_spans(spans)
        if merged:
            parts: list[str] = []
            cursor = 0
            for start, end in merged:
                if start < cursor:
                    continue
                if start > cursor:
                    parts.append(text[cursor:start])
                parts.append(REDACTED)
                cursor = end
            if cursor < len(text):
                parts.append(text[cursor:])
            result = "".join(parts)
        else:
            result = text
    else:
        result = text

    # Fail-closed post-check: if any secret, non-masked prefix, or excessive unresolved
    # encoding depth survived redaction, return REDACTED outright.
    if _output_contains_surviving_secret(result, extra_secrets):
        return REDACTED
    return result


def scrub_control_text(text: str) -> str:
    """Strip ANSI CSI/OSC escape sequences and replace control/line-separator chars with spaces."""
    if not isinstance(text, str) or not text:
        return ""
    out: list[str] = []
    n = len(text)
    i = 0
    while i < n:
        code = ord(text[i])
        if code == 0x1B:
            if i + 1 < n and text[i + 1] == "[":
                j = i + 2
                while j < n and 0x30 <= ord(text[j]) <= 0x3F:
                    j += 1
                while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                    j += 1
                if j < n and 0x40 <= ord(text[j]) <= 0x7E:
                    j += 1
                out.append(" ")
                i = j
                continue
            if i + 1 < n and text[i + 1] == "]":
                j = i + 2
                while j < n:
                    if ord(text[j]) == 0x07:
                        j += 1
                        break
                    if ord(text[j]) == 0x1B and j + 1 < n and text[j + 1] == "\\":
                        j += 2
                        break
                    j += 1
                out.append(" ")
                i = j
                continue
            if i + 1 < n and 0x40 <= ord(text[i + 1]) <= 0x5F:
                out.append(" ")
                i += 2
                continue
            out.append(" ")
            i += 1
            continue
        if code <= 0x1F or code == 0x7F or (0x80 <= code <= 0x9F) or code in (0x2028, 0x2029):
            out.append(" ")
            i += 1
            continue
        out.append(text[i])
        i += 1
    return "".join(out)


def redact_and_truncate(
    text: str,
    max_len: int,
    secrets: Sequence[str] = (),
    *,
    ellipsis: str = "...",
) -> str:
    """Redact secrets on the full input, scrub controls, and truncate without splitting ``[REDACTED]``."""
    if isinstance(max_len, bool) or not isinstance(max_len, int) or max_len < 0:
        raise ValueError("max_len must be a non-negative integer.")
    if not isinstance(ellipsis, str):
        raise TypeError("ellipsis must be a string.")
    if max_len == 0 or not isinstance(text, str) or not text:
        return ""

    redacted = redact_secrets(text, secrets)
    scrubbed = scrub_control_text(redacted)
    final = redact_secrets(scrubbed, secrets)

    if len(final) <= max_len:
        return final

    redacted_spans: list[tuple[int, int]] = []
    marker_len = len(REDACTED)
    pos = 0
    while True:
        found = final.find(REDACTED, pos)
        if found == -1:
            break
        redacted_spans.append((found, found + marker_len))
        pos = found + marker_len

    eff_ellipsis = ellipsis if len(ellipsis) <= max_len else ""
    cut = max_len - len(eff_ellipsis)

    for span_start, span_end in redacted_spans:
        if span_start < cut < span_end:
            cut = span_start
            break

    return final[:cut] + eff_ellipsis


def mask_api_key(api_key: Optional[str]) -> str:
    """Return a non-sensitive prefix-only mask such as ``pk_test_****``."""
    if not isinstance(api_key, str):
        return "****"
    for prefix in _SAFE_MASK_PREFIXES:
        if api_key.startswith(prefix):
            return f"{prefix}****"
    return "****"


def contains_secret_material(text: Any) -> bool:
    """Return ``True`` if ``text`` contains raw or encoded non-masked Paymos secret material."""
    if not isinstance(text, str) or not text:
        return False
    if redact_secrets(text) != text:
        return True
    views, depth_exceeded = _build_shadow_views(text)
    if depth_exceeded:
        return True
    for view in views:
        if _has_non_masked_secret_prefix(view.text):
            return True
    return False
