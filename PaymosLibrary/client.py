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

"""Hardened zero-dependency stdlib HTTP client for Paymos Merchant API v1.

Security controls:
- Single locked canonical API origin ``https://api.paymos.io`` (Production & Sandbox).
- Explicit loopback opt-in (``allow_loopback_http=True``) permits ONLY local
  ``http://127.0.0.1:<port>``, ``http://localhost:<port>``, or ``http://[::1]:<port>``
  mock servers for testing.
- TLS 1.2+ with ``CERT_REQUIRED`` and ``check_hostname=True`` enforced on HTTPS
  (including custom ``ssl_context`` validation).
- HTTP redirects (3xx) are NEVER followed and raise ``PaymosRedirectError`` fail-closed.
- Single overall monotonic wall-clock deadline enforced across DNS resolution,
  ``getaddrinfo`` multi-homing connect, non-blocking TLS handshake, request write,
  response headers, chunked/stalled response body reads, and retries (never
  overshooting ``timeout_seconds`` on long ``Retry-After`` values).
- Bounded response size (``max_response_bytes``, default 4 MiB) enforced on both
  ``Content-Length`` and streamed chunks.
- Route-vs-role/env validation on raw + multi-pass percent-decoded lowercase paths.
- Automatic linear-time secret redaction on all errors, headers, and repr.
"""

from __future__ import annotations

import http.client
import io
import json
import math
import re
import select
import socket
import ssl
import time
from collections.abc import Callable, Mapping, Sequence
from typing import Any, Optional, Union
from urllib.parse import urlsplit

from .catalog import (
    API_BASE_URL,
    DEFAULT_BASE_DELAY_SECONDS,
    DEFAULT_MAX_RETRIES,
    DEFAULT_TIMEOUT_SECONDS,
    MAX_PAGE_LIMIT,
    MAX_RESPONSE_BYTES,
    MAX_RETRY_DELAY_SECONDS,
    MAX_TIMEOUT_SECONDS,
    MAX_UNIX_TIMESTAMP,
    MIN_PAGE_LIMIT,
    MIN_TIMEOUT_SECONDS,
    REFUND_MODES,
    REQUEST_TIMESTAMP_HEADER,
    SANDBOX_PAYMENT_STAGES,
    USER_AGENT,
    is_crypto_currency,
    is_deposit_network,
    is_invoice_status,
    is_supported_currency,
    is_withdrawal_network,
    validate_hosted_checkout_url,
    validate_invoice_amount,
    validate_invoice_id,
    validate_refund_invoice_id,
    validate_withdrawal_amount,
)
from .errors import (
    PaymosApiError,
    PaymosConfigurationError,
    PaymosError,
    PaymosRedirectError,
    PaymosResponseError,
    PaymosResponseTooLargeError,
    PaymosTimeoutError,
    parse_retry_after_seconds,
    reject_json_constant,
)
from .redaction import contains_secret_material, mask_api_key, redact_secrets
from .signing import (
    canonicalize_query,
    encode_path_segment,
    normalize_signing_query,
    sign_request,
    validate_api_key_secret_pair,
    validate_request_path,
    validate_route_authorization,
)

__all__ = (
    "PaymosClient",
    "build_ssl_context",
    "validate_base_url",
    "validate_ssl_context",
)

_ASCII_METHOD_RE = re.compile(r"^[A-Za-z]+\Z", re.ASCII)
_NON_NEGATIVE_DECIMAL_RE = re.compile(r"^(?:0|[1-9]\d{0,19})(?:\.\d{1,18})?\Z", re.ASCII)
_CONTROL_OR_C1_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_ALLOWED_PRODUCT_KEYS = frozenset({"title", "quantity", "unit_amount", "description"})
_RESPONSE_CHUNK_SIZE = 16_384


def build_ssl_context() -> ssl.SSLContext:
    """Create a hardened TLS 1.2+ SSLContext using system trust roots."""
    ctx = ssl.create_default_context()
    if hasattr(ssl, "TLSVersion"):
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def validate_ssl_context(ctx: Any) -> ssl.SSLContext:
    """Validate that a caller-supplied ``ssl.SSLContext`` enforces strict TLS 1.2+ verification."""
    if not isinstance(ctx, ssl.SSLContext):
        raise PaymosConfigurationError("ssl_context must be an ssl.SSLContext instance.")
    if ctx.verify_mode != ssl.CERT_REQUIRED:
        raise PaymosConfigurationError(
            "ssl_context must enforce certificate verification (verify_mode == ssl.CERT_REQUIRED)."
        )
    if not ctx.check_hostname:
        raise PaymosConfigurationError(
            "ssl_context must enforce hostname verification (check_hostname == True)."
        )
    if hasattr(ssl, "TLSVersion"):
        min_ver = getattr(ctx, "minimum_version", None)
        if not isinstance(min_ver, ssl.TLSVersion) or min_ver < ssl.TLSVersion.TLSv1_2:
            raise PaymosConfigurationError(
                "ssl_context must require TLS 1.2 or higher (minimum_version >= ssl.TLSVersion.TLSv1_2)."
            )
    return ctx


def validate_base_url(raw_url: object, *, allow_loopback_http: bool = False) -> str:
    """Validate API base URL against locked ``https://api.paymos.io`` (or explicit loopback mock)."""
    if not isinstance(raw_url, str) or not raw_url:
        raise PaymosConfigurationError(
            f"base_url is locked to the canonical Paymos API host {API_BASE_URL}."
        )
    if any(ord(ch) < 0x21 or ord(ch) >= 0x7F for ch in raw_url):
        raise PaymosConfigurationError(
            f"base_url is locked to the canonical Paymos API host {API_BASE_URL}."
        )
    if any(ch in raw_url for ch in ("?", "#", "\\", "%")):
        raise PaymosConfigurationError(
            f"base_url must not contain '?', '#', '\\', or '%' (expected {API_BASE_URL})."
        )
    normalized = raw_url[:-1] if raw_url.endswith("/") else raw_url
    try:
        parsed = urlsplit(normalized)
    except ValueError as exc:
        raise PaymosConfigurationError(
            f"base_url is locked to the canonical Paymos API host {API_BASE_URL}."
        ) from exc

    if (
        parsed.username is not None
        or parsed.password is not None
        or "@" in parsed.netloc
        or parsed.path != ""
        or parsed.query != ""
        or parsed.fragment != ""
    ):
        raise PaymosConfigurationError(
            f"base_url must not include credentials, path, query, or fragment (expected {API_BASE_URL})."
        )

    host = (parsed.hostname or "").lower()
    if (
        parsed.scheme == "https"
        and host == "api.paymos.io"
        and parsed.netloc.lower() == "api.paymos.io"
        and parsed.port is None
    ):
        return API_BASE_URL

    if allow_loopback_http and parsed.scheme == "http" and host in _LOOPBACK_HOSTS:
        try:
            port = parsed.port
        except ValueError:
            raise PaymosConfigurationError("Loopback base_url has an invalid port.") from None
        if port is None or not (1 <= port <= 65535):
            raise PaymosConfigurationError(
                "Loopback test base_url must specify an explicit port (e.g. http://127.0.0.1:8080)."
            )
        formatted_host = f"[{host}]" if ":" in host else host
        expected_netloc = f"{formatted_host}:{port}"
        if parsed.netloc.lower() != expected_netloc:
            raise PaymosConfigurationError(
                "Loopback base_url netloc must be canonical without trailing dots or leading-zero ports."
            )
        return f"http://{expected_netloc}"

    raise PaymosConfigurationError(
        f"base_url is locked to {API_BASE_URL} (both Production and Sandbox share this single host; "
        "set allow_loopback_http=True only for local loopback test servers)."
    )


def _connect_with_deadline(host: str, port: int, deadline: float) -> socket.socket:
    """Connect across all ``getaddrinfo`` candidates sharing one monotonic wall-clock deadline."""
    remaining = deadline - time.monotonic()
    if remaining <= 0.0:
        raise TimeoutError("Paymos connect exceeded monotonic wall-clock deadline.")

    infos = socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)
    if not infos:
        raise OSError(f"No address info returned for {host}:{port}.")

    last_err: Optional[OSError] = None
    for af, socktype, proto, _canonname, sa in infos:
        remaining = deadline - time.monotonic()
        if remaining <= 0.0:
            raise TimeoutError("Paymos connect exceeded monotonic wall-clock deadline.")
        sock: Optional[socket.socket] = None
        try:
            sock = socket.socket(af, socktype, proto)
            sock.settimeout(remaining)
            sock.connect(sa)
            return sock
        except TimeoutError as exc:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
            if time.monotonic() >= deadline:
                raise TimeoutError("Paymos connect exceeded monotonic wall-clock deadline.") from None
            last_err = exc
        except OSError as exc:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
            last_err = exc

    if last_err is not None:
        raise last_err
    raise OSError(f"Failed to connect to {host}:{port}.")


class _DeadlineSocket:
    """Socket wrapper enforcing a strict monotonic wall-clock deadline on every I/O syscall."""

    def __init__(self, raw_sock: socket.socket, deadline: float) -> None:
        self._sock = raw_sock
        self._deadline = deadline
        self._io_refs = 0
        self._closed = False

    def _remaining(self) -> float:
        remaining = self._deadline - time.monotonic()
        if remaining <= 0.0:
            raise TimeoutError("Paymos HTTP request exceeded monotonic wall-clock deadline.")
        return remaining

    def _apply_timeout(self) -> float:
        remaining = self._remaining()
        self._sock.settimeout(remaining)
        return remaining

    def recv(self, bufsize: int, *args: Any) -> bytes:
        self._apply_timeout()
        data = self._sock.recv(bufsize, *args)
        if data and time.monotonic() > self._deadline:
            raise TimeoutError("Paymos HTTP response exceeded monotonic wall-clock deadline.")
        return data

    def recv_into(self, buffer: Any, *args: Any, **kwargs: Any) -> int:
        self._apply_timeout()
        n = self._sock.recv_into(buffer, *args, **kwargs)
        if n > 0 and time.monotonic() > self._deadline:
            raise TimeoutError("Paymos HTTP response exceeded monotonic wall-clock deadline.")
        return n

    def send(self, data: Any, *args: Any) -> int:
        self._apply_timeout()
        written = self._sock.send(data, *args)
        if time.monotonic() > self._deadline:
            raise TimeoutError("Paymos HTTP request write exceeded monotonic wall-clock deadline.")
        return written

    def sendall(self, data: Any, *args: Any) -> None:
        view = memoryview(data)
        total = len(view)
        sent = 0
        while sent < total:
            self._apply_timeout()
            chunk = self._sock.send(view[sent:], *args)
            if chunk <= 0:
                raise OSError("Socket connection broken during sendall.")
            sent += chunk
            if time.monotonic() > self._deadline:
                raise TimeoutError("Paymos HTTP request write exceeded monotonic wall-clock deadline.")

    def makefile(
        self,
        mode: str = "r",
        buffering: Optional[int] = None,
        *,
        encoding: Optional[str] = None,
        errors: Optional[str] = None,
        newline: Optional[str] = None,
    ) -> Any:
        if not set(mode) <= {"r", "w", "b"}:
            raise ValueError(f"invalid mode {mode!r} (only r, w, b allowed)")
        writing = "w" in mode
        reading = "r" in mode or not writing
        binary = "b" in mode
        rawmode = ("r" if reading else "") + ("w" if writing else "")
        raw = socket.SocketIO(self, rawmode)  # type: ignore[arg-type]
        self._io_refs += 1
        if buffering is None or buffering < 0:
            buffering = io.DEFAULT_BUFFER_SIZE
        if buffering == 0:
            if not binary:
                raise ValueError("unbuffered streams must be binary")
            return raw
        if reading and writing:
            buf: Any = io.BufferedRWPair(raw, raw, buffering)
        elif reading:
            buf = io.BufferedReader(raw, buffering)
        else:
            buf = io.BufferedWriter(raw, buffering)
        if binary:
            return buf
        text = io.TextIOWrapper(buf, encoding=encoding, errors=errors, newline=newline)
        text.mode = mode  # type: ignore[attr-defined]
        return text

    def _decref_socketios(self) -> None:
        if self._io_refs > 0:
            self._io_refs -= 1
        if self._closed and self._io_refs <= 0:
            self._sock.close()

    def close(self) -> None:
        self._closed = True
        if self._io_refs <= 0:
            self._sock.close()

    def settimeout(self, value: Optional[float]) -> None:
        remaining = self._remaining()
        if value is None:
            self._sock.settimeout(remaining)
        else:
            self._sock.settimeout(min(float(value), remaining))

    def __getattr__(self, name: str) -> Any:
        return getattr(self._sock, name)


class _DeadlineHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection subclass enforcing a single monotonic wall-clock deadline."""

    def __init__(self, host: str, port: int, *, deadline: float) -> None:
        remaining = max(0.001, deadline - time.monotonic())
        super().__init__(host=host, port=port, timeout=remaining)
        self._deadline = deadline

    def connect(self) -> None:
        raw_sock = _connect_with_deadline(self.host, self.port, self._deadline)
        self.sock = _DeadlineSocket(raw_sock, self._deadline)  # type: ignore[assignment]


class _DeadlineHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection subclass enforcing TLS 1.2+ and a single monotonic wall-clock deadline."""

    def __init__(
        self,
        host: str,
        port: int,
        *,
        deadline: float,
        context: ssl.SSLContext,
    ) -> None:
        remaining = max(0.001, deadline - time.monotonic())
        super().__init__(host=host, port=port, timeout=remaining, context=context)
        self._deadline = deadline

    def connect(self) -> None:
        raw_sock = _connect_with_deadline(self.host, self.port, self._deadline)
        tls_sock: Optional[ssl.SSLSocket] = None
        try:
            tls_sock = self._context.wrap_socket(
                raw_sock,
                server_hostname=self.host,
                do_handshake_on_connect=False,
            )
            tls_sock.setblocking(False)
            while True:
                remaining = self._deadline - time.monotonic()
                if remaining <= 0.0:
                    raise TimeoutError("Paymos TLS handshake exceeded monotonic wall-clock deadline.")
                try:
                    tls_sock.do_handshake()
                    break
                except ssl.SSLWantReadError:
                    readable, _, _ = select.select([tls_sock], [], [], remaining)
                    if not readable:
                        raise TimeoutError(
                            "Paymos TLS handshake timed out waiting for peer data."
                        ) from None
                except ssl.SSLWantWriteError:
                    _, writable, _ = select.select([], [tls_sock], [], remaining)
                    if not writable:
                        raise TimeoutError(
                            "Paymos TLS handshake timed out waiting for socket writability."
                        ) from None
            remaining = self._deadline - time.monotonic()
            if remaining <= 0.0:
                raise TimeoutError("Paymos TLS handshake exceeded monotonic wall-clock deadline.")
            tls_sock.setblocking(True)
            tls_sock.settimeout(remaining)
        except BaseException:
            if tls_sock is not None:
                try:
                    tls_sock.close()
                except OSError:
                    pass
            else:
                try:
                    raw_sock.close()
                except OSError:
                    pass
            raise
        self.sock = _DeadlineSocket(tls_sock, self._deadline)  # type: ignore[assignment]


def _is_safe_method(method: str) -> bool:
    return method in ("GET", "HEAD", "OPTIONS")


def _should_retry_status(method: str, status: int) -> bool:
    if method == "POST":
        return status == 429
    if _is_safe_method(method):
        return status == 429 or (500 <= status <= 599)
    return False


def _backoff_seconds(base_delay: float, attempt: int, max_delay: float) -> float:
    computed = base_delay * (2 ** max(0, attempt - 1))
    if not math.isfinite(computed) or computed > max_delay:
        return max_delay
    return max(0.0, computed)


def _read_bounded_response(
    resp: http.client.HTTPResponse,
    headers: Mapping[str, str],
    max_response_bytes: int,
    deadline: float,
    secrets: Sequence[str],
) -> bytes:
    """Read HTTP response body strictly enforcing both ``max_response_bytes`` and ``deadline``."""
    for key, val in headers.items():
        if key.lower() == "content-length":
            raw_len = str(val).strip()
            if raw_len.isascii() and raw_len.isdigit():
                significant = raw_len.lstrip("0") or "0"
                if len(significant) > 18 or int(significant) > max_response_bytes:
                    raise PaymosResponseTooLargeError(
                        f"Paymos API response Content-Length exceeded limit ({max_response_bytes} bytes).",
                        secrets=secrets,
                    )
            break

    chunks: list[bytes] = []
    total = 0
    while True:
        if time.monotonic() > deadline:
            raise TimeoutError("Paymos API response exceeded monotonic wall-clock deadline.")
        remaining_bytes = max_response_bytes - total
        read_size = min(_RESPONSE_CHUNK_SIZE, remaining_bytes + 1)
        chunk = resp.read1(read_size)
        if time.monotonic() > deadline:
            raise TimeoutError("Paymos API response exceeded monotonic wall-clock deadline.")
        if not chunk:
            break
        total += len(chunk)
        if total > max_response_bytes:
            raise PaymosResponseTooLargeError(
                f"Paymos API response exceeded max_response_bytes limit ({max_response_bytes} bytes).",
                secrets=secrets,
            )
        chunks.append(chunk)
    return b"".join(chunks)


def _normalize_invoice_product(product: Any) -> dict[str, Any]:
    if not isinstance(product, Mapping):
        raise PaymosConfigurationError("Each invoice product item must be a mapping.")
    extra_keys = set(product.keys()) - _ALLOWED_PRODUCT_KEYS
    if extra_keys:
        raise PaymosConfigurationError(
            f"Unsupported invoice product field(s): {', '.join(sorted(str(k) for k in extra_keys))}."
        )
    title = product.get("title")
    if not isinstance(title, str) or not title.strip() or _CONTROL_OR_C1_RE.search(title):
        raise PaymosConfigurationError(
            "Invoice product 'title' must be a non-empty string without control characters."
        )
    quantity = product.get("quantity")
    if isinstance(quantity, bool) or not isinstance(quantity, int) or quantity < 1:
        raise PaymosConfigurationError("Invoice product 'quantity' must be a positive integer.")
    unit_amount = product.get("unit_amount")
    if not isinstance(unit_amount, str) or not _NON_NEGATIVE_DECIMAL_RE.fullmatch(unit_amount.strip()):
        raise PaymosConfigurationError(
            "Invoice product 'unit_amount' must be a non-negative decimal string."
        )
    normalized: dict[str, Any] = {
        "title": title.strip(),
        "quantity": quantity,
        "unit_amount": unit_amount.strip(),
    }
    description = product.get("description")
    if description is not None:
        if not isinstance(description, str) or _CONTROL_OR_C1_RE.search(description):
            raise PaymosConfigurationError(
                "Invoice product 'description' must be a string without control characters or None."
            )
        normalized["description"] = description
    return normalized


def _validate_non_empty_field(value: Any, name: str, *, max_len: Optional[int] = None) -> str:
    if not isinstance(value, str) or not value.strip() or _CONTROL_OR_C1_RE.search(value):
        raise PaymosConfigurationError(
            f"{name} must be a non-empty string without control characters."
        )
    clean = value.strip()
    if max_len is not None and len(clean) > max_len:
        raise PaymosConfigurationError(f"{name} must be at most {max_len} characters.")
    return clean


class PaymosClient:
    """Zero-dependency stdlib HTTP client for Paymos Merchant API v1."""

    def __init__(
        self,
        api_key: Optional[str] = None,
        api_secret: Optional[str] = None,
        *,
        base_url: str = API_BASE_URL,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        max_response_bytes: int = MAX_RESPONSE_BYTES,
        max_retries: int = DEFAULT_MAX_RETRIES,
        base_delay_seconds: float = DEFAULT_BASE_DELAY_SECONDS,
        max_retry_delay_seconds: float = MAX_RETRY_DELAY_SECONDS,
        allow_loopback_http: bool = False,
        clock: Optional[Callable[[], float]] = None,
        sleep: Optional[Callable[[float], None]] = None,
        ssl_context: Optional[ssl.SSLContext] = None,
    ) -> None:
        if (api_key is None) != (api_secret is None):
            raise PaymosConfigurationError(
                "Both api_key and api_secret must be provided together (or omit both for unsigned /v1/time calls)."
            )

        if api_key is not None and api_secret is not None:
            clean_key, clean_secret, key_type, env = validate_api_key_secret_pair(
                api_key, api_secret
            )
            self._api_key: Optional[str] = clean_key
            self._api_secret: Optional[str] = clean_secret
            self._key_type: Optional[str] = key_type
            self._environment: Optional[str] = env
        else:
            self._api_key = None
            self._api_secret = None
            self._key_type = None
            self._environment = None

        if not isinstance(allow_loopback_http, bool):
            raise PaymosConfigurationError("allow_loopback_http must be a boolean.")
        self.allow_loopback_http = allow_loopback_http
        self.base_url = validate_base_url(base_url, allow_loopback_http=allow_loopback_http)
        self._origin = urlsplit(self.base_url)

        if (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or not math.isfinite(timeout_seconds)
            or timeout_seconds < MIN_TIMEOUT_SECONDS
            or timeout_seconds > MAX_TIMEOUT_SECONDS
        ):
            raise PaymosConfigurationError(
                f"timeout_seconds must be a finite number between {MIN_TIMEOUT_SECONDS} and {MAX_TIMEOUT_SECONDS}."
            )
        if (
            isinstance(max_response_bytes, bool)
            or not isinstance(max_response_bytes, int)
            or max_response_bytes <= 0
            or max_response_bytes > MAX_RESPONSE_BYTES
        ):
            raise PaymosConfigurationError(
                f"max_response_bytes must be an integer between 1 and {MAX_RESPONSE_BYTES} (4 MiB)."
            )
        if isinstance(max_retries, bool) or not isinstance(max_retries, int) or max_retries < 0:
            raise PaymosConfigurationError("max_retries must be a non-negative integer.")
        if (
            isinstance(base_delay_seconds, bool)
            or not isinstance(base_delay_seconds, (int, float))
            or not math.isfinite(base_delay_seconds)
            or base_delay_seconds < 0
        ):
            raise PaymosConfigurationError("base_delay_seconds must be a non-negative finite number.")
        if (
            isinstance(max_retry_delay_seconds, bool)
            or not isinstance(max_retry_delay_seconds, (int, float))
            or not math.isfinite(max_retry_delay_seconds)
            or max_retry_delay_seconds < 0
        ):
            raise PaymosConfigurationError(
                "max_retry_delay_seconds must be a non-negative finite number."
            )

        self._timeout_seconds = float(timeout_seconds)
        self._max_response_bytes = max_response_bytes
        self._max_retries = max_retries
        self._base_delay_seconds = float(base_delay_seconds)
        self._max_retry_delay_seconds = float(max_retry_delay_seconds)
        self._clock: Callable[[], float] = clock if clock is not None else time.time
        self._sleep: Callable[[float], None] = sleep if sleep is not None else time.sleep
        self._ssl_context = (
            validate_ssl_context(ssl_context) if ssl_context is not None else build_ssl_context()
        )

    @property
    def key_type(self) -> Optional[str]:
        return self._key_type

    @property
    def environment(self) -> Optional[str]:
        return self._environment

    @property
    def has_credentials(self) -> bool:
        return self._api_key is not None and self._api_secret is not None

    def _secrets(self) -> tuple[str, ...]:
        items: list[str] = []
        if self._api_secret:
            items.append(self._api_secret)
        if self._api_key:
            items.append(self._api_key)
        return tuple(items)

    def __repr__(self) -> str:
        masked = mask_api_key(self._api_key) if self._api_key else None
        return (
            f"PaymosClient(api_key={masked!r}, api_secret='[REDACTED]', "
            f"key_type={self._key_type!r}, environment={self._environment!r}, "
            f"base_url={self.base_url!r})"
        )

    def __str__(self) -> str:
        return repr(self)

    def _open_connection(self, deadline: float) -> http.client.HTTPConnection:
        host = self._origin.hostname or ""
        if self._origin.scheme == "https":
            return _DeadlineHTTPSConnection(
                host=host,
                port=self._origin.port or 443,
                deadline=deadline,
                context=self._ssl_context,
            )
        if self.allow_loopback_http and self._origin.scheme == "http" and host in _LOOPBACK_HOSTS:
            return _DeadlineHTTPConnection(
                host=host,
                port=self._origin.port or 80,
                deadline=deadline,
            )
        raise PaymosConfigurationError(
            f"Refusing non-canonical connection target outside {API_BASE_URL}."
        )

    def _verify_payment_url_in_invoice(self, invoice: Any) -> None:
        if isinstance(invoice, Mapping) and invoice.get("payment_url") is not None:
            try:
                validate_hosted_checkout_url(invoice["payment_url"])
            except ValueError as exc:
                raise PaymosResponseError(
                    "Paymos API returned a payment_url outside the allowed Hosted Checkout allowlist "
                    "(https://checkout.paymos.io/invoice/{id} or https://pay.paymos.io/i/{id}).",
                    secrets=self._secrets(),
                ) from exc

    def request(
        self,
        method: str,
        path: str,
        *,
        query: Optional[Union[Mapping[str, Any], str]] = None,
        payload: Optional[Mapping[str, Any]] = None,
        authenticated: bool = True,
    ) -> Any:
        """Execute a signed (or unsigned) HTTP request against the locked Paymos origin."""
        if not isinstance(method, str) or not _ASCII_METHOD_RE.fullmatch(method):
            raise PaymosConfigurationError(
                "HTTP method must be a non-empty ASCII alphabetic token."
            )
        upper_method = method.upper()
        secrets = self._secrets()

        try:
            clean_path = validate_request_path(path)
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc), secrets=secrets) from None

        validate_route_authorization(
            clean_path,
            key_type=self._key_type,
            environment=self._environment,
            authenticated=authenticated,
        )

        if authenticated and (self._api_key is None or self._api_secret is None):
            raise PaymosConfigurationError(
                "Paymos API credentials (api_key and api_secret) must be configured before calling signed endpoints."
            )

        try:
            query_str = normalize_signing_query(query)
        except (TypeError, ValueError) as exc:
            raise PaymosConfigurationError(str(exc), secrets=secrets) from None

        body_bytes: Optional[bytes] = None
        if payload is not None:
            if not isinstance(payload, Mapping):
                raise PaymosConfigurationError(
                    "Request payload must be a JSON object mapping or None."
                )
            try:
                body_text = json.dumps(
                    payload,
                    separators=(",", ":"),
                    ensure_ascii=False,
                    allow_nan=False,
                )
                body_bytes = body_text.encode("utf-8")
            except (TypeError, ValueError) as exc:
                raise PaymosConfigurationError(
                    f"Request payload could not be serialized to strict JSON: {exc}",
                    secrets=secrets,
                ) from None

        target_path = f"{clean_path}{query_str}"
        can_retry_transport = _is_safe_method(upper_method)
        # Single monotonic wall-clock deadline shared across ALL attempts & retries.
        overall_deadline = time.monotonic() + self._timeout_seconds

        for attempt in range(self._max_retries + 1):
            if time.monotonic() >= overall_deadline:
                raise PaymosTimeoutError(
                    f"Paymos request timed out after {self._timeout_seconds:g}s.",
                    secrets=secrets,
                )

            headers: dict[str, str] = {
                "Accept": "application/json",
                "Accept-Encoding": "identity",
                "User-Agent": USER_AGENT,
                "Connection": "close",
            }
            if authenticated:
                assert self._api_key is not None and self._api_secret is not None
                timestamp = int(self._clock())
                signed = sign_request(
                    api_key=self._api_key,
                    api_secret=self._api_secret,
                    timestamp=timestamp,
                    method=upper_method,
                    path=clean_path,
                    query=query_str,
                    body=body_bytes if body_bytes is not None else b"",
                )
                headers["Authorization"] = signed.authorization
                headers[REQUEST_TIMESTAMP_HEADER] = signed.timestamp

            if body_bytes is not None:
                headers["Content-Type"] = "application/json"

            conn: Optional[http.client.HTTPConnection] = None
            resp: Optional[http.client.HTTPResponse] = None
            status_code = 0
            resp_headers: dict[str, str] = {}
            raw_bytes = b""
            will_retry_delay: Optional[float] = None

            try:
                conn = self._open_connection(overall_deadline)
                conn.request(upper_method, target_path, body=body_bytes, headers=headers)
                resp = conn.getresponse()
                status_code = int(resp.status)
                resp_headers = {str(k): str(v) for k, v in resp.getheaders()}
                if 300 <= status_code < 400:
                    raise PaymosRedirectError(status_code, secrets=secrets)

                if _should_retry_status(upper_method, status_code) and attempt < self._max_retries:
                    retry_after = parse_retry_after_seconds(
                        resp_headers,
                        now=self._clock(),
                        max_delay_seconds=self._max_retry_delay_seconds,
                    )
                    backoff = _backoff_seconds(
                        self._base_delay_seconds, attempt + 1, self._max_retry_delay_seconds
                    )
                    delay = min(max(backoff, retry_after or 0.0), self._max_retry_delay_seconds)
                    remaining = overall_deadline - time.monotonic()
                    if remaining > 0.0 and delay < remaining:
                        will_retry_delay = delay
                        raw_bytes = b""
                    else:
                        # Retry would exceed overall wall-clock deadline: abort retry immediately.
                        if remaining > 0.0:
                            raw_bytes = _read_bounded_response(
                                resp,
                                resp_headers,
                                self._max_response_bytes,
                                overall_deadline,
                                secrets,
                            )
                        else:
                            raw_bytes = b""
                else:
                    raw_bytes = _read_bounded_response(
                        resp,
                        resp_headers,
                        self._max_response_bytes,
                        overall_deadline,
                        secrets,
                    )
            except (PaymosRedirectError, PaymosResponseTooLargeError, PaymosConfigurationError):
                raise
            except TimeoutError as exc:
                if can_retry_transport and attempt < self._max_retries:
                    delay = _backoff_seconds(
                        self._base_delay_seconds, attempt + 1, self._max_retry_delay_seconds
                    )
                    remaining = overall_deadline - time.monotonic()
                    if remaining > 0.0 and delay < remaining:
                        if delay > 0:
                            self._sleep(delay)
                        continue
                raise PaymosTimeoutError(
                    f"Paymos request timed out after {self._timeout_seconds:g}s: {redact_secrets(str(exc), secrets)}",
                    secrets=secrets,
                    cause=exc,
                ) from None
            except (OSError, http.client.HTTPException) as exc:
                if can_retry_transport and attempt < self._max_retries:
                    delay = _backoff_seconds(
                        self._base_delay_seconds, attempt + 1, self._max_retry_delay_seconds
                    )
                    remaining = overall_deadline - time.monotonic()
                    if remaining > 0.0 and delay < remaining:
                        if delay > 0:
                            self._sleep(delay)
                        continue
                raise PaymosError(
                    f"Paymos request failed: {redact_secrets(str(exc), secrets)}",
                    secrets=secrets,
                    cause=exc,
                ) from None
            finally:
                if resp is not None:
                    try:
                        resp.close()
                    except OSError:
                        pass
                if conn is not None:
                    try:
                        conn.close()
                    except OSError:
                        pass

            if will_retry_delay is not None:
                remaining = overall_deadline - time.monotonic()
                if remaining > 0.0 and will_retry_delay < remaining:
                    if will_retry_delay > 0:
                        self._sleep(will_retry_delay)
                    continue

            if not (200 <= status_code < 300):
                body_text_err = raw_bytes.decode("utf-8", errors="replace")
                raise PaymosApiError(
                    status_code,
                    body_text_err,
                    resp_headers,
                    secrets=secrets,
                )

            if not raw_bytes:
                return {}

            try:
                body_text_resp = raw_bytes.decode("utf-8", errors="strict")
            except UnicodeDecodeError:
                raise PaymosResponseError(
                    "Paymos API returned invalid UTF-8 in 2xx response.",
                    secrets=secrets,
                ) from None

            try:
                return json.loads(body_text_resp, parse_constant=reject_json_constant)
            except (json.JSONDecodeError, ValueError, RecursionError):
                raise PaymosResponseError(
                    "Paymos API returned invalid JSON.",
                    secrets=secrets,
                ) from None

        raise PaymosError("Paymos request exhausted retries.", secrets=secrets)

    # ------------------------------------------------------------------
    # Canonical Paymos Merchant API v1 operations
    # ------------------------------------------------------------------

    def get_server_time(self) -> dict[str, Any]:
        """``GET /v1/time`` — strictly unsigned server time endpoint."""
        result = self.request("GET", "/v1/time", authenticated=False)
        if not isinstance(result, dict):
            raise PaymosResponseError("Unexpected response format from GET /v1/time.")
        return result

    def create_invoice(
        self,
        *,
        project_id: str,
        amount: str,
        currency: str,
        external_order_id: str,
        network: Optional[str] = None,
        customer_fee_percent: Optional[int] = None,
        client_id: Optional[str] = None,
        products: Optional[Sequence[Mapping[str, Any]]] = None,
    ) -> dict[str, Any]:
        """``POST /v1/invoices`` — strict 8-field allowlist with ``payment_url`` allowlist check."""
        clean_project_id = _validate_non_empty_field(project_id, "project_id")
        if not isinstance(currency, str) or not is_supported_currency(currency.strip().upper()):
            raise PaymosConfigurationError(
                "Unsupported currency; expected one of Paymos's 45 ISO 4217 fiat codes, "
                "4 stablecoins (USDT, USDC, USD1, DAI), or gold-backed XAUT."
            )
        clean_currency = currency.strip().upper()
        try:
            clean_amount = validate_invoice_amount(
                amount.strip() if isinstance(amount, str) else amount, clean_currency
            )
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc)) from None

        clean_external_order_id = _validate_non_empty_field(
            external_order_id, "external_order_id", max_len=128
        )
        if clean_external_order_id.lower().startswith("wgt_") or contains_secret_material(
            clean_external_order_id
        ):
            raise PaymosConfigurationError(
                "external_order_id must never use the reserved 'wgt_' prefix or contain Paymos credentials."
            )

        # Strict 8-field allowlist ONLY.
        payload: dict[str, Any] = {
            "project_id": clean_project_id,
            "amount": clean_amount,
            "currency": clean_currency,
            "external_order_id": clean_external_order_id,
        }

        if network is not None:
            if not isinstance(network, str) or not is_deposit_network(network.strip().upper()):
                raise PaymosConfigurationError(
                    "Unsupported deposit network; expected one of Paymos's 13 mainnet deposit networks."
                )
            if not is_crypto_currency(clean_currency):
                raise PaymosConfigurationError(
                    "network may only be specified for crypto-denominated invoices (USDT, USDC, USD1, DAI, XAUT)."
                )
            payload["network"] = network.strip().upper()

        if customer_fee_percent is not None:
            if (
                isinstance(customer_fee_percent, bool)
                or not isinstance(customer_fee_percent, int)
                or customer_fee_percent < 0
                or customer_fee_percent > 100
            ):
                raise PaymosConfigurationError(
                    "customer_fee_percent must be an integer between 0 and 100."
                )
            payload["customer_fee_percent"] = customer_fee_percent

        if client_id is not None:
            payload["client_id"] = _validate_non_empty_field(client_id, "client_id", max_len=200)

        if products is not None:
            if isinstance(products, (str, bytes, bytearray)) or not isinstance(products, Sequence):
                raise PaymosConfigurationError("products must be a sequence of product mappings.")
            if len(products) < 1 or len(products) > 50:
                raise PaymosConfigurationError("products must contain between 1 and 50 items.")
            payload["products"] = [_normalize_invoice_product(item) for item in products]

        result = self.request("POST", "/v1/invoices", payload=payload)
        if not isinstance(result, dict):
            raise PaymosResponseError("Unexpected response format from POST /v1/invoices.")
        self._verify_payment_url_in_invoice(result)
        return result

    def get_invoice(self, invoice_id: str) -> dict[str, Any]:
        """``GET /v1/invoices/{invoice_id}`` — fetch invoice and verify ``payment_url`` allowlist."""
        try:
            clean_id = validate_invoice_id(invoice_id)
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc)) from None
        result = self.request("GET", f"/v1/invoices/{encode_path_segment(clean_id, 'invoice_id')}")
        if not isinstance(result, dict):
            raise PaymosResponseError("Unexpected response format from GET /v1/invoices/{id}.")
        self._verify_payment_url_in_invoice(result)
        return result

    def list_invoices(
        self,
        *,
        project_id: Optional[str] = None,
        limit: Optional[int] = None,
        cursor: Optional[str] = None,
        status: Optional[Union[str, Sequence[str]]] = None,
        external_order_id: Optional[str] = None,
        created_from: Optional[int] = None,
        created_to: Optional[int] = None,
    ) -> dict[str, Any]:
        """``GET /v1/invoices`` — list invoices with canonical RFC 3986 sorted query parameters."""
        params: dict[str, Any] = {}
        if project_id is not None:
            params["project_id"] = _validate_non_empty_field(project_id, "project_id")
        if limit is not None:
            if (
                isinstance(limit, bool)
                or not isinstance(limit, int)
                or limit < MIN_PAGE_LIMIT
                or limit > MAX_PAGE_LIMIT
            ):
                raise PaymosConfigurationError(
                    f"limit must be an integer between {MIN_PAGE_LIMIT} and {MAX_PAGE_LIMIT}."
                )
            params["limit"] = limit
        if cursor is not None:
            params["cursor"] = _validate_non_empty_field(cursor, "cursor")
        if status is not None:
            if isinstance(status, str):
                if not is_invoice_status(status):
                    raise PaymosConfigurationError(
                        "Invalid invoice status; expected one of the 9 canonical InvoiceStatus values."
                    )
                params["status"] = status
            elif isinstance(status, Sequence) and not isinstance(status, (bytes, bytearray)):
                if not status:
                    raise PaymosConfigurationError("status sequence cannot be empty.")
                validated_statuses: list[str] = []
                for item in status:
                    if not is_invoice_status(item):
                        raise PaymosConfigurationError(
                            "Invalid invoice status in sequence; expected canonical InvoiceStatus values."
                        )
                    validated_statuses.append(item)
                params["status"] = validated_statuses
            else:
                raise PaymosConfigurationError("status must be a string or sequence of strings.")
        if external_order_id is not None:
            params["external_order_id"] = _validate_non_empty_field(
                external_order_id, "external_order_id", max_len=128
            )
        if created_from is not None:
            if (
                isinstance(created_from, bool)
                or not isinstance(created_from, int)
                or created_from <= 0
                or created_from > MAX_UNIX_TIMESTAMP
            ):
                raise PaymosConfigurationError("created_from must be a positive Unix timestamp.")
            params["created_from"] = created_from
        if created_to is not None:
            if (
                isinstance(created_to, bool)
                or not isinstance(created_to, int)
                or created_to <= 0
                or created_to > MAX_UNIX_TIMESTAMP
            ):
                raise PaymosConfigurationError("created_to must be a positive Unix timestamp.")
            params["created_to"] = created_to

        query = canonicalize_query(params)
        result = self.request("GET", "/v1/invoices", query=query)
        if not isinstance(result, dict):
            raise PaymosResponseError("Unexpected response format from GET /v1/invoices.")
        items = result.get("items")
        if isinstance(items, list):
            for item in items:
                self._verify_payment_url_in_invoice(item)
        return result

    def cancel_invoice(self, invoice_id: str, reason: str) -> dict[str, Any]:
        """``POST /v1/invoices/{invoice_id}/cancel`` — requires ``reason`` (1..500 chars)."""
        try:
            clean_id = validate_invoice_id(invoice_id)
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc)) from None
        clean_reason = _validate_non_empty_field(reason, "reason", max_len=500)
        result = self.request(
            "POST",
            f"/v1/invoices/{encode_path_segment(clean_id, 'invoice_id')}/cancel",
            payload={"reason": clean_reason},
        )
        if not isinstance(result, dict):
            raise PaymosResponseError("Unexpected response format from POST /v1/invoices/{id}/cancel.")
        self._verify_payment_url_in_invoice(result)
        return result

    def create_payment_channel(self, *, project_id: str, external_id: str) -> dict[str, Any]:
        """``POST /v1/payment-channels`` — ONLY ``project_id`` and ``external_id`` (NO ``network``)."""
        clean_project_id = _validate_non_empty_field(project_id, "project_id")
        clean_external_id = _validate_non_empty_field(external_id, "external_id", max_len=128)
        result = self.request(
            "POST",
            "/v1/payment-channels",
            payload={
                "project_id": clean_project_id,
                "external_id": clean_external_id,
            },
        )
        if not isinstance(result, dict):
            raise PaymosResponseError("Unexpected response format from POST /v1/payment-channels.")
        return result

    def get_balances(self) -> list[dict[str, Any]]:
        """``GET /v1/balances`` — requires payout key (``rk_*``); returns list of balance dicts."""
        result = self.request("GET", "/v1/balances")
        if not isinstance(result, list) or not all(isinstance(item, dict) for item in result):
            raise PaymosResponseError(
                "Unexpected response format from GET /v1/balances (expected JSON array of balance objects)."
            )
        return result

    def create_withdrawal(
        self,
        *,
        destination_address: str,
        network: str,
        currency: str,
        amount: str,
        external_order_id: str,
    ) -> dict[str, Any]:
        """``POST /v1/withdrawals`` — requires ``rk_*``, 11 withdrawal networks, full token decimals."""
        clean_destination = _validate_non_empty_field(destination_address, "destination_address")
        if not isinstance(network, str) or not is_withdrawal_network(network.strip().upper()):
            raise PaymosConfigurationError(
                "Unsupported withdrawal network; expected one of the 11 withdrawal networks "
                "(NEAR and SUI are deposit-only)."
            )
        clean_network = network.strip().upper()

        if not isinstance(currency, str) or not is_crypto_currency(currency.strip().upper()):
            raise PaymosConfigurationError(
                "Unsupported withdrawal currency; expected one of the 4 stablecoins "
                "(USDT, USDC, USD1, DAI) or gold-backed XAUT."
            )
        clean_currency = currency.strip().upper()

        try:
            clean_amount = validate_withdrawal_amount(
                amount.strip() if isinstance(amount, str) else amount, clean_currency
            )
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc)) from None

        clean_external_order_id = _validate_non_empty_field(
            external_order_id, "external_order_id", max_len=200
        )

        result = self.request(
            "POST",
            "/v1/withdrawals",
            payload={
                "destination_address": clean_destination,
                "network": clean_network,
                "currency": clean_currency,
                "amount": clean_amount,
                "external_order_id": clean_external_order_id,
            },
        )
        if not isinstance(result, dict):
            raise PaymosResponseError("Unexpected response format from POST /v1/withdrawals.")
        return result

    def create_refund(
        self,
        *,
        invoice_id: str,
        mode: str,
        external_order_id: str,
    ) -> dict[str, Any]:
        """``POST /v1/refunds`` — requires ``pk_*`` and ``inv_*`` prefix; server calculates amount/destination."""
        try:
            clean_invoice_id = validate_refund_invoice_id(invoice_id)
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc)) from None
        if not isinstance(mode, str) or mode not in REFUND_MODES:
            raise PaymosConfigurationError(
                "Refund mode must be 'full' or 'overpayment'."
            )
        clean_external_order_id = _validate_non_empty_field(
            external_order_id, "external_order_id", max_len=128
        )
        result = self.request(
            "POST",
            "/v1/refunds",
            payload={
                "invoice_id": clean_invoice_id,
                "mode": mode,
                "external_order_id": clean_external_order_id,
            },
        )
        if not isinstance(result, dict):
            raise PaymosResponseError("Unexpected response format from POST /v1/refunds.")
        return result

    def simulate_sandbox_payment(
        self,
        invoice_id: str,
        stage: str = "paid",
    ) -> dict[str, Any]:
        """``POST /v1/sandbox/invoices/{invoice_id}/simulate-payment`` — requires ``pk_test_*``."""
        try:
            clean_id = validate_invoice_id(invoice_id)
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc)) from None
        if not isinstance(stage, str) or stage not in SANDBOX_PAYMENT_STAGES:
            raise PaymosConfigurationError(
                "Simulation stage must be one of: paid, overpaid, underpay, cancel, paid_late."
            )
        result = self.request(
            "POST",
            f"/v1/sandbox/invoices/{encode_path_segment(clean_id, 'invoice_id')}/simulate-payment",
            payload={"stage": stage},
        )
        if not isinstance(result, dict):
            raise PaymosResponseError(
                "Unexpected response format from POST /v1/sandbox/invoices/{id}/simulate-payment."
            )
        self._verify_payment_url_in_invoice(result)
        return result
