"""Strict HTTP/1.1 request handler, 44 /api/v1/* routes, POST-SSE streams, and jailed static assets."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import html
import re
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler
from typing import Any, Dict, List, Optional, Tuple

from harness.canonical import canonical_json_bytes, domain_digest, strict_json_loads, utc_now
from harness.config import STUDIO_DIR
from harness.contracts import (
    VALID_REQUESTED_MODES,
    generate_id,
    make_failure_envelope,
    make_success_envelope,
    require_bool,
    require_digest,
    require_enum,
    require_exact_keys,
    require_id,
    require_int,
    require_object,
    require_slug,
    require_string,
)
from harness.errors import HarnessError
from harness.filesystem import read_jailed_bytes
from harness.perimeter import (
    MAX_AGGREGATE_HEADER_BYTES,
    MAX_HEADER_COUNT,
    MAX_KEEPALIVE_REQUESTS,
    MAX_POLICY_PUT_BODY,
    MAX_STANDARD_JSON_BODY,
    MAX_URI_BYTES,
    SECURITY_HEADERS,
    SOCKET_TIMEOUT_S,
    format_set_cookie_header,
    get_singleton_header,
    parse_allowlisted_query,
    parse_bounded_headers,
    parse_session_cookie,
    session_cookie_name,
    validate_framing,
    validate_host,
    validate_mutation_nonce,
    validate_origin_and_fetch_metadata,
    validate_request_target,
)
from harness.scrub import sanitize_log_field, scrub_value, verify_serialized_clean
from harness.streams import SSEStreamWriter


# Fixed allowlist of Studio static assets served via dir_fd + O_NOFOLLOW (Section 6.10)
STATIC_ASSET_MAP: Dict[str, Tuple[Tuple[str, ...], str]] = {
    "/styles/theme.css": (("styles", "theme.css"), "text/css; charset=utf-8"),
    "/styles/layout.css": (("styles", "layout.css"), "text/css; charset=utf-8"),
    "/styles/components.css": (("styles", "components.css"), "text/css; charset=utf-8"),
    "/js/app.js": (("js", "app.js"), "text/javascript; charset=utf-8"),
    "/js/api.js": (("js", "api.js"), "text/javascript; charset=utf-8"),
    "/js/state.js": (("js", "state.js"), "text/javascript; charset=utf-8"),
    "/js/palette.js": (("js", "palette.js"), "text/javascript; charset=utf-8"),
    "/js/svg_charts.js": (("js", "svg_charts.js"), "text/javascript; charset=utf-8"),
    "/js/views/arena.js": (("js", "views", "arena.js"), "text/javascript; charset=utf-8"),
    "/js/views/workbench.js": (("js", "views", "workbench.js"), "text/javascript; charset=utf-8"),
    "/js/views/pipelines.js": (("js", "views", "pipelines.js"), "text/javascript; charset=utf-8"),
    "/js/views/qchem.js": (("js", "views", "qchem.js"), "text/javascript; charset=utf-8"),
    "/js/views/proofs.js": (("js", "views", "proofs.js"), "text/javascript; charset=utf-8"),
    "/js/views/receipts.js": (("js", "views", "receipts.js"), "text/javascript; charset=utf-8"),
    "/js/views/settings.js": (("js", "views", "settings.js"), "text/javascript; charset=utf-8"),
}

_SESSION_ID_ROUTE_RE = re.compile(r"^/api/v1/sessions/([0-9a-f]{32})$")
_RUN_ID_ROUTE_RE = re.compile(r"^/api/v1/runs/([0-9a-f]{32})$")
_RUN_CANCEL_ROUTE_RE = re.compile(r"^/api/v1/runs/([0-9a-f]{32})/cancel$")
_PASSPORT_DL_ROUTE_RE = re.compile(r"^/api/v1/passport/([0-9a-f]{32})/download$")

_NONCE_PLACEHOLDER = "SERVER_GENERATED_VALUE"

_LARGE_BODY_ROUTES = frozenset(
    {
        ("PUT", "/api/v1/policy"),
        ("POST", "/api/v1/policy/lint"),
        ("POST", "/api/v1/policy/diff"),
    }
)


class StudioRequestHandler(BaseHTTPRequestHandler):
    """Hardened HTTP/1.1 handler implementing Sections 6.5-6.10, 7.7, and 11.2."""

    protocol_version = "HTTP/1.1"
    server_version = "MEKreflect-Studio"
    sys_version = ""

    def version_string(self) -> str:
        return "MEKreflect-Studio"

    def log_message(self, format: str, *args: Any) -> None:
        # Suppressed default stderr logger; structured sanitized logs emitted explicitly via _log_access.
        return

    def log_request(self, code: Any = "-", size: Any = "-") -> None:
        return

    def _log_access(self, request_id: str, method: str, route: str, status: int, elapsed_ms: float) -> None:
        safe_route = sanitize_log_field(route)
        safe_method = sanitize_log_field(method, max_len=16)
        # Write strictly structured access metadata to stderr without headers, cookies, queries, or nonces.
        if getattr(self.server, "verbose_logging", False):
            sys.stderr.write(
                f"{utc_now()} req={request_id} method={safe_method} route={safe_route} status={status} ms={elapsed_ms:.2f}\n"
            )
            sys.stderr.flush()

    def send_error(self, code: int, message: Optional[str] = None, explain: Optional[str] = None) -> None:
        """Override stdlib HTML send_error() to always return strict JSON with full security headers."""
        err_code = {
            400: "INVALID_REQUEST",
            403: "SAFETY_REJECTION",
            404: "NOT_FOUND",
            405: "METHOD_NOT_ALLOWED",
            408: "REQUEST_TIMEOUT",
            411: "LENGTH_REQUIRED",
            413: "BODY_TOO_LARGE",
            414: "URI_TOO_LONG",
            415: "UNSUPPORTED_MEDIA_TYPE",
            431: "HEADERS_TOO_LARGE",
            501: "METHOD_NOT_ALLOWED",
            503: "BUSY",
        }.get(code, "INTERNAL_ERROR")
        err = HarnessError(err_code, message or f"HTTP {code}", http_status=code)
        self._send_json_error(generate_id(), err, close_conn=True)

    def _send_security_headers(self) -> None:
        for hk, hv in SECURITY_HEADERS:
            self.send_header(hk, hv)

    def _send_json_bytes(
        self,
        status: int,
        payload_bytes: bytes,
        *,
        head_only: bool = False,
        extra_headers: Optional[List[Tuple[str, str]]] = None,
        close_conn: bool = False,
    ) -> None:
        if close_conn:
            self.close_connection = True
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload_bytes)))
        self.send_header("Connection", "close" if self.close_connection else "keep-alive")
        self._send_security_headers()
        if extra_headers:
            for k, v in extra_headers:
                self.send_header(k, v)
        self.end_headers()
        if not head_only:
            self.wfile.write(payload_bytes)
        self.wfile.flush()

    def _send_json_success(
        self,
        request_id: str,
        data: Any,
        *,
        mode: Optional[str] = None,
        evidence: Optional[Dict[str, Any]] = None,
        head_only: bool = False,
        status: int = 200,
    ) -> None:
        scrubbed_data = scrub_value(data)
        scrubbed_ev = scrub_value(evidence) if evidence is not None else None
        env = make_success_envelope(request_id, scrubbed_data, mode=mode, evidence=scrubbed_ev)
        raw = canonical_json_bytes(env) + b"\n"
        verify_serialized_clean(raw.decode("utf-8"))
        self._send_json_bytes(status, raw, head_only=head_only)

    def _send_json_error(
        self,
        request_id: str,
        err: HarnessError,
        *,
        head_only: bool = False,
        allow_header: Optional[str] = None,
        close_conn: bool = False,
    ) -> None:
        # P0-18: Enforce identical outbound scrubbing + serialized verification on ALL failure envelopes!
        try:
            env = make_failure_envelope(request_id, err)
            raw = canonical_json_bytes(env) + b"\n"
            verify_serialized_clean(raw.decode("utf-8"))
        except Exception:
            fallback = HarnessError(err.code, "Request rejected; diagnostic detail sanitized.", retryable=err.retryable, http_status=err.http_status)
            env = {
                "api_version": "1",
                "request_id": request_id,
                "ok": False,
                "error": {
                    "code": fallback.code,
                    "message": fallback.message,
                    "retryable": bool(fallback.retryable),
                    "field": None,
                    "layer": None,
                },
                "evidence": None,
            }
            raw = canonical_json_bytes(env) + b"\n"
        extra: List[Tuple[str, str]] = []
        if allow_header:
            extra.append(("Allow", allow_header))
        self._send_json_bytes(err.http_status, raw, head_only=head_only, extra_headers=extra, close_conn=close_conn)

    def _send_bytes_response(
        self,
        status: int,
        content_type: str,
        body: bytes,
        *,
        head_only: bool = False,
        extra_headers: Optional[List[Tuple[str, str]]] = None,
        override_csp: Optional[str] = None,
    ) -> None:
        self.send_response(status)
        if status != 204:
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close" if self.close_connection else "keep-alive")
        for hk, hv in SECURITY_HEADERS:
            if override_csp is not None and hk == "Content-Security-Policy":
                self.send_header(hk, override_csp)
            else:
                self.send_header(hk, hv)
        if extra_headers:
            for k, v in extra_headers:
                self.send_header(k, v)
        self.end_headers()
        if not head_only and status != 204:
            self.wfile.write(body)
        self.wfile.flush()

    def _recv_incremental(self, max_bytes: int, deadline: float) -> bytes:
        """Perform ONE bounded socket recv recalculating remaining absolute monotonic deadline (P1-03)."""
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise HarnessError("REQUEST_TIMEOUT", "Request framing deadline exceeded.")
        self.connection.settimeout(min(SOCKET_TIMEOUT_S, rem))
        return self.connection.recv(max(1, min(16384, max_bytes)))

    def _read_bounded_line(self, max_len: int, deadline: float) -> bytes:
        buf = self._read_buf
        while True:
            nl = buf.find(b"\n")
            if nl >= 0:
                if nl + 1 > max_len:
                    del buf[: nl + 1]
                    raise HarnessError("URI_TOO_LONG", "HTTP line exceeded maximum bound.")
                line = bytes(buf[: nl + 1])
                del buf[: nl + 1]
                return line
            if len(buf) > max_len:
                raise HarnessError("URI_TOO_LONG", "HTTP line exceeded maximum bound.")
            chunk = self._recv_incremental(max_len + 1 - len(buf), deadline)
            if not chunk:
                if buf:
                    line = bytes(buf)
                    buf.clear()
                    return line
                return b""
            buf.extend(chunk)

    def _read_exact_body(self, length: int, deadline: float) -> bytes:
        if length == 0:
            return b""
        buf = self._read_buf
        chunks: List[bytes] = []
        if buf:
            take = min(length, len(buf))
            chunks.append(bytes(buf[:take]))
            del buf[:take]
            remaining = length - take
        else:
            remaining = length
        while remaining > 0:
            try:
                chunk = self._recv_incremental(remaining, deadline)
            except (socket.timeout, TimeoutError) as exc:
                raise HarnessError("REQUEST_TIMEOUT", "Request body read deadline exceeded.") from exc
            if not chunk:
                raise HarnessError("INVALID_FRAMING", "Unexpected EOF while reading HTTP request body.")
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    def handle(self) -> None:
        """Process up to MAX_KEEPALIVE_REQUESTS HTTP/1.1 requests per connection."""
        self.close_connection = False
        self._read_buf = bytearray()
        req_count = 0
        while not self.close_connection and req_count < MAX_KEEPALIVE_REQUESTS:
            req_count += 1
            if req_count >= MAX_KEEPALIVE_REQUESTS:
                self.close_connection = True
            self._handle_single_http11_request()

    def _handle_single_http11_request(self) -> None:
        t0 = time.monotonic()
        req_id = generate_id()
        deadline = time.monotonic() + SOCKET_TIMEOUT_S
        method = "UNKNOWN"
        path = "/"
        self.requestline = ""
        self.request_version = "HTTP/1.1"
        self.command = ""

        try:
            # 1. Read request line with strict length limit BEFORE allocating anything large
            try:
                raw_req_line = self._read_bounded_line(MAX_URI_BYTES + 64, deadline)
            except HarnessError as err:
                self._send_json_error(req_id, err, close_conn=True)
                return
            except (socket.timeout, TimeoutError):
                # Idle keep-alive timeout closes cleanly
                self.close_connection = True
                return
            except OSError:
                self.close_connection = True
                return

            if not raw_req_line:
                self.close_connection = True
                return
            # Reset framing deadline once Request #N begins arriving on a keep-alive connection (SEC4-R2-04).
            deadline = time.monotonic() + SOCKET_TIMEOUT_S
            if not raw_req_line.endswith(b"\n"):
                self._send_json_error(
                    req_id,
                    HarnessError("URI_TOO_LONG", "Request line exceeded maximum target length."),
                    close_conn=True,
                )
                return

            req_line = raw_req_line.rstrip(b"\r\n")
            try:
                req_line_str = req_line.decode("ascii")
            except UnicodeDecodeError:
                self._send_json_error(
                    req_id,
                    HarnessError("INVALID_REQUEST", "Non-ASCII HTTP request line rejected."),
                    close_conn=True,
                )
                return

            parts = req_line_str.split(" ")
            if len(parts) != 3:
                self._send_json_error(
                    req_id,
                    HarnessError("INVALID_REQUEST", "Malformed HTTP/1.1 request line."),
                    close_conn=True,
                )
                return
            method, raw_target, version = parts
            if version != "HTTP/1.1":
                self._send_json_error(
                    req_id,
                    HarnessError("INVALID_REQUEST", "Only HTTP/1.1 requests are accepted."),
                    close_conn=True,
                )
                return

            # 2. Read headers with strict count and aggregate byte bounds
            raw_headers: List[bytes] = []
            agg_bytes = 0
            while True:
                try:
                    hline = self._read_bounded_line(MAX_AGGREGATE_HEADER_BYTES, deadline)
                except HarnessError as err:
                    if err.code == "REQUEST_TIMEOUT":
                        self._send_json_error(req_id, err, close_conn=True)
                    else:
                        self._send_json_error(
                            req_id,
                            HarnessError("HEADERS_TOO_LARGE", "HTTP header line exceeded aggregate limit."),
                            close_conn=True,
                        )
                    return
                except (socket.timeout, TimeoutError):
                    self._send_json_error(
                        req_id,
                        HarnessError("REQUEST_TIMEOUT", "Header read deadline exceeded."),
                        close_conn=True,
                    )
                    return
                if not hline:
                    self.close_connection = True
                    return
                if hline in (b"\r\n", b"\n"):
                    break
                agg_bytes += len(hline)
                if len(raw_headers) >= MAX_HEADER_COUNT or agg_bytes > MAX_AGGREGATE_HEADER_BYTES:
                    self._send_json_error(
                        req_id,
                        HarnessError("HEADERS_TOO_LARGE", "Header count or aggregate header bytes exceeded."),
                        close_conn=True,
                    )
                    return
                raw_headers.append(hline)

            headers = parse_bounded_headers(raw_headers)
            self.connection.settimeout(SOCKET_TIMEOUT_S)
            conn_tokens = [
                tok.strip().lower()
                for val in headers.get("connection", [])
                for tok in val.split(",")
                if tok.strip()
            ]
            if "close" in conn_tokens:
                self.close_connection = True

            # 3. Validate request target and Host
            body_drained = False
            path, query = validate_request_target(raw_target)
            actual_port = int(self.server.server_port)
            validated_host = validate_host(headers, actual_port)
            scheme = "https" if getattr(self.server, "use_tls", False) else "http"

            # 4. Reject unsupported HTTP methods immediately with 405 JSON + Allow + Connection: close
            allowed_methods = self._allowed_methods_for_path(path)
            safe_method = sanitize_log_field(method, max_len=24)
            if method not in ("GET", "HEAD", "POST", "PUT", "DELETE"):
                allow_str = ", ".join(allowed_methods) if allowed_methods else "GET, HEAD"
                self._send_json_error(
                    req_id,
                    HarnessError("METHOD_NOT_ALLOWED", f"Unsupported HTTP method '{safe_method}'."),
                    allow_header=allow_str,
                    close_conn=True,
                )
                return

            if allowed_methods is not None and method not in allowed_methods:
                self._send_json_error(
                    req_id,
                    HarnessError("METHOD_NOT_ALLOWED", f"Method '{safe_method}' not allowed for this route."),
                    allow_header=", ".join(allowed_methods),
                    close_conn=True,
                )
                return

            # 5. Strict HTTP/1.1 message framing validation (before reading body)
            max_body = MAX_POLICY_PUT_BODY if (method, path) in _LARGE_BODY_ROUTES else MAX_STANDARD_JSON_BODY
            content_length = validate_framing(method, headers, max_body)
            if content_length == 0:
                body_drained = True

            # 6. Validate Origin and Fetch Metadata
            is_api = path.startswith("/api/")
            validate_origin_and_fetch_metadata(
                method,
                headers,
                scheme=scheme,
                validated_host=validated_host,
                is_api_route=is_api,
            )

            # 7. Parse port-isolated session cookie (catching malformed Cookie -> 403)
            active_cookie_name = session_cookie_name(actual_port, use_tls=bool(self.server.use_tls))
            cookie_val = parse_session_cookie(headers, cookie_name=active_cookie_name)
            head_only = method == "HEAD"
            plane = self.server.app_state

            # 8. Dispatch browser shell & static routes
            if not is_api:
                self._dispatch_static(
                    path,
                    query,
                    cookie_val,
                    validated_host,
                    headers=headers,
                    cookie_name=active_cookie_name,
                    head_only=head_only,
                )
                self._log_access(req_id, method, path, 200, (time.monotonic() - t0) * 1000.0)
                return

            # 9. Lightweight /api/v1/health route (Sec 11.2)
            if path == "/api/v1/health" and method in ("GET", "HEAD"):
                parse_allowlisted_query(query, allowed_fields=())
                self._send_json_success(req_id, plane.get_health(), mode=None, head_only=head_only)
                return

            # 10. All other /api/v1/* routes require an active bound browser session cookie
            plane.validate_browser_session(cookie_val, validated_host)
            assert_cookie = str(cookie_val)

            # 11. Mutations require valid per-cookie derived 256-bit X-MEK-Nonce (CD-C4)
            if method in ("POST", "PUT", "DELETE"):
                validate_mutation_nonce(headers, plane.nonce_for_cookie(assert_cookie))

            # 12. Read and strictly decode JSON body for POST/PUT
            body_obj: Optional[Dict[str, Any]] = None
            if method in ("POST", "PUT"):
                raw_body = self._read_exact_body(content_length, deadline)
                body_drained = True
                self.connection.settimeout(SOCKET_TIMEOUT_S)
                parsed = strict_json_loads(raw_body)
                body_obj = require_object(parsed, "body")
                if isinstance(body_obj.get("request_id"), str):
                    req_id = require_id(body_obj["request_id"], "request_id")
            elif method == "DELETE":
                hdr_req_id = get_singleton_header(headers, "x-mek-request-id")
                if not hdr_req_id:
                    raise HarnessError("INVALID_FIELD", "DELETE requires X-MEK-Request-ID header.", field="X-MEK-Request-ID")
                req_id = require_id(hdr_req_id, "X-MEK-Request-ID")

            # 13. Dispatch API route
            self._dispatch_api(
                method=method,
                path=path,
                query=query,
                headers=headers,
                body=body_obj,
                cookie_id=assert_cookie,
                request_id=req_id,
                head_only=head_only,
            )
            self._log_access(req_id, method, path, 200, (time.monotonic() - t0) * 1000.0)

        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True
            return
        except HarnessError as err:
            # Always close keep-alive socket if body bytes were not drained OR on security/framing errors (R2-MKR-01).
            close_on_err = (not locals().get("body_drained", False)) or (
                err.code
                in (
                    "INVALID_REQUEST",
                    "INVALID_FRAMING",
                    "HEADERS_TOO_LARGE",
                    "URI_TOO_LONG",
                    "REQUEST_TIMEOUT",
                    "BODY_TOO_LARGE",
                    "LENGTH_REQUIRED",
                    "METHOD_NOT_ALLOWED",
                    "HOST_REJECTED",
                    "ORIGIN_REJECTED",
                    "SESSION_REJECTED",
                    "NONCE_REJECTED",
                    "UNSUPPORTED_MEDIA_TYPE",
                    "DUPLICATE_FIELD",
                )
            )
            try:
                self._send_json_error(req_id, err, head_only=(method == "HEAD"), close_conn=close_on_err)
            except (BrokenPipeError, ConnectionResetError, OSError):
                self.close_connection = True
                return
            self._log_access(req_id, method, path, err.http_status, (time.monotonic() - t0) * 1000.0)
        except Exception:
            try:
                self._send_json_error(
                    req_id,
                    HarnessError("INTERNAL_ERROR", "Internal loopback control plane failure."),
                    head_only=(method == "HEAD"),
                    close_conn=True,
                )
            except (BrokenPipeError, ConnectionResetError, OSError):
                self.close_connection = True
                return
            self._log_access(req_id, method, path, 500, (time.monotonic() - t0) * 1000.0)

    def _allowed_methods_for_path(self, path: str) -> Optional[List[str]]:
        if path in ("/", "/index.html", "/favicon.ico") or path in STATIC_ASSET_MAP:
            return ["GET", "HEAD"]
        if path in (
            "/api/v1/health",
            "/api/v1/bootstrap",
            "/api/v1/capabilities",
            "/api/v1/arena/cases",
            "/api/v1/bench/suites",
            "/api/v1/ledger",
            "/api/v1/receipts",
            "/api/v1/proofs",
            "/api/v1/pipelines/recipes",
            "/api/v1/hooks/status",
        ):
            return ["GET", "HEAD"]
        if path in ("/api/v1/policy", "/api/v1/settings"):
            return ["GET", "HEAD", "PUT"]
        if path == "/api/v1/sessions":
            return ["POST"]
        if _SESSION_ID_ROUTE_RE.match(path):
            return ["GET", "HEAD", "DELETE"]
        if _RUN_ID_ROUTE_RE.match(path) or _PASSPORT_DL_ROUTE_RE.match(path):
            return ["GET", "HEAD"]
        if _RUN_CANCEL_ROUTE_RE.match(path):
            return ["POST"]
        if path in (
            "/api/v1/doctor",
            "/api/v1/policy/lint",
            "/api/v1/policy/evaluate",
            "/api/v1/policy/diff",
            "/api/v1/arena/run",
            "/api/v1/arena/basis",
            "/api/v1/bench/run",
            "/api/v1/risk/eval",
            "/api/v1/risk/batch",
            "/api/v1/risk/monotonicity",
            "/api/v1/ledger/verify",
            "/api/v1/ledger/tamper",
            "/api/v1/receipts/verify",
            "/api/v1/receipts/attest",
            "/api/v1/proofs/inspect",
            "/api/v1/proofs/check",
            "/api/v1/pipelines/stream",
            "/api/v1/qchem/eval",
            "/api/v1/qchem/sweep/stream",
            "/api/v1/edgessm/run",
            "/api/v1/pqc/dudect",
            "/api/v1/native/check",
            "/api/v1/passport",
            "/api/v1/hooks/preview",
        ):
            return ["POST"]
        return None

    def _dispatch_static(
        self,
        path: str,
        query: str,
        cookie_val: Optional[str],
        validated_host: str,
        *,
        headers: Optional[Dict[str, List[str]]] = None,
        cookie_name: str = "mek_session",
        head_only: bool,
    ) -> None:
        plane = self.server.app_state

        if path == "/favicon.ico":
            parse_allowlisted_query(query, allowed_fields=())
            self._send_bytes_response(204, "image/x-icon", b"", head_only=head_only)
            return

        if path in ("/", "/index.html"):
            qparams = parse_allowlisted_query(query, allowed_fields=("token",) if plane.require_startup_token else ())
            raw_html, _ = read_jailed_bytes(STUDIO_DIR, ["index.html"], max_bytes=512 * 1024)
            text = raw_html.decode("utf-8", errors="strict")

            # Establish or preserve port-isolated browser session cookie bound to validated_host
            extra: List[Tuple[str, str]] = []
            try:
                plane.validate_browser_session(cookie_val, validated_host)
                active_cookie = str(cookie_val)
            except HarnessError:
                hdr_tok = get_singleton_header(headers or {}, "x-mek-startup-token")
                presented_tok = hdr_tok or qparams.get("token")
                plane.validate_startup_token(presented_tok)
                active_cookie = plane.register_browser_session(validated_host)
                extra.append(
                    (
                        "Set-Cookie",
                        format_set_cookie_header(
                            active_cookie,
                            use_tls=bool(self.server.use_tls),
                            cookie_name=cookie_name,
                        ),
                    )
                )

            per_cookie_nonce = plane.nonce_for_cookie(active_cookie)
            escaped_nonce = html.escape(per_cookie_nonce, quote=True)
            rendered = text.replace(_NONCE_PLACEHOLDER, escaped_nonce, 1).encode("utf-8")

            self._send_bytes_response(200, "text/html; charset=utf-8", rendered, head_only=head_only, extra_headers=extra)
            return

        parse_allowlisted_query(query, allowed_fields=())

        entry = STATIC_ASSET_MAP.get(path)
        if entry is None:
            raise HarnessError("NOT_FOUND", "Unknown static asset path.")
        rel_parts, mime = entry
        data, _ = read_jailed_bytes(STUDIO_DIR, rel_parts, max_bytes=1024 * 1024)
        self._send_bytes_response(200, mime, data, head_only=head_only)

    def _run_idempotent_mutation(
        self,
        *,
        plane: Any,
        method: str,
        path: str,
        cookie_id: str,
        request_id: str,
        body: Optional[Dict[str, Any]],
        fn: Any,
    ) -> None:
        """Enforce uniform request_id deduplication & conflict detection across all mutations (P0-03)."""
        norm_body = {k: v for k, v in (body or {}).items() if k != "request_id"}
        fingerprint = domain_digest(
            "mekreflect.mutation-request.v1",
            {
                "method": method,
                "path": path,
                "cookie_id": cookie_id,
                "body": norm_body,
            },
        )
        is_dup, stored = plane.idempotency_store.begin(request_id, fingerprint)
        if is_dup and stored is not None:
            if stored.get("status") == "UNKNOWN_EFFECT":
                raise HarnessError("UNKNOWN_EFFECT", "Previous attempt ended with unresolved external effect.", retryable=False)
            self._send_json_success(
                request_id,
                stored.get("data"),
                mode=stored.get("mode"),
                evidence=stored.get("evidence"),
                status=int(stored.get("status_code", 200)),
            )
            return
        try:
            data, mode_val, ev_val = fn()
            plane.idempotency_store.complete(
                request_id,
                fingerprint,
                data=data,
                mode=mode_val,
                evidence=ev_val,
            )
            self._send_json_success(request_id, data, mode=mode_val, evidence=ev_val)
        except HarnessError as err:
            plane.idempotency_store.abort_in_progress(request_id, fingerprint, err=err)
            raise
        except Exception:
            plane.idempotency_store.abort_in_progress(request_id, fingerprint, err=None)
            raise

    def _dispatch_api(
        self,
        *,
        method: str,
        path: str,
        query: str,
        headers: Dict[str, List[str]],
        body: Optional[Dict[str, Any]],
        cookie_id: str,
        request_id: str,
        head_only: bool,
    ) -> None:
        plane = self.server.app_state

        # == Bootstrap & Capabilities ==
        if path == "/api/v1/bootstrap":
            parse_allowlisted_query(query, allowed_fields=())
            self._send_json_success(request_id, plane.get_bootstrap(cookie_id), mode=None, head_only=head_only)
            return

        if path == "/api/v1/capabilities":
            parse_allowlisted_query(query, allowed_fields=())
            self._send_json_success(request_id, plane.get_capabilities_list(), mode=None, head_only=head_only)
            return

        if path == "/api/v1/doctor":
            b = require_exact_keys(body or {}, required=("request_id", "session_id", "refresh", "strict"), context="doctor")
            rep, ev, mode = plane.run_doctor_op(
                cookie_id,
                require_id(b["session_id"], "session_id"),
                refresh=require_bool(b["refresh"], "refresh"),
                strict=require_bool(b["strict"], "strict"),
            )
            self._send_json_success(request_id, rep, mode=mode, evidence=ev)
            return

        # == Sessions ==
        if path == "/api/v1/sessions" and method == "POST":
            b = require_exact_keys(body or {}, required=("request_id", "requested_mode", "purpose"), context="create_session")
            self._run_idempotent_mutation(
                plane=plane,
                method=method,
                path=path,
                cookie_id=cookie_id,
                request_id=request_id,
                body=b,
                fn=lambda: (
                    lambda sess: (sess, "PORTABLE" if sess["requested_mode"] == "portable" else None, None)
                )(
                    plane.create_session(
                        cookie_id=cookie_id,
                        requested_mode=b["requested_mode"],
                        purpose=b["purpose"],
                    )
                ),
            )
            return

        m_sess = _SESSION_ID_ROUTE_RE.match(path)
        if m_sess:
            sid = m_sess.group(1)
            parse_allowlisted_query(query, allowed_fields=())
            if method in ("GET", "HEAD"):
                sess = plane.get_session(cookie_id, sid)
                self._send_json_success(request_id, sess, head_only=head_only)
                return
            if method == "DELETE":
                hdr_sid = get_singleton_header(headers, "x-mek-session-id")
                if not hdr_sid or require_id(hdr_sid, "X-MEK-Session-ID") != sid:
                    raise HarnessError("INVALID_FIELD", "X-MEK-Session-ID must match target session.", field="X-MEK-Session-ID")
                self._run_idempotent_mutation(
                    plane=plane,
                    method=method,
                    path=path,
                    cookie_id=cookie_id,
                    request_id=request_id,
                    body={"session_id": sid},
                    fn=lambda: (plane.close_session(cookie_id, sid), None, None),
                )
                return

        # == Policy ==
        if path == "/api/v1/policy" and method in ("GET", "HEAD"):
            q = parse_allowlisted_query(query, allowed_fields=("session_id",), required_fields=("session_id",))
            snap = plane.get_policy_snapshot(cookie_id, q["session_id"])
            self._send_json_success(request_id, snap, mode="PORTABLE", head_only=head_only)
            return

        if path == "/api/v1/policy/lint":
            b = require_exact_keys(body or {}, required=("request_id", "session_id", "policy"), context="policy_lint")
            res = plane.lint_policy_op(cookie_id, require_id(b["session_id"], "session_id"), b["policy"])
            self._send_json_success(request_id, res, mode="PORTABLE")
            return

        if path == "/api/v1/policy" and method == "PUT":
            b = require_exact_keys(
                body or {},
                required=("request_id", "session_id", "base_revision", "expected_digest", "policy"),
                context="policy_update",
            )
            self._run_idempotent_mutation(
                plane=plane,
                method=method,
                path=path,
                cookie_id=cookie_id,
                request_id=request_id,
                body=b,
                fn=lambda: (
                    plane.update_policy_op(
                        cookie_id,
                        session_id=require_id(b["session_id"], "session_id"),
                        base_revision=require_int(b["base_revision"], "base_revision", min_val=1),
                        expected_digest=require_digest(b["expected_digest"], "expected_digest"),
                        policy_obj=b["policy"],
                    ),
                    "PORTABLE",
                    None,
                ),
            )
            return

        if path == "/api/v1/policy/evaluate":
            b = require_exact_keys(
                body or {},
                required=("request_id", "session_id", "policy_digest", "mode", "event"),
                context="policy_evaluate",
            )
            res, ev, resolved = plane.evaluate_policy_op(
                cookie_id,
                request_id=request_id,
                session_id=require_id(b["session_id"], "session_id"),
                expected_policy_digest=require_digest(b["policy_digest"], "policy_digest"),
                requested_mode=require_enum(b["mode"], VALID_REQUESTED_MODES, "mode"),
                event=require_object(b["event"], "event"),
            )
            self._send_json_success(request_id, res, mode=resolved, evidence=ev)
            return

        if path == "/api/v1/policy/diff":
            b = require_exact_keys(
                body or {},
                required=(
                    "request_id",
                    "session_id",
                    "ledger_id",
                    "baseline_policy_digest",
                    "draft_policy",
                    "replay_mode",
                    "start_seq",
                    "end_seq",
                ),
                context="policy_diff",
            )
            raw_bpd = b["baseline_policy_digest"]
            bpd = None if raw_bpd is None else require_digest(raw_bpd, "baseline_policy_digest")
            rep, ev = plane.diff_policy_op(
                cookie_id,
                session_id=require_id(b["session_id"], "session_id"),
                ledger_id=require_id(b["ledger_id"], "ledger_id"),
                baseline_policy_digest=bpd,
                draft_policy=require_object(b["draft_policy"], "draft_policy"),
                replay_mode=str(b["replay_mode"]),
                start_seq=require_int(b["start_seq"], "start_seq", min_val=1),
                end_seq=require_int(b["end_seq"], "end_seq", min_val=1),
            )
            self._send_json_success(request_id, rep, mode="PORTABLE", evidence=ev)
            return

        # == Arena ==
        if path == "/api/v1/arena/cases":
            q = parse_allowlisted_query(query, allowed_fields=("session_id",), required_fields=("session_id",))
            cases = plane.get_arena_cases_op(cookie_id, q["session_id"])
            self._send_json_success(request_id, cases, head_only=head_only)
            return

        if path == "/api/v1/arena/run":
            b = require_exact_keys(
                body or {},
                required=("request_id", "session_id", "mode", "case_ids", "hypotheses", "compare_production"),
                context="arena_run",
            )
            if not isinstance(b["case_ids"], list) or not isinstance(b["hypotheses"], list):
                raise HarnessError("INVALID_FIELD", "case_ids and hypotheses must be arrays.")
            self._run_idempotent_mutation(
                plane=plane,
                method=method,
                path=path,
                cookie_id=cookie_id,
                request_id=request_id,
                body=b,
                fn=lambda: (
                    lambda out: (out[0], out[2], out[1])
                )(
                    plane.run_arena_op(
                        cookie_id,
                        session_id=require_id(b["session_id"], "session_id"),
                        mode=require_enum(b["mode"], VALID_REQUESTED_MODES, "mode"),
                        case_ids=[require_slug(c, "case_ids") for c in b["case_ids"]],
                        hypotheses=[require_slug(h, "hypotheses") for h in b["hypotheses"]],
                        compare_production=require_bool(b["compare_production"], "compare_production"),
                    )
                ),
            )
            return

        if path == "/api/v1/arena/basis":
            b = require_exact_keys(body or {}, required=("request_id", "session_id", "arena_run_id"), context="arena_basis")
            rep, ev = plane.solve_basis_op(
                cookie_id,
                session_id=require_id(b["session_id"], "session_id"),
                arena_run_id=require_id(b["arena_run_id"], "arena_run_id"),
            )
            self._send_json_success(request_id, rep, evidence=ev)
            return

        # == Benchmarks & Risk ==
        if path == "/api/v1/bench/suites":
            parse_allowlisted_query(query, allowed_fields=())
            self._send_json_success(request_id, plane.list_bench_suites_op(), head_only=head_only)
            return

        if path == "/api/v1/bench/run":
            b = require_exact_keys(
                body or {},
                required=("request_id", "session_id", "suite", "repeat", "quick"),
                context="bench_run",
            )
            self._run_idempotent_mutation(
                plane=plane,
                method=method,
                path=path,
                cookie_id=cookie_id,
                request_id=request_id,
                body=b,
                fn=lambda: (
                    lambda out: (out[0], out[2], out[1])
                )(
                    plane.run_bench_op(
                        cookie_id,
                        session_id=require_id(b["session_id"], "session_id"),
                        suite=require_slug(b["suite"], "suite"),
                        repeat=require_int(b["repeat"], "repeat", min_val=1, max_val=30),
                        quick=require_bool(b["quick"], "quick"),
                    )
                ),
            )
            return

        if path == "/api/v1/risk/eval":
            b = require_exact_keys(body or {}, required=("request_id", "session_id", "mode", "model"), context="risk_eval")
            self._run_idempotent_mutation(
                plane=plane,
                method=method,
                path=path,
                cookie_id=cookie_id,
                request_id=request_id,
                body=b,
                fn=lambda: (
                    lambda out: (out[0], out[2], out[1])
                )(
                    plane.eval_risk_op(
                        cookie_id,
                        session_id=require_id(b["session_id"], "session_id"),
                        mode=require_enum(b["mode"], VALID_REQUESTED_MODES, "mode"),
                        model=b["model"],
                    )
                ),
            )
            return

        if path == "/api/v1/risk/batch":
            b = require_exact_keys(body or {}, required=("request_id", "session_id", "mode", "models"), context="risk_batch")
            self._run_idempotent_mutation(
                plane=plane,
                method=method,
                path=path,
                cookie_id=cookie_id,
                request_id=request_id,
                body=b,
                fn=lambda: (
                    lambda out: (out[0], out[2], out[1])
                )(
                    plane.eval_risk_batch_op(
                        cookie_id,
                        session_id=require_id(b["session_id"], "session_id"),
                        mode=require_enum(b["mode"], VALID_REQUESTED_MODES, "mode"),
                        models=b["models"],
                    )
                ),
            )
            return

        if path == "/api/v1/risk/monotonicity":
            b = require_exact_keys(
                body or {},
                required=("request_id", "session_id", "models", "direction"),
                context="risk_monotonicity",
            )
            res, ev = plane.check_monotonicity_op(
                cookie_id,
                session_id=require_id(b["session_id"], "session_id"),
                models=b["models"],
                direction=str(b["direction"]),
            )
            self._send_json_success(request_id, res, mode="PORTABLE", evidence=ev)
            return

        # == Ledger & Receipts ==
        if path == "/api/v1/ledger":
            q = parse_allowlisted_query(
                query,
                allowed_fields=("session_id", "ledger_id", "after_seq", "limit"),
                required_fields=("session_id", "ledger_id"),
            )
            after_seq = int(q["after_seq"]) if q.get("after_seq") else 0
            limit = int(q["limit"]) if q.get("limit") else 50
            if after_seq < 0 or not (1 <= limit <= 100):
                raise HarnessError("INVALID_FIELD", "Invalid after_seq or limit query parameter.")
            page = plane.get_ledger_op(
                cookie_id,
                session_id=q["session_id"],
                ledger_id=q["ledger_id"],
                after_seq=after_seq,
                limit=limit,
            )
            self._send_json_success(request_id, page, mode="PORTABLE", head_only=head_only)
            return

        if path == "/api/v1/ledger/verify":
            b = require_exact_keys(
                body or {},
                required=("request_id", "session_id", "ledger_id", "expected_head"),
                context="ledger_verify",
            )
            exp_head = None if b["expected_head"] is None else require_digest(b["expected_head"], "expected_head")
            ver, ev = plane.verify_ledger_op(
                cookie_id,
                session_id=require_id(b["session_id"], "session_id"),
                ledger_id=require_id(b["ledger_id"], "ledger_id"),
                expected_head=exp_head,
            )
            self._send_json_success(request_id, ver, mode="PORTABLE", evidence=ev)
            return

        if path == "/api/v1/ledger/tamper":
            b = require_exact_keys(body or {}, required=("request_id", "session_id", "ledger_id"), context="ledger_tamper")
            rep, ev = plane.tamper_ledger_op(
                cookie_id,
                session_id=require_id(b["session_id"], "session_id"),
                ledger_id=require_id(b["ledger_id"], "ledger_id"),
            )
            self._send_json_success(request_id, rep, mode="PORTABLE", evidence=ev)
            return

        if path == "/api/v1/receipts":
            q = parse_allowlisted_query(
                query,
                allowed_fields=("session_id", "cursor", "limit"),
                required_fields=("session_id",),
            )
            cursor = require_id(q["cursor"], "cursor") if q.get("cursor") else None
            limit = int(q["limit"]) if q.get("limit") else 50
            if not (1 <= limit <= 100):
                raise HarnessError("INVALID_FIELD", "limit must be in 1..100.", field="limit")
            page = plane.list_receipts_op(cookie_id, session_id=q["session_id"], cursor=cursor, limit=limit)
            self._send_json_success(request_id, page, head_only=head_only)
            return

        if path == "/api/v1/receipts/attest":
            b = require_exact_keys(body or {}, required=("request_id", "session_id", "ledger_id"), context="receipts_attest")
            self._run_idempotent_mutation(
                plane=plane,
                method=method,
                path=path,
                cookie_id=cookie_id,
                request_id=request_id,
                body=b,
                fn=lambda: (
                    lambda out: (out[0], out[2], out[1])
                )(
                    plane.attest_ledger_op(
                        cookie_id,
                        session_id=require_id(b["session_id"], "session_id"),
                        ledger_id=require_id(b["ledger_id"], "ledger_id"),
                    )
                ),
            )
            return

        if path == "/api/v1/receipts/verify":
            b = require_exact_keys(
                body or {},
                required=("request_id", "session_id", "receipt_id", "public_material_id", "expected_artifact_sha256"),
                context="receipts_verify",
            )
            res, ev, resolved = plane.verify_receipt_op(
                cookie_id,
                session_id=require_id(b["session_id"], "session_id"),
                receipt_id=require_id(b["receipt_id"], "receipt_id"),
                public_material_id=require_id(b["public_material_id"], "public_material_id"),
                expected_artifact_sha256=require_digest(b["expected_artifact_sha256"], "expected_artifact_sha256"),
            )
            self._send_json_success(request_id, res, mode=resolved, evidence=ev)
            return

        # == Proofs ==
        if path == "/api/v1/proofs":
            q = parse_allowlisted_query(query, allowed_fields=("session_id",), required_fields=("session_id",))
            inv, ev = plane.get_proofs_op(cookie_id, q["session_id"])
            mode = "LIVE" if inv["available_collections"] > 0 else "PORTABLE"
            self._send_json_success(request_id, inv, mode=mode, evidence=ev, head_only=head_only)
            return

        if path == "/api/v1/proofs/inspect":
            b = require_exact_keys(
                body or {},
                required=("request_id", "session_id", "project_id", "refresh"),
                context="proofs_inspect",
            )
            proj, ev = plane.inspect_proof_op(
                cookie_id,
                session_id=require_id(b["session_id"], "session_id"),
                project_id=require_id(b["project_id"], "project_id"),
                refresh=require_bool(b["refresh"], "refresh"),
            )
            self._send_json_success(request_id, proj, mode="LIVE", evidence=ev)
            return

        if path == "/api/v1/proofs/check":
            b = require_exact_keys(
                body or {},
                required=("request_id", "session_id", "project_id", "axioms", "checker"),
                context="proofs_check",
            )
            rep, ev = plane.check_proof_op(
                cookie_id,
                session_id=require_id(b["session_id"], "session_id"),
                project_id=require_id(b["project_id"], "project_id"),
                axioms=require_bool(b["axioms"], "axioms"),
                checker=require_bool(b["checker"], "checker"),
            )
            self._send_json_success(request_id, rep, mode="LIVE", evidence=ev)
            return

        # == Pipelines & Runs ==
        if path == "/api/v1/pipelines/recipes":
            parse_allowlisted_query(query, allowed_fields=())
            self._send_json_success(request_id, plane.list_recipes_op(), head_only=head_only)
            return

        if path == "/api/v1/pipelines/stream":
            b = require_exact_keys(
                body or {},
                required=("request_id", "session_id", "recipe_id", "recipe_digest", "mode", "policy_digest", "input_ids"),
                context="pipeline_stream",
            )
            if not isinstance(b["input_ids"], list):
                raise HarnessError("INVALID_FIELD", "input_ids must be an array.", field="input_ids")
            sid_arg = require_id(b["session_id"], "session_id")
            rid_arg = require_slug(b["recipe_id"], "recipe_id")
            rdig_arg = require_digest(b["recipe_digest"], "recipe_digest")
            mode_arg = require_enum(b["mode"], VALID_REQUESTED_MODES, "mode")
            pdig_arg = require_digest(b["policy_digest"], "policy_digest")
            in_ids_arg = [require_id(x, "input_ids") for x in b["input_ids"]]

            # P0-03: Enforce request_id deduplication and conflict rejection on pipeline dispatch!
            pipe_fp = domain_digest(
                "mekreflect.mutation-request.v1",
                {
                    "method": method,
                    "path": path,
                    "cookie_id": cookie_id,
                    "body": {
                        "session_id": sid_arg,
                        "recipe_id": rid_arg,
                        "recipe_digest": rdig_arg,
                        "mode": mode_arg,
                        "policy_digest": pdig_arg,
                        "input_ids": in_ids_arg,
                    },
                },
            )
            is_dup, stored = plane.idempotency_store.begin(request_id, pipe_fp)
            if is_dup and stored is not None:
                if stored.get("status") == "UNKNOWN_EFFECT":
                    raise HarnessError("UNKNOWN_EFFECT", "Previous pipeline request ended with unresolved external effect.", retryable=False)
                prev_data = stored.get("data") or {}
                prev_run_id = str(prev_data.get("run_id") or generate_id())
                if not self.server.sse_semaphore.acquire(blocking=False):
                    raise HarnessError("BUSY", "SSE concurrency capacity (8) reached.", retryable=True)
                self.close_connection = True
                cancel_ev = threading.Event()
                writer = SSEStreamWriter(self, request_id=request_id, run_id=prev_run_id, cancel_event=cancel_ev)
                try:
                    if writer.begin():
                        writer.emit(
                            "open",
                            {
                                "operation": str(prev_data.get("operation") or rid_arg),
                                "mode": str(prev_data.get("mode") or "PORTABLE"),
                                "total_steps": int(prev_data.get("total_steps", 0)),
                            },
                        )
                        writer.emit(
                            "complete",
                            {
                                "state": str(prev_data.get("state") or "COMMITTED"),
                                "result_digest": prev_data.get("result_digest"),
                                "artifact_ids": list(prev_data.get("artifact_ids") or []),
                                "evidence": stored.get("evidence"),
                            },
                        )
                finally:
                    writer.close()
                    self.server.sse_semaphore.release()
                return

            if not self.server.sse_semaphore.acquire(blocking=False):
                plane.idempotency_store.abort_in_progress(request_id, pipe_fp)
                raise HarnessError("BUSY", "SSE concurrency capacity (8) reached.", retryable=True)
            run_id = generate_id()
            cancel_ev = threading.Event()
            writer = SSEStreamWriter(self, request_id=request_id, run_id=run_id, cancel_event=cancel_ev)

            idem_settled = False

            def _on_pipe_completed(run_rec: Dict[str, Any], final_ev: Dict[str, Any]) -> None:
                nonlocal idem_settled
                plane.idempotency_store.complete(
                    request_id,
                    pipe_fp,
                    data={
                        "run_id": run_rec["run_id"],
                        "operation": run_rec["operation"],
                        "mode": run_rec["mode"],
                        "state": run_rec["state"],
                        "total_steps": run_rec["total_steps"],
                        "result_digest": run_rec["result_digest"],
                        "artifact_ids": run_rec["artifact_ids"],
                    },
                    mode=run_rec["mode"],
                    evidence=final_ev,
                )
                idem_settled = True

            try:
                plane.stream_pipeline_op(
                    cookie_id,
                    session_id=sid_arg,
                    recipe_id=rid_arg,
                    recipe_digest=rdig_arg,
                    mode=mode_arg,
                    policy_digest_arg=pdig_arg,
                    input_ids=in_ids_arg,
                    writer=writer,
                    run_id=run_id,
                    cancel_event=cancel_ev,
                    on_completed=_on_pipe_completed,
                )
                if writer._headers_sent:
                    self.close_connection = True
            except HarnessError as err:
                plane.idempotency_store.abort_in_progress(request_id, pipe_fp, err=err)
                idem_settled = True
                if writer._headers_sent:
                    self.close_connection = True
                    return
                raise
            except Exception:
                plane.idempotency_store.abort_in_progress(request_id, pipe_fp, err=None)
                idem_settled = True
                if writer._headers_sent:
                    self.close_connection = True
                    return
                raise
            finally:
                if not idem_settled:
                    plane.idempotency_store.abort_in_progress(request_id, pipe_fp, err=None)
                writer.close()
                self.server.sse_semaphore.release()
            return

        m_run = _RUN_ID_ROUTE_RE.match(path)
        if m_run:
            parse_allowlisted_query(query, allowed_fields=())
            run_rec = plane.get_run_op(cookie_id, m_run.group(1))
            self._send_json_success(
                request_id,
                run_rec,
                mode=run_rec.get("mode"),
                evidence=run_rec.get("evidence"),
                head_only=head_only,
            )
            return

        m_cancel = _RUN_CANCEL_ROUTE_RE.match(path)
        if m_cancel:
            b = require_exact_keys(body or {}, required=("request_id", "session_id"), context="cancel_run")
            res = plane.cancel_run_op(
                cookie_id,
                session_id=require_id(b["session_id"], "session_id"),
                run_id=m_cancel.group(1),
            )
            self._send_json_success(request_id, res)
            return

        # == Native Experiments ==
        if path == "/api/v1/qchem/eval":
            b = require_exact_keys(body or {}, required=("request_id", "session_id", "operation", "value"), context="qchem_eval")
            res, ev = plane.qchem_eval_op(
                cookie_id,
                session_id=require_id(b["session_id"], "session_id"),
                operation=require_slug(b["operation"], "operation"),
                value=require_string(b["value"], "value", min_len=1, max_bytes=256),
            )
            self._send_json_success(request_id, res, mode="LIVE", evidence=ev)
            return

        if path == "/api/v1/qchem/sweep/stream":
            b = require_exact_keys(
                body or {},
                required=("request_id", "session_id", "molecule", "start", "stop", "points"),
                context="qchem_sweep",
            )
            if not self.server.sse_semaphore.acquire(blocking=False):
                raise HarnessError("BUSY", "SSE concurrency capacity (8) reached.", retryable=True)
            self.close_connection = True
            run_id = generate_id()
            cancel_ev = threading.Event()
            writer = SSEStreamWriter(self, request_id=request_id, run_id=run_id, cancel_event=cancel_ev)
            try:
                plane.stream_qchem_sweep_op(
                    cookie_id,
                    session_id=require_id(b["session_id"], "session_id"),
                    molecule=require_slug(b["molecule"], "molecule"),
                    start=require_string(b["start"], "start", min_len=1, max_bytes=64),
                    stop=require_string(b["stop"], "stop", min_len=1, max_bytes=64),
                    points=require_int(b["points"], "points", min_val=2, max_val=128),
                    writer=writer,
                    run_id=run_id,
                    cancel_event=cancel_ev,
                )
            finally:
                writer.close()
                self.server.sse_semaphore.release()
            return

        if path == "/api/v1/edgessm/run":
            b = require_exact_keys(
                body or {},
                required=("request_id", "session_id", "operation", "model", "quantization", "seq_len"),
                context="edgessm_run",
            )
            seq_len = None if b["seq_len"] is None else require_int(b["seq_len"], "seq_len", min_val=1, max_val=1048576)
            res, ev = plane.edgessm_run_op(
                cookie_id,
                session_id=require_id(b["session_id"], "session_id"),
                operation=require_slug(b["operation"], "operation"),
                model=None if b["model"] is None else require_slug(b["model"], "model"),
                quantization=None if b["quantization"] is None else require_slug(b["quantization"], "quantization"),
                seq_len=seq_len,
            )
            self._send_json_success(request_id, res, mode="LIVE", evidence=ev)
            return

        if path == "/api/v1/pqc/dudect":
            b = require_exact_keys(body or {}, required=("request_id", "session_id", "quick"), context="pqc_dudect")
            if b["quick"] is not True:
                raise HarnessError("INVALID_FIELD", "quick must be true for loopback timing endpoint.", field="quick")
            res, ev = plane.pqc_dudect_op(cookie_id, session_id=require_id(b["session_id"], "session_id"))
            self._send_json_success(request_id, res, mode="LIVE", evidence=ev)
            return

        if path == "/api/v1/native/check":
            b = require_exact_keys(
                body or {},
                required=("request_id", "session_id", "operation", "input_hex"),
                context="native_check",
            )
            in_hex = None if b["input_hex"] is None else require_string(b["input_hex"], "input_hex", max_bytes=8192)
            res, ev = plane.native_check_op(
                cookie_id,
                session_id=require_id(b["session_id"], "session_id"),
                operation=require_slug(b["operation"], "operation"),
                input_hex=in_hex,
            )
            self._send_json_success(request_id, res, mode="LIVE", evidence=ev)
            return

        # == Passport, Settings, Hooks ==
        if path == "/api/v1/passport":
            b = require_exact_keys(body or {}, required=("request_id", "session_id", "run_id", "format"), context="passport")
            self._run_idempotent_mutation(
                plane=plane,
                method=method,
                path=path,
                cookie_id=cookie_id,
                request_id=request_id,
                body=b,
                fn=lambda: (
                    lambda out: (out[0], None, out[1])
                )(
                    plane.create_passport_op(
                        cookie_id,
                        session_id=require_id(b["session_id"], "session_id"),
                        run_id=require_id(b["run_id"], "run_id"),
                        fmt=require_enum(b["format"], ("html", "json", "bundle"), "format"),
                    )
                ),
            )
            return

        m_pass = _PASSPORT_DL_ROUTE_RE.match(path)
        if m_pass:
            parse_allowlisted_query(query, allowed_fields=())
            raw, ctype, fname = plane.download_passport_op(cookie_id, m_pass.group(1))
            self._send_bytes_response(
                200,
                ctype,
                raw,
                head_only=head_only,
                extra_headers=[("Content-Disposition", f'attachment; filename="{fname}"')],
                override_csp="sandbox; default-src 'none'; script-src 'none'; object-src 'none'; frame-ancestors 'none'",
            )
            return

        if path == "/api/v1/settings" and method in ("GET", "HEAD"):
            parse_allowlisted_query(query, allowed_fields=())
            self._send_json_success(request_id, plane.get_settings_op(), head_only=head_only)
            return

        if path == "/api/v1/settings" and method == "PUT":
            b = require_exact_keys(
                body or {},
                required=("request_id", "session_id", "base_revision", "theme", "depth", "requested_mode", "reduced_motion"),
                context="settings_update",
            )
            self._run_idempotent_mutation(
                plane=plane,
                method=method,
                path=path,
                cookie_id=cookie_id,
                request_id=request_id,
                body=b,
                fn=lambda: (
                    plane.update_settings_op(
                        cookie_id,
                        session_id=require_id(b["session_id"], "session_id"),
                        payload=b,
                    ),
                    None,
                    None,
                ),
            )
            return

        if path == "/api/v1/hooks/status":
            parse_allowlisted_query(query, allowed_fields=())
            self._send_json_success(request_id, plane.get_hooks_status_op(), head_only=head_only)
            return

        if path == "/api/v1/hooks/preview":
            b = require_exact_keys(body or {}, required=("request_id", "session_id", "ide"), context="hooks_preview")
            plan = plane.preview_hook_op(
                cookie_id,
                session_id=require_id(b["session_id"], "session_id"),
                ide=require_slug(b["ide"], "ide"),
            )
            self._send_json_success(request_id, plan)
            return

        raise HarnessError("NOT_FOUND", "Unknown API route.")
