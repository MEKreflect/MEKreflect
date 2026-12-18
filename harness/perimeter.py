"""HTTP security perimeter: framing, Host/Origin/Fetch Metadata, cookies, CSRF nonce, and CSP (Section 6.5-6.9)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import hmac
import re
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import parse_qs

from harness.errors import HarnessError


# Section 6.2 hard bounds
MAX_URI_BYTES = 2048
MAX_HEADER_COUNT = 32
MAX_AGGREGATE_HEADER_BYTES = 8192
MAX_QUERY_FIELDS = 16
MAX_STANDARD_JSON_BODY = 65536
MAX_POLICY_PUT_BODY = 262144
MAX_KEEPALIVE_REQUESTS = 32
SOCKET_TIMEOUT_S = 10.0

SESSION_COOKIE_NAME = "mek_session"

# Section 6.8 exact security headers for every 2xx, 4xx, and 5xx response
CSP_HEADER_VALUE = (
    "default-src 'none'; "
    "script-src 'self'; "
    "script-src-attr 'none'; "
    "style-src 'self'; "
    "style-src-attr 'none'; "
    "connect-src 'self'; "
    "img-src 'none'; "
    "font-src 'none'; "
    "object-src 'none'; "
    "frame-src 'none'; "
    "worker-src 'none'; "
    "media-src 'none'; "
    "manifest-src 'none'; "
    "form-action 'none'; "
    "base-uri 'none'; "
    "frame-ancestors 'none'"
)

SECURITY_HEADERS: Tuple[Tuple[str, str], ...] = (
    ("Content-Security-Policy", CSP_HEADER_VALUE),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
    ("Cross-Origin-Resource-Policy", "same-origin"),
    ("Cross-Origin-Opener-Policy", "same-origin"),
    ("Permissions-Policy", "camera=(), microphone=(), geolocation=()"),
    ("Vary", "Origin, Sec-Fetch-Site"),
    ("Cache-Control", "no-store"),
)

SINGLETON_HEADERS = frozenset(
    {
        "host",
        "origin",
        "sec-fetch-site",
        "content-length",
        "content-type",
        "transfer-encoding",
        "content-encoding",
        "expect",
        "x-mek-nonce",
        "x-mek-request-id",
        "x-mek-session-id",
    }
)


def parse_bounded_headers(raw_header_lines: List[bytes]) -> Dict[str, List[str]]:
    """Parse bounded HTTP headers before allocating an unrestricted collection (Section 6.5)."""
    if len(raw_header_lines) > MAX_HEADER_COUNT:
        raise HarnessError("HEADERS_TOO_LARGE", f"Header count exceeds maximum {MAX_HEADER_COUNT}.")

    total_bytes = 0
    headers: Dict[str, List[str]] = {}
    for raw_line in raw_header_lines:
        total_bytes += len(raw_line)
        if total_bytes > MAX_AGGREGATE_HEADER_BYTES:
            raise HarnessError("HEADERS_TOO_LARGE", f"Aggregate headers exceed {MAX_AGGREGATE_HEADER_BYTES} bytes.")
        # Reject obs-fold (lines starting with space or tab)
        if raw_line.startswith((b" ", b"\t")):
            raise HarnessError("INVALID_REQUEST", "Folded HTTP headers are forbidden.")
        stripped = raw_line.rstrip(b"\r\n")
        if b":" not in stripped:
            raise HarnessError("INVALID_REQUEST", "Malformed HTTP header line.")
        name_b, val_b = stripped.split(b":", 1)
        try:
            name = name_b.decode("ascii")
            val = val_b.decode("latin-1").strip()
        except UnicodeDecodeError as exc:
            raise HarnessError("INVALID_REQUEST", "Non-ASCII HTTP header name rejected.") from exc
        if not name or any(ch.isspace() or ord(ch) < 33 or ord(ch) > 126 for ch in name):
            raise HarnessError("INVALID_REQUEST", "Invalid characters in HTTP header name.")
        if any(ord(ch) < 32 and ch != "\t" or ord(ch) == 127 for ch in val):
            raise HarnessError("INVALID_REQUEST", "Control character rejected in HTTP header value.")
        lname = name.lower()
        existing = headers.setdefault(lname, [])
        if lname in SINGLETON_HEADERS and existing:
            raise HarnessError("DUPLICATE_FIELD", f"Duplicate singleton header '{name}'.", field=lname)
        existing.append(val)
    return headers


def get_singleton_header(headers: Dict[str, List[str]], name: str) -> Optional[str]:
    vals = headers.get(name.lower())
    if not vals:
        return None
    if len(vals) > 1:
        raise HarnessError("DUPLICATE_FIELD", f"Duplicate header '{name}'.", field=name.lower())
    return vals[0]


def validate_request_target(raw_target: str) -> Tuple[str, str]:
    """Validate origin-form request target <= 2048 bytes, rejecting absolute-form, fragments, and controls."""
    if len(raw_target.encode("latin-1", errors="ignore")) > MAX_URI_BYTES:
        raise HarnessError("URI_TOO_LONG", f"Request target exceeds {MAX_URI_BYTES} bytes.")
    if not raw_target.startswith("/") or raw_target.startswith("//"):
        raise HarnessError("INVALID_REQUEST", "Only origin-form request targets are permitted.")
    if "#" in raw_target:
        raise HarnessError("INVALID_REQUEST", "Fragmented request target rejected.")
    for ch in raw_target:
        o = ord(ch)
        if o < 33 or o >= 127:
            raise HarnessError("INVALID_REQUEST", "Control or non-ASCII character rejected in request target.")
    if "?" in raw_target:
        path, query = raw_target.split("?", 1)
    else:
        path, query = raw_target, ""
    return path, query


def parse_allowlisted_query(
    query: str,
    *,
    allowed_fields: Iterable[str],
    required_fields: Iterable[str] = (),
) -> Dict[str, str]:
    """Parse query string using strict_parsing=True, max_num_fields=16, and route allowlist (Section 6.5)."""
    allowed = set(allowed_fields)
    required = set(required_fields)
    if not query:
        if required:
            miss = sorted(required)[0]
            raise HarnessError("INVALID_FIELD", f"Missing required query parameter '{miss}'.", field=miss)
        return {}
    try:
        parsed = parse_qs(
            query,
            keep_blank_values=True,
            strict_parsing=True,
            max_num_fields=MAX_QUERY_FIELDS,
        )
    except ValueError as exc:
        raise HarnessError("INVALID_REQUEST", f"Malformed or excessive query parameters: {exc}") from exc

    out: Dict[str, str] = {}
    for k, vals in parsed.items():
        if k not in allowed:
            raise HarnessError("INVALID_FIELD", f"Unknown query parameter '{k}'.", field=k)
        if len(vals) > 1:
            raise HarnessError("DUPLICATE_FIELD", f"Repeated singleton query parameter '{k}'.", field=k)
        out[k] = vals[0]
    for req in sorted(required):
        if req not in out or not out[req]:
            raise HarnessError("INVALID_FIELD", f"Missing required query parameter '{req}'.", field=req)
    return out


_CONTENT_LENGTH_RE = re.compile(r"\A(?:0|[1-9][0-9]{0,9})\Z")
_COOKIE_NAME_RE = re.compile(r"\A[A-Za-z0-9!#$%&'*+.^_`|~-]{1,64}\Z")
_COOKIE_VAL_RE = re.compile(r"\A[A-Za-z0-9!#$%&'()*+./:<=>?@\[\]^_`{|}~-]{0,256}\Z")


def session_cookie_name(port: Optional[int] = None, *, use_tls: bool = False) -> str:
    """Return port-isolated (and __Host- prefixed under TLS) session cookie name (CD-C4)."""
    base = f"{SESSION_COOKIE_NAME}_{int(port)}" if port is not None else SESSION_COOKIE_NAME
    return f"__Host-{base}" if use_tls else base


def validate_framing(method: str, headers: Dict[str, List[str]], max_body_bytes: int) -> int:
    """Enforce RFC 9112 / Section 6.5 strict HTTP/1.1 framing rules."""
    if get_singleton_header(headers, "transfer-encoding") is not None:
        raise HarnessError("INVALID_FRAMING", "Transfer-Encoding is forbidden on local loopback API.")
    if get_singleton_header(headers, "content-encoding") is not None:
        raise HarnessError("UNSUPPORTED_MEDIA_TYPE", "Compressed request Content-Encoding is unsupported.")
    expect = get_singleton_header(headers, "expect")
    if expect is not None:
        raise HarnessError("INVALID_FRAMING", "Expect header is unsupported.")

    cl_raw = get_singleton_header(headers, "content-length")
    content_length = 0
    if cl_raw is not None:
        if not _CONTENT_LENGTH_RE.fullmatch(cl_raw):
            raise HarnessError("INVALID_FRAMING", "Ambiguous or malformed Content-Length header.")
        content_length = int(cl_raw)

    if method in ("GET", "HEAD"):
        if content_length != 0:
            raise HarnessError("INVALID_FRAMING", f"{method} requests MUST NOT include a body.")
        return 0

    if method == "DELETE":
        if content_length != 0:
            raise HarnessError("INVALID_FRAMING", "DELETE requests MUST NOT include a body.")
        return 0

    if method in ("POST", "PUT"):
        if cl_raw is None:
            raise HarnessError("LENGTH_REQUIRED", f"{method} requires an explicit Content-Length header.")
        if content_length > max_body_bytes:
            raise HarnessError("BODY_TOO_LARGE", f"Request body ({content_length} bytes) exceeds limit ({max_body_bytes}).")
        ct = get_singleton_header(headers, "content-type") or ""
        if not ct.lower().split(";", 1)[0].strip() == "application/json":
            raise HarnessError("UNSUPPORTED_MEDIA_TYPE", "Content-Type must be application/json.")
        return content_length

    return 0


def validate_host(headers: Dict[str, List[str]], actual_port: int) -> str:
    """Require exact single Host in {127.0.0.1:<port>, localhost:<port>} (Section 6.7)."""
    host = get_singleton_header(headers, "host")
    if host is None:
        raise HarnessError("HOST_REJECTED", "Missing required HTTP/1.1 Host header.")
    allowed_hosts = {f"127.0.0.1:{actual_port}", f"localhost:{actual_port}"}
    if host not in allowed_hosts:
        raise HarnessError("HOST_REJECTED", "Host header did not match exact loopback listener host and port.")
    return host


def validate_origin_and_fetch_metadata(
    method: str,
    headers: Dict[str, List[str]],
    *,
    scheme: str,
    validated_host: str,
    is_api_route: bool,
) -> None:
    """Validate Origin and Sec-Fetch-Site strictly per Section 6.7."""
    expected_origin = f"{scheme}://{validated_host}"
    origin = get_singleton_header(headers, "origin")
    sfs = get_singleton_header(headers, "sec-fetch-site")

    if method in ("POST", "PUT", "DELETE"):
        if origin is None or origin != expected_origin:
            raise HarnessError("ORIGIN_REJECTED", "Mutation requires exact same-origin Origin header.")
        if sfs != "same-origin":
            raise HarnessError("ORIGIN_REJECTED", "Mutation requires Sec-Fetch-Site: same-origin.")
    elif method in ("GET", "HEAD"):
        if origin is not None and origin != expected_origin:
            raise HarnessError("ORIGIN_REJECTED", "Cross-origin GET/HEAD request rejected.")
        if is_api_route:
            if sfs not in ("same-origin", "none"):
                raise HarnessError("ORIGIN_REJECTED", "API GET/HEAD requires Sec-Fetch-Site in {same-origin, none}.")
        else:
            if sfs is not None and sfs not in ("same-origin", "none"):
                raise HarnessError("ORIGIN_REJECTED", "Cross-site browser navigation rejected.")


def parse_session_cookie(headers: Dict[str, List[str]], *, cookie_name: str = SESSION_COOKIE_NAME) -> Optional[str]:
    """Strictly hand-parse Cookie header failing closed on any malformed token or unterminated quote (Section 6.7, CD-C4)."""
    cookie_headers = headers.get("cookie")
    if not cookie_headers:
        return None
    if len(cookie_headers) > 1:
        raise HarnessError("SESSION_REJECTED", "Multiple Cookie headers rejected.")
    raw_cookie = cookie_headers[0]
    if len(raw_cookie) > 2048:
        raise HarnessError("SESSION_REJECTED", "Cookie header exceeds length bound.")
    if not raw_cookie.strip():
        raise HarnessError("SESSION_REJECTED", "Empty Cookie header rejected.")
    found_val: Optional[str] = None
    for part in raw_cookie.split(";"):
        pair = part.strip()
        if not pair or "=" not in pair:
            raise HarnessError("SESSION_REJECTED", "Malformed Cookie header rejected.")
        k, v = pair.split("=", 1)
        k = k.strip()
        v = v.strip()
        if not _COOKIE_NAME_RE.fullmatch(k):
            raise HarnessError("SESSION_REJECTED", "Malformed Cookie name rejected.")
        if '"' in v:
            if len(v) < 2 or not (v.startswith('"') and v.endswith('"')) or '"' in v[1:-1]:
                raise HarnessError("SESSION_REJECTED", "Malformed quoted Cookie value rejected.")
            v = v[1:-1]
        if not _COOKIE_VAL_RE.fullmatch(v):
            raise HarnessError("SESSION_REJECTED", "Malformed Cookie value rejected.")
        if k == cookie_name:
            if found_val is not None:
                raise HarnessError("SESSION_REJECTED", "Duplicate session cookie rejected.")
            found_val = v
    if found_val is None:
        return None
    if len(found_val) != 64 or not all(ch in "0123456789abcdef" for ch in found_val):
        raise HarnessError("SESSION_REJECTED", "Invalid session cookie value.")
    return found_val


def format_set_cookie_header(cookie_val: str, *, use_tls: bool, cookie_name: str = SESSION_COOKIE_NAME) -> str:
    attrs = f"{cookie_name}={cookie_val}; HttpOnly; SameSite=Strict; Path=/"
    if use_tls:
        attrs += "; Secure"
    return attrs


def validate_mutation_nonce(headers: Dict[str, List[str]], expected_nonce: str) -> None:
    """Validate 256-bit X-MEK-Nonce using constant-time hmac.compare_digest (Section 6.7)."""
    got = get_singleton_header(headers, "x-mek-nonce")
    if not got or not hmac.compare_digest(got, expected_nonce):
        raise HarnessError("NONCE_REJECTED", "Missing or invalid X-MEK-Nonce header.")
