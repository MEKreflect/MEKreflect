"""Shared public contract primitives, validators, and API/CLI envelope builders (Section 7)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import ipaddress
import re
import secrets
import unicodedata
from typing import Any, Dict, Iterable, List, Optional, Set

from harness import API_VERSION
from harness.canonical import SAFE_INT_MAX, SAFE_INT_MIN, is_valid_timestamp
from harness.errors import HarnessError
from harness.evidence import validate_evidence


ID_RE = re.compile(r"\A[0-9a-f]{32}\Z")
DIGEST_RE = re.compile(r"\A[0-9a-f]{64}\Z")
SLUG_RE = re.compile(r"\A[a-z][a-z0-9_-]{0,63}\Z")
DECIMAL_RE = re.compile(r"\A-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?\Z")
CANON_INT_STR_RE = re.compile(r"\A-?(?:0|[1-9][0-9]*)\Z")
POS_CANON_INT_STR_RE = re.compile(r"\A[1-9][0-9]*\Z")
HEX_RE = re.compile(r"\A(?:[0-9a-fA-F]{2})+\Z")
HOSTNAME_RE = re.compile(
    r"\A(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\Z"
)
_NUMERIC_LABEL_RE = re.compile(r"\A(?:0x[0-9a-f]+|[0-9]+)\Z")

VALID_MODES = frozenset({"PORTABLE", "LIVE"})
VALID_REQUESTED_MODES = frozenset({"portable", "auto", "live"})
VALID_DECISIONS = frozenset({"ALLOW", "DENY"})
VALID_LAYERS = ("schema", "workspace", "hardening", "gatewayd", "ledger")
VALID_LAYERS_SET = frozenset(VALID_LAYERS)
VALID_FRESHNESS = frozenset({"SESSION", "CACHED", "IMPORTED", "NONE"})
VALID_PROVENANCES = frozenset({"USER", "WORKSPACE", "MODEL", "TOOL", "EXTERNAL"})
VALID_EXECUTION_STATES = frozenset(
    {"NOT_STARTED", "RESERVED", "STARTED", "COMMITTED", "FAILED", "UNKNOWN_EFFECT"}
)
VALID_HYPOTHESES = (
    "clean",
    "authority",
    "scope_dns",
    "pinned_ip",
    "chain_finding",
    "custody",
    "ifc",
)
VALID_HYPOTHESES_SET = frozenset(VALID_HYPOTHESES)


def generate_id() -> str:
    """Generate a cryptographically random 32-hex ID (128 bits)."""
    return secrets.token_hex(16)


def generate_nonce() -> str:
    """Generate a cryptographically random 64-hex nonce (256 bits)."""
    return secrets.token_hex(32)


def is_safe_int(value: Any) -> bool:
    """Reject booleans and enforce interoperable JSON safe integer bounds."""
    return type(value) is int and SAFE_INT_MIN <= value <= SAFE_INT_MAX


def require_object(obj: Any, field: str = "body") -> Dict[str, Any]:
    if not isinstance(obj, dict):
        raise HarnessError("INVALID_FIELD", f"{field} must be a JSON object.", field=field)
    return obj


def require_exact_keys(
    obj: Dict[str, Any],
    *,
    required: Iterable[str],
    optional: Iterable[str] = (),
    context: str = "object",
) -> Dict[str, Any]:
    req_set: Set[str] = set(required)
    opt_set: Set[str] = set(optional)
    allowed = req_set | opt_set
    keys = set(obj.keys())
    extra = sorted(keys - allowed)
    if extra:
        raise HarnessError(
            "INVALID_FIELD",
            f"Unexpected field(s) in {context}: {', '.join(extra)}",
            field=extra[0],
        )
    missing = sorted(req_set - keys)
    if missing:
        raise HarnessError(
            "INVALID_FIELD",
            f"Missing required field(s) in {context}: {', '.join(missing)}",
            field=missing[0],
        )
    return obj


def require_id(value: Any, field: str) -> str:
    if not isinstance(value, str) or not ID_RE.fullmatch(value):
        raise HarnessError("INVALID_FIELD", f"{field} must be a 32-char lowercase hex ID.", field=field)
    return value


def require_digest(value: Any, field: str) -> str:
    if not isinstance(value, str) or not DIGEST_RE.fullmatch(value):
        raise HarnessError("INVALID_FIELD", f"{field} must be a 64-char lowercase hex SHA-256 digest.", field=field)
    return value


def require_slug(value: Any, field: str) -> str:
    if not isinstance(value, str) or not SLUG_RE.fullmatch(value):
        raise HarnessError("INVALID_FIELD", f"{field} must be a valid ASCII slug.", field=field)
    return value


def require_tool_name(value: Any, field: str) -> str:
    """Validate tool name, enforcing unambiguous mcp__<server>__<tool> grammar when mcp__ prefixed (R5-BUG-04)."""
    name = require_slug(value, field)
    if name.startswith("mcp__"):
        parts = name.split("__")
        if len(parts) != 3:
            raise HarnessError(
                "SAFETY_REJECTION",
                f"{field} violates unambiguous mcp__<server>__<tool> grammar.",
                field=field,
                layer="hardening",
            )
        server, tool = parts[1], parts[2]
        if not server or not tool or server.startswith("_") or server.endswith("_") or tool.startswith("_") or tool.endswith("_"):
            raise HarnessError(
                "SAFETY_REJECTION",
                f"{field} contains ambiguous underscore delimiter in MCP tool name.",
                field=field,
                layer="hardening",
            )
    return name


def require_enum(value: Any, allowed: Iterable[str], field: str) -> str:
    allowed_set = set(allowed)
    if not isinstance(value, str) or value not in allowed_set:
        raise HarnessError(
            "INVALID_FIELD",
            f"{field} must be one of: {', '.join(sorted(allowed_set))}",
            field=field,
        )
    return value


def require_bool(value: Any, field: str) -> bool:
    if type(value) is not bool:
        raise HarnessError("INVALID_FIELD", f"{field} must be a boolean.", field=field)
    return value


def require_int(value: Any, field: str, *, min_val: Optional[int] = None, max_val: Optional[int] = None) -> int:
    if not is_safe_int(value):
        raise HarnessError("INVALID_FIELD", f"{field} must be a safe integer.", field=field)
    if min_val is not None and value < min_val:
        raise HarnessError("INVALID_FIELD", f"{field} must be >= {min_val}.", field=field)
    if max_val is not None and value > max_val:
        raise HarnessError("INVALID_FIELD", f"{field} must be <= {max_val}.", field=field)
    return value


def require_string(value: Any, field: str, *, min_len: int = 0, max_bytes: int = 4096) -> str:
    if not isinstance(value, str):
        raise HarnessError("INVALID_FIELD", f"{field} must be a string.", field=field)
    if len(value) < min_len:
        raise HarnessError("INVALID_FIELD", f"{field} is shorter than minimum length {min_len}.", field=field)
    if len(value.encode("utf-8")) > max_bytes:
        raise HarnessError("INVALID_FIELD", f"{field} exceeds {max_bytes} UTF-8 bytes.", field=field)
    return value


def require_decimal(value: Any, field: str, *, positive: bool = False) -> str:
    if not isinstance(value, str) or not DECIMAL_RE.fullmatch(value):
        raise HarnessError("INVALID_FIELD", f"{field} must be a canonical decimal string.", field=field)
    if positive:
        if value.startswith("-") or value in ("0", "0.0") or all(ch in "0." for ch in value):
            raise HarnessError("INVALID_FIELD", f"{field} must be strictly positive.", field=field)
    return value


def require_hostname(value: Any, field: str) -> str:
    if not isinstance(value, str) or len(value) > 253 or not HOSTNAME_RE.fullmatch(value):
        raise HarnessError("INVALID_FIELD", f"{field} must be a normalized ASCII hostname.", field=field)
    # CD-C4: Reject non-canonical numeric IPv4 encodings (127.1, 2130706433, 0x7f.1, 0177.0.0.1).
    labels = value.split(".")
    if all(_NUMERIC_LABEL_RE.fullmatch(lbl) for lbl in labels):
        try:
            canon_ip = str(ipaddress.IPv4Address(value))
        except ValueError as exc:
            raise HarnessError("SAFETY_REJECTION", f"{field} uses non-canonical numeric IPv4 encoding.", field=field, layer="hardening") from exc
        if canon_ip != value:
            raise HarnessError("SAFETY_REJECTION", f"{field} uses non-canonical numeric IPv4 encoding.", field=field, layer="hardening")
        return canon_ip
    return value


def require_timestamp(value: Any, field: str) -> str:
    if not is_valid_timestamp(value):
        raise HarnessError("INVALID_FIELD", f"{field} must be UTC RFC 3339 with 6 fractional digits.", field=field)
    return value


def require_scalar(value: Any, field: str) -> Any:
    if value is None or type(value) is bool or is_safe_int(value):
        return value
    if isinstance(value, str):
        if len(value.encode("utf-8")) > 4096:
            raise HarnessError("INVALID_FIELD", f"{field} string exceeds 4096 bytes.", field=field)
        return value
    raise HarnessError("INVALID_FIELD", f"{field} must be a JSON scalar (string, safe int, bool, or null).", field=field)


def require_rational(value: Any, field: str) -> Dict[str, str]:
    obj = require_object(value, field)
    require_exact_keys(obj, required=("numerator", "denominator"), context=field)
    num = obj["numerator"]
    den = obj["denominator"]
    if not isinstance(num, str) or not CANON_INT_STR_RE.fullmatch(num):
        raise HarnessError("INVALID_FIELD", f"{field}.numerator must be a canonical integer string.", field=f"{field}.numerator")
    if not isinstance(den, str) or not POS_CANON_INT_STR_RE.fullmatch(den):
        raise HarnessError(
            "INVALID_FIELD",
            f"{field}.denominator must be a positive canonical integer string.",
            field=f"{field}.denominator",
        )
    return {"numerator": num, "denominator": den}


def normalize_relative_path(raw: Any, field: str = "path", *, layer: str = "workspace") -> str:
    """Validate and normalize a workspace-relative POSIX path with NFC normalization (Section 5.6 & R2-FS-02)."""
    if not isinstance(raw, str) or not raw:
        raise HarnessError("INVALID_FIELD", f"{field} must be a non-empty relative path.", field=field, layer=layer)
    if len(raw.encode("utf-8")) > 1024:
        raise HarnessError("INVALID_FIELD", f"{field} exceeds 1024 bytes.", field=field, layer=layer)
    raw = unicodedata.normalize("NFC", raw)
    if len(raw.encode("utf-8")) > 1024:
        raise HarnessError("INVALID_FIELD", f"{field} exceeds 1024 bytes.", field=field, layer=layer)
    if "\x00" in raw or "\\" in raw:
        raise HarnessError("SAFETY_REJECTION", f"{field} contains forbidden null byte or backslash.", field=field, layer=layer)
    for ch in raw:
        o = ord(ch)
        if o < 32 or o == 127:
            raise HarnessError("SAFETY_REJECTION", f"{field} contains forbidden control character.", field=field, layer=layer)
    lowered = raw.lower()
    if "%2e" in lowered or "%2f" in lowered or "%5c" in lowered or "%00" in lowered:
        raise HarnessError("SAFETY_REJECTION", f"{field} contains encoded path separator ambiguity.", field=field, layer=layer)
    if raw.startswith("/") or raw.startswith("~"):
        raise HarnessError("SAFETY_REJECTION", f"{field} must be workspace-relative, not absolute.", field=field, layer=layer)
    if len(raw) >= 2 and raw[1] == ":" and raw[0].isalpha():
        raise HarnessError("SAFETY_REJECTION", f"{field} drive-prefixed paths are forbidden.", field=field, layer=layer)

    raw_parts = raw.split("/")
    parts: List[str] = []
    for idx, seg in enumerate(raw_parts):
        if seg == "":
            # Reject double slashes or trailing slash ambiguity except lone trailing slash on directory prefix? Reject all empty segments cleanly.
            raise HarnessError("SAFETY_REJECTION", f"{field} contains empty path segment.", field=field, layer=layer)
        if seg == "..":
            raise HarnessError("SAFETY_REJECTION", f"{field} parent traversal '..' is forbidden.", field=field, layer=layer)
        if seg == ".":
            if len(raw_parts) == 1:
                return "."
            raise HarnessError("SAFETY_REJECTION", f"{field} non-canonical '.' segment rejected.", field=field, layer=layer)
        parts.append(seg)
    return "/".join(parts)


def make_success_envelope(
    request_id: str,
    data: Any,
    *,
    mode: Optional[str] = None,
    evidence: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    if mode is not None and mode not in VALID_MODES:
        raise HarnessError("INTERNAL_ERROR", f"Invalid resolved mode in envelope: {mode}")
    if evidence is not None:
        validate_evidence(evidence)
    return {
        "api_version": API_VERSION,
        "request_id": request_id,
        "ok": True,
        "mode": mode,
        "data": data,
        "evidence": evidence,
    }


def _scrub_error_dict_safe(err: HarnessError) -> Dict[str, Any]:
    """Scrub error payload and fall back to a constant safe sanitized error if scrubbing fails (P0-18)."""
    from harness.canonical import canonical_json_str
    from harness.scrub import scrub_value, verify_serialized_clean

    raw_err = err.to_error_dict()
    try:
        scrubbed = scrub_value(raw_err)
        verify_serialized_clean(canonical_json_str(scrubbed))
        return scrubbed
    except Exception:
        return {
            "code": str(err.code),
            "message": "Request rejected; diagnostic detail sanitized.",
            "retryable": bool(err.retryable),
            "field": None,
            "layer": err.layer if err.layer in VALID_LAYERS_SET else None,
        }


def make_failure_envelope(
    request_id: str,
    err: HarnessError,
) -> Dict[str, Any]:
    from harness.canonical import canonical_json_str
    from harness.scrub import scrub_value, verify_serialized_clean

    ev = err.evidence
    if ev is not None:
        validate_evidence(ev)
        try:
            ev = scrub_value(ev)
            verify_serialized_clean(canonical_json_str(ev))
        except Exception:
            ev = None
    return {
        "api_version": API_VERSION,
        "request_id": request_id,
        "ok": False,
        "error": _scrub_error_dict_safe(err),
        "evidence": ev,
    }


def make_cli_success(
    command: str,
    request_id: str,
    data: Dict[str, Any],
    *,
    status: str = "OK",
    exit_code: int = 0,
    mode: Optional[str] = None,
    evidence: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    if evidence is not None:
        validate_evidence(evidence)
    return {
        "schema": "mekreflect.cli.v1",
        "command": command,
        "status": status,
        "exit_code": exit_code,
        "request_id": request_id,
        "mode": mode,
        "data": data,
        "evidence": evidence,
    }


def make_cli_failure(
    command: str,
    request_id: str,
    err: HarnessError,
    *,
    mode: Optional[str] = None,
) -> Dict[str, Any]:
    from harness.canonical import canonical_json_str
    from harness.scrub import scrub_value, verify_serialized_clean

    ev = err.evidence
    if ev is not None:
        validate_evidence(ev)
        try:
            ev = scrub_value(ev)
            verify_serialized_clean(canonical_json_str(ev))
        except Exception:
            ev = None
    return {
        "schema": "mekreflect.cli.v1",
        "command": command,
        "status": "ERROR",
        "exit_code": err.exit_code,
        "request_id": request_id,
        "mode": mode,
        "error": _scrub_error_dict_safe(err),
        "evidence": ev,
    }
