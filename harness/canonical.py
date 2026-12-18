"""Canonical JSON encoder, domain-separated SHA-256 commitments, and strict JSON decoder."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import hashlib
import json
import re
import unicodedata
from datetime import datetime, timezone
from typing import Any, List, Optional, Tuple

from harness.errors import HarnessError


SAFE_INT_MIN = -(2**53 - 1)
SAFE_INT_MAX = 2**53 - 1

DEFAULT_MAX_DEPTH = 16
DEFAULT_MAX_MEMBERS = 128
DEFAULT_MAX_ARRAY_LEN = 1024
DEFAULT_MAX_STRING_BYTES = 16384

_RFC3339_RE = re.compile(r"\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z\Z")
_ASCII_DOMAIN_RE = re.compile(r"\A[a-z0-9._-]{1,128}\Z")


def utc_now() -> str:
    """Return canonical UTC RFC 3339 timestamp with 6 fractional digits and terminal Z."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def is_valid_timestamp(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    if not _RFC3339_RE.fullmatch(value):
        return False
    try:
        datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ")
        return True
    except ValueError:
        return False


def _has_isolated_surrogate(text: str) -> bool:
    for ch in text:
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            return True
    return False


def _validate_for_canonical(obj: Any, *, depth: int = 0) -> Any:
    if depth > 64:
        raise HarnessError("INVALID_FIELD", "Canonical object nesting exceeds safe depth.")
    if obj is None or isinstance(obj, bool):
        return obj
    if isinstance(obj, int):
        if obj < SAFE_INT_MIN or obj > SAFE_INT_MAX:
            raise HarnessError(
                "INVALID_FIELD",
                "Integer outside interoperable safe integer range must be encoded as decimal string.",
            )
        return obj
    if isinstance(obj, float):
        raise HarnessError(
            "INVALID_FIELD",
            "Binary floating-point values are forbidden in committed canonical objects.",
        )
    if isinstance(obj, str):
        if _has_isolated_surrogate(obj):
            raise HarnessError("INVALID_FIELD", "Isolated Unicode surrogate values are forbidden.")
        return unicodedata.normalize("NFC", obj)
    if isinstance(obj, list):
        return [_validate_for_canonical(item, depth=depth + 1) for item in obj]
    if isinstance(obj, tuple):
        return [_validate_for_canonical(item, depth=depth + 1) for item in obj]
    if isinstance(obj, dict):
        result = {}
        for k, v in obj.items():
            if not isinstance(k, str):
                raise HarnessError("INVALID_FIELD", "Canonical object keys must be strings.")
            if _has_isolated_surrogate(k):
                raise HarnessError("INVALID_FIELD", "Object key contains isolated Unicode surrogate.")
            nk = unicodedata.normalize("NFC", k)
            if nk in result:
                raise HarnessError("DUPLICATE_FIELD", f"Duplicate canonical key detected: {nk}")
            result[nk] = _validate_for_canonical(v, depth=depth + 1)
        return result
    raise HarnessError("INVALID_FIELD", f"Unsupported type for canonical encoding: {type(obj).__name__}")


def canonical_json_str(obj: Any) -> str:
    """Encode an object as canonical JSON C(x) per Section 5.2."""
    normalized = _validate_for_canonical(obj)
    return json.dumps(
        normalized,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def canonical_json_bytes(obj: Any) -> bytes:
    """Encode an object as UTF-8 canonical JSON bytes without BOM."""
    return canonical_json_str(obj).encode("utf-8")


def sha256_bytes(raw: bytes) -> str:
    """Compute H(bytes): lowercase hexadecimal SHA-256 digest."""
    if not isinstance(raw, (bytes, bytearray)):
        raise HarnessError("INVALID_FIELD", "Expected bytes for SHA-256 hashing.")
    return hashlib.sha256(raw).hexdigest()


def domain_digest(domain: str, obj: Any) -> str:
    """Compute D(domain, object) = H(UTF8(domain) || 0x00 || C(object))."""
    if not isinstance(domain, str) or not _ASCII_DOMAIN_RE.match(domain):
        raise HarnessError("INVALID_FIELD", "Invalid commitment domain separator.")
    preimage = domain.encode("ascii") + b"\x00" + canonical_json_bytes(obj)
    return hashlib.sha256(preimage).hexdigest()


def typed_absence_digest(field_name: str) -> str:
    """Return canonical typed absence digest for non-applicable pipeline fields (Section 5.14)."""
    return domain_digest(
        "mekreflect.absence.v1",
        {"absent": True, "field": field_name},
    )


def _reject_constant(token: str) -> Any:
    raise HarnessError("INVALID_REQUEST", f"Non-finite JSON constant rejected: {token}")


def _reject_float(raw: str) -> Any:
    raise HarnessError("INVALID_FIELD", "Floating-point literals are rejected in strict JSON mode.")


def _check_structure(
    value: Any,
    *,
    depth: int,
    max_depth: int,
    max_members: int,
    max_array_len: int,
    max_string_bytes: int,
    allow_float: bool,
) -> None:
    if depth > max_depth:
        raise HarnessError("INVALID_REQUEST", f"JSON nesting exceeds maximum depth {max_depth}.")
    if value is None or isinstance(value, bool):
        return
    if isinstance(value, int):
        if value < SAFE_INT_MIN or value > SAFE_INT_MAX:
            raise HarnessError("INVALID_FIELD", "Integer outside safe integer range.")
        return
    if isinstance(value, float):
        if not allow_float:
            raise HarnessError("INVALID_FIELD", "Floating-point scalar rejected.")
        return
    if isinstance(value, str):
        if _has_isolated_surrogate(value):
            raise HarnessError("INVALID_REQUEST", "Isolated Unicode surrogate rejected.")
        if len(value.encode("utf-8")) > max_string_bytes:
            raise HarnessError("INVALID_FIELD", f"String exceeds {max_string_bytes} UTF-8 bytes.")
        return
    if isinstance(value, list):
        if len(value) > max_array_len:
            raise HarnessError("INVALID_FIELD", f"Array length exceeds maximum {max_array_len}.")
        for item in value:
            _check_structure(
                item,
                depth=depth + 1,
                max_depth=max_depth,
                max_members=max_members,
                max_array_len=max_array_len,
                max_string_bytes=max_string_bytes,
                allow_float=allow_float,
            )
        return
    if isinstance(value, dict):
        if len(value) > max_members:
            raise HarnessError("INVALID_FIELD", f"Object exceeds maximum {max_members} members.")
        for k, v in value.items():
            if not isinstance(k, str):
                raise HarnessError("INVALID_REQUEST", "JSON member key must be string.")
            if _has_isolated_surrogate(k):
                raise HarnessError("INVALID_REQUEST", "JSON member key contains isolated surrogate.")
            if len(k.encode("utf-8")) > max_string_bytes:
                raise HarnessError("INVALID_FIELD", "Object member name exceeds byte limit.")
            _check_structure(
                v,
                depth=depth + 1,
                max_depth=max_depth,
                max_members=max_members,
                max_array_len=max_array_len,
                max_string_bytes=max_string_bytes,
                allow_float=allow_float,
            )
        return
    raise HarnessError("INVALID_REQUEST", "Unsupported JSON scalar type.")


def strict_json_loads(
    raw: bytes | str,
    *,
    max_depth: int = DEFAULT_MAX_DEPTH,
    max_members: int = DEFAULT_MAX_MEMBERS,
    max_array_len: int = DEFAULT_MAX_ARRAY_LEN,
    max_string_bytes: int = DEFAULT_MAX_STRING_BYTES,
    allow_float: bool = False,
) -> Any:
    """Decode UTF-8 JSON rejecting BOM, duplicate keys, non-finite numbers, and structural abuse."""
    if isinstance(raw, (bytes, bytearray)):
        if raw.startswith(b"\xef\xbb\xbf") or raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff"):
            raise HarnessError("INVALID_REQUEST", "Byte-order mark is forbidden in JSON input.")
        try:
            text = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise HarnessError("INVALID_REQUEST", f"Invalid UTF-8 encoding: {exc.reason}") from exc
    elif isinstance(raw, str):
        if raw.startswith("\ufeff"):
            raise HarnessError("INVALID_REQUEST", "Byte-order mark is forbidden in JSON input.")
        text = raw
    else:
        raise HarnessError("INVALID_REQUEST", "Expected bytes or UTF-8 string for JSON decoding.")

    if not text.strip():
        raise HarnessError("INVALID_REQUEST", "Empty JSON payload.")

    def _no_duplicate_pairs(pairs: List[Tuple[str, Any]]) -> dict[str, Any]:
        if len(pairs) > max_members:
            raise HarnessError("INVALID_FIELD", f"Object exceeds maximum {max_members} members.")
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise HarnessError("DUPLICATE_FIELD", f"Duplicate JSON object member: {k}", field=k)
            out[k] = v
        return out

    parse_float_fn = None if allow_float else _reject_float
    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_no_duplicate_pairs,
            parse_constant=_reject_constant,
            parse_float=parse_float_fn,
        )
    except HarnessError:
        raise
    except RecursionError as exc:
        raise HarnessError("INVALID_REQUEST", "JSON nesting depth exceeded parser limit.") from exc
    except json.JSONDecodeError as exc:
        raise HarnessError("INVALID_REQUEST", f"Malformed JSON at line {exc.lineno} col {exc.colno}.") from exc

    _check_structure(
        parsed,
        depth=0,
        max_depth=max_depth,
        max_members=max_members,
        max_array_len=max_array_len,
        max_string_bytes=max_string_bytes,
        allow_float=allow_float,
    )
    return parsed
