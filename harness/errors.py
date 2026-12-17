"""Structured error types, HTTP status mappings, and CLI exit codes."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

from typing import Any, Dict, Optional


# Harness CLI exit codes (Section 4.12)
EXIT_OK = 0
EXIT_FAILED = 1
EXIT_USAGE = 2
EXIT_DENIED = 3
EXIT_UNAVAILABLE = 4
EXIT_INTEGRITY_FAILURE = 5
EXIT_INCOMPATIBLE = 6
EXIT_TIMEOUT = 7
EXIT_BUSY = 8
EXIT_UNKNOWN_EFFECT = 9
EXIT_SAFETY_REJECTION = 10
EXIT_INCONCLUSIVE = 11
EXIT_CONFLICT = 12
EXIT_INTERNAL_ERROR = 13
EXIT_INTERRUPTED = 130


# Frozen HTTP status and error code mapping (Section 7.5)
ERROR_HTTP_STATUS: Dict[str, int] = {
    "INVALID_REQUEST": 400,
    "INVALID_FIELD": 400,
    "DUPLICATE_FIELD": 400,
    "INVALID_FRAMING": 400,
    "ORIGIN_REJECTED": 403,
    "HOST_REJECTED": 403,
    "SESSION_REJECTED": 403,
    "NONCE_REJECTED": 403,
    "SAFETY_REJECTION": 403,
    "NOT_FOUND": 404,
    "METHOD_NOT_ALLOWED": 405,
    "REQUEST_TIMEOUT": 408,
    "REVISION_CONFLICT": 409,
    "REQUEST_CONFLICT": 409,
    "UNKNOWN_EFFECT": 409,
    "INVALID_STATE": 409,
    "LENGTH_REQUIRED": 411,
    "BODY_TOO_LARGE": 413,
    "URI_TOO_LONG": 414,
    "UNSUPPORTED_MEDIA_TYPE": 415,
    "INVALID_POLICY": 422,
    "INVALID_ARTIFACT": 422,
    "INVALID_TRACE": 422,
    "HEADERS_TOO_LARGE": 431,
    "INTERNAL_ERROR": 500,
    "BUSY": 503,
    "NOT_INSTALLED": 503,
    "NOT_ATTACHED": 503,
    "INCOMPATIBLE": 503,
    "OUTPUT_LIMIT": 503,
    "ENGINE_TIMEOUT": 504,
}


ERROR_EXIT_CODE: Dict[str, int] = {
    "INVALID_REQUEST": EXIT_USAGE,
    "INVALID_FIELD": EXIT_USAGE,
    "DUPLICATE_FIELD": EXIT_USAGE,
    "INVALID_FRAMING": EXIT_USAGE,
    "ORIGIN_REJECTED": EXIT_SAFETY_REJECTION,
    "HOST_REJECTED": EXIT_SAFETY_REJECTION,
    "SESSION_REJECTED": EXIT_SAFETY_REJECTION,
    "NONCE_REJECTED": EXIT_SAFETY_REJECTION,
    "SAFETY_REJECTION": EXIT_SAFETY_REJECTION,
    "NOT_FOUND": EXIT_FAILED,
    "METHOD_NOT_ALLOWED": EXIT_USAGE,
    "REQUEST_TIMEOUT": EXIT_TIMEOUT,
    "REVISION_CONFLICT": EXIT_CONFLICT,
    "REQUEST_CONFLICT": EXIT_CONFLICT,
    "UNKNOWN_EFFECT": EXIT_UNKNOWN_EFFECT,
    "INVALID_STATE": EXIT_CONFLICT,
    "LENGTH_REQUIRED": EXIT_USAGE,
    "BODY_TOO_LARGE": EXIT_USAGE,
    "URI_TOO_LONG": EXIT_USAGE,
    "UNSUPPORTED_MEDIA_TYPE": EXIT_USAGE,
    "INVALID_POLICY": EXIT_USAGE,
    "INVALID_ARTIFACT": EXIT_INTEGRITY_FAILURE,
    "INVALID_TRACE": EXIT_USAGE,
    "HEADERS_TOO_LARGE": EXIT_USAGE,
    "INTERNAL_ERROR": EXIT_INTERNAL_ERROR,
    "BUSY": EXIT_BUSY,
    "NOT_INSTALLED": EXIT_UNAVAILABLE,
    "NOT_ATTACHED": EXIT_UNAVAILABLE,
    "INCOMPATIBLE": EXIT_INCOMPATIBLE,
    "OUTPUT_LIMIT": EXIT_FAILED,
    "ENGINE_TIMEOUT": EXIT_TIMEOUT,
}


MAX_ERROR_MESSAGE_BYTES = 512


def bound_error_message(message: str) -> str:
    """Truncate and sanitize an error message to 512 UTF-8 bytes without control characters."""
    cleaned = "".join(
        ch if (32 <= ord(ch) <= 126 or ord(ch) >= 160) else " "
        for ch in str(message)
    )
    cleaned = " ".join(cleaned.split())
    encoded = cleaned.encode("utf-8")
    if len(encoded) <= MAX_ERROR_MESSAGE_BYTES:
        return cleaned
    trimmed = encoded[: MAX_ERROR_MESSAGE_BYTES - 3]
    while True:
        try:
            return trimmed.decode("utf-8") + "..."
        except UnicodeDecodeError:
            trimmed = trimmed[:-1]


class HarnessError(Exception):
    """Structured exception mapped cleanly to API Failure envelopes and CLI exit codes."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        field: Optional[str] = None,
        layer: Optional[str] = None,
        retryable: bool = False,
        diagnostic_id: Optional[str] = None,
        evidence: Optional[Dict[str, Any]] = None,
        http_status: Optional[int] = None,
        exit_code: Optional[int] = None,
    ) -> None:
        if code not in ERROR_HTTP_STATUS:
            code = "INTERNAL_ERROR"
        if code == "UNKNOWN_EFFECT":
            retryable = False
        self.code = code
        self.message = bound_error_message(message)
        self.field = field
        self.layer = layer
        self.retryable = bool(retryable)
        self.diagnostic_id = diagnostic_id
        self.evidence = evidence
        self.http_status = http_status if http_status is not None else ERROR_HTTP_STATUS[code]
        self.exit_code = exit_code if exit_code is not None else ERROR_EXIT_CODE.get(code, EXIT_FAILED)
        super().__init__(self.message)

    def to_error_dict(self) -> Dict[str, Any]:
        return {
            "code": self.code,
            "message": self.message,
            "field": self.field,
            "layer": self.layer,
            "retryable": self.retryable,
            "diagnostic_id": self.diagnostic_id,
        }
