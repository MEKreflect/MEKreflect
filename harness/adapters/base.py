"""Shared native adapter base helpers and JSON parsing (Section 5.4)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import json
import pathlib
from typing import Any, Dict, List, Optional

from harness.canonical import strict_json_loads
from harness.discovery import DiscoveredEngine, verify_executable_unchanged
from harness.errors import HarnessError


def require_available_engine(
    capabilities: Dict[str, DiscoveredEngine],
    engine_id: str,
) -> Tuple_Engine:
    eng = capabilities.get(engine_id)
    if eng is None:
        raise HarnessError("NOT_INSTALLED", f"Unknown engine identifier: {engine_id}")
    if eng.state != "AVAILABLE":
        err_code = "NOT_ATTACHED" if eng.state == "NOT_ATTACHED" else "NOT_INSTALLED"
        if eng.state == "INCOMPATIBLE":
            err_code = "INCOMPATIBLE"
        raise HarnessError(err_code, f"Engine '{engine_id}' is unavailable ({eng.state}).")
    path = verify_executable_unchanged(eng)
    return eng, path


Tuple_Engine = tuple[DiscoveredEngine, pathlib.Path]


def parse_native_json(raw: bytes, *, context: str, allow_float: bool = True) -> Any:
    """Parse native JSON output with duplicate-key/NaN rejection; allow native numeric floats when expected."""
    text = raw.decode("utf-8", errors="strict").strip()
    if not text:
        raise HarnessError("INCOMPATIBLE", f"Engine '{context}' returned empty output.")
    try:
        return strict_json_loads(text, allow_float=allow_float)
    except HarnessError:
        # Handle trailing SELFTEST_JSON={...} or diagnostic prefix before JSON object
        for marker in ("SELFTEST_JSON=", "\n{"):
            idx = text.find(marker)
            if idx >= 0:
                cand = text[idx + len(marker) :] if marker.endswith("=") else text[idx + 1 :]
                try:
                    return strict_json_loads(cand.strip(), allow_float=allow_float)
                except HarnessError:
                    pass
        raise HarnessError("INCOMPATIBLE", f"Engine '{context}' returned unrecognized JSON format.")


def format_decimal_str(val: Any) -> str:
    """Convert numeric engine measurement into canonical non-exponent decimal string when possible."""
    if isinstance(val, bool):
        raise HarnessError("INCOMPATIBLE", "Boolean returned where numeric measurement expected.")
    if isinstance(val, int):
        return str(val)
    if isinstance(val, float):
        if val != val or val in (float("inf"), float("-inf")):
            raise HarnessError("INCOMPATIBLE", "Non-finite measurement returned by native engine.")
        s = f"{val:.12f}".rstrip("0").rstrip(".")
        if s in ("", "-0"):
            return "0"
        return s
    if isinstance(val, str):
        return val
    raise HarnessError("INCOMPATIBLE", f"Unsupported measurement scalar type: {type(val).__name__}")
