"""Native mek v2.0.0 diagnostics adapter (FRICTION-04: never pass global --license flag)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import pathlib
from typing import Any, Dict

from harness.adapters.base import parse_native_json, require_available_engine
from harness.discovery import DiscoveredEngine
from harness.processes import DEADLINE_NATIVE_SELFTEST, create_run_scratch_dir, run_bounded_subprocess


def run_mek_doctor(capabilities: Dict[str, DiscoveredEngine], state_dir: pathlib.Path) -> Dict[str, Any]:
    eng, exe_path = require_available_engine(capabilities, "diagnostics")
    scratch = create_run_scratch_dir(state_dir, "mek_doctor")
    # Strictly omit global --license flag so sibling SKUs validate their own licenses (FRICTION-04).
    res = run_bounded_subprocess([str(exe_path), "--json", "doctor"], cwd=scratch, timeout_s=DEADLINE_NATIVE_SELFTEST)
    parsed = parse_native_json(res.stdout, context="diagnostics_doctor")
    return {
        "ok": bool(res.returncode == 0 and parsed.get("ok", False)),
        "parsed": parsed,
        "engine_digest": eng.executable_digest,
        "elapsed_ns": res.elapsed_ns,
    }


def run_mek_selftest(capabilities: Dict[str, DiscoveredEngine], state_dir: pathlib.Path) -> Dict[str, Any]:
    eng, exe_path = require_available_engine(capabilities, "diagnostics")
    scratch = create_run_scratch_dir(state_dir, "mek_selftest")
    res = run_bounded_subprocess([str(exe_path), "--json", "selftest"], cwd=scratch, timeout_s=DEADLINE_NATIVE_SELFTEST)
    parsed = parse_native_json(res.stdout, context="diagnostics_selftest")
    return {
        "ok": bool(res.returncode == 0 and parsed.get("ok", False)),
        "parsed": parsed,
        "engine_digest": eng.executable_digest,
        "elapsed_ns": res.elapsed_ns,
    }
