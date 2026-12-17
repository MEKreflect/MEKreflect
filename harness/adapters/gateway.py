"""Native mekshield-gatewayd v2.0.0 adapter (Section 5.4 & 11.3)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import pathlib
from typing import Any, Dict, List, Optional

from harness.adapters.base import parse_native_json, require_available_engine
from harness.canonical import canonical_json_str
from harness.discovery import DiscoveredEngine
from harness.errors import HarnessError
from harness.processes import DEADLINE_NATIVE_SELFTEST, DEADLINE_POLICY_EVAL, create_run_scratch_dir, run_bounded_subprocess


def run_gateway_selftest(
    capabilities: Dict[str, DiscoveredEngine],
    state_dir: pathlib.Path,
) -> Dict[str, Any]:
    eng, exe_path = require_available_engine(capabilities, "gateway")
    scratch = create_run_scratch_dir(state_dir, "gateway_selftest")
    argv = [str(exe_path), "--self-test", "--json"]
    if eng.license_path is not None:
        argv.extend(["--license", str(eng.license_path)])
    res = run_bounded_subprocess(argv, cwd=scratch, timeout_s=DEADLINE_NATIVE_SELFTEST)
    parsed = parse_native_json(res.stdout, context="gateway")
    return {
        "ok": res.returncode == 0,
        "parsed": parsed,
        "engine_digest": eng.executable_digest,
        "elapsed_ns": res.elapsed_ns,
    }


def eval_gateway_json(
    capabilities: Dict[str, DiscoveredEngine],
    state_dir: pathlib.Path,
    *,
    payload: Dict[str, Any],
    policy_path: Optional[pathlib.Path] = None,
    ring: str = "C2",
) -> Dict[str, Any]:
    eng, exe_path = require_available_engine(capabilities, "gateway")
    scratch = create_run_scratch_dir(state_dir, "gateway_eval")
    gw_state = create_run_scratch_dir(state_dir, "gateway_state")
    argv: List[str] = [
        str(exe_path),
        "--eval-json",
        canonical_json_str(payload),
        "--state-dir",
        str(gw_state),
        "--ring",
        ring,
    ]
    if policy_path is not None:
        argv.extend(["--policy", str(policy_path)])
    if eng.license_path is not None:
        argv.extend(["--license", str(eng.license_path)])
    res = run_bounded_subprocess(argv, cwd=scratch, timeout_s=DEADLINE_POLICY_EVAL)
    parsed = parse_native_json(res.stdout, context="gateway_eval")
    return {
        "returncode": res.returncode,
        "parsed": parsed,
        "engine_digest": eng.executable_digest,
        "elapsed_ns": res.elapsed_ns,
    }
