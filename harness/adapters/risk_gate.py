"""Native mekshield-risk-gate v2.0.0 adapter (Section 5.4 & 11.3)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import pathlib
from typing import Any, Dict, List, Tuple

from harness.adapters.base import parse_native_json, require_available_engine
from harness.discovery import DiscoveredEngine
from harness.errors import HarnessError
from harness.processes import DEADLINE_POLICY_EVAL, create_run_scratch_dir, run_bounded_subprocess


def eval_native_risk_gate(
    capabilities: Dict[str, DiscoveredEngine],
    state_dir: pathlib.Path,
    *,
    x: int,
    h: int,
    n: int,
    cn: int,
    cd: int,
    delta: int,
    quota: int,
    debit: int,
) -> Dict[str, Any]:
    eng, exe_path = require_available_engine(capabilities, "risk_gate")
    scratch = create_run_scratch_dir(state_dir, "risk_gate_eval")
    argv = [
        str(exe_path),
        "--eval",
        str(x),
        str(h),
        str(n),
        str(cn),
        str(cd),
        str(delta),
        str(quota),
        str(debit),
    ]
    res = run_bounded_subprocess(argv, cwd=scratch, timeout_s=DEADLINE_POLICY_EVAL)
    if res.returncode != 0:
        raise HarnessError("INCOMPATIBLE", f"mekshield-risk-gate --eval exited with code {res.returncode}.")
    parsed = parse_native_json(res.stdout, context="risk_gate")
    return {
        "returncode": res.returncode,
        "authorized": bool(parsed.get("authorized", False)),
        "protect": bool(parsed.get("protect", False)),
        "blocked": bool(parsed.get("blocked", False)),
        "violation_name": parsed.get("violation_name"),
        "p_wait": parsed.get("p_wait"),
        "p_protect": parsed.get("p_protect"),
        "remaining_quota": parsed.get("remaining_quota"),
        "latency_us": parsed.get("latency_us"),
        "parsed": parsed,
        "engine_digest": eng.executable_digest,
    }


def batch_native_risk_gate(
    capabilities: Dict[str, DiscoveredEngine],
    state_dir: pathlib.Path,
    tuples: List[Tuple[int, int, int, int, int, int, int, int]],
) -> List[Dict[str, Any]]:
    eng, exe_path = require_available_engine(capabilities, "risk_gate")
    scratch = create_run_scratch_dir(state_dir, "risk_gate_batch")
    stdin_lines = "\n".join(" ".join(str(v) for v in row) for row in tuples) + "\n"
    res = run_bounded_subprocess(
        [str(exe_path), "--batch"],
        cwd=scratch,
        timeout_s=DEADLINE_POLICY_EVAL,
        stdin_bytes=stdin_lines.encode("ascii"),
    )
    if res.returncode != 0:
        raise HarnessError("INCOMPATIBLE", f"mekshield-risk-gate --batch exited with code {res.returncode}.")
    out: List[Dict[str, Any]] = []
    for line in res.stdout.decode("utf-8", errors="strict").splitlines():
        if line.strip():
            out.append(parse_native_json(line.encode("utf-8"), context="risk_gate_batch"))
    if len(out) != len(tuples):
        raise HarnessError(
            "INCOMPATIBLE",
            f"mekshield-risk-gate --batch row count mismatch: expected {len(tuples)}, got {len(out)}.",
        )
    return out


def monotonicity_native_risk_gate(
    capabilities: Dict[str, DiscoveredEngine],
    state_dir: pathlib.Path,
    *,
    h: int,
    n: int,
    cn: int,
    cd: int,
    delta: int,
) -> Dict[str, Any]:
    eng, exe_path = require_available_engine(capabilities, "risk_gate")
    scratch = create_run_scratch_dir(state_dir, "risk_gate_mono")
    argv = [str(exe_path), "--monotonicity", str(h), str(n), str(cn), str(cd), str(delta)]
    res = run_bounded_subprocess(argv, cwd=scratch, timeout_s=DEADLINE_POLICY_EVAL)
    if res.returncode != 0:
        raise HarnessError("INCOMPATIBLE", f"mekshield-risk-gate --monotonicity exited with code {res.returncode}.")
    parsed = parse_native_json(res.stdout, context="risk_gate_mono")
    return {
        "returncode": res.returncode,
        "monotone": bool(parsed.get("monotone", False)),
        "parsed": parsed,
        "engine_digest": eng.executable_digest,
    }
