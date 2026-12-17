"""Native mek-fhe v1.2 and mek-fhe-blelloch-ssm adapters (Section 5.4 & 11.3)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import pathlib
from typing import Any, Dict, List

from harness.adapters.base import format_decimal_str, parse_native_json, require_available_engine
from harness.discovery import DiscoveredEngine
from harness.processes import DEADLINE_NATIVE_SELFTEST, create_run_scratch_dir, run_bounded_subprocess


def run_fhe_check(capabilities: Dict[str, DiscoveredEngine], state_dir: pathlib.Path) -> Dict[str, Any]:
    eng, exe_path = require_available_engine(capabilities, "fhe")
    scratch = create_run_scratch_dir(state_dir, "fhe_check")
    argv = [str(exe_path)]
    if eng.license_path is not None:
        argv.extend(["--license", str(eng.license_path)])
    argv.append("verify-pq128")
    res = run_bounded_subprocess(argv, cwd=scratch, timeout_s=DEADLINE_NATIVE_SELFTEST)
    parsed = parse_native_json(res.stdout, context="fhe")
    quantities: List[Dict[str, str]] = [
        {"name": "elapsed_ms", "value": format_decimal_str(res.elapsed_ns / 1_000_000.0), "unit": "ms"}
    ]
    xval = parsed.get("heorg_v11_cross_validation")
    neg = parsed.get("negative_controls")
    noise = parsed.get("multiplicative_relin_noise_survival")
    if isinstance(xval, dict) and "rows_checked" in xval:
        quantities.append({"name": "rows_checked", "value": str(int(xval["rows_checked"])), "unit": "count"})
    # MEK-D8-05: Fail closed unless all cross-validation, negative controls, and noise survival checks pass.
    checks_ok = bool(
        isinstance(xval, dict)
        and xval.get("cross_validation_passed") is True
        and isinstance(neg, dict)
        and neg.get("all_negative_controls_passed") is True
        and isinstance(noise, dict)
        and noise.get("noise_survival_passed") is True
    )
    return {
        "ok": bool(res.returncode == 0 and checks_ok),
        "quantities": quantities,
        "parsed": parsed,
        "engine_digest": eng.executable_digest,
        "elapsed_ns": res.elapsed_ns,
    }


def run_fhe_ssm_n8192(capabilities: Dict[str, DiscoveredEngine], state_dir: pathlib.Path) -> Dict[str, Any]:
    eng, exe_path = require_available_engine(capabilities, "fhe_ssm")
    scratch = create_run_scratch_dir(state_dir, "fhe_ssm_n8192")
    res = run_bounded_subprocess([str(exe_path), "n8192"], cwd=scratch, timeout_s=DEADLINE_NATIVE_SELFTEST)
    parsed = parse_native_json(res.stdout, context="fhe_ssm")
    block = parsed.get("pq128_n8192_2layer_blelloch_poly_L16", {})
    quantities: List[Dict[str, str]] = []
    if isinstance(block, dict):
        if "elapsed_ms" in block:
            quantities.append({"name": "elapsed_ms", "value": format_decimal_str(block["elapsed_ms"]), "unit": "ms"})
        if "simd_slots" in block:
            quantities.append({"name": "simd_slots", "value": str(int(block["simd_slots"])), "unit": "slots"})
        if "layer2_mismatches" in block:
            quantities.append({"name": "layer2_mismatches", "value": str(int(block["layer2_mismatches"])), "unit": "count"})
        if "layer2_min_remaining_budget_bits" in block:
            quantities.append(
                {
                    "name": "remaining_noise_budget",
                    "value": format_decimal_str(block["layer2_min_remaining_budget_bits"]),
                    "unit": "bits",
                }
            )
    return {
        "ok": bool(res.returncode == 0 and parsed.get("overall_ok", False)),
        "quantities": quantities,
        "parsed": parsed,
        "engine_digest": eng.executable_digest,
        "elapsed_ns": res.elapsed_ns,
    }
