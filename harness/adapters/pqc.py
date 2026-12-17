"""Native mek-pqc v2.1.0 adapter: selftest and calibrated dudect --quick (Section 5.4, 5.15, MEK-D8-05, APP-CRYPTO-03)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import math
import pathlib
from typing import Any, Dict, List, Optional, Tuple

from harness.adapters.base import format_decimal_str, parse_native_json, require_available_engine
from harness.discovery import DiscoveredEngine
from harness.errors import HarnessError
from harness.filesystem import read_jailed_bytes
from harness.processes import (
    DEADLINE_NATIVE_SELFTEST,
    DEADLINE_TIMING_QUICK,
    create_run_scratch_dir,
    run_bounded_subprocess,
)
from harness.timing import classify_timing_evidence


def run_pqc_selftest(capabilities: Dict[str, DiscoveredEngine], state_dir: pathlib.Path) -> Dict[str, Any]:
    """Run mek-pqc selftest and strictly verify JSON self-test invariants (MEK-D8-05)."""
    eng, exe_path = require_available_engine(capabilities, "pqc")
    scratch = create_run_scratch_dir(state_dir, "pqc_selftest")
    argv = [str(exe_path)]
    if eng.license_path is not None:
        argv.extend(["--license", str(eng.license_path)])
    argv.append("selftest")
    res = run_bounded_subprocess(argv, cwd=scratch, timeout_s=DEADLINE_NATIVE_SELFTEST)
    parsed: Any = None
    json_ok = False
    if res.stdout.strip():
        try:
            parsed = parse_native_json(res.stdout, context="pqc_selftest")
            if isinstance(parsed, dict):
                json_ok = bool(
                    parsed.get("ok") is True
                    and parsed.get("drbg_sp800_90a_ok") is True
                    and parsed.get("post_negctl_caught") is True
                    and parsed.get("ssp_zeroization_ok") is True
                )
        except HarnessError:
            json_ok = False
    quantities: List[Dict[str, str]] = [
        {"name": "elapsed_ms", "value": format_decimal_str(res.elapsed_ns / 1_000_000.0), "unit": "ms"}
    ]
    if isinstance(parsed, dict) and isinstance(parsed.get("post_cast_vectors"), int):
        quantities.append({"name": "post_cast_vectors", "value": str(parsed["post_cast_vectors"]), "unit": "count"})
    return {
        "ok": bool(res.returncode == 0 and json_ok),
        "parsed": parsed,
        "quantities": quantities,
        "engine_digest": eng.executable_digest,
        "elapsed_ns": res.elapsed_ns,
    }


def run_pqc_dudect_quick(
    capabilities: Dict[str, DiscoveredEngine],
    state_dir: pathlib.Path,
    *,
    timeout_s: float = DEADLINE_TIMING_QUICK,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Run mek-pqc dudect --quick --out in a fresh unique scratch dir with exact finalized digest (P0-12, APP-CRYPTO-03)."""
    eng, exe_path = require_available_engine(capabilities, "pqc")
    # create_run_scratch_dir allocates a fresh unique O_EXCL directory per invocation so stale files can never exist.
    scratch = create_run_scratch_dir(state_dir, "pqc_dudect")
    out_json = scratch / "dudect_out.json"
    if out_json.exists() or out_json.is_symlink():
        raise HarnessError("SAFETY_REJECTION", "Scratch directory unexpectedly contained pre-existing dudect output.")
    argv = [str(exe_path)]
    if eng.license_path is not None:
        argv.extend(["--license", str(eng.license_path)])
    argv.extend(["dudect", "--quick", "--out", str(out_json)])
    res = run_bounded_subprocess(argv, cwd=scratch, timeout_s=timeout_s)

    max_abs_t: Optional[str] = None
    class_counts: Optional[List[int]] = None
    traces_per_target: Optional[int] = None
    posctl_abs_t: Optional[float] = None
    target_count = 0
    calibration_ok = False

    # APP-CRYPTO-03 & P0-12: Require freshly created non-symlink regular output file; never infer missing class_counts!
    if res.returncode == 0 and out_json.is_file() and not out_json.is_symlink():
        try:
            raw, _ = read_jailed_bytes(scratch, [out_json.name], max_bytes=512 * 1024)
            parsed = parse_native_json(raw, context="pqc_dudect")
        except HarnessError:
            parsed = None

        if isinstance(parsed, dict):
            targets = parsed.get("targets")
            clean_ts: List[float] = []
            posctl_ts: List[float] = []
            if isinstance(targets, list) and targets:
                target_count = len(targets)
                for item in targets:
                    if not isinstance(item, dict) or "max_abs_t" not in item:
                        clean_ts = []
                        break
                    val = abs(float(item["max_abs_t"]))
                    if not math.isfinite(val):
                        clean_ts = []
                        break
                    if bool(item.get("is_posctl", False)):
                        posctl_ts.append(val)
                    else:
                        clean_ts.append(val)

            reported_clean = parsed.get("max_clean_abs_t")
            reported_posctl = parsed.get("posctl_abs_t")
            if type(parsed.get("traces_per_target")) is int and parsed["traces_per_target"] > 0:
                traces_per_target = int(parsed["traces_per_target"])
            raw_cc = parsed.get("class_counts")
            # P0-12: Preserve missing class_counts as None (unknown); NEVER synthesize traces_per_target // 2!
            if (
                isinstance(raw_cc, list)
                and len(raw_cc) == 2
                and type(raw_cc[0]) is int
                and type(raw_cc[1]) is int
                and raw_cc[0] >= 0
                and raw_cc[1] >= 0
            ):
                class_counts = [raw_cc[0], raw_cc[1]]

            if clean_ts and reported_clean is not None and reported_posctl is not None:
                rep_c = abs(float(reported_clean))
                rep_p = abs(float(reported_posctl))
                calc_c = max(clean_ts)
                posctl_abs_t = rep_p if not posctl_ts else min(rep_p, max(posctl_ts))
                if math.isfinite(rep_c) and math.isfinite(posctl_abs_t) and posctl_abs_t >= 4.5:
                    calibration_ok = True
                    worst_clean = max(rep_c, calc_c)
                    max_abs_t = format_decimal_str(worst_clean)

    extra_fields = {
        "traces_per_target": traces_per_target,
        "target_count": target_count,
        "posctl_abs_t": format_decimal_str(posctl_abs_t) if posctl_abs_t is not None else None,
        "calibration_ok": calibration_ok,
    }
    report, ev = classify_timing_evidence(
        max_abs_t=max_abs_t if calibration_ok else None,
        class_counts=class_counts,
        procedure="mek-pqc dudect --quick",
        quick=True,
        threshold_origin="dudect_welch_t_4.5_sigma",
        stopping_rule="fixed_quick_trace_budget",
        qualified_negative_procedure=False,
        engine_digest=str(eng.executable_digest),
        freshness="SESSION",
        extra_fields=extra_fields,
    )
    return report, ev
