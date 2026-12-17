"""Native mek-edgessm v1.0 adapter: verify, compare, and inject_nan (Section 5.5)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import pathlib
import re
from typing import Any, Dict, List, Optional, Tuple

from harness.adapters.base import format_decimal_str, parse_native_json, require_available_engine
from harness.canonical import domain_digest
from harness.config import host_arch_id
from harness.contracts import generate_id
from harness.discovery import DiscoveredEngine
from harness.errors import HarnessError
from harness.evidence import make_evidence
from harness.processes import DEADLINE_NATIVE_SELFTEST, create_run_scratch_dir, run_bounded_subprocess


_NAN_RC_RE = re.compile(r"rc=(-?\d+)")


def run_edgessm(
    capabilities: Dict[str, DiscoveredEngine],
    state_dir: pathlib.Path,
    *,
    operation: str,
    model: Optional[str] = None,
    quantization: Optional[str] = None,
    seq_len: Optional[int] = None,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    eng, exe_path = require_available_engine(capabilities, "edgessm")
    scratch = create_run_scratch_dir(state_dir, f"edgessm_{operation}")

    if operation == "verify":
        argv = [str(exe_path), "--verify"]
        res = run_bounded_subprocess(argv, cwd=scratch, timeout_s=DEADLINE_NATIVE_SELFTEST)
        if res.returncode != 0:
            raise HarnessError("INCOMPATIBLE", f"mek-edgessm --verify failed with code {res.returncode}.")
        parsed = parse_native_json(res.stdout, context="edgessm_verify")
        if not isinstance(parsed, dict):
            raise HarnessError("INCOMPATIBLE", "mek-edgessm --verify returned non-object JSON.")
        raw_nan_rc = parsed.get("nan_guard_rc")
        nan_rc = raw_nan_rc if type(raw_nan_rc) is int else None
        quantities: List[Dict[str, str]] = []
        for k, name, unit in (
            ("edgessm_state_bytes", "edgessm_state_bytes", "bytes"),
            ("attn_full_kv_8k_bytes", "attn_full_kv_8k_bytes", "bytes"),
            ("fp32_max_logit_err", "fp32_max_logit_err", "abs"),
            ("q8_max_logit_err", "q8_max_logit_err", "abs"),
        ):
            if k in parsed and parsed[k] is not None:
                quantities.append({"name": name, "value": format_decimal_str(parsed[k]), "unit": unit})
        # P0-11: Require strict ok===True, valid nan_guard_rc==-4, and complete measured quantities.
        ok = bool(parsed.get("ok") is True and nan_rc == -4 and len(quantities) >= 2)
    elif operation == "compare":
        if model not in ("edgessm", "attn_full_kv"):
            raise HarnessError("INVALID_FIELD", "model must be edgessm or attn_full_kv.", field="model")
        if quantization != "q8":
            raise HarnessError("INVALID_FIELD", "quantization must be q8.", field="quantization")
        if seq_len is None or not (1 <= seq_len <= 1048576):
            raise HarnessError("INVALID_FIELD", "seq_len must be within 1..1048576.", field="seq_len")
        argv = [str(exe_path), "--model", model, "--mode", quantization, "--seq-len", str(seq_len)]
        res = run_bounded_subprocess(argv, cwd=scratch, timeout_s=DEADLINE_NATIVE_SELFTEST)
        if res.returncode != 0:
            raise HarnessError("INCOMPATIBLE", f"mek-edgessm compare exited with code {res.returncode}.")
        parsed = parse_native_json(res.stdout, context="edgessm_compare")
        if not isinstance(parsed, dict):
            raise HarnessError("INCOMPATIBLE", "mek-edgessm compare returned non-object JSON.")
        nan_rc = None
        quantities = []
        for k, name, unit in (
            ("state_bytes", "state_bytes", "bytes"),
            ("total_decode_ms", "total_decode_ms", "ms"),
            ("steady_state_tok_per_sec", "steady_state_tok_per_sec", "tok/s"),
            ("step_latency_p50_us", "step_latency_p50_us", "us"),
            ("peak_rss_bytes", "peak_rss_bytes", "bytes"),
        ):
            if k in parsed and parsed[k] is not None:
                quantities.append({"name": name, "value": format_decimal_str(parsed[k]), "unit": unit})
        non_finite_ok = type(parsed.get("non_finite_count")) is int and parsed["non_finite_count"] == 0
        steps_ok = type(parsed.get("measured_steps")) is int and parsed["measured_steps"] == seq_len
        ok = bool(non_finite_ok and steps_ok and len(quantities) >= 3)
    elif operation == "inject_nan":
        argv = [str(exe_path), "--inject-nan"]
        res = run_bounded_subprocess(argv, cwd=scratch, timeout_s=DEADLINE_NATIVE_SELFTEST)
        # Keep OS exit status distinct from nan_guard_rc (Section 5.5).
        combined = (res.stdout + b"\n" + res.stderr).decode("utf-8", errors="replace")
        nan_rc = None
        if res.stdout.strip().startswith(b"{"):
            try:
                p = parse_native_json(res.stdout, context="edgessm_nan")
                if "nan_guard_rc" in p:
                    nan_rc = int(p["nan_guard_rc"])
            except HarnessError:
                pass
        if nan_rc is None:
            m = _NAN_RC_RE.search(combined)
            if m:
                nan_rc = int(m.group(1))
        quantities = [
            {"name": "process_exit_status", "value": str(res.returncode), "unit": "rc"},
            {"name": "elapsed_ms", "value": format_decimal_str(res.elapsed_ns / 1_000_000.0), "unit": "ms"},
        ]
        ok = bool(res.returncode != 0 and nan_rc == -4)
    else:
        raise HarnessError("INVALID_FIELD", f"Unsupported edgessm operation: {operation}", field="operation")

    run_id = generate_id()
    result = {
        "run_id": run_id,
        "operation": operation,
        "model": model,
        "host_arch": host_arch_id(),
        "seq_len": seq_len,
        "quantities": quantities,
        "nan_guard_rc": nan_rc,
        "engine_digest": str(eng.executable_digest),
    }
    ev = make_evidence(
        e2={
            "kind": "E2-NATIVE",
            "status": "VERIFIED" if ok else "FAILED",
            "freshness": "SESSION",
            "run_id": run_id,
            "measurement_digest": domain_digest("mekreflect.edgessm.v1", result),
        }
    )
    return result, ev
