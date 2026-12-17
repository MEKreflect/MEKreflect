"""Native ReflectBench v1.2.0 adapter: list and pinned verify (Section 5.4, 11.3, APP-CRYPTO-04)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import pathlib
from typing import Any, Dict, Optional

from harness.adapters.base import parse_native_json, require_available_engine
from harness.discovery import DiscoveredEngine
from harness.errors import HarnessError
from harness.processes import DEADLINE_BENCH_PIPELINE, DEADLINE_NATIVE_SELFTEST, create_run_scratch_dir, run_bounded_subprocess


def run_reflectbench_list(capabilities: Dict[str, DiscoveredEngine], state_dir: pathlib.Path) -> Dict[str, Any]:
    eng, exe_path = require_available_engine(capabilities, "reflectbench")
    scratch = create_run_scratch_dir(state_dir, "reflectbench_list")
    res = run_bounded_subprocess([str(exe_path), "list"], cwd=scratch, timeout_s=DEADLINE_NATIVE_SELFTEST)
    return {
        "ok": res.returncode == 0,
        "output_lines": len(res.stdout.decode("utf-8", errors="replace").splitlines()),
        "engine_digest": str(eng.executable_digest),
        "elapsed_ns": res.elapsed_ns,
    }


def run_reflectbench_verify(
    capabilities: Dict[str, DiscoveredEngine],
    state_dir: pathlib.Path,
    *,
    manifest_path: Optional[pathlib.Path] = None,
    scorecard_path: Optional[pathlib.Path] = None,
    attestation_path: Optional[pathlib.Path] = None,
    expected_pk_file: Optional[pathlib.Path] = None,
    attest_verifier_path: Optional[pathlib.Path] = None,
) -> Dict[str, Any]:
    """Run reflect-bench verify with strictly single --expected-pk-file pin (APP-CRYPTO-04)."""
    eng, exe_path = require_available_engine(capabilities, "reflectbench")
    scratch = create_run_scratch_dir(state_dir, "reflectbench_verify")
    argv = [str(exe_path), "verify", "--json"]

    if manifest_path is not None:
        argv.extend(["--manifest", str(manifest_path)])
    if scorecard_path is not None:
        argv.extend(["--scorecard", str(scorecard_path)])

    pinned = False
    if attestation_path is not None:
        if expected_pk_file is None or not expected_pk_file.is_file():
            raise HarnessError(
                "SAFETY_REJECTION",
                "ReflectBench attestation verification requires pinned --expected-pk-file (APP-CRYPTO-04).",
            )
        # Pass ONLY --expected-pk-file (never alongside --expected-pk due to upstream elif drop).
        argv.extend(["--attestation", str(attestation_path), "--expected-pk-file", str(expected_pk_file)])
        if attest_verifier_path is not None and attest_verifier_path.is_file():
            argv.extend(["--attest-verifier", str(attest_verifier_path)])
        pinned = True

    res = run_bounded_subprocess(argv, cwd=scratch, timeout_s=DEADLINE_BENCH_PIPELINE)
    parsed: Any = None
    if res.stdout.strip():
        try:
            parsed = parse_native_json(res.stdout, context="reflectbench_verify")
        except HarnessError:
            parsed = None

    # P0-11: Require rc==0 AND valid JSON object with explicit passing status (never promote empty/malformed output).
    json_contract_ok = False
    if isinstance(parsed, dict):
        has_pass_flag = (
            parsed.get("ok") is True
            or parsed.get("verified") is True
            or parsed.get("all_passed") is True
            or parsed.get("status") == "VERIFIED"
        )
        has_fail_flag = (
            parsed.get("ok") is False
            or parsed.get("verified") is False
            or parsed.get("all_passed") is False
            or bool(parsed.get("failures"))
            or bool(parsed.get("errors"))
        )
        json_contract_ok = bool(has_pass_flag and not has_fail_flag)
        if pinned and parsed.get("attestation_verified") is False:
            json_contract_ok = False

    ok = bool(res.returncode == 0 and json_contract_ok)
    return {
        "ok": ok,
        "pinned": pinned and ok,
        "returncode": res.returncode,
        "parsed": parsed,
        "engine_digest": str(eng.executable_digest),
        "elapsed_ns": res.elapsed_ns,
    }
