"""Native mek-attest-verify v2.0.0 adapter (Section 5.4, 11.3, APP-CRYPTO-01)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import pathlib
from typing import Any, Dict, Optional

from harness.adapters.base import parse_native_json, require_available_engine
from harness.contracts import require_digest
from harness.discovery import DiscoveredEngine
from harness.processes import DEADLINE_RECEIPT_VERIFY, create_run_scratch_dir, run_bounded_subprocess


def verify_native_receipt(
    capabilities: Dict[str, DiscoveredEngine],
    state_dir: pathlib.Path,
    *,
    receipt_path: pathlib.Path,
    pk_file_path: pathlib.Path,
    expected_artifact_sha256: str,
) -> Dict[str, Any]:
    """Run unlicensed mek-attest-verify with independently supplied pk-file and expected artifact SHA-256."""
    require_digest(expected_artifact_sha256, "expected_artifact_sha256")
    eng, exe_path = require_available_engine(capabilities, "attest")
    scratch = create_run_scratch_dir(state_dir, "attest_verify")
    argv = [
        str(exe_path),
        "--receipt",
        str(receipt_path),
        "--pk-file",
        str(pk_file_path),
        "--expected-artifact-sha256",
        expected_artifact_sha256,
        "--json",
    ]
    res = run_bounded_subprocess(argv, cwd=scratch, timeout_s=DEADLINE_RECEIPT_VERIFY)
    parsed = parse_native_json(res.stdout, context="attest")

    # APP-CRYPTO-01: Require reason_code == "OK" and extract five_digests.executed_artifact_sha256 + signer_pk_sha256.
    reason_code = parsed.get("reason_code")
    five = parsed.get("five_digests")
    executed_art: Optional[str] = None
    if isinstance(five, dict) and isinstance(five.get("executed_artifact_sha256"), str):
        executed_art = five["executed_artifact_sha256"].lower()
    signer_pk_sha256 = parsed.get("signer_pk_sha256") if isinstance(parsed.get("signer_pk_sha256"), str) else None

    artifact_matches = executed_art is not None and executed_art == expected_artifact_sha256
    valid = bool(
        res.returncode == 0
        and parsed.get("valid") is True
        and reason_code == "OK"
        and artifact_matches
    )
    return {
        "valid": valid,
        "returncode": res.returncode,
        "reason_code": reason_code,
        "observed_artifact_digest": executed_art,
        "signer_pk_sha256": signer_pk_sha256,
        "parsed": parsed,
        "engine_digest": eng.executable_digest,
    }
