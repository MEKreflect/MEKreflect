"""Native mek_audit_pack/generate_audit_pack.py adapter (Section 5.4, MEK-D8-05, APP-CRYPTO-04)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import pathlib
from typing import Any, Dict, Optional

from harness.adapters.base import parse_native_json, require_available_engine
from harness.discovery import DiscoveredEngine
from harness.errors import HarnessError
from harness.processes import DEADLINE_NATIVE_SELFTEST, create_run_scratch_dir, run_bounded_subprocess


def run_native_audit_pack(
    capabilities: Dict[str, DiscoveredEngine],
    state_dir: pathlib.Path,
    *,
    audit_log_path: pathlib.Path,
    output_html_path: pathlib.Path,
    receipt_path: Optional[pathlib.Path] = None,
    signer_pub_file: Optional[pathlib.Path] = None,
) -> Dict[str, Any]:
    """Run generate_audit_pack.py with --out-html, --json, and mandatory --signer-pub-file whenever receipt_path is given."""
    eng, script_path = require_available_engine(capabilities, "audit_pack")
    scratch = create_run_scratch_dir(state_dir, "audit_pack_gen")
    argv = [
        sys.executable,
        "-I",
        "-B",
        str(script_path),
        "--audit-log",
        str(audit_log_path),
        "--out-html",
        str(output_html_path),
        "--json",
    ]
    if receipt_path is not None:
        if not receipt_path.is_file():
            raise HarnessError("NOT_FOUND", "Specified audit-pack receipt file does not exist.")
        if signer_pub_file is None or not signer_pub_file.is_file():
            raise HarnessError(
                "SAFETY_REJECTION",
                "Audit-pack receipt verification requires pinned --signer-pub-file (APP-CRYPTO-04).",
            )
        argv.extend(
            [
                "--receipt",
                str(receipt_path),
                "--signer-pub-file",
                str(signer_pub_file),
            ]
        )

    res = run_bounded_subprocess(argv, cwd=scratch, timeout_s=DEADLINE_NATIVE_SELFTEST)
    parsed: Any = None
    if res.stdout.strip():
        try:
            parsed = parse_native_json(res.stdout, context="audit_pack")
        except HarnessError:
            parsed = None

    ok = bool(res.returncode == 0 and output_html_path.is_file() and isinstance(parsed, dict))
    if ok and isinstance(parsed, dict):
        if parsed.get("ok") is False:
            ok = False
        if receipt_path is not None:
            # Fail closed unless upstream summary explicitly confirms pinned receipt verification.
            if parsed.get("signer_pinned") is not True or parsed.get("receipt_verified") is not True:
                ok = False

    return {
        "ok": ok,
        "parsed": parsed,
        "signer_pinned": bool(signer_pub_file is not None and ok),
        "engine_digest": str(eng.executable_digest),
        "elapsed_ns": res.elapsed_ns,
    }
