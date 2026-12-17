"""Native mek-piercer-sdk-test v1.3 keccak256-eth-hex adapter (Section 5.5)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import pathlib
import re
from typing import Any, Dict

from harness.adapters.base import format_decimal_str, require_available_engine
from harness.discovery import DiscoveredEngine
from harness.errors import HarnessError
from harness.processes import DEADLINE_QCHEM_SINGLE, create_run_scratch_dir, run_bounded_subprocess


_EVEN_HEX_RE = re.compile(r"^(?:[0-9a-fA-F]{2})+$")
_DIGEST_OUT_RE = re.compile(r"^(?:0x)?([0-9a-fA-F]{64})$")


def run_keccak256_eth_hex(
    capabilities: Dict[str, DiscoveredEngine],
    state_dir: pathlib.Path,
    *,
    input_hex: str,
) -> Dict[str, Any]:
    if not isinstance(input_hex, str) or len(input_hex) > 8192 or not _EVEN_HEX_RE.match(input_hex):
        raise HarnessError(
            "INVALID_FIELD",
            "input_hex must be even-length hexadecimal bounded to 8192 characters.",
            field="input_hex",
        )
    eng, exe_path = require_available_engine(capabilities, "piercer")
    scratch = create_run_scratch_dir(state_dir, "piercer_keccak")
    argv = [str(exe_path)]
    if eng.license_path is not None:
        argv.extend(["--license", str(eng.license_path)])
    argv.extend(["keccak256-eth-hex", input_hex.lower()])
    res = run_bounded_subprocess(argv, cwd=scratch, timeout_s=DEADLINE_QCHEM_SINGLE)
    if res.returncode != 0:
        raise HarnessError("INCOMPATIBLE", f"mek-piercer-sdk-test failed with exit code {res.returncode}.")
    out_text = res.stdout.decode("utf-8", errors="strict").strip()
    m = _DIGEST_OUT_RE.match(out_text)
    if not m:
        raise HarnessError("INCOMPATIBLE", "Unrecognized keccak256-eth-hex output digest format.")
    digest_hex = m.group(1).lower()
    return {
        "ok": True,
        "output_hex": digest_hex,
        "quantities": [
            {"name": "input_bytes", "value": str(len(input_hex) // 2), "unit": "bytes"},
            {"name": "elapsed_ms", "value": format_decimal_str(res.elapsed_ns / 1_000_000.0), "unit": "ms"},
        ],
        "engine_digest": str(eng.executable_digest),
        "elapsed_ns": res.elapsed_ns,
    }
