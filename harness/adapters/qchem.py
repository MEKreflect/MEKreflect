"""Native mek-qchem v1.1 adapter: h2, lih, hubbard, buckingham_pi, and bounded sweeps (Section 5.5)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import pathlib
import re
from decimal import Decimal
from typing import Any, Callable, Dict, List, Optional, Tuple

from harness.adapters.base import format_decimal_str, parse_native_json, require_available_engine
from harness.canonical import domain_digest
from harness.contracts import generate_id, require_decimal
from harness.discovery import DiscoveredEngine
from harness.errors import HarnessError
from harness.evidence import make_evidence
from harness.processes import DEADLINE_QCHEM_SINGLE, create_run_scratch_dir, run_bounded_subprocess


_BUCKINGHAM_GRAMMAR_RE = re.compile(
    r"^(?:-?\d+,){6}-?\d+:-?\d+(?:;(?:-?\d+,){6}-?\d+:-?\d+)*$"
)


def run_qchem_eval(
    capabilities: Dict[str, DiscoveredEngine],
    state_dir: pathlib.Path,
    *,
    operation: str,
    value: str,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    eng, exe_path = require_available_engine(capabilities, "qchem")
    scratch = create_run_scratch_dir(state_dir, f"qchem_{operation}")
    argv: List[str] = [str(exe_path)]
    if eng.license_path is not None:
        argv.extend(["--license", str(eng.license_path)])
    argv.append("--json")

    if operation in ("h2", "lih"):
        dec = require_decimal(value, "value", positive=True)
        argv.extend([operation, dec])
        input_str = dec
    elif operation == "hubbard":
        dec = require_decimal(value, "value", positive=False)
        argv.extend(["--hubbard-u", dec])
        input_str = dec
    elif operation == "buckingham_pi":
        if not isinstance(value, str) or not value or len(value.encode("utf-8")) > 256:
            raise HarnessError("INVALID_FIELD", "Dimensional expression must be 1..256 UTF-8 bytes.", field="value")
        if not _BUCKINGHAM_GRAMMAR_RE.match(value):
            raise HarnessError(
                "INVALID_FIELD",
                "Dimensional expression must match 'm,l,t,i,th,n,j:exp;...' integer SI tuple grammar.",
                field="value",
            )
        argv.extend(["--buckingham-pi", value])
        input_str = value
    else:
        raise HarnessError("INVALID_FIELD", f"Unsupported qchem operation: {operation}", field="operation")

    res = run_bounded_subprocess(argv, cwd=scratch, timeout_s=DEADLINE_QCHEM_SINGLE)
    if res.returncode not in (0, 1):
        raise HarnessError("INCOMPATIBLE", f"mek-qchem exited unexpectedly with status {res.returncode}.")
    parsed = parse_native_json(res.stdout, context="qchem")
    if not isinstance(parsed, dict):
        raise HarnessError("INCOMPATIBLE", "mek-qchem returned non-object JSON.")

    quantities: List[Dict[str, str]] = []
    contract_ok = False
    if operation == "h2":
        required_keys = ("R_bohr", "E_hf_Ha", "E_fci_4q_jw_Ha")
        for key, name, unit in (
            ("R_bohr", "r_bohr", "bohr"),
            ("E_hf_Ha", "e_hf", "Ha"),
            ("E_fci_4q_jw_Ha", "e_fci_4q_jw", "Ha"),
            ("E_fci_2q_tapered_Ha", "e_fci_2q_tapered", "Ha"),
            ("taper_diff_Ha", "taper_diff", "Ha"),
        ):
            if key in parsed and parsed[key] is not None:
                quantities.append({"name": name, "value": format_decimal_str(parsed[key]), "unit": unit})
        contract_ok = all(k in parsed and parsed[k] is not None for k in required_keys)
    elif operation == "lih":
        required_keys = ("R_ang", "E_hf_Ha", "E_fci_6q_jw_Ha")
        for key, name, unit in (
            ("R_ang", "r_ang", "angstrom"),
            ("E_hf_Ha", "e_hf", "Ha"),
            ("E_fci_6q_jw_Ha", "e_fci_6q_jw", "Ha"),
            ("jw_vs_sector_diff_Ha", "jw_vs_sector_diff", "Ha"),
        ):
            if key in parsed and parsed[key] is not None:
                quantities.append({"name": name, "value": format_decimal_str(parsed[key]), "unit": unit})
        contract_ok = all(k in parsed and parsed[k] is not None for k in required_keys)
    elif operation == "hubbard":
        required_keys = ("U_over_t", "E0_exact", "E0_lanczos")
        for key, name, unit in (
            ("U_over_t", "u_over_t", "dimensionless"),
            ("E0_exact", "e0_exact", "t"),
            ("E0_lanczos", "e0_lanczos", "t"),
            ("exact_strang_err", "exact_strang_err", "t"),
            ("exact_lie_err", "exact_lie_err", "t"),
        ):
            if key in parsed and parsed[key] is not None:
                quantities.append({"name": name, "value": format_decimal_str(parsed[key]), "unit": unit})
        contract_ok = all(k in parsed and parsed[k] is not None for k in required_keys)
    elif operation == "buckingham_pi":
        dim_val = parsed.get("dimensionless")
        if type(dim_val) is bool:
            quantities.append(
                {
                    "name": "dimensionless",
                    "value": "1" if dim_val else "0",
                    "unit": "boolean",
                }
            )
            contract_ok = True
        if "n_vars" in parsed and type(parsed["n_vars"]) is int:
            quantities.append({"name": "n_vars", "value": str(parsed["n_vars"]), "unit": "count"})

    ok_field = parsed.get("ok")
    if ok_field is not None and type(ok_field) is not bool:
        contract_ok = False
    ok_flag = bool(
        contract_ok
        and (ok_field is True if ok_field is not None else res.returncode == 0)
        and (res.returncode == 0 or (operation == "buckingham_pi" and res.returncode == 1 and contract_ok))
    )

    run_id = generate_id()
    result = {
        "run_id": run_id,
        "operation": operation,
        "input": input_str,
        "ok": ok_flag,
        "quantities": quantities,
        "engine_digest": str(eng.executable_digest),
        "elapsed_ns": res.elapsed_ns,
    }
    ev = make_evidence(
        e2={
            "kind": "E2-NATIVE",
            "status": "VERIFIED" if ok_flag else "FAILED",
            "freshness": "SESSION",
            "run_id": run_id,
            "measurement_digest": domain_digest("mekreflect.qchem.v1", result),
        }
    )
    return result, ev


def compute_sweep_coordinates(start_dec: str, stop_dec: str, points: int) -> List[str]:
    """Compute exact non-exponent decimal coordinates for a bounded dissociation sweep (2..128 points)."""
    s0 = Decimal(require_decimal(start_dec, "start", positive=True))
    s1 = Decimal(require_decimal(stop_dec, "stop", positive=True))
    if s1 <= s0:
        raise HarnessError("INVALID_FIELD", "stop must be strictly greater than start.", field="stop")
    if points < 2 or points > 128:
        raise HarnessError("INVALID_FIELD", "points must be within 2..128.", field="points")
    step = (s1 - s0) / Decimal(points - 1)
    coords: List[str] = []
    for i in range(points):
        val = s0 + step * Decimal(i)
        text = f"{val.quantize(Decimal('0.000001'))}".rstrip("0").rstrip(".")
        if not text:
            text = "0"
        coords.append(text)
    return coords
