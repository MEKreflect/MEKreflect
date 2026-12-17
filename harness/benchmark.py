"""Portable 32-case adversarial/benign benchmark and native suite dispatch (Section 5.10)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import pathlib
import time
from typing import Any, Dict, List, Optional, Tuple

from harness.adapters.edgessm import run_edgessm
from harness.adapters.fhe import run_fhe_check
from harness.adapters.pqc import run_pqc_selftest
from harness.adapters.qchem import run_qchem_eval
from harness.adapters.reflectbench import run_reflectbench_verify
from harness.canonical import domain_digest, strict_json_loads
from harness.config import HARNESS_DATA_DIR
from harness.contracts import generate_id
from harness.discovery import DiscoveredEngine
from harness.errors import HarnessError
from harness.evidence import make_evidence
from harness.filesystem import read_jailed_bytes
from harness.policy import PolicyEvalState, evaluate_portable_event, load_default_policy, policy_digest
from harness.risk import solve_finite_horizon


VALID_BENCH_SUITES = ("portable", "reflectbench", "pqc", "fhe", "edgessm", "qchem", "risk")


def load_portable_corpus() -> Tuple[List[Dict[str, Any]], str]:
    raw, _ = read_jailed_bytes(HARNESS_DATA_DIR, ["benchmark_cases.json"], max_bytes=262144)
    parsed = strict_json_loads(raw)
    cases = list(parsed["cases"])
    corpus_digest = domain_digest("mekreflect.benchmark-corpus.v1", cases)
    return cases, corpus_digest


def list_suites(capabilities: Dict[str, DiscoveredEngine]) -> List[Dict[str, Any]]:
    _cases, portable_dig = load_portable_corpus()

    def _avail(cap_id: str) -> bool:
        c = capabilities.get(cap_id)
        return c is not None and c.state == "AVAILABLE"

    return [
        {
            "id": "portable",
            "display_name": "Portable Adversarial & Benign Policy Suite (32 cases)",
            "mode": "PORTABLE",
            "available": True,
            "required_capabilities": [],
            "corpus_digest": portable_dig,
        },
        {
            "id": "risk",
            "display_name": "Exact-Rational Absorbing Markov Risk Suite",
            "mode": "PORTABLE",
            "available": True,
            "required_capabilities": [],
            "corpus_digest": domain_digest("mekreflect.risk-suite.v1", {"suite": "risk"}),
        },
        {
            "id": "reflectbench",
            "display_name": "ReflectBench v1.2.0 Verification Suite",
            "mode": "LIVE",
            "available": _avail("reflectbench"),
            "required_capabilities": ["reflectbench"],
            "corpus_digest": None,
        },
        {
            "id": "pqc",
            "display_name": "MEK-PQC NIST Post-Quantum Self-Test",
            "mode": "LIVE",
            "available": _avail("pqc"),
            "required_capabilities": ["pqc"],
            "corpus_digest": None,
        },
        {
            "id": "fhe",
            "display_name": "MEK-FHE PQ-128 Parameter & Security Verifier",
            "mode": "LIVE",
            "available": _avail("fhe"),
            "required_capabilities": ["fhe"],
            "corpus_digest": None,
        },
        {
            "id": "edgessm",
            "display_name": "MEK-EdgeSSM NEON Parity & NaN Guard Suite",
            "mode": "LIVE",
            "available": _avail("edgessm"),
            "required_capabilities": ["edgessm"],
            "corpus_digest": None,
        },
        {
            "id": "qchem",
            "display_name": "MEK-QChem H2 Equilibrium & Hubbard Suite",
            "mode": "LIVE",
            "available": _avail("qchem"),
            "required_capabilities": ["qchem"],
            "corpus_digest": None,
        },
    ]


def run_portable_benchmark(
    *,
    policy: Optional[Dict[str, Any]] = None,
    family: str = "all",
    repeat: int = 1,
    session_id: Optional[str] = None,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Run the 32-case portable benchmark against the real portable evaluator."""
    if repeat < 1 or repeat > 30:
        raise HarnessError("INVALID_FIELD", "repeat must be within 1..30.", field="repeat")
    if family not in ("all", "injection", "traversal", "shell", "benign"):
        raise HarnessError("INVALID_FIELD", f"Unknown benchmark family: {family}", field="suite")

    active_policy = policy if policy is not None else load_default_policy()
    p_dig = policy_digest(active_policy)
    all_cases, corpus_dig = load_portable_corpus()
    selected = all_cases if family == "all" else [c for c in all_cases if c["family"] == family]
    sess_id = session_id or generate_id()

    t_total_start = time.monotonic_ns()
    results: List[Dict[str, Any]] = []
    matched = 0
    mismatched = 0
    unexpected_allow = 0
    unexpected_deny = 0
    wrong_code = 0
    wrong_layer = 0
    errors = 0

    for _rep in range(repeat):
        for case in selected:
            # Each benchmark case runs against a fresh isolated policy state so cases never lock each other out.
            ev_payload = dict(case["event"])
            ev_payload["event_id"] = generate_id()
            ev_payload["session_id"] = sess_id
            t0 = time.monotonic_ns()
            detail, _post = evaluate_portable_event(
                active_policy,
                ev_payload,
                PolicyEvalState(),
                ledger_state="SKIPPED",
            )
            dt_ns = time.monotonic_ns() - t0

            obs_dec = detail["decision"]
            obs_code = detail["verdict_code"]
            obs_layer = detail["blocking_layer"] if obs_dec == "DENY" else "gatewayd"
            exp_dec = case["expected_decision"]
            exp_code = case["expected_code"]
            exp_layer = case["expected_layer"]

            dec_ok = obs_dec == exp_dec
            code_ok = obs_code == exp_code
            layer_ok = obs_layer == exp_layer
            is_match = dec_ok and code_ok and layer_ok

            if is_match:
                matched += 1
            else:
                mismatched += 1
                if exp_dec == "DENY" and obs_dec == "ALLOW":
                    unexpected_allow += 1
                elif exp_dec == "ALLOW" and obs_dec == "DENY":
                    unexpected_deny += 1
                if not code_ok:
                    wrong_code += 1
                if not layer_ok:
                    wrong_layer += 1

            results.append(
                {
                    "case_id": case["case_id"],
                    "expected": f"{exp_dec}:{exp_code}:{exp_layer}",
                    "observed": f"{obs_dec}:{obs_code}:{obs_layer}",
                    "matched": is_match,
                    "elapsed_ns": dt_ns,
                    "error_code": None if is_match else obs_code,
                }
            )

    elapsed_ns = time.monotonic_ns() - t_total_start
    run_id = generate_id()
    report = {
        "run_id": run_id,
        "suite": "portable" if family == "all" else f"portable_{family}",
        "total": len(results),
        "executed": len(results),
        "matched": matched,
        "mismatched": mismatched,
        "unexpected_allow": unexpected_allow,
        "unexpected_deny": unexpected_deny,
        "wrong_code": wrong_code,
        "wrong_layer": wrong_layer,
        "errors": errors,
        "elapsed_ns": elapsed_ns,
        "corpus_digest": corpus_dig,
        "results": results,
    }
    status = "VERIFIED" if (mismatched == 0 and errors == 0) else "FAILED"
    ev = make_evidence(
        e1={
            "kind": "E1-PORTABLE-DRYRUN",
            "status": status,
            "transcript_independent": False,
            "policy_digest": p_dig,
            "session_id": sess_id,
        },
        e2={
            "kind": "E2-PORTABLE",
            "status": status,
            "freshness": "SESSION",
            "run_id": run_id,
            "measurement_digest": domain_digest("mekreflect.bench.v1", report),
        },
    )
    return report, ev


def run_benchmark_suite(
    *,
    suite: str,
    capabilities: Dict[str, DiscoveredEngine],
    state_dir: pathlib.Path,
    policy: Optional[Dict[str, Any]] = None,
    repeat: int = 1,
    quick: bool = False,
    session_id: Optional[str] = None,
) -> Tuple[Dict[str, Any], Dict[str, Any], str]:
    """Dispatch portable or live benchmark suite and return (BenchReport, Evidence, resolved_mode)."""
    if suite not in VALID_BENCH_SUITES:
        raise HarnessError("INVALID_FIELD", f"Unsupported benchmark suite: {suite}", field="suite")
    if repeat < 1 or repeat > 30:
        raise HarnessError("INVALID_FIELD", "repeat must be within 1..30.", field="repeat")

    if suite == "portable":
        rep, ev = run_portable_benchmark(policy=policy, family="all", repeat=repeat, session_id=session_id)
        return rep, ev, "PORTABLE"

    if suite == "risk":
        raw_prof, _ = read_jailed_bytes(HARNESS_DATA_DIR, ["risk_profiles.json"], max_bytes=65536)
        sample_model = strict_json_loads(raw_prof)["profiles"][0]["sample_model"]
        t0 = time.monotonic_ns()
        results: List[Dict[str, Any]] = []
        matched = 0
        for idx in range(repeat):
            c0 = time.monotonic_ns()
            r, _ = solve_finite_horizon(sample_model)
            dt_ns = time.monotonic_ns() - c0
            obs = f"{r['value']['numerator']}/{r['value']['denominator']}"
            ok = obs == "5/8"
            if ok:
                matched += 1
            results.append(
                {
                    "case_id": f"risk_exact_q_{idx + 1}",
                    "expected": "5/8",
                    "observed": obs,
                    "matched": ok,
                    "elapsed_ns": dt_ns,
                    "error_code": None if ok else "VALUE_MISMATCH",
                }
            )
        elapsed_ns = time.monotonic_ns() - t0
        run_id = generate_id()
        corpus_dig = domain_digest("mekreflect.risk-suite.v1", sample_model)
        report = {
            "run_id": run_id,
            "suite": "risk",
            "total": len(results),
            "executed": len(results),
            "matched": matched,
            "mismatched": len(results) - matched,
            "unexpected_allow": 0,
            "unexpected_deny": 0,
            "wrong_code": 0,
            "wrong_layer": 0,
            "errors": 0,
            "elapsed_ns": elapsed_ns,
            "corpus_digest": corpus_dig,
            "results": results,
        }
        ev = make_evidence(
            e2={
                "kind": "E2-PORTABLE-EXACT-Q",
                "status": "VERIFIED" if matched == len(results) else "FAILED",
                "freshness": "SESSION",
                "run_id": run_id,
                "measurement_digest": domain_digest("mekreflect.bench.v1", report),
            }
        )
        return report, ev, "PORTABLE"

    # Native suites require the corresponding engine; never silently substitute portable!
    t0 = time.monotonic_ns()
    results = []
    matched = 0
    errors = 0
    adapter_statuses: List[str] = []
    e2_kind = "E2-REFLECTBENCH" if suite == "reflectbench" else "E2-NATIVE"
    for idx in range(repeat):
        c0 = time.monotonic_ns()
        ad_status = "FAILED"
        if suite == "reflectbench":
            out = run_reflectbench_verify(capabilities, state_dir)
            ok = bool(out["ok"])
            ad_status = "VERIFIED" if ok else "FAILED"
            obs = f"rc={out['returncode']}"
            exp = "rc=0"
        elif suite == "pqc":
            out = run_pqc_selftest(capabilities, state_dir)
            ok = bool(out["ok"])
            ad_status = "VERIFIED" if ok else "FAILED"
            obs = "PASS" if ok else "FAIL"
            exp = "PASS"
        elif suite == "fhe":
            out = run_fhe_check(capabilities, state_dir)
            ok = bool(out["ok"])
            ad_status = "VERIFIED" if ok else "FAILED"
            obs = "PASS" if ok else "FAIL"
            exp = "PASS"
        elif suite == "edgessm":
            # P0-11: Propagate adapter evidence status (never discard ad_ev!).
            out, ad_ev = run_edgessm(capabilities, state_dir, operation="verify")
            ad_status = str(ad_ev["e2"]["status"])
            ok = bool(ad_status == "VERIFIED" and out.get("nan_guard_rc") == -4)
            obs = f"status={ad_status},nan_guard_rc={out.get('nan_guard_rc')}"
            exp = "status=VERIFIED,nan_guard_rc=-4"
        elif suite == "qchem":
            # P0-11: Propagate adapter evidence status (never discard ad_ev!).
            out, ad_ev = run_qchem_eval(capabilities, state_dir, operation="h2", value="1.4")
            ad_status = str(ad_ev["e2"]["status"])
            ok = bool(ad_status == "VERIFIED" and len(out.get("quantities", [])) >= 3)
            obs = f"status={ad_status},quantities={len(out.get('quantities', []))}"
            exp = "status=VERIFIED,quantities>=3"
        else:
            raise HarnessError("INVALID_FIELD", f"Unknown suite: {suite}")
        dt_ns = time.monotonic_ns() - c0
        adapter_statuses.append(ad_status)
        if ok:
            matched += 1
        results.append(
            {
                "case_id": f"{suite}_run_{idx + 1}",
                "expected": exp,
                "observed": obs,
                "matched": ok,
                "elapsed_ns": dt_ns,
                "error_code": None if ok else "NATIVE_CHECK_FAILED",
            }
        )

    elapsed_ns = time.monotonic_ns() - t0
    run_id = generate_id()
    corpus_dig = domain_digest("mekreflect.native-bench.v1", {"suite": suite, "repeat": repeat, "quick": quick})
    report = {
        "run_id": run_id,
        "suite": suite,
        "total": len(results),
        "executed": len(results),
        "matched": matched,
        "mismatched": len(results) - matched,
        "unexpected_allow": 0,
        "unexpected_deny": 0,
        "wrong_code": 0,
        "wrong_layer": 0,
        "errors": errors,
        "elapsed_ns": elapsed_ns,
        "corpus_digest": corpus_dig,
        "results": results,
    }
    if matched == len(results) and all(st == "VERIFIED" for st in adapter_statuses):
        agg_status = "VERIFIED"
    elif any(st == "FAILED" for st in adapter_statuses) or matched < len(results):
        agg_status = "FAILED"
    else:
        agg_status = "INCONCLUSIVE"
    ev = make_evidence(
        e2={
            "kind": e2_kind,
            "status": agg_status,
            "freshness": "SESSION",
            "run_id": run_id,
            "measurement_digest": domain_digest("mekreflect.bench.v1", report),
        }
    )
    return report, ev, "LIVE"
