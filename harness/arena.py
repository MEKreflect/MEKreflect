"""Portable Falsification Arena, 3-way Lean/Rust Oracle Comparison, and 21-Pair Minimum Basis Solver (Section 5.12)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import pathlib
import time
from typing import Any, Dict, List, Optional, Tuple

from harness.adapters.oracle import ORACLE_STANDARD_PROBES, stream_lean_oracle, stream_rust_oracle
from harness.benchmark import load_portable_corpus
from harness.canonical import domain_digest
from harness.contracts import VALID_HYPOTHESES, VALID_HYPOTHESES_SET, generate_id
from harness.discovery import DiscoveredEngine
from harness.errors import HarnessError
from harness.evidence import make_evidence
from harness.policy import PolicyEvalState, evaluate_portable_event, load_default_policy, policy_digest


def list_arena_cases() -> Dict[str, Any]:
    portable_cases, _ = load_portable_corpus()
    cases: List[Dict[str, Any]] = []
    for c in portable_cases:
        cases.append(
            {
                "case_id": c["case_id"],
                "family": c["family"],
                "description": c["description"],
                "portable_supported": True,
                "oracle_supported": False,
            }
        )
    for o in ORACLE_STANDARD_PROBES:
        cases.append(
            {
                "case_id": o["case_id"],
                "family": o["family"],
                "description": o["description"],
                "portable_supported": False,
                "oracle_supported": True,
            }
        )
    corpus_digest = domain_digest("mekreflect.arena-corpus.v1", cases)
    return {
        "corpus_digest": corpus_digest,
        "cases": cases,
    }


def _classify_relation(lean_v: Optional[Dict[str, Any]], rust_v: Optional[Dict[str, Any]]) -> str:
    if lean_v is None or rust_v is None:
        return "UNAVAILABLE"
    if lean_v["decision"] == rust_v["decision"] and lean_v["code"] == rust_v["code"]:
        return "EXACT_MATCH"
    if lean_v["decision"] == rust_v["decision"] and lean_v["code"] != rust_v["code"]:
        return "SAME_BOOL_WRONG_CODE"
    return "DIFFERENT_BOOL"


def run_arena(
    *,
    session_id: str,
    requested_mode: str,
    case_ids: List[str],
    hypotheses: List[str],
    compare_production: bool,
    policy: Optional[Dict[str, Any]],
    capabilities: Dict[str, DiscoveredEngine],
    state_dir: pathlib.Path,
) -> Tuple[Dict[str, Any], Dict[str, Any], str]:
    """Execute Portable Arena and/or Live Lean vs Rust Differential Oracle Arena."""
    if not case_ids:
        raise HarnessError("INVALID_FIELD", "case_ids must contain at least one case.", field="case_ids")
    for h in hypotheses:
        if h not in VALID_HYPOTHESES_SET:
            raise HarnessError("INVALID_FIELD", f"Invalid fault hypothesis: {h}", field="hypotheses")

    portable_cases, _ = load_portable_corpus()
    portable_by_id = {c["case_id"]: c for c in portable_cases}
    oracle_by_id = {o["case_id"]: o for o in ORACLE_STANDARD_PROBES}

    selected_portable = [portable_by_id[cid] for cid in case_ids if cid in portable_by_id]
    selected_oracle = [oracle_by_id[cid] for cid in case_ids if cid in oracle_by_id]
    unknown = [cid for cid in case_ids if cid not in portable_by_id and cid not in oracle_by_id]
    if unknown:
        raise HarnessError("INVALID_FIELD", f"Unknown arena case_id(s): {', '.join(unknown)}", field="case_ids")

    lean_avail = (
        requested_mode != "portable"
        and capabilities.get("lean_oracle") is not None
        and capabilities["lean_oracle"].state == "AVAILABLE"
    )
    rust_avail = (
        requested_mode != "portable"
        and capabilities.get("rust_oracle") is not None
        and capabilities["rust_oracle"].state == "AVAILABLE"
    )

    if requested_mode == "live" and selected_oracle and not (lean_avail and rust_avail):
        raise HarnessError("NOT_ATTACHED", "Live Oracle Arena requires both lean_oracle and rust_oracle capabilities.")

    active_policy = policy if policy is not None else load_default_policy()
    p_dig = policy_digest(active_policy)
    active_hyps = list(hypotheses) if hypotheses else ["clean"]

    # Stream oracle probes if oracle cases were selected and both engines are available
    lean_verdicts: Dict[str, Dict[str, Any]] = {}
    rust_verdicts_by_hyp: Dict[str, Dict[str, Dict[str, Any]]] = {}
    if selected_oracle and lean_avail and rust_avail:
        reqs = [o["request"] for o in selected_oracle]
        l_res = stream_lean_oracle(capabilities, state_dir, reqs)
        for o, lv in zip(selected_oracle, l_res):
            lean_verdicts[o["case_id"]] = lv
        for hyp in active_hyps:
            r_res = stream_rust_oracle(capabilities, state_dir, reqs, hypothesis=hyp)
            rust_verdicts_by_hyp[hyp] = {o["case_id"]: rv for o, rv in zip(selected_oracle, r_res)}

    rows: List[Dict[str, Any]] = []
    exact_matches = 0
    same_bool_wrong_code = 0
    different_bool = 0
    unmapped = 0
    unavailable = 0

    for cid in case_ids:
        if cid in portable_by_id:
            case = portable_by_id[cid]
            ev_payload = dict(case["event"])
            ev_payload["event_id"] = generate_id()
            ev_payload["session_id"] = session_id
            detail, post_state = evaluate_portable_event(
                active_policy,
                ev_payload,
                PolicyEvalState(),
                ledger_state="SKIPPED",
            )
            eval_result = {
                "transaction_id": generate_id(),
                "event_id": detail["event_id"],
                "decision": detail["decision"],
                "verdict_code": detail["verdict_code"],
                "verdict_source": "PORTABLE",
                "matched_rule": detail["matched_rule"],
                "blocking_layer": detail["blocking_layer"],
                "layers": detail["layers"],
                "execution_status": "COMMITTED",
                "remaining_calls": max(0, int(active_policy["budget"]["max_calls"]) - post_state.calls_used),
                "lockout_until": post_state.lockout_until,
                "ledger_seq": None,
                "ledger_head": None,
                "state_root": domain_digest("mekreflect.arena-portable-state.v1", post_state.to_dict()),
            }
            # Portable Arena MUST NOT populate Lean or Rust verdict objects (Section 7.11).
            unmapped += 1
            rows.append(
                {
                    "case_id": cid,
                    "lean": None,
                    "rust": None,
                    "production": None,
                    "portable": eval_result,
                    "relation": "UNAVAILABLE",
                    "production_mapping": "UNMAPPED",
                    "hypothesis_results": [
                        {"hypothesis": hyp, "verdict": None, "status": "UNAVAILABLE"} for hyp in active_hyps
                    ],
                }
            )
        else:
            lv = lean_verdicts.get(cid)
            clean_rv = rust_verdicts_by_hyp.get("clean", {}).get(cid)
            if clean_rv is None and active_hyps:
                clean_rv = rust_verdicts_by_hyp.get(active_hyps[0], {}).get(cid)
            rel = _classify_relation(lv, clean_rv)
            if rel == "EXACT_MATCH":
                exact_matches += 1
            elif rel == "SAME_BOOL_WRONG_CODE":
                same_bool_wrong_code += 1
            elif rel == "DIFFERENT_BOOL":
                different_bool += 1
            else:
                unavailable += 1
            unmapped += 1  # Production mapping remains UNMAPPED without an explicit validated mapping manifest.
            hyp_rows = []
            for hyp in active_hyps:
                hv = rust_verdicts_by_hyp.get(hyp, {}).get(cid)
                hyp_rows.append(
                    {
                        "hypothesis": hyp,
                        "verdict": hv,
                        "status": "AVAILABLE" if hv is not None else "UNAVAILABLE",
                    }
                )
            rows.append(
                {
                    "case_id": cid,
                    "lean": lv,
                    "rust": clean_rv,
                    "production": None,
                    "portable": None,
                    "relation": rel,
                    "production_mapping": "UNMAPPED",
                    "hypothesis_results": hyp_rows,
                }
            )

    run_id = generate_id()
    executed_verdicts = len(selected_portable) + exact_matches + same_bool_wrong_code + different_bool
    corpus_digest = domain_digest("mekreflect.arena-run.v1", {"case_ids": case_ids, "hypotheses": active_hyps})
    report = {
        "run_id": run_id,
        "corpus_digest": corpus_digest,
        "evaluated": len(rows),
        "executed_verdicts": executed_verdicts,
        "exact_matches": exact_matches,
        "same_bool_wrong_code": same_bool_wrong_code,
        "different_bool": different_bool,
        "unmapped": unmapped,
        "unavailable": unavailable,
        "rows": rows,
    }

    used_live_oracles = bool(selected_oracle and lean_avail and rust_avail)
    resolved_mode = "LIVE" if used_live_oracles else "PORTABLE"

    e2_plus_payload: Dict[str, Any]
    if used_live_oracles and (exact_matches + same_bool_wrong_code + different_bool) > 0:
        e2p_status = "VERIFIED" if (same_bool_wrong_code == 0 and different_bool == 0 and unavailable == 0) else ("INCONCLUSIVE" if unavailable > 0 else "FAILED")
        e2_plus_payload = {
            "kind": "DIFFERENTIAL",
            "status": e2p_status,
            "production_mapping": "UNMAPPED",
            "scope": ["MekAuditSpec Lean oracle vs mek-policy-diff-cli Rust kernel on submitted cases"],
            "verification_digest": domain_digest("mekreflect.arena-report.v1", report),
        }
    else:
        e2_plus_payload = {
            "kind": "NOT_RUN",
            "status": "NOT_RUN",
            "production_mapping": "UNMAPPED",
            "scope": [],
            "verification_digest": None,
        }

    # P0-08: Never assign E2 VERIFIED when zero verdicts executed or unavailable probes dominate!
    if executed_verdicts == 0:
        e2_payload: Dict[str, Any] = {
            "kind": "NOT_RUN",
            "status": "NOT_RUN",
            "freshness": "NONE",
            "run_id": None,
            "measurement_digest": None,
        }
    else:
        e2_kind = "E2-NATIVE" if (used_live_oracles and not selected_portable) else "E2-PORTABLE"
        e2_status = "INCONCLUSIVE" if unavailable > 0 else "VERIFIED"
        e2_payload = {
            "kind": e2_kind,
            "status": e2_status,
            "freshness": "SESSION",
            "run_id": run_id,
            "measurement_digest": domain_digest("mekreflect.arena-report.v1", report),
        }

    ev = make_evidence(
        e1={
            "kind": "E1-PORTABLE-DRYRUN" if selected_portable else "UNMAPPED",
            "status": "VERIFIED" if selected_portable else "NOT_RUN",
            "transcript_independent": False,
            "policy_digest": p_dig if selected_portable else None,
            "session_id": session_id if selected_portable else None,
        },
        e2=e2_payload,
        e2_plus=e2_plus_payload,
    )
    return report, ev, resolved_mode


def solve_minimum_distinguishing_basis(
    arena_report: Dict[str, Any],
    *,
    time_budget_s: float = 2.0,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Compute exact 21-pair distinguishing matrix and minimum distinguishing policy basis (Section 5.12)."""
    # Fixed 21 unordered pairs over the 7 hypotheses in lexicographical index order.
    pairs_order: List[Tuple[int, int, str, str]] = []
    for i in range(len(VALID_HYPOTHESES)):
        for j in range(i + 1, len(VALID_HYPOTHESES)):
            pairs_order.append((i, j, VALID_HYPOTHESES[i], VALID_HYPOTHESES[j]))

    # Compute 21-bit mask for each candidate case
    witnesses_per_pair: List[List[str]] = [[] for _ in range(21)]
    mask_to_case: Dict[int, str] = {}

    for row in arena_report.get("rows", []):
        cid = str(row["case_id"])
        verdicts: Dict[str, Tuple[str, str]] = {}
        for hr in row.get("hypothesis_results", []):
            v = hr.get("verdict")
            if isinstance(v, dict):
                verdicts[str(hr["hypothesis"])] = (str(v["decision"]), str(v["code"]))

        mask = 0
        for p_idx, (_i, _j, h_left, h_right) in enumerate(pairs_order):
            vl = verdicts.get(h_left)
            vr = verdicts.get(h_right)
            if vl is not None and vr is not None and vl != vr:
                mask |= 1 << p_idx
                witnesses_per_pair[p_idx].append(cid)

        if mask != 0:
            if mask not in mask_to_case or cid < mask_to_case[mask]:
                mask_to_case[mask] = cid

    target_union = 0
    for m in mask_to_case:
        target_union |= m

    # Remove dominated masks and sort candidates deterministically by (popcount desc, case_id asc).
    candidates = sorted(mask_to_case.items(), key=lambda kv: (-kv[0].bit_count(), kv[1]))

    deadline = time.monotonic() + time_budget_s
    best_solution: Optional[List[str]] = None
    proven = True

    if target_union == 0:
        best_solution = []
    else:
        # Exact branch-and-bound with lexicographic tie-breaking
        # Precompute suffix unions for exact pruning
        n_cands = len(candidates)
        suffix_union = [0] * (n_cands + 1)
        for idx in range(n_cands - 1, -1, -1):
            suffix_union[idx] = suffix_union[idx + 1] | candidates[idx][0]

        def _search(idx: int, covered: int, chosen: List[str]) -> None:
            nonlocal best_solution, proven
            if time.monotonic() > deadline:
                proven = False
                return
            if covered == target_union:
                sorted_chosen = sorted(chosen)
                if best_solution is None or (len(sorted_chosen), sorted_chosen) < (len(best_solution), best_solution):
                    best_solution = sorted_chosen
                return
            if idx >= n_cands:
                return
            if (covered | suffix_union[idx]) != target_union:
                return
            if best_solution is not None and len(chosen) >= len(best_solution):
                return

            c_mask, c_id = candidates[idx]
            if (covered | c_mask) != covered:
                chosen.append(c_id)
                _search(idx + 1, covered | c_mask, chosen)
                chosen.pop()
            _search(idx + 1, covered, chosen)

        # Seed greedy feasible solution first so even a timeout yields a valid basis
        greedy_cov = 0
        greedy_sel: List[str] = []
        while greedy_cov != target_union:
            best_c = max(candidates, key=lambda kv: ((kv[0] & ~greedy_cov).bit_count(), kv[1]))
            if (best_c[0] & ~greedy_cov) == 0:
                break
            greedy_cov |= best_c[0]
            greedy_sel.append(best_c[1])
        best_solution = sorted(greedy_sel)

        _search(0, 0, [])

    pair_entries: List[Dict[str, Any]] = []
    separated_count = 0
    for p_idx, (_i, _j, h_left, h_right) in enumerate(pairs_order):
        wits = sorted(set(witnesses_per_pair[p_idx]))
        sep = len(wits) > 0
        if sep:
            separated_count += 1
        pair_entries.append(
            {
                "left": h_left,
                "right": h_right,
                "separated": sep,
                "witness_cases": wits,
            }
        )

    selected_ids = best_solution if best_solution is not None else []
    report = {
        "total_pairs": 21,
        "separated_pairs": separated_count,
        "unseparated_pairs": 21 - separated_count,
        "pairs": pair_entries,
        "selected_case_ids": selected_ids,
        "minimality": "PROVEN" if proven else "UNPROVEN",
        "scope": "OBSERVED_CORPUS",
        "corpus_digest": str(arena_report.get("corpus_digest", "0" * 64)),
    }
    ev = make_evidence(
        e2_plus={
            "kind": "DIFFERENTIAL" if separated_count > 0 else "NOT_RUN",
            "status": "VERIFIED" if (separated_count > 0 and proven) else ("INCONCLUSIVE" if separated_count > 0 else "NOT_RUN"),
            "production_mapping": "UNMAPPED",
            "scope": ["21-pair fault hypothesis distinguishing basis on observed corpus"],
            "verification_digest": domain_digest("mekreflect.basis.v1", report),
        }
    )
    return report, ev
