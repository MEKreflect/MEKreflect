"""Time-Travel Policy Diff and Causal Validity Horizon engine (Section 5.13)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

from typing import Any, Dict, List, Optional, Set

from harness.canonical import domain_digest
from harness.errors import HarnessError
from harness.evidence import make_evidence
from harness.policy import PolicyEvalState, evaluate_portable_event, validate_policy_strict


MAX_REPLAY_EVENTS = 1000
VALID_REPLAY_MODES = frozenset({"POINTWISE", "STATEFUL_FIXED_TRACE"})


def run_policy_replay(
    *,
    baseline_records: List[Dict[str, Any]],
    baseline_policy_digest: Optional[str],
    draft_policy: Dict[str, Any],
    replay_mode: str,
    start_seq: int,
    end_seq: int,
    initial_state: Optional[PolicyEvalState] = None,
) -> Dict[str, Any]:
    """Replay recorded immutable events under draft_policy without calling external tools (P0-05)."""
    if replay_mode not in VALID_REPLAY_MODES:
        raise HarnessError("INVALID_FIELD", f"Invalid replay_mode: {replay_mode}", field="replay_mode")
    if start_seq < 1 or end_seq < start_seq:
        raise HarnessError("INVALID_FIELD", "Invalid replay sequence range.", field="start_seq")
    if (end_seq - start_seq + 1) > MAX_REPLAY_EVENTS:
        raise HarnessError("INVALID_FIELD", f"Replay range exceeds maximum {MAX_REPLAY_EVENTS} events.", field="end_seq")

    draft_digest = validate_policy_strict(draft_policy)
    selected = [r for r in baseline_records if start_seq <= int(r.get("seq", 0)) <= end_seq]
    selected.sort(key=lambda r: int(r["seq"]))

    if not selected:
        raise HarnessError("INVALID_TRACE", "No recorded baseline events found in requested range.")

    # Validate dependency graph: acyclic, unique seqs, complete contiguous coverage [start_seq..end_seq] (P0-05, R5-BUG-05).
    seen_event_ids: Set[str] = set()
    seen_seqs: Set[int] = set()
    event_seq_map: Dict[str, int] = {}
    historical_policy_digests: List[str] = []
    for rec in selected:
        ev = rec.get("event")
        if not isinstance(ev, dict):
            raise HarnessError("INVALID_TRACE", "Baseline replay record missing event payload.")
        eid = ev.get("event_id")
        raw_seq = rec.get("seq")
        if isinstance(raw_seq, bool) or not isinstance(raw_seq, int):
            raise HarnessError("INVALID_TRACE", "Invalid non-integer sequence number in replay record.")
        seq = raw_seq
        if seq in seen_seqs:
            raise HarnessError("INVALID_TRACE", f"Duplicate sequence number {seq} in replay trace.")
        seen_seqs.add(seq)
        if not isinstance(eid, str) or eid in seen_event_ids:
            raise HarnessError("INVALID_TRACE", f"Duplicate or invalid event_id at seq {seq}.")
        deps = ev.get("depends_on", [])
        if not isinstance(deps, list):
            raise HarnessError("INVALID_TRACE", f"Malformed depends_on at seq {seq}.")
        for dep in deps:
            if dep == eid:
                raise HarnessError("INVALID_TRACE", f"Self-cyclic dependency at seq {seq}.")
        rec_pdig = rec.get("policy_digest")
        if isinstance(rec_pdig, str) and rec_pdig:
            if rec_pdig not in historical_policy_digests:
                historical_policy_digests.append(rec_pdig)
        seen_event_ids.add(eid)
        event_seq_map[eid] = seq

    expected_seqs = set(range(start_seq, end_seq + 1))
    if seen_seqs != expected_seqs:
        raise HarnessError(
            "INVALID_TRACE",
            f"Incomplete sequence coverage in replay trace for range [{start_seq}, {end_seq}].",
        )

    # Derive authoritative historical baseline policy identity from recorded ledger entries (P0-05).
    if historical_policy_digests:
        derived_baseline_digest = historical_policy_digests[0]
        if baseline_policy_digest is not None and baseline_policy_digest != derived_baseline_digest:
            raise HarnessError(
                "REVISION_CONFLICT",
                "Supplied baseline_policy_digest does not match authenticated historical ledger policy_digest.",
                field="baseline_policy_digest",
            )
        effective_baseline_digest = derived_baseline_digest
        effective_baseline_list = historical_policy_digests
    else:
        if not isinstance(baseline_policy_digest, str) or not baseline_policy_digest:
            raise HarnessError(
                "INVALID_FIELD",
                "baseline_policy_digest could not be derived from baseline records.",
                field="baseline_policy_digest",
            )
        effective_baseline_digest = baseline_policy_digest
        effective_baseline_list = [baseline_policy_digest]

    # Reject forward references within the selected trace explicitly.
    for rec in selected:
        seq = int(rec["seq"])
        for dep in rec["event"].get("depends_on", []):
            if dep in event_seq_map and event_seq_map[dep] >= seq:
                raise HarnessError("INVALID_TRACE", f"Forward or cyclic dependency at seq {seq} -> {dep}.")

    first_divergence_seq: Optional[int] = None
    common_prefix_end_seq = 0
    changed_decisions = 0
    changed_codes = 0
    causal_unavailable = 0
    missing_outputs = 0
    unknown_dependencies = 0

    invalidated_outputs: Set[str] = set()  # baseline ALLOW -> draft DENY (or transitively unavailable)
    missing_cf_outputs: Set[str] = set()   # baseline DENY -> draft ALLOW (no baseline output exists)
    unknown_outputs: Set[str] = set()      # transitive DEPENDENCY_UNKNOWN propagation (R5-BUG-05)
    prefix_broken = False
    rows: List[Dict[str, Any]] = []

    draft_state = initial_state.copy() if initial_state is not None else PolicyEvalState()
    if initial_state is None and selected:
        first_pre = selected[0].get("pre_state")
        if isinstance(first_pre, dict):
            draft_state = PolicyEvalState.from_dict(first_pre)

    for rec in selected:
        seq = int(rec["seq"])
        ev = rec["event"]
        eid = ev["event_id"]
        deps: List[str] = list(ev.get("depends_on", []))
        base_dec = str(rec["decision"])
        base_code = str(rec["verdict_code"])
        base_pre = PolicyEvalState.from_dict(rec.get("pre_state") or {})
        base_post = PolicyEvalState.from_dict(rec.get("post_state") or {})
        ts = rec.get("timestamp")

        # Check causal dependency propagation
        blocked_by_unavail = [d for d in deps if d in invalidated_outputs]
        blocked_by_missing = [d for d in deps if d in missing_cf_outputs]
        unknown_deps = [d for d in deps if d not in event_seq_map]
        blocked_by_unknown = [d for d in deps if d in unknown_outputs]
        all_unknown_deps = list(dict.fromkeys(unknown_deps + blocked_by_unknown))

        if replay_mode == "STATEFUL_FIXED_TRACE" and blocked_by_unavail:
            causal_unavailable += 1
            invalidated_outputs.add(eid)
            prefix_broken = True
            if first_divergence_seq is None:
                first_divergence_seq = seq
            rows.append(
                {
                    "seq": seq,
                    "event_id": eid,
                    "baseline_decision": base_dec,
                    "draft_decision": None,
                    "baseline_code": base_code,
                    "draft_code": None,
                    "decision_changed": None,
                    "code_changed": None,
                    "state_changed": True,
                    "causal_status": "CAUSALLY_UNAVAILABLE_IN_DRAFT",
                    "blocked_by": blocked_by_unavail,
                }
            )
            continue

        if replay_mode == "STATEFUL_FIXED_TRACE" and blocked_by_missing:
            missing_outputs += 1
            missing_cf_outputs.add(eid)
            prefix_broken = True
            if first_divergence_seq is None:
                first_divergence_seq = seq
            rows.append(
                {
                    "seq": seq,
                    "event_id": eid,
                    "baseline_decision": base_dec,
                    "draft_decision": None,
                    "baseline_code": base_code,
                    "draft_code": None,
                    "decision_changed": None,
                    "code_changed": None,
                    "state_changed": True,
                    "causal_status": "MISSING_COUNTERFACTUAL_OUTPUT",
                    "blocked_by": blocked_by_missing,
                }
            )
            continue

        eval_pre = base_pre if replay_mode == "POINTWISE" else draft_state
        detail, next_draft_state = evaluate_portable_event(
            draft_policy,
            ev,
            eval_pre,
            now_iso=ts,
            ledger_state="SKIPPED",
        )
        draft_dec = detail["decision"]
        draft_code = detail["verdict_code"]
        dec_changed = draft_dec != base_dec
        code_changed = draft_code != base_code
        state_changed = next_draft_state.to_dict() != base_post.to_dict()

        if dec_changed:
            changed_decisions += 1
        if code_changed:
            changed_codes += 1

        diverged_here = dec_changed or code_changed or state_changed
        if diverged_here:
            prefix_broken = True
            if first_divergence_seq is None:
                first_divergence_seq = seq

        if replay_mode == "POINTWISE":
            if all_unknown_deps:
                causal_status = "DEPENDENCY_UNKNOWN"
                unknown_dependencies += 1
                unknown_outputs.add(eid)
                prefix_broken = True
            else:
                causal_status = "COMMON_PREFIX" if not prefix_broken else "POINTWISE_ONLY"
        else:
            draft_state = next_draft_state
            if base_dec == "ALLOW" and draft_dec == "DENY":
                invalidated_outputs.add(eid)
            elif base_dec == "DENY" and draft_dec == "ALLOW":
                missing_cf_outputs.add(eid)

            if all_unknown_deps:
                causal_status = "DEPENDENCY_UNKNOWN"
                unknown_dependencies += 1
                unknown_outputs.add(eid)
                prefix_broken = True
            elif not prefix_broken:
                causal_status = "COMMON_PREFIX"
                common_prefix_end_seq = seq
            else:
                causal_status = "FIXED_TRACE_CONDITIONAL"

        if replay_mode == "POINTWISE" and not prefix_broken:
            common_prefix_end_seq = seq

        rows.append(
            {
                "seq": seq,
                "event_id": eid,
                "baseline_decision": base_dec,
                "draft_decision": draft_dec,
                "baseline_code": base_code,
                "draft_code": draft_code,
                "decision_changed": dec_changed,
                "code_changed": code_changed,
                "state_changed": state_changed,
                "causal_status": causal_status,
                "blocked_by": all_unknown_deps,
            }
        )

    report_body = {
        "replay_mode": replay_mode,
        "baseline_policy_digest": effective_baseline_digest,
        "baseline_policy_digests": effective_baseline_list,
        "draft_policy_digest": draft_digest,
        "first_divergence_seq": first_divergence_seq,
        "common_prefix_end_seq": common_prefix_end_seq,
        "changed_decisions": changed_decisions,
        "changed_codes": changed_codes,
        "causal_unavailable": causal_unavailable,
        "missing_outputs": missing_outputs,
        "unknown_dependencies": unknown_dependencies,
        "rows": rows,
    }
    report_digest = domain_digest("mekreflect.replay.v1", report_body)
    report = dict(report_body)
    report["report_digest"] = report_digest
    return report
