"""Typed proof-carrying pipeline runner composing harness operations (Section 5.14)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import copy
import pathlib
import threading
from typing import Any, Callable, Dict, List, Optional, Tuple

from harness.benchmark import run_portable_benchmark
from harness.canonical import canonical_json_bytes, domain_digest, strict_json_loads, utc_now
from harness.config import HARNESS_DATA_DIR, HarnessConfig
from harness.contracts import generate_id
from harness.discovery import DiscoveredEngine
from harness.errors import HarnessError
from harness.evidence import compose_pipeline_evidence, empty_evidence, make_evidence
from harness.filesystem import atomic_write_private, ensure_private_dir, read_jailed_bytes
from harness.ledger import (
    commit_session_evaluation,
    ledger_path,
    read_replay_records,
    verify_ledger_file,
)
from harness.policy import policy_digest
from harness.proofs import build_proof_inventory
from harness.replay import run_policy_replay
from harness.risk import check_monotonicity, solve_finite_horizon
from harness.transactions import TransactionManager
from pipelines.commitments import (
    build_attestation_anchor_payload,
    build_hop_commitment,
    build_pipeline_manifest,
    compute_genesis_commitment,
    compute_hop_impl_digest,
)
from pipelines.recipes import get_recipe


def validate_pipeline_admission(
    *,
    policy: Dict[str, Any],
    recipe_id: str,
    expected_recipe_digest: str,
    requested_mode: str,
    expected_policy_digest: str,
) -> Tuple[Dict[str, Any], str]:
    """Perform ALL pipeline preflight admission checks BEFORE streaming headers are sent (P1-01, P1-02)."""
    recipe = get_recipe(recipe_id)
    if recipe["recipe_digest"] != expected_recipe_digest:
        raise HarnessError(
            "REVISION_CONFLICT",
            "recipe_digest does not match current recipe definition.",
            field="recipe_digest",
        )
    actual_policy_digest = policy_digest(policy)
    if actual_policy_digest != expected_policy_digest:
        raise HarnessError(
            "REVISION_CONFLICT",
            "policy_digest does not match active session policy.",
            field="policy_digest",
        )
    if requested_mode == "live" and not recipe.get("live_supported", False):
        raise HarnessError(
            "INCOMPATIBLE",
            f"Recipe '{recipe_id}' contains portable-only hops and does not support explicit live mode.",
            field="mode",
        )
    return recipe, actual_policy_digest


def run_pipeline(
    *,
    config: HarnessConfig,
    capabilities: Dict[str, DiscoveredEngine],
    session: Dict[str, Any],
    policy: Dict[str, Any],
    recipe_id: str,
    expected_recipe_digest: str,
    requested_mode: str,
    expected_policy_digest: str,
    run_id: str,
    on_event: Optional[Callable[[str, Dict[str, Any]], None]] = None,
    cancel_event: Optional[threading.Event] = None,
    tx_manager: Optional[TransactionManager] = None,
    on_persist_terminal: Optional[Callable[[Dict[str, Any]], None]] = None,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Execute one typed proof-carrying pipeline with genuine artifact consumption and honest evidence (P0-01/06/07, P1-01/02)."""
    recipe, actual_policy_digest = validate_pipeline_admission(
        policy=policy,
        recipe_id=recipe_id,
        expected_recipe_digest=expected_recipe_digest,
        requested_mode=requested_mode,
        expected_policy_digest=expected_policy_digest,
    )

    tm = tx_manager if tx_manager is not None else TransactionManager(config.state_dir)
    hops_spec = list(recipe["hops"])
    total_steps = len(hops_spec)
    session_id = str(session["session_id"])
    ledger_id = str(session["ledger_id"])
    ns = f"sess_{session_id}"
    # P0-01: Derive initial_state_root from the single authoritative TransactionManager state!
    initial_state_root = tm.current_state_root(ns, default_quota=int(policy["budget"]["max_calls"]))

    # Pre-plan proof_inventory mode cleanly so consumer_digest of hop i-1 always matches producer_digest of hop i (P0-07).
    pre_proof_inv: Optional[Tuple[Dict[str, Any], Dict[str, pathlib.Path], Dict[str, Any]]] = None
    planned_modes: List[str] = []
    for hspec in hops_spec:
        op_name = str(hspec["operation"])
        if op_name == "proof_inventory":
            pre_proof_inv = build_proof_inventory(config)
            planned_modes.append("LIVE" if pre_proof_inv[0]["available_collections"] > 0 else "PORTABLE")
        else:
            planned_modes.append("PORTABLE")

    resolved_mode = "LIVE" if any(m == "LIVE" for m in planned_modes) else "PORTABLE"

    if on_event is not None:
        on_event("open", {"operation": recipe_id, "mode": resolved_mode, "total_steps": total_steps})

    parent_comm = compute_genesis_commitment(
        recipe_digest=recipe["recipe_digest"],
        initial_state_root=initial_state_root,
        requested_mode=requested_mode,
        run_id=run_id,
    )

    cur_artifact_type = "session_context"
    cur_artifact: Dict[str, Any] = {
        "session_id": session_id,
        "ledger_id": ledger_id,
        "policy": copy.deepcopy(policy),
        "policy_digest": actual_policy_digest,
        "state_root": initial_state_root,
    }
    cur_input_digest = domain_digest("mekreflect.hop-artifact.v1", {"type": cur_artifact_type, "data": cur_artifact})
    cur_state_root = initial_state_root

    hop_records: List[Dict[str, Any]] = []
    hop_evidences: List[Dict[str, Any]] = []
    artifact_inventory: List[Dict[str, Any]] = []
    unresolved_conditions: List[str] = [
        "Pipeline manifest anchoring is UNAVAILABLE_UNSIGNED until signed by an independently pinned external ML-DSA-87 verifier."
    ]
    started_at = utc_now()
    runs_dir = ensure_private_dir(config.state_dir / "runs")

    def _persist_terminal_record(rec: Dict[str, Any]) -> None:
        atomic_write_private(runs_dir / f"{run_id}.json", canonical_json_bytes(rec) + b"\n")
        if on_persist_terminal is not None:
            on_persist_terminal(rec)

    for idx, hspec in enumerate(hops_spec, start=1):
        if cancel_event is not None and cancel_event.is_set():
            cancel_rec = {
                "run_id": run_id,
                "session_id": session_id,
                "policy_digest": actual_policy_digest,
                "operation": recipe_id,
                "state": "FAILED",
                "mode": resolved_mode,
                "started_at": started_at,
                "settled_at": utc_now(),
                "completed_steps": len(hop_records),
                "total_steps": total_steps,
                "artifact_ids": [],
                "result_digest": None,
                "pipeline_manifest_digest": None,
                "hops": hop_records,
                "evidence": compose_pipeline_evidence(hop_evidences) if hop_evidences else empty_evidence(),
            }
            # P1-02: Persist owned terminal record BEFORE emitting cancelled!
            _persist_terminal_record(cancel_rec)
            if on_event is not None:
                on_event("cancelled", {"state": "FAILED", "unresolved_effect": False})
            raise HarnessError("INVALID_STATE", "Pipeline execution cancelled before hop dispatch.")

        op = str(hspec["operation"])
        in_type = str(hspec["input_type"])
        out_type = str(hspec["output_type"])
        required = bool(hspec["required"])
        hop_id = generate_id()

        # Typed composition guard + consumer input digest recomputation (Section 5.14 & P0-07)
        if cur_artifact_type != in_type:
            raise HarnessError(
                "INCOMPATIBLE",
                f"Hop {idx} ('{op}') expects input_type '{in_type}', got '{cur_artifact_type}'.",
            )
        recomputed_in_digest = domain_digest("mekreflect.hop-artifact.v1", {"type": cur_artifact_type, "data": cur_artifact})
        if recomputed_in_digest != cur_input_digest:
            raise HarnessError(
                "SAFETY_REJECTION",
                f"Hop {idx} ('{op}') detected input artifact digest mismatch before consumption.",
            )

        if on_event is not None:
            on_event("hop_started", {"hop_id": hop_id, "position": idx, "operation": op})

        hop_mode = planned_modes[idx - 1]
        next_op = str(hops_spec[idx]["operation"]) if idx < len(hops_spec) else "passport_terminal"
        next_mode = planned_modes[idx] if idx < len(hops_spec) else "PORTABLE"
        producer_dig = compute_hop_impl_digest(op, hop_mode)
        consumer_dig = compute_hop_impl_digest(next_op, next_mode)
        pre_root = cur_state_root
        post_root = cur_state_root
        exec_status = "COMMITTED"
        hop_ev = empty_evidence()
        out_payload: Dict[str, Any] = {}

        if op == "policy_snapshot":
            # P0-06: Preparation step extracts metadata only; NEVER emit E1 VERIFIED!
            consumed_pol = cur_artifact["policy"]
            out_payload = {
                "session_id": cur_artifact["session_id"],
                "ledger_id": cur_artifact["ledger_id"],
                "policy": copy.deepcopy(consumed_pol),
                "policy_id": consumed_pol["policy_id"],
                "policy_digest": actual_policy_digest,
                "default_decision": consumed_pol["default_decision"],
                "consumed_input_digest": recomputed_in_digest,
            }
            hop_ev = empty_evidence()
        elif op == "portable_benchmark":
            # P0-07: Consume preceding policy_bundle artifact directly!
            consumed_pol = cur_artifact["policy"]
            consumed_sid = str(cur_artifact["session_id"])
            consumed_lid = str(cur_artifact["ledger_id"])
            bench_rep, hop_ev = run_portable_benchmark(policy=consumed_pol, family="all", repeat=1, session_id=consumed_sid)
            # P0-01: Seed empty ledger via single authoritative TransactionManager transition!
            if not ledger_path(config.state_dir, consumed_lid).exists():
                sample_ev = {
                    "event_id": generate_id(),
                    "session_id": consumed_sid,
                    "operation": "read",
                    "path": "workspace/notes.md",
                    "command": None,
                    "tool": None,
                    "destination": None,
                    "labels": ["workspace"],
                    "provenance": "USER",
                    "depends_on": [],
                }
                _ev_res, _ev_ev, _rm, post_root = commit_session_evaluation(
                    state_dir=config.state_dir,
                    tx_manager=tm,
                    session_id=consumed_sid,
                    ledger_id=consumed_lid,
                    request_id=generate_id(),
                    policy=consumed_pol,
                    expected_policy_digest=actual_policy_digest,
                    requested_mode="portable",
                    event=sample_ev,
                    operation="pipeline_seed_eval",
                )
            out_payload = {
                "session_id": consumed_sid,
                "ledger_id": consumed_lid,
                "policy": copy.deepcopy(consumed_pol),
                "policy_digest": actual_policy_digest,
                "run_id": bench_rep["run_id"],
                "total": bench_rep["total"],
                "matched": bench_rep["matched"],
                "mismatched": bench_rep["mismatched"],
                "corpus_digest": bench_rep["corpus_digest"],
                "consumed_input_digest": recomputed_in_digest,
            }
        elif op == "risk_eval":
            raw_prof, _ = read_jailed_bytes(HARNESS_DATA_DIR, ["risk_profiles.json"], max_bytes=65536)
            sample_model = strict_json_loads(raw_prof)["profiles"][0]["sample_model"]
            risk_res, hop_ev = solve_finite_horizon(sample_model)
            # Carry the actual evaluated model into the typed risk_result artifact for downstream consumption (P0-07)!
            out_payload = {
                **risk_res,
                "model": copy.deepcopy(sample_model),
                "session_id": cur_artifact["session_id"],
                "ledger_id": cur_artifact["ledger_id"],
                "consumed_input_digest": recomputed_in_digest,
            }
        elif op == "risk_monotonicity":
            # P0-07: Genuinely consume preceding risk_result's evaluated model and value (never reload static file)!
            consumed_model = cur_artifact.get("model")
            consumed_val = cur_artifact.get("value")
            consumed_mdig = cur_artifact.get("model_digest")
            if not isinstance(consumed_model, dict) or not isinstance(consumed_val, dict):
                raise HarnessError("INCOMPATIBLE", "risk_monotonicity requires preceding risk_result with model and value.")
            base_h = int(consumed_model["horizon"])
            horizons = sorted({1, 2, base_h, min(256, max(base_h * 2, 8))})
            seq_models = []
            for h_val in horizons:
                mc = copy.deepcopy(consumed_model)
                mc["horizon"] = h_val
                seq_models.append(mc)
            mono_rep, hop_ev = check_monotonicity(seq_models, "NONDECREASING")
            # Cross-check that the consumed horizon's recomputed value matches the preceding hop's output value!
            base_idx = horizons.index(base_h)
            if mono_rep["values"][base_idx] != consumed_val:
                raise HarnessError("SAFETY_REJECTION", "risk_monotonicity value diverged from consumed risk_eval artifact.")
            out_payload = {
                **mono_rep,
                "consumed_risk_model_digest": consumed_mdig,
                "consumed_input_digest": recomputed_in_digest,
                "session_id": cur_artifact.get("session_id", session_id),
                "ledger_id": cur_artifact.get("ledger_id", ledger_id),
            }
        elif op == "replay_diff":
            consumed_lid = str(cur_artifact.get("ledger_id", ledger_id))
            consumed_pol = cur_artifact.get("policy", policy)
            recs = read_replay_records(config.state_dir, consumed_lid, require_complete=True)
            if recs:
                draft = copy.deepcopy(consumed_pol)
                draft["default_decision"] = "DENY"
                rep = run_policy_replay(
                    baseline_records=recs,
                    baseline_policy_digest=None,
                    draft_policy=draft,
                    replay_mode="STATEFUL_FIXED_TRACE",
                    start_seq=1,
                    end_seq=len(recs),
                )
                out_payload = {
                    "session_id": session_id,
                    "ledger_id": consumed_lid,
                    "baseline_policy_digest": rep["baseline_policy_digest"],
                    "first_divergence_seq": rep["first_divergence_seq"],
                    "common_prefix_end_seq": rep["common_prefix_end_seq"],
                    "changed_decisions": rep["changed_decisions"],
                    "report_digest": rep["report_digest"],
                    "consumed_input_digest": recomputed_in_digest,
                }
                hop_ev = make_evidence(
                    e1={
                        "kind": "E1-PORTABLE-DRYRUN",
                        "status": "VERIFIED",
                        "transcript_independent": False,
                        "policy_digest": rep["draft_policy_digest"],
                        "session_id": session_id,
                    },
                    e2={
                        "kind": "E2-PORTABLE",
                        "status": "VERIFIED",
                        "freshness": "SESSION",
                        "run_id": run_id,
                        "measurement_digest": rep["report_digest"],
                    },
                )
            else:
                out_payload = {
                    "session_id": session_id,
                    "ledger_id": consumed_lid,
                    "first_divergence_seq": None,
                    "common_prefix_end_seq": 0,
                    "changed_decisions": 0,
                    "note": "empty_trace",
                    "consumed_input_digest": recomputed_in_digest,
                }
                hop_ev = make_evidence(
                    e2={
                        "kind": "E2-PORTABLE",
                        "status": "INCONCLUSIVE",
                        "freshness": "SESSION",
                        "run_id": run_id,
                        "measurement_digest": domain_digest("mekreflect.replay-empty.v1", out_payload),
                    }
                )
        elif op == "proof_inventory":
            inv, _pmap, hop_ev = pre_proof_inv if pre_proof_inv is not None else build_proof_inventory(config)
            if inv["available_collections"] == 0:
                unresolved_conditions.append("Proof collections are not attached in current mode; proof hop recorded empty inventory.")
            out_payload = {
                "session_id": session_id,
                "ledger_id": ledger_id,
                "available_collections": inv["available_collections"],
                "unavailable_collections": inv["unavailable_collections"],
                "project_count": len(inv["projects"]),
                "consumed_input_digest": recomputed_in_digest,
            }
        elif op == "ledger_verify":
            consumed_lid = str(cur_artifact.get("ledger_id", ledger_id))
            lpath = ledger_path(config.state_dir, consumed_lid)
            if not lpath.exists():
                # P0-01: Record checkpoint through the single authoritative TransactionManager transition!
                cp_ev = {
                    "event_id": generate_id(),
                    "session_id": session_id,
                    "operation": "read",
                    "path": "workspace/pipeline_check.txt",
                    "command": None,
                    "tool": None,
                    "destination": None,
                    "labels": ["workspace"],
                    "provenance": "USER",
                    "depends_on": [],
                }
                _cp_res, _cp_ev, _rm, post_root = commit_session_evaluation(
                    state_dir=config.state_dir,
                    tx_manager=tm,
                    session_id=session_id,
                    ledger_id=consumed_lid,
                    request_id=generate_id(),
                    policy=policy,
                    expected_policy_digest=actual_policy_digest,
                    requested_mode="portable",
                    event=cp_ev,
                    operation="pipeline_ledger_checkpoint",
                )
            ver = verify_ledger_file(lpath)
            out_payload = {
                **ver,
                "ledger_id": consumed_lid,
                "consumed_input_digest": recomputed_in_digest,
            }
            hop_ev = make_evidence(
                e0={
                    "kind": "E0-HASHCHAIN",
                    "status": "VERIFIED" if ver["verified"] else "FAILED",
                    "artifact_digest": ver["observed_head"],
                    "verification_digest": domain_digest("mekreflect.ledger-ver.v1", ver),
                    "anchor": ver["anchor"] if ver["verified"] else "NONE",
                }
            )
            if not ver["verified"] and required:
                exec_status = "FAILED"
        elif op == "passport_prepare":
            # P0-06 & P0-07: Preparation hop performs zero verification; emits NOT_RUN on all axes and honest unsigned anchor status!
            out_payload = {
                "ready_for_passport_export": True,
                "previous_hop_count": len(hop_records),
                "run_id": run_id,
                "consumed_input_digest": recomputed_in_digest,
                "anchor_verified": False,
                "anchor_status": "UNAVAILABLE_UNSIGNED",
            }
            hop_ev = empty_evidence()
        else:
            raise HarnessError("INCOMPATIBLE", f"Unsupported pipeline hop operation: {op}")

        out_digest = domain_digest("mekreflect.hop-artifact.v1", {"type": out_type, "data": out_payload})
        commitment, comm_digest = build_hop_commitment(
            producer_digest=producer_dig,
            consumer_digest=consumer_dig,
            policy_digest=actual_policy_digest,
            input_digest=cur_input_digest,
            output_digest=out_digest,
            pre_state_root=pre_root,
            post_state_root=post_root,
            parent_commitment=parent_comm,
            execution_status=exec_status,
            evidence_level=hop_ev,
        )
        hop_rec = {
            "hop_id": hop_id,
            "position": idx,
            "operation": op,
            "mode": hop_mode,
            "input_type": in_type,
            "output_type": out_type,
            "commitment": commitment,
            "commitment_digest": comm_digest,
            "timestamp": utc_now(),
        }
        hop_records.append(hop_rec)
        hop_evidences.append(hop_ev)
        artifact_inventory.append(
            {
                "hop_id": hop_id,
                "type": out_type,
                "digest": out_digest,
            }
        )

        if on_event is not None:
            on_event(
                "hop_settled",
                {
                    "hop_id": hop_id,
                    "position": idx,
                    "execution_status": exec_status,
                    "commitment_digest": comm_digest,
                    "evidence": hop_ev,
                },
            )
            on_event(
                "progress",
                {
                    "completed_steps": idx,
                    "total_steps": total_steps,
                    "message": f"Settled hop {idx}/{total_steps}: {op}",
                },
            )

        parent_comm = comm_digest
        cur_artifact_type = out_type
        cur_artifact = out_payload
        cur_input_digest = out_digest
        cur_state_root = post_root
        session["state_root"] = cur_state_root

        if exec_status != "COMMITTED" and required:
            fail_rec = {
                "run_id": run_id,
                "session_id": session_id,
                "policy_digest": actual_policy_digest,
                "operation": recipe_id,
                "state": "FAILED",
                "mode": resolved_mode,
                "started_at": started_at,
                "settled_at": utc_now(),
                "completed_steps": len(hop_records),
                "total_steps": total_steps,
                "artifact_ids": [],
                "result_digest": None,
                "pipeline_manifest_digest": None,
                "hops": hop_records,
                "evidence": compose_pipeline_evidence(hop_evidences),
            }
            _persist_terminal_record(fail_rec)
            if on_event is not None:
                on_event(
                    "error",
                    {
                        "state": "FAILED",
                        "code": "INVALID_ARTIFACT",
                        "message": f"Required pipeline hop '{op}' failed.",
                        "retryable": False,
                    },
                )
            raise HarnessError("INVALID_ARTIFACT", f"Required pipeline hop '{op}' failed.")

    # Compose final evidence across hops without inflating any weaker axis
    final_evidence = compose_pipeline_evidence(hop_evidences)
    manifest, manifest_digest = build_pipeline_manifest(
        recipe_id=recipe_id,
        recipe_digest=recipe["recipe_digest"],
        run_id=run_id,
        requested_mode=requested_mode,
        resolved_mode=resolved_mode,
        policy_digest=actual_policy_digest,
        initial_state_root=initial_state_root,
        final_state_root=cur_state_root,
        hops=hop_records,
        artifact_inventory=artifact_inventory,
        evidence_summary=final_evidence,
        unresolved_conditions=unresolved_conditions,
    )
    anchor_payload = build_attestation_anchor_payload(
        manifest_digest=manifest_digest,
        final_hop_commitment=parent_comm,
    )
    manifest_with_digest = dict(manifest)
    manifest_with_digest["manifest_digest"] = manifest_digest

    artifacts_dir = ensure_private_dir(config.state_dir / "artifacts")
    manifest_artifact_id = generate_id()
    atomic_write_private(
        artifacts_dir / f"{manifest_artifact_id}.pipeline.json",
        canonical_json_bytes(manifest_with_digest) + b"\n",
    )
    atomic_write_private(
        artifacts_dir / f"{manifest_artifact_id}.anchor.json",
        canonical_json_bytes(anchor_payload) + b"\n",
    )

    run_record = {
        "run_id": run_id,
        "session_id": session_id,
        "policy_digest": actual_policy_digest,
        "operation": recipe_id,
        "state": "COMMITTED",
        "mode": resolved_mode,
        "started_at": started_at,
        "settled_at": utc_now(),
        "completed_steps": total_steps,
        "total_steps": total_steps,
        "artifact_ids": [manifest_artifact_id],
        "result_digest": cur_input_digest,
        "pipeline_manifest_digest": manifest_digest,
        "hops": hop_records,
        "evidence": final_evidence,
        "anchor_verified": False,
        "anchor_status": "UNAVAILABLE_UNSIGNED",
    }
    # P1-02: Persist complete owned terminal run record BEFORE emitting SSE complete!
    _persist_terminal_record(run_record)

    if on_event is not None:
        on_event(
            "complete",
            {
                "state": "COMMITTED",
                "result_digest": cur_input_digest,
                "artifact_ids": [manifest_artifact_id],
                "evidence": final_evidence,
            },
        )
    return run_record, final_evidence
