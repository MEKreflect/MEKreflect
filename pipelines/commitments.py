"""Typed hop commitment construction and strict verification (Section 5.14 & APP-CRYPTO-02)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

from typing import Any, Dict, List, Optional

from harness import HARNESS_VERSION
from harness.canonical import domain_digest, typed_absence_digest
from harness.contracts import (
    DIGEST_RE,
    VALID_EXECUTION_STATES,
    VALID_MODES,
    VALID_REQUESTED_MODES,
    require_digest,
    require_enum,
    require_exact_keys,
)
from harness.errors import HarnessError
from harness.evidence import compose_pipeline_evidence, validate_evidence


HOP_COMMITMENT_DOMAIN = "mekreflect.pipeline.hop.v1"
PIPELINE_MANIFEST_DOMAIN = "mekreflect.pipeline.manifest.v1"
GENESIS_COMMITMENT_DOMAIN = "mekreflect.pipeline.genesis.v1"

APPROVED_HOP_IMPLEMENTATIONS: Dict[tuple[str, str], str] = {
    ("policy_snapshot", "PORTABLE"): "harness.policy:snapshot",
    ("portable_benchmark", "PORTABLE"): "harness.benchmark:run_portable_benchmark",
    ("risk_eval", "PORTABLE"): "harness.risk:solve_finite_horizon",
    ("risk_monotonicity", "PORTABLE"): "harness.risk:check_monotonicity",
    ("replay_diff", "PORTABLE"): "harness.replay:run_policy_replay",
    ("proof_inventory", "PORTABLE"): "harness.proofs:build_proof_inventory",
    ("proof_inventory", "LIVE"): "harness.proofs:build_proof_inventory",
    ("ledger_verify", "PORTABLE"): "harness.ledger:verify_ledger_file",
    ("passport_prepare", "PORTABLE"): "harness.passport:prepare",
    ("passport_terminal", "PORTABLE"): "harness.passport:terminal",
}


def compute_hop_impl_digest(operation: str, mode: str) -> str:
    """Compute canonical implementation identity digest bound to approved (operation, mode) registry (P0-07)."""
    impl_ref = APPROVED_HOP_IMPLEMENTATIONS.get((operation, mode))
    if impl_ref is None:
        raise HarnessError(
            "INCOMPATIBLE",
            f"Unapproved pipeline operation/mode pair: ({operation}, {mode}).",
        )
    return domain_digest(
        "mekreflect.hop-impl.v1",
        {
            "operation": operation,
            "mode": mode,
            "impl_ref": impl_ref,
            "harness_version": HARNESS_VERSION,
        },
    )

_HOP_COMMITMENT_DIGEST_FIELDS = (
    "producer_digest",
    "consumer_digest",
    "policy_digest",
    "input_digest",
    "output_digest",
    "pre_state_root",
    "post_state_root",
    "parent_commitment",
)

_HOP_COMMITMENT_EXACT_KEYS = frozenset(
    {
        "domain_separator",
        "schema_id",
        "schema_version",
        "producer_digest",
        "consumer_digest",
        "policy_digest",
        "input_digest",
        "output_digest",
        "pre_state_root",
        "post_state_root",
        "parent_commitment",
        "execution_status",
        "evidence_level",
    }
)


def _is_valid_nonzero_digest(val: Any) -> bool:
    return isinstance(val, str) and bool(DIGEST_RE.match(val)) and val != ("0" * 64)


def compute_genesis_commitment(
    *,
    recipe_digest: str,
    initial_state_root: str,
    requested_mode: str,
    run_id: str,
) -> str:
    return domain_digest(
        GENESIS_COMMITMENT_DOMAIN,
        {
            "recipe_digest": require_digest(recipe_digest, "recipe_digest"),
            "initial_state_root": require_digest(initial_state_root, "initial_state_root"),
            "requested_mode": requested_mode,
            "run_id": run_id,
        },
    )


def build_hop_commitment(
    *,
    producer_digest: str,
    consumer_digest: str,
    policy_digest: Optional[str],
    input_digest: str,
    output_digest: str,
    pre_state_root: Optional[str],
    post_state_root: Optional[str],
    parent_commitment: str,
    execution_status: str,
    evidence_level: Dict[str, Any],
) -> tuple[Dict[str, Any], str]:
    """Construct canonical HopCommitment with all 12 mandatory fields (Section 5.14)."""
    validate_evidence(evidence_level)
    pol_dig = policy_digest if policy_digest is not None else typed_absence_digest("policy_digest")
    pre_dig = pre_state_root if pre_state_root is not None else typed_absence_digest("pre_state_root")
    post_dig = post_state_root if post_state_root is not None else typed_absence_digest("post_state_root")

    # Section 5.14 forbids empty strings and all-zero placeholders for non-applicable policy/state fields.
    for name, val in (
        ("producer_digest", producer_digest),
        ("consumer_digest", consumer_digest),
        ("policy_digest", pol_dig),
        ("input_digest", input_digest),
        ("output_digest", output_digest),
        ("pre_state_root", pre_dig),
        ("post_state_root", post_dig),
        ("parent_commitment", parent_commitment),
    ):
        require_digest(val, name)
        if val == "0" * 64:
            raise HarnessError("SAFETY_REJECTION", f"All-zero placeholder forbidden in hop commitment field '{name}'.")

    commitment = {
        "domain_separator": HOP_COMMITMENT_DOMAIN,
        "schema_id": "mekreflect.pipeline.hop",
        "schema_version": 1,
        "producer_digest": producer_digest,
        "consumer_digest": consumer_digest,
        "policy_digest": pol_dig,
        "input_digest": input_digest,
        "output_digest": output_digest,
        "pre_state_root": pre_dig,
        "post_state_root": post_dig,
        "parent_commitment": parent_commitment,
        "execution_status": require_enum(execution_status, VALID_EXECUTION_STATES, "execution_status"),
        "evidence_level": evidence_level,
    }
    digest = domain_digest(HOP_COMMITMENT_DOMAIN, commitment)
    return commitment, digest


def build_pipeline_manifest(
    *,
    recipe_id: str,
    recipe_digest: str,
    run_id: str,
    requested_mode: str,
    resolved_mode: str,
    policy_digest: str,
    initial_state_root: str,
    final_state_root: str,
    hops: List[Dict[str, Any]],
    artifact_inventory: List[Dict[str, Any]],
    evidence_summary: Dict[str, Any],
    unresolved_conditions: List[str],
) -> tuple[Dict[str, Any], str]:
    """Build canonical unsigned pipeline manifest and compute manifest_digest."""
    validate_evidence(evidence_summary)
    impl_digests = sorted(
        {
            str(h["commitment"]["producer_digest"])
            for h in hops
            if isinstance(h.get("commitment"), dict) and h["commitment"].get("producer_digest")
        }
    )
    manifest = {
        "schema": PIPELINE_MANIFEST_DOMAIN,
        "recipe_id": recipe_id,
        "recipe_digest": recipe_digest,
        "run_id": run_id,
        "requested_mode": requested_mode,
        "resolved_mode": resolved_mode,
        "policy_digest": policy_digest,
        "initial_state_root": initial_state_root,
        "final_state_root": final_state_root,
        "implementation_digests": impl_digests,
        "hops": hops,
        "artifact_inventory": artifact_inventory,
        "evidence": evidence_summary,
        "unresolved_conditions": list(unresolved_conditions),
    }
    manifest_digest = domain_digest(PIPELINE_MANIFEST_DOMAIN, manifest)
    return manifest, manifest_digest


def build_attestation_anchor_payload(
    *,
    manifest_digest: str,
    final_hop_commitment: str,
) -> Dict[str, Any]:
    """Unsigned attestation request payload; creation alone does NOT establish a verified signed anchor (P0-07)."""
    return {
        "operation": "attest_pipeline_manifest",
        "manifest_digest": require_digest(manifest_digest, "manifest_digest"),
        "manifest_schema": PIPELINE_MANIFEST_DOMAIN,
        "final_hop_commitment": require_digest(final_hop_commitment, "final_hop_commitment"),
        "anchor_verified": False,
        "anchor_status": "UNAVAILABLE_UNSIGNED",
    }


def verify_hops_sequence(
    hops: Any,
    *,
    expected_initial_parent: Optional[str] = None,
    expected_policy_digest: Optional[str] = None,
    expected_initial_state_root: Optional[str] = None,
    expected_final_state_root: Optional[str] = None,
) -> Dict[str, Any]:
    """Verify hop commitments, state-root chain, policy binding, COMMITTED status, zero-placeholder bans, and evidence."""
    issues: List[str] = []
    if not isinstance(hops, list) or not hops:
        return {
            "issues": ["EMPTY_HOPS"],
            "final_hop_commitment": None,
            "hop_evidences": [],
            "implementation_digests": [],
            "artifact_inventory": [],
            "hop_modes": [],
        }

    expected_parent = expected_initial_parent
    expected_pre_state = expected_initial_state_root
    prev_output_digest: Optional[str] = None
    prev_output_type: Optional[str] = None
    final_hop_comm: Optional[str] = None
    hop_evidences: List[Dict[str, Any]] = []
    impl_digests_set: set[str] = set()
    recomputed_inventory: List[Dict[str, Any]] = []
    hop_modes: List[str] = []

    for idx, hop in enumerate(hops, start=1):
        if not isinstance(hop, dict):
            issues.append(f"HOP_{idx}_NOT_OBJECT")
            continue
        if hop.get("position") != idx:
            issues.append(f"HOP_{idx}_POSITION_MISMATCH")
        hmode = hop.get("mode")
        if hmode not in VALID_MODES:
            issues.append(f"HOP_{idx}_INVALID_MODE")
        else:
            hop_modes.append(str(hmode))

        comm = hop.get("commitment")
        if not isinstance(comm, dict):
            issues.append(f"HOP_{idx}_MISSING_COMMITMENT")
            continue
        if set(comm.keys()) != _HOP_COMMITMENT_EXACT_KEYS:
            issues.append(f"HOP_{idx}_COMMITMENT_SCHEMA_MISMATCH")
        if comm.get("domain_separator") != HOP_COMMITMENT_DOMAIN or comm.get("schema_id") != "mekreflect.pipeline.hop" or comm.get("schema_version") != 1:
            issues.append(f"HOP_{idx}_BAD_DOMAIN")

        for df in _HOP_COMMITMENT_DIGEST_FIELDS:
            if not _is_valid_nonzero_digest(comm.get(df)):
                issues.append(f"HOP_{idx}_INVALID_OR_ZERO_{df.upper()}")

        if comm.get("execution_status") != "COMMITTED":
            issues.append(f"HOP_{idx}_NOT_COMMITTED")

        if expected_policy_digest is not None and comm.get("policy_digest") != expected_policy_digest:
            issues.append(f"HOP_{idx}_POLICY_DIGEST_MISMATCH")

        if expected_pre_state is not None and comm.get("pre_state_root") != expected_pre_state:
            issues.append(f"HOP_{idx}_STATE_ROOT_DISCONTINUITY")

        if expected_parent is not None and comm.get("parent_commitment") != expected_parent:
            issues.append(f"HOP_{idx}_PARENT_LINK_MISMATCH")

        try:
            hev = validate_evidence(comm.get("evidence_level"))
            hop_evidences.append(hev)
        except HarnessError:
            issues.append(f"HOP_{idx}_INVALID_EVIDENCE")

        calc_comm = domain_digest(HOP_COMMITMENT_DOMAIN, comm)
        if calc_comm != hop.get("commitment_digest"):
            issues.append(f"HOP_{idx}_COMMITMENT_DIGEST_MISMATCH")
        if prev_output_digest is not None and comm.get("input_digest") != prev_output_digest:
            issues.append(f"HOP_{idx}_INPUT_SUBSTITUTION_DETECTED")
        if prev_output_type is not None and hop.get("input_type") != prev_output_type:
            issues.append(f"HOP_{idx}_TYPE_MISMATCH")
        if idx < len(hops):
            next_hop = hops[idx]
            next_comm = next_hop.get("commitment") if isinstance(next_hop, dict) else None
            if isinstance(next_comm, dict) and comm.get("consumer_digest") != next_comm.get("producer_digest"):
                issues.append(f"HOP_{idx}_CONSUMER_PRODUCER_MISMATCH")

        # P0-07: Independently bind hop operation + mode to approved implementation identity digests!
        hop_op = hop.get("operation")
        if isinstance(hop_op, str) and isinstance(hmode, str) and (hop_op, hmode) in APPROVED_HOP_IMPLEMENTATIONS:
            expected_prod = compute_hop_impl_digest(hop_op, hmode)
            if comm.get("producer_digest") != expected_prod:
                issues.append(f"HOP_{idx}_PRODUCER_IMPL_MISMATCH")
        else:
            issues.append(f"HOP_{idx}_UNAPPROVED_OPERATION_MODE")

        if idx < len(hops):
            next_hop = hops[idx]
            next_op = next_hop.get("operation") if isinstance(next_hop, dict) else None
            next_mode = next_hop.get("mode") if isinstance(next_hop, dict) else None
            if isinstance(next_op, str) and isinstance(next_mode, str) and (next_op, next_mode) in APPROVED_HOP_IMPLEMENTATIONS:
                expected_cons = compute_hop_impl_digest(next_op, next_mode)
                if comm.get("consumer_digest") != expected_cons:
                    issues.append(f"HOP_{idx}_CONSUMER_IMPL_MISMATCH")
        else:
            expected_term = compute_hop_impl_digest("passport_terminal", "PORTABLE")
            if comm.get("consumer_digest") != expected_term:
                issues.append(f"HOP_{idx}_TERMINAL_CONSUMER_MISMATCH")

        if isinstance(comm.get("producer_digest"), str):
            impl_digests_set.add(comm["producer_digest"])
        recomputed_inventory.append(
            {
                "hop_id": hop.get("hop_id"),
                "type": hop.get("output_type"),
                "digest": comm.get("output_digest"),
            }
        )

        expected_parent = calc_comm
        expected_pre_state = comm.get("post_state_root") if isinstance(comm.get("post_state_root"), str) else None
        prev_output_digest = comm.get("output_digest")
        prev_output_type = hop.get("output_type")
        final_hop_comm = calc_comm

    if expected_final_state_root is not None and expected_pre_state != expected_final_state_root:
        issues.append("FINAL_STATE_ROOT_MISMATCH")

    return {
        "issues": issues,
        "final_hop_commitment": final_hop_comm,
        "hop_evidences": hop_evidences,
        "implementation_digests": sorted(impl_digests_set),
        "artifact_inventory": recomputed_inventory,
        "hop_modes": hop_modes,
    }


def verify_pipeline_manifest(
    manifest: Dict[str, Any],
    *,
    expected_manifest_digest: Optional[str] = None,
    expected_head: Optional[str] = None,
) -> Dict[str, Any]:
    """Independently verify manifest digest, hop commitments, state roots, policy binding, and recomputed evidence (APP-CRYPTO-02)."""
    issues: List[str] = []
    if not isinstance(manifest, dict) or manifest.get("schema") != PIPELINE_MANIFEST_DOMAIN:
        return {"verified": False, "issues": ["INVALID_MANIFEST_SCHEMA"], "manifest_digest": None, "final_hop_commitment": None}

    required_top = (
        "schema",
        "recipe_id",
        "recipe_digest",
        "run_id",
        "requested_mode",
        "resolved_mode",
        "policy_digest",
        "initial_state_root",
        "final_state_root",
        "implementation_digests",
        "hops",
        "artifact_inventory",
        "evidence",
        "unresolved_conditions",
    )
    body = {k: v for k, v in manifest.items() if k != "manifest_digest"}
    try:
        require_exact_keys(body, required=required_top, context="pipeline_manifest")
    except HarnessError:
        issues.append("MANIFEST_SCHEMA_KEYS_MISMATCH")

    calc_manifest_digest = domain_digest(PIPELINE_MANIFEST_DOMAIN, body)
    embedded_digest = manifest.get("manifest_digest")
    if embedded_digest is not None and embedded_digest != calc_manifest_digest:
        issues.append("MANIFEST_DIGEST_MISMATCH")
    if expected_manifest_digest is not None and calc_manifest_digest != expected_manifest_digest:
        issues.append("EXPECTED_MANIFEST_DIGEST_MISMATCH")

    for df in ("recipe_digest", "policy_digest", "initial_state_root", "final_state_root"):
        if not _is_valid_nonzero_digest(manifest.get(df)):
            issues.append(f"INVALID_OR_ZERO_{df.upper()}")

    req_mode = manifest.get("requested_mode")
    res_mode = manifest.get("resolved_mode")
    if req_mode not in VALID_REQUESTED_MODES:
        issues.append("INVALID_REQUESTED_MODE")
    if res_mode not in VALID_MODES:
        issues.append("INVALID_RESOLVED_MODE")
    if req_mode == "portable" and res_mode != "PORTABLE":
        issues.append("RESOLVED_MODE_EXCEEDS_PORTABLE")

    unres = manifest.get("unresolved_conditions")
    if not isinstance(unres, list) or not all(isinstance(x, str) for x in unres):
        issues.append("INVALID_UNRESOLVED_CONDITIONS")

    hops = manifest.get("hops")
    if not isinstance(hops, list) or not hops:
        issues.append("EMPTY_HOPS")
        return {
            "verified": False,
            "issues": list(dict.fromkeys(issues)),
            "manifest_digest": calc_manifest_digest,
            "final_hop_commitment": None,
            "hop_count": 0,
        }

    try:
        genesis = compute_genesis_commitment(
            recipe_digest=str(manifest.get("recipe_digest", "")),
            initial_state_root=str(manifest.get("initial_state_root", "")),
            requested_mode=str(req_mode),
            run_id=str(manifest.get("run_id", "")),
        )
    except HarnessError:
        genesis = None
        issues.append("GENESIS_COMMITMENT_INVALID")

    hop_check = verify_hops_sequence(
        hops,
        expected_initial_parent=genesis,
        expected_policy_digest=str(manifest.get("policy_digest")) if isinstance(manifest.get("policy_digest"), str) else None,
        expected_initial_state_root=str(manifest.get("initial_state_root")) if isinstance(manifest.get("initial_state_root"), str) else None,
        expected_final_state_root=str(manifest.get("final_state_root")) if isinstance(manifest.get("final_state_root"), str) else None,
    )
    issues.extend(hop_check["issues"])
    final_hop_comm = hop_check["final_hop_commitment"]

    # Cross-check approved recipe definition, recipe_digest, and exact hop operation/type correspondence (P0-07).
    from pipelines.recipes import get_recipe

    try:
        approved_recipe = get_recipe(str(manifest.get("recipe_id", "")))
        if approved_recipe["recipe_digest"] != manifest.get("recipe_digest"):
            issues.append("APPROVED_RECIPE_DIGEST_MISMATCH")
        recipe_hops = approved_recipe["hops"]
        if len(hops) != len(recipe_hops):
            issues.append("RECIPE_HOP_COUNT_MISMATCH")
        else:
            for ridx, (h_rec, r_spec) in enumerate(zip(hops, recipe_hops), start=1):
                if not isinstance(h_rec, dict):
                    continue
                if h_rec.get("operation") != r_spec["operation"]:
                    issues.append(f"HOP_{ridx}_RECIPE_OPERATION_MISMATCH")
                if h_rec.get("input_type") != r_spec["input_type"]:
                    issues.append(f"HOP_{ridx}_RECIPE_INPUT_TYPE_MISMATCH")
                if h_rec.get("output_type") != r_spec["output_type"]:
                    issues.append(f"HOP_{ridx}_RECIPE_OUTPUT_TYPE_MISMATCH")
        if req_mode == "live" and not approved_recipe.get("live_supported", False):
            issues.append("RECIPE_LIVE_MODE_UNSUPPORTED")
    except HarnessError:
        issues.append("UNKNOWN_RECIPE_ID")

    # Cross-check resolved_mode against observed hop modes (blocks claiming LIVE on all-PORTABLE hops).
    if hop_check["hop_modes"]:
        expected_resolved_mode = "LIVE" if any(m == "LIVE" for m in hop_check["hop_modes"]) else "PORTABLE"
        if res_mode != expected_resolved_mode:
            issues.append("RESOLVED_MODE_MISMATCH")

    # Cross-check implementation_digests & artifact_inventory.
    if manifest.get("implementation_digests") != hop_check["implementation_digests"]:
        issues.append("IMPLEMENTATION_DIGESTS_MISMATCH")
    if manifest.get("artifact_inventory") != hop_check["artifact_inventory"]:
        issues.append("ARTIFACT_INVENTORY_MISMATCH")

    # Validate top-level evidence and confirm exact parity with recomposed hop evidence (APP-CRYPTO-02).
    try:
        top_ev = validate_evidence(manifest.get("evidence"))
        if len(hop_check["hop_evidences"]) == len(hops):
            recomposed_ev = compose_pipeline_evidence(hop_check["hop_evidences"])
            if top_ev != recomposed_ev:
                issues.append("EVIDENCE_COMPOSITION_MISMATCH")
    except HarnessError:
        issues.append("INVALID_TOP_LEVEL_EVIDENCE")

    if expected_head is not None and final_hop_comm != expected_head:
        issues.append("EXPECTED_HEAD_MISMATCH")

    issues = list(dict.fromkeys(issues))
    return {
        "verified": len(issues) == 0,
        "issues": issues,
        "manifest_digest": calc_manifest_digest,
        "final_hop_commitment": final_hop_comm,
        "hop_count": len(hops),
    }
