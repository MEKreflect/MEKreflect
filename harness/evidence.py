"""Sole authority for constructing and validating mekreflect.evidence.v1 objects (Section 2)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

from typing import Any, Dict, List, Optional

from harness.errors import HarnessError


EVIDENCE_SCHEMA = "mekreflect.evidence.v1"

VERIFICATION_STATES = frozenset(
    {
        "NOT_RUN",
        "RUNNING",
        "VERIFIED",
        "FAILED",
        "INCONCLUSIVE",
        "UNAVAILABLE",
        "NOT_ESTABLISHED",
    }
)

E0_KINDS = frozenset({"E0-MLDSA87", "E0-HASHCHAIN", "NOT_SIGNED"})
E0_ANCHORS = frozenset({"NONE", "LOCAL_HEAD", "INDEPENDENT_HEAD", "PINNED_PUBLIC_MATERIAL"})

E1_KINDS = frozenset({"E1-LIVE-PROXY", "E1-PORTABLE-DRYRUN", "UNMAPPED"})

E2_KINDS = frozenset(
    {
        "E2-PORTABLE",
        "E2-PORTABLE-EXACT-Q",
        "E2-NATIVE",
        "E2-REFLECTBENCH",
        "E2-TIMING",
        "NOT_RUN",
    }
)
E2_FRESHNESS = frozenset({"SESSION", "CACHED", "IMPORTED", "NONE"})

E2_PLUS_KINDS = frozenset(
    {
        "LEAN_ORACLE",
        "LEAN_CHECKER",
        "AXIOM_AUDIT",
        "DIFFERENTIAL",
        "NOT_RUN",
    }
)
E2_PLUS_MAPPINGS = frozenset({"MAPPED", "UNMAPPED"})


def empty_evidence() -> Dict[str, Any]:
    """Return the frozen empty evidence state (Section 2.3)."""
    return {
        "schema": EVIDENCE_SCHEMA,
        "e0": {
            "kind": "NOT_SIGNED",
            "status": "NOT_RUN",
            "artifact_digest": None,
            "verification_digest": None,
            "anchor": "NONE",
        },
        "e1": {
            "kind": "UNMAPPED",
            "status": "NOT_RUN",
            "transcript_independent": False,
            "policy_digest": None,
            "session_id": None,
        },
        "e2": {
            "kind": "NOT_RUN",
            "status": "NOT_RUN",
            "freshness": "NONE",
            "run_id": None,
            "measurement_digest": None,
        },
        "e2_plus": {
            "kind": "NOT_RUN",
            "status": "NOT_RUN",
            "production_mapping": "UNMAPPED",
            "scope": [],
            "verification_digest": None,
        },
        "e3": {
            "kind": "NOT_ESTABLISHED",
            "status": "NOT_ESTABLISHED",
            "witness_digest": None,
        },
    }


def make_evidence(
    *,
    e0: Optional[Dict[str, Any]] = None,
    e1: Optional[Dict[str, Any]] = None,
    e2: Optional[Dict[str, Any]] = None,
    e2_plus: Optional[Dict[str, Any]] = None,
    e3: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Build and strictly validate a 5-axis evidence object.

    Enforces the permanent global invariant:
    Displayed assurance must never exceed established evidence.
    """
    ev = empty_evidence()
    if e0 is not None:
        ev["e0"].update(e0)
    if e1 is not None:
        ev["e1"].update(e1)
    if e2 is not None:
        ev["e2"].update(e2)
    if e2_plus is not None:
        ev["e2_plus"].update(e2_plus)
    if e3 is not None:
        ev["e3"].update(e3)
    validate_evidence(ev)
    return ev


def validate_evidence(ev: Any) -> Dict[str, Any]:
    """Strictly validate a mekreflect.evidence.v1 object against all Section 2 invariants."""
    if not isinstance(ev, dict):
        raise HarnessError("INVALID_FIELD", "Evidence must be a JSON object.", field="evidence")

    expected_keys = {"schema", "e0", "e1", "e2", "e2_plus", "e3"}
    if set(ev.keys()) != expected_keys:
        raise HarnessError("INVALID_FIELD", "Evidence object must contain exact five axes and schema.", field="evidence")
    if ev["schema"] != EVIDENCE_SCHEMA:
        raise HarnessError("INVALID_FIELD", f"Invalid evidence schema: {ev['schema']}", field="evidence.schema")

    # E0 validation
    e0 = ev["e0"]
    if not isinstance(e0, dict) or set(e0.keys()) != {
        "kind",
        "status",
        "artifact_digest",
        "verification_digest",
        "anchor",
    }:
        raise HarnessError("INVALID_FIELD", "Malformed e0 evidence axis.", field="evidence.e0")
    if e0["kind"] not in E0_KINDS:
        raise HarnessError("INVALID_FIELD", f"Invalid e0.kind: {e0['kind']}", field="evidence.e0.kind")
    if e0["status"] not in VERIFICATION_STATES:
        raise HarnessError("INVALID_FIELD", f"Invalid e0.status: {e0['status']}", field="evidence.e0.status")
    if e0["anchor"] not in E0_ANCHORS:
        raise HarnessError("INVALID_FIELD", f"Invalid e0.anchor: {e0['anchor']}", field="evidence.e0.anchor")
    if e0["kind"] == "NOT_SIGNED" and e0["status"] == "VERIFIED":
        raise HarnessError("SAFETY_REJECTION", "Unsigned artifact cannot be marked E0 VERIFIED.", field="evidence.e0")
    if e0["kind"] == "E0-HASHCHAIN" and e0["status"] == "VERIFIED" and e0["anchor"] == "NONE":
        raise HarnessError(
            "SAFETY_REJECTION",
            "Verified E0-HASHCHAIN requires a non-NONE anchor (LOCAL_HEAD or stronger).",
            field="evidence.e0.anchor",
        )
    if e0["kind"] == "E0-MLDSA87" and e0["status"] == "VERIFIED" and e0["anchor"] != "PINNED_PUBLIC_MATERIAL":
        raise HarnessError(
            "SAFETY_REJECTION",
            "Verified E0-MLDSA87 requires PINNED_PUBLIC_MATERIAL anchor.",
            field="evidence.e0.anchor",
        )

    # E1 validation
    e1 = ev["e1"]
    if not isinstance(e1, dict) or set(e1.keys()) != {
        "kind",
        "status",
        "transcript_independent",
        "policy_digest",
        "session_id",
    }:
        raise HarnessError("INVALID_FIELD", "Malformed e1 evidence axis.", field="evidence.e1")
    if e1["kind"] not in E1_KINDS:
        raise HarnessError("INVALID_FIELD", f"Invalid e1.kind: {e1['kind']}", field="evidence.e1.kind")
    if e1["status"] not in VERIFICATION_STATES:
        raise HarnessError("INVALID_FIELD", f"Invalid e1.status: {e1['status']}", field="evidence.e1.status")
    if not isinstance(e1["transcript_independent"], bool):
        raise HarnessError("INVALID_FIELD", "e1.transcript_independent must be boolean.", field="evidence.e1")
    if e1["kind"] == "UNMAPPED" and e1["status"] == "VERIFIED":
        raise HarnessError(
            "SAFETY_REJECTION",
            "UNMAPPED E1 evidence cannot be marked VERIFIED.",
            field="evidence.e1",
        )
    if e1["transcript_independent"]:
        raise HarnessError(
            "SAFETY_REJECTION",
            "transcript_independent must remain false in public v1.",
            field="evidence.e1.transcript_independent",
        )

    # E2 validation
    e2 = ev["e2"]
    if not isinstance(e2, dict) or set(e2.keys()) != {
        "kind",
        "status",
        "freshness",
        "run_id",
        "measurement_digest",
    }:
        raise HarnessError("INVALID_FIELD", "Malformed e2 evidence axis.", field="evidence.e2")
    if e2["kind"] not in E2_KINDS:
        raise HarnessError("INVALID_FIELD", f"Invalid e2.kind: {e2['kind']}", field="evidence.e2.kind")
    if e2["status"] not in VERIFICATION_STATES:
        raise HarnessError("INVALID_FIELD", f"Invalid e2.status: {e2['status']}", field="evidence.e2.status")
    if e2["freshness"] not in E2_FRESHNESS:
        raise HarnessError("INVALID_FIELD", f"Invalid e2.freshness: {e2['freshness']}", field="evidence.e2.freshness")
    if e2["kind"] == "NOT_RUN" and e2["status"] == "VERIFIED":
        raise HarnessError("SAFETY_REJECTION", "NOT_RUN measurement cannot be marked VERIFIED.", field="evidence.e2")
    if e2["status"] == "VERIFIED" and e2["freshness"] == "NONE":
        raise HarnessError(
            "SAFETY_REJECTION",
            "Verified E2 measurement requires non-NONE freshness (SESSION, CACHED, or IMPORTED).",
            field="evidence.e2.freshness",
        )

    # E2+ validation
    e2p = ev["e2_plus"]
    if not isinstance(e2p, dict) or set(e2p.keys()) != {
        "kind",
        "status",
        "production_mapping",
        "scope",
        "verification_digest",
    }:
        raise HarnessError("INVALID_FIELD", "Malformed e2_plus evidence axis.", field="evidence.e2_plus")
    if e2p["kind"] not in E2_PLUS_KINDS:
        raise HarnessError("INVALID_FIELD", f"Invalid e2_plus.kind: {e2p['kind']}", field="evidence.e2_plus.kind")
    if e2p["status"] not in VERIFICATION_STATES:
        raise HarnessError("INVALID_FIELD", f"Invalid e2_plus.status: {e2p['status']}", field="evidence.e2_plus.status")
    if e2p["production_mapping"] not in E2_PLUS_MAPPINGS:
        raise HarnessError("INVALID_FIELD", "Invalid e2_plus.production_mapping.", field="evidence.e2_plus")
    if e2p["kind"] == "NOT_RUN" and e2p["status"] == "VERIFIED":
        raise HarnessError("SAFETY_REJECTION", "NOT_RUN E2+ formal evidence cannot be marked VERIFIED.", field="evidence.e2_plus")
    if not isinstance(e2p["scope"], list) or not all(isinstance(item, str) for item in e2p["scope"]):
        raise HarnessError("INVALID_FIELD", "e2_plus.scope must be a list of strings.", field="evidence.e2_plus.scope")

    # E3 validation (public v1 MUST always emit NOT_ESTABLISHED)
    e3 = ev["e3"]
    if not isinstance(e3, dict) or set(e3.keys()) != {"kind", "status", "witness_digest"}:
        raise HarnessError("INVALID_FIELD", "Malformed e3 evidence axis.", field="evidence.e3")
    if e3["kind"] != "NOT_ESTABLISHED" or e3["status"] != "NOT_ESTABLISHED" or e3["witness_digest"] is not None:
        raise HarnessError(
            "SAFETY_REJECTION",
            "Public v1 forbids promoting E3 beyond NOT_ESTABLISHED.",
            field="evidence.e3",
        )

    return ev


def downgrade_cached(ev: Dict[str, Any]) -> Dict[str, Any]:
    """Return a copy of evidence marked CACHED on E2 so cached measurements never appear fresh."""
    out = make_evidence(
        e0=dict(ev["e0"]),
        e1=dict(ev["e1"]),
        e2=dict(ev["e2"]),
        e2_plus=dict(ev["e2_plus"]),
        e3=dict(ev["e3"]),
    )
    if out["e2"]["kind"] != "NOT_RUN" and out["e2"]["freshness"] == "SESSION":
        out["e2"]["freshness"] = "CACHED"
    return out


_STATUS_RANK: Dict[str, int] = {
    "FAILED": 0,
    "UNAVAILABLE": 1,
    "NOT_ESTABLISHED": 2,
    "INCONCLUSIVE": 3,
    "RUNNING": 4,
    "VERIFIED": 5,
    "NOT_RUN": 6,
}

_E0_KIND_RANK: Dict[str, int] = {"NOT_SIGNED": 0, "E0-HASHCHAIN": 1, "E0-MLDSA87": 2}
_E0_ANCHOR_RANK: Dict[str, int] = {
    "NONE": 0,
    "LOCAL_HEAD": 1,
    "INDEPENDENT_HEAD": 2,
    "PINNED_PUBLIC_MATERIAL": 3,
}
_E1_KIND_RANK: Dict[str, int] = {"UNMAPPED": 0, "E1-PORTABLE-DRYRUN": 1, "E1-LIVE-PROXY": 2}
_E2_KIND_RANK: Dict[str, int] = {
    "NOT_RUN": 0,
    "E2-PORTABLE": 1,
    "E2-PORTABLE-EXACT-Q": 2,
    "E2-TIMING": 3,
    "E2-NATIVE": 4,
    "E2-REFLECTBENCH": 5,
}
_E2_FRESHNESS_RANK: Dict[str, int] = {"NONE": 0, "IMPORTED": 1, "CACHED": 2, "SESSION": 3}
_E2P_KIND_RANK: Dict[str, int] = {
    "NOT_RUN": 0,
    "LEAN_CHECKER": 1,
    "AXIOM_AUDIT": 2,
    "LEAN_ORACLE": 3,
    "DIFFERENTIAL": 4,
}


def _meet_by_rank(items: List[str], ranks: Dict[str, int]) -> str:
    return min(items, key=lambda x: ranks.get(x, 0))


def compose_pipeline_evidence(
    hop_evidences: List[Dict[str, Any]],
    *,
    final_e0: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Compose terminal evidence via strict component-wise meet-semilattice across all axes (Section 2.7 & R5-BUG-01)."""
    for hev in hop_evidences:
        validate_evidence(hev)

    composed = empty_evidence()

    # E0: meet across all active E0 hops AND optional final_e0 (RD5-CRYPTO-01: never let final_e0 mask earlier FAILED hop!)
    e0_active = [hev["e0"] for hev in hop_evidences if hev["e0"]["status"] != "NOT_RUN"]
    if final_e0 is not None:
        merged_final = dict(empty_evidence()["e0"])
        merged_final.update(final_e0)
        if merged_final["status"] != "NOT_RUN":
            e0_active.append(merged_final)
    if e0_active:
        worst_status = _meet_by_rank([x["status"] for x in e0_active], _STATUS_RANK)
        weakest_kind = _meet_by_rank([x["kind"] for x in e0_active], _E0_KIND_RANK)
        weakest_anchor = _meet_by_rank([x["anchor"] for x in e0_active], _E0_ANCHOR_RANK)
        rep = next((x for x in reversed(e0_active) if x["status"] == worst_status), e0_active[-1])
        if weakest_kind == "NOT_SIGNED" and worst_status == "VERIFIED":
            worst_status = "INCONCLUSIVE"
        if weakest_kind == "E0-HASHCHAIN" and weakest_anchor == "NONE" and worst_status == "VERIFIED":
            worst_status = "INCONCLUSIVE"
        if weakest_kind == "E0-MLDSA87" and weakest_anchor != "PINNED_PUBLIC_MATERIAL" and worst_status == "VERIFIED":
            worst_status = "INCONCLUSIVE"
        composed["e0"] = {
            "kind": weakest_kind,
            "status": worst_status,
            "artifact_digest": rep["artifact_digest"],
            "verification_digest": rep["verification_digest"],
            "anchor": weakest_anchor,
        }

    # E1: meet across all active E1 hops
    e1_active = [hev["e1"] for hev in hop_evidences if hev["e1"]["status"] != "NOT_RUN"]
    if e1_active:
        worst_status = _meet_by_rank([x["status"] for x in e1_active], _STATUS_RANK)
        weakest_kind = _meet_by_rank([x["kind"] for x in e1_active], _E1_KIND_RANK)
        rep = next((x for x in reversed(e1_active) if x["status"] == worst_status), e1_active[-1])
        if weakest_kind == "UNMAPPED" and worst_status == "VERIFIED":
            worst_status = "INCONCLUSIVE"
        composed["e1"] = {
            "kind": weakest_kind,
            "status": worst_status,
            "transcript_independent": False,
            "policy_digest": rep["policy_digest"],
            "session_id": rep["session_id"],
        }

    # E2: meet across all active E2 hops (status AND freshness AND kind!)
    e2_active = [hev["e2"] for hev in hop_evidences if hev["e2"]["status"] != "NOT_RUN"]
    if e2_active:
        worst_status = _meet_by_rank([x["status"] for x in e2_active], _STATUS_RANK)
        weakest_kind = _meet_by_rank([x["kind"] for x in e2_active], _E2_KIND_RANK)
        weakest_fresh = _meet_by_rank([x["freshness"] for x in e2_active], _E2_FRESHNESS_RANK)
        rep = next((x for x in reversed(e2_active) if x["status"] == worst_status), e2_active[-1])
        if weakest_kind == "NOT_RUN" and worst_status == "VERIFIED":
            worst_status = "INCONCLUSIVE"
        composed["e2"] = {
            "kind": weakest_kind,
            "status": worst_status,
            "freshness": weakest_fresh,
            "run_id": rep["run_id"],
            "measurement_digest": rep["measurement_digest"],
        }

    # E2+: meet across all active E2+ hops
    e2p_active = [hev["e2_plus"] for hev in hop_evidences if hev["e2_plus"]["status"] != "NOT_RUN"]
    if e2p_active:
        worst_status = _meet_by_rank([x["status"] for x in e2p_active], _STATUS_RANK)
        weakest_kind = _meet_by_rank([x["kind"] for x in e2p_active], _E2P_KIND_RANK)
        weakest_map = "UNMAPPED" if any(x["production_mapping"] == "UNMAPPED" for x in e2p_active) else "MAPPED"
        rep = next((x for x in reversed(e2p_active) if x["status"] == worst_status), e2p_active[-1])
        merged_scope: List[str] = []
        for x in e2p_active:
            for item in x["scope"]:
                if item not in merged_scope:
                    merged_scope.append(item)
        if weakest_kind == "NOT_RUN" and worst_status == "VERIFIED":
            worst_status = "INCONCLUSIVE"
        composed["e2_plus"] = {
            "kind": weakest_kind,
            "status": worst_status,
            "production_mapping": weakest_map,
            "scope": merged_scope,
            "verification_digest": rep["verification_digest"],
        }

    # E3 always remains NOT_ESTABLISHED.
    composed["e3"] = {
        "kind": "NOT_ESTABLISHED",
        "status": "NOT_ESTABLISHED",
        "witness_digest": None,
    }
    validate_evidence(composed)
    return composed
