"""Exact-rational absorbing Markov Risk Cliff solver using fractions.Fraction (Section 5.11)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

from fractions import Fraction
from typing import Any, Dict, List, Set, Tuple

from harness.canonical import domain_digest
from harness.contracts import (
    generate_id,
    require_exact_keys,
    require_int,
    require_object,
    require_rational,
    require_slug,
)
from harness.errors import HarnessError
from harness.evidence import make_evidence


RISK_MODEL_SCHEMA = "mekreflect.risk-model.v1"
MAX_STATES = 32
MAX_HORIZON = 256
MAX_BATCH_MODELS = 64
MAX_BIT_LENGTH = 16384


def fraction_to_rational(val: Fraction) -> Dict[str, str]:
    if val.denominator <= 0:
        raise HarnessError("INTERNAL_ERROR", "Fraction denominator must be positive.")
    return {
        "numerator": str(val.numerator),
        "denominator": str(val.denominator),
    }


def _check_bit_limit(val: Fraction) -> None:
    if val.numerator.bit_length() > MAX_BIT_LENGTH or val.denominator.bit_length() > MAX_BIT_LENGTH:
        raise HarnessError(
            "BODY_TOO_LARGE",
            f"Exact rational computation exceeded {MAX_BIT_LENGTH}-bit intermediate limit.",
        )


def validate_risk_model(raw: Any) -> Tuple[Dict[str, Any], Dict[str, List[Tuple[str, Fraction]]]]:
    """Validate mekreflect.risk-model.v1 strictly and return canonical model + transition map."""
    obj = require_object(raw, "model")
    require_exact_keys(
        obj,
        required=(
            "schema",
            "states",
            "initial_state",
            "absorbing_success",
            "absorbing_failure",
            "transitions",
            "horizon",
        ),
        context="risk_model",
    )
    if obj["schema"] != RISK_MODEL_SCHEMA:
        raise HarnessError("INVALID_FIELD", f"model.schema must equal '{RISK_MODEL_SCHEMA}'.", field="model.schema")

    states_raw = obj["states"]
    if not isinstance(states_raw, list) or not (1 <= len(states_raw) <= MAX_STATES):
        raise HarnessError("INVALID_FIELD", f"model.states must contain 1..{MAX_STATES} states.", field="model.states")
    states: List[str] = []
    state_set: Set[str] = set()
    for idx, s in enumerate(states_raw):
        slug = require_slug(s, f"model.states[{idx}]")
        if slug in state_set:
            raise HarnessError("INVALID_FIELD", f"Duplicate state identifier: {slug}", field="model.states")
        states.append(slug)
        state_set.add(slug)

    init_state = require_slug(obj["initial_state"], "model.initial_state")
    if init_state not in state_set:
        raise HarnessError("INVALID_FIELD", "model.initial_state must be in model.states.", field="model.initial_state")

    succ_raw = obj["absorbing_success"]
    fail_raw = obj["absorbing_failure"]
    if not isinstance(succ_raw, list) or not isinstance(fail_raw, list):
        raise HarnessError("INVALID_FIELD", "absorbing_success and absorbing_failure must be arrays.")
    succ_set = {require_slug(s, f"model.absorbing_success[{i}]") for i, s in enumerate(succ_raw)}
    fail_set = {require_slug(s, f"model.absorbing_failure[{i}]") for i, s in enumerate(fail_raw)}
    if not succ_set.issubset(state_set) or not fail_set.issubset(state_set):
        raise HarnessError("INVALID_FIELD", "Absorbing states must be declared in model.states.")
    if succ_set & fail_set:
        raise HarnessError("INVALID_FIELD", "absorbing_success and absorbing_failure cannot overlap.")

    horizon = require_int(obj["horizon"], "model.horizon", min_val=1, max_val=MAX_HORIZON)

    trans_raw = obj["transitions"]
    if not isinstance(trans_raw, list):
        raise HarnessError("INVALID_FIELD", "model.transitions must be an array.", field="model.transitions")

    adj: Dict[str, List[Tuple[str, Fraction]]] = {s: [] for s in states}
    canon_transitions: List[Dict[str, Any]] = []
    for idx, tr in enumerate(trans_raw):
        ctx = f"model.transitions[{idx}]"
        t_obj = require_object(tr, ctx)
        require_exact_keys(t_obj, required=("from", "to", "probability"), context=ctx)
        src = require_slug(t_obj["from"], f"{ctx}.from")
        dst = require_slug(t_obj["to"], f"{ctx}.to")
        if src not in state_set or dst not in state_set:
            raise HarnessError("INVALID_FIELD", f"Transition references undeclared state at {ctx}.", field=ctx)
        rat = require_rational(t_obj["probability"], f"{ctx}.probability")
        p = Fraction(int(rat["numerator"]), int(rat["denominator"]))
        _check_bit_limit(p)
        if p < 0 or p > 1:
            raise HarnessError("INVALID_FIELD", f"Transition probability must lie in [0, 1] at {ctx}.", field=ctx)
        adj[src].append((dst, p))
        canon_transitions.append({"from": src, "to": dst, "probability": fraction_to_rational(p)})

    absorbing = succ_set | fail_set
    for s in states:
        if s in absorbing:
            continue
        row_sum = sum((p for _, p in adj[s]), Fraction(0, 1))
        if row_sum != Fraction(1, 1):
            raise HarnessError(
                "INVALID_FIELD",
                f"Nonterminal state '{s}' transition probabilities must sum to exactly 1 (got {row_sum}).",
                field="model.transitions",
            )

    canon_model = {
        "schema": RISK_MODEL_SCHEMA,
        "states": states,
        "initial_state": init_state,
        "absorbing_success": sorted(succ_set),
        "absorbing_failure": sorted(fail_set),
        "transitions": canon_transitions,
        "horizon": horizon,
    }
    return canon_model, adj


def solve_finite_horizon(raw_model: Any) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Compute exact V(horizon, initial_state) using fractions.Fraction (Section 5.11)."""
    canon_model, adj = validate_risk_model(raw_model)
    states: List[str] = canon_model["states"]
    succ_set = set(canon_model["absorbing_success"])
    fail_set = set(canon_model["absorbing_failure"])
    horizon = int(canon_model["horizon"])
    init_state = canon_model["initial_state"]

    # V(0, s) = 1 if s in absorbing_success else 0
    v: Dict[str, Fraction] = {s: (Fraction(1, 1) if s in succ_set else Fraction(0, 1)) for s in states}

    for _step in range(horizon):
        v_next: Dict[str, Fraction] = {}
        for s in states:
            if s in succ_set:
                v_next[s] = Fraction(1, 1)
            elif s in fail_set:
                v_next[s] = Fraction(0, 1)
            else:
                acc = Fraction(0, 1)
                for dst, prob in adj[s]:
                    acc += prob * v[dst]
                    _check_bit_limit(acc)
                v_next[s] = acc
        v = v_next

    final_val = v[init_state]
    _check_bit_limit(final_val)
    run_id = generate_id()
    model_digest = domain_digest("mekreflect.risk-model.v1", canon_model)
    result = {
        "run_id": run_id,
        "value": fraction_to_rational(final_val),
        "model_digest": model_digest,
        "horizon": horizon,
        "arithmetic": "FRACTION",
        "native_parity": "NOT_APPLICABLE",
    }
    ev = make_evidence(
        e2={
            "kind": "E2-PORTABLE-EXACT-Q",
            "status": "VERIFIED",
            "freshness": "SESSION",
            "run_id": run_id,
            "measurement_digest": domain_digest("mekreflect.risk-result.v1", result),
        }
    )
    return result, ev


def solve_eventual_absorption(raw_model: Any) -> Fraction:
    """Solve (I - Q)x = R*1 via exact rational Gaussian elimination (Section 5.11)."""
    canon_model, adj = validate_risk_model(raw_model)
    states: List[str] = canon_model["states"]
    succ_set = set(canon_model["absorbing_success"])
    fail_set = set(canon_model["absorbing_failure"])
    init_state = canon_model["initial_state"]

    if init_state in succ_set:
        return Fraction(1, 1)
    if init_state in fail_set:
        return Fraction(0, 1)

    transient = [s for s in states if s not in succ_set and s not in fail_set]
    n = len(transient)
    idx_map = {s: i for i, s in enumerate(transient)}

    # Build augmented matrix [I - Q | b]
    mat: List[List[Fraction]] = [[Fraction(0, 1) for _ in range(n + 1)] for _ in range(n)]
    for i, s in enumerate(transient):
        mat[i][i] = Fraction(1, 1)
        for dst, prob in adj[s]:
            if dst in succ_set:
                mat[i][n] += prob
            elif dst in idx_map:
                mat[i][idx_map[dst]] -= prob

    # Gauss-Jordan elimination over Q
    for col in range(n):
        pivot = -1
        for row in range(col, n):
            if mat[row][col] != 0:
                pivot = row
                break
        if pivot < 0:
            raise HarnessError("INVALID_FIELD", "Transient linear system is singular or non-unique.")
        if pivot != col:
            mat[col], mat[pivot] = mat[pivot], mat[col]
        piv_val = mat[col][col]
        for j in range(col, n + 1):
            mat[col][j] /= piv_val
            _check_bit_limit(mat[col][j])
        for row in range(n):
            if row == col:
                continue
            factor = mat[row][col]
            if factor != 0:
                for j in range(col, n + 1):
                    mat[row][j] -= factor * mat[col][j]
                    _check_bit_limit(mat[row][j])

    return mat[idx_map[init_state]][n]


def check_monotonicity(models: List[Any], direction: str) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Evaluate exact monotonicity over a submitted sequence of 1..64 models."""
    if direction not in ("NONDECREASING", "NONINCREASING"):
        raise HarnessError("INVALID_FIELD", "direction must be NONDECREASING or NONINCREASING.", field="direction")
    if not isinstance(models, list) or not (1 <= len(models) <= MAX_BATCH_MODELS):
        raise HarnessError("INVALID_FIELD", f"models must contain 1..{MAX_BATCH_MODELS} risk models.", field="models")

    values: List[Fraction] = []
    rationals: List[Dict[str, str]] = []
    for m in models:
        res, _ = solve_finite_horizon(m)
        r = res["value"]
        rationals.append(r)
        values.append(Fraction(int(r["numerator"]), int(r["denominator"])))

    violations: List[int] = []
    for i in range(len(values) - 1):
        if direction == "NONDECREASING" and values[i + 1] < values[i]:
            violations.append(i)
        elif direction == "NONINCREASING" and values[i + 1] > values[i]:
            violations.append(i)

    report = {
        "tested_pairs": max(0, len(values) - 1),
        "violations": len(violations),
        "violation_indices": violations,
        "values": rationals,
        "scope": "SUBMITTED_SEQUENCE",
    }
    run_id = generate_id()
    ev = make_evidence(
        e2={
            "kind": "E2-PORTABLE-EXACT-Q",
            "status": "VERIFIED" if len(violations) == 0 else "FAILED",
            "freshness": "SESSION",
            "run_id": run_id,
            "measurement_digest": domain_digest("mekreflect.risk-monotonicity.v1", report),
        }
    )
    return report, ev
