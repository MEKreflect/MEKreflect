"""Calibrated timing evidence analysis and statistical conclusion rules."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

from decimal import Decimal, InvalidOperation
from typing import Any, Dict, List, Optional, Tuple

from harness.canonical import domain_digest
from harness.contracts import generate_id
from harness.errors import HarnessError
from harness.evidence import make_evidence


VALID_TIMING_CONCLUSIONS = frozenset(
    {
        "POSITIVE_LEAKAGE_DETECTED",
        "INCONCLUSIVE",
        "BOUNDED_NEGATIVE_EVIDENCE",
    }
)

# Standard dudect Welch |t| positive leakage threshold (4.5 sigma) when declared by procedure.
DEFAULT_POSITIVE_THRESHOLD = Decimal("4.5")
DEFAULT_MIN_SAMPLES_FOR_NEGATIVE = 100000


def classify_timing_evidence(
    *,
    max_abs_t: Optional[str],
    class_counts: Optional[List[int]],
    procedure: str,
    quick: bool,
    threshold_origin: Optional[str],
    stopping_rule: Optional[str],
    qualified_negative_procedure: bool,
    engine_digest: str,
    freshness: str = "SESSION",
    extra_limitations: Optional[List[str]] = None,
    extra_fields: Optional[Dict[str, Any]] = None,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Classify timing observations into exactly one of the three statistical conclusions.

    - dudect --quick ALWAYS defaults to INCONCLUSIVE unless positive leakage is detected
      or a separately qualified negative-evidence procedure was completed.
    - A generic rc=0 NEVER establishes BOUNDED_NEGATIVE_EVIDENCE.
    """
    limitations: List[str] = [
        "Timing evidence applies only to the recorded host, workload, and statistical procedure.",
        "Does not establish universal constant-time behavior across other inputs or hardware.",
    ]
    if extra_limitations:
        limitations.extend(extra_limitations)

    t_val: Optional[Decimal] = None
    if max_abs_t is not None:
        try:
            t_val = Decimal(str(max_abs_t))
            if not t_val.is_finite() or t_val < 0:
                t_val = None
        except InvalidOperation:
            t_val = None

    statistics: List[Dict[str, str]] = []
    if t_val is not None:
        statistics.append({"name": "max_abs_welch_t", "value": format(t_val, "f"), "unit": "sigma"})

    # Determine statistical conclusion from Welch t-statistic and calibration status
    if t_val is not None and threshold_origin is not None and t_val >= DEFAULT_POSITIVE_THRESHOLD:
        conclusion = "POSITIVE_LEAKAGE_DETECTED"
    elif (
        not quick
        and qualified_negative_procedure
        and t_val is not None
        and threshold_origin is not None
        and stopping_rule is not None
        and class_counts is not None
        and len(class_counts) == 2
        and min(class_counts) >= DEFAULT_MIN_SAMPLES_FOR_NEGATIVE
        and t_val < DEFAULT_POSITIVE_THRESHOLD
    ):
        conclusion = "BOUNDED_NEGATIVE_EVIDENCE"
    else:
        conclusion = "INCONCLUSIVE"
        if quick:
            limitations.append("Quick timing procedure is underpowered for negative evidence; defaults to INCONCLUSIVE.")
        if threshold_origin is None or stopping_rule is None:
            limitations.append("Missing predeclared statistical threshold provenance or stopping rule.")

    run_id = generate_id()
    report: Dict[str, Any] = {
        "run_id": run_id,
        "conclusion": conclusion,
        "class_counts": class_counts,
        "statistics": statistics,
        "procedure": procedure,
        "stopping_rule": stopping_rule,
        "limitations": limitations,
        "freshness": freshness,
        "engine_digest": engine_digest,
    }
    if extra_fields:
        for k, v in extra_fields.items():
            if k not in report:
                report[k] = v

    e2_status = (
        "FAILED"
        if conclusion == "POSITIVE_LEAKAGE_DETECTED"
        else ("VERIFIED" if conclusion == "BOUNDED_NEGATIVE_EVIDENCE" else "INCONCLUSIVE")
    )
    ev = make_evidence(
        e2={
            "kind": "E2-TIMING",
            "status": e2_status,
            "freshness": freshness,
            "run_id": run_id,
            "measurement_digest": domain_digest("mekreflect.timing.v1", report),
        }
    )
    return report, ev
