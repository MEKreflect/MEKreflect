"""Calibrated timing evidence scientific conclusion tests (Section 10.3 & 5.15)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import unittest

from _common import REPO_ROOT  # noqa: F401
from harness.timing import classify_timing_evidence


class TestTiming(unittest.TestCase):
    def test_quick_procedure_defaults_to_inconclusive_below_threshold(self) -> None:
        rep, ev = classify_timing_evidence(
            max_abs_t="0.85",
            class_counts=[1000, 1000],
            procedure="mek-pqc dudect --quick",
            quick=True,
            threshold_origin="dudect_welch_t_4.5_sigma",
            stopping_rule="fixed_quick_trace_budget",
            qualified_negative_procedure=False,
            engine_digest="a" * 64,
        )
        self.assertEqual(rep["conclusion"], "INCONCLUSIVE")
        self.assertEqual(ev["e2"]["kind"], "E2-TIMING")
        self.assertEqual(ev["e2"]["status"], "INCONCLUSIVE")

    def test_positive_leakage_detected_above_threshold(self) -> None:
        rep, ev = classify_timing_evidence(
            max_abs_t="9.42",
            class_counts=[5000, 5000],
            procedure="mek-pqc dudect --quick",
            quick=True,
            threshold_origin="dudect_welch_t_4.5_sigma",
            stopping_rule="fixed_quick_trace_budget",
            qualified_negative_procedure=False,
            engine_digest="a" * 64,
        )
        self.assertEqual(rep["conclusion"], "POSITIVE_LEAKAGE_DETECTED")
        self.assertEqual(ev["e2"]["status"], "FAILED")

    def test_bounded_negative_evidence_requires_qualified_nonquick_procedure(self) -> None:
        rep, ev = classify_timing_evidence(
            max_abs_t="1.12",
            class_counts=[200000, 200000],
            procedure="mek-pqc dudect --traces 400000",
            quick=False,
            threshold_origin="dudect_welch_t_4.5_sigma",
            stopping_rule="fixed_400k_traces",
            qualified_negative_procedure=True,
            engine_digest="a" * 64,
        )
        self.assertEqual(rep["conclusion"], "BOUNDED_NEGATIVE_EVIDENCE")
        self.assertEqual(ev["e2"]["status"], "VERIFIED")

        # Missing threshold_origin degrades back to INCONCLUSIVE
        rep2, _ = classify_timing_evidence(
            max_abs_t="1.12",
            class_counts=[200000, 200000],
            procedure="unqualified",
            quick=False,
            threshold_origin=None,
            stopping_rule=None,
            qualified_negative_procedure=True,
            engine_digest="a" * 64,
        )
        self.assertEqual(rep2["conclusion"], "INCONCLUSIVE")


if __name__ == "__main__":
    unittest.main()
