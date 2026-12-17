"""Exact-rational absorbing Markov Risk Cliff solver tests (Section 10.3 & 5.11)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

from fractions import Fraction
import unittest

from _common import REPO_ROOT  # noqa: F401
from harness.errors import HarnessError
from harness.risk import check_monotonicity, solve_eventual_absorption, solve_finite_horizon


def _sample_model(horizon: int = 4) -> dict:
    return {
        "schema": "mekreflect.risk-model.v1",
        "states": ["start", "elevated", "safe", "breach"],
        "initial_state": "start",
        "absorbing_success": ["safe"],
        "absorbing_failure": ["breach"],
        "transitions": [
            {"from": "start", "to": "safe", "probability": {"numerator": "1", "denominator": "2"}},
            {"from": "start", "to": "elevated", "probability": {"numerator": "1", "denominator": "2"}},
            {"from": "elevated", "to": "safe", "probability": {"numerator": "1", "denominator": "4"}},
            {"from": "elevated", "to": "breach", "probability": {"numerator": "3", "denominator": "4"}},
        ],
        "horizon": horizon,
    }


class TestRisk(unittest.TestCase):
    def test_exact_finite_horizon_and_eventual_absorption(self) -> None:
        # Horizon 1: P(safe) = 1/2
        r1, ev1 = solve_finite_horizon(_sample_model(1))
        self.assertEqual(r1["value"], {"numerator": "1", "denominator": "2"})
        self.assertEqual(r1["arithmetic"], "FRACTION")
        self.assertEqual(r1["native_parity"], "NOT_APPLICABLE")
        self.assertEqual(ev1["e2"]["kind"], "E2-PORTABLE-EXACT-Q")

        # Horizon 2..4: P(safe) = 1/2 + (1/2)*(1/4) = 5/8 exactly
        r4, _ = solve_finite_horizon(_sample_model(4))
        self.assertEqual(r4["value"], {"numerator": "5", "denominator": "8"})

        # Eventual absorption exact Gaussian elimination over Q
        ev_abs = solve_eventual_absorption(_sample_model(4))
        self.assertEqual(ev_abs, Fraction(5, 8))

    def test_row_sum_overlap_and_zero_denominator_rejected(self) -> None:
        bad_sum = _sample_model(2)
        bad_sum["transitions"][0]["probability"] = {"numerator": "1", "denominator": "3"}
        with self.assertRaises(HarnessError):
            solve_finite_horizon(bad_sum)

        bad_zero = _sample_model(2)
        bad_zero["transitions"][0]["probability"] = {"numerator": "1", "denominator": "0"}
        with self.assertRaises(HarnessError):
            solve_finite_horizon(bad_zero)

        bad_overlap = _sample_model(2)
        bad_overlap["absorbing_failure"].append("safe")
        with self.assertRaises(HarnessError):
            solve_finite_horizon(bad_overlap)

    def test_monotonicity_check_detects_violation(self) -> None:
        rep_ok, ev_ok = check_monotonicity([_sample_model(1), _sample_model(2), _sample_model(4)], "NONDECREASING")
        self.assertEqual(rep_ok["violations"], 0)
        self.assertEqual(ev_ok["e2"]["status"], "VERIFIED")

        rep_bad, ev_bad = check_monotonicity([_sample_model(4), _sample_model(1)], "NONDECREASING")
        self.assertEqual(rep_bad["violations"], 1)
        self.assertEqual(rep_bad["violation_indices"], [0])
        self.assertEqual(ev_bad["e2"]["status"], "FAILED")


if __name__ == "__main__":
    unittest.main()
