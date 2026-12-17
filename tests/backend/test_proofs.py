"""Read-only Proof Flight-Deck and Lean 4 lexical scanner tests (Section 10.3 & 5.16)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import pathlib
import subprocess
import tempfile
import time
import unittest

from _common import REPO_ROOT  # noqa: F401
from harness.config import build_config
from harness.proofs import (
    build_proof_inventory,
    classify_axiom_tier,
    evaluate_axiom_audit_status,
    scan_lean_lexical_sorry_admit,
)


class TestProofs(unittest.TestCase):
    def test_lean_lexical_scanner_comments_nested_strings_and_boundaries(self) -> None:
        source = """
-- sorry admit in line comment
/- outer block comment sorry
   /- nested block comment admit sorry -/
   still inside outer comment: sorry
-/
def msg : String := "sorry and \\"admit\\" inside string"
def ch : Char := 's'
def sorryHelper : Nat := 1
def Foo.sorry : Nat := 2
theorem real_one : True := by
  sorry
theorem real_two : True := by
  admit
"""
        s_cnt, a_cnt = scan_lean_lexical_sorry_admit(source)
        self.assertEqual(s_cnt, 1)
        self.assertEqual(a_cnt, 1)

    def test_dirty_tree_and_olean_freshness_honesty(self) -> None:
        with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as st:
            proj = pathlib.Path(td) / "sample_lean_proj"
            proj.mkdir()
            (proj / "lean-toolchain").write_text("leanprover/lean4:v4.36.0\n", encoding="utf-8")
            lean_file = proj / "Main.lean"
            lean_file.write_text("theorem t : True := trivial\n", encoding="utf-8")

            # Initialize git repo with uncommitted untracked file
            subprocess.run(["/usr/bin/git", "init", "-q"], cwd=str(proj), check=True)
            cfg = build_config(requested_mode="live", state_dir=st, proofs_dir=proj)
            inv, _pmap, _ev = build_proof_inventory(cfg)
            self.assertEqual(len(inv["projects"]), 1)
            p = inv["projects"][0]
            self.assertTrue(p["dirty"])
            self.assertGreaterEqual(p["untracked_count"], 1)
            self.assertEqual(p["sorry_count"], 0)
            self.assertEqual(p["olean_freshness"], "MISSING")
            self.assertTrue(any("Uncommitted" in b for b in p["blockers"]))

            # Adding a newer .olean MUST NOT produce FRESH by timestamp alone (Section 5.16 -> UNKNOWN!)
            olean_dir = proj / ".lake" / "build" / "lib"
            olean_dir.mkdir(parents=True)
            time.sleep(0.02)
            (olean_dir / "Main.olean").write_bytes(b"olean")
            inv2, _, _ = build_proof_inventory(cfg)
            self.assertEqual(inv2["projects"][0]["olean_freshness"], "UNKNOWN")

    def test_axiom_tier_classification(self) -> None:
        self.assertEqual(classify_axiom_tier([]), "NO_REPORTED_AXIOMS")
        self.assertEqual(classify_axiom_tier(["propext", "Quot.sound"]), "APPROVED_FOUNDATIONS")
        self.assertEqual(classify_axiom_tier(["propext", "Classical.choice"]), "ADDITIONAL_AXIOMS")
        self.assertEqual(classify_axiom_tier(["sorryAx"]), "UNCLASSIFIED")

    def test_axiom_audit_status_rejects_sorry_admit_and_forbidden_axioms(self) -> None:
        st_ok, blks_ok = evaluate_axiom_audit_status(
            audit_ok=True,
            sorry_cnt=0,
            admit_cnt=0,
            reported_axioms=["propext", "Quot.sound"],
        )
        self.assertEqual(st_ok, "VERIFIED")
        self.assertEqual(blks_ok, [])

        for bad_kwargs in (
            {"audit_ok": False, "sorry_cnt": 0, "admit_cnt": 0, "reported_axioms": ["propext"]},
            {"audit_ok": True, "sorry_cnt": 1, "admit_cnt": 0, "reported_axioms": ["propext"]},
            {"audit_ok": True, "sorry_cnt": 0, "admit_cnt": 1, "reported_axioms": ["propext"]},
            {"audit_ok": True, "sorry_cnt": 0, "admit_cnt": 0, "reported_axioms": ["propext", "sorryAx"]},
            {"audit_ok": True, "sorry_cnt": 0, "admit_cnt": 0, "reported_axioms": ["Lean.ofReduceBool"]},
            {"audit_ok": True, "sorry_cnt": 0, "admit_cnt": 0, "reported_axioms": ["Lean.trustCompiler"]},
        ):
            st_bad, blks_bad = evaluate_axiom_audit_status(**bad_kwargs)
            self.assertEqual(st_bad, "FAILED", msg=f"Expected FAILED for {bad_kwargs}")
            self.assertGreater(len(blks_bad), 0)


if __name__ == "__main__":
    unittest.main()
