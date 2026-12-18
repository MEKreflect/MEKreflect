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

    def test_lean_lexer_catches_24_fv08_fv17_fv18_unicode_vectors_with_zero_fp(self) -> None:
        adversarial = [
            ("FV17_interp_s_sorry", 'def x : String := s!"ok {sorry}"'),
            ("FV17_interp_m_admit", 'def x : String := m!"ok {admit}"'),
            ("FV17_interp_f_sorry", 'def x : String := f!"ok {sorry}"'),
            ("FV17_interp_space_gap", 'def x : String := s! "ok {sorry}"'),
            ("FV17_interp_comment_gap", 'def x : String := s! /- c -/ "ok {sorry}"'),
            ("FV18_nested_braces", 'def x : String := s!"a { let y := { a := sorry }; y } b"'),
            ("FV18_nested_interp_tail", 'def x : String := s!"outer { s!"a" } {sorry}"'),
            ("FV18_multi_holes", 'def x : String := s!"a {1} b {sorry}"'),
            ("FV08_raw_str_embedded_quote", 'def x := r#"a"b"#\ntheorem t : True := by sorry'),
            ("FV08_raw_str_embedded_block", 'def x := r#"a"/-"#\ntheorem t : True := by sorry'),
            ("FV08_guillemet_comment_desync", 'def \u00ab/-\u00bb := 1\ntheorem t : True := by sorry'),
            ("FV08_guillemet_quote_desync", 'def \u00ab"\u00bb := 1\ntheorem t : True := by sorry'),
            ("FV08_guillemet_line_desync", 'def \u00ab--\u00bb := by sorry'),
            ("FV08_unclosed_block_comment", '/- unclosed comment\ntheorem t : True := trivial'),
            ("FV08_unclosed_string", 'def s := "unclosed'),
            ("FV08_unclosed_guillemet", 'def \u00abunclosed := trivial'),
            ("UNI_U3164_hangul_filler", 'theorem t : True := by s\u3164orry'),
            ("UNI_U200B_zwsp", 'theorem t : True := by sor\u200bry'),
            ("UNI_U202E_bidi_rlo", '-- \u202e hidden\ntheorem t : True := trivial'),
            ("UNI_U00AD_soft_hyphen", 'theorem t : True := by so\u00adrry'),
            ("UNI_U2800_braille_blank", 'theorem t : True := by s\u2800orry'),
            ("UNI_UFEFF_bom_mid_ident", 'theorem t : True := by sor\ufeffry'),
            ("UNI_U043E_cyrillic_o", 'theorem t : True := by s\u043erry'),
            ("UNI_UE0001_unicode_tag", 'theorem t : True := trivial -- \U000e0001'),
        ]
        self.assertEqual(len(adversarial), 24)
        for vid, src in adversarial:
            s_cnt, a_cnt = scan_lean_lexical_sorry_admit(src)
            self.assertGreater(s_cnt + a_cnt, 0, msg=f"Vector {vid} bypassed scanner")

        benign_sources = [
            "theorem t {\u03b1 : Type} (\u03b5 : Nat) : \u2200 x : \u03b1, x = x := fun _ => rfl\n",
            'def raw := r##"sorry "# admit /-"##\ndef msg := s!"count = {1 + 2} sorry \\{sorry}"\n',
            "def Foo.sorry : Nat := 1\ndef x' : Char := 's'\n",
        ]
        for src in benign_sources:
            self.assertEqual(scan_lean_lexical_sorry_admit(src), (0, 0), msg=f"False positive on: {src!r}")

    def test_invalid_utf8_lean_file_fails_closed_as_incomplete(self) -> None:
        with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as st:
            proj = pathlib.Path(td) / "bad_utf8_proj"
            proj.mkdir()
            (proj / "Bad.lean").write_bytes(b"theorem t : True := trivial\n\xc0\x80\n")
            cfg = build_config(requested_mode="live", state_dir=st, proofs_dir=proj)
            inv, _pmap, _ev = build_proof_inventory(cfg)
            p = inv["projects"][0]
            self.assertEqual(p["failed_file_count"], 1)
            self.assertFalse(p["complete_scope"])
            self.assertEqual(p["lexical_status"], "INCONCLUSIVE")


if __name__ == "__main__":
    unittest.main()
