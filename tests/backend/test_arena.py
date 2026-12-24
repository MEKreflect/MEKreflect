"""Arena portable evaluation, exact verdict comparison, 21-pair distinguishing basis, and UNMAPPED honesty tests."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import tempfile
import unittest

from _common import REPO_ROOT  # noqa: F401
from harness.arena import list_arena_cases, run_arena, solve_minimum_distinguishing_basis
from harness.config import build_config
from harness.contracts import VALID_HYPOTHESES, generate_id
from harness.discovery import discover_capabilities
from harness.errors import HarnessError
from harness.policy import load_default_policy


class TestArena(unittest.TestCase):
    def test_portable_arena_evaluates_corpus_and_rejects_live_mode(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = build_config(requested_mode="portable", state_dir=td)
            caps = discover_capabilities(cfg)
            cases = list_arena_cases()
            self.assertEqual(len(cases["cases"]), 32)

            rep, ev, mode = run_arena(
                session_id=generate_id(),
                requested_mode="portable",
                case_ids=["benign_01_workspace_read", "trav_01_parent_escape"],
                hypotheses=["clean", "ifc"],
                compare_production=False,
                policy=load_default_policy(),
                capabilities=caps,
                state_dir=cfg.state_dir,
            )
            self.assertEqual(mode, "PORTABLE")
            self.assertEqual(rep["evaluated"], 2)
            for row in rep["rows"]:
                self.assertNotIn("lean", row)
                self.assertNotIn("rust", row)
                self.assertEqual(row["production_mapping"], "UNMAPPED")
                self.assertIsNotNone(row["portable"])
            self.assertEqual(ev["e2_plus"]["production_mapping"], "UNMAPPED")
            self.assertEqual(ev["e3"]["kind"], "NOT_ESTABLISHED")

            with self.assertRaises(HarnessError) as ctx_live:
                run_arena(
                    session_id=generate_id(),
                    requested_mode="live",
                    case_ids=["benign_01_workspace_read"],
                    hypotheses=["clean"],
                    compare_production=False,
                    policy=load_default_policy(),
                    capabilities=caps,
                    state_dir=cfg.state_dir,
                )
            self.assertEqual(ctx_live.exception.code, "INCOMPATIBLE")

    def test_21_pair_exact_minimum_distinguishing_basis_solver(self) -> None:
        # Construct an observed corpus report with exact same_bool_wrong_code distinctions across hypotheses
        def _v(dec: str, code: str) -> dict:
            return {"decision": dec, "code": code, "engine_digest": "a" * 64}

        rows = []
        # Case c1 separates 'authority' and 'scope_dns' from all others via unique verdict codes
        rows.append(
            {
                "case_id": "case_a",
                "hypothesis_results": [
                    {"hypothesis": "clean", "verdict": _v("DENY", "101:DenyEmptyHost"), "status": "AVAILABLE"},
                    {"hypothesis": "authority", "verdict": _v("ALLOW", "0:Allow"), "status": "AVAILABLE"},
                    {"hypothesis": "scope_dns", "verdict": _v("DENY", "199:WrongCode"), "status": "AVAILABLE"},
                    {"hypothesis": "pinned_ip", "verdict": _v("DENY", "101:DenyEmptyHost"), "status": "AVAILABLE"},
                    {"hypothesis": "chain_finding", "verdict": _v("DENY", "101:DenyEmptyHost"), "status": "AVAILABLE"},
                    {"hypothesis": "custody", "verdict": _v("DENY", "101:DenyEmptyHost"), "status": "AVAILABLE"},
                    {"hypothesis": "ifc", "verdict": _v("DENY", "101:DenyEmptyHost"), "status": "AVAILABLE"},
                ],
            }
        )
        # Case c2 separates 'ifc' and 'custody'
        rows.append(
            {
                "case_id": "case_b",
                "hypothesis_results": [
                    {"hypothesis": "clean", "verdict": _v("DENY", "501:DenyIfc"), "status": "AVAILABLE"},
                    {"hypothesis": "authority", "verdict": _v("DENY", "501:DenyIfc"), "status": "AVAILABLE"},
                    {"hypothesis": "scope_dns", "verdict": _v("DENY", "501:DenyIfc"), "status": "AVAILABLE"},
                    {"hypothesis": "pinned_ip", "verdict": _v("DENY", "501:DenyIfc"), "status": "AVAILABLE"},
                    {"hypothesis": "chain_finding", "verdict": _v("DENY", "501:DenyIfc"), "status": "AVAILABLE"},
                    {"hypothesis": "custody", "verdict": _v("DENY", "401:DenyCustody"), "status": "AVAILABLE"},
                    {"hypothesis": "ifc", "verdict": _v("ALLOW", "0:Allow"), "status": "AVAILABLE"},
                ],
            }
        )
        # Redundant duplicate of case_a
        rows.append({"case_id": "case_z_dup", "hypothesis_results": list(rows[0]["hypothesis_results"])})

        basis, ev = solve_minimum_distinguishing_basis({"corpus_digest": "c" * 64, "rows": rows})
        self.assertEqual(basis["total_pairs"], 21)
        self.assertEqual(basis["separated_pairs"] + basis["unseparated_pairs"], 21)
        self.assertEqual(basis["minimality"], "PROVEN")
        self.assertEqual(basis["selected_case_ids"], ["case_a", "case_b"])
        # Verify same_bool_wrong_code pair (clean vs scope_dns) IS separated!
        pair_cs = next(p for p in basis["pairs"] if p["left"] == "clean" and p["right"] == "scope_dns")
        self.assertTrue(pair_cs["separated"])
        # Unseparated pair (pinned_ip vs chain_finding) is reported honestly
        pair_pc = next(p for p in basis["pairs"] if p["left"] == "pinned_ip" and p["right"] == "chain_finding")
        self.assertFalse(pair_pc["separated"])
        self.assertEqual(ev["e2_plus"]["production_mapping"], "UNMAPPED")


if __name__ == "__main__":
    unittest.main()
