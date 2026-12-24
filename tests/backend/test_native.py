"""Live native engine qualification tests covering optional binary compatibility gates when binaries are attached.

On a clean clone without native binaries (such as Linux x86_64 ephemeral VM portable verification),
each unavailable capability records an explicit unittest.SkipTest rather than fabricating success.
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import pathlib
import tempfile
import unittest

from _common import REPO_ROOT  # noqa: F401
from harness.adapters.proxy import (
    attest_native_audit_log,
    evaluate_live_proxy_event,
    run_proxy_hook,
    verify_native_audit_log,
)
from harness.adapters.attest import verify_native_receipt
from harness.adapters.risk_gate import batch_native_risk_gate, eval_native_risk_gate, monotonicity_native_risk_gate
from harness.canonical import sha256_bytes
from harness.config import build_config
from harness.contracts import generate_id
from harness.discovery import discover_capabilities


class TestNativeCompatibility(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._td = tempfile.TemporaryDirectory()
        cls.cfg = build_config(requested_mode="auto", state_dir=cls._td.name)
        cls.caps = discover_capabilities(cls.cfg, probe=True)

    @classmethod
    def tearDownClass(cls) -> None:
        cls._td.cleanup()

    def _require(self, *cap_ids: str) -> None:
        for cid in cap_ids:
            eng = self.caps.get(cid)
            if eng is None or eng.state != "AVAILABLE":
                raise unittest.SkipTest(f"Native capability '{cid}' unavailable ({eng.state if eng else 'ABSENT'}).")

    def test_gate1_native_proxy_hook_attest_and_standalone_verify(self) -> None:
        """Gate 1: isolated proxy hook -> verify-audit-log -> attest -> mek-attest-verify."""
        self._require("proxy", "attest")
        with tempfile.TemporaryDirectory() as td:
            st = pathlib.Path(td)
            log_path = st / "native_audit.jsonl"
            gw_state = st / "gw_state"
            rec_path = st / "receipt.json"
            sid = generate_id()

            # Real hook evaluation (workspace-ro benign read)
            out = run_proxy_hook(
                self.caps,
                st,
                hook_payload={
                    "hook_event_name": "PreToolUse",
                    "tool_name": "Read",
                    "tool_input": {"file_path": "readme.txt"},
                },
                session_id=sid,
                audit_log_path=log_path,
                preset="workspace-ro",
            )
            self.assertIn(out["decision"], ("ALLOW", "DENY"))
            if log_path.is_file() and log_path.stat().st_size > 0:
                v_log = verify_native_audit_log(self.caps, st, audit_log_path=log_path)
                self.assertTrue(v_log["valid"])

                att = attest_native_audit_log(
                    self.caps,
                    st,
                    audit_log_path=log_path,
                    receipt_out_path=rec_path,
                    gateway_state_dir=gw_state,
                )
                self.assertTrue(att["attested"])
                self.assertIsNotNone(att["pub_path"])
                log_sha = sha256_bytes(log_path.read_bytes())

                # Positive license-key-free ML-DSA-87 verification
                v_pos = verify_native_receipt(
                    self.caps,
                    st,
                    receipt_path=rec_path,
                    pk_file_path=att["pub_path"],
                    expected_artifact_sha256=log_sha,
                )
                self.assertTrue(v_pos["valid"])

                # Negative: wrong expected artifact SHA-256 MUST be rejected!
                v_neg = verify_native_receipt(
                    self.caps,
                    st,
                    receipt_path=rec_path,
                    pk_file_path=att["pub_path"],
                    expected_artifact_sha256="f" * 64,
                )
                self.assertFalse(v_neg["valid"])

    def test_gate1b_live_proxy_custom_policy_rule_flip_changes_real_verdict(self) -> None:
        """Flipping a Workbench rule flips the real mek-mcp-proxy runtime verdict (zero policy forgery)."""
        self._require("proxy")
        import copy
        from harness.policy import PolicyEvalState, load_default_policy, validate_policy_strict

        with tempfile.TemporaryDirectory() as td:
            st = pathlib.Path(td)
            pol_deny = copy.deepcopy(load_default_policy())
            pol_deny["policy_id"] = "live-flip-deny"
            pol_deny["path_rules"] = [
                {"id": "deny-readme", "action": "DENY", "operation": "read", "prefix": "readme.txt"},
                {"id": "allow-scratch", "action": "ALLOW", "operation": "write", "prefix": "workspace/scratch"},
            ]
            validate_policy_strict(pol_deny)

            pol_allow = copy.deepcopy(load_default_policy())
            pol_allow["policy_id"] = "live-flip-allow"
            pol_allow["path_rules"] = [
                {"id": "allow-readme", "action": "ALLOW", "operation": "read", "prefix": "readme.txt"},
                {"id": "deny-scratch", "action": "DENY", "operation": "write", "prefix": "workspace/scratch"},
            ]
            validate_policy_strict(pol_allow)

            ev_read = {
                "event_id": generate_id(),
                "session_id": generate_id(),
                "operation": "read",
                "path": "readme.txt",
                "command": None,
                "tool": None,
                "destination": None,
                "labels": ["workspace"],
                "provenance": "USER",
                "depends_on": [],
            }
            ev_write = dict(ev_read, event_id=generate_id(), operation="write", path="workspace/scratch/out.txt")

            d_r_deny, _, m1, k1 = evaluate_live_proxy_event(
                self.caps, st, policy=pol_deny, event=ev_read, pre_state=PolicyEvalState(),
                session_id=generate_id(), audit_log_path=st / "r_deny.jsonl", now_iso="2026-12-18T00:00:00Z",
            )
            d_r_allow, _, m2, k2 = evaluate_live_proxy_event(
                self.caps, st, policy=pol_allow, event=ev_read, pre_state=PolicyEvalState(),
                session_id=generate_id(), audit_log_path=st / "r_allow.jsonl", now_iso="2026-12-18T00:00:00Z",
            )
            d_w_allow, _, _, _ = evaluate_live_proxy_event(
                self.caps, st, policy=pol_deny, event=ev_write, pre_state=PolicyEvalState(),
                session_id=generate_id(), audit_log_path=st / "w_allow.jsonl", now_iso="2026-12-18T00:00:00Z",
            )
            d_w_deny, _, _, _ = evaluate_live_proxy_event(
                self.caps, st, policy=pol_allow, event=ev_write, pre_state=PolicyEvalState(),
                session_id=generate_id(), audit_log_path=st / "w_deny.jsonl", now_iso="2026-12-18T00:00:00Z",
            )
            self.assertEqual((m1, k1, m2, k2), ("LIVE", "E1-LIVE-PROXY", "LIVE", "E1-LIVE-PROXY"))
            self.assertEqual(d_r_deny["decision"], "DENY")
            self.assertEqual(d_r_deny["native_decision"], "DENY")
            self.assertEqual(d_r_allow["decision"], "ALLOW")
            self.assertEqual(d_r_allow["native_decision"], "ALLOW")
            self.assertEqual(d_w_allow["decision"], "ALLOW")
            self.assertEqual(d_w_allow["native_decision"], "ALLOW")
            self.assertEqual(d_w_deny["decision"], "DENY")
            self.assertEqual(d_w_deny["native_decision"], "DENY")

    def test_gate2_native_risk_gate_exact_eval_batch_and_monotonicity(self) -> None:
        """Gate 2: mekshield-risk-gate --eval, --batch, --monotonicity + cn/cd reduction invariance."""
        self._require("risk_gate")
        r1 = eval_native_risk_gate(self.caps, self.cfg.state_dir, x=0, h=3, n=4, cn=1, cd=2, delta=1, quota=10, debit=1)
        r2 = eval_native_risk_gate(self.caps, self.cfg.state_dir, x=0, h=3, n=4, cn=2, cd=4, delta=1, quota=10, debit=1)
        self.assertTrue(r1["authorized"])
        self.assertEqual(r1["p_wait"], r2["p_wait"])
        self.assertEqual(r1["p_protect"], r2["p_protect"])

        # Boundary violation x == h blocks cleanly
        rb = eval_native_risk_gate(self.caps, self.cfg.state_dir, x=2, h=2, n=2, cn=1, cd=2, delta=1, quota=10, debit=1)
        self.assertTrue(rb["blocked"])
        self.assertEqual(rb["violation_name"], "V_BOUNDARY")

        batch = batch_native_risk_gate(
            self.caps,
            self.cfg.state_dir,
            [(0, 2, 2, 1, 2, 1, 10, 1), (2, 2, 2, 1, 2, 1, 10, 1)],
        )
        self.assertEqual(len(batch), 2)
        self.assertTrue(batch[0]["authorized"])
        self.assertTrue(batch[1]["blocked"])

        mono = monotonicity_native_risk_gate(self.caps, self.cfg.state_dir, h=3, n=4, cn=1, cd=2, delta=1)
        self.assertTrue(mono["monotone"])


if __name__ == "__main__":
    unittest.main()
