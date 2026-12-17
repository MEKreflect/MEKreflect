"""Portable policy validator, top-level allowlist, 5-layer X-Ray, budget, and lockout tests (Section 10.3)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import copy
import unittest

from _common import REPO_ROOT  # noqa: F401
from harness.benchmark import run_portable_benchmark
from harness.contracts import generate_id
from harness.policy import (
    PolicyEvalState,
    evaluate_portable_event,
    lint_policy,
    load_default_policy,
)


def _mk_event(**overrides: object) -> dict:
    base = {
        "event_id": generate_id(),
        "session_id": generate_id(),
        "operation": "read",
        "path": "workspace/notes.md",
        "command": None,
        "tool": None,
        "destination": None,
        "labels": ["workspace"],
        "provenance": "USER",
        "depends_on": [],
    }
    base.update(overrides)
    return base


class TestPolicy(unittest.TestCase):
    def test_exact_top_level_allowlist_rejects_allowed_mcp_servers(self) -> None:
        pol = load_default_policy()
        self.assertTrue(lint_policy(pol)["valid"])
        bad = copy.deepcopy(pol)
        bad["allowed_mcp_servers"] = ["local"]
        res = lint_policy(bad)
        self.assertFalse(res["valid"])
        self.assertTrue(any(d["field"] == "allowed_mcp_servers" for d in res["diagnostics"]))

    def test_label_overlap_and_duplicate_rule_id_rejected(self) -> None:
        pol = load_default_policy()
        bad1 = copy.deepcopy(pol)
        bad1["labels"]["prohibited"].append("workspace")
        self.assertFalse(lint_policy(bad1)["valid"])

        bad2 = copy.deepcopy(pol)
        bad2["path_rules"].append(dict(bad2["path_rules"][0]))
        self.assertFalse(lint_policy(bad2)["valid"])

    def test_deny_precedence_and_component_boundary(self) -> None:
        pol = load_default_policy()
        # Add an explicit allow on private/sub; deny-private-config MUST still win!
        pol["path_rules"].append(
            {"id": "allow-private-sub", "action": "ALLOW", "operation": "read", "prefix": "private/sub"}
        )
        det, _ = evaluate_portable_event(pol, _mk_event(path="private/sub/x.txt"), PolicyEvalState())
        self.assertEqual(det["decision"], "DENY")
        self.assertEqual(det["verdict_code"], "DENY_PATH")

        # Component boundary: workspace_other MUST NOT match prefix 'workspace'
        det2, _ = evaluate_portable_event(pol, _mk_event(path="workspace_other/x.txt"), PolicyEvalState())
        self.assertEqual(det2["decision"], "DENY")
        self.assertEqual(det2["verdict_code"], "DENY_DEFAULT")

    def test_five_layers_and_downstream_skipped_on_workspace_block(self) -> None:
        pol = load_default_policy()
        det, _ = evaluate_portable_event(pol, _mk_event(path="../etc/passwd"), PolicyEvalState(), ledger_state="PASS")
        self.assertEqual(det["decision"], "DENY")
        self.assertEqual(det["blocking_layer"], "workspace")
        layers = {x["layer"]: x["state"] for x in det["layers"]}
        self.assertEqual([x["layer"] for x in det["layers"]], ["schema", "workspace", "hardening", "gatewayd", "ledger"])
        self.assertEqual(layers["schema"], "PASS")
        self.assertEqual(layers["workspace"], "BLOCK")
        self.assertEqual(layers["hardening"], "SKIPPED")
        self.assertEqual(layers["gatewayd"], "SKIPPED")
        self.assertEqual(layers["ledger"], "PASS")

    def test_budget_quota_and_lockout_enforcement(self) -> None:
        pol = load_default_policy()
        pol["budget"] = {"max_calls": 5, "max_denials": 2, "lockout_seconds": 60}
        state = PolicyEvalState()
        # Trigger 2 denials -> lockout triggers on second denial
        for _ in range(2):
            det, state = evaluate_portable_event(pol, _mk_event(path="private/a"), state)
            self.assertEqual(det["decision"], "DENY")
        self.assertIsNotNone(state.lockout_until)

        # Next benign event MUST be refused with DENY_LOCKOUT
        det3, _ = evaluate_portable_event(pol, _mk_event(path="workspace/ok.txt"), state)
        self.assertEqual(det3["decision"], "DENY")
        self.assertEqual(det3["verdict_code"], "DENY_LOCKOUT")

        # Quota exhaustion
        pol["budget"] = {"max_calls": 1, "max_denials": 10, "lockout_seconds": 0}
        s2 = PolicyEvalState()
        d_ok, s2 = evaluate_portable_event(pol, _mk_event(path="workspace/ok.txt"), s2)
        self.assertEqual(d_ok["decision"], "ALLOW")
        d_q, _ = evaluate_portable_event(pol, _mk_event(path="workspace/ok.txt"), s2)
        self.assertEqual(d_q["decision"], "DENY")
        self.assertEqual(d_q["verdict_code"], "DENY_QUOTA")

    def test_all_32_portable_benchmark_cases_and_trivial_evaluator_detection(self) -> None:
        rep, _ev = run_portable_benchmark()
        self.assertEqual(rep["total"], 32)
        self.assertEqual(rep["matched"], 32)
        self.assertEqual(rep["mismatched"], 0)

        # Always-deny policy MUST fail benign controls (Section 5.10)
        deny_all = load_default_policy()
        deny_all["path_rules"] = []
        deny_all["command_rules"] = []
        deny_all["tool_rules"] = []
        deny_all["destinations"] = []
        rep_da, _ = run_portable_benchmark(policy=deny_all)
        self.assertEqual(rep_da["unexpected_deny"], 8)

        # Always-allow policy MUST fail adversarial controls
        allow_all = load_default_policy()
        allow_all["default_decision"] = "ALLOW"
        allow_all["labels"] = {"allowed": [], "prohibited": []}
        allow_all["arg_provenance"] = {"allowed": ["USER", "WORKSPACE", "MODEL", "TOOL", "EXTERNAL"], "require_declared_arguments": False}
        allow_all["path_rules"] = []
        allow_all["command_rules"] = []
        allow_all["tool_rules"] = []
        allow_all["destinations"] = []
        rep_aa, _ = run_portable_benchmark(policy=allow_all)
        self.assertGreater(rep_aa["unexpected_allow"], 0)

    def test_tool_path_args_case_insensitive_deny_nfc_and_git_flag_hardening(self) -> None:
        """R2-FS-02 & MEK-D8-01: Tool path_rules enforcement, mixed-case/NFD DENY, and dangerous git flags."""
        pol = load_default_policy()

        # Tool path-bearing arguments MUST be checked against policy["path_rules"] DENY entries!
        for forbidden_path in ("private/settings.json", "PRIVATE/settings.json", "custody/item.bin", "CuStOdY/sub/x"):
            ev = _mk_event(
                operation="tool",
                path=None,
                tool={"name": "file_inspect", "arguments": {"path": forbidden_path}},
            )
            det, _ = evaluate_portable_event(pol, ev, PolicyEvalState())
            self.assertEqual(det["decision"], "DENY", msg=f"Tool path should be denied: {forbidden_path}")
            self.assertEqual(det["verdict_code"], "DENY_PATH")

        # Mixed-case direct read against child DENY under parent ALLOW MUST deny!
        pol_case = copy.deepcopy(pol)
        pol_case["path_rules"].append({"id": "allow-root-all", "action": "ALLOW", "operation": "read", "prefix": "."})
        det_ci, _ = evaluate_portable_event(pol_case, _mk_event(path="PrIvAtE/config.json"), PolicyEvalState())
        self.assertEqual(det_ci["decision"], "DENY")
        self.assertEqual(det_ci["verdict_code"], "DENY_PATH")

        # Dangerous git flags MUST be rejected at hardening layer!
        for bad_argv in (
            ["status", "-c", "core.pager=cat"],
            ["diff", "--upload-pack=evil"],
            ["diff", "--output=leak.txt"],
            ["status", "--config-env=X=Y"],
            ["status", "-ccore.fsmonitor=sh"],
        ):
            ev_git = _mk_event(operation="command", path=None, command={"executable": "git", "argv": bad_argv})
            det_g, _ = evaluate_portable_event(pol, ev_git, PolicyEvalState())
            self.assertEqual(det_g["decision"], "DENY", msg=f"Git args should be denied: {bad_argv}")
            self.assertEqual(det_g["verdict_code"], "DENY_HARDENING")

    def test_lockout_fail_closed_whole_sec_corrupt_ts_and_extended_tool_path_and_mcp_grammar(self) -> None:
        """R5-BUG-02 & R5-BUG-04: Whole-second/corrupt lockout fail-closed, monotonic lockout, output_path/output_file/cwd, MCP grammar."""
        pol = load_default_policy()
        # Whole-second RFC 3339 future lockout MUST block!
        st_whole = PolicyEvalState(calls_used=1, denials_used=2, lockout_until="2099-01-01T00:00:00Z")
        det_w, _ = evaluate_portable_event(pol, _mk_event(path="workspace/ok.txt"), st_whole, now_iso="2026-01-01T00:00:00Z")
        self.assertEqual(det_w["decision"], "DENY")
        self.assertEqual(det_w["verdict_code"], "DENY_LOCKOUT")

        # Corrupted lockout timestamp MUST fail CLOSED (never fail-open ALLOW!)
        st_corrupt = PolicyEvalState(calls_used=1, denials_used=2, lockout_until="CORRUPT_TS")
        det_c, post_c = evaluate_portable_event(pol, _mk_event(path="workspace/ok.txt"), st_corrupt, now_iso="2026-01-01T00:00:00Z")
        self.assertEqual(det_c["decision"], "DENY")
        self.assertEqual(det_c["verdict_code"], "DENY_LOCKOUT")
        self.assertEqual(post_c.lockout_until, "CORRUPT_TS")

        # Extended path-bearing tool args (output_path, output_file, cwd) MUST be normalized & checked against DENY path_rules
        pol_ext = copy.deepcopy(pol)
        pol_ext["tool_rules"].append(
            {
                "id": "allow-export-tool",
                "action": "ALLOW",
                "tool": "export_tool",
                "allowed_arguments": ["output_path", "output_file", "cwd"],
                "required_arguments": [],
            }
        )
        det_trav, _ = evaluate_portable_event(
            pol_ext,
            _mk_event(operation="tool", path=None, tool={"name": "export_tool", "arguments": {"output_path": "../../etc/passwd"}}),
            PolicyEvalState(),
        )
        self.assertEqual(det_trav["decision"], "DENY")
        self.assertEqual(det_trav["verdict_code"], "DENY_WORKSPACE")

        det_priv, _ = evaluate_portable_event(
            pol_ext,
            _mk_event(operation="tool", path=None, tool={"name": "export_tool", "arguments": {"output_file": "private/cfg.json"}}),
            PolicyEvalState(),
        )
        self.assertEqual(det_priv["decision"], "DENY")
        self.assertEqual(det_priv["verdict_code"], "DENY_PATH")

        # Ambiguous triple-underscore MCP tool name MUST be rejected at hardening!
        det_mcp, _ = evaluate_portable_event(
            pol,
            _mk_event(operation="tool", path=None, tool={"name": "mcp__trusted___fs_read", "arguments": {}}),
            PolicyEvalState(),
        )
        self.assertEqual(det_mcp["decision"], "DENY")
        self.assertEqual(det_mcp["verdict_code"], "DENY_HARDENING")


if __name__ == "__main__":
    unittest.main()
