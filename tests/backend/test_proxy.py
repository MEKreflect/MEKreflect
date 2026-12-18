"""Live and mocked mek-mcp-proxy custom policy enforcement tests (Vector 1, P1-01)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import copy
import json
import os
import pathlib
import tempfile
import unittest

from _common import REPO_ROOT  # noqa: F401
from harness.adapters.proxy import (
    _compile_workbench_policy_for_proxy,
    evaluate_live_proxy_event,
    run_proxy_hook,
)
from harness.config import build_config
from harness.contracts import generate_id
from harness.discovery import discover_capabilities
from harness.errors import HarnessError
from harness.ledger import commit_session_evaluation, ledger_path, verify_ledger_file
from harness.policy import PolicyEvalState, load_default_policy, policy_digest, validate_policy_strict
from harness.transactions import TransactionManager


def _mk_event(op: str, **overrides: object) -> dict:
    base = {
        "event_id": generate_id(),
        "session_id": generate_id(),
        "operation": op,
        "path": None,
        "command": None,
        "tool": None,
        "destination": None,
        "labels": ["workspace"],
        "provenance": "USER",
        "depends_on": [],
    }
    base.update(overrides)
    return base


class TestProxyPolicyEnforcement(unittest.TestCase):
    def test_workbench_policy_compiler_orders_deny_first_and_maps_ops(self) -> None:
        pol = copy.deepcopy(load_default_policy())
        pol["path_rules"] = [
            {"id": "allow-ws", "action": "ALLOW", "operation": "read", "prefix": "workspace"},
            {"id": "deny-secret", "action": "DENY", "operation": "*", "prefix": "workspace/private"},
        ]
        validate_policy_strict(pol)
        compiled = _compile_workbench_policy_for_proxy(pol)
        self.assertEqual(compiled["schema"], "mekshield.policy.v1")
        self.assertEqual(compiled["default_decision"], "deny")
        # Deny rules must precede allow rules in compiled native path_rules.
        self.assertEqual(compiled["path_rules"][0]["effect"], "deny")
        self.assertEqual(compiled["path_rules"][0]["glob"], "workspace/private")
        self.assertEqual(compiled["path_rules"][1]["glob"], "workspace/private/**")
        self.assertEqual(compiled["path_rules"][2]["effect"], "allow")

    def test_run_proxy_hook_omits_preset_when_policy_passed_and_fails_closed_on_cli_error(self) -> None:
        with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as bdir:
            bin_path = pathlib.Path(bdir)
            os.chmod(bin_path, 0o700)
            fake_proxy = bin_path / "mek-mcp-proxy"
            # Mock proxy: enforces mutual exclusivity between --policy and --workspace/--preset,
            # and evaluates path_rules from --policy JSON directly.
            fake_proxy.write_text(
                "#!/bin/sh\n"
                "if [ \"$1\" = \"--help\" ]; then echo 'mek-mcp-proxy v2.1.0'; exit 0; fi\n"
                "exec " + sys.executable + " -I -B -c '\n"
                "import json, pathlib, sys\n"
                "args = sys.argv[1:]\n"
                "has_pol = \"--policy\" in args\n"
                "has_ws = \"--workspace\" in args or \"--preset\" in args\n"
                "if has_pol and has_ws:\n"
                "    print(json.dumps({\"allowed\": False, \"violation_code\": \"HOOK_CLI_ERROR\", \"reason\": \"Cannot combine --workspace/--preset with --policy\"}))\n"
                "    raise SystemExit(2)\n"
                "payload = json.loads(sys.stdin.read())\n"
                "pol = json.loads(pathlib.Path(args[args.index(\"--policy\") + 1]).read_text(encoding=\"utf-8\"))\n"
                "fpath = payload.get(\"tool_input\", {}).get(\"file_path\", \"\")\n"
                "tool = payload.get(\"tool_name\", \"\")\n"
                "if tool == \"Write\" and not isinstance(payload.get(\"tool_input\", {}).get(\"content\"), str):\n"
                "    print(json.dumps({\"allowed\": False, \"violation_code\": \"SCHEMA_MISSING_REQUIRED\"}))\n"
                "    raise SystemExit(2)\n"
                "op = \"write\" if tool == \"Write\" else \"read\"\n"
                "for r in pol.get(\"path_rules\", []):\n"
                "    g = r[\"glob\"]\n"
                "    match = (fpath == g) or (g.endswith(\"/**\") and fpath.startswith(g[:-3] + \"/\"))\n"
                "    if match and op in r[\"ops\"]:\n"
                "        if r[\"effect\"] == \"deny\":\n"
                "            print(json.dumps({\"allowed\": False, \"violation_code\": \"MEK_REFUSE_POLICY\"}))\n"
                "            raise SystemExit(2)\n"
                "        print(\"{}\")\n"
                "        raise SystemExit(0)\n"
                "print(json.dumps({\"allowed\": False, \"violation_code\": \"POLICY_DEFAULT_DENY\"}))\n"
                "raise SystemExit(2)\n"
                "' \"$@\"\n",
                encoding="utf-8",
            )
            os.chmod(fake_proxy, 0o700)

            cfg = build_config(requested_mode="live", state_dir=td, bin_dir=bin_path)
            caps = discover_capabilities(cfg, probe=True)
            self.assertEqual(caps["proxy"].state, "AVAILABLE")

            pol_deny = copy.deepcopy(load_default_policy())
            pol_deny["policy_id"] = "deny-readme-test"
            pol_deny["path_rules"] = [
                {"id": "deny-readme", "action": "DENY", "operation": "read", "prefix": "readme.txt"}
            ]
            pol_allow = copy.deepcopy(load_default_policy())
            pol_allow["policy_id"] = "allow-readme-and-write-test"
            pol_allow["path_rules"] = [
                {"id": "allow-readme", "action": "ALLOW", "operation": "read", "prefix": "readme.txt"},
                {"id": "allow-scratch", "action": "ALLOW", "operation": "write", "prefix": "workspace/scratch"},
            ]

            txm = TransactionManager(cfg.state_dir)
            # 1) Policy DENY -> live DENY (not workspace-ro ALLOW!)
            sid1, lid1 = generate_id(), generate_id()
            d1, ev1, m1, _ = commit_session_evaluation(
                state_dir=cfg.state_dir,
                tx_manager=txm,
                session_id=sid1,
                ledger_id=lid1,
                request_id=generate_id(),
                policy=pol_deny,
                expected_policy_digest=policy_digest(pol_deny),
                requested_mode="live",
                event=_mk_event("read", path="readme.txt"),
                live_evaluator=lambda p, e, pre, now: evaluate_live_proxy_event(
                    caps, cfg.state_dir, policy=p, event=e, pre_state=pre,
                    session_id=sid1, audit_log_path=cfg.state_dir / "ledgers" / f"{lid1}.native.jsonl", now_iso=now,
                ),
            )
            self.assertEqual(m1, "LIVE")
            self.assertEqual(d1["decision"], "DENY")
            self.assertEqual(ev1["e1"]["kind"], "E1-LIVE-PROXY")
            v1_rep = verify_ledger_file(ledger_path(cfg.state_dir, lid1))
            self.assertTrue(v1_rep["verified"])

            # 2) Rule flip to ALLOW -> live ALLOW (both read and write with content!)
            sid2, lid2 = generate_id(), generate_id()
            d2, _ev2, _m2, _ = commit_session_evaluation(
                state_dir=cfg.state_dir,
                tx_manager=txm,
                session_id=sid2,
                ledger_id=lid2,
                request_id=generate_id(),
                policy=pol_allow,
                expected_policy_digest=policy_digest(pol_allow),
                requested_mode="live",
                event=_mk_event("read", path="readme.txt"),
                live_evaluator=lambda p, e, pre, now: evaluate_live_proxy_event(
                    caps, cfg.state_dir, policy=p, event=e, pre_state=pre,
                    session_id=sid2, audit_log_path=cfg.state_dir / "ledgers" / f"{lid2}.native.jsonl", now_iso=now,
                ),
            )
            self.assertEqual(d2["decision"], "ALLOW")

            sid3, lid3 = generate_id(), generate_id()
            d3, _ev3, _m3, _ = commit_session_evaluation(
                state_dir=cfg.state_dir,
                tx_manager=txm,
                session_id=sid3,
                ledger_id=lid3,
                request_id=generate_id(),
                policy=pol_allow,
                expected_policy_digest=policy_digest(pol_allow),
                requested_mode="live",
                event=_mk_event("write", path="workspace/scratch/out.txt"),
                live_evaluator=lambda p, e, pre, now: evaluate_live_proxy_event(
                    caps, cfg.state_dir, policy=p, event=e, pre_state=pre,
                    session_id=sid3, audit_log_path=cfg.state_dir / "ledgers" / f"{lid3}.native.jsonl", now_iso=now,
                ),
            )
            self.assertEqual(d3["decision"], "ALLOW")

            # 3) Prohibited label must fail closed via Workbench policy guard even when path is ALLOW
            d4, post4, _m4, _k4 = evaluate_live_proxy_event(
                caps,
                cfg.state_dir,
                policy=pol_allow,
                event=_mk_event("read", path="readme.txt", labels=["restricted"]),
                pre_state=PolicyEvalState(),
                session_id=generate_id(),
                audit_log_path=cfg.state_dir / "ledgers" / "guard.native.jsonl",
                now_iso="2026-12-18T00:00:00Z",
            )
            self.assertEqual(d4["decision"], "DENY")
            self.assertEqual(d4["verdict_code"], "DENY_LIVE_PROXY_POLICY_GUARD")
            self.assertEqual(post4.denials_used, 1)

            # 4) Missing / symlinked policy_path fails closed
            with self.assertRaises(HarnessError) as ctx:
                run_proxy_hook(
                    caps,
                    cfg.state_dir,
                    hook_payload={"hook_event_name": "PreToolUse", "tool_name": "Read", "tool_input": {"file_path": "readme.txt"}},
                    session_id="s_bad",
                    audit_log_path=cfg.state_dir / "ledgers" / "bad.jsonl",
                    policy_path=cfg.state_dir / "does_not_exist.json",
                )
            self.assertEqual(ctx.exception.code, "INVALID_FIELD")


if __name__ == "__main__":
    unittest.main()
