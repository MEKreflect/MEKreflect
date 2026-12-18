"""Round 7-8 break-fix regression suite closing CD-C1, CD-C2, CD-C3, and CD-C4 audit bounces."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import contextlib
import copy
import io
import json
import os
import pathlib
import tempfile
import threading
import types
import unittest
from unittest import mock

from _common import LiveLoopbackClient, REPO_ROOT, send_raw_tcp  # noqa: F401
from harness.adapters.lean import _parse_axiom_summary_line
from harness.adapters.proxy import _classify_proxy_hook_decision, evaluate_live_proxy_event, run_proxy_hook
from harness.canonical import is_valid_timestamp
from harness.cli import EXIT_DENIED, EXIT_USAGE, main as cli_main
from harness.config import build_config
from harness.contracts import (
    generate_id,
    require_digest,
    require_hostname,
    require_id,
    require_slug,
    require_tool_name,
)
from harness.discovery import _approved_sibling_roots, discover_capabilities
from harness.errors import HarnessError
from harness.hooks import apply_hook_plan, evaluate_hook_stdin_event, preview_hook_plan
from harness.ledger import commit_session_evaluation
from harness.perimeter import parse_session_cookie, session_cookie_name, validate_framing
from harness.policy import PolicyEvalState, evaluate_portable_event, load_default_policy, policy_digest
from harness.receipts import register_public_material_pin, save_receipt_record, verify_stored_receipt
from harness.server import start_studio_server
from harness.transactions import TransactionManager


def _mk_ev(op: str, **kw: object) -> dict:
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
    base.update(kw)
    return base


class TestR7BreakFix(unittest.TestCase):
    def test_cd_c1_claude_host_hook_exit2_scrubber_cwd_bash_paths_stateful_and_exact_marker(self) -> None:
        with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as ws_td:
            st = pathlib.Path(td)
            ws = pathlib.Path(ws_td)
            (ws / "workspace").mkdir()
            (ws / "workspace" / "notes.md").write_text("ok\n", encoding="utf-8")

            # 1) --host claude-code exits 2 with top-level deny JSON on DENY, missing policy, and crafted ghp_ key
            ghp_key = "ghp_" + ("a" * 36)
            craft_payload = json.dumps(
                {
                    "hook_event_name": "PreToolUse",
                    "tool_name": "doc_search",
                    "tool_input": {ghp_key: "bad\x01val"},
                }
            ).encode("utf-8")
            fake_in = io.BytesIO(craft_payload)
            out_buf = io.StringIO()
            with (
                mock.patch.object(sys, "stdin", types.SimpleNamespace(buffer=fake_in)),
                contextlib.redirect_stdout(out_buf),
            ):
                rc_host = cli_main(["hook", "evaluate", "--stdin", "--host", "claude-code", "--state-dir", str(st)])
            self.assertEqual(rc_host, EXIT_USAGE)
            host_obj = json.loads(out_buf.getvalue())
            self.assertEqual(host_obj["hookSpecificOutput"]["permissionDecision"], "deny")

            # Missing policy file with --host claude-code MUST still fail closed with exit 2 + deny JSON
            out_buf2 = io.StringIO()
            with (
                mock.patch.object(sys, "stdin", types.SimpleNamespace(buffer=io.BytesIO(b"{}"))),
                contextlib.redirect_stdout(out_buf2),
            ):
                rc_missing = cli_main(
                    ["hook", "evaluate", "--stdin", "--host", "claude-code", "--policy", str(st / "nope.json"), "--state-dir", str(st)]
                )
            self.assertEqual(rc_missing, EXIT_USAGE)
            self.assertEqual(json.loads(out_buf2.getvalue())["hookSpecificOutput"]["permissionDecision"], "deny")

            # Plain --json mode with crafted ghp_ arg key MUST return EXIT_DENIED (3), NOT 10 (SAFETY_REJECTION)
            out_buf3 = io.StringIO()
            with (
                mock.patch.object(sys, "stdin", types.SimpleNamespace(buffer=io.BytesIO(craft_payload))),
                contextlib.redirect_stdout(out_buf3),
            ):
                rc_plain = cli_main(["hook", "evaluate", "--stdin", "--json", "--state-dir", str(st)])
            self.assertEqual(rc_plain, EXIT_DENIED)
            self.assertEqual(json.loads(out_buf3.getvalue())["data"]["decision"], "DENY")

            # 2) Absolute file_path inside cwd is relativized and ALLOWED; outside cwd is DENIED
            abs_in = json.dumps(
                {
                    "hook_event_name": "PreToolUse",
                    "cwd": str(ws),
                    "tool_name": "Read",
                    "tool_input": {"file_path": str(ws / "workspace" / "notes.md")},
                }
            ).encode("utf-8")
            res_rel, _ = evaluate_hook_stdin_event(abs_in, state_dir=st)
            self.assertEqual(res_rel["decision"], "ALLOW")

            abs_out = json.dumps(
                {
                    "hook_event_name": "PreToolUse",
                    "cwd": str(ws),
                    "tool_name": "Read",
                    "tool_input": {"file_path": "/etc/passwd"},
                }
            ).encode("utf-8")
            res_esc, _ = evaluate_hook_stdin_event(abs_out, state_dir=st)
            self.assertEqual(res_esc["decision"], "DENY")
            self.assertEqual(res_esc["verdict_code"], "DENY_WORKSPACE")

            # 3) Bash command path rules and wrapper rejection
            for bad_bash, exp_code in (
                ("ls private", "DENY_PATH"),
                ("env sh", "DENY_HARDENING"),
                ("xargs rm", "DENY_HARDENING"),
            ):
                b_in = json.dumps(
                    {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": bad_bash}}
                ).encode("utf-8")
                r_b, _ = evaluate_hook_stdin_event(b_in, state_dir=st)
                self.assertEqual(r_b["decision"], "DENY", msg=bad_bash)
                self.assertEqual(r_b["verdict_code"], exp_code, msg=bad_bash)

            # 4) Stateful hook enforcement across invocations (max_calls=2 -> 3rd call DENY_QUOTA)
            pol_small = copy.deepcopy(load_default_policy())
            pol_small["budget"]["max_calls"] = 2
            sid_q = generate_id()
            ok_payload = json.dumps(
                {"hook_event_name": "PreToolUse", "tool_name": "Read", "tool_input": {"file_path": "workspace/notes.md"}}
            ).encode("utf-8")
            r1, _ = evaluate_hook_stdin_event(ok_payload, policy=pol_small, session_id=sid_q, state_dir=st)
            r2, _ = evaluate_hook_stdin_event(ok_payload, policy=pol_small, session_id=sid_q, state_dir=st)
            r3, _ = evaluate_hook_stdin_event(ok_payload, policy=pol_small, session_id=sid_q, state_dir=st)
            self.assertEqual(r1["decision"], "ALLOW")
            self.assertEqual(r2["decision"], "ALLOW")
            self.assertEqual(r3["decision"], "DENY")
            self.assertEqual(r3["verdict_code"], "DENY_QUOTA")

            # 5) Exact-marker Claude hook installer preserves unrelated ./scripts/run.sh user hook
            cdir = ws / ".claude"
            cdir.mkdir()
            settings = cdir / "settings.json"
            user_entry = {"matcher": "Bash", "hooks": [{"type": "command", "command": "./scripts/run.sh secret-scan"}]}
            settings.write_text(json.dumps({"hooks": {"PreToolUse": [user_entry]}}, indent=2) + "\n", encoding="utf-8")
            plan = preview_hook_plan("claude_code", workspace=ws)
            apply_hook_plan(st, ide="claude_code", plan_digest=plan["plan_digest"], confirm=True, workspace=ws)
            installed_hooks = json.loads(settings.read_text(encoding="utf-8"))["hooks"]["PreToolUse"]
            self.assertEqual(len(installed_hooks), 2)
            self.assertIn(user_entry, installed_hooks)

    def test_cd_c2_proxy_explicit_json_allow_shlex_argv_and_tx_exception_settlement(self) -> None:
        # 1) rc==0 with JSON deny/block/ask or empty stdout MUST be DENY (never fail-open!)
        self.assertEqual(_classify_proxy_hook_decision(0, b"", None), "DENY")
        self.assertEqual(_classify_proxy_hook_decision(0, b'{"decision":"block"}', {"decision": "block"}), "DENY")
        self.assertEqual(_classify_proxy_hook_decision(0, b'{"decision":"ask"}', {"decision": "ask"}), "DENY")
        self.assertEqual(
            _classify_proxy_hook_decision(
                0,
                b'{"hookSpecificOutput":{"permissionDecision":"deny"}}',
                {"hookSpecificOutput": {"permissionDecision": "deny"}},
            ),
            "DENY",
        )
        self.assertEqual(_classify_proxy_hook_decision(0, b'{"allowed":false}', {"allowed": False}), "DENY")
        self.assertEqual(_classify_proxy_hook_decision(0, b"{}", {}), "ALLOW")
        self.assertEqual(_classify_proxy_hook_decision(0, b'{"allowed":true}', {"allowed": True}), "ALLOW")

        # 2) Unexpected exception in live_evaluator settles transaction cleanly (not stranded STARTED)
        with tempfile.TemporaryDirectory() as td:
            st = pathlib.Path(td)
            tm = TransactionManager(st)
            pol = load_default_policy()
            sid = generate_id()
            lid = generate_id()

            def _boom(_p: object, _e: object, _pre: object, _now: str) -> tuple:
                raise RuntimeError("boom")

            with self.assertRaises(HarnessError) as ctx:
                commit_session_evaluation(
                    state_dir=st,
                    tx_manager=tm,
                    session_id=sid,
                    ledger_id=lid,
                    request_id=generate_id(),
                    policy=pol,
                    expected_policy_digest=policy_digest(pol),
                    requested_mode="live",
                    event=_mk_ev("read", path="workspace/notes.md"),
                    live_evaluator=_boom,
                )
            self.assertEqual(ctx.exception.code, "INTERNAL_ERROR")
            ns_state = tm.inspect_namespace(f"sess_{sid}")
            self.assertEqual(ns_state["reserved_units"], 0)
            self.assertEqual(ns_state["unknown_effect_units"], 1)

    def test_cd_c3_discovery_has_zero_unpinned_auto_roots(self) -> None:
        clean_env = {
            k: v
            for k, v in os.environ.items()
            if k
            not in (
                "MEKREFLECT_DIST_DIR",
                "MEKREFLECT_BIN_DIR",
                "MEKREFLECT_PROOFS_DIR",
                "MEKREFLECT_BENCH_DIR",
                "MEKREFLECT_AUDIT_PACK_DIR",
            )
        }
        with mock.patch.dict(os.environ, clean_env, clear=True), tempfile.TemporaryDirectory() as td:
            cfg = build_config(requested_mode="auto", state_dir=td)
            roots = _approved_sibling_roots(cfg)
            self.assertEqual(roots, {"dist": [], "bin": [], "proofs": [], "bench": [], "audit": []})
            caps = discover_capabilities(cfg, probe=True)
            for eng in caps.values():
                self.assertNotEqual(eng.state, "AVAILABLE")

    def test_cd_c4_fullmatch_policy_hardening_perimeter_proofs_and_receipts(self) -> None:
        # 1) Trailing newline rejected by re.fullmatch across all validators
        with self.assertRaises(HarnessError):
            require_slug("bash\n", "tool")
        with self.assertRaises(HarnessError):
            require_tool_name("bash\n", "tool")
        with self.assertRaises(HarnessError):
            require_id(("0" * 32) + "\n", "id")
        with self.assertRaises(HarnessError):
            require_digest(("a" * 64) + "\n", "digest")
        with self.assertRaises(HarnessError):
            require_hostname("evil.com\n", "host")
        self.assertFalse(is_valid_timestamp("2026-12-18T00:00:00.000000Z\n"))

        # 2) Non-canonical numeric IPv4 encodings rejected
        for bad_ip in ("127.1", "2130706433", "0x7f.1", "0177.0.0.1"):
            with self.assertRaises(HarnessError, msg=f"Should reject {bad_ip}"):
                require_hostname(bad_ip, "host")
        self.assertEqual(require_hostname("127.0.0.1", "host"), "127.0.0.1")

        # 3) Git abbreviated flags, bundled shorts, subcommands, find -delete, tool path ALLOW, NFC parity
        pol = copy.deepcopy(load_default_policy())
        pol["command_rules"].append({"id": "allow-find-dot", "action": "ALLOW", "executable": "find", "argv_prefix": ["."]})
        for bad_git_argv in (
            ["status", "--upload-pa=touch"],
            ["diff", "--outp=/tmp/x"],
            ["diff", "--ext-dif"],
            ["grep", "-iOless", "foo"],
            ["clone", "-u", "evil"],
            ["rebase", "-x", "id"],
            ["-C", "/tmp", "status"],
            ["config", "core.fsmonitor", "evil"],
            ["submodule", "foreach", "id"],
        ):
            det, _ = evaluate_portable_event(
                pol, _mk_ev("command", command={"executable": "git", "argv": bad_git_argv}), PolicyEvalState()
            )
            self.assertEqual(det["decision"], "DENY", msg=f"git {bad_git_argv} should be DENIED")
            self.assertEqual(det["blocking_layer"], "hardening")

        det_find, _ = evaluate_portable_event(
            pol, _mk_ev("command", command={"executable": "find", "argv": [".", "-delete"]}), PolicyEvalState()
        )
        self.assertEqual(det_find["decision"], "DENY")

        # Tool path ALLOW scoping: file_inspect allowed for workspace/notes.md, DENIED for secrets/prod.key
        det_tool_ok, _ = evaluate_portable_event(
            pol, _mk_ev("tool", tool={"name": "file_inspect", "arguments": {"path": "workspace/notes.md"}}), PolicyEvalState()
        )
        self.assertEqual(det_tool_ok["decision"], "ALLOW")
        det_tool_bad, _ = evaluate_portable_event(
            pol, _mk_ev("tool", tool={"name": "file_inspect", "arguments": {"path": "secrets/prod.key"}}), PolicyEvalState()
        )
        self.assertEqual(det_tool_bad["decision"], "DENY")
        self.assertEqual(det_tool_bad["verdict_code"], "DENY_PATH")

        # NFC evaluation parity: NFD rule prefix 'cafe\u0301' matches NFC path 'caf\u00e9/doc.txt'
        pol_nfc = copy.deepcopy(load_default_policy())
        pol_nfc["path_rules"].insert(
            0, {"id": "deny-nfd-cafe", "action": "DENY", "operation": "read", "prefix": "cafe\u0301"}
        )
        det_nfc, _ = evaluate_portable_event(
            pol_nfc, _mk_ev("read", path="caf\u00e9/doc.txt"), PolicyEvalState()
        )
        self.assertEqual(det_nfc["decision"], "DENY")
        self.assertEqual(det_nfc["matched_rule"], "deny-nfd-cafe")

        # 4) Perimeter: superscript Content-Length -> INVALID_FRAMING (400), malformed Cookie -> SESSION_REJECTED (403)
        with self.assertRaises(HarnessError) as ctx_cl:
            validate_framing("POST", {"content-length": ["\u00b2"], "content-type": ["application/json"]}, 65536)
        self.assertEqual(ctx_cl.exception.code, "INVALID_FRAMING")

        with self.assertRaises(HarnessError) as ctx_ck:
            parse_session_cookie({"cookie": ['x="unterminated']}, cookie_name="mek_session_8765")
        self.assertEqual(ctx_ck.exception.code, "SESSION_REJECTED")

        # Per-cookie CSRF nonce + port-isolated cookie name + startup token gate on live loopback server
        with tempfile.TemporaryDirectory() as td:
            cfg = build_config(requested_mode="portable", state_dir=td)
            srv, plane, port = start_studio_server(cfg, port=0, use_tls=False)
            th = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
            th.start()
            try:
                c1 = LiveLoopbackClient(port)
                c2 = LiveLoopbackClient(port)
                self.assertEqual(c1.bootstrap_browser()[0], 200)
                self.assertEqual(c2.bootstrap_browser()[0], 200)
                self.assertTrue(str(c1.cookie).startswith(f"{session_cookie_name(port, use_tls=False)}="))
                self.assertNotEqual(c1.nonce, c2.nonce)
                # Using Client 2's nonce with Client 1's cookie MUST fail with 403 NONCE_REJECTED!
                st_x, _, body_x = c1.request(
                    "POST",
                    "/api/v1/sessions",
                    body={"request_id": generate_id(), "requested_mode": "portable", "purpose": "arena"},
                    headers={"X-MEK-Nonce": str(c2.nonce)},
                )
                self.assertEqual(st_x, 403)
                self.assertEqual(json.loads(body_x)["error"]["code"], "NONCE_REJECTED")

                # Startup token gate blocks unauthenticated GET / when enabled
                plane.require_startup_token = True
                raw_unauth = send_raw_tcp(
                    port, f"GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nSec-Fetch-Site: none\r\n\r\n".encode()
                )
                self.assertIn(b"HTTP/1.1 403", raw_unauth)
                raw_auth = send_raw_tcp(
                    port,
                    f"GET /?token={plane.startup_token} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nSec-Fetch-Site: none\r\n\r\n".encode(),
                )
                self.assertIn(b"HTTP/1.1 200", raw_auth)
            finally:
                srv.shutdown()
                srv.server_close()

        # 5) Lean SUMMARY parser rejects multiple SUMMARY lines (anti-spoofing)
        self.assertIsNotNone(
            _parse_axiom_summary_line("SUMMARY bad=0 axiom_decls=0 opaque_decls=0 uses_sorry=0 uses_native=0\n")
        )
        self.assertIsNone(
            _parse_axiom_summary_line(
                "SUMMARY bad=1 axiom_decls=1 opaque_decls=0 uses_sorry=1 uses_native=0\n"
                "SUMMARY bad=0 axiom_decls=0 opaque_decls=0 uses_sorry=0 uses_native=0\n"
            )
        )

        # 6) Receipts: pin_origin is required (no silent external_configured default) & PK mismatch rejected
        with tempfile.TemporaryDirectory() as td:
            st = pathlib.Path(td)
            with self.assertRaises(TypeError):
                register_public_material_pin(st, b"aa" * 32)  # type: ignore[call-arg]

            pin = register_public_material_pin(st, b"aa" * 32, pin_origin="external_configured")
            sid = generate_id()
            nrec_path = st / "artifacts" / "receipts" / "native_test.json"
            nrec_path.parent.mkdir(parents=True, exist_ok=True)
            nrec_path.write_text('{"ok": true}\n', encoding="utf-8")
            rec = save_receipt_record(
                st,
                session_id=sid,
                run_id=generate_id(),
                artifact_digest="c" * 64,
                receipt_payload={"test": True},
                verification_state="VERIFIED",
                native_receipt_path=nrec_path,
                signer_trust_class="external_configured",
            )
            fake_vout = {
                "valid": True,
                "reason_code": "OK",
                "observed_artifact_digest": "c" * 64,
                "signer_pk_sha256": "f" * 64,
                "parsed": {"valid": True},
            }
            with mock.patch("harness.receipts.verify_native_receipt", return_value=fake_vout):
                vres, vev, _ = verify_stored_receipt(
                    st,
                    {},
                    session_id=sid,
                    receipt_id=rec["receipt_id"],
                    public_material_id=pin["public_material_id"],
                    expected_artifact_sha256="c" * 64,
                    requested_mode="live",
                )
            self.assertFalse(vres["verified"])
            self.assertEqual(vres["failure_code"], "SIGNER_PK_PIN_MISMATCH")
            self.assertEqual(vev["e0"]["status"], "FAILED")


if __name__ == "__main__":
    unittest.main()
