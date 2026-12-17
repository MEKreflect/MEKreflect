"""IDE hook preview immutability, confirmed atomic apply, restore conflict detection, and host mapping tests."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import json
import pathlib
import tempfile
import unittest

from _common import REPO_ROOT  # noqa: F401
from harness.errors import HarnessError
from harness.hooks import (
    IDE_PROFILES,
    apply_hook_plan,
    evaluate_hook_stdin_event,
    get_hook_inventory,
    preview_hook_plan,
    restore_hook_backup,
)


class TestHooks(unittest.TestCase):
    def test_preview_immutable_apply_preserves_unrelated_settings_and_restore_detects_conflict(self) -> None:
        with tempfile.TemporaryDirectory() as ws_str, tempfile.TemporaryDirectory() as st_str:
            ws = pathlib.Path(ws_str)
            st = pathlib.Path(st_str)

            # Seed pre-existing user setting in .claude/settings.json
            claude_dir = ws / ".claude"
            claude_dir.mkdir()
            settings_path = claude_dir / "settings.json"
            orig_content = json.dumps({"userTheme": "solarized", "unrelated": 42}, indent=2) + "\n"
            settings_path.write_text(orig_content, encoding="utf-8")

            # Preview MUST NOT modify file
            plan = preview_hook_plan("claude_code", workspace=ws)
            self.assertEqual(settings_path.read_text(encoding="utf-8"), orig_content)

            # Apply without --confirm MUST fail
            with self.assertRaises(HarnessError) as ctx_no_conf:
                apply_hook_plan(st, ide="claude_code", plan_digest=plan["plan_digest"], confirm=False, workspace=ws)
            self.assertEqual(ctx_no_conf.exception.code, "SAFETY_REJECTION")

            # Apply with wrong plan digest MUST fail with REVISION_CONFLICT
            with self.assertRaises(HarnessError) as ctx_bad_dig:
                apply_hook_plan(st, ide="claude_code", plan_digest="0" * 64, confirm=True, workspace=ws)
            self.assertEqual(ctx_bad_dig.exception.code, "REVISION_CONFLICT")

            # Confirmed apply preserves unrelated user settings
            applied = apply_hook_plan(st, ide="claude_code", plan_digest=plan["plan_digest"], confirm=True, workspace=ws)
            merged = json.loads(settings_path.read_text(encoding="utf-8"))
            self.assertEqual(merged["userTheme"], "solarized")
            self.assertEqual(merged["unrelated"], 42)
            self.assertIn("hooks", merged)

            # External edit before restore MUST raise REVISION_CONFLICT
            settings_path.write_text('{"externally_edited": true}\n', encoding="utf-8")
            with self.assertRaises(HarnessError) as ctx_conflict:
                restore_hook_backup(st, ide="claude_code", backup_id=applied["backup_id"], confirm=True, workspace=ws)
            self.assertEqual(ctx_conflict.exception.code, "REVISION_CONFLICT")

            # Restore succeeds when file matches installed digest
            plan2 = preview_hook_plan("claude_code", workspace=ws)
            applied2 = apply_hook_plan(st, ide="claude_code", plan_digest=plan2["plan_digest"], confirm=True, workspace=ws)
            restored = restore_hook_backup(st, ide="claude_code", backup_id=applied2["backup_id"], confirm=True, workspace=ws)
            self.assertTrue(restored["restored"])
            self.assertEqual(settings_path.read_text(encoding="utf-8"), '{"externally_edited": true}\n')

    def test_claude_pretooluse_mapping_deny_and_allow(self) -> None:
        deny_in = json.dumps(
            {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "sh evil.sh"}}
        ).encode("utf-8")
        res_d, ev_d = evaluate_hook_stdin_event(deny_in)
        self.assertEqual(res_d["decision"], "DENY")
        self.assertEqual(res_d["host_response"]["hookSpecificOutput"]["permissionDecision"], "deny")
        self.assertEqual(ev_d["e1"]["kind"], "E1-PORTABLE-DRYRUN")

        allow_in = json.dumps(
            {"hook_event_name": "PreToolUse", "tool_name": "Read", "tool_input": {"file_path": "workspace/readme.md"}}
        ).encode("utf-8")
        res_a, _ = evaluate_hook_stdin_event(allow_in)
        self.assertEqual(res_a["decision"], "ALLOW")
        self.assertEqual(res_a["host_response"], {})

    def test_parent_symlink_escape_tampered_target_rel_and_shell_bypass_rejected(self) -> None:
        """R2-FS-01, MEK-D8-01, MEK-D8-02, MEK-D8-08: Symlinked .claude, tampered meta, raw multiline/git -c, run.sh override."""
        import os
        import subprocess

        with tempfile.TemporaryDirectory() as ws_str, tempfile.TemporaryDirectory() as st_str, tempfile.TemporaryDirectory() as ext_str:
            ws = pathlib.Path(ws_str)
            st = pathlib.Path(st_str)
            ext = pathlib.Path(ext_str)

            # 1. Symlinked parent dir (.claude -> external dir) MUST be rejected by preview & apply
            (ext / "settings.json").write_text('{"outside":true}\n', encoding="utf-8")
            (ws / ".claude").symlink_to(ext)
            with self.assertRaises(HarnessError) as ctx_prev:
                preview_hook_plan("claude_code", workspace=ws)
            self.assertEqual(ctx_prev.exception.code, "SAFETY_REJECTION")
            (ws / ".claude").unlink()

            # 2. Tampered backup metadata target_rel MUST NOT unlink outside file on restore
            outside_victim = ext / "victim.txt"
            outside_victim.write_text("KEEP_ME\n", encoding="utf-8")
            plan = preview_hook_plan("claude_code", workspace=ws)
            applied = apply_hook_plan(st, ide="claude_code", plan_digest=plan["plan_digest"], confirm=True, workspace=ws)
            meta_path = st / "backups" / f"{applied['backup_id']}.meta.json"
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            meta["target_rel"] = str(outside_victim)
            meta_path.write_text(json.dumps(meta) + "\n", encoding="utf-8")
            with self.assertRaises(HarnessError) as ctx_rest:
                restore_hook_backup(st, ide="claude_code", backup_id=applied["backup_id"], confirm=True, workspace=ws)
            self.assertEqual(ctx_rest.exception.code, "SAFETY_REJECTION")
            self.assertTrue(outside_victim.exists())

            # 3. MEK-D8-01: Raw multiline command, subshell, and git -c config flag MUST be DENIED at hardening
            for bad_cmd in (
                "git status\necho pwned",
                "git status -c core.pager=cat",
                "git diff --output=out.txt",
                "(git status)",
                "git status 'arg'",
            ):
                payload = json.dumps(
                    {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": bad_cmd}}
                ).encode("utf-8")
                res, _ = evaluate_hook_stdin_event(payload)
                self.assertEqual(res["decision"], "DENY", msg=f"Command should be DENIED: {bad_cmd!r}")
                self.assertEqual(res["blocking_layer"], "hardening")

            # 4. MEK-D8-02: plugins/claude/run.sh ignores hostile ambient MEKREFLECT_BIN=/usr/bin/true & CLAUDE_PLUGIN_ROOT
            run_sh = str(REPO_ROOT / "plugins" / "claude" / "run.sh")
            env = {
                "HOME": str(pathlib.Path.home()),
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "PYTHONDONTWRITEBYTECODE": "1",
                "MEKREFLECT_BIN": "/usr/bin/true",
                "CLAUDE_PLUGIN_ROOT": ext_str,
            }
            bad_stdin = json.dumps(
                {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "git status\necho x"}}
            )
            proc = subprocess.run(
                [run_sh],
                input=bad_stdin,
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(proc.returncode, 0)
            out_json = json.loads(proc.stdout)
            self.assertEqual(out_json["hookSpecificOutput"]["permissionDecision"], "deny")

            # 5. MEK-D8-10 positive control: benign Claude Code Bash 'git status' MUST pass (rc=0, empty stdout)
            good_stdin = json.dumps(
                {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "git status"}}
            )
            proc_ok = subprocess.run(
                [run_sh],
                input=good_stdin,
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(proc_ok.returncode, 0, msg=proc_ok.stderr)
            self.assertEqual(proc_ok.stdout.strip(), "", msg=f"Benign git status was falsely denied: {proc_ok.stdout!r}")

    def test_antigravity_first_class_inventory_merge_symlink_guard_and_restore(self) -> None:
        """Google Antigravity is the #1 IDE profile with jailed .agents/hooks.json merge, symlink rejection, and restore."""
        with tempfile.TemporaryDirectory() as ws_str, tempfile.TemporaryDirectory() as st_str, tempfile.TemporaryDirectory() as ext_str:
            ws = pathlib.Path(ws_str)
            st = pathlib.Path(st_str)
            ext = pathlib.Path(ext_str)

            # 1. Antigravity is listed first in IDE_PROFILES and hook inventory
            self.assertEqual(next(iter(IDE_PROFILES.keys())), "antigravity")
            inv0 = get_hook_inventory(ws)["integrations"]
            self.assertEqual(inv0[0]["ide"], "antigravity")
            self.assertTrue(inv0[0]["supported"])
            self.assertFalse(inv0[0]["configured"])
            self.assertFalse(inv0[0]["installed"])
            self.assertEqual(inv0[0]["profile_enforcement"], "ADVISORY")
            self.assertEqual(inv0[0]["enforcement"], "NOT_INSTALLED")

            # 2. Symlinked .agents parent directory MUST be rejected
            (ext / "hooks.json").write_text('{"outside": {}}\n', encoding="utf-8")
            (ws / ".agents").symlink_to(ext)
            with self.assertRaises(HarnessError) as ctx_sym:
                preview_hook_plan("antigravity", workspace=ws)
            self.assertEqual(ctx_sym.exception.code, "SAFETY_REJECTION")
            (ws / ".agents").unlink()

            # 3. Seed pre-existing user hook in .agents/hooks.json; inventory reports configured=True, installed=False
            agents_dir = ws / ".agents"
            agents_dir.mkdir()
            hooks_path = agents_dir / "hooks.json"
            existing_user = {
                "lint-checker": {
                    "PostToolUse": [
                        {
                            "matcher": "run_command",
                            "hooks": [{"type": "command", "command": "./scripts/lint.sh"}],
                        }
                    ]
                }
            }
            orig_text = json.dumps(existing_user, indent=2) + "\n"
            hooks_path.write_text(orig_text, encoding="utf-8")

            inv_pre = get_hook_inventory(ws)["integrations"][0]
            self.assertTrue(inv_pre["configured"])
            self.assertFalse(inv_pre["installed"])
            self.assertEqual(inv_pre["enforcement"], "NOT_INSTALLED")

            # 4. Preview is immutable; confirmed apply deep-merges preserving user hooks
            plan = preview_hook_plan("antigravity", workspace=ws)
            self.assertEqual(hooks_path.read_text(encoding="utf-8"), orig_text)
            self.assertEqual(plan["plan_detail"]["target_rel"], ".agents/hooks.json")

            applied = apply_hook_plan(st, ide="antigravity", plan_digest=plan["plan_digest"], confirm=True, workspace=ws)
            merged = json.loads(hooks_path.read_text(encoding="utf-8"))
            self.assertIn("lint-checker", merged)
            self.assertEqual(merged["lint-checker"], existing_user["lint-checker"])
            self.assertIn("mekreflect", merged)
            self.assertTrue(merged["mekreflect"]["enabled"])
            self.assertIsInstance(merged["mekreflect"]["PreToolUse"], list)

            inv_post = get_hook_inventory(ws)["integrations"][0]
            self.assertTrue(inv_post["configured"])
            self.assertTrue(inv_post["installed"])
            self.assertTrue(inv_post["qualified"])
            self.assertEqual(inv_post["enforcement"], "ADVISORY")

            # 5. Clean restore restores exact original .agents/hooks.json
            restored = restore_hook_backup(st, ide="antigravity", backup_id=applied["backup_id"], confirm=True, workspace=ws)
            self.assertTrue(restored["restored"])
            self.assertEqual(hooks_path.read_text(encoding="utf-8"), orig_text)


if __name__ == "__main__":
    unittest.main()
