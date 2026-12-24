"""CLI tests covering all 9 commands, JSON contracts, argument errors, and exit codes (Section 10.3)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import json
import os
import pathlib
import subprocess
import tempfile
import unittest

from _common import REPO_ROOT


LAUNCHER = str(REPO_ROOT / "mekreflect")


def _run_cli(args: list[str], *, stdin_text: str | None = None, cwd: str | None = None) -> subprocess.CompletedProcess[str]:
    env = {
        "HOME": str(pathlib.Path.home()),
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "PYTHONDONTWRITEBYTECODE": "1",
        "MEKREFLECT_PYTHON": sys.executable,
    }
    return subprocess.run(
        [LAUNCHER] + args,
        input=stdin_text,
        cwd=cwd or str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )


class TestCLI(unittest.TestCase):
    def test_version_and_help(self) -> None:
        r_ver = _run_cli(["--version", "--json"])
        self.assertEqual(r_ver.returncode, 0)
        obj = json.loads(r_ver.stdout)
        self.assertEqual(obj["schema"], "mekreflect.cli.v1")
        self.assertEqual(obj["status"], "OK")
        self.assertEqual(obj["data"]["harness_version"], "1.0.1")

        r_help = _run_cli(["--help"])
        self.assertEqual(r_help.returncode, 0)
        for cmd in ("start", "demo", "break-me", "hook", "verify", "bench", "proofs", "doctor", "passport"):
            self.assertIn(cmd, r_help.stdout)

    def test_unknown_and_duplicate_args_rejected(self) -> None:
        r1 = _run_cli(["bogus-cmd", "--json"])
        self.assertEqual(r1.returncode, 2)
        self.assertEqual(json.loads(r1.stdout)["status"], "ERROR")

        r2 = _run_cli(["doctor", "--mode", "portable", "--mode", "auto", "--json"])
        self.assertEqual(r2.returncode, 2)

        r3 = _run_cli(["doctor", "--timeout-s", "999", "--json"])
        self.assertEqual(r3.returncode, 2)

    def test_isolated_import_outside_repo_cwd(self) -> None:
        with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as st:
            # Place a hostile harness.py in CWD to verify -I -B launcher ignores CWD!
            (pathlib.Path(td) / "harness.py").write_text("raise RuntimeError('CWD_HIJACK')\n", encoding="utf-8")
            r = _run_cli(["doctor", "--mode", "portable", "--state-dir", st, "--json"], cwd=td)
            self.assertEqual(r.returncode, 0, msg=r.stderr)
            obj = json.loads(r.stdout)
            self.assertTrue(obj["data"]["portable_ready"])

            r_concise = _run_cli(["doctor", "--mode", "portable", "--state-dir", st], cwd=td)
            self.assertEqual(r_concise.returncode, 0, msg=r_concise.stderr)
            self.assertIn("Portable core: READY", r_concise.stdout)
            self.assertNotIn("DISABLED", r_concise.stdout)

            r_verbose = _run_cli(["doctor", "--mode", "portable", "--verbose", "--state-dir", st], cwd=td)
            self.assertEqual(r_verbose.returncode, 0, msg=r_verbose.stderr)
            self.assertIn("Portable core: READY", r_verbose.stdout)
            self.assertIn("DISABLED", r_verbose.stdout)

    def test_demo_verify_passport_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as st:
            r_demo = _run_cli(["demo", "--mode", "portable", "--headless", "--state-dir", st, "--json"])
            self.assertEqual(r_demo.returncode, 0, msg=r_demo.stderr)
            demo = json.loads(r_demo.stdout)
            run_id = demo["data"]["run_id"]
            lid = demo["data"]["ledger_id"]
            head = demo["data"]["ledger_verification"]["observed_head"]
            self.assertTrue(demo["data"]["ledger_verification"]["verified"])
            self.assertFalse(demo["data"]["tamper_experiment"]["modified_verified"])

            # Verify ledger via CLI with independent expected head
            lfile = str(pathlib.Path(st) / "ledgers" / f"{lid}.jsonl")
            r_ver = _run_cli(["verify", "--ledger", lfile, "--expected-head", head, "--state-dir", st, "--json"])
            self.assertEqual(r_ver.returncode, 0, msg=r_ver.stderr)
            self.assertEqual(json.loads(r_ver.stdout)["data"]["anchor"], "INDEPENDENT_HEAD")

            # Export Passport HTML and verify standalone
            out_html = str(pathlib.Path(st) / "exported_passport.html")
            r_pass = _run_cli(["passport", "--run-id", run_id, "--format", "html", "--output", out_html, "--state-dir", st, "--json"])
            self.assertEqual(r_pass.returncode, 0, msg=r_pass.stderr)
            p_desc = json.loads(r_pass.stdout)["data"]

            r_pver = _run_cli(
                [
                    "verify",
                    "--passport",
                    out_html,
                    "--expected-artifact-sha256",
                    p_desc["artifact_digest"],
                    "--expected-manifest-digest",
                    p_desc["manifest_digest"],
                    "--state-dir",
                    st,
                    "--json",
                ]
            )
            self.assertEqual(r_pver.returncode, 0, msg=r_pver.stderr)
            self.assertTrue(json.loads(r_pver.stdout)["data"]["verified"])

            # R2-FS-05: Symlink CLI input MUST be rejected instead of dereferenced
            sym_ledger = pathlib.Path(st) / "sym_ledger.jsonl"
            sym_ledger.symlink_to(lfile)
            r_sym = _run_cli(["verify", "--ledger", str(sym_ledger), "--state-dir", st, "--json"])
            self.assertNotEqual(r_sym.returncode, 0)

    def test_break_me_bench_proofs_hook_portable(self) -> None:
        with tempfile.TemporaryDirectory() as st:
            r_bm = _run_cli(["break-me", "--mode", "portable", "--suite", "all", "--state-dir", st, "--json"])
            self.assertEqual(r_bm.returncode, 0)
            bm = json.loads(r_bm.stdout)
            self.assertEqual(bm["data"]["total"], 32)
            self.assertEqual(bm["data"]["mismatched"], 0)

            r_tamp = _run_cli(["break-me", "--mode", "portable", "--tamper", "--state-dir", st, "--json"])
            self.assertEqual(r_tamp.returncode, 0)
            self.assertEqual(json.loads(r_tamp.stdout)["data"]["tamper"]["differing_bits"], 1)

            r_bl = _run_cli(["bench", "list", "--mode", "portable", "--state-dir", st, "--json"])
            self.assertEqual(r_bl.returncode, 0)
            self.assertGreaterEqual(len(json.loads(r_bl.stdout)["data"]["items"]), 2)

            r_br = _run_cli(["bench", "run", "--mode", "portable", "--suite", "risk", "--state-dir", st, "--json"])
            self.assertEqual(r_br.returncode, 0)
            self.assertEqual(json.loads(r_br.stdout)["evidence"]["e2"]["kind"], "E2-PORTABLE-EXACT-Q")

            r_pr = _run_cli(["proofs", "list", "--mode", "portable", "--state-dir", st, "--json"])
            self.assertEqual(r_pr.returncode, 0)
            self.assertEqual(json.loads(r_pr.stdout)["data"]["projects"], [])

            # Hook evaluate deny returns EXIT_DENIED (3)
            deny_evt = json.dumps(
                {
                    "hook_event_name": "PreToolUse",
                    "tool_name": "Read",
                    "tool_input": {"file_path": "/etc/passwd"},
                }
            )
            r_hk = _run_cli(["hook", "evaluate", "--mode", "portable", "--stdin", "--state-dir", st, "--json"], stdin_text=deny_evt)
            self.assertEqual(r_hk.returncode, 3)
            hk_obj = json.loads(r_hk.stdout)
            self.assertEqual(hk_obj["status"], "DENIED")
            self.assertEqual(hk_obj["data"]["host_response"]["hookSpecificOutput"]["permissionDecision"], "deny")

            # MEK-D8-07: Non-numeric --repeat and --port MUST exit 2 (INVALID_FIELD), not 13 (INTERNAL_ERROR)
            r_bad_rep = _run_cli(["bench", "run", "--mode", "portable", "--suite", "portable", "--repeat", "abc", "--state-dir", st, "--json"])
            self.assertEqual(r_bad_rep.returncode, 2)
            self.assertEqual(json.loads(r_bad_rep.stdout)["error"]["code"], "INVALID_FIELD")

            # MEK-D8-04: gcloud-spot-verify.sh missing value or bad --run-id MUST exit 2 cleanly
            spot_sh = str(REPO_ROOT / "deploy" / "gcloud-spot-verify.sh")
            r_spot1 = subprocess.run([spot_sh, "--project"], capture_output=True, text=True, timeout=10, check=False)
            self.assertEqual(r_spot1.returncode, 2)
            r_spot2 = subprocess.run(
                [
                    spot_sh,
                    "--project",
                    "valid-proj-1",
                    "--archive",
                    str(REPO_ROOT / "LICENSE"),
                    "--archive-sha256",
                    "0" * 64,
                    "--max-spend-usd",
                    "0.25",
                    "--run-id",
                    "../bad",
                    "--confirm",
                ],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(r_spot2.returncode, 2)


if __name__ == "__main__":
    unittest.main()
