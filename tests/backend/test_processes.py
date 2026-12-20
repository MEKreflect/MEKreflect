"""Subprocess isolation tests: clean env, pipe byte cap, timeout killpg, and closed DEVNULL stdin (Section 10.3)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import os
import pathlib
import tempfile
import time
import unittest

from _common import REPO_ROOT  # noqa: F401
from harness.errors import HarnessError
from harness.processes import build_clean_env, run_bounded_subprocess


class TestProcesses(unittest.TestCase):
    def test_clean_environment_strips_inherited_vars_and_rejects_dyld(self) -> None:
        env = build_clean_env(lean_profile=True)
        self.assertIn(".elan/bin", env["PATH"])
        self.assertEqual(env["PYTHONDONTWRITEBYTECODE"], "1")
        for forbidden in ("DYLD_INSERT_LIBRARIES", "LD_PRELOAD", "HTTP_PROXY", "PYTHONPATH"):
            with self.assertRaises(HarnessError) as ctx:
                build_clean_env(extra_allow={forbidden: "evil"})
            self.assertEqual(ctx.exception.code, "SAFETY_REJECTION")

    def test_forbidden_extra_env_does_not_leak_semaphore_and_large_stdin_does_not_deadlock(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            # 12 rejections > MAX_ACTIVE_PROCESSES (8) must NEVER exhaust process semaphore!
            for _ in range(12):
                with self.assertRaises(HarnessError) as ctx:
                    run_bounded_subprocess(
                        [sys.executable, "-I", "-B", "-c", "print(1)"],
                        cwd=pathlib.Path(td),
                        extra_env={"DYLD_INSERT_LIBRARIES": "/tmp/evil.dylib"},
                    )
                self.assertEqual(ctx.exception.code, "SAFETY_REJECTION")

            # >128 KiB stdin write + simultaneous stdout read must complete without pipe deadlock
            big_in = b"x" * 131072
            res = run_bounded_subprocess(
                [sys.executable, "-I", "-B", "-c", "import sys; data = sys.stdin.buffer.read(); sys.stdout.write(str(len(data)))"],
                cwd=pathlib.Path(td),
                stdin_bytes=big_in,
                timeout_s=5,
            )
            self.assertEqual(res.returncode, 0)
            self.assertEqual(res.stdout.strip(), b"131072")

    def test_output_capture_limit_enforced_and_terminates_child(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(HarnessError) as ctx:
                run_bounded_subprocess(
                    [sys.executable, "-I", "-B", "-c", "import sys; sys.stdout.write('A' * 400000)"],
                    cwd=pathlib.Path(td),
                    timeout_s=5,
                    max_capture_bytes=32768,
                )
            self.assertEqual(ctx.exception.code, "OUTPUT_LIMIT")

    def test_timeout_kills_process_group_and_unused_stdin_is_devnull(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            # Verify DEVNULL stdin immediately returns EOF without hanging
            res = run_bounded_subprocess(
                [sys.executable, "-I", "-B", "-c", "import sys; print(len(sys.stdin.read()))"],
                cwd=pathlib.Path(td),
                timeout_s=5,
            )
            self.assertEqual(res.returncode, 0)
            self.assertEqual(res.stdout.strip(), b"0")

            # Verify timeout terminates runaway child + background child process group cleanly
            pid_file = pathlib.Path(td) / "grandchild.pid"
            pid_tmp = pathlib.Path(td) / "grandchild.pid.tmp"
            script = (
                "import os, subprocess, sys, time; "
                "p = subprocess.Popen([sys.executable, '-I', '-B', '-c', 'import time; time.sleep(30)']); "
                f"f = open({str(pid_tmp)!r}, 'w', encoding='utf-8'); f.write(str(p.pid)); f.flush(); f.close(); "
                f"os.replace({str(pid_tmp)!r}, {str(pid_file)!r}); "
                "time.sleep(30)"
            )
            with self.assertRaises(HarnessError) as ctx:
                run_bounded_subprocess(
                    [sys.executable, "-I", "-B", "-c", script],
                    cwd=pathlib.Path(td),
                    timeout_s=2,
                )
            self.assertEqual(ctx.exception.code, "ENGINE_TIMEOUT")
            self.assertTrue(pid_file.is_file(), "Child did not emit grandchild.pid before timeout")
            gc_pid = int(pid_file.read_text(encoding="utf-8").strip())
            # Process group kill must have terminated the grandchild; poll briefly for macOS PID 1 reap.
            alive = True
            poll_deadline = time.monotonic() + 2.0
            while time.monotonic() < poll_deadline:
                try:
                    os.kill(gc_pid, 0)
                except ProcessLookupError:
                    alive = False
                    break
                except PermissionError:
                    time.sleep(0.01)
                    continue
                time.sleep(0.01)
            self.assertFalse(alive, "Grandchild survived process-group SIGKILL!")

    def test_non_finite_timeout_extra_env_allowlist_and_run_id_validation(self) -> None:
        """MEK-D8-03: Reject NaN/Inf/bool timeout, PATH/OPENSSL_CONF/PYTHONHOME/GIT_* overrides, and traversal run_id."""
        from harness.processes import create_run_scratch_dir

        with tempfile.TemporaryDirectory() as td:
            for bad_t in (float("nan"), float("inf"), float("-inf"), True, False, 0, -5, 601):
                with self.assertRaises(HarnessError) as ctx_t:
                    run_bounded_subprocess([sys.executable, "-c", "pass"], cwd=pathlib.Path(td), timeout_s=bad_t)  # type: ignore[arg-type]
                self.assertEqual(ctx_t.exception.code, "INVALID_FIELD")

            for bad_env in ("PATH", "HOME", "OPENSSL_CONF", "PYTHONHOME", "GIT_SSH_COMMAND", "IFS", "PERL5OPT"):
                with self.assertRaises(HarnessError) as ctx_e:
                    build_clean_env(extra_allow={bad_env: "bad"})
                self.assertEqual(ctx_e.exception.code, "SAFETY_REJECTION")

            for bad_rid in ("../escape", "a/b", "run.dot", "", "x" * 65):
                with self.assertRaises(HarnessError) as ctx_r:
                    create_run_scratch_dir(pathlib.Path(td), bad_rid)
                self.assertEqual(ctx_r.exception.code, "SAFETY_REJECTION")


if __name__ == "__main__":
    unittest.main()
