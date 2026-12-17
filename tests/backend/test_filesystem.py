"""Filesystem containment tests: dir_fd, O_NOFOLLOW, symlinks, hardlinks, ownership, atomic writes (Section 10.3)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import os
import pathlib
import stat
import tempfile
import unittest

from _common import REPO_ROOT  # noqa: F401
from harness.config import resolve_state_dir
from harness.errors import HarnessError
from harness.filesystem import (
    append_durable_line,
    atomic_write_private,
    check_filename_hygiene,
    ensure_private_dir,
    read_jailed_bytes,
)


class TestFilesystemContainment(unittest.TestCase):
    def test_symlink_hardlink_and_traversal_rejected_by_jailed_reader(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td) / "jail"
            outside = pathlib.Path(td) / "outside.txt"
            root.mkdir()
            outside.write_bytes(b"SECRET_OUTSIDE")

            # Valid file inside jail succeeds
            good = root / "ok.txt"
            good.write_bytes(b"HELLO")
            raw, _ = read_jailed_bytes(root, ["ok.txt"])
            self.assertEqual(raw, b"HELLO")

            # Symlink leaf rejected
            (root / "sym.txt").symlink_to(outside)
            with self.assertRaises(HarnessError) as ctx_sym:
                read_jailed_bytes(root, ["sym.txt"])
            self.assertEqual(ctx_sym.exception.code, "SAFETY_REJECTION")

            # Symlink intermediate directory rejected
            out_dir = pathlib.Path(td) / "out_dir"
            out_dir.mkdir()
            (out_dir / "file.txt").write_bytes(b"NO")
            (root / "symdir").symlink_to(out_dir)
            with self.assertRaises(HarnessError) as ctx_dir:
                read_jailed_bytes(root, ["symdir", "file.txt"])
            self.assertEqual(ctx_dir.exception.code, "SAFETY_REJECTION")

            # Hardlink (st_nlink > 1) rejected
            hard = root / "hard.txt"
            os.link(str(outside), str(hard))
            with self.assertRaises(HarnessError) as ctx_hl:
                read_jailed_bytes(root, ["hard.txt"])
            self.assertEqual(ctx_hl.exception.code, "SAFETY_REJECTION")

            # Parent traversal component rejected
            with self.assertRaises(HarnessError):
                read_jailed_bytes(root, ["..", "outside.txt"])

    def test_state_dir_inside_repo_rejected_and_atomic_write_mode_0600(self) -> None:
        with self.assertRaises(HarnessError) as ctx:
            resolve_state_dir(str(REPO_ROOT / "state_inside_repo"))
        self.assertEqual(ctx.exception.code, "SAFETY_REJECTION")

        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td) / "priv" / "data.json"
            dig = atomic_write_private(p, b'{"ok":true}\n')
            self.assertEqual(len(dig), 64)
            self.assertEqual(stat.S_IMODE(os.lstat(p).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.lstat(p.parent).st_mode), 0o700)

    def test_filename_hygiene_scanner_catches_closed_words_and_unicode(self) -> None:
        self.assertEqual(check_filename_hygiene("harness/mldsa87_pub.hex"), [])
        self.assertTrue(len(check_filename_hygiene("bad_" + "k" + "ey.txt")) > 0)
        self.assertTrue(len(check_filename_hygiene("dir/." + "e" + "nv.local")) > 0)
        self.assertTrue(len(check_filename_hygiene("dir/cert." + "p" + "em")) > 0)
        self.assertTrue(len(check_filename_hygiene("harness/__pycache__/x.pyc")) > 0)

    def test_fifo_nonblocking_rejection_case_insensitive_repo_guard_and_append_hardening(self) -> None:
        """SEC4-R2-03/04 & R2-FS-03/04: FIFO instant rejection, APFS repo casing guard, symlink ancestor, hardlink & cap."""
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td) / "jail"
            root.mkdir()
            # Named FIFO MUST be rejected immediately via O_NONBLOCK without hanging!
            fifo_path = root / "trap.fifo"
            os.mkfifo(str(fifo_path))
            with self.assertRaises(HarnessError) as ctx_fifo:
                read_jailed_bytes(root, ["trap.fifo"])
            self.assertEqual(ctx_fifo.exception.code, "SAFETY_REJECTION")

            # Symlinked state_dir rejected before resolution
            outside_target = pathlib.Path(td) / "real_target"
            outside_target.mkdir()
            sym_state = pathlib.Path(td) / "sym_state"
            sym_state.symlink_to(outside_target)
            with self.assertRaises(HarnessError) as ctx_sym_sd:
                resolve_state_dir(str(sym_state / "child"))
            self.assertEqual(ctx_sym_sd.exception.code, "SAFETY_REJECTION")

            # Mixed-case repo containment guard (R2-FS-03 on APFS)
            mixed_repo = REPO_ROOT.parent / REPO_ROOT.name.upper() / "state_mixed_case"
            if (REPO_ROOT.parent / REPO_ROOT.name.upper()).exists():
                with self.assertRaises(HarnessError) as ctx_case:
                    resolve_state_dir(str(mixed_repo))
                self.assertEqual(ctx_case.exception.code, "SAFETY_REJECTION")

            # append_durable_line size ceiling & hardlink rejection
            priv = ensure_private_dir(pathlib.Path(td) / "priv_append")
            log_file = priv / "app.jsonl"
            append_durable_line(log_file, b'{"ok":1}\n', max_file_bytes=32)
            with self.assertRaises(HarnessError) as ctx_cap:
                append_durable_line(log_file, b'{"x":"' + (b"a" * 40) + b'"}\n', max_file_bytes=32)
            self.assertEqual(ctx_cap.exception.code, "BODY_TOO_LARGE")
            self.assertEqual(log_file.read_bytes(), b'{"ok":1}\n')

            hard_log = priv / "hard_app.jsonl"
            os.link(str(log_file), str(hard_log))
            with self.assertRaises(HarnessError) as ctx_hlog:
                append_durable_line(hard_log, b'{"ok":2}\n')
            self.assertEqual(ctx_hlog.exception.code, "SAFETY_REJECTION")


if __name__ == "__main__":
    unittest.main()
