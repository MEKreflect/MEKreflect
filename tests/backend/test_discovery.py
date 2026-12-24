"""Dual-mode discovery tests: portable isolation, valid/invalid attachments, digest change refusal (Section 10.3)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import os
import pathlib
import tempfile
import unittest

from _common import REPO_ROOT  # noqa: F401
from harness.config import build_config
from harness.discovery import discover_capabilities, verify_executable_unchanged
from harness.errors import HarnessError


class TestDiscovery(unittest.TestCase):
    def test_portable_mode_disables_all_native_engines(self) -> None:
        with tempfile.TemporaryDirectory() as st:
            cfg = build_config(requested_mode="portable", state_dir=st)
            caps = discover_capabilities(cfg, probe=True)
            self.assertGreaterEqual(len(caps), 15)
            for eng in caps.values():
                self.assertEqual(eng.state, "DISABLED")
                self.assertIsNone(eng.executable_path)

    def test_empty_live_installation_reports_not_installed_or_not_attached(self) -> None:
        with tempfile.TemporaryDirectory() as st, tempfile.TemporaryDirectory() as empty_dir:
            cfg = build_config(
                requested_mode="live",
                state_dir=st,
                dist_dir=pathlib.Path(empty_dir),
                bin_dir=pathlib.Path(empty_dir),
                proofs_dir=pathlib.Path(empty_dir),
                bench_dir=pathlib.Path(empty_dir),
                audit_pack_dir=pathlib.Path(empty_dir),
            )
            caps = discover_capabilities(cfg, probe=True)
            self.assertEqual(caps["proxy"].state, "NOT_INSTALLED")
            self.assertEqual(caps["qchem"].state, "NOT_INSTALLED")
            self.assertEqual(caps["reflectbench"].state, "NOT_ATTACHED")

    def test_world_writable_and_symlink_attachments_rejected_and_digest_change_caught(self) -> None:
        with tempfile.TemporaryDirectory() as st, tempfile.TemporaryDirectory() as bdir:
            bin_path = pathlib.Path(bdir)
            os.chmod(bin_path, 0o700)

            # 1. Valid local executable for edgessm
            exe = bin_path / "mek-edgessm"
            exe.write_text("#!/bin/sh\necho 'mek-edgessm v1.0'\nexit 0\n", encoding="utf-8")
            os.chmod(exe, 0o700)

            # 2. Hostile symlink for qchem -> must be marked UNTRUSTED/INVALID without hurting edgessm!
            target_file = bin_path / "real_target"
            target_file.write_text("#!/bin/sh\necho hi\n", encoding="utf-8")
            os.chmod(target_file, 0o700)
            (bin_path / "mek-qchem").symlink_to(target_file)

            # 3. World-writable executable for pqc -> must be UNTRUSTED!
            ww = bin_path / "mek-pqc"
            ww.write_text("#!/bin/sh\necho pqc\n", encoding="utf-8")
            os.chmod(ww, 0o777)

            cfg = build_config(requested_mode="live", state_dir=st, bin_dir=bin_path)
            caps = discover_capabilities(cfg, probe=True)
            self.assertEqual(caps["edgessm"].state, "AVAILABLE")
            self.assertEqual(caps["edgessm"].observed_version, "1.0")
            self.assertNotEqual(caps["qchem"].state, "AVAILABLE")
            self.assertEqual(caps["pqc"].state, "UNTRUSTED")

            # Mutating the executable after discovery MUST be rejected before execution
            exe.write_text("#!/bin/sh\necho 'tampered'\nexit 0\n", encoding="utf-8")
            with self.assertRaises(HarnessError) as ctx:
                verify_executable_unchanged(caps["edgessm"])
            self.assertEqual(ctx.exception.code, "SAFETY_REJECTION")

    def test_auto_discovery_requires_explicit_configured_roots(self) -> None:
        from unittest import mock
        from harness.discovery import _approved_sibling_roots
        from harness.proofs import _discover_proof_roots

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
        with (
            mock.patch.dict(os.environ, clean_env, clear=True),
            tempfile.TemporaryDirectory() as st,
            tempfile.TemporaryDirectory() as ws_parent,
        ):
            # Create a synthetic unconfigured sibling directory with a fake binary; auto-discovery MUST ignore it.
            sibling_dir = pathlib.Path(ws_parent) / "unconfigured_sibling_fixture"
            sibling_bin = sibling_dir / "bin"
            sibling_bin.mkdir(parents=True, exist_ok=True)
            fake_exe = sibling_bin / "mek-mcp-proxy"
            fake_exe.write_text("#!/bin/sh\necho 'mek-mcp-proxy v2.1.0'\nexit 0\n", encoding="utf-8")
            os.chmod(fake_exe, 0o700)

            cfg = build_config(requested_mode="auto", state_dir=st)
            roots = _approved_sibling_roots(cfg)
            self.assertEqual(roots, {"dist": [], "bin": [], "proofs": [], "bench": [], "audit": []})
            all_paths = [str(p) for plist in roots.values() for p in plist]
            self.assertEqual(all_paths, [])
            self.assertNotIn("unconfigured_sibling_fixture", " ".join(all_paths))
            self.assertEqual(_discover_proof_roots(cfg), [])

            caps = discover_capabilities(cfg, probe=False)
            for eng in caps.values():
                self.assertNotEqual(eng.state, "AVAILABLE")
                self.assertIsNone(eng.executable_path)


if __name__ == "__main__":
    unittest.main()
