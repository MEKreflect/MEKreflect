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

    def test_auto_discovery_has_zero_personal_or_internal_paths(self) -> None:
        from unittest import mock
        from harness.discovery import _approved_sibling_roots
        from harness.proofs import _discover_proof_roots

        forbidden_tokens = (
            "MEKreflect-Dist-CustomerReady",
            "01_SOLE_PRODUCT_BINARY_SKUS",
            "MEKreflect-Products",
            "teamwork_projects",
            "zone2_builds",
            "formal_papers",
            "mekreflect_formal_proofs_stage",
            "mekreflect_iacr_eprint_paper",
            "reflect_bench_v110_stage",
            "mek_edgessm_v1",
            "mek_audit_pack",
        )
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
        with mock.patch.dict(os.environ, clean_env, clear=True), tempfile.TemporaryDirectory() as st:
            cfg = build_config(requested_mode="auto", state_dir=st)
            roots = _approved_sibling_roots(cfg)
            all_paths = [str(p) for plist in roots.values() for p in plist]
            for path_str in all_paths:
                for tok in forbidden_tokens:
                    self.assertNotIn(tok, path_str, msg=f"Forbidden internal path token {tok!r} in {path_str}")
            self.assertEqual(roots["proofs"], [])
            self.assertEqual(_discover_proof_roots(cfg), [])


if __name__ == "__main__":
    unittest.main()
