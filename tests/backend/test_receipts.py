"""Receipt verification, independent pin checks, and portable attestation honesty tests (Section 10.5)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import pathlib
import tempfile
import unittest

from _common import REPO_ROOT  # noqa: F401
from harness.config import build_config
from harness.contracts import generate_id
from harness.discovery import discover_capabilities
from harness.errors import HarnessError
from harness.ledger import append_ledger_entry
from harness.receipts import (
    attest_session_ledger,
    register_public_material_pin,
    verify_stored_receipt,
)


class TestReceipts(unittest.TestCase):
    def test_portable_attestation_never_fabricates_mldsa87(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = build_config(requested_mode="portable", state_dir=td)
            caps = discover_capabilities(cfg)
            sid = generate_id()
            lid = generate_id()
            append_ledger_entry(
                cfg.state_dir,
                lid,
                session_id=sid,
                transaction_id=generate_id(),
                event_digest="1" * 64,
                policy_digest="2" * 64,
                decision="ALLOW",
                verdict_code="ALLOW_RULE",
                execution_status="COMMITTED",
                pre_state_root="3" * 64,
                post_state_root="4" * 64,
            )
            data, ev, mode = attest_session_ledger(
                cfg.state_dir,
                caps,
                session_id=sid,
                ledger_id=lid,
                requested_mode="portable",
            )
            self.assertEqual(mode, "PORTABLE")
            self.assertFalse(data["signature_verified"])
            self.assertEqual(data["native_attestation"], "NOT_INSTALLED")
            self.assertEqual(ev["e0"]["kind"], "E0-HASHCHAIN")
            self.assertEqual(ev["e3"]["kind"], "NOT_ESTABLISHED")

            # Missing public pin MUST fail with NOT_ATTACHED
            with self.assertRaises(HarnessError) as ctx:
                verify_stored_receipt(
                    cfg.state_dir,
                    caps,
                    session_id=sid,
                    receipt_id=data["receipt"]["receipt_id"],
                    public_material_id=generate_id(),
                    expected_artifact_sha256=data["artifact_digest"],
                    requested_mode="portable",
                )
            self.assertEqual(ctx.exception.code, "NOT_ATTACHED")

            # Wrong expected artifact digest with valid pin MUST fail verification
            pin = register_public_material_pin(cfg.state_dir, b"aa" * 32, pin_origin="external_configured")
            res, v_ev, _m = verify_stored_receipt(
                cfg.state_dir,
                caps,
                session_id=sid,
                receipt_id=data["receipt"]["receipt_id"],
                public_material_id=pin["public_material_id"],
                expected_artifact_sha256="f" * 64,
                requested_mode="portable",
            )
            self.assertFalse(res["verified"])
            self.assertFalse(res["artifact_digest_matches"])
            self.assertEqual(res["failure_code"], "ARTIFACT_DIGEST_MISMATCH")
            self.assertEqual(v_ev["e0"]["status"], "FAILED")


if __name__ == "__main__":
    unittest.main()
