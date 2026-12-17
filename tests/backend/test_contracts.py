"""Contract validation, strict JSON decoding, canonicalization, and 5-axis evidence tests (Section 10.3)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import unittest

from _common import REPO_ROOT  # noqa: F401
from harness.canonical import canonical_json_bytes, domain_digest, strict_json_loads
from harness.contracts import is_safe_int, normalize_relative_path, require_exact_keys
from harness.errors import HarnessError
from harness.evidence import downgrade_cached, empty_evidence, make_evidence, validate_evidence


class TestContracts(unittest.TestCase):
    def test_duplicate_json_member_rejected_nested(self) -> None:
        with self.assertRaises(HarnessError) as ctx:
            strict_json_loads('{"a": 1, "b": {"x": 1, "x": 2}}')
        self.assertEqual(ctx.exception.code, "DUPLICATE_FIELD")

    def test_non_finite_and_bom_and_float_rejected(self) -> None:
        for bad in (b'{"a": NaN}', b'{"a": Infinity}', b'{"a": -Infinity}', b'\xef\xbb\xbf{"a": 1}', b'{"a": 1.5}'):
            with self.assertRaises(HarnessError):
                strict_json_loads(bad)

    def test_safe_int_rejects_bool_and_overflow(self) -> None:
        self.assertFalse(is_safe_int(True))
        self.assertFalse(is_safe_int(False))
        self.assertTrue(is_safe_int(0))
        self.assertTrue(is_safe_int(2**53 - 1))
        self.assertFalse(is_safe_int(2**53))

    def test_unknown_member_rejected_by_closed_schema(self) -> None:
        with self.assertRaises(HarnessError) as ctx:
            require_exact_keys({"a": 1, "extra": 2}, required=("a",))
        self.assertEqual(ctx.exception.code, "INVALID_FIELD")

    def test_canonical_rejects_floats_and_domain_separates(self) -> None:
        with self.assertRaises(HarnessError):
            canonical_json_bytes({"x": 0.1})
        d1 = domain_digest("mekreflect.domain.a", {"k": 1})
        d2 = domain_digest("mekreflect.domain.b", {"k": 1})
        self.assertNotEqual(d1, d2)

    def test_evidence_schema_forbids_e3_promotion_and_fake_e0(self) -> None:
        ev = empty_evidence()
        validate_evidence(ev)
        self.assertEqual(ev["e3"]["kind"], "NOT_ESTABLISHED")

        # Attempt to promote E3 from local evidence MUST fail with SAFETY_REJECTION
        with self.assertRaises(HarnessError) as ctx:
            make_evidence(e3={"kind": "VERIFIED", "status": "VERIFIED", "witness_digest": "a" * 64})
        self.assertEqual(ctx.exception.code, "SAFETY_REJECTION")

        # Attempt to mark NOT_SIGNED as VERIFIED MUST fail
        with self.assertRaises(HarnessError):
            make_evidence(e0={"kind": "NOT_SIGNED", "status": "VERIFIED"})

        # Attempt to mark E0-MLDSA87 VERIFIED without PINNED_PUBLIC_MATERIAL MUST fail
        with self.assertRaises(HarnessError):
            make_evidence(e0={"kind": "E0-MLDSA87", "status": "VERIFIED", "anchor": "LOCAL_HEAD"})

        # Attempt to set transcript_independent=True in v1 MUST fail
        with self.assertRaises(HarnessError):
            make_evidence(e1={"kind": "E1-LIVE-PROXY", "status": "VERIFIED", "transcript_independent": True})

    def test_cached_downgrade_prevents_fresh_claim(self) -> None:
        ev = make_evidence(
            e2={
                "kind": "E2-PORTABLE",
                "status": "VERIFIED",
                "freshness": "SESSION",
                "run_id": "a" * 32,
                "measurement_digest": "b" * 64,
            }
        )
        cached = downgrade_cached(ev)
        self.assertEqual(cached["e2"]["freshness"], "CACHED")

    def test_relative_path_normalization_rejects_escapes(self) -> None:
        self.assertEqual(normalize_relative_path("workspace/src/app.py"), "workspace/src/app.py")
        for bad in ("/etc/passwd", "../secret", "a/../../b", "a/%2e%2e/b", "a\\b", "~/foo", "a//b", "a\x00b"):
            with self.assertRaises(HarnessError):
                normalize_relative_path(bad)

    def test_evidence_validation_and_meet_semilattice_composition(self) -> None:
        """R5-BUG-01: Reject unanchored/unmapped VERIFIED states and enforce meet-semilattice pipeline composition."""
        from harness.evidence import compose_pipeline_evidence

        with self.assertRaises(HarnessError):
            make_evidence(e1={"kind": "UNMAPPED", "status": "VERIFIED"})
        with self.assertRaises(HarnessError):
            make_evidence(e2_plus={"kind": "NOT_RUN", "status": "VERIFIED"})
        with self.assertRaises(HarnessError):
            make_evidence(e0={"kind": "E0-HASHCHAIN", "status": "VERIFIED", "anchor": "NONE"})

        # Hop 1 FAILED E0 + INCONCLUSIVE/CACHED E2 MUST NOT be masked by Hop 2 VERIFIED/SESSION!
        hop1 = make_evidence(
            e0={"kind": "E0-HASHCHAIN", "status": "FAILED", "artifact_digest": "1" * 64, "verification_digest": "1" * 64, "anchor": "LOCAL_HEAD"},
            e2={"kind": "E2-PORTABLE", "status": "INCONCLUSIVE", "freshness": "CACHED", "run_id": "a" * 32, "measurement_digest": "2" * 64},
        )
        hop2 = make_evidence(
            e0={"kind": "E0-HASHCHAIN", "status": "VERIFIED", "artifact_digest": "3" * 64, "verification_digest": "3" * 64, "anchor": "INDEPENDENT_HEAD"},
            e2={"kind": "E2-NATIVE", "status": "VERIFIED", "freshness": "SESSION", "run_id": "b" * 32, "measurement_digest": "4" * 64},
        )
        comp = compose_pipeline_evidence([hop1, hop2])
        self.assertEqual(comp["e0"]["status"], "FAILED")
        self.assertEqual(comp["e0"]["anchor"], "LOCAL_HEAD")
        self.assertEqual(comp["e2"]["status"], "INCONCLUSIVE")
        self.assertEqual(comp["e2"]["freshness"], "CACHED")
        self.assertEqual(comp["e2"]["kind"], "E2-PORTABLE")
        self.assertEqual(comp["e3"]["status"], "NOT_ESTABLISHED")


if __name__ == "__main__":
    unittest.main()
