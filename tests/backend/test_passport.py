"""Offline zero-JS CSP-locked Passport HTML, JSON, bundle, and escaping tests (Section 10.3 & 7.19)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import pathlib
import tarfile
import tempfile
import unittest

from _common import REPO_ROOT  # noqa: F401
from harness.contracts import generate_id
from harness.evidence import compose_pipeline_evidence, downgrade_cached, make_evidence
from harness.passport import generate_passport, verify_passport_html_file
from pipelines.commitments import (
    build_hop_commitment,
    compute_genesis_commitment,
    compute_hop_impl_digest,
)


class TestPassport(unittest.TestCase):
    def test_html_csp_hash_zero_js_escaping_and_tamper_detection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            st = pathlib.Path(td)
            sid = generate_id()
            run_id = generate_id()
            p_dig = "d" * 64
            hop_ev = make_evidence(
                e0={
                    "kind": "E0-HASHCHAIN",
                    "status": "VERIFIED",
                    "artifact_digest": "a" * 64,
                    "verification_digest": "b" * 64,
                    "anchor": "LOCAL_HEAD",
                }
            )
            genesis = compute_genesis_commitment(
                recipe_digest="1" * 64,
                initial_state_root="2" * 64,
                requested_mode="portable",
                run_id=run_id,
            )
            comm, comm_dig = build_hop_commitment(
                producer_digest=compute_hop_impl_digest("ledger_verify", "PORTABLE"),
                consumer_digest=compute_hop_impl_digest("passport_terminal", "PORTABLE"),
                policy_digest=p_dig,
                input_digest="1" * 64,
                output_digest="c" * 64,
                pre_state_root="2" * 64,
                post_state_root="2" * 64,
                parent_commitment=genesis,
                execution_status="COMMITTED",
                evidence_level=hop_ev,
            )
            hop = {
                "position": 1,
                "operation": "ledger_verify",
                "mode": "PORTABLE",
                "input_type": "ledger_file",
                "output_type": "ledger_verification",
                "commitment": comm,
                "commitment_digest": comm_dig,
            }
            ev = downgrade_cached(compose_pipeline_evidence([hop_ev]))
            # Inject hostile HTML/JS payload into operation string to verify strict escaping!
            run_rec = {
                "run_id": run_id,
                "operation": "<script>alert(1)</script>demo_op",
                "state": "COMMITTED",
                "mode": "PORTABLE",
                "result_digest": "c" * 64,
                "pipeline_manifest_digest": None,
                "hops": [hop],
                "evidence": ev,
            }
            desc, _ = generate_passport(st, session_id=sid, run_record=run_rec, fmt="html", policy_digest=p_dig)
            html_path = st / "passports" / f"{desc['passport_id']}.html"
            html_text = html_path.read_text(encoding="utf-8")

            self.assertNotIn("<script>", html_text)
            self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html_text)
            self.assertIn("script-src 'none'", html_text)
            self.assertIn("NOT_ESTABLISHED", html_text)

            # Standalone verifier succeeds with exact file digest AND exact manifest digest separately (APP-CRYPTO-05)
            ver, vev = verify_passport_html_file(
                html_path,
                expected_artifact_sha256=desc["artifact_digest"],
                expected_manifest_digest=desc["manifest_digest"],
            )
            self.assertTrue(ver["verified"], msg=str(ver["issues"]))
            self.assertEqual(vev["e0"]["anchor"], "INDEPENDENT_HEAD")

            # Passing manifest_digest as expected_artifact_sha256 MUST fail closed (APP-CRYPTO-05)
            ver_conflated, _ = verify_passport_html_file(html_path, expected_artifact_sha256=desc["manifest_digest"])
            self.assertFalse(ver_conflated["verified"])
            self.assertIn("EXPECTED_ARTIFACT_DIGEST_MISMATCH", ver_conflated["issues"])

            # PASS-01: Visible DOM split-brain E3 forgery MUST fail byte-exact manifest parity
            forged_e3 = st / "forged_e3.html"
            forged_e3.write_text(html_text.replace("NOT_ESTABLISHED", "VERIFIED", 1), encoding="utf-8")
            ver_e3, _ = verify_passport_html_file(forged_e3)
            self.assertFalse(ver_e3["verified"])
            self.assertIn("HTML_BODY_MANIFEST_MISMATCH", ver_e3["issues"])

            # PASS-02: Commented CSP meta, relaxed unsafe-inline, extra style, or iframe MUST fail AST inspection
            commented_csp = st / "commented_csp.html"
            commented_csp.write_text(
                html_text.replace('<meta http-equiv="Content-Security-Policy"', '<!--<meta http-equiv="Content-Security-Policy"', 1)
                .replace("form-action 'none'\">", "form-action 'none'\">-->", 1),
                encoding="utf-8",
            )
            self.assertFalse(verify_passport_html_file(commented_csp)[0]["verified"])

            iframe_html = st / "iframe.html"
            iframe_html.write_text(html_text.replace("</body>", '<iframe src="https://evil.invalid"></iframe></body>'), encoding="utf-8")
            self.assertFalse(verify_passport_html_file(iframe_html)[0]["verified"])

            # PASS-03: Placeholder-like operation string MUST NOT double-substitute {{SCOPE_HTML}}
            sub_rec = dict(run_rec)
            sub_rec["operation"] = "hop_{{SCOPE_HTML}}"
            sub_desc, _ = generate_passport(st, session_id=sid, run_record=sub_rec, fmt="html", policy_digest="d" * 64)
            sub_html = (st / "passports" / f"{sub_desc['passport_id']}.html").read_text(encoding="utf-8")
            self.assertIn("hop_{{SCOPE_HTML}}", sub_html)
            self.assertTrue(verify_passport_html_file(st / "passports" / f"{sub_desc['passport_id']}.html")[0]["verified"])

            # Modifying style block breaks CSP style hash verification
            tampered_path = st / "tampered.html"
            tampered_path.write_text(html_text.replace("padding: 24px;", "padding: 25px;"), encoding="utf-8")
            ver_bad, _ = verify_passport_html_file(tampered_path)
            self.assertFalse(ver_bad["verified"])
            self.assertIn("CSP_STYLE_HASH_MISMATCH", ver_bad["issues"])

            # CD-C3: Forged passport with empty hops:[] MUST be rejected fail-closed!
            empty_hops_rec = dict(run_rec)
            empty_hops_rec["hops"] = []
            eh_desc, _ = generate_passport(st, session_id=sid, run_record=empty_hops_rec, fmt="html", policy_digest=p_dig)
            eh_ver, _ = verify_passport_html_file(st / "passports" / f"{eh_desc['passport_id']}.html")
            self.assertFalse(eh_ver["verified"])
            self.assertIn("EMPTY_OR_MISSING_HOPS", eh_ver["issues"])

            # Deterministic bundle has scrubbed members and zero absolute paths
            b_desc, _ = generate_passport(st, session_id=sid, run_record=run_rec, fmt="bundle", policy_digest=p_dig)
            b_path = st / "passports" / f"{b_desc['passport_id']}.tar.gz"
            with tarfile.open(b_path, "r:gz") as tf:
                names = sorted(tf.getnames())
                self.assertEqual(names, ["SHA256SUMS.txt", "manifest.json", "passport.html"])


if __name__ == "__main__":
    unittest.main()
