"""Typed proof-carrying pipeline commitment, parent binding, and substitution detection tests (Section 10.5)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import copy
import pathlib
import tempfile
import unittest

from _common import REPO_ROOT  # noqa: F401
from harness.canonical import strict_json_loads
from harness.config import build_config
from harness.contracts import generate_id
from harness.discovery import discover_capabilities
from harness.errors import HarnessError
from harness.policy import load_default_policy, policy_digest
from pipelines.commitments import build_hop_commitment, verify_pipeline_manifest
from pipelines.recipes import get_recipe, load_recipes
from pipelines.runner import run_pipeline


class TestPipelines(unittest.TestCase):
    def test_all_three_recipes_execute_and_verify_then_detect_mutations(self) -> None:
        recipes = load_recipes()
        self.assertEqual([r["recipe_id"] for r in recipes], ["policy-passport", "risk-review", "assurance-review"])

        with tempfile.TemporaryDirectory() as td:
            cfg = build_config(requested_mode="portable", state_dir=td)
            caps = discover_capabilities(cfg)
            pol = load_default_policy()
            pdig = policy_digest(pol)

            for rec_meta in recipes:
                sid = generate_id()
                lid = generate_id()
                run_id = generate_id()
                sess = {
                    "session_id": sid,
                    "ledger_id": lid,
                    "state_root": "1" * 64,
                }
                events = []
                run_rec, ev = run_pipeline(
                    config=cfg,
                    capabilities=caps,
                    session=sess,
                    policy=pol,
                    recipe_id=rec_meta["recipe_id"],
                    expected_recipe_digest=rec_meta["recipe_digest"],
                    requested_mode="portable",
                    expected_policy_digest=pdig,
                    run_id=run_id,
                    on_event=lambda name, payload: events.append((name, payload)),
                )
                self.assertEqual(run_rec["state"], "COMMITTED")
                self.assertEqual(events[0][0], "open")
                self.assertEqual(events[-1][0], "complete")
                self.assertEqual(ev["e3"]["kind"], "NOT_ESTABLISHED")

                # Load saved manifest artifact and independently verify
                art_id = run_rec["artifact_ids"][0]
                manifest_path = pathlib.Path(td) / "artifacts" / f"{art_id}.pipeline.json"
                manifest = strict_json_loads(manifest_path.read_bytes())
                ver = verify_pipeline_manifest(manifest, expected_manifest_digest=run_rec["pipeline_manifest_digest"])
                self.assertTrue(ver["verified"], msg=str(ver["issues"]))

                # Negative 1: Hop input substitution MUST be detected
                sub = copy.deepcopy(manifest)
                sub["hops"][1]["commitment"]["input_digest"] = "f" * 64
                self.assertFalse(verify_pipeline_manifest(sub)["verified"])

                # Negative 2: Reordered hops MUST be detected
                reord = copy.deepcopy(manifest)
                reord["hops"][0], reord["hops"][1] = reord["hops"][1], reord["hops"][0]
                self.assertFalse(verify_pipeline_manifest(reord)["verified"])

                # Negative 3: Producer/consumer digest mismatch MUST be detected
                pc = copy.deepcopy(manifest)
                pc["hops"][0]["commitment"]["consumer_digest"] = "e" * 64
                self.assertFalse(verify_pipeline_manifest(pc)["verified"])

                # Negative 4: Changed manifest after attestation MUST be detected
                tampered_m = copy.deepcopy(manifest)
                tampered_m["resolved_mode"] = "LIVE"
                self.assertFalse(verify_pipeline_manifest(tampered_m)["verified"])

                # Negative 5 (APP-CRYPTO-02): Re-hashed forged manifest with FAILED hop, broken state root, or forged E3 MUST fail
                from harness.canonical import domain_digest
                from pipelines.commitments import HOP_COMMITMENT_DOMAIN, PIPELINE_MANIFEST_DOMAIN

                forged_fail = copy.deepcopy(manifest)
                forged_fail["hops"][1]["commitment"]["execution_status"] = "FAILED"
                new_h2 = domain_digest(HOP_COMMITMENT_DOMAIN, forged_fail["hops"][1]["commitment"])
                forged_fail["hops"][1]["commitment_digest"] = new_h2
                for k_idx in range(2, len(forged_fail["hops"])):
                    forged_fail["hops"][k_idx]["commitment"]["parent_commitment"] = forged_fail["hops"][k_idx - 1]["commitment_digest"]
                    forged_fail["hops"][k_idx]["commitment_digest"] = domain_digest(
                        HOP_COMMITMENT_DOMAIN, forged_fail["hops"][k_idx]["commitment"]
                    )
                fbody = {k: v for k, v in forged_fail.items() if k != "manifest_digest"}
                forged_fail["manifest_digest"] = domain_digest(PIPELINE_MANIFEST_DOMAIN, fbody)
                fver = verify_pipeline_manifest(
                    forged_fail,
                    expected_head=forged_fail["hops"][-1]["commitment_digest"],
                )
                self.assertFalse(fver["verified"])
                self.assertIn("HOP_2_NOT_COMMITTED", fver["issues"])

                # Negative 6 (APP-CRYPTO-02): Broken final_state_root even with recomputed manifest_digest MUST fail
                forged_sr = copy.deepcopy(manifest)
                forged_sr["final_state_root"] = "9" * 64
                sr_body = {k: v for k, v in forged_sr.items() if k != "manifest_digest"}
                forged_sr["manifest_digest"] = domain_digest(PIPELINE_MANIFEST_DOMAIN, sr_body)
                sr_ver = verify_pipeline_manifest(forged_sr)
                self.assertFalse(sr_ver["verified"])
                self.assertIn("FINAL_STATE_ROOT_MISMATCH", sr_ver["issues"])

    def test_all_zero_placeholder_forbidden_in_hop_commitment(self) -> None:
        from harness.evidence import empty_evidence

        with self.assertRaises(HarnessError) as ctx:
            build_hop_commitment(
                producer_digest="1" * 64,
                consumer_digest="2" * 64,
                policy_digest="0" * 64,
                input_digest="3" * 64,
                output_digest="4" * 64,
                pre_state_root="5" * 64,
                post_state_root="6" * 64,
                parent_commitment="7" * 64,
                execution_status="COMMITTED",
                evidence_level=empty_evidence(),
            )
        self.assertEqual(ctx.exception.code, "SAFETY_REJECTION")


if __name__ == "__main__":
    unittest.main()
