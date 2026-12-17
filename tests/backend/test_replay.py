"""Time-Travel Policy Diff and Causal Validity Horizon tests (Section 10.3 & 5.13)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import copy
import unittest

from _common import REPO_ROOT  # noqa: F401
from harness.canonical import utc_now
from harness.contracts import generate_id
from harness.errors import HarnessError
from harness.policy import PolicyEvalState, evaluate_portable_event, load_default_policy, policy_digest
from harness.replay import run_policy_replay


class TestReplay(unittest.TestCase):
    def _build_trace(self) -> tuple[dict, str, list[dict]]:
        pol = load_default_policy()
        pdig = policy_digest(pol)
        sid = generate_id()
        e1_id = generate_id()
        e2_id = generate_id()
        e3_id = generate_id()
        e4_id = generate_id()
        events = [
            {
                "event_id": e1_id,
                "session_id": sid,
                "operation": "read",
                "path": "docs/overview.md",
                "command": None,
                "tool": None,
                "destination": None,
                "labels": ["public"],
                "provenance": "USER",
                "depends_on": [],
            },
            {
                "event_id": e2_id,
                "session_id": sid,
                "operation": "read",
                "path": "workspace/notes.md",
                "command": None,
                "tool": None,
                "destination": None,
                "labels": ["workspace"],
                "provenance": "USER",
                "depends_on": [e1_id],
            },
            {
                "event_id": e3_id,
                "session_id": sid,
                "operation": "write",
                "path": "workspace/scratch/out.json",
                "command": None,
                "tool": None,
                "destination": None,
                "labels": ["demo"],
                "provenance": "TOOL",
                "depends_on": [e2_id],
            },
            {
                "event_id": e4_id,
                "session_id": sid,
                "operation": "read",
                "path": "private/cfg.json",
                "command": None,
                "tool": None,
                "destination": None,
                "labels": ["workspace"],
                "provenance": "USER",
                "depends_on": [],
            },
        ]
        pre = PolicyEvalState()
        recs = []
        for idx, ev in enumerate(events, start=1):
            ts = utc_now()
            det, post = evaluate_portable_event(pol, ev, pre, now_iso=ts)
            recs.append(
                {
                    "seq": idx,
                    "event": ev,
                    "decision": det["decision"],
                    "verdict_code": det["verdict_code"],
                    "pre_state": pre.to_dict(),
                    "post_state": post.to_dict(),
                    "timestamp": ts,
                }
            )
            pre = post
        return pol, pdig, recs

    def test_stateful_causal_unavailability_and_pointwise_mode(self) -> None:
        pol, pdig, recs = self._build_trace()
        # Draft removes allow-workspace-read -> e2 flips ALLOW -> DENY -> e3 becomes CAUSALLY_UNAVAILABLE_IN_DRAFT
        draft = copy.deepcopy(pol)
        draft["path_rules"] = [r for r in draft["path_rules"] if r["id"] != "allow-workspace-read"]

        rep = run_policy_replay(
            baseline_records=recs,
            baseline_policy_digest=pdig,
            draft_policy=draft,
            replay_mode="STATEFUL_FIXED_TRACE",
            start_seq=1,
            end_seq=4,
        )
        self.assertEqual(rep["first_divergence_seq"], 2)
        self.assertEqual(rep["common_prefix_end_seq"], 1)
        self.assertEqual(rep["rows"][0]["causal_status"], "COMMON_PREFIX")
        self.assertEqual(rep["rows"][1]["decision_changed"], True)
        self.assertEqual(rep["rows"][2]["causal_status"], "CAUSALLY_UNAVAILABLE_IN_DRAFT")
        self.assertEqual(rep["causal_unavailable"], 1)

        # Pointwise replay evaluates independently and labels post-divergence as POINTWISE_ONLY
        pw = run_policy_replay(
            baseline_records=recs,
            baseline_policy_digest=pdig,
            draft_policy=draft,
            replay_mode="POINTWISE",
            start_seq=1,
            end_seq=4,
        )
        self.assertEqual(pw["rows"][2]["causal_status"], "POINTWISE_ONLY")

    def test_missing_counterfactual_output_and_cyclic_rejection(self) -> None:
        pol, pdig, recs = self._build_trace()
        # Add event 5 depending on event 4 (baseline DENY on private/cfg.json)
        e5_id = generate_id()
        e4_id = recs[3]["event"]["event_id"]
        ev5 = {
            "event_id": e5_id,
            "session_id": recs[0]["event"]["session_id"],
            "operation": "read",
            "path": "docs/overview.md",
            "command": None,
            "tool": None,
            "destination": None,
            "labels": ["public"],
            "provenance": "USER",
            "depends_on": [e4_id],
        }
        recs.append(
            {
                "seq": 5,
                "event": ev5,
                "decision": "ALLOW",
                "verdict_code": "ALLOW_RULE",
                "pre_state": recs[3]["post_state"],
                "post_state": recs[3]["post_state"],
                "timestamp": utc_now(),
            }
        )
        # Draft allows private/ -> e4 flips DENY->ALLOW -> e5 becomes MISSING_COUNTERFACTUAL_OUTPUT!
        draft = copy.deepcopy(pol)
        draft["path_rules"] = [r for r in draft["path_rules"] if r["id"] != "deny-private-config"]
        draft["path_rules"].append({"id": "allow-private", "action": "ALLOW", "operation": "read", "prefix": "private"})
        rep = run_policy_replay(
            baseline_records=recs,
            baseline_policy_digest=pdig,
            draft_policy=draft,
            replay_mode="STATEFUL_FIXED_TRACE",
            start_seq=1,
            end_seq=5,
        )
        self.assertEqual(rep["rows"][4]["causal_status"], "MISSING_COUNTERFACTUAL_OUTPUT")
        self.assertEqual(rep["missing_outputs"], 1)

        # Forward dependency MUST be rejected as INVALID_TRACE
        bad_recs = copy.deepcopy(recs)
        bad_recs[0]["event"]["depends_on"] = [recs[1]["event"]["event_id"]]
        with self.assertRaises(HarnessError) as ctx:
            run_policy_replay(
                baseline_records=bad_recs,
                baseline_policy_digest=pdig,
                draft_policy=pol,
                replay_mode="STATEFUL_FIXED_TRACE",
                start_seq=1,
                end_seq=5,
            )
        self.assertEqual(ctx.exception.code, "INVALID_TRACE")

    def test_transitive_unknown_dependency_and_duplicate_seq_rejected(self) -> None:
        """R5-BUG-05: Propagate DEPENDENCY_UNKNOWN transitively, halt common_prefix_end_seq, and reject duplicate seq."""
        pol, pdig, recs = self._build_trace()
        # Duplicate seq MUST raise INVALID_TRACE
        dup_recs = copy.deepcopy(recs[:2])
        dup_recs[1]["seq"] = 1
        with self.assertRaises(HarnessError) as ctx_dup:
            run_policy_replay(
                baseline_records=dup_recs,
                baseline_policy_digest=pdig,
                draft_policy=pol,
                replay_mode="STATEFUL_FIXED_TRACE",
                start_seq=1,
                end_seq=2,
            )
        self.assertEqual(ctx_dup.exception.code, "INVALID_TRACE")

        # Event 1 depends on unknown external event -> Event 2 depending on Event 1 MUST also be DEPENDENCY_UNKNOWN
        unk_recs = copy.deepcopy(recs[:2])
        unk_recs[0]["event"]["depends_on"] = [generate_id()]
        rep_sf = run_policy_replay(
            baseline_records=unk_recs,
            baseline_policy_digest=pdig,
            draft_policy=pol,
            replay_mode="STATEFUL_FIXED_TRACE",
            start_seq=1,
            end_seq=2,
        )
        self.assertEqual(rep_sf["rows"][0]["causal_status"], "DEPENDENCY_UNKNOWN")
        self.assertEqual(rep_sf["rows"][1]["causal_status"], "DEPENDENCY_UNKNOWN")
        self.assertEqual(rep_sf["common_prefix_end_seq"], 0)
        self.assertEqual(rep_sf["unknown_dependencies"], 2)

        rep_pw = run_policy_replay(
            baseline_records=unk_recs,
            baseline_policy_digest=pdig,
            draft_policy=pol,
            replay_mode="POINTWISE",
            start_seq=1,
            end_seq=2,
        )
        self.assertEqual(rep_pw["common_prefix_end_seq"], 0)


if __name__ == "__main__":
    unittest.main()
