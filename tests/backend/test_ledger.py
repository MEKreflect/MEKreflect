"""Ledger integrity, chain linkage, tampering, truncation, reorder, and independent head tests (Section 10.5)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import json
import pathlib
import tempfile
import unittest

from _common import REPO_ROOT  # noqa: F401
from harness.canonical import canonical_json_bytes
from harness.contracts import generate_id
from harness.ledger import (
    GENESIS_DIGEST,
    append_ledger_entry,
    compute_entry_digest,
    ledger_path,
    run_one_bit_tamper_experiment,
    verify_ledger_bytes,
    verify_ledger_file,
)


class TestLedger(unittest.TestCase):
    def _build_three_entry_ledger(self, td: pathlib.Path) -> tuple[str, list[dict]]:
        lid = generate_id()
        sid = generate_id()
        entries = []
        root = "1" * 64
        for idx in range(3):
            nxt = str(idx + 2) * 64
            e = append_ledger_entry(
                td,
                lid,
                session_id=sid,
                transaction_id=generate_id(),
                event_digest=f"{idx:064x}",
                policy_digest="a" * 64,
                decision="ALLOW" if idx != 1 else "DENY",
                verdict_code="ALLOW_RULE" if idx != 1 else "DENY_PATH",
                execution_status="COMMITTED",
                pre_state_root=root,
                post_state_root=nxt,
            )
            entries.append(e)
            root = nxt
        return lid, entries

    def test_valid_chain_and_one_bit_tamper_experiment(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            st = pathlib.Path(td)
            lid, entries = self._build_three_entry_ledger(st)
            lpath = ledger_path(st, lid)
            ver = verify_ledger_file(lpath)
            self.assertTrue(ver["verified"])
            self.assertEqual(ver["entry_count"], 3)
            self.assertEqual(ver["observed_head"], entries[-1]["entry_digest"])
            self.assertEqual(ver["anchor"], "LOCAL_HEAD")

            # Independent head succeeds on exact head and fails on wrong head
            ver_ind = verify_ledger_file(lpath, expected_head=entries[-1]["entry_digest"])
            self.assertTrue(ver_ind["verified"])
            self.assertEqual(ver_ind["anchor"], "INDEPENDENT_HEAD")

            ver_bad_head = verify_ledger_file(lpath, expected_head="f" * 64)
            self.assertFalse(ver_bad_head["verified"])
            self.assertEqual(ver_bad_head["failure_code"], "EXPECTED_HEAD_MISMATCH")

            # One-bit tamper experiment preserves original byte-identical and rejects mutated copy
            t_rep, t_ev = run_one_bit_tamper_experiment(st, lid)
            self.assertTrue(t_rep["original_verified_before"])
            self.assertTrue(t_rep["original_verified_after"])
            self.assertEqual(t_rep["original_digest_before"], t_rep["original_digest_after"])
            self.assertEqual(t_rep["differing_bits"], 1)
            self.assertFalse(t_rep["modified_verified"])
            self.assertEqual(t_ev["e0"]["status"], "VERIFIED")

    def test_hostile_mutations_reorder_truncate_noncanonical_recompute(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            st = pathlib.Path(td)
            lid, entries = self._build_three_entry_ledger(st)
            raw = ledger_path(st, lid).read_bytes()
            lines = raw[:-1].split(b"\n")

            # Empty file
            self.assertFalse(verify_ledger_bytes(b"")["verified"])
            # Missing terminal newline
            self.assertEqual(verify_ledger_bytes(raw[:-1])["failure_code"], "MISSING_TERMINAL_NEWLINE")
            # Reordered entries
            reordered = b"\n".join([lines[1], lines[0], lines[2]]) + b"\n"
            self.assertFalse(verify_ledger_bytes(reordered)["verified"])
            # Deleted trailing entry caught by retained independent head
            truncated = b"\n".join(lines[:2]) + b"\n"
            self.assertFalse(verify_ledger_bytes(truncated, expected_head=entries[-1]["entry_digest"])["verified"])
            # Noncanonical whitespace formatting rejected
            noncanon = raw.replace(b'":"', b'": "')
            self.assertEqual(verify_ledger_bytes(noncanon)["failure_code"], "NONCANONICAL_ENTRY")
            # Changed policy_digest on entry 2 rejected
            e2 = dict(entries[1])
            e2["policy_digest"] = "b" * 64
            bad_lines = [lines[0], canonical_json_bytes(e2), lines[2]]
            self.assertEqual(verify_ledger_bytes(b"\n".join(bad_lines) + b"\n")["failure_code"], "ENTRY_DIGEST_MISMATCH")
            # Recomputed local chain with mismatching independent head rejected
            e2_recomp = {k: v for k, v in e2.items() if k != "entry_digest"}
            e2["entry_digest"] = compute_entry_digest(e2_recomp)
            e3 = dict(entries[2])
            e3["previous_digest"] = e2["entry_digest"]
            e3_recomp = {k: v for k, v in e3.items() if k != "entry_digest"}
            e3["entry_digest"] = compute_entry_digest(e3_recomp)
            rewritten = b"\n".join([lines[0], canonical_json_bytes(e2), canonical_json_bytes(e3)]) + b"\n"
            self.assertTrue(verify_ledger_bytes(rewritten)["verified"])
            self.assertEqual(
                verify_ledger_bytes(rewritten, expected_head=entries[-1]["entry_digest"])["failure_code"],
                "EXPECTED_HEAD_MISMATCH",
            )

    def test_replay_sidecar_cryptographic_binding_and_tamper_rejection(self) -> None:
        """APP-CRYPTO-06 + P0-05: Tampering .events.jsonl sidecar (event, state, timestamp, policy_digest) MUST fail closed."""
        from harness.canonical import domain_digest
        from harness.errors import HarnessError
        from harness.ledger import ledger_events_path, read_replay_records
        from harness.transactions import compute_committed_state_root

        with tempfile.TemporaryDirectory() as td:
            st = pathlib.Path(td)
            lid = generate_id()
            sid = generate_id()
            ts = "2026-01-01T00:00:00.000000Z"
            pre_root = compute_committed_state_root(
                f"sess_{sid}",
                committed_seq=0,
                committed_units=0,
                calls_used=0,
                denials_used=0,
                lockout_until=None,
            )
            post_root = compute_committed_state_root(
                f"sess_{sid}",
                committed_seq=1,
                committed_units=1,
                calls_used=1,
                denials_used=0,
                lockout_until=None,
            )
            ev = {
                "event_id": generate_id(),
                "session_id": sid,
                "operation": "read",
                "path": "workspace/ok.txt",
                "command": None,
                "tool": None,
                "destination": None,
                "labels": ["workspace"],
                "provenance": "USER",
                "depends_on": [],
            }
            append_ledger_entry(
                st,
                lid,
                session_id=sid,
                transaction_id=generate_id(),
                event_digest=domain_digest("mekreflect.event.v1", ev),
                policy_digest="a" * 64,
                decision="ALLOW",
                verdict_code="ALLOW_RULE",
                execution_status="COMMITTED",
                pre_state_root=pre_root,
                post_state_root=post_root,
                timestamp=ts,
                replay_record={
                    "event": ev,
                    "decision": "ALLOW",
                    "verdict_code": "ALLOW_RULE",
                    "pre_state": {"calls_used": 0, "denials_used": 0, "lockout_until": None},
                    "post_state": {"calls_used": 1, "denials_used": 0, "lockout_until": None},
                    "pre_committed_seq": 0,
                    "post_committed_seq": 1,
                    "pre_committed_units": 0,
                    "post_committed_units": 1,
                    "timestamp": ts,
                },
            )
            recs = read_replay_records(st, lid)
            self.assertEqual(len(recs), 1)
            self.assertEqual(recs[0]["policy_digest"], "a" * 64)

            epath = ledger_events_path(st, lid)
            orig_bytes = epath.read_bytes()

            # 1) Mutate event path in .events.jsonl sidecar without modifying primary ledger
            epath.write_bytes(orig_bytes.replace(b"workspace/ok.txt", b"private/hack.txt"))
            with self.assertRaises(HarnessError) as ctx:
                read_replay_records(st, lid)
            self.assertEqual(ctx.exception.code, "INVALID_ARTIFACT")

            # 2) Mutate pre_state.calls_used without modifying primary ledger (P0-05)
            epath.write_bytes(orig_bytes.replace(b'"calls_used":0', b'"calls_used":9', 1))
            with self.assertRaises(HarnessError) as ctx2:
                read_replay_records(st, lid)
            self.assertEqual(ctx2.exception.code, "INVALID_ARTIFACT")

            # 3) Mutate timestamp without modifying primary ledger (P0-05)
            epath.write_bytes(orig_bytes.replace(b"2026-01-01T00:00:00.000000Z", b"2026-01-02T00:00:00.000000Z"))
            with self.assertRaises(HarnessError) as ctx3:
                read_replay_records(st, lid)
            self.assertEqual(ctx3.exception.code, "INVALID_ARTIFACT")

            # 4) Mutate policy_digest without modifying primary ledger (P0-05)
            epath.write_bytes(orig_bytes.replace(("a" * 64).encode("ascii"), ("b" * 64).encode("ascii")))
            with self.assertRaises(HarnessError) as ctx4:
                read_replay_records(st, lid)
            self.assertEqual(ctx4.exception.code, "INVALID_ARTIFACT")


if __name__ == "__main__":
    unittest.main()
