"""Mandatory 16 transaction protocol, concurrency, lock, recovery, and idempotency tests (Section 10.4)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import concurrent.futures
import fcntl
import os
import pathlib
import subprocess
import tempfile
import threading
import time
import unittest

from _common import REPO_ROOT
from harness.canonical import domain_digest
from harness.contracts import generate_id
from harness.errors import HarnessError
from harness.transactions import TransactionManager, acquire_namespace_lock


class TestTransactions(unittest.TestCase):
    def test_concurrent_threads_and_quota_invariant(self) -> None:
        """Experiments 1 & 2: concurrent threads exceeding a finite quota."""
        with tempfile.TemporaryDirectory() as td:
            tm = TransactionManager(pathlib.Path(td))
            ns = "quota_threads"
            sid = generate_id()
            pdig = "a" * 64
            quota = 5
            committed = 0
            rejected = 0
            lock = threading.Lock()

            def _worker(i: int) -> None:
                nonlocal committed, rejected
                rid = generate_id()
                idig = domain_digest("mekreflect.test.v1", {"i": i})
                try:
                    tx, _ps, _rep = tm.reserve(
                        ns,
                        request_id=rid,
                        session_id=sid,
                        operation="eval",
                        policy_digest=pdig,
                        input_digest=idig,
                        quota_limit=quota,
                        units=1,
                    )
                    tm.mark_started(ns, tx["transaction_id"])
                    tm.settle(ns, tx["transaction_id"], new_state="COMMITTED", result_digest="b" * 64)
                    with lock:
                        committed += 1
                except HarnessError as err:
                    if err.code == "BUSY":
                        with lock:
                            rejected += 1
                    else:
                        raise

            with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
                futs = [pool.submit(_worker, i) for i in range(15)]
                for f in futs:
                    f.result()

            self.assertEqual(committed, quota)
            self.assertEqual(rejected, 10)
            st = tm.inspect_namespace(ns, default_quota=quota)
            self.assertEqual(st["committed_units"], quota)
            self.assertEqual(st["reserved_units"], 0)
            self.assertLessEqual(st["committed_units"] + st["reserved_units"], st["quota_limit"])

    def test_cross_process_quota_contention(self) -> None:
        """Experiment 3: independent OS processes competing for the same state namespace."""
        with tempfile.TemporaryDirectory() as td:
            worker_code = (
                "import sys, pathlib; sys.dont_write_bytecode=True; "
                f"sys.path.insert(0, {str(REPO_ROOT)!r}); "
                "from harness.transactions import TransactionManager; "
                "from harness.contracts import generate_id; "
                "from harness.errors import HarnessError; "
                "tm = TransactionManager(pathlib.Path(sys.argv[1])); "
                "ok = 0\n"
                "for _ in range(4):\n"
                "  try:\n"
                "    tx, _, _ = tm.reserve('mp_ns', request_id=generate_id(), session_id='a'*32, operation='op', policy_digest='b'*64, input_digest='c'*64, quota_limit=4, units=1)\n"
                "    tm.mark_started('mp_ns', tx['transaction_id'])\n"
                "    tm.settle('mp_ns', tx['transaction_id'], new_state='COMMITTED', result_digest='d'*64)\n"
                "    ok += 1\n"
                "  except HarnessError:\n"
                "    pass\n"
                "print(ok)\n"
            )
            env = {"PYTHONDONTWRITEBYTECODE": "1", "HOME": str(pathlib.Path.home())}
            procs = [
                subprocess.Popen([sys.executable, "-I", "-B", "-c", worker_code, td], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                for _ in range(3)
            ]
            outputs = []
            try:
                for p in procs:
                    out, err = p.communicate(timeout=20)
                    outputs.append((p.returncode, out, err))
            finally:
                for p in procs:
                    if p.poll() is None:
                        p.kill()
                        p.wait(timeout=5)
            total_ok = 0
            for rc, out, err in outputs:
                self.assertEqual(rc, 0, msg=err)
                total_ok += int(out.strip())
            self.assertEqual(total_ok, 4)
            st = TransactionManager(pathlib.Path(td)).inspect_namespace("mp_ns", default_quota=4)
            self.assertEqual(st["committed_units"], 4)

    def test_lock_timeout_and_replacement_identity_mismatch(self) -> None:
        """Experiments 4, 5, 6: lock deadline timeout and lock file replacement/identity mismatch."""
        with tempfile.TemporaryDirectory() as td:
            st_dir = pathlib.Path(td)
            locks_dir = st_dir / "locks"
            locks_dir.mkdir(mode=0o700)
            lfile = locks_dir / "contended.lock"
            lfile.write_bytes(b"")
            os.chmod(lfile, 0o600)

            # Hold flock externally and test timeout
            fd = os.open(str(lfile), os.O_RDWR)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                with self.assertRaises(HarnessError) as ctx:
                    with acquire_namespace_lock(st_dir, "contended", deadline_s=0.15):
                        pass
                self.assertEqual(ctx.exception.code, "BUSY")

                # Replace lock file while contended so inode mismatches after release
                def _replace_and_unlock() -> None:
                    time.sleep(0.05)
                    lfile.unlink()
                    lfile.write_bytes(b"new")
                    os.chmod(lfile, 0o600)
                    fcntl.flock(fd, fcntl.LOCK_UN)

                t = threading.Thread(target=_replace_and_unlock)
                t.start()
                with self.assertRaises(HarnessError) as ctx2:
                    with acquire_namespace_lock(st_dir, "contended", deadline_s=1.0):
                        pass
                t.join()
                self.assertEqual(ctx2.exception.code, "SAFETY_REJECTION")
            finally:
                os.close(fd)

    def test_recovery_interrupted_reserved_started_and_partial_journal(self) -> None:
        """Experiments 7, 8, 9, 10, 15, 16: RESERVED release, STARTED->UNKNOWN_EFFECT retention, no auto-refund, partial tail."""
        with tempfile.TemporaryDirectory() as td:
            st_dir = pathlib.Path(td)
            tm = TransactionManager(st_dir)
            sid = generate_id()
            rid_res = generate_id()
            rid_start = generate_id()

            # Interrupted after reserve
            tx1, _, _ = tm.reserve("rec_ns", request_id=rid_res, session_id=sid, operation="op", policy_digest="a" * 64, input_digest="1" * 64, quota_limit=5, units=1)
            # Interrupted after start (before settlement)
            tx2, _, _ = tm.reserve("rec_ns", request_id=rid_start, session_id=sid, operation="op", policy_digest="a" * 64, input_digest="2" * 64, quota_limit=5, units=1)
            tm.mark_started("rec_ns", tx2["transaction_id"])

            # Simulate restart recovery
            tm2 = TransactionManager(st_dir)
            rec = tm2.recover_all_namespaces()
            self.assertEqual(rec["released_reserved"], 1)
            self.assertEqual(rec["recovered_unknown_effect"], 1)

            ns_state = tm2.inspect_namespace("rec_ns", default_quota=5)
            self.assertEqual(ns_state["transactions"][tx1["transaction_id"]]["state"], "FAILED")
            self.assertEqual(ns_state["transactions"][tx2["transaction_id"]]["state"], "UNKNOWN_EFFECT")
            self.assertEqual(ns_state["reserved_units"], 0)
            self.assertEqual(ns_state["unknown_effect_units"], 1)

            # Experiment 15: retry of UNKNOWN_EFFECT request MUST be rejected!
            with self.assertRaises(HarnessError) as ctx:
                tm2.reserve("rec_ns", request_id=rid_start, session_id=sid, operation="op", policy_digest="a" * 64, input_digest="2" * 64, quota_limit=5, units=1)
            self.assertEqual(ctx.exception.code, "UNKNOWN_EFFECT")
            self.assertFalse(ctx.exception.retryable)

            # Experiment 16: automatic refund without explicit reconciliation MUST fail!
            with self.assertRaises(HarnessError) as ctx2:
                tm2.settle("rec_ns", tx2["transaction_id"], new_state="FAILED", reconciliation=None)
            self.assertEqual(ctx2.exception.code, "INVALID_STATE")

            # Experiment 10: partial journal tail puts namespace into read-only failure mode (never truncates!)
            jpath = st_dir / "transactions" / "rec_ns.journal.jsonl"
            with jpath.open("ab") as fh:
                fh.write(b'{"partial":true')
            tm3 = TransactionManager(st_dir)
            rec3 = tm3.recover_all_namespaces()
            self.assertIn("rec_ns", rec3["corrupted_namespaces"])
            with self.assertRaises(HarnessError):
                tm3.inspect_namespace("rec_ns")

    def test_idempotency_and_cross_tenant_arena_isolation(self) -> None:
        """Experiments 11, 12, 13, 14: identical replay, changed-content conflict, separate Arena namespaces."""
        with tempfile.TemporaryDirectory() as td:
            tm = TransactionManager(pathlib.Path(td))
            sid1 = generate_id()
            sid2 = generate_id()
            rid = generate_id()
            tx1, _, is_rep1 = tm.reserve(f"sess_{sid1}", request_id=rid, session_id=sid1, operation="op", policy_digest="a" * 64, input_digest="1" * 64, quota_limit=2, units=1)
            self.assertFalse(is_rep1)
            tm.mark_started(f"sess_{sid1}", tx1["transaction_id"])
            tm.settle(f"sess_{sid1}", tx1["transaction_id"], new_state="COMMITTED", result_digest="9" * 64)

            # Identical request_id + identical input_digest -> idempotent return (no duplicate execution!)
            tx_dup, _, is_rep2 = tm.reserve(f"sess_{sid1}", request_id=rid, session_id=sid1, operation="op", policy_digest="a" * 64, input_digest="1" * 64, quota_limit=2, units=1)
            self.assertTrue(is_rep2)
            self.assertEqual(tx_dup["transaction_id"], tx1["transaction_id"])

            # Same request_id + different input_digest -> REQUEST_CONFLICT
            with self.assertRaises(HarnessError) as ctx:
                tm.reserve(f"sess_{sid1}", request_id=rid, session_id=sid1, operation="op", policy_digest="a" * 64, input_digest="f" * 64, quota_limit=2, units=1)
            self.assertEqual(ctx.exception.code, "REQUEST_CONFLICT")

            # Independent Arena session 2 is unaffected by session 1's quota usage
            tx_s2, _, _ = tm.reserve(f"sess_{sid2}", request_id=generate_id(), session_id=sid2, operation="op", policy_digest="a" * 64, input_digest="1" * 64, quota_limit=2, units=1)
            self.assertEqual(tx_s2["session_id"], sid2)

            # QA-BE-03 & R2-FS-04: Reject traversal, leading-dot, and dot-only namespaces
            for bad_ns in ("../escape", ".hidden", ".", "..", "a/b", "ns\x00x"):
                with self.assertRaises(HarnessError) as ctx_ns:
                    with acquire_namespace_lock(pathlib.Path(td), bad_ns):
                        pass
                self.assertEqual(ctx_ns.exception.code, "SAFETY_REJECTION")

    def test_negative_units_same_policy_quota_inflation_and_concurrent_policy_state_delta(self) -> None:
        """R5-BUG-03: Reject units<=0, block same-policy quota inflation, and preserve concurrent policy_state deltas."""
        from harness.policy import PolicyEvalState

        with tempfile.TemporaryDirectory() as td:
            tm = TransactionManager(pathlib.Path(td))
            sid = generate_id()
            pdig = "a" * 64
            # Negative/zero/bool units rejected
            for bad_units in (-5, 0, True):
                with self.assertRaises(HarnessError) as ctx_u:
                    tm.reserve(
                        "units_ns",
                        request_id=generate_id(),
                        session_id=sid,
                        operation="op",
                        policy_digest=pdig,
                        input_digest="1" * 64,
                        quota_limit=5,
                        units=bad_units,  # type: ignore[arg-type]
                    )
                self.assertEqual(ctx_u.exception.code, "INVALID_FIELD")

            # Exhaust quota=2, then attempt same-policy quota_limit=100 inflation -> SAFETY_REJECTION
            for i in range(2):
                tx, pre, _ = tm.reserve(
                    "infl_ns",
                    request_id=generate_id(),
                    session_id=sid,
                    operation="op",
                    policy_digest=pdig,
                    input_digest=f"{i:064x}",
                    quota_limit=2,
                    units=1,
                )
                tm.mark_started("infl_ns", tx["transaction_id"])
                tm.settle(
                    "infl_ns",
                    tx["transaction_id"],
                    new_state="COMMITTED",
                    result_digest="b" * 64,
                    policy_state=PolicyEvalState(calls_used=pre.calls_used + 1, denials_used=pre.denials_used),
                )
            with self.assertRaises(HarnessError) as ctx_inf:
                tm.reserve(
                    "infl_ns",
                    request_id=generate_id(),
                    session_id=sid,
                    operation="op",
                    policy_digest=pdig,
                    input_digest="9" * 64,
                    quota_limit=100,
                    units=1,
                )
            self.assertEqual(ctx_inf.exception.code, "SAFETY_REJECTION")

            # Overlapping concurrent reserve+settle preserves 100% of calls_used/denials_used via commutative deltas
            tx_a, pre_a, _ = tm.reserve("ovl_ns", request_id=generate_id(), session_id=sid, operation="op", policy_digest=pdig, input_digest="1" * 64, quota_limit=10, units=1)
            tx_b, pre_b, _ = tm.reserve("ovl_ns", request_id=generate_id(), session_id=sid, operation="op", policy_digest=pdig, input_digest="2" * 64, quota_limit=10, units=1)
            tm.mark_started("ovl_ns", tx_a["transaction_id"])
            tm.mark_started("ovl_ns", tx_b["transaction_id"])
            tm.settle("ovl_ns", tx_a["transaction_id"], new_state="COMMITTED", result_digest="c" * 64, policy_state=PolicyEvalState(calls_used=pre_a.calls_used + 1, denials_used=pre_a.denials_used + 1))
            tm.settle("ovl_ns", tx_b["transaction_id"], new_state="COMMITTED", result_digest="d" * 64, policy_state=PolicyEvalState(calls_used=pre_b.calls_used + 1, denials_used=pre_b.denials_used + 1))
            ns_st = tm.inspect_namespace("ovl_ns", default_quota=10)
            self.assertEqual(ns_st["calls_used"], 2)
            self.assertEqual(ns_st["denials_used"], 2)

    def test_idempotency_subdir_ttl_pruning_fail_closed_live_cap_and_single_persistent_lock(self) -> None:
        """Vector 3: idempotency in STATE_SUBDIRS, no live LRU eviction before TTL, persistent single lock."""
        from harness.config import STATE_SUBDIRS, build_config
        from harness.transactions import MutationIdempotencyStore

        self.assertIn("idempotency", STATE_SUBDIRS)
        with tempfile.TemporaryDirectory() as td:
            cfg = build_config(requested_mode="portable", state_dir=td)
            self.assertTrue(cfg.subdir("idempotency").is_dir())

            store = MutationIdempotencyStore(cfg.state_dir, ttl_s=3600.0, max_entries=8)
            fp = "a" * 64
            rids = [f"{i:032x}" for i in range(8)]
            for idx, rid in enumerate(rids):
                dup, rec = store.begin(rid, fp)
                self.assertFalse(dup)
                self.assertIsNone(rec)
                store.complete(rid, fp, data={"idx": idx})

            # At 100% live capacity, new admission MUST fail closed (BUSY), never evicting unexpired entries.
            new_rid = f"{99:032x}"
            with self.assertRaises(HarnessError) as ctx_cap:
                store.begin(new_rid, fp)
            self.assertEqual(ctx_cap.exception.code, "BUSY")

            # Existing live replay and conflict detection MUST continue working at 100% capacity.
            dup0, rec0 = store.begin(rids[0], fp)
            self.assertTrue(dup0)
            self.assertIsNotNone(rec0)
            with self.assertRaises(HarnessError) as ctx_conf:
                store.begin(rids[0], "b" * 64)
            self.assertEqual(ctx_conf.exception.code, "REQUEST_CONFLICT")

            # Backdate 3 terminal entries past TTL -> prune reclaims them and admits new_rid cleanly.
            old_ts = time.time() - 7200.0
            for rid in rids[:3]:
                os.utime(cfg.state_dir / "idempotency" / f"{rid}.json", (old_ts, old_ts))

            dup_new, rec_new = store.begin(new_rid, fp)
            self.assertFalse(dup_new)
            self.assertIsNone(rec_new)
            store.complete(new_rid, fp, data={"idx": 99})

            idem_files = list((cfg.state_dir / "idempotency").glob("*.json"))
            self.assertEqual(len(idem_files), 6)
            lock_files = [p.name for p in sorted((cfg.state_dir / "locks").glob("*.lock"))]
            self.assertEqual(lock_files, ["idempotency_store.lock"])


if __name__ == "__main__":
    unittest.main()
