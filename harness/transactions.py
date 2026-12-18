"""Atomic transaction protocol, quota locking, idempotency, and crash recovery (Section 5.8)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import fcntl
import os
import pathlib
import stat
import threading
import time
import weakref
from contextlib import contextmanager
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple

from harness.canonical import canonical_json_bytes, domain_digest, strict_json_loads, utc_now
from harness.contracts import generate_id, require_digest, require_id, require_int
from harness.errors import HarnessError
from harness.filesystem import append_durable_line, atomic_write_private, ensure_private_dir, read_jailed_bytes
from harness.policy import PolicyEvalState, merge_lockout_until


TX_SCHEMA = "mekreflect.transaction.v1"
JOURNAL_DOMAIN = "mekreflect.journal.entry.v1"
GENESIS_DIGEST = "0" * 64
DEFAULT_LOCK_DEADLINE_S = 2.0

LEGAL_TRANSITIONS = {
    ("NOT_STARTED", "RESERVED"),
    ("NOT_STARTED", "FAILED"),
    ("RESERVED", "STARTED"),
    ("RESERVED", "FAILED"),
    ("STARTED", "COMMITTED"),
    ("STARTED", "FAILED"),
    ("STARTED", "UNKNOWN_EFFECT"),
    ("UNKNOWN_EFFECT", "COMMITTED"),
    ("UNKNOWN_EFFECT", "FAILED"),
}

class _WeakNamespaceLock:
    """Weak-referenceable wrapper around threading.Lock so idle namespaces are GC'd (SEC4-R2-03)."""

    __slots__ = ("lock", "__weakref__")

    def __init__(self) -> None:
        self.lock = threading.Lock()


_PROCESS_LOCKS_GUARD = threading.Lock()
_INPROC_LOCKS: "weakref.WeakValueDictionary[str, _WeakNamespaceLock]" = weakref.WeakValueDictionary()


def _inproc_lock(namespace: str) -> _WeakNamespaceLock:
    with _PROCESS_LOCKS_GUARD:
        lk = _INPROC_LOCKS.get(namespace)
        if lk is None:
            lk = _WeakNamespaceLock()
            _INPROC_LOCKS[namespace] = lk
        return lk


def compute_state_root(ns_state: Dict[str, Any]) -> str:
    return domain_digest("mekreflect.namespace.state.v1", ns_state)


def compute_committed_state_root(
    namespace: str,
    *,
    committed_seq: int,
    committed_units: int,
    calls_used: int,
    denials_used: int,
    lockout_until: Optional[str],
) -> str:
    """Authoritative committed state root continuous across quota_config and FAILED transactions (P0-01)."""
    return compute_state_root(
        {
            "namespace": namespace,
            "committed_seq": int(committed_seq),
            "committed_units": int(committed_units),
            "calls_used": int(calls_used),
            "denials_used": int(denials_used),
            "lockout_until": lockout_until,
        }
    )


def _open_and_validate_lock_fd(locks_dir: pathlib.Path, lock_name: str) -> Tuple[int, int, os.stat_result]:
    """Open lock file via dir_fd + O_NOFOLLOW and validate S_ISREG/UID/nlink/dev BEFORE any fchmod (P1-05)."""
    dir_fd = os.open(
        str(locks_dir),
        os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0),
    )
    lock_fd = -1
    try:
        open_flags = (
            os.O_RDWR
            | os.O_CREAT
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NONBLOCK", 0)
        )
        for _attempt in range(5):
            try:
                lock_fd = os.open(lock_name, open_flags, 0o600, dir_fd=dir_fd)
                break
            except FileNotFoundError:
                time.sleep(0.005)
        if lock_fd < 0:
            lock_fd = os.open(lock_name, open_flags, 0o600, dir_fd=dir_fd)

        # Validate file type, ownership, link count, and device BEFORE any permission mutation (P1-05, #421).
        st_fd = os.fstat(lock_fd)
        dir_st = os.fstat(dir_fd)
        if not stat.S_ISREG(st_fd.st_mode):
            raise HarnessError("SAFETY_REJECTION", "Lock target is not a regular file.")
        os.set_blocking(lock_fd, True)
        if st_fd.st_uid != os.getuid():
            raise HarnessError("SAFETY_REJECTION", "Lock target is not owned by current user.")
        if st_fd.st_nlink != 1:
            raise HarnessError("SAFETY_REJECTION", "Lock target has unexpected link count.")
        if st_fd.st_dev != dir_st.st_dev:
            raise HarnessError("SAFETY_REJECTION", "Lock target resides on unexpected device.")
        if stat.S_IMODE(st_fd.st_mode) & 0o077:
            os.fchmod(lock_fd, 0o600)
        return dir_fd, lock_fd, st_fd
    except Exception:
        if lock_fd >= 0:
            try:
                os.close(lock_fd)
            except OSError:
                pass
        try:
            os.close(dir_fd)
        except OSError:
            pass
        raise


class RuntimeStateLock:
    """Exclusive state-directory runtime ownership lock acquired BEFORE startup recovery (P0-04)."""

    def __init__(self, state_dir: pathlib.Path) -> None:
        self.state_dir = state_dir
        self._proc_lock_holder: Optional[_WeakNamespaceLock] = None
        self._dir_fd = -1
        self._lock_fd = -1
        self._acquired = False
        self._acquire()

    def _acquire(self) -> None:
        locks_dir = ensure_private_dir(self.state_dir / "locks")
        lock_name = "runtime_owner.lock"
        holder = _inproc_lock(f"{self.state_dir}:__runtime_owner__")
        if not holder.lock.acquire(blocking=False):
            raise HarnessError(
                "BUSY",
                "State directory is already exclusively owned by an active MEKreflect runtime.",
                retryable=True,
            )
        self._proc_lock_holder = holder
        try:
            dir_fd, lock_fd, st_fd = _open_and_validate_lock_fd(locks_dir, lock_name)
            self._dir_fd = dir_fd
            self._lock_fd = lock_fd
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise HarnessError(
                    "BUSY",
                    "State directory is already exclusively owned by another MEKreflect process.",
                    retryable=True,
                ) from exc
            st_entry = os.stat(lock_name, dir_fd=dir_fd, follow_symlinks=False)
            if st_entry.st_dev != st_fd.st_dev or st_entry.st_ino != st_fd.st_ino:
                raise HarnessError("SAFETY_REJECTION", "Runtime owner lock file identity mismatch after acquisition.")
            self._acquired = True
        except Exception:
            self.release()
            raise

    def release(self) -> None:
        self._acquired = False
        if self._lock_fd >= 0:
            try:
                fcntl.flock(self._lock_fd, fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                os.close(self._lock_fd)
            except OSError:
                pass
            self._lock_fd = -1
        if self._dir_fd >= 0:
            try:
                os.close(self._dir_fd)
            except OSError:
                pass
            self._dir_fd = -1
        if self._proc_lock_holder is not None:
            holder = self._proc_lock_holder
            self._proc_lock_holder = None
            try:
                holder.lock.release()
            except RuntimeError:
                pass

    def __enter__(self) -> "RuntimeStateLock":
        return self

    def __exit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> None:
        self.release()


@contextmanager
def acquire_namespace_lock(
    state_dir: pathlib.Path,
    namespace: str,
    *,
    deadline_s: float = DEFAULT_LOCK_DEADLINE_S,
) -> Iterator[None]:
    """Acquire in-process threading.Lock + cross-process fcntl.flock with (st_dev, st_ino) check (Section 5.8)."""
    if (
        not isinstance(namespace, str)
        or not namespace
        or len(namespace) > 128
        or namespace[0] == "."
        or not namespace[0].isalnum()
        or "/" in namespace
        or "\\" in namespace
        or ".." in namespace
        or "\x00" in namespace
        or not all(ch.isalnum() or ch in ("_", "-", ".") for ch in namespace)
    ):
        raise HarnessError("SAFETY_REJECTION", "Unsafe transaction namespace identifier rejected.")
    locks_dir = ensure_private_dir(state_dir / "locks")
    lock_name = f"{namespace}.lock"
    proc_lock_holder = _inproc_lock(f"{state_dir}:{namespace}")
    proc_lock = proc_lock_holder.lock

    t_deadline = time.monotonic() + deadline_s
    acquired_inproc = proc_lock.acquire(timeout=max(0.05, deadline_s))
    if not acquired_inproc:
        raise HarnessError("BUSY", f"Timed out acquiring in-process lock for namespace '{namespace}'.", retryable=True)

    dir_fd = -1
    lock_fd = -1
    try:
        dir_fd, lock_fd, st_fd = _open_and_validate_lock_fd(locks_dir, lock_name)

        while True:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= t_deadline:
                    raise HarnessError("BUSY", f"Lock acquisition deadline exceeded for '{namespace}'.", retryable=True)
                time.sleep(0.01)

        # Step 6: Compare locked descriptor (st_dev, st_ino) to authoritative directory entry after acquisition.
        try:
            st_entry = os.stat(lock_name, dir_fd=dir_fd, follow_symlinks=False)
        except OSError as exc:
            raise HarnessError("SAFETY_REJECTION", "Lock file disappeared or detached after acquisition.") from exc
        if st_entry.st_dev != st_fd.st_dev or st_entry.st_ino != st_fd.st_ino:
            raise HarnessError("SAFETY_REJECTION", "Lock file identity mismatch after acquisition.")

        yield
    finally:
        if lock_fd >= 0:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                os.close(lock_fd)
            except OSError:
                pass
        if dir_fd >= 0:
            try:
                os.close(dir_fd)
            except OSError:
                pass
        proc_lock.release()


class TransactionManager:
    """Durable hash-chained transaction journal and quota state manager (Section 5.8)."""

    def __init__(self, state_dir: pathlib.Path, *, lock_deadline_s: float = DEFAULT_LOCK_DEADLINE_S) -> None:
        self.state_dir = state_dir
        self.tx_dir = ensure_private_dir(state_dir / "transactions")
        self.lock_deadline_s = lock_deadline_s
        self._corrupted_namespaces: set[str] = set()

    def _journal_path(self, namespace: str) -> pathlib.Path:
        return self.tx_dir / f"{namespace}.journal.jsonl"

    def _snapshot_path(self, namespace: str) -> pathlib.Path:
        return self.tx_dir / f"{namespace}.snapshot.json"

    def _default_ns_state(self, namespace: str, quota_limit: int) -> Dict[str, Any]:
        return {
            "namespace": namespace,
            "quota_limit": quota_limit,
            "quota_configured": False,
            "quota_policy_digest": None,
            "committed_seq": 0,
            "committed_units": 0,
            "reserved_units": 0,
            "unknown_effect_units": 0,
            "calls_used": 0,
            "denials_used": 0,
            "lockout_until": None,
            "transactions": {},
            "committed_order": [],
            "idempotency": {},
            "last_journal_seq": 0,
            "last_journal_digest": GENESIS_DIGEST,
        }

    def _replay_journal(self, namespace: str, default_quota: int = 100) -> Dict[str, Any]:
        """Authoritatively replay append-only journal to reconstruct exact namespace state."""
        jpath = self._journal_path(namespace)
        state = self._default_ns_state(namespace, default_quota)
        if not jpath.exists():
            return state

        raw, _ = read_jailed_bytes(self.tx_dir, [jpath.name], max_bytes=16 * 1024 * 1024)
        if not raw:
            return state
        if not raw.endswith(b"\n"):
            self._corrupted_namespaces.add(namespace)
            raise HarnessError(
                "INVALID_ARTIFACT",
                f"Corrupted transaction journal (partial tail) in namespace '{namespace}'; entered read-only failure mode.",
            )

        expected_seq = 1
        expected_prev = GENESIS_DIGEST
        for raw_line in raw[:-1].split(b"\n"):
            try:
                rec = strict_json_loads(raw_line)
            except HarnessError as exc:
                self._corrupted_namespaces.add(namespace)
                raise HarnessError(
                    "INVALID_ARTIFACT",
                    f"Corrupted transaction journal JSON in namespace '{namespace}'.",
                ) from exc
            if not isinstance(rec, dict):
                self._corrupted_namespaces.add(namespace)
                raise HarnessError("INVALID_ARTIFACT", "Corrupted transaction journal entry.")
            if rec.get("seq") != expected_seq or rec.get("previous_digest") != expected_prev:
                self._corrupted_namespaces.add(namespace)
                raise HarnessError("INVALID_ARTIFACT", "Transaction journal chain link mismatch.")
            body = {k: v for k, v in rec.items() if k != "digest"}
            calc = domain_digest(JOURNAL_DOMAIN, body)
            if calc != rec.get("digest"):
                self._corrupted_namespaces.add(namespace)
                raise HarnessError("INVALID_ARTIFACT", "Transaction journal digest mismatch.")

            payload = rec["payload"]
            kind = payload["kind"]
            if kind == "quota_config":
                ql = int(payload["quota_limit"])
                if ql < 0:
                    self._corrupted_namespaces.add(namespace)
                    raise HarnessError("INVALID_ARTIFACT", "Negative quota_limit in transaction journal.")
                state["quota_limit"] = ql
                state["quota_configured"] = True
                if payload.get("policy_digest") is not None:
                    state["quota_policy_digest"] = str(payload["policy_digest"])
            elif kind == "reserve":
                tx = payload["transaction"]
                tid = tx["transaction_id"]
                units = int(tx["reservation_units"])
                if units < 1:
                    self._corrupted_namespaces.add(namespace)
                    raise HarnessError("INVALID_ARTIFACT", "Non-positive reservation_units in transaction journal.")
                if not state["quota_configured"] and tx.get("quota_limit") is not None:
                    tql = int(tx["quota_limit"])
                    if tql < 0:
                        self._corrupted_namespaces.add(namespace)
                        raise HarnessError("INVALID_ARTIFACT", "Negative quota_limit in reserve journal record.")
                    state["quota_limit"] = tql
                    state["quota_configured"] = True
                if state["quota_policy_digest"] is None:
                    state["quota_policy_digest"] = str(tx["policy_digest"])
                state["transactions"][tid] = tx
                state["reserved_units"] += units
                state["idempotency"][tx["request_id"]] = {
                    "transaction_id": tid,
                    "input_digest": tx["input_digest"],
                }
            elif kind == "start":
                tid = payload["transaction_id"]
                tx = state["transactions"][tid]
                tx["state"] = "STARTED"
                tx["phase"] = "EXECUTE"
                tx["started_at"] = payload["started_at"]
            elif kind == "settle":
                tid = payload["transaction_id"]
                tx = state["transactions"][tid]
                prev_state = tx["state"]
                new_state = payload["new_state"]
                units = int(tx["reservation_units"])
                if prev_state in ("RESERVED", "STARTED"):
                    state["reserved_units"] -= units
                elif prev_state == "UNKNOWN_EFFECT":
                    state["unknown_effect_units"] -= units

                if new_state == "COMMITTED":
                    state["committed_seq"] += 1
                    state["committed_units"] += units
                    state["committed_order"].append(tid)
                    if payload.get("policy_delta") is not None:
                        pd = payload["policy_delta"]
                        state["calls_used"] += max(0, int(pd.get("calls_delta", 0)))
                        state["denials_used"] += max(0, int(pd.get("denials_delta", 0)))
                        state["lockout_until"] = merge_lockout_until(state["lockout_until"], pd.get("lockout_until"))
                    elif payload.get("policy_state") is not None:
                        ps = payload["policy_state"]
                        state["calls_used"] = max(state["calls_used"], int(ps["calls_used"]))
                        state["denials_used"] = max(state["denials_used"], int(ps["denials_used"]))
                        state["lockout_until"] = merge_lockout_until(state["lockout_until"], ps["lockout_until"])
                elif new_state == "UNKNOWN_EFFECT":
                    state["unknown_effect_units"] += units
                # FAILED releases reserved_units cleanly (except from UNKNOWN_EFFECT only via authorized reconciliation)

                tx["state"] = new_state
                tx["phase"] = "SETTLE"
                tx["settled_at"] = payload["settled_at"]
                if payload.get("pre_state_root") is not None:
                    tx["pre_state_root"] = payload["pre_state_root"]
                tx["post_state_root"] = payload.get("post_state_root")
                tx["result_digest"] = payload.get("result_digest")
                if payload.get("reconciliation") is not None:
                    tx["reconciliation"] = payload["reconciliation"]
                if payload.get("ledger_projection") is not None:
                    tx["ledger_projection"] = payload["ledger_projection"]
                if payload.get("terminal_response") is not None:
                    tx["terminal_response"] = payload["terminal_response"]
                if payload.get("error_record") is not None:
                    tx["error_record"] = payload["error_record"]
            expected_prev = calc
            expected_seq += 1

        state["last_journal_seq"] = expected_seq - 1
        state["last_journal_digest"] = expected_prev
        return state

    def _append_journal_event(self, namespace: str, state: Dict[str, Any], payload: Dict[str, Any]) -> None:
        if namespace in self._corrupted_namespaces:
            raise HarnessError("INVALID_STATE", f"Namespace '{namespace}' is in read-only failure mode.")
        body = {
            "seq": int(state["last_journal_seq"]) + 1,
            "previous_digest": state["last_journal_digest"],
            "timestamp": utc_now(),
            "payload": payload,
        }
        digest = domain_digest(JOURNAL_DOMAIN, body)
        rec = dict(body)
        rec["digest"] = digest
        append_durable_line(self._journal_path(namespace), canonical_json_bytes(rec) + b"\n")
        state["last_journal_seq"] = body["seq"]
        state["last_journal_digest"] = digest

    def _state_committed_root(self, namespace: str, state: Dict[str, Any]) -> str:
        return compute_committed_state_root(
            namespace,
            committed_seq=int(state["committed_seq"]),
            committed_units=int(state["committed_units"]),
            calls_used=int(state["calls_used"]),
            denials_used=int(state["denials_used"]),
            lockout_until=state["lockout_until"],
        )

    def _write_snapshot(self, namespace: str, state: Dict[str, Any]) -> str:
        root = self._state_committed_root(namespace, state)
        snap = dict(state)
        snap["state_root"] = root
        atomic_write_private(self._snapshot_path(namespace), canonical_json_bytes(snap) + b"\n")
        return root

    def current_state_root(self, namespace: str, default_quota: int = 100) -> str:
        with acquire_namespace_lock(self.state_dir, namespace, deadline_s=self.lock_deadline_s):
            state = self._replay_journal(namespace, default_quota)
            return self._state_committed_root(namespace, state)

    def inspect_namespace(self, namespace: str, default_quota: int = 100) -> Dict[str, Any]:
        with acquire_namespace_lock(self.state_dir, namespace, deadline_s=self.lock_deadline_s):
            return self._replay_journal(namespace, default_quota)

    def _recover_one_namespace_locked(self, namespace: str) -> Tuple[int, int]:
        released = 0
        unknown = 0
        state = self._replay_journal(namespace)
        changed = False
        for tid, tx in list(state["transactions"].items()):
            if tx["state"] == "RESERVED":
                self._append_journal_event(
                    namespace,
                    state,
                    {
                        "kind": "settle",
                        "transaction_id": tid,
                        "new_state": "FAILED",
                        "settled_at": utc_now(),
                        "post_state_root": self._state_committed_root(namespace, state),
                        "result_digest": None,
                        "reconciliation": {"reason": "startup_recovery_unstarted_reservation"},
                    },
                )
                state["reserved_units"] -= int(tx["reservation_units"])
                tx["state"] = "FAILED"
                released += 1
                changed = True
            elif tx["state"] == "STARTED":
                self._append_journal_event(
                    namespace,
                    state,
                    {
                        "kind": "settle",
                        "transaction_id": tid,
                        "new_state": "UNKNOWN_EFFECT",
                        "settled_at": utc_now(),
                        "post_state_root": self._state_committed_root(namespace, state),
                        "result_digest": None,
                        "reconciliation": {"reason": "startup_recovery_interrupted_execution"},
                    },
                )
                units = int(tx["reservation_units"])
                state["reserved_units"] -= units
                state["unknown_effect_units"] += units
                tx["state"] = "UNKNOWN_EFFECT"
                unknown += 1
                changed = True
        if changed:
            self._write_snapshot(namespace, state)
        return released, unknown

    def recover_all_namespaces(
        self,
        *,
        on_namespace_recovered: Optional[Callable[[str], None]] = None,
    ) -> Dict[str, Any]:
        """Startup recovery pass across all transaction journals serialized under eval_ -> sess_ lock order (P0-04).

        - RESERVED without start -> FAILED (released cleanly).
        - STARTED without settlement -> UNKNOWN_EFFECT (units retained, never auto-refunded!).
        - Corrupt journal -> marks namespace read-only failure mode without truncating.
        """
        recovered_unknown = 0
        released_reserved = 0
        corrupted: List[str] = []

        for jpath in sorted(self.tx_dir.glob("*.journal.jsonl")):
            try:
                jst = os.lstat(jpath)
            except OSError:
                continue
            if stat.S_ISLNK(jst.st_mode) or not stat.S_ISREG(jst.st_mode):
                continue
            namespace = jpath.name[: -len(".journal.jsonl")]
            try:
                if namespace.startswith("sess_"):
                    sid = namespace[len("sess_") :]
                    with acquire_namespace_lock(self.state_dir, f"eval_{sid}", deadline_s=self.lock_deadline_s):
                        with acquire_namespace_lock(self.state_dir, namespace, deadline_s=self.lock_deadline_s):
                            rel, unk = self._recover_one_namespace_locked(namespace)
                            released_reserved += rel
                            recovered_unknown += unk
                        if on_namespace_recovered is not None:
                            on_namespace_recovered(namespace)
                else:
                    with acquire_namespace_lock(self.state_dir, namespace, deadline_s=self.lock_deadline_s):
                        rel, unk = self._recover_one_namespace_locked(namespace)
                        released_reserved += rel
                        recovered_unknown += unk
                    if on_namespace_recovered is not None:
                        on_namespace_recovered(namespace)
            except HarnessError:
                self._corrupted_namespaces.add(namespace)
                corrupted.append(namespace)

        return {
            "recovered_unknown_effect": recovered_unknown,
            "released_reserved": released_reserved,
            "corrupted_namespaces": corrupted,
        }

    def reserve(
        self,
        namespace: str,
        *,
        request_id: str,
        session_id: str,
        operation: str,
        policy_digest: str,
        input_digest: str,
        quota_limit: int,
        units: int = 1,
    ) -> Tuple[Dict[str, Any], PolicyEvalState, bool]:
        """SNAPSHOT -> VALIDATE -> RESERVE atomically under lock.

        Returns (transaction_record, pre_policy_state, is_idempotent_replay).
        """
        require_id(request_id, "request_id")
        require_id(session_id, "session_id")
        require_digest(policy_digest, "policy_digest")
        require_digest(input_digest, "input_digest")
        units = require_int(units, "units", min_val=1, max_val=1000000)
        quota_limit = require_int(quota_limit, "quota_limit", min_val=1, max_val=1000000)

        with acquire_namespace_lock(self.state_dir, namespace, deadline_s=self.lock_deadline_s):
            state = self._replay_journal(namespace, default_quota=quota_limit)

            # Check idempotency / REQUEST_CONFLICT / UNKNOWN_EFFECT BEFORE mutating quota_config (#363 P2-1).
            existing = state["idempotency"].get(request_id)
            if existing is not None:
                if existing["input_digest"] != input_digest:
                    raise HarnessError(
                        "REQUEST_CONFLICT",
                        "Reused request_id with different canonical request payload.",
                        field="request_id",
                    )
                existing_tx = state["transactions"][existing["transaction_id"]]
                if existing_tx["state"] == "UNKNOWN_EFFECT":
                    raise HarnessError(
                        "UNKNOWN_EFFECT",
                        "Previous attempt ended with unresolved external effect; automatic retry is forbidden.",
                        retryable=False,
                    )
                pre_ps = PolicyEvalState(
                    calls_used=state["calls_used"],
                    denials_used=state["denials_used"],
                    lockout_until=state["lockout_until"],
                )
                return existing_tx, pre_ps, True

            # R5-BUG-03 & #363 P2-2: Never allow inflating quota_limit under the same (or legacy None) policy_digest!
            if not state["quota_configured"] and state["last_journal_seq"] == 0:
                state["quota_limit"] = quota_limit
                state["quota_configured"] = True
                state["quota_policy_digest"] = policy_digest
            elif state["quota_policy_digest"] in (None, policy_digest):
                if quota_limit > state["quota_limit"]:
                    raise HarnessError(
                        "SAFETY_REJECTION",
                        "Cannot inflate quota_limit without a policy_digest update.",
                        field="quota_limit",
                    )
                if quota_limit < state["quota_limit"]:
                    self._append_journal_event(
                        namespace,
                        state,
                        {"kind": "quota_config", "quota_limit": quota_limit, "policy_digest": policy_digest},
                    )
                    state["quota_limit"] = quota_limit
                    state["quota_configured"] = True
                    state["quota_policy_digest"] = policy_digest
            else:
                self._append_journal_event(
                    namespace,
                    state,
                    {"kind": "quota_config", "quota_limit": quota_limit, "policy_digest": policy_digest},
                )
                state["quota_limit"] = quota_limit
                state["quota_configured"] = True
                state["quota_policy_digest"] = policy_digest

            # Enforce invariant: committed_units + reserved_units + unknown_effect_units + units <= quota_limit
            active_units = state["committed_units"] + state["reserved_units"] + state["unknown_effect_units"]
            if active_units + units > state["quota_limit"]:
                raise HarnessError(
                    "BUSY",
                    f"Quota limit ({state['quota_limit']}) exceeded by reservation request.",
                    retryable=False,
                )

            pre_root = self._state_committed_root(namespace, state)
            tx = {
                "schema": TX_SCHEMA,
                "transaction_id": generate_id(),
                "request_id": request_id,
                "session_id": session_id,
                "operation": operation,
                "state": "RESERVED",
                "phase": "RESERVE",
                "policy_digest": policy_digest,
                "input_digest": input_digest,
                "pre_state_root": pre_root,
                "post_state_root": None,
                "reservation_units": units,
                "quota_limit": state["quota_limit"],
                "pre_committed_seq": state["committed_seq"],
                "pre_committed_units": state["committed_units"],
                "pre_calls_used": state["calls_used"],
                "pre_denials_used": state["denials_used"],
                "pre_lockout_until": state["lockout_until"],
                "created_at": utc_now(),
                "started_at": None,
                "settled_at": None,
                "reconciliation": None,
                "result_digest": None,
            }
            self._append_journal_event(namespace, state, {"kind": "reserve", "transaction": tx})
            state["transactions"][tx["transaction_id"]] = tx
            state["reserved_units"] += units
            state["idempotency"][request_id] = {
                "transaction_id": tx["transaction_id"],
                "input_digest": input_digest,
            }
            self._write_snapshot(namespace, state)
            pre_ps = PolicyEvalState(
                calls_used=state["calls_used"],
                denials_used=state["denials_used"],
                lockout_until=state["lockout_until"],
            )
            return tx, pre_ps, False

    def mark_started(self, namespace: str, transaction_id: str) -> Dict[str, Any]:
        """Transition RESERVED -> STARTED durably before execution dispatch."""
        with acquire_namespace_lock(self.state_dir, namespace, deadline_s=self.lock_deadline_s):
            state = self._replay_journal(namespace)
            tx = state["transactions"].get(transaction_id)
            if tx is None:
                raise HarnessError("NOT_FOUND", "Unknown transaction_id.")
            if (tx["state"], "STARTED") not in LEGAL_TRANSITIONS:
                raise HarnessError("INVALID_STATE", f"Illegal transition {tx['state']} -> STARTED.")
            now_str = utc_now()
            self._append_journal_event(
                namespace,
                state,
                {"kind": "start", "transaction_id": transaction_id, "started_at": now_str},
            )
            tx["state"] = "STARTED"
            tx["phase"] = "EXECUTE"
            tx["started_at"] = now_str
            self._write_snapshot(namespace, state)
            return tx

    def settle(
        self,
        namespace: str,
        transaction_id: str,
        *,
        new_state: str,
        result_digest: Optional[str] = None,
        policy_state: Optional[PolicyEvalState] = None,
        pre_policy_state: Optional[PolicyEvalState] = None,
        reconciliation: Optional[Dict[str, Any]] = None,
        ledger_projection: Optional[Dict[str, Any]] = None,
        terminal_response: Optional[Dict[str, Any]] = None,
        error_record: Optional[Dict[str, Any]] = None,
    ) -> Tuple[Dict[str, Any], str]:
        """Transition transaction to COMMITTED, FAILED, or UNKNOWN_EFFECT durably with atomic projection data (P0-01/02/03)."""
        if new_state not in ("COMMITTED", "FAILED", "UNKNOWN_EFFECT"):
            raise HarnessError("INVALID_STATE", f"Invalid terminal state: {new_state}")
        with acquire_namespace_lock(self.state_dir, namespace, deadline_s=self.lock_deadline_s):
            state = self._replay_journal(namespace)
            tx = state["transactions"].get(transaction_id)
            if tx is None:
                raise HarnessError("NOT_FOUND", "Unknown transaction_id.")
            prev_state = tx["state"]
            if (prev_state, new_state) not in LEGAL_TRANSITIONS:
                raise HarnessError("INVALID_STATE", f"Illegal transition {prev_state} -> {new_state}.")
            if prev_state == "UNKNOWN_EFFECT" and reconciliation is None:
                raise HarnessError(
                    "INVALID_STATE",
                    "UNKNOWN_EFFECT requires explicit authorized reconciliation; automatic refund is forbidden.",
                )

            units = int(tx["reservation_units"])
            if prev_state in ("RESERVED", "STARTED"):
                state["reserved_units"] -= units
            elif prev_state == "UNKNOWN_EFFECT":
                state["unknown_effect_units"] -= units

            pre_committed_seq = int(state["committed_seq"])
            pre_committed_units = int(state["committed_units"])
            pre_state_dict = {
                "calls_used": int(state["calls_used"]),
                "denials_used": int(state["denials_used"]),
                "lockout_until": state["lockout_until"],
            }
            pre_commit_root = self._state_committed_root(namespace, state)

            policy_delta: Optional[Dict[str, Any]] = None
            merged_ps: Optional[Dict[str, Any]] = None
            if new_state == "COMMITTED":
                state["committed_seq"] += 1
                state["committed_units"] += units
                state["committed_order"].append(transaction_id)
                if policy_state is not None:
                    base_calls = (
                        pre_policy_state.calls_used
                        if pre_policy_state is not None
                        else int(tx.get("pre_calls_used", 0))
                    )
                    base_denials = (
                        pre_policy_state.denials_used
                        if pre_policy_state is not None
                        else int(tx.get("pre_denials_used", 0))
                    )
                    calls_delta = max(0, int(policy_state.calls_used) - base_calls)
                    denials_delta = max(0, int(policy_state.denials_used) - base_denials)
                    state["calls_used"] += calls_delta
                    state["denials_used"] += denials_delta
                    state["lockout_until"] = merge_lockout_until(state["lockout_until"], policy_state.lockout_until)
                    policy_delta = {
                        "calls_delta": calls_delta,
                        "denials_delta": denials_delta,
                        "lockout_until": state["lockout_until"],
                    }
                    merged_ps = {
                        "calls_used": state["calls_used"],
                        "denials_used": state["denials_used"],
                        "lockout_until": state["lockout_until"],
                    }
            elif new_state == "UNKNOWN_EFFECT":
                state["unknown_effect_units"] += units

            post_root = self._state_committed_root(namespace, state)
            proj_stored: Optional[Dict[str, Any]] = None
            if ledger_projection is not None and new_state == "COMMITTED":
                proj_stored = dict(ledger_projection)
                proj_stored["pre_state_root"] = pre_commit_root
                proj_stored["post_state_root"] = post_root
                proj_stored["pre_committed_seq"] = pre_committed_seq
                proj_stored["pre_committed_units"] = pre_committed_units
                proj_stored["post_committed_seq"] = int(state["committed_seq"])
                proj_stored["post_committed_units"] = int(state["committed_units"])
                proj_stored["pre_state"] = pre_state_dict
                proj_stored["post_state"] = {
                    "calls_used": int(state["calls_used"]),
                    "denials_used": int(state["denials_used"]),
                    "lockout_until": state["lockout_until"],
                }

            now_str = utc_now()
            self._append_journal_event(
                namespace,
                state,
                {
                    "kind": "settle",
                    "transaction_id": transaction_id,
                    "new_state": new_state,
                    "settled_at": now_str,
                    "pre_state_root": pre_commit_root,
                    "post_state_root": post_root,
                    "result_digest": result_digest,
                    "policy_state": merged_ps,
                    "policy_delta": policy_delta,
                    "reconciliation": reconciliation,
                    "ledger_projection": proj_stored,
                    "terminal_response": terminal_response,
                    "error_record": error_record,
                },
            )
            tx["state"] = new_state
            tx["phase"] = "SETTLE"
            tx["settled_at"] = now_str
            tx["pre_state_root"] = pre_commit_root
            tx["post_state_root"] = post_root
            tx["result_digest"] = result_digest
            if reconciliation is not None:
                tx["reconciliation"] = reconciliation
            if proj_stored is not None:
                tx["ledger_projection"] = proj_stored
            if terminal_response is not None:
                tx["terminal_response"] = terminal_response
            if error_record is not None:
                tx["error_record"] = error_record
            final_root = self._write_snapshot(namespace, state)
            return tx, final_root


DEFAULT_IDEMPOTENCY_TTL_S = 86400.0
DEFAULT_IDEMPOTENCY_MAX_ENTRIES = 1024
_IDEMPOTENCY_STORE_LOCK_NS = "idempotency_store"


class MutationIdempotencyStore:
    """Bounded durable per-request_id deduplication store with TTL expiry and fail-closed live cap (P0-03, V3).

    Uses a single persistent lock file (locks/idempotency_store.lock, never unlinked) to avoid
    both per-request lock inode growth and flock-unlink inode races. Never evicts live unexpired
    entries before TTL expiry; fails closed with BUSY if all max_entries slots hold live entries.
    """

    def __init__(
        self,
        state_dir: pathlib.Path,
        *,
        lock_deadline_s: float = DEFAULT_LOCK_DEADLINE_S,
        ttl_s: float = DEFAULT_IDEMPOTENCY_TTL_S,
        max_entries: int = DEFAULT_IDEMPOTENCY_MAX_ENTRIES,
    ) -> None:
        self.state_dir = state_dir
        self.idem_dir = ensure_private_dir(state_dir / "idempotency")
        self.lock_deadline_s = lock_deadline_s
        if ttl_s <= 0:
            raise HarnessError("INVALID_FIELD", "Idempotency ttl_s must be positive.", field="ttl_s")
        if max_entries < 1:
            raise HarnessError("INVALID_FIELD", "Idempotency max_entries must be >= 1.", field="max_entries")
        self.ttl_s = float(ttl_s)
        self.max_entries = int(max_entries)

    def _record_path(self, request_id: str) -> pathlib.Path:
        require_id(request_id, "request_id")
        return self.idem_dir / f"{request_id}.json"

    def _prune_expired_locked(self, now_epoch: Optional[float] = None) -> Tuple[int, int]:
        """Evict ONLY TTL-expired entries while holding the persistent idempotency_store lock.

        Never evicts any unexpired live entry (prevents replay / duplicate execution within TTL).
        Returns (pruned_count, live_remaining_count).
        """
        now = time.time() if now_epoch is None else float(now_epoch)
        cutoff = now - self.ttl_s
        stale_inprog_cutoff = now - max(self.ttl_s, 3600.0)
        pruned = 0
        live_remaining = 0

        for entry in sorted(self.idem_dir.iterdir()):
            if not entry.name.endswith(".json"):
                continue
            try:
                st = os.lstat(entry)
            except OSError:
                continue
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                continue
            if st.st_mtime < cutoff:
                is_in_progress = False
                try:
                    raw, _ = read_jailed_bytes(self.idem_dir, [entry.name], max_bytes=4 * 1024 * 1024)
                    parsed = strict_json_loads(raw)
                    if isinstance(parsed, dict) and parsed.get("status") == "IN_PROGRESS":
                        is_in_progress = True
                except (OSError, HarnessError):
                    is_in_progress = False

                if is_in_progress and st.st_mtime >= stale_inprog_cutoff:
                    live_remaining += 1
                    continue
                try:
                    entry.unlink()
                    pruned += 1
                except OSError:
                    live_remaining += 1
            else:
                live_remaining += 1

        return pruned, live_remaining

    def prune(self, *, now_epoch: Optional[float] = None) -> Dict[str, int]:
        """Explicitly reclaim TTL-expired idempotency records under the persistent store lock."""
        with acquire_namespace_lock(self.state_dir, _IDEMPOTENCY_STORE_LOCK_NS, deadline_s=self.lock_deadline_s):
            pruned, live = self._prune_expired_locked(now_epoch=now_epoch)
            return {"pruned_expired": pruned, "live_remaining": live}

    def begin(
        self,
        request_id: str,
        fingerprint: str,
        *,
        now_epoch: Optional[float] = None,
    ) -> Tuple[bool, Optional[Dict[str, Any]]]:
        """Claim request_id or return persisted terminal record; raises REQUEST_CONFLICT on mismatch or BUSY on live cap."""
        require_id(request_id, "request_id")
        require_digest(fingerprint, "fingerprint")
        with acquire_namespace_lock(self.state_dir, _IDEMPOTENCY_STORE_LOCK_NS, deadline_s=self.lock_deadline_s):
            _pruned, live_count = self._prune_expired_locked(now_epoch=now_epoch)
            path = self._record_path(request_id)
            if path.exists():
                raw, _ = read_jailed_bytes(self.idem_dir, [path.name], max_bytes=4 * 1024 * 1024)
                rec = strict_json_loads(raw)
                if not isinstance(rec, dict):
                    raise HarnessError("INVALID_ARTIFACT", "Corrupted idempotency record.")
                if rec.get("fingerprint") != fingerprint:
                    raise HarnessError(
                        "REQUEST_CONFLICT",
                        "Reused request_id with different canonical request payload.",
                        field="request_id",
                    )
                if rec.get("status") == "IN_PROGRESS":
                    raise HarnessError(
                        "BUSY",
                        "Identical request_id is currently executing.",
                        retryable=True,
                    )
                return True, rec
            if live_count >= self.max_entries:
                raise HarnessError(
                    "BUSY",
                    f"Idempotency store live capacity ({self.max_entries}) reached; wait for active entries to expire.",
                    retryable=True,
                )
            in_prog = {
                "request_id": request_id,
                "fingerprint": fingerprint,
                "status": "IN_PROGRESS",
                "created_at": utc_now(),
            }
            atomic_write_private(path, canonical_json_bytes(in_prog) + b"\n")
            return False, None

    def complete(
        self,
        request_id: str,
        fingerprint: str,
        *,
        data: Any,
        mode: Optional[str] = None,
        evidence: Optional[Dict[str, Any]] = None,
        status_code: int = 200,
    ) -> None:
        require_id(request_id, "request_id")
        require_digest(fingerprint, "fingerprint")
        with acquire_namespace_lock(self.state_dir, _IDEMPOTENCY_STORE_LOCK_NS, deadline_s=self.lock_deadline_s):
            rec = {
                "request_id": request_id,
                "fingerprint": fingerprint,
                "status": "COMPLETED",
                "status_code": int(status_code),
                "mode": mode,
                "data": data,
                "evidence": evidence,
                "completed_at": utc_now(),
            }
            atomic_write_private(self._record_path(request_id), canonical_json_bytes(rec) + b"\n")
            self._prune_expired_locked()

    def abort_in_progress(self, request_id: str, fingerprint: str, *, err: Optional[HarnessError] = None) -> None:
        """Release IN_PROGRESS slot on pre-commit or retryable errors, or persist deterministic terminal error."""
        require_id(request_id, "request_id")
        require_digest(fingerprint, "fingerprint")
        with acquire_namespace_lock(self.state_dir, _IDEMPOTENCY_STORE_LOCK_NS, deadline_s=self.lock_deadline_s):
            path = self._record_path(request_id)
            if err is not None and err.code == "UNKNOWN_EFFECT":
                rec = {
                    "request_id": request_id,
                    "fingerprint": fingerprint,
                    "status": "UNKNOWN_EFFECT",
                    "error": err.to_error_dict(),
                    "completed_at": utc_now(),
                }
                atomic_write_private(path, canonical_json_bytes(rec) + b"\n")
                return
            try:
                if path.exists() and not path.is_symlink():
                    path.unlink()
            except OSError:
                pass
