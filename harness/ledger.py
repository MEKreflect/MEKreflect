"""Portable SHA-256 hash-chained ledger and one-bit tamper lab (Section 5.9)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import os
import pathlib
import secrets
from typing import Any, Dict, List, Optional, Tuple

from harness.canonical import (
    canonical_json_bytes,
    canonical_json_str,
    domain_digest,
    sha256_bytes,
    strict_json_loads,
    utc_now,
)
from harness.contracts import (
    VALID_DECISIONS,
    VALID_EXECUTION_STATES,
    require_digest,
    require_enum,
    require_exact_keys,
    require_id,
    require_int,
    require_slug,
    require_timestamp,
)
from harness.errors import HarnessError
from harness.evidence import make_evidence
from harness.filesystem import append_durable_line, atomic_write_private, ensure_private_dir, read_jailed_bytes
from harness.policy import PolicyEvalState, evaluate_portable_event
from harness.transactions import (
    SESSION_EVAL_LOCK_DEADLINE_S,
    TransactionManager,
    acquire_namespace_lock,
    compute_committed_state_root,
)


LEDGER_SCHEMA = "mekreflect.ledger.v1"
LEDGER_ENTRY_DOMAIN = "mekreflect.ledger.entry.v1"
GENESIS_DIGEST = "0" * 64
MAX_ENTRY_BYTES = 65536
MAX_LEDGER_TOTAL_BYTES = 16 * 1024 * 1024  # 16 MiB incremental verification ceiling

LEDGER_ENTRY_FIELDS = (
    "schema",
    "seq",
    "session_id",
    "transaction_id",
    "timestamp",
    "previous_digest",
    "event_digest",
    "policy_digest",
    "decision",
    "verdict_code",
    "execution_status",
    "pre_state_root",
    "post_state_root",
    "entry_digest",
)


def compute_entry_digest(entry_without_digest: Dict[str, Any]) -> str:
    return domain_digest(LEDGER_ENTRY_DOMAIN, entry_without_digest)


def ledger_path(state_dir: pathlib.Path, ledger_id: str) -> pathlib.Path:
    require_id(ledger_id, "ledger_id")
    return ensure_private_dir(state_dir / "ledgers") / f"{ledger_id}.jsonl"


def ledger_events_path(state_dir: pathlib.Path, ledger_id: str) -> pathlib.Path:
    """Sidecar storing canonical replayable event snapshots keyed by seq."""
    require_id(ledger_id, "ledger_id")
    return ensure_private_dir(state_dir / "ledgers") / f"{ledger_id}.events.jsonl"


def _validate_policy_state_dict(obj: Any, field: str) -> Dict[str, Any]:
    if not isinstance(obj, dict):
        raise HarnessError("INVALID_ARTIFACT", f"Replay record {field} must be a JSON object.")
    if set(obj.keys()) != {"calls_used", "denials_used", "lockout_until"}:
        raise HarnessError("INVALID_ARTIFACT", f"Replay record {field} has unexpected keys.")
    calls = require_int(obj["calls_used"], f"{field}.calls_used", min_val=0)
    denials = require_int(obj["denials_used"], f"{field}.denials_used", min_val=0)
    lockout = obj["lockout_until"]
    if lockout is not None and not isinstance(lockout, str):
        raise HarnessError("INVALID_ARTIFACT", f"Replay record {field}.lockout_until must be string or null.")
    return {"calls_used": calls, "denials_used": denials, "lockout_until": lockout}


def _verify_replay_state_roots(
    *,
    session_id: str,
    rec: Dict[str, Any],
    expected_pre_root: str,
    expected_post_root: str,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Cryptographically authenticate replay pre_state and post_state against ledger state roots (P0-05)."""
    pre_st = _validate_policy_state_dict(rec.get("pre_state"), "pre_state")
    post_st = _validate_policy_state_dict(rec.get("post_state"), "post_state")
    pre_cseq = require_int(rec.get("pre_committed_seq"), "pre_committed_seq", min_val=0)
    pre_cunits = require_int(rec.get("pre_committed_units"), "pre_committed_units", min_val=0)
    post_cseq = require_int(rec.get("post_committed_seq"), "post_committed_seq", min_val=0)
    post_cunits = require_int(rec.get("post_committed_units"), "post_committed_units", min_val=0)
    ns = f"sess_{session_id}"
    calc_pre = compute_committed_state_root(
        ns,
        committed_seq=pre_cseq,
        committed_units=pre_cunits,
        calls_used=pre_st["calls_used"],
        denials_used=pre_st["denials_used"],
        lockout_until=pre_st["lockout_until"],
    )
    if calc_pre != expected_pre_root:
        raise HarnessError("INVALID_ARTIFACT", "Replay sidecar pre_state failed pre_state_root authentication.")
    calc_post = compute_committed_state_root(
        ns,
        committed_seq=post_cseq,
        committed_units=post_cunits,
        calls_used=post_st["calls_used"],
        denials_used=post_st["denials_used"],
        lockout_until=post_st["lockout_until"],
    )
    if calc_post != expected_post_root:
        raise HarnessError("INVALID_ARTIFACT", "Replay sidecar post_state failed post_state_root authentication.")
    return pre_st, post_st


def _build_authenticated_replay_bytes(entry: Dict[str, Any], replay_record: Dict[str, Any]) -> bytes:
    """Validate and serialize an authenticated replay sidecar line bound to the ledger entry (P0-05)."""
    rec = dict(replay_record)
    ev = rec.get("event")
    if not isinstance(ev, dict):
        raise HarnessError("INVALID_ARTIFACT", "Replay record missing canonical event object.")
    if domain_digest("mekreflect.event.v1", ev) != entry["event_digest"]:
        raise HarnessError("INVALID_ARTIFACT", "Replay record event_digest does not match ledger entry.")
    if "timestamp" in rec and rec["timestamp"] is not None and rec["timestamp"] != entry["timestamp"]:
        raise HarnessError("INVALID_ARTIFACT", "Replay record timestamp does not match ledger entry.")
    rec["seq"] = entry["seq"]
    rec["entry_digest"] = entry["entry_digest"]
    rec["session_id"] = entry["session_id"]
    rec["transaction_id"] = entry["transaction_id"]
    rec["policy_digest"] = entry["policy_digest"]
    rec["decision"] = entry["decision"]
    rec["verdict_code"] = entry["verdict_code"]
    rec["timestamp"] = entry["timestamp"]
    rec["pre_state_root"] = entry["pre_state_root"]
    rec["post_state_root"] = entry["post_state_root"]
    _verify_replay_state_roots(
        session_id=entry["session_id"],
        rec=rec,
        expected_pre_root=entry["pre_state_root"],
        expected_post_root=entry["post_state_root"],
    )
    replay_bytes = canonical_json_bytes(rec) + b"\n"
    if len(replay_bytes) > MAX_ENTRY_BYTES:
        raise HarnessError("BODY_TOO_LARGE", "Replay event record exceeds 64 KiB cap.")
    return replay_bytes


def append_ledger_entry(
    state_dir: pathlib.Path,
    ledger_id: str,
    *,
    session_id: str,
    transaction_id: str,
    event_digest: str,
    policy_digest: str,
    decision: str,
    verdict_code: str,
    execution_status: str,
    pre_state_root: str,
    post_state_root: str,
    timestamp: Optional[str] = None,
    replay_record: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Append one canonical hash-chained entry validating state-root continuity BEFORE write (P0-01, SEC4-R2-01)."""
    require_id(ledger_id, "ledger_id")
    sess_id = require_id(session_id, "session_id")
    tx_id = require_id(transaction_id, "transaction_id")
    pre_root = require_digest(pre_state_root, "pre_state_root")
    post_root = require_digest(post_state_root, "post_state_root")

    with acquire_namespace_lock(state_dir, f"ledger_{ledger_id}"):
        path = ledger_path(state_dir, ledger_id)
        prev_digest = GENESIS_DIGEST
        next_seq = 1
        existing_raw = b""

        if path.exists():
            existing_raw, _ = read_jailed_bytes(path.parent, [path.name], max_bytes=MAX_LEDGER_TOTAL_BYTES)
            verification = verify_ledger_bytes(existing_raw)
            if not verification["verified"]:
                raise HarnessError(
                    "INVALID_ARTIFACT",
                    f"Refusing append to corrupted ledger: {verification['failure_code']}",
                )
            lines = existing_raw[:-1].split(b"\n")
            first_entry = strict_json_loads(lines[0])
            last_entry = strict_json_loads(lines[-1])
            seen_tx_ids = {strict_json_loads(ln)["transaction_id"] for ln in lines}
            if sess_id != first_entry["session_id"]:
                raise HarnessError("INVALID_STATE", "SESSION_ID_MISMATCH: candidate session does not match ledger.")
            if tx_id in seen_tx_ids:
                raise HarnessError("INVALID_STATE", "DUPLICATE_TRANSACTION_ID: transaction already recorded in ledger.")
            if pre_root != last_entry["post_state_root"]:
                raise HarnessError(
                    "INVALID_STATE",
                    "STATE_ROOT_DISCONTINUITY: candidate pre_state_root does not match previous ledger post_state_root.",
                )
            next_seq = int(verification["entry_count"]) + 1
            prev_digest = str(verification["observed_head"])

        body: Dict[str, Any] = {
            "schema": LEDGER_SCHEMA,
            "seq": next_seq,
            "session_id": sess_id,
            "transaction_id": tx_id,
            "timestamp": require_timestamp(timestamp or utc_now(), "timestamp"),
            "previous_digest": require_digest(prev_digest, "previous_digest"),
            "event_digest": require_digest(event_digest, "event_digest"),
            "policy_digest": require_digest(policy_digest, "policy_digest"),
            "decision": require_enum(decision, VALID_DECISIONS, "decision"),
            "verdict_code": str(verdict_code),
            "execution_status": require_enum(execution_status, VALID_EXECUTION_STATES, "execution_status"),
            "pre_state_root": pre_root,
            "post_state_root": post_root,
        }
        entry_digest = compute_entry_digest(body)
        entry = dict(body)
        entry["entry_digest"] = entry_digest

        line_bytes = canonical_json_bytes(entry) + b"\n"
        if len(line_bytes) > MAX_ENTRY_BYTES:
            raise HarnessError("BODY_TOO_LARGE", "Ledger entry exceeds 64 KiB cap.")

        replay_bytes: Optional[bytes] = None
        if replay_record is not None:
            replay_bytes = _build_authenticated_replay_bytes(entry, replay_record)

        # Verify proposed extended chain in memory BEFORE committing bytes to disk (P0-01).
        proposed_ver = verify_ledger_bytes(existing_raw + line_bytes)
        if not proposed_ver["verified"]:
            raise HarnessError(
                "INVALID_STATE",
                f"Proposed ledger extension failed pre-commit verification: {proposed_ver['failure_code']}",
            )

        append_durable_line(path, line_bytes, max_file_bytes=MAX_LEDGER_TOTAL_BYTES)
        if replay_bytes is not None:
            append_durable_line(ledger_events_path(state_dir, ledger_id), replay_bytes, max_file_bytes=MAX_LEDGER_TOTAL_BYTES)

        return entry


def _fail_verification(
    *,
    entry_count: int,
    observed_head: Optional[str],
    expected_head: Optional[str],
    first_invalid_seq: Optional[int],
    failure_code: str,
    anchor: str,
) -> Dict[str, Any]:
    return {
        "verified": False,
        "format": LEDGER_SCHEMA,
        "entry_count": entry_count,
        "observed_head": observed_head,
        "expected_head": expected_head,
        "first_invalid_seq": first_invalid_seq,
        "failure_code": failure_code,
        "anchor": anchor,
    }


def verify_ledger_bytes(
    raw: bytes,
    *,
    expected_head: Optional[str] = None,
) -> Dict[str, Any]:
    """Incrementally verify raw UTF-8 JSONL ledger bytes against all Section 5.9 rules."""
    anchor = "INDEPENDENT_HEAD" if expected_head is not None else "LOCAL_HEAD"
    if expected_head is not None:
        require_digest(expected_head, "expected_head")

    if len(raw) == 0:
        return _fail_verification(
            entry_count=0,
            observed_head=None,
            expected_head=expected_head,
            first_invalid_seq=1,
            failure_code="EMPTY_LEDGER",
            anchor=anchor,
        )
    if len(raw) > MAX_LEDGER_TOTAL_BYTES:
        return _fail_verification(
            entry_count=0,
            observed_head=None,
            expected_head=expected_head,
            first_invalid_seq=1,
            failure_code="LEDGER_SIZE_EXCEEDED",
            anchor=anchor,
        )
    if not raw.endswith(b"\n"):
        return _fail_verification(
            entry_count=0,
            observed_head=None,
            expected_head=expected_head,
            first_invalid_seq=1,
            failure_code="MISSING_TERMINAL_NEWLINE",
            anchor=anchor,
        )

    lines = raw[:-1].split(b"\n")
    expected_seq = 1
    expected_prev = GENESIS_DIGEST
    expected_session: Optional[str] = None
    expected_pre_root: Optional[str] = None
    seen_tx_ids = set()
    last_head: Optional[str] = None

    for raw_line in lines:
        if not raw_line:
            return _fail_verification(
                entry_count=expected_seq - 1,
                observed_head=last_head,
                expected_head=expected_head,
                first_invalid_seq=expected_seq,
                failure_code="TRAILING_OR_EMPTY_LINE",
                anchor=anchor,
            )
        if len(raw_line) + 1 > MAX_ENTRY_BYTES:
            return _fail_verification(
                entry_count=expected_seq - 1,
                observed_head=last_head,
                expected_head=expected_head,
                first_invalid_seq=expected_seq,
                failure_code="ENTRY_TOO_LARGE",
                anchor=anchor,
            )
        try:
            obj = strict_json_loads(raw_line)
        except HarnessError as err:
            code = "DUPLICATE_JSON_MEMBER" if err.code == "DUPLICATE_FIELD" else "INVALID_JSON_OR_UTF8"
            return _fail_verification(
                entry_count=expected_seq - 1,
                observed_head=last_head,
                expected_head=expected_head,
                first_invalid_seq=expected_seq,
                failure_code=code,
                anchor=anchor,
            )
        if not isinstance(obj, dict):
            return _fail_verification(
                entry_count=expected_seq - 1,
                observed_head=last_head,
                expected_head=expected_head,
                first_invalid_seq=expected_seq,
                failure_code="ENTRY_NOT_OBJECT",
                anchor=anchor,
            )

        # Canonical representation check
        try:
            canon_bytes = canonical_json_bytes(obj)
        except HarnessError:
            return _fail_verification(
                entry_count=expected_seq - 1,
                observed_head=last_head,
                expected_head=expected_head,
                first_invalid_seq=expected_seq,
                failure_code="NONCANONICAL_ENTRY",
                anchor=anchor,
            )
        if canon_bytes != raw_line:
            return _fail_verification(
                entry_count=expected_seq - 1,
                observed_head=last_head,
                expected_head=expected_head,
                first_invalid_seq=expected_seq,
                failure_code="NONCANONICAL_ENTRY",
                anchor=anchor,
            )

        # Schema & field validation
        try:
            require_exact_keys(obj, required=LEDGER_ENTRY_FIELDS, context="ledger_entry")
            if obj["schema"] != LEDGER_SCHEMA:
                raise HarnessError("INVALID_FIELD", "Invalid ledger entry schema.")
            seq = require_int(obj["seq"], "seq", min_val=1)
            sess_id = require_id(obj["session_id"], "session_id")
            tx_id = require_id(obj["transaction_id"], "transaction_id")
            require_timestamp(obj["timestamp"], "timestamp")
            prev_dig = require_digest(obj["previous_digest"], "previous_digest")
            require_digest(obj["event_digest"], "event_digest")
            require_digest(obj["policy_digest"], "policy_digest")
            require_enum(obj["decision"], VALID_DECISIONS, "decision")
            if not isinstance(obj["verdict_code"], str) or not obj["verdict_code"]:
                raise HarnessError("INVALID_FIELD", "verdict_code invalid.")
            require_enum(obj["execution_status"], VALID_EXECUTION_STATES, "execution_status")
            pre_root = require_digest(obj["pre_state_root"], "pre_state_root")
            post_root = require_digest(obj["post_state_root"], "post_state_root")
            ent_dig = require_digest(obj["entry_digest"], "entry_digest")
        except HarnessError:
            return _fail_verification(
                entry_count=expected_seq - 1,
                observed_head=last_head,
                expected_head=expected_head,
                first_invalid_seq=expected_seq,
                failure_code="INVALID_ENTRY_FIELDS",
                anchor=anchor,
            )

        if seq != expected_seq:
            return _fail_verification(
                entry_count=expected_seq - 1,
                observed_head=last_head,
                expected_head=expected_head,
                first_invalid_seq=expected_seq,
                failure_code="SEQUENCE_MISMATCH",
                anchor=anchor,
            )
        if expected_session is None:
            expected_session = sess_id
        elif sess_id != expected_session:
            return _fail_verification(
                entry_count=expected_seq - 1,
                observed_head=last_head,
                expected_head=expected_head,
                first_invalid_seq=expected_seq,
                failure_code="SESSION_ID_MISMATCH",
                anchor=anchor,
            )
        if tx_id in seen_tx_ids:
            return _fail_verification(
                entry_count=expected_seq - 1,
                observed_head=last_head,
                expected_head=expected_head,
                first_invalid_seq=expected_seq,
                failure_code="DUPLICATE_TRANSACTION_ID",
                anchor=anchor,
            )
        seen_tx_ids.add(tx_id)

        if prev_dig != expected_prev:
            return _fail_verification(
                entry_count=expected_seq - 1,
                observed_head=last_head,
                expected_head=expected_head,
                first_invalid_seq=expected_seq,
                failure_code="BROKEN_CHAIN_LINK",
                anchor=anchor,
            )
        if expected_pre_root is not None and pre_root != expected_pre_root:
            return _fail_verification(
                entry_count=expected_seq - 1,
                observed_head=last_head,
                expected_head=expected_head,
                first_invalid_seq=expected_seq,
                failure_code="STATE_ROOT_DISCONTINUITY",
                anchor=anchor,
            )

        body_without_digest = {k: v for k, v in obj.items() if k != "entry_digest"}
        computed = compute_entry_digest(body_without_digest)
        if computed != ent_dig:
            return _fail_verification(
                entry_count=expected_seq - 1,
                observed_head=last_head,
                expected_head=expected_head,
                first_invalid_seq=expected_seq,
                failure_code="ENTRY_DIGEST_MISMATCH",
                anchor=anchor,
            )

        last_head = ent_dig
        expected_prev = ent_dig
        expected_pre_root = post_root
        expected_seq += 1

    count = expected_seq - 1
    if expected_head is not None and last_head != expected_head:
        return _fail_verification(
            entry_count=count,
            observed_head=last_head,
            expected_head=expected_head,
            first_invalid_seq=count,
            failure_code="EXPECTED_HEAD_MISMATCH",
            anchor=anchor,
        )

    return {
        "verified": True,
        "format": LEDGER_SCHEMA,
        "entry_count": count,
        "observed_head": last_head,
        "expected_head": expected_head,
        "first_invalid_seq": None,
        "failure_code": None,
        "anchor": anchor,
    }


def verify_ledger_file(
    path: pathlib.Path,
    *,
    expected_head: Optional[str] = None,
) -> Dict[str, Any]:
    """Verify a ledger file on disk via descriptor-jailed read."""
    try:
        raw, _ = read_jailed_bytes(path.parent, [path.name], max_bytes=MAX_LEDGER_TOTAL_BYTES)
    except HarnessError as err:
        anchor = "INDEPENDENT_HEAD" if expected_head is not None else "LOCAL_HEAD"
        return _fail_verification(
            entry_count=0,
            observed_head=None,
            expected_head=expected_head,
            first_invalid_seq=1,
            failure_code=err.code,
            anchor=anchor,
        )
    return verify_ledger_bytes(raw, expected_head=expected_head)


def read_ledger_page(
    state_dir: pathlib.Path,
    ledger_id: str,
    *,
    after_seq: int = 0,
    limit: int = 50,
) -> Dict[str, Any]:
    path = ledger_path(state_dir, ledger_id)
    if not path.exists():
        return {
            "ledger_id": ledger_id,
            "entries": [],
            "next_after_seq": None,
            "head": None,
        }
    raw, _ = read_jailed_bytes(path.parent, [path.name], max_bytes=MAX_LEDGER_TOTAL_BYTES)
    entries: List[Dict[str, Any]] = []
    head: Optional[str] = None
    next_after: Optional[int] = None
    for line in raw.split(b"\n"):
        if not line:
            continue
        obj = strict_json_loads(line)
        head = obj.get("entry_digest")
        seq = int(obj.get("seq", 0))
        if seq > after_seq:
            if len(entries) < limit:
                entries.append(obj)
            else:
                next_after = entries[-1]["seq"]
    return {
        "ledger_id": ledger_id,
        "entries": entries,
        "next_after_seq": next_after,
        "head": head,
    }


def project_committed_ledger(
    state_dir: pathlib.Path,
    tx_manager: TransactionManager,
    namespace: str,
) -> Dict[str, Tuple[int, str]]:
    """Idempotently project all COMMITTED journal settlements onto ledger + replay sidecar (P0-01/P0-02).

    Returns mapping {transaction_id: (ledger_seq, entry_digest)} after verifying extended ledger integrity.
    """
    state = tx_manager.inspect_namespace(namespace)
    ordered_tids = list(state.get("committed_order") or [])
    by_ledger: Dict[str, List[Dict[str, Any]]] = {}
    for tid in ordered_tids:
        tx = state["transactions"].get(tid)
        if not isinstance(tx, dict) or tx.get("state") != "COMMITTED":
            continue
        proj = tx.get("ledger_projection")
        if not isinstance(proj, dict) or not proj.get("ledger_id"):
            continue
        lid = str(proj["ledger_id"])
        by_ledger.setdefault(lid, []).append(proj)

    tx_to_ledger: Dict[str, Tuple[int, str]] = {}
    for lid, projs in by_ledger.items():
        require_id(lid, "ledger_id")
        with acquire_namespace_lock(state_dir, f"ledger_{lid}"):
            lpath = ledger_path(state_dir, lid)
            epath = ledger_events_path(state_dir, lid)

            existing_raw = b""
            by_tx_id: Dict[str, Dict[str, Any]] = {}
            prev_digest = GENESIS_DIGEST
            prev_post_root: Optional[str] = None
            next_seq = 1

            if lpath.exists():
                existing_raw, _ = read_jailed_bytes(lpath.parent, [lpath.name], max_bytes=MAX_LEDGER_TOTAL_BYTES)
                lver = verify_ledger_bytes(existing_raw)
                if not lver["verified"]:
                    raise HarnessError(
                        "INVALID_ARTIFACT",
                        f"Ledger '{lid}' failed verification during projection: {lver['failure_code']}",
                    )
                for raw_ln in existing_raw[:-1].split(b"\n"):
                    ent = strict_json_loads(raw_ln)
                    by_tx_id[ent["transaction_id"]] = ent
                    prev_digest = ent["entry_digest"]
                    prev_post_root = ent["post_state_root"]
                    next_seq = int(ent["seq"]) + 1

            existing_replay_seqs: set[int] = set()
            if epath.exists():
                eraw, _ = read_jailed_bytes(epath.parent, [epath.name], max_bytes=MAX_LEDGER_TOTAL_BYTES)
                if eraw:
                    if not eraw.endswith(b"\n"):
                        raise HarnessError("INVALID_ARTIFACT", "Replay sidecar missing terminal newline during projection.")
                    for rln in eraw[:-1].split(b"\n"):
                        if not rln:
                            raise HarnessError("INVALID_ARTIFACT", "Replay sidecar empty line during projection.")
                        rrec = strict_json_loads(rln)
                        if isinstance(rrec, dict) and isinstance(rrec.get("seq"), int):
                            existing_replay_seqs.add(int(rrec["seq"]))

            appended_ledger = False
            for proj in projs:
                tid = str(proj["transaction_id"])
                ent = by_tx_id.get(tid)
                if ent is None:
                    if prev_post_root is not None and proj["pre_state_root"] != prev_post_root:
                        raise HarnessError(
                            "INVALID_STATE",
                            "STATE_ROOT_DISCONTINUITY during atomic ledger projection.",
                        )
                    body: Dict[str, Any] = {
                        "schema": LEDGER_SCHEMA,
                        "seq": next_seq,
                        "session_id": require_id(proj["session_id"], "session_id"),
                        "transaction_id": require_id(tid, "transaction_id"),
                        "timestamp": require_timestamp(proj["timestamp"], "timestamp"),
                        "previous_digest": require_digest(prev_digest, "previous_digest"),
                        "event_digest": require_digest(proj["event_digest"], "event_digest"),
                        "policy_digest": require_digest(proj["policy_digest"], "policy_digest"),
                        "decision": require_enum(proj["decision"], VALID_DECISIONS, "decision"),
                        "verdict_code": str(proj["verdict_code"]),
                        "execution_status": require_enum(proj["execution_status"], VALID_EXECUTION_STATES, "execution_status"),
                        "pre_state_root": require_digest(proj["pre_state_root"], "pre_state_root"),
                        "post_state_root": require_digest(proj["post_state_root"], "post_state_root"),
                    }
                    edig = compute_entry_digest(body)
                    ent = dict(body)
                    ent["entry_digest"] = edig
                    line_bytes = canonical_json_bytes(ent) + b"\n"
                    if len(line_bytes) > MAX_ENTRY_BYTES:
                        raise HarnessError("BODY_TOO_LARGE", "Projected ledger entry exceeds 64 KiB cap.")
                    replay_bytes = _build_authenticated_replay_bytes(ent, proj)
                    proposed = verify_ledger_bytes(existing_raw + line_bytes)
                    if not proposed["verified"]:
                        raise HarnessError(
                            "INVALID_STATE",
                            f"Projected ledger extension invalid: {proposed['failure_code']}",
                        )
                    append_durable_line(lpath, line_bytes, max_file_bytes=MAX_LEDGER_TOTAL_BYTES)
                    existing_raw += line_bytes
                    appended_ledger = True
                    by_tx_id[tid] = ent
                    prev_digest = edig
                    prev_post_root = ent["post_state_root"]
                    next_seq += 1
                    if ent["seq"] not in existing_replay_seqs:
                        append_durable_line(epath, replay_bytes, max_file_bytes=MAX_LEDGER_TOTAL_BYTES)
                        existing_replay_seqs.add(int(ent["seq"]))
                elif int(ent["seq"]) not in existing_replay_seqs:
                    replay_bytes = _build_authenticated_replay_bytes(ent, proj)
                    append_durable_line(epath, replay_bytes, max_file_bytes=MAX_LEDGER_TOTAL_BYTES)
                    existing_replay_seqs.add(int(ent["seq"]))

                tx_to_ledger[tid] = (int(ent["seq"]), str(ent["entry_digest"]))

            if appended_ledger:
                final_ver = verify_ledger_file(lpath)
                if not final_ver["verified"]:
                    raise HarnessError(
                        "INVALID_ARTIFACT",
                        f"Extended ledger failed post-projection verification: {final_ver['failure_code']}",
                    )

    return tx_to_ledger


def commit_session_evaluation(
    *,
    state_dir: pathlib.Path,
    tx_manager: TransactionManager,
    session_id: str,
    ledger_id: str,
    request_id: str,
    policy: Dict[str, Any],
    expected_policy_digest: str,
    requested_mode: str,
    event: Dict[str, Any],
    operation: str = "policy_evaluate",
    hold_eval_lock: bool = True,
    live_evaluator: Optional[Any] = None,
) -> Tuple[Dict[str, Any], Dict[str, Any], str, str]:
    """Single authoritative transaction + ledger + replay commitment path (P0-01, P0-02, P0-03, P1-01).

    Used identically by demo, pipelines, and interactive server evaluations.
    Returns (result_dict, evidence_dict, resolved_mode, post_state_root).
    """
    from contextlib import nullcontext

    ns = f"sess_{session_id}"
    # Include ALL execution-affecting fields (mode, session_id, policy_digest, event) in input_digest (P0-03).
    in_digest = domain_digest(
        "mekreflect.eval-request.v1",
        {
            "session_id": session_id,
            "policy_digest": expected_policy_digest,
            "mode": requested_mode,
            "operation": operation,
            "event": event,
        },
    )

    lock_cm = (
        acquire_namespace_lock(state_dir, f"eval_{session_id}", deadline_s=SESSION_EVAL_LOCK_DEADLINE_S)
        if hold_eval_lock
        else nullcontext()
    )
    with lock_cm:
        # Project any crash-interrupted prior settlements before reserving/checking replay (P0-02).
        project_committed_ledger(state_dir, tx_manager, ns)

        tx, pre_ps, is_replay = tx_manager.reserve(
            ns,
            request_id=request_id,
            session_id=session_id,
            operation=operation,
            policy_digest=expected_policy_digest,
            input_digest=in_digest,
            quota_limit=int(policy["budget"]["max_calls"]),
            units=1,
        )
        tx_id = str(tx["transaction_id"])

        if is_replay:
            if tx["state"] == "COMMITTED":
                projected_map = project_committed_ledger(state_dir, tx_manager, ns)
                l_seq, l_head = projected_map.get(tx_id, (None, None))
                stored_resp = tx.get("terminal_response")
                if not isinstance(stored_resp, dict):
                    raise HarnessError(
                        "INVALID_STATE",
                        "Committed transaction missing persisted terminal response for idempotent replay.",
                    )
                res_copy = dict(stored_resp["result"])
                ev_copy = {
                    k: (dict(v) if isinstance(v, dict) else v)
                    for k, v in stored_resp["evidence"].items()
                }
                if l_seq is not None and l_head is not None:
                    res_copy["ledger_seq"] = l_seq
                    res_copy["ledger_head"] = l_head
                    ev_copy["e0"] = {
                        **ev_copy["e0"],
                        "artifact_digest": l_head,
                        "verification_digest": l_head,
                    }
                resolved_mode = str(stored_resp["resolved_mode"])
                post_root = str(tx.get("post_state_root") or tx["pre_state_root"])
                return res_copy, ev_copy, resolved_mode, post_root
            if tx["state"] == "FAILED":
                erec = tx.get("error_record") or {}
                raise HarnessError(
                    str(erec.get("code") or "INVALID_STATE"),
                    str(erec.get("message") or "Previous attempt for this request_id failed."),
                    retryable=False,
                )
            raise HarnessError("BUSY", "Identical request_id is still in progress.", retryable=True)

        tx_manager.mark_started(ns, tx_id)
        now_iso = utc_now()
        try:
            if requested_mode == "live":
                if live_evaluator is None:
                    raise HarnessError("NOT_INSTALLED", "Live policy evaluation requires an attached live proxy evaluator.")
                detail, post_ps, resolved_mode, e1_kind = live_evaluator(policy, event, pre_ps, now_iso)
            else:
                detail, post_ps = evaluate_portable_event(policy, event, pre_ps, now_iso=now_iso, ledger_state="PASS")
                resolved_mode = "PORTABLE"
                e1_kind = "E1-PORTABLE-DRYRUN"

            res_digest = domain_digest("mekreflect.eval-result.v1", detail)
            ev_digest = domain_digest("mekreflect.event.v1", event)

            # Pre-validate committed state roots + ledger/replay payload sizes BEFORE committing quota (P0-02)!
            ns_before = tx_manager.inspect_namespace(ns)
            pre_cseq = int(ns_before["committed_seq"])
            pre_cunits = int(ns_before["committed_units"])
            post_cseq = pre_cseq + 1
            post_cunits = pre_cunits + int(tx["reservation_units"])
            pre_root_preview = compute_committed_state_root(
                ns,
                committed_seq=pre_cseq,
                committed_units=pre_cunits,
                calls_used=int(ns_before["calls_used"]),
                denials_used=int(ns_before["denials_used"]),
                lockout_until=ns_before["lockout_until"],
            )
            calls_delta = max(0, int(post_ps.calls_used) - int(pre_ps.calls_used))
            denials_delta = max(0, int(post_ps.denials_used) - int(pre_ps.denials_used))
            post_calls = int(ns_before["calls_used"]) + calls_delta
            post_denials = int(ns_before["denials_used"]) + denials_delta
            from harness.policy import merge_lockout_until

            post_lockout = merge_lockout_until(ns_before["lockout_until"], post_ps.lockout_until)
            post_root_preview = compute_committed_state_root(
                ns,
                committed_seq=post_cseq,
                committed_units=post_cunits,
                calls_used=post_calls,
                denials_used=post_denials,
                lockout_until=post_lockout,
            )
            preview_entry = {
                "schema": LEDGER_SCHEMA,
                "seq": post_cseq,
                "session_id": session_id,
                "transaction_id": tx_id,
                "timestamp": now_iso,
                "previous_digest": GENESIS_DIGEST,
                "event_digest": ev_digest,
                "policy_digest": expected_policy_digest,
                "decision": detail["decision"],
                "verdict_code": detail["verdict_code"],
                "execution_status": "COMMITTED",
                "pre_state_root": pre_root_preview,
                "post_state_root": post_root_preview,
                "entry_digest": GENESIS_DIGEST,
            }
            if len(canonical_json_bytes(preview_entry) + b"\n") > MAX_ENTRY_BYTES:
                raise HarnessError("BODY_TOO_LARGE", "Ledger entry exceeds 64 KiB cap.")
            preview_proj = {
                "ledger_id": ledger_id,
                "session_id": session_id,
                "transaction_id": tx_id,
                "timestamp": now_iso,
                "event": event,
                "event_digest": ev_digest,
                "policy_digest": expected_policy_digest,
                "decision": detail["decision"],
                "verdict_code": detail["verdict_code"],
                "execution_status": "COMMITTED",
                "pre_state_root": pre_root_preview,
                "post_state_root": post_root_preview,
                "pre_committed_seq": pre_cseq,
                "pre_committed_units": pre_cunits,
                "post_committed_seq": post_cseq,
                "post_committed_units": post_cunits,
                "pre_state": {
                    "calls_used": int(ns_before["calls_used"]),
                    "denials_used": int(ns_before["denials_used"]),
                    "lockout_until": ns_before["lockout_until"],
                },
                "post_state": {
                    "calls_used": post_calls,
                    "denials_used": post_denials,
                    "lockout_until": post_lockout,
                },
            }
            _build_authenticated_replay_bytes(preview_entry, preview_proj)
        except HarnessError as err:
            tx_manager.settle(
                ns,
                tx_id,
                new_state="FAILED",
                reconciliation={"reason": err.code},
                error_record={"code": err.code, "message": err.message},
            )
            raise
        except Exception as exc:
            tx_manager.settle(
                ns,
                tx_id,
                new_state="UNKNOWN_EFFECT" if requested_mode == "live" else "FAILED",
                reconciliation={"reason": f"unexpected_{type(exc).__name__}"},
                error_record={"code": "INTERNAL_ERROR", "message": "Unexpected evaluation failure."},
            )
            raise HarnessError("INTERNAL_ERROR", "Unexpected evaluation failure.") from exc

        remaining = max(0, int(policy["budget"]["max_calls"]) - post_calls)
        result_template = {
            "transaction_id": tx_id,
            "event_id": detail["event_id"],
            "decision": detail["decision"],
            "verdict_code": detail["verdict_code"],
            "verdict_source": resolved_mode,
            "matched_rule": detail["matched_rule"],
            "blocking_layer": detail["blocking_layer"],
            "layers": detail["layers"],
            "execution_status": "COMMITTED",
            "remaining_calls": remaining,
            "lockout_until": post_lockout,
            "ledger_seq": None,
            "ledger_head": None,
            "state_root": post_root_preview,
        }
        ev_template = make_evidence(
            e0={
                "kind": "E0-HASHCHAIN",
                "status": "VERIFIED",
                "artifact_digest": post_root_preview,
                "verification_digest": post_root_preview,
                "anchor": "LOCAL_HEAD",
            },
            e1={
                "kind": e1_kind,
                "status": "VERIFIED",
                "transcript_independent": False,
                "policy_digest": expected_policy_digest,
                "session_id": session_id,
            },
        )
        tx, post_root = tx_manager.settle(
            ns,
            tx_id,
            new_state="COMMITTED",
            result_digest=res_digest,
            policy_state=post_ps,
            pre_policy_state=pre_ps,
            ledger_projection=preview_proj,
            terminal_response={
                "result": result_template,
                "evidence": ev_template,
                "resolved_mode": resolved_mode,
            },
        )
        projected_map = project_committed_ledger(state_dir, tx_manager, ns)
        l_seq, l_head = projected_map[tx_id]

        final_result = dict(result_template)
        final_result["ledger_seq"] = l_seq
        final_result["ledger_head"] = l_head
        final_result["state_root"] = post_root
        final_ev = make_evidence(
            e0={
                "kind": "E0-HASHCHAIN",
                "status": "VERIFIED",
                "artifact_digest": l_head,
                "verification_digest": l_head,
                "anchor": "LOCAL_HEAD",
            },
            e1={
                "kind": e1_kind,
                "status": "VERIFIED",
                "transcript_independent": False,
                "policy_digest": expected_policy_digest,
                "session_id": session_id,
            },
        )
        return final_result, final_ev, resolved_mode, post_root


def read_replay_records(
    state_dir: pathlib.Path,
    ledger_id: str,
    *,
    start_seq: Optional[int] = None,
    end_seq: Optional[int] = None,
    require_complete: bool = True,
) -> List[Dict[str, Any]]:
    """Read replay sidecar records authenticating every field (state roots, timestamps, policy_digest, coverage) against ledger (P0-05)."""
    require_id(ledger_id, "ledger_id")
    with acquire_namespace_lock(state_dir, f"ledger_{ledger_id}"):
        lpath = ledger_path(state_dir, ledger_id)
        epath = ledger_events_path(state_dir, ledger_id)
        if not lpath.exists():
            if epath.exists():
                raise HarnessError("INVALID_ARTIFACT", "Replay sidecar exists without corresponding hash-chained ledger.")
            return []

        lraw, _ = read_jailed_bytes(lpath.parent, [lpath.name], max_bytes=MAX_LEDGER_TOTAL_BYTES)
        lver = verify_ledger_bytes(lraw)
        if not lver["verified"]:
            raise HarnessError(
                "INVALID_ARTIFACT",
                f"Primary ledger failed cryptographic verification before replay: {lver['failure_code']}",
            )
        ledger_by_seq: Dict[int, Dict[str, Any]] = {}
        for line in lraw[:-1].split(b"\n"):
            entry = strict_json_loads(line)
            ledger_by_seq[int(entry["seq"])] = entry

        if not epath.exists():
            if require_complete and ledger_by_seq:
                raise HarnessError("INVALID_ARTIFACT", "Replay sidecar is missing for verified ledger entries.")
            return []

        raw, _ = read_jailed_bytes(epath.parent, [epath.name], max_bytes=MAX_LEDGER_TOTAL_BYTES)
        if not raw:
            if require_complete and ledger_by_seq:
                raise HarnessError("INVALID_ARTIFACT", "Replay sidecar is empty for verified ledger entries.")
            return []
        if not raw.endswith(b"\n"):
            raise HarnessError("INVALID_ARTIFACT", "Replay sidecar missing terminal newline.")

        out: List[Dict[str, Any]] = []
        seen_seqs: set[int] = set()
        for line in raw[:-1].split(b"\n"):
            if not line:
                raise HarnessError("INVALID_ARTIFACT", "Replay sidecar contains empty line.")
            rec = strict_json_loads(line)
            if not isinstance(rec, dict):
                raise HarnessError("INVALID_ARTIFACT", "Replay sidecar entry is not a JSON object.")
            seq = rec.get("seq")
            if not isinstance(seq, int) or isinstance(seq, bool) or seq not in ledger_by_seq:
                raise HarnessError("INVALID_ARTIFACT", "Replay sidecar seq does not match any verified ledger entry.")
            if seq in seen_seqs:
                raise HarnessError("INVALID_ARTIFACT", f"Duplicate replay sidecar entry for seq {seq}.")
            seen_seqs.add(seq)
            anchored = ledger_by_seq[seq]
            if rec.get("entry_digest") != anchored["entry_digest"]:
                raise HarnessError("INVALID_ARTIFACT", f"Replay sidecar entry_digest mismatch at seq {seq}.")
            if rec.get("session_id") != anchored["session_id"]:
                raise HarnessError("INVALID_ARTIFACT", f"Replay sidecar session_id mismatch at seq {seq}.")
            if rec.get("transaction_id") != anchored["transaction_id"]:
                raise HarnessError("INVALID_ARTIFACT", f"Replay sidecar transaction_id mismatch at seq {seq}.")
            if rec.get("timestamp") != anchored["timestamp"]:
                raise HarnessError("INVALID_ARTIFACT", f"Replay sidecar timestamp mismatch at seq {seq}.")
            if rec.get("policy_digest") != anchored["policy_digest"]:
                raise HarnessError("INVALID_ARTIFACT", f"Replay sidecar policy_digest mismatch at seq {seq}.")
            if rec.get("decision") != anchored["decision"] or rec.get("verdict_code") != anchored["verdict_code"]:
                raise HarnessError("INVALID_ARTIFACT", f"Replay sidecar verdict mismatch against ledger at seq {seq}.")
            ev = rec.get("event")
            if not isinstance(ev, dict):
                raise HarnessError("INVALID_ARTIFACT", f"Replay sidecar missing event object at seq {seq}.")
            if domain_digest("mekreflect.event.v1", ev) != anchored["event_digest"]:
                raise HarnessError("INVALID_ARTIFACT", f"Replay sidecar event_digest mismatch at seq {seq}.")
            _verify_replay_state_roots(
                session_id=anchored["session_id"],
                rec=rec,
                expected_pre_root=anchored["pre_state_root"],
                expected_post_root=anchored["post_state_root"],
            )
            out.append(rec)

        if require_complete:
            if start_seq is not None and end_seq is not None:
                expected_range = set(range(start_seq, end_seq + 1))
                missing_ledger = sorted(expected_range - set(ledger_by_seq.keys()))
                missing_sidecar = sorted(expected_range - seen_seqs)
                if missing_ledger or missing_sidecar:
                    raise HarnessError(
                        "INVALID_ARTIFACT",
                        f"Incomplete replay coverage for [{start_seq}, {end_seq}].",
                    )
            elif seen_seqs != set(ledger_by_seq.keys()):
                raise HarnessError(
                    "INVALID_ARTIFACT",
                    "Replay sidecar is missing authenticated records for one or more ledger entries.",
                )

        out.sort(key=lambda r: int(r["seq"]))
        return out


def _pick_one_bit_hex_flip(byte_val: int) -> Optional[Tuple[int, int]]:
    """Find a 1-bit flip on an ASCII lowercase hex char ('0'-'9', 'a'-'f') that remains valid lowercase hex."""
    valid_hex = set(b"0123456789abcdef")
    for bit_idx in range(8):
        cand = byte_val ^ (1 << bit_idx)
        if cand in valid_hex and cand != byte_val:
            return cand, bit_idx
    return None


def is_tamper_experiment_passed(report: Dict[str, Any]) -> bool:
    """Single authoritative tamper experiment pass predicate across evidence, CLI, demo, and CI (P0-19)."""
    if not isinstance(report, dict):
        return False
    return bool(
        report.get("original_verified_before") is True
        and report.get("original_verified_after") is True
        and isinstance(report.get("original_digest_before"), str)
        and len(report["original_digest_before"]) == 64
        and report.get("original_digest_before") == report.get("original_digest_after")
        and report.get("differing_bits") == 1
        and report.get("modified_verified") is False
    )


def run_one_bit_tamper_experiment(
    state_dir: pathlib.Path,
    ledger_id: str,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Copy a verified ledger into scratch, flip exactly 1 bit preserving JSON/hex syntax, and verify rejection.

    Original ledger MUST remain byte-identical (Section 4.5 & 5.9).
    Returns (TamperReport, Evidence).
    """
    orig_path = ledger_path(state_dir, ledger_id)
    if not orig_path.exists():
        raise HarnessError("NOT_FOUND", f"Ledger '{ledger_id}' does not exist or has no entries.")

    orig_bytes_before, _ = read_jailed_bytes(orig_path.parent, [orig_path.name], max_bytes=MAX_LEDGER_TOTAL_BYTES)
    orig_digest_before = sha256_bytes(orig_bytes_before)
    before_ver = verify_ledger_bytes(orig_bytes_before)

    # Locate a hex character inside an entry_digest field so JSON and hex validity are preserved.
    marker = b'"entry_digest":"'
    idx = orig_bytes_before.find(marker)
    if idx < 0:
        raise HarnessError("INVALID_ARTIFACT", "Could not locate entry_digest field in ledger.")
    target_offset = idx + len(marker)
    if target_offset >= len(orig_bytes_before):
        raise HarnessError("INVALID_ARTIFACT", "Truncated entry_digest field.")

    orig_octet = orig_bytes_before[target_offset]
    flipped = _pick_one_bit_hex_flip(orig_octet)
    if flipped is None:
        raise HarnessError("INTERNAL_ERROR", "Unable to select 1-bit lowercase hex transition.")
    new_octet, bit_index = flipped

    mutated = bytearray(orig_bytes_before)
    mutated[target_offset] = new_octet
    mutated_bytes = bytes(mutated)
    modified_digest = sha256_bytes(mutated_bytes)

    # Compute exact Hamming bit difference across entire buffer.
    diff_bits = sum((a ^ b).bit_count() for a, b in zip(orig_bytes_before, mutated_bytes))

    # Write disposable copy in private scratch dir with unique suffix and guaranteed unlink (SEC4-R2-05).
    scratch_dir = ensure_private_dir(state_dir / "scratch")
    copy_path = scratch_dir / f"tamper_{ledger_id}_{secrets.token_hex(8)}.jsonl"
    try:
        atomic_write_private(copy_path, mutated_bytes)
        mod_ver = verify_ledger_file(copy_path)
    finally:
        try:
            if copy_path.exists():
                copy_path.unlink()
        except OSError:
            pass

    # Re-read and re-verify original ledger to prove byte-identity.
    orig_bytes_after, _ = read_jailed_bytes(orig_path.parent, [orig_path.name], max_bytes=MAX_LEDGER_TOTAL_BYTES)
    orig_digest_after = sha256_bytes(orig_bytes_after)
    after_ver = verify_ledger_bytes(orig_bytes_after)

    report = {
        "original_verified_before": bool(before_ver["verified"]),
        "original_verified_after": bool(after_ver["verified"]),
        "original_digest_before": orig_digest_before,
        "original_digest_after": orig_digest_after,
        "modified_digest": modified_digest,
        "byte_offset": target_offset,
        "bit_index": bit_index,
        "differing_bits": diff_bits,
        "modified_verified": bool(mod_ver["verified"]),
        "rejection_code": mod_ver["failure_code"],
    }

    experiment_ok = is_tamper_experiment_passed(report)
    report["experiment_passed"] = experiment_ok

    ev = make_evidence(
        e0={
            "kind": "E0-HASHCHAIN",
            "status": "VERIFIED" if experiment_ok else "FAILED",
            "artifact_digest": orig_digest_after,
            "verification_digest": domain_digest("mekreflect.tamper.v1", report),
            "anchor": "LOCAL_HEAD" if experiment_ok else "NONE",
        },
        e2={
            "kind": "E2-PORTABLE",
            "status": "VERIFIED" if experiment_ok else "FAILED",
            "freshness": "SESSION",
            "run_id": ledger_id,
            "measurement_digest": domain_digest("mekreflect.tamper.v1", report),
        },
    )
    return report, ev
