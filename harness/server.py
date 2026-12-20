"""Control plane coordinator managing sessions, policies, runs, browser bindings, and server lifecycle."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import copy
import fcntl
import hashlib
import hmac
import os
import pathlib
import threading
import time
from collections import OrderedDict
from typing import Any, Dict, List, Optional, Tuple

from harness import API_VERSION, GLOBAL_INVARIANT, HARNESS_VERSION
from harness.adapters.audit_pack import run_native_audit_pack
from harness.adapters.diagnostics import run_mek_selftest
from harness.adapters.edgessm import run_edgessm
from harness.adapters.fhe import run_fhe_check, run_fhe_ssm_n8192
from harness.adapters.piercer import run_keccak256_eth_hex
from harness.adapters.pqc import run_pqc_dudect_quick, run_pqc_selftest
from harness.adapters.proxy import evaluate_live_proxy_event
from harness.adapters.qchem import compute_sweep_coordinates, run_qchem_eval
from harness.arena import list_arena_cases, run_arena, solve_minimum_distinguishing_basis
from harness.benchmark import list_suites, run_benchmark_suite
from harness.canonical import canonical_json_bytes, domain_digest, strict_json_loads, utc_now
from harness.config import (
    HarnessConfig,
    host_arch_id,
    host_platform_id,
    load_settings,
    update_settings,
)
from harness.contracts import (
    VALID_REQUESTED_MODES,
    generate_id,
    generate_nonce,
    require_bool,
    require_digest,
    require_enum,
    require_id,
    require_int,
    require_object,
    require_slug,
    require_string,
)
from harness.discovery import DiscoveredEngine, build_doctor_report, discover_capabilities
from harness.errors import HarnessError
from harness.evidence import compose_pipeline_evidence, downgrade_cached, empty_evidence, make_evidence
from harness.filesystem import atomic_write_private, ensure_private_dir, read_jailed_bytes
from harness.hooks import get_hook_inventory, preview_hook_plan
from harness.ledger import (
    commit_session_evaluation,
    ledger_path,
    project_committed_ledger,
    read_ledger_page,
    read_replay_records,
    run_one_bit_tamper_experiment,
    verify_ledger_file,
)
from harness.passport import generate_passport, read_passport_download
from harness.policy import (
    PolicyEvalState,
    PORTABLE_PROFILE_ID,
    evaluate_portable_event,
    lint_policy,
    load_default_policy,
    policy_digest,
    validate_policy_strict,
)
from harness.proofs import build_proof_inventory, run_proof_check
from harness.receipts import attest_session_ledger, list_receipts, verify_stored_receipt
from harness.replay import run_policy_replay
from harness.risk import MAX_BATCH_MODELS, check_monotonicity, solve_finite_horizon
from harness.tls import build_tls13_context
from harness.transactions import (
    MutationIdempotencyStore,
    RuntimeStateLock,
    SESSION_EVAL_LOCK_DEADLINE_S,
    TransactionManager,
    acquire_namespace_lock,
)
from harness.transport import BoundedStudioHTTPServer
from pipelines.recipes import load_recipes
from pipelines.runner import run_pipeline, validate_pipeline_admission


MAX_BROWSER_SESSIONS = 64
MAX_CACHED_SESSIONS = 256
MAX_CACHED_ARENA_RUNS = 256
MAX_CACHED_RUNS = 512
MAX_CONCURRENT_BENCH = 2
MAX_CONCURRENT_PROOF_CHECK = 2
MAX_CONCURRENT_PIPELINES = 8
MAX_CONCURRENT_QCHEM_SWEEPS = 2


class ControlPlane:
    """Thread-safe coordinator owning all runtime state, sessions, policies, and bounded pools."""

    def __init__(
        self,
        config: HarnessConfig,
        *,
        initial_policy: Optional[Dict[str, Any]] = None,
        initial_session_id: Optional[str] = None,
        require_startup_token: Optional[bool] = None,
    ) -> None:
        self.config = config
        self.state_dir = config.state_dir
        self.boot_nonce = generate_nonce()
        env_tok = os.environ.get("MEKREFLECT_STARTUP_TOKEN", "").strip()
        self.startup_token = env_tok if env_tok else generate_nonce()
        if require_startup_token is None:
            self.require_startup_token = bool(env_tok or os.environ.get("MEKREFLECT_REQUIRE_TOKEN", "").strip() == "1")
        else:
            self.require_startup_token = bool(require_startup_token)
        # P0-04: Acquire exclusive runtime ownership of state_dir BEFORE startup recovery!
        self._runtime_lock = RuntimeStateLock(self.state_dir)
        try:
            self.tx_manager = TransactionManager(self.state_dir)
            self.idempotency_store = MutationIdempotencyStore(self.state_dir)
            self.recovery_report = self.tx_manager.recover_all_namespaces(
                on_namespace_recovered=lambda ns: project_committed_ledger(self.state_dir, self.tx_manager, ns),
            )

            self._lock = threading.RLock()
            self._browser_sessions: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()
            self._sessions: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()
            self._session_policies: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()
            self._arena_runs: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()
            self._runs: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()
            self._run_cancel_events: Dict[str, Dict[str, Any]] = {}

            # Bounded resource semaphores (Section 6.4)
            self._bench_sem = threading.BoundedSemaphore(MAX_CONCURRENT_BENCH)
            self._proof_sem = threading.BoundedSemaphore(MAX_CONCURRENT_PROOF_CHECK)
            self._pipeline_sem = threading.BoundedSemaphore(MAX_CONCURRENT_PIPELINES)
            self._sweep_sem = threading.BoundedSemaphore(MAX_CONCURRENT_QCHEM_SWEEPS)

            self._default_policy = initial_policy if initial_policy is not None else load_default_policy()
            validate_policy_strict(self._default_policy)

            self._settings = load_settings(self.state_dir, default_mode=config.requested_mode)
            self.capabilities: Dict[str, DiscoveredEngine] = discover_capabilities(config, probe=True)
            self._preseeded_session_id = initial_session_id
            self._preseeded_claimed = False

            self._load_existing_sessions()
        except Exception:
            self._runtime_lock.release()
            raise

    def close(self) -> None:
        """Release exclusive runtime state-dir ownership lock cleanly."""
        self._runtime_lock.release()

    def _load_existing_sessions(self) -> None:
        sdir = ensure_private_dir(self.state_dir / "sessions")
        for sf in sorted(sdir.glob("*.json")):
            try:
                raw, _ = read_jailed_bytes(sdir, [sf.name], max_bytes=262144)
                rec = strict_json_loads(raw)
                sid = rec["session"]["session_id"]
                self._sessions[sid] = rec["session"]
                self._session_policies[sid] = rec["policy"]
            except Exception:
                continue

    def _persist_session(self, session_id: str) -> None:
        sdir = ensure_private_dir(self.state_dir / "sessions")
        rec = {
            "session": self._sessions[session_id],
            "policy": self._session_policies[session_id],
        }
        atomic_write_private(sdir / f"{session_id}.json", canonical_json_bytes(rec) + b"\n")

    def register_browser_session(self, bound_host: str) -> str:
        """Create an opaque 256-bit browser cookie bound to validated Host, capped at 64 entries."""
        cookie_id = generate_nonce()
        with self._lock:
            while len(self._browser_sessions) >= MAX_BROWSER_SESSIONS:
                self._browser_sessions.popitem(last=False)
            owned: set[str] = set()
            active_sid: Optional[str] = None
            # P0-14: Assign preseeded demo session exclusively to the first browser cookie; never share across cookies!
            if (
                self._preseeded_session_id
                and not self._preseeded_claimed
                and self._preseeded_session_id in self._sessions
            ):
                self._preseeded_claimed = True
                owned.add(self._preseeded_session_id)
                active_sid = self._preseeded_session_id
            self._browser_sessions[cookie_id] = {
                "host": bound_host,
                "owned_sessions": owned,
                "active_session_id": active_sid,
                "created_at": utc_now(),
            }
        return cookie_id

    def nonce_for_cookie(self, cookie_id: str) -> str:
        """Derive a per-cookie 256-bit CSRF nonce via HMAC-SHA256(boot_nonce, cookie_id) (CD-C4)."""
        return hmac.new(
            self.boot_nonce.encode("ascii"),
            cookie_id.encode("ascii"),
            hashlib.sha256,
        ).hexdigest()

    def validate_startup_token(self, presented_token: Optional[str]) -> None:
        """Require matching startup token when startup token authentication is enabled (CD-C4)."""
        if not self.require_startup_token:
            return
        if not presented_token or not hmac.compare_digest(presented_token, self.startup_token):
            raise HarnessError("SESSION_REJECTED", "Missing or invalid startup token.")

    def validate_browser_session(self, cookie_id: Optional[str], validated_host: str) -> Dict[str, Any]:
        if not cookie_id:
            raise HarnessError("SESSION_REJECTED", "Missing required browser session cookie.")
        with self._lock:
            bs = self._browser_sessions.get(cookie_id)
            if bs is None:
                raise HarnessError("SESSION_REJECTED", "Unknown or expired browser session cookie.")
            if bs["host"] != validated_host:
                raise HarnessError("SESSION_REJECTED", "Browser session cookie bound to a different host.")
            self._browser_sessions.move_to_end(cookie_id)
            return bs

    def _require_owned_session(self, cookie_id: str, session_id: str) -> Dict[str, Any]:
        require_id(session_id, "session_id")
        with self._lock:
            bs = self._browser_sessions.get(cookie_id)
            if bs is None or session_id not in bs["owned_sessions"]:
                raise HarnessError("NOT_FOUND", "Session not found or not owned by active browser session.")
            sess = self._sessions.get(session_id)
            if sess is None:
                raise HarnessError("NOT_FOUND", "Session record unavailable.")
            return sess

    def _require_open_session(self, cookie_id: str, session_id: str) -> Dict[str, Any]:
        sess = self._require_owned_session(cookie_id, session_id)
        if sess.get("closed"):
            raise HarnessError("INVALID_STATE", "Session is closed and rejects new operations.")
        return sess

    # == Health, Bootstrap, Capabilities, Doctor ==

    def get_health(self) -> Dict[str, Any]:
        avail = sum(1 for c in self.capabilities.values() if c.state == "AVAILABLE")
        return {
            "harness_version": HARNESS_VERSION,
            "api_version": API_VERSION,
            "requested_mode": self.config.requested_mode,
            "host_platform": host_platform_id(),
            "host_arch": host_arch_id(),
            "portable_ready": True,
            "live_engines_available": avail,
            "live_engines_total": len(self.capabilities),
            "global_invariant": GLOBAL_INVARIANT,
        }

    def get_capabilities_list(self) -> Dict[str, Any]:
        return {"items": [self.capabilities[k].to_capability_dict() for k in self.capabilities]}

    def get_bootstrap(self, cookie_id: str) -> Dict[str, Any]:
        with self._lock:
            bs = self._browser_sessions[cookie_id]
            active_sid = bs.get("active_session_id")
            active_sess = self._sessions.get(active_sid) if active_sid else None
            if active_sess is None:
                # Create a clean isolated initial session automatically for this browser session.
                active_sess = self.create_session(
                    cookie_id=cookie_id,
                    requested_mode=self.config.requested_mode,
                    purpose="workbench",
                )
            return {
                "harness_version": HARNESS_VERSION,
                "api_version": API_VERSION,
                "requested_mode": self.config.requested_mode,
                "host_platform": host_platform_id(),
                "host_arch": host_arch_id(),
                "active_session": copy.deepcopy(active_sess),
                "capabilities": [self.capabilities[k].to_capability_dict() for k in self.capabilities],
                "settings": copy.deepcopy(self._settings),
                "evidence_schema": "mekreflect.evidence.v1",
            }

    def run_doctor_op(
        self,
        cookie_id: str,
        session_id: str,
        *,
        refresh: bool,
        strict: bool,
    ) -> Tuple[Dict[str, Any], Dict[str, Any], str]:
        self._require_owned_session(cookie_id, session_id)
        report, caps = build_doctor_report(self.config, strict=strict, refresh=refresh)
        with self._lock:
            self.capabilities = caps
        # P0-08: Never emit E2-NATIVE VERIFIED or LIVE mode from portable readiness alone!
        req_mode = self.config.requested_mode
        avail_count = int(report.get("available_count", 0))
        if req_mode == "portable":
            resolved_mode = "PORTABLE"
            e2_kind = "E2-PORTABLE"
            e2_status = "VERIFIED" if report["portable_ready"] else "FAILED"
        elif req_mode == "auto":
            if report["live_ready"] and avail_count > 0:
                resolved_mode = "LIVE"
                e2_kind = "E2-NATIVE"
                e2_status = "VERIFIED"
            else:
                resolved_mode = "PORTABLE"
                e2_kind = "E2-PORTABLE"
                e2_status = "VERIFIED" if (report["portable_ready"] and not strict) else "INCONCLUSIVE"
        else:
            resolved_mode = "LIVE"
            e2_kind = "E2-NATIVE"
            if report["live_ready"] and avail_count > 0:
                e2_status = "VERIFIED"
            elif avail_count == 0:
                e2_status = "UNAVAILABLE"
            else:
                e2_status = "INCONCLUSIVE"
        ev = make_evidence(
            e2={
                "kind": e2_kind,
                "status": e2_status,
                "freshness": "SESSION",
                "run_id": generate_id(),
                "measurement_digest": domain_digest("mekreflect.doctor.v1", report),
            }
        )
        return report, ev, resolved_mode

    # == Sessions ==

    def create_session(
        self,
        *,
        cookie_id: Optional[str],
        requested_mode: str,
        purpose: str,
    ) -> Dict[str, Any]:
        mode = require_enum(requested_mode, VALID_REQUESTED_MODES, "requested_mode")
        require_enum(purpose, ("demo", "arena", "workbench", "pipeline"), "purpose")
        if self.config.requested_mode == "portable" and mode == "live":
            raise HarnessError("NOT_INSTALLED", "Server started in portable mode; live sessions are disabled.")

        sid = generate_id()
        lid = generate_id()
        pol = copy.deepcopy(self._default_policy)
        p_dig = policy_digest(pol)
        ns = f"sess_{sid}"
        root = self.tx_manager.current_state_root(ns, default_quota=int(pol["budget"]["max_calls"]))

        sess = {
            "session_id": sid,
            "requested_mode": mode,
            "purpose": purpose,
            "policy_digest": p_dig,
            "policy_revision": 1,
            "ledger_id": lid,
            "state_root": root,
            "created_at": utc_now(),
            "closed": False,
        }
        with self._lock:
            while len(self._sessions) >= MAX_CACHED_SESSIONS:
                evicted_sid, _ = self._sessions.popitem(last=False)
                self._session_policies.pop(evicted_sid, None)
            self._sessions[sid] = sess
            self._session_policies[sid] = pol
            self._persist_session(sid)
            if cookie_id is not None and cookie_id in self._browser_sessions:
                self._browser_sessions[cookie_id]["owned_sessions"].add(sid)
                self._browser_sessions[cookie_id]["active_session_id"] = sid
        return copy.deepcopy(sess)

    def get_session(self, cookie_id: str, session_id: str) -> Dict[str, Any]:
        return copy.deepcopy(self._require_owned_session(cookie_id, session_id))

    def close_session(self, cookie_id: str, session_id: str) -> Dict[str, Any]:
        # P0-04: Serialize session closure with evaluation and recovery under eval_<session_id> lock!
        self._require_owned_session(cookie_id, session_id)
        with acquire_namespace_lock(self.state_dir, f"eval_{session_id}", deadline_s=SESSION_EVAL_LOCK_DEADLINE_S):
            with self._lock:
                sess = self._require_owned_session(cookie_id, session_id)
                ns_state = self.tx_manager.inspect_namespace(f"sess_{session_id}")
                unresolved = sum(1 for tx in ns_state["transactions"].values() if tx["state"] == "UNKNOWN_EFFECT")
                sess["closed"] = True
                self._persist_session(session_id)
                return {
                    "session_id": session_id,
                    "closed": True,
                    "unresolved_transactions": unresolved,
                }

    # == Policy ==

    def get_policy_snapshot(self, cookie_id: str, session_id: str) -> Dict[str, Any]:
        with self._lock:
            sess = self._require_owned_session(cookie_id, session_id)
            pol = copy.deepcopy(self._session_policies[session_id])
            return {
                "policy": pol,
                "revision": int(sess["policy_revision"]),
                "digest": str(sess["policy_digest"]),
                "portable_profile": PORTABLE_PROFILE_ID,
                "native_compatibility": "UNVERIFIED",
            }

    def lint_policy_op(self, cookie_id: str, session_id: str, policy_obj: Any) -> Dict[str, Any]:
        self._require_owned_session(cookie_id, session_id)
        return lint_policy(policy_obj)

    def update_policy_op(
        self,
        cookie_id: str,
        *,
        session_id: str,
        base_revision: int,
        expected_digest: str,
        policy_obj: Any,
    ) -> Dict[str, Any]:
        # P0-04: Serialize policy replacement under eval_<session_id> lock and revalidate after lock acquisition!
        self._require_owned_session(cookie_id, session_id)
        with acquire_namespace_lock(self.state_dir, f"eval_{session_id}", deadline_s=SESSION_EVAL_LOCK_DEADLINE_S):
            with self._lock:
                sess = self._require_open_session(cookie_id, session_id)
                if int(sess["policy_revision"]) != base_revision or str(sess["policy_digest"]) != expected_digest:
                    raise HarnessError(
                        "REVISION_CONFLICT",
                        f"Policy revision conflict (active rev={sess['policy_revision']}, digest={sess['policy_digest'][:12]}...).",
                        field="base_revision",
                    )
                new_digest = validate_policy_strict(policy_obj)
                sess["policy_revision"] = int(sess["policy_revision"]) + 1
                sess["policy_digest"] = new_digest
                self._session_policies[session_id] = copy.deepcopy(policy_obj)
                self._persist_session(session_id)
                return {
                    "policy": copy.deepcopy(policy_obj),
                    "revision": int(sess["policy_revision"]),
                    "digest": new_digest,
                    "portable_profile": PORTABLE_PROFILE_ID,
                    "native_compatibility": "UNVERIFIED",
                }

    def evaluate_policy_op(
        self,
        cookie_id: str,
        *,
        request_id: str,
        session_id: str,
        expected_policy_digest: str,
        requested_mode: str,
        event: Dict[str, Any],
    ) -> Tuple[Dict[str, Any], Dict[str, Any], str]:
        self._require_owned_session(cookie_id, session_id)
        mode = require_enum(requested_mode, VALID_REQUESTED_MODES, "mode")
        if self.config.requested_mode == "portable" and mode == "live":
            raise HarnessError("NOT_INSTALLED", "Server started in portable mode; live evaluation is disabled.")

        # P0-04: Acquire eval_<session_id> lock FIRST, then revalidate open session and active policy revision!
        with acquire_namespace_lock(self.state_dir, f"eval_{session_id}", deadline_s=SESSION_EVAL_LOCK_DEADLINE_S):
            with self._lock:
                sess = self._require_open_session(cookie_id, session_id)
                if str(sess["policy_digest"]) != expected_policy_digest:
                    raise HarnessError(
                        "REVISION_CONFLICT",
                        "Submitted policy_digest does not match active session policy revision.",
                        field="policy_digest",
                    )
                pol = copy.deepcopy(self._session_policies[session_id])
                ledger_id = str(sess["ledger_id"])
                caps = dict(self.capabilities)

            live_eval_fn = None
            if mode == "live":
                proxy_eng = caps.get("proxy")
                if proxy_eng is None or proxy_eng.state != "AVAILABLE":
                    raise HarnessError("NOT_INSTALLED", "Live policy evaluation requires mek-mcp-proxy.")
                native_log_path = ensure_private_dir(self.state_dir / "ledgers") / f"{ledger_id}.native.jsonl"

                def _live_eval(p: Dict[str, Any], ev_obj: Dict[str, Any], pre_s: PolicyEvalState, now_s: str) -> Tuple[Dict[str, Any], PolicyEvalState, str, str]:
                    return evaluate_live_proxy_event(
                        caps,
                        self.state_dir,
                        policy=p,
                        event=ev_obj,
                        pre_state=pre_s,
                        session_id=session_id,
                        audit_log_path=native_log_path,
                        now_iso=now_s,
                    )

                live_eval_fn = _live_eval

            # P0-01/02/03 & P1-01: Single authoritative atomic transition + ledger/replay projection!
            result, ev, resolved_mode, post_root = commit_session_evaluation(
                state_dir=self.state_dir,
                tx_manager=self.tx_manager,
                session_id=session_id,
                ledger_id=ledger_id,
                request_id=request_id,
                policy=pol,
                expected_policy_digest=expected_policy_digest,
                requested_mode=mode,
                event=event,
                operation="policy_evaluate",
                hold_eval_lock=False,
                live_evaluator=live_eval_fn,
            )
            with self._lock:
                if session_id in self._sessions:
                    self._sessions[session_id]["state_root"] = post_root
                    self._persist_session(session_id)
            return result, ev, resolved_mode

    def diff_policy_op(
        self,
        cookie_id: str,
        *,
        session_id: str,
        ledger_id: str,
        baseline_policy_digest: Optional[str],
        draft_policy: Dict[str, Any],
        replay_mode: str,
        start_seq: int,
        end_seq: int,
    ) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        sess = self._require_owned_session(cookie_id, session_id)
        if sess["ledger_id"] != ledger_id:
            raise HarnessError("NOT_FOUND", "Ledger does not belong to the active session.")
        # P0-05: Require complete authenticated historical replay records covering [start_seq, end_seq].
        recs = read_replay_records(
            self.state_dir,
            ledger_id,
            start_seq=start_seq,
            end_seq=end_seq,
            require_complete=True,
        )
        report = run_policy_replay(
            baseline_records=recs,
            baseline_policy_digest=baseline_policy_digest,
            draft_policy=draft_policy,
            replay_mode=replay_mode,
            start_seq=start_seq,
            end_seq=end_seq,
        )
        ev = make_evidence(
            e1={
                "kind": "E1-PORTABLE-DRYRUN",
                "status": "VERIFIED",
                "transcript_independent": False,
                "policy_digest": report["draft_policy_digest"],
                "session_id": session_id,
            },
            e2={
                "kind": "E2-PORTABLE",
                "status": "VERIFIED",
                "freshness": "SESSION",
                "run_id": generate_id(),
                "measurement_digest": report["report_digest"],
            },
        )
        return report, ev

    # == Arena & Basis ==

    def get_arena_cases_op(self, cookie_id: str, session_id: str) -> Dict[str, Any]:
        self._require_owned_session(cookie_id, session_id)
        return list_arena_cases()

    def run_arena_op(
        self,
        cookie_id: str,
        *,
        session_id: str,
        mode: str,
        case_ids: List[str],
        hypotheses: List[str],
        compare_production: bool,
    ) -> Tuple[Dict[str, Any], Dict[str, Any], str]:
        self._require_open_session(cookie_id, session_id)
        with self._lock:
            pol = copy.deepcopy(self._session_policies[session_id])
        eff_mode = "portable" if self.config.requested_mode == "portable" else mode
        if self.config.requested_mode == "portable" and mode == "live":
            raise HarnessError("NOT_INSTALLED", "Server started in portable mode; live oracle arena disabled.")
        report, ev, resolved = run_arena(
            session_id=session_id,
            requested_mode=eff_mode,
            case_ids=case_ids,
            hypotheses=hypotheses,
            compare_production=compare_production,
            policy=pol,
            capabilities=self.capabilities,
            state_dir=self.state_dir,
        )
        run_id = report["run_id"]
        self._record_run(
            session_id=session_id,
            run_id=run_id,
            operation="arena_run",
            mode=resolved,
            result_digest=domain_digest("mekreflect.arena-report.v1", report),
            evidence=ev,
        )
        with self._lock:
            while len(self._arena_runs) >= MAX_CACHED_ARENA_RUNS:
                self._arena_runs.popitem(last=False)
            self._arena_runs[run_id] = {"session_id": session_id, "report": report}
        return report, ev, resolved

    def solve_basis_op(self, cookie_id: str, *, session_id: str, arena_run_id: str) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        self._require_owned_session(cookie_id, session_id)
        with self._lock:
            entry = self._arena_runs.get(arena_run_id)
        if entry is None or entry["session_id"] != session_id:
            raise HarnessError("NOT_FOUND", f"Arena run '{arena_run_id}' not found in active session.")
        return solve_minimum_distinguishing_basis(entry["report"])

    # == Benchmarks & Risk ==

    def list_bench_suites_op(self) -> Dict[str, Any]:
        return {"items": list_suites(self.capabilities)}

    def run_bench_op(
        self,
        cookie_id: str,
        *,
        session_id: str,
        suite: str,
        repeat: int,
        quick: bool,
    ) -> Tuple[Dict[str, Any], Dict[str, Any], str]:
        self._require_open_session(cookie_id, session_id)
        if not self._bench_sem.acquire(blocking=False):
            raise HarnessError("BUSY", "Concurrent benchmark capacity (2) reached.", retryable=True)
        try:
            with self._lock:
                pol = copy.deepcopy(self._session_policies[session_id])
            report, ev, resolved = run_benchmark_suite(
                suite=suite,
                capabilities=self.capabilities,
                state_dir=self.state_dir,
                policy=pol,
                repeat=repeat,
                quick=quick,
                session_id=session_id,
            )
            self._record_run(
                session_id=session_id,
                run_id=report["run_id"],
                operation=f"bench_{suite}",
                mode=resolved,
                result_digest=domain_digest("mekreflect.bench.v1", report),
                evidence=ev,
            )
            return report, ev, resolved
        finally:
            self._bench_sem.release()

    def eval_risk_op(self, cookie_id: str, *, session_id: str, mode: str, model: Any) -> Tuple[Dict[str, Any], Dict[str, Any], str]:
        self._require_open_session(cookie_id, session_id)
        if mode == "live":
            rg = self.capabilities.get("risk_gate")
            if rg is None or rg.state != "AVAILABLE":
                raise HarnessError("NOT_INSTALLED", "Native risk_gate is not available.")
            # P1-01: Never silently resolve explicit live risk request to portable exact-Q solver!
            raise HarnessError(
                "INCOMPATIBLE",
                "Explicit live risk evaluation is unsupported for general absorbing Markov models (native_parity_qualified=false); use mode='portable' or 'auto'.",
                field="mode",
            )
        res, ev = solve_finite_horizon(model)
        self._record_run(
            session_id=session_id,
            run_id=res["run_id"],
            operation="risk_eval",
            mode="PORTABLE",
            result_digest=res["model_digest"],
            evidence=ev,
        )
        return res, ev, "PORTABLE"

    def eval_risk_batch_op(self, cookie_id: str, *, session_id: str, mode: str, models: Any) -> Tuple[Dict[str, Any], Dict[str, Any], str]:
        self._require_open_session(cookie_id, session_id)
        if mode == "live":
            rg = self.capabilities.get("risk_gate")
            if rg is None or rg.state != "AVAILABLE":
                raise HarnessError("NOT_INSTALLED", "Native risk_gate is not available.")
            raise HarnessError(
                "INCOMPATIBLE",
                "Explicit live risk batch evaluation is unsupported for general absorbing Markov models (native_parity_qualified=false); use mode='portable' or 'auto'.",
                field="mode",
            )
        if not isinstance(models, list) or not (1 <= len(models) <= MAX_BATCH_MODELS):
            raise HarnessError("INVALID_FIELD", f"models must contain 1..{MAX_BATCH_MODELS} risk models.", field="models")
        results = []
        ev_list: List[Dict[str, Any]] = []
        for m in models:
            r, cur_ev = solve_finite_horizon(m)
            results.append(r)
            ev_list.append(cur_ev)
        agg_ev = compose_pipeline_evidence(ev_list) if ev_list else empty_evidence()
        return {"results": results}, agg_ev, "PORTABLE"

    def check_monotonicity_op(self, cookie_id: str, *, session_id: str, models: Any, direction: str) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        self._require_open_session(cookie_id, session_id)
        return check_monotonicity(models, direction)

    # == Ledger & Receipts ==

    def get_ledger_op(self, cookie_id: str, *, session_id: str, ledger_id: str, after_seq: int, limit: int) -> Dict[str, Any]:
        sess = self._require_owned_session(cookie_id, session_id)
        if sess["ledger_id"] != ledger_id:
            raise HarnessError("NOT_FOUND", "Ledger does not belong to the active session.")
        return read_ledger_page(self.state_dir, ledger_id, after_seq=after_seq, limit=limit)

    def verify_ledger_op(
        self,
        cookie_id: str,
        *,
        session_id: str,
        ledger_id: str,
        expected_head: Optional[str],
    ) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        sess = self._require_owned_session(cookie_id, session_id)
        if sess["ledger_id"] != ledger_id:
            raise HarnessError("NOT_FOUND", "Ledger does not belong to the active session.")
        lpath = ledger_path(self.state_dir, ledger_id)
        ver = verify_ledger_file(lpath, expected_head=expected_head)
        ev = make_evidence(
            e0={
                "kind": "E0-HASHCHAIN",
                "status": "VERIFIED" if ver["verified"] else "FAILED",
                "artifact_digest": ver["observed_head"],
                "verification_digest": domain_digest("mekreflect.ledger-verify.v1", ver),
                "anchor": ver["anchor"] if ver["verified"] else "NONE",
            }
        )
        return ver, ev

    def tamper_ledger_op(self, cookie_id: str, *, session_id: str, ledger_id: str) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        sess = self._require_owned_session(cookie_id, session_id)
        if sess["ledger_id"] != ledger_id:
            raise HarnessError("NOT_FOUND", "Ledger does not belong to the active session.")
        return run_one_bit_tamper_experiment(self.state_dir, ledger_id)

    def list_receipts_op(self, cookie_id: str, *, session_id: str, cursor: Optional[str], limit: int) -> Dict[str, Any]:
        self._require_owned_session(cookie_id, session_id)
        return list_receipts(self.state_dir, session_id=session_id, cursor=cursor, limit=limit)

    def attest_ledger_op(self, cookie_id: str, *, session_id: str, ledger_id: str) -> Tuple[Dict[str, Any], Dict[str, Any], str]:
        sess = self._require_owned_session(cookie_id, session_id)
        if sess["ledger_id"] != ledger_id:
            raise HarnessError("NOT_FOUND", "Ledger does not belong to the active session.")
        return attest_session_ledger(
            self.state_dir,
            self.capabilities,
            session_id=session_id,
            ledger_id=ledger_id,
            requested_mode=self.config.requested_mode,
        )

    def verify_receipt_op(
        self,
        cookie_id: str,
        *,
        session_id: str,
        receipt_id: str,
        public_material_id: str,
        expected_artifact_sha256: str,
    ) -> Tuple[Dict[str, Any], Dict[str, Any], str]:
        self._require_owned_session(cookie_id, session_id)
        return verify_stored_receipt(
            self.state_dir,
            self.capabilities,
            session_id=session_id,
            receipt_id=receipt_id,
            public_material_id=public_material_id,
            expected_artifact_sha256=expected_artifact_sha256,
            requested_mode=self.config.requested_mode,
        )

    # == Proofs ==

    def get_proofs_op(self, cookie_id: str, session_id: str) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        self._require_owned_session(cookie_id, session_id)
        inv, _pmap, ev = build_proof_inventory(self.config)
        return inv, ev

    def inspect_proof_op(self, cookie_id: str, *, session_id: str, project_id: str, refresh: bool) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        self._require_owned_session(cookie_id, session_id)
        inv, _pmap, ev = build_proof_inventory(self.config)
        proj = next((p for p in inv["projects"] if p["project_id"] == project_id), None)
        if proj is None:
            raise HarnessError("NOT_FOUND", f"Proof project '{project_id}' not found.")
        return proj, ev

    def check_proof_op(
        self,
        cookie_id: str,
        *,
        session_id: str,
        project_id: str,
        axioms: bool,
        checker: bool,
    ) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        self._require_owned_session(cookie_id, session_id)
        if not self._proof_sem.acquire(blocking=False):
            raise HarnessError("BUSY", "Concurrent proof checker capacity (2) reached.", retryable=True)
        try:
            return run_proof_check(
                self.config,
                self.capabilities,
                project_id=project_id,
                run_axioms=axioms,
                run_checker=checker,
            )
        finally:
            self._proof_sem.release()

    # == Runs & Pipelines ==

    def _record_run(
        self,
        *,
        session_id: str,
        run_id: str,
        operation: str,
        mode: str,
        result_digest: Optional[str],
        evidence: Dict[str, Any],
        hops: Optional[List[Dict[str, Any]]] = None,
        pipeline_manifest_digest: Optional[str] = None,
        artifact_ids: Optional[List[str]] = None,
        policy_digest_val: Optional[str] = None,
        state: str = "COMMITTED",
        completed_steps: Optional[int] = None,
        total_steps: Optional[int] = None,
    ) -> Dict[str, Any]:
        # P0-09: Bind immutable execution-time policy_digest & session_id to every run!
        if policy_digest_val is None:
            with self._lock:
                sess_obj = self._sessions.get(session_id)
                if sess_obj is not None:
                    policy_digest_val = str(sess_obj.get("policy_digest") or "") or None
        steps_total = total_steps if total_steps is not None else (len(hops) if hops else 1)
        steps_done = completed_steps if completed_steps is not None else steps_total
        rec = {
            "run_id": run_id,
            "session_id": session_id,
            "policy_digest": policy_digest_val,
            "operation": operation,
            "state": state,
            "mode": mode,
            "started_at": utc_now(),
            "settled_at": utc_now(),
            "completed_steps": steps_done,
            "total_steps": steps_total,
            "artifact_ids": artifact_ids or [],
            "result_digest": result_digest,
            "pipeline_manifest_digest": pipeline_manifest_digest,
            "hops": hops or [],
            "evidence": evidence,
        }
        with self._lock:
            while len(self._runs) >= MAX_CACHED_RUNS:
                self._runs.popitem(last=False)
            self._runs[run_id] = rec
        atomic_write_private(
            ensure_private_dir(self.state_dir / "runs") / f"{run_id}.json",
            canonical_json_bytes(rec) + b"\n",
        )
        return rec

    def _load_owned_raw_run(self, cookie_id: str, run_id: str) -> Dict[str, Any]:
        require_id(run_id, "run_id")
        with self._lock:
            rec = self._runs.get(run_id)
        if rec is None:
            rdir = ensure_private_dir(self.state_dir / "runs")
            if (rdir / f"{run_id}.json").exists():
                raw, _ = read_jailed_bytes(rdir, [f"{run_id}.json"], max_bytes=1024 * 1024)
                rec = strict_json_loads(raw)
        if rec is None:
            raise HarnessError("NOT_FOUND", f"Run '{run_id}' not found.")
        self._require_owned_session(cookie_id, rec["session_id"])
        return copy.deepcopy(rec)

    def get_run_op(self, cookie_id: str, run_id: str) -> Dict[str, Any]:
        rec = self._load_owned_raw_run(cookie_id, run_id)
        # P0-09: Subsequent retrieval of a persisted run MUST downgrade freshness to CACHED!
        if isinstance(rec.get("evidence"), dict):
            rec["evidence"] = downgrade_cached(rec["evidence"])
        rec.pop("session_id", None)
        return rec

    def cancel_run_op(self, cookie_id: str, *, session_id: str, run_id: str) -> Dict[str, Any]:
        self._require_owned_session(cookie_id, session_id)
        require_id(run_id, "run_id")
        with self._lock:
            entry = self._run_cancel_events.get(run_id)
            rec = self._runs.get(run_id)
        # P0-14: Strictly verify BOTH cookie_id AND session_id ownership BEFORE signaling cancel!
        if entry is not None:
            if entry["session_id"] != session_id or entry["cookie_id"] != cookie_id:
                raise HarnessError("NOT_FOUND", f"Run '{run_id}' not found in active session.")
            entry["event"].set()
            return {
                "run_id": run_id,
                "cancellation_requested": True,
                "state": "STARTED",
                "unresolved_effect": False,
            }
        if rec is not None and rec.get("session_id") == session_id:
            return {
                "run_id": run_id,
                "cancellation_requested": False,
                "state": rec["state"],
                "unresolved_effect": rec["state"] == "UNKNOWN_EFFECT",
            }
        raise HarnessError("NOT_FOUND", f"Run '{run_id}' not found.")

    def list_recipes_op(self) -> Dict[str, Any]:
        return {"recipes": load_recipes()}

    def stream_pipeline_op(
        self,
        cookie_id: str,
        *,
        session_id: str,
        recipe_id: str,
        recipe_digest: str,
        mode: str,
        policy_digest_arg: str,
        input_ids: List[str],
        writer: Any,
        run_id: str,
        cancel_event: threading.Event,
        on_completed: Optional[Any] = None,
    ) -> None:
        # P1-02: Complete ALL admission/preflight checks BEFORE sending HTTP 200 SSE headers!
        sess = self._require_open_session(cookie_id, session_id)
        with self._lock:
            pol = copy.deepcopy(self._session_policies[session_id])
        eff_mode = mode
        if self.config.requested_mode == "portable" and mode == "live":
            raise HarnessError("NOT_INSTALLED", "Server started in portable mode; live pipelines are disabled.", field="mode")
        validate_pipeline_admission(
            policy=pol,
            recipe_id=recipe_id,
            expected_recipe_digest=recipe_digest,
            requested_mode=eff_mode,
            expected_policy_digest=policy_digest_arg,
        )
        if not self._pipeline_sem.acquire(blocking=False):
            raise HarnessError("BUSY", "Active pipeline capacity (8) reached.", retryable=True)
        with self._lock:
            self._run_cancel_events[run_id] = {
                "session_id": session_id,
                "cookie_id": cookie_id,
                "event": cancel_event,
            }

        def _persist_terminal(rec: Dict[str, Any]) -> None:
            stored = copy.deepcopy(rec)
            stored["session_id"] = session_id
            with self._lock:
                while len(self._runs) >= MAX_CACHED_RUNS:
                    self._runs.popitem(last=False)
                self._runs[run_id] = stored
                if session_id in self._sessions and isinstance(sess.get("state_root"), str):
                    self._sessions[session_id]["state_root"] = sess["state_root"]
                    self._persist_session(session_id)

        try:
            if not writer.begin():
                return
            run_rec, final_ev = run_pipeline(
                config=self.config,
                capabilities=self.capabilities,
                session=sess,
                policy=pol,
                recipe_id=recipe_id,
                expected_recipe_digest=recipe_digest,
                requested_mode=eff_mode,
                expected_policy_digest=policy_digest_arg,
                run_id=run_id,
                on_event=writer.emit,
                cancel_event=cancel_event,
                tx_manager=self.tx_manager,
                on_persist_terminal=_persist_terminal,
            )
            if on_completed is not None:
                on_completed(run_rec, final_ev)
        except HarnessError as err:
            if writer._headers_sent:
                writer.emit_error_safe(
                    err.code,
                    err.message,
                    state="UNKNOWN_EFFECT" if err.code == "UNKNOWN_EFFECT" else "FAILED",
                    retryable=err.retryable,
                )
            else:
                raise
        finally:
            with self._lock:
                self._run_cancel_events.pop(run_id, None)
            self._pipeline_sem.release()

    # == Native Experiments ==

    def qchem_eval_op(self, cookie_id: str, *, session_id: str, operation: str, value: str) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        self._require_open_session(cookie_id, session_id)
        res, ev = run_qchem_eval(self.capabilities, self.state_dir, operation=operation, value=value)
        self._record_run(
            session_id=session_id,
            run_id=res["run_id"],
            operation=f"qchem_{operation}",
            mode="LIVE",
            result_digest=domain_digest("mekreflect.qchem.v1", res),
            evidence=ev,
            state="COMMITTED" if ev["e2"]["status"] == "VERIFIED" else "FAILED",
        )
        return res, ev

    def stream_qchem_sweep_op(
        self,
        cookie_id: str,
        *,
        session_id: str,
        molecule: str,
        start: str,
        stop: str,
        points: int,
        writer: Any,
        run_id: str,
        cancel_event: threading.Event,
    ) -> None:
        self._require_open_session(cookie_id, session_id)
        if molecule not in ("h2", "lih"):
            raise HarnessError("INVALID_FIELD", "molecule must be h2 or lih.", field="molecule")
        # Validate engine availability & coordinates BEFORE sending SSE headers!
        qc = self.capabilities.get("qchem")
        if qc is None or qc.state != "AVAILABLE":
            raise HarnessError("NOT_INSTALLED", "mek-qchem native engine is not installed.")
        coords = compute_sweep_coordinates(start, stop, points)

        if not self._sweep_sem.acquire(blocking=False):
            raise HarnessError("BUSY", "Active chemistry sweep capacity (2) reached.", retryable=True)
        with self._lock:
            self._run_cancel_events[run_id] = {
                "session_id": session_id,
                "cookie_id": cookie_id,
                "event": cancel_event,
            }
        try:
            if not writer.begin():
                return
            writer.emit("open", {"operation": f"qchem_sweep_{molecule}", "mode": "LIVE", "total_steps": len(coords)})
            collected: List[Dict[str, Any]] = []
            point_evidences: List[Dict[str, Any]] = []
            for idx, coord in enumerate(coords):
                if cancel_event.is_set():
                    cancel_ev = compose_pipeline_evidence(point_evidences) if point_evidences else empty_evidence()
                    self._record_run(
                        session_id=session_id,
                        run_id=run_id,
                        operation=f"qchem_sweep_{molecule}",
                        mode="LIVE",
                        result_digest=None,
                        evidence=cancel_ev,
                        state="FAILED",
                        completed_steps=len(collected),
                        total_steps=len(coords),
                    )
                    writer.emit("cancelled", {"state": "FAILED", "unresolved_effect": False})
                    return
                pt_res, pt_ev = run_qchem_eval(self.capabilities, self.state_dir, operation=molecule, value=coord)
                collected.append(pt_res)
                point_evidences.append(pt_ev)
                if not writer.emit(
                    "point",
                    {
                        "index": idx,
                        "coordinate": coord,
                        "ok": pt_res.get("ok"),
                        "quantities": pt_res["quantities"],
                        "elapsed_ns": pt_res["elapsed_ns"],
                        "engine_digest": pt_res["engine_digest"],
                        "evidence": pt_ev,
                    },
                ):
                    return
                writer.emit(
                    "progress",
                    {
                        "completed_steps": idx + 1,
                        "total_steps": len(coords),
                        "message": f"Measured {molecule} point {idx + 1}/{len(coords)} at {coord}",
                    },
                )
            res_dig = domain_digest("mekreflect.qchem-sweep.v1", collected)
            # P0-11: Propagate every point's evidence status into aggregate sweep evidence!
            composed_pts = compose_pipeline_evidence(point_evidences) if point_evidences else empty_evidence()
            agg_status = str(composed_pts["e2"]["status"]) if point_evidences else "FAILED"
            ev = make_evidence(
                e2={
                    "kind": "E2-NATIVE",
                    "status": agg_status,
                    "freshness": "SESSION",
                    "run_id": run_id,
                    "measurement_digest": res_dig,
                }
            )
            term_state = "COMMITTED" if agg_status == "VERIFIED" else "FAILED"
            self._record_run(
                session_id=session_id,
                run_id=run_id,
                operation=f"qchem_sweep_{molecule}",
                mode="LIVE",
                result_digest=res_dig,
                evidence=ev,
                state=term_state,
                completed_steps=len(collected),
                total_steps=len(coords),
            )
            if term_state == "COMMITTED":
                writer.emit("complete", {"state": "COMMITTED", "result_digest": res_dig, "artifact_ids": [], "evidence": ev})
            else:
                writer.emit_error_safe(
                    "INCOMPATIBLE",
                    "One or more quantum chemistry sweep points failed verification.",
                    state="FAILED",
                    retryable=False,
                )
        except HarnessError as err:
            if writer._headers_sent:
                self._record_run(
                    session_id=session_id,
                    run_id=run_id,
                    operation=f"qchem_sweep_{molecule}",
                    mode="LIVE",
                    result_digest=None,
                    evidence=empty_evidence(),
                    state="FAILED",
                    completed_steps=0,
                    total_steps=len(coords),
                )
                writer.emit_error_safe(err.code, err.message, state="FAILED", retryable=err.retryable)
            else:
                raise
        finally:
            with self._lock:
                self._run_cancel_events.pop(run_id, None)
            self._sweep_sem.release()

    def edgessm_run_op(
        self,
        cookie_id: str,
        *,
        session_id: str,
        operation: str,
        model: Optional[str],
        quantization: Optional[str],
        seq_len: Optional[int],
    ) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        self._require_open_session(cookie_id, session_id)
        res, ev = run_edgessm(
            self.capabilities,
            self.state_dir,
            operation=operation,
            model=model,
            quantization=quantization,
            seq_len=seq_len,
        )
        self._record_run(
            session_id=session_id,
            run_id=res["run_id"],
            operation=f"edgessm_{operation}",
            mode="LIVE",
            result_digest=domain_digest("mekreflect.edgessm.v1", res),
            evidence=ev,
        )
        return res, ev

    def pqc_dudect_op(self, cookie_id: str, *, session_id: str) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        self._require_open_session(cookie_id, session_id)
        res, ev = run_pqc_dudect_quick(self.capabilities, self.state_dir)
        self._record_run(
            session_id=session_id,
            run_id=res["run_id"],
            operation="pqc_dudect_quick",
            mode="LIVE",
            result_digest=domain_digest("mekreflect.timing.v1", res),
            evidence=ev,
        )
        return res, ev

    def native_check_op(
        self,
        cookie_id: str,
        *,
        session_id: str,
        operation: str,
        input_hex: Optional[str],
    ) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        self._require_open_session(cookie_id, session_id)
        run_id = generate_id()
        output_hex: Optional[str] = None
        artifact_ids: List[str] = []
        if operation == "diagnostics_selftest":
            out = run_mek_selftest(self.capabilities, self.state_dir)
            ok = out["ok"]
            quantities = [{"name": "elapsed_ms", "value": str(round(out["elapsed_ns"] / 1_000_000)), "unit": "ms"}]
            eng_dig = str(out["engine_digest"])
        elif operation == "pqc_selftest":
            out = run_pqc_selftest(self.capabilities, self.state_dir)
            ok = out["ok"]
            quantities = out["quantities"]
            eng_dig = str(out["engine_digest"])
        elif operation == "fhe_check":
            out = run_fhe_check(self.capabilities, self.state_dir)
            ok = out["ok"]
            quantities = out["quantities"]
            eng_dig = str(out["engine_digest"])
        elif operation == "fhe_ssm_n8192":
            out = run_fhe_ssm_n8192(self.capabilities, self.state_dir)
            ok = out["ok"]
            quantities = out["quantities"]
            eng_dig = str(out["engine_digest"])
        elif operation == "keccak256_eth_hex":
            if input_hex is None:
                raise HarnessError("INVALID_FIELD", "input_hex is required for keccak256_eth_hex.", field="input_hex")
            out = run_keccak256_eth_hex(self.capabilities, self.state_dir, input_hex=input_hex)
            ok = out["ok"]
            quantities = out["quantities"]
            output_hex = out["output_hex"]
            eng_dig = str(out["engine_digest"])
        elif operation == "audit_pack":
            sess = self._require_owned_session(cookie_id, session_id)
            lpath = ledger_path(self.state_dir, sess["ledger_id"])
            if not lpath.exists():
                raise HarnessError("NOT_FOUND", "Session ledger has no recorded entries yet.")
            out_path = ensure_private_dir(self.state_dir / "artifacts") / f"{run_id}_audit_pack.html"
            out = run_native_audit_pack(self.capabilities, self.state_dir, audit_log_path=lpath, output_html_path=out_path)
            ok = out["ok"]
            quantities = [{"name": "elapsed_ms", "value": str(round(out["elapsed_ns"] / 1_000_000)), "unit": "ms"}]
            eng_dig = str(out["engine_digest"])
            if ok:
                artifact_ids.append(run_id)
        else:
            raise HarnessError("INVALID_FIELD", f"Unsupported native check operation: {operation}", field="operation")

        res = {
            "run_id": run_id,
            "operation": operation,
            "status": "VERIFIED" if ok else "FAILED",
            "quantities": quantities,
            "output_hex": output_hex,
            "artifact_ids": artifact_ids,
            "engine_digest": eng_dig,
        }
        ev = make_evidence(
            e2={
                "kind": "E2-NATIVE",
                "status": "VERIFIED" if ok else "FAILED",
                "freshness": "SESSION",
                "run_id": run_id,
                "measurement_digest": domain_digest("mekreflect.native-check.v1", res),
            }
        )
        self._record_run(
            session_id=session_id,
            run_id=run_id,
            operation=operation,
            mode="LIVE",
            result_digest=domain_digest("mekreflect.native-check.v1", res),
            evidence=ev,
            artifact_ids=artifact_ids,
        )
        return res, ev

    # == Passport, Settings, Hooks ==

    def create_passport_op(self, cookie_id: str, *, session_id: str, run_id: str, fmt: str) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        self._require_owned_session(cookie_id, session_id)
        # P0-09: Verify run belongs to THIS exact session_id and use immutable execution-time policy_digest!
        raw_run = self._load_owned_raw_run(cookie_id, run_id)
        if raw_run.get("session_id") != session_id:
            raise HarnessError("NOT_FOUND", f"Run '{run_id}' does not belong to session '{session_id}'.")
        return generate_passport(
            self.state_dir,
            session_id=session_id,
            run_record=raw_run,
            fmt=fmt,
            policy_digest=raw_run.get("policy_digest"),
        )

    def download_passport_op(self, cookie_id: str, passport_id: str) -> Tuple[bytes, str, str]:
        with self._lock:
            bs = self._browser_sessions.get(cookie_id)
            if bs is None:
                raise HarnessError("SESSION_REJECTED", "Unknown browser session.")
            owned = set(bs["owned_sessions"])
        last_err: Optional[HarnessError] = None
        for sid in owned:
            try:
                return read_passport_download(self.state_dir, session_id=sid, passport_id=passport_id)
            except HarnessError as err:
                last_err = err
        raise last_err or HarnessError("NOT_FOUND", "Passport not accessible for active browser session.")

    def get_settings_op(self) -> Dict[str, Any]:
        with self._lock:
            return copy.deepcopy(self._settings)

    def update_settings_op(self, cookie_id: str, *, session_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        self._require_owned_session(cookie_id, session_id)
        with self._lock:
            self._settings = update_settings(self.state_dir, payload)
            return copy.deepcopy(self._settings)

    def get_hooks_status_op(self) -> Dict[str, Any]:
        return get_hook_inventory()

    def preview_hook_op(self, cookie_id: str, *, session_id: str, ide: str) -> Dict[str, Any]:
        self._require_owned_session(cookie_id, session_id)
        plan = preview_hook_plan(ide)
        return {
            "ide": plan["ide"],
            "plan_digest": plan["plan_digest"],
            "changes": plan["changes"],
            "conflict": plan["conflict"],
            "apply_instruction": plan["apply_instruction"],
        }


def start_studio_server(
    config: HarnessConfig,
    *,
    port: int = 8765,
    use_tls: bool = False,
    initial_policy: Optional[Dict[str, Any]] = None,
    initial_session_id: Optional[str] = None,
) -> Tuple[BoundedStudioHTTPServer, ControlPlane, int]:
    """Startup sequence per Section 4.3: lock -> recover -> load policy -> discover -> TLS -> bind."""
    from harness.routes import StudioRequestHandler

    if port < 0 or port > 65535:
        raise HarnessError("INVALID_FIELD", "port must be in 0..65535.", field="port")

    ssl_ctx = build_tls13_context(config.state_dir) if use_tls else None
    plane = ControlPlane(config, initial_policy=initial_policy, initial_session_id=initial_session_id)
    try:
        srv = BoundedStudioHTTPServer(
            ("127.0.0.1", port),
            StudioRequestHandler,
            app_state=plane,
            ssl_context=ssl_ctx,
        )
    except Exception:
        plane.close()
        raise
    actual_port = int(srv.server_port)
    return srv, plane, actual_port
