"""Targeted regression gates closing all 19 P0 + 7 P1 Astra Pass-2 findings plus #421 and RD5-FS-01."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import copy
import io
import json
import os
import pathlib
import re
import shlex
import socket
import stat
import subprocess
import tempfile
import threading
import time
import unittest

from _common import LiveLoopbackClient, REPO_ROOT, send_raw_tcp  # noqa: F401
from harness.arena import list_arena_cases, run_arena
from harness.canonical import canonical_json_bytes, domain_digest, strict_json_loads, utc_now
from harness.cli import _run_demo_scenario
from harness.config import build_config
from harness.contracts import generate_id, make_cli_failure, make_failure_envelope
from harness.discovery import build_doctor_report, discover_capabilities
from harness.errors import HarnessError
from harness.hooks import (
    apply_hook_plan,
    evaluate_hook_stdin_event,
    get_hook_inventory,
    preview_hook_plan,
    restore_hook_backup,
)
from harness.ledger import (
    commit_session_evaluation,
    is_tamper_experiment_passed,
    ledger_events_path,
    ledger_path,
    read_replay_records,
    verify_ledger_file,
)
from harness.passport import verify_passport_html_file
from harness.policy import PolicyEvalState, evaluate_portable_event, load_default_policy, policy_digest
from harness.processes import create_run_scratch_dir
from harness.proofs import _inspect_lean_tree, build_proof_inventory, run_proof_check
from harness.receipts import attest_session_ledger, register_public_material_pin, resolve_public_material_pin
from harness.server import ControlPlane, start_studio_server
from harness.streams import SSEStreamWriter
from harness.timing import classify_timing_evidence
from harness.transactions import TransactionManager, acquire_namespace_lock, compute_committed_state_root
from pipelines.commitments import (
    APPROVED_HOP_IMPLEMENTATIONS,
    HOP_COMMITMENT_DOMAIN,
    PIPELINE_MANIFEST_DOMAIN,
    build_attestation_anchor_payload,
    verify_pipeline_manifest,
)
from pipelines.recipes import get_recipe
from pipelines.runner import run_pipeline, validate_pipeline_admission


LAUNCHER = str(REPO_ROOT / "mekreflect")


def _run_cli(args: list[str], *, cwd: str | None = None, env_extra: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    env = {
        "HOME": str(pathlib.Path.home()),
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "PYTHONDONTWRITEBYTECODE": "1",
        "MEKREFLECT_PYTHON": sys.executable,
    }
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        [LAUNCHER] + args,
        cwd=cwd or str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )


class _DummySSEHandler:
    def __init__(self) -> None:
        self.buf = io.BytesIO()
        self.headers_sent = False
        self.status_code: int | None = None
        self.headers: list[tuple[str, str]] = []
        self.wfile = self.buf
        self.server = None

        class _Sock:
            def setsockopt(self, *_args: object) -> None:
                return None

        self.connection = _Sock()

    def send_response(self, code: int) -> None:
        self.status_code = code

    def send_header(self, k: str, v: str) -> None:
        self.headers.append((k, v))

    def end_headers(self) -> None:
        self.headers_sent = True


class TestAstraPass2Gates(unittest.TestCase):
    def test_gate1_seeded_demo_policy_revision_evaluate_pipeline_ledger_continuity(self) -> None:
        """P0-01: Interactive seeded demo -> PUT policy -> evaluate -> pipeline -> evaluate -> verify has 0 discontinuity."""
        with tempfile.TemporaryDirectory() as td:
            cfg = build_config(requested_mode="portable", state_dir=td)
            caps = discover_capabilities(cfg)
            demo, _demo_ev, _demo_mode = _run_demo_scenario(cfg, "first-run")
            demo_sid = demo["session_id"]
            demo_lid = demo["ledger_id"]

            srv, _plane, port = start_studio_server(cfg, port=0, use_tls=False, initial_session_id=demo_sid)
            th = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
            th.start()
            try:
                client = LiveLoopbackClient(port)
                st_boot, _ = client.bootstrap_browser()
                self.assertEqual(st_boot, 200)
                st_api, _, body_api = client.request("GET", "/api/v1/bootstrap")
                self.assertEqual(st_api, 200)
                bdata = json.loads(body_api)["data"]
                self.assertEqual(bdata["active_session"]["session_id"], demo_sid)
                orig_pdig = bdata["active_session"]["policy_digest"]
                pol = load_default_policy()
                pol["budget"]["max_calls"] = 88

                # Update policy on seeded session
                st_put, _, body_put = client.request(
                    "PUT",
                    "/api/v1/policy",
                    body={
                        "request_id": generate_id(),
                        "session_id": demo_sid,
                        "base_revision": bdata["active_session"]["policy_revision"],
                        "expected_digest": orig_pdig,
                        "policy": pol,
                    },
                )
                self.assertEqual(st_put, 200, msg=body_put.decode("utf-8", errors="replace"))
                new_pdig = json.loads(body_put)["data"]["digest"]
                self.assertNotEqual(new_pdig, orig_pdig)

                # Repeated evaluations after policy update
                for i in range(2):
                    st_ev, _, body_ev = client.request(
                        "POST",
                        "/api/v1/policy/evaluate",
                        body={
                            "request_id": generate_id(),
                            "session_id": demo_sid,
                            "policy_digest": new_pdig,
                            "mode": "portable",
                            "event": {
                                "event_id": generate_id(),
                                "session_id": demo_sid,
                                "operation": "read",
                                "path": f"docs/overview_{i}.md",
                                "command": None,
                                "tool": None,
                                "destination": None,
                                "labels": ["public"],
                                "provenance": "USER",
                                "depends_on": [],
                            },
                        },
                    )
                    self.assertEqual(st_ev, 200, msg=body_ev.decode("utf-8", errors="replace"))

                # Pipeline stream on same seeded session
                rec = get_recipe("policy-passport")
                st_pipe, _, body_pipe = client.request(
                    "POST",
                    "/api/v1/pipelines/stream",
                    body={
                        "request_id": generate_id(),
                        "session_id": demo_sid,
                        "recipe_id": rec["recipe_id"],
                        "recipe_digest": rec["recipe_digest"],
                        "policy_digest": new_pdig,
                        "mode": "portable",
                        "input_ids": [],
                    },
                )
                self.assertEqual(st_pipe, 200, msg=body_pipe.decode("utf-8", errors="replace"))
                self.assertIn(b"event: complete", body_pipe)

                # One more evaluation after pipeline
                st_ev3, _, body_ev3 = client.request(
                    "POST",
                    "/api/v1/policy/evaluate",
                    body={
                        "request_id": generate_id(),
                        "session_id": demo_sid,
                        "policy_digest": new_pdig,
                        "mode": "portable",
                        "event": {
                            "event_id": generate_id(),
                            "session_id": demo_sid,
                            "operation": "read",
                            "path": "workspace/final.txt",
                            "command": None,
                            "tool": None,
                            "destination": None,
                            "labels": ["workspace"],
                            "provenance": "USER",
                            "depends_on": [],
                        },
                    },
                )
                self.assertEqual(st_ev3, 200, msg=body_ev3.decode("utf-8", errors="replace"))

                # Verify full ledger continuity
                st_ver, _, body_ver = client.request(
                    "POST",
                    "/api/v1/ledger/verify",
                    body={"request_id": generate_id(), "session_id": demo_sid, "ledger_id": demo_lid, "expected_head": None},
                )
                self.assertEqual(st_ver, 200, msg=body_ver.decode("utf-8", errors="replace"))
                vdata = json.loads(body_ver)["data"]
                self.assertTrue(vdata["verified"], msg=str(vdata.get("failure_reason")))
                self.assertEqual(vdata["entry_count"], 6)
                self.assertIsNone(vdata["failure_code"])
            finally:
                srv.shutdown()
                srv.server_close()

    def test_gate2_crash_recovery_runtime_lock_and_fifo_nonblock(self) -> None:
        """P0-02, P0-04, #421: Oversized rollback before quota settle, crash projection recovery, exclusive RuntimeStateLock, FIFO lock."""
        with tempfile.TemporaryDirectory() as td:
            st = pathlib.Path(td)
            cfg = build_config(requested_mode="portable", state_dir=td)
            pol = load_default_policy()
            pol["budget"]["max_calls"] = 1
            pdig = policy_digest(pol)
            sid = generate_id()
            lid = generate_id()

            # (a) Oversized replay record MUST fail BEFORE settling quota, releasing quota for a normal event
            tm = TransactionManager(st)
            huge_event = {
                "event_id": generate_id(),
                "session_id": sid,
                "operation": "read",
                "path": "docs/" + ("a" * 70000),
                "command": None,
                "tool": None,
                "destination": None,
                "labels": ["public"],
                "provenance": "USER",
                "depends_on": [],
            }
            with self.assertRaises(HarnessError) as ctx_big:
                commit_session_evaluation(
                    state_dir=st,
                    tx_manager=tm,
                    session_id=sid,
                    ledger_id=lid,
                    request_id=generate_id(),
                    policy=pol,
                    expected_policy_digest=pdig,
                    requested_mode="portable",
                    event=huge_event,
                )
            self.assertEqual(ctx_big.exception.code, "BODY_TOO_LARGE")

            # Quota must still be 0 used so a subsequent normal event commits!
            ok_event = {
                "event_id": generate_id(),
                "session_id": sid,
                "operation": "read",
                "path": "docs/overview.md",
                "command": None,
                "tool": None,
                "destination": None,
                "labels": ["public"],
                "provenance": "USER",
                "depends_on": [],
            }
            res_ok, _ev_ok, _rm_ok, _sr_ok = commit_session_evaluation(
                state_dir=st,
                tx_manager=tm,
                session_id=sid,
                ledger_id=lid,
                request_id=generate_id(),
                policy=pol,
                expected_policy_digest=pdig,
                requested_mode="portable",
                event=ok_event,
            )
            self.assertEqual(res_ok["decision"], "ALLOW")
            self.assertEqual(res_ok["ledger_seq"], 1)

            # (b) Simulate crash after journal settle(COMMITTED) BEFORE ledger + sidecar files were written
            lfile = ledger_path(st, lid)
            efile = ledger_events_path(st, lid)
            lfile.unlink()
            efile.unlink()

            # Booting ControlPlane acquires RuntimeStateLock, runs recovery, and projects missing ledger + sidecar!
            plane1 = ControlPlane(cfg)
            try:
                ver_b = verify_ledger_file(lfile)
                self.assertTrue(ver_b["verified"], msg=str(ver_b.get("failure_reason")))
                self.assertEqual(ver_b["entry_count"], 1)
                recs_b = read_replay_records(st, lid)
                self.assertEqual(len(recs_b), 1)
                self.assertEqual(recs_b[0]["policy_digest"], pdig)

                # (d) Second live ControlPlane on the SAME state_dir MUST fail immediately with BUSY!
                with self.assertRaises(HarnessError) as ctx_busy:
                    ControlPlane(cfg)
                self.assertEqual(ctx_busy.exception.code, "BUSY")
            finally:
                plane1.close()

            # (c) Simulate crash after ledger append BEFORE .events.jsonl sidecar append
            efile.unlink()
            plane2 = ControlPlane(cfg)
            try:
                recs_c = read_replay_records(st, lid)
                self.assertEqual(len(recs_c), 1)
                self.assertEqual(recs_c[0]["event"]["path"], "docs/overview.md")
            finally:
                plane2.close()

            # (e) #421: FIFO lock target MUST be rejected immediately without blocking via O_NONBLOCK
            lock_dir = st / "locks"
            lock_dir.mkdir(parents=True, exist_ok=True)
            fifo_lock = lock_dir / "fifo_probe.lock"
            os.mkfifo(fifo_lock)
            t0 = time.monotonic()
            with self.assertRaises(HarnessError) as ctx_fifo:
                with acquire_namespace_lock(st, "fifo_probe", deadline_s=2.0):
                    pass
            self.assertEqual(ctx_fifo.exception.code, "SAFETY_REJECTION")
            self.assertLess(time.monotonic() - t0, 1.0)

    def test_gate3_idempotency_replay_and_conflict_across_mutations(self) -> None:
        """P0-03: Identical request_id replay returns original terminal verdict; mode/payload change -> 409 REQUEST_CONFLICT."""
        with tempfile.TemporaryDirectory() as td:
            cfg = build_config(requested_mode="portable", state_dir=td)
            srv, _plane, port = start_studio_server(cfg, port=0, use_tls=False)
            th = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
            th.start()
            try:
                client = LiveLoopbackClient(port)
                client.bootstrap_browser()
                st_s, _, body_s = client.request(
                    "POST",
                    "/api/v1/sessions",
                    body={"request_id": generate_id(), "requested_mode": "portable", "purpose": "workbench"},
                )
                self.assertEqual(st_s, 200)
                sess = json.loads(body_s)["data"]
                sid = sess["session_id"]
                lid = sess["ledger_id"]
                pdig = sess["policy_digest"]

                # Set max_calls=1 so a second real evaluation would deny on quota exhaustion
                pol = load_default_policy()
                pol["budget"]["max_calls"] = 1
                st_p, _, body_p = client.request(
                    "PUT",
                    "/api/v1/policy",
                    body={
                        "request_id": generate_id(),
                        "session_id": sid,
                        "base_revision": sess["policy_revision"],
                        "expected_digest": pdig,
                        "policy": pol,
                    },
                )
                self.assertEqual(st_p, 200)
                pdig2 = json.loads(body_p)["data"]["digest"]

                req_eval = generate_id()
                ev_payload = {
                    "request_id": req_eval,
                    "session_id": sid,
                    "policy_digest": pdig2,
                    "mode": "portable",
                    "event": {
                        "event_id": generate_id(),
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
                }
                st_1, _, body_1 = client.request("POST", "/api/v1/policy/evaluate", body=ev_payload)
                self.assertEqual(st_1, 200)
                d1 = json.loads(body_1)["data"]
                self.assertEqual(d1["verdict_code"], "ALLOW_RULE")
                self.assertEqual(d1["remaining_calls"], 0)
                self.assertEqual(d1["ledger_seq"], 1)

                # Replay exact same request_id -> MUST return exact original ALLOW_RULE (NOT DENY_QUOTA_EXCEEDED!)
                st_2, _, body_2 = client.request("POST", "/api/v1/policy/evaluate", body=ev_payload)
                self.assertEqual(st_2, 200)
                d2 = json.loads(body_2)["data"]
                self.assertEqual(d2["verdict_code"], "ALLOW_RULE")
                self.assertEqual(d2["ledger_seq"], d1["ledger_seq"])
                self.assertEqual(d2["ledger_head"], d1["ledger_head"])
                self.assertEqual(d2["remaining_calls"], d1["remaining_calls"])

                # Same request_id with changed mode -> 409 REQUEST_CONFLICT
                ev_conflict = copy.deepcopy(ev_payload)
                ev_conflict["mode"] = "auto"
                st_c, _, body_c = client.request("POST", "/api/v1/policy/evaluate", body=ev_conflict)
                self.assertEqual(st_c, 409)
                self.assertEqual(json.loads(body_c)["error"]["code"], "REQUEST_CONFLICT")

                # Uniform idempotency on /api/v1/receipts/attest
                req_att = generate_id()
                att_body = {"request_id": req_att, "session_id": sid, "ledger_id": lid}
                st_a1, _, b_a1 = client.request("POST", "/api/v1/receipts/attest", body=att_body)
                self.assertEqual(st_a1, 200, msg=b_a1.decode("utf-8", errors="replace"))
                st_a2, _, b_a2 = client.request("POST", "/api/v1/receipts/attest", body=att_body)
                self.assertEqual(st_a2, 200)
                self.assertEqual(json.loads(b_a1)["data"]["receipt"]["receipt_id"], json.loads(b_a2)["data"]["receipt"]["receipt_id"])
                att_conflict = dict(att_body, ledger_id=generate_id())
                st_ac, _, b_ac = client.request("POST", "/api/v1/receipts/attest", body=att_conflict)
                self.assertEqual(st_ac, 409)
                self.assertEqual(json.loads(b_ac)["error"]["code"], "REQUEST_CONFLICT")

                # Uniform idempotency on /api/v1/pipelines/stream
                rec = get_recipe("policy-passport")
                req_pipe = generate_id()
                pipe_body = {
                    "request_id": req_pipe,
                    "session_id": sid,
                    "recipe_id": rec["recipe_id"],
                    "recipe_digest": rec["recipe_digest"],
                    "policy_digest": pdig2,
                    "mode": "portable",
                    "input_ids": [],
                }
                st_p1, _, b_p1 = client.request("POST", "/api/v1/pipelines/stream", body=pipe_body)
                self.assertEqual(st_p1, 200)
                st_p2, _, b_p2 = client.request("POST", "/api/v1/pipelines/stream", body=pipe_body)
                self.assertEqual(st_p2, 200)
                self.assertIn(b"event: complete", b_p2)
                pipe_conflict = dict(pipe_body, recipe_id="risk-review", recipe_digest=get_recipe("risk-review")["recipe_digest"])
                st_pc, _, b_pc = client.request("POST", "/api/v1/pipelines/stream", body=pipe_conflict)
                self.assertEqual(st_pc, 409)
                self.assertEqual(json.loads(b_pc)["error"]["code"], "REQUEST_CONFLICT")
            finally:
                srv.shutdown()
                srv.server_close()

    def test_gate4_policy_diff_historical_digest_binding_and_sidecar_omission(self) -> None:
        """P0-05: Missing sidecar row fails closed; policy/diff derives historical digest and rejects mismatched baseline digest."""
        with tempfile.TemporaryDirectory() as td:
            cfg = build_config(requested_mode="portable", state_dir=td)
            srv, _plane, port = start_studio_server(cfg, port=0, use_tls=False)
            th = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
            th.start()
            try:
                client = LiveLoopbackClient(port)
                client.bootstrap_browser()
                st_s, _, body_s = client.request(
                    "POST",
                    "/api/v1/sessions",
                    body={"request_id": generate_id(), "requested_mode": "portable", "purpose": "workbench"},
                )
                sess = json.loads(body_s)["data"]
                sid = sess["session_id"]
                lid = sess["ledger_id"]
                orig_pdig = sess["policy_digest"]

                # Record 2 evaluations under orig_pdig
                for idx in range(2):
                    st_e, _, _ = client.request(
                        "POST",
                        "/api/v1/policy/evaluate",
                        body={
                            "request_id": generate_id(),
                            "session_id": sid,
                            "policy_digest": orig_pdig,
                            "mode": "portable",
                            "event": {
                                "event_id": generate_id(),
                                "session_id": sid,
                                "operation": "read",
                                "path": f"workspace/f{idx}.txt",
                                "command": None,
                                "tool": None,
                                "destination": None,
                                "labels": ["workspace"],
                                "provenance": "USER",
                                "depends_on": [],
                            },
                        },
                    )
                    self.assertEqual(st_e, 200)

                # Mutate session policy AFTER evaluations
                pol_new = load_default_policy()
                pol_new["path_rules"] = [r for r in pol_new["path_rules"] if r["id"] != "allow-workspace-read"]
                st_u, _, body_u = client.request(
                    "PUT",
                    "/api/v1/policy",
                    body={
                        "request_id": generate_id(),
                        "session_id": sid,
                        "base_revision": sess["policy_revision"],
                        "expected_digest": orig_pdig,
                        "policy": pol_new,
                    },
                )
                self.assertEqual(st_u, 200)
                new_pdig = json.loads(body_u)["data"]["digest"]

                # Passing current (mutated) new_pdig as baseline_policy_digest MUST fail with 409 REVISION_CONFLICT
                st_bad, _, body_bad = client.request(
                    "POST",
                    "/api/v1/policy/diff",
                    body={
                        "request_id": generate_id(),
                        "session_id": sid,
                        "ledger_id": lid,
                        "baseline_policy_digest": new_pdig,
                        "draft_policy": pol_new,
                        "replay_mode": "STATEFUL_FIXED_TRACE",
                        "start_seq": 1,
                        "end_seq": 2,
                    },
                )
                self.assertEqual(st_bad, 409, msg=body_bad.decode("utf-8", errors="replace"))
                self.assertEqual(json.loads(body_bad)["error"]["code"], "REVISION_CONFLICT")

                # Omitting baseline_policy_digest (or null) derives authoritative historical digest from ledger
                st_ok, _, body_ok = client.request(
                    "POST",
                    "/api/v1/policy/diff",
                    body={
                        "request_id": generate_id(),
                        "session_id": sid,
                        "ledger_id": lid,
                        "baseline_policy_digest": None,
                        "draft_policy": pol_new,
                        "replay_mode": "STATEFUL_FIXED_TRACE",
                        "start_seq": 1,
                        "end_seq": 2,
                    },
                )
                self.assertEqual(st_ok, 200, msg=body_ok.decode("utf-8", errors="replace"))
                d_ok = json.loads(body_ok)["data"]
                self.assertEqual(d_ok["baseline_policy_digest"], orig_pdig)

                # Omitting a sidecar line from .events.jsonl MUST fail closed with INVALID_ARTIFACT
                epath = ledger_events_path(pathlib.Path(td), lid)
                lines = epath.read_bytes().splitlines(keepends=True)
                self.assertEqual(len(lines), 2)
                epath.write_bytes(lines[0])
                st_trunc, _, body_trunc = client.request(
                    "POST",
                    "/api/v1/policy/diff",
                    body={
                        "request_id": generate_id(),
                        "session_id": sid,
                        "ledger_id": lid,
                        "baseline_policy_digest": None,
                        "draft_policy": pol_new,
                        "replay_mode": "STATEFUL_FIXED_TRACE",
                        "start_seq": 1,
                        "end_seq": 2,
                    },
                )
                self.assertEqual(st_trunc, 422)
                self.assertEqual(json.loads(body_trunc)["error"]["code"], "INVALID_ARTIFACT")
            finally:
                srv.shutdown()
                srv.server_close()

    def test_gate5_evidence_honesty_doctor_arena_receipts_timing_proofs_and_live_mode(self) -> None:
        """P0-06, P0-08, P0-10, P0-12, P0-13, P1-01: Zero false VERIFIED/LIVE claims across doctor, arena, receipts, timing, proofs, live mode."""
        with tempfile.TemporaryDirectory() as td:
            st = pathlib.Path(td)
            empty_dist = st / "empty_dist"
            empty_dist.mkdir()

            # 1) doctor --mode auto with zero native binaries MUST NOT report E2-NATIVE or LIVE
            import contextlib
            from unittest import mock
            from harness.cli import main as cli_main

            out_buf = io.StringIO()
            with (
                mock.patch(
                    "harness.discovery._approved_sibling_roots",
                    return_value={"dist": [], "bin": [], "proofs": [], "bench": [], "audit": []},
                ),
                mock.patch("harness.discovery._candidate_paths_for_engine", return_value=[]),
                contextlib.redirect_stdout(out_buf),
            ):
                rc_doc = cli_main(["doctor", "--mode", "auto", "--state-dir", str(st / "s1"), "--json"])
            self.assertEqual(rc_doc, 0, msg=out_buf.getvalue())
            doc_obj = json.loads(out_buf.getvalue())
            self.assertEqual(doc_obj["mode"], "PORTABLE")
            self.assertEqual(doc_obj["data"]["available_count"], 0)
            self.assertFalse(doc_obj["data"]["live_ready"])
            self.assertEqual(doc_obj["evidence"]["e2"]["kind"], "E2-PORTABLE")
            caps_empty = discover_capabilities(build_config(requested_mode="portable", state_dir=st / "s1"))

            # 2) Arena on oracle-only probes in portable mode -> executed_verdicts=0, e2 NOT_RUN
            oracle_ids = [c["case_id"] for c in list_arena_cases()["cases"] if c["oracle_supported"]][:2]
            arena_rep, arena_ev, _mode = run_arena(
                session_id=generate_id(),
                requested_mode="portable",
                case_ids=oracle_ids,
                hypotheses=["clean"],
                compare_production=False,
                policy=load_default_policy(),
                capabilities=caps_empty,
                state_dir=st / "s1",
            )
            self.assertEqual(arena_rep["executed_verdicts"], 0)
            self.assertEqual(arena_ev["e2"]["kind"], "NOT_RUN")
            self.assertEqual(arena_ev["e2"]["status"], "NOT_RUN")

            # 3) Receipts: missing pin_origin rejected; attest leaves e1 NOT_RUN
            pin = register_public_material_pin(st / "s1", b"11" * 32, pin_origin="external_configured")
            meta_file = st / "s1" / "attachments" / "public_material" / f"{pin['public_material_id']}.meta.json"
            meta_obj = strict_json_loads(meta_file.read_bytes())
            meta_obj.pop("pin_origin", None)
            meta_file.write_bytes(canonical_json_bytes(meta_obj) + b"\n")
            with self.assertRaises(HarnessError) as ctx_pin:
                resolve_public_material_pin(st / "s1", pin["public_material_id"])
            self.assertEqual(ctx_pin.exception.code, "SAFETY_REJECTION")

            tm = TransactionManager(st / "s1")
            pol = load_default_policy()
            pdig = policy_digest(pol)
            sid_r = generate_id()
            lid_r = generate_id()
            commit_session_evaluation(
                state_dir=st / "s1",
                tx_manager=tm,
                session_id=sid_r,
                ledger_id=lid_r,
                request_id=generate_id(),
                policy=pol,
                expected_policy_digest=pdig,
                requested_mode="portable",
                event={
                    "event_id": generate_id(),
                    "session_id": sid_r,
                    "operation": "read",
                    "path": "docs/overview.md",
                    "command": None,
                    "tool": None,
                    "destination": None,
                    "labels": ["public"],
                    "provenance": "USER",
                    "depends_on": [],
                },
            )
            att_data, att_ev, _ = attest_session_ledger(
                st / "s1",
                caps_empty,
                session_id=sid_r,
                ledger_id=lid_r,
                requested_mode="portable",
            )
            self.assertEqual(att_ev["e1"]["status"], "NOT_RUN")
            self.assertIsNone(att_data["signer_trust_class"])

            # 4) Timing measurement_digest binds extra_fields + unique run scratch dirs
            d_a = create_run_scratch_dir(st / "s1", "pqc")
            d_b = create_run_scratch_dir(st / "s1", "pqc")
            self.assertNotEqual(d_a, d_b)
            t_rep, _t_ev = classify_timing_evidence(
                procedure="dudect",
                max_abs_t="1.2",
                class_counts=[2000, 2000],
                quick=True,
                threshold_origin="welch_4.5_sigma",
                stopping_rule="fixed_sample_count",
                qualified_negative_procedure=False,
                engine_digest="a" * 64,
                extra_fields={"calibration_ok": True, "posctl_abs_t": "9.5"},
            )
            self.assertEqual(_t_ev["e2"]["measurement_digest"], domain_digest("mekreflect.timing.v1", t_rep))
            self.assertEqual(t_rep["posctl_abs_t"], "9.5")

            # 5) Proofs: omitted files (exceeding cap or symlink) yield complete_scope=False and INCONCLUSIVE
            pdir = st / "proof_proj"
            pdir.mkdir()
            for i in range(4):
                (pdir / f"M{i}.lean").write_text(f"theorem t{i} : True := trivial\n", encoding="utf-8")
            scan_partial = _inspect_lean_tree(pdir, max_files=2)
            self.assertFalse(scan_partial["complete_scope"])
            self.assertEqual(scan_partial["attempted_files"], 4)
            self.assertEqual(scan_partial["inspected_files"], 2)
            self.assertEqual(scan_partial["omitted_files"], 2)

            (pdir / "Link.lean").symlink_to(pdir / "M0.lean")
            cfg_p = build_config(requested_mode="auto", state_dir=st / "s1", proofs_dir=pdir)
            inv_p, _, _ = build_proof_inventory(cfg_p)
            self.assertEqual(len(inv_p["projects"]), 1)
            self.assertEqual(inv_p["projects"][0]["lexical_status"], "INCONCLUSIVE")
            self.assertFalse(inv_p["projects"][0]["complete_scope"])

            # Requesting --checker alone without --axioms must NOT invoke axioms (fails with NOT_ATTACHED when leanchecker absent)
            with self.assertRaises(HarnessError) as ctx_chk:
                run_proof_check(
                    cfg_p,
                    caps_empty,
                    project_id=inv_p["projects"][0]["project_id"],
                    run_axioms=False,
                    run_checker=True,
                )
            self.assertEqual(ctx_chk.exception.code, "NOT_ATTACHED")
            self.assertIn("leanchecker", ctx_chk.exception.message.lower())

            # 6) Explicit mode="live" on portable-only risk model and pipeline recipe MUST fail closed
            plane = ControlPlane(build_config(requested_mode="portable", state_dir=st / "s2"))
            try:
                cid = plane.register_browser_session("127.0.0.1:8000")
                sess_live = plane.create_session(cookie_id=cid, requested_mode="portable", purpose="workbench")
                with self.assertRaises(HarnessError) as ctx_risk_live:
                    plane.eval_risk_op(
                        cid,
                        session_id=sess_live["session_id"],
                        mode="live",
                        model={
                            "states": ["s0", "bad", "ok"],
                            "start_state": "s0",
                            "bad_states": ["bad"],
                            "safe_states": ["ok"],
                            "horizon": 2,
                            "transitions": {"s0": {"bad": "1/4", "ok": "3/4"}, "bad": {"bad": "1"}, "ok": {"ok": "1"}},
                        },
                    )
                self.assertIn(ctx_risk_live.exception.code, ("INCOMPATIBLE", "NOT_INSTALLED"))

                rec_pp = get_recipe("policy-passport")
                with self.assertRaises(HarnessError) as ctx_pipe_live:
                    validate_pipeline_admission(
                        policy=pol,
                        recipe_id=rec_pp["recipe_id"],
                        expected_recipe_digest=rec_pp["recipe_digest"],
                        requested_mode="live",
                        expected_policy_digest=pdig,
                    )
                self.assertIn(ctx_pipe_live.exception.code, ("INCOMPATIBLE", "NOT_INSTALLED"))
            finally:
                plane.close()

    def test_gate6_pipeline_hop_honesty_implementation_binding_and_anchor_status(self) -> None:
        """P0-06, P0-07: Non-verifying hops emit NOT_RUN; relabeled operation / tampered producer digest fails; anchor honest."""
        with tempfile.TemporaryDirectory() as td:
            cfg = build_config(requested_mode="portable", state_dir=td)
            caps = discover_capabilities(cfg)
            pol = load_default_policy()
            pdig = policy_digest(pol)
            sid = generate_id()
            lid = generate_id()
            rec = get_recipe("assurance-review")
            run_rec, _ev = run_pipeline(
                config=cfg,
                capabilities=caps,
                session={"session_id": sid, "ledger_id": lid, "state_root": compute_committed_state_root(f"sess_{sid}", committed_seq=0, committed_units=0, calls_used=0, denials_used=0, lockout_until=None)},
                policy=pol,
                recipe_id=rec["recipe_id"],
                expected_recipe_digest=rec["recipe_digest"],
                requested_mode="portable",
                expected_policy_digest=pdig,
                run_id=generate_id(),
            )
            manifest_path = pathlib.Path(td) / "artifacts" / f"{run_rec['artifact_ids'][0]}.pipeline.json"
            manifest = strict_json_loads(manifest_path.read_bytes())
            self.assertEqual(len(manifest["hops"]), 6)

            # policy_snapshot (hop 1) and passport_prepare (hop 6) MUST emit NOT_RUN on e0..e2_plus and NOT_ESTABLISHED on e3
            for hop_idx in (0, 5):
                ev_h = manifest["hops"][hop_idx]["commitment"]["evidence_level"]
                for axis in ("e0", "e1", "e2", "e2_plus"):
                    self.assertEqual(ev_h[axis]["status"], "NOT_RUN")
                self.assertEqual(ev_h["e3"]["status"], "NOT_ESTABLISHED")

            # Relabeling an operation + recomputing digests MUST fail approved recipe/implementation verification
            forged = copy.deepcopy(manifest)
            forged["hops"][0]["operation"] = "risk_eval"
            forged_body = {k: v for k, v in forged.items() if k != "manifest_digest"}
            forged["manifest_digest"] = domain_digest(PIPELINE_MANIFEST_DOMAIN, forged_body)
            ver_forged = verify_pipeline_manifest(forged)
            self.assertFalse(ver_forged["verified"])
            self.assertTrue(any("OPERATION" in iss or "DIGEST" in iss for iss in ver_forged["issues"]))

            # Unapproved producer_digest even if recomputed MUST fail verification
            forged_p = copy.deepcopy(manifest)
            forged_p["hops"][0]["commitment"]["producer_digest"] = "a" * 64
            forged_p["hops"][0]["commitment_digest"] = domain_digest(HOP_COMMITMENT_DOMAIN, forged_p["hops"][0]["commitment"])
            for k in range(1, len(forged_p["hops"])):
                forged_p["hops"][k]["commitment"]["parent_commitment"] = forged_p["hops"][k - 1]["commitment_digest"]
                forged_p["hops"][k]["commitment_digest"] = domain_digest(HOP_COMMITMENT_DOMAIN, forged_p["hops"][k]["commitment"])
            fp_body = {k: v for k, v in forged_p.items() if k != "manifest_digest"}
            forged_p["manifest_digest"] = domain_digest(PIPELINE_MANIFEST_DOMAIN, fp_body)
            ver_fp = verify_pipeline_manifest(forged_p)
            self.assertFalse(ver_fp["verified"])
            self.assertIn("HOP_1_PRODUCER_IMPL_MISMATCH", ver_fp["issues"])

            # Attestation anchor payload must honestly state unsigned/unverified
            anchor = build_attestation_anchor_payload(
                manifest_digest=manifest["manifest_digest"],
                final_hop_commitment=manifest["hops"][-1]["commitment_digest"],
            )
            self.assertFalse(anchor["anchor_verified"])
            self.assertEqual(anchor["anchor_status"], "UNAVAILABLE_UNSIGNED")
            self.assertIn(("ledger_verify", "PORTABLE"), APPROVED_HOP_IMPLEMENTATIONS)

    def test_gate7_passport_cached_freshness_immutable_policy_cli_command_and_export_dir_perms(self) -> None:
        """P0-09, P1-04, P1-05: Cached freshness, immutable run policy_digest, cross-session rejection, printed verify command, preserve 0o755 export dir."""
        with tempfile.TemporaryDirectory() as td:
            st = pathlib.Path(td) / "state"
            export_dir = pathlib.Path(td) / "public_export"
            export_dir.mkdir(mode=0o755)
            os.chmod(export_dir, 0o755)

            # 1) CLI demo + passport --output into 0o755 export_dir MUST NOT chmod export_dir to 0o700
            r_demo = _run_cli(["demo", "--mode", "portable", "--headless", "--state-dir", str(st), "--json"])
            self.assertEqual(r_demo.returncode, 0, msg=r_demo.stderr)
            demo_run_id = json.loads(r_demo.stdout)["data"]["run_id"]
            out_html = export_dir / "passport_out.html"
            r_pass = _run_cli(
                ["passport", "--run-id", demo_run_id, "--format", "html", "--output", str(out_html), "--state-dir", str(st), "--json"]
            )
            self.assertEqual(r_pass.returncode, 0, msg=r_pass.stderr)
            self.assertEqual(stat.S_IMODE(export_dir.stat().st_mode), 0o755)

            # 2) P1-04: Extract EXACT printed verify command from generated HTML and execute it directly!
            html_text = out_html.read_text(encoding="utf-8")
            m = re.search(r"<pre>(\./mekreflect verify [^<]+)</pre>", html_text)
            self.assertIsNotNone(m, msg="Printed verify command not found in passport HTML")
            printed_cmd = m.group(1)
            self.assertIn("--expected-manifest-digest", printed_cmd)
            argv = shlex.split(printed_cmd)[1:]
            argv = [str(out_html) if tok == "passport.html" else tok for tok in argv] + ["--state-dir", str(st)]
            r_verify = _run_cli(argv)
            self.assertEqual(r_verify.returncode, 0, msg=r_verify.stdout + r_verify.stderr)
            self.assertTrue(json.loads(r_verify.stdout)["data"]["verified"])

            # 3) P0-09: HTTP run retrieval & Passport use CACHED freshness, immutable historical policy_digest, and reject cross-session export
            srv, _plane, port = start_studio_server(build_config(requested_mode="portable", state_dir=pathlib.Path(td) / "http_st"), port=0, use_tls=False)
            th = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
            th.start()
            try:
                client = LiveLoopbackClient(port)
                client.bootstrap_browser()
                s1 = json.loads(
                    client.request("POST", "/api/v1/sessions", body={"request_id": generate_id(), "requested_mode": "portable", "purpose": "workbench"})[2]
                )["data"]
                s2 = json.loads(
                    client.request("POST", "/api/v1/sessions", body={"request_id": generate_id(), "requested_mode": "portable", "purpose": "workbench"})[2]
                )["data"]
                rec = get_recipe("policy-passport")
                st_p, _, b_p = client.request(
                    "POST",
                    "/api/v1/pipelines/stream",
                    body={
                        "request_id": generate_id(),
                        "session_id": s1["session_id"],
                        "recipe_id": rec["recipe_id"],
                        "recipe_digest": rec["recipe_digest"],
                        "policy_digest": s1["policy_digest"],
                        "mode": "portable",
                        "input_ids": [],
                    },
                )
                self.assertEqual(st_p, 200)
                run_id = None
                for ln in b_p.decode("utf-8").splitlines():
                    if ln.startswith("data: "):
                        obj = json.loads(ln[6:])
                        if obj.get("run_id"):
                            run_id = obj["run_id"]
                self.assertIsNotNone(run_id)

                # Mutate session policy AFTER run completes
                pol_mut = load_default_policy()
                pol_mut["budget"]["max_calls"] = 77
                st_u, _, _ = client.request(
                    "PUT",
                    "/api/v1/policy",
                    body={
                        "request_id": generate_id(),
                        "session_id": s1["session_id"],
                        "base_revision": s1["policy_revision"],
                        "expected_digest": s1["policy_digest"],
                        "policy": pol_mut,
                    },
                )
                self.assertEqual(st_u, 200)

                # GET /api/v1/runs/{run_id} MUST report CACHED freshness on non-NONE axes
                st_r, _, b_r = client.request("GET", f"/api/v1/runs/{run_id}")
                self.assertEqual(st_r, 200)
                run_obj = json.loads(b_r)["data"]
                self.assertEqual(run_obj["policy_digest"], s1["policy_digest"])
                if run_obj["evidence"]["e2"]["freshness"] != "NONE":
                    self.assertEqual(run_obj["evidence"]["e2"]["freshness"], "CACHED")

                # Cross-session passport export (s2 requesting s1's run_id) MUST return 404
                st_x, _, _ = client.request(
                    "POST",
                    "/api/v1/passport",
                    body={"request_id": generate_id(), "session_id": s2["session_id"], "run_id": run_id, "format": "html"},
                )
                self.assertEqual(st_x, 404)

                # Same-session passport export MUST stamp historical s1["policy_digest"], NOT mutated policy_digest
                st_okp, _, b_okp = client.request(
                    "POST",
                    "/api/v1/passport",
                    body={"request_id": generate_id(), "session_id": s1["session_id"], "run_id": run_id, "format": "html"},
                )
                self.assertEqual(st_okp, 200)
                pdesc = json.loads(b_okp)["data"]
                pfile = pathlib.Path(td) / "http_st" / "passports" / f"{pdesc['passport_id']}.html"
                ver_p, _ = verify_passport_html_file(pfile, expected_manifest_digest=pdesc["manifest_digest"])
                self.assertTrue(ver_p["verified"], msg=str(ver_p["issues"]))
                p_html = pfile.read_text(encoding="utf-8")
                m_json = re.search(r'<pre id="mekreflect-manifest-json">(.*?)</pre>', p_html, re.DOTALL)
                self.assertIsNotNone(m_json)
                import html as html_lib
                p_manifest = strict_json_loads(html_lib.unescape(m_json.group(1)).encode("utf-8"))
                self.assertEqual(p_manifest["policy_digest"], s1["policy_digest"])
                if p_manifest["evidence"]["e2"]["freshness"] != "NONE":
                    self.assertEqual(p_manifest["evidence"]["e2"]["freshness"], "CACHED")
            finally:
                srv.shutdown()
                srv.server_close()

    def test_gate8_cookie_isolation_cancel_ownership_sse_preflight_watchdog_and_error_scrubbing(self) -> None:
        """P0-14, P0-18, P1-02, P1-03: Demo cookie isolation, cross-session cancel denied, preflight JSON 409, watchdog heartbeat/deadline, error scrubbing."""
        with tempfile.TemporaryDirectory() as td:
            cfg = build_config(requested_mode="portable", state_dir=td)
            caps = discover_capabilities(cfg)
            demo, _demo_ev, _demo_mode = _run_demo_scenario(cfg, "first-run")
            demo_sid = demo["session_id"]

            srv, plane, port = start_studio_server(cfg, port=0, use_tls=False, initial_session_id=demo_sid)
            th = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
            th.start()
            try:
                # 1) P0-14: First browser claims preseeded demo session; second browser gets its own isolated session
                c1 = LiveLoopbackClient(port)
                c1.bootstrap_browser()
                b1 = json.loads(c1.request("GET", "/api/v1/bootstrap")[2])["data"]
                self.assertEqual(b1["active_session"]["session_id"], demo_sid)

                c2 = LiveLoopbackClient(port)
                c2.bootstrap_browser()
                b2 = json.loads(c2.request("GET", "/api/v1/bootstrap")[2])["data"]
                self.assertNotEqual(b2["active_session"]["session_id"], demo_sid)

                # 2) P0-14: Cross-session cancel MUST return 404 without setting owner's cancel event
                fake_run_id = generate_id()
                ev_cancel = threading.Event()
                plane._run_cancel_events[fake_run_id] = {
                    "event": ev_cancel,
                    "cookie_id": "cookie_owner_a",
                    "session_id": demo_sid,
                }
                try:
                    st_xcan, _, _ = c2.request(
                        "POST",
                        f"/api/v1/runs/{fake_run_id}/cancel",
                        body={"request_id": generate_id(), "session_id": b2["active_session"]["session_id"]},
                    )
                    self.assertEqual(st_xcan, 404)
                    self.assertFalse(ev_cancel.is_set())
                finally:
                    plane._run_cancel_events.pop(fake_run_id, None)

                # 3) P1-02: Stale recipe_digest on /api/v1/pipelines/stream returns HTTP 409 JSON BEFORE SSE headers
                rec = get_recipe("policy-passport")
                st_stale, hdrs_stale, body_stale = c1.request(
                    "POST",
                    "/api/v1/pipelines/stream",
                    body={
                        "request_id": generate_id(),
                        "session_id": demo_sid,
                        "recipe_id": rec["recipe_id"],
                        "recipe_digest": "f" * 64,
                        "policy_digest": b1["active_session"]["policy_digest"],
                        "mode": "portable",
                        "input_ids": [],
                    },
                )
                self.assertEqual(st_stale, 409)
                self.assertIn("application/json", hdrs_stale.get("content-type", ""))
                self.assertEqual(json.loads(body_stale)["error"]["code"], "REVISION_CONFLICT")
            finally:
                srv.shutdown()
                srv.server_close()

            # 4) P1-03: SSEStreamWriter active heartbeat + max_duration_s watchdog while worker sleeps
            dummy = _DummySSEHandler()
            cancel_ev = threading.Event()
            writer = SSEStreamWriter(
                dummy,
                request_id=generate_id(),
                run_id=generate_id(),
                cancel_event=cancel_ev,
                heartbeat_interval_s=0.06,
                max_duration_s=0.22,
            )
            self.assertTrue(writer.begin())
            # Poll cancel_ev instead of a fixed sleep so slow macOS CI runners never race the watchdog.
            self.assertTrue(cancel_ev.wait(timeout=3.0), "SSEStreamWriter watchdog did not fire within 3.0s")
            writer.close()
            raw_sse = dummy.buf.getvalue()
            self.assertIn(b": heartbeat\n\n", raw_sse)
            self.assertIn(b"event: error\n", raw_sse)
            self.assertIn(b"ENGINE_TIMEOUT", raw_sse)
            self.assertTrue(cancel_ev.is_set())

            # 5) P0-18: Error scrubbing on HTTP envelope, CLI envelope, and SSE error frame
            home_str = str(pathlib.Path.home())
            leaky_err = HarnessError("INTERNAL_ERROR", f"Failure at {home_str}/private with Bearer abcdef1234567890abcdef123456 secret")
            http_err = make_failure_envelope(generate_id(), leaky_err)
            cli_err = make_cli_failure("doctor", generate_id(), leaky_err)
            self.assertNotIn(home_str, json.dumps(http_err))
            self.assertNotIn("abcdef1234567890abcdef123456", json.dumps(http_err))
            self.assertNotIn(home_str, json.dumps(cli_err))
            self.assertNotIn("abcdef1234567890abcdef123456", json.dumps(cli_err))

    def test_gate9_hooks_deep_merge_jsonc_workspace_restore_inventory_and_rd5_fs_01(self) -> None:
        """P0-15, P0-16, #443 RD5-FS-01: Deep JSON merge, JSONC fail-closed, workspace-bound restore, honest inventory, hyphenated path keys."""
        with tempfile.TemporaryDirectory() as td:
            st = pathlib.Path(td) / "state"
            ws_a = pathlib.Path(td) / "ws_a"
            ws_b = pathlib.Path(td) / "ws_b"
            ws_a.mkdir()
            ws_b.mkdir()

            # 1) Existing .claude/settings.json without MEKreflect hook MUST NOT be reported as installed=True
            (ws_a / ".claude").mkdir()
            (ws_a / ".claude" / "settings.json").write_text('{"theme":"dark","hooks":{"PreToolUse":[{"matcher":"Edit","hooks":[{"type":"command","command":"echo user"}]}],"PostToolUse":[{"matcher":".*"}]}}\n', encoding="utf-8")
            inv_before = get_hook_inventory(ws_a)
            claude_before = next(h for h in inv_before["integrations"] if h["ide"] == "claude_code")
            self.assertFalse(claude_before["installed"])
            self.assertEqual(claude_before["enforcement"], "NOT_INSTALLED")

            # 2) Claude deep merge preserves existing user PreToolUse hook AND PostToolUse sibling
            plan_c = preview_hook_plan("claude_code", workspace=ws_a)
            app_c = apply_hook_plan(st, ide="claude_code", plan_digest=plan_c["plan_digest"], confirm=True, workspace=ws_a)
            merged_c = strict_json_loads((ws_a / ".claude" / "settings.json").read_bytes())
            self.assertEqual(merged_c["theme"], "dark")
            self.assertIn("PostToolUse", merged_c["hooks"])
            self.assertEqual(len(merged_c["hooks"]["PreToolUse"]), 2)
            inv_after = get_hook_inventory(ws_a)
            claude_after = next(h for h in inv_after["integrations"] if h["ide"] == "claude_code")
            self.assertTrue(claude_after["installed"])
            self.assertTrue(claude_after["configured"])

            # Cross-workspace restore MUST fail closed!
            with self.assertRaises(HarnessError) as ctx_ws:
                restore_hook_backup(st, ide="claude_code", backup_id=app_c["backup_id"], confirm=True, workspace=ws_b)
            self.assertEqual(ctx_ws.exception.code, "REVISION_CONFLICT")

            # 3) VS Code deep merge preserves existing user tasks; JSONC rejected without overwriting
            (ws_a / ".vscode").mkdir()
            (ws_a / ".vscode" / "tasks.json").write_text('{"version":"2.0.0","tasks":[{"label":"My Build","type":"shell","command":"make"}]}\n', encoding="utf-8")
            plan_v = preview_hook_plan("vscode", workspace=ws_a)
            apply_hook_plan(st, ide="vscode", plan_digest=plan_v["plan_digest"], confirm=True, workspace=ws_a)
            merged_v = strict_json_loads((ws_a / ".vscode" / "tasks.json").read_bytes())
            labels_v = [t["label"] for t in merged_v["tasks"]]
            self.assertIn("My Build", labels_v)
            self.assertTrue(any(lbl.startswith("MEKreflect:") for lbl in labels_v))

            (ws_b / ".vscode").mkdir()
            jsonc_orig = '// JSONC comment\n{"version":"2.0.0","tasks":[]}\n'
            (ws_b / ".vscode" / "tasks.json").write_text(jsonc_orig, encoding="utf-8")
            with self.assertRaises(HarnessError) as ctx_jsonc:
                preview_hook_plan("vscode", workspace=ws_b)
            self.assertEqual(ctx_jsonc.exception.code, "INVALID_ARTIFACT")
            self.assertEqual((ws_b / ".vscode" / "tasks.json").read_text(encoding="utf-8"), jsonc_orig)

            # 4) Hook stdin fail-closed on missing or wrong hook_event_name
            res_missing, _ev_m = evaluate_hook_stdin_event(
                json.dumps({"tool_name": "Read", "tool_input": {"file_path": "docs/overview.md"}}).encode("utf-8"),
            )
            self.assertEqual(res_missing["decision"], "DENY")
            self.assertEqual(res_missing["verdict_code"], "DENY_HARDENING")

            # 5) #443 RD5-FS-01: Hyphenated path keys (file-path, work-dir, target-folder) MUST be caught by path_rules
            pol = load_default_policy()
            for key_name in ("file-path", "work-dir", "target-folder"):
                ev_h = {
                    "event_id": generate_id(),
                    "session_id": generate_id(),
                    "operation": "tool",
                    "path": None,
                    "command": None,
                    "tool": {"name": "custom_reader", "arguments": {key_name: "private/credentials.json"}},
                    "destination": None,
                    "labels": ["workspace"],
                    "provenance": "USER",
                    "depends_on": [],
                }
                det, _ = evaluate_portable_event(pol, ev_h, PolicyEvalState())
                self.assertEqual(det["decision"], "DENY", msg=f"Hyphenated key {key_name} bypassed path_rules!")

    def test_gate10_gcloud_spot_script_budget_collision_and_owner_scoped_cleanup(self) -> None:
        """P0-17, P1-06: Syntax check, zero/below-floor spend rejected pre-cloud, collision exits 6 with 0 deletes, owner-nonce scoped delete."""
        spot_sh = str(REPO_ROOT / "deploy" / "gcloud-spot-verify.sh")
        r_syn = subprocess.run(["/bin/bash", "-n", spot_sh], capture_output=True, text=True, timeout=10, check=False)
        self.assertEqual(r_syn.returncode, 0, msg=r_syn.stderr)

        with tempfile.TemporaryDirectory() as td:
            import hashlib
            import tarfile

            tdp = pathlib.Path(td)
            src_file = tdp / "README.txt"
            src_file.write_text("mekreflect spot verify stub\n", encoding="utf-8")
            archive = tdp / "bundle.tar.gz"
            with tarfile.open(archive, "w:gz") as tf:
                tf.add(src_file, arcname="MEKreflect/README.txt")
            arch_sha = hashlib.sha256(archive.read_bytes()).hexdigest()
            log_file = tdp / "gcloud.log"

            # Fake gcloud stub recording every invocation and simulating scenarios via FAKE_MODE
            fake_gcloud = tdp / "fake_gcloud.sh"
            fake_gcloud.write_text(
                "#!/usr/bin/env bash\n"
                "echo \"$*\" >> \"$FAKE_LOG\"\n"
                "case \"$FAKE_MODE\" in\n"
                "  collision)\n"
                "    if [[ \"$*\" == *\"instances list\"* ]]; then echo '[{\"name\":\"mekreflect-spot-deadbeef\"}]'; exit 0; fi\n"
                "    if [[ \"$*\" == *\"disks list\"* ]]; then echo '[]'; exit 0; fi\n"
                "    exit 1\n"
                "    ;;\n"
                "  fail_create)\n"
                "    if [[ \"$*\" == *\"instances list\"* && \"$*\" == *\"--format=json\"* ]]; then echo '[]'; exit 0; fi\n"
                "    if [[ \"$*\" == *\"disks list\"* && \"$*\" == *\"--format=json\"* ]]; then echo '[]'; exit 0; fi\n"
                "    if [[ \"$*\" == *\"instances create\"* ]]; then exit 1; fi\n"
                "    if [[ \"$*\" == *\"instances list\"* || \"$*\" == *\"disks list\"* ]]; then echo 'mekreflect-spot-deadbeef'; exit 0; fi\n"
                "    exit 0\n"
                "    ;;\n"
                "esac\n"
                "exit 0\n",
                encoding="utf-8",
            )
            fake_gcloud.chmod(0o755)

            base_env = {
                "PATH": "/usr/bin:/bin",
                "GCLOUD_BIN": str(fake_gcloud),
                "FAKE_LOG": str(log_file),
                "HOME": str(tdp),
            }

            # (a) --max-spend-usd 0 and 0.001 rejected with rc=2 BEFORE any gcloud call!
            for bad_spend in ("0", "0.001"):
                r_bad = subprocess.run(
                    [
                        spot_sh,
                        "--project", "valid-proj-1",
                        "--archive", str(archive),
                        "--archive-sha256", arch_sha,
                        "--max-spend-usd", bad_spend,
                        "--run-id", "deadbeef",
                        "--confirm",
                    ],
                    env=dict(base_env, FAKE_MODE="collision"),
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                self.assertEqual(r_bad.returncode, 2, msg=r_bad.stderr)
            self.assertFalse(log_file.exists(), msg="gcloud must not be invoked when spend cap fails admission!")

            # (b) Pre-existing instance collision exits 6 with ZERO delete calls!
            r_col = subprocess.run(
                [
                    spot_sh,
                    "--project", "valid-proj-1",
                    "--archive", str(archive),
                    "--archive-sha256", arch_sha,
                    "--max-spend-usd", "0.50",
                    "--run-id", "deadbeef",
                    "--confirm",
                ],
                env=dict(base_env, FAKE_MODE="collision"),
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(r_col.returncode, 6, msg=r_col.stderr)
            col_calls = log_file.read_text(encoding="utf-8")
            self.assertNotIn("delete", col_calls)

            # (c) Mid-create failure ONLY deletes after checking exact labels.mekreflect-owner=<nonce>
            log_file.unlink()
            r_fc = subprocess.run(
                [
                    spot_sh,
                    "--project", "valid-proj-1",
                    "--archive", str(archive),
                    "--archive-sha256", arch_sha,
                    "--max-spend-usd", "0.50",
                    "--run-id", "deadbeef",
                    "--confirm",
                ],
                env=dict(base_env, FAKE_MODE="fail_create"),
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertNotEqual(r_fc.returncode, 0)
            fc_calls = log_file.read_text(encoding="utf-8")
            self.assertIn("labels.mekreflect-owner=", fc_calls)
            self.assertIn("--max-run-duration=", fc_calls)

    def test_gate11_tamper_predicate_github_action_and_homebrew_template(self) -> None:
        """P0-19, P1-07: Authoritative tamper predicate, action.yml gates, Homebrew template has no fake release URL."""
        self.assertFalse(
            is_tamper_experiment_passed(
                {
                    "original_verified_before": True,
                    "original_verified_after": True,
                    "original_digest_before": "a" * 64,
                    "original_digest_after": "b" * 64,
                    "differing_bits": 1,
                    "modified_verified": False,
                }
            )
        )
        self.assertTrue(
            is_tamper_experiment_passed(
                {
                    "original_verified_before": True,
                    "original_verified_after": True,
                    "original_digest_before": "a" * 64,
                    "original_digest_after": "a" * 64,
                    "differing_bits": 1,
                    "modified_verified": False,
                }
            )
        )

        action_text = (REPO_ROOT / "plugins" / "github" / "action.yml").read_text(encoding="utf-8")
        self.assertIn("experiment_passed", action_text)
        self.assertIn("original_digest_before", action_text)
        self.assertIn("modified_verified", action_text)

        brew_text = (REPO_ROOT / "plugins" / "homebrew" / "mekreflect.rb").read_text(encoding="utf-8")
        self.assertNotIn("v1.0.0.tar.gz", brew_text)
        self.assertNotIn("REPLACE_WITH_ACTUAL", brew_text)
        self.assertIn("passport --run-id", brew_text)


if __name__ == "__main__":
    unittest.main()
