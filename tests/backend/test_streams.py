"""POST-SSE streaming protocol, method enforcement, admission limits, and typed frames tests (Section 10.3)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import io
import json
import pathlib
import tempfile
import threading
import unittest

from _common import LiveLoopbackClient, REPO_ROOT  # noqa: F401
from harness.config import build_config
from harness.contracts import generate_id
from harness.errors import HarnessError
from harness.server import start_studio_server
from harness.streams import SSEStreamWriter


class TestStreams(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        cfg = build_config(requested_mode="portable", state_dir=self._td.name)
        self.srv, self.plane, self.port = start_studio_server(cfg, port=0, use_tls=False)
        self._th = threading.Thread(target=self.srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        self._th.start()
        self.client = LiveLoopbackClient(self.port)
        self.client.bootstrap_browser()
        _, _, bs_bytes = self.client.request("GET", "/api/v1/bootstrap")
        bs = json.loads(bs_bytes)["data"]
        self.session_id = bs["active_session"]["session_id"]
        self.policy_digest = bs["active_session"]["policy_digest"]

    def tearDown(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()
        self._td.cleanup()

    def test_get_on_sse_route_rejected_with_405(self) -> None:
        st, hdrs, data = self.client.request("GET", "/api/v1/pipelines/stream")
        self.assertEqual(st, 405)
        self.assertIn("POST", hdrs.get("allow", ""))
        self.assertEqual(json.loads(data)["error"]["code"], "METHOD_NOT_ALLOWED")

    def test_post_sse_pipeline_emits_open_hops_complete_and_records_run(self) -> None:
        _, _, r_bytes = self.client.request("GET", "/api/v1/pipelines/recipes")
        recipe = json.loads(r_bytes)["data"]["recipes"][0]

        st, hdrs, raw = self.client.request(
            "POST",
            "/api/v1/pipelines/stream",
            body={
                "request_id": generate_id(),
                "session_id": self.session_id,
                "recipe_id": recipe["recipe_id"],
                "recipe_digest": recipe["recipe_digest"],
                "mode": "portable",
                "policy_digest": self.policy_digest,
                "input_ids": [],
            },
        )
        self.assertEqual(st, 200)
        self.assertIn("text/event-stream", hdrs.get("content-type", ""))
        self.assertEqual(hdrs.get("connection"), "close")

        blocks = [b for b in raw.decode("utf-8").split("\n\n") if b.strip()]
        events = []
        run_id = None
        last_seq = 0
        for blk in blocks:
            ev_name = None
            data_str = None
            for ln in blk.splitlines():
                if ln.startswith("event: "):
                    ev_name = ln[7:]
                elif ln.startswith("data: "):
                    data_str = ln[6:]
            self.assertIsNotNone(ev_name)
            frame = json.loads(str(data_str))
            self.assertEqual(frame["schema"], "mekreflect.stream.v1")
            self.assertGreater(frame["seq"], last_seq)
            last_seq = frame["seq"]
            run_id = frame["run_id"]
            events.append(ev_name)

        self.assertEqual(events[0], "open")
        self.assertEqual(events[-1], "complete")
        self.assertIn("hop_started", events)
        self.assertIn("hop_settled", events)

        # Authoritative run status is queryable via GET /api/v1/runs/{id}
        st_r, _, run_bytes = self.client.request("GET", f"/api/v1/runs/{run_id}")
        self.assertEqual(st_r, 200)
        run_obj = json.loads(run_bytes)["data"]
        self.assertEqual(run_obj["state"], "COMMITTED")
        self.assertEqual(len(run_obj["hops"]), len(recipe["hops"]))

    def test_sse_semaphore_saturation_returns_503(self) -> None:
        _, _, r_bytes = self.client.request("GET", "/api/v1/pipelines/recipes")
        recipe = json.loads(r_bytes)["data"]["recipes"][0]
        acquired = 0
        while self.srv.sse_semaphore.acquire(blocking=False):
            acquired += 1
        try:
            st, _, data = self.client.request(
                "POST",
                "/api/v1/pipelines/stream",
                body={
                    "request_id": generate_id(),
                    "session_id": self.session_id,
                    "recipe_id": recipe["recipe_id"],
                    "recipe_digest": recipe["recipe_digest"],
                    "mode": "portable",
                    "policy_digest": self.policy_digest,
                    "input_ids": [],
                },
            )
            self.assertEqual(st, 503)
            self.assertEqual(json.loads(data)["error"]["code"], "BUSY")
        finally:
            for _ in range(acquired):
                self.srv.sse_semaphore.release()

    def test_sse_outbound_scrubber_scrubs_home_and_rejects_secrets(self) -> None:
        class _SinkHandler:
            def __init__(self) -> None:
                self.wfile = io.BytesIO()

        sink = _SinkHandler()
        writer = SSEStreamWriter(
            sink,
            request_id=generate_id(),
            run_id=generate_id(),
            cancel_event=threading.Event(),
        )
        home_str = str(pathlib.Path.home().resolve())
        ok = writer.emit("progress", {"completed_steps": 1, "total_steps": 1, "message": f"Read {home_str}/project/file.txt"})
        self.assertTrue(ok)
        emitted = sink.wfile.getvalue().decode("utf-8")
        self.assertNotIn(home_str, emitted)
        self.assertIn("<HOME>/project/file.txt", emitted)

        # Secret/credential pattern in SSE payload MUST fail closed with SAFETY_REJECTION without writing
        before_len = len(sink.wfile.getvalue())
        fake_cred = "AK" + "IA" + ("1234567890ABCDEF")
        with self.assertRaises(HarnessError) as ctx:
            writer.emit("warning", {"code": "LEAK", "message": f"leaked {fake_cred}"})
        self.assertEqual(ctx.exception.code, "SAFETY_REJECTION")
        self.assertEqual(len(sink.wfile.getvalue()), before_len)


if __name__ == "__main__":
    unittest.main()
