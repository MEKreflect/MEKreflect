"""Comprehensive HTTP/1.1 perimeter, framing, Origin/Host/Fetch Metadata, cookie, nonce, and capacity tests (Section 10.6)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import json
import socket
import tempfile
import threading
import time
import unittest

from _common import LiveLoopbackClient, REPO_ROOT, send_raw_tcp  # noqa: F401
from harness.config import build_config
from harness.contracts import generate_id
from harness.perimeter import SECURITY_HEADERS
from harness.server import start_studio_server


class TestHTTPPerimeter(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        cfg = build_config(requested_mode="portable", state_dir=self._td.name)
        self.srv, self.plane, self.port = start_studio_server(cfg, port=0, use_tls=False)
        self._th = threading.Thread(target=self.srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        self._th.start()
        self.client = LiveLoopbackClient(self.port)
        st, _ = self.client.bootstrap_browser()
        self.assertEqual(st, 200)

    def tearDown(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()
        self._td.cleanup()

    def _assert_security_headers_raw(self, raw_resp: bytes) -> None:
        head = raw_resp.split(b"\r\n\r\n", 1)[0].decode("latin-1")
        lower = head.lower()
        self.assertIn("server: mekreflect-studio", lower)
        for hk, hv in SECURITY_HEADERS:
            self.assertIn(f"{hk.lower()}: {hv.lower()}", lower, msg=f"Missing header {hk} in:\n{head}")

    def test_security_headers_on_2xx_4xx_and_head_parity(self) -> None:
        st_g, hdrs_g, body_g = self.client.request("GET", "/api/v1/health")
        self.assertEqual(st_g, 200)
        self.assertEqual(hdrs_g.get("server"), "MEKreflect-Studio")
        for hk, hv in SECURITY_HEADERS:
            self.assertEqual(hdrs_g.get(hk.lower()), hv)

        st_h, hdrs_h, body_h = self.client.request("HEAD", "/api/v1/health")
        self.assertEqual(st_h, 200)
        self.assertEqual(body_h, b"")
        self.assertEqual(hdrs_h.get("content-length"), str(len(body_g)))

        # Unsupported method OPTIONS -> 405 JSON with Allow + full security headers
        raw_opt = send_raw_tcp(
            self.port,
            f"OPTIONS /api/v1/health HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\nSec-Fetch-Site: same-origin\r\n\r\n".encode(),
        )
        self.assertIn(b"HTTP/1.1 405", raw_opt)
        self.assertIn(b"Allow:", raw_opt)
        self._assert_security_headers_raw(raw_opt)
        body_opt = json.loads(raw_opt.split(b"\r\n\r\n", 1)[1].decode())
        self.assertFalse(body_opt["ok"])
        self.assertEqual(body_opt["error"]["code"], "METHOD_NOT_ALLOWED")

    def test_host_origin_fetch_metadata_cookie_and_nonce_rejections(self) -> None:
        # Missing Host
        raw = send_raw_tcp(self.port, b"GET /api/v1/health HTTP/1.1\r\nSec-Fetch-Site: same-origin\r\n\r\n")
        self.assertIn(b"HTTP/1.1 403", raw)
        self._assert_security_headers_raw(raw)

        # Duplicate Host
        raw_dup = send_raw_tcp(
            self.port,
            f"GET /api/v1/health HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\nHost: localhost:{self.port}\r\nSec-Fetch-Site: same-origin\r\n\r\n".encode(),
        )
        self.assertIn(b"HTTP/1.1 400", raw_dup)
        self._assert_security_headers_raw(raw_dup)

        # Unexpected port in Host
        raw_port = send_raw_tcp(
            self.port,
            b"GET /api/v1/health HTTP/1.1\r\nHost: 127.0.0.1:9999\r\nSec-Fetch-Site: same-origin\r\n\r\n",
        )
        self.assertIn(b"HTTP/1.1 403", raw_port)

        # Missing Sec-Fetch-Site on API GET -> 403 ORIGIN_REJECTED
        raw_sfs = send_raw_tcp(
            self.port,
            f"GET /api/v1/health HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\n\r\n".encode(),
        )
        self.assertIn(b"HTTP/1.1 403", raw_sfs)

        # Cross-site Sec-Fetch-Site -> 403
        st_cs, _, _ = self.client.request("GET", "/api/v1/bootstrap", headers={"Sec-Fetch-Site": "cross-site"})
        self.assertEqual(st_cs, 403)

        # Absent session cookie on API bootstrap -> 403 SESSION_REJECTED
        st_noc, _, d_noc = self.client.request("GET", "/api/v1/bootstrap", include_cookie=False)
        self.assertEqual(st_noc, 403)
        self.assertEqual(json.loads(d_noc)["error"]["code"], "SESSION_REJECTED")

        # Malformed Cookie header (triggers CookieError) -> 403 SESSION_REJECTED
        st_badc, _, d_badc = self.client.request("GET", "/api/v1/bootstrap", headers={"Cookie": "bad[cookie]=1; ==="})
        self.assertEqual(st_badc, 403)
        self.assertEqual(json.loads(d_badc)["error"]["code"], "SESSION_REJECTED")

        # Mutation missing Origin -> 403
        st_noo, _, _ = self.client.request(
            "POST",
            "/api/v1/sessions",
            body={"request_id": generate_id(), "requested_mode": "portable", "purpose": "arena"},
            headers={"Origin": "http://evil.example"},
        )
        self.assertEqual(st_noo, 403)

        # Mutation missing or wrong X-MEK-Nonce -> 403 NONCE_REJECTED
        st_non, _, d_non = self.client.request(
            "POST",
            "/api/v1/sessions",
            body={"request_id": generate_id(), "requested_mode": "portable", "purpose": "arena"},
            include_nonce=False,
        )
        self.assertEqual(st_non, 403)
        self.assertEqual(json.loads(d_non)["error"]["code"], "NONCE_REJECTED")

        st_badn, _, _ = self.client.request(
            "POST",
            "/api/v1/sessions",
            body={"request_id": generate_id(), "requested_mode": "portable", "purpose": "arena"},
            headers={"X-MEK-Nonce": "0" * 64},
        )
        self.assertEqual(st_badn, 403)

    def test_cross_session_resource_isolation(self) -> None:
        # Browser A creates session
        st, _, data = self.client.request(
            "POST",
            "/api/v1/sessions",
            body={"request_id": generate_id(), "requested_mode": "portable", "purpose": "arena"},
        )
        self.assertEqual(st, 200)
        sid_a = json.loads(data)["data"]["session_id"]

        # Browser B gets its own cookie and tries to read Browser A's session -> 404 NOT_FOUND
        client_b = LiveLoopbackClient(self.port)
        client_b.bootstrap_browser()
        st_b, _, _ = client_b.request("GET", f"/api/v1/sessions/{sid_a}")
        self.assertEqual(st_b, 404)

    def test_framing_limits_duplicate_json_and_oversized_rejections(self) -> None:
        # Oversized URI > 2048 -> 414
        big_uri = "/" + ("a" * 2100)
        raw_uri = send_raw_tcp(self.port, f"GET {big_uri} HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\n\r\n".encode())
        self.assertIn(b"HTTP/1.1 414", raw_uri)
        self._assert_security_headers_raw(raw_uri)

        # Excessive header count (>32) -> 431
        hdr_spam = "".join(f"X-Pad-{i}: v\r\n" for i in range(35))
        raw_hdrs = send_raw_tcp(self.port, f"GET /api/v1/health HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\n{hdr_spam}\r\n".encode())
        self.assertIn(b"HTTP/1.1 431", raw_hdrs)
        self._assert_security_headers_raw(raw_hdrs)

        # Transfer-Encoding rejected -> 400 INVALID_FRAMING
        raw_te = send_raw_tcp(
            self.port,
            f"POST /api/v1/sessions HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\nTransfer-Encoding: chunked\r\nContent-Type: application/json\r\n\r\n0\r\n\r\n".encode(),
        )
        self.assertIn(b"HTTP/1.1 400", raw_te)

        # GET with non-zero Content-Length -> 400 INVALID_FRAMING
        raw_gb = send_raw_tcp(
            self.port,
            f"GET /api/v1/health HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\nContent-Length: 4\r\nSec-Fetch-Site: same-origin\r\n\r\ntest".encode(),
        )
        self.assertIn(b"HTTP/1.1 400", raw_gb)

        # Missing Content-Length on POST -> 411 LENGTH_REQUIRED
        raw_nocl = send_raw_tcp(
            self.port,
            f"POST /api/v1/sessions HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\nContent-Type: application/json\r\n\r\n".encode(),
        )
        self.assertIn(b"HTTP/1.1 411", raw_nocl)

        # Oversized general POST (>65536) -> 413 BODY_TOO_LARGE
        st_big, _, _ = self.client.request("POST", "/api/v1/sessions", raw_body=b'{"x":"' + (b"a" * 70000) + b'"}')
        self.assertEqual(st_big, 413)

        # Duplicate JSON member -> 400 DUPLICATE_FIELD
        st_dup, _, d_dup = self.client.request(
            "POST",
            "/api/v1/sessions",
            raw_body=b'{"request_id":"' + generate_id().encode() + b'","purpose":"arena","purpose":"demo","requested_mode":"portable"}',
        )
        self.assertEqual(st_dup, 400)
        self.assertEqual(json.loads(d_dup)["error"]["code"], "DUPLICATE_FIELD")

        # Non-finite JSON value -> 400
        st_nan, _, _ = self.client.request("POST", "/api/v1/sessions", raw_body=b'{"a":NaN}')
        self.assertEqual(st_nan, 400)

        # Excessive query fields (>16) -> 400
        q_many = "&".join(f"k{i}=1" for i in range(20))
        st_q, _, _ = self.client.request("GET", f"/api/v1/health?{q_many}")
        self.assertEqual(st_q, 400)

    def test_worker_saturation_returns_503_json_with_security_headers(self) -> None:
        # Drain all 32 worker permits explicitly on the real server semaphore to test deterministic 503 rejection!
        acquired = 0
        deadline = time.monotonic() + 1.0
        while acquired < 32 and time.monotonic() < deadline:
            if self.srv.worker_semaphore.acquire(blocking=False):
                acquired += 1
            else:
                time.sleep(0.01)
        self.assertEqual(acquired, 32)
        try:
            raw_503 = send_raw_tcp(
                self.port,
                f"GET /api/v1/health HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\nSec-Fetch-Site: same-origin\r\n\r\n".encode(),
            )
            self.assertIn(b"HTTP/1.1 503", raw_503)
            self._assert_security_headers_raw(raw_503)
            payload = json.loads(raw_503.split(b"\r\n\r\n", 1)[1].decode())
            self.assertEqual(payload["error"]["code"], "BUSY")
        finally:
            for _ in range(acquired):
                self.srv.worker_semaphore.release()

    def test_keepalive_prebody_error_closes_connection_preventing_smuggling(self) -> None:
        """R2-MKR-01: Unconsumed POST body after pre-body error MUST close connection and never parse as Request #2."""
        smuggled_req2 = (
            f"GET /api/v1/health HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{self.port}\r\n"
            f"Sec-Fetch-Site: same-origin\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")

        bad_requests = [
            # 415 UNSUPPORTED_MEDIA_TYPE
            (
                f"POST /api/v1/doctor HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{self.port}\r\n"
                f"Origin: http://127.0.0.1:{self.port}\r\n"
                f"Sec-Fetch-Site: same-origin\r\n"
                f"Content-Type: text/plain\r\n"
                f"Content-Length: {len(smuggled_req2)}\r\n"
                f"Connection: keep-alive\r\n\r\n"
            ).encode("ascii")
            + smuggled_req2,
            # 403 ORIGIN_REJECTED
            (
                f"POST /api/v1/doctor HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{self.port}\r\n"
                f"Origin: http://evil.invalid\r\n"
                f"Sec-Fetch-Site: same-origin\r\n"
                f"Content-Type: application/json\r\n"
                f"Content-Length: {len(smuggled_req2)}\r\n"
                f"Connection: keep-alive\r\n\r\n"
            ).encode("ascii")
            + smuggled_req2,
        ]
        for wire in bad_requests:
            resp = send_raw_tcp(self.port, wire)
            self.assertEqual(resp.count(b"HTTP/1.1 "), 1, msg=f"Smuggled 2nd HTTP response detected:\n{resp!r}")
            self.assertIn(b"connection: close", resp.lower())

    def test_concurrent_policy_eval_preserves_chain_and_passport_download_sandbox_csp(self) -> None:
        """SEC4-R2-01 & PASS-04: Concurrent session evals keep monotonic ledger; passport download has sandbox CSP."""
        import concurrent.futures
        import pathlib
        from harness.ledger import ledger_path, verify_ledger_file

        st_s, _, body_s = self.client.request(
            "POST",
            "/api/v1/sessions",
            body={"request_id": generate_id(), "requested_mode": "portable", "purpose": "workbench"},
        )
        self.assertEqual(st_s, 200)
        sess = json.loads(body_s)["data"]
        sid = sess["session_id"]
        lid = sess["ledger_id"]
        pdig = sess["policy_digest"]

        def _eval_one(i: int) -> int:
            st_e, _, _ = self.client.request(
                "POST",
                "/api/v1/policy/evaluate",
                body={
                    "request_id": generate_id(),
                    "session_id": sid,
                    "policy_digest": pdig,
                    "mode": "portable",
                    "event": {
                        "event_id": generate_id(),
                        "session_id": sid,
                        "operation": "read",
                        "path": f"workspace/file_{i}.txt",
                        "command": None,
                        "tool": None,
                        "destination": None,
                        "labels": ["workspace"],
                        "provenance": "USER",
                        "depends_on": [],
                    },
                },
            )
            return st_e

        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            statuses = list(pool.map(_eval_one, range(6)))
        self.assertEqual(statuses, [200] * 6)
        lver = verify_ledger_file(ledger_path(pathlib.Path(self._td.name), lid))
        self.assertTrue(lver["verified"], msg=str(lver))
        self.assertEqual(lver["entry_count"], 6)

        # Export passport via bench run + verify download sandbox CSP
        st_b, _, body_b = self.client.request(
            "POST",
            "/api/v1/bench/run",
            body={"request_id": generate_id(), "session_id": sid, "suite": "portable", "repeat": 1, "quick": True},
        )
        self.assertEqual(st_b, 200)
        run_id = json.loads(body_b)["data"]["run_id"]
        st_p, _, body_p = self.client.request(
            "POST",
            "/api/v1/passport",
            body={"request_id": generate_id(), "session_id": sid, "run_id": run_id, "format": "html"},
        )
        self.assertEqual(st_p, 200)
        pid = json.loads(body_p)["data"]["passport_id"]
        st_dl, hdrs_dl, _ = self.client.request("GET", f"/api/v1/passport/{pid}/download")
        self.assertEqual(st_dl, 200)
        self.assertIn("sandbox;", hdrs_dl.get("content-security-policy", ""))
        self.assertIn("script-src 'none'", hdrs_dl.get("content-security-policy", ""))


if __name__ == "__main__":
    unittest.main()
