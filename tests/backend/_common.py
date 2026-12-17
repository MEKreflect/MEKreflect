"""Shared isolated test bootstrap and real loopback HTTP test client (zero ast.Assert)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import http.client
import json
import pathlib
import re
import socket
import threading
from typing import Any, Dict, Optional, Tuple


REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


class LiveLoopbackClient:
    """Real loopback HTTP/1.1 test helper storing session cookie and per-boot nonce."""

    def __init__(self, port: int, *, host_label: str = "127.0.0.1") -> None:
        self.port = port
        self.host = f"{host_label}:{port}"
        self.origin = f"http://{self.host}"
        self.cookie: Optional[str] = None
        self.nonce: Optional[str] = None

    def bootstrap_browser(self) -> Tuple[int, str]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            conn.request("GET", "/", headers={"Host": self.host, "Sec-Fetch-Site": "none"})
            resp = conn.getresponse()
            body = resp.read().decode("utf-8", errors="replace")
            sc = resp.getheader("Set-Cookie")
            if sc:
                self.cookie = sc.split(";", 1)[0]
            m = re.search(r'name="mek-nonce"\s+content="([0-9a-f]{64})"', body)
            if m:
                self.nonce = m.group(1)
            return resp.status, body
        finally:
            conn.close()

    def request(
        self,
        method: str,
        path: str,
        *,
        body: Optional[Dict[str, Any]] = None,
        raw_body: Optional[bytes] = None,
        headers: Optional[Dict[str, str]] = None,
        include_cookie: bool = True,
        include_nonce: bool = True,
    ) -> Tuple[int, Dict[str, str], bytes]:
        hdrs: Dict[str, str] = {
            "Host": self.host,
            "Sec-Fetch-Site": "same-origin",
        }
        if method in ("POST", "PUT", "DELETE"):
            hdrs["Origin"] = self.origin
            if include_nonce and self.nonce:
                hdrs["X-MEK-Nonce"] = self.nonce
        if include_cookie and self.cookie:
            hdrs["Cookie"] = self.cookie

        payload_bytes: Optional[bytes] = None
        if raw_body is not None:
            payload_bytes = raw_body
            if "Content-Type" not in (headers or {}):
                hdrs["Content-Type"] = "application/json; charset=utf-8"
        elif body is not None:
            payload_bytes = json.dumps(body, separators=(",", ":")).encode("utf-8")
            hdrs["Content-Type"] = "application/json; charset=utf-8"

        if headers:
            hdrs.update(headers)

        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            conn.request(method, path, body=payload_bytes, headers=hdrs)
            resp = conn.getresponse()
            data = resp.read()
            resp_hdrs = {k.lower(): v for k, v in resp.getheaders()}
            return resp.status, resp_hdrs, data
        finally:
            conn.close()


def send_raw_tcp(port: int, raw_bytes: bytes, *, timeout_s: float = 3.0) -> bytes:
    """Send raw HTTP bytes over real loopback TCP and capture server response."""
    with socket.create_connection(("127.0.0.1", port), timeout=timeout_s) as sock:
        sock.settimeout(timeout_s)
        sock.sendall(raw_bytes)
        chunks = []
        while True:
            try:
                data = sock.recv(8192)
            except socket.timeout:
                break
            if not data:
                break
            chunks.append(data)
            if b"\r\n\r\n" in b"".join(chunks):
                # Check if connection closed or full Content-Length received
                buf = b"".join(chunks)
                head, rest = buf.split(b"\r\n\r\n", 1)
                m = re.search(rb"(?i)content-length:\s*(\d+)", head)
                if m and len(rest) >= int(m.group(1)):
                    break
        return b"".join(chunks)
