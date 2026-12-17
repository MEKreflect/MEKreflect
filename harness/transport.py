"""Bounded ThreadingHTTPServer transport with worker semaphore(32), SSE semaphore(8), and TLS 1.3 (Section 6.2-6.4)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import socket
import ssl
import threading
from http.server import ThreadingHTTPServer
from typing import Any, Callable, Optional, Tuple

from harness.canonical import canonical_json_bytes
from harness.contracts import generate_id, make_failure_envelope
from harness.errors import HarnessError
from harness.perimeter import SECURITY_HEADERS, SOCKET_TIMEOUT_S
from harness.streams import MAX_SSE_CONCURRENT


MAX_WORKERS = 32
REQUEST_QUEUE_SIZE = 32


def build_raw_503_json_response() -> bytes:
    """Build a complete HTTP/1.1 503 JSON response with all Section 6.8 security headers and Connection: close."""
    err = HarnessError("BUSY", "Server worker capacity limit (32) reached.", retryable=True)
    body = canonical_json_bytes(make_failure_envelope(generate_id(), err)) + b"\n"
    lines = [
        "HTTP/1.1 503 Service Unavailable",
        "Server: MEKreflect-Studio",
        "Content-Type: application/json; charset=utf-8",
        f"Content-Length: {len(body)}",
        "Connection: close",
    ]
    for k, v in SECURITY_HEADERS:
        lines.append(f"{k}: {v}")
    head = ("\r\n".join(lines) + "\r\n\r\n").encode("ascii")
    return head + body


class BoundedStudioHTTPServer(ThreadingHTTPServer):
    """Loopback-only HTTP/HTTPS server enforcing worker and SSE capacity limits."""

    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = REQUEST_QUEUE_SIZE

    def __init__(
        self,
        server_address: Tuple[str, int],
        handler_cls: Any,
        *,
        app_state: Any,
        ssl_context: Optional[ssl.SSLContext] = None,
        max_workers: int = MAX_WORKERS,
        max_sse: int = MAX_SSE_CONCURRENT,
    ) -> None:
        host, _port = server_address
        if host != "127.0.0.1":
            raise HarnessError("SAFETY_REJECTION", "Server MUST bind exclusively to 127.0.0.1.")
        self.app_state = app_state
        self.ssl_context = ssl_context
        self.use_tls = ssl_context is not None
        self.worker_semaphore = threading.BoundedSemaphore(max_workers)
        self.sse_semaphore = threading.BoundedSemaphore(max_sse)
        self.shutdown_event = threading.Event()
        super().__init__(server_address, handler_cls)

    def server_bind(self) -> None:
        # Explicitly NEVER enable SO_REUSEPORT (Section 6.2)
        self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.socket.bind(self.server_address)
        self.server_address = self.socket.getsockname()
        self.server_name = "127.0.0.1"
        self.server_port = self.server_address[1]

    def server_close(self) -> None:
        self.shutdown_event.set()
        try:
            close_fn = getattr(self.app_state, "close", None)
            if callable(close_fn):
                close_fn()
        except Exception:
            pass
        super().server_close()

    def process_request(self, request: socket.socket, client_address: Any) -> None:
        """Acquire BoundedSemaphore(32) nonblocking BEFORE spawning worker thread (Section 6.4)."""
        if not self.worker_semaphore.acquire(blocking=False):
            # Bounded 0.05s write on saturated accept path so slow clients cannot stall accept loop (SEC4-R2-04 & R2-MKR-03).
            try:
                request.settimeout(0.05)
                if not self.use_tls:
                    request.sendall(build_raw_503_json_response())
            except OSError:
                pass
            finally:
                try:
                    self.shutdown_request(request)
                except OSError:
                    pass
            return

        try:
            t = threading.Thread(
                target=self._worker_entry,
                args=(request, client_address),
                daemon=True,
            )
            t.start()
        except Exception:
            self.worker_semaphore.release()
            try:
                self.shutdown_request(request)
            except OSError:
                pass

    def _worker_entry(self, request: socket.socket, client_address: Any) -> None:
        conn: socket.socket = request
        try:
            conn.settimeout(SOCKET_TIMEOUT_S)
            if self.ssl_context is not None:
                try:
                    conn = self.ssl_context.wrap_socket(conn, server_side=True)
                    conn.settimeout(SOCKET_TIMEOUT_S)
                except (ssl.SSLError, OSError):
                    return
            self.finish_request(conn, client_address)
        except Exception:
            self.handle_error(conn, client_address)
        finally:
            try:
                self.shutdown_request(conn)
            except OSError:
                pass
            self.worker_semaphore.release()
