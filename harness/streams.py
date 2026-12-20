"""POST-SSE framed stream writer with BoundedSemaphore(8), TCP_NODELAY, and 32 KiB frame cap (Section 7.18)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import socket
import threading
import time
from typing import Any, Callable, Dict, Optional

from harness.canonical import canonical_json_bytes, utc_now
from harness.errors import HarnessError
from harness.perimeter import SECURITY_HEADERS
from harness.scrub import scrub_value, verify_serialized_clean


MAX_SSE_CONCURRENT = 8
MAX_SSE_FRAME_BYTES = 32768
MAX_SSE_DURATION_S = 600.0
HEARTBEAT_INTERVAL_S = 5.0

APPROVED_EVENT_NAMES = frozenset(
    {
        "open",
        "progress",
        "hop_started",
        "hop_settled",
        "point",
        "warning",
        "complete",
        "error",
        "cancelled",
    }
)
TERMINAL_EVENTS = frozenset({"complete", "error", "cancelled"})


class SSEStreamWriter:
    """Write validated Section 7.18 SSE frames with active periodic heartbeat and duration watchdog (P1-03, P0-18)."""

    def __init__(
        self,
        handler: Any,
        *,
        request_id: str,
        run_id: str,
        cancel_event: threading.Event,
        heartbeat_interval_s: float = HEARTBEAT_INTERVAL_S,
        max_duration_s: float = MAX_SSE_DURATION_S,
    ) -> None:
        self._handler = handler
        self._request_id = request_id
        self._run_id = run_id
        self._cancel_event = cancel_event
        self._heartbeat_interval_s = max(0.05, float(heartbeat_interval_s))
        self._max_duration_s = max(0.1, float(max_duration_s))
        self._shutdown_event: Optional[threading.Event] = getattr(
            getattr(handler, "server", None), "shutdown_event", None
        )
        self._seq = 0
        self._started = time.monotonic()
        self._last_activity = self._started
        self._headers_sent = False
        self._terminal_sent = False
        self._closed = False
        self._lock = threading.Lock()
        self._stop_watchdog = threading.Event()
        self._watchdog_thread: Optional[threading.Thread] = None

    def _is_shutting_down(self) -> bool:
        return self._shutdown_event is not None and self._shutdown_event.is_set()

    def _watchdog_loop(self) -> None:
        poll_s = min(0.25, self._heartbeat_interval_s / 2.0)
        while not self._stop_watchdog.wait(timeout=poll_s):
            now = time.monotonic()
            with self._lock:
                if self._closed or self._terminal_sent:
                    return
                if self._is_shutting_down():
                    self._closed = True
                    self._cancel_event.set()
                    return
                elapsed = now - self._started
                idle = now - self._last_activity
            if idle >= self._heartbeat_interval_s:
                if not self.heartbeat():
                    return
            if elapsed >= self._max_duration_s:
                self.emit_error_safe(
                    "ENGINE_TIMEOUT",
                    "SSE stream execution deadline exceeded.",
                    state="FAILED",
                    retryable=False,
                )
                self._cancel_event.set()
                self.close()
                return

    def begin(self) -> bool:
        """Enable TCP_NODELAY, send HTTP 200 text/event-stream headers, and launch active heartbeat/deadline watchdog."""
        if self._is_shutting_down():
            self._closed = True
            self._cancel_event.set()
            return False
        try:
            self._handler.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        try:
            self._handler.send_response(200)
            self._handler.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self._handler.send_header("Connection", "close")
            for hk, hv in SECURITY_HEADERS:
                self._handler.send_header(hk, hv)
            self._handler.end_headers()
            self._handler.wfile.flush()
            self._headers_sent = True
            self._started = time.monotonic()
            self._last_activity = self._started
            self._watchdog_thread = threading.Thread(target=self._watchdog_loop, daemon=True)
            self._watchdog_thread.start()
            return True
        except (BrokenPipeError, ConnectionResetError, OSError):
            self._closed = True
            self._cancel_event.set()
            return False

    def emit_error_safe(
        self,
        code: str,
        message: str,
        *,
        state: str = "FAILED",
        retryable: bool = False,
    ) -> bool:
        """Emit a strictly scrubbed SSE error frame with constant safe fallback (P0-18)."""
        payload = {
            "state": state,
            "code": str(code),
            "message": str(message),
            "retryable": bool(retryable),
        }
        try:
            scrubbed = scrub_value(payload)
            verify_serialized_clean(canonical_json_bytes(scrubbed).decode("utf-8"))
        except Exception:
            scrubbed = {
                "state": state,
                "code": str(code),
                "message": "Operation failed; diagnostic detail sanitized.",
                "retryable": bool(retryable),
            }
        return self.emit("error", scrubbed)

    def emit(self, event_name: str, payload: Dict[str, Any]) -> bool:
        """Emit one bounded canonical SSE frame. Returns False if client disconnected."""
        if event_name not in APPROVED_EVENT_NAMES:
            raise HarnessError("INTERNAL_ERROR", f"Unapproved SSE event name: {event_name}")
        with self._lock:
            if self._closed or self._terminal_sent or self._is_shutting_down():
                self._closed = True
                if self._is_shutting_down():
                    self._cancel_event.set()
                return False
            if (time.monotonic() - self._started) > self._max_duration_s and event_name != "error":
                self._cancel_event.set()
                return False
            self._seq += 1
            scrubbed_payload = scrub_value(payload)
            frame_obj = {
                "schema": "mekreflect.stream.v1",
                "request_id": self._request_id,
                "run_id": self._run_id,
                "seq": self._seq,
                "emitted_at": utc_now(),
                "payload": scrubbed_payload,
            }
            data_bytes = canonical_json_bytes(frame_obj)
            verify_serialized_clean(data_bytes.decode("utf-8"))
            raw_frame = (
                f"id: {self._seq}\n"
                f"event: {event_name}\n"
                f"data: ".encode("ascii")
                + data_bytes
                + b"\n\n"
            )
            if len(raw_frame) > MAX_SSE_FRAME_BYTES:
                raise HarnessError("OUTPUT_LIMIT", f"SSE frame exceeds {MAX_SSE_FRAME_BYTES} byte cap.")
            try:
                self._handler.wfile.write(raw_frame)
                self._handler.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, OSError):
                self._closed = True
                self._cancel_event.set()
                return False
            self._last_activity = time.monotonic()
            if event_name in TERMINAL_EVENTS:
                self._terminal_sent = True
                self._stop_watchdog.set()
            return True

    def heartbeat(self) -> bool:
        with self._lock:
            if self._closed or self._terminal_sent or self._is_shutting_down():
                self._closed = True
                if self._is_shutting_down():
                    self._cancel_event.set()
                return False
            try:
                self._handler.wfile.write(b": heartbeat\n\n")
                self._handler.wfile.flush()
                self._last_activity = time.monotonic()
                return True
            except (BrokenPipeError, ConnectionResetError, OSError):
                self._closed = True
                self._cancel_event.set()
                return False

    def close(self) -> None:
        self._stop_watchdog.set()
        with self._lock:
            self._closed = True
        t = self._watchdog_thread
        if t is not None and t.is_alive() and t is not threading.current_thread():
            t.join(timeout=1.0)
