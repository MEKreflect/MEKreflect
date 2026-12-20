"""Sole authority for spawning native executables with bounded capture and process-group kill (Section 6.11)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import math
import os
import pathlib
import re
import secrets
import selectors
import signal
import subprocess
import threading
import time
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence

from harness.errors import HarnessError
from harness.filesystem import ensure_private_dir


MAX_ACTIVE_PROCESSES = 8
MAX_CAPTURE_BYTES = 262144  # 256 KiB combined stdout + stderr

_PROCESS_SEMAPHORE = threading.BoundedSemaphore(MAX_ACTIVE_PROCESSES)
_RUN_ID_RE = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")
_ALLOWED_EXTRA_ENV_KEYS = frozenset({"MEKREFLECT_RUN_ID", "MEKREFLECT_MODE", "NO_COLOR", "TERM"})
_GLOBAL_TIMEOUT_CEILING: Optional[float] = None


def set_global_timeout_ceiling(timeout_s: Optional[int]) -> None:
    """Apply an optional CLI --timeout-s ceiling to bounded subprocesses (MEK-D8-07)."""
    global _GLOBAL_TIMEOUT_CEILING
    if timeout_s is None:
        _GLOBAL_TIMEOUT_CEILING = None
        return
    if isinstance(timeout_s, bool) or not isinstance(timeout_s, (int, float)) or not math.isfinite(timeout_s) or not (1 <= timeout_s <= 600):
        raise HarnessError("INVALID_FIELD", "Global timeout ceiling must be finite and within 1..600 seconds.")
    _GLOBAL_TIMEOUT_CEILING = float(timeout_s)

# Default deadlines (Section 6.11)
DEADLINE_DISCOVERY_PROBE = 3
DEADLINE_POLICY_EVAL = 5
DEADLINE_RECEIPT_VERIFY = 10
DEADLINE_QCHEM_SINGLE = 10
DEADLINE_NATIVE_SELFTEST = 30
DEADLINE_TIMING_QUICK = 120
DEADLINE_PROOF_CHECK = 120
DEADLINE_BENCH_PIPELINE = 300


@dataclass(frozen=True)
class ProcessResult:
    returncode: int
    stdout: bytes
    stderr: bytes
    elapsed_ns: int
    timed_out: bool
    output_limit_exceeded: bool


def build_clean_env(
    *,
    lean_profile: bool = False,
    extra_allow: Optional[Dict[str, str]] = None,
) -> Dict[str, str]:
    """Build a stripped subprocess environment starting from an empty mapping (Section 6.11)."""
    home = str(pathlib.Path.home())
    path_parts = []
    if lean_profile:
        path_parts.append(str(pathlib.Path.home() / ".elan" / "bin"))
    path_parts.extend(["/usr/bin", "/bin", "/usr/sbin", "/sbin"])
    env: Dict[str, str] = {
        "HOME": home,
        "PATH": ":".join(path_parts),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    if lean_profile:
        # Prevent macOS ARM64 Lean 4.36 mimalloc hang on leanchecker / lake env invocations.
        env["MIMALLOC_GENERIC_COLLECT"] = "1000000"
    if extra_allow:
        for k, v in extra_allow.items():
            # Strict explicit allowlist (MEK-D8-03): reject PATH/HOME/LANG/LC_ALL/PYTHON*/OPENSSL_*/GIT_*/LD_*/DYLD_*/*_PROXY/etc.
            if not isinstance(k, str) or k not in _ALLOWED_EXTRA_ENV_KEYS:
                raise HarnessError("SAFETY_REJECTION", f"Forbidden subprocess environment variable: {k}")
            env[k] = str(v)
    return env


def _terminate_process_group(proc: subprocess.Popen[bytes]) -> None:
    """Terminate child process group via SIGKILL, reap leader, and wait until all group members exit."""
    own_pgrp = os.getpgrp()
    pgid: Optional[int] = None
    try:
        pgid = os.getpgid(proc.pid)
    except ProcessLookupError:
        pgid = proc.pid
    except OSError:
        pgid = None

    has_isolated_pgid = pgid is not None and pgid > 0 and pgid != own_pgrp
    if has_isolated_pgid:
        try:
            os.killpg(pgid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except OSError:
            try:
                proc.kill()
            except OSError:
                pass
    else:
        try:
            proc.kill()
        except OSError:
            pass

    try:
        proc.wait(timeout=5.0)
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
            proc.wait(timeout=2.0)
        except Exception:
            pass

    # Wait briefly until the kernel finishes tearing down and PID 1 reaps all grandchildren in pgid.
    # On macOS (XNU), os.killpg(pgid, 0) raises EPERM while unreaped zombies still occupy pgid,
    # transitioning to ESRCH (ProcessLookupError) once every member has been fully reaped.
    if has_isolated_pgid and pgid is not None:
        reap_deadline = time.monotonic() + 2.0
        while time.monotonic() < reap_deadline:
            try:
                os.killpg(pgid, 0)
            except ProcessLookupError:
                break
            except PermissionError:
                time.sleep(0.01)
                continue
            except OSError:
                break
            try:
                os.killpg(pgid, signal.SIGKILL)
            except OSError:
                pass
            time.sleep(0.01)


def run_bounded_subprocess(
    argv: Sequence[str],
    *,
    cwd: pathlib.Path,
    timeout_s: float = 10.0,
    stdin_bytes: Optional[bytes] = None,
    lean_profile: bool = False,
    extra_env: Optional[Dict[str, str]] = None,
    max_capture_bytes: int = MAX_CAPTURE_BYTES,
    cancel_event: Optional[threading.Event] = None,
    may_have_external_effect: bool = False,
) -> ProcessResult:
    """Execute one native binary with shell=False, start_new_session=True, close_fds=True, and bounded pipes."""
    if not argv or not all(isinstance(arg, str) for arg in argv):
        raise HarnessError("INVALID_FIELD", "Subprocess argv must be a non-empty list of strings.")
    if (
        isinstance(timeout_s, bool)
        or not isinstance(timeout_s, (int, float))
        or not math.isfinite(timeout_s)
        or timeout_s <= 0
        or timeout_s > 600
    ):
        raise HarnessError("INVALID_FIELD", "Subprocess timeout must be finite and within 1..600 seconds.")
    effective_timeout = float(timeout_s)
    if _GLOBAL_TIMEOUT_CEILING is not None:
        effective_timeout = min(effective_timeout, _GLOBAL_TIMEOUT_CEILING)
    if stdin_bytes is not None and len(stdin_bytes) > 4 * 1024 * 1024:
        raise HarnessError("BODY_TOO_LARGE", "Subprocess stdin_bytes exceeds 4 MiB safety cap.")

    # Build and validate clean environment BEFORE acquiring semaphore so SAFETY_REJECTION cannot leak a permit.
    env = build_clean_env(lean_profile=lean_profile, extra_allow=extra_env)

    if not _PROCESS_SEMAPHORE.acquire(blocking=False):
        raise HarnessError("BUSY", "Active native process capacity limit (8) reached.", retryable=True)

    stdin_arg = subprocess.PIPE if stdin_bytes is not None else subprocess.DEVNULL

    t0 = time.monotonic_ns()
    deadline = time.monotonic() + effective_timeout
    proc: Optional[subprocess.Popen[bytes]] = None
    sel: Optional[selectors.BaseSelector] = None

    try:
        proc = subprocess.Popen(
            list(argv),
            cwd=str(cwd),
            env=env,
            stdin=stdin_arg,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            start_new_session=True,
            close_fds=True,
        )

        stdout_chunks: List[bytes] = []
        stderr_chunks: List[bytes] = []
        total_captured = 0
        output_exceeded = False
        timed_out = False
        cancelled = False

        sel = selectors.DefaultSelector()
        stdin_view = memoryview(stdin_bytes) if stdin_bytes is not None else None
        stdin_offset = 0
        if stdin_view is not None and proc.stdin is not None:
            if len(stdin_view) == 0:
                try:
                    proc.stdin.close()
                except OSError:
                    pass
            else:
                os.set_blocking(proc.stdin.fileno(), False)
                sel.register(proc.stdin, selectors.EVENT_WRITE, "stdin")

        if proc.stdout is not None:
            os.set_blocking(proc.stdout.fileno(), False)
            sel.register(proc.stdout, selectors.EVENT_READ, "stdout")
        if proc.stderr is not None:
            os.set_blocking(proc.stderr.fileno(), False)
            sel.register(proc.stderr, selectors.EVENT_READ, "stderr")

        while sel.get_map():
            if cancel_event is not None and cancel_event.is_set():
                cancelled = True
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                break
            wait_s = min(0.05, remaining)
            events = sel.select(timeout=wait_s)
            for key, _ in events:
                stream = key.fileobj
                tag = key.data
                if tag == "stdin":
                    if stdin_view is not None:
                        try:
                            written = os.write(stream.fileno(), stdin_view[stdin_offset : stdin_offset + 16384])
                            stdin_offset += written
                        except BlockingIOError:
                            continue
                        except (BrokenPipeError, OSError):
                            stdin_offset = len(stdin_view)
                        if stdin_offset >= len(stdin_view):
                            sel.unregister(stream)
                            try:
                                stream.close()
                            except OSError:
                                pass
                    continue
                try:
                    chunk = os.read(stream.fileno(), 8192)
                except BlockingIOError:
                    continue
                except OSError:
                    chunk = b""
                if not chunk:
                    sel.unregister(stream)
                    try:
                        stream.close()
                    except OSError:
                        pass
                    continue
                total_captured += len(chunk)
                if total_captured > max_capture_bytes:
                    output_exceeded = True
                    break
                if tag == "stdout":
                    stdout_chunks.append(chunk)
                else:
                    stderr_chunks.append(chunk)
            if output_exceeded:
                break

        if timed_out or output_exceeded or cancelled:
            _terminate_process_group(proc)
        else:
            rem = max(0.1, deadline - time.monotonic())
            try:
                proc.wait(timeout=rem)
            except subprocess.TimeoutExpired:
                timed_out = True
                _terminate_process_group(proc)

        elapsed_ns = time.monotonic_ns() - t0

        if output_exceeded:
            raise HarnessError(
                "OUTPUT_LIMIT",
                f"Native process exceeded {max_capture_bytes}-byte combined capture limit.",
            )
        if cancelled:
            if may_have_external_effect:
                raise HarnessError(
                    "UNKNOWN_EFFECT",
                    "Process cancelled while an external effect could not be ruled out.",
                    retryable=False,
                )
            raise HarnessError("ENGINE_TIMEOUT", "Native process was cancelled before completion.")
        if timed_out:
            if may_have_external_effect:
                raise HarnessError(
                    "UNKNOWN_EFFECT",
                    "Process timed out with an unresolved external effect.",
                    retryable=False,
                )
            raise HarnessError("ENGINE_TIMEOUT", f"Native process exceeded {timeout_s}s deadline.")

        rc = proc.returncode if proc.returncode is not None else -1
        return ProcessResult(
            returncode=rc,
            stdout=b"".join(stdout_chunks),
            stderr=b"".join(stderr_chunks),
            elapsed_ns=elapsed_ns,
            timed_out=False,
            output_limit_exceeded=False,
        )
    except HarnessError:
        raise
    except FileNotFoundError as exc:
        raise HarnessError("NOT_INSTALLED", "Native executable not found on host.") from exc
    except PermissionError as exc:
        raise HarnessError("SAFETY_REJECTION", "Native executable lacks execute permission.") from exc
    except OSError as exc:
        raise HarnessError("INTERNAL_ERROR", f"Subprocess execution failed: {exc.strerror}") from exc
    finally:
        if sel is not None:
            for key in list(sel.get_map().values()):
                try:
                    sel.unregister(key.fileobj)
                except Exception:
                    pass
                try:
                    key.fileobj.close()
                except Exception:
                    pass
            sel.close()
        if proc is not None:
            for pipe in (proc.stdin, proc.stdout, proc.stderr):
                if pipe is not None:
                    try:
                        pipe.close()
                    except Exception:
                        pass
            if proc.poll() is None:
                _terminate_process_group(proc)
        _PROCESS_SEMAPHORE.release()


def create_run_scratch_dir(state_dir: pathlib.Path, run_id: str) -> pathlib.Path:
    """Create a unique, exclusively created 0700 per-invocation scratch dir under state_dir/scratch (P0-12, MEK-D8-03)."""
    if not isinstance(run_id, str) or not _RUN_ID_RE.match(run_id):
        raise HarnessError("SAFETY_REJECTION", "Unsafe run_id rejected for scratch directory.")
    base = ensure_private_dir(state_dir / "scratch")
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    base_fd = os.open(str(base), dir_flags)
    try:
        for _ in range(16):
            unique_name = f"run_{run_id}_{secrets.token_hex(8)}"
            try:
                os.mkdir(unique_name, 0o700, dir_fd=base_fd)
            except FileExistsError:
                continue
            cand = base / unique_name
            return ensure_private_dir(cand)
        raise HarnessError("INTERNAL_ERROR", "Unable to allocate unique scratch directory.")
    finally:
        os.close(base_fd)
