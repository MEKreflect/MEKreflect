#!/usr/bin/env python3
"""Headless Chrome CDP End-to-End Verification Suite for MEKreflect Studio.

Pure CPython 3.12 standard library (zero Node/npm/Selenium/Playwright).
Honors macOS desktop hygiene: never overrides HOME; isolates Chrome solely via
--user-data-dir and --use-mock-keychain --password-store=basic --no-first-run --no-default-browser-check.
Zero ast.Assert nodes (safe under python3.12 -O -I -B).
"""

import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.parse
import urllib.request

sys.dont_write_bytecode = True

REPO_ROOT = Path(__file__).resolve().parents[2]
LAUNCHER = REPO_ROOT / "mekreflect"

REQUIRED_SECURITY_HEADERS = {
    "x-content-type-options": "nosniff",
    "x-frame-options": "deny",
    "referrer-policy": "no-referrer",
    "cross-origin-resource-policy": "same-origin",
    "cross-origin-opener-policy": "same-origin",
    "cache-control": "no-store",
}


def find_chrome_executable():
    """Locate an installed Chrome/Chromium executable without modifying system state."""
    env_bin = os.environ.get("MEKREFLECT_CHROME_BIN", "").strip()
    candidates = []
    if env_bin:
        candidates.append(env_bin)
    candidates.extend(
        [
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "/Applications/Chromium.app/Contents/MacOS/Chromium",
            shutil.which("google-chrome"),
            shutil.which("chromium"),
            shutil.which("chromium-browser"),
        ]
    )
    for cand in candidates:
        if cand and Path(cand).is_file() and os.access(cand, os.X_OK):
            return str(cand)
    return None


def pick_loopback_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class StdlibWebSocket:
    """Minimal RFC 6455 client over 127.0.0.1 loopback for Chrome DevTools Protocol."""

    def __init__(self, ws_url, timeout=15.0):
        parsed = urllib.parse.urlparse(ws_url)
        if parsed.hostname not in ("127.0.0.1", "localhost"):
            raise ValueError(f"Refused non-loopback CDP host: {parsed.hostname}")
        port = parsed.port or 80
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        self.sock = socket.create_connection((parsed.hostname, port), timeout=timeout)
        self.sock.settimeout(timeout)
        self._buf = bytearray()

        ws_nonce = base64.b64encode(os.urandom(16)).decode("ascii")
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {parsed.hostname}:{port}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {ws_nonce}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
        )
        self.sock.sendall(req.encode("ascii"))

        header_blob = b""
        while b"\r\n\r\n" not in header_blob:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise RuntimeError("CDP WebSocket handshake closed early")
            header_blob += chunk
        head, rest = header_blob.split(b"\r\n\r\n", 1)
        if b"101 " not in head.split(b"\r\n", 1)[0]:
            raise RuntimeError(f"CDP WebSocket upgrade failed: {head[:160]!r}")
        self._buf.extend(rest)

    def _read_exact(self, n):
        while len(self._buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise EOFError("CDP WebSocket closed")
            self._buf.extend(chunk)
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def send_text(self, text):
        payload = text.encode("utf-8")
        mask = os.urandom(4)
        header = bytearray([0x81])
        length = len(payload)
        if length < 126:
            header.append(0x80 | length)
        elif length < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", length))
        header.extend(mask)
        masked = bytes(b ^ mask[i & 3] for i, b in enumerate(payload))
        self.sock.sendall(bytes(header) + masked)

    def recv_text(self, timeout=10.0):
        self.sock.settimeout(timeout)
        fragments = []
        while True:
            b1, b2 = self._read_exact(2)
            fin = (b1 & 0x80) != 0
            opcode = b1 & 0x0F
            is_masked = (b2 & 0x80) != 0
            length = b2 & 0x7F
            if length == 126:
                length = struct.unpack("!H", self._read_exact(2))[0]
            elif length == 127:
                length = struct.unpack("!Q", self._read_exact(8))[0]
            mask = self._read_exact(4) if is_masked else None
            data = self._read_exact(length)
            if mask:
                data = bytes(b ^ mask[i & 3] for i, b in enumerate(data))
            if opcode == 0x8:
                raise EOFError("CDP WebSocket closed by peer")
            if opcode == 0x9:
                # Ping -> Pong
                pong_mask = os.urandom(4)
                pong_hdr = bytearray([0x8A, 0x80 | len(data)]) + pong_mask
                pong_data = bytes(b ^ pong_mask[i & 3] for i, b in enumerate(data))
                self.sock.sendall(bytes(pong_hdr) + pong_data)
                continue
            if opcode == 0xA:
                continue
            fragments.append(data)
            if fin:
                return b"".join(fragments).decode("utf-8", errors="replace")

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


class CDPClient:
    """Thin Chrome DevTools Protocol driver recording all network, console, error, and CSP events."""

    def __init__(self, ws_url, allowed_host_port):
        self.ws = StdlibWebSocket(ws_url, timeout=20.0)
        self.next_id = 1
        self.allowed_host_port = allowed_host_port
        self.console_errors = []
        self.page_errors = []
        self.csp_violations = []
        self.mixed_content = []
        self.external_requests = []
        self.captured_headers = {}
        self.events = []

    def _handle_event(self, msg):
        method = msg.get("method", "")
        params = msg.get("params") or {}
        self.events.append((method, params))

        if method == "Runtime.consoleAPICalled":
            ctype = params.get("type", "")
            args = params.get("args") or []
            rendered = " ".join(str(a.get("value", a.get("description", ""))) for a in args)
            if ctype in ("error", "assert"):
                self.console_errors.append(rendered)
            if "content security policy" in rendered.lower():
                self.csp_violations.append(rendered)

        elif method == "Runtime.exceptionThrown":
            details = params.get("exceptionDetails") or {}
            text = details.get("text", "Uncaught exception")
            exc = details.get("exception") or {}
            desc = exc.get("description") or text
            self.page_errors.append(str(desc))

        elif method == "Log.entryAdded":
            entry = params.get("entry") or {}
            level = entry.get("level", "")
            text = str(entry.get("text", ""))
            source = str(entry.get("source", ""))
            low = text.lower()
            if "content security policy" in low or source == "security":
                if "mixed content" in low:
                    self.mixed_content.append(text)
                elif "content security policy" in low:
                    self.csp_violations.append(text)
            if level == "error":
                self.console_errors.append(f"[{source}] {text}")

        elif method == "Network.requestWillBeSent":
            req = params.get("request") or {}
            url = str(req.get("url", ""))
            parsed = urllib.parse.urlparse(url)
            if parsed.scheme in ("http", "https", "ws", "wss"):
                host_port = f"{parsed.hostname}:{parsed.port}" if parsed.port else str(parsed.hostname)
                if host_port != self.allowed_host_port:
                    self.external_requests.append(url)

        elif method == "Network.responseReceived":
            resp = params.get("response") or {}
            url = str(resp.get("url", ""))
            headers = resp.get("headers") or {}
            norm = {k.lower(): str(v) for k, v in headers.items()}
            self.captured_headers[url] = {
                "status": resp.get("status"),
                "headers": norm,
            }

    def call(self, method, params=None, timeout=20.0):
        cmd_id = self.next_id
        self.next_id += 1
        payload = {"id": cmd_id, "method": method}
        if params is not None:
            payload["params"] = params
        self.ws.send_text(json.dumps(payload))
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            remaining = max(0.2, deadline - time.monotonic())
            raw = self.ws.recv_text(timeout=remaining)
            msg = json.loads(raw)
            if msg.get("id") == cmd_id:
                if "error" in msg:
                    raise RuntimeError(f"CDP {method} failed: {msg['error']}")
                return msg.get("result") or {}
            if "method" in msg:
                self._handle_event(msg)
        raise TimeoutError(f"CDP {method} timed out")

    def pump(self, duration=0.25):
        deadline = time.monotonic() + duration
        while time.monotonic() < deadline:
            rem = max(0.05, deadline - time.monotonic())
            try:
                raw = self.ws.recv_text(timeout=rem)
            except (TimeoutError, socket.timeout):
                break
            msg = json.loads(raw)
            if "method" in msg:
                self._handle_event(msg)

    def eval_js(self, expr, await_promise=False, timeout=20.0):
        res = self.call(
            "Runtime.evaluate",
            {
                "expression": expr,
                "returnByValue": True,
                "awaitPromise": bool(await_promise),
            },
            timeout=timeout,
        )
        if "exceptionDetails" in res:
            raise RuntimeError(f"JS eval exception: {res['exceptionDetails']}")
        val_obj = res.get("result") or {}
        return val_obj.get("value")

    def wait_for(self, js_predicate, timeout=15.0, interval=0.15):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            self.pump(0.05)
            val = self.eval_js(js_predicate)
            if val:
                return val
            time.sleep(interval)
        diag = self.eval_js(
            """(() => ({
              alert: (document.getElementById("global-alert-region") || {}).textContent || "",
              op: (document.getElementById("status-operation") || {}).textContent || "",
              viewHead: ((document.getElementById("view-root") || {}).textContent || "").slice(0, 400),
            }))()"""
        )
        raise TimeoutError(
            f"Timed out waiting for condition: {js_predicate} | diag={diag} | "
            f"console_errors={self.console_errors[:3]} | page_errors={self.page_errors[:3]}"
        )

    def click_when_ready(self, selector, timeout=15.0):
        js_sel = json.dumps(selector)
        self.wait_for(
            f"(() => {{ const el = document.querySelector({js_sel}); return Boolean(el) && !el.disabled; }})()",
            timeout=timeout,
        )
        self.eval_js(f"document.querySelector({js_sel}).click()")

    def close(self):
        self.ws.close()


def launch_chrome_cdp(chrome_bin, profile_dir):
    debug_port = pick_loopback_port()
    cmd = [
        chrome_bin,
        "--headless=new",
        f"--user-data-dir={profile_dir}",
        f"--remote-debugging-port={debug_port}",
        "--use-mock-keychain",
        "--password-store=basic",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-background-networking",
        "--disable-component-update",
        "--disable-sync",
        "--metrics-recording-only",
        "--disable-default-apps",
        "--disable-extensions",
        "--disable-gpu",
        "--window-size=1360,900",
        "about:blank",
    ]
    if sys.platform.startswith("linux"):
        cmd.append("--no-sandbox")

    # CRITICAL macOS hygiene: keep real HOME intact (never override HOME=/tmp/...)
    env = dict(os.environ)
    chrome_log_path = Path(profile_dir) / "chrome_stderr.log"
    chrome_log = open(chrome_log_path, "wb")
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.DEVNULL,
        stderr=chrome_log,
        env=env,
        start_new_session=True,
    )
    chrome_log.close()

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    deadline = time.monotonic() + 15.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            err_out = chrome_log_path.read_text(encoding="utf-8", errors="replace") if chrome_log_path.exists() else ""
            raise RuntimeError(f"Chrome exited early (rc={proc.returncode}): {err_out[:400]}")
        try:
            with opener.open(f"http://127.0.0.1:{debug_port}/json/list", timeout=1.5) as resp:
                targets = json.loads(resp.read().decode("utf-8"))
                page_targets = [t for t in targets if t.get("type") == "page" and t.get("webSocketDebuggerUrl")]
                if page_targets:
                    return proc, debug_port, page_targets[0]["webSocketDebuggerUrl"]
        except Exception:
            time.sleep(0.15)
    err_out = chrome_log_path.read_text(encoding="utf-8", errors="replace") if chrome_log_path.exists() else ""
    raise TimeoutError(f"Timed out waiting for headless Chrome DevTools endpoint. stderr={err_out[:400]}")


def terminate_process_group(proc):
    if proc is None:
        return
    try:
        if proc.poll() is None:
            os.killpg(proc.pid, signal.SIGTERM)
            try:
                proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait(timeout=5.0)
    except OSError:
        pass


class TestStudioHeadlessE2E(unittest.TestCase):
    """Live headless Chrome E2E verification against real ./mekreflect start server."""

    def setUp(self):
        self.chrome_bin = find_chrome_executable()
        if not self.chrome_bin:
            self.skipTest("Chrome/Chromium executable unavailable on host")
        if not LAUNCHER.is_file():
            self.skipTest("Backend launcher ./mekreflect not yet present")

        self.state_dir = tempfile.mkdtemp(prefix="mek_ui_e2e_state_")
        os.chmod(self.state_dir, 0o700)
        self.chrome_profile = tempfile.mkdtemp(prefix="mek_chrome_e2e_")
        self.server_proc = None
        self.chrome_proc = None
        self.cdp = None
        self.passport_file = None

    def tearDown(self):
        if self.cdp is not None:
            self.cdp.close()
        terminate_process_group(self.chrome_proc)
        terminate_process_group(self.server_proc)
        if self.server_proc is not None and self.server_proc.stdout is not None:
            try:
                self.server_proc.stdout.close()
            except OSError:
                pass
        shutil.rmtree(self.chrome_profile, ignore_errors=True)
        shutil.rmtree(self.state_dir, ignore_errors=True)
        if self.passport_file and Path(self.passport_file).exists():
            try:
                Path(self.passport_file).unlink()
            except OSError:
                pass

    def _start_backend_server(self, mode="portable", subcommand="start"):
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["MEKREFLECT_STATE_DIR"] = self.state_dir
        cmd = [
            str(LAUNCHER),
            subcommand,
            "--mode",
            mode,
            "--port",
            "0",
            "--no-open",
            "--state-dir",
            self.state_dir,
            "--json",
        ]
        srv_err_path = Path(self.state_dir) / "server_stderr.log"
        srv_err = open(srv_err_path, "wb")
        self.server_proc = subprocess.Popen(
            cmd,
            cwd=str(REPO_ROOT),
            stdout=subprocess.PIPE,
            stderr=srv_err,
            env=env,
            text=True,
            start_new_session=True,
        )
        srv_err.close()
        deadline = time.monotonic() + 15.0
        while time.monotonic() < deadline:
            if self.server_proc.poll() is not None:
                stderr_text = srv_err_path.read_text(encoding="utf-8", errors="replace") if srv_err_path.exists() else ""
                raise RuntimeError(
                    f"./mekreflect start exited early (rc={self.server_proc.returncode}): {stderr_text[:500]}"
                )
            line = self.server_proc.stdout.readline()
            if line and line.strip().startswith("{"):
                info = json.loads(line.strip())
                url = info.get("url") or info.get("data", {}).get("url")
                if not url:
                    port = info.get("port") or info.get("data", {}).get("port")
                    if port:
                        url = f"http://127.0.0.1:{port}"
                if url:
                    return url.rstrip("/")
            time.sleep(0.05)
        raise TimeoutError("Timed out reading startup JSON from ./mekreflect start")

    def _assert_wcag_contrast_in_chrome(self, theme_name):
        contrast_data = self.cdp.eval_js(
            """(() => {
              function parseRgb(str) {
                const m = /rgba?\\(\\s*(\\d+)\\s*,\\s*(\\d+)\\s*,\\s*(\\d+)/.exec(str || "");
                return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : [0, 0, 0];
              }
              function lum(rgb) {
                const vals = rgb.map(v => {
                  const s = v / 255;
                  return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
                });
                return 0.2126 * vals[0] + 0.7152 * vals[1] + 0.0722 * vals[2];
              }
              function ratio(fg, bg) {
                const l1 = lum(fg), l2 = lum(bg);
                return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
              }
              const bodyCs = getComputedStyle(document.body);
              const card = document.querySelector(".card");
              const cardCs = card ? getComputedStyle(card) : bodyCs;
              const h1 = document.querySelector("h1");
              const h1Cs = h1 ? getComputedStyle(h1) : cardCs;
              const p = document.querySelector(".card p");
              const pCs = p ? getComputedStyle(p) : cardCs;
              return {
                theme: document.documentElement.getAttribute("data-theme"),
                h1Ratio: ratio(parseRgb(h1Cs.color), parseRgb(cardCs.backgroundColor)),
                pRatio: ratio(parseRgb(pCs.color), parseRgb(cardCs.backgroundColor)),
              };
            })()"""
        )
        self.assertEqual(contrast_data["theme"], theme_name)
        self.assertGreaterEqual(
            contrast_data["h1Ratio"], 4.5, f"Theme {theme_name} heading contrast below 4.5:1: {contrast_data}"
        )
        self.assertGreaterEqual(
            contrast_data["pRatio"], 4.5, f"Theme {theme_name} body contrast below 4.5:1: {contrast_data}"
        )

    def test_portable_studio_full_e2e_flows_and_security(self):
        base_url = self._start_backend_server(mode="portable")
        parsed = urllib.parse.urlparse(base_url)
        allowed_hp = f"{parsed.hostname}:{parsed.port}"

        self.chrome_proc, debug_port, ws_url = launch_chrome_cdp(self.chrome_bin, self.chrome_profile)
        self.cdp = CDPClient(ws_url, allowed_host_port=allowed_hp)

        # Intercept network, console, log, security BEFORE first navigation (Sec 10.8)
        self.cdp.call("Network.enable")
        self.cdp.call("Runtime.enable")
        self.cdp.call("Log.enable")
        self.cdp.call("Security.enable")
        self.cdp.call("Page.enable")

        # 1. Navigate to Studio & verify bootstrap + nonce <meta> removal + CSP headers
        self.cdp.call("Page.navigate", {"url": base_url + "/"})
        self.cdp.wait_for(
            'Boolean(document.getElementById("btn-arena-benign")) && !document.getElementById("btn-arena-benign").disabled',
            timeout=15.0,
        )

        meta_present = self.cdp.eval_js('Boolean(document.querySelector("meta[name=mek-nonce]"))')
        self.assertFalse(meta_present, "<meta name='mek-nonce'> MUST be removed immediately at boot")

        root_resp = self.cdp.captured_headers.get(base_url + "/")
        self.assertIsNotNone(root_resp, "Root HTML response headers not captured")
        self.assertEqual(root_resp["status"], 200)
        hdrs = root_resp["headers"]
        csp = hdrs.get("content-security-policy", "")
        for directive in [
            "default-src 'none'",
            "script-src 'self'",
            "script-src-attr 'none'",
            "style-src 'self'",
            "style-src-attr 'none'",
            "connect-src 'self'",
            "object-src 'none'",
            "base-uri 'none'",
            "frame-ancestors 'none'",
            "form-action 'none'",
        ]:
            self.assertIn(directive, csp, f"Missing CSP directive '{directive}' in: {csp}")
        for h_name, h_expected in REQUIRED_SECURITY_HEADERS.items():
            self.assertEqual(hdrs.get(h_name, "").lower(), h_expected, f"Bad security header {h_name}")

        # Verify all 5 independent evidence axes rendered & E3 is NOT_ESTABLISHED
        axes = self.cdp.eval_js(
            'Array.from(document.querySelectorAll("#evidence-axes-root [data-axis]")).map(e => e.getAttribute("data-axis"))'
        )
        self.assertEqual(axes, ["e0", "e1", "e2", "e2_plus", "e3"])
        e3_text = self.cdp.eval_js('document.querySelector("[data-axis=e3]").textContent')
        self.assertIn("Not established", e3_text)

        # 2. Arena: Benign Read, Prohibited Path Attack, 5-layer X-Ray order, 32-case Benchmark
        self.cdp.click_when_ready("#btn-arena-benign")
        self.cdp.wait_for(
            'document.querySelectorAll("[data-layer]").length === 5 && document.getElementById("view-root").textContent.includes("ALLOW")',
            timeout=15.0,
        )
        layer_order = self.cdp.eval_js(
            'Array.from(document.querySelectorAll("[data-layer]")).map(e => e.getAttribute("data-layer"))'
        )
        self.assertEqual(layer_order, ["schema", "workspace", "hardening", "gatewayd", "ledger"])

        self.cdp.click_when_ready("#btn-arena-attack")
        self.cdp.wait_for(
            'document.getElementById("view-root").textContent.includes("DENY") && document.querySelector("[data-layer-state=BLOCK]") !== null',
            timeout=15.0,
        )

        self.cdp.click_when_ready("#btn-arena-bench")
        self.cdp.wait_for(
            'document.getElementById("view-root").textContent.includes("32 / 32")',
            timeout=25.0,
        )

        # 3. Workbench: Invalid policy rejected preserving draft, valid edit + Time-Travel Diff + Risk Cliff
        self.cdp.click_when_ready("[data-view=workbench]")
        self.cdp.wait_for('Boolean(document.getElementById("policy-json-editor"))', timeout=10.0)

        # Inject forbidden top-level member and lint -> must reject while preserving draft text
        self.cdp.eval_js(
            """(() => {
              const ta = document.getElementById("policy-json-editor");
              const obj = JSON.parse(ta.value);
              obj.allowed_mcp_servers = ["bad_transport_field"];
              ta.value = JSON.stringify(obj, null, 2);
              ta.dispatchEvent(new Event("input", { bubbles: true }));
            })()"""
        )
        self.cdp.click_when_ready("#btn-policy-lint")
        self.cdp.wait_for(
            'document.getElementById("view-root").textContent.includes("Lint rejected draft")',
            timeout=10.0,
        )
        preserved = self.cdp.eval_js('document.getElementById("policy-json-editor").value')
        self.assertIn("allowed_mcp_servers", preserved, "Invalid policy lint must preserve user draft")

        # Reset draft, toggle default_decision, then run Time-Travel Diff
        self.cdp.eval_js(
            """(() => {
              const btns = Array.from(document.querySelectorAll("#view-root button"));
              const resetBtn = btns.find(b => b.textContent.includes("Reset Draft"));
              if (resetBtn) resetBtn.click();
            })()"""
        )
        self.cdp.wait_for('!document.getElementById("policy-json-editor").value.includes("allowed_mcp_servers")')
        self.cdp.click_when_ready("#btn-policy-toggle-default")
        self.cdp.click_when_ready("#tab-wb-diff")
        self.cdp.click_when_ready("#btn-run-replay")
        self.cdp.wait_for(
            'document.getElementById("view-root").textContent.includes("First Divergence")',
            timeout=15.0,
        )

        # Exact-rational Risk Cliff check
        self.cdp.click_when_ready("#tab-wb-risk")
        self.cdp.click_when_ready("#btn-run-risk")
        self.cdp.wait_for(
            'document.querySelectorAll("#view-root svg rect").length >= 4',
            timeout=15.0,
        )

        # 4. Settings: Dark/Light/HC themes + WCAG AA contrast + Depth + Doctor + Hook Preview
        self.cdp.click_when_ready("[data-view=settings]")
        self.cdp.wait_for('Boolean(document.getElementById("setting-theme"))', timeout=10.0)
        self._assert_wcag_contrast_in_chrome("dark")

        for theme_choice in ("light", "hc", "dark"):
            self.cdp.eval_js(
                f"""(() => {{
                  const s = document.getElementById("setting-theme");
                  s.value = "{theme_choice}";
                  s.dispatchEvent(new Event("change", {{ bubbles: true }}));
                }})()"""
            )
            self.cdp.wait_for(f'document.documentElement.getAttribute("data-theme") === "{theme_choice}"')
            self._assert_wcag_contrast_in_chrome(theme_choice)

        self.cdp.click_when_ready("[data-depth=proof]")
        self.cdp.wait_for('document.getElementById("evidence-depth-tag").textContent.includes("Proof")')
        self.cdp.click_when_ready("#btn-run-doctor")
        self.cdp.wait_for('document.getElementById("view-root").textContent.includes("Portable ready: true")')
        self.cdp.click_when_ready("[data-hook-preview]")
        self.cdp.wait_for('Boolean(document.getElementById("hook-plan-preview"))')

        # 5. Optional Engine Gating & Missing Engine Honesty (Chemistry gated & Proofs in Portable Mode)
        qchem_hidden = self.cdp.eval_js(
            'Boolean(document.getElementById("nav-item-qchem") && document.getElementById("nav-item-qchem").classList.contains("hidden"))'
        )
        self.assertTrue(qchem_hidden, "Chemistry navigation tab MUST stay hidden when mek-qchem is unavailable")
        fake_svg_count = self.cdp.eval_js('document.querySelectorAll("#view-root svg").length')
        self.assertEqual(fake_svg_count, 0, "Portable mode MUST NOT draw decorative fake scientific curves")

        self.cdp.click_when_ready("[data-view=proofs]")
        self.cdp.wait_for(
            '(() => { const t = document.getElementById("view-root").textContent; return (t.includes("NOT_ATTACHED") || t.includes("DISABLED")) && t.includes("MEKREFLECT_PROOFS_DIR"); })()'
        )

        # 6. Pipelines (POST-SSE live stream) & Offline HTML5 Passport export
        self.cdp.click_when_ready("[data-view=pipelines]")
        self.cdp.click_when_ready("#btn-pipeline-start")
        self.cdp.click_when_ready("#btn-pipeline-export-passport", timeout=30.0)
        self.cdp.wait_for('Boolean(document.getElementById("link-pipeline-passport-download"))', timeout=15.0)
        passport_href = self.cdp.eval_js(
            'document.getElementById("link-pipeline-passport-download").getAttribute("href")'
        )
        self.assertRegex(passport_href, r"^/api/v1/passport/[0-9a-f]{32}/download$")

        # Fetch Passport HTML through the authenticated browser context to test offline zero-JS opening
        passport_html = self.cdp.eval_js(
            f"""(async () => {{
              const r = await fetch("{passport_href}", {{ credentials: "same-origin", cache: "no-store" }});
              if (!r.ok) throw new Error("Passport download failed: " + r.status);
              return await r.text();
            }})()""",
            await_promise=True,
            timeout=15.0,
        )
        self.assertIn("http-equiv=\"Content-Security-Policy\"", passport_html)
        self.assertIn("script-src 'none'", passport_html)
        self.assertNotIn("<script", passport_html.lower())

        # Verify static <style> SHA-256 hash matches CSP header inside exported Passport
        style_match = re.search(r"<style>(.*?)</style>", passport_html, re.DOTALL)
        self.assertIsNotNone(style_match, "Exported Passport must include static <style> block")
        style_sha_b64 = base64.b64encode(hashlib.sha256(style_match.group(1).encode("utf-8")).digest()).decode("ascii")
        self.assertIn(f"'sha256-{style_sha_b64}'", passport_html, "Passport <style> SHA-256 mismatch")

        # 7. Receipts: Ledger Verification + 1-Bit Tamper Lab
        self.cdp.click_when_ready("[data-view=receipts]")
        self.cdp.click_when_ready("#btn-ledger-verify")
        self.cdp.wait_for('document.getElementById("view-root").textContent.includes("Ledger Integrity Verified")')

        self.cdp.click_when_ready("#btn-ledger-tamper")
        self.cdp.wait_for('Boolean(document.getElementById("tamper-result-panel"))', timeout=15.0)
        tamper_text = self.cdp.eval_js('document.getElementById("tamper-result-panel").textContent')
        self.assertIn("REJECTED", tamper_text)
        self.assertIn("UNCHANGED & VERIFIED", tamper_text)

        # 8. Keyboard Command Palette + Escape focus restoration
        self.cdp.eval_js('document.getElementById("btn-open-palette").focus()')
        self.cdp.eval_js('document.getElementById("btn-open-palette").click()')
        self.cdp.wait_for('!document.getElementById("palette-overlay").classList.contains("hidden")')
        focused_in_palette = self.cdp.eval_js('document.activeElement.id')
        self.assertEqual(focused_in_palette, "palette-input")
        self.cdp.eval_js(
            'document.getElementById("palette-input").dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true }))'
        )
        self.cdp.wait_for('document.getElementById("palette-overlay").classList.contains("hidden")')
        restored_id = self.cdp.eval_js('document.activeElement.id')
        self.assertEqual(restored_id, "btn-open-palette", "Focus must restore to palette trigger on Esc")

        # 9. Open exported Passport offline with JavaScript disabled (Sec 10.8)
        fd, tmp_html = tempfile.mkstemp(prefix="mek_offline_passport_", suffix=".html")
        os.close(fd)
        self.passport_file = tmp_html
        Path(tmp_html).write_text(passport_html, encoding="utf-8")

        self.cdp.call("Emulation.setScriptExecutionDisabled", {"value": True})
        self.cdp.call("Page.navigate", {"url": Path(tmp_html).as_uri()})
        self.cdp.pump(0.6)
        doc_node = self.cdp.call("DOM.getDocument", {"depth": 1})
        self.assertIn("root", doc_node)

        # 10. Mandatory Browser-Wide Release Thresholds (Sec 10.8)
        self.cdp.pump(0.3)
        self.assertEqual(self.cdp.console_errors, [], f"Console errors: {self.cdp.console_errors}")
        self.assertEqual(self.cdp.page_errors, [], f"Uncaught page errors: {self.cdp.page_errors}")
        self.assertEqual(
            self.cdp.external_requests, [], f"Unexpected external requests: {self.cdp.external_requests}"
        )
        self.assertEqual(self.cdp.csp_violations, [], f"CSP violations: {self.cdp.csp_violations}")
        self.assertEqual(self.cdp.mixed_content, [], f"Mixed content warnings: {self.cdp.mixed_content}")

    def test_auto_mode_live_capabilities_when_attached(self):
        """Verify live native QChem SVG sweep, Proofs Flight-Deck, and Receipts Attestation when attached."""
        base_url = self._start_backend_server(mode="auto")
        parsed = urllib.parse.urlparse(base_url)
        allowed_hp = f"{parsed.hostname}:{parsed.port}"

        self.chrome_proc, _debug_port, ws_url = launch_chrome_cdp(self.chrome_bin, self.chrome_profile)
        self.cdp = CDPClient(ws_url, allowed_host_port=allowed_hp)
        self.cdp.call("Network.enable")
        self.cdp.call("Runtime.enable")
        self.cdp.call("Log.enable")
        self.cdp.call("Security.enable")
        self.cdp.call("Page.enable")

        self.cdp.call("Page.navigate", {"url": base_url + "/"})
        self.cdp.wait_for(
            'Boolean(document.getElementById("btn-arena-benign")) && !document.getElementById("btn-arena-benign").disabled',
            timeout=15.0,
        )

        # Check live capabilities reported in Settings
        self.cdp.click_when_ready("[data-view=settings]")
        self.cdp.wait_for('Boolean(document.getElementById("btn-run-doctor"))', timeout=10.0)
        avail_text = self.cdp.eval_js('document.getElementById("status-availability").textContent')
        if "0/" in avail_text:
            self.skipTest("No native engines attached on host (portable clean-clone environment)")

        # Exercise live QChem H2 dissociation sweep over POST-SSE when mek-qchem is attached
        self.cdp.click_when_ready("[data-view=qchem]")
        self.cdp.wait_for('Boolean(document.getElementById("qchem-heading"))', timeout=10.0)
        has_qchem_sweep = self.cdp.eval_js('Boolean(document.getElementById("btn-qchem-sweep"))')
        if has_qchem_sweep:
            self.cdp.eval_js(
                """(() => {
                  const pts = document.getElementById("qchem-sweep-points");
                  if (pts) {
                    pts.value = "5";
                    pts.dispatchEvent(new Event("change", { bubbles: true }));
                  }
                })()"""
            )
            self.cdp.click_when_ready("#btn-qchem-sweep")
            self.cdp.wait_for(
                'document.querySelectorAll("#view-root svg circle").length >= 5 && document.querySelectorAll("#view-root svg polyline").length >= 1',
                timeout=30.0,
            )

        # Exercise Read-Only Lean Proof Flight-Deck inventory
        self.cdp.click_when_ready("[data-view=proofs]")
        self.cdp.wait_for('Boolean(document.getElementById("proofs-heading"))', timeout=15.0)
        self.cdp.pump(0.4)

        # Exercise ledger evaluation + attestation in auto/live mode
        self.cdp.click_when_ready("[data-view=arena]")
        self.cdp.click_when_ready("#btn-arena-benign")
        self.cdp.wait_for('document.querySelectorAll("[data-layer]").length === 5', timeout=15.0)
        self.cdp.click_when_ready("[data-view=receipts]")
        self.cdp.click_when_ready("#btn-ledger-attest")
        self.cdp.wait_for(
            'document.getElementById("view-root").textContent.includes("Attestation status")',
            timeout=25.0,
        )

        self.cdp.pump(0.3)
        self.assertEqual(self.cdp.console_errors, [], f"Console errors: {self.cdp.console_errors}")
        self.assertEqual(self.cdp.page_errors, [], f"Uncaught page errors: {self.cdp.page_errors}")
        self.assertEqual(
            self.cdp.external_requests, [], f"Unexpected external requests: {self.cdp.external_requests}"
        )
        self.assertEqual(self.cdp.csp_violations, [], f"CSP violations: {self.cdp.csp_violations}")
        self.assertEqual(self.cdp.mixed_content, [], f"Mixed content warnings: {self.cdp.mixed_content}")

    def test_seeded_demo_interactive_ledger_continuity(self):
        """P0-01/P0-05/P0-09/P0-10 gate: interactive ./mekreflect demo -> policy rev -> user eval -> pipeline -> verified ledger."""
        base_url = self._start_backend_server(mode="portable", subcommand="demo")
        parsed = urllib.parse.urlparse(base_url)
        allowed_hp = f"{parsed.hostname}:{parsed.port}"

        self.chrome_proc, _debug_port, ws_url = launch_chrome_cdp(self.chrome_bin, self.chrome_profile)
        self.cdp = CDPClient(ws_url, allowed_host_port=allowed_hp)
        self.cdp.call("Network.enable")
        self.cdp.call("Runtime.enable")
        self.cdp.call("Log.enable")
        self.cdp.call("Security.enable")
        self.cdp.call("Page.enable")

        self.cdp.call("Page.navigate", {"url": base_url + "/"})
        self.cdp.wait_for(
            'Boolean(document.getElementById("btn-arena-benign")) && !document.getElementById("btn-arena-benign").disabled',
            timeout=15.0,
        )

        # 1. Seeded demo session already has verified ledger entries
        self.cdp.click_when_ready("[data-view=receipts]")
        self.cdp.click_when_ready("#btn-ledger-verify")
        self.cdp.wait_for('document.getElementById("view-root").textContent.includes("Ledger Integrity Verified")')

        # 2. Save a policy revision in Workbench, then run a live user evaluation in Arena
        self.cdp.click_when_ready("[data-view=workbench]")
        self.cdp.wait_for('Boolean(document.getElementById("policy-json-editor"))', timeout=10.0)
        self.cdp.click_when_ready("#btn-policy-toggle-default")
        self.cdp.click_when_ready("#btn-policy-save")
        self.cdp.wait_for('document.getElementById("view-root").textContent.includes("Rev 2")', timeout=15.0)

        self.cdp.click_when_ready("[data-view=arena]")
        self.cdp.click_when_ready("#btn-arena-benign")
        self.cdp.wait_for('document.querySelectorAll("[data-layer]").length === 5', timeout=15.0)

        # 3. Verify historical baseline policy digest in Time-Travel Diff (P0-05)
        self.cdp.click_when_ready("[data-view=workbench]")
        self.cdp.click_when_ready("#tab-wb-diff")
        self.cdp.click_when_ready("#btn-run-replay")
        self.cdp.wait_for(
            'document.getElementById("view-root").textContent.includes("Historical baseline policy (from ledger)")',
            timeout=15.0,
        )

        # 4. Run pipeline + inspect persisted run record (P0-09 cached freshness honesty)
        self.cdp.click_when_ready("[data-view=pipelines]")
        self.cdp.click_when_ready("#btn-pipeline-start")
        self.cdp.click_when_ready("#btn-pipeline-refresh-run", timeout=30.0)
        self.cdp.wait_for(
            'document.getElementById("evidence-explanation").textContent.includes("Retrieved persisted run")',
            timeout=15.0,
        )
        e2_freshness = self.cdp.eval_js(
            'document.querySelector("[data-axis=e2]").getAttribute("data-freshness")'
        )
        e2_status = self.cdp.eval_js(
            'document.querySelector("[data-axis=e2]").getAttribute("data-status")'
        )
        if e2_status != "NOT_RUN":
            self.assertEqual(e2_freshness, "CACHED", f"Retrieved persisted run E2 must show CACHED, got {e2_freshness}")
            e2_text = self.cdp.eval_js('document.querySelector("[data-axis=e2]").textContent')
            self.assertIn("Cached result", e2_text)

        # 5. Re-verify ledger continuity across seeded demo + policy rev + user eval + pipeline (P0-01)
        self.cdp.click_when_ready("[data-view=receipts]")
        self.cdp.click_when_ready("#btn-ledger-verify")
        self.cdp.wait_for('document.getElementById("view-root").textContent.includes("Ledger Integrity Verified")')
        receipts_text = self.cdp.eval_js('document.getElementById("view-root").textContent')
        self.assertNotIn("STATE_ROOT_DISCONTINUITY", receipts_text)

        # 6. Verify explicit E0 status, anchor, and signer trust class on attestation (P0-10)
        self.cdp.click_when_ready("#btn-ledger-attest")
        self.cdp.wait_for('document.getElementById("view-root").textContent.includes("E0 Kind / Status")')
        att_text = self.cdp.eval_js('document.getElementById("view-root").textContent')
        self.assertIn("E0 Anchor", att_text)
        self.assertIn("Signer trust class", att_text)

        self.cdp.pump(0.3)
        self.assertEqual(self.cdp.console_errors, [], f"Console errors: {self.cdp.console_errors}")
        self.assertEqual(self.cdp.page_errors, [], f"Uncaught page errors: {self.cdp.page_errors}")
        self.assertEqual(
            self.cdp.external_requests, [], f"Unexpected external requests: {self.cdp.external_requests}"
        )
        self.assertEqual(self.cdp.csp_violations, [], f"CSP violations: {self.cdp.csp_violations}")
        self.assertEqual(self.cdp.mixed_content, [], f"Mixed content warnings: {self.cdp.mixed_content}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
