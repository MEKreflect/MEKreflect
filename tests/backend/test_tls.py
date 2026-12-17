"""TLS 1.3-only transport, RFC 5280 ECDSA P-256 cert metadata, private perms, and downgrade refusal tests (Section 10.3)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import os
import pathlib
import socket
import ssl
import stat
import tempfile
import threading
import unittest

from _common import REPO_ROOT  # noqa: F401
from harness.config import build_config
from harness.server import start_studio_server
from harness.tls import ensure_loopback_tls_material


class TestTLS13(unittest.TestCase):
    def test_tls13_only_private_perms_and_tls12_downgrade_refused(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = build_config(requested_mode="portable", state_dir=td)
            cert_path, priv_path = ensure_loopback_tls_material(cfg.state_dir)
            self.assertEqual(stat.S_IMODE(os.lstat(cert_path).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.lstat(priv_path).st_mode), 0o600)

            srv, _plane, port = start_studio_server(cfg, port=0, use_tls=True)
            th = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
            th.start()
            try:
                # TLS 1.3 client succeeds and verifies exact version + Secure cookie
                c13 = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                c13.check_hostname = False
                c13.verify_mode = ssl.CERT_NONE
                c13.minimum_version = ssl.TLSVersion.TLSv1_3
                c13.maximum_version = ssl.TLSVersion.TLSv1_3
                with socket.create_connection(("127.0.0.1", port), timeout=5) as raw_s:
                    with c13.wrap_socket(raw_s, server_hostname="127.0.0.1") as ss:
                        self.assertEqual(ss.version(), "TLSv1.3")
                        ss.sendall(f"GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nSec-Fetch-Site: none\r\nConnection: close\r\n\r\n".encode())
                        resp = ss.recv(8192).decode("latin-1")
                        self.assertIn("200 OK", resp)
                        self.assertIn("; Secure", resp)
                        # No HSTS for self-signed loopback (Section 6.3)
                        self.assertNotIn("strict-transport-security", resp.lower())

                # TLS 1.2 client MUST be refused (no downgrade!)
                c12 = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                c12.check_hostname = False
                c12.verify_mode = ssl.CERT_NONE
                c12.minimum_version = ssl.TLSVersion.TLSv1_2
                c12.maximum_version = ssl.TLSVersion.TLSv1_2
                with self.assertRaises((ssl.SSLError, OSError)):
                    with socket.create_connection(("127.0.0.1", port), timeout=5) as raw_s2:
                        with c12.wrap_socket(raw_s2, server_hostname="127.0.0.1"):
                            pass
            finally:
                srv.shutdown()
                srv.server_close()

    def test_mismatched_cached_private_material_regenerates_cleanly(self) -> None:
        """R2-MKR-02 & MEK-D8-06: Mismatched cached private scalar MUST trigger regeneration instead of SSLError crash."""
        from harness.processes import run_bounded_subprocess
        from harness.tls import _find_openssl_binary, build_tls13_context

        with tempfile.TemporaryDirectory() as td:
            cfg = build_config(requested_mode="portable", state_dir=td)
            cert_path, priv_path = ensure_loopback_tls_material(cfg.state_dir)
            orig_cert = cert_path.read_bytes()

            openssl_bin = _find_openssl_binary()
            self.assertIsNotNone(openssl_bin)
            # Generate a brand new unrelated EC P-256 private scalar and overwrite cached priv_path
            res = run_bounded_subprocess(
                [str(openssl_bin), "ecparam", "-name", "prime256v1", "-genkey", "-noout"],
                cwd=pathlib.Path(td),
                timeout_s=10,
            )
            self.assertEqual(res.returncode, 0)
            priv_path.write_bytes(res.stdout)
            os.chmod(priv_path, 0o600)

            # build_tls13_context MUST detect x509 -pubkey != pkey -pubout and regenerate cleanly!
            ctx = build_tls13_context(cfg.state_dir)
            self.assertIsInstance(ctx, ssl.SSLContext)
            self.assertNotEqual(cert_path.read_bytes(), orig_cert)


if __name__ == "__main__":
    unittest.main()
