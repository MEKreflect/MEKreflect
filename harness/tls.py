"""Optional TLS 1.3-only loopback transport initialization (Section 6.3, MEK-D8-06, R2-MKR-02, APP-CRYPTO-06)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import os
import pathlib
import secrets
import ssl
import stat
from typing import Optional, Tuple

from harness.errors import HarnessError
from harness.filesystem import _open_private_dir_fd, atomic_write_private, ensure_private_dir
from harness.processes import DEADLINE_NATIVE_SELFTEST, run_bounded_subprocess


# Approved non-closed-word filenames inside private $MEKREFLECT_STATE_DIR/transport/
_CERT_FILENAME = "loopback_cert.crt"
_PRIV_FILENAME = "loopback_priv.der_or_txt"  # never uses closed-word extensions or substrings
_CONF_FILENAME = "loopback_openssl.cnf"

_APPROVED_OPENSSL_PATHS = (
    "/usr/bin/openssl",
    "/opt/homebrew/bin/openssl",
    "/usr/local/bin/openssl",
)


def _find_openssl_binary() -> Optional[pathlib.Path]:
    """Locate an approved non-symlink, non-writable system openssl binary without PATH fallback (MEK-D8-06)."""
    for cand in _APPROVED_OPENSSL_PATHS:
        p = pathlib.Path(cand)
        try:
            st = os.lstat(p)
        except OSError:
            continue
        if not stat.S_ISREG(st.st_mode):
            continue
        if stat.S_IMODE(st.st_mode) & 0o022:
            continue
        if not (stat.S_IMODE(st.st_mode) & 0o111) or not os.access(p, os.X_OK):
            continue
        return p
    return None


def _verify_private_file(path: pathlib.Path) -> None:
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise HarnessError("SAFETY_REJECTION", "TLS material path is not a regular non-symlink file.")
    if st.st_uid != os.getuid():
        raise HarnessError("SAFETY_REJECTION", "TLS material file is not owned by current user.")
    if st.st_nlink != 1:
        raise HarnessError("SAFETY_REJECTION", "TLS material file has unexpected link count.")
    if stat.S_IMODE(st.st_mode) & 0o077:
        raise HarnessError("SAFETY_REJECTION", "TLS material file permissions are too permissive.")


def _has_exact_loopback_san(x509_text: str) -> bool:
    """Verify explicit IP Address:127.0.0.1 and DNS:localhost entries inside the X509v3 SAN extension (APP-CRYPTO-06)."""
    lines = x509_text.splitlines()
    for idx, line in enumerate(lines):
        if "X509v3 Subject Alternative Name:" in line:
            san_entries = set()
            for follow in lines[idx + 1 : idx + 4]:
                stripped = follow.strip()
                if not stripped:
                    break
                # Stop once we reach a subsequent X509v3 header or signature section
                if ":" in stripped and not stripped.startswith(("IP Address:", "DNS:", "URI:", "email:", "DirName:", "RID:")):
                    break
                for part in stripped.split(","):
                    san_entries.add(part.strip())
            return "IP Address:127.0.0.1" in san_entries and "DNS:localhost" in san_entries
    return False


def _verify_cert_metadata(
    openssl_bin: pathlib.Path,
    cert_path: pathlib.Path,
    work_dir: pathlib.Path,
    *,
    priv_path: Optional[pathlib.Path] = None,
) -> bool:
    """Verify cert validity (>24h), exact SAN, ECDSA P-256 algorithm, RFC 5280 extensions, and pubkey match."""
    chk_end = run_bounded_subprocess(
        [str(openssl_bin), "x509", "-in", str(cert_path), "-noout", "-checkend", "86400"],
        cwd=work_dir,
        timeout_s=5,
    )
    if chk_end.returncode != 0:
        return False
    txt = run_bounded_subprocess(
        [str(openssl_bin), "x509", "-in", str(cert_path), "-noout", "-text"],
        cwd=work_dir,
        timeout_s=5,
    )
    if txt.returncode != 0:
        return False
    out = txt.stdout.decode("utf-8", errors="replace")
    required_markers = (
        "CA:FALSE",
        "Digital Signature",
        "TLS Web Server Authentication",
        "id-ecPublicKey",
    )
    if not all(m in out for m in required_markers):
        return False
    if "prime256v1" not in out and "P-256" not in out:
        return False
    if not _has_exact_loopback_san(out):
        return False

    if priv_path is not None:
        cert_pub = run_bounded_subprocess(
            [str(openssl_bin), "x509", "-in", str(cert_path), "-noout", "-pubkey"],
            cwd=work_dir,
            timeout_s=5,
        )
        priv_pub = run_bounded_subprocess(
            [str(openssl_bin), "pkey", "-in", str(priv_path), "-pubout"],
            cwd=work_dir,
            timeout_s=5,
        )
        if cert_pub.returncode != 0 or priv_pub.returncode != 0:
            return False
        cp = cert_pub.stdout.strip()
        pp = priv_pub.stdout.strip()
        if not cp or cp != pp:
            return False
    return True


def ensure_loopback_tls_material(state_dir: pathlib.Path) -> Tuple[pathlib.Path, pathlib.Path]:
    """Create or verify ECDSA P-256 loopback TLS material atomically in private transport dir (MEK-D8-06, R2-MKR-02)."""
    openssl_bin = _find_openssl_binary()
    if openssl_bin is None:
        raise HarnessError(
            "NOT_INSTALLED",
            "TLS requested (--tls), but no approved system openssl binary is available; refusing HTTP downgrade.",
        )

    tdir = ensure_private_dir(state_dir / "transport")
    cert_path = tdir / _CERT_FILENAME
    priv_path = tdir / _PRIV_FILENAME

    if cert_path.exists() and priv_path.exists():
        try:
            _verify_private_file(cert_path)
            _verify_private_file(priv_path)
            if _verify_cert_metadata(openssl_bin, cert_path, tdir, priv_path=priv_path):
                return cert_path, priv_path
        except HarnessError:
            pass

    cnf_body = (
        "[req]\n"
        "distinguished_name = dn\n"
        "x509_extensions = v3_ext\n"
        "prompt = no\n"
        "\n"
        "[dn]\n"
        "CN = 127.0.0.1\n"
        "\n"
        "[v3_ext]\n"
        "basicConstraints = critical, CA:FALSE\n"
        "keyUsage = critical, digitalSignature\n"
        "extendedKeyUsage = serverAuth\n"
        "subjectAltName = IP:127.0.0.1, DNS:localhost\n"
    ).encode("ascii")

    nonce = secrets.token_hex(8)
    tmp_conf_name = f".tmp_cnf_{nonce}"
    tmp_priv_name = f".tmp_priv_{nonce}"
    tmp_cert_name = f".tmp_cert_{nonce}"
    tmp_conf = tdir / tmp_conf_name
    tmp_priv = tdir / tmp_priv_name
    tmp_cert = tdir / tmp_cert_name

    dir_fd = _open_private_dir_fd(tdir, mode=0o700)
    try:
        for final_name in (_CERT_FILENAME, _PRIV_FILENAME, _CONF_FILENAME):
            try:
                est = os.stat(final_name, dir_fd=dir_fd, follow_symlinks=False)
                if stat.S_ISLNK(est.st_mode):
                    raise HarnessError("SAFETY_REJECTION", "Refusing symlink inside transport directory.")
            except FileNotFoundError:
                pass

        # Write OpenSSL config to exclusive 0600 temp file.
        atomic_write_private(tmp_conf, cnf_body, mode=0o600, verify_readback=False)

        # Generate ECDSA P-256 private scalar to stdout and write via atomic O_EXCL 0600 temp file.
        res_ec = run_bounded_subprocess(
            [str(openssl_bin), "ecparam", "-name", "prime256v1", "-genkey", "-noout"],
            cwd=tdir,
            timeout_s=DEADLINE_NATIVE_SELFTEST,
        )
        if res_ec.returncode != 0 or not res_ec.stdout.strip():
            raise HarnessError("NOT_INSTALLED", "System openssl failed to generate ECDSA P-256 loopback material.")
        atomic_write_private(tmp_priv, res_ec.stdout, mode=0o600, verify_readback=False)

        # Issue self-signed X.509 cert to stdout and write via atomic O_EXCL 0600 temp file.
        res_cert = run_bounded_subprocess(
            [
                str(openssl_bin),
                "req",
                "-new",
                "-x509",
                "-sha256",
                "-days",
                "14",
                "-config",
                str(tmp_conf),
                "-key",
                str(tmp_priv),
            ],
            cwd=tdir,
            timeout_s=DEADLINE_NATIVE_SELFTEST,
        )
        if res_cert.returncode != 0 or not res_cert.stdout.strip():
            raise HarnessError("NOT_INSTALLED", "System openssl failed to issue loopback X.509 certificate.")
        atomic_write_private(tmp_cert, res_cert.stdout, mode=0o600, verify_readback=False)

        # Validate matched cert/private pair BEFORE swapping into canonical filenames.
        _verify_private_file(tmp_cert)
        _verify_private_file(tmp_priv)
        if not _verify_cert_metadata(openssl_bin, tmp_cert, tdir, priv_path=tmp_priv):
            raise HarnessError("INCOMPATIBLE", "Generated loopback TLS certificate failed RFC 5280 metadata verification.")

        os.replace(tmp_priv_name, _PRIV_FILENAME, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        os.replace(tmp_cert_name, _CERT_FILENAME, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        try:
            os.fsync(dir_fd)
        except OSError:
            pass
    finally:
        for tmp_name in (tmp_conf_name, tmp_priv_name, tmp_cert_name):
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
        os.close(dir_fd)

    _verify_private_file(cert_path)
    _verify_private_file(priv_path)
    return cert_path, priv_path


def build_tls13_context(state_dir: pathlib.Path) -> ssl.SSLContext:
    """Create strict TLS 1.3-only SSLContext per Section 6.3 (num_tickets=0, no compression/renegotiation)."""
    cert_path, priv_path = ensure_loopback_tls_material(state_dir)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.options |= ssl.OP_NO_COMPRESSION
    ctx.options |= ssl.OP_NO_TICKET
    if hasattr(ssl, "OP_NO_RENEGOTIATION"):
        ctx.options |= ssl.OP_NO_RENEGOTIATION
    ctx.num_tickets = 0
    ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(priv_path))
    return ctx
