"""Receipt store, independent pinned ML-DSA-87 verification, and dual-mode attestation (Section 7.13, 11.2, APP-CRYPTO-01)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import pathlib
import re
from typing import Any, Dict, List, Optional, Tuple

from harness.adapters.attest import verify_native_receipt
from harness.adapters.proxy import attest_native_audit_log, verify_native_audit_log
from harness.canonical import canonical_json_bytes, domain_digest, sha256_bytes, strict_json_loads, utc_now
from harness.contracts import generate_id, require_digest, require_id
from harness.discovery import DiscoveredEngine
from harness.errors import HarnessError
from harness.evidence import make_evidence
from harness.filesystem import atomic_write_private, ensure_private_dir, read_jailed_bytes
from harness.ledger import ledger_path, verify_ledger_bytes
from harness.transactions import acquire_namespace_lock


_NATIVE_RECEIPT_BASENAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}\.json$")
_PIN_FILENAME_RE = re.compile(r"^[0-9a-f]{32}_mldsa87_pub\.hex$")


def _receipts_dir(state_dir: pathlib.Path) -> pathlib.Path:
    return ensure_private_dir(state_dir / "artifacts" / "receipts")


def _pins_dir(state_dir: pathlib.Path) -> pathlib.Path:
    return ensure_private_dir(state_dir / "attachments" / "public_material")


def register_public_material_pin(
    state_dir: pathlib.Path,
    pub_bytes: bytes,
    *,
    pin_origin: str,
) -> Dict[str, Any]:
    """Store a public verification pin under attachments/ requiring explicit pin_origin provenance (CD-C4)."""
    if pin_origin not in ("external_configured", "session_scoped_local_generated"):
        raise HarnessError("INVALID_FIELD", f"Invalid pin_origin: {pin_origin}", field="pin_origin")
    pin_id = generate_id()
    pdir = _pins_dir(state_dir)
    pfile = pdir / f"{pin_id}_mldsa87_pub.hex"
    digest = atomic_write_private(pfile, pub_bytes)
    meta = {
        "public_material_id": pin_id,
        "filename": pfile.name,
        "digest": digest,
        "pin_origin": pin_origin,
        "created_at": utc_now(),
    }
    atomic_write_private(pdir / f"{pin_id}.meta.json", canonical_json_bytes(meta) + b"\n")
    return meta


def resolve_public_material_pin(state_dir: pathlib.Path, public_material_id: str) -> Tuple[pathlib.Path, str, str]:
    """Resolve a stored public material pin safely via jailed read, returning (path, sha256, pin_origin)."""
    require_id(public_material_id, "public_material_id")
    pdir = _pins_dir(state_dir)
    meta_name = f"{public_material_id}.meta.json"
    if not (pdir / meta_name).exists():
        raise HarnessError(
            "NOT_ATTACHED",
            f"Public verification pin '{public_material_id}' is not configured.",
            field="public_material_id",
        )
    raw_meta, _ = read_jailed_bytes(pdir, [meta_name], max_bytes=16384)
    meta = strict_json_loads(raw_meta)
    if not isinstance(meta, dict):
        raise HarnessError("SAFETY_REJECTION", "Malformed public material pin metadata.")
    fname = str(meta.get("filename", ""))
    if not _PIN_FILENAME_RE.match(fname):
        raise HarnessError("SAFETY_REJECTION", "Unsafe public material pin filename rejected.")
    raw_pub, _ = read_jailed_bytes(pdir, [fname], max_bytes=65536)
    dig = sha256_bytes(raw_pub)
    if dig != meta.get("digest"):
        raise HarnessError("SAFETY_REJECTION", "Public verification pin digest mismatch.")
    # P0-10: Reject missing or unknown pin_origin provenance; NEVER default to external_configured!
    origin = meta.get("pin_origin")
    if origin not in ("external_configured", "session_scoped_local_generated"):
        raise HarnessError(
            "SAFETY_REJECTION",
            "Public verification pin has missing or unknown pin_origin provenance.",
            field="pin_origin",
        )
    return pdir / fname, dig, origin


def save_receipt_record(
    state_dir: pathlib.Path,
    *,
    session_id: str,
    run_id: str,
    artifact_digest: str,
    receipt_payload: Dict[str, Any],
    verification_state: str,
    manifest_anchored: bool = False,
    native_receipt_path: Optional[pathlib.Path] = None,
    signer_trust_class: Optional[str] = None,
) -> Dict[str, Any]:
    receipt_id = generate_id()
    rdir = _receipts_dir(state_dir)
    payload_bytes = canonical_json_bytes(receipt_payload) + b"\n"
    rfile = rdir / f"{receipt_id}.receipt.json"
    atomic_write_private(rfile, payload_bytes)
    receipt_digest = sha256_bytes(payload_bytes)

    native_name: Optional[str] = None
    if native_receipt_path is not None:
        if not _NATIVE_RECEIPT_BASENAME_RE.match(native_receipt_path.name):
            raise HarnessError("SAFETY_REJECTION", "Unsafe native receipt filename rejected.")
        native_name = native_receipt_path.name

    meta = {
        "receipt_id": receipt_id,
        "session_id": session_id,
        "run_id": run_id,
        "artifact_digest": artifact_digest,
        "receipt_digest": receipt_digest,
        "created_at": utc_now(),
        "verification_state": verification_state,
        "manifest_anchored": bool(manifest_anchored),
        "native_receipt_file": native_name,
        "signer_trust_class": signer_trust_class,
    }
    atomic_write_private(rdir / f"{receipt_id}.meta.json", canonical_json_bytes(meta) + b"\n")
    return {
        "receipt_id": receipt_id,
        "run_id": run_id,
        "artifact_digest": artifact_digest,
        "receipt_digest": receipt_digest,
        "created_at": meta["created_at"],
        "verification_state": verification_state,
    }


def list_receipts(
    state_dir: pathlib.Path,
    *,
    session_id: str,
    cursor: Optional[str] = None,
    limit: int = 50,
) -> Dict[str, Any]:
    rdir = _receipts_dir(state_dir)
    items: List[Dict[str, Any]] = []
    for mpath in sorted(rdir.glob("*.meta.json")):
        if mpath.is_symlink():
            continue
        try:
            raw, _ = read_jailed_bytes(rdir, [mpath.name], max_bytes=32768)
            meta = strict_json_loads(raw)
        except HarnessError:
            continue
        if meta.get("session_id") != session_id:
            continue
        items.append(
            {
                "receipt_id": meta["receipt_id"],
                "run_id": meta["run_id"],
                "artifact_digest": meta["artifact_digest"],
                "receipt_digest": meta["receipt_digest"],
                "created_at": meta["created_at"],
                "verification_state": meta["verification_state"],
            }
        )

    items.sort(key=lambda r: (r["created_at"], r["receipt_id"]))
    start_idx = 0
    if cursor is not None:
        for idx, it in enumerate(items):
            if it["receipt_id"] == cursor:
                start_idx = idx + 1
                break
    page = items[start_idx : start_idx + limit]
    next_cursor = page[-1]["receipt_id"] if (start_idx + limit) < len(items) and page else None
    return {
        "items": page,
        "next_cursor": next_cursor,
    }


def attest_session_ledger(
    state_dir: pathlib.Path,
    capabilities: Dict[str, DiscoveredEngine],
    *,
    session_id: str,
    ledger_id: str,
    requested_mode: str,
) -> Tuple[Dict[str, Any], Dict[str, Any], str]:
    """Implement POST /api/v1/receipts/attest per Section 11.2 & APP-CRYPTO-01.

    - In Portable Mode (or when native proxy/attest unavailable): returns honest E0-HASHCHAIN commitment summary
      with signature_verified=false and native_attestation="NOT_INSTALLED" (NEVER fabricates ML-DSA-87!).
    - When native proxy + attest are AVAILABLE and a native audit log exists: runs mek-mcp-proxy attest +
      mek-attest-verify, honestly labeling freshly generated local session material as LOCAL_HEAD / INCONCLUSIVE
      (never overstating self-generated local keys as externally pre-configured PINNED_PUBLIC_MATERIAL!).
    """
    # P0-10: Verify and hash ONE locked immutable ledger snapshot atomically!
    with acquire_namespace_lock(state_dir, f"ledger_{ledger_id}"):
        lpath = ledger_path(state_dir, ledger_id)
        if not lpath.exists():
            raise HarnessError("NOT_FOUND", f"Ledger '{ledger_id}' does not exist.")
        raw_ledger, _ = read_jailed_bytes(lpath.parent, [lpath.name], max_bytes=16 * 1024 * 1024)
        lver = verify_ledger_bytes(raw_ledger)
        if not lver["verified"]:
            raise HarnessError("INVALID_ARTIFACT", f"Refusing attestation of invalid ledger ({lver['failure_code']}).")
        ledger_sha = sha256_bytes(raw_ledger)

    proxy_avail = (
        requested_mode != "portable"
        and capabilities.get("proxy") is not None
        and capabilities["proxy"].state == "AVAILABLE"
    )
    attest_avail = (
        requested_mode != "portable"
        and capabilities.get("attest") is not None
        and capabilities["attest"].state == "AVAILABLE"
    )

    ledgers_dir = ensure_private_dir(state_dir / "ledgers")
    native_log_name = f"{ledger_id}.native.jsonl"
    native_log_path = ledgers_dir / native_log_name
    if proxy_avail and attest_avail and native_log_path.is_file() and not native_log_path.is_symlink():
        # CD-C4: Verify the native audit log hash chain BEFORE signing it so verified and signed artifacts match.
        native_chain = verify_native_audit_log(capabilities, state_dir, audit_log_path=native_log_path)
        if not native_chain["valid"]:
            raise HarnessError("INVALID_ARTIFACT", "Refusing native attestation of invalid native audit log chain.")
        gw_state = ensure_private_dir(state_dir / "scratch" / f"gw_state_{session_id[:12]}")
        rdir = _receipts_dir(state_dir)
        native_rec_path = rdir / f"native_{ledger_id}.json"
        att = attest_native_audit_log(
            capabilities,
            state_dir,
            audit_log_path=native_log_path,
            receipt_out_path=native_rec_path,
            gateway_state_dir=gw_state,
        )
        pub_path = att.get("pub_path")
        if pub_path is None or not pub_path.is_file():
            raise HarnessError("INCOMPATIBLE", "Native attestation did not emit mldsa87_pub.hex.")
        pub_bytes, _ = read_jailed_bytes(gw_state, [pub_path.name], max_bytes=65536)
        pin_meta = register_public_material_pin(
            state_dir,
            pub_bytes,
            pin_origin="session_scoped_local_generated",
        )
        native_log_bytes, _ = read_jailed_bytes(ledgers_dir, [native_log_name], max_bytes=16 * 1024 * 1024)
        native_log_sha = sha256_bytes(native_log_bytes)
        vout = verify_native_receipt(
            capabilities,
            state_dir,
            receipt_path=native_rec_path,
            pk_file_path=pub_path,
            expected_artifact_sha256=native_log_sha,
        )
        sig_ok = bool(vout["valid"])
        # APP-CRYPTO-01: Do NOT claim manifest_anchored=True without a verified manifest anchor record in native_log_path,
        # and do NOT claim PINNED_PUBLIC_MATERIAL for a freshly self-generated local session key.
        rec = save_receipt_record(
            state_dir,
            session_id=session_id,
            run_id=ledger_id,
            artifact_digest=native_log_sha,
            receipt_payload={"native_attest": att["parsed"], "verification": vout["parsed"]},
            verification_state="VERIFIED" if sig_ok else "FAILED",
            manifest_anchored=False,
            native_receipt_path=native_rec_path,
            signer_trust_class="session_scoped_local_generated",
        )
        # P0-10: Never emit E1-LIVE-PROXY VERIFIED from signature verification alone without a bound enforcement record!
        ev = make_evidence(
            e0={
                "kind": "E0-MLDSA87",
                "status": "INCONCLUSIVE" if sig_ok else "FAILED",
                "artifact_digest": native_log_sha,
                "verification_digest": rec["receipt_digest"],
                "anchor": "LOCAL_HEAD" if sig_ok else "NONE",
            },
        )
        data = {
            "receipt": rec,
            "public_material_id": pin_meta["public_material_id"],
            "signature_verified": sig_ok,
            "signer_pk_sha256": vout.get("signer_pk_sha256"),
            "signer_trust_class": "session_scoped_local_generated",
            "manifest_anchored": False,
            "transcript_independent": False,
            "native_attestation": "AVAILABLE",
            "signed_artifact_kind": "native_audit_log",
            "portable_ledger_head": lver["observed_head"],
            "artifact_digest": native_log_sha,
        }
        return data, ev, "LIVE"

    # Honest Portable Open Mode / Hash-Chain fallback (NEVER fabricates ML-DSA-87!)
    commitment_payload = {
        "schema": "mekreflect.hashchain-commitment.v1",
        "ledger_id": ledger_id,
        "ledger_format": lver["format"],
        "entry_count": lver["entry_count"],
        "observed_head": lver["observed_head"],
        "artifact_digest": ledger_sha,
        "native_attestation": "NOT_INSTALLED" if not (proxy_avail and attest_avail) else "PORTABLE_LEDGER_ONLY",
    }
    rec = save_receipt_record(
        state_dir,
        session_id=session_id,
        run_id=ledger_id,
        artifact_digest=ledger_sha,
        receipt_payload=commitment_payload,
        verification_state="VERIFIED",
        manifest_anchored=False,
    )
    # P0-10: Hash-chain commitment establishes E0 integrity only; leave E1 NOT_RUN (no enforcement policy bound here).
    ev = make_evidence(
        e0={
            "kind": "E0-HASHCHAIN",
            "status": "VERIFIED",
            "artifact_digest": ledger_sha,
            "verification_digest": rec["receipt_digest"],
            "anchor": "LOCAL_HEAD",
        },
    )
    data = {
        "receipt": rec,
        "public_material_id": None,
        "signature_verified": False,
        "signer_pk_sha256": None,
        "signer_trust_class": None,
        "manifest_anchored": False,
        "transcript_independent": False,
        "native_attestation": commitment_payload["native_attestation"],
        "ledger_head": lver["observed_head"],
        "artifact_digest": ledger_sha,
    }
    return data, ev, "PORTABLE"


def verify_stored_receipt(
    state_dir: pathlib.Path,
    capabilities: Dict[str, DiscoveredEngine],
    *,
    session_id: str,
    receipt_id: str,
    public_material_id: str,
    expected_artifact_sha256: str,
    requested_mode: str,
) -> Tuple[Dict[str, Any], Dict[str, Any], str]:
    """Verify a stored receipt requiring BOTH independently configured pin AND expected artifact SHA-256."""
    require_id(receipt_id, "receipt_id")
    require_id(public_material_id, "public_material_id")
    require_digest(expected_artifact_sha256, "expected_artifact_sha256")

    rdir = _receipts_dir(state_dir)
    mname = f"{receipt_id}.meta.json"
    if not (rdir / mname).exists():
        raise HarnessError("NOT_FOUND", f"Receipt '{receipt_id}' not found.")
    raw_meta, _ = read_jailed_bytes(rdir, [mname], max_bytes=32768)
    meta = strict_json_loads(raw_meta)
    if meta.get("session_id") != session_id:
        raise HarnessError("NOT_FOUND", "Receipt does not belong to the active session.")

    pub_path, pub_digest, pin_origin = resolve_public_material_pin(state_dir, public_material_id)
    meta_art = str(meta["artifact_digest"])
    meta_art_matches = meta_art == expected_artifact_sha256

    native_file = meta.get("native_receipt_file")
    if requested_mode == "portable" or not native_file:
        res = {
            "verified": False,
            "signature_verified": False,
            "artifact_digest_matches": meta_art_matches,
            "public_material_digest": pub_digest,
            "pin_origin": pin_origin,
            "signer_trust_class": pin_origin,
            "observed_artifact_digest": meta_art,
            "manifest_anchored": bool(meta.get("manifest_anchored", False)),
            "failure_code": "NATIVE_RECEIPT_UNAVAILABLE" if meta_art_matches else "ARTIFACT_DIGEST_MISMATCH",
        }
        ev = make_evidence(
            e0={
                "kind": "NOT_SIGNED",
                "status": "FAILED",
                "artifact_digest": meta_art,
                "verification_digest": domain_digest("mekreflect.receipt-verify.v1", res),
                "anchor": "NONE",
            }
        )
        return res, ev, "PORTABLE"

    # R2-FS-05: Validate native_file basename and read through jailed dir_fd before invoking verifier.
    if not isinstance(native_file, str) or not _NATIVE_RECEIPT_BASENAME_RE.match(native_file):
        raise HarnessError("SAFETY_REJECTION", "Unsafe native_receipt_file metadata rejected.")
    read_jailed_bytes(rdir, [native_file], max_bytes=2 * 1024 * 1024)

    vout = verify_native_receipt(
        capabilities,
        state_dir,
        receipt_path=rdir / native_file,
        pk_file_path=pub_path,
        expected_artifact_sha256=expected_artifact_sha256,
    )
    sig_ok = bool(vout["valid"])
    # CD-C4: Cross-check verifier's reported signer_pk_sha256 against the pinned public key bytes (raw or hex-decoded).
    raw_pin_bytes, _ = read_jailed_bytes(pub_path.parent, [pub_path.name], max_bytes=65536)
    acceptable_pk_digests = {pub_digest}
    try:
        decoded_pin = bytes.fromhex(raw_pin_bytes.decode("ascii").strip())
        acceptable_pk_digests.add(sha256_bytes(decoded_pin))
    except (ValueError, UnicodeDecodeError):
        pass
    reported_pk_sha = vout.get("signer_pk_sha256")
    pk_pin_matches = isinstance(reported_pk_sha, str) and reported_pk_sha in acceptable_pk_digests
    # APP-CRYPTO-01: Never fall back to local meta["artifact_digest"] if verifier did not extract executed_artifact_sha256.
    verifier_obs_art = vout.get("observed_artifact_digest")
    art_matches = bool(verifier_obs_art == expected_artifact_sha256 and meta_art_matches)
    all_ok = sig_ok and art_matches and pk_pin_matches
    externally_pinned = pin_origin == "external_configured"
    res = {
        "verified": all_ok,
        "signature_verified": sig_ok and pk_pin_matches,
        "artifact_digest_matches": art_matches,
        "pk_pin_matches": pk_pin_matches,
        "public_material_digest": pub_digest,
        "pin_origin": pin_origin,
        "signer_trust_class": pin_origin,
        "signer_pk_sha256": reported_pk_sha,
        "observed_artifact_digest": verifier_obs_art,
        "manifest_anchored": bool(meta.get("manifest_anchored", False)),
        "failure_code": (
            None
            if all_ok
            else ("SIGNER_PK_PIN_MISMATCH" if (sig_ok and art_matches and not pk_pin_matches) else (vout.get("reason_code") or "SIGNATURE_OR_DIGEST_MISMATCH"))
        ),
    }
    if all_ok and externally_pinned:
        e0_status = "VERIFIED"
        e0_anchor = "PINNED_PUBLIC_MATERIAL"
    elif all_ok:
        e0_status = "INCONCLUSIVE"
        e0_anchor = "LOCAL_HEAD"
    else:
        e0_status = "FAILED"
        e0_anchor = "NONE"

    ev = make_evidence(
        e0={
            "kind": "E0-MLDSA87",
            "status": e0_status,
            "artifact_digest": verifier_obs_art or expected_artifact_sha256,
            "verification_digest": domain_digest("mekreflect.receipt-verify.v1", res),
            "anchor": e0_anchor,
        }
    )
    return res, ev, "LIVE"
