"""Native Lean mek_audit_oracle and Rust mek-policy-diff-cli differential adapters (Section 5.12 & 11.3)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import pathlib
from typing import Any, Dict, List, Optional

from harness.adapters.base import parse_native_json, require_available_engine
from harness.canonical import canonical_json_str
from harness.contracts import VALID_HYPOTHESES_SET
from harness.discovery import DiscoveredEngine
from harness.errors import HarnessError
from harness.processes import DEADLINE_NATIVE_SELFTEST, create_run_scratch_dir, run_bounded_subprocess


# Built-in canonical MekAuditSpec differential probes spanning all 6 fault domains
ORACLE_STANDARD_PROBES: List[Dict[str, Any]] = [
    {
        "case_id": "oracle_authority_empty",
        "family": "authority",
        "description": "Empty host authority rejection check.",
        "request": {"op": "authority", "raw_hex": ""},
    },
    {
        "case_id": "oracle_authority_dot",
        "family": "authority",
        "description": "Single-dot host authority rejection check.",
        "request": {"op": "authority", "raw_hex": "2e"},
    },
    {
        "case_id": "oracle_scope_dns_https",
        "family": "scope_dns",
        "description": "Allowed HTTPS host scope DNS check.",
        "request": {
            "op": "scope_dns",
            "policy_digest": 100,
            "req_digest": 100,
            "scheme": "https",
            "raw_hex": "6170692e6578616d706c652e636f6d",
            "is_redirect": False,
            "allowed_hosts": "api.example.com",
            "allowed_ports": "443,80",
            "allow_http": False,
            "allow_https": True,
            "allow_subdomains": False,
        },
    },
    {
        "case_id": "oracle_scope_dns_http_deny",
        "family": "scope_dns",
        "description": "Disallowed plaintext HTTP scheme check.",
        "request": {
            "op": "scope_dns",
            "policy_digest": 100,
            "req_digest": 100,
            "scheme": "http",
            "raw_hex": "6170692e6578616d706c652e636f6d",
            "is_redirect": False,
            "allowed_hosts": "api.example.com",
            "allowed_ports": "443,80",
            "allow_http": False,
            "allow_https": True,
            "allow_subdomains": False,
        },
    },
    {
        "case_id": "oracle_pinned_ip_unpinned",
        "family": "pinned_ip",
        "description": "Unpinned IPv4 connection denial check.",
        "request": {
            "op": "ip_v4",
            "ip_u32": 16843009,
            "port": 443,
            "active_digest": 7,
            "now_epoch": 500,
            "has_pin": False,
            "pin_ip": 16843009,
            "pin_port": 443,
            "pin_digest": 7,
            "pin_exp": 400,
            "has_lab": False,
            "lab_sig": False,
            "lab_digest": 7,
            "lab_ip": 2130706433,
            "lab_port": 8125,
            "lab_exp": 1000,
        },
    },
    {
        "case_id": "oracle_chain_link_valid",
        "family": "chain_finding",
        "description": "Valid hash chain link acceptance check.",
        "request": {
            "op": "chain_link",
            "expected_seq": 1,
            "expected_prev": 10714675666198262827,
            "seq": 1,
            "prev_hash": 10714675666198262827,
            "payload_hex": "65766964656e63655f7265636f72645f31",
            "payload_digest": 1998707627513448434,
            "entry_hash": 5495910101167454030,
        },
    },
    {
        "case_id": "oracle_chain_link_gap",
        "family": "chain_finding",
        "description": "Sequence gap rejection in hash chain link check.",
        "request": {
            "op": "chain_link",
            "expected_seq": 1,
            "expected_prev": 10714675666198262827,
            "seq": 2,
            "prev_hash": 10714675666198262827,
            "payload_hex": "65766964656e63655f7265636f72645f31",
            "payload_digest": 1998707627513448434,
            "entry_hash": 5495910101167454030,
        },
    },
    {
        "case_id": "oracle_ifc_zone1_deny",
        "family": "ifc",
        "description": "Untrusted zone1_agent flow to policy_store denial check.",
        "request": {
            "op": "ifc",
            "src": "public_policy",
            "dst": "policy_store",
            "actor": "zone1_agent",
        },
    },
    {
        "case_id": "oracle_ifc_zone2_allow",
        "family": "ifc",
        "description": "Authorized zone2_gate flow to policy_store check.",
        "request": {
            "op": "ifc",
            "src": "public_policy",
            "dst": "policy_store",
            "actor": "zone2_gate",
        },
    },
]


def _encode_oracle_jsonl(requests: List[Dict[str, Any]]) -> bytes:
    import json

    # Note: chain_link uint64 integers exceed JS safe integer limit, so serialize raw oracle requests directly via json.dumps.
    lines = [json.dumps(r, separators=(",", ":"), allow_nan=False) for r in requests]
    return ("\n".join(lines) + "\n").encode("utf-8")


def _parse_oracle_verdicts(stdout_bytes: bytes, expected_count: int, engine_digest: str, context: str) -> List[Dict[str, Any]]:
    lines = [ln for ln in stdout_bytes.decode("utf-8", errors="strict").splitlines() if ln.strip()]
    if len(lines) != expected_count:
        raise HarnessError(
            "INCOMPATIBLE",
            f"{context} emitted {len(lines)} verdicts for {expected_count} requests.",
        )
    out: List[Dict[str, Any]] = []
    for ln in lines:
        obj = parse_native_json(ln.encode("utf-8"), context=context)
        if not isinstance(obj, dict) or "allowed" not in obj or "code" not in obj or "reason" not in obj:
            raise HarnessError("INCOMPATIBLE", f"{context} emitted malformed verdict record.")
        # P0-11: Strict type validation on oracle verdict fields (never coerce string "false" to True!).
        if type(obj["allowed"]) is not bool:
            raise HarnessError("INCOMPATIBLE", f"{context} verdict 'allowed' must be boolean.")
        if type(obj["code"]) is not int:
            raise HarnessError("INCOMPATIBLE", f"{context} verdict 'code' must be integer.")
        if not isinstance(obj["reason"], str) or not obj["reason"].strip():
            raise HarnessError("INCOMPATIBLE", f"{context} verdict 'reason' must be non-empty string.")
        allowed = obj["allowed"]
        code_str = f"{obj['code']}:{obj['reason']}"
        out.append(
            {
                "decision": "ALLOW" if allowed else "DENY",
                "code": code_str,
                "engine_digest": engine_digest,
            }
        )
    return out


def stream_lean_oracle(
    capabilities: Dict[str, DiscoveredEngine],
    state_dir: pathlib.Path,
    requests: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    eng, exe_path = require_available_engine(capabilities, "lean_oracle")
    scratch = create_run_scratch_dir(state_dir, "lean_oracle_stream")
    res = run_bounded_subprocess(
        [str(exe_path), "--stream-stdin"],
        cwd=scratch,
        timeout_s=DEADLINE_NATIVE_SELFTEST,
        stdin_bytes=_encode_oracle_jsonl(requests),
        lean_profile=True,
    )
    if res.returncode != 0:
        raise HarnessError("INCOMPATIBLE", f"mek_audit_oracle exited with code {res.returncode}.")
    return _parse_oracle_verdicts(res.stdout, len(requests), str(eng.executable_digest), "lean_oracle")


def stream_rust_oracle(
    capabilities: Dict[str, DiscoveredEngine],
    state_dir: pathlib.Path,
    requests: List[Dict[str, Any]],
    *,
    hypothesis: str = "clean",
) -> List[Dict[str, Any]]:
    if hypothesis not in VALID_HYPOTHESES_SET:
        raise HarnessError("INVALID_FIELD", f"Unsupported fault hypothesis: {hypothesis}", field="hypotheses")
    eng, exe_path = require_available_engine(capabilities, "rust_oracle")
    scratch = create_run_scratch_dir(state_dir, f"rust_oracle_{hypothesis}")
    argv = [str(exe_path), "--stream-stdin"]
    if hypothesis != "clean":
        argv.extend(["--inject-fault", hypothesis])
    res = run_bounded_subprocess(
        argv,
        cwd=scratch,
        timeout_s=DEADLINE_NATIVE_SELFTEST,
        stdin_bytes=_encode_oracle_jsonl(requests),
    )
    if res.returncode != 0:
        raise HarnessError("INCOMPATIBLE", f"mek-policy-diff-cli ({hypothesis}) exited with code {res.returncode}.")
    return _parse_oracle_verdicts(res.stdout, len(requests), str(eng.executable_digest), f"rust_oracle:{hypothesis}")
