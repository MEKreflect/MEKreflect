"""Native mek-mcp-proxy v2.1.0 adapter: hook, attest, verify-audit-log, init (Section 5.4 & 11.3)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import pathlib
from typing import Any, Dict, List, Optional

from harness.adapters.base import parse_native_json, require_available_engine
from harness.canonical import canonical_json_bytes, domain_digest
from harness.discovery import DiscoveredEngine
from harness.errors import HarnessError
from harness.evidence import make_evidence
from harness.filesystem import ensure_private_dir, read_jailed_bytes
from harness.processes import (
    DEADLINE_POLICY_EVAL,
    DEADLINE_RECEIPT_VERIFY,
    create_run_scratch_dir,
    run_bounded_subprocess,
)


def run_proxy_hook(
    capabilities: Dict[str, DiscoveredEngine],
    state_dir: pathlib.Path,
    *,
    hook_payload: Dict[str, Any],
    session_id: str,
    audit_log_path: pathlib.Path,
    preset: str = "workspace-ro",
    client: str = "claude-code",
    gateway_socket: Optional[pathlib.Path] = None,
    policy_path: Optional[pathlib.Path] = None,
) -> Dict[str, Any]:
    """Execute live mek-mcp-proxy hook in an isolated scratch workspace and session scope (FRICTION-01)."""
    eng, exe_path = require_available_engine(capabilities, "proxy")
    scratch_ws = create_run_scratch_dir(state_dir, f"proxy_ws_{session_id[:12]}")
    argv: List[str] = [
        str(exe_path),
        "hook",
        "--client",
        client,
        "--workspace",
        str(scratch_ws),
        "--preset",
        preset,
        "--audit-log",
        str(audit_log_path),
        "--session-id",
        session_id,
    ]
    if gateway_socket is not None:
        argv.extend(["--gateway-socket", str(gateway_socket)])
    if policy_path is not None:
        argv.extend(["--policy", str(policy_path)])
    if eng.license_path is not None:
        argv.extend(["--license", str(eng.license_path)])

    res = run_bounded_subprocess(
        argv,
        cwd=scratch_ws,
        timeout_s=DEADLINE_POLICY_EVAL,
        stdin_bytes=canonical_json_bytes(hook_payload) + b"\n",
    )
    decision = "ALLOW" if res.returncode == 0 else "DENY"
    parsed: Any = None
    if res.stdout.strip():
        try:
            parsed = parse_native_json(res.stdout, context="proxy")
        except HarnessError:
            # MEK-D8-05: Fail closed if proxy returns rc==0 with malformed non-empty stdout JSON.
            if res.returncode == 0:
                raise HarnessError("INCOMPATIBLE", "mek-mcp-proxy exited 0 with malformed JSON stdout.")
            parsed = None

    return {
        "decision": decision,
        "returncode": res.returncode,
        "parsed": parsed,
        "engine_digest": eng.executable_digest,
        "elapsed_ns": res.elapsed_ns,
    }


def verify_native_audit_log(
    capabilities: Dict[str, DiscoveredEngine],
    state_dir: pathlib.Path,
    *,
    audit_log_path: pathlib.Path,
) -> Dict[str, Any]:
    eng, exe_path = require_available_engine(capabilities, "proxy")
    scratch = create_run_scratch_dir(state_dir, "proxy_verify_log")
    argv = [str(exe_path), "--verify-audit-log", str(audit_log_path), "--json"]
    res = run_bounded_subprocess(argv, cwd=scratch, timeout_s=DEADLINE_RECEIPT_VERIFY)
    parsed = parse_native_json(res.stdout, context="proxy_verify_log")
    return {
        "valid": bool(res.returncode == 0 and parsed.get("valid", False)),
        "parsed": parsed,
        "engine_digest": eng.executable_digest,
    }


def attest_native_audit_log(
    capabilities: Dict[str, DiscoveredEngine],
    state_dir: pathlib.Path,
    *,
    audit_log_path: pathlib.Path,
    receipt_out_path: pathlib.Path,
    gateway_state_dir: pathlib.Path,
) -> Dict[str, Any]:
    """Run mek-mcp-proxy attest into an isolated session-scoped gateway state directory."""
    eng, exe_path = require_available_engine(capabilities, "proxy")
    ensure_private_dir(gateway_state_dir)
    scratch = create_run_scratch_dir(state_dir, "proxy_attest")
    argv = [
        str(exe_path),
        "attest",
        "--audit-log",
        str(audit_log_path),
        "--attest-receipt",
        str(receipt_out_path),
        "--gateway-state-dir",
        str(gateway_state_dir),
    ]
    if eng.license_path is not None:
        argv.extend(["--license", str(eng.license_path)])
    res = run_bounded_subprocess(argv, cwd=scratch, timeout_s=DEADLINE_RECEIPT_VERIFY)
    if res.returncode != 0:
        raise HarnessError("INCOMPATIBLE", f"mek-mcp-proxy attest exited with code {res.returncode}.")
    if not receipt_out_path.is_file() or receipt_out_path.is_symlink():
        raise HarnessError("INCOMPATIBLE", "mek-mcp-proxy attest did not produce a valid regular receipt file.")
    rec_raw, _ = read_jailed_bytes(receipt_out_path.parent, [receipt_out_path.name], max_bytes=2 * 1024 * 1024)
    parsed: Any = parse_native_json(rec_raw, context="proxy_attest_receipt")
    pub_path = gateway_state_dir / "mldsa87_pub.hex"
    return {
        "attested": True,
        "receipt_path": receipt_out_path,
        "pub_path": pub_path if (pub_path.is_file() and not pub_path.is_symlink()) else None,
        "parsed": parsed,
        "engine_digest": eng.executable_digest,
    }


def evaluate_live_proxy_event(
    capabilities: Dict[str, DiscoveredEngine],
    state_dir: pathlib.Path,
    *,
    policy: Dict[str, Any],
    event: Dict[str, Any],
    pre_state: Any,
    session_id: str,
    audit_log_path: pathlib.Path,
    now_iso: str,
) -> tuple[Dict[str, Any], Any, str, str]:
    """Dispatch explicit live policy evaluation directly to attached mek-mcp-proxy (P1-01; zero portable fallback)."""
    from harness.policy import _make_layers_from_block, transition_state, validate_policy_strict

    validate_policy_strict(policy)
    op = event.get("operation")
    if op == "read":
        path_val = event.get("path")
        if not isinstance(path_val, str) or not path_val:
            raise HarnessError("INVALID_FIELD", "Live read event requires a path.", field="path")
        hook_payload: Dict[str, Any] = {
            "hook_event_name": "PreToolUse",
            "tool_name": "Read",
            "tool_input": {"file_path": path_val},
        }
    elif op == "write":
        path_val = event.get("path")
        if not isinstance(path_val, str) or not path_val:
            raise HarnessError("INVALID_FIELD", "Live write event requires a path.", field="path")
        hook_payload = {
            "hook_event_name": "PreToolUse",
            "tool_name": "Write",
            "tool_input": {"file_path": path_val},
        }
    elif op == "command":
        cmd = event.get("command")
        if not isinstance(cmd, dict) or not isinstance(cmd.get("executable"), str):
            raise HarnessError("INVALID_FIELD", "Live command event requires command.executable.", field="command")
        argv_list = cmd.get("argv") if isinstance(cmd.get("argv"), list) else []
        cmd_str = " ".join([cmd["executable"], *[str(a) for a in argv_list]])
        hook_payload = {
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": cmd_str},
        }
    elif op == "tool":
        tool_obj = event.get("tool")
        if not isinstance(tool_obj, dict) or not isinstance(tool_obj.get("name"), str):
            raise HarnessError("INVALID_FIELD", "Live tool event requires tool.name.", field="tool")
        hook_payload = {
            "hook_event_name": "PreToolUse",
            "tool_name": tool_obj["name"],
            "tool_input": tool_obj.get("arguments") if isinstance(tool_obj.get("arguments"), dict) else {},
        }
    else:
        raise HarnessError(
            "INCOMPATIBLE",
            f"Live mek-mcp-proxy hook does not support operation '{op}'; use portable mode.",
            field="operation",
        )

    out = run_proxy_hook(
        capabilities,
        state_dir,
        hook_payload=hook_payload,
        session_id=session_id,
        audit_log_path=audit_log_path,
    )
    decision = str(out["decision"])
    verdict_code = "ALLOW_LIVE_PROXY" if decision == "ALLOW" else "DENY_LIVE_PROXY"
    blocking_layer = None if decision == "ALLOW" else "gatewayd"
    if decision == "ALLOW":
        layers = [
            {"layer": "schema", "outcome": "PASS", "code": "OK", "reason": "Live proxy request validated."},
            {"layer": "workspace", "outcome": "PASS", "code": "OK", "reason": "Delegated to mek-mcp-proxy."},
            {"layer": "hardening", "outcome": "PASS", "code": "OK", "reason": "Delegated to mek-mcp-proxy."},
            {"layer": "gatewayd", "outcome": "PASS", "code": verdict_code, "reason": "Allowed by native mek-mcp-proxy."},
            {"layer": "ledger", "outcome": "PASS", "code": "OK", "reason": "Recorded in session ledger."},
        ]
    else:
        layers = _make_layers_from_block(
            "gatewayd",
            verdict_code,
            f"Denied by native mek-mcp-proxy (rc={out['returncode']}).",
            ledger_state="PASS",
        )
    detail = {
        "event_id": str(event.get("event_id") or ""),
        "decision": decision,
        "verdict_code": verdict_code,
        "matched_rule": None,
        "blocking_layer": blocking_layer,
        "layers": layers,
        "engine_digest": out["engine_digest"],
    }
    post_state = transition_state(policy, pre_state, decision, now_iso)
    return detail, post_state, "LIVE", "E1-LIVE-PROXY"
