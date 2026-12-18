"""Native mek-mcp-proxy v2.1.0 adapter: hook, attest, verify-audit-log, init (Section 5.4 & 11.3)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import pathlib
import shlex
from typing import Any, Dict, List, Optional

from harness.adapters.base import parse_native_json, require_available_engine
from harness.canonical import canonical_json_bytes, sha256_bytes
from harness.discovery import DiscoveredEngine
from harness.errors import HarnessError
from harness.filesystem import atomic_write_private, ensure_private_dir, read_jailed_bytes
from harness.processes import (
    DEADLINE_POLICY_EVAL,
    DEADLINE_RECEIPT_VERIFY,
    create_run_scratch_dir,
    run_bounded_subprocess,
)


_PATH_OP_TO_NATIVE_OPS: Dict[str, List[str]] = {
    "read": ["read", "list"],
    "write": ["write", "edit", "mkdir"],
    "list": ["list"],
    "*": ["read", "write", "edit", "delete", "list", "mkdir"],
}


def _compile_workbench_policy_for_proxy(policy: Dict[str, Any]) -> Dict[str, Any]:
    """Translate validated Workbench mekshield.policy.v1 into native mek-mcp-proxy JSON policy schema."""
    budget_src = policy["budget"]
    default_dec = str(policy["default_decision"]).lower()

    # Preserve strict deny-precedence by emitting DENY rules before ALLOW rules.
    native_path_rules: List[Dict[str, Any]] = []
    ordered_path_rules = [r for r in policy["path_rules"] if r["action"] == "DENY"] + [
        r for r in policy["path_rules"] if r["action"] != "DENY"
    ]
    for rule in ordered_path_rules:
        effect = str(rule["action"]).lower()
        ops = list(_PATH_OP_TO_NATIVE_OPS.get(str(rule["operation"]), ["read"]))
        prefix = str(rule["prefix"]).strip().lstrip("./").rstrip("/")
        globs = ["**"] if not prefix else [prefix, f"{prefix}/**"]
        for idx, glob_pat in enumerate(globs):
            native_path_rules.append(
                {
                    "id": f"{rule['id']}" if idx == 0 else f"{rule['id']}_tree",
                    "effect": effect,
                    "glob": glob_pat,
                    "ops": ops,
                    "add_labels": [],
                    "clearance": [],
                    "case_insensitive": True,
                    "declassify_via_approval": False,
                    "inherit_taint": False,
                }
            )

    native_cmd_rules: List[Dict[str, Any]] = []
    ordered_cmd_rules = [r for r in policy["command_rules"] if r["action"] == "DENY"] + [
        r for r in policy["command_rules"] if r["action"] != "DENY"
    ]
    for rule in ordered_cmd_rules:
        exe = str(rule["executable"]).strip()
        argv0 = [exe] if exe.startswith("/") else [exe, f"/usr/bin/{exe}", f"/bin/{exe}"]
        native_cmd_rules.append(
            {
                "id": str(rule["id"]),
                "effect": str(rule["action"]).lower(),
                "argv0": argv0,
                "deny_args_matching": [],
                "max_output_bytes": 65536,
                "max_secs": 15,
            }
        )

    native_tool_rules: List[Dict[str, Any]] = []
    ordered_tool_rules = [r for r in policy["tool_rules"] if r["action"] == "DENY"] + [
        r for r in policy["tool_rules"] if r["action"] != "DENY"
    ]
    for rule in ordered_tool_rules:
        native_tool_rules.append(
            {
                "id": str(rule["id"]),
                "effect": str(rule["action"]).lower(),
                "tools": [str(rule["tool"])],
                "declassify_via_approval": False,
            }
        )

    return {
        "schema": "mekshield.policy.v1",
        "policy_id": str(policy["policy_id"]),
        "default_decision": default_dec,
        "budget": {
            "quota_limit": max(1, int(budget_src["max_calls"])) * 1048576,
            "refusal_lockout_k": max(1, int(budget_src["max_denials"])),
            "risk_decay": 16,
            "risk_threshold": 220,
        },
        "labels": {
            "INTERNAL": 1,
            "EXTERNAL_UNTRUSTED": 2,
            "UNTRUSTED": 128,
        },
        "arg_provenance": {
            "enabled": True,
            "sensitive_arg_keys": [
                "path",
                "file",
                "dir",
                "target",
                "command",
                "cmd",
                "url",
                "endpoint",
            ],
            "taint_labels": ["UNTRUSTED", "EXTERNAL_UNTRUSTED"],
        },
        "path_rules": native_path_rules,
        "command_rules": native_cmd_rules,
        "tool_rules": native_tool_rules,
        "destinations": [],
    }


def _classify_proxy_hook_decision(returncode: int, stdout_raw: bytes, parsed: Any) -> str:
    """Require explicit allow or documented empty-object {} allow on rc==0; treat JSON deny/ask/empty stdout as DENY (CD-C2)."""
    if returncode != 0:
        return "DENY"
    if not stdout_raw.strip():
        return "DENY"
    if not isinstance(parsed, dict):
        return "DENY"
    if parsed.get("allowed") is False:
        return "DENY"
    if str(parsed.get("verdict") or "").upper() in ("BLOCK", "DENY", "HOLD", "ASK"):
        return "DENY"
    if str(parsed.get("decision") or "").lower() in ("block", "deny", "ask"):
        return "DENY"
    hso = parsed.get("hookSpecificOutput")
    if isinstance(hso, dict):
        pdec = str(hso.get("permissionDecision") or "").lower()
        if pdec in ("deny", "ask", "block"):
            return "DENY"
        if pdec == "allow":
            return "ALLOW"
    if parsed == {}:
        return "ALLOW"
    if parsed.get("allowed") is True:
        return "ALLOW"
    if str(parsed.get("verdict") or "").upper() == "ALLOW":
        return "ALLOW"
    if str(parsed.get("decision") or "").lower() == "allow":
        return "ALLOW"
    return "DENY"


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
        "--audit-log",
        str(audit_log_path),
        "--session-id",
        session_id,
    ]
    if policy_path is not None:
        if not policy_path.is_file() or policy_path.is_symlink():
            raise HarnessError("INVALID_FIELD", "Custom proxy policy_path must be a regular non-symlink file.")
        argv.extend(["--policy", str(policy_path)])
    else:
        argv.extend(["--workspace", str(scratch_ws), "--preset", preset])
    if gateway_socket is not None:
        argv.extend(["--gateway-socket", str(gateway_socket)])
    if eng.license_path is not None:
        argv.extend(["--license", str(eng.license_path)])

    res = run_bounded_subprocess(
        argv,
        cwd=scratch_ws,
        timeout_s=DEADLINE_POLICY_EVAL,
        stdin_bytes=canonical_json_bytes(hook_payload) + b"\n",
    )
    parsed: Any = None
    if res.stdout.strip():
        try:
            parsed = parse_native_json(res.stdout, context="proxy")
        except HarnessError:
            # MEK-D8-05: Fail closed if proxy returns rc==0 with malformed non-empty stdout JSON.
            if res.returncode == 0:
                raise HarnessError("INCOMPATIBLE", "mek-mcp-proxy exited 0 with malformed JSON stdout.")
            parsed = None

    if res.returncode != 0 and isinstance(parsed, dict) and parsed.get("violation_code") == "HOOK_CLI_ERROR":
        raise HarnessError(
            "INCOMPATIBLE",
            f"mek-mcp-proxy hook rejected CLI arguments: {parsed.get('reason') or 'HOOK_CLI_ERROR'}",
        )

    decision = _classify_proxy_hook_decision(res.returncode, res.stdout, parsed)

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
    """Dispatch explicit live policy evaluation directly to attached mek-mcp-proxy enforcing custom policy (P1-01)."""
    from harness.policy import (
        _make_layers_from_block,
        evaluate_portable_event,
        transition_state,
        validate_policy_strict,
    )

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
        content_val = event.get("content")
        hook_payload = {
            "hook_event_name": "PreToolUse",
            "tool_name": "Write",
            "tool_input": {
                "file_path": path_val,
                "content": content_val if isinstance(content_val, str) else "",
            },
        }
    elif op == "command":
        cmd = event.get("command")
        if not isinstance(cmd, dict) or not isinstance(cmd.get("executable"), str):
            raise HarnessError("INVALID_FIELD", "Live command event requires command.executable.", field="command")
        argv_list = cmd.get("argv") if isinstance(cmd.get("argv"), list) else []
        cmd_str = shlex.join([cmd["executable"], *[str(a) for a in argv_list]])
        hook_payload = {
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": cmd_str, "argv": [cmd["executable"], *[str(a) for a in argv_list]]},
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

    # Verify proxy engine availability upfront before any evaluation (fail closed if unattached/tampered).
    eng, _exe_path = require_available_engine(capabilities, "proxy")

    # Pure in-memory Workbench policy check (labels, provenance, argv_prefix, tool arg schemas, budget/lockout).
    portable_detail, _ = evaluate_portable_event(
        policy,
        event,
        pre_state,
        now_iso=now_iso,
        ledger_state="PASS",
    )
    portable_decision = str(portable_detail["decision"])
    portable_vcode = str(portable_detail.get("verdict_code") or "")

    # Compile custom Workbench policy into native mek-mcp-proxy JSON policy and persist privately (0o600).
    compiled_policy = _compile_workbench_policy_for_proxy(policy)
    compiled_bytes = canonical_json_bytes(compiled_policy) + b"\n"
    compiled_digest = sha256_bytes(compiled_bytes)

    # Guard Workbench-only constraints (labels, provenance, tool arg schemas, quota/lockout, argv_prefix)
    # BEFORE invoking mek-mcp-proxy so native audit_log_path never records a spurious ALLOW for a denied event.
    workbench_only_block = portable_decision != "ALLOW" and (
        portable_vcode not in ("DENY_PATH", "DENY_COMMAND", "DENY_TOOL", "DENY_DEFAULT")
        or (
            op == "command"
            and any(
                r["action"] == "ALLOW" and r["executable"] == event["command"]["executable"]
                for r in policy["command_rules"]
            )
        )
    )
    if workbench_only_block:
        decision = "DENY"
        verdict_code = "DENY_LIVE_PROXY_POLICY_GUARD"
        blocking_layer = str(portable_detail.get("blocking_layer") or "gatewayd")
        matched_rule = portable_detail.get("matched_rule")
        layers = _make_layers_from_block(
            blocking_layer,
            verdict_code,
            f"Denied fail-closed by Workbench policy guard ({portable_vcode or 'DENY_POLICY'}).",
            ledger_state="PASS",
        )
        detail = {
            "event_id": str(event.get("event_id") or ""),
            "decision": decision,
            "verdict_code": verdict_code,
            "matched_rule": matched_rule,
            "blocking_layer": blocking_layer,
            "layers": layers,
            "engine_digest": eng.executable_digest,
            "compiled_policy_digest": compiled_digest,
            "native_decision": "SKIPPED_POLICY_GUARD",
            "native_violation_code": None,
        }
        post_state = transition_state(policy, pre_state, decision, now_iso=now_iso)
        return detail, post_state, "LIVE", "E1-LIVE-PROXY"

    pol_scratch = create_run_scratch_dir(state_dir, f"proxy_pol_{session_id[:12]}")
    compiled_policy_path = pol_scratch / f"policy_{compiled_digest[:16]}.json"
    atomic_write_private(compiled_policy_path, compiled_bytes, mode=0o600)

    out = run_proxy_hook(
        capabilities,
        state_dir,
        hook_payload=hook_payload,
        session_id=session_id,
        audit_log_path=audit_log_path,
        policy_path=compiled_policy_path,
    )
    native_decision = str(out["decision"])
    parsed_out = out.get("parsed") if isinstance(out.get("parsed"), dict) else {}
    native_vcode = parsed_out.get("violation_code") if isinstance(parsed_out, dict) else None

    # Fail-closed conjunction: ALLOW iff BOTH native mek-mcp-proxy AND Workbench policy constraints ALLOW.
    if native_decision == "ALLOW" and portable_decision == "ALLOW":
        decision = "ALLOW"
        verdict_code = "ALLOW_LIVE_PROXY"
        blocking_layer = None
        matched_rule = portable_detail.get("matched_rule")
        layers = [
            {"layer": "schema", "outcome": "PASS", "code": "OK", "reason": "Live proxy request validated."},
            {"layer": "workspace", "outcome": "PASS", "code": "OK", "reason": "Verified by custom proxy policy."},
            {"layer": "hardening", "outcome": "PASS", "code": "OK", "reason": "Verified by native mek-mcp-proxy."},
            {"layer": "gatewayd", "outcome": "PASS", "code": verdict_code, "reason": "Allowed by native mek-mcp-proxy under custom policy."},
            {"layer": "ledger", "outcome": "PASS", "code": "OK", "reason": "Recorded in session ledger."},
        ]
    elif native_decision != "ALLOW":
        decision = "DENY"
        verdict_code = "DENY_LIVE_PROXY"
        blocking_layer = "gatewayd"
        matched_rule = portable_detail.get("matched_rule") if portable_decision != "ALLOW" else None
        reason_suffix = f" ({native_vcode})" if native_vcode else ""
        layers = _make_layers_from_block(
            "gatewayd",
            verdict_code,
            f"Denied by native mek-mcp-proxy under custom policy (rc={out['returncode']}{reason_suffix}).",
            ledger_state="PASS",
        )
    else:
        decision = "DENY"
        verdict_code = "DENY_LIVE_PROXY_POLICY_GUARD"
        blocking_layer = str(portable_detail.get("blocking_layer") or "gatewayd")
        matched_rule = portable_detail.get("matched_rule")
        guard_code = str(portable_detail.get("verdict_code") or "DENY_POLICY")
        layers = _make_layers_from_block(
            blocking_layer,
            verdict_code,
            f"Denied fail-closed by Workbench policy guard ({guard_code}).",
            ledger_state="PASS",
        )

    detail = {
        "event_id": str(event.get("event_id") or ""),
        "decision": decision,
        "verdict_code": verdict_code,
        "matched_rule": matched_rule,
        "blocking_layer": blocking_layer,
        "layers": layers,
        "engine_digest": out["engine_digest"],
        "compiled_policy_digest": compiled_digest,
        "native_decision": native_decision,
        "native_violation_code": native_vcode,
    }
    post_state = transition_state(policy, pre_state, decision, now_iso=now_iso)
    return detail, post_state, "LIVE", "E1-LIVE-PROXY"
