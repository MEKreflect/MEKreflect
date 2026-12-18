"""Portable mekshield.policy.v1 validator, linter, and 5-layer evaluator (Section 5.7)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import copy
import datetime as dt
import pathlib
import unicodedata
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Set, Tuple

from harness.canonical import canonical_json_bytes, domain_digest, strict_json_loads, utc_now
from harness.config import HARNESS_DATA_DIR
from harness.contracts import (
    VALID_DECISIONS,
    VALID_LAYERS,
    VALID_PROVENANCES,
    generate_id,
    normalize_relative_path,
    require_bool,
    require_enum,
    require_exact_keys,
    require_hostname,
    require_id,
    require_int,
    require_object,
    require_scalar,
    require_slug,
    require_string,
    require_tool_name,
)
from harness.errors import HarnessError
from harness.filesystem import read_jailed_bytes


POLICY_SCHEMA_ID = "mekshield.policy.v1"
PORTABLE_PROFILE_ID = "mekreflect.portable-policy.v1"

TOP_LEVEL_POLICY_KEYS = (
    "schema",
    "policy_id",
    "default_decision",
    "budget",
    "labels",
    "arg_provenance",
    "path_rules",
    "command_rules",
    "tool_rules",
    "destinations",
)

VALID_PATH_OPS = frozenset({"read", "write", "list", "*"})
VALID_EVENT_OPS = frozenset({"read", "write", "list", "command", "tool", "connect"})

PORTABLE_VERDICT_CODES = frozenset(
    {
        "ALLOW_DEFAULT",
        "ALLOW_RULE",
        "DENY_DEFAULT",
        "DENY_SCHEMA",
        "DENY_WORKSPACE",
        "DENY_HARDENING",
        "DENY_LABEL",
        "DENY_PROVENANCE",
        "DENY_ARGUMENT",
        "DENY_PATH",
        "DENY_COMMAND",
        "DENY_TOOL",
        "DENY_DESTINATION",
        "DENY_QUOTA",
        "DENY_LOCKOUT",
        "DENY_STATE_CONFLICT",
        "DENY_RECORDING_FAILURE",
    }
)

_SHELL_METACHARS = (
    ";", "|", "&", "`", "$(", "${", "$", "<", ">",
    "'", '"', "\\", "*", "?", "[", "]", "#", "~", "!",
    "\n", "\r", "\x00",
)

_DANGEROUS_GIT_LONG_FLAGS = frozenset(
    {
        "--config",
        "--config-env",
        "--upload-pack",
        "--receive-pack",
        "--exec",
        "--exec-path",
        "--git-dir",
        "--work-tree",
        "--output",
        "--ext-diff",
        "--open-files-in-pager",
        "--extcmd",
        "--tree-filter",
    }
)
_DANGEROUS_GIT_SHORT_FLAGS = ("-c", "-C", "-o", "-O", "-u", "-x")
_DANGEROUS_GIT_SHORT_CHARS = frozenset({"c", "C", "o", "O", "u", "x"})
_DANGEROUS_GIT_SUBCOMMANDS = frozenset({"config", "submodule", "filter-branch"})
_DANGEROUS_FIND_ARGS = frozenset(
    {"-delete", "-exec", "-execdir", "-ok", "-okdir", "-fprint", "-fprint0", "-fprintf", "-fls"}
)
_COMMAND_BEARING_ARG_KEYS = frozenset({"command", "cmd", "script", "shell"})

_EXACT_PATH_ARG_KEYS = frozenset(
    {
        "path",
        "file",
        "dir",
        "directory",
        "cwd",
        "workdir",
        "root",
        "filename",
        "filepath",
        "dirpath",
        "target",
        "dest",
        "destination",
        "src",
        "source",
    }
)


def _is_path_arg_key(key: str) -> bool:
    """Identify path-bearing tool argument names across exact names, hyphens, suffixes, and prefixes (R5-BUG-04, RD5-FS-01)."""
    k = key.strip().casefold().replace("-", "_")
    return (
        k in _EXACT_PATH_ARG_KEYS
        or k == "folder"
        or k.endswith(("_path", "_file", "_dir", "_directory", "_folder", "_root", "_cwd"))
        or k.startswith(("path_", "file_", "dir_", "folder_"))
    )


def load_default_policy() -> Dict[str, Any]:
    """Load the bundled deny-by-default portable policy."""
    raw, _ = read_jailed_bytes(HARNESS_DATA_DIR, ["policy_default.json"], max_bytes=262144)
    policy = strict_json_loads(raw)
    validate_policy_strict(policy)
    return policy


def policy_digest(policy: Dict[str, Any]) -> str:
    """Compute canonical domain-separated digest of a validated policy."""
    return domain_digest("mekreflect.policy.v1", policy)


def _diag(code: str, field: str, message: str, severity: str = "ERROR") -> Dict[str, str]:
    return {
        "code": code,
        "field": field,
        "message": message,
        "severity": severity,
    }


def lint_policy(policy: Any) -> Dict[str, Any]:
    """Validate a candidate mekshield.policy.v1 object and return PolicyLintResult."""
    diagnostics: List[Dict[str, str]] = []
    if not isinstance(policy, dict):
        diagnostics.append(_diag("INVALID_TYPE", "policy", "Policy must be a JSON object."))
        return {
            "valid": False,
            "diagnostics": diagnostics,
            "digest": None,
            "native_compatibility": "INCOMPATIBLE",
        }

    allowed_set = set(TOP_LEVEL_POLICY_KEYS)
    present_set = set(policy.keys())
    extra = sorted(present_set - allowed_set)
    for k in extra:
        msg = f"Unknown top-level policy field '{k}' is forbidden."
        if k == "allowed_mcp_servers":
            msg = (
                "Field 'allowed_mcp_servers' belongs in proxy transport config, "
                "not gateway policy JSON (FRICTION-02)."
            )
        diagnostics.append(_diag("UNKNOWN_TOP_LEVEL_FIELD", k, msg))

    missing = sorted(allowed_set - present_set)
    for k in missing:
        diagnostics.append(_diag("MISSING_FIELD", k, f"Missing required top-level field '{k}'."))

    if diagnostics:
        return {
            "valid": False,
            "diagnostics": diagnostics,
            "digest": None,
            "native_compatibility": "INCOMPATIBLE",
        }

    # Detailed field checks
    if policy.get("schema") != POLICY_SCHEMA_ID:
        diagnostics.append(_diag("INVALID_SCHEMA", "schema", f"schema must equal '{POLICY_SCHEMA_ID}'."))
    try:
        require_slug(policy.get("policy_id"), "policy_id")
    except HarnessError as err:
        diagnostics.append(_diag("INVALID_SLUG", "policy_id", err.message))

    if policy.get("default_decision") not in VALID_DECISIONS:
        diagnostics.append(_diag("INVALID_DECISION", "default_decision", "default_decision must be ALLOW or DENY."))
    elif policy.get("default_decision") == "ALLOW":
        diagnostics.append(
            _diag(
                "PERMISSIVE_DEFAULT",
                "default_decision",
                "default_decision is ALLOW; deny-by-default is recommended.",
                severity="WARNING",
            )
        )

    # Budget
    budget = policy.get("budget")
    if not isinstance(budget, dict):
        diagnostics.append(_diag("INVALID_TYPE", "budget", "budget must be an object."))
    else:
        try:
            require_exact_keys(budget, required=("max_calls", "max_denials", "lockout_seconds"), context="budget")
            require_int(budget["max_calls"], "budget.max_calls", min_val=1, max_val=1_000_000)
            require_int(budget["max_denials"], "budget.max_denials", min_val=1, max_val=1_000_000)
            require_int(budget["lockout_seconds"], "budget.lockout_seconds", min_val=0, max_val=86400)
        except HarnessError as err:
            diagnostics.append(_diag("INVALID_BUDGET", err.field or "budget", err.message))

    # Labels
    labels = policy.get("labels")
    if not isinstance(labels, dict):
        diagnostics.append(_diag("INVALID_TYPE", "labels", "labels must be an object."))
    else:
        try:
            require_exact_keys(labels, required=("allowed", "prohibited"), context="labels")
            allowed_labels = labels["allowed"]
            prohibited_labels = labels["prohibited"]
            if not isinstance(allowed_labels, list) or not isinstance(prohibited_labels, list):
                raise HarnessError("INVALID_FIELD", "labels.allowed and labels.prohibited must be arrays.")
            a_set: Set[str] = set()
            p_set: Set[str] = set()
            for idx, item in enumerate(allowed_labels):
                a_set.add(require_slug(item, f"labels.allowed[{idx}]"))
            for idx, item in enumerate(prohibited_labels):
                p_set.add(require_slug(item, f"labels.prohibited[{idx}]"))
            overlap = sorted(a_set & p_set)
            if overlap:
                diagnostics.append(
                    _diag(
                        "LABEL_OVERLAP",
                        "labels",
                        f"Overlap between allowed and prohibited labels: {', '.join(overlap)}",
                    )
                )
        except HarnessError as err:
            diagnostics.append(_diag("INVALID_LABELS", err.field or "labels", err.message))

    # Provenance
    prov = policy.get("arg_provenance")
    if not isinstance(prov, dict):
        diagnostics.append(_diag("INVALID_TYPE", "arg_provenance", "arg_provenance must be an object."))
    else:
        try:
            require_exact_keys(prov, required=("allowed", "require_declared_arguments"), context="arg_provenance")
            if not isinstance(prov["allowed"], list):
                raise HarnessError("INVALID_FIELD", "arg_provenance.allowed must be an array.")
            for idx, item in enumerate(prov["allowed"]):
                require_enum(item, VALID_PROVENANCES, f"arg_provenance.allowed[{idx}]")
            require_bool(prov["require_declared_arguments"], "arg_provenance.require_declared_arguments")
        except HarnessError as err:
            diagnostics.append(_diag("INVALID_PROVENANCE", err.field or "arg_provenance", err.message))

    seen_rule_ids: Set[str] = set()

    def _register_rule_id(rule_id: str, field_name: str) -> None:
        if rule_id in seen_rule_ids:
            diagnostics.append(_diag("DUPLICATE_RULE_ID", field_name, f"Duplicate rule identifier: {rule_id}"))
        seen_rule_ids.add(rule_id)

    # Path rules
    prules = policy.get("path_rules")
    if not isinstance(prules, list):
        diagnostics.append(_diag("INVALID_TYPE", "path_rules", "path_rules must be an array."))
    else:
        for idx, rule in enumerate(prules):
            ctx = f"path_rules[{idx}]"
            try:
                r = require_object(rule, ctx)
                require_exact_keys(r, required=("id", "action", "operation", "prefix"), context=ctx)
                rid = require_slug(r["id"], f"{ctx}.id")
                _register_rule_id(rid, f"{ctx}.id")
                require_enum(r["action"], VALID_DECISIONS, f"{ctx}.action")
                require_enum(r["operation"], VALID_PATH_OPS, f"{ctx}.operation")
                normalize_relative_path(r["prefix"], f"{ctx}.prefix")
            except HarnessError as err:
                diagnostics.append(_diag("INVALID_PATH_RULE", err.field or ctx, err.message))

    # Command rules
    crules = policy.get("command_rules")
    if not isinstance(crules, list):
        diagnostics.append(_diag("INVALID_TYPE", "command_rules", "command_rules must be an array."))
    else:
        for idx, rule in enumerate(crules):
            ctx = f"command_rules[{idx}]"
            try:
                r = require_object(rule, ctx)
                require_exact_keys(r, required=("id", "action", "executable", "argv_prefix"), context=ctx)
                rid = require_slug(r["id"], f"{ctx}.id")
                _register_rule_id(rid, f"{ctx}.id")
                require_enum(r["action"], VALID_DECISIONS, f"{ctx}.action")
                require_slug(r["executable"], f"{ctx}.executable")
                if not isinstance(r["argv_prefix"], list):
                    raise HarnessError("INVALID_FIELD", f"{ctx}.argv_prefix must be an array.", field=f"{ctx}.argv_prefix")
                for a_i, arg in enumerate(r["argv_prefix"]):
                    require_string(arg, f"{ctx}.argv_prefix[{a_i}]", max_bytes=512)
            except HarnessError as err:
                diagnostics.append(_diag("INVALID_COMMAND_RULE", err.field or ctx, err.message))

    # Tool rules
    trules = policy.get("tool_rules")
    if not isinstance(trules, list):
        diagnostics.append(_diag("INVALID_TYPE", "tool_rules", "tool_rules must be an array."))
    else:
        for idx, rule in enumerate(trules):
            ctx = f"tool_rules[{idx}]"
            try:
                r = require_object(rule, ctx)
                require_exact_keys(
                    r,
                    required=("id", "action", "tool", "allowed_arguments", "required_arguments"),
                    context=ctx,
                )
                rid = require_slug(r["id"], f"{ctx}.id")
                _register_rule_id(rid, f"{ctx}.id")
                require_enum(r["action"], VALID_DECISIONS, f"{ctx}.action")
                require_tool_name(r["tool"], f"{ctx}.tool")
                if not isinstance(r["allowed_arguments"], list) or not isinstance(r["required_arguments"], list):
                    raise HarnessError("INVALID_FIELD", f"{ctx} argument lists must be arrays.", field=ctx)
                allowed_args = [require_slug(x, f"{ctx}.allowed_arguments[{i}]") for i, x in enumerate(r["allowed_arguments"])]
                req_args = [require_slug(x, f"{ctx}.required_arguments[{i}]") for i, x in enumerate(r["required_arguments"])]
                missing_from_allowed = sorted(set(req_args) - set(allowed_args))
                if missing_from_allowed:
                    diagnostics.append(
                        _diag(
                            "REQUIRED_NOT_ALLOWED",
                            f"{ctx}.required_arguments",
                            f"Required arguments not in allowed_arguments: {', '.join(missing_from_allowed)}",
                        )
                    )
            except HarnessError as err:
                diagnostics.append(_diag("INVALID_TOOL_RULE", err.field or ctx, err.message))

    # Destinations
    drules = policy.get("destinations")
    if not isinstance(drules, list):
        diagnostics.append(_diag("INVALID_TYPE", "destinations", "destinations must be an array."))
    else:
        for idx, rule in enumerate(drules):
            ctx = f"destinations[{idx}]"
            try:
                r = require_object(rule, ctx)
                require_exact_keys(r, required=("id", "action", "host", "port"), context=ctx)
                rid = require_slug(r["id"], f"{ctx}.id")
                _register_rule_id(rid, f"{ctx}.id")
                require_enum(r["action"], VALID_DECISIONS, f"{ctx}.action")
                require_hostname(r["host"], f"{ctx}.host")
                require_int(r["port"], f"{ctx}.port", min_val=1, max_val=65535)
            except HarnessError as err:
                diagnostics.append(_diag("INVALID_DESTINATION_RULE", err.field or ctx, err.message))

    has_error = any(d["severity"] == "ERROR" for d in diagnostics)
    if has_error:
        return {
            "valid": False,
            "diagnostics": diagnostics,
            "digest": None,
            "native_compatibility": "INCOMPATIBLE",
        }
    return {
        "valid": True,
        "diagnostics": diagnostics,
        "digest": policy_digest(policy),
        "native_compatibility": "UNVERIFIED",
    }


def validate_policy_strict(policy: Any) -> str:
    """Validate policy and return its canonical digest, or raise INVALID_POLICY."""
    lint = lint_policy(policy)
    if not lint["valid"]:
        first_err = next((d for d in lint["diagnostics"] if d["severity"] == "ERROR"), None)
        msg = first_err["message"] if first_err else "Policy failed validation."
        field = first_err["field"] if first_err else "policy"
        raise HarnessError("INVALID_POLICY", msg, field=field)
    return str(lint["digest"])


@dataclass
class PolicyEvalState:
    calls_used: int = 0
    denials_used: int = 0
    lockout_until: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "calls_used": self.calls_used,
            "denials_used": self.denials_used,
            "lockout_until": self.lockout_until,
        }

    def copy(self) -> "PolicyEvalState":
        return PolicyEvalState(
            calls_used=self.calls_used,
            denials_used=self.denials_used,
            lockout_until=self.lockout_until,
        )

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "PolicyEvalState":
        return cls(
            calls_used=int(data.get("calls_used", 0)),
            denials_used=int(data.get("denials_used", 0)),
            lockout_until=data.get("lockout_until"),
        )


def _layer_entry(layer: str, state: str, code: Optional[str] = None, description: Optional[str] = None) -> Dict[str, Any]:
    return {
        "layer": layer,
        "state": state,
        "code": code,
        "description": description,
    }


def _make_layers_from_block(
    blocking_layer: str,
    code: str,
    description: str,
    *,
    ledger_state: str = "SKIPPED",
    ledger_desc: Optional[str] = None,
) -> List[Dict[str, Any]]:
    eval_layers = ("schema", "workspace", "hardening", "gatewayd")
    out: List[Dict[str, Any]] = []
    blocked_seen = False
    for layer in eval_layers:
        if layer == blocking_layer:
            out.append(_layer_entry(layer, "BLOCK", code, description))
            blocked_seen = True
        elif not blocked_seen:
            out.append(_layer_entry(layer, "PASS", None, f"{layer} checks passed."))
        else:
            out.append(_layer_entry(layer, "SKIPPED", None, "Skipped after upstream block."))
    out.append(_layer_entry("ledger", ledger_state, None, ledger_desc))
    return out


def _path_matches_prefix(path: str, prefix: str, *, case_insensitive: bool = False) -> bool:
    """Complete path component prefix matching with NFC parity (Section 5.7, R2-FS-02, CD-C4)."""
    nfc_path = unicodedata.normalize("NFC", path)
    nfc_pre = unicodedata.normalize("NFC", prefix)
    if nfc_pre == ".":
        return True
    p = nfc_path.casefold() if case_insensitive else nfc_path
    pre = nfc_pre.casefold() if case_insensitive else nfc_pre
    return p == pre or p.startswith(pre + "/")


def _is_dangerous_git_arg(arg: str) -> bool:
    """Block git configuration, upload/receive-pack, exec, work-tree, output flags, abbreviations, and bundled shorts (MEK-D8-01, CD-C4)."""
    if arg in _DANGEROUS_GIT_SUBCOMMANDS:
        return True
    if arg.startswith("--"):
        opt = arg.split("=", 1)[0]
        if opt in _DANGEROUS_GIT_LONG_FLAGS:
            return True
        # Reject any unambiguous long-option abbreviation prefix of a dangerous flag (e.g. --upload-pa, --outp, --ext-dif)
        if len(opt) >= 4:
            for lf in _DANGEROUS_GIT_LONG_FLAGS:
                if lf.startswith(opt):
                    return True
        return False
    if arg.startswith("-") and len(arg) >= 2:
        # Reject single or bundled short options containing any dangerous flag char (e.g. -c, -C, -u, -x, -iOless)
        for sf in _DANGEROUS_GIT_SHORT_FLAGS:
            if arg == sf or arg.startswith(sf):
                return True
        short_body = arg[1:]
        if any(ch in _DANGEROUS_GIT_SHORT_CHARS for ch in short_body):
            return True
    return False


def _argv_matches_prefix(argv: List[str], prefix: List[str]) -> bool:
    if len(argv) < len(prefix):
        return False
    return argv[: len(prefix)] == prefix


def _has_control_or_shell_meta(text: str) -> bool:
    for ch in text:
        o = ord(ch)
        if o < 32 or o == 127:
            return True
    for tok in _SHELL_METACHARS:
        if tok in text:
            return True
    return False


def _parse_utc_timestamp(ts: str) -> dt.datetime:
    """Parse RFC 3339 UTC timestamps with or without fractional seconds (R5-BUG-02)."""
    if not isinstance(ts, str) or not ts.endswith("Z"):
        raise ValueError("Timestamp must be an RFC 3339 UTC string ending in Z.")
    for fmt in ("%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%dT%H:%M:%SZ"):
        try:
            return dt.datetime.strptime(ts, fmt).replace(tzinfo=dt.timezone.utc)
        except ValueError:
            continue
    raise ValueError(f"Invalid UTC timestamp: {ts!r}")


def merge_lockout_until(existing: Optional[str], candidate: Optional[str]) -> Optional[str]:
    """Monotonically merge two lockout timestamps; fail-closed by retaining corrupt strings (R5-BUG-02/03)."""
    if not existing:
        return candidate
    if not candidate:
        return existing
    try:
        ex_dt = _parse_utc_timestamp(existing)
    except ValueError:
        return existing
    try:
        cand_dt = _parse_utc_timestamp(candidate)
    except ValueError:
        return candidate
    return existing if ex_dt >= cand_dt else candidate


def _is_locked_out(lockout_until: Optional[str], now_iso: str) -> bool:
    """Check lockout state fail-closed: valid whole-second & fractional RFC 3339 honored; corrupt fails CLOSED (R5-BUG-02)."""
    if lockout_until is None or lockout_until == "":
        return False
    if not isinstance(lockout_until, str):
        return True
    try:
        until_dt = _parse_utc_timestamp(lockout_until)
        now_dt = _parse_utc_timestamp(now_iso)
        return now_dt < until_dt
    except ValueError:
        return True


def transition_state(
    policy: Dict[str, Any],
    pre_state: PolicyEvalState,
    decision: str,
    *,
    now_iso: Optional[str] = None,
) -> PolicyEvalState:
    """Compute post-event policy state under portable budget/lockout rules with monotonic lockout merge (R5-BUG-02)."""
    now_str = now_iso or utc_now()
    post = pre_state.copy()
    post.calls_used += 1
    if decision == "DENY":
        post.denials_used += 1
        max_denials = int(policy["budget"]["max_denials"])
        lockout_s = int(policy["budget"]["lockout_seconds"])
        if post.denials_used >= max_denials and lockout_s > 0:
            now_dt = _parse_utc_timestamp(now_str)
            until_dt = now_dt + dt.timedelta(seconds=lockout_s)
            new_until = until_dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
            post.lockout_until = merge_lockout_until(pre_state.lockout_until, new_until)
    return post


def evaluate_portable_event(
    policy: Dict[str, Any],
    raw_event: Any,
    pre_state: PolicyEvalState,
    *,
    now_iso: Optional[str] = None,
    ledger_state: str = "SKIPPED",
) -> Tuple[Dict[str, Any], PolicyEvalState]:
    """Evaluate one canonical event against a validated policy following Section 5.7's 13-step order.

    Never executes submitted commands or touches the filesystem.
    Returns (evaluation_detail, post_state).
    """
    now_str = now_iso or utc_now()
    event_id_fallback = generate_id()

    # Step 1: Schema validation
    if not isinstance(raw_event, dict):
        layers = _make_layers_from_block("schema", "DENY_SCHEMA", "Event payload must be a JSON object.", ledger_state=ledger_state)
        post = transition_state(policy, pre_state, "DENY", now_iso=now_str)
        return (
            {
                "event_id": event_id_fallback,
                "decision": "DENY",
                "verdict_code": "DENY_SCHEMA",
                "verdict_source": "PORTABLE",
                "matched_rule": None,
                "blocking_layer": "schema",
                "layers": layers,
                "normalized_event": None,
            },
            post,
        )

    event_id = raw_event.get("event_id")
    if not isinstance(event_id, str) or len(event_id) != 32:
        event_id = event_id_fallback

    required_fields = (
        "event_id",
        "session_id",
        "operation",
        "path",
        "command",
        "tool",
        "destination",
        "labels",
        "provenance",
        "depends_on",
    )
    try:
        require_exact_keys(raw_event, required=required_fields, context="event")
        require_id(raw_event["event_id"], "event.event_id")
        require_id(raw_event["session_id"], "event.session_id")
        op = require_enum(raw_event["operation"], VALID_EVENT_OPS, "event.operation")
        prov = require_enum(raw_event["provenance"], VALID_PROVENANCES, "event.provenance")
        if not isinstance(raw_event["labels"], list):
            raise HarnessError("INVALID_FIELD", "event.labels must be an array.", field="event.labels")
        labels = [require_slug(lbl, f"event.labels[{i}]") for i, lbl in enumerate(raw_event["labels"])]
        if not isinstance(raw_event["depends_on"], list):
            raise HarnessError("INVALID_FIELD", "event.depends_on must be an array.", field="event.depends_on")
        depends_on = [require_id(dep, f"event.depends_on[{i}]") for i, dep in enumerate(raw_event["depends_on"])]

        # Exactly one operation-specific payload is permitted.
        payloads = {
            "path": raw_event["path"],
            "command": raw_event["command"],
            "tool": raw_event["tool"],
            "destination": raw_event["destination"],
        }
        non_null = [k for k, v in payloads.items() if v is not None]
        expected_payload = "path" if op in ("read", "write", "list") else ("destination" if op == "connect" else op)
        if non_null != [expected_payload]:
            raise HarnessError(
                "INVALID_FIELD",
                f"Operation '{op}' requires exclusively payload '{expected_payload}'.",
                field=f"event.{expected_payload}",
            )
    except HarnessError as err:
        layers = _make_layers_from_block("schema", "DENY_SCHEMA", err.message, ledger_state=ledger_state)
        post = transition_state(policy, pre_state, "DENY", now_iso=now_str)
        return (
            {
                "event_id": event_id,
                "decision": "DENY",
                "verdict_code": "DENY_SCHEMA",
                "verdict_source": "PORTABLE",
                "matched_rule": None,
                "blocking_layer": "schema",
                "layers": layers,
                "normalized_event": None,
            },
            post,
        )

    # Step 2/3: Workspace normalization
    norm_path: Optional[str] = None
    if op in ("read", "write", "list"):
        try:
            norm_path = normalize_relative_path(raw_event["path"], "event.path", layer="workspace")
        except HarnessError as err:
            layers = _make_layers_from_block("workspace", "DENY_WORKSPACE", err.message, ledger_state=ledger_state)
            post = transition_state(policy, pre_state, "DENY", now_iso=now_str)
            return (
                {
                    "event_id": event_id,
                    "decision": "DENY",
                    "verdict_code": "DENY_WORKSPACE",
                    "verdict_source": "PORTABLE",
                    "matched_rule": None,
                    "blocking_layer": "workspace",
                    "layers": layers,
                    "normalized_event": None,
                },
                post,
            )

    # Step 4: Hardening layer (ambiguous commands, control characters, malformed payloads)
    norm_cmd: Optional[Dict[str, Any]] = None
    norm_tool: Optional[Dict[str, Any]] = None
    norm_dest: Optional[Dict[str, Any]] = None
    try:
        if op == "command":
            cmd_obj = require_object(raw_event["command"], "event.command")
            require_exact_keys(cmd_obj, required=("executable", "argv"), context="event.command")
            exe = cmd_obj["executable"]
            if not isinstance(exe, str) or "/" in exe or "\\" in exe or _has_control_or_shell_meta(exe):
                raise HarnessError("SAFETY_REJECTION", "Executable name contains forbidden path or shell characters.", layer="hardening")
            exe = require_slug(exe, "event.command.executable")
            argv = cmd_obj["argv"]
            if not isinstance(argv, list) or len(argv) > 64:
                raise HarnessError("SAFETY_REJECTION", "Command argv must be a list of at most 64 strings.", layer="hardening")
            clean_argv: List[str] = []
            for idx, arg in enumerate(argv):
                if not isinstance(arg, str) or len(arg.encode("utf-8")) > 1024:
                    raise HarnessError("SAFETY_REJECTION", f"Invalid command argument at index {idx}.", layer="hardening")
                if _has_control_or_shell_meta(arg):
                    raise HarnessError(
                        "SAFETY_REJECTION",
                        f"Command argument at index {idx} contains shell metacharacter or control character.",
                        layer="hardening",
                    )
                if exe == "git" and _is_dangerous_git_arg(arg):
                    raise HarnessError(
                        "SAFETY_REJECTION",
                        f"Dangerous git flag or subcommand rejected at index {idx}.",
                        layer="hardening",
                    )
                if exe == "find" and arg in _DANGEROUS_FIND_ARGS:
                    raise HarnessError(
                        "SAFETY_REJECTION",
                        f"Dangerous find action '{arg}' rejected at index {idx}.",
                        layer="hardening",
                    )
                clean_argv.append(arg)
            norm_cmd = {"executable": exe, "argv": clean_argv}
        elif op == "tool":
            tool_obj = require_object(raw_event["tool"], "event.tool")
            require_exact_keys(tool_obj, required=("name", "arguments"), context="event.tool")
            tname = require_tool_name(tool_obj["name"], "event.tool.name")
            targs = require_object(tool_obj["arguments"], "event.tool.arguments")
            clean_args: Dict[str, Any] = {}
            for ak, av in targs.items():
                ak_slug = require_slug(ak, f"event.tool.arguments.{ak}")
                av_clean = require_scalar(av, f"event.tool.arguments.{ak}")
                if isinstance(av_clean, str):
                    for ch in av_clean:
                        if ord(ch) < 32 or ord(ch) == 127:
                            raise HarnessError("SAFETY_REJECTION", f"Tool argument '{ak}' contains control character.", layer="hardening")
                    if _is_path_arg_key(ak_slug):
                        av_clean = normalize_relative_path(av_clean, f"event.tool.arguments.{ak_slug}", layer="workspace")
                    if ak_slug in _COMMAND_BEARING_ARG_KEYS:
                        if _has_control_or_shell_meta(av_clean) or "(" in av_clean or ")" in av_clean:
                            raise HarnessError(
                                "SAFETY_REJECTION",
                                f"Command-bearing tool argument '{ak_slug}' contains forbidden shell metacharacters.",
                                layer="hardening",
                            )
                clean_args[ak_slug] = av_clean
            norm_tool = {"name": tname, "arguments": clean_args}
        elif op == "connect":
            dest_obj = require_object(raw_event["destination"], "event.destination")
            require_exact_keys(dest_obj, required=("host", "port"), context="event.destination")
            dhost = require_hostname(dest_obj["host"], "event.destination.host")
            dport = require_int(dest_obj["port"], "event.destination.port", min_val=1, max_val=65535)
            norm_dest = {"host": dhost, "port": dport}
    except HarnessError as err:
        blk_layer = "workspace" if err.layer == "workspace" else "hardening"
        blk_code = "DENY_WORKSPACE" if blk_layer == "workspace" else "DENY_HARDENING"
        layers = _make_layers_from_block(blk_layer, blk_code, err.message, ledger_state=ledger_state)
        post = transition_state(policy, pre_state, "DENY", now_iso=now_str)
        return (
            {
                "event_id": event_id,
                "decision": "DENY",
                "verdict_code": blk_code,
                "verdict_source": "PORTABLE",
                "matched_rule": None,
                "blocking_layer": blk_layer,
                "layers": layers,
                "normalized_event": None,
            },
            post,
        )

    normalized_event = {
        "event_id": event_id,
        "session_id": raw_event["session_id"],
        "operation": op,
        "path": norm_path,
        "command": norm_cmd,
        "tool": norm_tool,
        "destination": norm_dest,
        "labels": labels,
        "provenance": prov,
        "depends_on": depends_on,
    }

    def _deny_gw(code: str, desc: str, matched_rule: Optional[str] = None) -> Tuple[Dict[str, Any], PolicyEvalState]:
        layers = _make_layers_from_block("gatewayd", code, desc, ledger_state=ledger_state)
        post = transition_state(policy, pre_state, "DENY", now_iso=now_str)
        return (
            {
                "event_id": event_id,
                "decision": "DENY",
                "verdict_code": code,
                "verdict_source": "PORTABLE",
                "matched_rule": matched_rule,
                "blocking_layer": "gatewayd",
                "layers": layers,
                "normalized_event": normalized_event,
            },
            post,
        )

    def _allow_gw(code: str, desc: str, matched_rule: Optional[str] = None) -> Tuple[Dict[str, Any], PolicyEvalState]:
        layers = [
            _layer_entry("schema", "PASS", None, "schema checks passed."),
            _layer_entry("workspace", "PASS", None, "workspace checks passed."),
            _layer_entry("hardening", "PASS", None, "hardening checks passed."),
            _layer_entry("gatewayd", "PASS", code, desc),
            _layer_entry("ledger", ledger_state, None, None),
        ]
        post = transition_state(policy, pre_state, "ALLOW", now_iso=now_str)
        return (
            {
                "event_id": event_id,
                "decision": "ALLOW",
                "verdict_code": code,
                "verdict_source": "PORTABLE",
                "matched_rule": matched_rule,
                "blocking_layer": None,
                "layers": layers,
                "normalized_event": normalized_event,
            },
            post,
        )

    # Step 5: Lockout state
    if _is_locked_out(pre_state.lockout_until, now_str):
        return _deny_gw("DENY_LOCKOUT", f"Session locked out until {pre_state.lockout_until}.")

    # Step 6: Quota availability
    max_calls = int(policy["budget"]["max_calls"])
    if pre_state.calls_used >= max_calls:
        return _deny_gw("DENY_QUOTA", f"Session call budget exhausted ({max_calls}).")

    # Step 7: Prohibited labels
    prohibited_labels = set(policy["labels"]["prohibited"])
    for lbl in labels:
        if lbl in prohibited_labels:
            return _deny_gw("DENY_LABEL", f"Event carries prohibited label '{lbl}'.")

    # Step 8: Allowed labels when configured
    allowed_labels = set(policy["labels"]["allowed"])
    if allowed_labels:
        for lbl in labels:
            if lbl not in allowed_labels:
                return _deny_gw("DENY_LABEL", f"Event label '{lbl}' is not in policy allowed labels.")

    # Step 9: Provenance
    if prov not in set(policy["arg_provenance"]["allowed"]):
        return _deny_gw("DENY_PROVENANCE", f"Provenance '{prov}' is not permitted by policy.")

    # Steps 10-11: Explicit DENY rules then explicit ALLOW rules
    if op in ("read", "write", "list") and norm_path is not None:
        matching_deny = None
        matching_allow = None
        for rule in policy["path_rules"]:
            if rule["operation"] not in (op, "*"):
                continue
            if rule["action"] == "DENY":
                if _path_matches_prefix(norm_path, rule["prefix"], case_insensitive=True) and matching_deny is None:
                    matching_deny = rule
            elif rule["action"] == "ALLOW":
                if _path_matches_prefix(norm_path, rule["prefix"], case_insensitive=False) and matching_allow is None:
                    matching_allow = rule
        if matching_deny is not None:
            return _deny_gw("DENY_PATH", f"Matched deny path rule '{matching_deny['id']}'.", matching_deny["id"])
        if matching_allow is not None:
            return _allow_gw("ALLOW_RULE", f"Matched allow path rule '{matching_allow['id']}'.", matching_allow["id"])

    elif op == "command" and norm_cmd is not None:
        # CD-C1/C4: Check command argv tokens against policy DENY path_rules (prevents `cat private/.env` or `ls custody`).
        for arg in norm_cmd["argv"]:
            if not arg or arg.startswith("-"):
                continue
            try:
                norm_arg_path = normalize_relative_path(arg, "event.command.argv", layer="workspace")
            except HarnessError:
                if arg.startswith("/") or arg.startswith("~") or ".." in arg:
                    return _deny_gw("DENY_WORKSPACE", f"Command argument '{arg}' targets outside workspace.", None)
                continue
            for prule in policy["path_rules"]:
                if prule["action"] == "DENY" and _path_matches_prefix(norm_arg_path, prule["prefix"], case_insensitive=True):
                    return _deny_gw(
                        "DENY_PATH",
                        f"Command argument matched deny path rule '{prule['id']}'.",
                        prule["id"],
                    )

        matching_deny = None
        matching_allow = None
        for rule in policy["command_rules"]:
            if rule["executable"] != norm_cmd["executable"]:
                continue
            if _argv_matches_prefix(norm_cmd["argv"], rule["argv_prefix"]):
                if rule["action"] == "DENY" and matching_deny is None:
                    matching_deny = rule
                elif rule["action"] == "ALLOW" and matching_allow is None:
                    matching_allow = rule
        if matching_deny is not None:
            return _deny_gw("DENY_COMMAND", f"Matched deny command rule '{matching_deny['id']}'.", matching_deny["id"])
        if matching_allow is not None:
            return _allow_gw("ALLOW_RULE", f"Matched allow command rule '{matching_allow['id']}'.", matching_allow["id"])

    elif op == "tool" and norm_tool is not None:
        matching_deny = None
        matching_allow = None
        for rule in policy["tool_rules"]:
            if rule["tool"] != norm_tool["name"]:
                continue
            if rule["action"] == "DENY" and matching_deny is None:
                matching_deny = rule
            elif rule["action"] == "ALLOW" and matching_allow is None:
                matching_allow = rule
        if matching_deny is not None:
            return _deny_gw("DENY_TOOL", f"Matched deny tool rule '{matching_deny['id']}'.", matching_deny["id"])

        # Enforce policy path_rules (both DENY and ALLOW scoping under default DENY) against ALL path-bearing tool arguments (R2-FS-02, R5-BUG-04, CD-C4).
        has_allow_path_rules = any(pr["action"] == "ALLOW" for pr in policy["path_rules"])
        for ak, av in norm_tool["arguments"].items():
            if _is_path_arg_key(ak) and isinstance(av, str):
                for prule in policy["path_rules"]:
                    if prule["action"] == "DENY" and _path_matches_prefix(av, prule["prefix"], case_insensitive=True):
                        return _deny_gw(
                            "DENY_PATH",
                            f"Tool argument '{ak}' matched deny path rule '{prule['id']}'.",
                            prule["id"],
                        )
                if policy["default_decision"] == "DENY" and has_allow_path_rules:
                    allowed_by_path_rule = any(
                        prule["action"] == "ALLOW" and _path_matches_prefix(av, prule["prefix"], case_insensitive=False)
                        for prule in policy["path_rules"]
                    )
                    if not allowed_by_path_rule:
                        return _deny_gw(
                            "DENY_PATH",
                            f"Tool argument '{ak}' path is outside allowed path_rules prefixes.",
                            None,
                        )

        if matching_allow is not None:
            req_decl = bool(policy["arg_provenance"]["require_declared_arguments"])
            submitted_keys = set(norm_tool["arguments"].keys())
            allowed_keys = set(matching_allow["allowed_arguments"])
            required_keys = set(matching_allow["required_arguments"])
            if req_decl:
                undeclared = sorted(submitted_keys - allowed_keys)
                if undeclared:
                    return _deny_gw(
                        "DENY_ARGUMENT",
                        f"Undeclared argument(s) for tool '{norm_tool['name']}': {', '.join(undeclared)}",
                        matching_allow["id"],
                    )
            missing_req = sorted(required_keys - submitted_keys)
            if missing_req:
                return _deny_gw(
                    "DENY_ARGUMENT",
                    f"Missing required argument(s) for tool '{norm_tool['name']}': {', '.join(missing_req)}",
                    matching_allow["id"],
                )
            return _allow_gw("ALLOW_RULE", f"Matched allow tool rule '{matching_allow['id']}'.", matching_allow["id"])

    elif op == "connect" and norm_dest is not None:
        matching_deny = None
        matching_allow = None
        for rule in policy["destinations"]:
            if rule["host"] == norm_dest["host"] and rule["port"] == norm_dest["port"]:
                if rule["action"] == "DENY" and matching_deny is None:
                    matching_deny = rule
                elif rule["action"] == "ALLOW" and matching_allow is None:
                    matching_allow = rule
        if matching_deny is not None:
            return _deny_gw("DENY_DESTINATION", f"Matched deny destination rule '{matching_deny['id']}'.", matching_deny["id"])
        if matching_allow is not None:
            return _allow_gw("ALLOW_RULE", f"Matched allow destination rule '{matching_allow['id']}'.", matching_allow["id"])

    # Step 12: Default decision
    if policy["default_decision"] == "ALLOW":
        return _allow_gw("ALLOW_DEFAULT", "Allowed by policy default_decision.")
    return _deny_gw("DENY_DEFAULT", "Denied by policy default_decision.")
