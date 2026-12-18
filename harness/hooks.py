"""IDE hook preview, CLI-confirmed atomic apply/restore, and host event evaluation (Section 4.6, 9.2-9.4, 11.1)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import json
import os
import pathlib
import stat
from typing import Any, Dict, List, Optional, Tuple

from harness.canonical import canonical_json_bytes, domain_digest, sha256_bytes, strict_json_loads, utc_now
from harness.config import PLUGINS_DIR, REPO_ROOT
from harness.contracts import (
    generate_id,
    normalize_relative_path,
    require_digest,
    require_id,
)
from harness.errors import HarnessError
from harness.evidence import make_evidence
from harness.filesystem import (
    atomic_write_jailed,
    atomic_write_private,
    ensure_private_dir,
    read_jailed_bytes,
    reject_untrusted_symlink_ancestors,
    unlink_jailed_file,
)
from harness.policy import (
    PolicyEvalState,
    _has_control_or_shell_meta,
    _make_layers_from_block,
    evaluate_portable_event,
    load_default_policy,
    policy_digest,
)


IDE_PROFILES: Dict[str, Dict[str, Any]] = {
    "antigravity": {
        "profile_file": "antigravity.json",
        "target_rel": ".agents/hooks.json",
        "enforcement": "ADVISORY",
        "description": "Google Antigravity workspace PreToolUse hook and MCP inspection profile (.agents/hooks.json; ADVISORY until native blocking bridge is qualified)",
    },
    "claude_code": {
        "profile_file": "claude_code.json",
        "target_rel": ".claude/settings.json",
        "enforcement": "HOST_BLOCKING",
        "description": "Claude Code PreToolUse blocking hook invoking plugins/claude/run.sh",
    },
    "codex": {
        "profile_file": "codex.toml",
        "target_rel": ".codex/mekreflect_hook.toml",
        "enforcement": "ADVISORY",
        "description": "Codex workspace hook configuration (HOST_BLOCKING only when native proxy is attached)",
    },
    "cursor": {
        "profile_file": "cursor.json",
        "target_rel": ".cursor/mekreflect_hooks.json",
        "enforcement": "ADVISORY",
        "description": "Cursor advisory workspace inspection hook configuration",
    },
    "windsurf": {
        "profile_file": "windsurf.json",
        "target_rel": ".windsurf/mekreflect_mcp.json",
        "enforcement": "ADVISORY",
        "description": "Windsurf advisory MCP bridge configuration",
    },
    "vscode": {
        "profile_file": "vscode.json",
        "target_rel": ".vscode/tasks.json",
        "enforcement": "MANUAL",
        "description": "Visual Studio Code manual workspace inspection task",
    },
    "claude_desktop": {
        "profile_file": "claude_desktop.json",
        "target_rel": ".claude/claude_desktop_mekreflect.json",
        "enforcement": "ADVISORY",
        "description": "Claude Desktop advisory MCP bridge configuration",
    },
    "zed": {
        "profile_file": "zed.json",
        "target_rel": ".zed/tasks.json",
        "enforcement": "MANUAL",
        "description": "Zed manual workspace inspection task",
    },
    "jetbrains": {
        "profile_file": "jetbrains.json",
        "target_rel": ".idea/mekreflect_tools.json",
        "enforcement": "MANUAL",
        "description": "JetBrains manual external tool configuration",
    },
    "neovim": {
        "profile_file": "neovim.json",
        "target_rel": ".nvim/mekreflect.json",
        "enforcement": "MANUAL",
        "description": "Neovim manual user command integration",
    },
}

MAX_HOOK_CONFIG_BYTES = 262144


def _harness_launcher_digest() -> str:
    try:
        raw, _ = read_jailed_bytes(REPO_ROOT, ["mekreflect"], max_bytes=65536)
        return sha256_bytes(raw)
    except HarnessError:
        return domain_digest("mekreflect.launcher.v1", {"name": "mekreflect"})


def _read_profile_template(ide: str) -> bytes:
    spec = IDE_PROFILES.get(ide)
    if spec is None:
        raise HarnessError("INVALID_FIELD", f"Unsupported IDE identifier: {ide}", field="ide")
    raw, _ = read_jailed_bytes(PLUGINS_DIR / "ide", [spec["profile_file"]], max_bytes=65536)
    return raw


def _validate_workspace_root(workspace: Optional[pathlib.Path]) -> pathlib.Path:
    raw_ws = workspace if workspace is not None else pathlib.Path.cwd()
    return reject_untrusted_symlink_ancestors(raw_ws, check_leaf=True)


def _ide_rel_parts(ide: str) -> List[str]:
    spec = IDE_PROFILES.get(ide)
    if spec is None:
        raise HarnessError("INVALID_FIELD", f"Unsupported IDE identifier: {ide}", field="ide")
    norm = normalize_relative_path(spec["target_rel"], "target_rel")
    return norm.split("/")


def _read_jailed_optional(ws: pathlib.Path, rel_parts: List[str]) -> Optional[bytes]:
    """Read target IDE config strictly through dir_fd + O_NOFOLLOW; return None ONLY if absent (R2-FS-01, MEK-D8-08)."""
    try:
        data, _ = read_jailed_bytes(ws, rel_parts, max_bytes=MAX_HOOK_CONFIG_BYTES)
        return data
    except HarnessError as err:
        if err.code == "NOT_FOUND":
            return None
        raise


_MEKREFLECT_CLAUDE_HOOK_ID = "mekreflect-claude-pretooluse-v1"
_MEKREFLECT_CLAUDE_LEGACY_CMDS = frozenset(
    {
        "${CLAUDE_PLUGIN_ROOT}/run.sh",
        "plugins/claude/run.sh",
    }
)


def _is_mekreflect_claude_hook_entry(entry: Any) -> bool:
    """Identify MEKreflect-owned Claude Code PreToolUse entries strictly by exact marker (CD-C1)."""
    if not isinstance(entry, dict):
        return False
    mid = entry.get("mekreflect_id")
    if isinstance(mid, str) and mid == _MEKREFLECT_CLAUDE_HOOK_ID:
        return True
    hooks_list = entry.get("hooks")
    if isinstance(hooks_list, list):
        for h in hooks_list:
            if isinstance(h, dict):
                cmd = str(h.get("command", "")).strip()
                if cmd in _MEKREFLECT_CLAUDE_LEGACY_CMDS or cmd.endswith("/plugins/claude/run.sh"):
                    return True
    return False


def _merge_tasks_array(existing_tasks: List[Any], template_tasks: List[Any]) -> Tuple[List[Any], List[str]]:
    """Merge VS Code / Zed tasks array by stable 'label' identity, preserving ALL existing user tasks (P0-15)."""
    merged = [item for item in existing_tasks]
    summary: List[str] = []
    label_to_idx: Dict[str, int] = {}
    for idx, item in enumerate(merged):
        if isinstance(item, dict) and isinstance(item.get("label"), str):
            label_to_idx[item["label"]] = idx
    for t_item in template_tasks:
        if isinstance(t_item, dict) and isinstance(t_item.get("label"), str):
            lbl = t_item["label"]
            if lbl in label_to_idx:
                merged[label_to_idx[lbl]] = t_item
                summary.append(f"update_task:{lbl}")
            else:
                merged.append(t_item)
                label_to_idx[lbl] = len(merged) - 1
                summary.append(f"add_task:{lbl}")
        elif t_item not in merged:
            merged.append(t_item)
    preserved = sum(1 for item in existing_tasks if not (isinstance(item, dict) and item.get("label") in {t.get("label") for t in template_tasks if isinstance(t, dict)}))
    if preserved > 0:
        summary.append(f"preserved_user_tasks:{preserved}")
    return merged, summary


def _merge_claude_pretooluse_array(existing_list: List[Any], template_list: List[Any]) -> Tuple[List[Any], List[str]]:
    """Merge Claude Code hooks.PreToolUse array preserving ALL existing user hooks (P0-15)."""
    merged: List[Any] = []
    preserved = 0
    replaced = False
    for item in existing_list:
        if _is_mekreflect_claude_hook_entry(item):
            if not replaced:
                merged.extend(template_list)
                replaced = True
        else:
            merged.append(item)
            preserved += 1
    if not replaced:
        merged.extend(template_list)
    summary = [f"{'updated' if replaced else 'added'}_claude_pretooluse_hook"]
    if preserved > 0:
        summary.append(f"preserved_user_hooks:{preserved}")
    return merged, summary


def _deep_merge_json_objects(
    existing_obj: Dict[str, Any],
    tmpl_obj: Dict[str, Any],
    *,
    path_prefix: str = "",
) -> Tuple[Dict[str, Any], List[str]]:
    merged = dict(existing_obj)
    ops: List[str] = []
    for k, v in tmpl_obj.items():
        full_k = f"{path_prefix}.{k}" if path_prefix else k
        prev = merged.get(k)
        if k == "tasks" and isinstance(v, list):
            if prev is None:
                merged[k] = list(v)
                ops.append(f"add:{full_k}")
            elif isinstance(prev, list):
                merged[k], sub_ops = _merge_tasks_array(prev, v)
                ops.extend(sub_ops)
            else:
                raise HarnessError(
                    "INVALID_ARTIFACT",
                    f"Existing '{full_k}' field is not an array; refusing to overwrite incompatible user config.",
                )
        elif full_k == "hooks.PreToolUse" and isinstance(v, list):
            if prev is None:
                merged[k] = list(v)
                ops.append(f"add:{full_k}")
            elif isinstance(prev, list):
                merged[k], sub_ops = _merge_claude_pretooluse_array(prev, v)
                ops.extend(sub_ops)
            else:
                raise HarnessError(
                    "INVALID_ARTIFACT",
                    "Existing 'hooks.PreToolUse' is not an array; refusing to overwrite incompatible user config.",
                )
        elif isinstance(v, dict):
            if prev is None:
                merged[k] = dict(v)
                ops.append(f"add:{full_k}")
            elif isinstance(prev, dict):
                merged[k], sub_ops = _deep_merge_json_objects(prev, v, path_prefix=full_k)
                ops.extend(sub_ops)
            else:
                raise HarnessError(
                    "INVALID_ARTIFACT",
                    f"Existing '{full_k}' field is not an object; refusing to overwrite incompatible user config.",
                )
        else:
            merged[k] = v
            ops.append(f"set:{full_k}")
    return merged, ops


def _merge_json_preserving_unrelated(existing_bytes: Optional[bytes], template_bytes: bytes) -> Tuple[bytes, List[str]]:
    """Merge JSON profile keys/arrays into existing config, rejecting invalid/JSONC syntax without overwriting (P0-15)."""
    tmpl_obj = strict_json_loads(template_bytes)
    if not isinstance(tmpl_obj, dict):
        raise HarnessError("INTERNAL_ERROR", "IDE profile template must be a JSON object.")
    if existing_bytes is None or not existing_bytes.strip():
        return (json.dumps(tmpl_obj, indent=2, sort_keys=True) + "\n").encode("utf-8"), ["create_from_template"]
    try:
        existing_obj = strict_json_loads(existing_bytes)
    except HarnessError as exc:
        raise HarnessError(
            "INVALID_ARTIFACT",
            "Existing user configuration is not strict JSON (possible JSONC comments or syntax error); refusing to overwrite.",
        ) from exc
    if not isinstance(existing_obj, dict):
        raise HarnessError(
            "INVALID_ARTIFACT",
            "Existing user configuration root is not a JSON object; refusing to overwrite.",
        )
    merged, ops = _deep_merge_json_objects(existing_obj, tmpl_obj)
    return (json.dumps(merged, indent=2, sort_keys=True) + "\n").encode("utf-8"), ops


def _verify_installed_registration(ide: str, existing_bytes: bytes) -> Tuple[bool, bool, str]:
    """Distinguish file presence (configured) from verified MEKreflect registration content (installed) (P0-16)."""
    spec = IDE_PROFILES[ide]
    if spec["profile_file"].endswith(".toml"):
        text = existing_bytes.decode("utf-8", errors="replace")
        has_reg = "[mekreflect]" in text and "mekreflect" in text
        return True, has_reg, "Verified [mekreflect] section in TOML config." if has_reg else "TOML file exists without [mekreflect] registration."
    try:
        obj = strict_json_loads(existing_bytes)
    except HarnessError:
        return False, False, "Existing target config is invalid JSON or JSONC; registration unverified."
    if not isinstance(obj, dict):
        return False, False, "Existing target config is not a JSON object."
    if ide == "antigravity":
        mek = obj.get("mekreflect")
        ptu = mek.get("PreToolUse") if isinstance(mek, dict) else None
        has_reg = isinstance(ptu, list) and any(
            isinstance(item, dict)
            and isinstance(item.get("hooks"), list)
            and any(
                isinstance(h, dict) and "mekreflect" in str(h.get("command", "")).lower()
                for h in item["hooks"]
            )
            for item in ptu
        )
        return True, has_reg, (
            "Verified Google Antigravity .agents/hooks.json MEKreflect PreToolUse registration."
            if has_reg
            else ".agents/hooks.json exists without MEKreflect PreToolUse hook registration."
        )
    if ide == "claude_code":
        hooks = obj.get("hooks")
        ptu = hooks.get("PreToolUse") if isinstance(hooks, dict) else None
        has_reg = isinstance(ptu, list) and any(_is_mekreflect_claude_hook_entry(item) for item in ptu)
        return True, has_reg, (
            "Verified PreToolUse MEKreflect hook registration."
            if has_reg
            else "Settings file exists without MEKreflect PreToolUse hook registration."
        )
    if ide == "vscode":
        tasks = obj.get("tasks")
        has_reg = isinstance(tasks, list) and any(
            isinstance(t, dict) and str(t.get("label", "")).startswith("MEKreflect:") for t in tasks
        )
        return True, has_reg, (
            "Verified MEKreflect VS Code task registration."
            if has_reg
            else "tasks.json exists without MEKreflect tasks."
        )
    if ide == "neovim":
        has_reg = obj.get("userCommand") == "MekreflectDoctor" or isinstance(obj.get("mekreflect"), dict)
        return True, has_reg, "Verified MEKreflect Neovim config." if has_reg else "Config exists without MEKreflect entry."
    has_reg = isinstance(obj.get("mekreflect"), dict)
    return True, has_reg, "Verified MEKreflect profile registration." if has_reg else "Config file exists without mekreflect registration."


def get_hook_inventory(workspace: Optional[pathlib.Path] = None) -> Dict[str, Any]:
    """Report supported, configured, installed, and qualified enforcement status honestly (P0-16)."""
    ws = _validate_workspace_root(workspace)
    claude_runner = PLUGINS_DIR / "claude" / "run.sh"
    claude_runner_ok = (
        claude_runner.is_file()
        and not claude_runner.is_symlink()
        and os.access(claude_runner, os.X_OK)
    )
    integrations: List[Dict[str, Any]] = []
    for ide, spec in IDE_PROFILES.items():
        rel_parts = _ide_rel_parts(ide)
        profile_exists = (PLUGINS_DIR / "ide" / spec["profile_file"]).is_file()
        configured = False
        installed = False
        diag = spec["description"]
        try:
            existing = _read_jailed_optional(ws, rel_parts)
            if existing is not None:
                configured, installed, diag = _verify_installed_registration(ide, existing)
        except HarnessError:
            configured = False
            installed = False
            diag = "Target config could not be safely inspected."

        qualified = bool(installed and (ide != "claude_code" or claude_runner_ok))
        if not profile_exists:
            active_enforcement = "UNAVAILABLE"
        elif not installed:
            active_enforcement = "NOT_INSTALLED"
        elif ide == "claude_code" and not claude_runner_ok:
            active_enforcement = "UNQUALIFIED"
        else:
            active_enforcement = spec["enforcement"]

        integrations.append(
            {
                "ide": ide,
                "supported": profile_exists,
                "configured": configured,
                "installed": installed,
                "qualified": qualified,
                "profile_enforcement": spec["enforcement"] if profile_exists else "UNAVAILABLE",
                "enforcement": active_enforcement,
                "diagnostic": diag,
            }
        )
    return {"integrations": integrations}


def _workspace_identity(ws: pathlib.Path) -> str:
    return domain_digest("mekreflect.hook-workspace.v1", {"workspace_real": os.path.realpath(str(ws))})


def preview_hook_plan(
    ide: str,
    *,
    workspace: Optional[pathlib.Path] = None,
) -> Dict[str, Any]:
    """Generate deterministic IntegrationPlan without modifying any file (Section 9.4, P0-15, R2-FS-01)."""
    if ide not in IDE_PROFILES:
        raise HarnessError("INVALID_FIELD", f"Unsupported IDE identifier: {ide}", field="ide")
    spec = IDE_PROFILES[ide]
    ws = _validate_workspace_root(workspace)
    rel_parts = _ide_rel_parts(ide)

    # Check parent directories and target leaf strictly through jailed dir_fd + O_NOFOLLOW.
    existing_bytes = _read_jailed_optional(ws, rel_parts)
    cur = ws
    for seg in rel_parts[:-1]:
        cur = cur / seg
        if cur.is_symlink():
            raise HarnessError("SAFETY_REJECTION", "Target IDE configuration parent directory is a symbolic link.")

    tmpl_bytes = _read_profile_template(ide)
    orig_digest = sha256_bytes(existing_bytes) if existing_bytes is not None else None

    if spec["profile_file"].endswith(".json"):
        proposed_bytes, merge_ops = _merge_json_preserving_unrelated(existing_bytes, tmpl_bytes)
    else:
        proposed_bytes = tmpl_bytes
        merge_ops = ["write_toml_profile"]

    proposed_digest = sha256_bytes(proposed_bytes)
    ws_ident = _workspace_identity(ws)
    target_identity = domain_digest(
        "mekreflect.hook-target.v1",
        {"ide": ide, "target_rel": spec["target_rel"], "workspace_identity": ws_ident},
    )
    h_digest = _harness_launcher_digest()

    changes: List[str] = []
    if orig_digest is None:
        changes.append(f"CREATE {spec['target_rel']} ({len(proposed_bytes)} bytes)")
    elif orig_digest == proposed_digest:
        changes.append(f"NOOP {spec['target_rel']} (already up to date)")
    else:
        changes.append(
            f"UPDATE {spec['target_rel']} ({', '.join(merge_ops)}; {len(proposed_bytes)} bytes)"
        )

    plan_body = {
        "ide": ide,
        "workspace_identity": ws_ident,
        "target_identity": target_identity,
        "original_digest": orig_digest,
        "proposed_digest": proposed_digest,
        "operations": changes,
        "harness_digest": h_digest,
    }
    plan_digest = domain_digest("mekreflect.hook-plan.v1", plan_body)

    return {
        "ide": ide,
        "plan_digest": plan_digest,
        "changes": changes,
        "conflict": False,
        "apply_instruction": f"./mekreflect hook apply --ide {ide} --plan-digest {plan_digest} --confirm",
        "plan_detail": {
            **plan_body,
            "plan_digest": plan_digest,
            "target_rel": spec["target_rel"],
        },
        "_proposed_bytes": proposed_bytes,
    }


def apply_hook_plan(
    state_dir: pathlib.Path,
    *,
    ide: str,
    plan_digest: str,
    confirm: bool,
    workspace: pathlib.Path,
) -> Dict[str, Any]:
    """CLI-only atomic hook apply requiring matching plan_digest and explicit confirmation (Section 9.4 & R2-FS-01)."""
    if not confirm:
        raise HarnessError("SAFETY_REJECTION", "Applying an IDE hook requires explicit --confirm.")
    require_digest(plan_digest, "plan_digest")

    ws = _validate_workspace_root(workspace)
    preview = preview_hook_plan(ide, workspace=ws)
    if preview["plan_digest"] != plan_digest:
        raise HarnessError(
            "REVISION_CONFLICT",
            f"Plan digest mismatch (expected {preview['plan_digest']}); target config may have changed since preview.",
            field="plan_digest",
        )

    spec = IDE_PROFILES[ide]
    rel_parts = _ide_rel_parts(ide)

    proposed_bytes: bytes = preview["_proposed_bytes"]
    backup_id = generate_id()
    backups_dir = ensure_private_dir(state_dir / "backups")

    orig_bytes = _read_jailed_optional(ws, rel_parts)
    existed = orig_bytes is not None
    orig_digest = sha256_bytes(orig_bytes) if orig_bytes is not None else None
    preview_orig_digest = preview["plan_detail"].get("original_digest")
    if orig_digest != preview_orig_digest:
        raise HarnessError(
            "REVISION_CONFLICT",
            "Target IDE config changed concurrently between preview and apply.",
            field="plan_digest",
        )

    preserve_mode = 0o600
    if existed:
        try:
            target_st = os.lstat(ws.joinpath(*rel_parts))
            if stat.S_ISREG(target_st.st_mode):
                preserve_mode = stat.S_IMODE(target_st.st_mode) & 0o644
                if (preserve_mode & 0o600) != 0o600:
                    preserve_mode |= 0o600
        except OSError:
            preserve_mode = 0o600

    if existed and orig_bytes is not None:
        atomic_write_private(backups_dir / f"{backup_id}.bak", orig_bytes)

    # Create missing parent dirs and atomically replace target strictly inside workspace dir_fd jail (R2-FS-01).
    written_digest = atomic_write_jailed(
        ws,
        rel_parts,
        proposed_bytes,
        mode=preserve_mode,
        dir_mode=0o700,
        verify_readback=True,
    )

    backup_meta = {
        "backup_id": backup_id,
        "ide": ide,
        "workspace_identity": _workspace_identity(ws),
        "target_rel": spec["target_rel"],
        "existed": existed,
        "original_digest": orig_digest,
        "installed_digest": written_digest,
        "plan_digest": plan_digest,
        "created_at": utc_now(),
    }
    atomic_write_private(backups_dir / f"{backup_id}.meta.json", canonical_json_bytes(backup_meta) + b"\n")
    return backup_meta


def restore_hook_backup(
    state_dir: pathlib.Path,
    *,
    ide: str,
    backup_id: str,
    confirm: bool,
    workspace: pathlib.Path,
) -> Dict[str, Any]:
    """CLI-only hook restore with exact profile target_rel binding and dir_fd jailed write/unlink (R2-FS-01)."""
    if not confirm:
        raise HarnessError("SAFETY_REJECTION", "Restoring an IDE hook requires explicit --confirm.")
    require_id(backup_id, "backup_id")
    if ide not in IDE_PROFILES:
        raise HarnessError("INVALID_FIELD", f"Unsupported IDE identifier: {ide}", field="ide")

    ws = _validate_workspace_root(workspace)
    backups_dir = ensure_private_dir(state_dir / "backups")
    mname = f"{backup_id}.meta.json"
    if not (backups_dir / mname).exists():
        raise HarnessError("NOT_FOUND", f"Backup '{backup_id}' not found.")
    raw_meta, _ = read_jailed_bytes(backups_dir, [mname], max_bytes=32768)
    meta = strict_json_loads(raw_meta)
    if not isinstance(meta, dict):
        raise HarnessError("INVALID_ARTIFACT", "Backup metadata must be a JSON object.")
    if meta.get("ide") != ide:
        raise HarnessError("REVISION_CONFLICT", f"Backup '{backup_id}' belongs to IDE '{meta.get('ide')}', not '{ide}'.")

    # P0-15: Require exact workspace binding so a backup cannot be restored into a different workspace!
    ws_ident = _workspace_identity(ws)
    if meta.get("workspace_identity") != ws_ident:
        raise HarnessError(
            "REVISION_CONFLICT",
            "Backup workspace binding does not match target workspace; refusing cross-workspace restore.",
        )

    expected_rel = IDE_PROFILES[ide]["target_rel"]
    meta_rel = meta.get("target_rel")
    if not isinstance(meta_rel, str) or meta_rel != expected_rel:
        raise HarnessError(
            "SAFETY_REJECTION",
            "Backup metadata target_rel does not match authoritative IDE profile.",
        )
    rel_parts = normalize_relative_path(meta_rel, "target_rel").split("/")

    cur_bytes = _read_jailed_optional(ws, rel_parts)
    if cur_bytes is None:
        raise HarnessError("REVISION_CONFLICT", "Target configuration was externally deleted; refusing blind restore.")

    cur_digest = sha256_bytes(cur_bytes)
    if cur_digest != meta.get("installed_digest"):
        raise HarnessError(
            "REVISION_CONFLICT",
            "Target configuration was externally edited after apply; refusing automatic overwrite.",
        )

    if meta.get("existed"):
        bak_bytes, _ = read_jailed_bytes(backups_dir, [f"{backup_id}.bak"], max_bytes=MAX_HOOK_CONFIG_BYTES)
        # P0-15: Verify backup payload digest matches recorded original_digest before applying!
        if sha256_bytes(bak_bytes) != meta.get("original_digest"):
            raise HarnessError(
                "INVALID_ARTIFACT",
                "Backup payload digest does not match recorded original_digest; refusing restore.",
            )
        restored_digest = atomic_write_jailed(
            ws,
            rel_parts,
            bak_bytes,
            mode=0o600,
            dir_mode=0o700,
            verify_readback=True,
        )
    else:
        unlink_jailed_file(ws, rel_parts)
        restored_digest = None

    return {
        "backup_id": backup_id,
        "ide": ide,
        "restored": True,
        "restored_digest": restored_digest,
    }


def _fail_closed_hardening_hook_result(
    reason: str,
    *,
    policy_dig: str,
    session_id: str,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    layers = _make_layers_from_block("hardening", "DENY_HARDENING", reason, ledger_state="SKIPPED")
    host_response = {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": f"MEKreflect denied (DENY_HARDENING at hardening): {reason}",
        }
    }
    result = {
        "decision": "DENY",
        "verdict_code": "DENY_HARDENING",
        "blocking_layer": "hardening",
        "layers": layers,
        "matched_rule": None,
        "host_response": host_response,
    }
    ev = make_evidence(
        e1={
            "kind": "E1-PORTABLE-DRYRUN",
            "status": "VERIFIED",
            "transcript_independent": False,
            "policy_digest": policy_dig,
            "session_id": session_id,
        }
    )
    return result, ev


_DISALLOWED_HOOK_WRAPPERS = frozenset({"env", "xargs", "npx", "nohup", "timeout", "stdbuf", "nice"})


def _relativize_host_path(raw_path: str, base_cwd: Optional[str]) -> str:
    """Convert an absolute host file_path strictly inside base_cwd into a workspace-relative POSIX path (CD-C1)."""
    if not raw_path or not raw_path.startswith("/") or not base_cwd or not base_cwd.startswith("/"):
        return raw_path
    if "\x00" in raw_path or "\x00" in base_cwd:
        return raw_path
    try:
        root_real = os.path.realpath(base_cwd)
        target_real = os.path.realpath(raw_path)
        common = os.path.commonpath([root_real, target_real])
    except ValueError:
        return raw_path
    if common != root_real:
        return raw_path
    rel = os.path.relpath(target_real, root_real).replace("\\", "/")
    return "." if rel == "." else rel


def _load_hook_eval_state(state_dir: pathlib.Path, sess_id: str) -> PolicyEvalState:
    sdir = ensure_private_dir(state_dir / "sessions")
    fname = f"hook_state_{sess_id}.json"
    fpath = sdir / fname
    if not fpath.exists():
        return PolicyEvalState()
    try:
        raw, _ = read_jailed_bytes(sdir, [fname], max_bytes=16384)
        obj = strict_json_loads(raw)
        if not isinstance(obj, dict):
            return PolicyEvalState()
        return PolicyEvalState(
            calls_used=max(0, int(obj.get("calls_used", 0))),
            denials_used=max(0, int(obj.get("denials_used", 0))),
            lockout_until=obj.get("lockout_until") if isinstance(obj.get("lockout_until"), str) else None,
        )
    except (HarnessError, ValueError, TypeError):
        return PolicyEvalState()


def _save_hook_eval_state(state_dir: pathlib.Path, sess_id: str, st: PolicyEvalState) -> None:
    sdir = ensure_private_dir(state_dir / "sessions")
    payload = {
        "session_id": sess_id,
        "calls_used": int(st.calls_used),
        "denials_used": int(st.denials_used),
        "lockout_until": st.lockout_until,
    }
    atomic_write_private(sdir / f"hook_state_{sess_id}.json", canonical_json_bytes(payload) + b"\n")


def evaluate_hook_stdin_event(
    raw_input: bytes,
    *,
    policy: Optional[Dict[str, Any]] = None,
    session_id: Optional[str] = None,
    state_dir: Optional[pathlib.Path] = None,
    workspace: Optional[pathlib.Path] = None,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Evaluate a normalized policy event (or Claude Code PreToolUse payload) from stdin without executing it."""
    parsed = strict_json_loads(raw_input)
    if not isinstance(parsed, dict):
        raise HarnessError("INVALID_REQUEST", "Hook stdin input must be a JSON object.")

    active_policy = policy if policy is not None else load_default_policy()
    p_dig = policy_digest(active_policy)
    raw_sid = session_id or (parsed.get("session_id") if isinstance(parsed.get("session_id"), str) else None)
    if raw_sid and len(raw_sid) == 32 and all(ch in "0123456789abcdef" for ch in raw_sid):
        sess_id = raw_sid
    elif raw_sid:
        sess_id = domain_digest("mekreflect.hook-session.v1", {"raw_sid": raw_sid})[:32]
    else:
        sess_id = generate_id()

    env_cwd = parsed.get("cwd") if isinstance(parsed.get("cwd"), str) else None
    base_cwd = str(workspace.resolve()) if workspace is not None else env_cwd

    # Support either canonical MEKreflect Event or strict Claude Code PreToolUse host envelope (P0-16, CD-C1).
    if "hook_event_name" in parsed or "tool_name" in parsed or "tool_input" in parsed:
        hook_ev_name = parsed.get("hook_event_name")
        if hook_ev_name != "PreToolUse":
            return _fail_closed_hardening_hook_result(
                "Malformed or unsupported host hook envelope: exact hook_event_name=='PreToolUse' is required.",
                policy_dig=p_dig,
                session_id=sess_id,
            )
        raw_tool_name = parsed.get("tool_name")
        if not isinstance(raw_tool_name, str) or not raw_tool_name.strip():
            return _fail_closed_hardening_hook_result(
                "Malformed host hook envelope: non-empty string tool_name is required.",
                policy_dig=p_dig,
                session_id=sess_id,
            )
        raw_tool_input = parsed.get("tool_input")
        if not isinstance(raw_tool_input, dict):
            return _fail_closed_hardening_hook_result(
                "Malformed host hook envelope: object tool_input is required.",
                policy_dig=p_dig,
                session_id=sess_id,
            )
        tool_name = raw_tool_name.strip().lower()
        tool_input = dict(raw_tool_input)
        if tool_name in ("bash", "shell"):
            raw_cmd = tool_input.get("command")
            if not isinstance(raw_cmd, str) or not raw_cmd.strip():
                return _fail_closed_hardening_hook_result(
                    "Empty or non-string shell command rejected.",
                    policy_dig=p_dig,
                    session_id=sess_id,
                )
            # Reject newlines, tabs, control chars, subshells, and shell metacharacters BEFORE splitting (MEK-D8-01).
            if _has_control_or_shell_meta(raw_cmd) or "(" in raw_cmd or ")" in raw_cmd:
                return _fail_closed_hardening_hook_result(
                    "Raw shell command contains newline, control character, subshell, quote, glob, or shell metacharacter.",
                    policy_dig=p_dig,
                    session_id=sess_id,
                )
            if any(ch in ("\t", "\v", "\f") for ch in raw_cmd):
                return _fail_closed_hardening_hook_result(
                    "Raw shell command contains non-space whitespace character.",
                    policy_dig=p_dig,
                    session_id=sess_id,
                )
            # Split strictly on ASCII space ' '
            parts = [tok for tok in raw_cmd.split(" ") if tok]
            if not parts:
                return _fail_closed_hardening_hook_result(
                    "Empty shell command rejected.",
                    policy_dig=p_dig,
                    session_id=sess_id,
                )
            exe = parts[0]
            if pathlib.Path(exe).name in _DISALLOWED_HOOK_WRAPPERS:
                return _fail_closed_hardening_hook_result(
                    f"Command wrapper executable '{exe}' is forbidden in hook shell evaluation.",
                    policy_dig=p_dig,
                    session_id=sess_id,
                )
            argv = [_relativize_host_path(tok, base_cwd) if tok.startswith("/") else tok for tok in parts[1:]]
            event = {
                "event_id": generate_id(),
                "session_id": sess_id,
                "operation": "command",
                "path": None,
                "command": {"executable": exe, "argv": argv},
                "tool": None,
                "destination": None,
                "labels": ["workspace"],
                "provenance": "USER",
                "depends_on": [],
            }
        elif tool_name in ("read", "write", "edit", "view_file"):
            op = "write" if tool_name in ("write", "edit") else "read"
            raw_fp = str(tool_input.get("file_path") or tool_input.get("path") or "")
            rel_fp = _relativize_host_path(raw_fp, base_cwd)
            event = {
                "event_id": generate_id(),
                "session_id": sess_id,
                "operation": op,
                "path": rel_fp,
                "command": None,
                "tool": None,
                "destination": None,
                "labels": ["workspace"],
                "provenance": "USER",
                "depends_on": [],
            }
        else:
            norm_args: Dict[str, Any] = {}
            for ak, av in tool_input.items():
                if isinstance(av, str) and av.startswith("/") and ak.lower() in ("path", "file_path", "dir", "directory", "cwd"):
                    norm_args[ak] = _relativize_host_path(av, base_cwd)
                else:
                    norm_args[ak] = av
            event = {
                "event_id": generate_id(),
                "session_id": sess_id,
                "operation": "tool",
                "path": None,
                "command": None,
                "tool": {"name": tool_name or "unknown_tool", "arguments": norm_args},
                "destination": None,
                "labels": ["workspace"],
                "provenance": "USER",
                "depends_on": [],
            }
    else:
        event = dict(parsed)
        if "event_id" not in event:
            event["event_id"] = generate_id()
        if "session_id" not in event:
            event["session_id"] = sess_id

    if state_dir is not None:
        from harness.transactions import acquire_namespace_lock

        with acquire_namespace_lock(state_dir, f"hook_{sess_id}"):
            pre_st = _load_hook_eval_state(state_dir, sess_id)
            detail, post_st = evaluate_portable_event(active_policy, event, pre_st, ledger_state="SKIPPED")
            _save_hook_eval_state(state_dir, sess_id, post_st)
    else:
        detail, _post = evaluate_portable_event(active_policy, event, PolicyEvalState(), ledger_state="SKIPPED")
    is_deny = detail["decision"] == "DENY"

    # Claude Code PreToolUse blocking hookSpecificOutput mapping (Section 9.3)
    host_response: Dict[str, Any] = {}
    if is_deny:
        host_response = {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": f"MEKreflect denied ({detail['verdict_code']} at {detail['blocking_layer']}).",
            }
        }

    result = {
        "decision": detail["decision"],
        "verdict_code": detail["verdict_code"],
        "blocking_layer": detail["blocking_layer"],
        "layers": detail["layers"],
        "matched_rule": detail["matched_rule"],
        "host_response": host_response,
    }
    ev = make_evidence(
        e1={
            "kind": "E1-PORTABLE-DRYRUN",
            "status": "VERIFIED",
            "transcript_independent": False,
            "policy_digest": p_dig,
            "session_id": sess_id,
        }
    )
    return result, ev
