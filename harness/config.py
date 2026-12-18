"""Runtime state layout, attachment configuration, and versioned Settings store."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import os
import pathlib
import platform
from dataclasses import dataclass
from typing import Any, Dict, Optional

from harness.canonical import canonical_json_bytes, strict_json_loads
from harness.contracts import (
    VALID_REQUESTED_MODES,
    require_bool,
    require_enum,
    require_exact_keys,
    require_int,
    require_object,
)
from harness.errors import HarnessError
from harness.filesystem import (
    _fd_resolved_path,
    atomic_write_private,
    ensure_private_dir,
    read_jailed_bytes,
    reject_untrusted_symlink_ancestors,
)


REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
HARNESS_DATA_DIR = REPO_ROOT / "harness" / "data"
HARNESS_TEMPLATES_DIR = REPO_ROOT / "harness" / "templates"
STUDIO_DIR = REPO_ROOT / "studio"
PIPELINES_RECIPES_DIR = REPO_ROOT / "pipelines" / "recipes"
PLUGINS_DIR = REPO_ROOT / "plugins"

STATE_SUBDIRS = (
    "policies",
    "sessions",
    "transactions",
    "idempotency",
    "ledgers",
    "runs",
    "artifacts",
    "passports",
    "attachments",
    "backups",
    "locks",
    "transport",
    "scratch",
)

VALID_THEMES = frozenset({"dark", "light", "hc", "system"})
VALID_DEPTHS = frozenset({"human", "harness", "proof"})


def host_platform_id() -> str:
    sys_name = platform.system().lower()
    if sys_name == "darwin":
        return "macos"
    return "linux"


def host_arch_id() -> str:
    mach = platform.machine().lower()
    if mach in ("arm64", "aarch64"):
        return "arm64"
    if mach in ("x86_64", "amd64"):
        return "x86_64"
    return "other"


@dataclass(frozen=True)
class HarnessConfig:
    repo_root: pathlib.Path
    state_dir: pathlib.Path
    requested_mode: str
    dist_dir: Optional[pathlib.Path]
    bin_dir: Optional[pathlib.Path]
    proofs_dir: Optional[pathlib.Path]
    bench_dir: Optional[pathlib.Path]
    audit_pack_dir: Optional[pathlib.Path]
    timeout_s: Optional[int] = None

    def subdir(self, name: str) -> pathlib.Path:
        if name not in STATE_SUBDIRS:
            raise HarnessError("INTERNAL_ERROR", f"Unknown state subdir: {name}")
        return ensure_private_dir(self.state_dir / name)


def _optional_env_path(var_name: str) -> Optional[pathlib.Path]:
    raw = os.environ.get(var_name, "").strip()
    if not raw:
        return None
    return pathlib.Path(raw).expanduser()


def _canonical_dir_path(path: pathlib.Path) -> str:
    """Resolve an existing directory via fd F_GETPATH / /proc/self/fd to avoid APFS casing mismatches (R2-FS-03)."""
    try:
        fd = os.open(str(path), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0))
    except OSError:
        return os.path.realpath(str(path))
    try:
        fp = _fd_resolved_path(fd)
        return os.path.realpath(fp) if fp is not None else os.path.realpath(str(path))
    finally:
        os.close(fd)


def _assert_outside_repo(raw_target: pathlib.Path) -> None:
    """Reject any target inside REPO_ROOT across case-insensitive APFS, symlinks, and missing subpaths (R2-FS-03)."""
    repo_canon = _canonical_dir_path(REPO_ROOT)

    # 1. Walk raw_target and every existing ancestor with os.path.samefile against REPO_ROOT.
    cur = raw_target
    seen: set[str] = set()
    deepest_existing: Optional[pathlib.Path] = None
    trailing: list[str] = []
    while True:
        s_cur = str(cur)
        if s_cur in seen:
            break
        seen.add(s_cur)
        try:
            os.lstat(cur)
            if deepest_existing is None:
                deepest_existing = cur
            if os.path.samefile(cur, REPO_ROOT):
                raise HarnessError(
                    "SAFETY_REJECTION",
                    "Runtime state directory must reside outside the MEKreflect repository.",
                )
        except FileNotFoundError:
            if deepest_existing is None:
                trailing.append(cur.name)
        except OSError:
            pass
        if cur.parent == cur:
            break
        cur = cur.parent

    # 2. Canonical F_GETPATH + casefolded containment check on Darwin / case-insensitive volumes.
    if deepest_existing is not None:
        base_canon = _canonical_dir_path(deepest_existing)
        target_canon = os.path.join(base_canon, *reversed(trailing)) if trailing else base_canon
    else:
        target_canon = os.path.realpath(str(raw_target))

    pairs = [(repo_canon, target_canon)]
    if platform.system() == "Darwin":
        pairs.append((repo_canon.casefold(), target_canon.casefold()))
    else:
        pairs.append((os.path.normcase(repo_canon), os.path.normcase(target_canon)))

    for r_cmp, t_cmp in pairs:
        try:
            common = os.path.commonpath([r_cmp, t_cmp])
        except ValueError:
            common = ""
        if common == r_cmp:
            raise HarnessError(
                "SAFETY_REJECTION",
                "Runtime state directory must reside outside the MEKreflect repository.",
            )


def resolve_state_dir(explicit: Optional[str] = None) -> pathlib.Path:
    raw = explicit if explicit else os.environ.get("MEKREFLECT_STATE_DIR", "").strip()
    if raw:
        raw_target = pathlib.Path(raw).expanduser()
    else:
        raw_target = pathlib.Path.home() / ".local" / "state" / "mekreflect"

    # Reject symlinks on the raw un-resolved path & existing ancestors BEFORE resolving (R2-FS-03).
    abs_target = reject_untrusted_symlink_ancestors(raw_target, check_leaf=True)
    # Runtime state MUST live outside the repository (Section 3.4 & R2-FS-03).
    _assert_outside_repo(abs_target)

    ensure_private_dir(abs_target)
    target = pathlib.Path(_canonical_dir_path(abs_target))
    _assert_outside_repo(target)
    for sub in STATE_SUBDIRS:
        ensure_private_dir(target / sub)
    return target


def build_config(
    *,
    requested_mode: str = "auto",
    state_dir: Optional[str] = None,
    dist_dir: Optional[pathlib.Path] = None,
    bin_dir: Optional[pathlib.Path] = None,
    proofs_dir: Optional[pathlib.Path] = None,
    bench_dir: Optional[pathlib.Path] = None,
    audit_pack_dir: Optional[pathlib.Path] = None,
    timeout_s: Optional[int] = None,
) -> HarnessConfig:
    mode = require_enum(requested_mode, VALID_REQUESTED_MODES, "mode")
    resolved_state = resolve_state_dir(state_dir)
    if mode == "portable":
        return HarnessConfig(
            repo_root=REPO_ROOT,
            state_dir=resolved_state,
            requested_mode=mode,
            dist_dir=None,
            bin_dir=None,
            proofs_dir=None,
            bench_dir=None,
            audit_pack_dir=None,
            timeout_s=timeout_s,
        )
    return HarnessConfig(
        repo_root=REPO_ROOT,
        state_dir=resolved_state,
        requested_mode=mode,
        dist_dir=dist_dir if dist_dir is not None else _optional_env_path("MEKREFLECT_DIST_DIR"),
        bin_dir=bin_dir if bin_dir is not None else _optional_env_path("MEKREFLECT_BIN_DIR"),
        proofs_dir=proofs_dir if proofs_dir is not None else _optional_env_path("MEKREFLECT_PROOFS_DIR"),
        bench_dir=bench_dir if bench_dir is not None else _optional_env_path("MEKREFLECT_BENCH_DIR"),
        audit_pack_dir=audit_pack_dir if audit_pack_dir is not None else _optional_env_path("MEKREFLECT_AUDIT_PACK_DIR"),
        timeout_s=timeout_s,
    )


def default_settings(requested_mode: str = "auto") -> Dict[str, Any]:
    return {
        "theme": "dark",
        "depth": "human",
        "requested_mode": requested_mode if requested_mode in VALID_REQUESTED_MODES else "auto",
        "reduced_motion": False,
        "revision": 1,
    }


def load_settings(state_dir: pathlib.Path, *, default_mode: str = "auto") -> Dict[str, Any]:
    path = state_dir / "settings.json"
    if not path.exists():
        initial = default_settings(default_mode)
        atomic_write_private(path, canonical_json_bytes(initial) + b"\n")
        return initial
    raw, _ = read_jailed_bytes(state_dir, ["settings.json"], max_bytes=16384)
    parsed = strict_json_loads(raw)
    obj = require_object(parsed, "settings")
    require_exact_keys(
        obj,
        required=("theme", "depth", "requested_mode", "reduced_motion", "revision"),
        context="settings",
    )
    return {
        "theme": require_enum(obj["theme"], VALID_THEMES, "theme"),
        "depth": require_enum(obj["depth"], VALID_DEPTHS, "depth"),
        "requested_mode": require_enum(obj["requested_mode"], VALID_REQUESTED_MODES, "requested_mode"),
        "reduced_motion": require_bool(obj["reduced_motion"], "reduced_motion"),
        "revision": require_int(obj["revision"], "revision", min_val=1),
    }


def update_settings(state_dir: pathlib.Path, payload: Dict[str, Any]) -> Dict[str, Any]:
    current = load_settings(state_dir)
    base_rev = require_int(payload.get("base_revision"), "base_revision", min_val=1)
    if base_rev != current["revision"]:
        raise HarnessError(
            "REVISION_CONFLICT",
            f"Settings revision conflict: expected {current['revision']}, got {base_rev}.",
            field="base_revision",
        )
    updated = {
        "theme": require_enum(payload.get("theme"), VALID_THEMES, "theme"),
        "depth": require_enum(payload.get("depth"), VALID_DEPTHS, "depth"),
        "requested_mode": require_enum(payload.get("requested_mode"), VALID_REQUESTED_MODES, "requested_mode"),
        "reduced_motion": require_bool(payload.get("reduced_motion"), "reduced_motion"),
        "revision": current["revision"] + 1,
    }
    atomic_write_private(state_dir / "settings.json", canonical_json_bytes(updated) + b"\n")
    return updated
