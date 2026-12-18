"""Read-only Lean 4.36.0 checker and axiom_audit subprocess adapter (Section 5.16, 11.3, MEK-D8-05)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import pathlib
import re
from typing import Any, Dict, List, Optional, Tuple

from harness.adapters.base import require_available_engine
from harness.discovery import DiscoveredEngine
from harness.processes import DEADLINE_PROOF_CHECK, run_bounded_subprocess


_AXIOM_LINE_RE = re.compile(r"\b(propext|Quot\.sound|Classical\.choice|Lean\.ofReduceBool|Lean\.trustCompiler|sorryAx)\b")
_THEOREM_COUNT_RE = re.compile(r"(\d+)\s+(?:public|kernel|theorems|declarations)", re.IGNORECASE)
_KV_RE = re.compile(r"\b([a-z_]+)=(\d+)\b")


_SUMMARY_ANCHORED_RE = re.compile(r"^SUMMARY\b.*$")


def _parse_axiom_summary_line(stdout_text: str) -> Optional[Dict[str, int]]:
    """Parse structured SUMMARY key=int fields strictly from stdout requiring exactly one anchored SUMMARY line (CD-C4)."""
    matches: List[str] = []
    for line in stdout_text.splitlines():
        stripped = line.strip()
        if _SUMMARY_ANCHORED_RE.match(stripped):
            matches.append(stripped)
    if len(matches) != 1:
        return None
    pairs = {m.group(1): int(m.group(2)) for m in _KV_RE.finditer(matches[0])}
    return pairs if pairs else None


def run_axiom_audit_readonly(
    capabilities: Dict[str, DiscoveredEngine],
    project_dir: pathlib.Path,
) -> Dict[str, Any]:
    """Run compiled axiom_audit strictly read-only via lake env and verify single stdout SUMMARY line (MEK-D8-05, CD-C4)."""
    eng, exe_path = require_available_engine(capabilities, "axiom_audit")
    lake_bin = pathlib.Path.home() / ".elan" / "bin" / "lake"
    argv = [str(lake_bin), "env", str(exe_path)] if (lake_bin.is_file() and not lake_bin.is_symlink()) else [str(exe_path)]
    res = run_bounded_subprocess(
        argv,
        cwd=project_dir,
        timeout_s=DEADLINE_PROOF_CHECK,
        lean_profile=True,
    )
    stdout_text = res.stdout.decode("utf-8", errors="replace")
    combined = (res.stdout + b"\n" + res.stderr).decode("utf-8", errors="replace")
    axioms_set = set(_AXIOM_LINE_RE.findall(combined))

    summary = _parse_axiom_summary_line(stdout_text)
    summary_ok = False
    decl_count: Optional[int] = None
    if summary is not None:
        if summary.get("uses_propext", 0) > 0:
            axioms_set.add("propext")
        if summary.get("uses_quot", 0) > 0:
            axioms_set.add("Quot.sound")
        if summary.get("uses_choice", 0) > 0:
            axioms_set.add("Classical.choice")
        if summary.get("uses_sorry", 0) > 0:
            axioms_set.add("sorryAx")
        if summary.get("uses_native", 0) > 0:
            axioms_set.add("Lean.ofReduceBool")
        decl_count = summary.get("kernel_total", summary.get("authored_total"))
        summary_ok = bool(
            summary.get("bad", 1) == 0
            and summary.get("axiom_decls", 1) == 0
            and summary.get("opaque_decls", 1) == 0
            and summary.get("uses_sorry", 1) == 0
            and summary.get("uses_native", 1) == 0
        )
    else:
        decl_match = _THEOREM_COUNT_RE.search(combined)
        decl_count = int(decl_match.group(1)) if decl_match else None

    return {
        "ok": bool(res.returncode == 0 and summary_ok),
        "returncode": res.returncode,
        "summary": summary,
        "summary_ok": summary_ok,
        "reported_axioms": sorted(axioms_set),
        "checked_declarations": decl_count,
        "checker_digest": str(eng.executable_digest),
        "elapsed_ns": res.elapsed_ns,
    }


def _resolve_lake_for_checker(exe_path: pathlib.Path) -> pathlib.Path:
    if exe_path.name == "lake":
        return exe_path
    cand = exe_path.parent / "lake"
    if cand.is_file() and not cand.is_symlink():
        return cand
    return exe_path


def run_lake_no_build_check(
    capabilities: Dict[str, DiscoveredEngine],
    project_dir: pathlib.Path,
) -> Tuple[Optional[bool], Optional[str]]:
    """Run strictly read-only `lake build --no-build` to detect stale/missing .olean files without mutating repo."""
    if capabilities.get("leanchecker") is None or capabilities["leanchecker"].state != "AVAILABLE":
        return None, None
    _eng, checker_path = require_available_engine(capabilities, "leanchecker")
    lake_path = _resolve_lake_for_checker(checker_path)
    if lake_path.name != "lake":
        return None, "lake binary unavailable beside leanchecker"
    res = run_bounded_subprocess(
        [str(lake_path), "build", "--no-build"],
        cwd=project_dir,
        timeout_s=DEADLINE_PROOF_CHECK,
        lean_profile=True,
    )
    msg = (res.stdout + b"\n" + res.stderr).decode("utf-8", errors="replace").strip()
    first_line = msg.splitlines()[0][:200] if msg else None
    return (res.returncode == 0), first_line


def run_lake_check_readonly(
    capabilities: Dict[str, DiscoveredEngine],
    project_dir: pathlib.Path,
) -> Dict[str, Any]:
    """Run read-only Lean environment/toolchain and --no-build check, identifying exact checker invoked (P0-13)."""
    eng, checker_path = require_available_engine(capabilities, "leanchecker")
    lake_path = _resolve_lake_for_checker(checker_path)
    res = run_bounded_subprocess(
        [str(lake_path), "--version"],
        cwd=project_dir,
        timeout_s=DEADLINE_PROOF_CHECK,
        lean_profile=True,
    )
    combined = (res.stdout + b"\n" + res.stderr).decode("utf-8", errors="replace").strip()
    no_build_ok, no_build_msg = run_lake_no_build_check(capabilities, project_dir)
    return {
        "ok": bool(res.returncode == 0 and (no_build_ok is True)),
        "checker_invoked": "lake_no_build_check",
        "discovered_binary": checker_path.name,
        "full_kernel_recheck": False,
        "no_build_ok": no_build_ok,
        "no_build_message": no_build_msg,
        "toolchain_version": combined.splitlines()[0] if combined else None,
        "checker_digest": str(eng.executable_digest),
        "elapsed_ns": res.elapsed_ns,
    }
