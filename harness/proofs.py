"""Read-only Proof Flight-Deck and Lean 4 lexical sorry/admit scanner (Section 5.16)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import hashlib
import os
import pathlib
import unicodedata
from typing import Any, Dict, List, Optional, Tuple

from harness.adapters.lean import run_axiom_audit_readonly, run_lake_check_readonly, run_lake_no_build_check
from harness.canonical import domain_digest, utc_now
from harness.config import HarnessConfig
from harness.discovery import DiscoveredEngine
from harness.errors import HarnessError
from harness.evidence import make_evidence
from harness.filesystem import read_jailed_bytes
from harness.processes import DEADLINE_DISCOVERY_PROBE, run_bounded_subprocess


APPROVED_CONSTRUCTIVE_AXIOMS = frozenset({"propext", "Quot.sound"})
APPROVED_CLASSICAL_AXIOMS = frozenset({"propext", "Quot.sound", "Classical.choice"})
FORBIDDEN_PROOF_AXIOMS = frozenset({"sorryAx", "Lean.ofReduceBool", "Lean.trustCompiler"})


def evaluate_axiom_audit_status(
    *,
    audit_ok: bool,
    sorry_cnt: int,
    admit_cnt: int,
    reported_axioms: List[str],
) -> Tuple[str, List[str]]:
    """Enforce strict E2+ honesty on axiom_audit verification (QA-BE-06)."""
    extra_blockers: List[str] = []
    if not audit_ok:
        extra_blockers.append("axiom_audit process returned non-zero exit status.")
    if sorry_cnt > 0:
        extra_blockers.append(f"Lexical scan detected {sorry_cnt} unresolved sorry occurrence(s).")
    if admit_cnt > 0:
        extra_blockers.append(f"Lexical scan detected {admit_cnt} unresolved admit occurrence(s).")
    forbidden_found = sorted(set(reported_axioms) & FORBIDDEN_PROOF_AXIOMS)
    if forbidden_found:
        extra_blockers.append(f"Forbidden unsound or unverified axiom(s) reported: {', '.join(forbidden_found)}.")
    if extra_blockers:
        return "FAILED", extra_blockers
    return "VERIFIED", []


_LEAN_INVISIBLE_CODEPOINTS = frozenset(
    {
        0x00AD,  # SOFT HYPHEN
        0x034F,  # COMBINING GRAPHEME JOINER
        0x061C,  # ARABIC LETTER MARK
        0x115F,  # HANGUL CHOSEONG FILLER
        0x1160,  # HANGUL JUNGSEONG FILLER
        0x17B4,  # KHMER VOWEL INHERENT AQ
        0x17B5,  # KHMER VOWEL INHERENT AA
        0x180E,  # MONGOLIAN VOWEL SEPARATOR
        0x200B,  # ZERO WIDTH SPACE
        0x200C,  # ZERO WIDTH NON-JOINER
        0x200D,  # ZERO WIDTH JOINER
        0x200E,  # LEFT-TO-RIGHT MARK
        0x200F,  # RIGHT-TO-LEFT MARK
        0x202A,  # LEFT-TO-RIGHT EMBEDDING
        0x202B,  # RIGHT-TO-LEFT EMBEDDING
        0x202C,  # POP DIRECTIONAL FORMATTING
        0x202D,  # LEFT-TO-RIGHT OVERRIDE
        0x202E,  # RIGHT-TO-LEFT OVERRIDE
        0x2060,  # WORD JOINER
        0x2066,  # LEFT-TO-RIGHT ISOLATE
        0x2067,  # RIGHT-TO-LEFT ISOLATE
        0x2068,  # FIRST STRONG ISOLATE
        0x2069,  # POP DIRECTIONAL ISOLATE
        0x2800,  # BRAILLE PATTERN BLANK
        0x3164,  # HANGUL FILLER
        0xFEFF,  # ZERO WIDTH NO-BREAK SPACE / BOM
        0xFFA0,  # HALFWIDTH HANGUL FILLER
    }
)

_LEAN_GREEK_LOOKALIKES = frozenset(
    {
        0x0391, 0x0392, 0x0395, 0x0396, 0x0397, 0x0399, 0x039A, 0x039C,
        0x039D, 0x039F, 0x03A1, 0x03A4, 0x03A5, 0x03A7,
        0x03B1, 0x03B5, 0x03B9, 0x03BA, 0x03BD, 0x03BF, 0x03C1, 0x03C4,
        0x03C5, 0x03C7,
        0x0130, 0x0131, 0x017F,
    }
)


def _scan_lean_unicode_anomalies(source: str) -> List[str]:
    """Fail-closed MEK-SecTok/2 Unicode hygiene gate blocking invisible, Bidi, tag, filler, Cyrillic, and mixed-script spoofs."""
    hits: List[str] = []
    try:
        source.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        return [f"INVALID_SURROGATE:{exc.reason}"]

    line_no = 1
    n = len(source)
    i = 0
    while i < n:
        ch = source[i]
        cp = ord(ch)
        if ch == "\n":
            line_no += 1
            i += 1
            continue
        if ch in ("\t", "\r"):
            i += 1
            continue
        cat = unicodedata.category(ch)
        if cp in _LEAN_INVISIBLE_CODEPOINTS:
            hits.append(f"L{line_no}:INVISIBLE_OR_BIDI:U+{cp:04X}")
        elif 0xE0000 <= cp <= 0xE007F:
            hits.append(f"L{line_no}:UNICODE_TAG:U+{cp:04X}")
        elif (0xFE00 <= cp <= 0xFE0F) or (0xE0100 <= cp <= 0xE01EF):
            hits.append(f"L{line_no}:VARIATION_SELECTOR:U+{cp:04X}")
        elif cat in ("Cc", "Cf", "Cs", "Zl", "Zp"):
            hits.append(f"L{line_no}:CONTROL_OR_FORMAT({cat}):U+{cp:04X}")
        elif cat in ("Mn", "Mc"):
            hits.append(f"L{line_no}:COMBINING_MARK({cat}):U+{cp:04X}")
        elif 0xFF01 <= cp <= 0xFF5E:
            hits.append(f"L{line_no}:FULLWIDTH_ASCII:U+{cp:04X}")
        elif 0x0400 <= cp <= 0x052F:
            hits.append(f"L{line_no}:CYRILLIC_CONFUSABLE:U+{cp:04X}")
        elif cp in _LEAN_GREEK_LOOKALIKES:
            # Flag Greek lookalikes ONLY when mixed with ASCII Latin in the same token (0 FP on pure Greek Lean vars).
            prev_ascii = i > 0 and source[i - 1].isascii() and source[i - 1].isalpha()
            next_ascii = (i + 1) < n and source[i + 1].isascii() and source[i + 1].isalpha()
            if prev_ascii or next_ascii:
                hits.append(f"L{line_no}:MIXED_SCRIPT_CONFUSABLE:U+{cp:04X}")
        if len(hits) >= 32:
            break
        i += 1
    return hits


def extract_live_lean_code(source: str) -> Tuple[str, List[str]]:
    """Forward-state Lean 4.36.0 lexer stripping comments & string contents while preserving interpolated code (FV-08/17/18).

    Handles nested block comments (/- ... -/), line comments (-- ...), guillemet identifiers,
    raw strings (r#"..."#), standard strings with escapes, char literals vs prime suffixes,
    and interpolated strings (s!/m!/f!) with whitespace/comment gaps (FV-17) and nested braces (FV-18).
    Records unclosed comments, strings, raw strings, guillemets, and interpolation braces as structural anomalies.
    """
    n = len(source)
    i = 0
    out: List[str] = []
    anomalies: List[str] = []
    interp_brace_stack: List[int] = []
    pending_interp_bang = False

    def _is_ident_char(c: str) -> bool:
        return c.isalnum() or c in ("_", "'", "?", "!")

    def _prev_live_is_ident() -> bool:
        for ch in reversed(out):
            if ch in (" ", "\t"):
                continue
            return _is_ident_char(ch)
        return False

    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""

        # 1. Nested block comment /- ... -/ (preserve pending_interp_bang across FV-17 comment gaps)
        if ch == "/" and nxt == "-":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if source[i] == "/" and i + 1 < n and source[i + 1] == "-":
                    depth += 1
                    i += 2
                elif source[i] == "-" and i + 1 < n and source[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    if source[i] == "\n":
                        out.append("\n")
                    i += 1
            if depth > 0:
                anomalies.append("UNCLOSED_BLOCK_COMMENT")
            out.append(" ")
            continue

        # 2. Line comment -- ... \n (preserve pending_interp_bang across FV-17 comment gaps)
        if ch == "-" and nxt == "-":
            i += 2
            while i < n and source[i] != "\n":
                i += 1
            out.append(" ")
            continue

        # 3. Guillemet-escaped identifier «...» (prevents «/-», «"», «--» desync while catching «sorry»/«admit»)
        if ch == "\u00ab":
            pending_interp_bang = False
            i += 1
            start_g = i
            while i < n and source[i] != "\u00bb":
                i += 1
            if i >= n:
                anomalies.append("UNCLOSED_GUILLEMET_IDENT")
                break
            inner_g = source[start_g:i]
            nl_count = inner_g.count("\n")
            stripped_g = inner_g.strip()
            if stripped_g in ("sorry", "admit"):
                out.append(" " + stripped_g + ("\n" * nl_count) + " ")
            else:
                out.append(" __guillemet_ident__" + ("\n" * nl_count) + " ")
            i += 1
            continue

        # 4. Raw string literal r#"..."# (arbitrary '#' count, FV-08)
        if ch == "r" and not _prev_live_is_ident():
            j = i + 1
            while j < n and source[j] == "#":
                j += 1
            hashes = j - (i + 1)
            if hashes >= 1 and j < n and source[j] == '"':
                pending_interp_bang = False
                i = j + 1
                end_marker = '"' + ("#" * hashes)
                end_pos = source.find(end_marker, i)
                if end_pos < 0:
                    anomalies.append("UNCLOSED_RAW_STRING")
                    out.append(' "" ')
                    break
                nl_count = source[i:end_pos].count("\n")
                out.append(' ""' + ("\n" * nl_count) + " ")
                i = end_pos + len(end_marker)
                continue

        # 5. Interpolated string prefix s!, m!, f! (FV-17)
        if ch in ("s", "m", "f") and nxt == "!" and not _prev_live_is_ident():
            out.append(ch)
            out.append("!")
            pending_interp_bang = True
            i += 2
            continue

        # 6. String literal "..." (regular or interpolated)
        if ch == '"':
            is_interp = pending_interp_bang
            pending_interp_bang = False
            i += 1
            out.append(' "')
            closed = False
            while i < n:
                c = source[i]
                if c == "\\":
                    if i + 1 < n:
                        if source[i + 1] == "\n":
                            out.append("\n")
                        i += 2
                        continue
                    anomalies.append("TRAILING_BACKSLASH_IN_STRING")
                    i += 1
                    break
                if c == '"':
                    i += 1
                    out.append('" ')
                    closed = True
                    break
                if is_interp and c == "{":
                    interp_brace_stack.append(1)
                    out.append('" ( ')
                    i += 1
                    closed = True
                    break
                if c == "\n":
                    out.append("\n")
                i += 1
            if not closed:
                anomalies.append("UNCLOSED_STRING_LITERAL")
            continue

        # 7. Braces inside an active interpolated-string hole (FV-18)
        if interp_brace_stack:
            if ch == "{":
                interp_brace_stack[-1] += 1
                pending_interp_bang = False
                out.append("{")
                i += 1
                continue
            if ch == "}":
                interp_brace_stack[-1] -= 1
                if interp_brace_stack[-1] == 0:
                    interp_brace_stack.pop()
                    out.append(' ) "')
                    i += 1
                    closed = False
                    while i < n:
                        c = source[i]
                        if c == "\\":
                            if i + 1 < n:
                                if source[i + 1] == "\n":
                                    out.append("\n")
                                i += 2
                                continue
                            anomalies.append("TRAILING_BACKSLASH_IN_INTERP_STRING")
                            i += 1
                            break
                        if c == '"':
                            i += 1
                            out.append('" ')
                            closed = True
                            break
                        if c == "{":
                            interp_brace_stack.append(1)
                            out.append('" ( ')
                            i += 1
                            closed = True
                            break
                        if c == "\n":
                            out.append("\n")
                        i += 1
                    if not closed:
                        anomalies.append("UNCLOSED_INTERP_STRING_LITERAL")
                    continue
                pending_interp_bang = False
                out.append("}")
                i += 1
                continue

        # 8. Character literal 'x' / '\n' / '\u0041' (avoid Lean prime suffix x')
        if ch == "'" and not _prev_live_is_ident():
            if i + 2 < n and source[i + 1] == "\\":
                k = i + 2
                while k < n and source[k] != "'" and source[k] != "\n" and (k - i) <= 10:
                    k += 1
                if k < n and source[k] == "'":
                    pending_interp_bang = False
                    out.append(" '' ")
                    i = k + 1
                    continue
            elif i + 2 < n and source[i + 1] != "\n" and source[i + 2] == "'":
                pending_interp_bang = False
                out.append(" '' ")
                i += 3
                continue

        # 9. Regular code character
        if not ch.isspace():
            pending_interp_bang = False
        out.append(ch)
        i += 1

    if interp_brace_stack:
        anomalies.append("UNCLOSED_INTERP_BRACE")

    return "".join(out), anomalies


def scan_lean_lexical_detailed(source: str) -> Dict[str, Any]:
    """Run full Unicode hygiene + forward-state Lean 4.36.0 lexical scan returning counts and anomalies."""
    unicode_hits = _scan_lean_unicode_anomalies(source)
    live_code, anomalies = extract_live_lean_code(source)

    sorry_count = 0
    admit_count = 0
    n = len(live_code)
    i = 0

    def _is_ident_char(ch: str) -> bool:
        return ch.isalnum() or ch in ("_", "'", "?", "!")

    while i < n:
        ch = live_code[i]
        if ch.isalpha() or ch == "_":
            start = i
            while i < n and _is_ident_char(live_code[i]):
                i += 1
            ident = live_code[start:i]
            preceded_by_dot = start > 0 and live_code[start - 1] == "."
            followed_by_dot = i < n and live_code[i] == "."
            if not preceded_by_dot and not followed_by_dot:
                if ident == "sorry":
                    sorry_count += 1
                elif ident == "admit":
                    admit_count += 1
            continue
        i += 1

    return {
        "sorry_count": sorry_count,
        "admit_count": admit_count,
        "anomalies": anomalies,
        "unicode_hits": unicode_hits,
    }


def scan_lean_lexical_sorry_admit(source: str) -> Tuple[int, int]:
    """Fail-closed Lean 4.36.0 lexical sorry/admit scanner (PR-010/017/018 + MEK-SecTok/2).

    Returns (sorry_or_anomaly_count, admit_count). Any structural lexer anomaly (unclosed comment/string/
    raw string/guillemet/interpolation brace) or Unicode hygiene violation increments the fail-closed
    sorry count so callers never treat malformed or obfuscated source as clean.
    """
    res = scan_lean_lexical_detailed(source)
    fail_closed_sorry = int(res["sorry_count"]) + len(res["anomalies"]) + len(res["unicode_hits"])
    return fail_closed_sorry, int(res["admit_count"])


def _stable_project_id(display_name: str, kind: str) -> str:
    return domain_digest("mekreflect.proof-project.v1", {"display_name": display_name, "kind": kind})[:32]


def _inspect_git_readonly(project_dir: pathlib.Path) -> Tuple[Optional[str], Optional[bool], Optional[int], Optional[int]]:
    """Strictly read-only git rev-parse and status --porcelain; never mutates repo."""
    if not (project_dir / ".git").exists():
        return None, None, None, None
    try:
        git_safe = [
            "/usr/bin/git",
            "-c",
            "core.fsmonitor=",
            "-c",
            "core.hooksPath=/dev/null",
            "--no-optional-locks",
        ]
        rev_res = run_bounded_subprocess(
            [*git_safe, "rev-parse", "--short", "HEAD"],
            cwd=project_dir,
            timeout_s=DEADLINE_DISCOVERY_PROBE,
        )
        rev = rev_res.stdout.decode("utf-8", errors="replace").strip() if rev_res.returncode == 0 else None

        st_res = run_bounded_subprocess(
            [*git_safe, "status", "--porcelain"],
            cwd=project_dir,
            timeout_s=DEADLINE_DISCOVERY_PROBE,
        )
        if st_res.returncode != 0:
            return rev, None, None, None
        lines = [ln for ln in st_res.stdout.decode("utf-8", errors="replace").splitlines() if ln.strip()]
        untracked = sum(1 for ln in lines if ln.startswith("??"))
        modified = len(lines) - untracked
        return rev, (len(lines) > 0), untracked, modified
    except HarnessError:
        return None, None, None, None


MAX_PROOF_INVENTORY_SCAN_FILES = 200
MAX_PROOF_CHECK_SCAN_FILES = 2000


def _inspect_lean_tree(project_dir: pathlib.Path, *, max_files: int = MAX_PROOF_INVENTORY_SCAN_FILES) -> Dict[str, Any]:
    """Scan .lean files lexically tracking attempted, inspected, omitted, and failed files explicitly (P0-13)."""
    skip_dirs = frozenset({".git", "packages", ".lake", "lake-packages", "build", "target", "node_modules", ".venv"})
    skip_olean_deps = frozenset({"Mathlib", "Aesop", "Batteries", "Qq", "ProofWidgets", "ImportGraph", "Plausible", "LeanSearchClient"})
    lean_files: List[pathlib.Path] = []
    olean_files: List[pathlib.Path] = []
    attempted_files = 0
    omitted_files = 0

    for root, dirs, files in os.walk(project_dir, followlinks=False):
        clean_dirs: List[str] = []
        for d in sorted(dirs):
            if d in skip_dirs or d.endswith(".sparsebundle"):
                continue
            dp = pathlib.Path(root) / d
            if dp.is_symlink():
                omitted_files += 1
                continue
            clean_dirs.append(d)
        dirs[:] = clean_dirs
        for fn in sorted(files):
            if fn.endswith(".lean"):
                attempted_files += 1
                cand = pathlib.Path(root) / fn
                if cand.is_symlink():
                    omitted_files += 1
                    continue
                if len(lean_files) < max_files:
                    lean_files.append(cand)
                else:
                    omitted_files += 1

    lake_build = project_dir / ".lake" / "build" / "lib"
    if not lake_build.is_dir() or lake_build.is_symlink():
        lake_build = project_dir / ".lake" / "build"
    if lake_build.is_dir() and not lake_build.is_symlink():
        for root, dirs, files in os.walk(lake_build, followlinks=False):
            dirs[:] = [d for d in sorted(dirs) if d not in skip_olean_deps and not (pathlib.Path(root) / d).is_symlink()]
            for fn in sorted(files):
                if fn.endswith(".olean"):
                    cand = pathlib.Path(root) / fn
                    if not cand.is_symlink():
                        olean_files.append(cand)
                    if len(olean_files) >= max_files:
                        break
            if len(olean_files) >= max_files:
                break

    total_sorry = 0
    total_admit = 0
    inspected_files = 0
    failed_files = 0
    h = hashlib.sha256()
    newest_lean_mtime = 0.0
    for lf in lean_files:
        try:
            rel_parts = list(lf.relative_to(project_dir).parts)
            raw, lst = read_jailed_bytes(project_dir, rel_parts, max_bytes=2 * 1024 * 1024, require_single_link=False)
            rel = "/".join(rel_parts)
            h.update(rel.encode("utf-8") + b"\x00" + raw + b"\x00")
            decoded = raw.decode("utf-8", errors="strict")
            s_cnt, a_cnt = scan_lean_lexical_sorry_admit(decoded)
            total_sorry += s_cnt
            total_admit += a_cnt
            newest_lean_mtime = max(newest_lean_mtime, lst.st_mtime)
            inspected_files += 1
        except (OSError, HarnessError, UnicodeDecodeError):
            failed_files += 1

    toolchain_file = project_dir / "lean-toolchain"
    if toolchain_file.is_file() and not toolchain_file.is_symlink():
        try:
            tc_raw, _ = read_jailed_bytes(project_dir, ["lean-toolchain"], max_bytes=4096, require_single_link=False)
            h.update(b"toolchain\x00" + tc_raw)
        except (OSError, HarnessError):
            pass

    if not olean_files:
        freshness = "MISSING"
    else:
        mtimes = []
        for p in olean_files:
            try:
                ost = os.lstat(p)
                if not os.path.islink(p):
                    mtimes.append(ost.st_mtime)
            except OSError:
                pass
        oldest_olean = min(mtimes, default=0.0)
        if newest_lean_mtime > oldest_olean:
            freshness = "STALE"
        else:
            freshness = "UNKNOWN"

    complete_scope = bool(
        attempted_files > 0
        and inspected_files == attempted_files
        and omitted_files == 0
        and failed_files == 0
    )
    return {
        "attempted_files": attempted_files,
        "inspected_files": inspected_files,
        "omitted_files": omitted_files,
        "failed_files": failed_files,
        "complete_scope": complete_scope,
        "sorry_count": total_sorry,
        "admit_count": total_admit,
        "olean_freshness": freshness,
        "source_digest": h.hexdigest(),
    }


def _discover_proof_roots(config: HarnessConfig) -> List[Tuple[str, str, str, pathlib.Path]]:
    """Locate explicitly attached read-only proof project roots without hardcoded personal paths."""
    if config.requested_mode == "portable":
        return []

    roots: List[Tuple[str, str, pathlib.Path]] = []
    if config.proofs_dir is not None and config.proofs_dir.is_dir() and not config.proofs_dir.is_symlink():
        roots.append((config.proofs_dir.name, "PROJECT", config.proofs_dir))

    seen_real: set[str] = set()
    resolved: List[Tuple[str, str, str, pathlib.Path]] = []
    for display_name, kind, pdir in roots:
        real_key = str(pdir.resolve())
        if real_key in seen_real:
            continue
        seen_real.add(real_key)
        resolved.append((_stable_project_id(display_name, kind), display_name, kind, pdir))
    return resolved


def _inspect_proof_project(
    pid: str,
    display_name: str,
    kind: str,
    pdir: pathlib.Path,
    *,
    max_files: int = MAX_PROOF_INVENTORY_SCAN_FILES,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    rev, dirty, untracked, modified = _inspect_git_readonly(pdir)
    scan = _inspect_lean_tree(pdir, max_files=max_files)
    lean_cnt = int(scan["inspected_files"])
    attempted_cnt = int(scan["attempted_files"])
    omitted_cnt = int(scan["omitted_files"])
    failed_cnt = int(scan["failed_files"])
    complete_scope = bool(scan["complete_scope"])
    sorry_cnt = int(scan["sorry_count"])
    admit_cnt = int(scan["admit_count"])
    freshness = str(scan["olean_freshness"])

    blockers: List[str] = []
    if dirty:
        blockers.append(f"Uncommitted working tree changes ({modified or 0} modified, {untracked or 0} untracked).")
    if sorry_cnt > 0:
        blockers.append(f"Lexical scan found {sorry_cnt} unresolved sorry occurrence(s).")
    if admit_cnt > 0:
        blockers.append(f"Lexical scan found {admit_cnt} unresolved admit occurrence(s).")
    if omitted_cnt > 0:
        blockers.append(f"Lexical scan omitted {omitted_cnt} Lean file(s) or symlinked entries; coverage incomplete.")
    if failed_cnt > 0:
        blockers.append(f"Lexical scan failed to read {failed_cnt} Lean file(s); coverage incomplete.")
    if freshness in ("MISSING", "STALE"):
        blockers.append(f"Compiled .olean artifacts are {freshness}.")

    if sorry_cnt > 0 or admit_cnt > 0:
        lex_status = "FAILED"
    elif complete_scope:
        lex_status = "VERIFIED"
    elif attempted_cnt == 0 and omitted_cnt == 0 and failed_cnt == 0:
        lex_status = "NOT_RUN"
    else:
        lex_status = "INCONCLUSIVE"

    proj = {
        "project_id": pid,
        "display_name": display_name,
        "kind": kind,
        "revision": rev,
        "dirty": dirty,
        "untracked_count": untracked,
        "modified_count": modified,
        "proof_file_count": lean_cnt,
        "attempted_file_count": attempted_cnt,
        "inspected_file_count": lean_cnt,
        "omitted_file_count": omitted_cnt,
        "failed_file_count": failed_cnt,
        "complete_scope": complete_scope,
        "sorry_count": sorry_cnt,
        "admit_count": admit_cnt,
        "lexical_status": lex_status,
        "olean_freshness": freshness,
        "axiom_tier": "NOT_CHECKED",
        "checker_status": "NOT_RUN",
        "blockers": blockers,
    }
    return proj, scan


def discover_proof_projects(config: HarnessConfig) -> Tuple[List[Dict[str, Any]], Dict[str, pathlib.Path], int, int]:
    """Build unified read-only ProofProject inventory without modifying any repository."""
    if config.requested_mode == "portable":
        return [], {}, 0, 3

    projects: List[Dict[str, Any]] = []
    path_map: Dict[str, pathlib.Path] = {}

    for pid, display_name, kind, pdir in _discover_proof_roots(config):
        proj, _scan = _inspect_proof_project(pid, display_name, kind, pdir, max_files=MAX_PROOF_INVENTORY_SCAN_FILES)
        projects.append(proj)
        path_map[pid] = pdir

    avail_collections = len(projects)
    unavail_collections = 0 if avail_collections > 0 else 3
    return projects, path_map, avail_collections, unavail_collections


def build_proof_inventory(config: HarnessConfig) -> Tuple[Dict[str, Any], Dict[str, pathlib.Path], Dict[str, Any]]:
    projects, path_map, avail, unavail = discover_proof_projects(config)
    inv = {
        "inspected_at": utc_now(),
        "projects": projects,
        "available_collections": avail,
        "unavailable_collections": unavail,
    }
    ev = make_evidence(
        e2_plus={
            "kind": "NOT_RUN",
            "status": "NOT_RUN" if avail == 0 else "INCONCLUSIVE",
            "production_mapping": "UNMAPPED",
            "scope": ["Read-only lexical and git metadata inspection; theorem soundness requires checker execution."] if avail > 0 else [],
            "verification_digest": domain_digest("mekreflect.proofs-inventory.v1", inv) if avail > 0 else None,
        }
    )
    return inv, path_map, ev


def classify_axiom_tier(axioms: List[str]) -> str:
    ax_set = set(axioms)
    if not ax_set:
        return "NO_REPORTED_AXIOMS"
    if ax_set.issubset(APPROVED_CONSTRUCTIVE_AXIOMS):
        return "APPROVED_FOUNDATIONS"
    if ax_set.issubset(APPROVED_CLASSICAL_AXIOMS):
        return "ADDITIONAL_AXIOMS"
    return "UNCLASSIFIED"


def run_proof_check(
    config: HarnessConfig,
    capabilities: Dict[str, DiscoveredEngine],
    *,
    project_id: str,
    run_axioms: bool = True,
    run_checker: bool = False,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Execute read-only axiom_audit and/or checker independently, tracking exact scope and checkers invoked (P0-13)."""
    if config.requested_mode == "portable":
        raise HarnessError("NOT_ATTACHED", "Proof checks are disabled in portable mode.")
    if not run_axioms and not run_checker:
        raise HarnessError("INVALID_FIELD", "At least one of axioms or checker must be requested.")

    roots = _discover_proof_roots(config)
    match = next((r for r in roots if r[0] == project_id), None)
    if match is None:
        raise HarnessError("NOT_FOUND", f"Unknown attached proof project_id: {project_id}")
    _pid, display_name, kind, pdir = match
    proj_meta, scan = _inspect_proof_project(
        project_id,
        display_name,
        kind,
        pdir,
        max_files=MAX_PROOF_CHECK_SCAN_FILES,
    )
    sorry_cnt = int(scan["sorry_count"])
    admit_cnt = int(scan["admit_count"])
    src_digest = str(scan["source_digest"])
    complete_scope = bool(scan["complete_scope"])

    toolchain_ver: Optional[str] = None
    toolchain_file = pdir / "lean-toolchain"
    if toolchain_file.is_file() and not toolchain_file.is_symlink():
        try:
            tc_raw, _ = read_jailed_bytes(pdir, ["lean-toolchain"], max_bytes=4096, require_single_link=False)
            toolchain_ver = tc_raw.decode("utf-8", errors="replace").strip()
        except HarnessError:
            toolchain_ver = None

    reported_axioms: List[str] = []
    checker_digest: Optional[str] = None
    checked_decls: Optional[int] = None
    blockers = list(proj_meta["blockers"])
    operations_executed: List[str] = []
    checkers_invoked: List[str] = []
    op_statuses: List[str] = []
    e2p_kind = "NOT_RUN"

    # P0-13: Run EACH explicitly requested verification operation independently (NO if/elif skip!).
    if run_axioms:
        if not (capabilities.get("axiom_audit") and capabilities["axiom_audit"].state == "AVAILABLE"):
            raise HarnessError("NOT_ATTACHED", "Requested axiom_audit executable is not available.")
        res = run_axiom_audit_readonly(capabilities, pdir)
        operations_executed.append("axiom_audit")
        checkers_invoked.append("axiom_audit")
        reported_axioms = list(res["reported_axioms"])
        checker_digest = res["checker_digest"]
        checked_decls = res["checked_declarations"]
        no_build_ok, _no_build_msg = run_lake_no_build_check(capabilities, pdir)
        ax_status, audit_blockers = evaluate_axiom_audit_status(
            audit_ok=bool(res["ok"]),
            sorry_cnt=sorry_cnt,
            admit_cnt=admit_cnt,
            reported_axioms=reported_axioms,
        )
        if not complete_scope:
            audit_blockers.append("Lexical source scan was incomplete (omitted or failed files).")
            if ax_status == "VERIFIED":
                ax_status = "INCONCLUSIVE"
        if proj_meta.get("dirty"):
            audit_blockers.append("Repository working tree is dirty; compiled .olean may diverge from audited source.")
            if ax_status == "VERIFIED":
                ax_status = "INCONCLUSIVE"
        if proj_meta.get("olean_freshness") in ("MISSING", "STALE"):
            audit_blockers.append(f"Compiled .olean artifacts are {proj_meta.get('olean_freshness')}.")
            if ax_status == "VERIFIED":
                ax_status = "INCONCLUSIVE"
        if no_build_ok is not True:
            msg_nb = (
                "Read-only lake build --no-build reported stale or unbuilt .olean artifacts."
                if no_build_ok is False
                else "Read-only lake build --no-build check was unavailable; .olean freshness unverified."
            )
            audit_blockers.append(msg_nb)
            if ax_status == "VERIFIED":
                ax_status = "INCONCLUSIVE"
        for blk in audit_blockers:
            if blk not in blockers:
                blockers.append(blk)
        op_statuses.append(ax_status)
        e2p_kind = "AXIOM_AUDIT"

    if run_checker:
        if not (capabilities.get("leanchecker") and capabilities["leanchecker"].state == "AVAILABLE"):
            raise HarnessError("NOT_ATTACHED", "Requested leanchecker executable is not available.")
        chk_res = run_lake_check_readonly(capabilities, pdir)
        operations_executed.append("checker")
        checkers_invoked.append(str(chk_res.get("checker_invoked") or "lake_no_build_check"))
        if checker_digest is None:
            checker_digest = chk_res["checker_digest"]
        if chk_res["toolchain_version"] and toolchain_ver is None:
            toolchain_ver = chk_res["toolchain_version"]
        chk_status = "INCONCLUSIVE" if chk_res["ok"] else "FAILED"
        if chk_res.get("no_build_ok") is False:
            blk = "Read-only lake build --no-build reported stale or unbuilt .olean artifacts."
            if blk not in blockers:
                blockers.append(blk)
        blk_note = "Read-only toolchain check (lake_no_build_check) completed without full kernel re-verification."
        if blk_note not in blockers:
            blockers.append(blk_note)
        op_statuses.append(chk_status)
        if e2p_kind == "NOT_RUN":
            e2p_kind = "LEAN_CHECKER"

    if "FAILED" in op_statuses:
        status = "FAILED"
    elif "INCONCLUSIVE" in op_statuses:
        status = "INCONCLUSIVE"
    elif op_statuses and all(s == "VERIFIED" for s in op_statuses):
        status = "VERIFIED"
    else:
        status = "UNAVAILABLE"

    report = {
        "project_id": project_id,
        "source_digest": src_digest,
        "toolchain_version": toolchain_ver,
        "checker_digest": checker_digest,
        "checked_declarations": checked_decls,
        "reported_axioms": reported_axioms,
        "operations_executed": operations_executed,
        "checkers_invoked": checkers_invoked,
        "attempted_file_count": int(scan["attempted_files"]),
        "inspected_file_count": int(scan["inspected_files"]),
        "omitted_file_count": int(scan["omitted_files"]),
        "failed_file_count": int(scan["failed_files"]),
        "complete_scope": complete_scope,
        "status": status,
        "blockers": blockers,
        "checked_at": utc_now(),
    }
    ev = make_evidence(
        e2_plus={
            "kind": e2p_kind,
            "status": status,
            "production_mapping": "UNMAPPED",
            "scope": [
                f"Read-only {'+'.join(checkers_invoked)} on {proj_meta['display_name']} "
                f"(inspected={scan['inspected_files']}/{scan['attempted_files']}, "
                f"omitted={scan['omitted_files']}, failed={scan['failed_files']}, "
                f"sorry={sorry_cnt}, admit={admit_cnt})"
            ],
            "verification_digest": domain_digest("mekreflect.proof-check.v1", report),
        }
    )
    return report, ev
