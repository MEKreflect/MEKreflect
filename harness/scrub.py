"""Outbound disclosure scrubbing boundary with Unicode canonicalization (Section 6.12 & SEC5-R2-M01..M04)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import json
import os
import pathlib
import re
import unicodedata
import urllib.parse
from typing import Any, List, Optional, Tuple

from harness.errors import HarnessError


# Invisible non-Cf fillers and variation selectors stripped during canonicalization.
_INVISIBLE_FILLER_CODEPOINTS = frozenset({0x3164, 0x115F, 0x1160, 0xFFA0, 0x2800, 0x180E})

# Case-preserving confusable map (Cyrillic, Greek, Turkish, slash/dash lookalikes -> ASCII).
_CONFUSABLE_MAP = str.maketrans(
    {
        "\u0410": "A", "\u0412": "B", "\u0421": "C", "\u0415": "E", "\u041d": "H",
        "\u0406": "I", "\u0408": "J", "\u041a": "K", "\u041c": "M", "\u041e": "O",
        "\u0420": "P", "\u0405": "S", "\u0422": "T", "\u0425": "X", "\u04ae": "Y",
        "\u0500": "D", "\u0474": "V", "\u04c0": "I", "\u0130": "I",
        "\u0430": "a", "\u0441": "c", "\u0435": "e", "\u0456": "i", "\u0458": "j",
        "\u043a": "k", "\u043c": "m", "\u043e": "o", "\u0440": "p", "\u0455": "s",
        "\u0442": "t", "\u0445": "x", "\u0443": "y", "\u0501": "d", "\u0475": "v",
        "\u04cf": "l", "\u0131": "i",
        "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0396": "Z", "\u0397": "H",
        "\u0399": "I", "\u039a": "K", "\u039c": "M", "\u039d": "N", "\u039f": "O",
        "\u03a1": "P", "\u03a4": "T", "\u03a5": "Y", "\u03a7": "X",
        "\u03b1": "a", "\u03b5": "e", "\u03b9": "i", "\u03ba": "k", "\u03bd": "v",
        "\u03bf": "o", "\u03c1": "p", "\u03c2": "s", "\u03c3": "s", "\u03c4": "t",
        "\u03c5": "u", "\u03c7": "x",
        "\u2215": "/", "\u2044": "/", "\uff0f": "/",
        "\u2010": "-", "\u2011": "-", "\u2012": "-", "\u2013": "-", "\u2014": "-",
        "\u2015": "-", "\u2212": "-",
    }
)

# Generic credential patterns that must never cross outbound public boundaries (SEC5-R2-M04).
# Tuple: (label, compiled_regex, match_casefolded)
_GENERIC_FORBIDDEN_PATTERNS: Tuple[Tuple[str, re.Pattern[str], bool], ...] = (
    (
        "private_material_block",
        re.compile(r"-{5}BEGIN\s+[A-Z0-9\s_-]*PRIVATE\s+KEY-{5}", re.IGNORECASE),
        True,
    ),
    ("aws_access", re.compile(r"\bAKIA[0-9A-Z]{16}(?![0-9A-Za-z])"), False),
    ("github_pat", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}(?![A-Za-z0-9_])"), False),
    ("bearer_material", re.compile(r"\bBearer\s+[A-Za-z0-9._+/=~-]{24,}(?![A-Za-z0-9._+/=~-])", re.IGNORECASE), True),
    ("api_sk_material", re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])"), False),
    ("gcp_api_material", re.compile(r"\bAIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])"), False),
    ("slack_material", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}(?![0-9A-Za-z-])"), False),
    ("jwt_material", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}(?![A-Za-z0-9_-])"), False),
)

_HOME_PATH_RE = re.compile(r"/(?:Users|home)/[A-Za-z0-9._-]+", re.IGNORECASE)
_ESCAPED_HOME_PATH_RE = re.compile(r"\\/(?:Users|home)\\/[A-Za-z0-9._-]+", re.IGNORECASE)
_PCT_HOME_PATH_RE = re.compile(r"%2[fF](?:Users|home)%2[fF][A-Za-z0-9._%-]+", re.IGNORECASE)

_DASH_REPLACEMENTS = (
    ("\u2014", "-"),
    ("\u2013", "-"),
)


def canonicalize_for_scan(text: str) -> Tuple[str, str]:
    """Dual-stage Unicode canonicalization preserving case + casefolded view (SEC5-R2-M01)."""
    decomposed = unicodedata.normalize("NFKD", unicodedata.normalize("NFKC", text))
    out: List[str] = []
    for ch in decomposed:
        cp = ord(ch)
        if cp in _INVISIBLE_FILLER_CODEPOINTS or (0xFE00 <= cp <= 0xFE0F) or (0xE0100 <= cp <= 0xE01EF):
            continue
        cat = unicodedata.category(ch)
        if cat in ("Cf", "Mn", "Mc"):
            continue
        out.append(ch)
    canon_cased = "".join(out).translate(_CONFUSABLE_MAP)
    return canon_cased, canon_cased.casefold()


def _extra_local_patterns() -> List[Tuple[str, re.Pattern[str], bool]]:
    """Optional deployment-local regex patterns configured via MEKREFLECT_SCRUB_EXTRA_PATTERNS."""
    raw = os.environ.get("MEKREFLECT_SCRUB_EXTRA_PATTERNS", "").strip()
    if not raw:
        return []
    out: List[Tuple[str, re.Pattern[str], bool]] = []
    for idx, expr in enumerate(raw.splitlines()):
        expr_s = expr.strip()
        if not expr_s:
            continue
        try:
            out.append((f"local_pattern_{idx}", re.compile(expr_s, re.IGNORECASE), True))
        except re.error as exc:
            raise HarnessError("SAFETY_REJECTION", f"Invalid MEKREFLECT_SCRUB_EXTRA_PATTERNS regex: {exc}") from exc
    return out


def _all_forbidden_patterns() -> List[Tuple[str, re.Pattern[str], bool]]:
    return list(_GENERIC_FORBIDDEN_PATTERNS) + _extra_local_patterns()


def _current_home_str() -> str:
    try:
        return str(pathlib.Path.home().resolve())
    except Exception:
        return os.environ.get("HOME", "")


def _check_forbidden_patterns(text: str, *, context: str) -> None:
    canon_cased, canon_folded = canonicalize_for_scan(text)
    candidates_cased = [text, canon_cased]
    candidates_folded = [canon_folded]
    if "%" in text or "%" in canon_cased:
        unq = urllib.parse.unquote(text)
        if unq != text:
            unq_cased, unq_folded = canonicalize_for_scan(unq)
            candidates_cased.extend([unq, unq_cased])
            candidates_folded.append(unq_folded)
    for label, pattern, use_folded in _all_forbidden_patterns():
        if any(pattern.search(c) for c in candidates_cased) or (
            use_folded and any(pattern.search(f) for f in candidates_folded)
        ):
            raise HarnessError(
                "SAFETY_REJECTION",
                f"{context} rejected restricted material ({label}).",
            )


def _check_home_leak(text: str) -> None:
    """Detect raw, case-varied, Unicode-obfuscated, JSON-slash-escaped, or percent-encoded user home paths."""
    home_str = _current_home_str()
    canon_cased, canon_folded = canonicalize_for_scan(text)
    variants = [text, canon_cased]

    # Check JSON-escaped slashes (\/Users\/...) and URL-percent-encoded (%2FUsers%2F...) variants too.
    unesc_slash = canon_cased.replace("\\/", "/")
    if unesc_slash != canon_cased:
        variants.append(unesc_slash)
    if "%" in canon_cased:
        pct_dec = urllib.parse.unquote(canon_cased)
        if pct_dec != canon_cased:
            variants.append(pct_dec)
            pct_canon, _ = canonicalize_for_scan(pct_dec)
            variants.append(pct_canon)

    if home_str and len(home_str) > 3:
        home_folded = canonicalize_for_scan(home_str)[1]
        for v in variants:
            if home_folded in v.casefold():
                raise HarnessError(
                    "SAFETY_REJECTION",
                    "Outbound disclosure verification detected machine-specific home prefix.",
                )

    for v in variants:
        if _HOME_PATH_RE.search(v) or _ESCAPED_HOME_PATH_RE.search(v) or _PCT_HOME_PATH_RE.search(v):
            raise HarnessError(
                "SAFETY_REJECTION",
                "Outbound disclosure verification detected raw user home path.",
            )


def _scrub_home_variants(text: str) -> str:
    cleaned = _HOME_PATH_RE.sub("<HOME>", text)
    cleaned = _ESCAPED_HOME_PATH_RE.sub("<HOME>", cleaned)
    cleaned = _PCT_HOME_PATH_RE.sub("<HOME>", cleaned)
    # If Unicode obfuscation hides a home path, replace via canonical check or reject.
    try:
        _check_home_leak(cleaned)
    except HarnessError:
        canon_cased, _ = canonicalize_for_scan(cleaned)
        if _HOME_PATH_RE.search(canon_cased) or _HOME_PATH_RE.search(urllib.parse.unquote(canon_cased)):
            cleaned = _HOME_PATH_RE.sub("<HOME>", urllib.parse.unquote(canon_cased.replace("\\/", "/")))
    return cleaned


def scrub_text(
    text: str,
    *,
    workspace_root: Optional[pathlib.Path] = None,
    strict: bool = True,
) -> str:
    """Scrub home prefixes and workspace roots and reject restricted disclosure material."""
    if not isinstance(text, str):
        raise HarnessError("SAFETY_REJECTION", "Scrubber requires string input.")

    # Evaluate forbidden secret patterns BEFORE home/workspace rewrites (SEC5-R2-M04).
    if strict:
        _check_forbidden_patterns(text, context="Outbound disclosure scrubber")

    cleaned = text
    if workspace_root is not None:
        ws_str = str(workspace_root.resolve())
        if ws_str and ws_str != "/":
            cleaned = re.sub(re.escape(ws_str) + r"/", "", cleaned, flags=re.IGNORECASE)
            cleaned = re.sub(re.escape(ws_str), ".", cleaned, flags=re.IGNORECASE)

    home_str = _current_home_str()
    if home_str and home_str != "/":
        cleaned = re.sub(re.escape(home_str), "<HOME>", cleaned, flags=re.IGNORECASE)

    cleaned = _scrub_home_variants(cleaned)

    for src, dst in _DASH_REPLACEMENTS:
        cleaned = cleaned.replace(src, dst)

    if strict:
        _check_forbidden_patterns(cleaned, context="Outbound disclosure scrubber")
        _check_home_leak(cleaned)

    return cleaned


def scrub_value(
    value: Any,
    *,
    workspace_root: Optional[pathlib.Path] = None,
    strict: bool = True,
) -> Any:
    """Recursively scrub all strings inside a JSON-compatible object."""
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        return value
    if isinstance(value, str):
        return scrub_text(value, workspace_root=workspace_root, strict=strict)
    if isinstance(value, list):
        return [scrub_value(item, workspace_root=workspace_root, strict=strict) for item in value]
    if isinstance(value, tuple):
        return [scrub_value(item, workspace_root=workspace_root, strict=strict) for item in value]
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            sk = scrub_text(str(k), workspace_root=workspace_root, strict=strict)
            out[sk] = scrub_value(v, workspace_root=workspace_root, strict=strict)
        return out
    return scrub_text(str(value), workspace_root=workspace_root, strict=strict)


def _walk_decoded_json(val: Any) -> None:
    if isinstance(val, str):
        _check_home_leak(val)
        _check_forbidden_patterns(val, context="Outbound disclosure verification")
    elif isinstance(val, list):
        for item in val:
            _walk_decoded_json(item)
    elif isinstance(val, dict):
        for k, v in val.items():
            if isinstance(k, str):
                _check_home_leak(k)
                _check_forbidden_patterns(k, context="Outbound disclosure verification")
            _walk_decoded_json(v)


def verify_serialized_clean(serialized: str) -> None:
    """Revalidate complete serialized outbound payload before emission (Section 6.12 & SEC5-R2-M01..M04)."""
    # 1. If serialized text is JSON, decode and recursively verify every decoded string (blocks \\n / \\u0041 bypasses).
    stripped = serialized.strip()
    if stripped and stripped[0] in ("{", "[", '"'):
        try:
            decoded = json.loads(stripped)
        except (ValueError, RecursionError):
            decoded = None
        if decoded is not None:
            _walk_decoded_json(decoded)

    # 2. Always verify raw + canonicalized serialized representation as well (covers HTML/SSE/plain text).
    _check_home_leak(serialized)
    _check_forbidden_patterns(serialized, context="Outbound disclosure verification")


def sanitize_log_field(text: str, max_len: int = 128) -> str:
    """Strip queries, newlines, and control characters before logging (Section 6.9)."""
    no_query = text.split("?", 1)[0].split("#", 1)[0]
    cleaned = "".join(ch if 32 <= ord(ch) <= 126 else "?" for ch in no_query)
    if len(cleaned) > max_len:
        return cleaned[:max_len]
    return cleaned
