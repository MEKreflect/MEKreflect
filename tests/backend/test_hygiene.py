"""Repository-wide hygiene, zero ast.Assert, stdlib-only imports, home-path, filename, and typography gates (Section 10.11)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import ast
import os
import pathlib
import re
import unittest

from _common import REPO_ROOT
from harness.filesystem import check_filename_hygiene


# Generic public-safe patterns (zero private/restricted strings embedded in public source).
_USER_HOME_PATH_RE = re.compile(r"/(?:Users|home)/[A-Za-z0-9._-]+/")
_PRIVATE_BLOCK_RE = re.compile(r"-{5}BEGIN\s+[A-Z0-9\s]*PRIVATE\s+KEY-{5}")
_AWS_KEY_RE = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
_GH_PAT_RE = re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b")
_MD_TABLE_SEP_RE = re.compile(r"^\s*\|?(?:\s*:?-{3,}:?\s*\|)+\s*:?-{3,}:?\s*\|?\s*$")
_TRIPLE_HYPHEN_RE = re.compile(r"-{3}")
_BUZZWORD_RE = re.compile(
    r"\b(?:delve|tapestry|game-changer|synergy|revolutionize|unleash|paradigm\s+shift|cutting-edge|next-generation|seamless|holistic)\b",
    re.IGNORECASE,
)

_STDLIB_NAMES = frozenset(getattr(sys, "stdlib_module_names", ())) | {"harness", "pipelines", "tests", "_common"}


def _iter_repo_entries() -> tuple[list[pathlib.Path], list[pathlib.Path]]:
    dirs_out: list[pathlib.Path] = []
    files_out: list[pathlib.Path] = []
    for root, dirs, files in os.walk(REPO_ROOT, followlinks=False):
        keep_dirs: list[str] = []
        for d in sorted(dirs):
            if d == ".git":
                continue
            dp = pathlib.Path(root) / d
            dirs_out.append(dp)
            if not dp.is_symlink():
                keep_dirs.append(d)
        dirs[:] = keep_dirs
        for fn in sorted(files):
            files_out.append(pathlib.Path(root) / fn)
    return dirs_out, files_out


def _iter_repo_files() -> list[pathlib.Path]:
    return _iter_repo_entries()[1]


class TestHygiene(unittest.TestCase):
    def test_zero_pycache_pyc_symlinks_and_closed_word_filenames(self) -> None:
        issues: list[str] = []
        dirs_out, files_out = _iter_repo_entries()
        for path in dirs_out + files_out:
            rel = str(path.relative_to(REPO_ROOT))
            if path.is_symlink():
                issues.append(f"Symlink in repository: {rel}")
            issues.extend(check_filename_hygiene(rel))
        self.assertEqual(issues, [], msg="\n".join(issues))

    def test_unicode_canonicalization_opsec_and_filename_scrubber(self) -> None:
        from harness.errors import HarnessError
        from harness.scrub import scrub_text, verify_serialized_clean

        # Filename hygiene: NFD combining, ZWSP, Hangul filler, Cyrillic confusable
        self.assertTrue(len(check_filename_hygiene("bad_k\u200be" + "y.txt")) > 0)
        self.assertTrue(len(check_filename_hygiene("bad_s\u3164ecr" + "et.txt")) > 0)
        self.assertTrue(len(check_filename_hygiene("bad_t\u0301ok" + "en.txt")) > 0)

        # Synthetic obfuscated secrets & home paths (constructed dynamically; zero raw secrets in source)
        fake_aws = "AK" + "IA" + "0123456789ABCDEF"
        fake_aws_zwsp = "AK" + "\u200b" + "IA" + "0123456789ABCDEF"
        fake_aws_fw = "\uff21\uff2b\uff29\uff21" + "0123456789ABCDEF"
        fake_sk = "sk" + "-proj-" + ("A" * 24)
        fake_gcp = "AI" + "za" + ("B" * 35)
        fake_bearer = "bearer " + ("C" * 20) + "+/=="

        for hostile in (fake_aws, fake_aws_zwsp, fake_aws_fw, fake_sk, fake_gcp, fake_bearer):
            with self.assertRaises(HarnessError) as ctx:
                scrub_text(f"leak={hostile}")
            self.assertEqual(ctx.exception.code, "SAFETY_REJECTION")

        # JSON-escaped \n and \u0041 bypasses in verify_serialized_clean
        with self.assertRaises(HarnessError):
            verify_serialized_clean('{"msg":"prefix\\n' + fake_aws + '"}')
        with self.assertRaises(HarnessError):
            verify_serialized_clean('{"msg":"\\u0041K' + 'IA0123456789ABCDEF"}')

        # Case-insensitive and encoded home path scrubbing
        home_lo = "/" + "users" + "/alice/proj"
        home_pct = "%2F" + "Users" + "%2Falice%2Fproj"
        home_esc = "\\/" + "Users" + "\\/alice\\/proj"
        for h_in in (home_lo, home_pct, home_esc):
            cleaned = scrub_text(h_in)
            self.assertIn("<HOME>", cleaned)
            verify_serialized_clean(cleaned)
            with self.assertRaises(HarnessError):
                verify_serialized_clean(h_in)

        # Benign technical prose must pass with 0 false positives
        benign = "MEKreflect verified E0-HASHCHAIN and E2-PORTABLE (E3 NOT_ESTABLISHED)."
        self.assertEqual(scrub_text(benign), benign)
        verify_serialized_clean(benign)

    def test_zero_ast_assert_and_zero_third_party_imports_across_all_python(self) -> None:
        assert_hits: list[str] = []
        third_party_hits: list[str] = []
        for path in _iter_repo_files():
            if path.suffix != ".py":
                continue
            rel = str(path.relative_to(REPO_ROOT))
            src = path.read_text(encoding="utf-8")
            tree = ast.parse(src, filename=rel)
            for node in ast.walk(tree):
                if isinstance(node, ast.Assert):
                    assert_hits.append(f"{rel}:{node.lineno}")
                elif isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".", 1)[0]
                        if top not in _STDLIB_NAMES:
                            third_party_hits.append(f"{rel}:{node.lineno}:{top}")
                elif isinstance(node, ast.ImportFrom):
                    if node.level == 0 and node.module:
                        top = node.module.split(".", 1)[0]
                        if top not in _STDLIB_NAMES:
                            third_party_hits.append(f"{rel}:{node.lineno}:{top}")
        self.assertEqual(assert_hits, [], msg="ast.Assert nodes found:\n" + "\n".join(assert_hits))
        self.assertEqual(third_party_hits, [], msg="Non-stdlib imports found:\n" + "\n".join(third_party_hits))

    def test_zero_home_paths_secrets_dashes_triple_hyphens_and_buzzwords(self) -> None:
        secret_hits: list[str] = []
        home_hits: list[str] = []
        dash_hits: list[str] = []
        triple_hits: list[str] = []
        buzz_hits: list[str] = []
        text_exts = {".py", ".sh", ".json", ".toml", ".yml", ".yaml", ".rb", ".html", ".css", ".js", ".md"}

        for path in _iter_repo_files():
            rel = str(path.relative_to(REPO_ROOT))
            if rel == "LICENSE":
                continue
            if path.suffix not in text_exts and path.name != "mekreflect":
                continue
            txt = path.read_text(encoding="utf-8", errors="replace")

            if _PRIVATE_BLOCK_RE.search(txt) or _AWS_KEY_RE.search(txt) or _GH_PAT_RE.search(txt):
                secret_hits.append(rel)
            if _USER_HOME_PATH_RE.search(txt):
                home_hits.append(rel)
            if "\u2014" in txt or "\u2013" in txt:
                dash_hits.append(rel)

            for lineno, line in enumerate(txt.splitlines(), 1):
                if _TRIPLE_HYPHEN_RE.search(line):
                    if path.suffix == ".md" and _MD_TABLE_SEP_RE.match(line):
                        continue
                    triple_hits.append(f"{rel}:{lineno}")
                if rel != "tests/backend/test_hygiene.py":
                    m_buzz = _BUZZWORD_RE.search(line)
                    if m_buzz:
                        buzz_hits.append(f"{rel}:{lineno}:{m_buzz.group(0)}")

        self.assertEqual(secret_hits, [], msg="Secret/key literals:\n" + "\n".join(secret_hits))
        self.assertEqual(home_hits, [], msg="Hardcoded user home paths:\n" + "\n".join(home_hits))
        self.assertEqual(dash_hits, [], msg="Forbidden em/en-dashes:\n" + "\n".join(dash_hits))
        self.assertEqual(triple_hits, [], msg="Forbidden triple-hyphens:\n" + "\n".join(triple_hits))
        self.assertEqual(buzz_hits, [], msg="Forbidden marketing buzzwords:\n" + "\n".join(buzz_hits))


if __name__ == "__main__":
    unittest.main()
