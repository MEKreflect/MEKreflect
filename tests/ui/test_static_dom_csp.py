#!/usr/bin/env python3
"""Static DOM, CSP, SVG, Network, and Hygiene scanner for MEKreflect Studio UI."""

import ast
from html.parser import HTMLParser
from pathlib import Path
import re
import sys
import unicodedata
import unittest

sys.dont_write_bytecode = True

REPO_ROOT = Path(__file__).resolve().parents[2]
STUDIO_DIR = REPO_ROOT / "studio"
UI_TESTS_DIR = REPO_ROOT / "tests" / "ui"
README_PATH = REPO_ROOT / "README.md"

ALLOWED_SVG_TAGS = {
    "svg",
    "g",
    "path",
    "line",
    "polyline",
    "polygon",
    "rect",
    "circle",
    "text",
    "title",
    "desc",
}

# Build forbidden tokens dynamically so this scanner file never self-triggers hygiene checks.
FORBIDDEN_DOM_PATTERNS = [
    ("inner" + "HTML", re.compile(r"\binner" + r"HTML\b")),
    ("outer" + "HTML", re.compile(r"\bouter" + r"HTML\b")),
    ("insertAdjacent" + "HTML", re.compile(r"\binsertAdjacent" + r"HTML\b")),
    ("document." + "write", re.compile(r"\bdocument\." + r"write(?:ln)?\s*\(")),
    ("standalone_eval", re.compile(r"(?<![.\w])eval\s*\(")),
    ("Function_ctor", re.compile(r"\bnew\s+Function\b|(?<![.\w])Function\s*\(")),
    ("DOM" + "Parser", re.compile(r"\bDOM" + r"Parser\b")),
    ("js_url_scheme", re.compile(r"java" + r"script\s*:", re.IGNORECASE)),
    ("srcdoc_attr", re.compile(r"\bsrcdoc\b", re.IGNORECASE)),
    ("setTimeout_string", re.compile(r"\bset(?:Timeout|Interval)\s*\(\s*['\"`]")),
    ("inline_style_mutation", re.compile(r"\.style\s*[.=]|setAttribute\s*\(\s*['\"]style['\"]")),
    ("xmlhttprequest", re.compile(r"\bXMLHttpRequest\b")),
    ("eventsource", re.compile(r"\bEventSource\b")),
    ("websocket", re.compile(r"\bWebSocket\b")),
    ("sendbeacon", re.compile(r"\bsendBeacon\b")),
    ("web_storage", re.compile(r"\b(?:local|session)Storage\b")),
    ("document_cookie", re.compile(r"\bdocument\.cookie\b")),
    ("url_nonce_query", re.compile(r"[?&]nonce=", re.IGNORECASE)),
    ("dynamic_import", re.compile(r"(?<![.\w])import\s*\(")),
]

FORBIDDEN_CSS_PATTERNS = [
    ("css_url", re.compile(r"\burl\s*\(", re.IGNORECASE)),
    ("css_import", re.compile(r"@import\b", re.IGNORECASE)),
    ("css_expression", re.compile(r"\bexpression\s*\(", re.IGNORECASE)),
]

FORBIDDEN_SVG_PATTERNS = [
    ("foreignObject", re.compile(r"\bforeignObject\b")),
    ("xlink_href", re.compile(r"xlink:href", re.IGNORECASE)),
    ("svg_animate", re.compile(r"['\"]animate(?:Transform|Motion)?['\"]")),
]

CLOSED_FILENAME_SUBSTRINGS = [
    "".join(["k", "e", "y"]),
    "".join(["s", "e", "c", "r", "e", "t"]),
    "".join(["t", "o", "k", "e", "n"]),
    "".join(["c", "r", "e", "d"]),
    "".join(["s", "e", "e", "d"]),
    "".join(["w", "a", "l", "l", "e", "t"]),
]

GENERIC_LEAK_PATTERNS = [
    ("machine_home_path", re.compile(r"/(?:Users|home)/[A-Za-z0-9._-]+/")),
    ("private_material_pem", re.compile(r"-{5}BEGIN\s+[A-Z0-9\s]*PRIVATE\s+KEY-{5}")),
]

FORBIDDEN_PUNCTUATION = [
    ("em_dash", chr(0x2014)),
    ("en_dash", chr(0x2013)),
    ("triple_hyphen", "-" * 3),
]

AI_BUZZWORDS = [
    "revolut" + "ionary",
    "game-chan" + "ging",
    "seam" + "less",
    "unle" + "ash",
    "cutting-ed" + "ge",
    "superch" + "arge",
    "next-genera" + "tion",
    "empo" + "wer",
    "holis" + "tic",
    "syne" + "rgy",
    "bleeding-ed" + "ge",
    "enterprise-gra" + "de",
    "world-cla" + "ss",
    "effort" + "less",
    "turn" + "key",
    "transforma" + "tive",
]


class StrictHtmlInspector(HTMLParser):
    """Parses studio/index.html and records any strict CSP or DOM policy violation."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.violations = []
        self.in_script = False
        self.script_has_src = False
        self.in_style = False
        self.nonce_metas = []

    def handle_starttag(self, tag, attrs):
        low_tag = tag.lower()
        attr_map = {}
        for name, value in attrs:
            low_name = name.lower()
            attr_map[low_name] = value or ""
            if low_name.startswith("on"):
                self.violations.append(f"Inline event handler attribute '{name}' on <{tag}>")
            if low_name == "style":
                self.violations.append(f"Inline style attribute on <{tag}>")
            if low_name in ("href", "src", "action", "formaction"):
                val = (value or "").strip().lower()
                if (
                    val.startswith("http://")
                    or val.startswith("https://")
                    or val.startswith("//")
                    or val.startswith("data:")
                    or val.startswith("java" + "script:")
                ):
                    self.violations.append(f"Disallowed URL '{value}' in {name} on <{tag}>")

        if low_tag == "style":
            self.in_style = True
            self.violations.append("Inline <style> block forbidden in studio/index.html")
        elif low_tag == "script":
            self.in_script = True
            self.script_has_src = bool(attr_map.get("src"))
            if not self.script_has_src:
                self.violations.append("Inline <script> without external src forbidden")
        elif low_tag == "meta" and attr_map.get("name", "").lower() == "mek-nonce":
            self.nonce_metas.append(attr_map.get("content", ""))

    def handle_endtag(self, tag):
        low_tag = tag.lower()
        if low_tag == "script":
            self.in_script = False
            self.script_has_src = False
        elif low_tag == "style":
            self.in_style = False

    def handle_data(self, data):
        if self.in_script and data.strip():
            self.violations.append("Non-empty executable body inside <script> tag")


class TestStaticDomCsp(unittest.TestCase):
    """Static security, CSP containment, and hygiene tests for Studio UI and README."""

    def _studio_js_files(self):
        return sorted((STUDIO_DIR / "js").rglob("*.js"))

    def _studio_css_files(self):
        return sorted((STUDIO_DIR / "styles").rglob("*.css"))

    def test_required_ui_files_exist(self):
        expected = [
            STUDIO_DIR / "index.html",
            STUDIO_DIR / "styles" / "theme.css",
            STUDIO_DIR / "styles" / "layout.css",
            STUDIO_DIR / "styles" / "components.css",
            STUDIO_DIR / "js" / "app.js",
            STUDIO_DIR / "js" / "api.js",
            STUDIO_DIR / "js" / "state.js",
            STUDIO_DIR / "js" / "palette.js",
            STUDIO_DIR / "js" / "svg_charts.js",
            STUDIO_DIR / "js" / "views" / "arena.js",
            STUDIO_DIR / "js" / "views" / "workbench.js",
            STUDIO_DIR / "js" / "views" / "pipelines.js",
            STUDIO_DIR / "js" / "views" / "receipts.js",
            STUDIO_DIR / "js" / "views" / "settings.js",
            README_PATH,
        ]
        for path in expected:
            self.assertTrue(path.is_file(), f"Missing required UI/docs file: {path}")

    def test_index_html_strict_csp_structure(self):
        html_path = STUDIO_DIR / "index.html"
        content = html_path.read_text(encoding="utf-8")
        parser = StrictHtmlInspector()
        parser.feed(content)
        parser.close()
        self.assertEqual(parser.violations, [], f"HTML CSP violations: {parser.violations}")
        self.assertEqual(
            parser.nonce_metas,
            ["SERVER_GENERATED_VALUE"],
            "Expected exactly one <meta name='mek-nonce' content='SERVER_GENERATED_VALUE'>",
        )
        self.assertNotIn('data-view="proofs"', content)
        self.assertNotIn("nav-item-", content)

    def test_js_zero_unsafe_dom_sinks_and_network_isolation(self):
        js_files = self._studio_js_files()
        self.assertGreaterEqual(len(js_files), 10)
        fetch_re = re.compile(r"(?<![.\w])fetch\s*\(")
        ext_url_re = re.compile(r"https?://", re.IGNORECASE)

        for js_path in js_files:
            text = js_path.read_text(encoding="utf-8")
            for label, pattern in FORBIDDEN_DOM_PATTERNS:
                self.assertIsNone(
                    pattern.search(text),
                    f"Forbidden DOM/JS pattern '{label}' detected in {js_path.relative_to(REPO_ROOT)}",
                )
            for label, pattern in FORBIDDEN_SVG_PATTERNS:
                self.assertIsNone(
                    pattern.search(text),
                    f"Forbidden SVG pattern '{label}' detected in {js_path.relative_to(REPO_ROOT)}",
                )
            if js_path.name != "api.js":
                self.assertIsNone(
                    fetch_re.search(text),
                    f"Direct fetch() outside studio/js/api.js detected in {js_path.relative_to(REPO_ROOT)}",
                )
            if js_path.name != "svg_charts.js":
                self.assertIsNone(
                    ext_url_re.search(text),
                    f"External HTTP(S) literal detected in {js_path.relative_to(REPO_ROOT)}",
                )
            else:
                # Only the XML SVG namespace URI is permitted in svg_charts.js
                cleaned = text.replace("http://www.w3.org/2000/svg", "")
                self.assertIsNone(
                    ext_url_re.search(cleaned),
                    "Unexpected external HTTP(S) URL in studio/js/svg_charts.js",
                )

    def test_api_js_enforces_nonce_removal_and_e3_invariant(self):
        api_text = (STUDIO_DIR / "js" / "api.js").read_text(encoding="utf-8")
        self.assertIn("meta.remove()", api_text)
        self.assertIn('credentials: "same-origin"', api_text)
        self.assertIn('mode: "same-origin"', api_text)
        self.assertIn('cache: "no-store"', api_text)
        self.assertIn('redirect: "error"', api_text)
        self.assertIn("NOT_ESTABLISHED", api_text)
        self.assertIn("X-MEK-Nonce", api_text)

    def test_svg_charts_strict_element_allowlist(self):
        svg_text = (STUDIO_DIR / "js" / "svg_charts.js").read_text(encoding="utf-8")
        self.assertIn('createElementNS(SVG_NS, tag)', svg_text)
        self.assertIn('ALLOWED_SVG_TAGS.has(tag)', svg_text)
        for match in re.finditer(r'svgEl\(\s*"([a-zA-Z0-9_-]+)"', svg_text):
            tag = match.group(1)
            self.assertIn(tag, ALLOWED_SVG_TAGS, f"Unapproved SVG tag constructed: {tag}")

    def test_css_zero_external_refs(self):
        css_files = self._studio_css_files()
        self.assertGreaterEqual(len(css_files), 3)
        for css_path in css_files:
            text = css_path.read_text(encoding="utf-8")
            for label, pattern in FORBIDDEN_CSS_PATTERNS:
                self.assertIsNone(
                    pattern.search(text),
                    f"Forbidden CSS construct '{label}' in {css_path.relative_to(REPO_ROOT)}",
                )

    def test_ui_and_readme_hygiene_opsec_and_zero_ast_assert(self):
        roots = [STUDIO_DIR, UI_TESTS_DIR]
        all_files = [README_PATH]
        for root in roots:
            for item in sorted(root.rglob("*")):
                if item.is_file():
                    all_files.append(item)

        for path in all_files:
            rel = path.relative_to(REPO_ROOT)
            self.assertNotEqual(path.suffix, ".pyc", f"Bytecode file found: {rel}")
            self.assertNotIn("__pycache__", rel.parts, f"__pycache__ directory found: {rel}")
            for part in rel.parts:
                norm = unicodedata.normalize("NFKC", part).casefold()
                for closed in CLOSED_FILENAME_SUBSTRINGS:
                    self.assertNotIn(
                        closed,
                        norm,
                        f"Closed-word filename component '{part}' in {rel}",
                    )

            text = path.read_text(encoding="utf-8")
            for label, pattern in GENERIC_LEAK_PATTERNS:
                self.assertIsNone(pattern.search(text), f"Leak pattern '{label}' detected in {rel}")
            for label, token in FORBIDDEN_PUNCTUATION:
                self.assertNotIn(token, text, f"Forbidden punctuation '{label}' in {rel}")
            lowered = text.lower()
            for buzz in AI_BUZZWORDS:
                self.assertNotIn(buzz, lowered, f"Forbidden marketing buzzword '{buzz}' in {rel}")

            if path.suffix == ".py":
                tree = ast.parse(text, filename=str(rel))
                assert_nodes = [n for n in ast.walk(tree) if isinstance(n, ast.Assert)]
                self.assertEqual(assert_nodes, [], f"ast.Assert node found in {rel}")

    def test_readme_opening_and_sections(self):
        readme = README_PATH.read_text(encoding="utf-8")
        expected_opening = "\n".join(
            [
                "# MEKreflect",
                "",
                "See what your agent tried to do.",
                "Understand why it was allowed or blocked.",
                "Change the policy and replay the decision.",
                "Inspect the evidence.",
                "Take the evidence with you.",
            ]
        )
        self.assertTrue(readme.startswith(expected_opening), "README.md opening must match canonical five-line intro")
        for heading in [
            "## 1. Five Human Questions",
            "## 2. Quickstart",
            "## 4. Portable vs. Live Capability Matrix",
            "## 6. Five Independent Evidence Axes",
            "## 8. One-Bit Integrity Experiment",
            "## 10. IDE Integration Guide",
            "## 11. Offline Passport Verification",
            "## 12. Security Perimeter & Limitations",
            "## 14. License",
        ]:
            self.assertIn(heading, readme, f"README.md missing required section: {heading}")
        # CLI passport syntax and digest pin flag regression checks
        self.assertNotIn("passport export", readme, "Broken 'passport export' CLI syntax must not appear in README")
        self.assertIn("./mekreflect passport --run-id", readme)
        self.assertIn("--expected-manifest-digest", readme)
        self.assertIn("--expected-artifact-sha256", readme)
        self.assertIn("MEKreflect/homebrew-tap", readme)

    def test_evidence_honesty_ui_contracts(self):
        # Workbench replay derives baseline policy digest from historical ledger entries
        wb_text = (STUDIO_DIR / "js" / "views" / "workbench.js").read_text(encoding="utf-8")
        self.assertIn("entries[0].policy_digest", wb_text)
        self.assertIn("Historical baseline policy (from ledger)", wb_text)

        # Evidence rail distinguishes CACHED/IMPORTED from fresh SESSION measurements
        app_text = (STUDIO_DIR / "js" / "app.js").read_text(encoding="utf-8")
        self.assertIn('ev.e2.status === "VERIFIED" && ev.e2.freshness === "SESSION"', app_text)
        self.assertIn('"Cached result ("', app_text)

        # Receipts attestation branches on e0.status, e0.anchor, and signer_trust_class
        rc_text = (STUDIO_DIR / "js" / "views" / "receipts.js").read_text(encoding="utf-8")
        self.assertIn('e0.status === "VERIFIED" && sigOk', rc_text)
        self.assertIn("E0 Anchor", rc_text)
        self.assertIn("Signer trust class", rc_text)

    def test_antigravity_profile_and_readme_first_class_listing(self):
        import json

        ag_path = REPO_ROOT / "plugins" / "ide" / "antigravity.json"
        self.assertTrue(ag_path.is_file(), "Missing Google Antigravity IDE profile plugins/ide/antigravity.json")
        ag_text = ag_path.read_text(encoding="utf-8")
        for label, pattern in GENERIC_LEAK_PATTERNS:
            self.assertIsNone(pattern.search(ag_text), f"Leak pattern '{label}' in plugins/ide/antigravity.json")
        for label, token in FORBIDDEN_PUNCTUATION:
            self.assertNotIn(token, ag_text, f"Forbidden punctuation '{label}' in plugins/ide/antigravity.json")
        ag_obj = json.loads(ag_text)
        self.assertIsInstance(ag_obj, dict)
        self.assertIn("mekreflect", ag_obj)
        self.assertIn("PreToolUse", ag_obj["mekreflect"])

        readme = README_PATH.read_text(encoding="utf-8")
        ide_sec_idx = readme.index("## 10. IDE Integration Guide")
        ag_idx = readme.index("plugins/ide/antigravity.json", ide_sec_idx)
        cc_idx = readme.index("plugins/ide/claude_code.json", ide_sec_idx)
        self.assertLess(ag_idx, cc_idx, "Google Antigravity must be listed first in the README IDE Integration Guide")


if __name__ == "__main__":
    unittest.main(verbosity=2)
