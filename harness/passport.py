"""Offline zero-JS CSP-locked HTML5 Passport generator, deterministic bundle builder, and AST verifier (Section 7.19)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import base64
import gzip
import hashlib
import html
from html.parser import HTMLParser
import io
import pathlib
import re
import tarfile
from typing import Any, Dict, List, Optional, Tuple

from harness import GLOBAL_INVARIANT, HARNESS_VERSION
from harness.canonical import canonical_json_bytes, canonical_json_str, domain_digest, sha256_bytes, strict_json_loads, utc_now
from harness.config import HARNESS_TEMPLATES_DIR
from harness.contracts import generate_id, require_digest, require_id
from harness.errors import HarnessError
from harness.evidence import compose_pipeline_evidence, downgrade_cached, empty_evidence, make_evidence, validate_evidence
from harness.filesystem import atomic_write_private, check_filename_hygiene, ensure_private_dir, read_jailed_bytes
from harness.scrub import scrub_value, verify_serialized_clean
from pipelines.commitments import verify_hops_sequence


_TEMPLATE_VAR_RE = re.compile(r"\{\{([A-Z0-9_]+)\}\}")
PASSPORT_FILENAME_RE = re.compile(r"^[0-9a-f]{32}\.(?:html|json|tar\.gz)$")

_FORBIDDEN_HTML_TAGS = frozenset(
    {
        "script",
        "iframe",
        "object",
        "embed",
        "link",
        "base",
        "svg",
        "noscript",
        "template",
        "form",
        "frame",
        "frameset",
    }
)


def _load_template_assets() -> Tuple[str, str, str]:
    css_bytes, _ = read_jailed_bytes(HARNESS_TEMPLATES_DIR, ["passport.css"], max_bytes=65536)
    html_bytes, _ = read_jailed_bytes(HARNESS_TEMPLATES_DIR, ["passport.html"], max_bytes=65536)
    css_text = css_bytes.decode("utf-8", errors="strict")
    style_hash = base64.b64encode(hashlib.sha256(css_text.encode("utf-8")).digest()).decode("ascii")
    return html_bytes.decode("utf-8", errors="strict"), css_text, style_hash


def _render_evidence_axes_html(ev: Dict[str, Any]) -> str:
    validate_evidence(ev)
    cards = [
        ("E0 Integrity", ev["e0"]["kind"], ev["e0"]["status"], f"Anchor: {ev['e0']['anchor']}", "axis-card"),
        (
            "E1 Enforcement",
            ev["e1"]["kind"],
            ev["e1"]["status"],
            f"Transcript independent: {str(ev['e1']['transcript_independent']).lower()}",
            "axis-card",
        ),
        (
            "E2 Measurement",
            ev["e2"]["kind"],
            ev["e2"]["status"],
            f"Freshness: {ev['e2']['freshness']}",
            "axis-card",
        ),
        (
            "E2+ Mathematics",
            ev["e2_plus"]["kind"],
            ev["e2_plus"]["status"],
            f"Production mapping: {ev['e2_plus']['production_mapping']}",
            "axis-card",
        ),
        (
            "E3 World Effect",
            ev["e3"]["kind"],
            ev["e3"]["status"],
            "External party witness required",
            "axis-card axis-e3",
        ),
    ]
    parts: List[str] = []
    for title, kind, status, note, cls in cards:
        badge_cls = (
            "badge-e3"
            if "e3" in cls
            else ("badge-ok" if status == "VERIFIED" else ("badge-err" if status == "FAILED" else "badge-warn"))
        )
        parts.append(
            f'<div class="{cls}">'
            f"<h3>{html.escape(title, quote=True)}</h3>"
            f'<p><span class="badge {badge_cls}">{html.escape(str(kind), quote=True)}</span> '
            f'<span class="badge">{html.escape(str(status), quote=True)}</span></p>'
            f'<p class="muted">{html.escape(note, quote=True)}</p>'
            f"</div>"
        )
    return "\n".join(parts)


def _render_hops_table_html(hops: List[Dict[str, Any]]) -> str:
    if not hops:
        return '<p class="muted">Single operation run (no multi-hop pipeline records).</p>'
    rows: List[str] = [
        "<table><thead><tr><th>#</th><th>Operation</th><th>Mode</th><th>Types</th><th>Status</th><th>Commitment Digest</th></tr></thead><tbody>"
    ]
    for hop in hops:
        pos = html.escape(str(hop.get("position", "")), quote=True)
        op = html.escape(str(hop.get("operation", "")), quote=True)
        mode = html.escape(str(hop.get("mode", "")), quote=True)
        types = html.escape(f"{hop.get('input_type', '')} -> {hop.get('output_type', '')}", quote=True)
        status = html.escape(str(hop.get("commitment", {}).get("execution_status", "")), quote=True)
        cdig = html.escape(str(hop.get("commitment_digest", "")), quote=True)
        rows.append(
            f"<tr><td>{pos}</td><td>{op}</td><td>{mode}</td><td>{types}</td><td>{status}</td><td><code>{cdig}</code></td></tr>"
        )
    rows.append("</tbody></table>")
    return "\n".join(rows)


def _render_passport_html_from_manifest(manifest: Dict[str, Any], canon_manifest_str: str) -> bytes:
    """Deterministically render canonical zero-JS Passport HTML in a single substitution pass (PASS-01/PASS-03)."""
    tmpl_html, css_text, style_hash = _load_template_assets()
    ev = validate_evidence(manifest["evidence"])
    hops = list(manifest.get("hops") or [])
    scope_items = [
        f"<p><strong>Operation:</strong> {html.escape(str(manifest['operation']), quote=True)}</p>",
        f"<p><strong>Execution State:</strong> {html.escape(str(manifest['state']), quote=True)}</p>",
        f"<p><strong>Result Digest:</strong> <code>{html.escape(str(manifest['result_digest'] or 'NONE'), quote=True)}</code></p>",
        f"<p><strong>Pipeline Manifest Digest:</strong> <code>{html.escape(str(manifest['pipeline_manifest_digest'] or 'NONE'), quote=True)}</code></p>",
    ]
    subs: Dict[str, str] = {
        "STYLE_HASH": style_hash,
        "STYLE_CONTENT": css_text,
        "PASSPORT_ID": html.escape(str(manifest["passport_id"]), quote=True),
        "RUN_ID": html.escape(str(manifest["run_id"]), quote=True),
        "MODE": html.escape(str(manifest["mode"]), quote=True),
        "CREATED_AT": html.escape(str(manifest["created_at"]), quote=True),
        "MANIFEST_DIGEST": html.escape(str(manifest["manifest_digest"]), quote=True),
        "POLICY_DIGEST": html.escape(str(manifest.get("policy_digest") or "NONE"), quote=True),
        "EVIDENCE_AXES_HTML": _render_evidence_axes_html(ev),
        "HOPS_TABLE_HTML": _render_hops_table_html(hops),
        "SCOPE_HTML": "\n".join(scope_items),
        "CANONICAL_MANIFEST_JSON": html.escape(canon_manifest_str, quote=True),
    }

    def _sub_one(match: re.Match[str]) -> str:
        name = match.group(1)
        if name not in subs:
            raise HarnessError("INTERNAL_ERROR", f"Unknown passport template placeholder: {name}")
        return subs[name]

    rendered = _TEMPLATE_VAR_RE.sub(_sub_one, tmpl_html)
    return rendered.encode("utf-8")


def generate_passport(
    state_dir: pathlib.Path,
    *,
    session_id: str,
    run_record: Dict[str, Any],
    fmt: str = "html",
    policy_digest: Optional[str] = None,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Export an allowlisted, scrubbed offline Passport bound to immutable run provenance and cached freshness (P0-09)."""
    if fmt not in ("html", "json", "bundle"):
        raise HarnessError("INVALID_FIELD", "Passport format must be html, json, or bundle.", field="format")

    # P0-09: Verify immutable originating session_id & execution-time policy_digest correspondence!
    run_sid = run_record.get("session_id")
    if isinstance(run_sid, str) and run_sid and run_sid != session_id:
        raise HarnessError("NOT_FOUND", "Run does not belong to the requested session.")

    run_pdig = run_record.get("policy_digest")
    if policy_digest is not None and isinstance(run_pdig, str) and run_pdig and policy_digest != run_pdig:
        raise HarnessError(
            "REVISION_CONFLICT",
            "Supplied policy_digest does not match immutable execution-time policy_digest bound to this run.",
            field="policy_digest",
        )
    effective_policy_digest = run_pdig if isinstance(run_pdig, str) and run_pdig else policy_digest

    passport_id = generate_id()
    created_at = utc_now()
    run_id = str(run_record["run_id"])
    mode = str(run_record.get("mode", "PORTABLE"))
    raw_ev = validate_evidence(run_record.get("evidence") or empty_evidence())
    orig_freshness = str(raw_ev["e2"]["freshness"])
    # P0-09: Persisted run evidence exported into an offline Passport MUST be presented with CACHED freshness!
    ev = downgrade_cached(raw_ev)
    hops = list(run_record.get("hops") or [])

    # Cross-check embedded policy_digest against E1 evidence and pipeline hops before exporting.
    if effective_policy_digest is None and isinstance(ev["e1"].get("policy_digest"), str):
        effective_policy_digest = ev["e1"]["policy_digest"]
    if (
        effective_policy_digest is not None
        and isinstance(ev["e1"].get("policy_digest"), str)
        and ev["e1"]["policy_digest"] != effective_policy_digest
    ):
        raise HarnessError("REVISION_CONFLICT", "Run policy_digest contradicts E1 evidence policy_digest.")

    manifest_body = scrub_value(
        {
            "schema": "mekreflect.passport-manifest.v1",
            "harness_version": HARNESS_VERSION,
            "global_invariant": GLOBAL_INVARIANT,
            "passport_id": passport_id,
            "run_id": run_id,
            "operation": str(run_record.get("operation", "unknown")),
            "mode": mode,
            "state": str(run_record.get("state", "COMMITTED")),
            "policy_digest": effective_policy_digest,
            "result_digest": run_record.get("result_digest"),
            "pipeline_manifest_digest": run_record.get("pipeline_manifest_digest"),
            "original_measurement_freshness": orig_freshness,
            "hops": hops,
            "evidence": ev,
            "created_at": created_at,
        }
    )
    manifest_digest = domain_digest("mekreflect.passport-manifest.v1", manifest_body)
    manifest = dict(manifest_body)
    manifest["manifest_digest"] = manifest_digest

    canon_manifest_str = canonical_json_str(manifest)
    verify_serialized_clean(canon_manifest_str)

    html_bytes = _render_passport_html_from_manifest(manifest, canon_manifest_str)
    verify_serialized_clean(html_bytes.decode("utf-8"))
    json_bytes = (canon_manifest_str + "\n").encode("utf-8")

    pdir = ensure_private_dir(state_dir / "passports")
    if fmt == "html":
        ext = "html"
        out_bytes = html_bytes
    elif fmt == "json":
        ext = "json"
        out_bytes = json_bytes
    else:
        ext = "tar.gz"
        out_bytes = _build_deterministic_bundle(passport_id, html_bytes, json_bytes)

    artifact_file = pdir / f"{passport_id}.{ext}"
    artifact_digest = atomic_write_private(artifact_file, out_bytes)

    meta = {
        "passport_id": passport_id,
        "session_id": session_id,
        "run_id": run_id,
        "format": fmt,
        "filename": artifact_file.name,
        "artifact_digest": artifact_digest,
        "manifest_digest": manifest_digest,
        "size_bytes": len(out_bytes),
        "download_path": f"/api/v1/passport/{passport_id}/download",
        "created_at": created_at,
    }
    atomic_write_private(pdir / f"{passport_id}.meta.json", canonical_json_bytes(meta) + b"\n")

    descriptor = {
        "passport_id": passport_id,
        "run_id": run_id,
        "format": fmt,
        "artifact_digest": artifact_digest,
        "manifest_digest": manifest_digest,
        "size_bytes": len(out_bytes),
        "download_path": meta["download_path"],
        "created_at": created_at,
    }
    export_ev = make_evidence(
        e0={
            "kind": "E0-HASHCHAIN",
            "status": "VERIFIED",
            "artifact_digest": artifact_digest,
            "verification_digest": manifest_digest,
            "anchor": "LOCAL_HEAD",
        },
        e1=dict(ev["e1"]),
        e2=dict(ev["e2"]),
        e2_plus=dict(ev["e2_plus"]),
    )
    return descriptor, export_ev


def _build_deterministic_bundle(passport_id: str, html_bytes: bytes, json_bytes: bytes) -> bytes:
    """Create a deterministic tar.gz bundle with scrubbed members, zero absolute paths, and SHA256 inventory."""
    members = [
        ("passport.html", html_bytes),
        ("manifest.json", json_bytes),
    ]
    sums_lines = [f"{sha256_bytes(data)}  {name}\n" for name, data in members]
    members.append(("SHA256SUMS.txt", "".join(sums_lines).encode("utf-8")))

    for name, _ in members:
        issues = check_filename_hygiene(name)
        if issues:
            raise HarnessError("SAFETY_REJECTION", f"Bundle hygiene rejected member {name}.")

    buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buf, mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as tf:
            for name, data in sorted(members, key=lambda x: x[0]):
                ti = tarfile.TarInfo(name=name)
                ti.size = len(data)
                ti.mtime = 0
                ti.mode = 0o644
                ti.uid = 0
                ti.gid = 0
                ti.uname = "mekreflect"
                ti.gname = "mekreflect"
                tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def read_passport_download(
    state_dir: pathlib.Path,
    *,
    session_id: str,
    passport_id: str,
) -> Tuple[bytes, str, str]:
    """Read stored passport bytes for authenticated same-origin download (PASS-04 filename check)."""
    require_id(passport_id, "passport_id")
    pdir = ensure_private_dir(state_dir / "passports")
    mname = f"{passport_id}.meta.json"
    if not (pdir / mname).exists():
        raise HarnessError("NOT_FOUND", f"Passport '{passport_id}' not found.")
    raw_meta, _ = read_jailed_bytes(pdir, [mname], max_bytes=32768)
    meta = strict_json_loads(raw_meta)
    if meta.get("session_id") != session_id:
        raise HarnessError("NOT_FOUND", "Passport does not belong to the active session.")
    fname = str(meta["filename"])
    if not PASSPORT_FILENAME_RE.match(fname):
        raise HarnessError("SAFETY_REJECTION", "Stored passport filename failed strict allowlist validation.")
    raw, _ = read_jailed_bytes(pdir, [fname], max_bytes=8 * 1024 * 1024)
    if sha256_bytes(raw) != meta["artifact_digest"]:
        raise HarnessError("INVALID_ARTIFACT", "Stored passport digest mismatch.")
    fmt = meta["format"]
    ctype = (
        "text/html; charset=utf-8"
        if fmt == "html"
        else ("application/json; charset=utf-8" if fmt == "json" else "application/gzip")
    )
    return raw, ctype, fname


class _PassportASTInspector(HTMLParser):
    """Strict HTMLParser AST inspector replacing regex scanning (PASS-02)."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.in_head = False
        self.in_body = False
        self.seen_body = False
        self.in_style = False
        self.in_manifest_pre = False
        self.csp_metas: List[Tuple[str, bool, bool]] = []  # (content, in_head, before_style_and_body)
        self.styles: List[Tuple[str, List[Tuple[str, Optional[str]]]]] = []
        self._cur_style_chunks: List[str] = []
        self._cur_style_attrs: List[Tuple[str, Optional[str]]] = []
        self.manifest_pre_blocks: List[str] = []
        self._cur_manifest_chunks: List[str] = []
        self.forbidden_issues: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        t = tag.lower()
        if t in _FORBIDDEN_HTML_TAGS:
            self.forbidden_issues.append(f"FORBIDDEN_TAG_{t.upper()}")

        attr_map: Dict[str, str] = {}
        for k, v in attrs:
            lk = k.lower()
            val = "" if v is None else v
            if lk.startswith("on") or lk in ("style", "srcdoc", "href", "src", "action", "formaction"):
                self.forbidden_issues.append(f"FORBIDDEN_ATTR_{lk.upper()}")
            attr_map[lk] = val

        if t == "head":
            self.in_head = True
        elif t == "body":
            self.in_body = True
            self.seen_body = True
        elif t == "meta":
            he = attr_map.get("http-equiv", "").strip().lower()
            if he == "content-security-policy":
                before = (not self.styles) and (not self.in_style) and (not self.seen_body)
                self.csp_metas.append((attr_map.get("content", ""), self.in_head, before))
            elif he == "refresh":
                self.forbidden_issues.append("FORBIDDEN_META_REFRESH")
        elif t == "style":
            self.in_style = True
            self._cur_style_chunks = []
            self._cur_style_attrs = list(attrs)
        elif t == "pre" and attr_map.get("id") == "mekreflect-manifest-json":
            self.in_manifest_pre = True
            self._cur_manifest_chunks = []

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "head":
            self.in_head = False
        elif t == "body":
            self.in_body = False
        elif t == "style" and self.in_style:
            self.styles.append(("".join(self._cur_style_chunks), self._cur_style_attrs))
            self.in_style = False
        elif t == "pre" and self.in_manifest_pre:
            self.manifest_pre_blocks.append("".join(self._cur_manifest_chunks))
            self.in_manifest_pre = False

    def handle_data(self, data: str) -> None:
        if self.in_style:
            self._cur_style_chunks.append(data)
        elif self.in_manifest_pre:
            self._cur_manifest_chunks.append(data)

    def handle_entityref(self, name: str) -> None:
        raw = f"&{name};"
        if self.in_style:
            self._cur_style_chunks.append(raw)
        elif self.in_manifest_pre:
            self._cur_manifest_chunks.append(raw)

    def handle_charref(self, name: str) -> None:
        raw = f"&#{name};"
        if self.in_style:
            self._cur_style_chunks.append(raw)
        elif self.in_manifest_pre:
            self._cur_manifest_chunks.append(raw)


def _validate_parsed_csp(csp_value: str, expected_style_hash: str) -> List[str]:
    """Parse CSP directives strictly and require exact closed policy with zero unsafe tokens (PASS-02)."""
    issues: List[str] = []
    lower_val = csp_value.lower()
    for bad_tok in ("'unsafe-inline'", "'unsafe-eval'", "*", "http:", "https:", "data:"):
        if bad_tok in lower_val:
            issues.append("UNSAFE_CSP_TOKEN")
            break

    directives: Dict[str, List[str]] = {}
    for seg in csp_value.split(";"):
        part = seg.strip()
        if not part:
            continue
        tokens = part.split()
        name = tokens[0].lower()
        vals = tokens[1:]
        if name in directives:
            issues.append(f"DUPLICATE_CSP_DIRECTIVE_{name.upper()}")
        directives[name] = vals

    expected = {
        "default-src": ["'none'"],
        "style-src": [f"'sha256-{expected_style_hash}'"],
        "img-src": ["'none'"],
        "script-src": ["'none'"],
        "object-src": ["'none'"],
        "frame-src": ["'none'"],
        "worker-src": ["'none'"],
        "script-src-attr": ["'none'"],
        "style-src-attr": ["'none'"],
        "base-uri": ["'none'"],
        "form-action": ["'none'"],
    }
    if directives.get("style-src") != expected["style-src"]:
        issues.append("CSP_STYLE_HASH_MISMATCH")
    if directives != expected:
        issues.append("CSP_DIRECTIVE_SET_MISMATCH")
    return issues


def verify_passport_html_file(
    path: pathlib.Path,
    *,
    expected_artifact_sha256: Optional[str] = None,
    expected_manifest_digest: Optional[str] = None,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Standalone AST + byte-exact verifier for offline Passport HTML (PASS-01, PASS-02, APP-CRYPTO-05)."""
    if expected_artifact_sha256 is not None:
        require_digest(expected_artifact_sha256, "expected_artifact_sha256")
    if expected_manifest_digest is not None:
        require_digest(expected_manifest_digest, "expected_manifest_digest")
    raw, _ = read_jailed_bytes(path.parent, [path.name], max_bytes=8 * 1024 * 1024)
    text = raw.decode("utf-8", errors="strict")
    file_digest = sha256_bytes(raw)

    inspector = _PassportASTInspector()
    inspector.feed(text)
    inspector.close()

    issues: List[str] = list(dict.fromkeys(inspector.forbidden_issues))

    # Exactly one CSP meta inside <head> before <style>/<body>
    if len(inspector.csp_metas) != 1:
        issues.append("MISSING_OR_DUPLICATE_CSP_META")
    # Exactly one attributeless <style> block
    if len(inspector.styles) != 1:
        issues.append("MISSING_OR_DUPLICATE_STYLE_BLOCK")

    if len(inspector.csp_metas) == 1 and len(inspector.styles) == 1:
        csp_val, in_head, before_style = inspector.csp_metas[0]
        style_text, style_attrs = inspector.styles[0]
        if not in_head or not before_style:
            issues.append("CSP_POSITION_INVALID")
        if style_attrs:
            issues.append("STYLE_ATTRIBUTES_FORBIDDEN")
        calc_hash = base64.b64encode(hashlib.sha256(style_text.encode("utf-8")).digest()).decode("ascii")
        issues.extend(_validate_parsed_csp(csp_val, calc_hash))

    manifest_digest: Optional[str] = None
    manifest_obj: Optional[Dict[str, Any]] = None
    canon_manifest_str: Optional[str] = None
    if len(inspector.manifest_pre_blocks) != 1:
        issues.append("MISSING_OR_DUPLICATE_EMBEDDED_MANIFEST")
    else:
        unescaped = html.unescape(inspector.manifest_pre_blocks[0])
        try:
            manifest = strict_json_loads(unescaped)
            if not isinstance(manifest, dict) or "manifest_digest" not in manifest:
                issues.append("MALFORMED_MANIFEST")
            else:
                embedded = str(manifest["manifest_digest"])
                body = {k: v for k, v in manifest.items() if k != "manifest_digest"}
                calc = domain_digest("mekreflect.passport-manifest.v1", body)
                if calc != embedded:
                    issues.append("MANIFEST_DIGEST_MISMATCH")
                else:
                    manifest_digest = embedded
                    manifest_obj = manifest
                    canon_manifest_str = canonical_json_str(manifest)
                top_ev = validate_evidence(manifest.get("evidence"))
                top_policy_digest = manifest.get("policy_digest")
                if (
                    isinstance(top_policy_digest, str)
                    and isinstance(top_ev["e1"].get("policy_digest"), str)
                    and top_ev["e1"]["policy_digest"] != top_policy_digest
                ):
                    issues.append("POLICY_DIGEST_E1_MISMATCH")
                # APP-CRYPTO-05, P0-09 & CD-C3: Reject empty/missing hops so unsigned manifests cannot forge arbitrary VERIFIED claims!
                embedded_hops = manifest.get("hops")
                if not isinstance(embedded_hops, list) or len(embedded_hops) == 0:
                    issues.append("EMPTY_OR_MISSING_HOPS")
                else:
                    hcheck = verify_hops_sequence(
                        embedded_hops,
                        expected_policy_digest=top_policy_digest if isinstance(top_policy_digest, str) else None,
                    )
                    issues.extend(hcheck["issues"])
                    if len(hcheck["hop_evidences"]) == len(embedded_hops):
                        recomp = downgrade_cached(compose_pipeline_evidence(hcheck["hop_evidences"]))
                        if top_ev != recomp:
                            issues.append("EMBEDDED_HOPS_EVIDENCE_MISMATCH")
                if top_ev["e0"]["kind"] == "E0-MLDSA87" and top_ev["e0"]["status"] == "VERIFIED":
                    issues.append("UNVERIFIED_SIGNATURE_CLAIM")
        except (HarnessError, KeyError, TypeError, ValueError):
            issues.append("MALFORMED_MANIFEST")

    # PASS-01: Deterministically re-render canonical expected HTML bytes from verified manifest and enforce exact byte equality!
    if manifest_obj is not None and canon_manifest_str is not None:
        try:
            expected_bytes = _render_passport_html_from_manifest(manifest_obj, canon_manifest_str)
            if raw != expected_bytes:
                issues.append("HTML_BODY_MANIFEST_MISMATCH")
        except (HarnessError, KeyError, TypeError, ValueError):
            issues.append("HTML_BODY_MANIFEST_MISMATCH")

    # APP-CRYPTO-05: Bind expected_artifact_sha256 STRICTLY to file_digest (never conflated with manifest_digest).
    if expected_artifact_sha256 is not None and expected_artifact_sha256 != file_digest:
        issues.append("EXPECTED_ARTIFACT_DIGEST_MISMATCH")
    if expected_manifest_digest is not None and manifest_digest != expected_manifest_digest:
        issues.append("EXPECTED_MANIFEST_DIGEST_MISMATCH")

    issues = list(dict.fromkeys(issues))
    ok = len(issues) == 0
    pinned = expected_artifact_sha256 is not None or expected_manifest_digest is not None
    anchor = "INDEPENDENT_HEAD" if (ok and pinned) else ("LOCAL_HEAD" if ok else "NONE")
    report = {
        "verified": ok,
        "file_digest": file_digest,
        "manifest_digest": manifest_digest,
        "expected_artifact_sha256": expected_artifact_sha256,
        "expected_manifest_digest": expected_manifest_digest,
        "issues": issues,
        "limitation": "Standalone HTML verification validates AST containment, CSP style hash, embedded hop commitments, and byte-exact manifest-to-DOM parity; external signature verification requires separate pinned verification material.",
    }
    ev = make_evidence(
        e0={
            "kind": "E0-HASHCHAIN",
            "status": "VERIFIED" if ok else "FAILED",
            "artifact_digest": file_digest,
            "verification_digest": manifest_digest,
            "anchor": anchor,
        }
    )
    return report, ev
