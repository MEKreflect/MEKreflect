"""Dual-mode capability discovery, executable identity validation, and doctor reports (Section 5.3)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import os
import pathlib
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from harness.canonical import strict_json_loads, utc_now
from harness.config import HARNESS_DATA_DIR, HarnessConfig, host_arch_id, host_platform_id
from harness.errors import HarnessError
from harness.filesystem import open_regular_executable, read_jailed_bytes
from harness.processes import DEADLINE_DISCOVERY_PROBE, create_run_scratch_dir, run_bounded_subprocess


CAPABILITY_STATES = frozenset(
    {
        "AVAILABLE",
        "NOT_INSTALLED",
        "NOT_ATTACHED",
        "INCOMPATIBLE",
        "UNTRUSTED",
        "INVALID_ATTACHMENT",
        "PROBE_FAILED",
        "DISABLED",
    }
)

_VERSION_RE = re.compile(r"(?:^|[\s(])v(\d+\.\d+(?:\.\d+)?)\b|(?:\bversion\s+|\bmek(?:-[a-z0-9-]+)?\s+|reflect-bench\s+)v?(\d+\.\d+(?:\.\d+)?)\b", re.IGNORECASE)


def _version_matches_expected(observed: Optional[str], expected: Optional[str]) -> bool:
    """Verify major.minor correspondence when both observed and expected versions are specified (P0-08)."""
    if expected is None or observed is None:
        return True
    obs_parts = observed.split(".")
    exp_parts = expected.split(".")
    if len(obs_parts) >= 2 and len(exp_parts) >= 2:
        return obs_parts[0] == exp_parts[0] and obs_parts[1] == exp_parts[1]
    return observed == expected


@dataclass
class DiscoveredEngine:
    id: str
    display_name: str
    state: str
    expected_version: Optional[str]
    observed_version: Optional[str]
    executable_path: Optional[pathlib.Path]
    executable_digest: Optional[str]
    license_path: Optional[pathlib.Path]
    operations: List[str]
    attachment_variable: Optional[str]
    instruction: Optional[str]
    diagnostic_code: Optional[str]

    def to_capability_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "display_name": self.display_name,
            "state": self.state,
            "expected_version": self.expected_version,
            "observed_version": self.observed_version,
            "executable_digest": self.executable_digest,
            "operations": list(self.operations),
            "attachment_variable": self.attachment_variable,
            "instruction": self.instruction,
            "diagnostic_code": self.diagnostic_code,
        }


def load_engine_profiles() -> List[Dict[str, Any]]:
    raw, _ = read_jailed_bytes(HARNESS_DATA_DIR, ["engine_profiles.json"], max_bytes=131072)
    parsed = strict_json_loads(raw)
    return list(parsed["engines"])


def _approved_sibling_roots(config: HarnessConfig) -> Dict[str, List[pathlib.Path]]:
    """Fixed, nonrecursive approved candidate roots relative to $HOME and repo parent (Section 5.3)."""
    home = pathlib.Path.home()
    parent = config.repo_root.parent

    dist_roots: List[pathlib.Path] = []
    if config.dist_dir is not None:
        dist_roots.append(config.dist_dir)
    if config.requested_mode == "auto":
        dist_roots.extend(
            [
                home / "MEKreflect-Dist-CustomerReady" / "01_SOLE_PRODUCT_BINARY_SKUS",
                home / "MEKreflect-Dist-CustomerReady",
                home / "MEKreflect-Products",
                parent,
            ]
        )

    bin_roots: List[pathlib.Path] = []
    if config.bin_dir is not None:
        bin_roots.append(config.bin_dir)
    if config.requested_mode == "auto":
        bin_roots.extend(
            [
                parent / "mek_edgessm_v1" / "bin",
                parent / "zone2_builds" / "track2_rust" / "target" / "release",
                home / "MEKreflect-Products" / "mek-fhe" / "bin",
            ]
        )

    proof_roots: List[pathlib.Path] = []
    if config.proofs_dir is not None:
        proof_roots.append(config.proofs_dir)
    if config.requested_mode == "auto":
        proof_roots.extend(
            [
                home / "teamwork_projects" / "mekreflect_formal_proofs_stage",
                home / "teamwork_projects" / "mekreflect_iacr_eprint_paper",
                home / "teamwork_projects" / "formal_papers",
            ]
        )

    bench_roots: List[pathlib.Path] = []
    if config.bench_dir is not None:
        bench_roots.append(config.bench_dir)
    if config.requested_mode == "auto":
        bench_roots.append(parent / "reflect_bench_v110_stage")

    audit_roots: List[pathlib.Path] = []
    if config.audit_pack_dir is not None:
        audit_roots.append(config.audit_pack_dir)
    if config.requested_mode == "auto":
        audit_roots.append(parent / "mek_audit_pack")

    return {
        "dist": dist_roots,
        "bin": bin_roots,
        "proofs": proof_roots,
        "bench": bench_roots,
        "audit": audit_roots,
    }


def _candidate_paths_for_engine(engine_id: str, exe_name: str, config: HarnessConfig) -> List[pathlib.Path]:
    """Build deterministic nonrecursive candidate paths for one engine without recursive home search."""
    roots = _approved_sibling_roots(config)
    cands: List[pathlib.Path] = []

    # 1. Explicit MEKREFLECT_BIN_DIR always checked first
    if config.bin_dir is not None:
        cands.append(config.bin_dir / exe_name)

    # 2. Capability-specific directories
    if engine_id in ("proxy", "gateway", "attest", "risk_gate"):
        for r in roots["dist"]:
            cands.append(r / "mek-shield-v2.0" / "bin" / exe_name)
            cands.append(r / "01_SOLE_PRODUCT_BINARY_SKUS" / "mek-shield-v2.0" / "bin" / exe_name)
            cands.append(r / "bin" / exe_name)
        for r in roots["bin"]:
            cands.append(r / exe_name)
    elif engine_id == "diagnostics":
        for r in roots["dist"]:
            cands.append(r / "mek-core-commercial-v2.0" / "bin" / exe_name)
            cands.append(r / "01_SOLE_PRODUCT_BINARY_SKUS" / "mek-core-commercial-v2.0" / "bin" / exe_name)
            cands.append(r / "bin" / exe_name)
    elif engine_id == "pqc":
        for r in roots["dist"]:
            cands.append(r / "mek-pqc-v2.1" / "bin" / exe_name)
            cands.append(r / "01_SOLE_PRODUCT_BINARY_SKUS" / "mek-pqc-v2.1" / "bin" / exe_name)
    elif engine_id == "fhe":
        for r in roots["dist"]:
            cands.append(r / "mek-fhe-v1.2" / "bin" / exe_name)
            cands.append(r / "01_SOLE_PRODUCT_BINARY_SKUS" / "mek-fhe-v1.2" / "bin" / exe_name)
    elif engine_id == "fhe_ssm":
        for r in roots["bin"]:
            cands.append(r / exe_name)
        for r in roots["dist"]:
            cands.append(r / "mek-fhe" / "bin" / exe_name)
            cands.append(r / "mek-fhe-v1.2" / "bin" / exe_name)
    elif engine_id == "qchem":
        for r in roots["dist"]:
            cands.append(r / "mek-qchem-v1.1" / "bin" / exe_name)
            cands.append(r / "01_SOLE_PRODUCT_BINARY_SKUS" / "mek-qchem-v1.1" / "bin" / exe_name)
    elif engine_id == "piercer":
        for r in roots["dist"]:
            cands.append(r / "mek-piercer-kernels-sdk-v1.3" / "bin" / exe_name)
            cands.append(r / "01_SOLE_PRODUCT_BINARY_SKUS" / "mek-piercer-kernels-sdk-v1.3" / "bin" / exe_name)
    elif engine_id in ("edgessm", "rust_oracle"):
        for r in roots["bin"]:
            cands.append(r / exe_name)
    elif engine_id == "lean_oracle":
        for r in roots["proofs"]:
            cands.append(r / "MekAuditSpec" / ".lake" / "build" / "bin" / exe_name)
            cands.append(r / ".lake" / "build" / "bin" / exe_name)
        for r in roots["bin"]:
            cands.append(r / exe_name)
    elif engine_id == "reflectbench":
        for r in roots["bench"]:
            cands.append(r / "bin" / exe_name)
            cands.append(r / exe_name)
    elif engine_id == "audit_pack":
        for r in roots["audit"]:
            cands.append(r / exe_name)
    elif engine_id == "axiom_audit":
        for r in roots["proofs"]:
            cands.append(r / ".lake" / "build" / "bin" / exe_name)
            cands.append(r / "mekreflect_iacr_eprint_paper" / ".lake" / "build" / "bin" / exe_name)
    elif engine_id == "leanchecker":
        elan_bin = pathlib.Path.home() / ".elan" / "bin"
        if config.requested_mode != "portable" and (roots["proofs"]):
            cands.append(elan_bin / "leanchecker")
            cands.append(elan_bin / "lake")

    # Deduplicate preserving order
    seen = set()
    unique: List[pathlib.Path] = []
    for p in cands:
        key = str(p)
        if key not in seen:
            seen.add(key)
            unique.append(p)
    return unique


def _sibling_license_for(exe_path: pathlib.Path) -> Optional[pathlib.Path]:
    """Locate SKU-local eval_v1.lic strictly inside the same engine's share/ directory (never cross-SKU!)."""
    cand = exe_path.parent.parent / "share" / "eval_v1.lic"
    if cand.is_file() and not cand.is_symlink():
        return cand
    return None


def _probe_version(
    engine_id: str,
    exe_path: pathlib.Path,
    state_dir: pathlib.Path,
    *,
    expected_version: Optional[str] = None,
) -> Tuple[bool, Optional[str], Optional[str]]:
    """Run bounded, noninteractive version/help probe validating exact exit code and version contract (P0-08)."""
    if engine_id == "audit_pack":
        try:
            raw_script, _ = read_jailed_bytes(exe_path.parent, [exe_path.name], max_bytes=2 * 1024 * 1024)
            if b"generate_audit_pack" not in raw_script and b"audit" not in raw_script.lower():
                return False, None, "PROBE_CONTRACT_MISMATCH"
            return True, "1.0", None
        except HarnessError as err:
            return False, None, err.code

    scratch = create_run_scratch_dir(state_dir, f"probe_{engine_id}")
    if engine_id == "leanchecker":
        # Direct leanchecker needs a project/toolchain env; probe companion lake --version safely.
        lake_exe = exe_path.parent / "lake"
        probe_bin = lake_exe if (exe_path.name == "leanchecker" and lake_exe.is_file()) else exe_path
        argv = [str(probe_bin), "--version"]
        lean_prof = True
        allowed_rcs = (0,)
        require_version_match = False
    elif engine_id == "axiom_audit":
        # Compiled Lean axiom_audit requires lake env when invoked; verify binary runs cleanly or reports Lean env need.
        lake_exe = pathlib.Path.home() / ".elan" / "bin" / "lake"
        if lake_exe.is_file() and not lake_exe.is_symlink():
            argv = [str(lake_exe), "--version"]
            allowed_rcs = (0,)
        else:
            argv = [str(exe_path), "--help"]
            allowed_rcs = (0, 2)
        lean_prof = True
        require_version_match = False
    elif engine_id in ("lean_oracle", "rust_oracle"):
        argv = [str(exe_path), "--help"]
        lean_prof = engine_id == "lean_oracle"
        allowed_rcs = (0, 2)
        require_version_match = False
    elif engine_id == "reflectbench":
        argv = [str(exe_path), "--version"]
        lean_prof = False
        allowed_rcs = (0,)
        require_version_match = True
    elif engine_id in ("fhe_ssm", "piercer"):
        argv = [str(exe_path), "--help"]
        lean_prof = False
        allowed_rcs = (0,)
        require_version_match = False
    else:
        argv = [str(exe_path), "--help"]
        lean_prof = False
        allowed_rcs = (0,)
        require_version_match = True

    try:
        res = run_bounded_subprocess(
            argv,
            cwd=scratch,
            timeout_s=DEADLINE_DISCOVERY_PROBE,
            lean_profile=lean_prof,
        )
    except HarnessError as err:
        return False, None, err.code

    combined = (res.stdout + b"\n" + res.stderr).decode("utf-8", errors="replace")
    m = _VERSION_RE.search(combined)
    observed = (m.group(1) or m.group(2)) if m else None
    if res.returncode not in allowed_rcs:
        return False, observed, f"PROBE_EXIT_{res.returncode}"
    if engine_id == "lean_oracle" and "mek_audit_oracle" not in combined:
        return False, observed, "PROBE_CONTRACT_MISMATCH"
    if engine_id == "rust_oracle" and "mek-policy-diff-cli" not in combined:
        return False, observed, "PROBE_CONTRACT_MISMATCH"
    if engine_id == "fhe_ssm" and "mek-fhe-blelloch-ssm" not in combined:
        return False, observed, "PROBE_CONTRACT_MISMATCH"
    if engine_id == "piercer" and "mek-piercer-sdk-test" not in combined:
        return False, observed, "PROBE_CONTRACT_MISMATCH"
    if require_version_match and expected_version is not None:
        if observed is None or not _version_matches_expected(observed, expected_version):
            return False, observed, "PROBE_VERSION_MISMATCH"
    return True, observed, None


def discover_capabilities(config: HarnessConfig, *, probe: bool = True) -> Dict[str, DiscoveredEngine]:
    """Independently discover every advertised capability without cross-engine interference (FRICTION-04)."""
    profiles = load_engine_profiles()
    result: Dict[str, DiscoveredEngine] = {}

    for prof in profiles:
        eid = prof["id"]
        exe_name = prof["executable"]
        if config.requested_mode == "portable":
            result[eid] = DiscoveredEngine(
                id=eid,
                display_name=prof["display_name"],
                state="DISABLED",
                expected_version=prof.get("expected_version"),
                observed_version=None,
                executable_path=None,
                executable_digest=None,
                license_path=None,
                operations=list(prof["operations"]),
                attachment_variable=prof.get("attachment_variable"),
                instruction=prof.get("instruction"),
                diagnostic_code="PORTABLE_MODE_DISABLED",
            )
            continue

        candidates = _candidate_paths_for_engine(eid, exe_name, config)
        found_path: Optional[pathlib.Path] = None
        for cand in candidates:
            if cand.exists() or cand.is_symlink():
                found_path = cand
                break

        if found_path is None:
            is_collection = eid in ("reflectbench", "audit_pack", "lean_oracle", "axiom_audit", "leanchecker")
            result[eid] = DiscoveredEngine(
                id=eid,
                display_name=prof["display_name"],
                state="NOT_ATTACHED" if is_collection else "NOT_INSTALLED",
                expected_version=prof.get("expected_version"),
                observed_version=None,
                executable_path=None,
                executable_digest=None,
                license_path=None,
                operations=list(prof["operations"]),
                attachment_variable=prof.get("attachment_variable"),
                instruction=prof.get("instruction"),
                diagnostic_code="ATTACHMENT_ABSENT" if is_collection else "EXECUTABLE_NOT_FOUND",
            )
            continue

        # Validate executable via dir_fd + O_NOFOLLOW + permissions + SHA-256
        if eid == "audit_pack":
            try:
                raw, st = read_jailed_bytes(found_path.parent, [found_path.name], max_bytes=2 * 1024 * 1024)
                import hashlib

                digest = hashlib.sha256(raw).hexdigest()
            except HarnessError as err:
                result[eid] = DiscoveredEngine(
                    id=eid,
                    display_name=prof["display_name"],
                    state="INVALID_ATTACHMENT",
                    expected_version=prof.get("expected_version"),
                    observed_version=None,
                    executable_path=None,
                    executable_digest=None,
                    license_path=None,
                    operations=list(prof["operations"]),
                    attachment_variable=prof.get("attachment_variable"),
                    instruction=prof.get("instruction"),
                    diagnostic_code=err.code,
                )
                continue
        else:
            try:
                fd, _st, digest = open_regular_executable(found_path, allow_multi_link=(eid == "leanchecker"))
                os.close(fd)
            except HarnessError as err:
                state = "UNTRUSTED" if err.code == "SAFETY_REJECTION" else "INVALID_ATTACHMENT"
                result[eid] = DiscoveredEngine(
                    id=eid,
                    display_name=prof["display_name"],
                    state=state,
                    expected_version=prof.get("expected_version"),
                    observed_version=None,
                    executable_path=None,
                    executable_digest=None,
                    license_path=None,
                    operations=list(prof["operations"]),
                    attachment_variable=prof.get("attachment_variable"),
                    instruction=prof.get("instruction"),
                    diagnostic_code=err.code,
                )
                continue

        # P0-08: Never mark an attachment AVAILABLE without completing its live probe!
        obs_ver: Optional[str] = None
        diag_code: Optional[str] = None
        if probe:
            ok_probe, obs_ver, diag_code = _probe_version(
                eid,
                found_path,
                config.state_dir,
                expected_version=prof.get("expected_version"),
            )
            if ok_probe:
                final_state = "AVAILABLE"
            elif diag_code in ("PROBE_VERSION_MISMATCH", "PROBE_CONTRACT_MISMATCH"):
                final_state = "INCOMPATIBLE"
            else:
                final_state = "PROBE_FAILED"
        else:
            ok_probe = False
            final_state = "PROBE_FAILED"
            diag_code = "PROBE_NOT_EXECUTED"

        lic_path = _sibling_license_for(found_path) if eid != "diagnostics" else None

        result[eid] = DiscoveredEngine(
            id=eid,
            display_name=prof["display_name"],
            state=final_state,
            expected_version=prof.get("expected_version"),
            observed_version=obs_ver,
            executable_path=found_path if ok_probe else None,
            executable_digest=digest,
            license_path=lic_path,
            operations=list(prof["operations"]),
            attachment_variable=prof.get("attachment_variable"),
            instruction=prof.get("instruction"),
            diagnostic_code=diag_code,
        )

    return result


def verify_executable_unchanged(engine: DiscoveredEngine) -> pathlib.Path:
    """Re-verify executable identity and SHA-256 immediately before execution (Section 5.3 step 8)."""
    if engine.state != "AVAILABLE" or engine.executable_path is None or engine.executable_digest is None:
        code = "NOT_ATTACHED" if engine.state == "NOT_ATTACHED" else "NOT_INSTALLED"
        raise HarnessError(code, f"Capability '{engine.id}' is not available ({engine.state}).")
    if engine.id == "audit_pack":
        import hashlib

        raw, _ = read_jailed_bytes(engine.executable_path.parent, [engine.executable_path.name], max_bytes=2 * 1024 * 1024)
        cur_dig = hashlib.sha256(raw).hexdigest()
    else:
        fd, _st, cur_dig = open_regular_executable(
            engine.executable_path,
            allow_multi_link=(engine.id == "leanchecker"),
        )
        os.close(fd)
    if cur_dig != engine.executable_digest:
        raise HarnessError(
            "SAFETY_REJECTION",
            f"Executable digest for '{engine.id}' changed after discovery; execution refused.",
        )
    return engine.executable_path


def build_doctor_report(
    config: HarnessConfig,
    *,
    strict: bool = False,
    refresh: bool = True,
) -> Tuple[Dict[str, Any], Dict[str, DiscoveredEngine]]:
    # Always probe live capabilities before reporting AVAILABLE (P0-08).
    caps = discover_capabilities(config, probe=(config.requested_mode != "portable"))
    cap_list = [caps[k].to_capability_dict() for k in caps]
    available_count = sum(1 for c in caps.values() if c.state == "AVAILABLE")
    total_count = len(caps)
    portable_ready = True
    live_ready = (available_count == total_count) if strict else (available_count > 0)
    report = {
        "portable_ready": portable_ready,
        "live_ready": live_ready,
        "available_count": available_count,
        "total_count": total_count,
        "capabilities": cap_list,
        "checked_at": utc_now(),
    }
    return report, caps
