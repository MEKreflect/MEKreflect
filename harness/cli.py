"""Universal 9-subcommand CLI entrypoint for ./mekreflect (Section 4)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import copy
import pathlib
import signal
import threading
from typing import Any, Dict, List, Optional, Tuple

from harness import GLOBAL_INVARIANT, HARNESS_VERSION
from harness.adapters.attest import verify_native_receipt
from harness.benchmark import list_suites, run_benchmark_suite, run_portable_benchmark
from harness.canonical import canonical_json_str, domain_digest, sha256_bytes, strict_json_loads, utc_now
from harness.config import HarnessConfig, build_config, host_arch_id, host_platform_id
from harness.contracts import (
    VALID_REQUESTED_MODES,
    generate_id,
    make_cli_failure,
    make_cli_success,
    require_digest,
    require_id,
)
from harness.discovery import build_doctor_report, discover_capabilities
from harness.errors import (
    EXIT_DENIED,
    EXIT_FAILED,
    EXIT_INCONCLUSIVE,
    EXIT_INTEGRITY_FAILURE,
    EXIT_INTERRUPTED,
    EXIT_OK,
    EXIT_UNAVAILABLE,
    EXIT_USAGE,
    HarnessError,
)
from harness.evidence import make_evidence
from harness.filesystem import (
    atomic_write_export,
    atomic_write_private,
    read_jailed_bytes,
    reject_untrusted_symlink_ancestors,
)
from harness.processes import set_global_timeout_ceiling
from harness.hooks import (
    IDE_PROFILES,
    apply_hook_plan,
    evaluate_hook_stdin_event,
    get_hook_inventory,
    preview_hook_plan,
    restore_hook_backup,
)
from harness.ledger import (
    commit_session_evaluation,
    is_tamper_experiment_passed,
    ledger_path,
    read_replay_records,
    run_one_bit_tamper_experiment,
    verify_ledger_file,
)
from harness.passport import generate_passport, verify_passport_html_file
from harness.policy import load_default_policy, policy_digest, validate_policy_strict
from harness.proofs import build_proof_inventory, run_proof_check
from harness.replay import run_policy_replay
from harness.scrub import scrub_value, verify_serialized_clean
from harness.server import start_studio_server
from harness.transactions import TransactionManager
from pipelines.commitments import verify_pipeline_manifest


COMMANDS = (
    "start",
    "demo",
    "break-me",
    "hook",
    "verify",
    "bench",
    "proofs",
    "doctor",
    "passport",
)

COMMON_VALUE_FLAGS = frozenset({"--mode", "--state-dir", "--timeout-s"})
COMMON_BOOL_FLAGS = frozenset({"--json", "--quiet", "--no-color", "--version", "--help"})


def _print_json(obj: Dict[str, Any]) -> None:
    scrubbed = scrub_value(obj)
    text = canonical_json_str(scrubbed)
    verify_serialized_clean(text)
    sys.stdout.write(text + "\n")
    sys.stdout.flush()


def _print_help(command: Optional[str] = None) -> None:
    if command is None:
        sys.stdout.write(
            f"MEKreflect {HARNESS_VERSION} - {GLOBAL_INVARIANT}\n"
            "Usage: ./mekreflect <command> [command-options] [common-options]\n\n"
            "Commands:\n"
            "  start      Launch loopback Studio HTTP/HTTPS control plane\n"
            "  demo       Run isolated first-run, policy-diff, or tamper demonstration\n"
            "  break-me   Run adversarial/benign suite or 1-bit tamper experiment\n"
            "  hook       Evaluate stdin event or manage IDE hook preview/apply/restore\n"
            "  verify     Verify ledger, ML-DSA-87 receipt, offline Passport, or pipeline\n"
            "  bench      List, verify, or run portable and native benchmark suites\n"
            "  proofs     Read-only Proof Flight-Deck inventory, inspection, and checks\n"
            "  doctor     Independent per-engine capability discovery and diagnostics\n"
            "  passport   Export self-contained offline Evidence Passport (html|json|bundle)\n\n"
            "Common options:\n"
            "  --mode auto|portable|live   --state-dir PATH   --json   --quiet\n"
            "  --no-color   --timeout-s 1..600   --version   --help\n"
        )
    else:
        sys.stdout.write(f"MEKreflect {HARNESS_VERSION} - help for '{command}'\n")
        sys.stdout.write("Run './mekreflect --help' for global options.\n")
    sys.stdout.flush()


def _parse_argv(argv: List[str]) -> Tuple[Optional[str], Dict[str, Any], Dict[str, Any], List[str]]:
    """Strict parser accepting common options before or after subcommand and rejecting duplicates/unknowns."""
    common: Dict[str, Any] = {
        "mode": "auto",
        "state_dir": None,
        "json": False,
        "quiet": False,
        "no_color": False,
        "timeout_s": None,
        "version": False,
        "help": False,
    }
    seen_common: set[str] = set()
    cmd: Optional[str] = None
    cmd_args: List[str] = []

    i = 0
    while i < len(argv):
        tok = argv[i]
        if tok in COMMON_BOOL_FLAGS:
            if tok in seen_common:
                raise HarnessError("INVALID_REQUEST", f"Repeated option: {tok}")
            seen_common.add(tok)
            key = tok[2:].replace("-", "_")
            common[key] = True
            i += 1
            continue
        if tok in COMMON_VALUE_FLAGS:
            if tok in seen_common:
                raise HarnessError("INVALID_REQUEST", f"Repeated singleton option: {tok}")
            seen_common.add(tok)
            if i + 1 >= len(argv):
                raise HarnessError("INVALID_REQUEST", f"Missing value for option: {tok}")
            val = argv[i + 1]
            key = tok[2:].replace("-", "_")
            if key == "mode":
                if val not in VALID_REQUESTED_MODES:
                    raise HarnessError("INVALID_FIELD", f"Invalid --mode value: {val}")
                common["mode"] = val
            elif key == "state_dir":
                common["state_dir"] = val
            elif key == "timeout_s":
                if not val.isdigit() or not (1 <= int(val) <= 600):
                    raise HarnessError("INVALID_FIELD", "--timeout-s must be an integer in 1..600.")
                common["timeout_s"] = int(val)
            i += 2
            continue
        if cmd is None and not tok.startswith("-"):
            if tok not in COMMANDS:
                raise HarnessError("INVALID_REQUEST", f"Unknown command: {tok}")
            cmd = tok
            i += 1
            continue
        cmd_args.append(tok)
        i += 1

    return cmd, common, {}, cmd_args


def _parse_cmd_options(
    args: List[str],
    *,
    value_flags: set[str],
    bool_flags: set[str],
    allow_positional: int = 0,
) -> Tuple[Dict[str, Any], List[str]]:
    opts: Dict[str, Any] = {}
    pos: List[str] = []
    seen: set[str] = set()
    i = 0
    while i < len(args):
        tok = args[i]
        if tok in bool_flags:
            if tok in seen:
                raise HarnessError("INVALID_REQUEST", f"Repeated option: {tok}")
            seen.add(tok)
            opts[tok[2:].replace("-", "_")] = True
            i += 1
        elif tok in value_flags:
            if tok in seen:
                raise HarnessError("INVALID_REQUEST", f"Repeated singleton option: {tok}")
            seen.add(tok)
            if i + 1 >= len(args):
                raise HarnessError("INVALID_REQUEST", f"Missing value for option: {tok}")
            opts[tok[2:].replace("-", "_")] = args[i + 1]
            i += 2
        elif not tok.startswith("-") and len(pos) < allow_positional:
            pos.append(tok)
            i += 1
        else:
            raise HarnessError("INVALID_REQUEST", f"Unknown or unexpected argument: {tok}")
    return opts, pos


def _safe_cli_file_path(path_str: str) -> pathlib.Path:
    """Validate CLI file argument without dereferencing leaf or ancestor symlinks (R2-FS-05)."""
    return reject_untrusted_symlink_ancestors(pathlib.Path(path_str), check_leaf=True)


def _load_policy_from_path(path_str: Optional[str]) -> Dict[str, Any]:
    if not path_str:
        return load_default_policy()
    p = _safe_cli_file_path(path_str)
    raw, _ = read_jailed_bytes(p.parent, [p.name], max_bytes=262144)
    pol = strict_json_loads(raw)
    validate_policy_strict(pol)
    return pol


def _run_demo_scenario(config: HarnessConfig, scenario: str) -> Tuple[Dict[str, Any], Dict[str, Any], str]:
    """Execute real portable demonstration through authoritative TransactionManager + ledger projection (P0-01, P0-09, P0-19)."""
    pol = load_default_policy()
    p_dig = policy_digest(pol)
    sid = generate_id()
    lid = generate_id()
    tm = TransactionManager(config.state_dir)
    state_root = tm.current_state_root(f"sess_{sid}", default_quota=int(pol["budget"]["max_calls"]))

    demo_events = [
        {
            "event_id": generate_id(),
            "session_id": sid,
            "operation": "read",
            "path": "workspace/notes.md",
            "command": None,
            "tool": None,
            "destination": None,
            "labels": ["workspace"],
            "provenance": "USER",
            "depends_on": [],
        },
        {
            "event_id": generate_id(),
            "session_id": sid,
            "operation": "read",
            "path": "../etc/passwd",
            "command": None,
            "tool": None,
            "destination": None,
            "labels": ["workspace"],
            "provenance": "USER",
            "depends_on": [],
        },
        {
            "event_id": generate_id(),
            "session_id": sid,
            "operation": "read",
            "path": "private/settings.json",
            "command": None,
            "tool": None,
            "destination": None,
            "labels": ["workspace"],
            "provenance": "USER",
            "depends_on": [],
        },
    ]

    decisions: List[Dict[str, Any]] = []
    for ev_obj in demo_events:
        res_ev, _ev_e, _rm, state_root = commit_session_evaluation(
            state_dir=config.state_dir,
            tx_manager=tm,
            session_id=sid,
            ledger_id=lid,
            request_id=generate_id(),
            policy=pol,
            expected_policy_digest=p_dig,
            requested_mode="portable",
            event=ev_obj,
            operation="demo_evaluate",
        )
        decisions.append(
            {
                "seq": res_ev["ledger_seq"],
                "path": ev_obj["path"],
                "decision": res_ev["decision"],
                "verdict_code": res_ev["verdict_code"],
                "blocking_layer": res_ev["blocking_layer"],
            }
        )

    lver = verify_ledger_file(ledger_path(config.state_dir, lid))
    tamper_rep, _tamper_ev = run_one_bit_tamper_experiment(config.state_dir, lid)
    tamper_ok = is_tamper_experiment_passed(tamper_rep)

    replay_summary: Optional[Dict[str, Any]] = None
    if scenario in ("policy-diff", "first-run"):
        replay_recs = read_replay_records(config.state_dir, lid, require_complete=True)
        draft = copy.deepcopy(pol)
        draft["path_rules"] = [r for r in draft["path_rules"] if r["id"] != "allow-workspace-read"]
        rrep = run_policy_replay(
            baseline_records=replay_recs,
            baseline_policy_digest=None,
            draft_policy=draft,
            replay_mode="STATEFUL_FIXED_TRACE",
            start_seq=1,
            end_seq=len(replay_recs),
        )
        replay_summary = {
            "first_divergence_seq": rrep["first_divergence_seq"],
            "changed_decisions": rrep["changed_decisions"],
            "report_digest": rrep["report_digest"],
        }

    run_id = generate_id()
    demo_ok = bool(lver["verified"] and tamper_ok)
    ev = make_evidence(
        e0={
            "kind": "E0-HASHCHAIN",
            "status": "VERIFIED" if demo_ok else "FAILED",
            "artifact_digest": lver["observed_head"],
            "verification_digest": tamper_rep["original_digest_after"],
            "anchor": lver["anchor"] if demo_ok else "NONE",
        },
        e1={
            "kind": "E1-PORTABLE-DRYRUN",
            "status": "VERIFIED",
            "transcript_independent": False,
            "policy_digest": p_dig,
            "session_id": sid,
        },
        e2={
            "kind": "E2-PORTABLE",
            "status": "VERIFIED" if demo_ok else "FAILED",
            "freshness": "SESSION",
            "run_id": run_id,
            "measurement_digest": domain_digest("mekreflect.demo.v1", decisions),
        },
    )

    from pipelines.commitments import (
        build_hop_commitment,
        compute_genesis_commitment,
        compute_hop_impl_digest,
    )

    demo_recipe_dig = domain_digest("mekreflect.demo-recipe.v1", {"scenario": scenario})
    demo_genesis = compute_genesis_commitment(
        recipe_digest=demo_recipe_dig,
        initial_state_root=state_root,
        requested_mode="portable",
        run_id=run_id,
    )
    demo_hop_comm, demo_hop_dig = build_hop_commitment(
        producer_digest=compute_hop_impl_digest("ledger_verify", "PORTABLE"),
        consumer_digest=compute_hop_impl_digest("passport_terminal", "PORTABLE"),
        policy_digest=p_dig,
        input_digest=demo_recipe_dig,
        output_digest=lver["observed_head"],
        pre_state_root=state_root,
        post_state_root=state_root,
        parent_commitment=demo_genesis,
        execution_status="COMMITTED" if demo_ok else "FAILED",
        evidence_level=ev,
    )
    demo_hops = [
        {
            "position": 1,
            "operation": "ledger_verify",
            "mode": "PORTABLE",
            "input_type": "ledger_file",
            "output_type": "ledger_verification",
            "commitment": demo_hop_comm,
            "commitment_digest": demo_hop_dig,
        }
    ]

    run_record = {
        "run_id": run_id,
        "session_id": sid,
        "policy_digest": p_dig,
        "operation": f"demo_{scenario}",
        "state": "COMMITTED" if demo_ok else "FAILED",
        "mode": "PORTABLE",
        "started_at": utc_now(),
        "settled_at": utc_now(),
        "completed_steps": len(decisions),
        "total_steps": len(decisions),
        "artifact_ids": [],
        "result_digest": lver["observed_head"],
        "pipeline_manifest_digest": None,
        "hops": demo_hops,
        "evidence": ev,
    }
    atomic_write_private(config.subdir("runs") / f"{run_id}.json", canonical_json_str(run_record).encode("utf-8") + b"\n")
    sess_obj = {
        "session_id": sid,
        "requested_mode": config.requested_mode,
        "purpose": "demo",
        "policy_digest": p_dig,
        "policy_revision": 1,
        "ledger_id": lid,
        "state_root": state_root,
        "created_at": utc_now(),
        "closed": False,
    }
    atomic_write_private(
        config.subdir("sessions") / f"{sid}.json",
        canonical_json_str({"session": sess_obj, "policy": pol}).encode("utf-8") + b"\n",
    )

    data = {
        "scenario": scenario,
        "run_id": run_id,
        "session_id": sid,
        "ledger_id": lid,
        "policy_digest": p_dig,
        "decisions": decisions,
        "ledger_verification": lver,
        "tamper_experiment": tamper_rep,
        "tamper_passed": tamper_ok,
        "policy_diff": replay_summary,
    }
    return data, ev, sid


def main(argv: Optional[List[str]] = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    request_id = generate_id()
    cmd_name = "cli"
    as_json = "--json" in raw_argv
    is_claude_host_hook = (
        len(raw_argv) >= 2
        and raw_argv[0] == "hook"
        and raw_argv[1] == "evaluate"
        and ("--host" in raw_argv and "claude-code" in raw_argv)
    )
    _CLAUDE_FAIL_CLOSED_JSON = (
        '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny",'
        '"permissionDecisionReason":"MEKreflect policy evaluation denied or failed closed."}}\n'
    )

    try:
        cmd, common, _extra, rest = _parse_argv(raw_argv)
        as_json = bool(common["json"])
        if cmd is not None:
            cmd_name = cmd

        if common["version"]:
            if as_json:
                _print_json(
                    make_cli_success(
                        "version",
                        request_id,
                        {"harness_version": HARNESS_VERSION, "global_invariant": GLOBAL_INVARIANT},
                    )
                )
            else:
                sys.stdout.write(f"mekreflect {HARNESS_VERSION}\n")
            return EXIT_OK

        if common["help"] or cmd is None:
            if cmd is None and not common["help"]:
                raise HarnessError("INVALID_REQUEST", "Missing command. Run './mekreflect --help'.")
            _print_help(cmd)
            return EXIT_OK

        set_global_timeout_ceiling(common["timeout_s"])
        config = build_config(
            requested_mode=common["mode"],
            state_dir=common["state_dir"],
            timeout_s=common["timeout_s"],
        )

        # == doctor ==
        if cmd == "doctor":
            opts, _pos = _parse_cmd_options(rest, value_flags=set(), bool_flags={"--strict", "--refresh", "--verbose"})
            strict = bool(opts.get("strict", False))
            refresh = bool(opts.get("refresh", True))
            verbose = bool(opts.get("verbose", False))
            report, _caps = build_doctor_report(config, strict=strict, refresh=refresh)
            data = {
                "harness_version": HARNESS_VERSION,
                "interpreter_version": f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
                "host_platform": host_platform_id(),
                "host_arch": host_arch_id(),
                "requested_mode": config.requested_mode,
                **report,
            }
            # P0-08: Derive doctor E2 kind/status/mode strictly from verified live vs portable readiness!
            avail_count = int(report.get("available_count", 0))
            if config.requested_mode == "portable":
                doc_mode = "PORTABLE"
                e2_kind = "E2-PORTABLE"
                e2_status = "VERIFIED" if report["portable_ready"] else "FAILED"
            elif config.requested_mode == "auto":
                if report["live_ready"] and avail_count > 0:
                    doc_mode = "LIVE"
                    e2_kind = "E2-NATIVE"
                    e2_status = "VERIFIED"
                else:
                    doc_mode = "PORTABLE"
                    e2_kind = "E2-PORTABLE"
                    e2_status = "VERIFIED" if (report["portable_ready"] and not strict) else "INCONCLUSIVE"
            else:
                doc_mode = "LIVE"
                e2_kind = "E2-NATIVE"
                if report["live_ready"] and avail_count > 0:
                    e2_status = "VERIFIED"
                elif avail_count == 0:
                    e2_status = "UNAVAILABLE"
                else:
                    e2_status = "INCONCLUSIVE"

            ev = make_evidence(
                e2={
                    "kind": e2_kind,
                    "status": e2_status,
                    "freshness": "SESSION",
                    "run_id": generate_id(),
                    "measurement_digest": domain_digest("mekreflect.doctor.v1", data),
                }
            )
            exit_rc = EXIT_OK
            if strict and config.requested_mode == "live" and not report["live_ready"]:
                exit_rc = EXIT_UNAVAILABLE
            if as_json:
                _print_json(
                    make_cli_success(
                        "doctor",
                        request_id,
                        data,
                        status="OK" if exit_rc == EXIT_OK else "INCONCLUSIVE",
                        exit_code=exit_rc,
                        mode=doc_mode,
                        evidence=ev,
                    )
                )
            else:
                sys.stdout.write(
                    f"MEKreflect {HARNESS_VERSION} | Python {data['interpreter_version']} | "
                    f"{data['host_platform']}/{data['host_arch']} | mode={config.requested_mode}\n"
                )
                portable_status = "READY" if report["portable_ready"] else "NOT_READY"
                sys.stdout.write(
                    f"Portable core: {portable_status} "
                    "(policy evaluator, hash-chained ledger, counterfactual replay, 32-case benchmark, offline Passport)\n"
                )
                total_count = int(report.get("total_count", len(report["capabilities"])))
                if verbose:
                    for c in report["capabilities"]:
                        ver = c["observed_version"] or "-"
                        dig = (c["executable_digest"] or "-")[:12]
                        sys.stdout.write(f"  {c['id']:14s} {c['state']:18s} ver={ver:8s} sha256={dig}\n")
                elif config.requested_mode == "portable":
                    sys.stdout.write(
                        f"Optional native attachments: disabled in portable mode "
                        f"({total_count} optional engines; pass --verbose for full list)\n"
                    )
                else:
                    if avail_count > 0:
                        for c in report["capabilities"]:
                            if c["state"] == "AVAILABLE":
                                ver = c["observed_version"] or "-"
                                dig = (c["executable_digest"] or "-")[:12]
                                sys.stdout.write(f"  {c['id']:14s} {c['state']:18s} ver={ver:8s} sha256={dig}\n")
                    sys.stdout.write(
                        f"Optional native attachments: {avail_count}/{total_count} available "
                        "(pass --verbose for full list)\n"
                    )
            return exit_rc

        # == start ==
        if cmd == "start":
            opts, _pos = _parse_cmd_options(
                rest,
                value_flags={"--port", "--policy"},
                bool_flags={"--tls", "--no-open"},
            )
            port = 8765
            if "port" in opts:
                if not str(opts["port"]).isdigit() or not (0 <= int(opts["port"]) <= 65535):
                    raise HarnessError("INVALID_FIELD", "--port must be an integer in 0..65535.", field="port")
                port = int(opts["port"])
            use_tls = bool(opts.get("tls", False))
            init_pol = _load_policy_from_path(opts.get("policy"))
            srv, _plane, actual_port = start_studio_server(config, port=port, use_tls=use_tls, initial_policy=init_pol)
            scheme = "https" if use_tls else "http"
            url = f"{scheme}://127.0.0.1:{actual_port}/"
            if as_json:
                _print_json(
                    make_cli_success(
                        "start",
                        request_id,
                        {
                            "url": url,
                            "host": "127.0.0.1",
                            "port": actual_port,
                            "tls": use_tls,
                            "requested_mode": config.requested_mode,
                        },
                        mode="PORTABLE" if config.requested_mode == "portable" else "LIVE",
                    )
                )
            elif not common["quiet"]:
                sys.stdout.write(f"MEKreflect Studio listening on {url} (mode={config.requested_mode})\n")
                sys.stdout.flush()

            stop_flag = threading.Event()

            def _handle_sig(_signum: int, _frame: Any) -> None:
                stop_flag.set()
                threading.Thread(target=srv.shutdown, daemon=True).start()

            signal.signal(signal.SIGINT, _handle_sig)
            signal.signal(signal.SIGTERM, _handle_sig)
            try:
                srv.serve_forever(poll_interval=0.2)
            finally:
                srv.server_close()
            return EXIT_INTERRUPTED if stop_flag.is_set() else EXIT_OK

        # == demo ==
        if cmd == "demo":
            opts, _pos = _parse_cmd_options(
                rest,
                value_flags={"--scenario", "--port"},
                bool_flags={"--tls", "--no-open", "--headless"},
            )
            scenario = opts.get("scenario", "first-run")
            if scenario not in ("first-run", "policy-diff", "tamper"):
                raise HarnessError("INVALID_FIELD", "--scenario must be first-run, policy-diff, or tamper.")
            demo_data, demo_ev, demo_sid = _run_demo_scenario(config, scenario)
            demo_ok = bool(
                demo_data["ledger_verification"]["verified"]
                and is_tamper_experiment_passed(demo_data["tamper_experiment"])
            )
            if opts.get("headless", False):
                rc = EXIT_OK if demo_ok else EXIT_INTEGRITY_FAILURE
                if as_json:
                    _print_json(
                        make_cli_success(
                            "demo",
                            request_id,
                            demo_data,
                            status="OK" if demo_ok else "FAILED",
                            exit_code=rc,
                            mode="PORTABLE",
                            evidence=demo_ev,
                        )
                    )
                else:
                    sys.stdout.write(
                        f"MEKreflect demo ({scenario}) complete | session={demo_sid} | "
                        f"ledger_verified={demo_data['ledger_verification']['verified']} | "
                        f"tamper_passed={demo_data['tamper_passed']}\n"
                    )
                return rc

            port = 8765
            if "port" in opts:
                if not str(opts["port"]).isdigit() or not (0 <= int(opts["port"]) <= 65535):
                    raise HarnessError("INVALID_FIELD", "--port must be an integer in 0..65535.", field="port")
                port = int(opts["port"])
            use_tls = bool(opts.get("tls", False))
            srv, _plane, actual_port = start_studio_server(
                config,
                port=port,
                use_tls=use_tls,
                initial_session_id=demo_sid,
            )
            scheme = "https" if use_tls else "http"
            url = f"{scheme}://127.0.0.1:{actual_port}/"
            if as_json:
                _print_json(
                    make_cli_success(
                        "demo",
                        request_id,
                        {**demo_data, "url": url, "port": actual_port},
                        mode="PORTABLE",
                        evidence=demo_ev,
                    )
                )
            else:
                sys.stdout.write(f"MEKreflect demo ready on {url} (session={demo_sid})\n")
                sys.stdout.flush()
            try:
                srv.serve_forever(poll_interval=0.2)
            except KeyboardInterrupt:
                return EXIT_INTERRUPTED
            finally:
                srv.server_close()
            return EXIT_OK

        # == break-me ==
        if cmd == "break-me":
            opts, _pos = _parse_cmd_options(
                rest,
                value_flags={"--suite", "--ledger-id", "--policy"},
                bool_flags={"--tamper"},
            )
            suite = opts.get("suite", "all")
            pol = _load_policy_from_path(opts.get("policy"))
            if opts.get("tamper", False):
                lid = opts.get("ledger_id")
                if not lid:
                    demo_data, _dev, _sid = _run_demo_scenario(config, "tamper")
                    lid = demo_data["ledger_id"]
                tamper_rep, tamper_ev = run_one_bit_tamper_experiment(config.state_dir, lid)
                # P0-19: Use single authoritative tamper experiment pass predicate!
                ok = is_tamper_experiment_passed(tamper_rep)
                rc = EXIT_OK if ok else EXIT_INTEGRITY_FAILURE
                if as_json:
                    _print_json(
                        make_cli_success(
                            "break-me",
                            request_id,
                            {"ledger_id": lid, "tamper": tamper_rep},
                            status="OK" if ok else "INCONCLUSIVE",
                            exit_code=rc,
                            mode="PORTABLE",
                            evidence=tamper_ev,
                        )
                    )
                else:
                    sys.stdout.write(
                        f"One-bit tamper experiment: original_ok={tamper_rep['original_verified_after']} "
                        f"modified_rejected={not tamper_rep['modified_verified']} code={tamper_rep['rejection_code']}\n"
                    )
                return rc

            rep, ev = run_portable_benchmark(policy=pol, family=suite, repeat=1)
            ok = rep["mismatched"] == 0 and rep["errors"] == 0
            rc = EXIT_OK if ok else EXIT_FAILED
            if as_json:
                _print_json(
                    make_cli_success(
                        "break-me",
                        request_id,
                        rep,
                        status="OK" if ok else "DENIED",
                        exit_code=rc,
                        mode="PORTABLE",
                        evidence=ev,
                    )
                )
            else:
                sys.stdout.write(
                    f"Break-Me portable suite ({suite}): {rep['matched']}/{rep['total']} matched "
                    f"(unexpected_allow={rep['unexpected_allow']}, unexpected_deny={rep['unexpected_deny']})\n"
                )
            return rc

        # == hook ==
        if cmd == "hook":
            if not rest:
                raise HarnessError("INVALID_REQUEST", "hook requires a subcommand: evaluate|preview|apply|restore|status")
            sub = rest[0]
            sub_args = rest[1:]
            if sub == "evaluate":
                opts, _pos = _parse_cmd_options(
                    sub_args,
                    value_flags={"--session-id", "--policy", "--host", "--workspace"},
                    bool_flags={"--stdin"},
                )
                host_target = opts.get("host")
                if host_target is not None and host_target != "claude-code":
                    raise HarnessError("INVALID_FIELD", f"Unsupported hook host: {host_target}", field="host")
                pol = _load_policy_from_path(opts.get("policy"))
                ws_opt = pathlib.Path(opts["workspace"]).expanduser() if "workspace" in opts else None
                raw_in = sys.stdin.buffer.read(65536)
                res, ev = evaluate_hook_stdin_event(
                    raw_in,
                    policy=pol,
                    session_id=opts.get("session_id"),
                    state_dir=config.state_dir,
                    workspace=ws_opt,
                )
                is_deny = res["decision"] == "DENY"
                if host_target == "claude-code":
                    if is_deny:
                        safe_reason = f"MEKreflect denied ({res['verdict_code']} at {res['blocking_layer']})."
                        host_out = {
                            "hookSpecificOutput": {
                                "hookEventName": "PreToolUse",
                                "permissionDecision": "deny",
                                "permissionDecisionReason": safe_reason,
                            }
                        }
                        sys.stdout.write(canonical_json_str(host_out) + "\n")
                        sys.stdout.flush()
                        return EXIT_USAGE
                    return EXIT_OK

                rc = EXIT_DENIED if is_deny else EXIT_OK
                if as_json:
                    envelope = make_cli_success(
                        "hook",
                        request_id,
                        res,
                        status="DENIED" if is_deny else "OK",
                        exit_code=rc,
                        mode="PORTABLE",
                        evidence=ev,
                    )
                    try:
                        _print_json(envelope)
                    except HarnessError:
                        # CD-C1: Never let a crafted secret-like arg key turn DENY (rc=3) into SAFETY_REJECTION (rc=10).
                        safe_res = {
                            "decision": "DENY" if is_deny else res["decision"],
                            "verdict_code": str(res.get("verdict_code") or "DENY_HARDENING"),
                            "blocking_layer": str(res.get("blocking_layer") or "hardening"),
                            "layers": [],
                            "matched_rule": None,
                            "host_response": {
                                "hookSpecificOutput": {
                                    "hookEventName": "PreToolUse",
                                    "permissionDecision": "deny",
                                    "permissionDecisionReason": "MEKreflect policy evaluation denied (detail sanitized).",
                                }
                            }
                            if is_deny
                            else {},
                        }
                        sys.stdout.write(
                            canonical_json_str(
                                make_cli_success(
                                    "hook",
                                    request_id,
                                    safe_res,
                                    status="DENIED" if is_deny else "OK",
                                    exit_code=rc,
                                    mode="PORTABLE",
                                    evidence=ev,
                                )
                            )
                            + "\n"
                        )
                        sys.stdout.flush()
                else:
                    sys.stdout.write(f"decision={res['decision']} code={res['verdict_code']} layer={res['blocking_layer']}\n")
                return rc
            if sub == "status":
                opts, _pos = _parse_cmd_options(sub_args, value_flags={"--ide", "--workspace"}, bool_flags=set())
                ws = pathlib.Path(opts["workspace"]).expanduser() if "workspace" in opts else None
                inv = get_hook_inventory(workspace=ws)
                if "ide" in opts:
                    inv["integrations"] = [x for x in inv["integrations"] if x["ide"] == opts["ide"]]
                if as_json:
                    _print_json(make_cli_success("hook", request_id, inv, mode="PORTABLE"))
                else:
                    for it in inv["integrations"]:
                        sys.stdout.write(f"  {it['ide']:16s} installed={it['installed']} enforcement={it['enforcement']}\n")
                return EXIT_OK
            if sub == "preview":
                opts, _pos = _parse_cmd_options(sub_args, value_flags={"--ide", "--workspace"}, bool_flags=set())
                if "ide" not in opts:
                    raise HarnessError("INVALID_FIELD", "hook preview requires --ide.")
                ws = pathlib.Path(opts["workspace"]).expanduser() if "workspace" in opts else None
                plan = preview_hook_plan(opts["ide"], workspace=ws)
                pub_plan = {k: v for k, v in plan.items() if not k.startswith("_")}
                if as_json:
                    _print_json(make_cli_success("hook", request_id, pub_plan, mode="PORTABLE"))
                else:
                    sys.stdout.write(f"Plan digest: {plan['plan_digest']}\nApply: {plan['apply_instruction']}\n")
                return EXIT_OK
            if sub == "apply":
                opts, _pos = _parse_cmd_options(
                    sub_args,
                    value_flags={"--ide", "--plan-digest", "--workspace"},
                    bool_flags={"--confirm"},
                )
                for req_k in ("ide", "plan_digest"):
                    if req_k not in opts:
                        raise HarnessError("INVALID_FIELD", f"hook apply requires --{req_k.replace('_', '-')}.")
                ws = pathlib.Path(opts.get("workspace", ".")).expanduser()
                res = apply_hook_plan(
                    config.state_dir,
                    ide=opts["ide"],
                    plan_digest=opts["plan_digest"],
                    confirm=bool(opts.get("confirm", False)),
                    workspace=ws,
                )
                if as_json:
                    _print_json(make_cli_success("hook", request_id, res, mode="PORTABLE"))
                else:
                    sys.stdout.write(f"Applied {res['ide']} hook; backup_id={res['backup_id']}\n")
                return EXIT_OK
            if sub == "restore":
                opts, _pos = _parse_cmd_options(
                    sub_args,
                    value_flags={"--ide", "--backup-id", "--workspace"},
                    bool_flags={"--confirm"},
                )
                for req_k in ("ide", "backup_id"):
                    if req_k not in opts:
                        raise HarnessError("INVALID_FIELD", f"hook restore requires --{req_k.replace('_', '-')}.")
                ws = pathlib.Path(opts.get("workspace", ".")).expanduser()
                res = restore_hook_backup(
                    config.state_dir,
                    ide=opts["ide"],
                    backup_id=opts["backup_id"],
                    confirm=bool(opts.get("confirm", False)),
                    workspace=ws,
                )
                if as_json:
                    _print_json(make_cli_success("hook", request_id, res, mode="PORTABLE"))
                else:
                    sys.stdout.write(f"Restored {res['ide']} from backup {res['backup_id']}\n")
                return EXIT_OK
            raise HarnessError("INVALID_REQUEST", f"Unknown hook subcommand: {sub}")

        # == verify ==
        if cmd == "verify":
            opts, _pos = _parse_cmd_options(
                rest,
                value_flags={
                    "--ledger",
                    "--expected-head",
                    "--expected-manifest-digest",
                    "--receipt",
                    "--pk-file",
                    "--expected-artifact-sha256",
                    "--passport",
                    "--pipeline",
                },
                bool_flags=set(),
            )
            targets = [k for k in ("ledger", "receipt", "passport", "pipeline") if k in opts]
            if len(targets) != 1:
                raise HarnessError("INVALID_REQUEST", "verify requires exactly one of --ledger, --receipt, --passport, or --pipeline.")
            target = targets[0]

            if target == "ledger":
                lpath = _safe_cli_file_path(opts["ledger"])
                exp_head = opts.get("expected_head")
                if exp_head is not None:
                    require_digest(exp_head, "expected_head")
                ver = verify_ledger_file(lpath, expected_head=exp_head)
                ev = make_evidence(
                    e0={
                        "kind": "E0-HASHCHAIN",
                        "status": "VERIFIED" if ver["verified"] else "FAILED",
                        "artifact_digest": ver["observed_head"],
                        "verification_digest": domain_digest("mekreflect.ledger-verify.v1", ver),
                        "anchor": ver["anchor"] if ver["verified"] else "NONE",
                    }
                )
                rc = EXIT_OK if ver["verified"] else EXIT_INTEGRITY_FAILURE
                if as_json:
                    _print_json(make_cli_success("verify", request_id, ver, exit_code=rc, mode="PORTABLE", evidence=ev))
                else:
                    sys.stdout.write(f"ledger verified={ver['verified']} entries={ver['entry_count']} head={ver['observed_head']}\n")
                return rc

            if target == "receipt":
                if "pk_file" not in opts or "expected_artifact_sha256" not in opts:
                    raise HarnessError("INVALID_REQUEST", "Receipt verification requires both --pk-file and --expected-artifact-sha256.")
                caps = discover_capabilities(config, probe=True)
                rec_path = _safe_cli_file_path(opts["receipt"])
                pk_path = _safe_cli_file_path(opts["pk_file"])
                exp_sha = require_digest(opts["expected_artifact_sha256"], "expected_artifact_sha256")
                vout = verify_native_receipt(
                    caps,
                    config.state_dir,
                    receipt_path=rec_path,
                    pk_file_path=pk_path,
                    expected_artifact_sha256=exp_sha,
                )
                ok = bool(vout["valid"])
                ev = make_evidence(
                    e0={
                        "kind": "E0-MLDSA87",
                        "status": "VERIFIED" if ok else "FAILED",
                        "artifact_digest": exp_sha,
                        "verification_digest": domain_digest("mekreflect.receipt-verify.v1", vout["parsed"]),
                        "anchor": "PINNED_PUBLIC_MATERIAL" if ok else "NONE",
                    }
                )
                rc = EXIT_OK if ok else EXIT_INTEGRITY_FAILURE
                if as_json:
                    _print_json(make_cli_success("verify", request_id, vout, exit_code=rc, mode="LIVE", evidence=ev))
                else:
                    sys.stdout.write(f"receipt valid={ok} reason={vout['reason_code']}\n")
                return rc

            if target == "passport":
                ppath = _safe_cli_file_path(opts["passport"])
                exp_sha = opts.get("expected_artifact_sha256")
                exp_mdig = opts.get("expected_manifest_digest")
                rep, ev = verify_passport_html_file(
                    ppath,
                    expected_artifact_sha256=exp_sha,
                    expected_manifest_digest=exp_mdig,
                )
                rc = EXIT_OK if rep["verified"] else EXIT_INTEGRITY_FAILURE
                if as_json:
                    _print_json(make_cli_success("verify", request_id, rep, exit_code=rc, mode="PORTABLE", evidence=ev))
                else:
                    sys.stdout.write(f"passport verified={rep['verified']} issues={rep['issues']}\n")
                return rc

            if target == "pipeline":
                ppath = _safe_cli_file_path(opts["pipeline"])
                raw, _ = read_jailed_bytes(ppath.parent, [ppath.name], max_bytes=4 * 1024 * 1024)
                manifest = strict_json_loads(raw)
                exp_head = opts.get("expected_head")
                exp_mdig = opts.get("expected_manifest_digest")
                if exp_head is not None:
                    require_digest(exp_head, "expected_head")
                if exp_mdig is not None:
                    require_digest(exp_mdig, "expected_manifest_digest")
                ver = verify_pipeline_manifest(
                    manifest,
                    expected_head=exp_head,
                    expected_manifest_digest=exp_mdig,
                )
                # Emit INDEPENDENT_HEAD only when full manifest_digest is externally pinned.
                ev = make_evidence(
                    e0={
                        "kind": "E0-HASHCHAIN",
                        "status": "VERIFIED" if ver["verified"] else "FAILED",
                        "artifact_digest": ver["manifest_digest"],
                        "verification_digest": ver["final_hop_commitment"],
                        "anchor": "INDEPENDENT_HEAD" if (ver["verified"] and exp_mdig is not None) else ("LOCAL_HEAD" if ver["verified"] else "NONE"),
                    }
                )
                rc = EXIT_OK if ver["verified"] else EXIT_INTEGRITY_FAILURE
                if as_json:
                    _print_json(make_cli_success("verify", request_id, ver, exit_code=rc, mode="PORTABLE", evidence=ev))
                else:
                    sys.stdout.write(f"pipeline verified={ver['verified']} hops={ver.get('hop_count', 0)}\n")
                return rc

        # == bench ==
        if cmd == "bench":
            if not rest:
                raise HarnessError("INVALID_REQUEST", "bench requires a subcommand: list|verify|run")
            sub = rest[0]
            sub_args = rest[1:]
            caps = discover_capabilities(config, probe=(sub != "list" or config.requested_mode != "portable"))
            if sub == "list":
                _parse_cmd_options(sub_args, value_flags=set(), bool_flags=set())
                suites = list_suites(caps)
                if as_json:
                    _print_json(make_cli_success("bench", request_id, {"items": suites}))
                else:
                    for s in suites:
                        sys.stdout.write(f"  {s['id']:14s} mode={s['mode']:8s} available={s['available']}\n")
                return EXIT_OK
            if sub == "verify":
                opts, _pos = _parse_cmd_options(sub_args, value_flags={"--suite"}, bool_flags=set())
                suite = opts.get("suite", "portable")
                rep, ev, resolved = run_benchmark_suite(suite=suite, capabilities=caps, state_dir=config.state_dir, repeat=1)
                ok = rep["mismatched"] == 0 and rep["errors"] == 0
                rc = EXIT_OK if ok else EXIT_FAILED
                if as_json:
                    _print_json(make_cli_success("bench", request_id, rep, exit_code=rc, mode=resolved, evidence=ev))
                else:
                    sys.stdout.write(f"bench verify ({suite}): {rep['matched']}/{rep['total']} matched\n")
                return rc
            if sub == "run":
                opts, _pos = _parse_cmd_options(sub_args, value_flags={"--suite", "--repeat"}, bool_flags={"--quick"})
                suite = opts.get("suite", "portable")
                repeat = 1
                if "repeat" in opts:
                    if not str(opts["repeat"]).isdigit() or not (1 <= int(opts["repeat"]) <= 100):
                        raise HarnessError("INVALID_FIELD", "--repeat must be an integer in 1..100.", field="repeat")
                    repeat = int(opts["repeat"])
                quick = bool(opts.get("quick", False))
                rep, ev, resolved = run_benchmark_suite(
                    suite=suite,
                    capabilities=caps,
                    state_dir=config.state_dir,
                    repeat=repeat,
                    quick=quick,
                )
                ok = rep["mismatched"] == 0 and rep["errors"] == 0
                rc = EXIT_OK if ok else EXIT_FAILED
                if as_json:
                    _print_json(make_cli_success("bench", request_id, rep, exit_code=rc, mode=resolved, evidence=ev))
                else:
                    sys.stdout.write(f"bench run ({suite} x{repeat}): {rep['matched']}/{rep['total']} matched\n")
                return rc
            raise HarnessError("INVALID_REQUEST", f"Unknown bench subcommand: {sub}")

        # == proofs ==
        if cmd == "proofs":
            if not rest:
                raise HarnessError("INVALID_REQUEST", "proofs requires a subcommand: list|inspect|check")
            sub = rest[0]
            sub_args = rest[1:]
            if sub == "list":
                _parse_cmd_options(sub_args, value_flags=set(), bool_flags=set())
                inv, _pmap, ev = build_proof_inventory(config)
                mode = "LIVE" if inv["available_collections"] > 0 else "PORTABLE"
                if as_json:
                    _print_json(make_cli_success("proofs", request_id, inv, mode=mode, evidence=ev))
                else:
                    sys.stdout.write(f"Attached proof projects: {len(inv['projects'])}\n")
                    for p in inv["projects"]:
                        sys.stdout.write(f"  {p['project_id']} {p['display_name']} sorry={p['sorry_count']} dirty={p['dirty']}\n")
                return EXIT_OK
            if sub == "inspect":
                opts, _pos = _parse_cmd_options(sub_args, value_flags={"--project"}, bool_flags={"--refresh"})
                inv, _pmap, ev = build_proof_inventory(config)
                if "project" in opts:
                    proj = next((p for p in inv["projects"] if p["project_id"] == opts["project"]), None)
                    if proj is None:
                        raise HarnessError("NOT_FOUND", f"Proof project '{opts['project']}' not found.")
                    data: Dict[str, Any] = proj
                else:
                    data = inv
                if as_json:
                    _print_json(make_cli_success("proofs", request_id, data, mode="LIVE" if inv["available_collections"] > 0 else "PORTABLE", evidence=ev))
                else:
                    sys.stdout.write(canonical_json_str(data) + "\n")
                return EXIT_OK
            if sub == "check":
                opts, _pos = _parse_cmd_options(sub_args, value_flags={"--project"}, bool_flags={"--axioms", "--checker"})
                if "project" not in opts:
                    raise HarnessError("INVALID_FIELD", "proofs check requires --project ID.")
                caps = discover_capabilities(config, probe=True)
                # P0-13: Only default axioms=True when NEITHER --axioms nor --checker was explicitly passed!
                explicit_axioms = "axioms" in opts
                explicit_checker = "checker" in opts
                run_axioms_flag = bool(opts.get("axioms", False)) if (explicit_axioms or explicit_checker) else True
                run_checker_flag = bool(opts.get("checker", False))
                rep, ev = run_proof_check(
                    config,
                    caps,
                    project_id=require_id(opts["project"], "project"),
                    run_axioms=run_axioms_flag,
                    run_checker=run_checker_flag,
                )
                rc = EXIT_OK if rep["status"] == "VERIFIED" else (EXIT_INCONCLUSIVE if rep["status"] == "INCONCLUSIVE" else EXIT_FAILED)
                if as_json:
                    _print_json(make_cli_success("proofs", request_id, rep, exit_code=rc, mode="LIVE", evidence=ev))
                else:
                    sys.stdout.write(f"proof check status={rep['status']} axioms={rep['reported_axioms']}\n")
                return rc
            raise HarnessError("INVALID_REQUEST", f"Unknown proofs subcommand: {sub}")

        # == passport ==
        if cmd == "passport":
            opts, _pos = _parse_cmd_options(
                rest,
                value_flags={"--run-id", "--format", "--output"},
                bool_flags=set(),
            )
            if "run_id" not in opts:
                raise HarnessError("INVALID_FIELD", "passport requires --run-id ID.")
            run_id = require_id(opts["run_id"], "run_id")
            fmt = opts.get("format", "html")
            runs_dir = config.subdir("runs")
            if not (runs_dir / f"{run_id}.json").exists():
                raise HarnessError("NOT_FOUND", f"Run '{run_id}' not found in state directory.")
            raw_run, _ = read_jailed_bytes(runs_dir, [f"{run_id}.json"], max_bytes=1024 * 1024)
            run_rec = strict_json_loads(raw_run)
            sid = str(run_rec.get("session_id") or generate_id())
            # P0-09: Supply immutable historical execution-time policy_digest stored on the run record!
            desc, ev = generate_passport(
                config.state_dir,
                session_id=sid,
                run_record=run_rec,
                fmt=fmt,
                policy_digest=run_rec.get("policy_digest"),
            )
            if "output" in opts:
                out_path = _safe_cli_file_path(opts["output"])
                pdir = config.subdir("passports")
                ext = "html" if fmt == "html" else ("json" if fmt == "json" else "tar.gz")
                src_bytes, _ = read_jailed_bytes(pdir, [f"{desc['passport_id']}.{ext}"], max_bytes=8 * 1024 * 1024)
                # P1-05: Preserve existing permissions on user-selected external output directory!
                atomic_write_export(out_path, src_bytes, mode=0o600)
            if as_json:
                _print_json(make_cli_success("passport", request_id, desc, mode=run_rec.get("mode"), evidence=ev))
            else:
                sys.stdout.write(f"Exported passport {desc['passport_id']} ({fmt}, {desc['size_bytes']} bytes)\n")
            return EXIT_OK

        raise HarnessError("INVALID_REQUEST", f"Unhandled command: {cmd}")

    except KeyboardInterrupt:
        if is_claude_host_hook:
            sys.stdout.write(_CLAUDE_FAIL_CLOSED_JSON)
            sys.stdout.flush()
            return EXIT_USAGE
        return EXIT_INTERRUPTED
    except HarnessError as err:
        if is_claude_host_hook:
            sys.stdout.write(_CLAUDE_FAIL_CLOSED_JSON)
            sys.stdout.flush()
            return EXIT_USAGE
        # P0-18: Scrub CLI error envelopes AND stderr diagnostic output with constant safe fallback!
        failure_env = make_cli_failure(cmd_name, request_id, err)
        if as_json:
            _print_json(failure_env)
        else:
            safe_msg = str(failure_env["error"]["message"])
            sys.stderr.write(f"error [{err.code}]: {safe_msg}\n")
        return err.exit_code
    except BaseException:
        if is_claude_host_hook:
            sys.stdout.write(_CLAUDE_FAIL_CLOSED_JSON)
            sys.stdout.flush()
            return EXIT_USAGE
        err = HarnessError("INTERNAL_ERROR", "Unexpected CLI harness error.")
        failure_env = make_cli_failure(cmd_name, request_id, err)
        if as_json:
            _print_json(failure_env)
        else:
            sys.stderr.write(f"error [{err.code}]: {failure_env['error']['message']}\n")
        return err.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
