# Changelog

All notable changes to `MEKreflect` are documented in this file.

## v1.0.2 (2026-12-24)

- Streamlined CLI quickstart flow and added concise `./mekreflect doctor --mode portable` output with full optional attachment listing under `--verbose`.
- Focused public harness adapters, CLI subcommands, API routes, and Studio views strictly on agent runtime control, counterfactual policy replay, benchmark evaluation, and offline receipt/passport verification.
- Generalized local workspace discovery fixtures, aligned runtime documentation to Python 3.10-3.13, added repository `SECURITY.md`, and removed the superseded pre-release Homebrew template in favor of `MEKreflect/homebrew-tap`.

## v1.0.1 (2026-12-20)

- Published concise public technical contract (`ARCHITECTURE.md`) and expanded CI matrix coverage across Python 3.10, 3.11, 3.12, and 3.13 on macOS and Linux.
- Added `guard-release-tag-immutability` and `release-tag-and-attest` CI workflows publishing deterministic `git archive` source bundles, SHA-256 digests, keyless Sigstore Cosign signatures, and GitHub SLSA Build Level 2 provenance attestations.
- Hardened macOS and Linux concurrency and timing behavior (`SSEStreamWriter` event-ordered heartbeat/timeout watchdog in `harness/streams.py`, atomic grandchild PID handoff and process-group reap polling in `harness/processes.py`).
- Standardized verbatim Apache License 2.0 in `LICENSE` with attribution in `NOTICE`, and added `.github/dependabot.yml`.

## v1.0.0 (2026-12-20)

- Initial public release of the MEKreflect local deterministic AI governance workbench, closed-schema policy evaluator, counterfactual replay engine, IDE hook manager, and zero-JavaScript offline HTML5 Passport exporter.
