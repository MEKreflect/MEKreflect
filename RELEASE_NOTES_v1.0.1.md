# MEKreflect v1.0.1

## Release Provenance Notice

During initial CI stabilization on December 20, 2026, the original `v1.0.0` tag was re-pointed to commit `00bbe1e45bd6f500915b2e4b504d7fd7a41253f2` and published without signed release archives or provenance attestations. Published release tags will never be moved again.

`v1.0.1` is the canonical, immutable signed release of MEKreflect. Every `v*` release tag is now enforced by the `guard-release-tag-immutability` CI gate (which fails closed on force-pushed, re-pointed, or already-published tags) and publishes a deterministic source archive, SHA-256 checksum, keyless Sigstore Cosign signature bundle, and GitHub SLSA Build Level 2 provenance attestation.

## What Changed in v1.0.1

- Added `guard-release-tag-immutability` and `release-tag-and-attest` jobs in `.github/workflows/ci.yml` matching the signed release workflow used by `ReflectBench`.
- Hardened macOS and Linux concurrency and timing tests (`SSEStreamWriter` event-ordered heartbeat/timeout watchdog in `harness/streams.py`, atomic grandchild PID handoff and 5s process-group reap polling in `harness/processes.py` and `tests/backend/test_processes.py`, and event-driven polling in `tests/backend/test_astra_pass2_gates.py`).
- Replaced `LICENSE` with the verbatim unmodified Apache License 2.0 text so automated license detection resolves cleanly to `Apache-2.0`, and moved copyright and attribution text to `NOTICE`.
- Added `.github/dependabot.yml` for automated weekly GitHub Actions update checks.

## Verification Artifacts Attached to This Release

- `mekreflect-1.0.1.tar.gz` (deterministic `git archive` source bundle)
- `mekreflect-1.0.1.tar.gz.sha256` (SHA-256 digest)
- `mekreflect-1.0.1.tar.gz.sigstore.json` (keyless Sigstore Cosign signature bundle)
- `mekreflect-1.0.1.tar.gz.attestation.jsonl` (GitHub SLSA Build Level 2 provenance attestation)
