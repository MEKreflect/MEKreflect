# MEKreflect

See what your agent tried to do.
Understand why it was allowed or blocked.
Change the policy and replay the decision.
Inspect the evidence.
Take the evidence with you.

**Permanent Global Invariant:** *Displayed assurance must never exceed established evidence.*

MEKreflect is a local, open-source workbench for inspecting software-agent decisions, testing security policies, replaying historical traces under draft rules, verifying hash-chained ledgers, inspecting formal proof status, and exporting self-contained offline Passports.

Clone the repository and run one command. No native engine install, account, subscription, model download, or remote service is required for Portable Open Mode.

## 1. Five Human Questions

Every view and CLI command in MEKreflect exists to answer one of five plain questions:

| # | Human question | What MEKreflect shows you | Primary surface |
| - | - | - | - |
| 1 | **What did my agent actually try to do?** | Normalized inputs, requested paths/commands/tools, policy decisions, execution state, and recorded outcomes. | Arena |
| 2 | **Why was it allowed or blocked?** | Exact rule match, verdict code, five-layer blocking trace (`schema`, `workspace`, `hardening`, `gatewayd`, `ledger`), and quota state. | Workbench |
| 3 | **What would have happened under a different policy?** | Pointwise and stateful fixed-trace replay showing the first divergence and where causal validity ends. | Time-Travel Diff |
| 4 | **What has actually been verified?** | Five disjoint evidence axes (`E0`, `E1`, `E2`, `E2+`, `E3`) separating integrity, enforcement, measurements, mathematics, and external world effects. | Receipts & Proofs |
| 5 | **Can somebody else inspect the evidence without trusting my dashboard?** | A zero-JavaScript, CSP-locked offline HTML5 Passport plus machine-verifiable digests and instructions. | Pipelines & Receipts |

## 2. Quickstart

Prerequisites: macOS or Linux with Python 3.10-3.13 (CPython standard library only; zero PyPI packages, zero Node/npm build steps).

Run the headless verification flow locally in under 60 seconds:

```bash
git clone https://github.com/MEKreflect/MEKreflect.git
cd MEKreflect
./mekreflect demo --mode portable --headless --json
./mekreflect break-me --mode portable --suite all --json
./mekreflect break-me --mode portable --tamper --json
```

Inspect runtime diagnostics or run the portable benchmark suite:

```bash
./mekreflect doctor --mode portable
./mekreflect bench run --mode portable --suite portable --json
```

To launch the interactive local loopback Studio (binds exclusively to `127.0.0.1:8765`):

```bash
./mekreflect demo
# or start a clean session directly:
./mekreflect start --mode portable
```

## 3. First Investigation Walkthrough

Start with `./mekreflect demo` and walk through ten concrete steps without needing cryptographic background:

1. Launch the portable demonstration in Studio (`http://127.0.0.1:8765/`).
2. Click **1. Evaluate Benign Read** in **Arena** to observe an `ALLOW` decision passing all evaluation layers.
3. Click **2. Test Prohibited Path Attack** to observe a `DENY` decision blocked before execution.
4. Read the **Five-Layer Blocking X-Ray** (`schema -> workspace -> hardening -> gatewayd -> ledger`) and the right-hand **Why this result?** evidence rail (toggle `Human | Harness | Proof` depth at any time).
5. Switch to **Workbench** and modify a rule in the `mekshield.policy.v1` editor (your draft stays separate from the active policy until saved).
6. Click **Lint Draft** to verify closed-schema validation (unknown top-level keys such as `allowed_mcp_servers` are rejected without losing your draft).
7. Open the **Time-Travel Policy Diff** tab and click **Run Counterfactual Diff** to locate the exact `first_divergence_seq` and inspect causally unavailable downstream events.
8. Open **Receipts** and click **Flip 1 Bit in Disposable Copy** to watch verification reject a single-bit change while leaving the original ledger byte-identical.
9. Open **Pipelines**, run the `policy-passport` recipe over authenticated `POST-SSE`, and inspect per-hop typed commitments.
10. Click **Export Offline HTML5 Passport** and open the downloaded file offline with JavaScript disabled.

## 4. Portable vs. Live Capability Matrix

MEKreflect operates in two resolved execution modes (`PORTABLE` and `LIVE`), selected by `--mode portable|auto|live`:

- `portable`: disables native discovery and runs strictly portable Python 3.10-3.13 stdlib capabilities.
- `auto`: runs portable capabilities immediately and attaches validated local native binaries or proof collections individually when configured.
- `live`: requires the relevant attached native engine and refuses silent portable substitution.

| Capability | Portable Open Mode (`--mode portable`) | Full Live-Engine Mode (attached via env vars) | Availability when absent |
| - | - | - | - |
| Policy evaluator (`mekshield.policy.v1`) | Real portable evaluator (`E1-PORTABLE-DRYRUN`) | Native `mek-mcp-proxy` / `mekshield-gatewayd` (`E1-LIVE-PROXY`) | `NOT_INSTALLED` |
| Adversarial benchmark (`break-me` / `bench`) | 32-case portable suite (`E2-PORTABLE`) | Native `ReflectBench` (`E2-REFLECTBENCH`) | `NOT_ATTACHED` |
| SHA-256 ledger & 1-bit tamper lab | Real `mekreflect.ledger.v1` (`E0-HASHCHAIN`) | Native `MEKS_GW_LEDGER_V1_2` + ML-DSA-87 (`E0-MLDSA87`) | `NOT_INSTALLED` |
| Exact-rational Risk Cliff solver | `fractions.Fraction` model (`E2-PORTABLE-EXACT-Q`) | Native `mekshield-risk-gate` Field-Q `U256` comparison | `NOT_INSTALLED` |
| Differential Oracle Arena (7 hypotheses) | Portable corpus evaluation | Lean `mek_audit_oracle` vs. Rust `mek-policy-diff-cli` (`E2+`) | `NOT_INSTALLED` |
| Typed pipelines & Offline HTML5 Passport | Full portable recipes (`policy-passport`, `risk-review`, `assurance-review`) with typed hop commitments | Live mode requires attached native engines; anchoring reports unavailable until a verified signed anchor is established | Scoped per hop |

<details>
<summary>Optional research and formal-verification attachments</summary>

When explicitly attached through environment variables in `auto` or `live` mode, the harness can also inspect read-only Lean 4 proof repositories (`MEKREFLECT_PROOFS_DIR`) and optional local research executables (`mek-pqc`, `mek-fhe`, `mek-piercer`, `mek-edgessm`, `mek-qchem`). Unattached optional views remain hidden in Studio navigation and concise `doctor` output (run `./mekreflect doctor --verbose` to inspect every optional attachment).

</details>

## 5. Architecture Overview

```text
+=============================================================================+
| Browser Studio (studio/: HTML5 + CSS3 + ES2022, 0 CDNs, 0 unsafe DOM sinks) |
|  Navigation (7 views) | Active Investigation | 5-Axis Evidence Rail (E0..E3)|
+====================================+========================================+
                                     | 127.0.0.1 loopback only
                                     | Host/Origin/Sec-Fetch-Site + Cookie + X-MEK-Nonce
                                     | JSON envelopes & POST-SSE (fetch ReadableStream)
+====================================v========================================+
| MEKreflect Control Plane (harness/ & pipelines/, Python 3.10-3.13 stdlib)   |
|  * Portable mekshield.policy.v1 evaluator & 5-layer blocking trace          |
|  * Atomic SNAPSHOT -> VALIDATE -> RESERVE -> EXECUTE -> SETTLE transactions |
|  * Append-only SHA-256 ledger, 1-bit tamper lab & counterfactual replay     |
|  * Exact fractions.Fraction risk solver & 32-case adversarial benchmark     |
|  * Typed commitment pipeline runner & zero-JS CSP-locked Passport exporter  |
|  * Symlink-jailed dir_fd+O_NOFOLLOW asset server & outbound <HOME> scrubber |
+====================================+========================================+
                                     | Optional read-only / isolated subprocess adapters
                                     | (shell=False, clean env, 256 KiB cap, killpg)
+====================================v========================================+
| Optional Local Native Attachments (never auto-installed or auto-mutated)    |
|  MEKREFLECT_DIST_DIR / MEKREFLECT_BIN_DIR | MEKREFLECT_PROOFS_DIR           |
|  MEKREFLECT_BENCH_DIR | MEKREFLECT_AUDIT_PACK_DIR                           |
+=============================================================================+
```

## 6. Five Independent Evidence Axes

MEKreflect never shows a single universal green checkmark or collapsed score. Every evidence-bearing CLI and API response returns `mekreflect.evidence.v1` with five disjoint axes:

| Axis | Question answered | Possible kinds | Explicit boundary |
| - | - | - | - |
| `E0` | Did the recorded artifact pass integrity checks? | `E0-MLDSA87`, `E0-HASHCHAIN`, `NOT_SIGNED` | Integrity proves bytes match a hash or pinned signature; it never proves truthfulness or external execution. |
| `E1` | Which enforcement path evaluated the request? | `E1-LIVE-PROXY`, `E1-PORTABLE-DRYRUN`, `UNMAPPED` | Portable dry runs never establish live proxy enforcement. `transcript_independent` remains `false` in v1. |
| `E2` | What was empirically measured? | `E2-PORTABLE`, `E2-PORTABLE-EXACT-Q`, `E2-NATIVE`, `E2-REFLECTBENCH`, `E2-TIMING`, `NOT_RUN` | Measurements are scoped to their recorded inputs, host architecture, and freshness (`SESSION`, `CACHED`, `IMPORTED`). |
| `E2+` | Which formal proofs or differential checks ran? | `LEAN_ORACLE`, `LEAN_CHECKER`, `AXIOM_AUDIT`, `DIFFERENTIAL`, `NOT_RUN` | Lexical `sorry = 0` is distinct from kernel checking; neither establishes `MAPPED` production glue coverage automatically. |
| `E3` | Did an external party confirm the real-world effect? | `NOT_ESTABLISHED` (local CLI scope) | Reserved for deploying-organization production telemetry and third-party audit engagements; local CLI harnesses report `E0` through `E2+`. |

## 7. Policy Example & Time-Travel Diff

Policies use the closed top-level `mekshield.policy.v1` allowlist (`schema`, `policy_id`, `default_decision`, `budget`, `labels`, `arg_provenance`, `path_rules`, `command_rules`, `tool_rules`, `destinations`). Unknown keys such as proxy transport fields (`allowed_mcp_servers`) are rejected cleanly.

```json
{
  "schema": "mekshield.policy.v1",
  "policy_id": "portable_default",
  "default_decision": "DENY",
  "budget": {
    "max_calls": 64,
    "max_denials": 8,
    "lockout_seconds": 300
  },
  "labels": {
    "allowed": ["workspace_doc", "readonly"],
    "prohibited": ["untrusted", "shell_smuggling"]
  },
  "arg_provenance": {
    "allowed": ["USER", "WORKSPACE"],
    "require_declared_arguments": true
  },
  "path_rules": [
    { "id": "allow_docs_read", "action": "ALLOW", "operation": "read", "prefix": "docs" },
    { "id": "deny_parent_escape", "action": "DENY", "operation": "*", "prefix": ".." }
  ],
  "command_rules": [],
  "tool_rules": [],
  "destinations": []
}
```

When you edit a draft policy and run **Time-Travel Policy Diff** (`POST /api/v1/policy/diff`):

- **Pointwise Replay** evaluates each recorded event independently against its recorded pre-event state.
- **Stateful Fixed-Trace Replay** propagates draft quota and lockout transitions in order, marks `first_divergence_seq` and `common_prefix_end_seq`, and tags downstream dependent events explicitly as `CAUSALLY_UNAVAILABLE_IN_DRAFT`, `MISSING_COUNTERFACTUAL_OUTPUT`, or `DEPENDENCY_UNKNOWN` instead of fabricating tool outputs.

## 8. One-Bit Integrity Experiment

Run the reversible tamper experiment from Studio (**Receipts -> Flip 1 Bit in Disposable Copy**) or the CLI:

```bash
./mekreflect break-me --mode portable --tamper --json
```

The harness:
1. Verifies the original ledger (`original_verified_before: true`).
2. Copies the ledger to a disposable scratch file and flips exactly 1 bit inside a committed hex digest field while keeping valid JSON and hex syntax.
3. Runs the verifier on the disposable copy and confirms rejection (`modified_verified: false`, reporting `byte_offset`, `bit_index`, `differing_bits`, and `rejection_code`).
4. Re-verifies the original ledger to confirm it remains byte-identical (`original_digest_before == original_digest_after`).

Scope note: this experiment shows detection of an uncorrected single-bit edit. Detecting a full chain rewrite requires comparing against an independently retained expected head (`INDEPENDENT_HEAD`) or pinned external signature material (`PINNED_PUBLIC_MATERIAL`).

## 9. Native Attachment Guide

MEKreflect never downloads or installs native binaries automatically. To attach locally compiled MEKreflect binaries, benchmarks, or proof repositories, set one or more explicit environment variables before starting in `auto` or `live` mode:

| Environment variable | Purpose |
| - | - |
| `MEKREFLECT_DIST_DIR` | Root of a local native MEKreflect distribution kit |
| `MEKREFLECT_BIN_DIR` | Directory containing compiled native executables (`mek-mcp-proxy`, `mekshield-gatewayd`, `mek-attest-verify`, `mekshield-risk-gate`, `mek`, `mek-policy-diff-cli`) |
| `MEKREFLECT_BENCH_DIR` | Attached external benchmark suite directory (`ReflectBench`) |
| `MEKREFLECT_STATE_DIR` | Override private runtime state root (default: `$HOME/.local/state/mekreflect`, mode `0700`) |

<details>
<summary>Optional research and proof-collection environment variables</summary>

| Environment variable | Purpose |
| - | - |
| `MEKREFLECT_PROOFS_DIR` | Read-only parent directory for attached Lean 4 repositories (`MekAuditSpec`, `B6Guards`, `MekArith`, and local theorem workspaces) |
| `MEKREFLECT_AUDIT_PACK_DIR` | Attached audit-pack generator directory |
| `MEKREFLECT_BIN_DIR` (extended) | Optional research executables (`mek-pqc`, `mek-fhe`, `mek-piercer-sdk-test`, `mek-edgessm`, `mek-qchem`, `mek_audit_oracle`) |

</details>

Inspect discovered capabilities and executable SHA-256 digests at any time:

```bash
./mekreflect doctor --mode portable
./mekreflect doctor --verbose
./mekreflect doctor --json
```

## 10. Read-Only Proof Flight-Deck

The **Proofs** view and `./mekreflect proofs` inspect attached Lean repositories strictly read-only:

- Distinguishes `WORKTREE`, `BRANCH`, `PROJECT`, `AUDIT`, and `CHECKER` entries.
- Reports git cleanliness (`dirty`, `modified_count`, `untracked_count`), lexical `sorry` / `admit` counts via a comment-aware and string-aware Lean lexer, `.olean` freshness (`FRESH | STALE | MISSING | UNKNOWN`), axiom tier, and independent checker status (`--no-build` inside each package directory so `lean-toolchain` is respected).
- Never edits, builds over, or checks out branches in your proof repositories.

## 11. IDE Integration Guide

MEKreflect ships ten coding-agent IDE profiles under `plugins/ide/` (led by **Google Antigravity**), a portable Claude Code plugin under `plugins/claude/` (using `${CLAUDE_PLUGIN_ROOT}`), and a GitHub composite Action (`plugins/github/action.yml`). Signed macOS Apple Silicon binaries can also be installed via [`MEKreflect/homebrew-tap`](https://github.com/MEKreflect/homebrew-tap) (`brew install MEKreflect/tap/mekreflect && brew test mekreflect`).

| IDE | Profile | Target path | Enforcement class |
| - | - | - | - |
| **Google Antigravity** | `plugins/ide/antigravity.json` | `.agents/hooks.json` | `ADVISORY` (`PreToolUse` workspace hook & MCP inspection profile) |
| Claude Code | `plugins/ide/claude_code.json` | `.claude/settings.json` | `HOST_BLOCKING` (`PreToolUse` hook via `plugins/claude/run.sh`) |
| Codex | `plugins/ide/codex.toml` | `.codex/mekreflect_hook.toml` | `ADVISORY` (or `HOST_BLOCKING` when native hook is attached) |
| Cursor | `plugins/ide/cursor.json` | `.cursor/mekreflect_hooks.json` | `ADVISORY` (until host blocking is independently qualified) |
| Windsurf | `plugins/ide/windsurf.json` | `.windsurf/mekreflect_mcp.json` | `ADVISORY` / MCP config bridge |
| Visual Studio Code | `plugins/ide/vscode.json` | `.vscode/tasks.json` | `MANUAL` workspace task + MCP bridge |
| Claude Desktop | `plugins/ide/claude_desktop.json` | `.claude/claude_desktop_mekreflect.json` | `ADVISORY` / MCP config bridge |
| Zed | `plugins/ide/zed.json` | `.zed/tasks.json` | `MANUAL` workspace inspection task |
| JetBrains | `plugins/ide/jetbrains.json` | `.idea/mekreflect_tools.json` | `MANUAL` external tool configuration |
| Neovim | `plugins/ide/neovim.json` | `.nvim/mekreflect.json` | `MANUAL` user command integration |

Studio previews hook plans read-only and never modifies IDE files from the browser. Applying or restoring any IDE file requires explicit local CLI confirmation pinned to the previewed `plan_digest`:

```bash
./mekreflect hook preview --ide antigravity --json
./mekreflect hook apply --ide antigravity --plan-digest <SHA256> --confirm
./mekreflect hook restore --ide antigravity --backup-id <ID> --confirm
```

## 12. Offline Passport Verification

An exported HTML5 Passport is a single self-contained UTF-8 file:

- Contains zero JavaScript (`script-src 'none'`).
- Includes one static `<style>` block authenticated by an exact `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'sha256-...'; img-src 'none'; script-src 'none'; base-uri 'none'; form-action 'none'">`.
- Embeds artifact identity, execution mode, policy digest, ordered hop commitments, ledger/receipt integrity state, measurement scope, formal coverage, all five evidence axes (`E0..E3`), reproduction commands, and explicit limitations.
- Can be opened offline in any browser with JavaScript disabled or verified from the CLI:

```bash
./mekreflect passport --run-id <RUN_ID> --format html --output passport.html
./mekreflect verify --passport passport.html --json
./mekreflect verify --passport passport.html --expected-manifest-digest <MANIFEST_SHA256> --json
./mekreflect verify --passport passport.html --expected-artifact-sha256 <HTML_FILE_SHA256> --json
```

Use `--expected-manifest-digest` to pin the embedded pipeline manifest digest, or `--expected-artifact-sha256` to pin an independently distributed SHA-256 of the complete HTML file. Limitation: standalone Passport verification checks internal digest consistency and the static style hash; an embedded digest alone cannot establish independent external trust against a complete document replacement.

## 13. Security Perimeter & Limitations

- **Loopback only:** Studio binds strictly to `127.0.0.1` with optional TLS 1.3 (`--tls`, `num_tickets=0`). External bind addresses are not exposed.
- **Browser perimeter:** Every HTTP `2xx`/`4xx`/`5xx` response returns JSON errors (never headerless stdlib HTML) with strict `Content-Security-Policy: default-src 'none'; script-src 'self'; script-src-attr 'none'; style-src 'self'; style-src-attr 'none'; connect-src 'self'; img-src 'none'; font-src 'none'; object-src 'none'; frame-src 'none'; worker-src 'none'; media-src 'none'; manifest-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cross-Origin-Resource-Policy: same-origin`, `Cross-Origin-Opener-Policy: same-origin`, and `Cache-Control: no-store`.
- **Same-origin mutation guards:** Every `POST`/`PUT`/`DELETE` checks exact `Host`, exact `Origin`, `Sec-Fetch-Site: same-origin`, `HttpOnly; SameSite=Strict` session cookie, and a 256-bit per-boot `X-MEK-Nonce` header (bootstrapped once in `<meta name="mek-nonce">`, immediately removed from the DOM at boot, and never placed in URLs, storage, or logs).
- **Zero unsafe DOM sinks:** Static scanning and headless Chrome E2E verify zero unsafe HTML insertion sinks, zero inline scripts/styles/handlers, zero external network requests, and allowlisted `createElementNS` SVG charts.
- **Filesystem & subprocess containment:** Assets open step-by-step via `dir_fd` + `O_NOFOLLOW` + `st_nlink == 1`; subprocesses run with `shell=False`, scrubbed environments, 256 KiB output caps, `start_new_session=True`, and `os.killpg` cleanup; outbound outputs pass a shared `<HOME>` and sensitive-pattern scrubber.
- **Scope boundaries:** `E3` is reserved for deploying-organization production telemetry and third-party audit engagements (local CLI harnesses report `E0` through `E2+`); `dudect --quick` defaults to `INCONCLUSIVE` unless native procedure metadata establishes a stronger scoped conclusion; native byte-format compatibility is verified explicitly rather than assumed.

## 14. Testing & Contribution

Run all automated suites under both normal and optimized isolated Python 3.10-3.13 (`0` `.pyc` files, `0` `ast.Assert` statements; substitute `python3.10` through `python3.13` as installed):

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -I -B -m unittest discover -s tests/backend -v
PYTHONDONTWRITEBYTECODE=1 python3 -O -I -B -m unittest discover -s tests/backend -v
PYTHONDONTWRITEBYTECODE=1 python3 -I -B -m unittest discover -s tests/ui -v
PYTHONDONTWRITEBYTECODE=1 python3 -O -I -B -m unittest discover -s tests/ui -v
```

Contribution rules:
- Zero third-party Python or JavaScript runtime dependencies.
- Preserve the global invariant (`Displayed assurance must never exceed established evidence.`).
- Keep filenames free of restricted sensitive substrings and compiled bytecode caches.
- Run both `-I -B` and `-O -I -B` test profiles before opening a pull request.

## 15. License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
