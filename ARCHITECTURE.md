# MEKreflect Public Architecture and Technical Contract

**Repository:** `github.com/MEKreflect/MEKreflect`  
**License:** Apache-2.0  
**Public API version:** `v1`  
**Runtime:** Python 3.10-3.13 (CPython standard library only)  
**Browser runtime:** HTML5, CSS3, ES2022 (zero external runtime dependencies)  
**Supported platforms:** macOS and Linux

This document defines the public technical contract for MEKreflect across five areas:

1. The 5-axis evidence ontology (`E0`, `E1`, `E2`, `E2+`, `E3`) and dual-mode honesty rules.
2. The `./mekreflect` CLI subcommands, flags, exit codes, and JSON contract.
3. The loopback `/api/v1/*` HTTP/JSON and `POST-SSE` routes.
4. The security perimeter (transport, TLS 1.3, framing, origin/CSRF controls, CSP, bounded SVG allowlist, filesystem containment, subprocess isolation, and outbound scrubbing).
5. Offline Evidence Passport verification.

The words **MUST**, **MUST NOT**, **SHOULD**, and **MAY** express normative requirements.

## 1. Evidence Levels (5-Axis Evidence Ontology)

### 1.1 Permanent Global Invariant

> **Displayed assurance must never exceed established evidence.**

This invariant applies to CLI output, Studio views, exported reports, Offline Passports, and automated checks:

- No universal green checkmark is permitted.
- No aggregate assurance score is permitted.
- No scalar conversion between evidence axes is permitted.
- Success on one axis never satisfies a requirement on another axis.

### 1.2 The Five Disjoint Axes

| Axis | Question answered | Permitted evidence | Explicit limitation |
| - | - | - | - |
| `E0` | Has the recorded artifact passed applicable integrity checks? | Native ML-DSA-87 verification (`E0-MLDSA87`) or verified SHA-256 hash chain (`E0-HASHCHAIN`) | Integrity alone cannot establish truthfulness or external execution |
| `E1` | Which enforcement path evaluated the request? | Live proxy enforcement record (`E1-LIVE-PROXY`) or portable policy evaluation (`E1-PORTABLE-DRYRUN`) | A portable decision cannot establish production enforcement |
| `E2` | What was empirically observed? | Executed benchmarks, exact-rational models, native checks, timing procedures, portable experiments | Results apply only to the recorded inputs, environment, and freshness |
| `E2+` | Which formal statements or differential relations were checked? | Lean oracle, checker results, axiom audits, exact differential comparisons | Unmodeled production behavior remains outside formal coverage |
| `E3` | Has an external party confirmed the real-world effect? | External witness (production telemetry or third-party audit scope) | Local logs, receipts, and signatures report `E0` through `E2+` only |

### 1.3 Evidence Schema (`mekreflect.evidence.v1`)

Every evidence-bearing CLI and API operation returns an `evidence` object containing all five axes. The empty default state is:

```json
{
  "schema": "mekreflect.evidence.v1",
  "e0": {
    "kind": "NOT_SIGNED",
    "status": "NOT_RUN",
    "artifact_digest": null,
    "verification_digest": null,
    "anchor": "NONE"
  },
  "e1": {
    "kind": "UNMAPPED",
    "status": "NOT_RUN",
    "transcript_independent": false,
    "policy_digest": null,
    "session_id": null
  },
  "e2": {
    "kind": "NOT_RUN",
    "status": "NOT_RUN",
    "freshness": "NONE",
    "run_id": null,
    "measurement_digest": null
  },
  "e2_plus": {
    "kind": "NOT_RUN",
    "status": "NOT_RUN",
    "production_mapping": "UNMAPPED",
    "scope": [],
    "verification_digest": null
  },
  "e3": {
    "kind": "NOT_ESTABLISHED",
    "status": "NOT_ESTABLISHED",
    "witness_digest": null
  }
}
```

Closed enumerations:

| Field | Permitted values | Notes |
| - | - | - |
| `*.status` | `NOT_RUN`, `RUNNING`, `VERIFIED`, `FAILED`, `INCONCLUSIVE`, `UNAVAILABLE`, `NOT_ESTABLISHED` | Common verification states |
| `e0.kind` | `E0-MLDSA87`, `E0-HASHCHAIN`, `NOT_SIGNED` | Cryptographic or hash-chain integrity class |
| `e0.anchor` | `NONE`, `LOCAL_HEAD`, `INDEPENDENT_HEAD`, `PINNED_PUBLIC_MATERIAL` | `LOCAL_HEAD` checks internal consistency only; `INDEPENDENT_HEAD` requires an externally supplied expected digest; `PINNED_PUBLIC_MATERIAL` requires external public verification material plus expected artifact SHA-256 |
| `e1.kind` | `E1-LIVE-PROXY`, `E1-PORTABLE-DRYRUN`, `UNMAPPED` | `e1.transcript_independent` remains `false` in `v1` |
| `e2.kind` | `E2-PORTABLE`, `E2-PORTABLE-EXACT-Q`, `E2-NATIVE`, `E2-REFLECTBENCH`, `E2-TIMING`, `NOT_RUN` | Empirical execution source |
| `e2.freshness` | `SESSION`, `CACHED`, `IMPORTED`, `NONE` | Persisted evidence exported to an Offline Passport is downgraded to `CACHED` |
| `e2_plus.kind` | `LEAN_ORACLE`, `LEAN_CHECKER`, `AXIOM_AUDIT`, `DIFFERENTIAL`, `NOT_RUN` | Formal or differential check class |
| `e2_plus.production_mapping` | `MAPPED`, `UNMAPPED` | `MAPPED` requires an explicit validated mapping manifest |
| `e3.kind`, `e3.status` | `NOT_ESTABLISHED` | Local CLI harnesses report `E0` through `E2+`; `E3` is reserved for deploying-organization production telemetry and third-party audit engagements |

### 1.4 Dual-Mode Execution and Capability States

Requested discovery policies (`--mode`):

| Requested mode | Behavior |
| - | - |
| `portable` | Disable native discovery and native execution; run portable Python stdlib capabilities only |
| `auto` | Run portable capabilities immediately and attach validated local native executables or read-only collections individually when present |
| `live` | Require relevant validated native attachments for the requested operation; refuse silent portable substitution |

Each completed operation records its resolved execution mode as `PORTABLE` or `LIVE`.

Capability availability states: `AVAILABLE`, `NOT_INSTALLED`, `NOT_ATTACHED`, `INCOMPATIBLE`, `UNTRUSTED`, `INVALID_ATTACHMENT`, `PROBE_FAILED`, `DISABLED`.

Composite pipeline results preserve per-hop evidence commitments. Any change to policy digest, engine executable digest, input digest, proof source, dependency digest, checker configuration, expected artifact digest, or ledger head invalidates current-state conclusions; historical records remain historical and MUST NOT be relabeled as fresh current-state evidence.

## 2. CLI Contract (`./mekreflect`)

### 2.1 Isolated Launcher

The root `./mekreflect` executable is a POSIX shell launcher that:

1. Resolves its own installation directory without depending on the current working directory.
2. Selects a safe, non-writable Python 3.10-3.13 interpreter (honoring an explicitly validated `MEKREFLECT_PYTHON` override when set).
3. Exports `PYTHONDONTWRITEBYTECODE=1` and executes the interpreter with `-I -B` (isolated mode, no bytecode emission, `sys.dont_write_bytecode = True`).
4. Inserts only the validated repository root into `sys.path` and forwards arguments verbatim without shell re-parsing.

### 2.2 Command Grammar and Common Options

```text
./mekreflect <command> [command-options] [common-options]
```

Common options are accepted before or after `<command>`:

| Flag | Type | Default | Behavior |
| - | - | - | - |
| `--mode` | `auto`, `portable`, `live` | `auto` | Select discovery and execution policy |
| `--state-dir` | Path | `MEKREFLECT_STATE_DIR` or `$HOME/.local/state/mekreflect` | Override private runtime state directory (`0700`) |
| `--json` | Boolean | Off | Emit one canonical UTF-8 JSON object followed by a newline |
| `--quiet` | Boolean | Off | Suppress non-essential text output |
| `--no-color` | Boolean | Off | Disable terminal color formatting |
| `--timeout-s` | Integer `1..600` | Operation-specific | Cap execution deadline in seconds |
| `--version` | Boolean | Off | Print harness version |
| `--help` | Boolean | Off | Print command usage |

Unknown flags, repeated singleton flags, malformed identifiers, and invalid values fail with exit code `2` before executing an engine.

### 2.3 Nine Subcommands

#### `start`

```text
./mekreflect start
    [--port 0..65535]
    [--tls]
    [--no-open]
    [--policy PATH]
```

Starts the loopback-only Studio HTTP/HTTPS control plane bound strictly to `127.0.0.1` (default port `8765`; port `0` selects an OS-assigned ephemeral port). External bind addresses are rejected. Under `--json`, writes one startup JSON object to stdout and routes diagnostics to stderr.

#### `demo`

```text
./mekreflect demo
    [--scenario first-run|policy-diff|tamper]
    [--port 0..65535]
    [--tls]
    [--no-open]
    [--headless]
```

Creates an isolated demonstration session with a fresh ledger, executes real portable policy evaluations (never precomputed outcomes), verifies ledger integrity, runs a reversible 1-bit tamper experiment, and optionally computes a counterfactual policy diff. `--headless` prints the verified summary and exits without launching the server.

#### `break-me`

```text
./mekreflect break-me
    [--suite all|injection|traversal|shell|benign]
    [--tamper]
    [--ledger-id ID]
    [--policy PATH]
```

Runs the portable adversarial and benign policy suite or, with `--tamper`, performs a reversible 1-bit mutation against a disposable copy of a ledger while verifying that the original remains byte-identical and that the mutated copy is rejected.

#### `hook`

```text
./mekreflect hook evaluate [--stdin] [--session-id ID] [--policy PATH] [--host HOST] [--workspace PATH]
./mekreflect hook preview  --ide IDE [--workspace PATH]
./mekreflect hook apply    --ide IDE --plan-digest SHA256 --confirm [--workspace PATH]
./mekreflect hook restore  --ide IDE --backup-id ID --confirm [--workspace PATH]
./mekreflect hook status   [--ide IDE] [--workspace PATH]
```

`evaluate` reads one bounded (64 KiB max) event from stdin and evaluates it without executing commands; portable evaluation emits `E1-PORTABLE-DRYRUN`. `preview` computes a deterministic plan and `plan_digest` for an IDE profile under `plugins/ide/`. `apply` and `restore` are CLI-only mutations requiring matching digests, backup conflict checks, and explicit `--confirm`.

#### `verify`

```text
./mekreflect verify --ledger PATH [--expected-head SHA256]
./mekreflect verify --receipt PATH --pk-file PATH --expected-artifact-sha256 SHA256
./mekreflect verify --passport PATH [--expected-artifact-sha256 SHA256] [--expected-manifest-digest SHA256]
./mekreflect verify --pipeline PATH [--expected-head SHA256] [--expected-manifest-digest SHA256]
```

Requires exactly one verification target. Receipt verification requires both independently supplied `--pk-file` and `--expected-artifact-sha256` inputs and never trusts key material embedded inside an untrusted bundle.

#### `bench`

```text
./mekreflect bench list
./mekreflect bench verify [--suite NAME]
./mekreflect bench run [--suite portable|reflectbench|pqc|fhe|edgessm|qchem|risk] [--repeat 1..100] [--quick]
```

Default suite is `portable`. `--quick` selects a declared shorter procedure without silently weakening statistical thresholds.

#### `proofs`

```text
./mekreflect proofs list
./mekreflect proofs inspect [--project ID] [--refresh]
./mekreflect proofs check --project ID [--axioms] [--checker]
```

Strictly read-only inspection and checking of attached Lean repositories (`MEKREFLECT_PROOFS_DIR`). Never checks out branches, fetches, commits, installs toolchains, or mutates source files or build outputs.

#### `doctor`

```text
./mekreflect doctor [--strict] [--refresh] [--verbose]
```

Runs independent per-engine discovery and reports harness version, Python version, host platform/architecture, portable readiness, and optional native attachments (`--verbose` prints the full attachment table; `--json` emits complete capability states, versions, and SHA-256 digests). `doctor --strict --mode live` exits `4` (`UNAVAILABLE`) when live capabilities are not ready.

#### `passport`

```text
./mekreflect passport --run-id ID [--format html|json|bundle] [--output PATH]
```

Default format is `html`. Exports allowlisted, scrubbed evidence bound to the immutable run record. `bundle` creates a deterministic `.tar.gz` archive containing `passport.html`, `manifest.json`, and `SHA256SUMS.txt` with zero absolute paths or sensitive files.

### 2.4 Harness Exit Codes

| Code | Symbol | Meaning |
| - | - | - |
| `0` | `OK` | Requested operation satisfied its documented acceptance condition |
| `1` | `FAILED` | General completed operation failure |
| `2` | `USAGE` | Invalid command arguments, malformed input, or fail-closed host hook block |
| `3` | `DENIED` | Policy evaluation refused the request |
| `4` | `UNAVAILABLE` | Required capability absent or disabled |
| `5` | `INTEGRITY_FAILURE` | Digest, ledger, signature, passport, or commitment verification failed |
| `6` | `INCOMPATIBLE` | Unsupported contract, engine version, or platform |
| `7` | `TIMEOUT` | Operation exceeded its deadline without an ambiguous external effect |
| `8` | `BUSY` | Resource, lock, or concurrency limit reached |
| `9` | `UNKNOWN_EFFECT` | Operation may have produced an unconfirmed external effect |
| `10` | `SAFETY_REJECTION` | Containment, disclosure, attachment, or security guard rejected the operation |
| `11` | `INCONCLUSIVE` | Verification could not establish a positive or negative conclusion |
| `12` | `CONFLICT` | Revision, snapshot, configuration, or plan conflict |
| `13` | `INTERNAL_ERROR` | Unexpected sanitized harness failure |
| `130` | `INTERRUPTED` | User interruption with no unresolved external effect |

### 2.5 CLI JSON Contract (`mekreflect.cli.v1`)

Machine output under `--json` consists of one canonical UTF-8 JSON object terminated by `\n` on stdout, with zero ANSI escapes or mixed subprocess output:

```json
{
  "schema": "mekreflect.cli.v1",
  "command": "verify",
  "status": "OK",
  "exit_code": 0,
  "request_id": "32-lowercase-hex",
  "mode": "PORTABLE",
  "data": {},
  "evidence": {}
}
```

Failure objects set `"status": "ERROR"` and replace `"data"` with `"error": {"code", "message", "field", "layer", "retryable", "diagnostic_id"}`.

## 3. HTTP API Routes and POST-SSE Contract

### 3.1 Protocol Rules and Envelopes

- Base path: `/api/v1` on `127.0.0.1` loopback only.
- Same-origin only; all Studio requests use relative URLs.
- Closed object schemas: unknown fields and missing required fields are rejected.
- Content type: `application/json; charset=utf-8`, except `POST-SSE` streams (`text/event-stream; charset=utf-8`) and authenticated Passport downloads (`Content-Disposition: attachment`).
- Shared primitive formats: `ID` (32 lowercase hex chars), `Digest` (64 lowercase hex chars), `Slug` (`[a-z][a-z0-9_-]{0,63}`), `Timestamp` (UTC RFC 3339 with 6 fractional digits and `Z`), `Layer` (`schema`, `workspace`, `hardening`, `gatewayd`, `ledger`).

Success envelope:

```json
{
  "api_version": "v1",
  "request_id": "ID",
  "ok": true,
  "mode": "PORTABLE",
  "data": {},
  "evidence": null
}
```

Failure envelope (error messages bounded to 512 UTF-8 bytes; zero stack traces or raw host paths):

```json
{
  "api_version": "v1",
  "request_id": "ID",
  "ok": false,
  "error": {
    "code": "INVALID_FIELD",
    "message": "Bounded diagnostic message.",
    "field": null,
    "layer": null,
    "retryable": false,
    "diagnostic_id": null
  },
  "evidence": null
}
```

### 3.2 HTTP Status and Error Codes

| HTTP | Code | Meaning |
| - | - | - |
| `400` | `INVALID_REQUEST` | Malformed HTTP or JSON structure |
| `400` | `INVALID_FIELD` | Invalid type, range, or schema field |
| `400` | `DUPLICATE_FIELD` | Duplicate singleton header, query parameter, or JSON key |
| `400` | `INVALID_FRAMING` | Disallowed `Transfer-Encoding`, `Expect`, or unexpected request body |
| `403` | `ORIGIN_REJECTED` | Missing or mismatched `Origin` or `Sec-Fetch-Site` |
| `403` | `HOST_REJECTED` | Invalid `Host` header |
| `403` | `SESSION_REJECTED` | Missing, malformed, or unbound browser session cookie |
| `403` | `NONCE_REJECTED` | Missing or mismatched `X-MEK-Nonce` header |
| `403` | `SAFETY_REJECTION` | Containment or outbound disclosure guard triggered |
| `404` | `NOT_FOUND` | Unknown route or inaccessible resource |
| `405` | `METHOD_NOT_ALLOWED` | Unsupported HTTP method (includes `Allow` header) |
| `408` | `REQUEST_TIMEOUT` | Framing or body read deadline exceeded |
| `409` | `REVISION_CONFLICT` | Stale policy or configuration revision/digest |
| `409` | `REQUEST_CONFLICT` | Reused `request_id` with different payload or mode |
| `409` | `UNKNOWN_EFFECT` | Unresolved external effect (`retryable: false`) |
| `409` | `INVALID_STATE` | Illegal state transition |
| `411` | `LENGTH_REQUIRED` | Missing `Content-Length` on `POST` or `PUT` |
| `413` | `BODY_TOO_LARGE` | Request body exceeds route cap |
| `414` | `URI_TOO_LONG` | Request target exceeds 2048 bytes |
| `415` | `UNSUPPORTED_MEDIA_TYPE` | Non-JSON `Content-Type` or unsupported `Content-Encoding` |
| `422` | `INVALID_POLICY` | Policy fails semantic validation |
| `422` | `INVALID_ARTIFACT` | Artifact fails schema or integrity parsing |
| `422` | `INVALID_TRACE` | Replay trace dependency or continuity error |
| `431` | `HEADERS_TOO_LARGE` | Header count (> 32) or aggregate bytes (> 8192) exceeded |
| `500` | `INTERNAL_ERROR` | Sanitized internal control-plane failure |
| `503` | `BUSY` | Worker, SSE, or lock concurrency limit reached |
| `503` | `NOT_INSTALLED` | Required native executable unavailable |
| `503` | `NOT_ATTACHED` | Required local repository or suite unavailable |
| `503` | `INCOMPATIBLE` | Unsupported engine contract or mode requirement |
| `503` | `OUTPUT_LIMIT` | Native subprocess output exceeded 256 KiB cap |
| `504` | `ENGINE_TIMEOUT` | Subprocess deadline exceeded without unresolved effect |

### 3.3 Mutation Metadata and Idempotency

Every JSON mutation (`POST`, `PUT`) carries `request_id` and `session_id` in its body (except `POST /api/v1/sessions`, which creates a new `session_id`). `DELETE` carries `X-MEK-Request-ID` and `X-MEK-Session-ID` headers with an empty body. All `POST`, `PUT`, and `DELETE` requests require `X-MEK-Nonce`.

Replaying an identical `request_id` with the same method, path, cookie, and normalized payload returns the original terminal result without re-executing side effects. Reusing a `request_id` with a different payload or mode fails with `409 REQUEST_CONFLICT`.

### 3.4 Complete `/api/v1/*` Route Inventory

Every `GET` route also supports `HEAD` with identical status and headers and an empty body. All routes except `/api/v1/health` require an active host-bound browser session cookie.

| Method | Route | Query / Request | Response data |
| - | - | - | - |
| `GET` | `/api/v1/health` | None | Loopback readiness and mode summary |
| `GET` | `/api/v1/bootstrap` | None | Active session, policy, capabilities, settings |
| `GET` | `/api/v1/capabilities` | None | Discovered portable and native capability inventory |
| `POST` | `/api/v1/doctor` | `{request_id, session_id, refresh, strict}` | Diagnostic report and digests |
| `POST` | `/api/v1/sessions` | `{request_id, requested_mode, purpose}` | Created session and initial ledger/policy |
| `GET` | `/api/v1/sessions/{id}` | None | Session descriptor |
| `DELETE` | `/api/v1/sessions/{id}` | `X-MEK-Request-ID`, `X-MEK-Session-ID` | Session close result |
| `GET` | `/api/v1/policy` | `?session_id=ID` | Current policy revision snapshot |
| `POST` | `/api/v1/policy/lint` | `{request_id, session_id, policy}` | Closed-schema lint result |
| `PUT` | `/api/v1/policy` | `{request_id, session_id, base_revision, expected_digest, policy}` | Updated policy snapshot |
| `POST` | `/api/v1/policy/evaluate` | `{request_id, session_id, policy_digest, mode, event}` | Decision, blocking layers, ledger sequence |
| `POST` | `/api/v1/policy/diff` | `{request_id, session_id, ledger_id, baseline_policy_digest, draft_policy, replay_mode, start_seq, end_seq}` | Counterfactual replay diff and divergence horizon |
| `GET` | `/api/v1/arena/cases` | `?session_id=ID` | Differential arena probe corpus |
| `POST` | `/api/v1/arena/run` | `{request_id, session_id, mode, case_ids, hypotheses, compare_production}` | Differential verdict comparison report |
| `POST` | `/api/v1/arena/basis` | `{request_id, session_id, arena_run_id}` | Minimum distinguishing policy basis |
| `GET` | `/api/v1/bench/suites` | None | Available benchmark suites and availability |
| `POST` | `/api/v1/bench/run` | `{request_id, session_id, suite, repeat, quick}` | Benchmark execution report |
| `POST` | `/api/v1/risk/eval` | `{request_id, session_id, mode, model}` | Exact-rational or native Risk Cliff evaluation |
| `POST` | `/api/v1/risk/batch` | `{request_id, session_id, mode, models}` | Batch Risk Cliff evaluation |
| `POST` | `/api/v1/risk/monotonicity` | `{request_id, session_id, models, direction}` | Monotonicity verification report |
| `GET` | `/api/v1/ledger` | `?session_id=ID&ledger_id=ID[&after_seq=N&limit=1..100]` | Paginated ledger entries |
| `POST` | `/api/v1/ledger/verify` | `{request_id, session_id, ledger_id, expected_head}` | Hash-chain verification report |
| `POST` | `/api/v1/ledger/tamper` | `{request_id, session_id, ledger_id}` | Reversible 1-bit disposable-copy tamper report |
| `GET` | `/api/v1/receipts` | `?session_id=ID[&cursor=ID&limit=1..100]` | Paginated receipt list |
| `POST` | `/api/v1/receipts/attest` | `{request_id, session_id, ledger_id}` | Native ML-DSA-87 attestation or honest portable hash-chain summary |
| `POST` | `/api/v1/receipts/verify` | `{request_id, session_id, receipt_id, public_material_id, expected_artifact_sha256}` | Receipt signature and artifact digest verification |
| `GET` | `/api/v1/proofs` | `?session_id=ID` | Read-only Lean proof project inventory |
| `POST` | `/api/v1/proofs/inspect` | `{request_id, session_id, project_id, refresh}` | Project git, lexical `sorry`, and `.olean` status |
| `POST` | `/api/v1/proofs/check` | `{request_id, session_id, project_id, axioms, checker}` | Read-only `--no-build` axiom audit or checker run |
| `GET` | `/api/v1/pipelines/recipes` | None | Built-in typed pipeline recipes and digests |
| `POST` | `/api/v1/pipelines/stream` | `{request_id, session_id, recipe_id, recipe_digest, mode, policy_digest, input_ids}` | `POST-SSE` typed pipeline commitment stream |
| `GET` | `/api/v1/runs/{id}` | None | Authoritative durable run record |
| `POST` | `/api/v1/runs/{id}/cancel` | `{request_id, session_id}` | Cooperative run cancellation |
| `POST` | `/api/v1/qchem/eval` | `{request_id, session_id, operation, value}` | Native single-point quantum chemistry evaluation |
| `POST` | `/api/v1/qchem/sweep/stream` | `{request_id, session_id, molecule, start, stop, points}` | `POST-SSE` native bond-length sweep stream |
| `POST` | `/api/v1/edgessm/run` | `{request_id, session_id, operation, model, quantization, seq_len}` | Native edge inference check |
| `POST` | `/api/v1/pqc/dudect` | `{request_id, session_id, quick}` (`quick` must be `true`) | Native timing procedure with calibrated scope |
| `POST` | `/api/v1/native/check` | `{request_id, session_id, operation, input_hex}` | Native cryptographic or self-test probe |
| `POST` | `/api/v1/passport` | `{request_id, session_id, run_id, format}` | Exported Passport descriptor and digests |
| `GET` | `/api/v1/passport/{id}/download` | None | Authenticated attachment download (`sandbox` CSP) |
| `GET` | `/api/v1/settings` | None | Studio appearance and mode settings |
| `PUT` | `/api/v1/settings` | `{request_id, session_id, base_revision, theme, depth, requested_mode, reduced_motion}` | Updated settings |
| `GET` | `/api/v1/hooks/status` | None | Read-only IDE integration status |
| `POST` | `/api/v1/hooks/preview` | `{request_id, session_id, ide}` | Read-only deterministic IDE hook change plan |

Explicit API exclusions: there is no arbitrary shell execution endpoint, no arbitrary filesystem browsing endpoint, and no HTTP endpoint that writes or restores IDE configuration files.

### 3.5 `POST-SSE` Streaming Protocol

Only `POST /api/v1/pipelines/stream` and `POST /api/v1/qchem/sweep/stream` stream events. Both require full mutation authentication (`Origin`, `Sec-Fetch-Site: same-origin`, session cookie, `X-MEK-Nonce`) and are consumed via `fetch()` and `ReadableStream` (never `EventSource`).

- Response headers: `Content-Type: text/event-stream; charset=utf-8`, `Cache-Control: no-store`, `Connection: close`, plus the complete Section 4.6 security header set.
- Wire framing (`TCP_NODELAY` enabled):
  ```text
  id: <positive-decimal-sequence>
  event: <approved-event-name>
  data: {"schema":"mekreflect.stream.v1","request_id":"...","run_id":"...","seq":1,"emitted_at":"...","payload":{...}}
  ```
- Approved event names: `open`, `progress`, `hop_started`, `hop_settled`, `point`, `warning`, `complete`, `error`, `cancelled`.
- Bounds: 5-second `: heartbeat` comment during inactivity, 32 KiB max frame size, 600-second max duration.
- Semantics: pre-stream errors return normal JSON failure envelopes; once headers are sent, failures emit an `error` event and close the connection. A missing terminal event is treated as an interrupted transport; clients inspect `GET /api/v1/runs/{id}` and MUST NOT automatically retry streaming `POST` requests.

## 4. Security Perimeter

### 4.1 Threat Model

The perimeter defends against cross-origin browser requests, DNS rebinding, HTTP request smuggling and malformed framing, duplicate-key JSON ambiguity, unsafe DOM sinks, bounded resource exhaustion, symlink/hard-link filesystem escapes, inherited subprocess environments, accidental secret or host-path disclosure, and silent evidence inflation.

Explicit boundary: MEKreflect does not defend against a compromised operating system, a malicious same-user process controlling the installation, or a malicious native executable. Attached native binaries are trusted executable code; environment filtering is not an OS sandbox.

### 4.2 Listener, Transport, and Concurrency Bounds

| Setting | Bound |
| - | - |
| Bind address | `127.0.0.1` exclusively (`SO_REUSEPORT` forbidden) |
| Default port | `8765` (`0` for OS-assigned port) |
| Socket timeout and framing deadline | `10s` monotonic deadline |
| Listen backlog (`request_queue_size`) | `32` |
| Worker concurrency | `threading.BoundedSemaphore(32)` (nonblocking; returns `503` JSON + security headers on saturation) |
| Concurrent `POST-SSE` streams | `threading.BoundedSemaphore(8)` (returns `503` on saturation) |
| Max HTTP/1.1 keep-alive requests per socket | `32` |
| Request target (URI) | Max `2048` bytes |
| Header count / aggregate header bytes | Max `32` headers / `8192` bytes |
| Query parameters | Max `16` fields (route-allowlisted) |
| Standard JSON request body | Max `65536` bytes |
| Policy `PUT`, `/policy/lint`, `/policy/diff` body | Max `262144` bytes |
| Subprocess stdout+stderr combined capture | Max `262144` bytes |

Additional resource caps bound active native processes (`8`), concurrent benchmark runs (`2`), proof checker runs (`2`), active pipeline jobs (`8`), chemistry sweeps (`2`), per-stream queued events (`128`), per-stream buffered bytes (`256 KiB`), and active browser sessions (`64`).

### 4.3 Optional TLS 1.3 (`--tls`)

When `--tls` is passed, the server configures a strict TLS 1.3-only `ssl.SSLContext`:

- `minimum_version = ssl.TLSVersion.TLSv1_3`, `maximum_version = ssl.TLSVersion.TLSv1_3`
- `OP_NO_COMPRESSION`, `OP_NO_TICKET`, `OP_NO_RENEGOTIATION`, and `num_tickets = 0`
- Self-signed loopback certificate: ECDSA P-256 (`prime256v1`), `BasicConstraints: CA:FALSE`, Key Usage `digitalSignature`, Extended Key Usage `serverAuth`, SAN `IP:127.0.0.1` and `DNS:localhost`, 14-day validity, zero automatic OS trust installation, no HSTS.
- Generated atomically via an approved non-writable system `openssl` binary into `$MEKREFLECT_STATE_DIR/transport/` (`0700` dir, `0600` regular single-link non-symlink files).
- If TLS material or an approved issuer is unavailable, startup fails closed without downgrading to plaintext HTTP.

### 4.4 HTTP Framing and Strict JSON Decoding

- Requires `HTTP/1.1` origin-form targets; rejects absolute-form targets, fragments, control characters, folded headers (`obs-fold`), duplicate singleton headers, `Transfer-Encoding`, `Content-Encoding`, `Expect`, and any request body on `GET`, `HEAD`, or `DELETE`.
- Requires explicit canonical `Content-Length` and `Content-Type: application/json` on `POST` and `PUT`, rejecting oversized lengths before reading.
- Query parsing uses `parse_qs(..., keep_blank_values=True, strict_parsing=True, max_num_fields=16)` against per-route allowlists.
- Strict JSON decoding rejects duplicate object members at any nesting depth (`object_pairs_hook`), non-finite constants (`NaN`, `Infinity`), invalid UTF-8, BOMs, booleans in integer fields, depth > `16`, object members > `128`, array length > `1024`, and string length > `16384` bytes.

### 4.5 Host, Origin, Fetch Metadata, Session Cookie, and Mutation Nonce

- `Host` MUST match `127.0.0.1:<actual-port>` or `localhost:<actual-port>` exactly.
- Every `POST`, `PUT`, and `DELETE` MUST present `Origin: <scheme>://<validated-host>` and `Sec-Fetch-Site: same-origin`.
- API `GET` and `HEAD` requests require `Sec-Fetch-Site` in `{"same-origin", "none"}` and reject mismatched `Origin`.
- Browser sessions use a port-isolated 256-bit host-only cookie (`mek_session_<port>`, or `__Host-mek_session_<port>` with `Secure` under TLS) carrying `HttpOnly; SameSite=Strict; Path=/`. Malformed, duplicate, or oversized `Cookie` headers fail closed with `403 SESSION_REJECTED`.
- Every mutation requires a per-session 256-bit `X-MEK-Nonce` header verified in constant time via `hmac.compare_digest`. Studio receives the nonce once via `<meta name="mek-nonce">`, reads it into private ES module scope, and removes the `<meta>` tag from the DOM immediately at boot. The nonce never enters URLs, browser storage, logs, SSE payloads, or exports.

### 4.6 Response Security Headers and Error Handling

Every HTTP `2xx`, `4xx`, and `5xx` response includes:

```http
Content-Security-Policy: default-src 'none'; script-src 'self'; script-src-attr 'none'; style-src 'self'; style-src-attr 'none'; connect-src 'self'; img-src 'none'; font-src 'none'; object-src 'none'; frame-src 'none'; worker-src 'none'; media-src 'none'; manifest-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
Referrer-Policy: no-referrer
Cross-Origin-Resource-Policy: same-origin
Cross-Origin-Opener-Policy: same-origin
Permissions-Policy: camera=(), microphone=(), geolocation=()
Vary: Origin, Sec-Fetch-Site
Cache-Control: no-store
```

Passport downloads override `Content-Security-Policy` with `sandbox; default-src 'none'; script-src 'none'; object-src 'none'; frame-ancestors 'none'` and set `Content-Disposition: attachment`.

The handler overrides `server_version`, `sys_version`, `version_string()` (`MEKreflect-Studio`), `send_error()` (strict JSON failure envelope, never stdlib HTML), and access logging (timestamp, request ID, sanitized route, method, status, elapsed ms only; never headers, cookies, bodies, or nonces).

### 4.7 Browser DOM Containment and SVG Allowlist

Delivered Studio assets (`studio/`) enforce strict DOM containment:

- Forbidden APIs and patterns: `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval`, `Function`, `DOMParser`, `javascript:` URLs, `srcdoc`, inline `<script>` or `<style>` blocks, inline event handlers, `.style` mutation, `CSS url()`, `CSS @import`, `XMLHttpRequest`, `EventSource`, `WebSocket`, `sendBeacon`, `localStorage`, `sessionStorage`, `document.cookie`, and dynamic `import()`.
- `studio/js/api.js` is the sole module permitted to call `fetch()`, enforcing `credentials: "same-origin"`, `mode: "same-origin"`, `cache: "no-store"`, and `redirect: "error"`.
- Dynamic text is inserted via `textContent` or text nodes; elements are built via `document.createElement`.
- Inline SVG charts (`studio/js/svg_charts.js`) construct elements strictly via `document.createElementNS("http://www.w3.org/2000/svg", tag)` against this closed 11-tag allowlist:

```text
svg, g, path, line, polyline, polygon, rect, circle, text, title, desc
```

`foreignObject`, external `xlink:href`/`href` references, `<image>`, `<animate*>`, and executable attributes are forbidden. Coordinates are validated as finite bounded numbers.

### 4.8 Static Asset and Filesystem Containment

- Studio static assets are served from a fixed URL-to-file allowlist (never `SimpleHTTPRequestHandler`, no directory listing).
- Files are opened component-by-component using `dir_fd`, `O_NOFOLLOW`, and `O_CLOEXEC`, verifying `S_ISREG`, `st_nlink == 1`, matching root `st_dev`, and descriptor-level path confinement (`F_GETPATH` on macOS, descriptor `realpath` + `commonpath` on Linux).
- Runtime state lives strictly outside the repository at `$MEKREFLECT_STATE_DIR` (default `$HOME/.local/state/mekreflect`) with `0700` directories and `0600` files.
- Repository and archive hygiene scanners reject symlinks, Python bytecode (`__pycache__`, `.pyc`), dotenv files, private certificate containers, and filenames containing restricted credential-related substrings (`k-e-y`, `s-e-c-r-e-t`, `t-o-k-e-n`, `c-r-e-d`, `s-e-e-d`, `w-a-l-l-e-t` after Unicode NFKC normalization and hyphen removal). Public verification material uses safe basenames such as `mldsa87_pub.hex`.

### 4.9 Subprocess Isolation and Outbound Scrubbing

All native subprocesses run through a single bounded runner with `shell=False`, `start_new_session=True`, `close_fds=True`, `stdin=DEVNULL` (unless a declared finite stdin protocol applies), a clean allowlisted environment (stripping `DYLD_*`, `LD_*`, proxies, and ambient credentials), a private per-run scratch working directory, and a 256 KiB combined stdout/stderr cap.

Default subprocess deadlines:

| Operation | Default deadline |
| - | - |
| Discovery probe | 3s |
| Policy evaluation | 5s |
| Receipt verification or single chemistry point | 10s |
| Native self-test | 30s |
| Quick timing procedure or proof checking | 120s |
| Benchmark or pipeline operation | 300s |

On timeout or output-limit breach, the runner terminates the process group via `os.killpg(..., SIGKILL)`, reaps the child process, closes descriptors, and settles honestly as `FAILED` or `UNKNOWN_EFFECT`.

All outbound CLI, JSON, HTTP, SSE, and Passport outputs pass through a shared scrubber that replaces user home prefixes with `<HOME>`, rejects sensitive credential patterns and unexpected host paths, and revalidates serialized output before emission (`SAFETY_REJECTION` on violation). Signed native artifacts are hashed before any display transformation and are never silently modified while retaining a signed label.

## 5. Offline Passport Verification

### 5.1 Passport Format and Integrity Binding

An Offline Evidence Passport (`html`, `json`, or deterministic `tar.gz` `bundle`) packages public-safe run provenance so a third party can inspect evidence without trusting or running a live MEKreflect server.

Properties of a canonical HTML5 Passport (`passport.html`):

- Single self-contained UTF-8 HTML5 document with **zero JavaScript**.
- Exactly one `<meta http-equiv="Content-Security-Policy">` tag inside `<head>` before `<style>` and `<body>`, pinning the exact Base64 SHA-256 hash of the single attributeless `<style>` block:
  ```html
  <meta http-equiv="Content-Security-Policy"
    content="default-src 'none'; style-src 'sha256-{Base64(SHA256(exact_style_bytes))}'; img-src 'none'; script-src 'none'; object-src 'none'; frame-src 'none'; worker-src 'none'; script-src-attr 'none'; style-src-attr 'none'; base-uri 'none'; form-action 'none'">
  ```
- Embeds the canonical `mekreflect.passport-manifest.v1` JSON inside `<pre id="mekreflect-manifest-json">`, including `passport_id`, `run_id`, `operation`, `mode`, `state`, `policy_digest`, `result_digest`, `pipeline_manifest_digest`, ordered hop commitments, all five evidence axes (with persisted `E2.freshness` honestly set to `CACHED`), and `manifest_digest = SHA256("mekreflect.passport-manifest.v1\0" || canonical_manifest_body)`.
- Every dynamic field is escaped with `html.escape(value, quote=True)`; no `<script>`, `<iframe>`, `<object>`, `<embed>`, `<link>`, `<base>`, `<svg>`, `<form>`, `on*`, `style=`, `href=`, or `src=` constructs are permitted.
- Deterministic `bundle` exports (`.tar.gz`) package `passport.html`, `manifest.json`, and `SHA256SUMS.txt` with normalized tar metadata (`mtime=0`, `uid=0`, `gid=0`, no absolute paths).

### 5.2 How to Export and Verify Offline

1. Export a Passport from a completed run (or download it from Studio via `GET /api/v1/passport/{id}/download`):
   ```bash
   ./mekreflect passport --run-id <RUN_ID> --format html --output passport.html
   ./mekreflect passport --run-id <RUN_ID> --format bundle --output passport.tar.gz
   ```
2. Record the out-of-band file SHA-256 and `manifest_digest` from the export descriptor (or verify a bundle's archive inventory):
   ```bash
   shasum -a 256 passport.html
   tar -xzf passport.tar.gz && shasum -a 256 -c SHA256SUMS.txt
   ```
3. Run standalone offline verification (checks HTML AST containment, exact CSP directive set and style hash, embedded `manifest_digest`, hop commitment chain and evidence composition, and byte-exact parity between the embedded manifest and the rendered HTML document):
   ```bash
   ./mekreflect verify --passport passport.html --json
   ```
4. Pin an independently distributed manifest digest or complete HTML file SHA-256 to upgrade `E0.anchor` from `LOCAL_HEAD` to `INDEPENDENT_HEAD`:
   ```bash
   ./mekreflect verify --passport passport.html --expected-manifest-digest <MANIFEST_SHA256> --json
   ./mekreflect verify --passport passport.html --expected-artifact-sha256 <HTML_FILE_SHA256> --json
   ```
5. Inspect the document visually offline by opening `passport.html` in any browser with JavaScript disabled and no network access.
6. When native ML-DSA-87 receipt material is also distributed out of band, verify the receipt independently against a pinned public verification file and expected artifact SHA-256 (`E0.anchor = PINNED_PUBLIC_MATERIAL`):
   ```bash
   ./mekreflect verify --receipt receipt.json --pk-file mldsa87_pub.hex --expected-artifact-sha256 <ARTIFACT_SHA256> --json
   ```

### 5.3 What Standalone Verification Does and Does Not Prove

| Check | `E0.anchor` | What it establishes | Explicit limit |
| - | - | - | - |
| `./mekreflect verify --passport passport.html` | `LOCAL_HEAD` | Document has zero forbidden HTML/JS constructs, valid CSP style hash, internally consistent `manifest_digest`, valid hop commitment chain, and byte-exact manifest-to-HTML parity | Cannot detect a complete self-consistent document replacement without an independently retained digest |
| `verify --passport` with `--expected-artifact-sha256` or `--expected-manifest-digest` | `INDEPENDENT_HEAD` | All checks above plus exact match against an independently supplied SHA-256 expectation | Hash pinning establishes byte identity; `E3` remains reserved for external production telemetry or third-party audit witness |
| `verify --receipt` with `--pk-file` and `--expected-artifact-sha256` | `PINNED_PUBLIC_MATERIAL` | Native ML-DSA-87 signature verification binding the artifact digest to pinned public verification material | Establishes cryptographic integrity (`E0-MLDSA87`), not independent external world effects (`E3`) |
