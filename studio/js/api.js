/* MEKreflect Studio - Sole Authenticated Network & POST-SSE Client
 * Sec 6.7, Sec 7, Sec 8.8, Sec 8.9 compliance:
 * - Reads <meta name="mek-nonce"> once and removes it immediately.
 * - Keeps nonce strictly in private module scope (never URL, storage, or logs).
 * - All requests are relative same-origin /api/v1/* with AbortController deadlines.
 * - Strictly validates JSON envelopes, evidence ontology, and POST-SSE frames.
 */

import {
  VALID_E0_KINDS,
  VALID_E1_KINDS,
  VALID_E2_KINDS,
  VALID_E2P_KINDS,
  VALID_FRESHNESS,
  VALID_VERIFY_STATES,
} from "./state.js";

const ID_RE = /^[0-9a-f]{32}$/;
const SAFE_API_PATH_RE = /^\/api\/v1\/[a-z0-9_\/-]+(?:\?[a-zA-Z0-9_=&%-]*)?$/;
const PASSPORT_DOWNLOAD_RE = /^\/api\/v1\/passport\/([0-9a-f]{32})\/download$/;

const MAX_JSON_BYTES = 4 * 1024 * 1024;
const MAX_SSE_FRAME_BYTES = 32 * 1024;

const APPROVED_SSE_EVENTS = new Set([
  "open",
  "progress",
  "hop_started",
  "hop_settled",
  "point",
  "warning",
  "complete",
  "error",
  "cancelled",
]);

const TERMINAL_SSE_EVENTS = new Set(["complete", "error", "cancelled"]);

let sessionNonce = "";
let nonceConsumed = false;

export function consumeBootstrapNonce() {
  if (nonceConsumed) {
    return Boolean(sessionNonce);
  }
  const meta = document.querySelector('meta[name="mek-nonce"]');
  if (meta) {
    const raw = meta.getAttribute("content");
    if (typeof raw === "string" && raw.length > 0 && raw !== "SERVER_GENERATED_VALUE") {
      sessionNonce = raw;
    }
    meta.remove();
  }
  nonceConsumed = true;
  return Boolean(sessionNonce);
}

/* Consume immediately on module evaluation so <meta name="mek-nonce"> is absent at boot. */
consumeBootstrapNonce();

export function generateRequestId() {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function isValidId(value) {
  return typeof value === "string" && ID_RE.test(value);
}

export function validatePassportDownloadPath(passportId, downloadPath) {
  if (!isValidId(passportId) || typeof downloadPath !== "string") {
    return null;
  }
  const match = PASSPORT_DOWNLOAD_RE.exec(downloadPath);
  if (!match || match[1] !== passportId) {
    return null;
  }
  return downloadPath;
}

export class ApiError extends Error {
  constructor(code, message, status = 0, detail = {}) {
    super(typeof message === "string" ? message.slice(0, 512) : "API error");
    this.name = "ApiError";
    this.code = typeof code === "string" ? code : "API_ERROR";
    this.status = Number.isSafeInteger(status) ? status : 0;
    this.field = detail.field || null;
    this.layer = detail.layer || null;
    this.retryable = Boolean(detail.retryable);
    this.diagnosticId = detail.diagnostic_id || null;
    this.evidence = detail.evidence || null;
  }
}

function validateEvidenceObject(ev) {
  if (ev === null || ev === undefined) {
    return null;
  }
  if (typeof ev !== "object" || ev.schema !== "mekreflect.evidence.v1") {
    return null;
  }
  if (!ev.e0 || !ev.e1 || !ev.e2 || !ev.e2_plus || !ev.e3) {
    return null;
  }
  if (ev.e3.kind !== "NOT_ESTABLISHED" || ev.e3.status !== "NOT_ESTABLISHED") {
    throw new ApiError("INVALID_EVIDENCE", "Server response violated E3 NOT_ESTABLISHED invariant.", 500);
  }
  if (
    !VALID_E0_KINDS.has(ev.e0.kind) ||
    !VALID_E1_KINDS.has(ev.e1.kind) ||
    !VALID_E2_KINDS.has(ev.e2.kind) ||
    !VALID_E2P_KINDS.has(ev.e2_plus.kind) ||
    !VALID_FRESHNESS.has(ev.e2.freshness) ||
    !VALID_VERIFY_STATES.has(ev.e0.status) ||
    !VALID_VERIFY_STATES.has(ev.e1.status) ||
    !VALID_VERIFY_STATES.has(ev.e2.status) ||
    !VALID_VERIFY_STATES.has(ev.e2_plus.status)
  ) {
    throw new ApiError("INVALID_EVIDENCE", "Server returned unrecognized evidence ontology state.", 500);
  }
  return ev;
}

function assertSafePath(path) {
  if (typeof path !== "string" || !SAFE_API_PATH_RE.test(path)) {
    throw new ApiError("INVALID_PATH", "Refused non-canonical API request path.", 400);
  }
  if (sessionNonce && path.includes(sessionNonce)) {
    throw new ApiError("NONCE_LEAK_BLOCKED", "Refused URL containing session nonce.", 400);
  }
}

function buildQuery(params) {
  const parts = [];
  for (const [k, v] of Object.entries(params || {})) {
    if (v === null || v === undefined || v === "") {
      continue;
    }
    parts.push(encodeURIComponent(k) + "=" + encodeURIComponent(String(v)));
  }
  return parts.length > 0 ? "?" + parts.join("&") : "";
}

async function requestJson(method, path, body = null, options = {}) {
  assertSafePath(path);
  const timeoutMs = Number.isSafeInteger(options.timeoutMs) ? options.timeoutMs : 20000;
  const controller = new AbortController();
  const timer = window.setTimeout(() => controller.abort(), timeoutMs);

  const headers = {
    Accept: "application/json",
  };

  let serializedBody = undefined;
  let expectedRequestId = null;

  if (method === "POST" || method === "PUT" || method === "DELETE") {
    if (!sessionNonce) {
      window.clearTimeout(timer);
      throw new ApiError("NONCE_MISSING", "Missing per-boot mutation nonce. Reload Studio.", 403);
    }
    headers["X-MEK-Nonce"] = sessionNonce;
  }

  if (method === "DELETE") {
    expectedRequestId = options.requestId || generateRequestId();
    headers["X-MEK-Request-ID"] = expectedRequestId;
    if (options.sessionId) {
      headers["X-MEK-Session-ID"] = options.sessionId;
    }
  } else if (body !== null && body !== undefined) {
    headers["Content-Type"] = "application/json; charset=utf-8";
    if (typeof body.request_id === "string") {
      expectedRequestId = body.request_id;
    }
    try {
      serializedBody = JSON.stringify(body);
    } catch (_err) {
      window.clearTimeout(timer);
      throw new ApiError("SERIALIZE_ERROR", "Failed to encode JSON payload.", 400);
    }
  }

  let response;
  try {
    response = await fetch(path, {
      method,
      headers,
      body: serializedBody,
      credentials: "same-origin",
      mode: "same-origin",
      cache: "no-store",
      redirect: "error",
      signal: controller.signal,
    });
  } catch (err) {
    window.clearTimeout(timer);
    if (err && err.name === "AbortError") {
      throw new ApiError("CLIENT_TIMEOUT", "Request exceeded client deadline.", 408, { retryable: true });
    }
    throw new ApiError("NETWORK_ERROR", "Unable to reach local MEKreflect loopback server.", 0, {
      retryable: true,
    });
  }

  let rawText = "";
  try {
    const contentLen = response.headers.get("content-length");
    if (contentLen !== null) {
      const parsedLen = Number(contentLen);
      if (Number.isFinite(parsedLen) && parsedLen > MAX_JSON_BYTES) {
        throw new ApiError("RESPONSE_TOO_LARGE", "Server JSON response exceeded 4 MiB client cap.", 503);
      }
    }
    rawText = await response.text();
  } catch (err) {
    window.clearTimeout(timer);
    if (err instanceof ApiError) {
      throw err;
    }
    throw new ApiError("READ_ERROR", "Failed to read HTTP response body.", response.status);
  }
  window.clearTimeout(timer);

  if (rawText.length > MAX_JSON_BYTES) {
    throw new ApiError("RESPONSE_TOO_LARGE", "Server response body exceeded 4 MiB limit.", 503);
  }

  const ct = (response.headers.get("content-type") || "").toLowerCase();
  if (!ct.includes("application/json")) {
    throw new ApiError(
      "UNEXPECTED_CONTENT_TYPE",
      "Expected application/json from local API (HTTP " + response.status + ").",
      response.status
    );
  }

  let parsed;
  try {
    parsed = JSON.parse(rawText);
  } catch (_err) {
    throw new ApiError("MALFORMED_JSON", "Server returned unparseable JSON response.", response.status);
  }

  if (!parsed || typeof parsed !== "object" || parsed.api_version !== "v1" || typeof parsed.ok !== "boolean") {
    throw new ApiError("INVALID_ENVELOPE", "Server response missing required v1 envelope fields.", response.status);
  }

  if (expectedRequestId && typeof parsed.request_id === "string" && parsed.request_id !== expectedRequestId) {
    /* Allow server-generated request_id on transport rejections (4xx before body parse), verify on 2xx */
    if (response.ok) {
      throw new ApiError("REQUEST_ID_MISMATCH", "Response request_id did not match submitted request.", response.status);
    }
  }

  const evidence = validateEvidenceObject(parsed.evidence);

  if (!parsed.ok || !response.ok) {
    const errObj = parsed.error && typeof parsed.error === "object" ? parsed.error : {};
    throw new ApiError(
      errObj.code || "HTTP_" + response.status,
      errObj.message || "Request failed with HTTP " + response.status,
      response.status,
      {
        field: errObj.field || null,
        layer: errObj.layer || null,
        retryable: Boolean(errObj.retryable),
        diagnostic_id: errObj.diagnostic_id || null,
        evidence,
      }
    );
  }

  return {
    request_id: parsed.request_id,
    mode: parsed.mode || null,
    data: parsed.data,
    evidence,
  };
}

/**
 * Authenticated POST-SSE streaming client using fetch() + ReadableStream.
 * Never retries automatically. Never treats missing terminal event as success.
 */
export async function streamPost(path, body, handlers = {}, options = {}) {
  assertSafePath(path);
  if (!sessionNonce) {
    throw new ApiError("NONCE_MISSING", "Missing per-boot mutation nonce. Reload Studio.", 403);
  }
  const timeoutMs = Number.isSafeInteger(options.timeoutMs) ? options.timeoutMs : 300000;
  const controller = new AbortController();
  const externalSignal = options.signal || null;
  const onExternalAbort = () => controller.abort();
  if (externalSignal) {
    if (externalSignal.aborted) {
      controller.abort();
    } else {
      externalSignal.addEventListener("abort", onExternalAbort, { once: true });
    }
  }
  const timer = window.setTimeout(() => controller.abort(), timeoutMs);

  let response;
  try {
    response = await fetch(path, {
      method: "POST",
      headers: {
        Accept: "text/event-stream",
        "Content-Type": "application/json; charset=utf-8",
        "X-MEK-Nonce": sessionNonce,
      },
      body: JSON.stringify(body),
      credentials: "same-origin",
      mode: "same-origin",
      cache: "no-store",
      redirect: "error",
      signal: controller.signal,
    });
  } catch (err) {
    window.clearTimeout(timer);
    if (externalSignal) {
      externalSignal.removeEventListener("abort", onExternalAbort);
    }
    if (err && err.name === "AbortError") {
      throw new ApiError("STREAM_ABORTED", "Stream cancelled or timed out.", 408);
    }
    throw new ApiError("NETWORK_ERROR", "Unable to open POST-SSE stream.", 0);
  }

  const ct = (response.headers.get("content-type") || "").toLowerCase();
  if (!response.ok || !ct.includes("text/event-stream")) {
    window.clearTimeout(timer);
    if (externalSignal) {
      externalSignal.removeEventListener("abort", onExternalAbort);
    }
    let errText = "";
    try {
      const contentLen = response.headers.get("content-length");
      if (contentLen !== null) {
        const parsedLen = Number(contentLen);
        if (Number.isFinite(parsedLen) && parsedLen > MAX_JSON_BYTES) {
          throw new ApiError("RESPONSE_TOO_LARGE", "Pre-stream error response exceeded 4 MiB bound.", response.status);
        }
      }
      errText = await response.text();
      if (errText.length > MAX_JSON_BYTES) {
        throw new ApiError("RESPONSE_TOO_LARGE", "Pre-stream error response exceeded 4 MiB bound.", response.status);
      }
    } catch (readErr) {
      if (readErr instanceof ApiError) {
        throw readErr;
      }
      errText = "";
    }
    if (ct.includes("application/json") && errText.length > 0) {
      let parsed = null;
      try {
        parsed = JSON.parse(errText);
      } catch (_parseErr) {
        parsed = null;
      }
      if (parsed && typeof parsed === "object" && parsed.error && typeof parsed.error === "object") {
        let parsedEv = null;
        try {
          parsedEv = validateEvidenceObject(parsed.evidence);
        } catch (_evErr) {
          parsedEv = null;
        }
        throw new ApiError(
          parsed.error.code || "HTTP_" + response.status,
          parsed.error.message || "Stream admission rejected with HTTP " + response.status,
          response.status,
          {
            field: parsed.error.field || null,
            layer: parsed.error.layer || null,
            retryable: Boolean(parsed.error.retryable),
            diagnostic_id: parsed.error.diagnostic_id || null,
            evidence: parsedEv,
          }
        );
      }
    }
    throw new ApiError(
      "STREAM_REJECTED",
      "Stream rejected before opening with HTTP " + response.status,
      response.status
    );
  }

  if (!response.body || typeof response.body.getReader !== "function") {
    window.clearTimeout(timer);
    throw new ApiError("STREAM_UNSUPPORTED", "ReadableStream is unavailable in this browser context.", 500);
  }

  const reader = response.body.getReader();
  const decoder = new TextDecoder("utf-8", { fatal: true });

  let buffer = "";
  let seenOpen = false;
  let seenTerminal = false;
  let terminalEvent = null;
  let terminalPayload = null;
  let lastSeq = 0;
  let streamRunId = null;

  function processBlock(rawBlock) {
    const trimmed = rawBlock.trim();
    if (!trimmed) {
      return;
    }
    const lines = rawBlock.split("\n");
    let evName = "";
    let evId = "";
    const dataLines = [];

    for (const rawLine of lines) {
      const line = rawLine.endsWith("\r") ? rawLine.slice(0, -1) : rawLine;
      if (line.length === 0 || line.startsWith(":")) {
        continue;
      }
      if (line.startsWith("event:")) {
        evName = line.slice(6).trim();
      } else if (line.startsWith("id:")) {
        evId = line.slice(3).trim();
      } else if (line.startsWith("data:")) {
        dataLines.push(line.slice(5).trimStart());
      }
    }

    if (!evName && dataLines.length === 0) {
      return;
    }
    if (!APPROVED_SSE_EVENTS.has(evName)) {
      throw new ApiError("INVALID_SSE_EVENT", "Rejected unapproved SSE event name.", 502);
    }
    if (seenTerminal) {
      throw new ApiError("INVALID_SSE_TRANSITION", "Received SSE frame after terminal event.", 502);
    }
    const dataStr = dataLines.join("\n");
    if (dataStr.length > MAX_SSE_FRAME_BYTES) {
      throw new ApiError("SSE_FRAME_TOO_LARGE", "SSE frame exceeded 32 KiB bound.", 502);
    }

    let frame;
    try {
      frame = JSON.parse(dataStr);
    } catch (_err) {
      throw new ApiError("MALFORMED_SSE_JSON", "Failed to parse SSE JSON payload.", 502);
    }

    if (!frame || typeof frame !== "object" || frame.schema !== "mekreflect.stream.v1") {
      throw new ApiError("INVALID_SSE_SCHEMA", "SSE frame missing mekreflect.stream.v1 schema.", 502);
    }
    if (!Number.isSafeInteger(frame.seq) || frame.seq <= lastSeq) {
      throw new ApiError("INVALID_SSE_SEQ", "SSE frame sequence must be strictly increasing.", 502);
    }
    if (evId && Number(evId) !== frame.seq) {
      throw new ApiError("SSE_ID_MISMATCH", "SSE wire id does not match frame seq.", 502);
    }
    if (!isValidId(frame.run_id)) {
      throw new ApiError("INVALID_SSE_RUN_ID", "SSE frame run_id is malformed.", 502);
    }
    if (streamRunId === null) {
      streamRunId = frame.run_id;
    } else if (streamRunId !== frame.run_id) {
      throw new ApiError("SSE_RUN_ID_CHANGED", "SSE frame run_id changed mid-stream.", 502);
    }

    if (evName === "open") {
      if (seenOpen) {
        throw new ApiError("DUPLICATE_SSE_OPEN", "Duplicate open event in SSE stream.", 502);
      }
      seenOpen = true;
    } else if (!seenOpen) {
      throw new ApiError("MISSING_SSE_OPEN", "SSE stream emitted data before open event.", 502);
    }

    if (frame.payload && frame.payload.evidence) {
      validateEvidenceObject(frame.payload.evidence);
    }

    lastSeq = frame.seq;
    if (TERMINAL_SSE_EVENTS.has(evName)) {
      seenTerminal = true;
      terminalEvent = evName;
      terminalPayload = frame.payload || null;
    }

    if (typeof handlers.onEvent === "function") {
      handlers.onEvent(evName, frame);
    }
  }

  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) {
        buffer += decoder.decode();
        break;
      }
      buffer += decoder.decode(value, { stream: true });
      if (buffer.length > MAX_SSE_FRAME_BYTES * 2) {
        throw new ApiError("SSE_BUFFER_OVERFLOW", "Unbounded partial SSE frame rejected.", 502);
      }
      buffer = buffer.replace(/\r\n/g, "\n");
      let sepIdx = buffer.indexOf("\n\n");
      while (sepIdx !== -1) {
        const block = buffer.slice(0, sepIdx);
        buffer = buffer.slice(sepIdx + 2);
        processBlock(block);
        sepIdx = buffer.indexOf("\n\n");
      }
    }
    if (buffer.trim().length > 0) {
      processBlock(buffer);
    }
  } finally {
    window.clearTimeout(timer);
    if (externalSignal) {
      externalSignal.removeEventListener("abort", onExternalAbort);
    }
    try {
      reader.releaseLock();
    } catch (_e) {
      /* ignore */
    }
  }

  if (!seenTerminal) {
    if (typeof handlers.onInterrupted === "function") {
      handlers.onInterrupted(streamRunId);
    }
    throw new ApiError(
      "STREAM_INTERRUPTED",
      "Stream closed without a terminal event. Query run status for authoritative state.",
      502,
      { retryable: false }
    );
  }

  return { runId: streamRunId, lastSeq, terminalEvent, terminalPayload };
}

/* Complete 44-Route Typed Client Surface (Sec 7.7 + Sec 11.2) */
export const api = {
  getHealth() {
    return requestJson("GET", "/api/v1/health");
  },

  getBootstrap() {
    return requestJson("GET", "/api/v1/bootstrap");
  },

  getCapabilities() {
    return requestJson("GET", "/api/v1/capabilities");
  },

  runDoctor(sessionId, refresh = true, strict = false) {
    return requestJson("POST", "/api/v1/doctor", {
      request_id: generateRequestId(),
      session_id: sessionId,
      refresh: Boolean(refresh),
      strict: Boolean(strict),
    }, { timeoutMs: 30000 });
  },

  createSession(requestedMode, purpose) {
    return requestJson("POST", "/api/v1/sessions", {
      request_id: generateRequestId(),
      requested_mode: requestedMode,
      purpose,
    });
  },

  getSession(sessionId) {
    return requestJson("GET", "/api/v1/sessions/" + encodeURIComponent(sessionId));
  },

  closeSession(sessionId) {
    return requestJson("DELETE", "/api/v1/sessions/" + encodeURIComponent(sessionId), null, {
      requestId: generateRequestId(),
      sessionId,
    });
  },

  getPolicy(sessionId) {
    return requestJson("GET", "/api/v1/policy" + buildQuery({ session_id: sessionId }));
  },

  lintPolicy(sessionId, policy) {
    return requestJson("POST", "/api/v1/policy/lint", {
      request_id: generateRequestId(),
      session_id: sessionId,
      policy,
    });
  },

  updatePolicy(sessionId, baseRevision, expectedDigest, policy) {
    return requestJson("PUT", "/api/v1/policy", {
      request_id: generateRequestId(),
      session_id: sessionId,
      base_revision: baseRevision,
      expected_digest: expectedDigest,
      policy,
    });
  },

  evaluatePolicy(sessionId, policyDigest, mode, eventObj) {
    return requestJson("POST", "/api/v1/policy/evaluate", {
      request_id: generateRequestId(),
      session_id: sessionId,
      policy_digest: policyDigest,
      mode,
      event: eventObj,
    });
  },

  diffPolicy(sessionId, ledgerId, baselinePolicyDigest, draftPolicy, replayMode, startSeq, endSeq) {
    return requestJson("POST", "/api/v1/policy/diff", {
      request_id: generateRequestId(),
      session_id: sessionId,
      ledger_id: ledgerId,
      baseline_policy_digest: baselinePolicyDigest,
      draft_policy: draftPolicy,
      replay_mode: replayMode,
      start_seq: startSeq,
      end_seq: endSeq,
    }, { timeoutMs: 60000 });
  },

  getArenaCases(sessionId) {
    return requestJson("GET", "/api/v1/arena/cases" + buildQuery({ session_id: sessionId }));
  },

  runArena(sessionId, mode, caseIds, hypotheses, compareProduction) {
    return requestJson("POST", "/api/v1/arena/run", {
      request_id: generateRequestId(),
      session_id: sessionId,
      mode,
      case_ids: caseIds,
      hypotheses,
      compare_production: Boolean(compareProduction),
    }, { timeoutMs: 60000 });
  },

  solveArenaBasis(sessionId, arenaRunId) {
    return requestJson("POST", "/api/v1/arena/basis", {
      request_id: generateRequestId(),
      session_id: sessionId,
      arena_run_id: arenaRunId,
    }, { timeoutMs: 60000 });
  },

  getBenchSuites() {
    return requestJson("GET", "/api/v1/bench/suites");
  },

  runBench(sessionId, suite, repeat = 1, quick = true) {
    return requestJson("POST", "/api/v1/bench/run", {
      request_id: generateRequestId(),
      session_id: sessionId,
      suite,
      repeat,
      quick: Boolean(quick),
    }, { timeoutMs: 120000 });
  },

  evalRisk(sessionId, mode, model) {
    return requestJson("POST", "/api/v1/risk/eval", {
      request_id: generateRequestId(),
      session_id: sessionId,
      mode,
      model,
    });
  },

  evalRiskBatch(sessionId, mode, models) {
    return requestJson("POST", "/api/v1/risk/batch", {
      request_id: generateRequestId(),
      session_id: sessionId,
      mode,
      models,
    });
  },

  checkRiskMonotonicity(sessionId, models, direction) {
    return requestJson("POST", "/api/v1/risk/monotonicity", {
      request_id: generateRequestId(),
      session_id: sessionId,
      models,
      direction,
    });
  },

  getLedger(sessionId, ledgerId, afterSeq = null, limit = 50) {
    return requestJson(
      "GET",
      "/api/v1/ledger" +
        buildQuery({
          session_id: sessionId,
          ledger_id: ledgerId,
          after_seq: afterSeq,
          limit,
        })
    );
  },

  verifyLedger(sessionId, ledgerId, expectedHead = null) {
    return requestJson("POST", "/api/v1/ledger/verify", {
      request_id: generateRequestId(),
      session_id: sessionId,
      ledger_id: ledgerId,
      expected_head: expectedHead || null,
    });
  },

  tamperLedger(sessionId, ledgerId) {
    return requestJson("POST", "/api/v1/ledger/tamper", {
      request_id: generateRequestId(),
      session_id: sessionId,
      ledger_id: ledgerId,
    });
  },

  getReceipts(sessionId, cursor = null, limit = 50) {
    return requestJson("GET", "/api/v1/receipts" + buildQuery({ session_id: sessionId, cursor, limit }));
  },

  verifyReceipt(sessionId, receiptId, publicMaterialId, expectedArtifactSha256) {
    return requestJson("POST", "/api/v1/receipts/verify", {
      request_id: generateRequestId(),
      session_id: sessionId,
      receipt_id: receiptId,
      public_material_id: publicMaterialId,
      expected_artifact_sha256: expectedArtifactSha256,
    });
  },

  attestLedger(sessionId, ledgerId) {
    return requestJson("POST", "/api/v1/receipts/attest", {
      request_id: generateRequestId(),
      session_id: sessionId,
      ledger_id: ledgerId,
    }, { timeoutMs: 30000 });
  },

  getProofs(sessionId) {
    return requestJson("GET", "/api/v1/proofs" + buildQuery({ session_id: sessionId }));
  },

  inspectProof(sessionId, projectId, refresh = true) {
    return requestJson("POST", "/api/v1/proofs/inspect", {
      request_id: generateRequestId(),
      session_id: sessionId,
      project_id: projectId,
      refresh: Boolean(refresh),
    }, { timeoutMs: 60000 });
  },

  checkProof(sessionId, projectId, axioms = true, checker = true) {
    return requestJson("POST", "/api/v1/proofs/check", {
      request_id: generateRequestId(),
      session_id: sessionId,
      project_id: projectId,
      axioms: Boolean(axioms),
      checker: Boolean(checker),
    }, { timeoutMs: 120000 });
  },

  getPipelineRecipes() {
    return requestJson("GET", "/api/v1/pipelines/recipes");
  },

  streamPipeline(sessionId, recipeId, recipeDigest, mode, policyDigest, inputIds, handlers, signal) {
    return streamPost(
      "/api/v1/pipelines/stream",
      {
        request_id: generateRequestId(),
        session_id: sessionId,
        recipe_id: recipeId,
        recipe_digest: recipeDigest,
        mode,
        policy_digest: policyDigest,
        input_ids: Array.isArray(inputIds) ? inputIds : [],
      },
      handlers,
      { timeoutMs: 300000, signal }
    );
  },

  getRun(runId) {
    return requestJson("GET", "/api/v1/runs/" + encodeURIComponent(runId));
  },

  cancelRun(sessionId, runId) {
    return requestJson("POST", "/api/v1/runs/" + encodeURIComponent(runId) + "/cancel", {
      request_id: generateRequestId(),
      session_id: sessionId,
    });
  },

  evalQchem(sessionId, operation, value) {
    return requestJson("POST", "/api/v1/qchem/eval", {
      request_id: generateRequestId(),
      session_id: sessionId,
      operation,
      value: String(value),
    }, { timeoutMs: 30000 });
  },

  streamQchemSweep(sessionId, molecule, start, stop, points, handlers, signal) {
    return streamPost(
      "/api/v1/qchem/sweep/stream",
      {
        request_id: generateRequestId(),
        session_id: sessionId,
        molecule,
        start: String(start),
        stop: String(stop),
        points,
      },
      handlers,
      { timeoutMs: 120000, signal }
    );
  },

  runEdgeSsm(sessionId, operation, model = null, quantization = null, seqLen = null) {
    return requestJson("POST", "/api/v1/edgessm/run", {
      request_id: generateRequestId(),
      session_id: sessionId,
      operation,
      model,
      quantization,
      seq_len: seqLen,
    }, { timeoutMs: 60000 });
  },

  runPqcDudect(sessionId) {
    return requestJson("POST", "/api/v1/pqc/dudect", {
      request_id: generateRequestId(),
      session_id: sessionId,
      quick: true,
    }, { timeoutMs: 120000 });
  },

  runNativeCheck(sessionId, operation, inputHex = null) {
    return requestJson("POST", "/api/v1/native/check", {
      request_id: generateRequestId(),
      session_id: sessionId,
      operation,
      input_hex: inputHex,
    }, { timeoutMs: 60000 });
  },

  createPassport(sessionId, runId, format = "html") {
    return requestJson("POST", "/api/v1/passport", {
      request_id: generateRequestId(),
      session_id: sessionId,
      run_id: runId,
      format,
    }, { timeoutMs: 30000 });
  },

  getSettings() {
    return requestJson("GET", "/api/v1/settings");
  },

  updateSettings(sessionId, baseRevision, settingsPatch) {
    return requestJson("PUT", "/api/v1/settings", {
      request_id: generateRequestId(),
      session_id: sessionId,
      base_revision: baseRevision,
      theme: settingsPatch.theme,
      depth: settingsPatch.depth,
      requested_mode: settingsPatch.requested_mode,
      reduced_motion: Boolean(settingsPatch.reduced_motion),
    });
  },

  getHooksStatus() {
    return requestJson("GET", "/api/v1/hooks/status");
  },

  previewHook(sessionId, ide) {
    return requestJson("POST", "/api/v1/hooks/preview", {
      request_id: generateRequestId(),
      session_id: sessionId,
      ide,
    });
  },
};
