/* MEKreflect Studio - Central State, Allowlisted Maps & T7-6 Safe DOM Builders */

export const VALID_VIEWS = new Set([
  "arena",
  "workbench",
  "pipelines",
  "qchem",
  "proofs",
  "receipts",
  "settings",
]);

export const VALID_THEMES = new Set(["dark", "light", "hc", "system"]);
export const VALID_DEPTHS = new Set(["human", "harness", "proof"]);
export const VALID_MODES = new Set(["auto", "portable", "live"]);

export const VALID_E0_KINDS = new Set(["E0-MLDSA87", "E0-HASHCHAIN", "NOT_SIGNED"]);
export const VALID_E0_ANCHORS = new Set([
  "NONE",
  "LOCAL_HEAD",
  "INDEPENDENT_HEAD",
  "PINNED_PUBLIC_MATERIAL",
]);
export const VALID_E1_KINDS = new Set(["E1-LIVE-PROXY", "E1-PORTABLE-DRYRUN", "UNMAPPED"]);
export const VALID_E2_KINDS = new Set([
  "E2-PORTABLE",
  "E2-PORTABLE-EXACT-Q",
  "E2-NATIVE",
  "E2-REFLECTBENCH",
  "E2-TIMING",
  "NOT_RUN",
]);
export const VALID_FRESHNESS = new Set(["SESSION", "CACHED", "IMPORTED", "NONE"]);
export const VALID_E2P_KINDS = new Set([
  "LEAN_ORACLE",
  "LEAN_CHECKER",
  "AXIOM_AUDIT",
  "DIFFERENTIAL",
  "NOT_RUN",
]);
export const VALID_PROD_MAPPING = new Set(["MAPPED", "UNMAPPED"]);
export const VALID_VERIFY_STATES = new Set([
  "NOT_RUN",
  "RUNNING",
  "VERIFIED",
  "FAILED",
  "INCONCLUSIVE",
  "UNAVAILABLE",
  "NOT_ESTABLISHED",
]);

export const VALID_CAPABILITY_STATES = new Set([
  "AVAILABLE",
  "NOT_INSTALLED",
  "NOT_ATTACHED",
  "INCOMPATIBLE",
  "UNTRUSTED",
  "INVALID_ATTACHMENT",
  "PROBE_FAILED",
  "DISABLED",
]);

export const VALID_LAYER_STATES = new Set([
  "PASS",
  "BLOCK",
  "SKIPPED",
  "UNMAPPED",
  "ERROR",
]);

export const VALID_LAYERS = ["schema", "workspace", "hardening", "gatewayd", "ledger"];

export const FAULT_HYPOTHESES = [
  "clean",
  "authority",
  "scope_dns",
  "pinned_ip",
  "chain_finding",
  "custody",
  "ifc",
];

const BADGE_CLASS_MAP = new Map([
  ["default", "badge"],
  ["verified", "badge badge-verified"],
  ["portable", "badge badge-portable"],
  ["live", "badge badge-live"],
  ["caution", "badge badge-caution"],
  ["error", "badge badge-error"],
  ["unavailable", "badge badge-unavailable"],
  ["cached", "badge badge-cached"],
  ["e3", "badge badge-e3"],
]);

const NOTICE_CLASS_MAP = new Map([
  ["info", "notice notice-info"],
  ["verified", "notice notice-verified"],
  ["caution", "notice notice-caution"],
  ["error", "notice notice-error"],
  ["unavailable", "notice notice-unavailable"],
]);

const LAYER_CLASS_MAP = new Map([
  ["PASS", "layer-step layer-pass"],
  ["BLOCK", "layer-step layer-block"],
  ["SKIPPED", "layer-step layer-skipped"],
  ["UNMAPPED", "layer-step layer-unmapped"],
  ["ERROR", "layer-step layer-error"],
]);

const CAUSAL_CLASS_MAP = new Map([
  ["COMMON_PREFIX", "causal-chip causal-common"],
  ["POINTWISE_ONLY", "causal-chip causal-diverge"],
  ["FIXED_TRACE_CONDITIONAL", "causal-chip causal-diverge"],
  ["CAUSALLY_UNAVAILABLE_IN_DRAFT", "causal-chip causal-unavailable"],
  ["MISSING_COUNTERFACTUAL_OUTPUT", "causal-chip causal-unavailable"],
  ["DEPENDENCY_UNKNOWN", "causal-chip causal-unknown"],
  ["INVALID_TRACE", "causal-chip causal-unavailable"],
]);

const CAP_VARIANT_MAP = new Map([
  ["AVAILABLE", "verified"],
  ["NOT_INSTALLED", "unavailable"],
  ["NOT_ATTACHED", "unavailable"],
  ["DISABLED", "unavailable"],
  ["INCOMPATIBLE", "caution"],
  ["UNTRUSTED", "error"],
  ["INVALID_ATTACHMENT", "error"],
  ["PROBE_FAILED", "error"],
]);

const ALLOWED_HTML_TAGS = new Set([
  "a",
  "article",
  "aside",
  "button",
  "caption",
  "code",
  "dd",
  "details",
  "div",
  "dl",
  "dt",
  "fieldset",
  "figure",
  "figcaption",
  "form",
  "h1",
  "h2",
  "h3",
  "h4",
  "header",
  "input",
  "kbd",
  "label",
  "legend",
  "li",
  "main",
  "nav",
  "ol",
  "option",
  "p",
  "pre",
  "progress",
  "section",
  "select",
  "small",
  "span",
  "strong",
  "summary",
  "table",
  "tbody",
  "td",
  "textarea",
  "tfoot",
  "th",
  "thead",
  "tr",
  "ul",
]);

export function emptyEvidence() {
  return {
    schema: "mekreflect.evidence.v1",
    e0: {
      kind: "NOT_SIGNED",
      status: "NOT_RUN",
      artifact_digest: null,
      verification_digest: null,
      anchor: "NONE",
    },
    e1: {
      kind: "UNMAPPED",
      status: "NOT_RUN",
      transcript_independent: false,
      policy_digest: null,
      session_id: null,
    },
    e2: {
      kind: "NOT_RUN",
      status: "NOT_RUN",
      freshness: "NONE",
      run_id: null,
      measurement_digest: null,
    },
    e2_plus: {
      kind: "NOT_RUN",
      status: "NOT_RUN",
      production_mapping: "UNMAPPED",
      scope: [],
      verification_digest: null,
    },
    e3: {
      kind: "NOT_ESTABLISHED",
      status: "NOT_ESTABLISHED",
      witness_digest: null,
    },
  };
}

export function safeString(value, fallback = "") {
  if (typeof value === "string") {
    return value;
  }
  return fallback;
}

export function safeInt(value, fallback = null) {
  if (typeof value === "number" && Number.isSafeInteger(value)) {
    return value;
  }
  return fallback;
}

export function shortDigest(digest) {
  if (typeof digest !== "string" || digest.length === 0) {
    return "none";
  }
  if (digest.length <= 16) {
    return digest;
  }
  return digest.slice(0, 12) + "..." + digest.slice(-6);
}

export function formatNs(ns) {
  if (!Number.isSafeInteger(ns) || ns < 0) {
    return "n/a";
  }
  if (ns < 1000) {
    return String(ns) + " ns";
  }
  if (ns < 1000000) {
    return (ns / 1000).toFixed(1) + " us";
  }
  if (ns < 1000000000) {
    return (ns / 1000000).toFixed(2) + " ms";
  }
  return (ns / 1000000000).toFixed(2) + " s";
}

export function capVariant(state) {
  return CAP_VARIANT_MAP.get(state) || "unavailable";
}

export function causalChipClass(status) {
  return CAUSAL_CLASS_MAP.get(status) || "causal-chip causal-unknown";
}

export function clearNode(node) {
  while (node.firstChild) {
    node.removeChild(node.firstChild);
  }
}

export function el(tag, options = {}, children = []) {
  if (!ALLOWED_HTML_TAGS.has(tag)) {
    throw new Error("Disallowed HTML tag: " + String(tag));
  }
  const node = document.createElement(tag);
  if (options.className && typeof options.className === "string") {
    node.className = options.className;
  }
  if (options.id && typeof options.id === "string") {
    node.id = options.id;
  }
  if (options.text !== undefined && options.text !== null) {
    node.textContent = String(options.text);
  }
  if (options.type && typeof options.type === "string") {
    node.type = options.type;
  }
  if (options.value !== undefined && options.value !== null) {
    node.value = String(options.value);
  }
  if (options.name && typeof options.name === "string") {
    node.name = options.name;
  }
  if (options.placeholder && typeof options.placeholder === "string") {
    node.placeholder = options.placeholder;
  }
  if (options.htmlFor && typeof options.htmlFor === "string") {
    node.htmlFor = options.htmlFor;
  }
  if (typeof options.checked === "boolean") {
    node.checked = options.checked;
  }
  if (typeof options.disabled === "boolean") {
    node.disabled = options.disabled;
  }
  if (typeof options.readOnly === "boolean") {
    node.readOnly = options.readOnly;
  }
  if (options.href && typeof options.href === "string") {
    if (options.href.startsWith("/api/v1/passport/")) {
      node.setAttribute("href", options.href);
    }
  }
  if (options.download === true) {
    node.setAttribute("download", "");
  }
  if (options.attrs && typeof options.attrs === "object") {
    for (const [k, v] of Object.entries(options.attrs)) {
      if (
        k.startsWith("aria-") ||
        k.startsWith("data-") ||
        k === "role" ||
        k === "scope" ||
        k === "colspan" ||
        k === "min" ||
        k === "max" ||
        k === "step" ||
        k === "rows" ||
        k === "tabindex"
      ) {
        node.setAttribute(k, String(v));
      }
    }
  }
  if (options.on && typeof options.on === "object") {
    for (const [evt, handler] of Object.entries(options.on)) {
      if (typeof handler === "function") {
        node.addEventListener(evt, handler);
      }
    }
  }
  const list = Array.isArray(children) ? children : [children];
  for (const child of list) {
    if (child === null || child === undefined || child === false) {
      continue;
    }
    if (typeof child === "string" || typeof child === "number") {
      node.appendChild(document.createTextNode(String(child)));
    } else if (child instanceof Node) {
      node.appendChild(child);
    }
  }
  return node;
}

export function makeBadge(label, variant = "default", glyph = "", srPrefix = "") {
  const cls = BADGE_CLASS_MAP.get(variant) || "badge";
  const children = [];
  if (srPrefix) {
    children.push(el("span", { className: "sr-only", text: srPrefix + " " }));
  }
  if (glyph) {
    children.push(el("span", { className: "badge-glyph", text: glyph, attrs: { "aria-hidden": "true" } }));
  }
  children.push(el("span", { text: label }));
  return el("span", { className: cls }, children);
}

export function makeNotice(title, body, variant = "info") {
  const cls = NOTICE_CLASS_MAP.get(variant) || "notice notice-info";
  const children = [el("strong", { text: title })];
  if (typeof body === "string" && body.length > 0) {
    children.push(el("span", { text: body }));
  } else if (body instanceof Node) {
    children.push(body);
  }
  return el("div", { className: cls, attrs: { role: variant === "error" ? "alert" : "note" } }, children);
}

export function makeStatTile(label, value) {
  return el("div", { className: "stat-tile" }, [
    el("span", { className: "stat-label", text: label }),
    el("span", { className: "stat-value", text: String(value) }),
  ]);
}

export function makeKvList(pairs) {
  const dl = el("dl", { className: "kv-grid" });
  for (const [k, v] of pairs) {
    dl.appendChild(el("dt", { text: k }));
    if (v instanceof Node) {
      dl.appendChild(el("dd", {}, [v]));
    } else {
      dl.appendChild(el("dd", { text: v === null || v === undefined ? "none" : String(v) }));
    }
  }
  return dl;
}

export function makeLayerStrip(layers) {
  const byLayer = new Map();
  if (Array.isArray(layers)) {
    for (const item of layers) {
      if (item && typeof item.layer === "string") {
        byLayer.set(item.layer, item);
      }
    }
  }
  const strip = el("div", { className: "layer-strip", attrs: { role: "list", "aria-label": "Five-layer blocking trace" } });
  for (const name of VALID_LAYERS) {
    const info = byLayer.get(name) || { layer: name, state: "SKIPPED", code: null, description: "Not reached" };
    const st = VALID_LAYER_STATES.has(info.state) ? info.state : "SKIPPED";
    const cls = LAYER_CLASS_MAP.get(st) || "layer-step layer-skipped";
    strip.appendChild(
      el("div", { className: cls, attrs: { role: "listitem", "data-layer": name, "data-layer-state": st } }, [
        el("span", { className: "layer-name", text: name }),
        el("span", { className: "layer-state", text: st }),
        el("span", { className: "layer-code", text: info.code ? String(info.code) : (info.description || "ok") }),
      ])
    );
  }
  return strip;
}

export function makeCapabilityUnavailableNotice(cap, envVarFallback) {
  const state = cap && VALID_CAPABILITY_STATES.has(cap.state) ? cap.state : "NOT_INSTALLED";
  const envVar = (cap && cap.attachment_variable) || envVarFallback || "MEKREFLECT_DIST_DIR";
  const instruction =
    (cap && cap.instruction) ||
    "Attach the corresponding local engine via " + envVar + " and restart in auto or live mode.";
  return el("div", { className: "notice notice-unavailable", attrs: { "data-capability-state": state } }, [
    el("div", { className: "row-between" }, [
      el("strong", { text: (cap && cap.display_name ? cap.display_name : "Native Engine") + ": " + state }),
      makeBadge(state, capVariant(state), "[]"),
    ]),
    el("p", { text: instruction }),
    el("div", { className: "row-wrap" }, [
      el("span", { className: "field-hint", text: "Attachment variable:" }),
      el("code", { text: envVar }),
    ]),
  ]);
}

/* Central Application Store */
const initialState = {
  connected: false,
  connecting: true,
  harnessVersion: "0.0.0",
  requestedMode: "auto",
  hostPlatform: "unknown",
  hostArch: "unknown",
  activeView: "arena",
  settings: {
    theme: "dark",
    depth: "human",
    requested_mode: "auto",
    reduced_motion: false,
    revision: 0,
  },
  session: null,
  capabilities: [],
  policySnapshot: null,
  draftPolicyText: "",
  draftDirty: false,
  draftDiagnostics: null,
  policyConflict: null,
  lastEvaluation: null,
  replayReport: null,
  arenaCases: null,
  arenaReport: null,
  basisReport: null,
  benchSuites: [],
  benchReport: null,
  riskResult: null,
  monotonicityReport: null,
  ledgerPage: null,
  ledgerVerification: null,
  tamperReport: null,
  receiptsPage: null,
  receiptVerification: null,
  attestationResult: null,
  proofInventory: null,
  proofCheckReports: new Map(),
  recipes: [],
  activeRun: null,
  activeRunEvents: [],
  passportDescriptor: null,
  qchemResult: null,
  qchemSweepPoints: [],
  qchemSweepMeta: null,
  edgeResult: null,
  timingReport: null,
  nativeCheckResult: null,
  doctorReport: null,
  hookInventory: [],
  hookPlan: null,
  evidence: emptyEvidence(),
  explanation: {
    title: "No operation executed yet",
    human: "Run a portable evaluation, benchmark, policy replay, tamper test, or pipeline to inspect all five independent evidence axes.",
    harness: "Session ready. Waiting for a local harness operation.",
    proof: "All axes start in NOT_RUN or NOT_ESTABLISHED until an actual backend response arrives.",
  },
  operationLabel: "idle",
  operationBusy: false,
  globalError: null,
  history: [],
};

let currentState = initialState;
const listeners = new Set();

export const store = {
  getState() {
    return currentState;
  },

  subscribe(fn) {
    listeners.add(fn);
    return () => listeners.delete(fn);
  },

  setState(patch) {
    currentState = Object.assign({}, currentState, patch);
    for (const fn of listeners) {
      try {
        fn(currentState);
      } catch (_err) {
        /* isolate subscriber errors */
      }
    }
  },

  setEvidence(evidence, explanation) {
    const nextEvidence = evidence && evidence.schema === "mekreflect.evidence.v1"
      ? evidence
      : currentState.evidence;
    const nextExplanation = explanation || currentState.explanation;
    this.setState({ evidence: nextEvidence, explanation: nextExplanation });
  },

  setOperation(label, busy) {
    this.setState({ operationLabel: safeString(label, "idle"), operationBusy: Boolean(busy) });
  },

  setError(err) {
    const msg = err && typeof err.message === "string"
      ? err.message
      : "Unexpected local harness error";
    const code = err && typeof err.code === "string" ? err.code : "LOCAL_ERROR";
    this.setState({
      globalError: {
        code,
        message: msg.slice(0, 512),
        retryable: Boolean(err && err.retryable),
      },
    });
  },

  clearError() {
    if (currentState.globalError !== null) {
      this.setState({ globalError: null });
    }
  },

  pushHistory(summary) {
    const next = currentState.history.slice(-49);
    next.push({
      at: new Date().toISOString(),
      summary: safeString(summary, "operation"),
    });
    this.setState({ history: next });
  },

  getCapability(id) {
    for (const cap of currentState.capabilities) {
      if (cap && cap.id === id) {
        return cap;
      }
    }
    return null;
  },

  applyThemeAndMotion(settings) {
    const theme = settings && VALID_THEMES.has(settings.theme) ? settings.theme : "dark";
    const reduced = Boolean(settings && settings.reduced_motion);
    document.documentElement.setAttribute("data-theme", theme);
    document.documentElement.setAttribute("data-reduced-motion", reduced ? "true" : "false");
  },
};
