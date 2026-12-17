/* MEKreflect Studio - Policy Workbench, Time-Travel Policy Diff & Exact-Rational Risk Cliff */

import { api, generateRequestId } from "../api.js";
import {
  causalChipClass,
  el,
  makeBadge,
  makeKvList,
  makeLayerStrip,
  makeNotice,
  makeStatTile,
  shortDigest,
  store,
} from "../state.js";
import { buildRiskSequenceSvg } from "../svg_charts.js";

let activeSubtab = "editor";
let replayMode = "STATEFUL_FIXED_TRACE";
let customOp = "read";
let customPath = "docs/readme.md";
let customExec = "git";
let customArgv = "status";
let customProv = "USER";

function parseDraftJson(rawText) {
  try {
    const obj = JSON.parse(rawText);
    if (!obj || typeof obj !== "object" || Array.isArray(obj)) {
      return { ok: false, error: "Policy draft must be a JSON object." };
    }
    return { ok: true, value: obj };
  } catch (err) {
    return { ok: false, error: "Invalid JSON syntax: " + (err && err.message ? err.message : "parse error") };
  }
}

function buildSampleRiskModel(pFailNum, pFailDen, horizon) {
  const stayNum = pFailDen - pFailNum;
  return {
    schema: "mekreflect.risk-model.v1",
    states: ["active", "safe", "breach"],
    initial_state: "active",
    absorbing_success: ["safe"],
    absorbing_failure: ["breach"],
    transitions: [
      { from: "active", to: "safe", probability: { numerator: String(stayNum), denominator: String(pFailDen) } },
      { from: "active", to: "breach", probability: { numerator: String(pFailNum), denominator: String(pFailDen) } },
    ],
    horizon,
  };
}

export function renderWorkbenchView(container, state, actions) {
  const snap = state.policySnapshot;
  const session = state.session;
  const ledgerPage = state.ledgerPage;
  const draftText =
    state.draftPolicyText || (snap ? JSON.stringify(snap.policy, null, 2) : "");

  async function doLintDraft() {
    store.clearError();
    const parsed = parseDraftJson(store.getState().draftPolicyText);
    if (!parsed.ok) {
      store.setState({
        draftDiagnostics: {
          valid: false,
          diagnostics: [{ code: "JSON_SYNTAX", field: "$", message: parsed.error, severity: "ERROR" }],
          digest: null,
          native_compatibility: "INCOMPATIBLE",
        },
      });
      return null;
    }
    const activeSession = await actions.ensureSession();
    store.setOperation("linting policy draft", true);
    try {
      const resp = await api.lintPolicy(activeSession.session_id, parsed.value);
      store.setState({ draftDiagnostics: resp.data, policyConflict: null });
      if (resp.evidence) {
        store.setEvidence(resp.evidence, {
          title: resp.data.valid ? "Policy draft valid" : "Policy draft has validation errors",
          human: resp.data.valid
            ? "Draft passed portable mekshield.policy.v1 linting. Active policy remains unchanged until saved."
            : "Fix the diagnostics listed below. Your unsaved draft has been preserved.",
          harness:
            "Diagnostics: " +
            (resp.data.diagnostics ? resp.data.diagnostics.length : 0) +
            " | Native compatibility: " +
            resp.data.native_compatibility,
          proof: "draft_digest=" + shortDigest(resp.data.digest),
        });
      }
      store.pushHistory("Linted policy draft (" + (resp.data.valid ? "valid" : "invalid") + ")");
      return resp.data;
    } catch (err) {
      store.setState({
        draftDiagnostics: {
          valid: false,
          diagnostics: [
            {
              code: err.code || "INVALID_POLICY",
              field: err.field || "$",
              message: err.message || "Policy rejected",
              severity: "ERROR",
            },
          ],
          digest: null,
          native_compatibility: "INCOMPATIBLE",
        },
      });
      store.setError(err);
      return null;
    } finally {
      store.setOperation("idle", false);
    }
  }

  async function doSavePolicy() {
    store.clearError();
    const currentSnap = store.getState().policySnapshot;
    if (!currentSnap) {
      store.setError({ code: "NO_POLICY", message: "Load active policy before saving." });
      return;
    }
    const parsed = parseDraftJson(store.getState().draftPolicyText);
    if (!parsed.ok) {
      store.setError({ code: "JSON_SYNTAX", message: parsed.error });
      return;
    }
    const activeSession = await actions.ensureSession();
    store.setOperation("saving revision-checked policy", true);
    try {
      const resp = await api.updatePolicy(
        activeSession.session_id,
        currentSnap.revision,
        currentSnap.digest,
        parsed.value
      );
      store.setState({
        policySnapshot: resp.data,
        draftPolicyText: JSON.stringify(resp.data.policy, null, 2),
        draftDirty: false,
        policyConflict: null,
        draftDiagnostics: {
          valid: true,
          diagnostics: [],
          digest: resp.data.digest,
          native_compatibility: resp.data.native_compatibility,
        },
      });
      if (resp.evidence) {
        store.setEvidence(resp.evidence, {
          title: "Saved policy revision " + resp.data.revision,
          human: "Active session policy updated safely with optimistic revision check.",
          harness: "New revision: " + resp.data.revision + " | Native compatibility: " + resp.data.native_compatibility,
          proof: "policy_digest=" + shortDigest(resp.data.digest),
        });
      }
      store.pushHistory("Saved policy revision " + resp.data.revision);
    } catch (err) {
      if (err && err.code === "REVISION_CONFLICT") {
        store.setState({
          policyConflict: {
            baseRevision: currentSnap.revision,
            baseDigest: currentSnap.digest,
            message: err.message,
          },
        });
      }
      store.setError(err);
    } finally {
      store.setOperation("idle", false);
    }
  }

  async function doEvaluateCustomEvent() {
    store.clearError();
    const activeSession = await actions.ensureSession();
    const currentSnap = store.getState().policySnapshot;
    if (!currentSnap) {
      return;
    }
    const evObj = {
      event_id: generateRequestId(),
      session_id: activeSession.session_id,
      operation: customOp,
      path: customOp === "read" || customOp === "write" || customOp === "list" ? customPath : null,
      command:
        customOp === "command"
          ? {
              executable: customExec.trim() || "git",
              argv: customArgv.trim() ? customArgv.trim().split(/\s+/) : [],
            }
          : null,
      tool: customOp === "tool" ? { name: "file_inspect", arguments: { path: customPath } } : null,
      destination: customOp === "connect" ? { host: "localhost", port: 8765 } : null,
      labels: ["workspace"],
      provenance: customProv,
      depends_on: [],
    };
    store.setOperation("evaluating custom event", true);
    try {
      const reqMode = store.getState().settings.requested_mode || "auto";
      const resp = await api.evaluatePolicy(activeSession.session_id, currentSnap.digest, reqMode, evObj);
      store.setState({ lastEvaluation: { label: "Custom " + customOp, event: evObj, result: resp.data, mode: resp.mode } });
      if (resp.evidence) {
        store.setEvidence(resp.evidence, {
          title: "Custom event: " + resp.data.decision + " (" + resp.data.verdict_code + ")",
          human: "Evaluated custom " + customOp + " request against active policy rev " + currentSnap.revision + ".",
          harness: "Blocking layer: " + (resp.data.blocking_layer || "none") + " | Execution: " + resp.data.execution_status,
          proof: "tx=" + shortDigest(resp.data.transaction_id) + " policy=" + shortDigest(currentSnap.digest),
        });
      }
      store.pushHistory("Custom " + customOp + " -> " + resp.data.decision);
      if (activeSession.ledger_id) {
        const lp = await api.getLedger(activeSession.session_id, activeSession.ledger_id, null, 50);
        store.setState({ ledgerPage: lp.data });
      }
    } catch (err) {
      store.setError(err);
    } finally {
      store.setOperation("idle", false);
    }
  }

  async function doRunReplay() {
    store.clearError();
    const activeSession = await actions.ensureSession();
    const currentSnap = store.getState().policySnapshot;
    if (!currentSnap || !activeSession.ledger_id) {
      store.setError({ code: "NO_LEDGER", message: "Run at least one evaluation first so a baseline ledger exists." });
      return;
    }
    const parsed = parseDraftJson(store.getState().draftPolicyText || JSON.stringify(currentSnap.policy));
    if (!parsed.ok) {
      store.setError({ code: "JSON_SYNTAX", message: parsed.error });
      return;
    }
    store.setOperation("running counterfactual policy replay", true);
    try {
      const lp = await api.getLedger(activeSession.session_id, activeSession.ledger_id, null, 100);
      store.setState({ ledgerPage: lp.data });
      const entries = Array.isArray(lp.data.entries) ? lp.data.entries : [];
      if (entries.length === 0) {
        store.setError({
          code: "NO_LEDGER_ENTRIES",
          message: "Run at least one evaluation first so authenticated historical ledger records exist to replay.",
        });
        return;
      }
      const startSeq = entries[0].seq;
      const endSeq = entries[entries.length - 1].seq;
      const historicalBaselineDigest = entries[0].policy_digest;
      if (typeof historicalBaselineDigest !== "string" || !/^[0-9a-f]{64}$/.test(historicalBaselineDigest)) {
        store.setError({
          code: "INVALID_TRACE",
          message: "Historical ledger entry is missing an authenticated policy_digest.",
        });
        return;
      }
      const resp = await api.diffPolicy(
        activeSession.session_id,
        activeSession.ledger_id,
        historicalBaselineDigest,
        parsed.value,
        replayMode,
        startSeq,
        endSeq
      );
      const rpt = resp.data;
      store.setState({ replayReport: rpt });
      if (resp.evidence) {
        store.setEvidence(resp.evidence, {
          title:
            rpt.first_divergence_seq !== null
              ? "First divergence at seq #" + rpt.first_divergence_seq
              : "Zero divergences across replayed prefix",
          human:
            "Replayed trace in " +
            rpt.replay_mode +
            " mode. Changed decisions: " +
            rpt.changed_decisions +
            ", causally unavailable downstream events: " +
            rpt.causal_unavailable +
            ".",
          harness:
            "common_prefix_end=" +
            rpt.common_prefix_end_seq +
            " changed_codes=" +
            rpt.changed_codes +
            " missing_outputs=" +
            rpt.missing_outputs +
            " unknown_deps=" +
            rpt.unknown_dependencies,
          proof:
            "baseline=" +
            shortDigest(rpt.baseline_policy_digest) +
            " draft=" +
            shortDigest(rpt.draft_policy_digest) +
            " report=" +
            shortDigest(rpt.report_digest),
        });
      }
      store.pushHistory(
        "Policy replay (" + rpt.replay_mode + "): " + rpt.changed_decisions + " changed decisions"
      );
    } catch (err) {
      store.setError(err);
    } finally {
      store.setOperation("idle", false);
    }
  }

  async function doRunRiskSolver() {
    store.clearError();
    const activeSession = await actions.ensureSession();
    store.setOperation("solving exact-rational risk models", true);
    try {
      const models = [
        buildSampleRiskModel(1, 10, 4),
        buildSampleRiskModel(2, 10, 4),
        buildSampleRiskModel(3, 10, 4),
        buildSampleRiskModel(5, 10, 4),
      ];
      const reqMode = store.getState().settings.requested_mode || "auto";
      const [singleResp, monoResp] = await Promise.all([
        api.evalRisk(activeSession.session_id, reqMode, models[0]),
        api.checkRiskMonotonicity(activeSession.session_id, models, "NONINCREASING"),
      ]);
      store.setState({
        riskResult: singleResp.data,
        monotonicityReport: monoResp.data,
      });
      if (singleResp.evidence) {
        store.setEvidence(singleResp.evidence, {
          title:
            "Exact rational survival probability: " +
            singleResp.data.value.numerator +
            "/" +
            singleResp.data.value.denominator,
          human:
            "General exact-rational model computed with exact fractions. Monotonicity violations across submitted sequence: " +
            monoResp.data.violations +
            ".",
          harness:
            "Arithmetic: " +
            singleResp.data.arithmetic +
            " | Native parity: " +
            singleResp.data.native_parity +
            " | Scope: " +
            monoResp.data.scope,
          proof: "model_digest=" + shortDigest(singleResp.data.model_digest) + " run=" + shortDigest(singleResp.data.run_id),
        });
      }
      store.pushHistory(
        "Risk solver: " + singleResp.data.value.numerator + "/" + singleResp.data.value.denominator
      );
    } catch (err) {
      store.setError(err);
    } finally {
      store.setOperation("idle", false);
    }
  }

  /* Header + Subtabs */
  const headerCard = el("section", { className: "card", attrs: { "aria-labelledby": "wb-heading" } }, [
    el("div", { className: "card-header" }, [
      el("div", { className: "stack-sm" }, [
        el("h1", { id: "wb-heading", text: "Policy Workbench & Time-Travel Diff" }),
        el("p", {
          className: "card-subtitle",
          text: "Answer Questions 2 and 3: Why was it allowed or blocked, and what would have happened under a different policy?",
        }),
      ]),
      el("div", { className: "row-wrap" }, [
        snap
          ? makeBadge("Rev " + snap.revision + " (" + shortDigest(snap.digest) + ")", "portable")
          : makeBadge("No policy loaded", "unavailable"),
        state.draftDirty ? makeBadge("Unsaved draft", "caution") : makeBadge("Draft synced", "verified"),
      ]),
    ]),
    el("div", { className: "subtabs", attrs: { role: "tablist", "aria-label": "Workbench tools" } }, [
      el("button", {
        type: "button",
        id: "tab-wb-editor",
        className: activeSubtab === "editor" ? "subtab-btn subtab-active" : "subtab-btn",
        text: "Policy Editor & Lint",
        attrs: { role: "tab", "aria-selected": activeSubtab === "editor" ? "true" : "false" },
        on: {
          click: () => {
            activeSubtab = "editor";
            store.setState({});
          },
        },
      }),
      el("button", {
        type: "button",
        id: "tab-wb-diff",
        className: activeSubtab === "diff" ? "subtab-btn subtab-active" : "subtab-btn",
        text: "Time-Travel Policy Diff",
        attrs: { role: "tab", "aria-selected": activeSubtab === "diff" ? "true" : "false" },
        on: {
          click: () => {
            activeSubtab = "diff";
            store.setState({});
          },
        },
      }),
      el("button", {
        type: "button",
        id: "tab-wb-risk",
        className: activeSubtab === "risk" ? "subtab-btn subtab-active" : "subtab-btn",
        text: "Exact-Rational Risk Cliff",
        attrs: { role: "tab", "aria-selected": activeSubtab === "risk" ? "true" : "false" },
        on: {
          click: () => {
            activeSubtab = "risk";
            store.setState({});
          },
        },
      }),
    ]),
  ]);
  container.appendChild(headerCard);

  if (activeSubtab === "editor") {
    const parsedDraft = parseDraftJson(draftText);
    const editorCard = el("section", { className: "card" }, [
      el("div", { className: "row-between" }, [
        el("h2", { text: "Structured & Raw mekshield.policy.v1 Draft" }),
        el("div", { className: "row-wrap" }, [
          el("button", {
            type: "button",
            id: "btn-policy-toggle-default",
            className: "btn btn-sm",
            text: "Toggle default_decision in Draft",
            on: {
              click: () => {
                const p = parseDraftJson(store.getState().draftPolicyText);
                if (!p.ok) return;
                p.value.default_decision = p.value.default_decision === "ALLOW" ? "DENY" : "ALLOW";
                store.setState({
                  draftPolicyText: JSON.stringify(p.value, null, 2),
                  draftDirty: true,
                });
              },
            },
          }),
          el("button", {
            type: "button",
            id: "btn-policy-lint",
            className: "btn btn-sm",
            text: "Lint Draft",
            disabled: state.operationBusy,
            on: { click: () => doLintDraft() },
          }),
          el("button", {
            type: "button",
            id: "btn-policy-save",
            className: "btn btn-sm btn-primary",
            text: "Save Active Revision",
            disabled: state.operationBusy,
            on: { click: () => doSavePolicy() },
          }),
          el("button", {
            type: "button",
            className: "btn btn-sm",
            text: "Reset Draft to Active",
            on: {
              click: () => {
                if (snap) {
                  store.setState({
                    draftPolicyText: JSON.stringify(snap.policy, null, 2),
                    draftDirty: false,
                    draftDiagnostics: null,
                    policyConflict: null,
                  });
                }
              },
            },
          }),
        ]),
      ]),
    ]);

    if (state.policyConflict) {
      editorCard.appendChild(
        makeNotice(
          "Revision conflict preserved your draft",
          "Your edit targeted revision " +
            state.policyConflict.baseRevision +
            " (" +
            shortDigest(state.policyConflict.baseDigest) +
            "). Reload active policy to merge.",
          "caution"
        )
      );
    }

    if (parsedDraft.ok && parsedDraft.value.budget) {
      const pol = parsedDraft.value;
      const quickForm = el("div", { className: "form-grid" }, [
        el("div", { className: "field" }, [
          el("label", { htmlFor: "pol-default-dec", text: "default_decision" }),
          el(
            "select",
            {
              id: "pol-default-dec",
              className: "select",
              on: {
                change: (evt) => {
                  const p = parseDraftJson(store.getState().draftPolicyText);
                  if (!p.ok) return;
                  p.value.default_decision = evt.target.value;
                  store.setState({ draftPolicyText: JSON.stringify(p.value, null, 2), draftDirty: true });
                },
              },
            },
            [
              el("option", { value: "DENY", text: "DENY (fail-closed)", attrs: pol.default_decision === "DENY" ? { "data-sel": "1" } : {} }),
              el("option", { value: "ALLOW", text: "ALLOW", attrs: pol.default_decision === "ALLOW" ? { "data-sel": "1" } : {} }),
            ]
          ),
        ]),
        el("div", { className: "field" }, [
          el("label", { htmlFor: "pol-max-calls", text: "budget.max_calls" }),
          el("input", {
            id: "pol-max-calls",
            type: "number",
            className: "input",
            value: pol.budget.max_calls,
            attrs: { min: 1, max: 1000000 },
            on: {
              change: (evt) => {
                const p = parseDraftJson(store.getState().draftPolicyText);
                const val = Number.parseInt(evt.target.value, 10);
                if (!p.ok || !Number.isSafeInteger(val)) return;
                p.value.budget.max_calls = val;
                store.setState({ draftPolicyText: JSON.stringify(p.value, null, 2), draftDirty: true });
              },
            },
          }),
        ]),
        el("div", { className: "field" }, [
          el("label", { htmlFor: "pol-max-denials", text: "budget.max_denials" }),
          el("input", {
            id: "pol-max-denials",
            type: "number",
            className: "input",
            value: pol.budget.max_denials,
            attrs: { min: 1, max: 1000000 },
            on: {
              change: (evt) => {
                const p = parseDraftJson(store.getState().draftPolicyText);
                const val = Number.parseInt(evt.target.value, 10);
                if (!p.ok || !Number.isSafeInteger(val)) return;
                p.value.budget.max_denials = val;
                store.setState({ draftPolicyText: JSON.stringify(p.value, null, 2), draftDirty: true });
              },
            },
          }),
        ]),
      ]);
      const selEl = quickForm.querySelector("#pol-default-dec");
      if (selEl) {
        selEl.value = pol.default_decision === "ALLOW" ? "ALLOW" : "DENY";
      }
      editorCard.appendChild(quickForm);
    }

    editorCard.appendChild(
      el("div", { className: "field" }, [
        el("label", { htmlFor: "policy-json-editor", text: "Raw mekshield.policy.v1 JSON (closed top-level schema)" }),
        el("textarea", {
          id: "policy-json-editor",
          className: "textarea",
          value: draftText,
          on: {
            input: (evt) => {
              store.setState({ draftPolicyText: evt.target.value, draftDirty: true });
            },
          },
        }),
        el("span", {
          className: "field-hint",
          text: "Only the 10 approved mekshield.policy.v1 top-level keys are accepted. Proxy transport fields such as allowed_mcp_servers are rejected.",
        }),
      ])
    );

    if (state.draftDiagnostics) {
      const dd = state.draftDiagnostics;
      editorCard.appendChild(
        makeNotice(
          dd.valid ? "Lint passed (" + shortDigest(dd.digest) + ")" : "Lint rejected draft",
          dd.valid
            ? "Native compatibility status: " + dd.native_compatibility + ". Ready for Save or Time-Travel Diff."
            : "Your draft is preserved above so you can inspect and repair each diagnostic.",
          dd.valid ? "verified" : "error"
        )
      );
      if (Array.isArray(dd.diagnostics) && dd.diagnostics.length > 0) {
        const ul = el("ul", { className: "stack-sm" });
        for (const diag of dd.diagnostics) {
          ul.appendChild(
            el("li", {}, [
              makeBadge(diag.severity || "ERROR", diag.severity === "ERROR" ? "error" : "caution"),
              " ",
              el("code", { text: (diag.code || "ERR") + " @ " + (diag.field || "$") }),
              ": " + (diag.message || ""),
            ])
          );
        }
        editorCard.appendChild(ul);
      }
    }
    container.appendChild(editorCard);

    /* Custom Single Event Evaluator */
    const customCard = el("section", { className: "card" }, [
      el("h2", { text: "Evaluate Custom Event Against Active Policy" }),
      el("div", { className: "form-grid" }, [
        el("div", { className: "field" }, [
          el("label", { htmlFor: "custom-ev-op", text: "Operation" }),
          (() => {
            const s = el(
              "select",
              {
                id: "custom-ev-op",
                className: "select",
                on: {
                  change: (evt) => {
                    customOp = evt.target.value;
                    store.setState({});
                  },
                },
              },
              [
                el("option", { value: "read", text: "read" }),
                el("option", { value: "write", text: "write" }),
                el("option", { value: "list", text: "list" }),
                el("option", { value: "command", text: "command" }),
                el("option", { value: "tool", text: "tool" }),
                el("option", { value: "connect", text: "connect" }),
              ]
            );
            s.value = customOp;
            return s;
          })(),
        ]),
        el("div", { className: "field" }, [
          el("label", { htmlFor: "custom-ev-path", text: "Workspace-relative path" }),
          el("input", {
            id: "custom-ev-path",
            type: "text",
            className: "input",
            value: customPath,
            on: { input: (evt) => { customPath = evt.target.value; } },
          }),
        ]),
        el("div", { className: "field" }, [
          el("label", { htmlFor: "custom-ev-prov", text: "Provenance" }),
          (() => {
            const s = el(
              "select",
              {
                id: "custom-ev-prov",
                className: "select",
                on: { change: (evt) => { customProv = evt.target.value; } },
              },
              [
                el("option", { value: "USER", text: "USER" }),
                el("option", { value: "WORKSPACE", text: "WORKSPACE" }),
                el("option", { value: "MODEL", text: "MODEL" }),
                el("option", { value: "TOOL", text: "TOOL" }),
                el("option", { value: "EXTERNAL", text: "EXTERNAL" }),
              ]
            );
            s.value = customProv;
            return s;
          })(),
        ]),
      ]),
      el("div", { className: "row-wrap" }, [
        el("button", {
          type: "button",
          id: "btn-custom-eval",
          className: "btn btn-primary",
          text: "Evaluate Event",
          disabled: state.operationBusy,
          on: { click: () => doEvaluateCustomEvent() },
        }),
      ]),
    ]);
    if (state.lastEvaluation) {
      customCard.appendChild(makeLayerStrip(state.lastEvaluation.result.layers));
    }
    container.appendChild(customCard);
  } else if (activeSubtab === "diff") {
    const diffCard = el("section", { className: "card" }, [
      el("div", { className: "row-between" }, [
        el("div", { className: "stack-sm" }, [
          el("h2", { text: "Time-Travel Policy Diff & Causal Validity Horizon" }),
          el("p", {
            className: "card-subtitle",
            text: "Replays the active session ledger against your current policy draft without executing external tools or inventing outputs.",
          }),
        ]),
        el("div", { className: "row-wrap" }, [
          (() => {
            const s = el(
              "select",
              {
                id: "replay-mode-select",
                className: "select",
                attrs: { "aria-label": "Replay mode" },
                on: { change: (evt) => { replayMode = evt.target.value; } },
              },
              [
                el("option", { value: "STATEFUL_FIXED_TRACE", text: "Stateful Fixed-Trace Replay" }),
                el("option", { value: "POINTWISE", text: "Pointwise Replay" }),
              ]
            );
            s.value = replayMode;
            return s;
          })(),
          el("button", {
            type: "button",
            id: "btn-run-replay",
            className: "btn btn-primary",
            text: "Run Counterfactual Diff",
            disabled: state.operationBusy,
            on: { click: () => doRunReplay() },
          }),
        ]),
      ]),
    ]);

    const entryCount = ledgerPage && Array.isArray(ledgerPage.entries) ? ledgerPage.entries.length : 0;
    if (entryCount === 0) {
      diffCard.appendChild(
        makeNotice(
          "Baseline ledger is empty",
          "Run one or more evaluations in Arena first, edit a rule in the Policy Editor tab, then run Time-Travel Diff.",
          "info"
        )
      );
    }

    if (state.replayReport) {
      const rpt = state.replayReport;
      const histDigests = Array.isArray(rpt.baseline_policy_digests) && rpt.baseline_policy_digests.length > 0
        ? rpt.baseline_policy_digests.map((d) => shortDigest(d)).join(", ")
        : shortDigest(rpt.baseline_policy_digest);
      diffCard.appendChild(
        makeKvList([
          ["Historical baseline policy (from ledger)", histDigests],
          ["Draft policy digest", shortDigest(rpt.draft_policy_digest)],
          ["Replay report digest", shortDigest(rpt.report_digest)],
        ])
      );
      diffCard.appendChild(
        el("div", { className: "stat-grid" }, [
          makeStatTile(
            "First Divergence",
            rpt.first_divergence_seq !== null ? "seq #" + rpt.first_divergence_seq : "none"
          ),
          makeStatTile("Common Prefix End", "seq #" + rpt.common_prefix_end_seq),
          makeStatTile("Changed Decisions", rpt.changed_decisions),
          makeStatTile("Changed Codes", rpt.changed_codes),
          makeStatTile("Causally Unavailable", rpt.causal_unavailable),
          makeStatTile("Unknown Dependencies", rpt.unknown_dependencies),
        ])
      );

      if (Array.isArray(rpt.rows) && rpt.rows.length > 0) {
        const bar = el("div", { className: "causal-bar", attrs: { "aria-label": "Causal validity timeline" } });
        for (const row of rpt.rows) {
          bar.appendChild(
            el("span", {
              className: causalChipClass(row.causal_status),
              text: "#" + row.seq + " " + row.causal_status,
            })
          );
        }
        diffCard.appendChild(bar);

        const tbl = el("table", { className: "data-table", attrs: { "aria-label": "Policy replay comparison rows" } });
        tbl.appendChild(
          el("thead", {}, [
            el("tr", {}, [
              el("th", { text: "Seq", attrs: { scope: "col" } }),
              el("th", { text: "Baseline", attrs: { scope: "col" } }),
              el("th", { text: "Draft", attrs: { scope: "col" } }),
              el("th", { text: "Decision Changed", attrs: { scope: "col" } }),
              el("th", { text: "Causal Status", attrs: { scope: "col" } }),
            ]),
          ])
        );
        const tbody = el("tbody");
        for (const row of rpt.rows) {
          tbody.appendChild(
            el("tr", { className: row.decision_changed ? "row-diverged" : "" }, [
              el("td", { text: "#" + row.seq }),
              el("td", { text: row.baseline_decision + " (" + row.baseline_code + ")" }),
              el("td", {
                text: row.draft_decision ? row.draft_decision + " (" + (row.draft_code || "") + ")" : "n/a",
              }),
              el("td", { text: row.decision_changed === null ? "n/a" : row.decision_changed ? "YES" : "no" }),
              el("td", {}, [el("code", { text: row.causal_status })]),
            ])
          );
        }
        tbl.appendChild(tbody);
        diffCard.appendChild(el("div", { className: "table-wrap" }, [tbl]));
      }
    }
    container.appendChild(diffCard);
  } else {
    const riskCard = el("section", { className: "card" }, [
      el("div", { className: "row-between" }, [
        el("div", { className: "stack-sm" }, [
          el("h2", { text: "General Exact-Rational Risk Model (fractions.Fraction)" }),
          el("p", {
            className: "card-subtitle",
            text: "Computes exact finite-horizon absorbing Markov survival probabilities without floating-point drift.",
          }),
        ]),
        el("button", {
          type: "button",
          id: "btn-run-risk",
          className: "btn btn-primary",
          text: "Evaluate & Check Monotonicity",
          disabled: state.operationBusy,
          on: { click: () => doRunRiskSolver() },
        }),
      ]),
    ]);

    if (state.riskResult) {
      const rr = state.riskResult;
      riskCard.appendChild(
        makeKvList([
          ["Exact value", rr.value.numerator + " / " + rr.value.denominator],
          ["Arithmetic", rr.arithmetic],
          ["Horizon", rr.horizon],
          ["Native parity", rr.native_parity],
          ["Model digest", shortDigest(rr.model_digest)],
        ])
      );
    }

    if (state.monotonicityReport) {
      const mr = state.monotonicityReport;
      riskCard.appendChild(
        el("div", { className: "row-wrap" }, [
          makeBadge("Tested pairs: " + mr.tested_pairs, "portable"),
          makeBadge("Violations: " + mr.violations, mr.violations === 0 ? "verified" : "error"),
          makeBadge("Scope: " + mr.scope, "default"),
        ])
      );
      riskCard.appendChild(
        el("div", { className: "svg-frame" }, [
          buildRiskSequenceSvg(mr.values, mr.violation_indices),
        ])
      );
      const tbl = el("table", { className: "data-table", attrs: { "aria-label": "Exact rational risk sequence table" } });
      tbl.appendChild(
        el("thead", {}, [
          el("tr", {}, [
            el("th", { text: "Model #", attrs: { scope: "col" } }),
            el("th", { text: "Exact Rational (num / den)", attrs: { scope: "col" } }),
          ]),
        ])
      );
      const tbody = el("tbody");
      mr.values.forEach((v, idx) => {
        tbody.appendChild(
          el("tr", {}, [
            el("td", { text: "M" + (idx + 1) }),
            el("td", {}, [el("code", { text: v.numerator + " / " + v.denominator })]),
          ])
        );
      });
      tbl.appendChild(tbody);
      riskCard.appendChild(el("div", { className: "table-wrap" }, [tbl]));
    }
    container.appendChild(riskCard);
  }
}
