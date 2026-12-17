/* MEKreflect Studio - Proof-Carrying Pipeline Studio (POST-SSE Live Streaming) */

import { api, validatePassportDownloadPath } from "../api.js";
import {
  el,
  makeBadge,
  makeKvList,
  makeNotice,
  shortDigest,
  store,
} from "../state.js";
import { buildPipelineGraphSvg } from "../svg_charts.js";

let selectedRecipeId = "policy-passport";
let selectedPipelineMode = "auto";
let activeStreamAbort = null;
let liveHopsMap = new Map();

export function renderPipelinesView(container, state, actions) {
  const recipes = Array.isArray(state.recipes) ? state.recipes : [];
  const selectedRecipe =
    recipes.find((r) => r.recipe_id === selectedRecipeId) || recipes[0] || null;
  if (selectedRecipe) {
    selectedRecipeId = selectedRecipe.recipe_id;
  }

  async function startPipelineStream() {
    if (!selectedRecipe) {
      return;
    }
    store.clearError();
    const activeSession = await actions.ensureSession();
    if (!store.getState().policySnapshot) {
      await actions.refreshSessionAndPolicy(activeSession.session_id);
    }
    const snap = store.getState().policySnapshot;
    if (!snap) {
      store.setError({ code: "POLICY_UNAVAILABLE", message: "No active policy snapshot available." });
      return;
    }

    if (activeStreamAbort) {
      activeStreamAbort.abort();
    }
    activeStreamAbort = new AbortController();
    liveHopsMap = new Map();
    const eventsLog = [];
    let activeRunId = null;

    store.setState({
      activeRun: {
        run_id: null,
        operation: selectedRecipe.recipe_id,
        state: "STARTED",
        mode: selectedPipelineMode === "portable" ? "PORTABLE" : "LIVE",
        completed_steps: 0,
        total_steps: Array.isArray(selectedRecipe.hops) ? selectedRecipe.hops.length : 1,
        hops: [],
        result_digest: null,
        pipeline_manifest_digest: null,
        artifact_ids: [],
      },
      activeRunEvents: eventsLog,
    });
    store.setOperation("streaming pipeline " + selectedRecipe.recipe_id, true);

    try {
      await api.streamPipeline(
        activeSession.session_id,
        selectedRecipe.recipe_id,
        selectedRecipe.recipe_digest,
        selectedPipelineMode,
        snap.digest,
        [],
        {
          onEvent(evName, frame) {
            activeRunId = frame.run_id;
            const p = frame.payload || {};
            eventsLog.push({ seq: frame.seq, event: evName, at: frame.emitted_at, payload: p });
            const cur = Object.assign({}, store.getState().activeRun, { run_id: frame.run_id });

            if (evName === "open") {
              cur.mode = p.mode || cur.mode;
              cur.total_steps = p.total_steps || cur.total_steps;
            } else if (evName === "progress") {
              cur.completed_steps = p.completed_steps;
              cur.total_steps = p.total_steps;
            } else if (evName === "hop_started") {
              liveHopsMap.set(p.position, {
                hop_id: p.hop_id,
                position: p.position,
                operation: p.operation,
                execution_status: "STARTED",
                commitment_digest: null,
                evidence: null,
              });
            } else if (evName === "hop_settled") {
              const prev = liveHopsMap.get(p.position) || { operation: "hop-" + p.position };
              liveHopsMap.set(p.position, {
                hop_id: p.hop_id,
                position: p.position,
                operation: prev.operation,
                execution_status: p.execution_status,
                commitment_digest: p.commitment_digest,
                evidence: p.evidence || null,
              });
              cur.completed_steps = Math.max(cur.completed_steps || 0, p.position);
              if (p.evidence) {
                store.setEvidence(p.evidence, {
                  title: "Hop #" + p.position + " settled (" + p.execution_status + ")",
                  human: "Typed commitment recorded for hop #" + p.position + ".",
                  harness: "commitment=" + shortDigest(p.commitment_digest),
                  proof: "hop_id=" + shortDigest(p.hop_id) + " status=" + p.execution_status,
                });
              }
            } else if (evName === "complete") {
              cur.state = p.state || "COMMITTED";
              cur.result_digest = p.result_digest || null;
              cur.artifact_ids = Array.isArray(p.artifact_ids) ? p.artifact_ids : [];
              cur.completed_steps = cur.total_steps;
              if (p.evidence) {
                store.setEvidence(p.evidence, {
                  title: "Pipeline " + selectedRecipe.recipe_id + " committed",
                  human: "All typed hops completed and committed. You can now export an offline HTML5 Passport.",
                  harness: "run_id=" + shortDigest(frame.run_id) + " | artifacts=" + cur.artifact_ids.length,
                  proof: "result_digest=" + shortDigest(p.result_digest),
                });
              }
            } else if (evName === "error") {
              cur.state = p.state || "FAILED";
              store.setError({
                code: p.code || "STREAM_ERROR",
                message: p.message || "Pipeline stream terminated with error.",
                retryable: Boolean(p.retryable),
              });
            } else if (evName === "cancelled") {
              cur.state = p.state || "FAILED";
            }

            store.setState({ activeRun: cur, activeRunEvents: eventsLog.slice() });
          },
          async onInterrupted(runId) {
            if (runId) {
              try {
                const authRun = await api.getRun(runId);
                store.setState({ activeRun: authRun.data });
                if (authRun.evidence) {
                  store.setEvidence(authRun.evidence, {
                    title: "Retrieved persisted run record (" + authRun.data.state + ")",
                    human: "Loaded persisted run status after transport interruption. Retrieved measurements display cached freshness.",
                    harness: "run_id=" + shortDigest(runId) + " | state=" + authRun.data.state,
                    proof: "result_digest=" + shortDigest(authRun.data.result_digest),
                  });
                }
              } catch (_e) {
                /* keep interrupted notice */
              }
            }
          },
        },
        activeStreamAbort.signal
      );

      if (activeRunId) {
        const finalRun = await api.getRun(activeRunId);
        store.setState({ activeRun: finalRun.data });
        store.pushHistory("Pipeline " + selectedRecipe.recipe_id + " -> " + finalRun.data.state);
      }
    } catch (err) {
      store.setError(err);
    } finally {
      activeStreamAbort = null;
      store.setOperation("idle", false);
    }
  }

  async function cancelActiveRun() {
    const run = store.getState().activeRun;
    const activeSession = store.getState().session;
    if (activeStreamAbort) {
      activeStreamAbort.abort();
    }
    if (run && run.run_id && activeSession) {
      try {
        const res = await api.cancelRun(activeSession.session_id, run.run_id);
        store.setState({
          activeRun: Object.assign({}, run, { state: res.data.state }),
        });
        store.pushHistory("Requested cancel for run " + shortDigest(run.run_id));
      } catch (err) {
        store.setError(err);
      }
    }
  }

  /* Header & Recipe Selection */
  const topCard = el("section", { className: "card", attrs: { "aria-labelledby": "pipe-heading" } }, [
    el("div", { className: "card-header" }, [
      el("div", { className: "stack-sm" }, [
        el("h1", { id: "pipe-heading", text: "Proof-Carrying Pipeline Studio" }),
        el("p", {
          className: "card-subtitle",
          text: "Executes typed recipes over authenticated POST-SSE with per-hop commitments and offline Passport export.",
        }),
      ]),
    ]),
  ]);

  if (recipes.length === 0) {
    topCard.appendChild(
      makeNotice(
        "Loading built-in recipes",
        "Waiting for GET /api/v1/pipelines/recipes from local harness.",
        "info"
      )
    );
  } else {
    const grid = el("div", { className: "grid-3" });
    for (const r of recipes) {
      const isSelected = selectedRecipe && r.recipe_id === selectedRecipe.recipe_id;
      const card = el(
        "article",
        { className: isSelected ? "card-subtle notice-info" : "card-subtle" },
        [
          el("div", { className: "row-between" }, [
            el("strong", { text: r.name }),
            makeBadge(r.portable_supported ? "Portable ready" : "Live only", r.portable_supported ? "portable" : "caution"),
          ]),
          el("p", { text: r.description }),
          el("div", { className: "field-hint", text: "Digest: " + shortDigest(r.recipe_digest) }),
          el("button", {
            type: "button",
            className: isSelected ? "btn btn-sm btn-primary" : "btn btn-sm",
            text: isSelected ? "Selected" : "Select recipe",
            attrs: { "data-recipe-id": r.recipe_id },
            on: {
              click: () => {
                selectedRecipeId = r.recipe_id;
                store.setState({});
              },
            },
          }),
        ]
      );
      grid.appendChild(card);
    }
    topCard.appendChild(grid);

    const modeSelect = el(
      "select",
      {
        id: "pipeline-mode-select",
        className: "select",
        attrs: { "aria-label": "Pipeline execution mode" },
        on: { change: (evt) => { selectedPipelineMode = evt.target.value; } },
      },
      [
        el("option", { value: "auto", text: "auto (use available native + portable)" }),
        el("option", { value: "portable", text: "portable (zero native dependencies)" }),
        el("option", { value: "live", text: "live (require attached native engines)" }),
      ]
    );
    modeSelect.value = selectedPipelineMode;

    topCard.appendChild(
      el("div", { className: "row-wrap" }, [
        el("div", { className: "field" }, [
          el("label", { htmlFor: "pipeline-mode-select", text: "Execution mode" }),
          modeSelect,
        ]),
        el("button", {
          type: "button",
          id: "btn-pipeline-start",
          className: "btn btn-primary",
          text: "Start Pipeline (POST-SSE)",
          disabled: state.operationBusy,
          on: { click: () => startPipelineStream() },
        }),
        el("button", {
          type: "button",
          id: "btn-pipeline-cancel",
          className: "btn btn-caution",
          text: "Cancel Run",
          disabled: !state.operationBusy,
          on: { click: () => cancelActiveRun() },
        }),
      ])
    );
  }
  container.appendChild(topCard);

  /* Typed Pipeline Graph (Rectangles = Execution, Diamonds = Evidence) */
  if (selectedRecipe) {
    const graphCard = el("section", { className: "card" }, [
      el("div", { className: "row-between" }, [
        el("h2", { text: "Typed Hop Commitment Graph: " + selectedRecipe.name }),
        state.activeRun
          ? makeBadge(
              state.activeRun.state + " (" + state.activeRun.completed_steps + "/" + state.activeRun.total_steps + ")",
              state.activeRun.state === "COMMITTED"
                ? "verified"
                : state.activeRun.state === "FAILED"
                  ? "error"
                  : "caution"
            )
          : makeBadge("Ready", "default"),
      ]),
      el("div", { className: "svg-frame" }, [
        buildPipelineGraphSvg(selectedRecipe.hops, liveHopsMap),
      ]),
    ]);

    if (state.activeRun) {
      const ar = state.activeRun;
      const prog = el("progress", {
        className: "studio-progress",
        value: ar.completed_steps || 0,
        attrs: { max: Math.max(1, ar.total_steps || 1), "aria-label": "Pipeline step progress" },
      });
      graphCard.appendChild(prog);

      graphCard.appendChild(
        makeKvList([
          ["Run ID", ar.run_id ? shortDigest(ar.run_id) : "starting"],
          ["Execution state", ar.state],
          ["Resolved mode", ar.mode],
          ["Result digest", shortDigest(ar.result_digest)],
          ["Manifest digest", shortDigest(ar.pipeline_manifest_digest)],
        ])
      );

      if (ar.run_id && ar.state === "COMMITTED") {
        const exportRow = el("div", { className: "row-wrap" }, [
          el("button", {
            type: "button",
            id: "btn-pipeline-refresh-run",
            className: "btn",
            text: "Inspect Persisted Run Record",
            disabled: state.operationBusy,
            on: {
              click: async () => {
                store.clearError();
                store.setOperation("loading persisted run record", true);
                try {
                  const retrieved = await api.getRun(ar.run_id);
                  store.setState({ activeRun: retrieved.data });
                  if (retrieved.evidence) {
                    store.setEvidence(retrieved.evidence, {
                      title: "Retrieved persisted run (" + retrieved.data.state + ")",
                      human: "Loaded persisted run from local state. Retrieved empirical evidence displays its persisted cached freshness.",
                      harness: "run_id=" + shortDigest(retrieved.data.run_id) + " | freshness=" + retrieved.evidence.e2.freshness,
                      proof: "manifest=" + shortDigest(retrieved.data.pipeline_manifest_digest),
                    });
                  }
                } catch (err) {
                  store.setError(err);
                } finally {
                  store.setOperation("idle", false);
                }
              },
            },
          }),
          el("button", {
            type: "button",
            id: "btn-pipeline-export-passport",
            className: "btn btn-primary",
            text: "Export Offline HTML5 Passport",
            disabled: state.operationBusy,
            on: {
              click: async () => {
                await actions.exportPassportForRun(ar.run_id, "html");
              },
            },
          }),
        ]);
        if (state.passportDescriptor && state.passportDescriptor.run_id === ar.run_id) {
          const validHref = validatePassportDownloadPath(
            state.passportDescriptor.passport_id,
            state.passportDescriptor.download_path
          );
          if (validHref) {
            exportRow.appendChild(
              el("a", {
                id: "link-pipeline-passport-download",
                className: "btn",
                href: validHref,
                download: true,
                text: "Download Passport HTML (" + state.passportDescriptor.size_bytes + " bytes)",
              })
            );
          }
        }
        graphCard.appendChild(exportRow);
      }
    }

    /* Table equivalent for hop commitments */
    const tbl = el("table", { className: "data-table", attrs: { "aria-label": "Pipeline hop commitments" } });
    tbl.appendChild(
      el("thead", {}, [
        el("tr", {}, [
          el("th", { text: "#", attrs: { scope: "col" } }),
          el("th", { text: "Operation", attrs: { scope: "col" } }),
          el("th", { text: "Typed Edge", attrs: { scope: "col" } }),
          el("th", { text: "Status", attrs: { scope: "col" } }),
          el("th", { text: "Commitment Digest", attrs: { scope: "col" } }),
        ]),
      ])
    );
    const tbody = el("tbody");
    const runHops = state.activeRun && Array.isArray(state.activeRun.hops) ? state.activeRun.hops : [];
    (selectedRecipe.hops || []).forEach((h, idx) => {
      const pos = idx + 1;
      const settled = runHops.find((rh) => rh.position === pos) || liveHopsMap.get(pos) || null;
      const statusText = settled ? settled.execution_status || settled.commitment?.execution_status || "COMMITTED" : "NOT_STARTED";
      tbody.appendChild(
        el("tr", {}, [
          el("td", { text: String(pos) }),
          el("td", {}, [el("code", { text: h.operation })]),
          el("td", { text: h.input_type + " -> " + h.output_type }),
          el("td", {}, [
            makeBadge(
              statusText,
              statusText === "COMMITTED" ? "verified" : statusText === "FAILED" ? "error" : "default"
            ),
          ]),
          el("td", {}, [el("code", { text: settled ? shortDigest(settled.commitment_digest) : "pending" })]),
        ])
      );
    });
    tbl.appendChild(tbody);
    graphCard.appendChild(el("div", { className: "table-wrap" }, [tbl]));
    container.appendChild(graphCard);
  }
}
