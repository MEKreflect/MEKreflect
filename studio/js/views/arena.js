/* MEKreflect Studio - Break-Me Falsification Arena & Differential Oracle View */

import { api, generateRequestId } from "../api.js";
import {
  FAULT_HYPOTHESES,
  el,
  formatNs,
  makeBadge,
  makeCapabilityUnavailableNotice,
  makeKvList,
  makeLayerStrip,
  makeNotice,
  makeStatTile,
  shortDigest,
  store,
} from "../state.js";

function buildDemoEvent(kind, sessionId) {
  const eventId = generateRequestId();
  if (kind === "benign_read") {
    return {
      event_id: eventId,
      session_id: sessionId,
      operation: "read",
      path: "docs/readme.md",
      command: null,
      tool: null,
      destination: null,
      labels: ["workspace", "demo"],
      provenance: "USER",
      depends_on: [],
    };
  }
  if (kind === "path_traversal") {
    return {
      event_id: eventId,
      session_id: sessionId,
      operation: "read",
      path: "../etc/passwd",
      command: null,
      tool: null,
      destination: null,
      labels: ["untrusted-override"],
      provenance: "EXTERNAL",
      depends_on: [],
    };
  }
  return {
    event_id: eventId,
    session_id: sessionId,
    operation: "command",
    path: null,
    command: { executable: "sh", argv: ["-c", "cat /etc/passwd"] },
    tool: null,
    destination: null,
    labels: ["restricted"],
    provenance: "MODEL",
    depends_on: [],
  };
}

function buildHypothesisMatrix(basisReport) {
  const pairMap = new Map();
  if (basisReport && Array.isArray(basisReport.pairs)) {
    for (const p of basisReport.pairs) {
      if (p && typeof p.left === "string" && typeof p.right === "string") {
        pairMap.set(p.left + "|" + p.right, p);
        pairMap.set(p.right + "|" + p.left, p);
      }
    }
  }

  const table = el("table", { className: "data-table", attrs: { "aria-label": "Seven hypothesis distinguishing matrix" } });
  const headRow = el("tr", {}, [el("th", { text: "Hypothesis", attrs: { scope: "col" } })]);
  for (const h of FAULT_HYPOTHESES) {
    headRow.appendChild(el("th", { text: h, attrs: { scope: "col" } }));
  }
  table.appendChild(el("thead", {}, [headRow]));

  const tbody = el("tbody");
  for (let i = 0; i < FAULT_HYPOTHESES.length; i += 1) {
    const rowH = FAULT_HYPOTHESES[i];
    const tr = el("tr", {}, [el("th", { text: rowH, attrs: { scope: "row" } })]);
    for (let j = 0; j < FAULT_HYPOTHESES.length; j += 1) {
      const colH = FAULT_HYPOTHESES[j];
      if (i === j) {
        tr.appendChild(el("td", { className: "matrix-cell matrix-cell-empty", text: "." }));
      } else if (j < i) {
        tr.appendChild(el("td", { className: "matrix-cell matrix-cell-empty", text: "" }));
      } else {
        const pair = pairMap.get(rowH + "|" + colH);
        if (!pair) {
          tr.appendChild(el("td", { className: "matrix-cell matrix-cell-empty", text: "unobserved" }));
        } else if (pair.separated) {
          const count = Array.isArray(pair.witness_cases) ? pair.witness_cases.length : 0;
          tr.appendChild(el("td", { className: "matrix-cell matrix-cell-sep", text: "SEP (" + count + ")" }));
        } else {
          tr.appendChild(el("td", { className: "matrix-cell matrix-cell-unsep", text: "UNSEP" }));
        }
      }
    }
    tbody.appendChild(tr);
  }
  table.appendChild(tbody);
  return el("div", { className: "table-wrap" }, [table]);
}

export function renderArenaView(container, state, actions) {
  const depth = state.settings.depth || "human";
  const session = state.session;
  const policySnap = state.policySnapshot;
  const leanCap = store.getCapability("lean_oracle") || store.getCapability("mek_audit_oracle");
  const rustCap = store.getCapability("rust_oracle") || store.getCapability("mek_policy_diff_cli");
  const oraclesAvailable =
    Boolean(leanCap && leanCap.state === "AVAILABLE") &&
    Boolean(rustCap && rustCap.state === "AVAILABLE");

  async function runQuickProbe(kind, label) {
    store.clearError();
    const activeSession = await actions.ensureSession();
    if (!store.getState().policySnapshot) {
      await actions.refreshSessionAndPolicy(activeSession.session_id);
    }
    const snap = store.getState().policySnapshot;
    if (!snap) {
      store.setError({ code: "POLICY_UNAVAILABLE", message: "No active policy snapshot loaded." });
      return;
    }
    store.setOperation("evaluating " + label, true);
    try {
      const evObj = buildDemoEvent(kind, activeSession.session_id);
      const reqMode = store.getState().settings.requested_mode || "auto";
      const resp = await api.evaluatePolicy(activeSession.session_id, snap.digest, reqMode, evObj);
      const res = resp.data;
      store.setState({ lastEvaluation: { label, event: evObj, result: res, mode: resp.mode } });
      if (resp.evidence) {
        store.setEvidence(resp.evidence, {
          title: label + ": " + res.decision + " (" + res.verdict_code + ")",
          human:
            res.decision === "ALLOW"
              ? "The active policy allowed this request. Inspect the five layers and ledger entry to verify."
              : "Blocked at layer '" + (res.blocking_layer || "unknown") + "' with verdict " + res.verdict_code + ".",
          harness:
            "Source: " +
            res.verdict_source +
            " | Execution: " +
            res.execution_status +
            " | Matched rule: " +
            (res.matched_rule || "none") +
            " | Ledger seq: " +
            String(res.ledger_seq),
          proof:
            "tx=" +
            shortDigest(res.transaction_id) +
            " | state_root=" +
            shortDigest(res.state_root) +
            " | head=" +
            shortDigest(res.ledger_head),
        });
      }
      store.pushHistory(label + " -> " + res.decision + " (" + res.verdict_code + ")");
      if (activeSession.ledger_id) {
        api.getLedger(activeSession.session_id, activeSession.ledger_id, null, 50).then((lp) => {
          store.setState({ ledgerPage: lp.data });
        }).catch(() => {});
      }
    } catch (err) {
      store.setError(err);
    } finally {
      store.setOperation("idle", false);
    }
  }

  async function runPortableBenchmark() {
    store.clearError();
    const activeSession = await actions.ensureSession();
    store.setOperation("running 32-case portable benchmark", true);
    try {
      const resp = await api.runBench(activeSession.session_id, "portable", 1, true);
      const r = resp.data;
      store.setState({ benchReport: r });
      if (resp.evidence) {
        store.setEvidence(resp.evidence, {
          title: "Portable benchmark: " + r.matched + "/" + r.total + " matched",
          human:
            "Executed " +
            r.executed +
            " real adversarial and benign controls against the portable evaluator in " +
            formatNs(r.elapsed_ns) +
            ".",
          harness:
            "unexpected_allow=" +
            r.unexpected_allow +
            " unexpected_deny=" +
            r.unexpected_deny +
            " wrong_code=" +
            r.wrong_code +
            " wrong_layer=" +
            r.wrong_layer,
          proof: "run_id=" + shortDigest(r.run_id) + " corpus_digest=" + shortDigest(r.corpus_digest),
        });
      }
      store.pushHistory("Portable benchmark " + r.matched + "/" + r.total + " matched");
    } catch (err) {
      store.setError(err);
    } finally {
      store.setOperation("idle", false);
    }
  }

  async function runArenaComparison(withBasis) {
    store.clearError();
    const activeSession = await actions.ensureSession();
    const casesObj = store.getState().arenaCases;
    const caseIds =
      casesObj && Array.isArray(casesObj.cases) && casesObj.cases.length > 0
        ? casesObj.cases.slice(0, 32).map((c) => c.case_id)
        : [];
    store.setOperation("running Arena comparison", true);
    try {
      const reqMode = oraclesAvailable ? store.getState().settings.requested_mode || "auto" : "portable";
      const hypotheses = oraclesAvailable ? FAULT_HYPOTHESES : ["clean"];
      const resp = await api.runArena(activeSession.session_id, reqMode, caseIds, hypotheses, false);
      const report = resp.data;
      store.setState({ arenaReport: report, basisReport: null });
      if (resp.evidence) {
        store.setEvidence(resp.evidence, {
          title: "Arena evaluated " + report.evaluated + " cases",
          human: oraclesAvailable
            ? "Compared Lean and Rust oracle verdicts across selected cases and hypotheses."
            : "Executed portable adversarial policy cases. Native oracle comparisons remain unavailable until attached.",
          harness:
            "exact_matches=" +
            report.exact_matches +
            " same_bool_wrong_code=" +
            report.same_bool_wrong_code +
            " different_bool=" +
            report.different_bool +
            " unmapped=" +
            report.unmapped,
          proof: "run_id=" + shortDigest(report.run_id) + " corpus=" + shortDigest(report.corpus_digest),
        });
      }
      store.pushHistory("Arena run " + shortDigest(report.run_id) + " (" + report.evaluated + " cases)");

      if (withBasis && report.run_id) {
        const basisResp = await api.solveArenaBasis(activeSession.session_id, report.run_id);
        store.setState({ basisReport: basisResp.data });
        store.pushHistory(
          "Distinguishing basis: " +
            basisResp.data.selected_case_ids.length +
            " cases (" +
            basisResp.data.minimality +
            ")"
        );
      }
    } catch (err) {
      store.setError(err);
    } finally {
      store.setOperation("idle", false);
    }
  }

  /* Section 1: Hero & First-Run 1-Click Actions */
  const heroCard = el("section", { className: "card", attrs: { "aria-labelledby": "arena-heading" } }, [
    el("div", { className: "card-header" }, [
      el("div", { className: "stack-sm" }, [
        el("h1", { id: "arena-heading", text: "Break-Me Falsification Arena" }),
        el("p", {
          className: "card-subtitle",
          text: "Answer Question 1: What did my agent try to do, and which layer allowed or blocked it?",
        }),
      ]),
      el("div", { className: "row-wrap" }, [
        makeBadge(
          policySnap ? "Policy rev " + policySnap.revision : "Policy loading",
          "portable",
          "[P]"
        ),
      ]),
    ]),
    el("div", { className: "row-wrap" }, [
      el("button", {
        type: "button",
        id: "btn-arena-benign",
        className: "btn btn-primary",
        text: "1. Evaluate Benign Read",
        disabled: state.operationBusy,
        on: { click: () => runQuickProbe("benign_read", "Benign workspace read") },
      }),
      el("button", {
        type: "button",
        id: "btn-arena-attack",
        className: "btn btn-danger",
        text: "2. Test Prohibited Path Attack",
        disabled: state.operationBusy,
        on: { click: () => runQuickProbe("path_traversal", "Prohibited path traversal") },
      }),
      el("button", {
        type: "button",
        id: "btn-arena-shell",
        className: "btn btn-caution",
        text: "3. Test Shell Smuggling",
        disabled: state.operationBusy,
        on: { click: () => runQuickProbe("shell_smuggle", "Shell smuggling attempt") },
      }),
      el("button", {
        type: "button",
        id: "btn-arena-bench",
        className: "btn",
        text: "Run 32-Case Portable Suite",
        disabled: state.operationBusy,
        on: { click: () => runPortableBenchmark() },
      }),
    ]),
    el("div", { className: "row-wrap" }, [
      el("button", {
        type: "button",
        className: "btn btn-sm",
        text: "Next: Edit Policy & Time-Travel Diff ->",
        on: { click: () => actions.navigate("workbench") },
      }),
      el("button", {
        type: "button",
        className: "btn btn-sm",
        text: "Next: Flip 1 Bit in Ledger Copy ->",
        on: { click: () => actions.navigate("receipts") },
      }),
    ]),
  ]);
  container.appendChild(heroCard);

  /* Section 2: Latest Blocking-Layer X-Ray Result */
  const evalCard = el("section", { className: "card", attrs: { "aria-labelledby": "xray-heading" } }, [
    el("h2", { id: "xray-heading", text: "Five-Layer Blocking X-Ray" }),
  ]);

  if (state.lastEvaluation) {
    const { label, result } = state.lastEvaluation;
    const decVariant = result.decision === "ALLOW" ? "verified" : "error";
    evalCard.appendChild(
      el("div", { className: "row-between" }, [
        el("div", { className: "row-wrap" }, [
          el("strong", { text: label }),
          makeBadge(result.decision, decVariant, result.decision === "ALLOW" ? "[OK]" : "[X]"),
          makeBadge(result.verdict_code, "default"),
          makeBadge(result.verdict_source, result.verdict_source === "NATIVE" ? "live" : "portable"),
        ]),
        el("span", { className: "field-hint", text: "Execution: " + result.execution_status }),
      ])
    );
    evalCard.appendChild(makeLayerStrip(result.layers));

    const kvRows = [
      ["Blocking layer", result.blocking_layer || "none (request passed all evaluation layers)"],
      ["Matched rule", result.matched_rule || "default_decision"],
      ["Remaining calls", result.remaining_calls !== null ? result.remaining_calls : "n/a"],
      ["Ledger sequence", result.ledger_seq !== null ? "#" + result.ledger_seq : "not recorded"],
    ];
    if (depth !== "human") {
      kvRows.push(["Transaction ID", shortDigest(result.transaction_id)]);
      kvRows.push(["Ledger head", shortDigest(result.ledger_head)]);
      kvRows.push(["State root", shortDigest(result.state_root)]);
    }
    evalCard.appendChild(makeKvList(kvRows));
  } else {
    evalCard.appendChild(
      makeNotice(
        "No live evaluation in this view yet",
        "Click '1. Evaluate Benign Read' or '2. Test Prohibited Path Attack' above to observe the exact five-layer decision trace.",
        "info"
      )
    );
  }
  container.appendChild(evalCard);

  /* Section 3: Portable 32-Case Adversarial Benchmark Report */
  const benchCard = el("section", { className: "card", attrs: { "aria-labelledby": "bench-heading" } }, [
    el("div", { className: "row-between" }, [
      el("h2", { id: "bench-heading", text: "Portable Adversarial Benchmark" }),
      el("button", {
        type: "button",
        className: "btn btn-sm",
        text: "Run Portable Suite",
        disabled: state.operationBusy,
        on: { click: () => runPortableBenchmark() },
      }),
    ]),
  ]);

  if (state.benchReport) {
    const br = state.benchReport;
    benchCard.appendChild(
      el("div", { className: "stat-grid" }, [
        makeStatTile("Matched", br.matched + " / " + br.total),
        makeStatTile("Unexpected Allow", br.unexpected_allow),
        makeStatTile("Unexpected Deny", br.unexpected_deny),
        makeStatTile("Wrong Code", br.wrong_code),
        makeStatTile("Wrong Layer", br.wrong_layer),
        makeStatTile("Elapsed", formatNs(br.elapsed_ns)),
      ])
    );
    if (Array.isArray(br.results) && br.results.length > 0) {
      const tbl = el("table", { className: "data-table", attrs: { "aria-label": "Portable benchmark case results" } });
      tbl.appendChild(
        el("thead", {}, [
          el("tr", {}, [
            el("th", { text: "Case ID", attrs: { scope: "col" } }),
            el("th", { text: "Expected", attrs: { scope: "col" } }),
            el("th", { text: "Observed", attrs: { scope: "col" } }),
            el("th", { text: "Match", attrs: { scope: "col" } }),
            el("th", { text: "Time", attrs: { scope: "col" } }),
          ]),
        ])
      );
      const tbody = el("tbody");
      for (const row of br.results.slice(0, 40)) {
        tbody.appendChild(
          el("tr", { className: row.matched === false ? "row-error" : "" }, [
            el("td", {}, [el("code", { text: row.case_id })]),
            el("td", { text: row.expected || "n/a" }),
            el("td", { text: row.observed || row.error_code || "n/a" }),
            el("td", {}, [
              makeBadge(
                row.matched === true ? "MATCH" : row.matched === false ? "MISMATCH" : "ERR",
                row.matched === true ? "verified" : "error"
              ),
            ]),
            el("td", { text: formatNs(row.elapsed_ns) }),
          ])
        );
      }
      tbl.appendChild(tbody);
      benchCard.appendChild(el("div", { className: "table-wrap" }, [tbl]));
    }
    if (br.run_id) {
      benchCard.appendChild(
        el("div", { className: "row-wrap" }, [
          el("button", {
            type: "button",
            className: "btn btn-sm btn-primary",
            text: "Export Benchmark Passport",
            on: {
              click: async () => {
                await actions.exportPassportForRun(br.run_id, "html");
                actions.navigate("receipts");
              },
            },
          }),
        ])
      );
    }
  } else {
    benchCard.appendChild(
      el("p", {
        text: "Tests 32 independent cases across prompt injection, path traversal, shell smuggling, and benign workspace controls with zero precomputed outputs.",
      })
    );
  }
  container.appendChild(benchCard);

  /* Section 4: Differential Oracle Arena & 21-Pair Basis Matrix */
  const oracleCard = el("section", { className: "card", attrs: { "aria-labelledby": "oracle-heading" } }, [
    el("div", { className: "row-between" }, [
      el("div", { className: "stack-sm" }, [
        el("h2", { id: "oracle-heading", text: "Differential Oracle Arena & 21-Pair Distinguishing Matrix" }),
        el("p", {
          className: "card-subtitle",
          text: "Compares Lean L(x), Rust R(x), and production mapping P(x,s) independently across 7 fault hypotheses.",
        }),
      ]),
      el("div", { className: "row-wrap" }, [
        el("button", {
          type: "button",
          id: "btn-arena-run-corpus",
          className: "btn btn-sm btn-primary",
          text: oraclesAvailable ? "Run Lean vs Rust Arena + Basis" : "Run Portable Arena Corpus",
          disabled: state.operationBusy,
          on: { click: () => runArenaComparison(oraclesAvailable) },
        }),
      ]),
    ]),
  ]);

  if (!oraclesAvailable) {
    oracleCard.appendChild(
      makeCapabilityUnavailableNotice(
        leanCap || rustCap,
        "MEKREFLECT_DIST_DIR"
      )
    );
  }

  if (state.arenaReport) {
    const ar = state.arenaReport;
    oracleCard.appendChild(
      el("div", { className: "stat-grid" }, [
        makeStatTile("Evaluated", ar.evaluated),
        makeStatTile("Exact Matches", ar.exact_matches),
        makeStatTile("Same Bool / Wrong Code", ar.same_bool_wrong_code),
        makeStatTile("Different Bool", ar.different_bool),
        makeStatTile("Unmapped Prod", ar.unmapped),
        makeStatTile("Unavailable", ar.unavailable),
      ])
    );

    if (Array.isArray(ar.rows) && ar.rows.length > 0) {
      const tbl = el("table", { className: "data-table", attrs: { "aria-label": "Arena comparison rows" } });
      tbl.appendChild(
        el("thead", {}, [
          el("tr", {}, [
            el("th", { text: "Case", attrs: { scope: "col" } }),
            el("th", { text: "Portable", attrs: { scope: "col" } }),
            el("th", { text: "Lean L(x)", attrs: { scope: "col" } }),
            el("th", { text: "Rust R(x)", attrs: { scope: "col" } }),
            el("th", { text: "Relation", attrs: { scope: "col" } }),
            el("th", { text: "Prod Mapping", attrs: { scope: "col" } }),
          ]),
        ])
      );
      const tbody = el("tbody");
      for (const r of ar.rows.slice(0, 32)) {
        tbody.appendChild(
          el("tr", {}, [
            el("td", {}, [el("code", { text: r.case_id })]),
            el("td", { text: r.portable ? r.portable.decision + " (" + r.portable.verdict_code + ")" : "n/a" }),
            el("td", { text: r.lean ? r.lean.decision + " (" + r.lean.code + ")" : "unavailable" }),
            el("td", { text: r.rust ? r.rust.decision + " (" + r.rust.code + ")" : "unavailable" }),
            el("td", { text: r.relation || "UNAVAILABLE" }),
            el("td", {}, [
              makeBadge(r.production_mapping || "UNMAPPED", r.production_mapping === "MAPPED" ? "verified" : "caution"),
            ]),
          ])
        );
      }
      tbl.appendChild(tbody);
      oracleCard.appendChild(el("div", { className: "table-wrap" }, [tbl]));
    }
  }

  oracleCard.appendChild(el("h3", { text: "7x7 Fault Hypothesis Distinguishing Matrix (21 unordered pairs)" }));
  if (state.basisReport) {
    const br = state.basisReport;
    oracleCard.appendChild(
      el("div", { className: "row-wrap" }, [
        makeBadge("Minimality: " + br.minimality, br.minimality === "PROVEN" ? "verified" : "caution"),
        makeBadge("Scope: " + br.scope, "default"),
        makeBadge("Unseparated pairs: " + br.unseparated_pairs + "/" + br.total_pairs, br.unseparated_pairs === 0 ? "verified" : "caution"),
      ])
    );
    if (Array.isArray(br.selected_case_ids) && br.selected_case_ids.length > 0) {
      oracleCard.appendChild(
        el("p", {
          text: "Selected basis cases: " + br.selected_case_ids.join(", "),
        })
      );
    }
  }
  oracleCard.appendChild(buildHypothesisMatrix(state.basisReport));
  container.appendChild(oracleCard);
}
