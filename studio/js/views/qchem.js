/* MEKreflect Studio - Quantum Chemistry Explorer & Native Scientific Experiment Panel
 * Zero decorative curves or invented numbers. Shows honest NOT_INSTALLED when engines are absent.
 */

import { api } from "../api.js";
import {
  el,
  formatNs,
  makeBadge,
  makeCapabilityUnavailableNotice,
  makeKvList,
  makeNotice,
  shortDigest,
  store,
} from "../state.js";
import { buildDissociationSvg } from "../svg_charts.js";

let qchemOp = "h2";
let qchemValue = "0.74";
let sweepMolecule = "h2";
let sweepStart = "0.40";
let sweepStop = "2.40";
let sweepPoints = 12;
let edgeSeqLen = 64;
let keccakHex = "6d656b7265666c656374";
let sweepAbort = null;

export function renderQchemView(container, state, actions) {
  const qchemCap = store.getCapability("mek_qchem") || store.getCapability("qchem");
  const edgeCap = store.getCapability("mek_edgessm") || store.getCapability("edgessm");
  const pqcCap = store.getCapability("mek_pqc") || store.getCapability("pqc");
  const fheCap = store.getCapability("fhe") || store.getCapability("mek_fhe");
  const fheSsmCap = store.getCapability("fhe_ssm") || fheCap;
  const diagCap = store.getCapability("diagnostics");
  const piercerCap = store.getCapability("piercer") || store.getCapability("mek_piercer");

  const qchemAvail = Boolean(qchemCap && qchemCap.state === "AVAILABLE");
  const edgeAvail = Boolean(edgeCap && edgeCap.state === "AVAILABLE");
  const pqcAvail = Boolean(pqcCap && pqcCap.state === "AVAILABLE");

  async function runSingleQchem() {
    store.clearError();
    const activeSession = await actions.ensureSession();
    store.setOperation("running mek-qchem " + qchemOp, true);
    try {
      const resp = await api.evalQchem(activeSession.session_id, qchemOp, qchemValue);
      store.setState({ qchemResult: resp.data });
      if (resp.evidence) {
        store.setEvidence(resp.evidence, {
          title: "Quantum chemistry calculation complete (" + resp.data.operation + ")",
          human: "Calculated " + resp.data.quantities.length + " live quantities in " + formatNs(resp.data.elapsed_ns) + ".",
          harness: "Input: " + resp.data.input + " | Engine digest: " + shortDigest(resp.data.engine_digest),
          proof: "run_id=" + shortDigest(resp.data.run_id),
        });
      }
      store.pushHistory("mek-qchem " + resp.data.operation + " (" + resp.data.input + ")");
    } catch (err) {
      store.setError(err);
    } finally {
      store.setOperation("idle", false);
    }
  }

  async function runDissociationSweep() {
    store.clearError();
    const activeSession = await actions.ensureSession();
    if (sweepAbort) {
      sweepAbort.abort();
    }
    sweepAbort = new AbortController();
    const pts = [];
    store.setState({
      qchemSweepPoints: [],
      qchemSweepMeta: { molecule: sweepMolecule, state: "RUNNING", completed: 0, total: sweepPoints },
    });
    store.setOperation("streaming " + sweepMolecule.toUpperCase() + " dissociation curve", true);
    try {
      await api.streamQchemSweep(
        activeSession.session_id,
        sweepMolecule,
        sweepStart,
        sweepStop,
        sweepPoints,
        {
          onEvent(evName, frame) {
            const p = frame.payload || {};
            if (evName === "point") {
              pts.push(p);
              store.setState({
                qchemSweepPoints: pts.slice(),
                qchemSweepMeta: {
                  molecule: sweepMolecule,
                  state: "RUNNING",
                  completed: pts.length,
                  total: sweepPoints,
                  engineDigest: p.engine_digest,
                },
              });
            } else if (evName === "complete") {
              store.setState({
                qchemSweepMeta: {
                  molecule: sweepMolecule,
                  state: "COMMITTED",
                  completed: pts.length,
                  total: sweepPoints,
                  runId: frame.run_id,
                },
              });
              if (p.evidence) {
                store.setEvidence(p.evidence, {
                  title: sweepMolecule.toUpperCase() + " dissociation sweep complete",
                  human: "Plotted " + pts.length + " live bond-length points returned by native mek-qchem.",
                  harness: "run_id=" + shortDigest(frame.run_id),
                  proof: "result_digest=" + shortDigest(p.result_digest),
                });
              }
            }
          },
        },
        sweepAbort.signal
      );
      store.pushHistory("Streamed " + pts.length + " " + sweepMolecule.toUpperCase() + " curve points");
    } catch (err) {
      store.setError(err);
    } finally {
      sweepAbort = null;
      store.setOperation("idle", false);
    }
  }

  async function runEdge(op) {
    store.clearError();
    const activeSession = await actions.ensureSession();
    store.setOperation("running mek-edgessm " + op, true);
    try {
      const resp = await api.runEdgeSsm(
        activeSession.session_id,
        op,
        op === "compare" ? "edgessm" : null,
        op === "compare" ? "q8" : null,
        op === "compare" ? edgeSeqLen : null
      );
      store.setState({ edgeResult: resp.data });
      if (resp.evidence) {
        store.setEvidence(resp.evidence, {
          title: "EdgeSSM " + op + " complete",
          human: "Measured on host architecture " + resp.data.host_arch + ".",
          harness: "nan_guard_rc=" + String(resp.data.nan_guard_rc) + " engine=" + shortDigest(resp.data.engine_digest),
          proof: "run_id=" + shortDigest(resp.data.run_id),
        });
      }
      store.pushHistory("EdgeSSM " + op);
    } catch (err) {
      store.setError(err);
    } finally {
      store.setOperation("idle", false);
    }
  }

  async function runDudect() {
    store.clearError();
    const activeSession = await actions.ensureSession();
    store.setOperation("running mek-pqc dudect --quick", true);
    try {
      const resp = await api.runPqcDudect(activeSession.session_id);
      store.setState({ timingReport: resp.data });
      if (resp.evidence) {
        store.setEvidence(resp.evidence, {
          title: "Timing analysis: " + resp.data.conclusion,
          human: "Procedure: " + resp.data.procedure + ". Never interpreted as universal constant-time proof.",
          harness: "Freshness: " + resp.data.freshness + " | Stopping rule: " + (resp.data.stopping_rule || "none"),
          proof: "engine=" + shortDigest(resp.data.engine_digest) + " run=" + shortDigest(resp.data.run_id),
        });
      }
      store.pushHistory("PQC dudect -> " + resp.data.conclusion);
    } catch (err) {
      store.setError(err);
    } finally {
      store.setOperation("idle", false);
    }
  }

  async function runNativeOp(op) {
    store.clearError();
    const activeSession = await actions.ensureSession();
    store.setOperation("running native check " + op, true);
    try {
      const resp = await api.runNativeCheck(
        activeSession.session_id,
        op,
        op === "keccak256_eth_hex" ? keccakHex : null
      );
      store.setState({ nativeCheckResult: resp.data });
      if (resp.evidence) {
        store.setEvidence(resp.evidence, {
          title: "Native check " + op + ": " + resp.data.status,
          human: "Executed local native check and recorded its engine digest.",
          harness: "output_hex=" + (resp.data.output_hex ? shortDigest(resp.data.output_hex) : "none"),
          proof: "engine=" + shortDigest(resp.data.engine_digest) + " run=" + shortDigest(resp.data.run_id),
        });
      }
      store.pushHistory("Native check " + op + " -> " + resp.data.status);
    } catch (err) {
      store.setError(err);
    } finally {
      store.setOperation("idle", false);
    }
  }

  /* Section 1: Quantum Chemistry Curve Explorer */
  const qchemCard = el("section", { className: "card", attrs: { "aria-labelledby": "qchem-heading" } }, [
    el("div", { className: "card-header" }, [
      el("div", { className: "stack-sm" }, [
        el("h1", { id: "qchem-heading", text: "Quantum Chemistry & Native Scientific Lab" }),
        el("p", {
          className: "card-subtitle",
          text: "Live H2 / LiH dissociation curves, Hubbard U, Buckingham-Pi, EdgeSSM, and calibrated PQC timing.",
        }),
      ]),
      makeBadge(
        "mek-qchem " + (qchemCap && qchemCap.state ? qchemCap.state : "NOT_INSTALLED"),
        qchemAvail ? "live" : "unavailable"
      ),
    ]),
  ]);

  if (!qchemAvail) {
    qchemCard.appendChild(makeCapabilityUnavailableNotice(qchemCap, "MEKREFLECT_DIST_DIR"));
    qchemCard.appendChild(
      makeNotice(
        "No fabricated scientific curves",
        "In Portable Open Mode, MEKreflect never renders decorative energy curves or synthetic benchmark numbers. Attach native binaries via MEKREFLECT_DIST_DIR to compute live H2 and LiH potential energy surfaces.",
        "info"
      )
    );
  } else {
    const sweepForm = el("div", { className: "form-grid" }, [
      el("div", { className: "field" }, [
        el("label", { htmlFor: "qchem-sweep-mol", text: "Molecule" }),
        (() => {
          const s = el(
            "select",
            {
              id: "qchem-sweep-mol",
              className: "select",
              on: { change: (evt) => { sweepMolecule = evt.target.value; } },
            },
            [
              el("option", { value: "h2", text: "H2 (molecular hydrogen)" }),
              el("option", { value: "lih", text: "LiH (lithium hydride)" }),
            ]
          );
          s.value = sweepMolecule;
          return s;
        })(),
      ]),
      el("div", { className: "field" }, [
        el("label", { htmlFor: "qchem-sweep-start", text: "Start R (Angstrom)" }),
        el("input", {
          id: "qchem-sweep-start",
          type: "text",
          className: "input",
          value: sweepStart,
          on: { input: (evt) => { sweepStart = evt.target.value; } },
        }),
      ]),
      el("div", { className: "field" }, [
        el("label", { htmlFor: "qchem-sweep-stop", text: "Stop R (Angstrom)" }),
        el("input", {
          id: "qchem-sweep-stop",
          type: "text",
          className: "input",
          value: sweepStop,
          on: { input: (evt) => { sweepStop = evt.target.value; } },
        }),
      ]),
      el("div", { className: "field" }, [
        el("label", { htmlFor: "qchem-sweep-points", text: "Points (2..128)" }),
        el("input", {
          id: "qchem-sweep-points",
          type: "number",
          className: "input",
          value: sweepPoints,
          attrs: { min: 2, max: 128 },
          on: {
            change: (evt) => {
              const v = Number.parseInt(evt.target.value, 10);
              if (Number.isSafeInteger(v) && v >= 2 && v <= 128) {
                sweepPoints = v;
              }
            },
          },
        }),
      ]),
    ]);
    qchemCard.appendChild(sweepForm);
    qchemCard.appendChild(
      el("div", { className: "row-wrap" }, [
        el("button", {
          type: "button",
          id: "btn-qchem-sweep",
          className: "btn btn-primary",
          text: "Stream Live Dissociation Curve",
          disabled: state.operationBusy,
          on: { click: () => runDissociationSweep() },
        }),
        el("button", {
          type: "button",
          id: "btn-qchem-single",
          className: "btn",
          text: "Single Point (" + qchemOp + " = " + qchemValue + ")",
          disabled: state.operationBusy,
          on: { click: () => runSingleQchem() },
        }),
        el("button", {
          type: "button",
          className: "btn btn-sm",
          text: "Hubbard U=4.0",
          disabled: state.operationBusy,
          on: {
            click: () => {
              qchemOp = "hubbard";
              qchemValue = "4.0";
              runSingleQchem();
            },
          },
        }),
        el("button", {
          type: "button",
          className: "btn btn-sm",
          text: "Buckingham-Pi",
          disabled: state.operationBusy,
          on: {
            click: () => {
              qchemOp = "buckingham_pi";
              qchemValue = "F=m*a";
              runSingleQchem();
            },
          },
        }),
      ])
    );
  }

  if (Array.isArray(state.qchemSweepPoints) && state.qchemSweepPoints.length > 0) {
    const mol = state.qchemSweepMeta ? state.qchemSweepMeta.molecule : sweepMolecule;
    qchemCard.appendChild(
      el("div", { className: "svg-frame" }, [
        buildDissociationSvg(mol, state.qchemSweepPoints),
      ])
    );

    const tbl = el("table", { className: "data-table", attrs: { "aria-label": "Dissociation sweep data table" } });
    tbl.appendChild(
      el("thead", {}, [
        el("tr", {}, [
          el("th", { text: "Index", attrs: { scope: "col" } }),
          el("th", { text: "Coordinate R", attrs: { scope: "col" } }),
          el("th", { text: "Measured Quantities", attrs: { scope: "col" } }),
          el("th", { text: "Elapsed", attrs: { scope: "col" } }),
        ]),
      ])
    );
    const tbody = el("tbody");
    for (const pt of state.qchemSweepPoints) {
      const qStr = (pt.quantities || [])
        .map((q) => q.name + "=" + q.value + (q.unit ? " " + q.unit : ""))
        .join(", ");
      tbody.appendChild(
        el("tr", {}, [
          el("td", { text: String(pt.index) }),
          el("td", {}, [el("code", { text: String(pt.coordinate) })]),
          el("td", { text: qStr }),
          el("td", { text: formatNs(pt.elapsed_ns) }),
        ])
      );
    }
    tbl.appendChild(tbody);
    qchemCard.appendChild(el("div", { className: "table-wrap" }, [tbl]));
  }

  if (state.qchemResult) {
    const qr = state.qchemResult;
    qchemCard.appendChild(
      makeKvList([
        ["Operation", qr.operation],
        ["Input", qr.input],
        ["Quantities", (qr.quantities || []).map((q) => q.name + "=" + q.value + " " + q.unit).join("; ")],
        ["Engine digest", shortDigest(qr.engine_digest)],
        ["Elapsed", formatNs(qr.elapsed_ns)],
      ])
    );
  }
  container.appendChild(qchemCard);

  /* Section 2: EdgeSSM, PQC Calibrated Timing & Native Checks */
  const nativeGrid = el("div", { className: "grid-2" });

  const edgeCard = el("section", { className: "card" }, [
    el("div", { className: "row-between" }, [
      el("h2", { text: "EdgeSSM Inference & NaN Guard" }),
      makeBadge(edgeAvail ? "AVAILABLE" : "NOT_INSTALLED", edgeAvail ? "live" : "unavailable"),
    ]),
  ]);
  if (!edgeAvail) {
    edgeCard.appendChild(makeCapabilityUnavailableNotice(edgeCap, "MEKREFLECT_DIST_DIR"));
  } else {
    edgeCard.appendChild(
      el("div", { className: "row-wrap" }, [
        el("button", {
          type: "button",
          className: "btn btn-sm btn-primary",
          text: "Verify EdgeSSM",
          disabled: state.operationBusy,
          on: { click: () => runEdge("verify") },
        }),
        el("button", {
          type: "button",
          className: "btn btn-sm",
          text: "Compare q8 (seq=" + edgeSeqLen + ")",
          disabled: state.operationBusy,
          on: { click: () => runEdge("compare") },
        }),
        el("button", {
          type: "button",
          className: "btn btn-sm btn-caution",
          text: "Test NaN Guard",
          disabled: state.operationBusy,
          on: { click: () => runEdge("inject_nan") },
        }),
      ])
    );
  }
  if (state.edgeResult) {
    const er = state.edgeResult;
    edgeCard.appendChild(
      makeKvList([
        ["Operation", er.operation],
        ["Host arch", er.host_arch],
        ["NaN guard rc", er.nan_guard_rc !== null ? String(er.nan_guard_rc) : "n/a"],
        ["Quantities", (er.quantities || []).map((q) => q.name + "=" + q.value + " " + q.unit).join("; ")],
        ["Engine digest", shortDigest(er.engine_digest)],
      ])
    );
  }
  nativeGrid.appendChild(edgeCard);

  const timingCard = el("section", { className: "card" }, [
    el("div", { className: "row-between" }, [
      el("h2", { text: "PQC Timing Scope (dudect --quick)" }),
      makeBadge(pqcAvail ? "AVAILABLE" : "NOT_INSTALLED", pqcAvail ? "live" : "unavailable"),
    ]),
  ]);
  if (!pqcAvail) {
    timingCard.appendChild(makeCapabilityUnavailableNotice(pqcCap, "MEKREFLECT_DIST_DIR"));
  } else {
    timingCard.appendChild(
      el("div", { className: "row-wrap" }, [
        el("button", {
          type: "button",
          className: "btn btn-sm btn-primary",
          text: "Run dudect --quick",
          disabled: state.operationBusy,
          on: { click: () => runDudect() },
        }),
        el("button", {
          type: "button",
          className: "btn btn-sm",
          text: "PQC Selftest",
          disabled: state.operationBusy,
          on: { click: () => runNativeOp("pqc_selftest") },
        }),
      ])
    );
  }
  if (state.timingReport) {
    const tr = state.timingReport;
    timingCard.appendChild(
      makeKvList([
        ["Conclusion", tr.conclusion],
        ["Procedure", tr.procedure],
        ["Freshness", tr.freshness],
        ["Limitations", (tr.limitations || []).join(" | ") || "none listed"],
        ["Engine digest", shortDigest(tr.engine_digest)],
      ])
    );
  }
  nativeGrid.appendChild(timingCard);
  container.appendChild(nativeGrid);

  /* Section 3: Additional Native Checks (Diagnostics, FHE, Keccak256, Audit Pack) */
  const checksCard = el("section", { className: "card" }, [
    el("h2", { text: "Native Crypto, FHE & Diagnostics Checks" }),
    el("div", { className: "row-wrap" }, [
      el("button", {
        type: "button",
        className: "btn btn-sm",
        text: "Diagnostics Selftest (" + (diagCap ? diagCap.state : "NOT_INSTALLED") + ")",
        disabled: state.operationBusy || !(diagCap && diagCap.state === "AVAILABLE"),
        on: { click: () => runNativeOp("diagnostics_selftest") },
      }),
      el("button", {
        type: "button",
        className: "btn btn-sm",
        text: "FHE Check (" + (fheCap ? fheCap.state : "NOT_INSTALLED") + ")",
        disabled: state.operationBusy || !(fheCap && fheCap.state === "AVAILABLE"),
        on: { click: () => runNativeOp("fhe_check") },
      }),
      el("button", {
        type: "button",
        className: "btn btn-sm",
        text: "FHE SSM N=8192 (" + (fheSsmCap ? fheSsmCap.state : "NOT_INSTALLED") + ")",
        disabled: state.operationBusy || !(fheSsmCap && fheSsmCap.state === "AVAILABLE"),
        on: { click: () => runNativeOp("fhe_ssm_n8192") },
      }),
      el("button", {
        type: "button",
        className: "btn btn-sm",
        text: "Keccak256 Hex (" + (piercerCap ? piercerCap.state : "NOT_INSTALLED") + ")",
        disabled: state.operationBusy || !(piercerCap && piercerCap.state === "AVAILABLE"),
        on: { click: () => runNativeOp("keccak256_eth_hex") },
      }),
    ]),
  ]);
  if (state.nativeCheckResult) {
    const nc = state.nativeCheckResult;
    checksCard.appendChild(
      makeKvList([
        ["Operation", nc.operation],
        ["Status", nc.status],
        ["Output hex", nc.output_hex || "none"],
        ["Quantities", (nc.quantities || []).map((q) => q.name + "=" + q.value + " " + q.unit).join("; ") || "none"],
        ["Engine digest", shortDigest(nc.engine_digest)],
      ])
    );
  }
  container.appendChild(checksCard);
}
