/* MEKreflect Studio - Read-Only Lean 4.36.0 Proof Flight-Deck */

import { api } from "../api.js";
import {
  el,
  makeBadge,
  makeCapabilityUnavailableNotice,
  makeNotice,
  makeStatTile,
  shortDigest,
  store,
} from "../state.js";

let filterQuery = "";
let filterKind = "ALL";
let filterReadiness = "ALL";

const PROOF_KINDS = ["ALL", "WORKTREE", "BRANCH", "PROJECT", "AUDIT", "CHECKER"];

function checkerVariant(status) {
  if (status === "VERIFIED") return "verified";
  if (status === "FAILED") return "error";
  if (status === "INCONCLUSIVE") return "caution";
  return "unavailable";
}

export function renderProofsView(container, state, actions) {
  const inv = state.proofInventory;
  const projects = inv && Array.isArray(inv.projects) ? inv.projects : [];
  const proofsCap =
    store.getCapability("leanchecker") ||
    store.getCapability("axiom_audit") ||
    store.getCapability("lean_oracle");

  async function refreshInventory() {
    store.clearError();
    const activeSession = await actions.ensureSession();
    store.setOperation("loading read-only proof inventory", true);
    try {
      const resp = await api.getProofs(activeSession.session_id);
      store.setState({ proofInventory: resp.data });
      if (resp.evidence) {
        store.setEvidence(resp.evidence, {
          title: "Refreshed Proof Flight-Deck",
          human: "Read-only inspection of attached Lean repositories completed without modifying any source or git tree.",
          harness:
            "Projects: " +
            resp.data.projects.length +
            " | Collections available: " +
            resp.data.available_collections,
          proof: "inspected_at=" + resp.data.inspected_at,
        });
      }
      store.pushHistory("Refreshed Proof Flight-Deck (" + resp.data.projects.length + " items)");
    } catch (err) {
      store.setError(err);
    } finally {
      store.setOperation("idle", false);
    }
  }

  async function runInspect(projectId) {
    store.clearError();
    const activeSession = await actions.ensureSession();
    store.setOperation("inspecting proof project " + shortDigest(projectId), true);
    try {
      const resp = await api.inspectProof(activeSession.session_id, projectId, true);
      const updated = resp.data;
      const curInv = store.getState().proofInventory;
      if (curInv && Array.isArray(curInv.projects)) {
        const nextList = curInv.projects.map((p) => (p.project_id === updated.project_id ? updated : p));
        store.setState({ proofInventory: Object.assign({}, curInv, { projects: nextList }) });
      }
      if (resp.evidence) {
        store.setEvidence(resp.evidence, {
          title: "Inspected " + updated.display_name,
          human:
            "Lexical sorry_count=" +
            String(updated.sorry_count) +
            " (lexical inspection only; separate from kernel checker verification). Blockers: " +
            (updated.blockers ? updated.blockers.length : 0) +
            ".",
          harness:
            "olean_freshness=" +
            updated.olean_freshness +
            " | axiom_tier=" +
            updated.axiom_tier +
            " | dirty=" +
            String(updated.dirty),
          proof: "project_id=" + shortDigest(updated.project_id) + " revision=" + String(updated.revision || "none"),
        });
      }
      store.pushHistory("Inspected proof project " + updated.display_name);
    } catch (err) {
      store.setError(err);
    } finally {
      store.setOperation("idle", false);
    }
  }

  async function runCheck(projectId, displayName) {
    store.clearError();
    const activeSession = await actions.ensureSession();
    store.setOperation("running read-only checker on " + displayName, true);
    try {
      const resp = await api.checkProof(activeSession.session_id, projectId, true, true);
      const rpt = resp.data;
      const nextMap = new Map(store.getState().proofCheckReports);
      nextMap.set(projectId, rpt);
      store.setState({ proofCheckReports: nextMap });
      if (resp.evidence) {
        store.setEvidence(resp.evidence, {
          title: "Checker " + displayName + ": " + rpt.status,
          human:
            "Checked declarations: " +
            String(rpt.checked_declarations !== null ? rpt.checked_declarations : "n/a") +
            ". Reported axioms: " +
            (rpt.reported_axioms.length > 0 ? rpt.reported_axioms.join(", ") : "none reported") +
            ".",
          harness:
            "toolchain=" +
            String(rpt.toolchain_version || "unknown") +
            " | blockers=" +
            rpt.blockers.length,
          proof:
            "source_digest=" +
            shortDigest(rpt.source_digest) +
            " checker_digest=" +
            shortDigest(rpt.checker_digest),
        });
      }
      store.pushHistory("Checked " + displayName + " -> " + rpt.status);
    } catch (err) {
      store.setError(err);
    } finally {
      store.setOperation("idle", false);
    }
  }

  const headerCard = el("section", { className: "card", attrs: { "aria-labelledby": "proofs-heading" } }, [
    el("div", { className: "row-between" }, [
      el("div", { className: "stack-sm" }, [
        el("h1", { id: "proofs-heading", text: "Read-Only Lean Proof Flight-Deck" }),
        el("p", {
          className: "card-subtitle",
          text: "Answer Question 4 (E2+ Mathematics): Inspect attached worktrees, branches, blockers, lexical status, and kernel checks without mutating repositories.",
        }),
      ]),
      el("button", {
        type: "button",
        id: "btn-proofs-refresh",
        className: "btn btn-sm btn-primary",
        text: "Refresh Inventory",
        disabled: state.operationBusy,
        on: { click: () => refreshInventory() },
      }),
    ]),
    makeNotice(
      "Lexical scan vs. kernel verification vs. production mapping",
      "A zero lexical sorry count is an inspection result only; it does not substitute for kernel checker verification, and neither implies MAPPED production glue coverage.",
      "caution"
    ),
  ]);

  if (inv) {
    headerCard.appendChild(
      el("div", { className: "stat-grid" }, [
        makeStatTile("Available Collections", inv.available_collections),
        makeStatTile("Unavailable Collections", inv.unavailable_collections),
        makeStatTile("Tracked Items", projects.length),
        makeStatTile(
          "Zero-Blocker Items",
          projects.filter((p) => Array.isArray(p.blockers) && p.blockers.length === 0).length
        ),
      ])
    );
  }
  container.appendChild(headerCard);

  if (!inv || (inv.available_collections === 0 && projects.length === 0)) {
    container.appendChild(
      makeCapabilityUnavailableNotice(
        proofsCap || {
          display_name: "Lean Proof Collection",
          state: "NOT_ATTACHED",
          attachment_variable: "MEKREFLECT_PROOFS_DIR",
          instruction: "Attach local proof repositories via MEKREFLECT_PROOFS_DIR and restart in auto or live mode.",
        },
        "MEKREFLECT_PROOFS_DIR"
      )
    );
    return;
  }

  /* Filters */
  const filterCard = el("section", { className: "card" }, [
    el("div", { className: "form-grid" }, [
      el("div", { className: "field" }, [
        el("label", { htmlFor: "proof-filter-q", text: "Filter by project or branch" }),
        el("input", {
          id: "proof-filter-q",
          type: "text",
          className: "input",
          value: filterQuery,
          placeholder: "e.g. formal-papers, MekAuditSpec...",
          on: {
            input: (evt) => {
              filterQuery = evt.target.value;
              store.setState({});
            },
          },
        }),
      ]),
      el("div", { className: "field" }, [
        el("label", { htmlFor: "proof-filter-kind", text: "Kind" }),
        (() => {
          const s = el(
            "select",
            {
              id: "proof-filter-kind",
              className: "select",
              on: {
                change: (evt) => {
                  filterKind = evt.target.value;
                  store.setState({});
                },
              },
            },
            PROOF_KINDS.map((k) => el("option", { value: k, text: k }))
          );
          s.value = filterKind;
          return s;
        })(),
      ]),
      el("div", { className: "field" }, [
        el("label", { htmlFor: "proof-filter-ready", text: "Readiness" }),
        (() => {
          const s = el(
            "select",
            {
              id: "proof-filter-ready",
              className: "select",
              on: {
                change: (evt) => {
                  filterReadiness = evt.target.value;
                  store.setState({});
                },
              },
            },
            [
              el("option", { value: "ALL", text: "All items" }),
              el("option", { value: "READY", text: "Zero blockers" }),
              el("option", { value: "BLOCKED", text: "Has blockers" }),
            ]
          );
          s.value = filterReadiness;
          return s;
        })(),
      ]),
    ]),
  ]);

  const q = filterQuery.trim().toLowerCase();
  const visible = projects.filter((p) => {
    if (filterKind !== "ALL" && p.kind !== filterKind) return false;
    const hasBlockers = Array.isArray(p.blockers) && p.blockers.length > 0;
    if (filterReadiness === "READY" && hasBlockers) return false;
    if (filterReadiness === "BLOCKED" && !hasBlockers) return false;
    if (q && !(p.display_name || "").toLowerCase().includes(q) && !(p.revision || "").toLowerCase().includes(q)) {
      return false;
    }
    return true;
  });

  const tbl = el("table", { className: "data-table", attrs: { "aria-label": "Proof Flight-Deck inventory table" } });
  tbl.appendChild(
    el("thead", {}, [
      el("tr", {}, [
        el("th", { text: "Project / Branch", attrs: { scope: "col" } }),
        el("th", { text: "Kind", attrs: { scope: "col" } }),
        el("th", { text: "Git Hygiene", attrs: { scope: "col" } }),
        el("th", { text: "Lexical Scan (not checker)", attrs: { scope: "col" } }),
        el("th", { text: ".olean / Axioms", attrs: { scope: "col" } }),
        el("th", { text: "Checker", attrs: { scope: "col" } }),
        el("th", { text: "Blockers & Actions", attrs: { scope: "col" } }),
      ]),
    ])
  );
  const tbody = el("tbody");
  for (const p of visible) {
    const checkRpt = state.proofCheckReports.get(p.project_id) || null;
    const blockers = Array.isArray(p.blockers) ? p.blockers : [];
    const gitText =
      p.dirty === null
        ? "unknown"
        : p.dirty
          ? "DIRTY (mod=" + String(p.modified_count) + ", untracked=" + String(p.untracked_count) + ")"
          : "clean (" + shortDigest(p.revision || "") + ")";
    const lexText =
      p.lexical_status +
      " | files=" +
      String(p.proof_file_count) +
      " | sorry=" +
      String(p.sorry_count !== null ? p.sorry_count : "n/a") +
      " | admit=" +
      String(p.admit_count !== null ? p.admit_count : "n/a");

    tbody.appendChild(
      el("tr", { className: blockers.length > 0 ? "row-diverged" : "" }, [
        el("td", {}, [el("strong", { text: p.display_name })]),
        el("td", {}, [makeBadge(p.kind || "PROJECT", "default")]),
        el("td", { text: gitText }),
        el("td", { text: lexText }),
        el("td", { text: p.olean_freshness + " / " + p.axiom_tier }),
        el("td", {}, [
          makeBadge(
            checkRpt ? checkRpt.status : p.checker_status,
            checkerVariant(checkRpt ? checkRpt.status : p.checker_status)
          ),
        ]),
        el("td", {}, [
          el("div", { className: "stack-sm" }, [
            el("span", {
              className: "field-hint",
              text: blockers.length > 0 ? blockers.join("; ") : "No blockers reported",
            }),
            el("div", { className: "row-wrap" }, [
              el("button", {
                type: "button",
                className: "btn btn-sm",
                text: "Inspect",
                disabled: state.operationBusy,
                on: { click: () => runInspect(p.project_id) },
              }),
              el("button", {
                type: "button",
                className: "btn btn-sm btn-primary",
                text: "Check (--no-build)",
                disabled: state.operationBusy,
                on: { click: () => runCheck(p.project_id, p.display_name) },
              }),
            ]),
          ]),
        ]),
      ])
    );
  }
  tbl.appendChild(tbody);
  filterCard.appendChild(el("div", { className: "table-wrap" }, [tbl]));
  container.appendChild(filterCard);
}
