/* MEKreflect Studio - Application Bootstrap, Shell Controller & Five-Axis Evidence Rail */

import { api } from "./api.js";
import { createCommandPalette } from "./palette.js";
import {
  VALID_DEPTHS,
  VALID_THEMES,
  VALID_VIEWS,
  clearNode,
  el,
  makeBadge,
  makeNotice,
  shortDigest,
  store,
} from "./state.js";

import { renderArenaView } from "./views/arena.js";
import { renderWorkbenchView } from "./views/workbench.js";
import { renderPipelinesView } from "./views/pipelines.js";
import { renderQchemView } from "./views/qchem.js";
import { renderProofsView } from "./views/proofs.js";
import { renderReceiptsView } from "./views/receipts.js";
import { renderSettingsView } from "./views/settings.js";

const VIEW_RENDERERS = new Map([
  ["arena", renderArenaView],
  ["workbench", renderWorkbenchView],
  ["pipelines", renderPipelinesView],
  ["qchem", renderQchemView],
  ["proofs", renderProofsView],
  ["receipts", renderReceiptsView],
  ["settings", renderSettingsView],
]);

const VIEW_SHORTCUTS = new Map([
  ["1", "arena"],
  ["2", "workbench"],
  ["3", "pipelines"],
  ["4", "qchem"],
  ["5", "proofs"],
  ["6", "receipts"],
  ["7", "settings"],
]);

const DEPTH_LABELS = new Map([
  ["human", "Human"],
  ["harness", "Harness"],
  ["proof", "Proof"],
]);

const AXIS_CARD_CLASS_MAP = new Map([
  ["verified", "evidence-axis-card axis-verified"],
  ["portable", "evidence-axis-card axis-portable"],
  ["caution", "evidence-axis-card axis-caution"],
  ["error", "evidence-axis-card axis-error"],
  ["unavailable", "evidence-axis-card axis-unavailable"],
  ["e3", "evidence-axis-card axis-e3"],
]);

function isQchemAvailable(capabilities) {
  const caps = Array.isArray(capabilities) ? capabilities : [];
  return caps.some((c) => c && (c.id === "qchem" || c.id === "mek_qchem") && c.state === "AVAILABLE");
}

function axisVariantFromStatus(status, fallback = "unavailable") {
  if (status === "VERIFIED") {
    return "verified";
  }
  if (status === "FAILED") {
    return "error";
  }
  if (status === "INCONCLUSIVE" || status === "RUNNING") {
    return "caution";
  }
  return fallback;
}

function renderEvidenceRail(state) {
  const depthTag = document.getElementById("evidence-depth-tag");
  const explRoot = document.getElementById("evidence-explanation");
  const axesRoot = document.getElementById("evidence-axes-root");
  if (!explRoot || !axesRoot) {
    return;
  }

  const depth = VALID_DEPTHS.has(state.settings.depth) ? state.settings.depth : "human";
  if (depthTag) {
    depthTag.textContent = "Depth: " + (DEPTH_LABELS.get(depth) || "Human");
  }

  clearNode(explRoot);
  const expl = state.explanation || {};
  explRoot.appendChild(el("h3", { text: expl.title || "Current investigation" }));
  const explBody =
    depth === "proof"
      ? expl.proof || expl.harness || expl.human || ""
      : depth === "harness"
        ? expl.harness || expl.human || ""
        : expl.human || "";
  explRoot.appendChild(el("p", { text: explBody }));

  clearNode(axesRoot);
  const ev = state.evidence;

  /* E0 Integrity */
  const e0Variant =
    ev.e0.status === "FAILED"
      ? "error"
      : ev.e0.status === "VERIFIED"
        ? "verified"
        : ev.e0.status === "INCONCLUSIVE" || ev.e0.status === "RUNNING"
          ? "caution"
          : "unavailable";
  const e0BadgeText =
    ev.e0.status === "FAILED"
      ? "Verification failed"
      : ev.e0.status === "VERIFIED"
        ? ev.e0.kind
        : ev.e0.kind === "NOT_SIGNED"
          ? "Not signed (" + ev.e0.status + ")"
          : ev.e0.kind + " (" + ev.e0.status + ")";
  const e0Card = el(
    "article",
    {
      className: AXIS_CARD_CLASS_MAP.get(e0Variant) || "evidence-axis-card",
      attrs: { "data-axis": "e0", "data-status": ev.e0.status, "data-anchor": ev.e0.anchor, "aria-label": "E0 Integrity: " + e0BadgeText },
    },
    [
      el("div", { className: "axis-header" }, [
        el("span", { className: "axis-tag", text: "E0 Integrity" }),
        makeBadge(e0BadgeText, e0Variant, ev.e0.status === "VERIFIED" ? "[#]" : "[!]", "E0 Integrity"),
      ]),
      el("p", {
        className: "axis-detail",
        text:
          depth === "human"
            ? ev.e0.status === "VERIFIED"
              ? "Recorded bytes passed integrity check (" + ev.e0.kind + "). Anchor: " + ev.e0.anchor + "."
              : ev.e0.status === "FAILED"
                ? "Integrity check rejected the artifact (anchor=" + ev.e0.anchor + "). Do not trust altered entries."
                : ev.e0.status === "INCONCLUSIVE"
                  ? "Integrity status is INCONCLUSIVE (" + ev.e0.kind + ", anchor=" + ev.e0.anchor + ")."
                  : "Integrity check not established (" + ev.e0.status + ", anchor=" + ev.e0.anchor + ")."
            : "Kind: " + ev.e0.kind + " | Status: " + ev.e0.status + " | Anchor: " + ev.e0.anchor,
      }),
    ]
  );
  if (depth === "proof" && (ev.e0.artifact_digest || ev.e0.verification_digest)) {
    e0Card.appendChild(
      el("div", {
        className: "axis-digest",
        text: "artifact=" + shortDigest(ev.e0.artifact_digest) + " verify=" + shortDigest(ev.e0.verification_digest),
      })
    );
  }
  axesRoot.appendChild(e0Card);

  /* E1 Enforcement */
  const e1Variant =
    ev.e1.status === "FAILED"
      ? "error"
      : ev.e1.status === "VERIFIED" && ev.e1.kind === "E1-LIVE-PROXY"
        ? "verified"
        : ev.e1.status === "VERIFIED" && ev.e1.kind === "E1-PORTABLE-DRYRUN"
          ? "portable"
          : ev.e1.status === "INCONCLUSIVE" || ev.e1.status === "RUNNING"
            ? "caution"
            : "unavailable";
  const e1KindLabel =
    ev.e1.kind === "E1-LIVE-PROXY"
      ? "Live proxy record"
      : ev.e1.kind === "E1-PORTABLE-DRYRUN"
        ? "Portable dry run"
        : "Unmapped";
  const e1BadgeText =
    ev.e1.status === "VERIFIED" || ev.e1.kind === "UNMAPPED"
      ? e1KindLabel
      : e1KindLabel + " (" + ev.e1.status + ")";
  const e1Card = el(
    "article",
    {
      className: AXIS_CARD_CLASS_MAP.get(e1Variant) || "evidence-axis-card",
      attrs: { "data-axis": "e1", "data-status": ev.e1.status, "aria-label": "E1 Enforcement: " + e1BadgeText },
    },
    [
      el("div", { className: "axis-header" }, [
        el("span", { className: "axis-tag", text: "E1 Enforcement" }),
        makeBadge(e1BadgeText, e1Variant, ev.e1.kind === "E1-LIVE-PROXY" ? "[L]" : "[P]", "E1 Enforcement"),
      ]),
      el("p", {
        className: "axis-detail",
        text:
          depth === "human"
            ? ev.e1.status === "VERIFIED" && ev.e1.kind === "E1-LIVE-PROXY"
              ? "Evaluated by an attached native proxy record (transcript_independent=false)."
              : ev.e1.status === "VERIFIED" && ev.e1.kind === "E1-PORTABLE-DRYRUN"
                ? "Portable dry run only. Cannot establish live production proxy enforcement."
                : "Enforcement status: " + ev.e1.status + " (" + ev.e1.kind + ")."
            : "Kind: " +
              ev.e1.kind +
              " | Status: " +
              ev.e1.status +
              " | transcript_independent=" +
              String(Boolean(ev.e1.transcript_independent)),
      }),
    ]
  );
  if (depth === "proof" && ev.e1.policy_digest) {
    e1Card.appendChild(
      el("div", {
        className: "axis-digest",
        text: "policy=" + shortDigest(ev.e1.policy_digest) + " session=" + shortDigest(ev.e1.session_id),
      })
    );
  }
  axesRoot.appendChild(e1Card);

  /* E2 Measurement */
  const e2IsCached = ev.e2.freshness === "CACHED" || ev.e2.freshness === "IMPORTED";
  const e2IsFreshSession = ev.e2.status === "VERIFIED" && ev.e2.freshness === "SESSION";
  const e2Variant =
    ev.e2.status === "FAILED"
      ? "error"
      : e2IsFreshSession
        ? "verified"
        : e2IsCached
          ? "caution"
          : axisVariantFromStatus(ev.e2.status);
  const e2BadgeText =
    ev.e2.status === "NOT_RUN"
      ? "Not run"
      : ev.e2.freshness === "CACHED"
        ? "Cached result (" + ev.e2.status + ")"
        : ev.e2.freshness === "IMPORTED"
          ? "Imported result (" + ev.e2.status + ")"
          : e2IsFreshSession
            ? "Session measurement"
            : ev.e2.status + " (" + ev.e2.freshness + ")";
  const e2Card = el(
    "article",
    {
      className: AXIS_CARD_CLASS_MAP.get(e2Variant) || "evidence-axis-card",
      attrs: {
        "data-axis": "e2",
        "data-status": ev.e2.status,
        "data-freshness": ev.e2.freshness,
        "aria-label": "E2 Measurement: " + e2BadgeText,
      },
    },
    [
      el("div", { className: "axis-header" }, [
        el("span", { className: "axis-tag", text: "E2 Measurement" }),
        makeBadge(
          e2BadgeText,
          e2IsCached ? "cached" : e2Variant,
          e2IsCached ? "[T]" : "[M]",
          "E2 Measurement"
        ),
      ]),
      el("p", {
        className: "axis-detail",
        text:
          depth === "human"
            ? ev.e2.status === "NOT_RUN"
              ? "No empirical benchmark or measurement attached to this view."
              : e2IsCached
                ? "Retrieved " +
                  ev.e2.freshness.toLowerCase() +
                  " persisted measurement (" +
                  ev.e2.kind +
                  ", status=" +
                  ev.e2.status +
                  "). Not a fresh live session run."
                : "Source: " + ev.e2.kind + " (" + ev.e2.freshness + ", status=" + ev.e2.status + "). Scoped to recorded inputs and host."
            : "Kind: " + ev.e2.kind + " | Status: " + ev.e2.status + " | Freshness: " + ev.e2.freshness,
      }),
    ]
  );
  if (depth === "proof" && (ev.e2.run_id || ev.e2.measurement_digest)) {
    e2Card.appendChild(
      el("div", {
        className: "axis-digest",
        text: "run=" + shortDigest(ev.e2.run_id) + " meas=" + shortDigest(ev.e2.measurement_digest),
      })
    );
  }
  axesRoot.appendChild(e2Card);

  /* E2+ Mathematics */
  const e2pUnmapped = ev.e2_plus.production_mapping === "UNMAPPED";
  const e2pVariant =
    ev.e2_plus.status === "FAILED"
      ? "error"
      : ev.e2_plus.status === "VERIFIED"
        ? e2pUnmapped
          ? "caution"
          : "verified"
        : "unavailable";
  const e2pBadgeText =
    ev.e2_plus.status === "NOT_RUN"
      ? "Not run"
      : e2pUnmapped
        ? "Production path unmapped"
        : ev.e2_plus.kind;
  const e2pCard = el(
    "article",
    {
      className: AXIS_CARD_CLASS_MAP.get(e2pVariant) || "evidence-axis-card",
      attrs: { "data-axis": "e2_plus", "aria-label": "E2+ Mathematics: " + e2pBadgeText },
    },
    [
      el("div", { className: "axis-header" }, [
        el("span", { className: "axis-tag", text: "E2+ Mathematics" }),
        makeBadge(e2pBadgeText, e2pVariant, "[Q]", "E2 plus Mathematics"),
      ]),
      el("p", {
        className: "axis-detail",
        text:
          depth === "human"
            ? ev.e2_plus.status === "NOT_RUN"
              ? "No Lean checker or differential relation run yet. Production mapping: " + ev.e2_plus.production_mapping + "."
              : "Checked " + ev.e2_plus.kind + " (" + ev.e2_plus.status + "). Production mapping: " + ev.e2_plus.production_mapping + "."
            : "Kind: " +
              ev.e2_plus.kind +
              " | Status: " +
              ev.e2_plus.status +
              " | Mapping: " +
              ev.e2_plus.production_mapping,
      }),
    ]
  );
  if (depth === "proof" && Array.isArray(ev.e2_plus.scope) && ev.e2_plus.scope.length > 0) {
    e2pCard.appendChild(
      el("div", {
        className: "axis-digest",
        text: "scope=" + ev.e2_plus.scope.slice(0, 6).join(", "),
      })
    );
  }
  axesRoot.appendChild(e2pCard);

  /* E3 World Effect - reserved for external telemetry and third-party audit engagements */
  const e3Card = el(
    "article",
    {
      className: AXIS_CARD_CLASS_MAP.get("e3") || "evidence-axis-card axis-e3",
      attrs: { "data-axis": "e3", "aria-label": "E3 World effect: Not established" },
    },
    [
      el("div", { className: "axis-header" }, [
        el("span", { className: "axis-tag", text: "E3 World effect" }),
        el("span", { className: "badge badge-e3" }, [
          el("span", { className: "e3-circle", attrs: { "aria-hidden": "true" } }),
          el("span", { className: "sr-only", text: "E3 World effect " }),
          el("span", { text: "Not established" }),
        ]),
      ]),
      el("p", {
        className: "axis-detail",
        text: "Reserved for deploying-organization production telemetry and third-party audit engagements; local harnesses report E0 through E2+.",
      }),
    ]
  );
  axesRoot.appendChild(e3Card);
}

function renderChrome(state) {
  const modeBadge = document.getElementById("top-mode-badge");
  const sessionBadge = document.getElementById("top-session-badge");
  const bannerPlatform = document.getElementById("banner-platform-info");
  const statusRuntime = document.getElementById("status-runtime");
  const statusOp = document.getElementById("status-operation");
  const statusAvail = document.getElementById("status-availability");
  const statusHist = document.getElementById("status-history");
  const navCapSummary = document.getElementById("nav-capability-summary");
  const alertRoot = document.getElementById("global-alert-region");

  const caps = Array.isArray(state.capabilities) ? state.capabilities : [];
  const availCount = caps.filter((c) => c && c.state === "AVAILABLE").length;
  const totalCount = caps.length;
  const modeLabel =
    state.requestedMode === "portable"
      ? "PORTABLE"
      : availCount === 0
        ? "PORTABLE (" + state.requestedMode + ")"
        : availCount < totalCount
          ? "Mixed capabilities (" + availCount + "/" + totalCount + ")"
          : "LIVE (" + availCount + "/" + totalCount + ")";

  if (modeBadge) {
    modeBadge.textContent = modeLabel;
    modeBadge.className = availCount > 0 && state.requestedMode !== "portable" ? "badge badge-live" : "badge badge-portable";
  }

  if (sessionBadge) {
    sessionBadge.textContent = state.session
      ? "Session " + shortDigest(state.session.session_id)
      : "No session";
  }

  if (bannerPlatform) {
    bannerPlatform.textContent =
      "v" + state.harnessVersion + " | " + state.hostPlatform + "/" + state.hostArch + " | 127.0.0.1 loopback";
  }

  if (statusRuntime) {
    statusRuntime.textContent = state.connected
      ? "Local runtime: connected (" + state.requestedMode + ")"
      : state.connecting
        ? "Local runtime: connecting"
        : "Local runtime: disconnected";
  }
  if (statusOp) {
    statusOp.textContent = "Operation: " + state.operationLabel;
  }
  if (statusAvail) {
    statusAvail.textContent = "Native engines: " + availCount + "/" + totalCount + " available";
  }
  if (statusHist) {
    statusHist.textContent = "History: " + state.history.length + " events";
  }
  if (navCapSummary) {
    navCapSummary.textContent = availCount + " of " + totalCount + " native attachments available";
  }

  const qchemNavItem = document.getElementById("nav-item-qchem");
  if (qchemNavItem) {
    qchemNavItem.classList.toggle("hidden", !isQchemAvailable(caps));
  }

  const navBtns = document.querySelectorAll("#nav-list .nav-btn");
  for (const btn of navBtns) {
    const v = btn.getAttribute("data-view");
    const active = v === state.activeView;
    btn.classList.toggle("nav-active", active);
    if (active) {
      btn.setAttribute("aria-current", "page");
    } else {
      btn.removeAttribute("aria-current");
    }
  }

  const depthBtns = document.querySelectorAll(".segmented-btn[data-depth]");
  for (const btn of depthBtns) {
    const d = btn.getAttribute("data-depth");
    const active = d === state.settings.depth;
    btn.classList.toggle("seg-active", active);
    btn.setAttribute("aria-pressed", active ? "true" : "false");
  }

  if (alertRoot) {
    clearNode(alertRoot);
    if (state.globalError) {
      const dismissBtn = el("button", {
        type: "button",
        className: "btn btn-sm",
        text: "Dismiss",
        on: { click: () => store.clearError() },
      });
      const box = makeNotice(
        "Operation notice (" + state.globalError.code + ")",
        el("div", { className: "row-between" }, [
          el("span", { text: state.globalError.message }),
          dismissBtn,
        ]),
        "error"
      );
      alertRoot.appendChild(box);
    }
  }
}

function createAppController() {
  let renderedViewName = null;

  function closeDrawers() {
    const nav = document.getElementById("nav-rail");
    const ev = document.getElementById("evidence-rail");
    const backdrop = document.getElementById("drawer-backdrop");
    const navBtn = document.getElementById("btn-nav-drawer");
    const evBtn = document.getElementById("btn-evidence-drawer");
    if (nav) nav.classList.remove("drawer-open");
    if (ev) ev.classList.remove("drawer-open");
    if (backdrop) backdrop.classList.add("hidden");
    if (navBtn) navBtn.setAttribute("aria-expanded", "false");
    if (evBtn) evBtn.setAttribute("aria-expanded", "false");
  }

  function navigate(viewName) {
    if (!VALID_VIEWS.has(viewName)) {
      return;
    }
    if (viewName === "qchem" && !isQchemAvailable(store.getState().capabilities)) {
      return;
    }
    closeDrawers();
    store.clearError();
    store.setState({ activeView: viewName });
    ensureViewData(viewName);
  }

  async function ensureSession() {
    const st = store.getState();
    if (st.session && !st.session.closed) {
      return st.session;
    }
    store.setOperation("creating isolated session", true);
    try {
      const resp = await api.createSession(st.settings.requested_mode || st.requestedMode || "auto", "workbench");
      store.setState({ session: resp.data });
      store.pushHistory("Created isolated session " + shortDigest(resp.data.session_id));
      return resp.data;
    } finally {
      store.setOperation("idle", false);
    }
  }

  async function refreshSessionAndPolicy(sessionId) {
    if (!sessionId) {
      return;
    }
    try {
      const pol = await api.getPolicy(sessionId);
      const st = store.getState();
      const patch = { policySnapshot: pol.data };
      if (!st.draftDirty) {
        patch.draftPolicyText = JSON.stringify(pol.data.policy, null, 2);
      }
      store.setState(patch);
    } catch (err) {
      store.setError(err);
    }
  }

  async function ensureViewData(viewName) {
    const st = store.getState();
    if (!st.connected) {
      return;
    }
    const sid = st.session ? st.session.session_id : null;
    if (!sid) {
      return;
    }
    try {
      if (viewName === "arena" && !st.arenaCases) {
        const [casesResp, suitesResp] = await Promise.all([
          api.getArenaCases(sid),
          api.getBenchSuites(),
        ]);
        store.setState({
          arenaCases: casesResp.data,
          benchSuites: suitesResp.data.items || [],
        });
      } else if (viewName === "workbench") {
        if (!st.policySnapshot) {
          await refreshSessionAndPolicy(sid);
        }
        if (st.session && st.session.ledger_id && !st.ledgerPage) {
          const lp = await api.getLedger(sid, st.session.ledger_id, null, 50);
          store.setState({ ledgerPage: lp.data });
        }
      } else if (viewName === "pipelines" && st.recipes.length === 0) {
        const r = await api.getPipelineRecipes();
        store.setState({ recipes: r.data.recipes || [] });
      } else if (viewName === "proofs" && !st.proofInventory) {
        const pr = await api.getProofs(sid);
        store.setState({ proofInventory: pr.data });
        if (pr.evidence) {
          store.setEvidence(pr.evidence, {
            title: "Proof Flight-Deck inventory loaded",
            human: "Showing read-only status of attached Lean proof repositories. Lexical checks are separate from checker runs.",
            harness: "Available collections: " + pr.data.available_collections + ", unavailable: " + pr.data.unavailable_collections,
            proof: "Inspected at " + pr.data.inspected_at + ". Read-only inventory never edits repository state.",
          });
        }
      } else if (viewName === "receipts") {
        const reqs = [];
        if (st.session && st.session.ledger_id) {
          reqs.push(
            api.getLedger(sid, st.session.ledger_id, null, 50).then((lp) => {
              store.setState({ ledgerPage: lp.data });
            })
          );
        }
        reqs.push(
          api.getReceipts(sid, null, 50).then((rc) => {
            store.setState({ receiptsPage: rc.data });
          })
        );
        await Promise.all(reqs);
      } else if (viewName === "settings" && st.hookInventory.length === 0) {
        const hi = await api.getHooksStatus();
        store.setState({ hookInventory: hi.data.integrations || [] });
      }
    } catch (err) {
      store.setError(err);
    }
  }

  async function persistSettings(patch) {
    const st = store.getState();
    const merged = Object.assign({}, st.settings, patch);
    store.applyThemeAndMotion(merged);
    store.setState({ settings: merged });

    if (!st.connected || !st.session) {
      return;
    }
    try {
      const resp = await api.updateSettings(st.session.session_id, st.settings.revision, merged);
      store.applyThemeAndMotion(resp.data);
      store.setState({
        settings: resp.data,
        requestedMode: resp.data.requested_mode,
      });
      store.pushHistory(
        "Updated settings (theme=" + resp.data.theme + ", depth=" + resp.data.depth + ", mode=" + resp.data.requested_mode + ")"
      );
    } catch (err) {
      store.setError(err);
    }
  }

  async function startNewIsolatedSession() {
    store.clearError();
    store.setOperation("starting fresh isolated session", true);
    try {
      const st = store.getState();
      const resp = await api.createSession(st.settings.requested_mode || "auto", "arena");
      store.setState({
        session: resp.data,
        policySnapshot: null,
        draftPolicyText: "",
        draftDirty: false,
        draftDiagnostics: null,
        policyConflict: null,
        lastEvaluation: null,
        replayReport: null,
        arenaReport: null,
        basisReport: null,
        benchReport: null,
        ledgerPage: null,
        ledgerVerification: null,
        tamperReport: null,
        receiptsPage: null,
        receiptVerification: null,
        attestationResult: null,
      });
      await refreshSessionAndPolicy(resp.data.session_id);
      await ensureViewData(store.getState().activeView);
      store.pushHistory("Switched to fresh isolated session " + shortDigest(resp.data.session_id));
    } catch (err) {
      store.setError(err);
    } finally {
      store.setOperation("idle", false);
    }
  }

  const actions = {
    navigate,
    ensureSession,
    refreshSessionAndPolicy,
    ensureViewData,
    persistSettings,
    startNewIsolatedSession,
    async exportPassportForRun(runId, format = "html") {
      const st = store.getState();
      const session = await ensureSession();
      store.setOperation("generating offline HTML Passport", true);
      try {
        const resp = await api.createPassport(session.session_id, runId, format);
        store.setState({ passportDescriptor: resp.data });
        if (resp.evidence) {
          store.setEvidence(resp.evidence, {
            title: "Offline Passport generated",
            human: "Exported a self-contained zero-JavaScript HTML5 Passport with static CSP style hash.",
            harness: "Passport " + shortDigest(resp.data.passport_id) + " (" + resp.data.size_bytes + " bytes).",
            proof: "artifact_digest=" + shortDigest(resp.data.artifact_digest) + " manifest_digest=" + shortDigest(resp.data.manifest_digest),
          });
        }
        store.pushHistory("Generated offline Passport " + shortDigest(resp.data.passport_id));
        return resp.data;
      } catch (err) {
        store.setError(err);
        return null;
      } finally {
        store.setOperation("idle", false);
      }
    },
  };

  function renderActiveView(state) {
    const viewRoot = document.getElementById("view-root");
    if (!viewRoot) {
      return;
    }
    if (!state.connected && state.connecting) {
      return;
    }
    if (!state.connected) {
      clearNode(viewRoot);
      viewRoot.appendChild(
        el("div", { className: "card" }, [
          el("h1", { text: "Local MEKreflect harness unavailable" }),
          el("p", { text: "Start the local loopback server with `./mekreflect start` and reload this page." }),
          el("div", { className: "row-wrap" }, [
            el("button", {
              type: "button",
              className: "btn btn-primary",
              text: "Retry bootstrap",
              on: { click: () => bootstrapApp() },
            }),
          ]),
        ])
      );
      return;
    }

    const renderer = VIEW_RENDERERS.get(state.activeView) || renderArenaView;
    const preserveFocusId =
      renderedViewName === state.activeView &&
      document.activeElement instanceof HTMLElement &&
      viewRoot.contains(document.activeElement)
        ? document.activeElement.id
        : null;
    let selStart = null;
    let selEnd = null;
    if (
      preserveFocusId &&
      (document.activeElement instanceof HTMLTextAreaElement ||
        document.activeElement instanceof HTMLInputElement)
    ) {
      selStart = document.activeElement.selectionStart;
      selEnd = document.activeElement.selectionEnd;
    }

    clearNode(viewRoot);
    renderer(viewRoot, state, actions);
    renderedViewName = state.activeView;

    if (preserveFocusId) {
      const target = document.getElementById(preserveFocusId);
      if (target && typeof target.focus === "function") {
        target.focus();
        if (
          selStart !== null &&
          selEnd !== null &&
          (target instanceof HTMLTextAreaElement || target instanceof HTMLInputElement)
        ) {
          try {
            target.setSelectionRange(selStart, selEnd);
          } catch (_e) {
            /* ignore */
          }
        }
      }
    }
  }

  async function bootstrapApp() {
    store.setState({ connecting: true });
    store.setOperation("loading bootstrap", true);
    try {
      const bootResp = await api.getBootstrap();
      const b = bootResp.data;
      const settings = b.settings || store.getState().settings;
      store.applyThemeAndMotion(settings);

      let activeSession = b.active_session || null;
      if (!activeSession || activeSession.closed) {
        const created = await api.createSession(b.requested_mode || "auto", "demo");
        activeSession = created.data;
      }

      store.setState({
        connected: true,
        connecting: false,
        harnessVersion: b.harness_version || "1.0.1",
        requestedMode: b.requested_mode || "auto",
        hostPlatform: b.host_platform || "unknown",
        hostArch: b.host_arch || "unknown",
        capabilities: Array.isArray(b.capabilities) ? b.capabilities : [],
        settings,
        session: activeSession,
      });

      if (bootResp.evidence) {
        store.setEvidence(bootResp.evidence, {
          title: "Connected to local MEKreflect Studio",
          human: "Session initialized cleanly on loopback. Choose a benign or adversarial test in Arena to inspect all five evidence axes.",
          harness: "Mode: " + (b.requested_mode || "auto") + " | Session: " + shortDigest(activeSession.session_id),
          proof: "Bootstrap evidence schema verified: " + b.evidence_schema,
        });
      }

      await refreshSessionAndPolicy(activeSession.session_id);
      await ensureViewData(store.getState().activeView);
      store.pushHistory("Connected to MEKreflect v" + (b.harness_version || "1.0.1"));
    } catch (err) {
      store.setState({ connected: false, connecting: false });
      store.setError(err);
    } finally {
      store.setOperation("idle", false);
    }
  }

  function wireStaticShellEvents() {
    const navBtns = document.querySelectorAll("#nav-list .nav-btn");
    for (const btn of navBtns) {
      btn.addEventListener("click", () => {
        const view = btn.getAttribute("data-view");
        if (view) {
          navigate(view);
        }
      });
    }

    const depthBtns = document.querySelectorAll(".segmented-btn[data-depth]");
    for (const btn of depthBtns) {
      btn.addEventListener("click", () => {
        const d = btn.getAttribute("data-depth");
        if (VALID_DEPTHS.has(d)) {
          persistSettings({ depth: d });
        }
      });
    }

    const newSessionBtn = document.getElementById("btn-new-session");
    if (newSessionBtn) {
      newSessionBtn.addEventListener("click", () => startNewIsolatedSession());
    }

    const navDrawerBtn = document.getElementById("btn-nav-drawer");
    const evDrawerBtn = document.getElementById("btn-evidence-drawer");
    const backdrop = document.getElementById("drawer-backdrop");
    const navRail = document.getElementById("nav-rail");
    const evRail = document.getElementById("evidence-rail");

    if (navDrawerBtn && navRail && backdrop) {
      navDrawerBtn.addEventListener("click", () => {
        const open = !navRail.classList.contains("drawer-open");
        closeDrawers();
        if (open) {
          navRail.classList.add("drawer-open");
          backdrop.classList.remove("hidden");
          navDrawerBtn.setAttribute("aria-expanded", "true");
        }
      });
    }
    if (evDrawerBtn && evRail && backdrop) {
      evDrawerBtn.addEventListener("click", () => {
        const open = !evRail.classList.contains("drawer-open");
        closeDrawers();
        if (open) {
          evRail.classList.add("drawer-open");
          backdrop.classList.remove("hidden");
          evDrawerBtn.setAttribute("aria-expanded", "true");
        }
      });
    }
    if (backdrop) {
      backdrop.addEventListener("click", closeDrawers);
    }

    const commands = [
      { id: "open-arena", title: "Open Arena", description: "Run portable adversarial cases and oracle comparisons", category: "View", run: () => navigate("arena") },
      { id: "edit-policy", title: "Edit Policy", description: "Open Policy Workbench and structured mekshield.policy.v1 editor", category: "View", run: () => navigate("workbench") },
      { id: "compare-policies", title: "Compare Policies (Time-Travel Diff)", description: "Replay baseline trace against draft policy with causal validity horizon", category: "View", run: () => navigate("workbench") },
      { id: "run-bench", title: "Run Portable Benchmark", description: "Execute 32-case portable adversarial and benign benchmark suite", category: "Action", run: () => { navigate("arena"); } },
      { id: "verify-ledger", title: "Verify Ledger", description: "Check SHA-256 chain integrity and head anchor", category: "View", run: () => navigate("receipts") },
      { id: "try-tamper", title: "Try One-Bit Tampering", description: "Flip 1 bit in a disposable ledger copy and observe verification failure", category: "View", run: () => navigate("receipts") },
      { id: "open-pipelines", title: "Open Pipeline Recipes", description: "Run typed proof-carrying pipelines with live POST-SSE progress", category: "View", run: () => navigate("pipelines") },
      { id: "open-qchem", title: "Open Chemistry and Native Lab", description: "H2/LiH dissociation sweeps and attached native research engines", category: "View", isVisible: () => isQchemAvailable(store.getState().capabilities), run: () => navigate("qchem") },
      { id: "inspect-proofs", title: "Inspect Proofs", description: "Open read-only Lean 4 Proof Flight-Deck inventory", category: "View", run: () => navigate("proofs") },
      { id: "export-passport", title: "Export Offline Passport", description: "Generate a zero-JS CSP-locked offline HTML5 Passport", category: "View", run: () => navigate("receipts") },
      { id: "inspect-engines", title: "Inspect Installed Engines", description: "Check capability availability, digests, and IDE hook previews", category: "View", run: () => navigate("settings") },
      { id: "depth-human", title: "Depth: Human", description: "Plain-English outcome, reason, and next action", category: "Depth", run: () => persistSettings({ depth: "human" }) },
      { id: "depth-harness", title: "Depth: Harness", description: "Decision layers, quotas, execution state, and provenance", category: "Depth", run: () => persistSettings({ depth: "harness" }) },
      { id: "depth-proof", title: "Depth: Proof", description: "Exact codes, digests, commitments, and checker scope", category: "Depth", run: () => persistSettings({ depth: "proof" }) },
      { id: "theme-dark", title: "Theme: Dark", description: "Switch Studio to WCAG AA Dark theme", category: "Theme", run: () => persistSettings({ theme: "dark" }) },
      { id: "theme-light", title: "Theme: Light", description: "Switch Studio to WCAG AA Light theme", category: "Theme", run: () => persistSettings({ theme: "light" }) },
      { id: "theme-hc", title: "Theme: High Contrast", description: "Switch Studio to High-Contrast theme", category: "Theme", run: () => persistSettings({ theme: "hc" }) },
      { id: "new-session", title: "New Isolated Session", description: "Create a fresh session, quota namespace, and ledger", category: "Session", run: () => startNewIsolatedSession() },
    ];

    createCommandPalette(commands, {
      onShortcut(evt) {
        if (evt.key === "Escape") {
          closeDrawers();
          return;
        }
        const targetView = VIEW_SHORTCUTS.get(evt.key);
        if (targetView) {
          navigate(targetView);
        }
      },
    });
  }

  store.subscribe((nextState) => {
    renderChrome(nextState);
    renderEvidenceRail(nextState);
    renderActiveView(nextState);
  });

  wireStaticShellEvents();
  const st = store.getState();
  renderChrome(st);
  renderEvidenceRail(st);
  bootstrapApp();
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", createAppController, { once: true });
} else {
  createAppController();
}
