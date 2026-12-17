/* MEKreflect Studio - Settings, Unified MEKservices Workbench & 10-IDE Hook Previews */

import { api } from "../api.js";
import {
  capVariant,
  el,
  makeBadge,
  makeKvList,
  makeNotice,
  shortDigest,
  store,
} from "../state.js";

function enforcementVariant(cls) {
  if (cls === "HOST_BLOCKING") return "verified";
  if (cls === "ADVISORY") return "caution";
  if (cls === "MANUAL") return "portable";
  return "unavailable";
}

export function renderSettingsView(container, state, actions) {
  const settings = state.settings;
  const capabilities = Array.isArray(state.capabilities) ? state.capabilities : [];
  const hooks = Array.isArray(state.hookInventory) ? state.hookInventory : [];

  async function runDoctorRefresh() {
    store.clearError();
    const activeSession = await actions.ensureSession();
    store.setOperation("refreshing engine diagnostics", true);
    try {
      const resp = await api.runDoctor(activeSession.session_id, true, false);
      store.setState({
        doctorReport: resp.data,
        capabilities: Array.isArray(resp.data.capabilities) ? resp.data.capabilities : state.capabilities,
      });
      if (resp.evidence) {
        store.setEvidence(resp.evidence, {
          title: "Diagnostics refreshed",
          human:
            "Portable ready: " +
            String(resp.data.portable_ready) +
            " | Live engines ready: " +
            String(resp.data.live_ready) +
            ".",
          harness: "Checked at " + resp.data.checked_at,
          proof: "Capabilities verified: " + resp.data.capabilities.length,
        });
      }
      store.pushHistory("Refreshed engine doctor diagnostics");
    } catch (err) {
      store.setError(err);
    } finally {
      store.setOperation("idle", false);
    }
  }

  async function previewIdeHook(ide) {
    store.clearError();
    const activeSession = await actions.ensureSession();
    store.setOperation("previewing hook plan for " + ide, true);
    try {
      const resp = await api.previewHook(activeSession.session_id, ide);
      store.setState({ hookPlan: resp.data });
      store.pushHistory("Previewed IDE hook plan for " + ide);
    } catch (err) {
      store.setError(err);
    } finally {
      store.setOperation("idle", false);
    }
  }

  /* Section 1: Theme, Depth & Mode Preferences */
  const prefCard = el("section", { className: "card", attrs: { "aria-labelledby": "settings-heading" } }, [
    el("div", { className: "stack-sm" }, [
      el("h1", { id: "settings-heading", text: "Settings, Capabilities & IDE Hook Previews" }),
      el("p", {
        className: "card-subtitle",
        text: "Configure appearance, explanation depth, and discovery policy. Security invariants cannot be weakened from Studio.",
      }),
    ]),
    el("div", { className: "form-grid" }, [
      el("div", { className: "field" }, [
        el("label", { htmlFor: "setting-theme", text: "Theme (WCAG AA)" }),
        (() => {
          const s = el(
            "select",
            {
              id: "setting-theme",
              className: "select",
              on: { change: (evt) => actions.persistSettings({ theme: evt.target.value }) },
            },
            [
              el("option", { value: "dark", text: "Dark" }),
              el("option", { value: "light", text: "Light" }),
              el("option", { value: "hc", text: "High Contrast" }),
              el("option", { value: "system", text: "System default" }),
            ]
          );
          s.value = settings.theme || "dark";
          return s;
        })(),
      ]),
      el("div", { className: "field" }, [
        el("label", { htmlFor: "setting-depth", text: "Explanation depth" }),
        (() => {
          const s = el(
            "select",
            {
              id: "setting-depth",
              className: "select",
              on: { change: (evt) => actions.persistSettings({ depth: evt.target.value }) },
            },
            [
              el("option", { value: "human", text: "Human (plain English)" }),
              el("option", { value: "harness", text: "Harness (layers & state)" }),
              el("option", { value: "proof", text: "Proof (digests & scope)" }),
            ]
          );
          s.value = settings.depth || "human";
          return s;
        })(),
      ]),
      el("div", { className: "field" }, [
        el("label", { htmlFor: "setting-mode", text: "Requested runtime mode" }),
        (() => {
          const s = el(
            "select",
            {
              id: "setting-mode",
              className: "select",
              on: { change: (evt) => actions.persistSettings({ requested_mode: evt.target.value }) },
            },
            [
              el("option", { value: "auto", text: "auto (mixed portable + attached live)" }),
              el("option", { value: "portable", text: "portable (disable native discovery)" }),
              el("option", { value: "live", text: "live (require attached native engines)" }),
            ]
          );
          s.value = settings.requested_mode || "auto";
          return s;
        })(),
      ]),
    ]),
    el("label", { className: "checkbox-row" }, [
      el("input", {
        id: "setting-reduced-motion",
        type: "checkbox",
        checked: Boolean(settings.reduced_motion),
        on: { change: (evt) => actions.persistSettings({ reduced_motion: evt.target.checked }) },
      }),
      el("span", { text: "Reduce motion transitions" }),
    ]),
    makeNotice(
      "Fixed security perimeter",
      "Studio binds strictly to 127.0.0.1 loopback with default-src 'none' CSP, same-origin session cookies, and 256-bit mutation nonces. Controls to disable CSP, weaken validation, or hide integrity failures are intentionally absent.",
      "info"
    ),
  ]);
  container.appendChild(prefCard);

  /* Section 2: Unified MEKservices Capability Workbench */
  const capCard = el("section", { className: "card", attrs: { "aria-labelledby": "caps-heading" } }, [
    el("div", { className: "row-between" }, [
      el("div", { className: "stack-sm" }, [
        el("h2", { id: "caps-heading", text: "Unified MEKservices Capability Workbench" }),
        el("p", {
          className: "card-subtitle",
          text: "Shows real discovered binary digests and honest NOT_INSTALLED / NOT_ATTACHED states with zero silent mocks.",
        }),
      ]),
      el("button", {
        type: "button",
        id: "btn-run-doctor",
        className: "btn btn-sm btn-primary",
        text: "Refresh Diagnostics (Doctor)",
        disabled: state.operationBusy,
        on: { click: () => runDoctorRefresh() },
      }),
    ]),
  ]);

  if (state.doctorReport) {
    capCard.appendChild(
      el("div", { className: "row-wrap" }, [
        makeBadge("Portable ready: " + String(state.doctorReport.portable_ready), state.doctorReport.portable_ready ? "verified" : "error"),
        makeBadge("Live ready: " + String(state.doctorReport.live_ready), state.doctorReport.live_ready ? "live" : "unavailable"),
        el("span", { className: "field-hint", text: "Checked at " + state.doctorReport.checked_at }),
      ])
    );
  }

  const capTable = el("table", { className: "data-table", attrs: { "aria-label": "MEKservices capability availability" } });
  capTable.appendChild(
    el("thead", {}, [
      el("tr", {}, [
        el("th", { text: "Capability", attrs: { scope: "col" } }),
        el("th", { text: "State", attrs: { scope: "col" } }),
        el("th", { text: "Version", attrs: { scope: "col" } }),
        el("th", { text: "Executable Digest", attrs: { scope: "col" } }),
        el("th", { text: "Attachment Variable & Guidance", attrs: { scope: "col" } }),
      ]),
    ])
  );
  const capBody = el("tbody");
  for (const c of capabilities) {
    capBody.appendChild(
      el("tr", {}, [
        el("td", {}, [el("strong", { text: c.display_name }), el("div", { className: "field-hint", text: c.id })]),
        el("td", {}, [makeBadge(c.state, capVariant(c.state))]),
        el("td", { text: c.observed_version || c.expected_version || "n/a" }),
        el("td", {}, [el("code", { text: shortDigest(c.executable_digest) })]),
        el("td", {}, [
          c.attachment_variable ? el("code", { text: c.attachment_variable }) : el("span", { text: "built-in" }),
          c.instruction ? el("div", { className: "field-hint", text: c.instruction }) : null,
        ]),
      ])
    );
  }
  capTable.appendChild(capBody);
  capCard.appendChild(el("div", { className: "table-wrap" }, [capTable]));
  container.appendChild(capCard);

  /* Section 3: Ten Coding-Agent IDE Hook Previews (Google Antigravity first; Read-Only from Browser) */
  const hookCard = el("section", { className: "card", attrs: { "aria-labelledby": "hooks-heading" } }, [
    el("div", { className: "stack-sm" }, [
      el("h2", { id: "hooks-heading", text: "Coding-Agent IDE Hook Previews (Read-Only)" }),
      el("p", {
        className: "card-subtitle",
        text: "Inspect exact integration plans and enforcement classes. Applying or restoring IDE files requires explicit local CLI confirmation with --plan-digest and --confirm.",
      }),
    ]),
  ]);

  const hookTable = el("table", { className: "data-table", attrs: { "aria-label": "Supported IDE hook profiles" } });
  hookTable.appendChild(
    el("thead", {}, [
      el("tr", {}, [
        el("th", { text: "IDE", attrs: { scope: "col" } }),
        el("th", { text: "Enforcement Class", attrs: { scope: "col" } }),
        el("th", { text: "Installed", attrs: { scope: "col" } }),
        el("th", { text: "Action", attrs: { scope: "col" } }),
      ]),
    ])
  );
  const hookBody = el("tbody");
  for (const h of hooks) {
    hookBody.appendChild(
      el("tr", {}, [
        el("td", {}, [el("code", { text: h.ide })]),
        el("td", {}, [makeBadge(h.enforcement, enforcementVariant(h.enforcement))]),
        el("td", { text: h.installed ? "yes" : "not installed" }),
        el("td", {}, [
          el("button", {
            type: "button",
            className: "btn btn-sm",
            text: "Preview Plan",
            attrs: { "data-hook-preview": h.ide },
            disabled: state.operationBusy || !h.supported,
            on: { click: () => previewIdeHook(h.ide) },
          }),
        ]),
      ])
    );
  }
  hookTable.appendChild(hookBody);
  hookCard.appendChild(el("div", { className: "table-wrap" }, [hookTable]));

  if (state.hookPlan) {
    const hp = state.hookPlan;
    hookCard.appendChild(
      el("div", { id: "hook-plan-preview", className: "card-subtle" }, [
        el("div", { className: "row-between" }, [
          el("strong", { text: "Hook Preview Plan: " + hp.ide }),
          makeBadge(hp.conflict ? "Conflict detected" : "Clean apply plan", hp.conflict ? "caution" : "verified"),
        ]),
        makeKvList([
          ["Plan digest", shortDigest(hp.plan_digest)],
          ["Local CLI apply command", el("code", { text: hp.apply_instruction })],
        ]),
        el("pre", {
          className: "code-block",
          text: Array.isArray(hp.changes) ? hp.changes.join("\n") : "",
        }),
      ])
    );
  }
  container.appendChild(hookCard);
}
