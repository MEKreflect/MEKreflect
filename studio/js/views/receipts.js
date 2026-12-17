/* MEKreflect Studio - Ledger Integrity, 1-Bit Tamper Lab, Receipts & Offline Passport Export */

import { api, validatePassportDownloadPath } from "../api.js";
import {
  el,
  makeBadge,
  makeKvList,
  makeNotice,
  shortDigest,
  store,
} from "../state.js";

let expectedHeadInput = "";
let passportRunIdInput = "";
let passportFormat = "html";

export function renderReceiptsView(container, state, actions) {
  const session = state.session;
  const ledgerPage = state.ledgerPage;
  const entries = ledgerPage && Array.isArray(ledgerPage.entries) ? ledgerPage.entries : [];
  const receipts = state.receiptsPage && Array.isArray(state.receiptsPage.items) ? state.receiptsPage.items : [];

  const defaultRunId =
    (state.activeRun && state.activeRun.run_id) ||
    (state.benchReport && state.benchReport.run_id) ||
    (state.arenaReport && state.arenaReport.run_id) ||
    (state.riskResult && state.riskResult.run_id) ||
    (state.lastEvaluation && state.lastEvaluation.result && state.lastEvaluation.result.transaction_id) ||
    "";
  if (!passportRunIdInput && defaultRunId) {
    passportRunIdInput = defaultRunId;
  }

  async function doVerifyLedger() {
    store.clearError();
    const activeSession = await actions.ensureSession();
    if (!activeSession.ledger_id) {
      store.setError({ code: "NO_LEDGER", message: "No active session ledger yet." });
      return;
    }
    store.setOperation("verifying SHA-256 ledger chain", true);
    try {
      const trimmedHead = expectedHeadInput.trim();
      const resp = await api.verifyLedger(
        activeSession.session_id,
        activeSession.ledger_id,
        trimmedHead.length > 0 ? trimmedHead : null
      );
      const lv = resp.data;
      store.setState({ ledgerVerification: lv });
      if (resp.evidence) {
        store.setEvidence(resp.evidence, {
          title: lv.verified ? "Ledger verified (" + lv.entry_count + " entries)" : "Ledger verification FAILED",
          human: lv.verified
            ? "Every entry links cleanly by SHA-256 hash chain (" + lv.format + "). Anchor: " + lv.anchor + "."
            : "Verification rejected ledger at seq #" + String(lv.first_invalid_seq) + " (" + String(lv.failure_code) + ").",
          harness: "format=" + lv.format + " anchor=" + lv.anchor + " entries=" + lv.entry_count,
          proof: "observed_head=" + shortDigest(lv.observed_head) + " expected=" + shortDigest(lv.expected_head),
        });
      }
      store.pushHistory("Verified ledger -> " + (lv.verified ? "VERIFIED" : "FAILED"));
    } catch (err) {
      store.setError(err);
    } finally {
      store.setOperation("idle", false);
    }
  }

  async function doTamperExperiment() {
    store.clearError();
    const activeSession = await actions.ensureSession();
    if (!activeSession.ledger_id) {
      store.setError({ code: "NO_LEDGER", message: "Run at least one evaluation first so a ledger exists." });
      return;
    }
    store.setOperation("running 1-bit tamper experiment on disposable copy", true);
    try {
      const resp = await api.tamperLedger(activeSession.session_id, activeSession.ledger_id);
      const tr = resp.data;
      store.setState({ tamperReport: tr });
      if (resp.evidence) {
        store.setEvidence(resp.evidence, {
          title:
            tr.original_verified_before && !tr.modified_verified && tr.original_verified_after
              ? "1-bit tamper detected; original untouched"
              : "Tamper experiment anomaly",
          human:
            "Flipped 1 bit at byte " +
            tr.byte_offset +
            " (bit " +
            tr.bit_index +
            ") in a disposable copy. Verifier rejected the copy with " +
            String(tr.rejection_code) +
            " while the original ledger remained byte-identical.",
          harness:
            "differing_bits=" +
            tr.differing_bits +
            " | orig_before=" +
            String(tr.original_verified_before) +
            " | copy_verified=" +
            String(tr.modified_verified) +
            " | orig_after=" +
            String(tr.original_verified_after),
          proof:
            "orig=" +
            shortDigest(tr.original_digest_before) +
            " mod=" +
            shortDigest(tr.modified_digest),
        });
      }
      store.pushHistory(
        "1-bit tamper at byte " + tr.byte_offset + " bit " + tr.bit_index + " -> rejected (" + String(tr.rejection_code) + ")"
      );
    } catch (err) {
      store.setError(err);
    } finally {
      store.setOperation("idle", false);
    }
  }

  async function doAttestLedger() {
    store.clearError();
    const activeSession = await actions.ensureSession();
    if (!activeSession.ledger_id) {
      return;
    }
    store.setOperation("attesting active ledger", true);
    try {
      const resp = await api.attestLedger(activeSession.session_id, activeSession.ledger_id);
      const attData = resp.data || {};
      const ev = resp.evidence || null;
      store.setState({
        attestationResult: Object.assign({}, attData, {
          _e0: ev ? ev.e0 : null,
          _e1: ev ? ev.e1 : null,
        }),
      });
      if (ev) {
        const e0 = ev.e0;
        const e1 = ev.e1;
        const sigOk = attData.signature_verified === true;
        const trustClass = attData.signer_trust_class || "none";
        const isExternalPin = e0.anchor === "PINNED_PUBLIC_MATERIAL" && trustClass === "external_configured";
        let titleText;
        let humanText;
        if (e0.kind === "E0-MLDSA87" && e0.status === "VERIFIED" && sigOk) {
          titleText = isExternalPin
            ? "ML-DSA-87 receipt verified (externally pinned)"
            : "ML-DSA-87 receipt verified (" + trustClass + ")";
          humanText = isExternalPin
            ? "Signature verified against independently configured external public material (anchor=" + e0.anchor + ")."
            : "Signature verified against " + trustClass + " (anchor=" + e0.anchor + "; not an external trust root).";
        } else if (e0.kind === "E0-MLDSA87" && e0.status === "FAILED") {
          titleText = "ML-DSA-87 attestation verification FAILED";
          humanText = "Native signature verification failed (status=" + e0.status + ", anchor=" + e0.anchor + ", trust=" + trustClass + ").";
        } else if (e0.kind === "E0-MLDSA87") {
          titleText = "ML-DSA-87 attestation " + e0.status;
          humanText = "Attestation did not reach VERIFIED (status=" + e0.status + ", anchor=" + e0.anchor + ", trust=" + trustClass + ").";
        } else if (e0.kind === "E0-HASHCHAIN" && e0.status === "VERIFIED") {
          titleText = "Portable hash-chain commitment (native signing unavailable)";
          humanText = "No native ML-DSA-87 signer attached. Verified local hash-chain commitment only (anchor=" + e0.anchor + ", signature_verified=false).";
        } else {
          titleText = "Attestation " + e0.status + " (" + e0.kind + ")";
          humanText = "Integrity status=" + e0.status + ", kind=" + e0.kind + ", anchor=" + e0.anchor + ", trust=" + trustClass + ".";
        }
        store.setEvidence(ev, {
          title: titleText,
          human: humanText,
          harness:
            "e0=" +
            e0.kind +
            "/" +
            e0.status +
            " | anchor=" +
            e0.anchor +
            " | trust=" +
            trustClass +
            " | e1=" +
            e1.kind +
            "/" +
            e1.status,
          proof: "artifact=" + shortDigest(e0.artifact_digest) + " verify=" + shortDigest(e0.verification_digest),
        });
      }
      const rc = await api.getReceipts(activeSession.session_id, null, 50);
      store.setState({ receiptsPage: rc.data });
      store.pushHistory(
        "Ledger attestation -> " + (ev ? ev.e0.kind + " (" + ev.e0.status + ")" : "completed")
      );
    } catch (err) {
      store.setError(err);
    } finally {
      store.setOperation("idle", false);
    }
  }

  /* Section 1: Ledger Integrity & 1-Bit Tamper Lab */
  const ledgerCard = el("section", { className: "card", attrs: { "aria-labelledby": "receipts-heading" } }, [
    el("div", { className: "card-header" }, [
      el("div", { className: "stack-sm" }, [
        el("h1", { id: "receipts-heading", text: "Receipts, SHA-256 Ledger & 1-Bit Tamper Lab" }),
        el("p", {
          className: "card-subtitle",
          text: "Answer Questions 4 and 5: Verify ledger integrity, prove a single flipped bit fails verification, and export an offline HTML5 Passport.",
        }),
      ]),
      makeBadge(
        session && session.ledger_id ? "Ledger " + shortDigest(session.ledger_id) : "No ledger",
        "portable"
      ),
    ]),
    el("div", { className: "form-grid" }, [
      el("div", { className: "field" }, [
        el("label", { htmlFor: "expected-head-input", text: "Optional independent expected head SHA-256 (64 hex)" }),
        el("input", {
          id: "expected-head-input",
          type: "text",
          className: "input mono",
          value: expectedHeadInput,
          placeholder: "Leave blank for LOCAL_HEAD anchor, or paste retained head for INDEPENDENT_HEAD",
          on: { input: (evt) => { expectedHeadInput = evt.target.value; } },
        }),
      ]),
    ]),
    el("div", { className: "row-wrap" }, [
      el("button", {
        type: "button",
        id: "btn-ledger-verify",
        className: "btn btn-primary",
        text: "Verify SHA-256 Ledger",
        disabled: state.operationBusy,
        on: { click: () => doVerifyLedger() },
      }),
      el("button", {
        type: "button",
        id: "btn-ledger-tamper",
        className: "btn btn-danger",
        text: "Flip 1 Bit in Disposable Copy",
        disabled: state.operationBusy,
        on: { click: () => doTamperExperiment() },
      }),
      el("button", {
        type: "button",
        id: "btn-ledger-attest",
        className: "btn",
        text: "Attest Ledger (ML-DSA-87 / Hash-Chain)",
        disabled: state.operationBusy,
        on: { click: () => doAttestLedger() },
      }),
    ]),
  ]);

  if (state.ledgerVerification) {
    const lv = state.ledgerVerification;
    ledgerCard.appendChild(
      makeNotice(
        lv.verified ? "Ledger Integrity Verified" : "Ledger Integrity FAILED",
        "Format: " +
          lv.format +
          " | Entries: " +
          lv.entry_count +
          " | Anchor: " +
          lv.anchor +
          " | Head: " +
          shortDigest(lv.observed_head),
        lv.verified ? "verified" : "error"
      )
    );
  }

  if (state.tamperReport) {
    const tr = state.tamperReport;
    const sameOrig = tr.original_digest_before === tr.original_digest_after;
    ledgerCard.appendChild(
      el("div", { id: "tamper-result-panel", className: "tamper-comparison" }, [
        el("div", { className: tr.original_verified_before ? "tamper-box tamper-box-ok" : "tamper-box tamper-box-fail" }, [
          el("strong", { text: "1. Original Before" }),
          makeBadge(tr.original_verified_before ? "VERIFIED" : "FAILED", tr.original_verified_before ? "verified" : "error"),
          el("code", { text: shortDigest(tr.original_digest_before) }),
        ]),
        el("div", { className: !tr.modified_verified ? "tamper-box tamper-box-fail" : "tamper-box tamper-box-ok" }, [
          el("strong", { text: "2. Disposable Copy (1 Bit Flipped)" }),
          makeBadge(
            !tr.modified_verified ? "REJECTED (" + String(tr.rejection_code) + ")" : "UNEXPECTEDLY ACCEPTED",
            !tr.modified_verified ? "error" : "caution"
          ),
          el("span", {
            className: "field-hint",
            text: "byte_offset=" + tr.byte_offset + ", bit_index=" + tr.bit_index + ", differing_bits=" + tr.differing_bits,
          }),
          el("code", { text: shortDigest(tr.modified_digest) }),
        ]),
        el("div", { className: tr.original_verified_after && sameOrig ? "tamper-box tamper-box-ok" : "tamper-box tamper-box-fail" }, [
          el("strong", { text: "3. Original After" }),
          makeBadge(
            tr.original_verified_after && sameOrig ? "UNCHANGED & VERIFIED" : "MUTATED",
            tr.original_verified_after && sameOrig ? "verified" : "error"
          ),
          el("code", { text: shortDigest(tr.original_digest_after) }),
        ]),
      ])
    );
    ledgerCard.appendChild(
      el("p", {
        className: "field-hint",
        text: "Scope note: This demonstrates detection of a single uncorrected bit flip. It does not establish resistance to a complete chain rewrite without an independent head anchor.",
      })
    );
  }

  if (entries.length > 0) {
    const tbl = el("table", { className: "data-table", attrs: { "aria-label": "Active session ledger entries" } });
    tbl.appendChild(
      el("thead", {}, [
        el("tr", {}, [
          el("th", { text: "Seq", attrs: { scope: "col" } }),
          el("th", { text: "Decision", attrs: { scope: "col" } }),
          el("th", { text: "Verdict Code", attrs: { scope: "col" } }),
          el("th", { text: "Execution", attrs: { scope: "col" } }),
          el("th", { text: "Entry Digest", attrs: { scope: "col" } }),
        ]),
      ])
    );
    const tbody = el("tbody");
    for (const e of entries.slice(-25).reverse()) {
      tbody.appendChild(
        el("tr", {}, [
          el("td", { text: "#" + e.seq }),
          el("td", {}, [makeBadge(e.decision, e.decision === "ALLOW" ? "verified" : "error")]),
          el("td", {}, [el("code", { text: e.verdict_code })]),
          el("td", { text: e.execution_status }),
          el("td", {}, [el("code", { text: shortDigest(e.entry_digest) })]),
        ])
      );
    }
    tbl.appendChild(tbody);
    ledgerCard.appendChild(el("div", { className: "table-wrap" }, [tbl]));
  } else {
    ledgerCard.appendChild(
      makeNotice(
        "No ledger entries recorded in this session yet",
        "Run an evaluation in Arena or Workbench to record real hash-chained ledger entries.",
        "info"
      )
    );
  }
  container.appendChild(ledgerCard);

  /* Section 2: Native Attestation & Receipts */
  const rcCard = el("section", { className: "card" }, [
    el("h2", { text: "Signed Receipts & Attestation Status" }),
  ]);
  if (state.attestationResult) {
    const ar = state.attestationResult;
    const e0 = ar._e0 || null;
    const e1 = ar._e1 || null;
    rcCard.appendChild(
      makeKvList([
        ["Attestation status", ar.native_attestation || (e0 ? e0.status : "UNKNOWN")],
        ["E0 Kind / Status", e0 ? e0.kind + " / " + e0.status : "n/a"],
        ["E0 Anchor", e0 ? e0.anchor : "NONE"],
        ["Signature verified", String(Boolean(ar.signature_verified))],
        ["Signer trust class", ar.signer_trust_class || "none"],
        ["E1 Enforcement", e1 ? e1.kind + " / " + e1.status : "n/a"],
        ["Artifact digest", shortDigest(ar.artifact_digest || ar.ledger_sha256)],
      ])
    );
  }
  if (receipts.length === 0) {
    rcCard.appendChild(
      el("p", {
        text: "No native receipts recorded in this session. Click 'Attest Ledger' above, or verify external receipts with `./mekreflect verify --receipt <path> --pub <mldsa87_pub.hex> --expected-artifact-sha256 <sha256>`.",
      })
    );
  } else {
    const tbl = el("table", { className: "data-table", attrs: { "aria-label": "Session receipts" } });
    tbl.appendChild(
      el("thead", {}, [
        el("tr", {}, [
          el("th", { text: "Receipt ID", attrs: { scope: "col" } }),
          el("th", { text: "Run ID", attrs: { scope: "col" } }),
          el("th", { text: "Artifact Digest", attrs: { scope: "col" } }),
          el("th", { text: "State", attrs: { scope: "col" } }),
        ]),
      ])
    );
    const tbody = el("tbody");
    for (const r of receipts) {
      tbody.appendChild(
        el("tr", {}, [
          el("td", {}, [el("code", { text: shortDigest(r.receipt_id) })]),
          el("td", {}, [el("code", { text: shortDigest(r.run_id) })]),
          el("td", {}, [el("code", { text: shortDigest(r.artifact_digest) })]),
          el("td", {}, [makeBadge(r.verification_state, r.verification_state === "VERIFIED" ? "verified" : "caution")]),
        ])
      );
    }
    tbl.appendChild(tbody);
    rcCard.appendChild(el("div", { className: "table-wrap" }, [tbl]));
  }
  container.appendChild(rcCard);

  /* Section 3: 1-Click Offline HTML5 Passport Export */
  const passCard = el("section", { className: "card" }, [
    el("h2", { text: "1-Click Offline HTML5 Passport Export" }),
    el("p", {
      className: "card-subtitle",
      text: "Exports a self-contained UTF-8 HTML5 document with zero JavaScript and a SHA-256 static style CSP hash so anyone can inspect evidence offline.",
    }),
    el("div", { className: "form-grid" }, [
      el("div", { className: "field" }, [
        el("label", { htmlFor: "passport-run-id", text: "Run or Transaction ID (32 lowercase hex)" }),
        el("input", {
          id: "passport-run-id",
          type: "text",
          className: "input mono",
          value: passportRunIdInput,
          placeholder: "Run a pipeline, benchmark, or evaluation to populate run_id",
          on: { input: (evt) => { passportRunIdInput = evt.target.value; } },
        }),
      ]),
      el("div", { className: "field" }, [
        el("label", { htmlFor: "passport-format", text: "Format" }),
        (() => {
          const s = el(
            "select",
            {
              id: "passport-format",
              className: "select",
              on: { change: (evt) => { passportFormat = evt.target.value; } },
            },
            [
              el("option", { value: "html", text: "html (zero-JS offline HTML5)" }),
              el("option", { value: "json", text: "json (canonical machine manifest)" }),
              el("option", { value: "bundle", text: "bundle (evidence archive)" }),
            ]
          );
          s.value = passportFormat;
          return s;
        })(),
      ]),
    ]),
    el("div", { className: "row-wrap" }, [
      el("button", {
        type: "button",
        id: "btn-export-passport",
        className: "btn btn-primary",
        text: "Generate Offline Passport",
        disabled: state.operationBusy || !passportRunIdInput.trim(),
        on: { click: () => actions.exportPassportForRun(passportRunIdInput.trim(), passportFormat) },
      }),
    ]),
  ]);

  if (state.passportDescriptor) {
    const pd = state.passportDescriptor;
    const safeHref = validatePassportDownloadPath(pd.passport_id, pd.download_path);
    passCard.appendChild(
      makeKvList([
        ["Passport ID", shortDigest(pd.passport_id)],
        ["Format", pd.format],
        ["Artifact digest", shortDigest(pd.artifact_digest)],
        ["Manifest digest", shortDigest(pd.manifest_digest)],
        ["Size", pd.size_bytes + " bytes"],
      ])
    );
    if (safeHref) {
      passCard.appendChild(
        el("div", { className: "row-wrap" }, [
          el("a", {
            id: "link-passport-download",
            className: "btn btn-primary",
            href: safeHref,
            download: true,
            text: "Download Verified Passport (" + pd.format.toUpperCase() + ")",
          }),
        ])
      );
    }
  }
  container.appendChild(passCard);
}
