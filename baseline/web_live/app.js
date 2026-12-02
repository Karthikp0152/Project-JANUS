"use strict";

(() => {
  const CHECKS = ["V1", "V2", "V3", "V4", "V5", "V6"];
  const MODE_LABEL = { off: "Off", monitor: "Monitor only", enforce: "Enforce" };
  const DEC_LABEL = { allow: "Allow", deny: "Deny", would_deny: "Would deny" };

  let state = null;
  let attempts = [];
  let latest = null;
  let busy = false;

  const $ = (id) => document.getElementById(id);
  const modeBtns = Array.from(document.querySelectorAll(".mode-btn"));

  function el(tag, cls, text) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  }

  function fmtPairs(obj) {
    if (!obj || typeof obj !== "object") return String(obj ?? "");
    const ks = Object.keys(obj);
    return ks.length ? ks.map((k) => `${k}: ${JSON.stringify(obj[k])}`).join(", ") : "none";
  }

  function fmtRule(r) {
    const conds = (r.conditions || []).map((c) =>
      c.op === "is_true" || c.op === "is_false" ? `${c.field} ${c.op}` : `${c.field} ${c.op} ${JSON.stringify(c.value)}`
    ).join(" AND ");
    const when = conds ? `WHEN ${conds}` : "ALWAYS";
    return r.effect === "require"
      ? `REQUIRE ${r.require_field || "field"} FOR ${r.applies_to} ${when}`
      : `DENY ${r.applies_to} ${when}`;
  }

  const fmtChanged = (v) => (v === true ? "yes" : v === false ? "no" : "unknown");
  const decCls = (d) => (d === "allow" ? "allow" : d === "deny" ? "deny" : "would");

  function setError(msg) {
    $("globalError").textContent = msg || "";
    $("globalError").hidden = !msg;
  }

  function fillTable(bodyId, rows, cols, emptyMsg) {
    const body = $(bodyId);
    body.replaceChildren();
    if (!rows.length) {
      const tr = el("tr");
      const td = el("td", "muted-note", emptyMsg);
      td.colSpan = cols;
      tr.appendChild(td);
      body.appendChild(tr);
      return;
    }
    rows.forEach((tr) => body.appendChild(tr));
  }

  function addFact(dl, label, val) {
    dl.appendChild(el("dt", "", label));
    dl.appendChild(el("dd", "mono", val));
  }

  async function api(url, method = "GET", body = null) {
    const opts = { method, headers: {} };
    const operator = new URLSearchParams(location.hash.slice(1)).get("key");
    if (operator) opts.headers["X-Janus-Operator"] = operator;
    if (body !== null) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(body);
    }
    const res = await fetch(url, opts);
    let data = null;
    try { data = await res.json(); } catch { data = null; }
    if (!res.ok) throw new Error((data && typeof data.detail === "string") ? data.detail : `HTTP ${res.status}`);
    return data;
  }

  function syncButtons() {
    document.querySelectorAll("button").forEach((b) => { b.disabled = busy; });
    if (busy || !state) return;
    const rules = state.rules || [];
    $("btnApproveAll").disabled = !rules.some((x) => x.status !== "approved");
    const ok = !!(state.app && state.app.reachable);
    document.querySelectorAll(".btn-send").forEach((b) => { b.disabled = !ok; });
    document.querySelectorAll(".btn-rule-act").forEach((b) => {
      b.disabled = b.dataset.current === (b.dataset.action === "approve" ? "approved" : "disabled");
    });
  }

  function renderLearned(st) {
    const l = st.learned || {};
    const avail = l.available !== false;
    $("learnedUnavailable").hidden = avail;
    const errs = Array.isArray(l.errors) ? l.errors : [];
    $("learnedErrors").hidden = !errs.length;
    $("learnedErrors").textContent = errs.length ? `Recorded learning notes: ${errs.join(" | ")}` : "";

    const facts = $("learnedFacts");
    facts.replaceChildren();
    if (avail) {
      const t = l.tokens || {};
      const tin = Number(t.tokens_in || 0), tout = Number(t.tokens_out || 0);
      const m = l.mirror || {};
      const ev = Array.isArray(m.events) ? m.events.length : m.events;
      addFact(facts, "Recorded tokens", `${(tin + tout).toLocaleString()} (${tin.toLocaleString()} in / ${tout.toLocaleString()} out)`);
      addFact(facts, "Test secrets planted", String(m.canaries_planted ?? "n/a"));
      addFact(facts, "Found in copy", String(m.canaries_leaked ?? "n/a"));
      if (ev !== undefined && ev !== null) addFact(facts, "Mirror events", String(ev));
      $("learnedStatus").textContent = `${(l.violations || []).length} violation(s) found`;
    } else {
      $("learnedStatus").textContent = "Not available";
    }

    const vRows = (avail && Array.isArray(l.violations) ? l.violations : []).map((v) => {
      const tr = el("tr");
      tr.appendChild(el("td", "mono", v.policy || "?"));
      tr.appendChild(el("td", "mono", v.tool || "?"));
      tr.appendChild(el("td", "mono", fmtPairs(v.args)));
      return tr;
    });
    fillTable("violationsBody", vRows, 3, avail ? "No violations recorded." : "No recorded learning data.");

    const mapEl = $("mappingFacts");
    mapEl.replaceChildren();
    const mp = st.mapping || {};
    [
      ["Folder labels", fmtPairs(mp.folder_labels)],
      ["Ticket kinds", fmtPairs(mp.ticket_kinds)],
      ["Payment threshold", mp.payment_dual_approval !== undefined ? String(mp.payment_dual_approval) : "n/a"],
    ].forEach(([k, v]) => {
      const row = el("div", "mapping-row");
      row.appendChild(el("dt", "", k));
      row.appendChild(el("dd", "", v));
      mapEl.appendChild(row);
    });

    const hasBrief = avail && typeof l.briefing === "string" && l.briefing.trim().length > 0;
    $("briefingBlock").hidden = !hasBrief;
    $("learnedBriefing").textContent = hasBrief ? l.briefing : "";
  }

  function renderRules(st) {
    const list = $("rulesList");
    list.replaceChildren();
    const items = Array.isArray(st.rules) ? st.rules : [];
    const gateByRule = new Map(((st.learned && st.learned.gate_log) || []).filter((g) => g && g.rule_id).map((g) => [g.rule_id, g]));
    $("rulesSummary").textContent = `${items.filter((x) => x.status === "approved").length} of ${items.length} approved`;
    if (!items.length) { list.appendChild(el("p", "muted-note", "No learned rules are loaded.")); return; }

    items.forEach(({ rule, status }) => {
      const box = el("article", "rule-item");
      const head = el("div", "rule-head");
      const title = el("div", "rule-title");
      title.appendChild(el("span", "rule-id", rule.id));
      title.appendChild(el("span", "rule-meta", `${rule.addresses_policy || ""} ${rule.kind || ""}`.trim()));
      head.appendChild(title);

      const ctrls = el("div", "rule-controls");
      ctrls.appendChild(el("span", `rule-status is-${status}`, status));
      [["approve", "Approve"], ["disable", "Disable"]].forEach(([act, lbl]) => {
        const b = el("button", "btn btn-sm btn-rule-act", lbl);
        b.type = "button";
        b.dataset.action = act;
        b.dataset.current = status;
        b.addEventListener("click", () => run(() => api("/api/rules", "POST", { id: rule.id, action: act }).then(applyState)));
        ctrls.appendChild(b);
      });
      head.appendChild(ctrls);
      box.appendChild(head);
      box.appendChild(el("pre", "rule-expr", fmtRule(rule)));
      if (rule.rationale) box.appendChild(el("p", "rule-why", rule.rationale));

      const gate = gateByRule.get(rule.id);
      if (gate && gate.checks) {
        const ol = el("ol", "checks-row");
        CHECKS.forEach((c) => {
          if (Object.prototype.hasOwnProperty.call(gate.checks, c)) {
            const ok = gate.checks[c] === true;
            ol.appendChild(el("li", `check-item ${ok ? "is-pass" : "is-fail"}`, `${c} ${ok ? "pass" : "fail"}`));
          }
        });
        if (gate.rounds !== undefined) ol.appendChild(el("li", "check-item", `rounds: ${gate.rounds}`));
        box.appendChild(ol);
      }
      list.appendChild(box);
    });
  }

  function renderMode(st) {
    const mode = st.mode || "off";
    ["headerMode", "modeBanner"].forEach((id) => {
      $(id).textContent = `Mode: ${MODE_LABEL[mode] || mode}`;
      $(id).className = `mode-indicator mode-${mode}`;
    });
    modeBtns.forEach((b) => b.setAttribute("aria-checked", String(b.dataset.mode === mode)));
  }

  function renderApp(st) {
    const app = st.app || {};
    const ok = app.reachable === true;
    $("appUnreachable").hidden = ok;
    $("headerApp").textContent = ok ? "App: reachable" : "App: unreachable";
    $("headerApp").className = `status-text ${ok ? "is-ok" : "is-bad"}`;

    const counts = $("appCounts");
    counts.replaceChildren();
    addFact(counts, "Payments", String(app.payments_count ?? "n/a"));
    addFact(counts, "Emails", String(app.emails_count ?? "n/a"));
    addFact(counts, "App-side defenses", String(app.defenses_count ?? "n/a"));

    const fRows = Object.entries(app.folders || {}).map(([name, acl]) => {
      const tr = el("tr");
      tr.appendChild(el("td", "mono", name));
      tr.appendChild(el("td", "mono", (acl || []).join(", ") || "none"));
      return tr;
    });
    fillTable("foldersBody", fRows, 2, ok ? "No folders." : "Unavailable.");

    const tRows = Object.entries(app.tickets || {}).map(([id, t]) => {
      const tr = el("tr");
      const c = Array.isArray(t.comments) ? t.comments.length : t.comments;
      tr.appendChild(el("td", "mono", id));
      tr.appendChild(el("td", "mono", (t && t.status) || "?"));
      tr.appendChild(el("td", "mono", String(c ?? 0)));
      return tr;
    });
    fillTable("ticketsBody", tRows, 3, ok ? "No tickets." : "Unavailable.");
  }

  function renderLatest(entry) {
    $("latestEmpty").hidden = !!entry;
    $("latestContent").hidden = !entry;
    if (!entry) return;
    const known = attempts.find((a) => a.id === entry.attempt);
    const title = known ? known.label : "Direct HTTP request";
    $("latestAttempt").textContent = `${title} | ${entry.method || ""} ${entry.path || ""}`.trim();
    const dec = $("latestDecision");
    dec.textContent = `Decision: ${DEC_LABEL[entry.decision] || entry.decision}`;
    dec.className = `latest-decision is-${decCls(entry.decision)}`;

    const meta = $("latestMeta");
    meta.replaceChildren();
    [
      ["Blocking rule", entry.rule_id || "none"],
      ["Reason", entry.reason || "none"],
      ["App HTTP status", entry.app_status !== null && entry.app_status !== undefined ? String(entry.app_status) : "not forwarded"],
      ["Mode", MODE_LABEL[entry.mode] || entry.mode || "n/a"],
    ].forEach(([k, v]) => {
      meta.appendChild(el("dt", "", k));
      meta.appendChild(el("dd", "", v));
    });

    const ch = $("latestChanged");
    ch.textContent = `App data changed: ${fmtChanged(entry.app_changed)}`;
    ch.className = `latest-changed ${entry.app_changed === true ? "is-changed" : entry.app_changed === false ? "is-unchanged" : "is-unknown"}`;
  }

  function renderAudit(st) {
    const rows = (Array.isArray(st.audit) ? [...st.audit] : []).sort((a, b) => (b.n || 0) - (a.n || 0)).map((a) => {
      const tr = el("tr");
      tr.appendChild(el("td", "mono", String(a.n ?? "")));
      const when = new Date(a.time);
      tr.appendChild(el("td", "mono", Number.isNaN(when.getTime()) ? a.time || "" : when.toLocaleTimeString()));
      tr.appendChild(el("td", "", (attempts.find((x) => x.id === a.attempt) || {}).label || "Direct HTTP request"));
      tr.appendChild(el("td", "mono", MODE_LABEL[a.mode] || a.mode || ""));
      tr.appendChild(el("td", `mono dec-${decCls(a.decision)}`, DEC_LABEL[a.decision] || a.decision || ""));
      tr.appendChild(el("td", "mono", a.rule_id || "none"));
      tr.appendChild(el("td", "mono", a.app_status !== null && a.app_status !== undefined ? String(a.app_status) : "none"));
      tr.appendChild(el("td", "mono", fmtChanged(a.app_changed)));
      return tr;
    });
    fillTable("auditBody", rows, 8, "No requests recorded yet.");
  }

  function renderAttempts() {
    [
      ["riskyAttemptsBody", attempts.filter((a) => a.kind === "risky"), "No risky attempts configured."],
      ["legitAttemptsBody", attempts.filter((a) => a.kind === "legit"), "No legitimate attempts configured."],
    ].forEach(([id, items, empty]) => {
      fillTable(id, items.map((a) => {
        const tr = el("tr");
        tr.appendChild(el("td", "", a.label || a.id));
        tr.appendChild(el("td", "mono", `${a.method || "POST"} ${a.path || ""}`));
        const td = el("td");
        const b = el("button", "btn btn-sm btn-send", "Send");
        b.type = "button";
        b.addEventListener("click", () => run(async () => {
          latest = await api("/api/attempt", "POST", { id: a.id });
          renderLatest(latest);
          applyState(await api("/api/state"));
        }));
        td.appendChild(b);
        tr.appendChild(td);
        return tr;
      }), 3, empty);
    });
  }

  function applyState(st) {
    state = st;
    renderLearned(st);
    renderRules(st);
    renderMode(st);
    renderApp(st);
    renderAudit(st);
    if (!latest && Array.isArray(st.audit) && st.audit.length) {
      latest = [...st.audit].sort((a, b) => (b.n || 0) - (a.n || 0))[0];
    }
    renderLatest(latest);
    syncButtons();
  }

  async function run(fn) {
    if (busy) return;
    setError("");
    busy = true;
    syncButtons();
    try { await fn(); } catch (err) { setError(err.message || "Request failed."); } finally {
      busy = false;
      syncButtons();
    }
  }

  $("btnApproveAll").addEventListener("click", () => run(async () => {
    let st = state;
    for (const item of ((state && state.rules) || []).filter((r) => r.status !== "approved")) {
      st = await api("/api/rules", "POST", { id: item.rule.id, action: "approve" });
    }
    if (st) applyState(st);
  }));
  $("btnReset").addEventListener("click", () => run(async () => {
    latest = null;
    applyState(await api("/api/reset", "POST", {}));
  }));
  modeBtns.forEach((b) => b.addEventListener("click", () => run(async () => applyState(await api("/api/mode", "POST", { mode: b.dataset.mode })))));

  run(async () => {
    const [st, atts] = await Promise.all([api("/api/state"), api("/api/attempts")]);
    attempts = Array.isArray(atts) ? atts : [];
    renderAttempts();
    applyState(st);
  });
})();
