// Phishing Hook analyzer page: paste or upload an email, show the verdict, collect analyst feedback.
const { $, esc, post, upload, busy, tierPill, defang, dropzone, TIER_ICON, toast, ok, fail } = window.PH;
const TIER_COLOR = { LOW: "var(--low)", MEDIUM: "var(--medium)", HIGH: "var(--high)", CRITICAL: "var(--critical)" };
let lastResult = null;      // last ML result
let lastEmail = null;       // {sender, subject, body} that produced it (used for feedback + LLM)
let emlFile = null;         // chosen .eml file

function payload() {
  return { sender: $("sender").value, subject: $("subject").value, body: $("body").value };
}

function bars(items, cls) {
  if (!items.length) return `<p class="hint">none</p>`;
  const max = Math.max(...items.map(([, v]) => Math.abs(v)));
  return items.map(([name, v]) => `
    <div class="bar-row" title="${esc(name)}: ${v}">
      <code>${esc(name)}</code>
      <div class="bar ${cls}" style="width:${Math.max(4, (Math.abs(v) / max) * 100)}%"></div>
    </div>`).join("");
}

const AUTH_CLASS = (v) => (v === "pass" ? "ok" : /fail|error/.test(v) ? "bad" : "neutral");

function emailFileCard(ef) {
  if (!ef) return "";
  const h = ef.headers || {}, a = h.authentication || {};
  const auth = ["spf", "dkim", "dmarc"].map((k) => `<span class="auth auth-${AUTH_CLASS(a[k] || "none")}">${k.toUpperCase()} <b>${esc(a[k] || "none")}</b></span>`).join("");
  const att = (ef.attachments || []).length
    ? `<table class="mini"><tr><th>Attachment</th><th>Type</th><th class="num">Size</th><th>Risk</th></tr>${ef.attachments.map((x) => `
        <tr><td><code>${esc(x.filename)}</code><div class="hash" title="SHA-256">${esc(x.sha256.slice(0, 16))}…</div></td><td>${esc(x.content_type)}</td>
        <td class="num">${(x.size / 1024).toFixed(1)} KB</td><td><span class="sev sev-${esc(x.risk || "low")}">${esc(x.risk || "low")}</span></td></tr>`).join("")}</table>`
    : `<p class="hint">No attachments.</p>`;
  const origin = h.origin ? `${esc(h.origin.from || "?")}${h.origin.ip ? ` <code>${esc(h.origin.ip)}</code>` : ""}` : "-";
  return `
    <div class="card">
      <h2>Email file: headers &amp; attachments</h2>
      <div class="authrow">${auth}</div>
      <dl class="kv">
        <dt>From</dt><dd>${esc(h.from) || "-"}</dd>
        ${h.reply_to ? `<dt>Reply-To</dt><dd>${esc(h.reply_to)}</dd>` : ""}
        ${h.return_path ? `<dt>Return-Path</dt><dd>${esc(h.return_path)}</dd>` : ""}
        <dt>Date</dt><dd>${esc(h.date) || "-"}</dd>
        <dt>Route</dt><dd>${h.received_hops || 0} mail server hop(s); first: ${origin}</dd>
        <dt>Body read from</dt><dd>${esc(ef.body_source)}</dd>
      </dl>
      ${att}
    </div>`;
}

function paragraphCard(ps) {
  if (!ps) {
    return `<div class="card"><h2>Paragraph scan (padding-attack defence)</h2>
      <p class="hint" style="margin:0">Single-paragraph email: nothing to compare. The scan runs when an email has two or more paragraphs,
      to catch a malicious paragraph hidden among harmless text.</p></div>`;
  }
  const pct = (ps.max_probability * 100).toFixed(1);
  const state = ps.alert ? `<span class="sev sev-high">alert</span>` : (ps.max_probability >= ps.alert_threshold ? `<span class="sev sev-medium">already flagged</span>` : `<span class="sev sev-low">clear</span>`);
  return `<div class="card"><h2>Paragraph scan (padding-attack defence)</h2>
    <dl class="kv">
      <dt>Paragraphs scored</dt><dd>${ps.n_paragraphs}</dd>
      <dt>Most suspicious</dt><dd>Paragraph ${ps.index}: <b>${pct}%</b> phishing ${state}</dd>
      <dt>Alert level</dt><dd>${Math.round(ps.alert_threshold * 100)}% on a paragraph whose email scored below the threshold</dd>
    </dl>
    <blockquote class="para">${esc(ps.paragraph)}${ps.paragraph.length >= 400 ? "…" : ""}</blockquote></div>`;
}

function actionsCard(r) {
  const id = r.analysis_id;
  const isPhish = r.verdict.startsWith("PHISHING"), isLegit = r.verdict === "LEGITIMATE";
  const right = isPhish || isLegit ? `<button class="btn ghost small fb" data-label="${isPhish ? "phishing" : "legitimate"}" type="button">✓ Verdict is right</button>` : "";
  return `
    <div class="card actions-card">
      <div class="actions-row">
        <div>
          <h2>Analyst feedback</h2>
          <div class="btns tight" id="fbBtns">
            ${right}
            <button class="btn ghost small fb" data-label="${isPhish ? "legitimate" : "phishing"}" type="button">${isPhish ? "✗ It's actually legitimate" : "✗ It's actually phishing"}</button>
            ${!isPhish && !isLegit ? `<button class="btn ghost small fb" data-label="legitimate" type="button">It's legitimate</button>` : ""}
          </div>
          <label class="check"><input type="checkbox" id="fbKeep" checked> Keep a copy of this email so retraining can learn from it</label>
          <p class="hint" id="fbStatus" style="margin-top:6px"></p>
        </div>
        <div class="export">
          <h2>Export</h2>
          <div class="btns tight">
            <a class="btn ghost small" href="/incident/${id}" target="_blank" rel="noopener">Incident report</a>
            <a class="btn ghost small" href="/api/history/${id}.json">JSON</a>
          </div>
          <p class="hint" style="margin-top:6px">Saved as analysis <b>#${id}</b> · <a href="/history">history</a></p>
        </div>
      </div>
    </div>`;
}

function renderResult(r) {
  lastResult = r;
  const pct = (r.probability * 100).toFixed(1);
  const flags = r.red_flags.length
    ? `<ul class="flags">${r.red_flags.map((f) => `
        <li><span class="sev sev-${f.severity}">${f.severity}</span>
            <div><b>${esc(f.flag)}${f.source ? ` <span class="src">${esc(f.source)}</span>` : ""}</b><span class="d">${esc(f.detail)}</span></div></li>`).join("")}</ul>`
    : `<p class="hint">No rule-based red flags were triggered.</p>`;
  const anomaly = r.anomaly
    ? `${r.anomaly.percent}/100 <span class="hint">(Isolation Forest: how unusual this email's indicators are compared with normal mail)</span>`
    : "n/a";
  const esc_note = (r.escalations || []).length
    ? `<div class="escalation"><b>Raised from the model's ${esc(r.model_risk_tier)} tier by rule:</b><ul>${r.escalations.map((e) => `<li>${esc(e)}</li>`).join("")}</ul></div>`
    : "";
  const links = r.urls.length ? r.urls.map((u) => `<code title="Defanged so it cannot be clicked">${esc(defang(u))}</code>`).join("<br>") : "none";
  $("results").innerHTML = `
    <div class="card reveal">
      <div class="verdict">
        <div class="tier-badge tier-${r.risk_tier}" role="img" aria-label="Risk tier ${r.risk_tier}">
          <div class="icon">${TIER_ICON[r.risk_tier]}</div><div class="t">${r.risk_tier} RISK</div>
        </div>
        <div>
          <h3>${esc(r.verdict)}</h3>
          <p class="action"><b>Recommended action:</b> ${esc(r.recommended_action)}</p>
          <div class="meter"><span style="width:${pct}%;background:${TIER_COLOR[r.risk_tier]};color:${TIER_COLOR[r.risk_tier]}"></span></div>
          <div class="meter-label"><span>ML phishing probability (threshold ${r.threshold})</span><b>${pct}%</b></div>
        </div>
      </div>
      ${esc_note}
    </div>
    ${actionsCard(r)}
    ${emailFileCard(r.email_file)}
    <div class="card">
      <h2>Threat assessment</h2>
      <dl class="kv">
        <dt>Threat category</dt><dd>${esc(r.threat_category)}</dd>
        <dt>Inherent severity</dt><dd>${esc(r.inherent_severity)}</dd>
        <dt>MITRE ATT&amp;CK</dt><dd>${esc(r.mitre_attack)}</dd>
        <dt>Category evidence</dt><dd>${r.category_evidence.length ? r.category_evidence.map((e) => `<code>${esc(e)}</code>`).join(", ") : "-"}</dd>
        <dt>Anomaly score</dt><dd>${anomaly}</dd>
        <dt>Links found</dt><dd>${links}</dd>
      </dl>
    </div>
    <div class="card">
      <h2>Red flags (${r.red_flags.length})</h2>
      ${flags}
    </div>
    ${paragraphCard(r.paragraph_scan)}
    <div class="card">
      <h2>Why the model decided this (explainability)</h2>
      <div class="contrib">
        <div><h4>Pushed toward PHISHING</h4>${bars(r.explanation.toward_phishing, "phish")}</div>
        <div><h4>Pushed toward LEGITIMATE</h4>${bars(r.explanation.toward_legitimate.map(([n, v]) => [n, Math.abs(v)]), "legit")}</div>
      </div>
      <p class="hint">Each bar is the token's TF-IDF weight × the model coefficient (its contribution to the log-odds).
        <code>urltoken</code>, <code>moneytoken</code>, <code>numtoken</code> stand for any link, money amount or number.</p>
    </div>
    <div class="card">
      <h2>Incident response playbook</h2>
      <ol class="playbook">${r.playbook.map((p) => `<li>${esc(p)}</li>`).join("")}</ol>
    </div>
    <div id="llmArea"></div>`;
  document.querySelectorAll("#fbBtns .fb").forEach((b) => b.addEventListener("click", () => sendFeedback(b)));
}

async function sendFeedback(btn) {
  if (!lastResult) return;
  const label = btn.dataset.label;
  document.querySelectorAll("#fbBtns .fb").forEach((b) => (b.disabled = true));
  try {
    const res = await post("/api/feedback", { analysis_id: lastResult.analysis_id, label, keep_text: $("fbKeep").checked, ...(lastEmail || {}) });
    const words = { correct: "Thanks: verdict confirmed as correct.", false_positive: "Recorded as a FALSE POSITIVE (model flagged a legitimate email).",
                    false_negative: "Recorded as a MISSED ATTACK (model let a phishing email through)." };
    $("fbStatus").innerHTML = `<span class="ok">${words[res.outcome] || "Saved."}</span>` +
      (res.kept_for_training ? " The email will be added to the training data the next time you run <code>retrain_model.bat</code>." : "");
    btn.classList.add("chosen");
    ok("Feedback saved", (words[res.outcome] || "Saved.") + (res.kept_for_training ? " The email will be used at the next retraining." : ""));
  } catch (e) {
    $("fbStatus").innerHTML = `<span class="error-inline">${esc(e.message)}</span>`;
    document.querySelectorAll("#fbBtns .fb").forEach((b) => (b.disabled = false));
    fail("Feedback not saved", e);
  }
}

function renderLLM(res) {
  const area = $("llmArea") || (() => { const d = document.createElement("div"); d.id = "llmArea"; $("results").appendChild(d); return d; })();
  if (!res.ok) { area.innerHTML = `<div class="card llm-box"><h2>AI analyst (LLM)</h2><p class="error">${esc(res.error)}</p></div>`; return; }
  const a = res.analysis || {};
  const list = (x) => (Array.isArray(x) && x.length ? x : []);
  area.innerHTML = `
    <div class="card llm-box reveal">
      <h2>AI analyst (LLM) <span class="tag">${esc(res.provider)}</span><span class="tag">${esc(res.model)}</span></h2>
      <dl class="kv">
        <dt>LLM verdict</dt><dd><b>${esc(a.verdict)}</b> (confidence: ${esc(a.confidence)})
          ${a.agrees_with_model === false ? ' · <span class="sev sev-medium">disagrees with ML model, review manually</span>' : ""}</dd>
        <dt>Attack type</dt><dd>${esc(a.attack_type)}</dd>
        <dt>Impersonating</dt><dd>${esc(a.impersonated_entity)}</dd>
        <dt>Tactics</dt><dd>${list(a.social_engineering_tactics).map(esc).join(", ") || "-"}</dd>
      </dl>
      <div class="llm-explain">${esc(a.user_friendly_explanation)}</div>
      <h2 style="margin-top:14px">Key indicators</h2>
      <ul>${list(a.key_indicators).map((k) => `<li><b>${esc(k.indicator)}</b> - ${esc(k.why_it_matters)}</li>`).join("")}</ul>
      <h2>Recommended actions</h2>
      <ol class="playbook">${list(a.recommended_actions).map((x) => `<li>${esc(x)}</li>`).join("")}</ol>
      <details><summary>Show the redacted prompt that was sent</summary><pre>${esc(res.redacted_prompt_preview)}</pre></details>
    </div>`;
  area.scrollIntoView({ behavior: "smooth", block: "start" });
}

const goTo = (id) => () => { const el = $(id); if (el) el.scrollIntoView({ behavior: "smooth", block: "start" }); };


// scroll the workspace into view when results appear on small screens
const scrollToResults = () => { if (window.innerWidth < 980) $("results").scrollIntoView({ behavior: "smooth", block: "start" }); };

// ---- paste mode ----
$("sample").addEventListener("change", (e) => {
  const s = window.SAMPLES[e.target.value];
  if (!s) return;
  $("sender").value = s.sender; $("subject").value = s.subject; $("body").value = s.body;
});

$("analyzeBtn").addEventListener("click", async () => {
  const btn = $("analyzeBtn"); busy(btn, true, "Analyzing...");
  try { lastEmail = payload(); const r = await post("/api/analyze", lastEmail); renderResult(r); scrollToResults(); }
  catch (e) { fail("Analysis failed", e); }
  finally { busy(btn, false); }
});

const KEY_PROBLEM = /api key|apikey|unauthor|permission|forbidden|401|403|invalid.*key|key.*invalid/i;

$("llmBtn").addEventListener("click", async () => {
  const btn = $("llmBtn");
  // 1) Is an AI analyst set up at all? Say so immediately instead of failing at the bottom of the page.
  let s;
  try { s = await getSettings(); } catch (e) { fail("AI analyst unavailable", e); return; }
  if (!s.api_key_masked) {
    fail("AI analyst isn't set up", "No API key has been added yet. Add one in AI analyst settings, then try again. The ML verdict works without it.",
         { action: { label: "Open AI analyst settings", onClick: openSettings }, onClose: (byAction) => { if (!byAction) nudgeGear(); } });
    return;
  }
  const email = payload();
  if (!email.subject.trim() && !email.body.trim()) { fail("AI analyst failed", "Paste an email subject or body first."); return; }
  busy(btn, true, "Asking AI analyst...");
  try {
    const same = lastEmail && JSON.stringify(email) === JSON.stringify(lastEmail);
    if (!lastResult || !same) { lastEmail = email; renderResult(await post("/api/analyze", email)); }
    const res = await post("/api/llm", { ...lastEmail, analysis_id: lastResult.analysis_id });
    renderLLM(res);
    if (res.ok) {
      const a = res.analysis || {};
      ok("AI analyst finished", `${esc(res.provider)} says: ${esc(a.verdict || "see analysis")}${a.agrees_with_model === false ? " (disagrees with the ML model, review manually)" : ""}.`,
         { html: true, action: { label: "View AI analysis", onClick: goTo("llmArea") } });
    } else {
      fail("AI analyst failed", res.error, KEY_PROBLEM.test(res.error || "") ? { action: { label: "Check AI analyst settings", onClick: openSettings } } : {});
    }
  } catch (e) {
    renderLLM({ ok: false, error: e.message });
    fail("AI analyst failed", e);
  } finally { busy(btn, false); }
});

function emptyState() {
  return `<div class="card empty"><div class="ring">${document.querySelector(".brand svg").outerHTML.replace('aria-hidden="true"', 'aria-hidden="true" class="empty-logo"')}</div>
    <p>Load a demo email, paste one or upload an .eml file, then click <b style="color:var(--ink)">Analyze</b>.</p></div>`;
}

$("clearBtn").addEventListener("click", () => {
  ["sender", "subject", "body"].forEach((id) => ($(id).value = ""));
  $("sample").value = ""; lastResult = null; lastEmail = null;
  $("results").innerHTML = emptyState();
  ok("Workspace cleared", "The form and the result panel are empty. Saved analyses stay in History.");
});

// ---- .eml upload mode ----
document.querySelectorAll(".seg").forEach((b) => b.addEventListener("click", () => {
  document.querySelectorAll(".seg").forEach((x) => { x.classList.toggle("active", x === b); x.setAttribute("aria-selected", x === b); });
  $("pasteMode").hidden = b.dataset.mode !== "paste";
  $("fileMode").hidden = b.dataset.mode !== "file";
}));

function chooseFile(file, quiet) {
  if (file && !/\.(eml|txt)$/i.test(file.name)) {
    fail("Wrong file type", `"${file.name}" is not an .eml file. Save the email as .eml (Gmail: ⋮ → Download message) and try again.`);
    file = null;
  } else if (file && file.size > 10 * 1024 * 1024) {
    fail("File too large", `"${file.name}" is ${(file.size / 1048576).toFixed(1)} MB; the limit is 10 MB.`);
    file = null;
  }
  emlFile = file;
  $("dzFile").textContent = file ? `${file.name} · ${(file.size / 1024).toFixed(1)} KB` : "";
  $("analyzeEmlBtn").disabled = !file;
}
dropzone($("dropzone"), $("emlFile"), (files) => chooseFile(files[0]));

async function analyzeEml(file) {
  const btn = $("analyzeEmlBtn"); busy(btn, true, "Analyzing...");
  try {
    const form = new FormData(); form.append("file", file, file.name);
    const r = await upload("/api/analyze-eml", form);
    lastEmail = r.parsed || null;
    if (lastEmail) { $("sender").value = lastEmail.sender; $("subject").value = lastEmail.subject; $("body").value = lastEmail.body; }
    renderResult(r); scrollToResults();
  } catch (e) { fail("Email file analysis failed", e); }
  finally { busy(btn, false); btn.disabled = !emlFile; }
}
$("analyzeEmlBtn").addEventListener("click", () => emlFile && analyzeEml(emlFile));

document.querySelectorAll(".demo-eml").forEach((b) => b.addEventListener("click", async () => {
  try {
    const blob = await (await fetch(`/samples/eml/${encodeURIComponent(b.dataset.file)}`)).blob();
    const file = new File([blob], b.dataset.file, { type: "message/rfc822" });
    chooseFile(file, true); analyzeEml(file);
  } catch (e) { fail("Could not load the demo email", e); }
}));

// ---- AI analyst settings (opened from the workspace header chip or the ⚙ next to "Ask AI analyst") ----
const PROVIDER_NAME = { gemini: "Gemini", openai: "OpenAI", anthropic: "Claude" };
async function getSettings() {
  const r = await fetch("/api/settings");
  if (!r.ok) throw new Error(`Could not read AI analyst settings (HTTP ${r.status}).`);
  const s = await r.json();
  window.LLM_DEFAULTS = s.defaults;
  updateStatus(s);
  return s;
}
function updateStatus(s) {
  const ready = !!s.api_key_masked;
  $("aiDot").classList.toggle("off", !ready);
  $("aiStatusText").textContent = ready ? `AI analyst · ${PROVIDER_NAME[s.provider] || s.provider} ready` : "AI analyst · not set up";
  $("aiStatus").title = ready ? `AI analyst uses ${PROVIDER_NAME[s.provider] || s.provider} (${s.model}). Click to change.` : "No AI analyst API key yet. Click to set one up.";
}
function fillForm(s) {
  $("provider").value = s.provider; $("model").value = s.model;
  $("keyStatus").innerHTML = s.api_key_masked
    ? `<span class="dot"></span> API key loaded: <code>${esc(s.api_key_masked)}</code>`
    : `<span class="dot off"></span> No API key set yet.`;
  ["provider", "model", "apikey", "saveSettings"].forEach((id) => { $(id).disabled = !s.can_edit; });
}
async function openSettings() {
  try { fillForm(await getSettings()); }
  catch (e) { fail("Could not open AI analyst settings", e); return; }
  $("settingsModal").classList.add("open");
  setTimeout(() => $("apikey").focus(), 50);
}
const closeSettings = () => $("settingsModal").classList.remove("open");
function nudgeGear() {
  const g = $("aiSettingsBtn"); g.classList.remove("attention"); void g.offsetWidth; g.classList.add("attention");
  clearTimeout(nudgeGear.t); nudgeGear.t = setTimeout(() => g.classList.remove("attention"), 3200);
}
$("aiStatus").addEventListener("click", openSettings);
$("aiSettingsBtn").addEventListener("click", openSettings);
$("closeSettings").addEventListener("click", closeSettings);
$("settingsModal").addEventListener("click", (e) => { if (e.target === $("settingsModal")) closeSettings(); });
document.addEventListener("keydown", (e) => { if (e.key === "Escape" && $("settingsModal").classList.contains("open")) closeSettings(); });
$("provider").addEventListener("change", (e) => { if (window.LLM_DEFAULTS) $("model").value = window.LLM_DEFAULTS[e.target.value]; });
$("saveSettings").addEventListener("click", async () => {
  const btn = $("saveSettings");
  const data = { provider: $("provider").value, model: $("model").value.trim() };
  const newKey = $("apikey").value.trim();
  if (newKey) data.api_key = newKey;
  busy(btn, true, "Saving...");
  try {
    await post("/api/settings", data);
    $("apikey").value = "";
    const s = await getSettings();
    fillForm(s);
    if (s.api_key_masked) {
      ok("AI analyst settings saved", `${PROVIDER_NAME[s.provider] || s.provider} · ${s.model || "default model"} · key ${s.api_key_masked}. You can now click Ask AI analyst.`);
      closeSettings();
    } else {
      toast({ type: "warning", title: "Saved, but no API key yet", message: "The provider was saved. Paste an API key, then Save again to turn on the AI analyst." });
    }
  } catch (e) { fail("Settings not saved", e); }
  finally { busy(btn, false); }
});
getSettings().catch(() => { $("aiStatusText").textContent = "AI analyst · unknown"; });
