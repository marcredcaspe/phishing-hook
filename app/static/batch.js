// Batch scan page: upload a CSV or several .eml files, show the risk profile and per-email verdicts.
(function () {
  const { $, esc, upload, busy, tierPill, dropzone, toast, ok, fail } = window.PH;
  let files = [];
  let data = null;
  let filter = "", sortKey = "index", sortDir = 1;

  function choose(list, quiet) {
    files = Array.from(list);
    const csv = files.filter((f) => /\.csv$/i.test(f.name)).length;
    const eml = files.filter((f) => /\.(eml|txt)$/i.test(f.name)).length;
    const other = files.length - csv - eml;
    let problem = "";
    if (other) problem = `${other} file(s) are neither CSV nor .eml.`;
    else if (csv && eml) problem = "Upload either one CSV file or a set of .eml files, not both.";
    else if (csv > 1) problem = "Upload one CSV file at a time.";
    else if (eml > 50) problem = `At most 50 .eml files per batch (you chose ${eml}).`;
    if (problem) {
      fail("Files not accepted", problem);
      files = [];
    }
    $("dzFile").textContent = files.length ? (files.length === 1 ? files[0].name : `${files.length} files`) : "";
    $("scanBtn").disabled = !files.length;
  }
  dropzone($("dropzone"), $("batchFiles"), choose);

  async function scan(list) {
    const btn = $("scanBtn");
    busy(btn, true, `Scanning ${list.length === 1 ? "" : list.length + " files"}...`);
    $("batchOut").innerHTML = `<section class="section"><div class="card"><p class="hint" style="margin:0"><span class="spinner"></span> Analysing emails... this can take a few seconds for large files.</p></div></section>`;
    try {
      const form = new FormData();
      list.forEach((f) => form.append("files", f, f.name));
      data = await upload("/api/batch", form);
      render();
      $("batchOut").scrollIntoView({ behavior: "smooth", block: "start" });
      const s = data.summary;
      ok("Batch scan complete", `${s.n} email(s) scanned in ${s.seconds}s · ${s.flagged} flagged (${s.tiers.CRITICAL} critical, ${s.tiers.HIGH} high, ${s.tiers.MEDIUM} medium).`,
         { action: { label: "View risk profile", onClick: () => $("batchOut").scrollIntoView({ behavior: "smooth", block: "start" }) } });
      if ((s.errors || []).length) toast({ type: "warning", title: `${s.errors.length} file(s) skipped`, message: s.errors.slice(0, 2).join(" ") + (s.errors.length > 2 ? " …" : "") });
    } catch (e) {
      $("batchOut").innerHTML = "";
      fail("Batch scan failed", e);
    } finally { busy(btn, false); btn.disabled = !files.length; }
  }
  $("scanBtn").addEventListener("click", () => files.length && scan(files));

  async function fetchFile(url, name, type) {
    const r = await fetch(url);
    if (!r.ok) throw new Error(`${name} could not be loaded (HTTP ${r.status}).`);
    const blob = await r.blob();
    return new File([blob], name, { type });
  }
  $("demoCsv") && $("demoCsv").addEventListener("click", async () => {
    try { const f = await fetchFile("/samples/demo_batch.csv", "demo_batch.csv", "text/csv"); choose([f], true); scan([f]); }
    catch (e) { fail("Could not load the demo CSV", e); }
  });
  $("demoEml") && $("demoEml").addEventListener("click", async () => {
    const names = ["01_bank_credential_phishing.eml", "02_invoice_malware_attachment.eml", "03_ceo_fraud_gift_cards.eml", "04_legitimate_registrar_notice.eml"];
    try {
      const list = await Promise.all(names.map((n) => fetchFile(`/samples/eml/${n}`, n, "message/rfc822")));
      choose(list, true); scan(list);
    } catch (e) { fail("Could not load the demo emails", e); }
  });

  const pct = (x) => (x * 100).toFixed(1) + "%";

  function hbar(rows, total, cls) {
    if (!rows.length) return `<p class="hint">none</p>`;
    const max = Math.max(...rows.map((r) => r[1]));
    return rows.map(([name, n]) => `<div class="hrow"><span class="hname" title="${esc(name)}">${esc(name)}</span>
      <span class="htrack"><span class="hfill ${cls || ""}" style="width:${(n / max) * 100}%"></span></span><span class="hval">${n}</span></div>`).join("");
  }

  function render() {
    const s = data.summary, t = s.tiers, n = s.n;
    const seg = ["CRITICAL", "HIGH", "MEDIUM", "LOW"].map((k) => t[k] ? `<span class="seg-${k}" style="flex:${t[k]}" title="${k}: ${t[k]}">${t[k] / n >= 0.06 ? `${k} ${t[k]}` : ""}</span>` : "").join("");
    const ev = s.evaluation;
    const evalCard = ev ? `
      <div class="card">
        <h2>Self-check against your labels (${ev.n} labelled emails)</h2>
        <div class="metrics small">
          <div class="tile"><div class="v">${pct(ev.accuracy)}</div><div class="k">Accuracy</div></div>
          <div class="tile"><div class="v">${pct(ev.precision)}</div><div class="k">Precision</div></div>
          <div class="tile"><div class="v">${pct(ev.recall)}</div><div class="k">Recall</div></div>
          <div class="tile"><div class="v">${ev.f1.toFixed(3)}</div><div class="k">F1-score</div></div>
          <div class="tile"><div class="v">${ev.fpr === null ? "-" : pct(ev.fpr)}</div><div class="k">False-positive rate</div></div>
        </div>
        <table class="cm"><tr><th></th><th>Predicted phishing</th><th>Predicted not phishing</th></tr>
          <tr><th>Actually phishing</th><td class="good">${ev.tp} <small>caught</small></td><td class="bad">${ev.fn} <small>missed</small></td></tr>
          <tr><th>Actually legitimate</th><td class="bad">${ev.fp} <small>false alarms</small></td><td class="good">${ev.tn} <small>correct</small></td></tr></table>
        <p class="hint">"Predicted phishing" means the verdict PHISHING / MALICIOUS. SUSPICIOUS emails count as not phishing here, but they would still get a warning banner.</p>
      </div>` : "";
    const errors = (s.errors || []).length ? `<div class="card"><h2>Files skipped (${s.errors.length})</h2><ul class="plain">${s.errors.map((e) => `<li>${esc(e)}</li>`).join("")}</ul></div>` : "";
    $("batchOut").innerHTML = `
      <section class="section reveal">
        <div class="section-title"><h2>Risk profile</h2><p>${esc(data.source)} · batch <code>${esc(data.batch_id)}</code> · ${s.seconds}s</p></div>
        <div class="metrics">
          <div class="tile"><div class="v">${n}</div><div class="k">Emails scanned</div></div>
          <div class="tile"><div class="v">${s.flagged} <small>(${s.flagged_pct}%)</small></div><div class="k">Flagged (phishing or suspicious)</div></div>
          <div class="tile"><div class="v" style="color:var(--critical)">${t.CRITICAL}</div><div class="k">CRITICAL: block</div></div>
          <div class="tile"><div class="v" style="color:var(--high)">${t.HIGH}</div><div class="k">HIGH: quarantine</div></div>
          <div class="tile"><div class="v" style="color:var(--medium)">${t.MEDIUM}</div><div class="k">MEDIUM: warn</div></div>
          <div class="tile"><div class="v" style="color:var(--low)">${t.LOW}</div><div class="k">LOW: deliver</div></div>
        </div>
        <div class="tierbar">${seg}</div>
      </section>
      <section class="section">
        <div class="api-grid even">
          <div class="card"><h2>Attack types among flagged emails</h2>${hbar(s.categories, s.flagged, "phish")}</div>
          <div class="card"><h2>Most common red flags</h2>${hbar(s.top_flags, n)}</div>
        </div>
        ${s.top_sender_domains.length ? `<div class="card"><h2>Sender domains of flagged emails</h2>${hbar(s.top_sender_domains, s.flagged, "phish")}
          <p class="hint">Candidates for a block list at the mail gateway (check each before blocking).</p></div>` : ""}
        ${evalCard}
        ${errors}
      </section>
      <section class="section">
        <div class="section-title"><h2>Every email</h2>
          <div class="btns tight" style="margin:0">
            <select id="tierFilter" class="small-select" aria-label="Filter by risk tier"><option value="">All tiers</option>
              ${["CRITICAL", "HIGH", "MEDIUM", "LOW"].map((k) => `<option>${k}</option>`).join("")}</select>
            <a class="btn ghost small" href="/api/batch/${encodeURIComponent(data.batch_id)}.csv">Download CSV</a>
          </div></div>
        <div class="card tablecard"><table class="results" id="resTable"></table></div>
      </section>`;
    $("tierFilter").addEventListener("change", (e) => { filter = e.target.value; table(); });
    table();
  }

  function table() {
    const hasLabels = data.results.some((r) => r.label !== null);
    let rows = data.results.filter((r) => !filter || r.risk_tier === filter);
    rows = rows.slice().sort((a, b) => {
      const x = a[sortKey], y = b[sortKey];
      return (x > y ? 1 : x < y ? -1 : 0) * sortDir;
    });
    const th = (k, label, cls) => `<th class="sortable ${cls || ""}" data-k="${k}">${label}${sortKey === k ? (sortDir > 0 ? " ▲" : " ▼") : ""}</th>`;
    $("resTable").innerHTML = `<tr>${th("index", "#", "num")}${th("probability", "Risk")}<th>Email</th>${th("threat_category", "Category")}<th>Red flags</th>${hasLabels ? th("correct", "Label") : ""}<th></th></tr>` +
      rows.map((r) => `<tr>
        <td class="num">${r.index}</td>
        <td>${tierPill(r.risk_tier)}<div class="prob">${(r.probability * 100).toFixed(1)}%</div></td>
        <td class="emailcell"><b>${esc(r.subject) || "<span class='hint'>(no subject)</span>"}</b><span>${esc(r.sender || r.file || "")}</span></td>
        <td>${esc(r.threat_category)}</td>
        <td class="flagcell">${r.red_flags.map((f) => `<span class="flagchip">${esc(f)}</span>`).join("")}${r.n_flags > r.red_flags.length ? `<span class="hint"> +${r.n_flags - r.red_flags.length}</span>` : ""}</td>
        ${hasLabels ? `<td>${r.label === null ? "-" : `${r.label ? "phishing" : "legit"} ${r.correct ? '<span class="ok">✓</span>' : '<span class="bad-ink">✗</span>'}`}</td>` : ""}
        <td><a class="btn ghost small" href="/incident/${r.analysis_id}" target="_blank" rel="noopener">Report</a></td></tr>`).join("") +
      (rows.length ? "" : `<tr><td colspan="7" class="hint">No emails in this tier.</td></tr>`);
    document.querySelectorAll("#resTable .sortable").forEach((h) => h.addEventListener("click", () => {
      const k = h.dataset.k;
      sortDir = sortKey === k ? -sortDir : (k === "probability" ? -1 : 1); sortKey = k; table();
    }));
  }
})();
