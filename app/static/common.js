// Shared helpers for Phishing Hook pages (vanilla JS, no external libraries -> works offline)
window.PH = (function () {
  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const TIER_ICON = { LOW: "✔", MEDIUM: "⚠", HIGH: "⛔", CRITICAL: "☠" };

  async function parse(r) {
    let j = {};
    try { j = await r.json(); } catch (e) { j = { error: `Server returned HTTP ${r.status}` }; }
    if (!r.ok) throw new Error(j.error || `HTTP ${r.status}`);
    return j;
  }
  const post = (url, data) => fetch(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(data || {}) }).then(parse);
  const upload = (url, form) => fetch(url, { method: "POST", body: form }).then(parse);

  function busy(btn, on, label) {
    if (!btn) return;
    btn.disabled = on;
    if (on) { btn.dataset.label = btn.innerHTML; btn.innerHTML = `<span class="spinner"></span>${label}`; }
    else if (btn.dataset.label) { btn.innerHTML = btn.dataset.label; }
  }
  const tierPill = (t) => `<span class="tier-pill tp-${esc(t)}">${TIER_ICON[t] || ""} ${esc(t)}</span>`;

  // Turn a link into a non-clickable, "defanged" indicator (security reporting convention)
  const defang = (u) => String(u || "").replace(/^http/i, "hxxp").replace(/\./g, "[.]");

  // Drag-and-drop helper: highlights the zone and hands dropped files to `onFiles`
  function dropzone(zone, input, onFiles) {
    if (!zone) return;
    ["dragenter", "dragover"].forEach((ev) => zone.addEventListener(ev, (e) => { e.preventDefault(); zone.classList.add("over"); }));
    ["dragleave", "drop"].forEach((ev) => zone.addEventListener(ev, (e) => { e.preventDefault(); zone.classList.remove("over"); }));
    zone.addEventListener("drop", (e) => { if (e.dataTransfer.files.length) onFiles(e.dataTransfer.files); });
    input.addEventListener("change", () => { if (input.files.length) onFiles(input.files); });
  }
  // ---- Pop-up messages ------------------------------------------------------------------
  // toast({ type: "success" | "error" | "warning" | "info", title, message, action: { label, onClick, danger }, onClose })
  // Every user action reports its outcome. Successes and notes appear in the top-right corner and close by
  // themselves. Failures, warnings and confirmations open a box in the middle of the screen that stays until the
  // user closes it with ×, Esc or its action button; several of those queue and appear one after another.
  const TOAST_ICON = {
    success: '<path d="M5 12.5 10 17l9-10"/>',
    error: '<path d="M7 7l10 10M17 7 7 17"/>',
    warning: '<path d="M12 8v5M12 16.5v.5"/><path d="M10.3 3.9 2.6 17.4A2 2 0 0 0 4.3 20.4h15.4a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0Z"/>',
    info: '<circle cx="12" cy="12" r="9"/><path d="M12 11v6M12 7.5v.5"/>',
  };
  const queue = [];
  let current = null, lastFocus = null;
  function overlay() {
    let o = document.getElementById("popupOverlay");
    if (!o) {
      o = document.createElement("div");
      o.id = "popupOverlay"; o.className = "popup-overlay";
      document.body.appendChild(o);
    }
    return o;
  }
  function show(o) {
    const type = TOAST_ICON[o.type] ? o.type : "info";
    const host = overlay();
    const el = document.createElement("div");
    el.className = `popup popup-${type}`;
    el.setAttribute("role", type === "error" || type === "warning" ? "alertdialog" : "dialog");
    el.setAttribute("aria-modal", "true");
    el.setAttribute("aria-labelledby", "popupTitle");
    el.innerHTML = `
      <button type="button" class="popup-close" aria-label="Close message">×</button>
      <div class="popup-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${TOAST_ICON[type]}</svg></div>
      <h3 id="popupTitle">${esc(o.title || { success: "Success", error: "Failed", warning: "Please confirm", info: "Note" }[type])}</h3>
      ${o.message ? `<p>${o.html ? o.message : esc(o.message)}</p>` : ""}
      ${o.action ? `<div class="popup-actions"><button type="button" class="btn ${o.action.danger ? "danger-solid" : "accent"} popup-action">${esc(o.action.label)}</button></div>` : ""}
      ${queue.length ? `<div class="popup-more">${queue.length} more message${queue.length > 1 ? "s" : ""} after this one</div>` : ""}`;
    const close = () => {
      if (current !== el) return;
      current = null;
      el.remove();
      if (o.onClose) setTimeout(() => o.onClose(!!el._byAction), 0);
      if (queue.length) show(queue.shift());
      else { host.classList.remove("open"); if (lastFocus && lastFocus.focus) lastFocus.focus(); }
    };
    el.querySelector(".popup-close").addEventListener("click", close);
    if (o.action) el.querySelector(".popup-action").addEventListener("click", () => { el._byAction = true; close(); o.action.onClick && o.action.onClick(); });
    el._close = close;
    host.innerHTML = "";
    host.appendChild(el);
    host.classList.add("open");
    current = el;
    (el.querySelector(".popup-action") || el.querySelector(".popup-close")).focus();
  }
  function centred(o) {
    if (current) { queue.push(o); const more = current.querySelector(".popup-more"); if (more) more.textContent = `${queue.length} more message${queue.length > 1 ? "s" : ""} after this one`; else current.insertAdjacentHTML("beforeend", `<div class="popup-more">1 more message after this one</div>`); }
    else { lastFocus = document.activeElement; show(o); }
  }

  // Corner pop-up for successes and notes: closes by itself after a few seconds (pauses while hovered).
  function cornerHost() {
    let host = document.getElementById("toasts");
    if (!host) { host = document.createElement("div"); host.id = "toasts"; host.className = "toasts"; document.body.appendChild(host); }
    return host;
  }
  function corner(o) {
    const type = o.type === "info" ? "info" : "success";
    const timeout = o.timeout ?? 4500;
    const el = document.createElement("div");
    el.className = `toast toast-${type}`;
    el.setAttribute("role", "status");
    el.innerHTML = `
      <div class="toast-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${TOAST_ICON[type]}</svg></div>
      <div class="toast-body">
        <b>${esc(o.title || (type === "success" ? "Success" : "Note"))}</b>
        ${o.message ? `<span>${o.html ? o.message : esc(o.message)}</span>` : ""}
        ${o.action ? `<button type="button" class="toast-action">${esc(o.action.label)}</button>` : ""}
      </div>
      <button type="button" class="toast-close" aria-label="Dismiss notification">×</button>
      <i class="toast-timer" style="animation-duration:${timeout}ms"></i>`;
    let timer = null, left = timeout, started = Date.now();
    const close = () => { clearTimeout(timer); el.classList.add("leaving"); setTimeout(() => el.remove(), 220); if (o.onClose) setTimeout(() => o.onClose(!!el._byAction), 0); };
    const arm = () => { if (left > 0) { started = Date.now(); timer = setTimeout(close, left); } };
    el.addEventListener("mouseenter", () => { clearTimeout(timer); left -= Date.now() - started; el.classList.add("paused"); });
    el.addEventListener("mouseleave", () => { el.classList.remove("paused"); arm(); });
    el.querySelector(".toast-close").addEventListener("click", close);
    if (o.action) el.querySelector(".toast-action").addEventListener("click", () => { el._byAction = true; close(); o.action.onClick && o.action.onClick(); });
    const host = cornerHost();
    host.prepend(el);                                                    // newest on top
    while (host.children.length > 3) host.lastElementChild.remove();    // never bury the screen
    arm();
  }

  // Successes go to the corner; failures, warnings and confirmations open the centred box that waits for ×.
  function toast(opts) {
    const o = typeof opts === "string" ? { message: opts } : (opts || {});
    if (o.type === "error" || o.type === "warning") centred(o); else corner(o);
  }
  // Esc closes the message box (and nothing behind it)
  document.addEventListener("keydown", (e) => {
    if (!current) return;
    if (e.key === "Escape") { e.stopImmediatePropagation(); e.preventDefault(); current._close(); }
    else if (e.key === "Tab") {                       // keep keyboard focus inside the message box
      const f = Array.from(current.querySelectorAll("button, a[href]"));
      const i = f.indexOf(document.activeElement);
      e.preventDefault();
      f[(i + (e.shiftKey ? -1 : 1) + f.length) % f.length].focus();
    }
  }, true);

  const ok = (title, message, extra) => toast({ type: "success", title, message, ...(extra || {}) });
  const fail = (title, err, extra) => toast({ type: "error", title, message: err && err.message ? err.message : String(err || "Something went wrong."), ...(extra || {}) });

  // A toast that should survive a page reload (e.g. after "Clear history" reloads the page)
  function toastAfterReload(opts) { try { sessionStorage.setItem("ph-toast", JSON.stringify(opts)); } catch (e) { /* storage off */ } }
  document.addEventListener("DOMContentLoaded", () => {
    try {
      const saved = sessionStorage.getItem("ph-toast");
      if (saved) { sessionStorage.removeItem("ph-toast"); toast(JSON.parse(saved)); }
    } catch (e) { /* storage off */ }
    // Export / download links: confirm that the download started
    document.addEventListener("click", (e) => {
      const a = e.target.closest && e.target.closest("a[href]");
      if (!a) return;
      const href = a.getAttribute("href");
      const m = href.match(/^\/(api|samples)\/[^?]*\.(csv|json)(\?|$)/);
      if (m) ok(m[1] === "api" ? "Export started" : "Download started", `Your ${m[2].toUpperCase()} file is downloading. Look in your Downloads folder.`);
    });
  });

  return { $, esc, post, upload, busy, tierPill, defang, dropzone, TIER_ICON, toast, ok, fail, toastAfterReload };
})();
