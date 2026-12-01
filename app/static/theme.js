// Dark / light theme: applied before the page paints (script is in <head>), remembered per browser.
(function () {
  const KEY = "phishing-hook-theme";
  let saved = null;
  try { saved = localStorage.getItem(KEY); } catch (e) { /* storage blocked: fall back to system setting */ }
  const system = window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";
  document.documentElement.setAttribute("data-theme", saved || system);

  window.addEventListener("DOMContentLoaded", function () {
    const btn = document.getElementById("themeToggle");
    if (!btn) return;
    btn.addEventListener("click", function () {
      const next = document.documentElement.getAttribute("data-theme") === "light" ? "dark" : "light";
      document.documentElement.setAttribute("data-theme", next);
      try { localStorage.setItem(KEY, next); } catch (e) { /* ignore */ }
      window.dispatchEvent(new Event("themechange"));
    });
  });
})();
