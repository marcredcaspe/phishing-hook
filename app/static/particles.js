// Ambient particle network behind the page (pure canvas, no libraries; disabled for reduced motion).
(function () {
  const canvas = document.getElementById("particles");
  if (!canvas || window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;
  const ctx = canvas.getContext("2d");
  let w, h, dpr, pts = [];
  const COUNT = 70, LINK = 130;
  let dotRGB = "124, 255, 212", lineRGB = "47, 217, 163";
  function readColors() {
    const cs = getComputedStyle(document.documentElement);
    dotRGB = cs.getPropertyValue("--particle").trim() || dotRGB;
    lineRGB = cs.getPropertyValue("--particle-line").trim() || lineRGB;
  }

  function resize() {
    dpr = Math.min(window.devicePixelRatio || 1, 2);
    w = canvas.clientWidth; h = canvas.clientHeight;
    canvas.width = w * dpr; canvas.height = h * dpr;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    pts = Array.from({ length: COUNT }, () => ({
      x: Math.random() * w, y: Math.random() * h * 0.75,
      vx: (Math.random() - 0.5) * 0.25, vy: (Math.random() - 0.5) * 0.25,
      r: Math.random() * 1.6 + 0.4,
    }));
  }

  function frame() {
    ctx.clearRect(0, 0, w, h);
    for (const p of pts) {
      p.x += p.vx; p.y += p.vy;
      if (p.x < 0 || p.x > w) p.vx *= -1;
      if (p.y < 0 || p.y > h * 0.8) p.vy *= -1;
    }
    for (let i = 0; i < pts.length; i++) {
      for (let j = i + 1; j < pts.length; j++) {
        const a = pts[i], b = pts[j], dx = a.x - b.x, dy = a.y - b.y, d = Math.hypot(dx, dy);
        if (d < LINK) {
          ctx.strokeStyle = `rgba(${lineRGB}, ${0.14 * (1 - d / LINK)})`;
          ctx.lineWidth = 1;
          ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.lineTo(b.x, b.y); ctx.stroke();
        }
      }
    }
    for (const p of pts) {
      const fade = 1 - p.y / (h * 0.85);
      ctx.fillStyle = `rgba(${dotRGB}, ${0.55 * Math.max(fade, 0.1)})`;
      ctx.beginPath(); ctx.arc(p.x, p.y, p.r, 0, Math.PI * 2); ctx.fill();
    }
    requestAnimationFrame(frame);
  }

  window.addEventListener("resize", resize);
  window.addEventListener("themechange", readColors);
  readColors(); resize(); frame();
})();
