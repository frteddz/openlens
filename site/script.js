document.getElementById('year').textContent = new Date().getFullYear();

/* Animated ASCII Belousov-Zhabotinsky style wave background for the site.
   Website only — the Tauri desktop app UI is untouched.

   Several pacemaker sources emit traveling wave fronts. Plain sources make
   expanding concentric target rings; sources with a spiral term make rotating
   Archimedean spiral arms. Their fields sum, so fronts meet and interfere the
   way reaction-diffusion waves do. The zero crossings are drawn on a monospace
   grid as ASCII strokes aligned to the front, sharp and bright at the crest
   with a dim refractory trail behind it. Pure monochrome. */
(() => {
  const reduced = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const canvas = document.createElement("canvas");
  canvas.id = "ascii-bg";
  canvas.setAttribute("aria-hidden", "true");
  document.body.prepend(canvas);
  const ctx = canvas.getContext("2d", { alpha: true });

  // x, y (normalized), spiral handedness (0 = target rings, ±1 = spiral arm),
  // frequency, phase offset, and how far the source's influence reaches.
  const sources = [
    { x: 0.16, y: 0.20, spiral:  0, freq: 1.00, phase: 0.0, decay: 0.38 },
    { x: 0.55, y: 0.17, spiral:  1, freq: 0.94, phase: 1.6, decay: 0.34 },
    { x: 0.87, y: 0.46, spiral:  0, freq: 1.06, phase: 0.7, decay: 0.36 },
    { x: 0.27, y: 0.70, spiral: -1, freq: 0.89, phase: 2.3, decay: 0.40 },
    { x: 0.72, y: 0.87, spiral:  0, freq: 1.03, phase: 3.0, decay: 0.36 },
  ];

  const TAU = Math.PI * 2;
  const K = TAU / 140;  // radians per pixel (wavelength ~140px)
  const SPEED = 26;     // wave speed, px / second
  const CELL_W = 9, CELL_H = 15;
  const strokes = ["-", "\\", "|", "/"]; // wave-front tangent oriented ASCII

  const omega = sources.map(s => K * s.freq * SPEED); // radians/sec = K * px/sec
  let W = 0, H = 0, cols = 0, rows = 0, dpr = 1, values = null, geom = null;

  function resize() {
    dpr = Math.min(window.devicePixelRatio || 1, 2);
    W = window.innerWidth;
    H = window.innerHeight;
    canvas.width = Math.round(W * dpr);
    canvas.height = Math.round(H * dpr);
    canvas.style.width = W + "px";
    canvas.style.height = H + "px";
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    cols = Math.ceil(W / CELL_W) + 1;
    rows = Math.ceil(H / CELL_H) + 1;
    values = new Float32Array(cols * rows);
    const scale = Math.min(W, H);
    geom = sources.map(s => ({ px: s.x * W, py: s.y * H, dec: s.decay * scale }));
  }

  // Sum the traveling-wave fields into a reusable buffer.
  function fill(t) {
    for (let r = 0; r < rows; r++) {
      const y = Math.min(1, (r + 0.5) * CELL_H / H) * H;
      const row = r * cols;
      for (let c = 0; c < cols; c++) {
        const x = Math.min(1, (c + 0.5) * CELL_W / W) * W;
        let v = 0;
        for (let j = 0; j < sources.length; j++) {
          const g = geom[j], s = sources[j];
          const dx = x - (g.px + 9 * Math.sin(t * 0.11 + j));
          const dy = y - (g.py + 9 * Math.cos(t * 0.09 + j * 1.7));
          const rad = Math.sqrt(dx * dx + dy * dy);
          const amp = Math.exp(-rad / g.dec);
          let ph = K * rad - omega[j] * t + s.phase;
          if (s.spiral) ph += s.spiral * Math.atan2(dy, dx);
          v += amp * Math.sin(ph);
        }
        values[row + c] = v;
      }
    }
  }

  function draw(t) {
    ctx.clearRect(0, 0, W, H);
    ctx.font = '12px ui-monospace, "SF Mono", Menlo, Consolas, monospace';
    ctx.textBaseline = "top";
    fill(t);

    for (let r = 0; r < rows; r++) {
      const row = r * cols;
      const up = Math.max(0, r - 1) * cols;
      const dn = Math.min(rows - 1, r + 1) * cols;
      for (let c = 0; c < cols; c++) {
        const gx = values[row + Math.min(cols - 1, c + 1)] - values[row + Math.max(0, c - 1)];
        const gy = values[dn + c] - values[up + c];
        const mag = Math.sqrt(gx * gx + gy * gy);
        if (mag < 0.0005) continue;

        // distance from the wave front (the zero crossing), in grid cells
        const dist = Math.abs(values[row + c]) / mag;
        if (dist > 0.72) continue;

        const px = c * CELL_W, py = r * CELL_H;
        if (dist < 0.38) {
          const ang = Math.atan2(gy / CELL_H, gx / CELL_W) + Math.PI / 2;
          const idx = Math.round((((ang % Math.PI) + Math.PI) % Math.PI) / (Math.PI / 4)) % 4;
          ctx.fillStyle = "rgba(255,255,255,0.28)";
          ctx.fillText(strokes[idx], px, py);
        } else {
          ctx.fillStyle = "rgba(255,255,255,0.06)"; // dim refractory trail
          ctx.fillText(".", px, py);
        }
      }
    }
  }

  resize();
  draw(0);

  let raf = 0, last = 0;
  function loop(ms) {
    if (ms - last >= 33) { // ~30fps
      last = ms;
      draw(ms / 1000);
    }
    raf = requestAnimationFrame(loop);
  }
  if (!reduced) raf = requestAnimationFrame(loop);

  let resizeTimer;
  addEventListener("resize", () => {
    clearTimeout(resizeTimer);
    resizeTimer = setTimeout(() => { resize(); draw(reduced ? 0 : performance.now() / 1000); }, 120);
  });
})();

/* Background audio: a short, preloaded BZ-ambient loop. Autoplay where the
   browser allows it; otherwise start on the first interaction. The nav toggle
   lets visitors turn it off (and stays off). */
(() => {
  const audio = document.getElementById("bg-audio");
  const btn = document.getElementById("sound-toggle");
  if (!audio || !btn) return;
  const label = btn.querySelector(".sound-label");
  audio.volume = 0.3;
  let userMuted = false;

  function setUI(on) {
    btn.setAttribute("aria-pressed", String(on));
    btn.classList.toggle("is-on", on);
    label.textContent = on ? "Sound on" : "Sound off";
  }

  function play() {
    const p = audio.play();
    if (p && typeof p.then === "function") {
      p.then(() => setUI(true)).catch(() => setUI(false));
    }
  }

  function removeGesture() {
    removeEventListener("pointerdown", resumeOnce);
    removeEventListener("keydown", resumeOnce);
    removeEventListener("scroll", resumeOnce);
  }

  function resumeOnce(e) {
    if (userMuted) { removeGesture(); return; }
    if (e.target && e.target.closest && e.target.closest("#sound-toggle")) return;
    if (audio.paused) play();
    removeGesture();
  }

  addEventListener("pointerdown", resumeOnce, { passive: true });
  addEventListener("keydown", resumeOnce);
  addEventListener("scroll", resumeOnce, { passive: true });
  setUI(true); // default state is on; only flip off if the browser blocks playback
  play();

  btn.addEventListener("click", () => {
    if (audio.paused) {
      userMuted = false;
      play();
    } else {
      userMuted = true;
      audio.pause();
      setUI(false);
      removeGesture();
    }
  });
})();
