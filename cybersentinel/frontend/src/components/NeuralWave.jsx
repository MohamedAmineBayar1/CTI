import { useEffect, useRef } from "react";

function readCssVar(varName) {
  // Reads a CSS variable value from the document root.
  const v = getComputedStyle(document.documentElement).getPropertyValue(varName);
  return v ? v.trim() : "#00f5ff";
}

export default function NeuralWave({ height = 120 }) {
  // Renders a continuously animating neural wave using a canvas.
  const ref = useRef(null);

  useEffect(() => {
    // Starts the sine-wave render loop.
    const canvas = ref.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    let raf = 0;

    function resize() {
      // Resizes the canvas to match its displayed size.
      const parent = canvas.parentElement;
      if (!parent) return;
      const w = parent.clientWidth;
      const h = height;
      canvas.width = Math.floor(w * window.devicePixelRatio);
      canvas.height = Math.floor(h * window.devicePixelRatio);
      canvas.style.height = `${h}px`;
      ctx.setTransform(window.devicePixelRatio, 0, 0, window.devicePixelRatio, 0, 0);
    }

    resize();
    window.addEventListener("resize", resize);

    let t0 = performance.now();
    const colors = [readCssVar("--neon-cyan"), readCssVar("--neon-purple"), readCssVar("--warning-amber")];

    function draw(now) {
      // Draws the current animation frame.
      const elapsed = (now - t0) / 1000;
      const w = canvas.parentElement ? canvas.parentElement.clientWidth : canvas.width;
      const h = height;
      ctx.clearRect(0, 0, w, h);

      // Subtle glow background.
      ctx.fillStyle = "rgba(0,245,255,0.03)";
      ctx.fillRect(0, 0, w, h);

      const mid = h / 2;
      const ampBase = h * 0.18;
      for (let i = 0; i < 3; i++) {
        const phase = elapsed * (1.0 + i * 0.18);
        const amp = ampBase * (1 - i * 0.12);
        const freq = 1.2 + i * 0.25;
        ctx.beginPath();
        for (let x = 0; x <= w; x += 2) {
          const y = mid + Math.sin((x / w) * Math.PI * 2 * freq + phase + i) * amp * (0.9 - i * 0.08);
          if (x === 0) ctx.moveTo(x, y);
          else ctx.lineTo(x, y);
        }
        ctx.strokeStyle = colors[i];
        ctx.globalAlpha = 0.9 - i * 0.2;
        ctx.lineWidth = 2.2 - i * 0.35;
        ctx.shadowColor = colors[i];
        ctx.shadowBlur = 18;
        ctx.stroke();
        ctx.shadowBlur = 0;
      }
      ctx.globalAlpha = 1;

      raf = requestAnimationFrame(draw);
    }

    raf = requestAnimationFrame(draw);
    return () => {
      window.removeEventListener("resize", resize);
      cancelAnimationFrame(raf);
    };
  }, [height]);

  return (
    <div className="glass-panel" style={{ padding: 0, marginTop: 14, overflow: "hidden" }}>
      <div style={{ height, width: "100%" }}>
        <canvas ref={ref} style={{ width: "100%", display: "block" }} />
      </div>
    </div>
  );
}

