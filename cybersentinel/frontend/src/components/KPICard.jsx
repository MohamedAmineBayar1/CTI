import { motion } from "framer-motion";
import { useEffect, useMemo, useState } from "react";

function useCountUp(target, durationMs) {
  // Animates a number from 0 to target using requestAnimationFrame.
  const [value, setValue] = useState(0);

  useEffect(() => {
    // Starts a count-up animation when target changes.
    let raf = 0;
    const start = performance.now();
    const from = 0;
    const to = typeof target === "number" && !Number.isNaN(target) ? target : 0;

    function tick(now) {
      const t = Math.min(1, (now - start) / durationMs);
      const eased = 1 - Math.pow(1 - t, 3);
      setValue(from + (to - from) * eased);
      if (t < 1) raf = requestAnimationFrame(tick);
    }

    raf = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf);
  }, [target, durationMs]);

  return value;
}

export default function KPICard({ icon, title, value, subtitle, colorVar }) {
  // Renders a single high-density KPI card with count-up animation.
  const shownValue = useCountUp(value, 1500);
  const rounded = useMemo(() => {
    if (typeof value === "number") {
      return Number.isInteger(value) ? Math.round(shownValue) : shownValue;
    }
    return shownValue;
  }, [shownValue, value]);

  const glow = {
    boxShadow: `0 0 28px rgba(0,0,0,0), 0 0 28px ${colorVar}55`,
    border: `1px solid ${colorVar}66`,
  };

  return (
    <motion.div className="glass-panel kpi-card" style={glow} initial={{ opacity: 0, y: 12 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.35 }}>
      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10 }}>
        <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
          <div style={{ color: colorVar, filter: `drop-shadow(0 0 12px ${colorVar}66)` }}>{icon}</div>
          <div>
            <div style={{ fontWeight: 800, letterSpacing: "0.02em" }}>{title}</div>
            <div className="muted" style={{ fontSize: 12, marginTop: 2 }}>
              {subtitle}
            </div>
          </div>
        </div>
        <div className="mono" style={{ fontSize: 12, color: "var(--text-secondary)" }}>
          live
        </div>
      </div>
      <div className="mono" style={{ fontSize: 36, fontWeight: 900, marginTop: 10 }}>
        {rounded}
      </div>
    </motion.div>
  );
}

