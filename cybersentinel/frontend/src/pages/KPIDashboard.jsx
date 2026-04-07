import { useEffect, useMemo, useState } from "react";
import CyberFrame from "../components/CyberFrame";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

function priorityColorFromValue(value, kind) {
  // Chooses a color based on KPI thresholds.
  if (kind === "detection") return value >= 95 ? "var(--neon-green)" : "var(--neon-cyan)";
  if (kind === "fp") return value <= 5 ? "var(--neon-green)" : "var(--critical-red)";
  if (kind === "accuracy") return value >= 90 ? "var(--neon-green)" : "var(--warning-amber)";
  return "var(--neon-cyan)";
}

function GaugeSemi({ value, label, max = 100, target, colorKind }) {
  // Renders an animated semicircular gauge using SVG strokes.
  const [shown, setShown] = useState(0);

  useEffect(() => {
    // Animates the gauge value from 0 to target.
    let raf = 0;
    const from = 0;
    const to = typeof value === "number" && Number.isFinite(value) ? value : 0;
    const start = performance.now();
    const duration = 1100;
    function tick(now) {
      const t = Math.min(1, (now - start) / duration);
      const eased = 1 - Math.pow(1 - t, 3);
      setShown(from + (to - from) * eased);
      if (t < 1) raf = requestAnimationFrame(tick);
    }
    raf = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf);
  }, [value]);

  const color = priorityColorFromValue(shown, colorKind);
  const pct = Math.max(0, Math.min(1, shown / max));
  const targetPct = Math.max(0, Math.min(1, target / max));

  const r = 78;
  const cx = 100;
  const cy = 92;
  const startAngle = 180;
  const endAngle = 0;
  const polarToCartesian = (centerX, centerY, radius, deg) => {
    // Converts polar coordinates to SVG cartesian coordinates.
    const rad = (deg * Math.PI) / 180;
    return { x: centerX + radius * Math.cos(rad), y: centerY - radius * Math.sin(rad) };
  };

  const start = polarToCartesian(cx, cy, r, startAngle);
  const cur = polarToCartesian(cx, cy, r, startAngle + (endAngle - startAngle) * pct);
  const tar = polarToCartesian(cx, cy, r, startAngle + (endAngle - startAngle) * targetPct);
  const largeArc = pct > 0.5 ? 1 : 0;

  const arcPath = `M ${start.x} ${start.y} A ${r} ${r} 0 ${largeArc} 1 ${cur.x} ${cur.y}`;
  const targetLargeArc = targetPct > 0.5 ? 1 : 0;
  const targetPath = `M ${start.x} ${start.y} A ${r} ${r} 0 ${targetLargeArc} 1 ${tar.x} ${tar.y}`;

  return (
    <div className="glass-panel" style={{ padding: 14 }}>
      <div style={{ fontWeight: 900 }}>{label}</div>
      <svg width={200} height={120} viewBox="0 0 200 120" style={{ display: "block", margin: "6px auto 0" }}>
        <path d={`M ${start.x} ${start.y} A ${r} ${r} 0 1 1 ${polarToCartesian(cx, cy, r, endAngle).x} ${polarToCartesian(cx, cy, r, endAngle).y}`} fill="none" stroke="rgba(136,153,170,0.18)" strokeWidth="12" />
        <path d={targetPath} fill="none" stroke="rgba(255,23,68,0.55)" strokeWidth="3" strokeDasharray="6 6" />
        <path d={arcPath} fill="none" stroke={color} strokeWidth="12" strokeLinecap="round" style={{ filter: "drop-shadow(0 0 16px rgba(0,245,255,0.25))" }} />
        <text x={cx} y={102} textAnchor="middle" className="mono" fill="rgba(232,244,253,0.95)" fontSize="24" fontWeight="900">
          {Math.round(shown)}%
        </text>
      </svg>
    </div>
  );
}

export default function KPIDashboard({ socData }) {
  // Renders the KPI monitoring page with gauges, trends, heatmap, and scorecards.
  const kpis = socData.kpis || {};
  const threats = socData.threats || [];
  const models = socData.models || {};

  const modelAcc = useMemo(() => {
    const keys = ["random_forest", "xgboost", "svm", "ann"];
    let best = 0;
    keys.forEach((k) => {
      const m = models?.[k] || {};
      if (typeof m.accuracy === "number") best = Math.max(best, m.accuracy);
    });
    return best;
  }, [models]);

  const mttr = typeof kpis.mttr_minutes === "number" ? kpis.mttr_minutes : 0;
  const detRate = typeof kpis.detection_rate === "number" ? kpis.detection_rate * 100 : 0;
  const fpRate = typeof kpis.false_positive_rate === "number" ? kpis.false_positive_rate * 100 : 0;

  const coveragePct = typeof kpis.coverage === "number" ? Math.round(kpis.coverage * 100) : 0;

  const mttrTrend = Array.isArray(kpis.mttr_trend_30d) ? kpis.mttr_trend_30d : [];
  const heatmap = kpis.alert_heatmap_7d24 || { days: [], hours: [], matrix: [] };
  const alertsByDay = Array.isArray(kpis.alerts_by_day) ? kpis.alerts_by_day : [];
  const topRuleGroups = useMemo(() => {
    const items = Object.entries(kpis.top_rule_groups || {}).map(([rule_group, count]) => ({ rule_group, count }));
    items.sort((a, b) => b.count - a.count);
    return items.slice(0, 8);
  }, [kpis.top_rule_groups]);

  const alertsPerHour = typeof kpis.alerts_per_hour_avg === "number" ? Math.round(kpis.alerts_per_hour_avg * 10) / 10 : 0;

  const scoreRows = [
    { name: "MTTR", current: mttr, target: 60, good: mttr <= 60, trend: "↓" },
    { name: "Detection Rate", current: detRate, target: 95, good: detRate >= 95, trend: "↑" },
    { name: "FP Rate", current: fpRate, target: 5, good: fpRate <= 5, trend: "↓" },
    { name: "Accuracy", current: modelAcc * 100, target: 90, good: modelAcc * 100 >= 90, trend: "↑" },
    { name: "Alerts/Hour", current: alertsPerHour, target: 15, good: alertsPerHour <= 15, trend: "↓" },
    { name: "Coverage", current: coveragePct, target: 80, good: coveragePct >= 80, trend: "↑" },
  ];

  return (
    <CyberFrame title="KPI DASHBOARD" status="online">
      <div style={{ width: "100%" }}>
        <div style={{ display: "grid", gridTemplateColumns: "repeat(3, 1fr)", gap: 14 }}>
          <GaugeSemi value={detRate} label="Detection Rate" target={95} colorKind="detection" />
          <GaugeSemi value={fpRate} label="False Positive Rate" target={5} colorKind="fp" />
          <GaugeSemi value={modelAcc * 100} label="Model Accuracy" target={90} colorKind="accuracy" />
        </div>

        <div style={{ display: "grid", gridTemplateColumns: "1.2fr 1fr", gap: 14, marginTop: 14 }}>
          <div className="glass-panel" style={{ padding: 14, height: 330 }}>
            <div style={{ fontWeight: 900, marginBottom: 6 }}>MTTR Trend (30 Days)</div>
            <div className="mono muted" style={{ fontSize: 12, marginBottom: 10 }}>
              simulated response time
            </div>
            <ResponsiveContainer width="100%" height={270}>
              <LineChart
                data={mttrTrend.map((d) => ({ ...d, target: 60 }))}
                margin={{ left: 0, right: 0 }}
              >
                <CartesianGrid stroke="rgba(0,245,255,0.08)" />
                <XAxis dataKey="day" tick={{ fill: "rgba(136,153,170,0.9)" }} minTickGap={10} />
                <YAxis tick={{ fill: "rgba(136,153,170,0.9)" }} />
                <Tooltip />
                <Line type="monotone" dataKey="value" stroke="var(--neon-cyan)" strokeWidth={2} animationDuration={1500} />
                <Line type="monotone" dataKey="target" stroke="rgba(255,23,68,0.75)" strokeDasharray="6 6" animationDuration={1500} />
              </LineChart>
            </ResponsiveContainer>
          </div>

          <div className="glass-panel" style={{ padding: 14, height: 330 }}>
            <div style={{ fontWeight: 900, marginBottom: 6 }}>Alert Volume Heatmap (7 Days × 24 Hours)</div>
            <div className="mono muted" style={{ fontSize: 12, marginBottom: 10 }}>
              intensity = alert count
            </div>
            <div style={{ overflow: "auto", height: 270 }}>
              <div style={{ display: "grid", gridTemplateColumns: "80px repeat(24, 1fr)", gap: 4, alignItems: "center" }}>
                <div style={{ fontSize: 12 }} className="mono muted">
                  Day
                </div>
                {(heatmap.hours || []).map((h) => (
                  <div key={`h-${h}`} className="mono muted" style={{ fontSize: 10, textAlign: "center" }}>
                    {h}
                  </div>
                ))}
                {(heatmap.days || []).map((d, idx) => (
                  <>
                    <div key={`d-${d}`} className="mono" style={{ fontSize: 12, color: "var(--text-secondary)", paddingRight: 6 }}>
                      {String(d).slice(5)}
                    </div>
                    {(heatmap.matrix?.[idx] || []).map((cnt, hIdx) => {
                      const max = Math.max(1, ...heatmap.matrix.flat());
                      const t = max ? cnt / max : 0;
                      const alpha = 0.08 + t * 0.55;
                      const bg = `rgba(0,245,255,${alpha})`;
                      return (
                        <div
                          key={`cell-${idx}-${hIdx}`}
                          title={`${d} @${hIdx}: ${cnt}`}
                          style={{
                            height: 18,
                            borderRadius: 6,
                            border: "1px solid rgba(0,245,255,0.10)",
                            background: bg,
                          }}
                        />
                      );
                    })}
                  </>
                ))}
              </div>
            </div>
          </div>
        </div>

        <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 14, marginTop: 14 }}>
          <div className="glass-panel" style={{ padding: 14, height: 320 }}>
            <div style={{ fontWeight: 900, marginBottom: 6 }}>Category Breakdown (Last 15 Days)</div>
            <div className="mono muted" style={{ fontSize: 12, marginBottom: 10 }}>
              Benign / Suspicious / Malicious
            </div>
            <ResponsiveContainer width="100%" height={270}>
              <BarChart data={alertsByDay} margin={{ left: 0, right: 0 }}>
                <CartesianGrid stroke="rgba(0,245,255,0.08)" />
                <XAxis dataKey="day" tick={{ fill: "rgba(136,153,170,0.9)" }} minTickGap={8} />
                <YAxis tick={{ fill: "rgba(136,153,170,0.9)" }} />
                <Tooltip />
                <Bar dataKey="Benign" stackId="a" fill="var(--neon-green)" animationDuration={1500} />
                <Bar dataKey="Suspicious" stackId="a" fill="var(--neon-purple)" animationDuration={1500} />
                <Bar dataKey="Malicious" stackId="a" fill="var(--critical-red)" animationDuration={1500} />
              </BarChart>
            </ResponsiveContainer>
          </div>

          <div className="glass-panel" style={{ padding: 14, height: 320 }}>
            <div style={{ fontWeight: 900, marginBottom: 6 }}>Top Rule Groups</div>
            <div className="mono muted" style={{ fontSize: 12, marginBottom: 10 }}>
              counts
            </div>
            <ResponsiveContainer width="100%" height={270}>
              <BarChart data={topRuleGroups} layout="vertical" margin={{ left: 0, right: 0 }}>
                <CartesianGrid stroke="rgba(0,245,255,0.08)" />
                <XAxis type="number" dataKey="count" tick={{ fill: "rgba(136,153,170,0.9)" }} />
                <YAxis dataKey="rule_group" type="category" width={140} tick={{ fill: "rgba(136,153,170,0.9)" }} />
                <Tooltip />
                <Bar dataKey="count" fill="url(#topBar)" animationDuration={1500} />
                <defs>
                  <linearGradient id="topBar" x1="0" y1="0" x2="1" y2="0">
                    <stop offset="0%" stopColor="var(--warning-amber)" stopOpacity={0.9} />
                    <stop offset="100%" stopColor="var(--critical-red)" stopOpacity={0.95} />
                  </linearGradient>
                </defs>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="glass-panel" style={{ padding: 14, marginTop: 14 }}>
          <div style={{ fontWeight: 900, marginBottom: 10 }}>KPI Scorecard</div>
          <div style={{ overflow: "auto" }}>
            <table style={{ width: "100%", borderCollapse: "collapse" }}>
              <thead>
                <tr>
                  {["KPI Name", "Current Value", "Target", "Status", "Trend"].map((h) => (
                    <th key={h} className="mono" style={{ fontSize: 12, color: "var(--text-secondary)", textAlign: "left", padding: "10px 8px", borderBottom: "1px solid rgba(0,245,255,0.08)" }}>
                      {h}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {scoreRows.map((r) => (
                  <tr key={r.name} style={{ borderBottom: "1px solid rgba(0,245,255,0.06)" }}>
                    <td style={{ padding: "12px 8px", fontWeight: 900 }}>{r.name}</td>
                    <td className="mono" style={{ padding: "12px 8px", color: "var(--text-secondary)" }}>
                      {typeof r.current === "number" ? Math.round(r.current * 10) / 10 : r.current}
                      {r.name === "Detection Rate" || r.name === "FP Rate" || r.name === "Accuracy" ? "%" : r.name === "MTTR" ? " min" : ""}
                    </td>
                    <td className="mono" style={{ padding: "12px 8px", color: "var(--text-secondary)" }}>
                      {typeof r.target === "number" ? r.target : "-"}
                      {r.name === "Detection Rate" || r.name === "FP Rate" || r.name === "Accuracy" ? "%" : r.name === "MTTR" ? " min" : ""}
                    </td>
                    <td className="mono" style={{ padding: "12px 8px", fontWeight: 900, color: r.good ? "var(--neon-green)" : "var(--critical-red)" }}>
                      {r.good ? "✓" : "✗"}
                    </td>
                    <td className="mono" style={{ padding: "12px 8px", color: r.good ? "var(--neon-green)" : "var(--warning-amber)", fontWeight: 900 }}>
                      {r.trend}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </CyberFrame>
  );
}

