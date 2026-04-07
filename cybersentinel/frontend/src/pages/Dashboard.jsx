import { useMemo } from "react";
import { Area, AreaChart, Bar, BarChart, Cell, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis, CartesianGrid, Line } from "recharts";
import { motion } from "framer-motion";
import CyberFrame from "../components/CyberFrame";
import KPICard from "../components/KPICard";
import ThreatTable from "../components/ThreatTable";
import { Icon } from "@iconify/react";

function cssToHex(varName) {
  // Converts a CSS variable into a hex color string for interpolation.
  const v = getComputedStyle(document.documentElement).getPropertyValue(varName).trim();
  return v || "#00f5ff";
}

function hexToRgb(hex) {
  // Converts a hex color to an RGB tuple.
  const h = String(hex).replace("#", "");
  const full = h.length === 3 ? h.split("").map((c) => c + c).join("") : h;
  const n = parseInt(full, 16);
  return { r: (n >> 16) & 255, g: (n >> 8) & 255, b: n & 255 };
}

function mixHex(a, b, t) {
  // Linearly interpolates between two hex colors.
  const ar = hexToRgb(a);
  const br = hexToRgb(b);
  const r = Math.round(ar.r + (br.r - ar.r) * t);
  const g = Math.round(ar.g + (br.g - ar.g) * t);
  const bb = Math.round(ar.b + (br.b - ar.b) * t);
  return `rgb(${r}, ${g}, ${bb})`;
}

export default function Dashboard({ socData }) {
  // Renders the tactical command center dashboard with KPIs and charts.
  const threats = Array.isArray(socData.threats) ? socData.threats : [];
  const timeline = Array.isArray(socData.timeline) ? socData.timeline : [];
  const summary = socData.summary || null;
  const kpis = socData.kpis || null;

  const totalAlerts = useMemo(() => {
    const counts = summary?.alert_counts_by_category ? Object.values(summary.alert_counts_by_category) : [];
    const sum = counts.reduce((a, b) => a + (Number(b) || 0), 0);
    if (sum > 0) return sum;
    return threats.length || 0;
  }, [summary, threats.length]);

  const criticalThreats = useMemo(() => threats.filter((t) => t && t.priority === "CRITICAL").length, [threats]);

  const detectionRate = typeof kpis?.detection_rate === "number" ? Math.round(kpis.detection_rate * 10000) / 100 : 0;
  const falsePositiveRate = typeof kpis?.false_positive_rate === "number" ? Math.round(kpis.false_positive_rate * 10000) / 100 : 0;
  const mttr = typeof kpis?.mttr_minutes === "number" ? kpis.mttr_minutes : 0;

  const donutData = useMemo(() => {
    const counts = { 0: 0, 1: 0, 2: 0 };
    threats.forEach((t) => {
      if (!t) return;
      const lbl = Number(t.label);
      if (Number.isFinite(lbl) && lbl in counts) counts[lbl] += 1;
    });
    return [
      { name: "Benign", key: 0, value: counts[0] },
      { name: "Suspicious", key: 1, value: counts[1] },
      { name: "Malicious", key: 2, value: counts[2] },
    ];
  }, [threats]);

  const donutLegend = useMemo(() => {
    const total = donutData.reduce((a, b) => a + b.value, 0) || 1;
    return donutData.map((d) => ({ ...d, pct: Math.round((d.value / total) * 100) }));
  }, [donutData]);

  const areaData = useMemo(() => {
    // Builds a histogram of alert counts over last 24 hours.
    const bins = Array.from({ length: 24 }, (_, i) => ({ hour: i, count: 0 }));
    const now = Date.now();
    const dayAgo = now - 24 * 60 * 60 * 1000;
    timeline.forEach((e) => {
      try {
        const ts = Date.parse(e.timestamp);
        if (!Number.isFinite(ts)) return;
        if (ts < dayAgo) return;
        const hour = Number(e.hour_of_day);
        if (Number.isFinite(hour) && hour >= 0 && hour < 24) bins[hour].count += 1;
      } catch {
        // Ignore parse errors.
      }
    });
    return bins;
  }, [timeline]);

  const topCountries = useMemo(() => {
    // Computes top 5 countries by threat count.
    const counts = new Map();
    threats.forEach((t) => {
      if (!t?.country) return;
      const c = String(t.country).toUpperCase();
      counts.set(c, (counts.get(c) || 0) + 1);
    });
    const arr = Array.from(counts.entries()).map(([country, count]) => ({ country, count }));
    arr.sort((a, b) => b.count - a.count);
    return arr.slice(0, 5);
  }, [threats]);

  const amber = typeof document !== "undefined" ? cssToHex("--warning-amber") : "#ffab00";
  const red = typeof document !== "undefined" ? cssToHex("--critical-red") : "#ff1744";

  return (
    <CyberFrame title="STRATEGIC ML DASHBOARD" status="online">
      <div style={{ width: "100%" }}>
        <div style={{ display: "grid", gridTemplateColumns: "repeat(5, 1fr)", gap: 12, marginBottom: 14 }}>
          <KPICard
            icon={<Icon icon="mdi:database-alert" />}
            title="Total Events Analyzed"
            value={totalAlerts}
            subtitle="Processed by AI Engine"
            colorVar="var(--neon-cyan)"
          />
          <KPICard
            icon={<Icon icon="mdi:shield-alert" />}
            title="ML Critical Threats"
            value={criticalThreats}
            subtitle="AI-Verified High Risk"
            colorVar="var(--critical-red)"
          />
          <KPICard
            icon={<Icon icon="mdi:radar" />}
            title="AI Detection Rate %"
            value={detectionRate}
            subtitle="Ensemble accuracy"
            colorVar="var(--neon-green)"
          />
          <KPICard
            icon={<Icon icon="mdi:shield-check-outline" />}
            title="AI False Positive %"
            value={falsePositiveRate}
            subtitle="ML Error margin"
            colorVar="var(--warning-amber)"
          />
          <KPICard
            icon={<Icon icon="mdi:clock-fast" />}
            title="Simulated MTTR (m)"
            value={mttr}
            subtitle="AI-assisted response"
            colorVar="var(--neon-purple)"
          />
        </div>

        <div style={{ display: "grid", gridTemplateColumns: "1.65fr 1fr", gap: 14, alignItems: "stretch" }}>
          <motion.div initial={{ opacity: 0 }} animate={{ opacity: 1 }} transition={{ duration: 0.35 }}>
            <ThreatTable threats={threats} />
          </motion.div>
          <motion.div initial={{ opacity: 0 }} animate={{ opacity: 1 }} transition={{ duration: 0.35 }}>
            <div className="glass-panel" style={{ padding: 14, height: 420 }}>
              <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 10, gap: 12 }}>
                <div style={{ fontWeight: 900 }}>AI Verdict Distribution</div>
                <div className="mono muted" style={{ fontSize: 12 }}>
                  ensemble classification results
                </div>
              </div>
              <div style={{ display: "grid", gridTemplateColumns: "1fr 0.9fr", gap: 12, alignItems: "center" }}>
                <ResponsiveContainer width="100%" height={260}>
                  <PieChart>
                    <Tooltip />
                    <Pie data={donutData} dataKey="value" nameKey="name" innerRadius={65} outerRadius={95} animationDuration={1500} startAngle={90} endAngle={-270}>
                      <Cell fill="var(--neon-green)" />
                      <Cell fill="var(--neon-purple)" />
                      <Cell fill="var(--critical-red)" />
                    </Pie>
                  </PieChart>
                </ResponsiveContainer>
                <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                  {donutLegend.map((d) => {
                    const color = d.key === 0 ? "var(--neon-green)" : d.key === 1 ? "var(--neon-purple)" : "var(--critical-red)";
                    return (
                      <div
                        key={d.key}
                        style={{
                          display: "flex",
                          alignItems: "center",
                          justifyContent: "space-between",
                          gap: 12,
                          padding: "10px 10px",
                          borderRadius: 12,
                          border: "1px solid rgba(0,245,255,0.12)",
                          background: "rgba(10,14,26,0.35)",
                        }}
                      >
                        <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                          <span style={{ width: 10, height: 10, borderRadius: 999, background: color, boxShadow: `0 0 16px ${color}55` }} />
                          <div style={{ fontWeight: 900 }}>{d.name}</div>
                        </div>
                        <div className="mono" style={{ color: color, fontWeight: 900 }}>
                          {d.value} · {d.pct}%
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>
            </div>
          </motion.div>
        </div>

        <div style={{ display: "grid", gridTemplateColumns: "1.3fr 0.85fr", gap: 14, marginTop: 14 }}>
          <div className="glass-panel" style={{ padding: 14, height: 300 }}>
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12, marginBottom: 8 }}>
              <div style={{ fontWeight: 900 }}>Alerts Over Time (Last 24h)</div>
              <div className="mono muted" style={{ fontSize: 12 }}>
                by hour
              </div>
            </div>
            <ResponsiveContainer width="100%" height={240}>
              <AreaChart data={areaData} margin={{ left: -10, right: 10 }}>
                <defs>
                  <linearGradient id="cyCyanFill" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="var(--neon-cyan)" stopOpacity={0.45} />
                    <stop offset="95%" stopColor="var(--neon-purple)" stopOpacity={0.05} />
                  </linearGradient>
                </defs>
                <CartesianGrid stroke="rgba(0,245,255,0.08)" />
                <XAxis dataKey="hour" tick={{ fill: "rgba(136,153,170,0.9)" }} />
                <YAxis tick={{ fill: "rgba(136,153,170,0.9)" }} />
                <Tooltip />
                <Area type="monotone" dataKey="count" stroke="var(--neon-purple)" fill="url(#cyCyanFill)" strokeWidth={2} animationDuration={1500} />
              </AreaChart>
            </ResponsiveContainer>
          </div>

          <div className="glass-panel" style={{ padding: 14, height: 300 }}>
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12, marginBottom: 8 }}>
              <div style={{ fontWeight: 900 }}>Top Countries by Threat Count</div>
              <div className="mono muted" style={{ fontSize: 12 }}>
                top 5
              </div>
            </div>
            <ResponsiveContainer width="100%" height={240}>
              <BarChart data={topCountries} margin={{ left: 0, right: 10 }}>
                <CartesianGrid stroke="rgba(0,245,255,0.08)" />
                <XAxis dataKey="country" tick={{ fill: "rgba(136,153,170,0.9)" }} />
                <YAxis tick={{ fill: "rgba(136,153,170,0.9)" }} />
                <Tooltip />
                <Bar dataKey="count" animationDuration={1500}>
                  {topCountries.map((entry, i) => {
                    const max = Math.max(...topCountries.map((x) => x.count), 1);
                    const t = max <= 0 ? 0 : entry.count / max;
                    const fill = mixHex(amber, red, t);
                    return <Cell key={`c-${entry.country}`} fill={fill} />;
                  })}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>
    </CyberFrame>
  );
}

