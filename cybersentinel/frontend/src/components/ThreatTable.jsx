import { motion } from "framer-motion";
import { useMemo } from "react";
import { useNavigate } from "react-router-dom";

function countryToFlagEmoji(countryCode) {
  // Converts a 2-letter country code to a flag emoji.
  try {
    const cc = String(countryCode || "").toUpperCase();
    if (!cc || cc.length !== 2) return "🏳️";
    const A = 0x1f1e6;
    const chars = [...cc].map((c) => A + c.charCodeAt(0) - 65);
    return String.fromCodePoint(...chars);
  } catch {
    return "🏳️";
  }
}

function priorityColor(priority) {
  // Maps priority label to a CSS variable-based color string.
  if (priority === "CRITICAL") return "var(--critical-red)";
  if (priority === "HIGH") return "var(--warning-amber)";
  if (priority === "MEDIUM") return "var(--neon-cyan)";
  return "rgba(136, 153, 170, 0.9)";
}

function scoreBarColor(threatScore) {
  // Picks a threat score bar color based on severity thresholds.
  if (threatScore >= 85) return "var(--critical-red)";
  if (threatScore >= 65) return "var(--warning-amber)";
  if (threatScore >= 35) return "var(--neon-cyan)";
  return "rgba(136, 153, 170, 0.9)";
}

export default function ThreatTable({ threats }) {
  // Renders the live threat feed table.
  const navigate = useNavigate();

  const rows = useMemo(() => (Array.isArray(threats) ? threats.slice(0, 50) : []), [threats]);

  return (
    <div className="glass-panel" style={{ padding: 14, height: 420, overflow: "hidden" }}>
      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10, marginBottom: 10 }}>
        <div style={{ fontWeight: 900, letterSpacing: "0.02em" }}>Live Threat Feed</div>
        <div className="mono muted" style={{ fontSize: 12 }}>
          top 50 / refresh 5s
        </div>
      </div>
      <div style={{ width: "100%", height: 350, overflow: "auto" }}>
        <table style={{ width: "100%", borderCollapse: "collapse" }}>
          <thead>
            <tr style={{ position: "sticky", top: 0, background: "rgba(10,14,26,0.9)", zIndex: 1 }}>
              <th className="mono" style={{ fontSize: 12, color: "var(--text-secondary)", textAlign: "left", padding: "8px 6px" }}>
                Time
              </th>
              <th className="mono" style={{ fontSize: 12, color: "var(--text-secondary)", textAlign: "left", padding: "8px 6px" }}>
                Src IP
              </th>
              <th className="mono" style={{ fontSize: 12, color: "var(--text-secondary)", textAlign: "left", padding: "8px 6px" }}>
                Ctry
              </th>
              <th className="mono" style={{ fontSize: 12, color: "var(--text-secondary)", textAlign: "left", padding: "8px 6px" }}>
                Rule Group
              </th>
              <th className="mono" style={{ fontSize: 12, color: "var(--text-secondary)", textAlign: "left", padding: "8px 6px" }}>
                Threat
              </th>
              <th className="mono" style={{ fontSize: 12, color: "var(--text-secondary)", textAlign: "left", padding: "8px 6px" }}>
                Priority
              </th>
              <th className="mono" style={{ fontSize: 12, color: "var(--text-secondary)", textAlign: "left", padding: "8px 6px" }}>
                Action
              </th>
            </tr>
          </thead>
          <tbody>
            {rows.map((r, idx) => {
              const p = r.priority || (r.threat_score >= 85 ? "CRITICAL" : r.threat_score >= 65 ? "HIGH" : r.threat_score >= 35 ? "MEDIUM" : "LOW");
              const c = priorityColor(p);
              const barC = scoreBarColor(r.threat_score);
              return (
                <motion.tr
                  key={`${r.timestamp}-${r.src_ip}-${idx}`}
                  initial={{ opacity: 0, x: -8 }}
                  animate={{ opacity: 1, x: 0 }}
                  transition={{ duration: 0.25, delay: idx * 0.05 }}
                  style={{
                    borderBottom: "1px solid rgba(0,245,255,0.06)",
                    boxShadow: p === "CRITICAL" ? `0 0 18px rgba(255,23,68,0.22)` : p === "HIGH" ? `0 0 18px rgba(255,171,0,0.20)` : p === "MEDIUM" ? `0 0 18px rgba(0,245,255,0.18)` : "none",
                  }}
                >
                  <td className="mono" style={{ fontSize: 12, padding: "10px 6px", color: "var(--text-secondary)" }}>
                    {String(r.timestamp || "").replace("T", " ").slice(0, 16)}Z
                  </td>
                  <td className="mono" style={{ fontSize: 12, padding: "10px 6px" }}>
                    {r.src_ip}
                  </td>
                  <td style={{ fontSize: 16, padding: "10px 6px" }}>{countryToFlagEmoji(r.country)}</td>
                  <td className="mono" style={{ fontSize: 12, padding: "10px 6px", color: c }}>
                    {String(r.rule_group || "").replaceAll("_", " ")}
                  </td>
                  <td style={{ padding: "10px 6px" }}>
                    <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                      <div style={{ flex: 1, height: 8, borderRadius: 999, background: "rgba(136,153,170,0.18)", overflow: "hidden", border: "1px solid rgba(0,245,255,0.08)" }}>
                        <div style={{ height: "100%", width: `${Math.max(0, Math.min(100, r.threat_score || 0))}%`, background: `linear-gradient(90deg, ${barC}, rgba(191,0,255,0.55))` }} />
                      </div>
                      <div className="mono" style={{ fontSize: 12, minWidth: 42, color: barC }}>
                        {r.threat_score}
                      </div>
                    </div>
                  </td>
                  <td style={{ padding: "10px 6px" }}>
                    <span
                      className="mono"
                      style={{
                        fontSize: 12,
                        fontWeight: 900,
                        padding: "6px 10px",
                        borderRadius: 999,
                        border: `1px solid ${c}55`,
                        background: p === "CRITICAL" ? "rgba(255,23,68,0.10)" : p === "HIGH" ? "rgba(255,171,0,0.10)" : p === "MEDIUM" ? "rgba(0,245,255,0.08)" : "rgba(136,153,170,0.08)",
                        color: c,
                        boxShadow: p === "CRITICAL" ? "0 0 20px rgba(255,23,68,0.22)" : "none",
                      }}
                    >
                      {p}
                    </span>
                  </td>
                  <td style={{ padding: "10px 6px" }}>
                    <button
                      className="mono"
                      onClick={() => navigate("/lab")}
                      style={{
                        cursor: "pointer",
                        fontSize: 12,
                        fontWeight: 800,
                        padding: "8px 10px",
                        borderRadius: 10,
                        border: "1px solid rgba(0,245,255,0.2)",
                        background: "rgba(10,14,26,0.35)",
                        color: "var(--neon-cyan)",
                        boxShadow: "0 0 20px rgba(0,245,255,0.14)",
                      }}
                    >
                      Analyze
                    </button>
                  </td>
                </motion.tr>
              );
            })}
            {rows.length === 0 ? (
              <tr>
                <td colSpan={7} className="mono muted" style={{ padding: 18, textAlign: "center" }}>
                  No threats available.
                </td>
              </tr>
            ) : null}
          </tbody>
        </table>
      </div>
    </div>
  );
}

