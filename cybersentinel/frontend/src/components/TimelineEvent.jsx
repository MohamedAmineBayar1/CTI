import { motion } from "framer-motion";

function severityColor(priority) {
  // Maps priority/severity to a CSS variable color for timeline dots.
  if (priority === "CRITICAL") return "var(--critical-red)";
  if (priority === "HIGH") return "var(--warning-amber)";
  if (priority === "MEDIUM") return "var(--neon-cyan)";
  return "rgba(136,153,170,0.55)";
}

export default function TimelineEvent({ event, onSelect, active, delay = 0 }) {
  // Renders a single event item in the forensic vertical timeline.
  const color = severityColor(event.priority || "LOW");
  return (
    <motion.button
      onClick={() => onSelect(event)}
      initial={{ opacity: 0, x: -10 }}
      animate={{ opacity: 1, x: 0 }}
      transition={{ duration: 0.25, delay }}
      style={{
        width: "100%",
        textAlign: "left",
        border: active ? `1px solid ${color}66` : "1px solid rgba(0,245,255,0.10)",
        background: active ? "rgba(0,245,255,0.05)" : "rgba(10,14,26,0.2)",
        borderRadius: 12,
        padding: 12,
        cursor: "pointer",
        marginBottom: 10,
        boxShadow: active ? `0 0 22px ${color}33` : "none",
      }}
    >
      <div style={{ display: "flex", alignItems: "flex-start", gap: 10 }}>
        <span
          style={{
            width: 10,
            height: 10,
            borderRadius: 999,
            background: color,
            boxShadow: `0 0 18px ${color}55`,
            marginTop: 3,
            flex: "0 0 auto",
          }}
        />
        <div style={{ flex: 1 }}>
          <div className="mono" style={{ fontSize: 12, color: "var(--text-secondary)" }}>
            {String(event.timestamp || "").replace("T", " ").slice(0, 16)}Z
          </div>
          <div style={{ fontWeight: 900, fontSize: 13, marginTop: 3 }}>
            {String(event.rule_group || "").replaceAll("_", " ")} · <span style={{ color }}>{event.priority}</span>
          </div>
          <div className="muted" style={{ fontSize: 12, marginTop: 3 }}>
            {event.agent_name} · {event.description || ""}
          </div>
        </div>
      </div>
    </motion.button>
  );
}

