import { useEffect, useMemo, useState } from "react";
import CyberFrame from "../components/CyberFrame";
import TimelineEvent from "../components/TimelineEvent";

function severityDotColor(priority) {
  // Maps priority to a visual color for evidence tags.
  if (priority === "CRITICAL") return "var(--critical-red)";
  if (priority === "HIGH") return "var(--warning-amber)";
  if (priority === "MEDIUM") return "var(--neon-cyan)";
  return "rgba(136,153,170,0.6)";
}

function extractPorts(selected) {
  // Derives synthetic ports from existing numeric features.
  const ruleId = Number(selected?.rule_id || 0);
  const bytes = Number(selected?.bytes_sent || 0);
  const srcPort = (ruleId % 65535) || 443;
  const dstPort = (bytes % 65535) || 8443;
  return { srcPort, dstPort };
}

function buildRawLog(selected) {
  // Builds a raw terminal-style log string from a selected alert.
  const ports = extractPorts(selected);
  const ts = String(selected?.timestamp || "").replace("T", " ").slice(0, 16);
  return [
    `ts=${ts}Z`,
    `agent=${selected?.agent_name || "-"}`,
    `src=${selected?.src_ip || "-"}:${ports.srcPort}`,
    `dst=${selected?.dst_ip || "-"}:${ports.dstPort}`,
    `country=${String(selected?.country || "-").toUpperCase()}`,
    `user=${selected?.user_name || "-"}`,
    `process=${selected?.process_name || "-"}`,
    `rule_group=${selected?.rule_group || "-"}`,
    `failed_attempts=${selected?.failed_attempts ?? "-"}`,
    `bytes_sent=${selected?.bytes_sent ?? "-"}`,
    `after_hours=${selected?.is_after_hours ?? "-"}`,
    `prev_alerts_24h=${selected?.prev_alerts_24h ?? "-"}`,
    `label=${selected?.label ?? "-"}`,
    `threat_score=${selected?.threat_score ?? "-"}`,
  ].join("  ");
}

function computeEvidenceTags(selected) {
  // Generates evidence tags based on alert feature thresholds.
  const tags = [];
  const after = Number(selected?.is_after_hours || 0) === 1;
  const bytes = Number(selected?.bytes_sent || 0);
  const failed = Number(selected?.failed_attempts || 0);
  const country = String(selected?.country || "").toUpperCase();

  if (after) tags.push("After-Hours");
  if (bytes >= 250000) tags.push("High Bytes");
  if (failed >= 60) tags.push("High Failed Attempts");
  if (["CN", "RU", "KP", "IR"].includes(country)) tags.push("Known Bad Country");
  if (String(selected?.rule_group || "") === "data_exfiltration") tags.push("Exfiltration Indicators");
  if (String(selected?.rule_group || "") === "privilege_escalation") tags.push("Privilege Escalation Indicators");
  if (String(selected?.rule_group || "") === "brute_force") tags.push("Brute Force Indicators");
  return tags;
}

function highlightIocs(raw, selected) {
  // Highlights IOCs (IPs, ports, usernames) in the raw log display.
  const ports = extractPorts(selected);
  const iocs = [
    selected?.src_ip,
    selected?.dst_ip,
    String(ports.srcPort),
    String(ports.dstPort),
    selected?.user_name,
  ].filter(Boolean)
    .map(String);

  if (!raw) return raw;
  let parts = [raw];
  iocs.forEach((token) => {
    const next = [];
    parts.forEach((p) => {
      if (typeof p !== "string") {
        next.push(p);
        return;
      }
      const idx = p.indexOf(token);
      if (idx === -1) {
        next.push(p);
        return;
      }
      const before = p.slice(0, idx);
      const match = p.slice(idx, idx + token.length);
      const after = p.slice(idx + token.length);
      if (before) next.push(before);
      next.push({ matchKey: `${token}-${idx}`, token: match });
      if (after) next.push(after);
    });
    parts = next;
  });

  return parts.map((p, idx) => {
    if (typeof p === "string") return <span key={idx}>{p}</span>;
    return (
      <span
        key={p.matchKey}
        style={{
          color: "var(--neon-cyan)",
          fontWeight: 900,
          background: "rgba(0,245,255,0.10)",
          border: "1px solid rgba(0,245,255,0.18)",
          padding: "0 4px",
          borderRadius: 8,
        }}
      >
        {p.token}
      </span>
    );
  });
}

export default function ForensicTimeline({ socData }) {
  // Renders the forensic timeline reconstruction interface.
  const timeline = Array.isArray(socData.timeline) ? socData.timeline : [];
  const [selected, setSelected] = useState(null);

  useEffect(() => {
    // Selects the latest event by default.
    if (timeline.length > 0 && !selected) setSelected(timeline[timeline.length - 1]);
  }, [timeline, selected]);

  const events = useMemo(() => timeline, [timeline]);
  const selectedIdx = useMemo(() => {
    if (!selected || !events.length) return -1;
    // Defensive check: ensure properties exist before comparison
    return events.findIndex((e) => e && e.timestamp === selected.timestamp && e.src_ip === selected.src_ip);
  }, [events, selected]);

  const sameIpContext = useMemo(() => {
    // Computes previous/next 3 events for the selected source IP.
    if (!selected || selectedIdx < 0) return { prev: [], next: [] };
    const srcIp = selected.src_ip;
    const same = events.filter((e) => e && e.src_ip === srcIp);
    const anchor = same.findIndex((e) => e.timestamp === selected.timestamp && e.dst_ip === selected.dst_ip);
    const prev = anchor > 0 ? same.slice(Math.max(0, anchor - 3), anchor).reverse() : [];
    const next = anchor >= 0 ? same.slice(anchor + 1, anchor + 4) : [];
    return { prev, next };
  }, [events, selected, selectedIdx]);

  const rawLog = useMemo(() => (selected ? buildRawLog(selected) : ""), [selected]);
  const tags = useMemo(() => (selected ? computeEvidenceTags(selected) : []), [selected]);
  const color = severityDotColor(selected?.priority || "LOW");

  return (
    <CyberFrame title="FORENSIC TIMELINE" status="online">
      <div style={{ display: "grid", gridTemplateColumns: "0.42fr 0.58fr", gap: 14, alignItems: "start" }}>
        <div className="glass-panel" style={{ padding: 14 }}>
          <div style={{ fontWeight: 900, marginBottom: 10 }}>Last 50 Events</div>
          <div style={{ maxHeight: 540, overflow: "auto", paddingRight: 6 }}>
            {events.length === 0 ? (
              <div className="mono muted" style={{ textAlign: "center", padding: 18 }}>
                No timeline data available.
              </div>
            ) : (
              events.map((e, idx) => (
                <TimelineEvent
                  key={`${e.timestamp}-${e.src_ip}-${idx}`}
                  event={e}
                  onSelect={(ev) => setSelected(ev)}
                  active={selected && e.timestamp === selected.timestamp && e.src_ip === selected.src_ip}
                  delay={idx * 0.03}
                />
              ))
            )}
          </div>
        </div>

        <div className="glass-panel" style={{ padding: 14 }}>
          <div style={{ display: "flex", alignItems: "flex-start", justifyContent: "space-between", gap: 12, marginBottom: 10 }}>
            <div>
              <div style={{ fontWeight: 900 }}>Event Detail</div>
              <div className="mono muted" style={{ fontSize: 12, marginTop: 4 }}>
                {selected ? `${String(selected.timestamp || "").replace("T", " ").slice(0, 16)}Z` : "Select an event"}
              </div>
            </div>
            {selected && selected.priority ? (
              <div className="mono" style={{ fontWeight: 900, color, padding: "10px 12px", borderRadius: 12, border: `1px solid ${color}66`, background: "rgba(10,14,26,0.35)" }}>
                {selected.priority}
              </div>
            ) : null}
          </div>

          {selected ? (
            <>
              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 12 }}>
                {[
                  ["Agent", selected.agent_name],
                  ["Rule Group", String(selected.rule_group || "").replaceAll("_", " ")],
                  ["Source IP", selected.src_ip],
                  ["Destination IP", selected.dst_ip],
                  ["Country", String(selected.country || "").toUpperCase()],
                  ["Process / User", `${selected.process_name} / ${selected.user_name}`],
                  ["Threat Score", selected.threat_score],
                  ["Label", selected.label === 2 ? "Malicious" : selected.label === 1 ? "Suspicious" : "Benign"],
                ].map(([k, v]) => (
                  <div key={k} style={{ padding: 12, borderRadius: 12, border: "1px solid rgba(0,245,255,0.10)", background: "rgba(10,14,26,0.25)" }}>
                    <div className="mono muted" style={{ fontSize: 11 }}>
                      {k}
                    </div>
                    <div className="mono" style={{ fontWeight: 900, marginTop: 6, wordBreak: "break-word", color: "var(--text-primary)" }}>
                      {v}
                    </div>
                  </div>
                ))}
              </div>

              <div style={{ marginTop: 12, display: "grid", gridTemplateColumns: "1fr 1fr", gap: 12 }}>
                <div className="glass-panel" style={{ padding: 12, background: "rgba(5,8,18,0.85)" }}>
                  <div style={{ fontWeight: 900, marginBottom: 8 }}>Raw Log</div>
                  <div className="mono" style={{ fontSize: 11, color: "rgba(232,244,253,0.92)", lineHeight: 1.45, wordBreak: "break-word" }}>
                    {highlightIocs(rawLog, selected)}
                  </div>
                </div>

                <div className="glass-panel" style={{ padding: 12 }}>
                  <div style={{ fontWeight: 900, marginBottom: 8 }}>Evidence Tags</div>
                  {tags.length === 0 ? (
                    <div className="mono muted" style={{ fontSize: 12 }}>
                      No tags generated.
                    </div>
                  ) : (
                    <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
                      {tags.map((t, idx) => (
                        <span
                          key={`${t}-${idx}`}
                          className="mono"
                          style={{
                            padding: "8px 10px",
                            borderRadius: 999,
                            border: `1px solid rgba(0,245,255,0.18)`,
                            background: "rgba(0,245,255,0.06)",
                            color: idx % 2 === 0 ? "var(--neon-cyan)" : color,
                            boxShadow: `0 0 18px rgba(0,245,255,0.10)`,
                            fontWeight: 900,
                          }}
                        >
                          {t}
                        </span>
                      ))}
                    </div>
                  )}
                  <div style={{ marginTop: 10 }}>
                    <div style={{ fontWeight: 900, marginBottom: 6 }}>IOC Extraction</div>
                    <div className="mono muted" style={{ fontSize: 12, lineHeight: 1.5 }}>
                      <div>
                        IPs: {selected.src_ip}, {selected.dst_ip}
                      </div>
                      <div>
                        Ports: {extractPorts(selected).srcPort}, {extractPorts(selected).dstPort}
                      </div>
                      <div>Users: {selected.user_name}</div>
                    </div>
                  </div>
                </div>
              </div>

              <div style={{ marginTop: 12 }}>
                <div style={{ fontWeight: 900, marginBottom: 8 }}>Behavioral Context (Same Source IP)</div>
                <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 12 }}>
                  <div className="glass-panel" style={{ padding: 12 }}>
                    <div className="mono muted" style={{ fontSize: 12, marginBottom: 8 }}>
                      Prev 3
                    </div>
                    {sameIpContext.prev.length === 0 ? (
                      <div className="mono muted" style={{ fontSize: 12 }}>
                        None
                      </div>
                    ) : (
                      sameIpContext.prev.map((e, idx) => (
                        <div key={`prev-${idx}`} style={{ padding: 10, borderRadius: 12, border: "1px solid rgba(0,245,255,0.08)", marginBottom: 10, background: "rgba(10,14,26,0.25)" }}>
                          <div className="mono" style={{ color: "var(--text-secondary)", fontSize: 11 }}>
                            {String(e.timestamp || "").replace("T", " ").slice(0, 16)}Z
                          </div>
                          <div style={{ fontWeight: 900, marginTop: 4 }}>{String(e.rule_group || "").replaceAll("_", " ")}</div>
                        </div>
                      ))
                    )}
                  </div>
                  <div className="glass-panel" style={{ padding: 12 }}>
                    <div className="mono muted" style={{ fontSize: 12, marginBottom: 8 }}>
                      Next 3
                    </div>
                    {sameIpContext.next.length === 0 ? (
                      <div className="mono muted" style={{ fontSize: 12 }}>
                        None
                      </div>
                    ) : (
                      sameIpContext.next.map((e, idx) => (
                        <div key={`next-${idx}`} style={{ padding: 10, borderRadius: 12, border: "1px solid rgba(0,245,255,0.08)", marginBottom: 10, background: "rgba(10,14,26,0.25)" }}>
                          <div className="mono" style={{ color: "var(--text-secondary)", fontSize: 11 }}>
                            {String(e.timestamp || "").replace("T", " ").slice(0, 16)}Z
                          </div>
                          <div style={{ fontWeight: 900, marginTop: 4 }}>{String(e.rule_group || "").replaceAll("_", " ")}</div>
                        </div>
                      ))
                    )}
                  </div>
                </div>
              </div>
            </>
          ) : (
            <div className="mono muted" style={{ textAlign: "center", padding: 18 }}>
              Click an event from the left timeline.
            </div>
          )}
        </div>
      </div>
    </CyberFrame>
  );
}

