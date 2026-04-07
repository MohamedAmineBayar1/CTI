import { useEffect, useMemo, useRef, useState } from "react";
import CyberFrame from "../components/CyberFrame";
import GlobeMap from "../components/GlobeMap";
import { Icon } from "@iconify/react";

function countryToFlagEmoji(countryCode) {
  // Converts a 2-letter country code to a flag emoji.
  const cc = String(countryCode || "").toUpperCase();
  if (!cc || cc.length !== 2) return "🏳️";
  const A = 0x1f1e6;
  const chars = [...cc].map((c) => A + c.charCodeAt(0) - 65);
  return String.fromCodePoint(...chars);
}

function prioritySortPriorityLabel(p) {
  // Sorts priority labels into a severity order.
  if (p === "CRITICAL") return 3;
  if (p === "HIGH") return 2;
  if (p === "MEDIUM") return 1;
  return 0;
}

function useCountUpNumber(target, durationMs) {
  // Animates a number from 0 to target using requestAnimationFrame.
  const [value, setValue] = useState(target || 0);
  const prevRef = useRef(value);

  useEffect(() => {
    // Animates from previous value to new target.
    const from = prevRef.current;
    const to = typeof target === "number" && Number.isFinite(target) ? target : 0;
    const start = performance.now();
    let raf = 0;
    function tick(now) {
      const t = Math.min(1, (now - start) / durationMs);
      const eased = 1 - Math.pow(1 - t, 3);
      const next = from + (to - from) * eased;
      setValue(next);
      if (t < 1) raf = requestAnimationFrame(tick);
      else prevRef.current = to;
    }
    raf = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf);
  }, [target, durationMs]);

  return value;
}

export default function ThreatMap({ socData }) {
  // Renders the live threat map with top attackers panel and animated total counter.
  const threats = Array.isArray(socData.threats) ? socData.threats : [];
  const [snapshot, setSnapshot] = useState(threats);
  const [snapshotAt, setSnapshotAt] = useState(Date.now());

  useEffect(() => {
    // Throttles map refresh so the map updates at most every 10 seconds.
    const now = Date.now();
    if (now - snapshotAt >= 10000) {
      setSnapshot(threats);
      setSnapshotAt(now);
    }
  }, [threats, snapshotAt]);

  const { topCountries, totalAttacks } = useMemo(() => {
    // Computes attack counts by country for top list and total counter.
    const map = new Map();
    const relevant = snapshot.filter((t) => t && Number(t.label) >= 1);
    for (const t of relevant) {
      const code = String(t.country || "").toUpperCase();
      if (!code) continue;
      map.set(code, (map.get(code) || 0) + 1);
    }
    const arr = Array.from(map.entries()).map(([country, count]) => ({ country, count }));
    arr.sort((a, b) => b.count - a.count);
    const top = arr.slice(0, 10);
    return { topCountries: top, totalAttacks: relevant.length };
  }, [snapshot]);

  const animatedTotal = useCountUpNumber(totalAttacks, 800);

  const maxTop = Math.max(...topCountries.map((x) => x.count), 1);

  // Global AI Threat Level computation
  const avgThreatScore = useMemo(() => {
    const relevant = snapshot.filter((t) => t && Number(t.label) >= 1);
    if (relevant.length === 0) return 0;
    const total = relevant.reduce((sum, t) => sum + Number(t.threat_score || 0), 0);
    return Math.round(total / relevant.length);
  }, [snapshot]);

  const threatStatus = useMemo(() => {
    if (avgThreatScore >= 75) return { label: "CRITICAL", color: "var(--critical-red)" };
    if (avgThreatScore >= 45) return { label: "ELEVATED", color: "var(--warning-amber)" };
    return { label: "NORMAL", color: "var(--neon-green)" };
  }, [avgThreatScore]);

  return (
    <CyberFrame title="GLOBAL AI THREAT MISSION CONTROL" status="online">
      <div style={{ display: "grid", gridTemplateColumns: "1fr 340px", gap: 20 }}>
        {/* Left Side: Globe and HUD */}
        <div style={{ position: "relative" }}>
          {/* AI Threat HUD */}
          <div style={{ display: "flex", gap: 14, marginBottom: 14 }}>
            <div
              className="glass-panel"
              style={{
                flex: 1,
                padding: "12px 18px",
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                borderLeft: `4px solid ${threatStatus.color}`,
              }}
            >
              <div>
                <div className="mono muted" style={{ fontSize: 10, letterSpacing: "0.1em", fontWeight: 900 }}>
                  SYSTEM THREAT LEVEL
                </div>
                <div style={{ fontSize: 24, fontWeight: 900, color: threatStatus.color, letterSpacing: "0.05em" }}>{threatStatus.label}</div>
              </div>
              <div style={{ textAlign: "right" }}>
                <div className="mono muted" style={{ fontSize: 10, letterSpacing: "0.1em", fontWeight: 900 }}>
                  AVG AI SCORE
                </div>
                <div style={{ fontSize: 24, fontWeight: 900, color: "var(--text-primary)" }}>{avgThreatScore}%</div>
              </div>
            </div>

            <div
              className="glass-panel"
              style={{
                width: 180,
                padding: "12px 18px",
                display: "flex",
                flexDirection: "column",
                justifyContent: "center",
                alignItems: "center",
              }}
            >
              <div className="mono muted" style={{ fontSize: 10, letterSpacing: "0.1em", fontWeight: 900 }}>
                TOTAL DETECTIONS
              </div>
              <div style={{ fontSize: 24, fontWeight: 900, color: "var(--neon-cyan)" }}>{Math.round(animatedTotal)}</div>
            </div>
          </div>

          < GlobeMap threats={snapshot} />

          {/* Top Attacker Overlay */}
          <div
            className="glass-panel"
            style={{
              position: "absolute",
              bottom: 24,
              left: 24,
              width: 260,
              padding: 14,
              zIndex: 10,
              background: "rgba(10,14,26,0.8)",
              backdropFilter: "blur(12px)",
            }}
          >
            <div style={{ fontWeight: 900, fontSize: 12, marginBottom: 12, display: "flex", alignItems: "center", gap: 8 }}>
              <Icon icon="mdi:alert-decagram" style={{ color: "var(--warning-amber)" }} />
              TOP ATTACK ORIGINS (AI VERIFIED)
            </div>
            {topCountries.length === 0 ? (
              <div className="mono muted" style={{ fontSize: 11 }}>
                Scanning for threats...
              </div>
            ) : (
              <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                {topCountries.slice(0, 5).map((c) => {
                  const pct = Math.round((c.count / maxTop) * 100);
                  return (
                    <div key={c.country} style={{ fontSize: 11 }}>
                      <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 4 }}>
                        <span className="mono">
                          {countryToFlagEmoji(c.country)} {c.country}
                        </span>
                        <span className="mono bold">{c.count}</span>
                      </div>
                      <div style={{ height: 4, borderRadius: 2, background: "rgba(255,255,255,0.05)", overflow: "hidden" }}>
                        <div style={{ height: "100%", width: `${pct}%`, background: "var(--neon-cyan)" }} />
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </div>

        {/* Right Side: Live Command Feed */}
        <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
          <div className="glass-panel" style={{ flex: 1, display: "flex", flexDirection: "column", padding: 0, overflow: "hidden" }}>
            <div
              style={{
                padding: "12px 16px",
                background: "rgba(0,245,255,0.05)",
                borderBottom: "1px solid rgba(0,245,255,0.1)",
                display: "flex",
                justifyContent: "space-between",
                alignItems: "center",
              }}
            >
              <div style={{ fontWeight: 900, fontSize: 13, letterSpacing: "0.05em" }}>LIVE AI COMMAND FEED</div>
              <div className="pulse-dot" />
            </div>
            <div style={{ flex: 1, overflowY: "auto", padding: 12 }} className="custom-scrollbar">
              <div style={{ display: "flex", flexDirection: "column-reverse", gap: 8 }}>
                {threats.slice(0, 40).map((t, i) => (
                  <div
                    key={i}
                    style={{
                      padding: 10,
                      borderRadius: 8,
                      background: "rgba(255,255,255,0.02)",
                      borderLeft: `3px solid ${t.label >= 2 ? "var(--critical-red)" : t.label >= 1 ? "var(--warning-amber)" : "var(--neon-cyan)"}`,
                    }}
                  >
                    <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 4 }}>
                      <span className="mono" style={{ fontSize: 10, color: "var(--text-secondary)" }}>
                        {t.timestamp.split("T")[1].slice(0, 8)}
                      </span>
                      <span
                        className="mono"
                        style={{
                          fontSize: 9,
                          fontWeight: 900,
                          color: t.label >= 2 ? "var(--critical-red)" : t.label >= 1 ? "var(--warning-amber)" : "var(--neon-cyan)",
                        }}
                      >
                        {t.label >= 2 ? "AI:MALICIOUS" : t.label >= 1 ? "AI:SUSPICIOUS" : "AI:BENIGN"}
                      </span>
                    </div>
                    <div className="mono" style={{ fontSize: 11, wordBreak: "break-all" }}>
                      <span style={{ color: "var(--neon-cyan)" }}>{t.src_ip}</span>
                      <span className="muted"> → </span>
                      <span style={{ color: "var(--neon-purple)" }}>{t.rule_group.replaceAll("_", " ")}</span>
                    </div>
                    <div style={{ marginTop: 4, display: "flex", alignItems: "center", gap: 6 }}>
                      <div style={{ width: 40, height: 2, background: "rgba(255,255,255,0.1)", borderRadius: 1 }}>
                        <div
                          style={{
                            height: "100%",
                            width: `${t.threat_score}%`,
                            background: t.label >= 2 ? "var(--critical-red)" : "var(--neon-cyan)",
                          }}
                        />
                      </div>
                      <span className="mono muted" style={{ fontSize: 9 }}>
                        SCORE: {t.threat_score}
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      </div>
      <style>{`
        .pulse-dot {
          width: 8px;
          height: 8px;
          border-radius: 50%;
          background: var(--critical-red);
          box-shadow: 0 0 10px var(--critical-red);
          animation: dotPulse 1.5s infinite;
        }
        @keyframes dotPulse {
          0% { transform: scale(1); opacity: 1; }
          50% { transform: scale(1.4); opacity: 0.5; }
          100% { transform: scale(1); opacity: 1; }
        }
        .custom-scrollbar::-webkit-scrollbar {
          width: 4px;
        }
        .custom-scrollbar::-webkit-scrollbar-track {
          background: transparent;
        }
        .custom-scrollbar::-webkit-scrollbar-thumb {
          background: rgba(0,245,255,0.1);
          border-radius: 2px;
        }
      `}</style>
    </CyberFrame>
  );
}

