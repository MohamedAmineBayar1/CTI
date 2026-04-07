import { useEffect, useMemo, useState } from "react";
import axios from "axios";
import { motion } from "framer-motion";
import CyberFrame from "../components/CyberFrame";

const API_BASE = "http://localhost:3001";

function priorityColor(score) {
  // Maps threat score to a gauge color.
  if (score >= 85) return "var(--critical-red)";
  if (score >= 65) return "var(--warning-amber)";
  if (score >= 35) return "var(--neon-cyan)";
  return "rgba(136,153,170,0.9)";
}

function verdictFromLabel(label) {
  // Converts numeric label to a verdict string.
  if (label === 2) return "MALICIOUS";
  if (label === 1) return "SUSPICIOUS";
  return "BENIGN";
}

function stageIndexFromRuleGroup(ruleGroup) {
  // Determines the active kill-chain stage index based on rule_group.
  const g = String(ruleGroup || "");
  if (g === "reconnaissance") return 1;
  if (g === "brute_force") return 3;
  if (g === "lateral_movement") return 5;
  if (g === "privilege_escalation") return 4;
  if (g === "data_exfiltration") return 6;
  return 3;
}

function playbookForRuleGroup(ruleGroup) {
  // Builds the 5-step remediation playbook for the given rule_group.
  const g = String(ruleGroup || "");
  const presets = {
    brute_force: [
      ["Block IP in firewall", "Automated"],
      ["Reset affected account", "Manual"],
      ["Enable MFA", "Automated"],
      ["Alert SOC team", "Automated"],
      ["Document incident", "Pending"],
    ],
    data_exfiltration: [
      ["Isolate endpoint", "Automated"],
      ["Capture network traffic", "Manual"],
      ["Scan for malware", "Automated"],
      ["Notify CISO", "Manual"],
      ["Preserve evidence", "Pending"],
    ],
    privilege_escalation: [
      ["Revoke elevated access", "Automated"],
      ["Audit sudo logs", "Manual"],
      ["Scan for backdoors", "Automated"],
      ["Reset credentials", "Manual"],
      ["Escalate to Tier-2", "Pending"],
    ],
  };

  if (presets[g]) return presets[g];
  return [
    ["Isolate affected assets", "Automated"],
    ["Capture and preserve evidence", "Manual"],
    ["Block or contain the suspected vector", "Automated"],
    ["Perform targeted threat hunting", "Manual"],
    ["Document findings and recommendations", "Pending"],
  ];
}

function GaugeSemicircle({ score }) {
  // Draws a semicircular SVG gauge from 0..100.
  const color = priorityColor(score);
  const clamped = Math.max(0, Math.min(100, score || 0));
  const pct = clamped / 100;

  const w = 260;
  const h = 140;
  const cx = w / 2;
  const cy = h - 10;
  const r = 92;
  const startAngle = 180;
  const endAngle = 0;
  const angle = startAngle + (endAngle - startAngle) * pct;

  function polarToCartesian(centerX, centerY, radius, deg) {
    // Converts polar coordinates to SVG cartesian coordinates.
    const rad = (deg * Math.PI) / 180;
    return { x: centerX + radius * Math.cos(rad), y: centerY - radius * Math.sin(rad) };
  }

  const start = polarToCartesian(cx, cy, r, startAngle);
  const current = polarToCartesian(cx, cy, r, angle);

  const largeArc = pct > 0.5 ? 1 : 0;
  const d = `M ${start.x} ${start.y} A ${r} ${r} 0 ${largeArc} 1 ${current.x} ${current.y}`;

  return (
    <div style={{ width: "100%", display: "flex", justifyContent: "center", marginTop: 4 }}>
      <svg width={w} height={h}>
        <path d={`M ${start.x} ${start.y} A ${r} ${r} 0 1 1 ${polarToCartesian(cx, cy, r, 0).x} ${polarToCartesian(cx, cy, r, 0).y}`} fill="none" stroke="rgba(136,153,170,0.2)" strokeWidth="12" />
        <path d={d} fill="none" stroke={color} strokeWidth="12" strokeLinecap="round" style={{ filter: "drop-shadow(0 0 18px rgba(0,245,255,0.25))" }} />
        <circle cx={cx} cy={cy} r={5} fill={color} />
        <text x={cx} y={cy - 22} textAnchor="middle" className="mono" fill="rgba(232,244,253,0.9)" fontSize="14">
          Threat Score
        </text>
        <text x={cx} y={cy + 8} textAnchor="middle" className="mono" fill={color} fontSize="28" fontWeight="800">
          {Math.round(clamped)}
        </text>
      </svg>
    </div>
  );
}

export default function IncidentLab({ socData }) {
  // Renders the AI incident war room with case selection and kill chain visualization.
  const threats = Array.isArray(socData.threats) ? socData.threats : [];
  const models = socData.models || null;

  const cases = useMemo(() => {
    // Picks top 10 malicious label=2 incidents by threat score.
    const malicious = threats.filter((t) => t && Number(t.label) === 2);
    malicious.sort((a, b) => (b.threat_score || 0) - (a.threat_score || 0));
    return malicious.slice(0, 10).map((t, i) => ({ ...t, caseId: `INC-${i + 1}` }));
  }, [threats]);

  const [selected, setSelected] = useState(cases[0] || null);
  const [prediction, setPrediction] = useState(null);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    // Auto-select the first case when the cases list changes.
    setSelected((prev) => prev || cases[0] || null);
  }, [cases]);

  useEffect(() => {
    // Loads AI prediction for the selected case.
    let cancelled = false;
    async function loadPrediction() {
      if (!selected) return;
      setLoading(true);
      setPrediction(null);
      try {
        const res = await axios.post(`${API_BASE}/api/predict`, selected, { timeout: 10000 });
        if (cancelled) return;
        if (!res.data || res.data.success === false && res.data.error) throw new Error(res.data.error);
        setPrediction(res.data.data || res.data);
      } catch (err) {
        if (!cancelled) setPrediction({ error: err.message || String(err) });
      } finally {
        if (!cancelled) setLoading(false);
      }
    }
    loadPrediction();
    return () => {
      cancelled = true;
    };
  }, [selected]);

  const xgbImportance = useMemo(() => {
    // Extracts numeric feature importance for the reasoning panel.
    return models?.xgb_feature_importance || models?.xgbFeatureImportance || models?.xgb_importance || {
      failed_attempts: 0.2,
      bytes_sent: 0.25,
      rule_level: 0.2,
      is_after_hours: 0.15,
      prev_alerts_24h: 0.2,
    };
  }, [models]);

  const activeStage = selected ? stageIndexFromRuleGroup(selected.rule_group) : 3;
  const chainStages = ["Reconnaissance", "Weaponization", "Delivery", "Exploitation", "Installation", "C2", "Exfiltration"];
  const playbook = selected ? playbookForRuleGroup(selected.rule_group) : [];

  const verdict = prediction?.verdict || verdictFromLabel(selected?.label);
  const confidencePct = prediction?.confidence_pct || 0;
  const threatScore = prediction?.threat_score || selected?.threat_score || 0;
  const gaugeColor = priorityColor(threatScore);

  return (
    <CyberFrame title="AI INCIDENT LAB" status="online">
      <div style={{ display: "grid", gridTemplateColumns: "0.33fr 0.67fr", gap: 14, alignItems: "start" }}>
        <div className="glass-panel" style={{ padding: 14 }}>
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12, marginBottom: 10 }}>
            <div style={{ fontWeight: 900 }}>Critical Incident Cases</div>
            <div className="mono muted" style={{ fontSize: 12 }}>
              label=2
            </div>
          </div>
          <div style={{ maxHeight: 520, overflow: "auto", paddingRight: 6 }}>
            {cases.length === 0 ? (
              <div className="mono muted" style={{ textAlign: "center", padding: 20 }}>
                No critical cases found.
              </div>
            ) : (
              cases.map((c) => {
                const isActive = selected?.caseId === c.caseId;
                const color = priorityColor(c.threat_score || 0);
                return (
                  <motion.div
                    key={c.caseId}
                    initial={{ opacity: 0, y: 10 }}
                    animate={{ opacity: 1, y: 0 }}
                    transition={{ duration: 0.25, delay: (cases.indexOf(c) || 0) * 0.03 }}
                    style={{
                      padding: 12,
                      borderRadius: 12,
                      border: isActive ? `1px solid ${color}88` : "1px solid rgba(0,245,255,0.12)",
                      background: isActive ? "rgba(0,245,255,0.05)" : "rgba(10,14,26,0.25)",
                      cursor: "pointer",
                      marginBottom: 10,
                      boxShadow: isActive ? `0 0 28px ${color}22` : "none",
                    }}
                    onClick={() => setSelected(c)}
                  >
                    <div style={{ display: "flex", justifyContent: "space-between", gap: 12 }}>
                      <div>
                        <div className="mono" style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                          {c.caseId}
                        </div>
                        <div className="mono" style={{ fontSize: 12, color: "var(--text-secondary)", marginTop: 4 }}>
                          {String(c.timestamp || "").replace("T", " ").slice(0, 16)}Z
                        </div>
                      </div>
                      <div
                        className="mono"
                        style={{
                          fontWeight: 900,
                          padding: "6px 10px",
                          borderRadius: 999,
                          border: `1px solid ${color}66`,
                          background: "rgba(10,14,26,0.35)",
                          color,
                          boxShadow: `0 0 18px ${color}22`,
                          height: "fit-content",
                        }}
                      >
                        {c.threat_score}
                      </div>
                    </div>
                    <div style={{ marginTop: 10, fontWeight: 900, fontSize: 13 }}>{c.src_ip}</div>
                  </motion.div>
                );
              })
            )}
          </div>
        </div>

        <div>
          <div className="glass-panel" style={{ padding: 14, marginBottom: 14 }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", gap: 14 }}>
              <div style={{ flex: 1 }}>
                <GaugeSemicircle score={threatScore} />
              </div>
              <div style={{ width: 280 }}>
                <div style={{ fontWeight: 900, marginBottom: 10 }}>AI Verdict</div>
                <div
                  className="mono"
                  style={{
                    fontWeight: 900,
                    padding: "10px 12px",
                    borderRadius: 12,
                    border: `1px solid ${gaugeColor}66`,
                    background: "rgba(10,14,26,0.35)",
                    boxShadow: `0 0 26px ${gaugeColor}22`,
                    color: gaugeColor,
                  }}
                >
                  {verdict}
                </div>
                <div className="mono muted" style={{ marginTop: 10, fontSize: 12 }}>
                  Confidence
                </div>
                <div className="mono" style={{ fontSize: 28, fontWeight: 900, color: gaugeColor }}>
                  {loading ? "..." : `${Math.round(confidencePct)}%`}
                </div>
                <div style={{ marginTop: 10, display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10 }}>
                  <div>
                    <div className="mono muted" style={{ fontSize: 12 }}>
                      Source
                    </div>
                    <div className="mono" style={{ fontSize: 12, marginTop: 6, wordBreak: "break-word" }}>
                      {selected?.src_ip || "-"}
                    </div>
                  </div>
                  <div>
                    <div className="mono muted" style={{ fontSize: 12 }}>
                      Destination
                    </div>
                    <div className="mono" style={{ fontSize: 12, marginTop: 6, wordBreak: "break-word" }}>
                      {selected?.dst_ip || "-"}
                    </div>
                  </div>
                </div>
                <div style={{ marginTop: 12 }}>
                  <div className="mono muted" style={{ fontSize: 12 }}>
                    Country / Rule Group
                  </div>
                  <div className="mono" style={{ fontSize: 12, marginTop: 6 }}>
                    {(selected?.country || "-").toString().toUpperCase()} · {String(selected?.rule_group || "").replaceAll("_", " ")}
                  </div>
                </div>
                {prediction?.error ? (
                  <div className="mono offline-pulse" style={{ marginTop: 12, fontSize: 12 }}>
                    {prediction.error}
                  </div>
                ) : null}
              </div>
            </div>
          </div>

          <div className="glass-panel" style={{ padding: 14, marginBottom: 14 }}>
            <div style={{ fontWeight: 900, marginBottom: 10 }}>Kill Chain Progression</div>
            <div style={{ display: "flex", gap: 10, alignItems: "center", flexWrap: "wrap" }}>
              {chainStages.map((s, idx) => {
                const state = idx < activeStage ? "completed" : idx === activeStage ? "active" : "future";
                const style =
                  state === "active"
                    ? { border: "1px solid var(--critical-red)66", background: "rgba(255,23,68,0.10)", color: "var(--critical-red)", boxShadow: "0 0 26px rgba(255,23,68,0.18)" }
                    : state === "completed"
                    ? { border: "1px solid var(--warning-amber)66", background: "rgba(255,171,0,0.10)", color: "var(--warning-amber)" }
                    : { border: "1px solid rgba(136,153,170,0.28)", background: "rgba(10,14,26,0.25)", color: "rgba(136,153,170,0.9)" };
                return (
                  <div
                    key={s}
                    style={{
                      flex: "1 1 200px",
                      minWidth: 180,
                      padding: "10px 10px",
                      borderRadius: 12,
                      textAlign: "center",
                      ...style,
                    }}
                  >
                    <div className="mono" style={{ fontWeight: 900, fontSize: 12 }}>
                      {idx + 1}
                    </div>
                    <div style={{ fontWeight: 900, marginTop: 6 }}>{s}</div>
                  </div>
                );
              })}
            </div>
          </div>

          <div className="glass-panel" style={{ padding: 14, marginBottom: 14 }}>
            <div style={{ fontWeight: 900, marginBottom: 10 }}>AI Reasoning Panel (XGBoost Importance)</div>
            <div style={{ display: "flex", gap: 14, flexWrap: "wrap" }}>
              {[
                ["failed_attempts", "failed_attempts"],
                ["bytes_sent", "bytes_sent"],
                ["rule_level", "rule_level"],
                ["is_after_hours", "is_after_hours"],
                ["prev_alerts_24h", "prev_alerts_24h"],
              ].map(([k, label], idx) => {
                const val = Number(xgbImportance?.[k] ?? 0);
                const pct = Math.max(0, Math.min(1, val));
                return (
                  <motion.div
                    key={k}
                    initial={{ opacity: 0, y: 10 }}
                    animate={{ opacity: 1, y: 0 }}
                    transition={{ duration: 0.25, delay: idx * 0.06 }}
                    style={{ flex: "1 1 220px", minWidth: 220 }}
                  >
                    <div style={{ display: "flex", justifyContent: "space-between", gap: 10 }}>
                      <div className="mono muted" style={{ fontSize: 12 }}>
                        {label}
                      </div>
                      <div className="mono" style={{ fontSize: 12, fontWeight: 900, color: "var(--neon-purple)" }}>
                        {Math.round(val * 100)}%
                      </div>
                    </div>
                    <div style={{ height: 12, borderRadius: 999, background: "rgba(136,153,170,0.14)", border: "1px solid rgba(0,245,255,0.10)", marginTop: 8, overflow: "hidden" }}>
                      <motion.div
                        initial={{ width: 0, opacity: 0.75 }}
                        animate={{ width: `${Math.round(pct * 100)}%`, opacity: 1 }}
                        transition={{ duration: 0.85, ease: "easeOut" }}
                        style={{
                          height: "100%",
                          borderRadius: 999,
                          background: idx % 2 === 0 ? "var(--neon-cyan)" : "var(--neon-purple)",
                          boxShadow: "0 0 18px rgba(0,245,255,0.18)",
                        }}
                      />
                    </div>
                  </motion.div>
                );
              })}
            </div>
          </div>

          <div className="glass-panel" style={{ padding: 14 }}>
            <div style={{ fontWeight: 900, marginBottom: 10 }}>Automated Response Playbook</div>
            <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
              {playbook.map((step, idx) => (
                <motion.div
                  key={String(step[0]) + idx}
                  initial={{ opacity: 0, x: -8 }}
                  animate={{ opacity: 1, x: 0 }}
                  transition={{ duration: 0.25, delay: idx * 0.08 }}
                  style={{ display: "flex", gap: 12, alignItems: "flex-start" }}
                >
                  <div
                    className="mono"
                    style={{
                      width: 34,
                      height: 34,
                      borderRadius: 12,
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "center",
                      fontWeight: 900,
                      color: "var(--neon-cyan)",
                      background: "rgba(0,245,255,0.08)",
                      border: "1px solid rgba(0,245,255,0.22)",
                      boxShadow: "0 0 20px rgba(0,245,255,0.12)",
                      flex: "0 0 auto",
                    }}
                  >
                    {idx + 1}
                  </div>
                  <div style={{ flex: 1 }}>
                    <div style={{ fontWeight: 900 }}>{step[0]}</div>
                    <div className="mono muted" style={{ marginTop: 6, fontSize: 12 }}>
                      Status:{" "}
                      <span style={{ color: step[1] === "Automated" ? "var(--neon-green)" : step[1] === "Manual" ? "var(--neon-purple)" : "var(--text-secondary)", fontWeight: 900 }}>
                        {step[1]}
                      </span>
                    </div>
                  </div>
                </motion.div>
              ))}
              {!selected ? (
                <div className="mono muted" style={{ textAlign: "center", padding: 14 }}>
                  Select a case to view the playbook.
                </div>
              ) : null}
            </div>
          </div>
        </div>
      </div>
    </CyberFrame>
  );
}

