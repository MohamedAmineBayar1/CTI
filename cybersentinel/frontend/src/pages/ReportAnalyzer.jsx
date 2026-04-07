import { useMemo, useState } from "react";
import axios from "axios";
import { ResponsiveContainer, PieChart, Pie, Cell, Tooltip, Bar, BarChart, XAxis, YAxis, CartesianGrid, AreaChart, Area } from "recharts";
import { motion, AnimatePresence } from "framer-motion";
import { Icon } from "@iconify/react";
import CyberFrame from "../components/CyberFrame";
import KPICard from "../components/KPICard";

const API_BASE = "http://localhost:3001";

function parseAlertsFromPayload(payload) {
  if (!payload) return null;
  if (Array.isArray(payload)) return payload;
  if (typeof payload === "object") {
    for (const k of ["alerts", "data", "events", "items", "report"]) {
      if (Array.isArray(payload[k])) return payload[k];
    }
    return null;
  }
  return null;
}

function safeJsonParse(text) {
  try {
    const v = JSON.parse(text);
    return { ok: true, value: v };
  } catch (e) {
    return { ok: false, error: e.message || String(e) };
  }
}

function verdictColor(verdict) {
  if (verdict === "MALICIOUS") return "var(--critical-red)";
  if (verdict === "FALSE_POSITIVE") return "var(--neon-green)";
  return "var(--neon-cyan)";
}

function priorityColor(priority) {
  if (priority === "CRITICAL") return "var(--critical-red)";
  if (priority === "HIGH") return "var(--warning-amber)";
  if (priority === "MEDIUM") return "var(--neon-cyan)";
  return "rgba(136,153,170,0.9)";
}

function formatTs(ts) {
  if (!ts) return "-";
  try { return String(ts).replace("T", " ").slice(0, 16) + "Z"; } catch { return "-"; }
}

export default function ReportAnalyzer() {
  const [input, setInput] = useState('{\n  "alerts": [\n    {\n      "timestamp": "2024-03-20T14:30:00Z", \n      "src_ip": "192.168.1.50", \n      "rule_group": "brute_force", \n      "failed_attempts": 45,\n      "bytes_sent": 1200,\n      "rule_level": 4,\n      "is_after_hours": 1,\n      "prev_alerts_24h": 5\n    }\n  ]\n}');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const [result, setResult] = useState(null);
  const [viewRaw, setViewRaw] = useState(false);

  const summaryCards = useMemo(() => {
    const rs = result || {};
    const vc = rs.verdictCounts || {};
    return [
      { title: "Malicious", value: vc["MALICIOUS"] ?? 0, subtitle: "AI Verdict: CRITICAL", colorVar: "var(--critical-red)" },
      { title: "False Positives", value: vc["FALSE_POSITIVE"] ?? 0, subtitle: "AI Verdict: BENIGN", colorVar: "var(--neon-green)" },
      { title: "Suspicious", value: vc["SUSPICIOUS"] ?? 0, subtitle: "Review required", colorVar: "var(--warning-amber)" },
      { title: "Global Risk", value: rs.reportSummary?.combinedRiskRating || "N/A", subtitle: "Ensemble Risk Level", colorVar: "var(--neon-purple)", isString: true },
    ];
  }, [result]);

  const handleFileUpload = (e) => {
    const file = e.target.files[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = (evt) => {
      setInput(evt.target.result);
      // Auto-submit on upload
      setTimeout(submitWithPayload(evt.target.result), 100);
    };
    reader.onerror = () => setError("Failed to read file.");
    reader.readAsText(file);
  };

  const submitWithPayload = async (payloadText) => {
    setError(null);
    const parsed = safeJsonParse(payloadText);
    if (!parsed.ok) { setError(parsed.error); return; }
    const alerts = parseAlertsFromPayload(parsed.value);
    if (!Array.isArray(alerts) || alerts.length === 0) {
      setError("No alerts found in JSON payload. Provide an Array or an object containing an 'alerts' array.");
      return;
    }
    setBusy(true);
    setResult(null); // Clear previous results
    try {
      const res = await axios.post(`${API_BASE}/api/analyze-report`, { alerts }, { timeout: 60000 });
      if (res.data && res.data.success === false) {
        setError(res.data.error || "Analysis failed.");
        setResult(null); // Do not show fallback data
      } else {
        setResult(res.data.data || res.data);
      }
    } catch (e) {
      setError(e?.response?.data?.error || e?.message || "Analysis failed.");
    } finally { setBusy(false); }
  };

  const submit = () => submitWithPayload(input);

  const dynamicColumns = useMemo(() => {
    if (!result?.results?.length) return [];
    // Gather all unique keys across all alerts to ensure complete representation
    const keys = new Set();
    result.results.forEach(r => {
      if (r.alert) Object.keys(r.alert).forEach(k => keys.add(k));
    });
    return Array.from(keys).filter(k => k !== "ml");
  }, [result]);

  return (
    <CyberFrame title="INTELLIGENT FORENSIC REPORT ANALYZER" status="online">
      <div style={{ display: "flex", flexDirection: "column", gap: 20 }}>
        {/* Input Section */}
        <div className="glass-panel" style={{ padding: 20, background: "rgba(10,14,26,0.5)", border: "1px solid rgba(0,245,255,0.12)" }}>
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 15 }}>
            <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
              <Icon icon="mdi:file-search" style={{ fontSize: 24, color: "var(--neon-cyan)" }} />
              <div style={{ fontWeight: 900, fontSize: 16 }}>Payload Injection Dropzone</div>
            </div>
            {result && (
              <button 
                onClick={() => setViewRaw(!viewRaw)}
                className="mono bold"
                style={{ background: "transparent", border: "1px solid var(--neon-cyan)", color: "var(--neon-cyan)", padding: "4px 8px", borderRadius: 4, cursor: "pointer", fontSize: 10 }}
              >
                {viewRaw ? "HIDE RAW JSON" : "VIEW RAW JSON"}
              </button>
            )}
          </div>
          
          <div style={{ display: "flex", gap: 15, alignItems: "stretch" }}>
            <label style={{ 
              flex: 1, 
              border: "1px dashed rgba(0,245,255,0.3)", 
              borderRadius: 12, 
              display: "flex", 
              flexDirection: "column", 
              alignItems: "center", 
              justifyContent: "center", 
              background: "rgba(0,10,20,0.6)", 
              cursor: "pointer",
              padding: 20,
              minHeight: 160,
              transition: "0.2s"
            }}>
              <input type="file" accept=".json" onChange={handleFileUpload} style={{ display: "none" }} />
              <Icon icon="mdi:cloud-upload-outline" style={{ fontSize: 48, color: "var(--neon-cyan)", marginBottom: 10 }} />
              <div style={{ fontWeight: 900 }}>Drop JSON Report Here</div>
              <div className="mono muted" style={{ fontSize: 11, marginTop: 4 }}>Click to browse</div>
            </label>
            
            {(!result || viewRaw) && (
              <textarea
                value={input}
                onChange={(e) => setInput(e.target.value)}
                className="mono custom-scrollbar"
                spellCheck={false}
                placeholder="Or paste JSON array here..."
                style={{
                  flex: 2, height: 160, padding: 15, borderRadius: 12, border: "1px solid rgba(0,245,255,0.15)",
                  background: "rgba(0,10,20,0.6)", color: "var(--text-primary)", outline: "none", resize: "none"
                }}
              />
            )}
          </div>

          <div style={{ display: "flex", justifyContent: "space-between", marginTop: 15, alignItems: "center" }}>
             <div className="mono muted" style={{ fontSize: 11 }}>Supports complex nested JSON. Extracts elements inside `alerts` arrays automatically.</div>
            <button
               onClick={submit}
               disabled={busy}
               className="glow-button"
               style={{
                 padding: "12px 24px", borderRadius: 8, background: "var(--neon-cyan)", color: "#000",
                 fontWeight: 900, border: "none", cursor: "pointer", transition: "0.3s"
               }}
            >
              {busy ? "ANALYZING BATCH..." : "GENERATE AI REPORT"}
            </button>
          </div>
          {error && <div className="mono" style={{ color: "var(--critical-red)", marginTop: 10, fontSize: 12 }}>{error}</div>}
        </div>

        {/* Results HUD */}
        <AnimatePresence mode="wait">
          {result && (
            <motion.div initial={{ opacity: 0, y: 20 }} animate={{ opacity: 1, y: 0 }} style={{ display: "flex", flexDirection: "column", gap: 20 }}>
              <div style={{ display: "grid", gridTemplateColumns: "repeat(4, 1fr)", gap: 15 }}>
                {summaryCards.map((c) => (
                  <KPICard key={c.title} {...c} value={c.isString ? c.value : c.value} />
                ))}
              </div>

              {/* AI ACTION CENTER */}
              <div className="glass-panel" style={{ padding: 20, borderLeft: "4px solid var(--warning-amber)" }}>
                <div style={{ fontWeight: 900, marginBottom: 15, display: "flex", alignItems: "center", gap: 8, color: "var(--warning-amber)" }}>
                  <Icon icon="mdi:shield-alert" style={{ fontSize: 20 }} />
                  AI RECOMMENDATION ACTION CENTER
                </div>
                {result.recommendations && result.recommendations.length > 0 ? (
                  <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                    {result.recommendations.map((rec, i) => (
                      <div key={i} className="mono" style={{ padding: "10px 14px", background: "rgba(255,171,0,0.08)", border: "1px solid rgba(255,171,0,0.2)", borderRadius: 6, fontSize: 12 }}>
                        {rec}
                      </div>
                    ))}
                  </div>
                ) : (
                   <div className="mono muted">No critical actions explicitly recommended.</div>
                )}
              </div>

              {/* Infographics Row */}
              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 20 }}>
                <div className="glass-panel" style={{ padding: 20 }}>
                  <div style={{ fontWeight: 900, marginBottom: 15, display: "flex", alignItems: "center", gap: 8 }}>
                    <Icon icon="mdi:chart-timeline" style={{ color: "var(--neon-purple)" }} />
                    Temporal Threat Density (24h)
                  </div>
                  <TemporalActivityChart results={result.results} />
                </div>
                <div className="glass-panel" style={{ padding: 20 }}>
                  <div style={{ fontWeight: 900, marginBottom: 15, display: "flex", alignItems: "center", gap: 8 }}>
                    <Icon icon="mdi:shield-bug" style={{ color: "var(--warning-amber)" }} />
                    Threat Vector Distribution
                  </div>
                  <RuleGroupBarChart results={result.results} />
                </div>
              </div>

              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 20 }}>
                 <div className="glass-panel" style={{ padding: 20 }}>
                  <div style={{ fontWeight: 900, marginBottom: 15, display: "flex", alignItems: "center", gap: 8 }}>
                    <Icon icon="mdi:target" style={{ color: "var(--critical-red)" }} />
                    Top Attacking Entities (Source IPs)
                  </div>
                  <SourceIpChart results={result.results} />
                </div>
                <div className="glass-panel" style={{ padding: 20 }}>
                  <div style={{ fontWeight: 900, marginBottom: 15, display: "flex", alignItems: "center", gap: 8 }}>
                    <Icon icon="mdi:brain" style={{ color: "var(--neon-cyan)" }} />
                    Ensemble Verdict Confidence
                  </div>
                  <ConfidenceChart results={result.results} />
                </div>
              </div>

              {/* Forensic Data Explorer */}
              <div className="glass-panel" style={{ padding: 0, overflow: "hidden", border: "1px solid rgba(0,245,255,0.12)" }}>
                <div style={{ padding: "12px 20px", background: "rgba(0,245,255,0.05)", borderBottom: "1px solid rgba(0,245,255,0.1)", fontWeight: 900, display: "flex", justifyContent: "space-between" }}>
                  <span style={{ display: "flex", alignItems: "center", gap: 8 }}>
                    <Icon icon="mdi:database-search" /> 
                    FORENSIC DATA EXPLORER (EXACT EXTRACTION)
                  </span>
                  <span className="mono muted" style={{ fontSize: 11 }}>{result.results.length} ENTRIES ANALYZED</span>
                </div>
                <div className="custom-scrollbar" style={{ overflowX: "auto", maxHeight: 600 }}>
                  <table style={{ width: "100%", borderCollapse: "collapse" }}>
                    <thead>
                       <tr style={{ background: "rgba(0,0,0,0.3)" }}>
                          <th className="mono" style={{ padding: 12, textAlign: "left", fontSize: 11, color: "var(--neon-cyan)", whiteSpace: "nowrap" }}>AI VERDICT</th>
                          {dynamicColumns.map(col => (
                            <th key={col} className="mono" style={{ padding: 12, textAlign: "left", fontSize: 11, color: "var(--text-secondary)", whiteSpace: "nowrap" }}>
                              {col.toUpperCase().replaceAll("_", " ")}
                            </th>
                          ))}
                          <th className="mono" style={{ padding: 12, textAlign: "left", fontSize: 11, color: "var(--neon-purple)", whiteSpace: "nowrap", minWidth: 250 }}>ML EXPLAINABILITY</th>
                       </tr>
                    </thead>
                    <tbody>
                       {result.results.map((r, i) => (
                         <tr key={i} style={{ borderBottom: "1px solid rgba(255,255,255,0.05)", transition: "0.2s" }} className="table-row-hover">
                            <td style={{ padding: 12, whiteSpace: "nowrap" }}>
                               <span className="mono bold" style={{ color: verdictColor(r.ml.ai_verdict), fontSize: 11, background: "rgba(10,14,26,0.5)", padding: "4px 8px", borderRadius: 4, border: `1px solid ${verdictColor(r.ml.ai_verdict)}44` }}>
                                 {r.ml.ai_verdict}
                               </span>
                            </td>
                            {dynamicColumns.map(col => {
                              // Ensure exact JSON representation for complex objects
                              let displayVal = r.alert[col];
                              if (displayVal === undefined || displayVal === null) displayVal = "-";
                              else if (typeof displayVal === 'object') displayVal = JSON.stringify(displayVal);
                              else displayVal = String(displayVal);
                              
                              return (
                                <td key={col} className="mono" style={{ padding: 12, fontSize: 11, color: "var(--text-secondary)", maxWidth: 300, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }} title={displayVal}>
                                  {displayVal}
                                </td>
                              );
                            })}
                            <td style={{ padding: 12, minWidth: 250 }}>
                               <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                                  {Object.entries(r.ml.feature_contributions || {}).slice(0, 3).map(([k, v]) => (
                                    <div key={k} style={{ display: "flex", alignItems: "center", gap: 6 }}>
                                       <div className="mono" style={{ fontSize: 9, flex: 1, color: "var(--text-secondary)", whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis" }}>{k.replaceAll("_"," ")}</div>
                                       <div style={{ width: 60, height: 4, background: "rgba(255,255,255,0.05)", borderRadius: 2, overflow: "hidden" }}>
                                          <div style={{ height: "100%", width: `${Math.round(v * 100)}%`, background: "var(--neon-cyan)", boxShadow: "0 0 8px var(--neon-cyan)" }} />
                                       </div>
                                       <div className="mono" style={{ fontSize: 9, width: 25, textAlign: "right" }}>{Math.round(v * 100)}%</div>
                                    </div>
                                  ))}
                               </div>
                            </td>
                         </tr>
                       ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </motion.div>
          )}
        </AnimatePresence>
      </div>
      <style>{`
        .glow-button:hover {
           box-shadow: 0 0 24px var(--neon-cyan);
           transform: translateY(-1px);
        }
        .table-row-hover:hover {
           background: rgba(0, 245, 255, 0.02);
        }
        .custom-scrollbar::-webkit-scrollbar { height: 8px; width: 8px; }
        .custom-scrollbar::-webkit-scrollbar-track { background: transparent; }
        .custom-scrollbar::-webkit-scrollbar-thumb { background: rgba(0,245,255,0.2); border-radius: 10px; }
        .custom-scrollbar::-webkit-scrollbar-corner { background: transparent; }
      `}</style>
    </CyberFrame>
  );
}

function TemporalActivityChart({ results }) {
  const data = useMemo(() => {
    const hours = Array(24).fill(0).map((_, i) => ({ hour: `${i}:00`, count: 0 }));
    results.forEach(r => {
      const ts = r.alert.timestamp;
      if (ts) {
        const h = new Date(ts).getHours();
        if (!isNaN(h)) hours[h].count++;
      }
    });
    return hours;
  }, [results]);

  return (
    <div style={{ height: 200, width: "100%" }}>
      <ResponsiveContainer>
        <AreaChart data={data}>
          <defs>
            <linearGradient id="areaGrad" x1="0" y1="0" x2="0" y2="1">
              <stop offset="5%" stopColor="var(--neon-purple)" stopOpacity={0.4}/>
              <stop offset="95%" stopColor="var(--neon-purple)" stopOpacity={0}/>
            </linearGradient>
          </defs>
          <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.05)" vertical={false} />
          <XAxis dataKey="hour" tick={{ fontSize: 9, fill: "var(--text-secondary)" }} axisLine={false} />
          <YAxis hide />
          <Tooltip contentStyle={{ background: "#0a0e1a", border: "1px solid rgba(0,245,255,0.1)", borderRadius: 10, fontSize: 11 }} />
          <Area type="monotone" dataKey="count" stroke="var(--neon-purple)" fillOpacity={1} fill="url(#areaGrad)" strokeWidth={3} />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  );
}

function RuleGroupBarChart({ results }) {
  const data = useMemo(() => {
    const map = {};
    results.forEach(r => {
      const rg = r.alert.rule_group || "unknown";
      map[rg] = (map[rg] || 0) + 1;
    });
    return Object.entries(map).map(([name, value]) => ({ name: name.replaceAll("_", " "), value })).sort((a,b) => b.value - a.value);
  }, [results]);

  return (
    <div style={{ height: 200, width: "100%" }}>
      <ResponsiveContainer>
        <BarChart data={data} layout="vertical" margin={{ left: 20 }}>
          <XAxis type="number" hide />
          <YAxis dataKey="name" type="category" tick={{ fontSize: 9, fill: "var(--text-secondary)" }} axisLine={false} width={100} />
          <Tooltip contentStyle={{ background: "#0a0e1a", border: "1px solid rgba(0,245,255,0.1)", borderRadius: 10, fontSize: 11 }} />
          <Bar dataKey="value" fill="var(--warning-amber)" radius={[0, 4, 4, 0]} barSize={14}>
             {data.map((entry, index) => (
                <Cell key={`cell-${index}`} fill={index === 0 ? "var(--warning-amber)" : "var(--neon-purple)"} fillOpacity={0.8} />
             ))}
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}

function SourceIpChart({ results }) {
  const data = useMemo(() => {
    const map = {};
    results.forEach(r => {
      const ip = r.alert.src_ip || "unknown";
      map[ip] = (map[ip] || 0) + 1;
    });
    return Object.entries(map).map(([ip, count]) => ({ ip, count })).sort((a,b) => b.count - a.count).slice(0, 5);
  }, [results]);

  return (
    <div style={{ height: 200, width: "100%" }}>
      <ResponsiveContainer>
        <BarChart data={data} margin={{ bottom: 20 }}>
          <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.05)" vertical={false} />
          <XAxis dataKey="ip" tick={{ fontSize: 9, fill: "var(--text-secondary)" }} axisLine={false} interval={0} angle={-15} textAnchor="end" />
          <YAxis hide />
          <Tooltip contentStyle={{ background: "#0a0e1a", border: "1px solid rgba(0,245,255,0.1)", borderRadius: 10, fontSize: 11 }} />
          <Bar dataKey="count" fill="var(--critical-red)" radius={[4, 4, 0, 0]} barSize={30} />
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}

function ConfidenceChart({ results }) {
  const data = useMemo(() => {
    const ranges = [
      { name: "0-20%", count: 0 }, { name: "21-40%", count: 0 }, { name: "41-60%", count: 0 },
      { name: "61-80%", count: 0 }, { name: "81-100%", count: 0 }
    ];
    results.forEach(r => {
      const conf = r.ml.confidence_pct || 0;
      const idx = Math.min(4, Math.floor(conf / 20.01));
      ranges[idx].count++;
    });
    return ranges;
  }, [results]);

  return (
    <div style={{ height: 200, width: "100%" }}>
      <ResponsiveContainer>
        <AreaChart data={data}>
          <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.05)" vertical={false} />
          <XAxis dataKey="name" tick={{ fontSize: 9, fill: "var(--text-secondary)" }} axisLine={false} />
          <YAxis hide />
          <Tooltip contentStyle={{ background: "#0a0e1a", border: "1px solid rgba(0,245,255,0.1)", borderRadius: 10, fontSize: 11 }} />
          <Area type="stepAfter" dataKey="count" stroke="var(--neon-cyan)" strokeWidth={3} fill="rgba(0, 245, 255, 0.1)" />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  );
}
