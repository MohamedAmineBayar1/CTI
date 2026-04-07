import { ComposableMap, Geographies, Geography, ZoomableGroup, Marker, Line } from "react-simple-maps";
import { useMemo, useState } from "react";
import { geoCentroid } from "d3-geo";

const GEO_URL = "https://cdn.jsdelivr.net/npm/world-atlas@2/countries-110m.json";

function countryToFlagEmoji(countryCode) {
  // Converts a 2-letter country code to a flag emoji.
  const cc = String(countryCode || "").toUpperCase();
  if (!cc || cc.length !== 2) return "🏳️";
  const A = 0x1f1e6;
  const chars = [...cc].map((c) => A + c.charCodeAt(0) - 65);
  return String.fromCodePoint(...chars);
}

function iso2FromGeo(geo) {
  // Extracts an ISO-2 code from a react-simple-maps geography.
  const props = geo?.properties || {};
  const candidates = [
    props.iso_a2,
    props.ISO_A2,
    props.iso2,
    props.ISO2,
    props.adm0_a2,
    geo?.id,
    geo?.properties?.name2,
  ];
  for (const v of candidates) {
    const s = String(v || "").trim().toUpperCase();
    if (s && s.length === 2 && /^[A-Z]{2}$/.test(s)) return s;
  }
  return null;
}

function pickCountryColor(code, priority) {
  // Picks marker color based on severity priority rules.
  if (["CN", "RU", "KP", "IR"].includes(code) || priority === "CRITICAL") return "var(--critical-red)";
  if (priority === "HIGH") return "var(--warning-amber)";
  return "var(--neon-cyan)";
}

export default function GlobeMap({ threats }) {
  // Renders the zoomable threat globe map with pulsating country markers and attack lines.
  const [hover, setHover] = useState(null);

  const parsed = useMemo(() => {
    // Computes attack counts per country and top rule group.
    const arr = Array.isArray(threats) ? threats : [];
    const attacksByCountry = new Map();
    const topGroupByCountry = new Map();
    const priorityByCountry = new Map();

    for (const t of arr) {
      if (!t || !t.country) continue;
      const code = String(t.country).toUpperCase();
      if (!attacksByCountry.has(code)) attacksByCountry.set(code, 0);
      attacksByCountry.set(code, attacksByCountry.get(code) + 1);

      // AI Threat Score aggregation (mean of threat scores detected via ML)
      const tscore = Number(t.threat_score || 0);
      const prevScoreData = priorityByCountry.get(code) || { total: 0, count: 0, max: 0 };
      priorityByCountry.set(code, {
        total: prevScoreData.total + tscore,
        count: prevScoreData.count + 1,
        max: Math.max(prevScoreData.max, tscore),
      });

      const group = String(t.rule_group || "reconnaissance");
      const prevG = topGroupByCountry.get(code) || { group, count: 0 };
      const gCount = arr.filter((x) => x.country === code && x.rule_group === group).length;
      if (gCount >= prevG.count) topGroupByCountry.set(code, { group, count: gCount });
    }

    const countries = Array.from(attacksByCountry.entries()).map(([code, count]) => {
      const topGroup = topGroupByCountry.get(code)?.group || "reconnaissance";
      const scoreData = priorityByCountry.get(code);
      const avgScore = scoreData.total / scoreData.count;
      const maxScore = scoreData.max;
      
      // Determine priority from AI Max Score
      let pr = "LOW";
      if (maxScore >= 85) pr = "CRITICAL";
      else if (maxScore >= 65) pr = "HIGH";
      else if (maxScore >= 35) pr = "MEDIUM";
      
      const color = pickCountryColor(code, pr);
      return { code, count, topGroup, priority: pr, color, aiScore: Math.round(avgScore) };
    });

    const sorted = countries.sort((a, b) => b.count - a.count);
    return { countries: sorted };
  }, [threats]);

  // HQ coordinate is resolved from the same map geometry.
  const hqIso = "US"; // Setting HQ to US for visual balance

  return (
    <div className="glass-panel" style={{ padding: 10, overflow: "hidden", position: "relative", border: "1px solid rgba(0,245,255,0.12)", background: "rgba(10,14,26,0.3)" }}>
      <div
        className="radar-scan"
        style={{
          position: "absolute",
          inset: 0,
          zIndex: 1,
          pointerEvents: "none",
        }}
      />
      <div
        style={{
          position: "absolute",
          inset: 0,
          backgroundImage: "linear-gradient(var(--grid-color) 1px, transparent 1px), linear-gradient(90deg, var(--grid-color) 1px, transparent 1px)",
          backgroundSize: "42px 42px",
          opacity: 0.25,
          pointerEvents: "none",
        }}
      />
      {hover ? (
        <div
          style={{
            position: "absolute",
            left: hover.x,
            top: hover.y,
            transform: "translate(12px, 12px)",
            zIndex: 100,
            padding: "12px 16px",
            borderRadius: 14,
            border: `1px solid ${hover.color}44`,
            background: "rgba(6,10,22,0.92)",
            backdropFilter: "blur(16px) saturate(200%)",
            boxShadow: `0 8px 32px rgba(0,0,0,0.4), 0 0 16px ${hover.color}11`,
            minWidth: 240,
          }}
        >
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 8 }}>
            <div style={{ fontWeight: 900, color: hover.color, fontSize: 16 }}>
              {countryToFlagEmoji(hover.code)} {hover.code}
            </div>
            <div className="mono" style={{ fontSize: 10, background: hover.color, color: "var(--bg-primary)", padding: "2px 6px", borderRadius: 4, fontWeight: 900 }}>
              AI THREAT: {hover.aiScore}%
            </div>
          </div>
          <div className="mono" style={{ fontSize: 11, color: "var(--text-secondary)", display: "flex", justifyContent: "space-between" }}>
            <span>Verified Attacks:</span>
            <span style={{ color: "var(--text-primary)", fontWeight: 900 }}>{hover.count}</span>
          </div>
          <div className="mono" style={{ fontSize: 11, color: "var(--text-secondary)", marginTop: 4, display: "flex", justifyContent: "space-between" }}>
            <span>Primary Vector:</span>
            <span style={{ color: "var(--neon-purple)", fontWeight: 900 }}>{hover.topGroup.replaceAll("_", " ")}</span>
          </div>
          <div style={{ height: 4, background: "rgba(255,255,255,0.05)", borderRadius: 2, marginTop: 10, overflow: "hidden" }}>
             <div style={{ height: "100%", width: `${hover.aiScore}%`, background: hover.color }} />
          </div>
        </div>
      ) : null}

      <div style={{ width: "100%", height: 430 }}>
        <ComposableMap projection="geoEqualEarth" projectionConfig={{ scale: 205 }} width={900} height={430}>
          <ZoomableGroup disablePanning={false} enablePanning={true} zoom={1}>
            <Geographies geography={GEO_URL}>
              {({ geographies }) => {
                const centroidByIso = {};
                for (const g of geographies) {
                  const code = iso2FromGeo(g);
                  if (!code) continue;
                  try {
                    const c = geoCentroid(g.geometry || g);
                    if (Array.isArray(c) && c.length === 2) centroidByIso[code] = c;
                  } catch { }
                }

                const hqCoord = centroidByIso[hqIso] || [-95.7, 37.1]; // Default to US center

                return (
                  <>
                    {geographies.map((geo) => (
                      <Geography
                        key={geo.rsmKey}
                        geography={geo}
                        style={{
                          default: { fill: "rgba(136,153,170,0.07)", stroke: "rgba(0,245,255,0.04)", strokeWidth: 0.5 },
                          hover: { fill: "rgba(0,245,255,0.12)", stroke: "rgba(0,245,255,0.15)", strokeWidth: 1.0 },
                          pressed: { fill: "rgba(0,245,255,0.15)" },
                        }}
                      />
                    ))}

                    {parsed.countries.map((c) => {
                      const coord = centroidByIso[c.code];
                      if (!coord) return null;
                      const [lon, lat] = coord;
                      const markerSize = Math.max(3, Math.min(20, 3 + c.count * 1.5));
                      const ringSize = markerSize * 3;
                      
                      return (
                        <g key={`m-${c.code}`}>
                          <Marker coordinates={[lon, lat]}>
                             {/* AI Pulsing Rings */}
                             <circle 
                                r={ringSize} 
                                fill={c.color} 
                                opacity={0} 
                                style={{ animation: "aiPing 2.5s ease-out infinite" }}
                             />
                             <circle 
                                r={ringSize * 0.6} 
                                fill={c.color} 
                                opacity={0} 
                                style={{ animation: "aiPing 2.5s ease-out infinite", animationDelay: "0.8s" }}
                             />

                            <circle
                              r={markerSize}
                              fill={c.color}
                              opacity={0.8}
                              style={{ 
                                filter: `drop-shadow(0 0 ${markerSize}px ${c.color})`,
                                cursor: "pointer"
                              }}
                              onMouseEnter={(e) => {
                                setHover({
                                  ...c,
                                  x: e.clientX,
                                  y: e.clientY,
                                });
                              }}
                              onMouseMove={(e) => {
                                setHover((prev) => (prev ? { ...prev, x: e.clientX, y: e.clientY } : prev));
                              }}
                              onMouseLeave={() => setHover(null)}
                            />
                          </Marker>
                          <Line
                            from={coord}
                            to={hqCoord}
                            stroke={c.color}
                            strokeWidth={0.8}
                            fill="transparent"
                            strokeDasharray="4 4"
                            className="attack-line"
                            style={{ opacity: 0.4, filter: `blur(0.5px)` }}
                          />
                        </g>
                      );
                    })}
                  </>
                );
              }}
            </Geographies>
          </ZoomableGroup>
        </ComposableMap>
      </div>
      <style>{`
        @keyframes aiPing {
          0% { r: 2; opacity: 0.8; }
          70% { r: 40; opacity: 0; }
          100% { r: 40; opacity: 0; }
        }
        .attack-line {
          stroke-linecap: round;
          animation: dashFlow 2s linear infinite;
        }
        @keyframes dashFlow {
          from { stroke-dashoffset: 0; }
          to { stroke-dashoffset: -40; }
        }
        .radar-scan {
           background: conic-gradient(from 0deg at 50% 50%, rgba(0, 245, 255, 0) 0%, rgba(0, 245, 255, 0.08) 50%, rgba(0, 245, 255, 0) 100%);
           animation: radarRotate 10s linear infinite;
           transform-origin: center;
        }
        @keyframes radarRotate {
          from { transform: rotate(0deg); }
          to { transform: rotate(360deg); }
        }
      `}</style>
    </div>
  );
}

