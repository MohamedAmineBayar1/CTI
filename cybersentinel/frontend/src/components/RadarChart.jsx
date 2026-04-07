import { ResponsiveContainer, Radar, RadarChart, PolarGrid, PolarAngleAxis, Legend } from "recharts";

function cssVar(v) {
  // Returns a CSS variable reference string.
  return v;
}

function LegendWithBadges({ payload }) {
  // Renders a custom legend with model names and accuracy badges.
  return (
    <div style={{ display: "flex", flexWrap: "wrap", gap: 12, marginTop: 10 }}>
      {(payload || []).map((p) => (
        <div
          key={p.id}
          style={{
            display: "flex",
            alignItems: "center",
            gap: 10,
            padding: "8px 10px",
            borderRadius: 12,
            border: "1px solid rgba(0,245,255,0.12)",
            background: "rgba(10,14,26,0.35)",
          }}
        >
          <span style={{ width: 10, height: 10, borderRadius: 999, background: p.color, boxShadow: `0 0 16px ${p.color}55` }} />
          <span style={{ fontWeight: 900 }}>{p.value}</span>
          {typeof p.accuracy === "number" ? (
            <span className="mono" style={{ marginLeft: 6, color: p.color, fontWeight: 900 }}>
              {Math.round(p.accuracy * 100)}%
            </span>
          ) : null}
        </div>
      ))}
    </div>
  );
}

export default function CyberRadarChart({ radarData, overallAccuracyByModel }) {
  // Renders the neural core model comparison radar chart.
  const colors = {
    random_forest: "var(--neon-cyan)",
    xgboost: "var(--neon-purple)",
    svm: "var(--warning-amber)",
    ann: "var(--neon-green)",
  };

  const legendPayload = [
    { value: "Random Forest", id: "random_forest", color: colors.random_forest, accuracy: overallAccuracyByModel?.random_forest?.accuracy },
    { value: "XGBoost", id: "xgboost", color: colors.xgboost, accuracy: overallAccuracyByModel?.xgboost?.accuracy },
    { value: "SVM", id: "svm", color: colors.svm, accuracy: overallAccuracyByModel?.svm?.accuracy },
    { value: "ANN", id: "ann", color: colors.ann, accuracy: overallAccuracyByModel?.ann?.accuracy },
  ];

  return (
    <div className="glass-panel" style={{ padding: 16 }}>
      <div style={{ fontWeight: 900, marginBottom: 8 }}>Model Comparison Radar</div>
      <div style={{ width: "100%", height: 280 }}>
        <ResponsiveContainer>
          <RadarChart data={radarData} outerRadius={95}>
            <PolarGrid stroke="rgba(0,245,255,0.10)" />
            <PolarAngleAxis dataKey="axis" stroke="rgba(136,153,170,0.7)" />
            <Legend content={() => <LegendWithBadges payload={legendPayload} />} />
            <Radar dataKey="random_forest" name="Random Forest" stroke={colors.random_forest} fill={colors.random_forest} fillOpacity={0.15} />
            <Radar dataKey="xgboost" name="XGBoost" stroke={colors.xgboost} fill={colors.xgboost} fillOpacity={0.15} />
            <Radar dataKey="svm" name="SVM" stroke={colors.svm} fill={colors.svm} fillOpacity={0.15} />
            <Radar dataKey="ann" name="ANN" stroke={colors.ann} fill={colors.ann} fillOpacity={0.15} />
          </RadarChart>
        </ResponsiveContainer>
      </div>
    </div>
  );
}

