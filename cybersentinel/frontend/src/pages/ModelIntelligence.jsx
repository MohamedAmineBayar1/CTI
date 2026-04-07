import { useMemo, useState } from "react";
import CyberFrame from "../components/CyberFrame";
import RadarChart from "../components/RadarChart";
import NeuralWave from "../components/NeuralWave";
import { motion } from "framer-motion";

function formatPct(v) {
  // Formats a numeric ratio into a percent string.
  if (typeof v !== "number" || Number.isNaN(v)) return "-";
  return `${Math.round(v * 100)}%`;
}

function cssToRgba(colorVar, alpha) {
  // Converts a CSS variable to rgba by reading computed style.
  try {
    const raw = getComputedStyle(document.documentElement).getPropertyValue(colorVar).trim();
    if (!raw) return `rgba(0,245,255,${alpha})`;
    const h = raw.startsWith("#") ? raw.slice(1) : raw;
    const full = h.length === 3 ? h.split("").map((c) => c + c).join("") : h;
    const n = parseInt(full, 16);
    const r = (n >> 16) & 255;
    const g = (n >> 8) & 255;
    const b = n & 255;
    return `rgba(${r},${g},${b},${alpha})`;
  } catch {
    return `rgba(0,245,255,${alpha})`;
  }
}

function ConfusionMatrixGrid({ matrix, classLabels }) {
  // Renders a 3x3 confusion matrix grid with intensity based on value.
  const vals = (matrix && matrix.length === 3 ? matrix : null) || [
    [0, 0, 0],
    [0, 0, 0],
    [0, 0, 0],
  ];
  const flat = vals.flat();
  const max = Math.max(...flat, 1);
  const axes = classLabels || ["Benign", "Suspicious", "Malicious"];

  return (
    <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: 8 }}>
      {vals.map((row, rIdx) =>
        row.map((v, cIdx) => {
          const t = v / max;
          const bg = cssToRgba("--neon-cyan", 0.08 + 0.65 * t);
          const border = `1px solid rgba(0,245,255,${0.12 + 0.25 * t})`;
          return (
            <div
              key={`${rIdx}-${cIdx}`}
              className="glass-panel"
              style={{
                padding: 12,
                borderRadius: 12,
                background: bg,
                border,
                minHeight: 54,
                display: "flex",
                flexDirection: "column",
                justifyContent: "center",
              }}
            >
              <div className="mono" style={{ fontWeight: 900, fontSize: 16, color: "rgba(232,244,253,0.95)" }}>
                {v}
              </div>
              <div className="mono muted" style={{ fontSize: 10 }}>
                {rIdx === 0 ? axes[0] : rIdx === 1 ? axes[1] : axes[2]}
              </div>
            </div>
          );
        })
      )}
    </div>
  );
}

export default function ModelIntelligence({ socData }) {
  // Renders the neural core monitoring page with radar, model cards, and confusion matrices.
  const models = socData.models || {};

  const modelMetrics = useMemo(() => {
    // Extracts model evaluation metrics from the API payload.
    return {
      random_forest: models?.random_forest || models?.randomForest || models?.random_forest,
      xgboost: models?.xgboost || {},
      svm: models?.svm || {},
      ann: models?.ann || {},
    };
  }, [models]);

  const bestKey = useMemo(() => {
    // Selects the best model by accuracy.
    const keys = ["random_forest", "xgboost", "svm", "ann"];
    let best = "random_forest";
    let bestAcc = -Infinity;
    keys.forEach((k) => {
      const acc = modelMetrics?.[k]?.accuracy;
      if (typeof acc === "number" && acc > bestAcc) {
        bestAcc = acc;
        best = k;
      }
    });
    return best;
  }, [modelMetrics]);

  const radarData = useMemo(() => {
    // Prepares radar chart axis/value objects.
    const metricsFor = (k) => modelMetrics?.[k] || {};
    const rf = metricsFor("random_forest");
    const xgb = metricsFor("xgboost");
    const svm = metricsFor("svm");
    const ann = metricsFor("ann");

    return [
      { axis: "Accuracy", random_forest: rf.accuracy ?? 0, xgboost: xgb.accuracy ?? 0, svm: svm.accuracy ?? 0, ann: ann.accuracy ?? 0 },
      { axis: "F1-Score", random_forest: rf.f1 ?? 0, xgboost: xgb.f1 ?? 0, svm: svm.f1 ?? 0, ann: ann.f1 ?? 0 },
      { axis: "Precision", random_forest: rf.precision ?? 0, xgboost: xgb.precision ?? 0, svm: svm.precision ?? 0, ann: ann.precision ?? 0 },
      { axis: "Recall", random_forest: rf.recall ?? 0, xgboost: xgb.recall ?? 0, svm: svm.recall ?? 0, ann: ann.recall ?? 0 },
      { axis: "AUC-ROC", random_forest: rf.auc ?? 0, xgboost: xgb.auc ?? 0, svm: svm.auc ?? 0, ann: ann.auc ?? 0 },
    ];
  }, [modelMetrics]);

  const confusionMatrices = models?.confusion_matrices || {};
  const [selectedModel, setSelectedModel] = useState(bestKey);

  const cmMatrix = confusionMatrices?.[selectedModel] || [
    [0, 0, 0],
    [0, 0, 0],
    [0, 0, 0],
  ];

  const modelOrder = [
    ["random_forest", "Random Forest", "var(--neon-cyan)"],
    ["xgboost", "XGBoost", "var(--neon-purple)"],
    ["svm", "SVM", "var(--warning-amber)"],
    ["ann", "ANN", "var(--neon-green)"],
  ];

  return (
    <CyberFrame title="MODEL INTELLIGENCE" status="online">
      <div style={{ width: "100%" }}>
        <motion.div initial={{ opacity: 0 }} animate={{ opacity: 1 }} transition={{ duration: 0.35 }}>
          <RadarChart radarData={radarData.map((d) => ({ ...d, random_forest: Math.min(1, d.random_forest), xgboost: Math.min(1, d.xgboost), svm: Math.min(1, d.svm), ann: Math.min(1, d.ann) }))} overallAccuracyByModel={modelMetrics} />
        </motion.div>

        <div style={{ display: "grid", gridTemplateColumns: "repeat(4, 1fr)", gap: 14, marginTop: 14 }}>
          {modelOrder.map(([key, label, color]) => {
            const m = modelMetrics?.[key] || {};
            const isBest = key === bestKey;
            return (
              <motion.div
                key={key}
                initial={{ opacity: 0, y: 10 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ duration: 0.25, delay: 0.05 }}
                onClick={() => setSelectedModel(key)}
                style={{
                  padding: 14,
                  borderRadius: 12,
                  border: isBest ? `1px solid ${color}cc` : "1px solid rgba(0,245,255,0.12)",
                  background: "rgba(10,14,26,0.25)",
                  cursor: "pointer",
                  boxShadow: isBest ? `0 0 32px ${color}22` : "none",
                }}
              >
                <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10 }}>
                  <div style={{ fontWeight: 900 }}>{label}</div>
                  {isBest ? (
                    <div className="mono" style={{ fontWeight: 900, color: "var(--warning-amber)" }}>
                      BEST
                    </div>
                  ) : (
                    <div className="mono muted" style={{ fontWeight: 900 }}>
                      {formatPct(m.accuracy)}
                    </div>
                  )}
                </div>
                <div className="mono" style={{ marginTop: 12, fontSize: 26, fontWeight: 900, color: color }}>
                  {formatPct(m.accuracy)}
                </div>
                <div className="mono muted" style={{ marginTop: 6, fontSize: 12 }}>
                  F1: {typeof m.f1 === "number" ? m.f1.toFixed(3) : "-"} · Precision: {typeof m.precision === "number" ? m.precision.toFixed(3) : "-"}
                </div>
                <div className="mono muted" style={{ marginTop: 6, fontSize: 12 }}>
                  Recall: {typeof m.recall === "number" ? m.recall.toFixed(3) : "-"} · AUC: {typeof m.auc === "number" ? m.auc.toFixed(3) : "-"}
                </div>
                <div className="mono muted" style={{ marginTop: 8, fontSize: 12 }}>
                  Train time: {typeof m.train_time_seconds === "number" ? `${m.train_time_seconds.toFixed(1)}s` : "-"}
                </div>
                <div className="mono muted" style={{ marginTop: 6, fontSize: 12 }}>
                  Params: {typeof m.parameter_count === "number" ? m.parameter_count.toLocaleString() : "-"}
                </div>
              </motion.div>
            );
          })}
        </div>

        <div className="glass-panel" style={{ padding: 14, marginTop: 14 }}>
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12, marginBottom: 10 }}>
            <div style={{ fontWeight: 900 }}>Confusion Matrix</div>
            <div className="mono muted" style={{ fontSize: 12 }}>
              Selected: {selectedModel}
            </div>
          </div>
          <ConfusionMatrixGrid matrix={cmMatrix} classLabels={["Benign", "Suspicious", "Malicious"]} />
        </div>

        <div style={{ marginTop: 14 }}>
          <NeuralWave height={120} />
        </div>
      </div>
    </CyberFrame>
  );
}

