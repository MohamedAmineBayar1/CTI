import os
import json
from datetime import datetime

import numpy as np
import pandas as pd
from flask import Flask, jsonify, request
from flask_cors import CORS

from dataset_generator import ensure_dataset_generated, _data_paths
from inference import load_predictor


def _load_json(path):
    # Loads a JSON file and returns its contents.
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def _artifacts_paths():
    # Returns the expected paths for saved model/KPI artifacts.
    base_dir = os.path.dirname(os.path.abspath(__file__))
    artifacts_dir = os.path.join(base_dir, "artifacts")
    return {
        "metrics": os.path.join(artifacts_dir, "model_metrics.json"),
        "kpis": os.path.join(artifacts_dir, "kpis.json"),
        "xgb_importance": os.path.join(artifacts_dir, "xgb_feature_importance.json"),
    }


def _ensure_model_artifacts():
    # Checks whether model artifacts exist and returns a boolean.
    # ANN (ann_model.h5) is excluded — bypassed due to Flask/TF threading deadlock.
    base = os.path.dirname(os.path.abspath(__file__))
    paths = _artifacts_paths()
    needed = [
        os.path.exists(paths["metrics"]),
        os.path.exists(os.path.join(base, "artifacts", "rf_model.pkl")),
        os.path.exists(os.path.join(base, "artifacts", "xgb_model.pkl")),
        os.path.exists(os.path.join(base, "artifacts", "svm_model.pkl")),
        os.path.exists(os.path.join(base, "artifacts", "preprocessor.joblib")),
    ]
    return all(needed)


def _compute_priority_from_threat_score(score):
    # Maps threat score (0-100) to priority categories.
    if score >= 85:
        return "CRITICAL"
    if score >= 65:
        return "HIGH"
    if score >= 35:
        return "MEDIUM"
    return "LOW"


def _write_debug_log(msg):
    # Appends a message to debug_errors.log in the same directory as this script.
    try:
        log_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "debug_errors.log")
        with open(log_path, "a", encoding="utf-8") as f:
            f.write(f"[{datetime.utcnow().isoformat()}] {msg}\n")
    except Exception:
        pass


def _brief_description(row):
    # Generates a short human-readable event description for timeline/table.
    # Fail-safe handling for missing/none fields.
    if row is None or not hasattr(row, 'get'):
        return "Security event detected (unspecified)"
    try:
        group = row.get("rule_group", "unknown_alert")
        if not isinstance(group, str):
            group = str(group)
        verdict = row.get("label", 0)
        verdict_map = {0: "benign", 1: "suspicious", 2: "malicious"}
        return f"{group.replace('_', ' ').title()} detected ({verdict_map.get(verdict, 'unknown')})"
    except Exception as e:
        _write_debug_log(f"Error in _brief_description: {e}")
        return "Security event detected (unspecified)"


def create_app():
    # Creates and configures the Flask API application.
    app = Flask(__name__)
    CORS(app)

    paths = _data_paths()
    dataset_path = paths["dataset_path"]
    ensure_dataset_generated()

    if not os.path.exists(dataset_path):
        raise RuntimeError("Dataset generation failed: banking_soc_dataset.csv missing.")

    df = pd.read_csv(dataset_path)
    df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce", utc=True)
    df = df.dropna(subset=["timestamp"]).copy()
    df["priority"] = df["threat_score"].apply(_compute_priority_from_threat_score)
    df["country_flag"] = df["country"].apply(lambda c: "🏳️" if pd.isna(c) else str(c).strip().upper())
    df["description"] = df.apply(lambda r: _brief_description(r), axis=1)

    # Load metrics/KPIs if available.
    artifacts = _artifacts_paths()
    metrics_payload = None
    kpis_payload = None
    xgb_importance = None
    try:
        if os.path.exists(artifacts["metrics"]):
            metrics_payload = _load_json(artifacts["metrics"])
        if os.path.exists(artifacts["kpis"]):
            kpis_payload = _load_json(artifacts["kpis"])
        if os.path.exists(artifacts["xgb_importance"]):
            xgb_importance = _load_json(artifacts["xgb_importance"])
    except Exception:
        metrics_payload = None
        kpis_payload = None

    predictor = None
    try:
        if not _ensure_model_artifacts():
            print("Model artifacts missing; auto-training models.py on startup...")
            from models import main as train_models

            train_models()
        if _ensure_model_artifacts():
            predictor = load_predictor()
    except Exception as e:
        predictor = None
        print(f"Auto-training failed: {e}")

    # Use a list to store live-ingested alerts from Wazuh/Predict API
    live_alerts = []
    live_alerts_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "live_alerts.csv")
    if os.path.exists(live_alerts_path):
        try:
            live_df = pd.read_csv(live_alerts_path)
            live_df["timestamp"] = pd.to_datetime(live_df["timestamp"], errors="coerce", utc=True)
            live_alerts = live_df.to_dict(orient="records")
        except Exception:
            live_alerts = []

    def _get_merged_df():
        try:
            if not live_alerts:
                return df
            
            # Create live dataframe and convert its timestamps ONLY
            live_df = pd.DataFrame(live_alerts)
            if "timestamp" in live_df.columns:
                live_df["timestamp"] = pd.to_datetime(live_df["timestamp"], errors="coerce", utc=True)
            
            # Combine safely
            combined = pd.concat([df, live_df], ignore_index=True)
            
            # Return combined, but fallback to base df if it somehow becomes empty (which shouldn't happen)
            if combined.empty:
                return df
            return combined
        except Exception as e:
            _write_debug_log(f"Error in _get_merged_df: {e}. Falling back to base dataset.")
            return df

    @app.get("/api/summary")
    def api_summary():
        # Returns overall KPIs, model performance, and alert counts.
        m_df = _get_merged_df()
        alert_counts_by_category = m_df["rule_group"].value_counts().to_dict()
        summary = {
            "kpis": kpis_payload,
            "model_performance": metrics_payload["models"] if metrics_payload and "models" in metrics_payload else None,
            "alert_counts_by_category": alert_counts_by_category,
        }
        return jsonify(summary)

    @app.get("/api/threats")
    def api_threats():
        # Returns top 100 threats sorted by threat_score.
        m_df = _get_merged_df()
        threats = m_df.sort_values("threat_score", ascending=False).head(100).copy()
        # Ensure JSON serializable types.
        threats["threat_score"] = threats["threat_score"].astype(int)
        threats["label"] = threats["label"].astype(int)
        threats["rule_id"] = threats["rule_id"].astype(int)
        threats["rule_level"] = threats["rule_level"].astype(int)
        threats["failed_attempts"] = threats["failed_attempts"].astype(int)
        threats["bytes_sent"] = threats["bytes_sent"].astype(int)
        threats["hour_of_day"] = threats["hour_of_day"].astype(int)
        threats["is_after_hours"] = threats["is_after_hours"].astype(int)
        threats["prev_alerts_24h"] = threats["prev_alerts_24h"].astype(int)
        threats["timestamp"] = threats["timestamp"].dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        threats = threats.astype(object).where(pd.notnull(threats), None)
        return jsonify(threats.to_dict(orient="records"))

    @app.get("/api/models")
    def api_models():
        # Returns model evaluation metrics for each trained model.
        if not metrics_payload:
            return jsonify({"error": "Models not trained yet."}), 503

        models = metrics_payload.get("models", {})
        out = {}
        for k, v in models.items():
            out[k] = {
                "accuracy": v.get("accuracy"),
                "f1": v.get("f1"),
                "precision": v.get("precision"),
                "recall": v.get("recall"),
                "auc": v.get("auc"),
                "train_time_seconds": v.get("train_time_seconds"),
                "parameter_count": v.get("parameter_count"),
            }

        # Include confusion matrices for UI visualization.
        out["confusion_matrices"] = metrics_payload.get("confusion_matrices", {})
        out["xgb_feature_importance"] = xgb_importance
        return jsonify(out)

    @app.get("/api/timeline")
    def api_timeline():
        # Returns the latest 50 timeline events sorted by timestamp.
        try:
            m_df = _get_merged_df()
            if m_df.empty:
                _write_debug_log("api_timeline: m_df is empty.")
                return jsonify([])
                
            # Sort by timestamp (descending for newest first)
            # Use na_position='last' to ensure NaT doesn't crash us.
            last_50 = m_df.sort_values("timestamp", ascending=False, na_position='last').head(50).copy()
            
            # Format outputs for JSON serialization
            last_50["timestamp"] = last_50["timestamp"].apply(lambda x: x.strftime("%Y-%m-%dT%H:%M:%SZ") if hasattr(x, 'strftime') and not pd.isna(x) else "")
            last_50["label"] = last_50["label"].fillna(0).astype(int)
            last_50["threat_score"] = last_50["threat_score"].fillna(0).astype(int)
            last_50["priority"] = last_50["threat_score"].apply(_compute_priority_from_threat_score)
            
            # Ensure description is present for timeline view
            def _get_description(row):
                desc = row.get("description")
                if pd.notna(desc) and desc != "":
                    return desc
                return _brief_description(row)

            last_50["description"] = last_50.apply(_get_description, axis=1)

            last_50 = last_50.astype(object).where(pd.notnull(last_50), None)

            return jsonify(last_50.to_dict(orient="records"))
        except Exception as e:
            import traceback
            err_msg = f"Error in api_timeline: {e}\n{traceback.format_exc()}"
            _write_debug_log(err_msg)
            return jsonify([])

    @app.get("/api/kpis")
    def api_kpis():
        # Returns KPI values derived from dataset and model evaluation.
        if not kpis_payload:
            return jsonify({"error": "KPIs not available yet."}), 503
        try:
            now_day = pd.Timestamp.utcnow().normalize()

            # Coverage approximates how much of the alert stream is suspicious/malicious.
            total = int(len(df))
            suspicious_total = int((df["label"].astype(int) >= 1).sum())
            coverage = float(suspicious_total / total) if total > 0 else 0.0

            # MTTR trend over last 30 days (simulated from label severity per day).
            mttr_trend_30d = []
            mttr_base = float(kpis_payload.get("mttr_minutes", 60))
            for i in range(29, -1, -1):
                day = now_day - pd.Timedelta(days=i)
                day_df = df[df["timestamp"].dt.normalize() == day]
                day_total = int(len(day_df))
                day_ratio = float((day_df["label"].astype(int) >= 1).sum() / day_total) if day_total > 0 else 0.0
                # Simulated MTTR: more severity tends to reduce time-to-respond.
                sim = mttr_base * (1.0 - day_ratio * 0.45) + float(kpis_payload.get("false_positive_rate", 0.02)) * mttr_base * 0.2
                sim = float(max(10.0, min(240.0, sim)))
                mttr_trend_30d.append({"day": str(day.date()), "value": float(round(sim, 2))})

            # Heatmap: last 7 days x 24 hours.
            heatmap_days = []
            heatmap_matrix = []
            for d_i in range(6, -1, -1):
                day = now_day - pd.Timedelta(days=d_i)
                heatmap_days.append(str(day.date()))
                day_df = df[df["timestamp"].dt.normalize() == day]
                counts_by_hour = day_df.groupby("hour_of_day").size().to_dict()
                row = []
                for h in range(24):
                    row.append(int(counts_by_hour.get(h, 0)))
                heatmap_matrix.append([int(x) for x in row])

            # Stacked bar: alert categories by day (Benign/Suspicious/Malicious).
            alerts_by_day = []
            for i in range(14, -1, -1):
                day = now_day - pd.Timedelta(days=i)
                day_df = df[df["timestamp"].dt.normalize() == day]
                benign = int((day_df["label"].astype(int) == 0).sum())
                suspicious = int((day_df["label"].astype(int) == 1).sum())
                malicious = int((day_df["label"].astype(int) == 2).sum())
                alerts_by_day.append({"day": str(day.date()), "Benign": benign, "Suspicious": suspicious, "Malicious": malicious})

            enriched = dict(kpis_payload)
            enriched["coverage"] = float(round(coverage, 4))
            enriched["mttr_trend_30d"] = mttr_trend_30d
            enriched["alert_heatmap_7d24"] = {"days": heatmap_days, "hours": list(range(24)), "matrix": heatmap_matrix}
            enriched["alerts_by_day"] = alerts_by_day

            return jsonify(enriched)
        except Exception:
            # If enrichment fails, fall back to the base KPI payload.
            return jsonify(kpis_payload)

    @app.get("/api/report")
    def api_report():
        # Returns a complete JSON report for PDF export.
        if not metrics_payload or not kpis_payload:
            return jsonify({"error": "Report not available until training finishes."}), 503

        top_threats = df.sort_values("threat_score", ascending=False).head(10).copy()
        top_threats["timestamp"] = top_threats["timestamp"].dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        top_threats_records = top_threats.to_dict(orient="records")

        top_countries = (df["country"].value_counts().head(10).to_dict())
        top_rule_groups = (df["rule_group"].value_counts().head(5).to_dict())

        # Recommendations based on top rule groups.
        recs = []
        mapping = {
            "brute_force": "Harden authentication: enforce MFA, lockout policies, and rate limiting for high-risk sources.",
            "data_exfiltration": "Reduce exfiltration risk: isolate endpoints, enforce egress controls, and deploy DLP monitoring.",
            "privilege_escalation": "Protect privilege boundaries: audit admin actions, rotate credentials, and validate least-privilege access.",
            "lateral_movement": "Stop sideways spread: segment networks, restrict lateral credentials, and monitor east-west traffic.",
            "reconnaissance": "Expose less: reduce attack surface, detect scanning, and deploy deception where appropriate.",
        }
        for group in top_rule_groups.keys():
            recs.append(mapping.get(group, "Apply rule-tuned detections and incident response improvements for this category."))

        report = {
            "cover": {"platform": "CyberSentinel", "classification": "CONFIDENTIAL", "generatedAt": datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")},
            "executiveSummary": {
                "totalAlerts": int(len(df)),
                "criticalCount": int((df["priority"] == "CRITICAL").sum()),
                "detectionRate": kpis_payload.get("detection_rate"),
                "mttrMinutes": kpis_payload.get("mttr_minutes"),
            },
            "topThreats": top_threats_records,
            "modelPerformance": metrics_payload.get("models", {}),
            "kpiScorecard": {
                "MTTR": {
                    "current": kpis_payload.get("mttr_minutes"),
                    "target": 60,
                    "status": "✓" if kpis_payload.get("mttr_minutes", 1e9) <= 60 else "✗",
                    "trend": "↓",
                },
                "Detection Rate": {
                    "current": kpis_payload.get("detection_rate"),
                    "target": 0.95,
                    "status": "✓" if kpis_payload.get("detection_rate", 0) >= 0.95 else "✗",
                    "trend": "↑",
                },
                "False Positive Rate": {
                    "current": kpis_payload.get("false_positive_rate"),
                    "target": 0.05,
                    "status": "✓" if kpis_payload.get("false_positive_rate", 1) <= 0.05 else "✗",
                    "trend": "↓",
                },
            },
            "topAttackingCountries": top_countries,
            "recommendations": recs,
        }
        return jsonify(report)

    @app.post("/api/predict")
    def api_predict():
        # Runs ensemble prediction for an incoming alert feature payload.
        if not predictor:
            return jsonify({"error": "Models not trained or unavailable."}), 503
        payload = request.get_json(force=True, silent=True) or {}
        try:
            result = predictor.predict_one(payload)
            
            # Enrich and save to live_alerts
            new_alert = {
                **payload,
                "threat_score": result["threat_score"],
                "label": result["predicted_label"],
                "timestamp": datetime.utcnow().isoformat() + "Z",
                "priority": result["priority"],
            }
            live_alerts.append(new_alert)
            # Save to CSV to persist
            pd.DataFrame(live_alerts).to_csv(live_alerts_path, index=False)
            
            return jsonify(result)
        except Exception as e:
            import traceback
            return jsonify({"error": f"Prediction failed: {str(e)}", "traceback": traceback.format_exc()}), 500

    @app.post("/api/analyze-report")
    def api_analyze_report():
        # Analyzes an uploaded report (list/object of alerts) and returns ML verdicts.
        if not predictor:
            return jsonify({"error": "Models not trained or unavailable."}), 503

        raw_payload = request.get_json(force=True, silent=True)
        if raw_payload is None:
            return jsonify({"error": "Missing JSON payload."}), 400

        alerts = None
        if isinstance(raw_payload, list):
            alerts = raw_payload
        elif isinstance(raw_payload, dict):
            for k in ["alerts", "data", "events", "report", "items"]:
                if k in raw_payload and isinstance(raw_payload[k], list):
                    alerts = raw_payload[k]
                    break
            if alerts is None and all(isinstance(raw_payload.get(x), list) for x in ["alerts"]):
                alerts = raw_payload.get("alerts")

        if not isinstance(alerts, list) or len(alerts) == 0:
            return jsonify({"error": "No alerts found in payload. Expected an array or { alerts: [...] }."}), 400

        # Preload feature importance so we can provide per-alert contributions.
        importance = xgb_importance or {"failed_attempts": 0.2, "bytes_sent": 0.25, "rule_level": 0.2, "is_after_hours": 0.15, "prev_alerts_24h": 0.2}
        importance_total = float(sum(float(v) for v in importance.values())) if isinstance(importance, dict) else 1.0
        if importance_total <= 0:
            importance_total = 1.0
        importance_norm = {k: float(v) / importance_total for k, v in importance.items()}

        feature_keys = ["failed_attempts", "bytes_sent", "rule_level", "is_after_hours", "prev_alerts_24h"]

        def normalize_feature_value(key, val):
            # Normalizes a feature into [0..1] to compute contributions.
            try:
                x = float(val)
            except Exception:
                x = 0.0

            if key == "failed_attempts":
                return float(max(0.0, min(1.0, x / 120.0)))
            if key == "bytes_sent":
                return float(max(0.0, min(1.0, (np.log10(max(1.0, x)) / 6.0))))
            if key == "rule_level":
                return float(max(0.0, min(1.0, x / 5.0)))
            if key == "is_after_hours":
                return 1.0 if int(x) == 1 else 0.0
            if key == "prev_alerts_24h":
                return float(max(0.0, min(1.0, x / 20.0)))
            return 0.0

        try:
            predictions = predictor.predict_many(alerts)
        except Exception as e:
            import traceback
            return jsonify({"error": f"Batch prediction failed: {str(e)}", "traceback": traceback.format_exc()}), 500

        verdict_counts = {"MALICIOUS": 0, "FALSE_POSITIVE": 0, "SUSPICIOUS": 0}
        total_threat_score = 0
        enriched_predictions = []
        source_ips = {}

        for alert, pred in zip(alerts, predictions):
            alert = alert if isinstance(alert, dict) else {}
            
            # Track source IPs for summary
            sip = alert.get("src_ip", "unknown")
            source_ips[sip] = source_ips.get(sip, 0) + 1

            predicted_label = int(pred.get("predicted_label", -1))
            if predicted_label == 2:
                ai_verdict = "MALICIOUS"
            elif predicted_label == 0:
                ai_verdict = "FALSE_POSITIVE"
            else:
                ai_verdict = "SUSPICIOUS"

            for k in verdict_counts.keys():
                if k == ai_verdict:
                    verdict_counts[k] += 1

            tscore = int(pred.get("threat_score", 0) or 0)
            total_threat_score += tscore

            contrib_raw = {}
            for fk in feature_keys:
                contrib_raw[fk] = importance_norm.get(fk, 0.0) * normalize_feature_value(fk, alert.get(fk))
            contrib_sum = float(sum(contrib_raw.values())) if contrib_raw else 0.0
            if contrib_sum <= 0:
                contrib_sum = 1.0
            feature_contributions = {k: float(contrib_raw[k] / contrib_sum) for k in feature_keys}

            # PRESERVE ALL ORIGINAL FIELDS + ENRICH WITH ML
            enriched_predictions.append(
                {
                    "alert": alert,
                    "ml": {
                        **pred,
                        "ai_verdict": ai_verdict,
                        "feature_contributions": feature_contributions,
                    },
                }
            )

        avg_threat = float(total_threat_score / len(alerts)) if len(alerts) > 0 else 0.0
        malicious_ratio = verdict_counts["MALICIOUS"] / len(alerts) if len(alerts) > 0 else 0.0
        
        if avg_threat >= 75 or malicious_ratio >= 0.2:
            combined_risk_rating = "CRITICAL"
        elif avg_threat >= 45 or malicious_ratio >= 0.05:
            combined_risk_rating = "ELEVATED"
        else:
            combined_risk_rating = "STABLE"

        report_summary = {
            "totalAlerts": int(len(alerts)),
            "maliciousCount": int(verdict_counts["MALICIOUS"]),
            "falsePositiveCount": int(verdict_counts["FALSE_POSITIVE"]),
            "suspiciousCount": int(verdict_counts["SUSPICIOUS"]),
            "avgThreatScore": avg_threat,
            "combinedRiskRating": combined_risk_rating,
            "topSources": sorted(source_ips.items(), key=lambda x: x[1], reverse=True)[:5],
            "generatedAt": datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"),
        }

        recommendations = []
        group_counts = {}
        for ep in enriched_predictions:
            rg = ep["alert"].get("rule_group") or "reconnaissance"
            group_counts[rg] = group_counts.get(rg, 0) + 1
        top_groups = sorted(group_counts.items(), key=lambda x: x[1], reverse=True)[:3]
        for g, _cnt in top_groups:
            recommendations.append(f"For rule_group={g}: follow the recommended steps from the ML verdict for each alert and prioritize controls for that category.")

        return jsonify({"reportSummary": report_summary, "verdictCounts": verdict_counts, "results": enriched_predictions, "recommendations": recommendations})

    return app


app = create_app()

if __name__ == "__main__":
    app.run(port=5001, host="0.0.0.0", debug=False, threaded=False)

