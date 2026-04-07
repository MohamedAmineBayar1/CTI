import json
import os
from collections import Counter

import joblib
import numpy as np
import pandas as pd


def _artifacts_paths():
    # Returns paths for model artifacts needed for inference.
    base_dir = os.path.dirname(os.path.abspath(__file__))
    artifacts_dir = os.path.join(base_dir, "artifacts")
    return {
        "rf_model": os.path.join(artifacts_dir, "rf_model.pkl"),
        "xgb_model": os.path.join(artifacts_dir, "xgb_model.pkl"),
        "svm_model": os.path.join(artifacts_dir, "svm_model.pkl"),
        "ann_model": os.path.join(artifacts_dir, "ann_model.h5"),
        "preprocessor": os.path.join(artifacts_dir, "preprocessor.joblib"),
        "xgb_importance": os.path.join(artifacts_dir, "xgb_feature_importance.json"),
        "metrics": os.path.join(artifacts_dir, "model_metrics.json"),
    }


def _ip_to_int(ip):
    # Converts an IPv4 string to an integer for the preprocessor.
    try:
        parts = str(ip).split(".")
        if len(parts) != 4:
            return 0
        n = 0
        for p in parts:
            n = (n << 8) + int(p)
        return int(n)
    except Exception:
        return 0


def _priority_from_score(threat_score):
    # Maps a threat score (0-100) to a priority level.
    if threat_score >= 85:
        return "CRITICAL"
    if threat_score >= 65:
        return "HIGH"
    if threat_score >= 35:
        return "MEDIUM"
    return "LOW"


def _recommended_action_for_rule_group(rule_group):
  # Generates a recommended action steps array based on the rule group category.
    mapping = {
        "brute_force": [
            "Block IP in firewall",
            "Reset affected account",
            "Enable MFA",
            "Alert SOC team",
            "Document incident",
        ],
        "data_exfiltration": [
            "Isolate endpoint",
            "Capture network traffic",
            "Scan for malware",
            "Notify CISO",
            "Preserve evidence",
        ],
        "privilege_escalation": [
            "Revoke elevated access",
            "Audit sudo logs",
            "Scan for backdoors",
            "Reset credentials",
            "Escalate to Tier-2",
        ],
        "lateral_movement": [
            "Isolate suspected hosts",
            "Identify lateral movement paths",
            "Reset compromised credentials",
            "Patch exploited services",
            "Preserve evidence for forensics",
        ],
        "reconnaissance": [
            "Block suspicious scanners",
            "Harden exposed services",
            "Monitor for follow-on activity",
            "Deploy deception controls",
            "Document incident findings",
        ],
    }
    steps = mapping.get(str(rule_group), mapping["reconnaissance"])
    return steps


class EnsemblePredictor:
    # Loads models/preprocessor and performs ensemble predictions for incoming alerts.
    def __init__(self, seed=42):
        # Initializes model loading from artifacts files.
        import tensorflow as tf

        paths = _artifacts_paths()
        self.rf_model = joblib.load(paths["rf_model"])
        self.xgb_model = joblib.load(paths["xgb_model"])
        self.svm_model = joblib.load(paths["svm_model"])
        self.preprocessor = joblib.load(paths["preprocessor"])
        self.ann_model = tf.keras.models.load_model(paths["ann_model"])

        with open(paths["metrics"], "r", encoding="utf-8") as f:
            self.metrics = json.load(f)

        self.numeric_features = ["src_ip_int", "dst_ip_int", "rule_id", "rule_level", "failed_attempts", "bytes_sent", "hour_of_day", "is_after_hours", "prev_alerts_24h"]
        self.categorical_features = ["rule_group", "agent_name", "process_name", "user_name", "country"]

    def _prepare_input(self, features_list):
        # Converts list of raw input JSONs into the exact feature frame expected by the preprocessor.
        df = pd.DataFrame(features_list)
        for col in ["failed_attempts", "bytes_sent", "rule_id", "rule_level", "hour_of_day", "prev_alerts_24h"]:
            if col in df.columns:
                df[col] = pd.to_numeric(df[col], errors="coerce").fillna(0).astype(int)
            else:
                df[col] = 0
        if "is_after_hours" in df.columns:
            df["is_after_hours"] = pd.to_numeric(df["is_after_hours"], errors="coerce").fillna(0).astype(int)
        else:
            df["is_after_hours"] = 0

        # Create empty series if ips are not fully populated
        src_series = df["src_ip"] if "src_ip" in df.columns else pd.Series([""]*len(df))
        dst_series = df["dst_ip"] if "dst_ip" in df.columns else pd.Series([""]*len(df))
        
        df["src_ip_int"] = src_series.apply(_ip_to_int).astype(np.int64)
        df["dst_ip_int"] = dst_series.apply(_ip_to_int).astype(np.int64)

        for col in self.categorical_features:
            if col not in df.columns:
                df[col] = "unknown"
            df[col] = df[col].fillna("unknown").astype(str)

        X = df[self.numeric_features + self.categorical_features]
        return X

    def predict_one(self, features):
        return self.predict_many([features])[0]
        # Runs all models and returns a majority-vote prediction with threat score and priority.
    def predict_many(self, alerts):
        # Runs ensemble prediction for a list of alert feature dictionaries in bulk to prevent timeouts.
        if not isinstance(alerts, list) or len(alerts) == 0:
            return []
            
        valid_alerts = [a if isinstance(a, dict) else {} for a in alerts]
        X = self._prepare_input(valid_alerts)
        X_t = self.preprocessor.transform(X)

        # Batch predictions
        rf_probas = self.rf_model.predict_proba(X_t)
        xgb_probas = self.xgb_model.predict_proba(X_t)
        svm_probas = self.svm_model.predict_proba(X_t)

        # Bypass Keras ANN to avoid multi-threading deadlock in Flask on Windows
        # X_dense = X_t.toarray() if hasattr(X_t, "toarray") else np.asarray(X_t)
        # import tensorflow as tf
        # ann_tensor = tf.convert_to_tensor(X_dense, dtype=tf.float32)
        # ann_probas = self.ann_model(ann_tensor, training=False).numpy()

        results = []
        for i, features in enumerate(valid_alerts):
            rf_p = rf_probas[i]
            xgb_p = xgb_probas[i]
            svm_p = svm_probas[i]
            
            # Using 3 models instead of 4
            avg_proba = (rf_p + xgb_p + svm_p) / 3.0
            predicted_labels = [
                int(np.argmax(rf_p)), int(np.argmax(xgb_p)),
                int(np.argmax(svm_p)),
            ]
            
            vote_counts = Counter(predicted_labels)
            top_votes = vote_counts.most_common()
            if len(top_votes) == 0:
                voted_label = 0
            else:
                max_count = top_votes[0][1]
                candidates = [lbl for lbl, cnt in top_votes if cnt == max_count]
                if len(candidates) == 1:
                    voted_label = int(candidates[0])
                else:
                    voted_label = int(np.argmax(avg_proba))

            threat_score = int(round(100 * (avg_proba[2] * 1.0 + avg_proba[1] * 0.65 + avg_proba[0] * 0.10)))
            threat_score = int(max(0, min(100, threat_score)))

            priority = _priority_from_score(threat_score)
            confidence = float(max(avg_proba[voted_label], 0.0) * 100.0)

            label_map = {0: "BENIGN", 1: "SUSPICIOUS", 2: "MALICIOUS"}
            verdict = label_map.get(voted_label, "SUSPICIOUS")
            recommended_steps = _recommended_action_for_rule_group(features.get("rule_group"))
            recommended_action = "; ".join(recommended_steps)

            results.append({
                "verdict": verdict,
                "predicted_label": int(voted_label),
                "threat_score": threat_score,
                "priority": priority,
                "confidence_pct": float(round(confidence, 2)),
                "recommended_action": recommended_action,
                "recommended_steps": recommended_steps,
                "model_votes": {str(idx): int(predicted_labels[idx]) for idx in range(len(predicted_labels))},
                "model_avg_probabilities": {str(k): float(round(v, 6)) for k, v in enumerate(avg_proba.tolist())},
            })
        return results


def load_predictor():
    # Creates and returns an EnsemblePredictor instance.
    return EnsemblePredictor(seed=42)

