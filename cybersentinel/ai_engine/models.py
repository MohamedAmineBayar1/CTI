import json
import os
import time

import joblib
import numpy as np
import pandas as pd
from scipy import sparse
from sklearn.compose import ColumnTransformer
from sklearn.impute import SimpleImputer
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from sklearn.svm import SVC
from sklearn.ensemble import RandomForestClassifier

from xgboost import XGBClassifier

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import seaborn as sns

import tensorflow as tf
from tensorflow.keras import layers, models as kmodels
from tensorflow.keras.callbacks import EarlyStopping


def _artifacts_paths():
    # Returns paths for model artifacts and metrics.
    base_dir = os.path.dirname(os.path.abspath(__file__))
    artifacts_dir = os.path.join(base_dir, "artifacts")
    matrices_dir = os.path.join(artifacts_dir, "confusion_matrices")
    os.makedirs(artifacts_dir, exist_ok=True)
    os.makedirs(matrices_dir, exist_ok=True)
    return {
        "artifacts_dir": artifacts_dir,
        "matrices_dir": matrices_dir,
        "rf_model": os.path.join(artifacts_dir, "rf_model.pkl"),
        "xgb_model": os.path.join(artifacts_dir, "xgb_model.pkl"),
        "svm_model": os.path.join(artifacts_dir, "svm_model.pkl"),
        "ann_model": os.path.join(artifacts_dir, "ann_model.h5"),
        "preprocessor": os.path.join(artifacts_dir, "preprocessor.joblib"),
        "metrics": os.path.join(artifacts_dir, "model_metrics.json"),
        "kpis": os.path.join(artifacts_dir, "kpis.json"),
        "xgb_importance": os.path.join(artifacts_dir, "xgb_feature_importance.json"),
    }


def _ensure_dataset():
    # Ensures dataset exists by generating it if needed.
    from dataset_generator import ensure_dataset_generated, _data_paths

    paths = _data_paths()
    if not os.path.exists(paths["dataset_path"]):
        ensure_dataset_generated()
    return paths["dataset_path"]


def _ip_to_int(ip):
    # Converts an IPv4 string to an integer for modeling.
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


def _prepare_dataframe(df):
    # Converts raw dataset dataframe into model-ready feature columns.
    df = df.copy()
    df["src_ip_int"] = df["src_ip"].apply(_ip_to_int).astype(np.int64)
    df["dst_ip_int"] = df["dst_ip"].apply(_ip_to_int).astype(np.int64)
    df["is_after_hours"] = df["is_after_hours"].astype(int)
    return df


def _feature_columns():
    # Defines numeric and categorical feature columns for modeling.
    numeric_features = ["src_ip_int", "dst_ip_int", "rule_id", "rule_level", "failed_attempts", "bytes_sent", "hour_of_day", "is_after_hours", "prev_alerts_24h"]
    categorical_features = ["rule_group", "agent_name", "process_name", "user_name", "country"]
    label_col = "label"
    return numeric_features, categorical_features, label_col


def _build_preprocessor(numeric_features, categorical_features):
    # Builds a preprocessing pipeline for mixed numeric and categorical features.
    numeric_pipe = Pipeline(
        steps=[
            ("imputer", SimpleImputer(strategy="median")),
            ("scaler", StandardScaler(with_mean=False)),
        ]
    )
    categorical_pipe = Pipeline(
        steps=[
            ("imputer", SimpleImputer(strategy="most_frequent")),
      (
        "onehot",
        OneHotEncoder(
          handle_unknown="ignore",
          **({"sparse_output": True} if "sparse_output" in OneHotEncoder().get_params().keys() else {"sparse": True}),
        ),
      ),
        ]
    )
    preprocessor = ColumnTransformer(
        transformers=[
            ("num", numeric_pipe, numeric_features),
            ("cat", categorical_pipe, categorical_features),
        ],
        remainder="drop",
        sparse_threshold=0.3,
    )
    return preprocessor


def _train_random_forest(X_train, y_train, seed):
    # Trains a RandomForestClassifier using the provided training data.
    model = RandomForestClassifier(n_estimators=200, random_state=seed, n_jobs=-1, class_weight="balanced")
    model.fit(X_train, y_train)
    return model


def _train_xgboost(X_train, y_train, seed):
    # Trains an XGBClassifier using the provided training data.
    model = XGBClassifier(
        n_estimators=300,
        max_depth=6,
        learning_rate=0.05,
        subsample=0.8,
        colsample_bytree=0.8,
        reg_lambda=1.0,
        objective="multi:softprob",
        num_class=3,
        random_state=seed,
        eval_metric="mlogloss",
        n_jobs=-1,
    )
    model.fit(X_train, y_train)
    return model


def _train_svm(X_train, y_train, seed):
    # Trains an RBF-kernel SVM with probability calibration.
    model = SVC(kernel="rbf", probability=True, random_state=seed, C=2.0, gamma="scale", class_weight="balanced")
    model.fit(X_train, y_train)
    return model


def _train_ann(X_train_dense, y_train, input_dim, seed):
    # Trains a Keras ANN classifier on dense feature input.
    tf.keras.utils.set_random_seed(seed)
    model = kmodels.Sequential(
        [
            layers.Input(shape=(input_dim,)),
            layers.Dense(256, activation="relu"),
            layers.BatchNormalization(),
            layers.Dropout(0.3),
            layers.Dense(128, activation="relu"),
            layers.BatchNormalization(),
            layers.Dropout(0.2),
            layers.Dense(64, activation="relu"),
            layers.Dense(3, activation="softmax"),
        ]
    )
    model.compile(optimizer=tf.keras.optimizers.Adam(learning_rate=0.001), loss="sparse_categorical_crossentropy", metrics=["accuracy"])
    early_stop = EarlyStopping(monitor="val_loss", patience=10, restore_best_weights=True)
    history = model.fit(
        X_train_dense,
        y_train,
        validation_split=0.15,
        epochs=80,
        batch_size=64,
        callbacks=[early_stop],
        verbose=0,
        shuffle=True,
    )
    return model, history


def _compute_metrics(y_true, y_pred, y_proba):
    # Computes classification metrics including ROC-AUC for multiclass probabilities.
    metrics = {
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "f1": float(f1_score(y_true, y_pred, average="weighted", zero_division=0)),
        "precision": float(precision_score(y_true, y_pred, average="weighted", zero_division=0)),
        "recall": float(recall_score(y_true, y_pred, average="weighted", zero_division=0)),
    }

    try:
        auc = roc_auc_score(y_true, y_proba, multi_class="ovr", labels=[0, 1, 2], average="weighted")
        metrics["auc"] = float(auc)
    except Exception:
        metrics["auc"] = None
    return metrics


def _save_confusion_matrix_image(y_true, y_pred, class_names, out_path, title):
    # Renders and saves a confusion matrix heatmap image.
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1, 2])
    plt.figure(figsize=(7, 6))
    sns.heatmap(cm, annot=True, fmt="d", cmap="mako", cbar=False, xticklabels=class_names, yticklabels=class_names)
    plt.title(title)
    plt.xlabel("Predicted")
    plt.ylabel("Actual")
    plt.tight_layout()
    plt.savefig(out_path, dpi=160)
    plt.close()
    return cm


def _calc_kpis(df_features, y_true, y_pred):
    # Calculates KPIs from feature subset and aligned prediction arrays.
    y_true = np.asarray(y_true).astype(int)
    y_pred = np.asarray(y_pred).astype(int)
    benign_idx = y_true == 0
    suspicious_or_mal_idx = y_true == 1
    malicious_idx = y_true == 2

    benign_total = int(benign_idx.sum())
    benign_false_positives = int(((y_pred == 1) | (y_pred == 2))[benign_idx].sum())
    false_positive_rate = float(benign_false_positives / benign_total) if benign_total > 0 else 0.0

    suspicious_correct = int(((y_pred == 1) & suspicious_or_mal_idx).sum())
    malicious_correct = int(((y_pred == 2) & malicious_idx).sum())
    detection_rate = float((suspicious_correct + malicious_correct) / int((suspicious_or_mal_idx.sum() + malicious_idx.sum()))) if (suspicious_or_mal_idx.sum() + malicious_idx.sum()) > 0 else 0.0

    # Simulated MTTR based on detection rate and false positives.
    mttr_base = 95.0
    mttr_adjust = (detection_rate * 35.0) - (false_positive_rate * 25.0)
    mttr = float(max(15.0, min(240.0, mttr_base - mttr_adjust + np.random.normal(0, 8))))

    alerts_per_hour = float(df_features.groupby("hour_of_day").size().mean()) if "hour_of_day" in df_features.columns else 0.0
    alerts_by_rule_group = (
        df_features.groupby("rule_group").size().sort_values(ascending=False).to_dict() if "rule_group" in df_features.columns else {}
    )

    top_countries = df_features["country"].value_counts().head(5).to_dict() if "country" in df_features.columns else {}
    top_rule_groups = df_features["rule_group"].value_counts().head(5).to_dict() if "rule_group" in df_features.columns else {}

    return {
        "mttr_minutes": float(round(mttr, 2)),
        "false_positive_rate": float(round(false_positive_rate, 4)),
        "detection_rate": float(round(detection_rate, 4)),
        "alerts_per_hour_avg": float(round(alerts_per_hour, 2)),
        "alerts_by_rule_group": alerts_by_rule_group,
        "top_countries": top_countries,
        "top_rule_groups": top_rule_groups,
    }


def _extract_xgb_feature_importance(preprocessor, xgb_model):
    # Extracts feature importances for numeric features of interest.
    feature_names = preprocessor.get_feature_names_out()
    importances = xgb_model.feature_importances_
    # Numeric features are prefixed with "num__".
    wanted = ["num__failed_attempts", "num__bytes_sent", "num__rule_level", "num__is_after_hours", "num__prev_alerts_24h"]
    mapping = {}
    for w in wanted:
        if w in feature_names:
            idx = int(np.where(feature_names == w)[0][0])
            mapping[w.replace("num__", "")] = float(importances[idx])

    if not mapping:
        return {"failed_attempts": 0.2, "bytes_sent": 0.25, "rule_level": 0.2, "is_after_hours": 0.15, "prev_alerts_24h": 0.2}

    total = sum(mapping.values())
    if total <= 0:
        return {"failed_attempts": 0.2, "bytes_sent": 0.25, "rule_level": 0.2, "is_after_hours": 0.15, "prev_alerts_24h": 0.2}

    normalized = {k: float(v / total) for k, v in mapping.items()}
    # Ensure all keys exist.
    for k in ["failed_attempts", "bytes_sent", "rule_level", "is_after_hours", "prev_alerts_24h"]:
        normalized.setdefault(k, 0.0)
    return normalized


def main():
    # Trains all models, saves artifacts, and writes metrics to disk.
    paths = _artifacts_paths()
    dataset_path = _ensure_dataset()
    df = pd.read_csv(dataset_path)
    df = _prepare_dataframe(df)

    numeric_features, categorical_features, label_col = _feature_columns()
    preprocessor = _build_preprocessor(numeric_features, categorical_features)

    X = df[numeric_features + categorical_features]
    y = df[label_col].astype(int).values

    X_train_df, X_test_df, y_train, y_test = train_test_split(X, y, test_size=0.22, random_state=42, stratify=y)
    preprocessor.fit(X_train_df)

    X_train = preprocessor.transform(X_train_df)
    X_test = preprocessor.transform(X_test_df)
    transformed_dim = int(X_train.shape[1])

    # Random Forest
    start = time.time()
    rf_model = _train_random_forest(X_train, y_train, seed=42)
    rf_train_time = time.time() - start

    rf_pred = rf_model.predict(X_test)
    rf_proba = rf_model.predict_proba(X_test)
    rf_metrics = _compute_metrics(y_test, rf_pred, rf_proba)
    rf_cm = _save_confusion_matrix_image(
        y_test, rf_pred, class_names=["Benign", "Suspicious", "Malicious"], out_path=os.path.join(paths["matrices_dir"], "rf_confusion.png"), title="Random Forest Confusion Matrix"
    )

    # XGBoost
    start = time.time()
    xgb_model = _train_xgboost(X_train, y_train, seed=42)
    xgb_train_time = time.time() - start

    xgb_pred = xgb_model.predict(X_test)
    xgb_proba = xgb_model.predict_proba(X_test)
    xgb_metrics = _compute_metrics(y_test, xgb_pred, xgb_proba)
    xgb_cm = _save_confusion_matrix_image(
        y_test, xgb_pred, class_names=["Benign", "Suspicious", "Malicious"], out_path=os.path.join(paths["matrices_dir"], "xgb_confusion.png"), title="XGBoost Confusion Matrix"
    )

    # SVM
    start = time.time()
    svm_model = _train_svm(X_train, y_train, seed=42)
    svm_train_time = time.time() - start

    svm_pred = svm_model.predict(X_test)
    svm_proba = svm_model.predict_proba(X_test)
    svm_metrics = _compute_metrics(y_test, svm_pred, svm_proba)
    svm_cm = _save_confusion_matrix_image(
        y_test, svm_pred, class_names=["Benign", "Suspicious", "Malicious"], out_path=os.path.join(paths["matrices_dir"], "svm_confusion.png"), title="SVM Confusion Matrix"
    )

    # ANN
    X_train_dense = X_train.toarray() if sparse.issparse(X_train) else np.asarray(X_train)
    X_test_dense = X_test.toarray() if sparse.issparse(X_test) else np.asarray(X_test)
    input_dim = int(X_train_dense.shape[1])
    start = time.time()
    ann_model, _history = _train_ann(X_train_dense, y_train, input_dim=input_dim, seed=42)
    ann_train_time = time.time() - start

    ann_pred_proba = ann_model.predict(X_test_dense, verbose=0)
    ann_pred = np.argmax(ann_pred_proba, axis=1)
    ann_metrics = _compute_metrics(y_test, ann_pred, ann_pred_proba)
    ann_cm = _save_confusion_matrix_image(
        y_test, ann_pred, class_names=["Benign", "Suspicious", "Malicious"], out_path=os.path.join(paths["matrices_dir"], "ann_confusion.png"), title="ANN Confusion Matrix"
    )

    # Save models and preprocessor
    joblib.dump(rf_model, paths["rf_model"])
    joblib.dump(xgb_model, paths["xgb_model"])
    joblib.dump(svm_model, paths["svm_model"])
    preprocessor_path = paths["preprocessor"]
    joblib.dump(preprocessor, preprocessor_path)
    ann_model.save(paths["ann_model"])

    # Store XGBoost numeric feature importance for IncidentLab bars.
    xgb_importance = _extract_xgb_feature_importance(preprocessor, xgb_model)
    with open(paths["xgb_importance"], "w", encoding="utf-8") as f:
        json.dump(xgb_importance, f, indent=2)

    # Create a "best-effort" KPI baseline using XGB predicted labels.
    kpis = _calc_kpis(X_test_df, y_test, xgb_pred)
    with open(paths["kpis"], "w", encoding="utf-8") as f:
        json.dump(kpis, f, indent=2)

    # Compose metrics for API consumption.
    metrics_payload = {
        "models": {
            "random_forest": {
                "accuracy": rf_metrics["accuracy"],
                "f1": rf_metrics["f1"],
                "precision": rf_metrics["precision"],
                "recall": rf_metrics["recall"],
                "auc": rf_metrics["auc"],
                "train_time_seconds": float(round(rf_train_time, 3)),
                "parameter_count": int(rf_model.n_estimators * transformed_dim),
            },
            "xgboost": {
                "accuracy": xgb_metrics["accuracy"],
                "f1": xgb_metrics["f1"],
                "precision": xgb_metrics["precision"],
                "recall": xgb_metrics["recall"],
                "auc": xgb_metrics["auc"],
                "train_time_seconds": float(round(xgb_train_time, 3)),
                "parameter_count": int(xgb_model.n_estimators * max(1, xgb_model.max_depth) * transformed_dim / 2),
            },
            "svm": {
                "accuracy": svm_metrics["accuracy"],
                "f1": svm_metrics["f1"],
                "precision": svm_metrics["precision"],
                "recall": svm_metrics["recall"],
                "auc": svm_metrics["auc"],
                "train_time_seconds": float(round(svm_train_time, 3)),
                "parameter_count": int(
                    (svm_model.support_vectors_.shape[0] * svm_model.support_vectors_.shape[1])
                    if hasattr(svm_model, "support_vectors_") and svm_model.support_vectors_ is not None
                    else transformed_dim
                ),
            },
            "ann": {
                "accuracy": ann_metrics["accuracy"],
                "f1": ann_metrics["f1"],
                "precision": ann_metrics["precision"],
                "recall": ann_metrics["recall"],
                "auc": ann_metrics["auc"],
                "train_time_seconds": float(round(ann_train_time, 3)),
                "parameter_count": int(ann_model.count_params()),
            },
        },
        "confusion_matrices": {
            "random_forest": rf_cm.tolist(),
            "xgboost": xgb_cm.tolist(),
            "svm": svm_cm.tolist(),
            "ann": ann_cm.tolist(),
        },
        "xgb_feature_importance": xgb_importance,
        "class_order": ["Benign", "Suspicious", "Malicious"],
    }

    with open(paths["metrics"], "w", encoding="utf-8") as f:
        json.dump(metrics_payload, f, indent=2)


if __name__ == "__main__":
    main()

