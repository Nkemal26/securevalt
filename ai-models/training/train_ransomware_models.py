"""
Trains and evaluates SecureVault's AI Threat Detection models:
1. Isolation Forest (unsupervised behavioral anomaly detection)
2. Random Forest Classifier (supervised ransomware / suspicious activity classification)

Outputs:
- ai-models/models/threat_detector_v1.joblib
- ai-models/evaluation/evaluation_report_v1.json (precision, recall, F1, confusion matrix, FPR)

Feature vector (strictly privacy-conscious operational telemetry — ZERO plaintext file content):
  [0] files_modified_per_min
  [1] files_deleted_per_min
  [2] files_renamed_per_min
  [3] suspicious_ext_ratio        (0.0 - 1.0)
  [4] entropy_delta_hint          (0.0 - 1.0, client-computed byte entropy increase)
  [5] failed_auth_attempts
  [6] backup_frequency_zscore
  [7] storage_growth_ratio
  [8] config_change_flags
"""

import json
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import (
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

FEATURE_NAMES = [
    "files_modified_per_min",
    "files_deleted_per_min",
    "files_renamed_per_min",
    "suspicious_ext_ratio",
    "entropy_delta_hint",
    "failed_auth_attempts",
    "backup_frequency_zscore",
    "storage_growth_ratio",
    "config_change_flags",
]


def generate_benchmark_telemetry(seed: int = 42) -> tuple[np.ndarray, np.ndarray]:
    """
    Generates a reproducible benchmark dataset with overlapping borderline classes
    (benign daily work, benign heavy git/build bursts, subtle anomalies, and ransomware
    encryption/rename/delete bursts) so evaluation metrics are realistic and defensible.
    """
    rng = np.random.default_rng(seed)

    # Normal everyday workstation activity (n=1200)
    normal = np.column_stack(
        [
            rng.gamma(2.0, 2.5, 1200),          # files_modified_per_min (~5)
            rng.poisson(0.6, 1200),             # files_deleted_per_min
            rng.poisson(0.5, 1200),             # files_renamed_per_min
            rng.beta(1.0, 40.0, 1200),          # suspicious_ext_ratio (~0.02)
            rng.beta(1.5, 12.0, 1200),          # entropy_delta_hint (~0.11)
            rng.poisson(0.2, 1200),             # failed_auth_attempts
            rng.normal(0.0, 0.8, 1200),         # backup_frequency_zscore
            rng.normal(1.02, 0.08, 1200),       # storage_growth_ratio
            rng.binomial(1, 0.03, 1200),        # config_change_flags
        ]
    )

    # Benign heavy developer/archive activity (borderline false-positive stress set, n=300)
    heavy_benign = np.column_stack(
        [
            rng.normal(42.0, 15.0, 300).clip(5, 120),
            rng.normal(12.0, 6.0, 300).clip(0, 40),
            rng.normal(8.0, 4.0, 300).clip(0, 30),
            rng.beta(1.2, 18.0, 300),
            rng.beta(2.5, 7.0, 300),
            rng.poisson(0.5, 300),
            rng.normal(1.3, 0.9, 300),
            rng.normal(1.35, 0.25, 300),
            rng.binomial(1, 0.15, 300),
        ]
    )

    # Ransomware / malicious sabotage telemetry (n=500, including stealthy/slow variants)
    ransomware_fast = np.column_stack(
        [
            rng.normal(180.0, 60.0, 350).clip(40, 500),
            rng.normal(45.0, 25.0, 350).clip(5, 200),
            rng.normal(130.0, 50.0, 350).clip(20, 400),
            rng.beta(8.0, 2.0, 350),
            rng.beta(9.0, 1.8, 350),
            rng.poisson(2.5, 350),
            rng.normal(3.4, 1.2, 350),
            rng.normal(2.4, 0.6, 350),
            rng.binomial(1, 0.65, 350),
        ]
    )
    ransomware_slow = np.column_stack(
        [
            rng.normal(55.0, 20.0, 150).clip(15, 140),
            rng.normal(18.0, 10.0, 150).clip(2, 60),
            rng.normal(32.0, 14.0, 150).clip(5, 90),
            rng.beta(4.0, 4.5, 150),
            rng.beta(5.0, 3.0, 150),
            rng.poisson(1.8, 150),
            rng.normal(2.0, 1.1, 150),
            rng.normal(1.65, 0.35, 150),
            rng.binomial(1, 0.45, 150),
        ]
    )

    X = np.vstack([normal, heavy_benign, ransomware_fast, ransomware_slow])
    y = np.concatenate(
        [
            np.zeros(len(normal) + len(heavy_benign), dtype=int),
            np.ones(len(ransomware_fast) + len(ransomware_slow), dtype=int),
        ]
    )
    return X, y


def train_and_evaluate(root_dir: Path) -> dict:
    X, y = generate_benchmark_telemetry(seed=42)
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.25, random_state=42, stratify=y
    )

    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)

    # 1. Isolation Forest trained strictly on benign samples (unsupervised anomaly detector)
    benign_train = X_train_scaled[y_train == 0]
    iso_forest = IsolationForest(
        n_estimators=150,
        contamination=0.05,
        random_state=42,
    )
    iso_forest.fit(benign_train)
    iso_preds = (iso_forest.predict(X_test_scaled) == -1).astype(int)
    iso_cm = confusion_matrix(y_test, iso_preds)
    tn_i, fp_i, fn_i, tp_i = iso_cm.ravel()

    # 2. Random Forest Classifier (supervised behavioral classifier)
    rf_clf = RandomForestClassifier(
        n_estimators=200,
        max_depth=10,
        min_samples_leaf=3,
        class_weight="balanced",
        random_state=42,
    )
    rf_clf.fit(X_train_scaled, y_train)
    rf_preds = rf_clf.predict(X_test_scaled)
    rf_cm = confusion_matrix(y_test, rf_preds)
    tn_r, fp_r, fn_r, tp_r = rf_cm.ravel()

    report = {
        "model_version": "sv-threat-v1.0",
        "trained_at_utc": datetime.now(timezone.utc).isoformat(),
        "feature_names": FEATURE_NAMES,
        "dataset_summary": {
            "total_samples": int(len(X)),
            "train_samples": int(len(X_train)),
            "test_samples": int(len(X_test)),
            "positive_class_test": int(y_test.sum()),
            "negative_class_test": int((y_test == 0).sum()),
            "note": "Includes overlapping heavy-benign and stealthy-slow-ransomware samples; does not claim perfect detection.",
        },
        "isolation_forest": {
            "precision": round(float(precision_score(y_test, iso_preds, zero_division=0)), 4),
            "recall": round(float(recall_score(y_test, iso_preds, zero_division=0)), 4),
            "f1_score": round(float(f1_score(y_test, iso_preds, zero_division=0)), 4),
            "false_positive_rate": round(float(fp_i / (fp_i + tn_i)), 4),
            "confusion_matrix": {"tn": int(tn_i), "fp": int(fp_i), "fn": int(fn_i), "tp": int(tp_i)},
        },
        "random_forest": {
            "precision": round(float(precision_score(y_test, rf_preds, zero_division=0)), 4),
            "recall": round(float(recall_score(y_test, rf_preds, zero_division=0)), 4),
            "f1_score": round(float(f1_score(y_test, rf_preds, zero_division=0)), 4),
            "false_positive_rate": round(float(fp_r / (fp_r + tn_r)), 4),
            "confusion_matrix": {"tn": int(tn_r), "fp": int(fp_r), "fn": int(fn_r), "tp": int(tp_r)},
            "feature_importances": {
                name: round(float(imp), 4)
                for name, imp in zip(FEATURE_NAMES, rf_clf.feature_importances_)
            },
        },
    }

    models_dir = root_dir / "ai-models" / "models"
    eval_dir = root_dir / "ai-models" / "evaluation"
    models_dir.mkdir(parents=True, exist_ok=True)
    eval_dir.mkdir(parents=True, exist_ok=True)

    artifact = {
        "model_version": report["model_version"],
        "feature_names": FEATURE_NAMES,
        "scaler": scaler,
        "isolation_forest": iso_forest,
        "random_forest": rf_clf,
        "evaluation_report": report,
    }
    joblib.dump(artifact, models_dir / "threat_detector_v1.joblib")
    (eval_dir / "evaluation_report_v1.json").write_text(
        json.dumps(report, indent=2), encoding="utf-8"
    )
    return report


if __name__ == "__main__":
    project_root = Path(__file__).resolve().parents[2]
    summary = train_and_evaluate(project_root)
    print(json.dumps(summary, indent=2))
