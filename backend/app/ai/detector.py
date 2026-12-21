"""
Production AI Threat Detection Engine (Isolation Forest + Random Forest + Security Rules).

Evaluates privacy-conscious behavioral telemetry (never plaintext user files).
Never claims 100% perfection and never automatically deletes files or recovery points.
"""

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

import joblib
import numpy as np

PROJECT_ROOT = Path(__file__).resolve().parents[3]
MODEL_ARTIFACT_PATH = PROJECT_ROOT / "ai-models" / "models" / "threat_detector_v1.joblib"
EVAL_REPORT_PATH = PROJECT_ROOT / "ai-models" / "evaluation" / "evaluation_report_v1.json"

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


@dataclass
class ThreatAssessment:
    is_threat: bool
    model_name: str
    model_version: str
    detection_category: str
    classification: str  # anomaly | suspected_attack | confirmed_incident
    risk_score: float
    confidence: float
    severity: str  # low | medium | high | critical
    supporting_features: Dict[str, Any]
    recommended_actions: List[str]


class ThreatDetectionEngine:
    def __init__(self) -> None:
        self._artifact: Optional[Dict[str, Any]] = None

    def _ensure_loaded(self) -> Dict[str, Any]:
        if self._artifact is None:
            if not MODEL_ARTIFACT_PATH.exists():
                raise FileNotFoundError(
                    f"Trained model artifact missing at {MODEL_ARTIFACT_PATH}. "
                    "Run ai-models/training/train_ransomware_models.py first."
                )
            self._artifact = joblib.load(MODEL_ARTIFACT_PATH)
        return self._artifact

    def get_evaluation_metrics(self) -> Dict[str, Any]:
        if EVAL_REPORT_PATH.exists():
            return json.loads(EVAL_REPORT_PATH.read_text(encoding="utf-8"))
        art = self._ensure_loaded()
        return dict(art.get("evaluation_report", {}))

    def score_telemetry(self, telemetry: Dict[str, float]) -> ThreatAssessment:
        artifact = self._ensure_loaded()
        scaler = artifact["scaler"]
        iso = artifact["isolation_forest"]
        rf = artifact["random_forest"]
        version = str(artifact.get("model_version", "sv-threat-v1.0"))

        vec = np.array(
            [[float(telemetry.get(name, 0.0)) for name in FEATURE_NAMES]],
            dtype=np.float64,
        )
        scaled = scaler.transform(vec)

        # 1. Isolation Forest anomaly signal
        iso_pred = int(iso.predict(scaled)[0])  # -1 = anomaly, 1 = normal
        iso_raw_score = float(iso.decision_function(scaled)[0])  # lower = more anomalous
        iso_anomaly_prob = float(np.clip(0.5 - iso_raw_score * 2.0, 0.0, 1.0))

        # 2. Random Forest supervised ransomware probability
        rf_prob = float(rf.predict_proba(scaled)[0][1])

        # 3. Deterministic high-precision behavioral rules
        triggered_rules: List[str] = []
        rule_boost = 0.0
        mods = float(telemetry.get("files_modified_per_min", 0.0))
        dels = float(telemetry.get("files_deleted_per_min", 0.0))
        renames = float(telemetry.get("files_renamed_per_min", 0.0))
        ext_ratio = float(telemetry.get("suspicious_ext_ratio", 0.0))
        entropy_delta = float(telemetry.get("entropy_delta_hint", 0.0))
        failed_auth = float(telemetry.get("failed_auth_attempts", 0.0))
        cfg_flags = float(telemetry.get("config_change_flags", 0.0))

        if mods >= 80 and (renames >= 40 or ext_ratio >= 0.35):
            triggered_rules.append("ransomware_rapid_encryption_and_rename_burst")
            rule_boost += 30.0
        if dels >= 30:
            triggered_rules.append("mass_file_deletion_burst")
            rule_boost += 25.0
        if entropy_delta >= 0.65 and mods >= 40:
            triggered_rules.append("high_entropy_write_burst")
            rule_boost += 20.0
        if failed_auth >= 5:
            triggered_rules.append("backup_agent_auth_failure_spike")
            rule_boost += 15.0
        if cfg_flags >= 1:
            triggered_rules.append("suspicious_backup_config_change")
            rule_boost += 10.0

        # Combined calibrated risk score (0 - 100)
        ml_score = (0.65 * rf_prob + 0.35 * iso_anomaly_prob) * 100.0
        risk_score = round(min(100.0, ml_score * 0.75 + rule_boost), 2)
        confidence = round(float(np.clip(max(rf_prob, iso_anomaly_prob), 0.05, 0.99)), 4)

        # Determine detection category
        if ext_ratio >= 0.35 or (mods >= 80 and entropy_delta >= 0.6):
            category = "ransomware_burst"
        elif dels >= 30:
            category = "mass_deletion"
        elif renames >= 40:
            category = "rapid_rename"
        elif failed_auth >= 5:
            category = "anomalous_login"
        elif cfg_flags >= 1:
            category = "backup_tamper"
        else:
            category = "behavioral_anomaly"

        # Clear distinction: benign vs anomaly vs suspected_attack vs confirmed_incident
        if risk_score < 45.0 and iso_pred == 1 and not triggered_rules:
            return ThreatAssessment(
                is_threat=False,
                model_name="ensemble_iforest_rf_rules",
                model_version=version,
                detection_category="benign",
                classification="anomaly",
                risk_score=risk_score,
                confidence=round(1.0 - rf_prob, 4),
                severity="low",
                supporting_features={
                    "rf_probability": round(rf_prob, 4),
                    "isolation_forest_anomaly": iso_pred == -1,
                    "triggered_rules": triggered_rules,
                    "telemetry": {k: telemetry.get(k, 0.0) for k in FEATURE_NAMES},
                },
                recommended_actions=[],
            )

        if risk_score >= 85.0 and len(triggered_rules) >= 2:
            classification = "confirmed_incident"
            severity = "critical"
            actions = [
                "Preserve latest clean recovery point immediately (auto-executed)",
                "Pause running backup jobs on affected device (auto-executed)",
                "Review evidence and approve device isolation via SOC",
                "Prepare verified point-in-time recovery from clean snapshot",
            ]
        elif risk_score >= 65.0:
            classification = "suspected_attack"
            severity = "high"
            actions = [
                "Preserve latest clean recovery point immediately (auto-executed)",
                "Pause affected device backup schedule pending analyst review",
                "Investigate endpoint telemetry and approve isolation if confirmed",
            ]
        else:
            classification = "anomaly"
            severity = "medium" if risk_score >= 50.0 else "low"
            actions = [
                "Inspect recent file operations and verify legitimate user activity",
                "Mark false positive if triggered by authorized bulk operation",
            ]

        return ThreatAssessment(
            is_threat=True,
            model_name="ensemble_iforest_rf_rules",
            model_version=version,
            detection_category=category,
            classification=classification,
            risk_score=risk_score,
            confidence=confidence,
            severity=severity,
            supporting_features={
                "rf_probability": round(rf_prob, 4),
                "isolation_forest_anomaly": iso_pred == -1,
                "isolation_forest_score": round(iso_raw_score, 4),
                "triggered_rules": triggered_rules,
                "telemetry": {k: telemetry.get(k, 0.0) for k in FEATURE_NAMES},
            },
            recommended_actions=actions,
        )


threat_engine = ThreatDetectionEngine()
