import uuid
from datetime import datetime
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field


class TelemetryIngestRequest(BaseModel):
    organization_id: Optional[uuid.UUID] = None
    device_id: Optional[uuid.UUID] = None
    source: Literal["auth", "agent", "backup", "storage", "api"] = "agent"
    files_modified_per_min: float = Field(default=0.0, ge=0.0)
    files_deleted_per_min: float = Field(default=0.0, ge=0.0)
    files_renamed_per_min: float = Field(default=0.0, ge=0.0)
    suspicious_ext_ratio: float = Field(default=0.0, ge=0.0, le=1.0)
    entropy_delta_hint: float = Field(default=0.0, ge=0.0, le=1.0)
    failed_auth_attempts: float = Field(default=0.0, ge=0.0)
    backup_frequency_zscore: float = Field(default=0.0)
    storage_growth_ratio: float = Field(default=1.0, ge=0.0)
    config_change_flags: float = Field(default=0.0, ge=0.0)


class ThreatDetectionPublic(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    organization_id: Optional[uuid.UUID]
    device_id: Optional[uuid.UUID]
    model_name: str
    model_version: str
    detection_category: str
    classification: str
    risk_score: float
    confidence: float
    severity: str
    supporting_features_json: Dict[str, Any]
    recommended_actions_json: List[str]
    is_false_positive: Optional[bool]
    detected_at: datetime


class SecurityIncidentPublic(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    organization_id: Optional[uuid.UUID]
    threat_detection_id: Optional[uuid.UUID]
    device_id: Optional[uuid.UUID]
    title: str
    description: str
    severity: str
    status: str
    preserved_recovery_point_id: Optional[uuid.UUID]
    actions_taken_json: List[Dict[str, Any]]
    investigation_notes_json: List[Dict[str, Any]]
    created_at: datetime
    resolved_at: Optional[datetime]


class TelemetryEvaluationResponse(BaseModel):
    security_event_id: uuid.UUID
    is_threat: bool
    risk_score: float
    confidence: float
    classification: str
    detection: Optional[ThreatDetectionPublic] = None
    incident: Optional[SecurityIncidentPublic] = None
    preserved_recovery_point_id: Optional[uuid.UUID] = None
    paused_backup_jobs_count: int = 0


class IncidentActionRequest(BaseModel):
    action: Literal[
        "add_note",
        "start_investigation",
        "approve_device_isolation",
        "mark_contained",
        "resolve",
        "mark_false_positive",
    ]
    note: Optional[str] = Field(default=None, max_length=2000)


class AuditLogPublic(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    sequence_number: int
    organization_id: Optional[uuid.UUID]
    actor_user_id: Optional[uuid.UUID]
    action: str
    resource_type: str
    resource_id: Optional[str]
    outcome: str
    ip_address: Optional[str]
    metadata_json: Dict[str, Any]
    previous_hash: str
    entry_hash: str
    signature_ed25519_b64: str
    signing_key_id: str
    checkpoint_id: Optional[uuid.UUID]
    created_at: datetime


class NotificationPublic(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    category: str
    severity: str
    title: str
    body: str
    channel: str
    is_read: bool
    read_at: Optional[datetime]
    created_at: datetime
