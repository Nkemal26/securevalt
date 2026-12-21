import uuid
from datetime import datetime
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field


class RetentionPolicyCreate(BaseModel):
    organization_id: Optional[uuid.UUID] = None
    name: str = Field(min_length=2, max_length=120)
    retain_days: int = Field(default=90, ge=1, le=3650)
    max_versions: int = Field(default=30, ge=1, le=1000)
    immutability_mode: Literal["none", "governance", "compliance"] = "none"
    immutability_days: int = Field(default=0, ge=0, le=3650)


class RetentionPolicyPublic(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    organization_id: Optional[uuid.UUID]
    name: str
    retain_days: int
    max_versions: int
    immutability_mode: str
    immutability_days: int
    created_at: datetime


class BackupPolicyCreate(BaseModel):
    organization_id: Optional[uuid.UUID] = None
    retention_policy_id: Optional[uuid.UUID] = None
    name: str = Field(min_length=2, max_length=160)
    backup_type: Literal["full", "incremental", "differential"] = "incremental"
    schedule_cron: str = Field(default="0 2 * * *", min_length=5, max_length=64)
    continuous_watch: bool = True
    included_paths: List[str] = Field(default_factory=list, max_length=100)
    excluded_patterns: List[str] = Field(
        default_factory=lambda: ["*.tmp", "node_modules/**", ".git/**"], max_length=100
    )
    bandwidth_limit_kbps: Optional[int] = Field(default=None, gt=0)
    dedup_enabled: bool = True


class BackupPolicyPublic(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    organization_id: Optional[uuid.UUID]
    retention_policy_id: Optional[uuid.UUID]
    name: str
    backup_type: str
    schedule_cron: str
    continuous_watch: bool
    included_paths_json: List[str]
    excluded_patterns_json: List[str]
    bandwidth_limit_kbps: Optional[int]
    dedup_enabled: bool
    is_active: bool
    created_at: datetime


class StartBackupJobRequest(BaseModel):
    organization_id: Optional[uuid.UUID] = None
    policy_id: Optional[uuid.UUID] = None
    device_id: Optional[uuid.UUID] = None
    backup_type: Literal["full", "incremental", "differential"] = "incremental"
    trigger_source: Literal["scheduled", "manual", "event", "retry"] = "manual"
    total_files: int = Field(default=0, ge=0)


class CompleteBackupItemInput(BaseModel):
    file_id: Optional[uuid.UUID] = None
    file_version_id: Optional[uuid.UUID] = None
    relative_path: str = Field(min_length=1, max_length=512)
    action: Literal["uploaded", "deduplicated", "unchanged", "failed", "skipped"]
    bytes_transferred: int = Field(default=0, ge=0)
    error_detail: Optional[str] = None


class CompleteBackupJobRequest(BaseModel):
    bytes_scanned: int = Field(default=0, ge=0)
    bytes_uploaded: int = Field(default=0, ge=0)
    bytes_deduplicated: int = Field(default=0, ge=0)
    items: List[CompleteBackupItemInput] = Field(default_factory=list)


class FailBackupJobRequest(BaseModel):
    error_message: str = Field(min_length=3, max_length=1000)


class BackupJobPublic(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    policy_id: Optional[uuid.UUID]
    organization_id: Optional[uuid.UUID]
    device_id: Optional[uuid.UUID]
    backup_type: str
    trigger_source: str
    status: str
    total_files: int
    processed_files: int
    bytes_scanned: int
    bytes_uploaded: int
    bytes_deduplicated: int
    retry_count: int
    error_message: Optional[str]
    started_at: Optional[datetime]
    completed_at: Optional[datetime]
    created_at: datetime


class RecoveryPointPublic(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    organization_id: Optional[uuid.UUID]
    device_id: Optional[uuid.UUID]
    backup_job_id: uuid.UUID
    manifest_json: List[Dict[str, Any]]
    file_count: int
    total_bytes: int
    is_clean: bool
    is_preserved: bool
    preservation_reason: Optional[str]
    verified_at: Optional[datetime]
    expires_at: Optional[datetime]
    created_at: datetime


class PreserveRecoveryPointRequest(BaseModel):
    reason: str = Field(min_length=5, max_length=500)


class StartRecoveryJobRequest(BaseModel):
    organization_id: Optional[uuid.UUID] = None
    recovery_point_id: Optional[uuid.UUID] = None
    file_version_id: Optional[uuid.UUID] = None
    target_device_id: Optional[uuid.UUID] = None


class ConfirmRecoveryVerifiedRequest(BaseModel):
    restored_plaintext_sha256: str = Field(min_length=64, max_length=64)


class RecoveryJobPublic(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    organization_id: Optional[uuid.UUID]
    requested_by: uuid.UUID
    recovery_point_id: Optional[uuid.UUID]
    file_version_id: Optional[uuid.UUID]
    target_device_id: Optional[uuid.UUID]
    status: str
    integrity_verified: bool
    restored_files_count: int
    bytes_restored: int
    verification_proof_sha256: Optional[str]
    error_message: Optional[str]
    started_at: datetime
    completed_at: Optional[datetime]
    created_at: datetime
