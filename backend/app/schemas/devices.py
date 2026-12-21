import uuid
from datetime import datetime
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field


class DeviceRegisterRequest(BaseModel):
    organization_id: Optional[uuid.UUID] = None
    name: str = Field(min_length=2, max_length=160)
    device_type: Literal["windows", "linux", "macos", "web"] = "windows"
    os_version: str = Field(min_length=2, max_length=128)
    agent_version: str = Field(default="0.7.0", min_length=1, max_length=48)
    public_signing_key_ed25519: str = Field(min_length=16)
    public_exchange_key_x25519: str = Field(min_length=16)
    authorized_folders: List[str] = Field(default_factory=list, max_length=100)
    available_disk_bytes: Optional[int] = Field(default=None, ge=0)


class DeviceAgentPublic(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    agent_version: str
    health_status: str
    watched_folders_count: int
    offline_queue_depth: int
    metrics_json: Dict[str, Any]
    last_heartbeat_at: Optional[datetime]


class DevicePublic(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    owner_user_id: uuid.UUID
    organization_id: Optional[uuid.UUID]
    name: str
    device_type: str
    os_version: str
    public_signing_key_ed25519: str
    public_exchange_key_x25519: str
    status: str
    isolation_reason: Optional[str]
    authorized_folders_json: List[str]
    available_disk_bytes: Optional[int]
    last_seen_at: Optional[datetime]
    last_backup_at: Optional[datetime]
    registered_at: datetime
    revoked_at: Optional[datetime]
    agent: Optional[DeviceAgentPublic] = None


class DeviceRegisterResponse(BaseModel):
    device: DevicePublic
    device_token: str
    message: str


class DeviceHeartbeatRequest(BaseModel):
    agent_version: str = Field(min_length=1, max_length=48)
    health_status: Literal["healthy", "degraded", "offline", "compromised"] = "healthy"
    available_disk_bytes: Optional[int] = Field(default=None, ge=0)
    watched_folders_count: int = Field(default=0, ge=0)
    offline_queue_depth: int = Field(default=0, ge=0)
    metrics_json: Dict[str, Any] = Field(default_factory=dict)


class DeviceHeartbeatResponse(BaseModel):
    device_id: uuid.UUID
    status: str
    allow_backup_execution: bool
    authorized_folders: List[str]
    server_time_utc: datetime


class UpdateAuthorizedFoldersRequest(BaseModel):
    authorized_folders: List[str] = Field(max_length=100)


class IsolateDeviceRequest(BaseModel):
    reason: str = Field(min_length=5, max_length=500)
