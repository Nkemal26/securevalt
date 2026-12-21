import uuid
from datetime import datetime, timezone
from typing import List, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, status
from sqlalchemy import desc, select
from sqlalchemy.orm import Session, selectinload

from app.core.database import get_db
from app.models.devices import Device, DeviceAgent
from app.schemas.devices import (
    DeviceHeartbeatRequest,
    DeviceHeartbeatResponse,
    DevicePublic,
    DeviceRegisterRequest,
    DeviceRegisterResponse,
    IsolateDeviceRequest,
    UpdateAuthorizedFoldersRequest,
)
from app.schemas.iam import MessageResponse
from app.security.crypto_utils import generate_opaque_token, sha256_hex
from app.security.dependencies import AuthContext, get_auth_context
from app.security.rbac import require_org_access

router = APIRouter(prefix="/devices", tags=["Device Management & Monitoring"])


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _scope_device_tenant(
    db: Session,
    *,
    ctx: AuthContext,
    organization_id: Optional[uuid.UUID],
    required_permission: Optional[str] = None,
) -> None:
    if organization_id is not None:
        require_org_access(
            db,
            user=ctx.user,
            organization_id=organization_id,
            required_permission=required_permission,
        )


@router.post(
    "/register",
    response_model=DeviceRegisterResponse,
    status_code=status.HTTP_201_CREATED,
)
def register_device(
    payload: DeviceRegisterRequest,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> DeviceRegisterResponse:
    """Enrolls an authorized Windows/desktop device with device-bound Ed25519/X25519 keys."""
    _scope_device_tenant(db, ctx=ctx, organization_id=payload.organization_id)
    now = utcnow()
    raw_device_token = generate_opaque_token(40)

    device = Device(
        owner_user_id=ctx.user.id,
        organization_id=payload.organization_id,
        name=payload.name.strip(),
        device_type=payload.device_type,
        os_version=payload.os_version.strip(),
        public_signing_key_ed25519=payload.public_signing_key_ed25519,
        public_exchange_key_x25519=payload.public_exchange_key_x25519,
        device_token_hash=sha256_hex(raw_device_token),
        status="active",
        authorized_folders_json=payload.authorized_folders,
        available_disk_bytes=payload.available_disk_bytes,
        last_seen_at=now,
    )
    db.add(device)
    db.flush()

    agent = DeviceAgent(
        device_id=device.id,
        agent_version=payload.agent_version,
        health_status="healthy",
        watched_folders_count=len(payload.authorized_folders),
        last_heartbeat_at=now,
    )
    db.add(agent)
    db.flush()

    device.agent = agent
    out = DeviceRegisterResponse(
        device=DevicePublic.model_validate(device),
        device_token=raw_device_token,
        message="Device registered. Store device_token securely in Windows DPAPI / OS Credential Manager.",
    )
    db.commit()
    return out


@router.get("", response_model=List[DevicePublic])
def list_devices(
    organization_id: Optional[uuid.UUID] = None,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> List[DevicePublic]:
    _scope_device_tenant(db, ctx=ctx, organization_id=organization_id)
    stmt = select(Device).options(selectinload(Device.agent))
    if organization_id is not None:
        stmt = stmt.where(Device.organization_id == organization_id)
    else:
        stmt = stmt.where(
            Device.organization_id.is_(None), Device.owner_user_id == ctx.user.id
        )
    rows = db.execute(stmt.order_by(desc(Device.registered_at))).scalars().all()
    return [DevicePublic.model_validate(r) for r in rows]


@router.post("/{device_id}/heartbeat", response_model=DeviceHeartbeatResponse)
def device_heartbeat(
    device_id: uuid.UUID,
    payload: DeviceHeartbeatRequest,
    organization_id: Optional[uuid.UUID] = None,
    x_device_token: Optional[str] = Header(default=None),
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> DeviceHeartbeatResponse:
    """Updates device agent telemetry and returns authoritative containment/revocation status."""
    _scope_device_tenant(db, ctx=ctx, organization_id=organization_id)
    device = db.execute(
        select(Device)
        .options(selectinload(Device.agent))
        .where(Device.id == device_id)
    ).scalar_one_or_none()
    if device is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Device not found")

    if device.status == "revoked":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Device has been revoked and cannot sync",
        )
    if x_device_token and device.device_token_hash != sha256_hex(x_device_token):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid device token"
        )

    now = utcnow()
    device.last_seen_at = now
    if payload.available_disk_bytes is not None:
        device.available_disk_bytes = payload.available_disk_bytes

    if device.agent is None:
        device.agent = DeviceAgent(device_id=device.id, agent_version=payload.agent_version)
    device.agent.agent_version = payload.agent_version
    device.agent.health_status = (
        "compromised" if device.status == "isolated" else payload.health_status
    )
    device.agent.watched_folders_count = payload.watched_folders_count
    device.agent.offline_queue_depth = payload.offline_queue_depth
    device.agent.metrics_json = payload.metrics_json
    device.agent.last_heartbeat_at = now

    db.flush()
    resp = DeviceHeartbeatResponse(
        device_id=device.id,
        status=device.status,
        allow_backup_execution=(device.status == "active"),
        authorized_folders=list(device.authorized_folders_json),
        server_time_utc=now,
    )
    db.commit()
    return resp


@router.patch("/{device_id}/folders", response_model=DevicePublic)
def update_authorized_folders(
    device_id: uuid.UUID,
    payload: UpdateAuthorizedFoldersRequest,
    organization_id: Optional[uuid.UUID] = None,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> DevicePublic:
    _scope_device_tenant(db, ctx=ctx, organization_id=organization_id)
    device = db.execute(
        select(Device)
        .options(selectinload(Device.agent))
        .where(Device.id == device_id)
    ).scalar_one_or_none()
    if device is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Device not found")
    device.authorized_folders_json = payload.authorized_folders
    if device.agent:
        device.agent.watched_folders_count = len(payload.authorized_folders)
    db.flush()
    out = DevicePublic.model_validate(device)
    db.commit()
    return out


@router.post("/{device_id}/isolate", response_model=DevicePublic)
def isolate_device(
    device_id: uuid.UUID,
    payload: IsolateDeviceRequest,
    organization_id: Optional[uuid.UUID] = None,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> DevicePublic:
    """Isolates a suspected compromised endpoint without destroying clean cloud recovery points."""
    _scope_device_tenant(
        db, ctx=ctx, organization_id=organization_id, required_permission="security:respond"
    )
    device = db.execute(
        select(Device)
        .options(selectinload(Device.agent))
        .where(Device.id == device_id)
    ).scalar_one_or_none()
    if device is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Device not found")
    device.status = "isolated"
    device.isolation_reason = payload.reason
    if device.agent:
        device.agent.health_status = "compromised"
    db.flush()
    out = DevicePublic.model_validate(device)
    db.commit()
    return out


@router.post("/{device_id}/release-isolation", response_model=DevicePublic)
def release_device_isolation(
    device_id: uuid.UUID,
    organization_id: Optional[uuid.UUID] = None,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> DevicePublic:
    _scope_device_tenant(
        db, ctx=ctx, organization_id=organization_id, required_permission="security:respond"
    )
    device = db.execute(
        select(Device)
        .options(selectinload(Device.agent))
        .where(Device.id == device_id)
    ).scalar_one_or_none()
    if device is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Device not found")
    if device.status == "revoked":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Revoked devices cannot be released; re-enroll the device",
        )
    device.status = "active"
    device.isolation_reason = None
    if device.agent:
        device.agent.health_status = "healthy"
    db.flush()
    out = DevicePublic.model_validate(device)
    db.commit()
    return out


@router.delete("/{device_id}", response_model=MessageResponse)
def revoke_device(
    device_id: uuid.UUID,
    organization_id: Optional[uuid.UUID] = None,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> MessageResponse:
    """Permanently revokes an endpoint and invalidates its device authentication token."""
    _scope_device_tenant(db, ctx=ctx, organization_id=organization_id)
    device = db.execute(select(Device).where(Device.id == device_id)).scalar_one_or_none()
    if device is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Device not found")
    device.status = "revoked"
    device.device_token_hash = None
    device.revoked_at = utcnow()
    db.commit()
    return MessageResponse(message="Device permanently revoked")
