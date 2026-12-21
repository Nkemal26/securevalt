import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import desc, select, update
from sqlalchemy.orm import Session

from app.ai.detector import threat_engine
from app.audit.ledger import append_audit_log, export_audit_checkpoint, verify_audit_chain
from app.core.database import get_db
from app.models.backup import BackupJob, RecoveryPoint
from app.models.devices import Device
from app.models.security_ops import (
    AuditLog,
    Notification,
    SecurityEvent,
    SecurityIncident,
    ThreatDetection,
)
from app.schemas.iam import MessageResponse
from app.schemas.security_ops import (
    AuditLogPublic,
    IncidentActionRequest,
    NotificationPublic,
    SecurityIncidentPublic,
    TelemetryEvaluationResponse,
    TelemetryIngestRequest,
    ThreatDetectionPublic,
)
from app.security.dependencies import AuthContext, get_auth_context
from app.security.rate_limiter import get_client_ip
from app.security.rbac import require_org_access

router = APIRouter(tags=["AI Threat Detection, SOC, Audit & Notifications"])


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _scope_security_tenant(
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


@router.get("/security/models/metrics")
def get_ai_model_metrics(
    _ctx: AuthContext = Depends(get_auth_context),
) -> Dict[str, Any]:
    """Returns genuine held-out evaluation metrics (Precision, Recall, F1, Confusion Matrix, FPR)."""
    return threat_engine.get_evaluation_metrics()


@router.post(
    "/security/telemetry",
    response_model=TelemetryEvaluationResponse,
    status_code=status.HTTP_201_CREATED,
)
def ingest_and_evaluate_telemetry(
    payload: TelemetryIngestRequest,
    request: Request,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> TelemetryEvaluationResponse:
    """
    Ingests privacy-conscious behavioral telemetry, evaluates via Isolation Forest +
    Random Forest + Security Rules, preserves clean recovery points and pauses active
    backups upon suspected attack (NEVER deletes files or destroys recovery points).
    """
    _scope_security_tenant(db, ctx=ctx, organization_id=payload.organization_id)
    ip = get_client_ip(request)
    telemetry_dict = payload.model_dump(
        exclude={"organization_id", "device_id", "source"}
    )
    assessment = threat_engine.score_telemetry(telemetry_dict)

    event = SecurityEvent(
        organization_id=payload.organization_id,
        user_id=ctx.user.id,
        device_id=payload.device_id,
        event_type=assessment.detection_category if assessment.is_threat else "telemetry_normal",
        severity=assessment.severity if assessment.is_threat else "info",
        source=payload.source,
        ip_address=ip,
        indicators_json=assessment.supporting_features,
    )
    db.add(event)
    db.flush()

    detection_pub: Optional[ThreatDetectionPublic] = None
    incident_pub: Optional[SecurityIncidentPublic] = None
    preserved_rp_id: Optional[uuid.UUID] = None
    paused_jobs = 0

    if assessment.is_threat:
        det = ThreatDetection(
            organization_id=payload.organization_id,
            user_id=ctx.user.id,
            device_id=payload.device_id,
            security_event_id=event.id,
            model_name=assessment.model_name,
            model_version=assessment.model_version,
            detection_category=assessment.detection_category,
            classification=assessment.classification,
            risk_score=assessment.risk_score,
            confidence=assessment.confidence,
            severity=assessment.severity,
            supporting_features_json=assessment.supporting_features,
            recommended_actions_json=assessment.recommended_actions,
        )
        db.add(det)
        db.flush()
        detection_pub = ThreatDetectionPublic.model_validate(det)

        # Safe automated containment for suspected_attack or confirmed_incident
        if assessment.classification in {"suspected_attack", "confirmed_incident"}:
            # 1. Preserve latest clean recovery point without deleting anything
            rp_stmt = select(RecoveryPoint).where(RecoveryPoint.is_clean.is_(True))
            if payload.device_id is not None:
                rp_stmt = rp_stmt.where(RecoveryPoint.device_id == payload.device_id)
            rp = db.execute(
                rp_stmt.order_by(desc(RecoveryPoint.created_at)).limit(1)
            ).scalar_one_or_none()
            if rp is not None:
                rp.is_preserved = True
                rp.preservation_reason = (
                    f"Auto-preserved by SecureVault AI ({assessment.detection_category}, "
                    f"risk={assessment.risk_score})"
                )
                preserved_rp_id = rp.id

            # 2. Pause running backup jobs on affected device
            if payload.device_id is not None:
                res = db.execute(
                    update(BackupJob)
                    .where(
                        BackupJob.device_id == payload.device_id,
                        BackupJob.status == "running",
                    )
                    .values(
                        status="paused",
                        error_message="Auto-paused by AI Threat Detection pending analyst review",
                    )
                )
                paused_jobs = int(res.rowcount or 0)

            # 3. Create SOC security incident
            auto_actions = [
                {
                    "action": "preserve_clean_recovery_point",
                    "recovery_point_id": str(preserved_rp_id) if preserved_rp_id else None,
                    "paused_backup_jobs": paused_jobs,
                    "timestamp_utc": utcnow().isoformat(),
                }
            ]
            incident = SecurityIncident(
                organization_id=payload.organization_id,
                user_id=ctx.user.id,
                threat_detection_id=det.id,
                device_id=payload.device_id,
                title=f"AI Alert: {assessment.detection_category.replace('_', ' ').title()} ({assessment.severity.upper()})",
                description=(
                    f"Ensemble detector ({assessment.model_version}) classified telemetry as "
                    f"'{assessment.classification}' with risk score {assessment.risk_score}/100 "
                    f"(confidence {assessment.confidence:.2%}). Clean recovery points preserved; "
                    "device isolation awaits explicit administrator approval."
                ),
                severity=assessment.severity,
                status="open",
                preserved_recovery_point_id=preserved_rp_id,
                actions_taken_json=auto_actions,
            )
            db.add(incident)
            db.flush()
            incident_pub = SecurityIncidentPublic.model_validate(incident)

            # 4. In-app notification + tamper-evident audit entry
            db.add(
                Notification(
                    user_id=ctx.user.id,
                    organization_id=payload.organization_id,
                    category="security_incident",
                    severity=assessment.severity,
                    title=incident.title,
                    body=incident.description,
                    channel="in_app",
                    metadata_json={"incident_id": str(incident.id), "risk_score": assessment.risk_score},
                )
            )
            append_audit_log(
                db,
                action="security.incident_created",
                resource_type="security_incident",
                resource_id=str(incident.id),
                outcome="success",
                organization_id=payload.organization_id,
                actor_user_id=ctx.user.id,
                actor_device_id=payload.device_id,
                ip_address=ip,
                metadata_json={
                    "category": assessment.detection_category,
                    "risk_score": assessment.risk_score,
                    "preserved_recovery_point_id": str(preserved_rp_id) if preserved_rp_id else None,
                },
            )

    db.commit()
    return TelemetryEvaluationResponse(
        security_event_id=event.id,
        is_threat=assessment.is_threat,
        risk_score=assessment.risk_score,
        confidence=assessment.confidence,
        classification=assessment.classification if assessment.is_threat else "benign",
        detection=detection_pub,
        incident=incident_pub,
        preserved_recovery_point_id=preserved_rp_id,
        paused_backup_jobs_count=paused_jobs,
    )


@router.get("/security/detections", response_model=List[ThreatDetectionPublic])
def list_threat_detections(
    organization_id: Optional[uuid.UUID] = None,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> List[ThreatDetectionPublic]:
    _scope_security_tenant(
        db, ctx=ctx, organization_id=organization_id, required_permission="security:monitor"
    )
    rows = db.execute(
        select(ThreatDetection).order_by(desc(ThreatDetection.detected_at)).limit(100)
    ).scalars().all()
    return [ThreatDetectionPublic.model_validate(r) for r in rows]


@router.post("/security/detections/{detection_id}/false-positive", response_model=ThreatDetectionPublic)
def mark_detection_false_positive(
    detection_id: uuid.UUID,
    organization_id: Optional[uuid.UUID] = None,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> ThreatDetectionPublic:
    _scope_security_tenant(
        db, ctx=ctx, organization_id=organization_id, required_permission="security:respond"
    )
    det = db.execute(
        select(ThreatDetection).where(ThreatDetection.id == detection_id)
    ).scalar_one_or_none()
    if det is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Detection not found")
    det.is_false_positive = True
    append_audit_log(
        db,
        action="security.detection_marked_false_positive",
        resource_type="threat_detection",
        resource_id=str(det.id),
        organization_id=det.organization_id,
        actor_user_id=ctx.user.id,
    )
    db.flush()
    out = ThreatDetectionPublic.model_validate(det)
    db.commit()
    return out


@router.get("/security/incidents", response_model=List[SecurityIncidentPublic])
def list_security_incidents(
    organization_id: Optional[uuid.UUID] = None,
    status_filter: Optional[str] = None,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> List[SecurityIncidentPublic]:
    _scope_security_tenant(
        db, ctx=ctx, organization_id=organization_id, required_permission="security:monitor"
    )
    stmt = select(SecurityIncident)
    if status_filter:
        stmt = stmt.where(SecurityIncident.status == status_filter)
    rows = db.execute(stmt.order_by(desc(SecurityIncident.created_at)).limit(100)).scalars().all()
    return [SecurityIncidentPublic.model_validate(r) for r in rows]


@router.post("/security/incidents/{incident_id}/actions", response_model=SecurityIncidentPublic)
def execute_incident_action(
    incident_id: uuid.UUID,
    payload: IncidentActionRequest,
    request: Request,
    organization_id: Optional[uuid.UUID] = None,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> SecurityIncidentPublic:
    """Executes an authorized SOC analyst action (notes, human-approved isolation, resolve)."""
    _scope_security_tenant(
        db, ctx=ctx, organization_id=organization_id, required_permission="security:respond"
    )
    inc = db.execute(
        select(SecurityIncident).where(SecurityIncident.id == incident_id)
    ).scalar_one_or_none()
    if inc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")

    now = utcnow()
    notes = list(inc.investigation_notes_json)
    actions = list(inc.actions_taken_json)

    if payload.note:
        notes.append(
            {
                "author_email": ctx.user.email,
                "note": payload.note,
                "timestamp_utc": now.isoformat(),
            }
        )

    if payload.action == "start_investigation":
        inc.status = "investigating"
        inc.assigned_to = ctx.user.id
    elif payload.action == "approve_device_isolation":
        if inc.device_id is not None:
            dev = db.execute(
                select(Device).where(Device.id == inc.device_id)
            ).scalar_one_or_none()
            if dev is not None:
                dev.status = "isolated"
                dev.isolation_reason = payload.note or f"Approved via incident {inc.id}"
        inc.status = "contained"
    elif payload.action == "mark_contained":
        inc.status = "contained"
    elif payload.action == "resolve":
        inc.status = "resolved"
        inc.resolved_at = now
    elif payload.action == "mark_false_positive":
        inc.status = "false_positive"
        inc.resolved_at = now

    actions.append(
        {
            "action": payload.action,
            "actor_email": ctx.user.email,
            "note": payload.note,
            "timestamp_utc": now.isoformat(),
        }
    )
    inc.investigation_notes_json = notes
    inc.actions_taken_json = actions

    append_audit_log(
        db,
        action=f"security.incident_{payload.action}",
        resource_type="security_incident",
        resource_id=str(inc.id),
        organization_id=inc.organization_id,
        actor_user_id=ctx.user.id,
        ip_address=get_client_ip(request),
        metadata_json={"new_status": inc.status},
    )
    db.flush()
    out = SecurityIncidentPublic.model_validate(inc)
    db.commit()
    return out


@router.get("/audit/logs", response_model=List[AuditLogPublic])
def list_audit_logs(
    organization_id: Optional[uuid.UUID] = None,
    limit: int = 100,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> List[AuditLogPublic]:
    _scope_security_tenant(
        db, ctx=ctx, organization_id=organization_id, required_permission="audit:read"
    )
    stmt = select(AuditLog)
    if organization_id is not None:
        stmt = stmt.where(AuditLog.organization_id == organization_id)
    else:
        stmt = stmt.where(
            AuditLog.organization_id.is_(None),
            AuditLog.actor_user_id == ctx.user.id,
        )
    rows = db.execute(
        stmt.order_by(desc(AuditLog.sequence_number)).limit(max(1, min(limit, 500)))
    ).scalars().all()
    return [AuditLogPublic.model_validate(r) for r in rows]


@router.post("/audit/verify")
def verify_audit_ledger(
    _ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """Cryptographically verifies every hash-chain link and Ed25519 signature in `audit_logs`."""
    return verify_audit_chain(db)


@router.post("/audit/checkpoint")
def create_audit_checkpoint(
    _ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """Anchors a signed checkpoint of the audit ledger externally."""
    return export_audit_checkpoint(db)


@router.get("/notifications", response_model=List[NotificationPublic])
def list_notifications(
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> List[NotificationPublic]:
    rows = db.execute(
        select(Notification)
        .where(Notification.user_id == ctx.user.id)
        .order_by(desc(Notification.created_at))
        .limit(50)
    ).scalars().all()
    return [NotificationPublic.model_validate(r) for r in rows]


@router.post("/notifications/{notification_id}/read", response_model=MessageResponse)
def mark_notification_read(
    notification_id: uuid.UUID,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> MessageResponse:
    row = db.execute(
        select(Notification).where(
            Notification.id == notification_id, Notification.user_id == ctx.user.id
        )
    ).scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Notification not found")
    row.is_read = True
    row.read_at = utcnow()
    db.commit()
    return MessageResponse(message="Notification marked as read")
