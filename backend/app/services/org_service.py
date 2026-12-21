import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import List, Optional, Tuple

from fastapi import HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.database import set_rls_context
from app.models.iam import Role, User
from app.models.organization import (
    Department,
    Organization,
    OrganizationMember,
    Subscription,
)
from app.security.crypto_utils import generate_opaque_token, sha256_hex
from app.security.rbac import OrgContext, get_role_permissions


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _dev_token_allowed() -> bool:
    return get_settings().app_env in {"development", "test", "testing"}


def _slugify(name: str) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", name.strip().lower()).strip("-")
    base = base[:60] if base else "org"
    if len(base) < 3:
        base = f"{base}-org"
    return f"{base}-{uuid.uuid4().hex[:6]}"


def _get_role_by_slug(db: Session, slug: str) -> Role:
    role = db.execute(select(Role).where(Role.slug == slug)).scalar_one_or_none()
    if role is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail=f"Unknown role: {slug}"
        )
    return role


def create_organization(
    db: Session,
    *,
    owner: User,
    name: str,
    slug: Optional[str],
    storage_quota_bytes: int,
    dedup_enabled: bool,
    org_recovery_enabled: bool,
    org_recovery_public_key_x25519: Optional[str],
    require_mfa_for_members: bool,
) -> Tuple[Organization, Role, set[str]]:
    if org_recovery_enabled and not org_recovery_public_key_x25519:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="org_recovery_public_key_x25519 is required when org_recovery_enabled is true",
        )

    final_slug = slug.strip().lower() if slug else _slugify(name)
    existing = db.execute(
        select(Organization).where(Organization.slug == final_slug)
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An organization with this slug already exists",
        )

    owner_role = _get_role_by_slug(db, "organization_owner")
    org = Organization(
        name=name.strip(),
        slug=final_slug,
        owner_user_id=owner.id,
        storage_quota_bytes=storage_quota_bytes,
        dedup_enabled=dedup_enabled,
        org_recovery_enabled=org_recovery_enabled,
        org_recovery_public_key_x25519=org_recovery_public_key_x25519,
        require_mfa_for_members=require_mfa_for_members,
    )
    db.add(org)
    db.flush()

    # Bind RLS context before inserting into RLS-protected subscriptions table
    set_rls_context(db, user_id=str(owner.id), tenant_id=str(org.id))

    now = utcnow()
    db.add(
        OrganizationMember(
            organization_id=org.id,
            user_id=owner.id,
            invited_email=owner.email,
            role_id=owner_role.id,
            status="active",
            invited_by=owner.id,
            joined_at=now,
        )
    )
    db.add(
        Subscription(
            organization_id=org.id,
            plan_code="enterprise_standard",
            status="active",
            storage_limit_bytes=storage_quota_bytes,
            device_limit=100,
            member_limit=250,
            starts_at=now,
        )
    )
    db.commit()
    db.refresh(org)

    perms = get_role_permissions(db, owner_role.id)
    return org, owner_role, perms


def list_user_organizations(
    db: Session, *, user: User
) -> List[Tuple[Organization, Role, set[str]]]:
    rows = db.execute(
        select(Organization, Role)
        .join(OrganizationMember, OrganizationMember.organization_id == Organization.id)
        .join(Role, Role.id == OrganizationMember.role_id)
        .where(
            OrganizationMember.user_id == user.id,
            OrganizationMember.status == "active",
        )
        .order_by(Organization.created_at)
    ).all()

    results: List[Tuple[Organization, Role, set[str]]] = []
    for org, role in rows:
        perms = get_role_permissions(db, role.id)
        results.append((org, role, perms))
    return results


def update_organization(
    db: Session,
    *,
    ctx: OrgContext,
    name: Optional[str],
    storage_quota_bytes: Optional[int],
    dedup_enabled: Optional[bool],
    org_recovery_enabled: Optional[bool],
    org_recovery_public_key_x25519: Optional[str],
    require_mfa_for_members: Optional[bool],
) -> Organization:
    org = ctx.organization
    if name is not None:
        org.name = name.strip()
    if storage_quota_bytes is not None:
        org.storage_quota_bytes = storage_quota_bytes
    if dedup_enabled is not None:
        org.dedup_enabled = dedup_enabled
    if org_recovery_public_key_x25519 is not None:
        org.org_recovery_public_key_x25519 = org_recovery_public_key_x25519
    if org_recovery_enabled is not None:
        if org_recovery_enabled and not org.org_recovery_public_key_x25519:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="org_recovery_public_key_x25519 must be set before enabling org recovery",
            )
        org.org_recovery_enabled = org_recovery_enabled
    if require_mfa_for_members is not None:
        org.require_mfa_for_members = require_mfa_for_members

    db.commit()
    db.refresh(org)
    return org


def create_department(
    db: Session,
    *,
    ctx: OrgContext,
    name: str,
    description: Optional[str],
    parent_department_id: Optional[uuid.UUID],
    storage_quota_bytes: Optional[int],
) -> Department:
    if parent_department_id is not None:
        parent = db.execute(
            select(Department).where(
                Department.id == parent_department_id,
                Department.organization_id == ctx.organization.id,
            )
        ).scalar_one_or_none()
        if parent is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Parent department not found in this organization",
            )

    dup = db.execute(
        select(Department).where(
            Department.organization_id == ctx.organization.id,
            func.lower(Department.name) == name.strip().lower(),
        )
    ).scalar_one_or_none()
    if dup is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A department with this name already exists in the organization",
        )

    dept = Department(
        organization_id=ctx.organization.id,
        parent_department_id=parent_department_id,
        name=name.strip(),
        description=description,
        storage_quota_bytes=storage_quota_bytes,
    )
    db.add(dept)
    db.flush()
    db.commit()
    return dept


def invite_member(
    db: Session,
    *,
    ctx: OrgContext,
    inviter: User,
    email: str,
    role_slug: str,
    department_id: Optional[uuid.UUID],
) -> Tuple[OrganizationMember, Role, Optional[Department], Optional[str]]:
    normalized_email = email.strip().lower()
    role = _get_role_by_slug(db, role_slug)

    dept: Optional[Department] = None
    if department_id is not None:
        dept = db.execute(
            select(Department).where(
                Department.id == department_id,
                Department.organization_id == ctx.organization.id,
            )
        ).scalar_one_or_none()
        if dept is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Department not found in this organization",
            )

    existing = db.execute(
        select(OrganizationMember).where(
            OrganizationMember.organization_id == ctx.organization.id,
            func.lower(OrganizationMember.invited_email) == normalized_email,
        )
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="User is already a member or has a pending invitation",
        )

    raw_invite_token = generate_opaque_token(32)
    member = OrganizationMember(
        organization_id=ctx.organization.id,
        invited_email=normalized_email,
        department_id=department_id,
        role_id=role.id,
        status="invited",
        invitation_token_hash=sha256_hex(raw_invite_token),
        invitation_expires_at=utcnow() + timedelta(days=7),
        invited_by=inviter.id,
    )
    db.add(member)
    db.commit()
    db.refresh(member)

    return member, role, dept, (raw_invite_token if _dev_token_allowed() else None)


def accept_invitation(
    db: Session, *, user: User, invitation_token: str
) -> Tuple[OrganizationMember, Role]:
    now = utcnow()
    member = db.execute(
        select(OrganizationMember).where(
            OrganizationMember.invitation_token_hash == sha256_hex(invitation_token),
            OrganizationMember.status == "invited",
        )
    ).scalar_one_or_none()

    if member is None or (
        member.invitation_expires_at and member.invitation_expires_at <= now
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or expired organization invitation token",
        )

    if member.invited_email.strip().lower() != user.email.strip().lower():
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="This invitation was issued for a different email address",
        )

    member.user_id = user.id
    member.status = "active"
    member.joined_at = now
    member.invitation_token_hash = None
    member.invitation_expires_at = None
    db.commit()
    db.refresh(member)

    role = db.execute(select(Role).where(Role.id == member.role_id)).scalar_one()
    return member, role


def update_member(
    db: Session,
    *,
    ctx: OrgContext,
    member_id: uuid.UUID,
    role_slug: Optional[str],
    department_id: Optional[uuid.UUID],
    new_status: Optional[str],
) -> OrganizationMember:
    target = db.execute(
        select(OrganizationMember).where(
            OrganizationMember.id == member_id,
            OrganizationMember.organization_id == ctx.organization.id,
        )
    ).scalar_one_or_none()
    if target is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Organization member not found"
        )

    owner_role = _get_role_by_slug(db, "organization_owner")
    is_target_owner = target.role_id == owner_role.id and target.status == "active"

    if is_target_owner and (
        (role_slug is not None and role_slug != "organization_owner")
        or new_status == "suspended"
    ):
        active_owners = db.execute(
            select(func.count(OrganizationMember.id)).where(
                OrganizationMember.organization_id == ctx.organization.id,
                OrganizationMember.role_id == owner_role.id,
                OrganizationMember.status == "active",
            )
        ).scalar_one()
        if active_owners <= 1:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Cannot demote or suspend the last active organization owner",
            )

    if role_slug is not None:
        target.role_id = _get_role_by_slug(db, role_slug).id
    if department_id is not None:
        dept = db.execute(
            select(Department).where(
                Department.id == department_id,
                Department.organization_id == ctx.organization.id,
            )
        ).scalar_one_or_none()
        if dept is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="Department not found"
            )
        target.department_id = department_id
    if new_status is not None:
        target.status = new_status

    db.commit()
    db.refresh(target)
    return target


def remove_member(db: Session, *, ctx: OrgContext, member_id: uuid.UUID) -> None:
    target = db.execute(
        select(OrganizationMember).where(
            OrganizationMember.id == member_id,
            OrganizationMember.organization_id == ctx.organization.id,
        )
    ).scalar_one_or_none()
    if target is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Organization member not found"
        )

    owner_role = _get_role_by_slug(db, "organization_owner")
    if target.role_id == owner_role.id and target.status == "active":
        active_owners = db.execute(
            select(func.count(OrganizationMember.id)).where(
                OrganizationMember.organization_id == ctx.organization.id,
                OrganizationMember.role_id == owner_role.id,
                OrganizationMember.status == "active",
            )
        ).scalar_one()
        if active_owners <= 1:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Cannot remove the last active organization owner",
            )

    db.delete(target)
    db.commit()
