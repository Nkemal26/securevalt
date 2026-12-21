import uuid
from dataclasses import dataclass
from typing import Optional, Set

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.database import set_rls_context
from app.models.iam import Permission, Role, RolePermission, User
from app.models.organization import Organization, OrganizationMember


@dataclass
class OrgContext:
    organization: Organization
    member: OrganizationMember
    role: Role
    permissions: Set[str]


def get_role_permissions(db: Session, role_id: uuid.UUID) -> Set[str]:
    rows = db.execute(
        select(Permission.code)
        .join(RolePermission, RolePermission.permission_id == Permission.id)
        .where(RolePermission.role_id == role_id)
    ).scalars().all()
    return set(rows)


def require_org_access(
    db: Session,
    *,
    user: User,
    organization_id: uuid.UUID,
    required_permission: Optional[str] = None,
) -> OrgContext:
    """
    Enforces strict multi-tenant authorization (RBAC + ABAC) and activates
    PostgreSQL Row-Level Security (`app.current_tenant_id`) inside the transaction.
    """
    org = db.execute(
        select(Organization).where(Organization.id == organization_id)
    ).scalar_one_or_none()
    if org is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Organization not found",
        )
    if org.status != "active":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Organization is not active",
        )

    member = db.execute(
        select(OrganizationMember).where(
            OrganizationMember.organization_id == organization_id,
            OrganizationMember.user_id == user.id,
            OrganizationMember.status == "active",
        )
    ).scalar_one_or_none()

    if member is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You do not have access to this organization",
        )

    if org.require_mfa_for_members and not user.mfa_enabled:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Organization security policy requires MFA to be enabled on your account",
        )

    role = db.execute(select(Role).where(Role.id == member.role_id)).scalar_one()
    permissions = get_role_permissions(db, role.id)

    if required_permission and required_permission not in permissions:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Missing required permission: {required_permission}",
        )

    # Activate PostgreSQL transaction-local RLS context for this tenant
    set_rls_context(db, user_id=str(user.id), tenant_id=str(org.id))

    return OrgContext(
        organization=org,
        member=member,
        role=role,
        permissions=permissions,
    )
