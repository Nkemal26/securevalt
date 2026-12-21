import uuid
from typing import List

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.models.iam import Role, User
from app.models.organization import Department, OrganizationMember
from app.schemas.iam import MessageResponse
from app.schemas.organization import (
    AcceptInvitationRequest,
    DepartmentCreateRequest,
    DepartmentPublic,
    DepartmentUpdateRequest,
    InviteMemberRequest,
    MemberPublic,
    OrganizationCreateRequest,
    OrganizationPublic,
    OrganizationUpdateRequest,
    RoleWithPermissionsPublic,
    UpdateMemberRequest,
)
from app.security.dependencies import AuthContext, get_auth_context
from app.security.rbac import get_role_permissions, require_org_access
from app.services import org_service

router = APIRouter(prefix="/organizations", tags=["Organizations & Multi-Tenancy"])


@router.post("", response_model=OrganizationPublic, status_code=status.HTTP_201_CREATED)
def create_organization(
    payload: OrganizationCreateRequest,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> OrganizationPublic:
    org, role, perms = org_service.create_organization(
        db,
        owner=ctx.user,
        name=payload.name,
        slug=payload.slug,
        storage_quota_bytes=payload.storage_quota_bytes,
        dedup_enabled=payload.dedup_enabled,
        org_recovery_enabled=payload.org_recovery_enabled,
        org_recovery_public_key_x25519=payload.org_recovery_public_key_x25519,
        require_mfa_for_members=payload.require_mfa_for_members,
    )
    out = OrganizationPublic.model_validate(org)
    out.my_role_slug = role.slug
    out.my_permissions = sorted(perms)
    return out


@router.get("", response_model=List[OrganizationPublic])
def list_organizations(
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> List[OrganizationPublic]:
    items = org_service.list_user_organizations(db, user=ctx.user)
    results: List[OrganizationPublic] = []
    for org, role, perms in items:
        out = OrganizationPublic.model_validate(org)
        out.my_role_slug = role.slug
        out.my_permissions = sorted(perms)
        results.append(out)
    return results


@router.post("/invitations/accept", response_model=MemberPublic)
def accept_invitation(
    payload: AcceptInvitationRequest,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> MemberPublic:
    member, role = org_service.accept_invitation(
        db, user=ctx.user, invitation_token=payload.invitation_token
    )
    return MemberPublic(
        id=member.id,
        organization_id=member.organization_id,
        user_id=member.user_id,
        invited_email=member.invited_email,
        full_name=ctx.user.full_name,
        department_id=member.department_id,
        role_slug=role.slug,
        role_name=role.name,
        status=member.status,
        joined_at=member.joined_at,
        created_at=member.created_at,
    )


@router.get("/{org_id}", response_model=OrganizationPublic)
def get_organization(
    org_id: uuid.UUID,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> OrganizationPublic:
    org_ctx = require_org_access(db, user=ctx.user, organization_id=org_id)
    out = OrganizationPublic.model_validate(org_ctx.organization)
    out.my_role_slug = org_ctx.role.slug
    out.my_permissions = sorted(org_ctx.permissions)
    return out


@router.patch("/{org_id}", response_model=OrganizationPublic)
def update_organization(
    org_id: uuid.UUID,
    payload: OrganizationUpdateRequest,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> OrganizationPublic:
    org_ctx = require_org_access(
        db, user=ctx.user, organization_id=org_id, required_permission="orgs:manage"
    )
    updated = org_service.update_organization(
        db,
        ctx=org_ctx,
        name=payload.name,
        storage_quota_bytes=payload.storage_quota_bytes,
        dedup_enabled=payload.dedup_enabled,
        org_recovery_enabled=payload.org_recovery_enabled,
        org_recovery_public_key_x25519=payload.org_recovery_public_key_x25519,
        require_mfa_for_members=payload.require_mfa_for_members,
    )
    out = OrganizationPublic.model_validate(updated)
    out.my_role_slug = org_ctx.role.slug
    out.my_permissions = sorted(org_ctx.permissions)
    return out


@router.get("/{org_id}/roles", response_model=List[RoleWithPermissionsPublic])
def list_organization_roles(
    org_id: uuid.UUID,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> List[RoleWithPermissionsPublic]:
    require_org_access(db, user=ctx.user, organization_id=org_id)
    roles = db.execute(
        select(Role).where(Role.scope.in_(["organization", "individual"])).order_by(Role.name)
    ).scalars().all()
    return [
        RoleWithPermissionsPublic(
            id=r.id,
            name=r.name,
            slug=r.slug,
            scope=r.scope,
            description=r.description,
            permissions=sorted(get_role_permissions(db, r.id)),
        )
        for r in roles
    ]


@router.post(
    "/{org_id}/departments",
    response_model=DepartmentPublic,
    status_code=status.HTTP_201_CREATED,
)
def create_department(
    org_id: uuid.UUID,
    payload: DepartmentCreateRequest,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> DepartmentPublic:
    org_ctx = require_org_access(
        db, user=ctx.user, organization_id=org_id, required_permission="orgs:manage"
    )
    dept = org_service.create_department(
        db,
        ctx=org_ctx,
        name=payload.name,
        description=payload.description,
        parent_department_id=payload.parent_department_id,
        storage_quota_bytes=payload.storage_quota_bytes,
    )
    return DepartmentPublic.model_validate(dept)


@router.get("/{org_id}/departments", response_model=List[DepartmentPublic])
def list_departments(
    org_id: uuid.UUID,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> List[DepartmentPublic]:
    require_org_access(db, user=ctx.user, organization_id=org_id)
    # Protected by both WHERE and PostgreSQL FORCE ROW LEVEL SECURITY
    rows = db.execute(
        select(Department)
        .where(Department.organization_id == org_id)
        .order_by(Department.name)
    ).scalars().all()
    return [DepartmentPublic.model_validate(d) for d in rows]


@router.patch("/{org_id}/departments/{dept_id}", response_model=DepartmentPublic)
def update_department(
    org_id: uuid.UUID,
    dept_id: uuid.UUID,
    payload: DepartmentUpdateRequest,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> DepartmentPublic:
    require_org_access(
        db, user=ctx.user, organization_id=org_id, required_permission="orgs:manage"
    )
    dept = db.execute(
        select(Department).where(
            Department.id == dept_id, Department.organization_id == org_id
        )
    ).scalar_one_or_none()
    if dept is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Department not found")
    if payload.name is not None:
        dept.name = payload.name.strip()
    if payload.description is not None:
        dept.description = payload.description
    if payload.storage_quota_bytes is not None:
        dept.storage_quota_bytes = payload.storage_quota_bytes
    db.flush()
    db.commit()
    return DepartmentPublic.model_validate(dept)


@router.delete("/{org_id}/departments/{dept_id}", response_model=MessageResponse)
def delete_department(
    org_id: uuid.UUID,
    dept_id: uuid.UUID,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> MessageResponse:
    require_org_access(
        db, user=ctx.user, organization_id=org_id, required_permission="orgs:manage"
    )
    dept = db.execute(
        select(Department).where(
            Department.id == dept_id, Department.organization_id == org_id
        )
    ).scalar_one_or_none()
    if dept is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Department not found")
    db.delete(dept)
    db.commit()
    return MessageResponse(message="Department deleted")


@router.post(
    "/{org_id}/invitations",
    response_model=MemberPublic,
    status_code=status.HTTP_201_CREATED,
)
def invite_member(
    org_id: uuid.UUID,
    payload: InviteMemberRequest,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> MemberPublic:
    org_ctx = require_org_access(
        db,
        user=ctx.user,
        organization_id=org_id,
        required_permission="orgs:members_manage",
    )
    member, role, dept, dev_token = org_service.invite_member(
        db,
        ctx=org_ctx,
        inviter=ctx.user,
        email=str(payload.email),
        role_slug=payload.role_slug,
        department_id=payload.department_id,
    )
    return MemberPublic(
        id=member.id,
        organization_id=member.organization_id,
        user_id=member.user_id,
        invited_email=member.invited_email,
        department_id=member.department_id,
        department_name=dept.name if dept else None,
        role_slug=role.slug,
        role_name=role.name,
        status=member.status,
        joined_at=member.joined_at,
        created_at=member.created_at,
        dev_invitation_token=dev_token,
    )


@router.get("/{org_id}/members", response_model=List[MemberPublic])
def list_members(
    org_id: uuid.UUID,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> List[MemberPublic]:
    require_org_access(db, user=ctx.user, organization_id=org_id)
    rows = db.execute(
        select(OrganizationMember, Role, User, Department)
        .join(Role, Role.id == OrganizationMember.role_id)
        .outerjoin(User, User.id == OrganizationMember.user_id)
        .outerjoin(Department, Department.id == OrganizationMember.department_id)
        .where(OrganizationMember.organization_id == org_id)
        .order_by(OrganizationMember.created_at)
    ).all()

    return [
        MemberPublic(
            id=m.id,
            organization_id=m.organization_id,
            user_id=m.user_id,
            invited_email=m.invited_email,
            full_name=u.full_name if u else None,
            department_id=m.department_id,
            department_name=d.name if d else None,
            role_slug=r.slug,
            role_name=r.name,
            status=m.status,
            joined_at=m.joined_at,
            created_at=m.created_at,
        )
        for m, r, u, d in rows
    ]


@router.patch("/{org_id}/members/{member_id}", response_model=MemberPublic)
def update_member(
    org_id: uuid.UUID,
    member_id: uuid.UUID,
    payload: UpdateMemberRequest,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> MemberPublic:
    org_ctx = require_org_access(
        db,
        user=ctx.user,
        organization_id=org_id,
        required_permission="orgs:members_manage",
    )
    updated = org_service.update_member(
        db,
        ctx=org_ctx,
        member_id=member_id,
        role_slug=payload.role_slug,
        department_id=payload.department_id,
        new_status=payload.status,
    )
    role = db.execute(select(Role).where(Role.id == updated.role_id)).scalar_one()
    user = (
        db.execute(select(User).where(User.id == updated.user_id)).scalar_one_or_none()
        if updated.user_id
        else None
    )
    dept = (
        db.execute(
            select(Department).where(Department.id == updated.department_id)
        ).scalar_one_or_none()
        if updated.department_id
        else None
    )
    return MemberPublic(
        id=updated.id,
        organization_id=updated.organization_id,
        user_id=updated.user_id,
        invited_email=updated.invited_email,
        full_name=user.full_name if user else None,
        department_id=updated.department_id,
        department_name=dept.name if dept else None,
        role_slug=role.slug,
        role_name=role.name,
        status=updated.status,
        joined_at=updated.joined_at,
        created_at=updated.created_at,
    )


@router.delete("/{org_id}/members/{member_id}", response_model=MessageResponse)
def remove_member(
    org_id: uuid.UUID,
    member_id: uuid.UUID,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> MessageResponse:
    org_ctx = require_org_access(
        db,
        user=ctx.user,
        organization_id=org_id,
        required_permission="orgs:members_manage",
    )
    org_service.remove_member(db, ctx=org_ctx, member_id=member_id)
    return MessageResponse(message="Member removed from organization")
