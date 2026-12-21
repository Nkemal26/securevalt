import re
import uuid
from datetime import datetime
from typing import List, Literal, Optional

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator


class OrganizationCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=160)
    slug: Optional[str] = Field(default=None, min_length=2, max_length=80)
    storage_quota_bytes: int = Field(default=107_374_182_400, gt=0)
    dedup_enabled: bool = True
    org_recovery_enabled: bool = False
    org_recovery_public_key_x25519: Optional[str] = None
    require_mfa_for_members: bool = False

    @field_validator("slug")
    @classmethod
    def validate_slug(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        cleaned = v.strip().lower()
        if not re.match(r"^[a-z0-9][a-z0-9-]{1,78}[a-z0-9]$", cleaned):
            raise ValueError(
                "Slug must be 3-80 lowercase alphanumeric characters or hyphens"
            )
        return cleaned


class OrganizationUpdateRequest(BaseModel):
    name: Optional[str] = Field(default=None, min_length=2, max_length=160)
    storage_quota_bytes: Optional[int] = Field(default=None, gt=0)
    dedup_enabled: Optional[bool] = None
    org_recovery_enabled: Optional[bool] = None
    org_recovery_public_key_x25519: Optional[str] = None
    require_mfa_for_members: Optional[bool] = None


class OrganizationPublic(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    slug: str
    owner_user_id: uuid.UUID
    storage_quota_bytes: int
    dedup_enabled: bool
    org_recovery_enabled: bool
    org_recovery_public_key_x25519: Optional[str]
    require_mfa_for_members: bool
    status: str
    created_at: datetime
    my_role_slug: Optional[str] = None
    my_permissions: List[str] = Field(default_factory=list)


class DepartmentCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    description: Optional[str] = Field(default=None, max_length=500)
    parent_department_id: Optional[uuid.UUID] = None
    storage_quota_bytes: Optional[int] = Field(default=None, gt=0)


class DepartmentUpdateRequest(BaseModel):
    name: Optional[str] = Field(default=None, min_length=2, max_length=120)
    description: Optional[str] = Field(default=None, max_length=500)
    parent_department_id: Optional[uuid.UUID] = None
    storage_quota_bytes: Optional[int] = Field(default=None, gt=0)


class DepartmentPublic(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    organization_id: uuid.UUID
    parent_department_id: Optional[uuid.UUID]
    name: str
    description: Optional[str]
    storage_quota_bytes: Optional[int]
    created_at: datetime


class InviteMemberRequest(BaseModel):
    email: EmailStr
    role_slug: Literal[
        "organization_owner",
        "organization_admin",
        "backup_admin",
        "security_admin",
        "auditor",
        "individual_user",
    ] = "individual_user"
    department_id: Optional[uuid.UUID] = None


class AcceptInvitationRequest(BaseModel):
    invitation_token: str = Field(min_length=16, max_length=256)


class UpdateMemberRequest(BaseModel):
    role_slug: Optional[
        Literal[
            "organization_owner",
            "organization_admin",
            "backup_admin",
            "security_admin",
            "auditor",
            "individual_user",
        ]
    ] = None
    department_id: Optional[uuid.UUID] = None
    status: Optional[Literal["active", "suspended"]] = None


class MemberPublic(BaseModel):
    id: uuid.UUID
    organization_id: uuid.UUID
    user_id: Optional[uuid.UUID]
    invited_email: str
    full_name: Optional[str] = None
    department_id: Optional[uuid.UUID]
    department_name: Optional[str] = None
    role_slug: str
    role_name: str
    status: str
    joined_at: Optional[datetime]
    created_at: datetime
    dev_invitation_token: Optional[str] = None


class RoleWithPermissionsPublic(BaseModel):
    id: uuid.UUID
    name: str
    slug: str
    scope: str
    description: Optional[str]
    permissions: List[str]
