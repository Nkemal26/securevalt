import uuid
from typing import List

from fastapi import APIRouter, Depends
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.models.iam import User
from app.schemas.iam import SuspendUserRequest, UserPublic
from app.security.dependencies import require_platform_super_admin
from app.services import auth_service

router = APIRouter(prefix="/admin", tags=["Platform Administration"])


@router.get("/users", response_model=List[UserPublic])
def list_platform_users(
    limit: int = 100,
    _admin: User = Depends(require_platform_super_admin),
    db: Session = Depends(get_db),
) -> List[UserPublic]:
    bounded_limit = max(1, min(limit, 500))
    rows = db.execute(
        select(User).order_by(desc(User.created_at)).limit(bounded_limit)
    ).scalars().all()
    return [UserPublic.model_validate(u) for u in rows]


@router.post("/users/{user_id}/suspend", response_model=UserPublic)
def suspend_user(
    user_id: uuid.UUID,
    payload: SuspendUserRequest,
    admin: User = Depends(require_platform_super_admin),
    db: Session = Depends(get_db),
) -> UserPublic:
    user = auth_service.suspend_user_account(
        db, target_user_id=user_id, reason=payload.reason, actor_user=admin
    )
    return UserPublic.model_validate(user)


@router.post("/users/{user_id}/unsuspend", response_model=UserPublic)
def unsuspend_user(
    user_id: uuid.UUID,
    _admin: User = Depends(require_platform_super_admin),
    db: Session = Depends(get_db),
) -> UserPublic:
    user = auth_service.unsuspend_user_account(db, target_user_id=user_id)
    return UserPublic.model_validate(user)
