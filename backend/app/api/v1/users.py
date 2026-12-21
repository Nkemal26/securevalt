from typing import List

from fastapi import APIRouter, Depends
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.models.iam import LoginHistory
from app.schemas.iam import (
    LoginHistoryPublic,
    UserProfileUpdateRequest,
    UserPublic,
)
from app.security.dependencies import AuthContext, get_auth_context

router = APIRouter(prefix="/users", tags=["Users & Profiles"])


@router.get("/me", response_model=UserPublic)
def get_me(ctx: AuthContext = Depends(get_auth_context)) -> UserPublic:
    return UserPublic.model_validate(ctx.user)


@router.patch("/me", response_model=UserPublic)
def update_me(
    payload: UserProfileUpdateRequest,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> UserPublic:
    user = ctx.user
    if payload.full_name is not None:
        user.full_name = payload.full_name.strip()
    if payload.public_identity_key_ed25519 is not None:
        user.public_identity_key_ed25519 = payload.public_identity_key_ed25519
    if payload.public_exchange_key_x25519 is not None:
        user.public_exchange_key_x25519 = payload.public_exchange_key_x25519
    db.commit()
    db.refresh(user)
    return UserPublic.model_validate(user)


@router.get("/me/login-history", response_model=List[LoginHistoryPublic])
def get_my_login_history(
    limit: int = 50,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> List[LoginHistoryPublic]:
    bounded_limit = max(1, min(limit, 200))
    rows = db.execute(
        select(LoginHistory)
        .where(LoginHistory.user_id == ctx.user.id)
        .order_by(desc(LoginHistory.created_at))
        .limit(bounded_limit)
    ).scalars().all()
    return [LoginHistoryPublic.model_validate(r) for r in rows]
