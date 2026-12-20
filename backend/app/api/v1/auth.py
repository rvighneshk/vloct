from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import Tenant, User
from app.db.session import get_db_session, set_auth_lookup_context, set_tenant_context
from app.schemas.auth import LoginRequest, TokenResponse, UserMeResponse
from app.security.auth import CurrentUser, create_access_token, get_current_user, verify_password

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])


@router.post("/login", response_model=TokenResponse)
async def login(
    payload: LoginRequest,
    session: AsyncSession = Depends(get_db_session),
) -> TokenResponse:
    async with session.begin():
        await set_auth_lookup_context(session, True)
        result = await session.execute(select(User).where(User.email == payload.email))
        user = result.scalar_one_or_none()

    if user is None or not user.is_active or not verify_password(payload.password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
        )

    token = create_access_token(
        user_id=user.id,
        tenant_id=user.tenant_id,
        email=user.email,
        role=user.role,
    )
    return TokenResponse(
        access_token=token,
        tenant_id=user.tenant_id,
        user_id=user.id,
        role=user.role,
    )


@router.get("/me", response_model=UserMeResponse)
async def get_me(
    user: CurrentUser = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> UserMeResponse:
    tenant_name: str | None = None
    tenant_slug: str | None = None
    async with session.begin():
        await set_tenant_context(session, user.tenant_id)
        t_res = await session.execute(select(Tenant).where(Tenant.id == user.tenant_id))
        tenant = t_res.scalar_one_or_none()
        if tenant is not None:
            tenant_name = tenant.name
            tenant_slug = tenant.slug
    return UserMeResponse(
        user_id=user.user_id,
        tenant_id=user.tenant_id,
        tenant_name=tenant_name,
        tenant_slug=tenant_slug,
        email=user.email,
        role=user.role,
    )
