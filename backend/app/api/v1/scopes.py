from __future__ import annotations

import datetime as dt
import secrets
import uuid

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.db.models import JobQueue, ScopeAuthorization
from app.db.session import get_db_session, set_tenant_context
from app.schemas.scope import ScopeCreateRequest, ScopeResponse, ScopeVerifyEnqueuedResponse
from app.security.auth import CurrentUser, get_current_user, require_admin
from app.security.scope import validate_scope_domain

router = APIRouter(prefix="/api/v1/scopes", tags=["scopes"])


def _to_scope_response(scope: ScopeAuthorization) -> ScopeResponse:
    return ScopeResponse(
        id=scope.id,
        tenant_id=scope.tenant_id,
        asset_or_domain=scope.asset_or_domain,
        include_subdomains=scope.include_subdomains,
        proof_method=scope.proof_method,
        token=scope.token,
        verification_status=scope.verification_status,
        verified_at=scope.verified_at,
        ttl_expires_at=scope.ttl_expires_at,
        revoked_at=scope.revoked_at,
        confirmed_by_user_id=scope.confirmed_by_user_id,
        created_at=scope.created_at,
    )


@router.post("", response_model=ScopeResponse, status_code=status.HTTP_201_CREATED)
async def create_scope(
    payload: ScopeCreateRequest,
    user: CurrentUser = Depends(require_admin),
    session: AsyncSession = Depends(get_db_session),
) -> ScopeResponse:
    settings = get_settings()
    try:
        normalized_domain = validate_scope_domain(
            payload.asset_or_domain,
            proof_method=payload.proof_method,
            demo_mode=settings.DEMO_MODE,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    now = dt.datetime.now(dt.timezone.utc)
    auto_verified = payload.proof_method in ("demo_mode", "manual_attestation")

    scope = ScopeAuthorization(
        id=uuid.uuid4(),
        tenant_id=user.tenant_id,
        asset_or_domain=normalized_domain,
        include_subdomains=payload.include_subdomains if not settings.DEMO_MODE else False,
        proof_method=payload.proof_method,
        token=f"strata-verify-{secrets.token_hex(16)}",
        verification_status="verified" if auto_verified else "pending",
        verified_at=now if auto_verified else None,
        ttl_expires_at=now + dt.timedelta(hours=payload.ttl_hours),
        revoked_at=None,
        confirmed_by_user_id=user.user_id,
        created_at=now,
    )

    async with session.begin():
        await set_tenant_context(session, user.tenant_id)
        session.add(scope)
        await session.flush()

    return _to_scope_response(scope)


@router.get("", response_model=list[ScopeResponse])
async def list_scopes(
    user: CurrentUser = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> list[ScopeResponse]:
    async with session.begin():
        await set_tenant_context(session, user.tenant_id)
        result = await session.execute(
            select(ScopeAuthorization).order_by(ScopeAuthorization.created_at.desc())
        )
        rows = list(result.scalars().all())
    return [_to_scope_response(s) for s in rows]


@router.post(
    "/{scope_id}/verify",
    response_model=ScopeVerifyEnqueuedResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
async def enqueue_scope_verify(
    scope_id: uuid.UUID,
    user: CurrentUser = Depends(require_admin),
    session: AsyncSession = Depends(get_db_session),
) -> ScopeVerifyEnqueuedResponse:
    async with session.begin():
        await set_tenant_context(session, user.tenant_id)
        result = await session.execute(
            select(ScopeAuthorization).where(ScopeAuthorization.id == scope_id)
        )
        scope = result.scalar_one_or_none()
        if scope is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scope not found")
        if scope.revoked_at is not None:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Scope is revoked")
        if scope.proof_method not in ("dns_txt", "file_challenge"):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Only dns_txt and file_challenge scopes require worker verification",
            )

        job = JobQueue(
            id=uuid.uuid4(),
            tenant_id=user.tenant_id,
            scan_id=None,
            scope_id=scope.id,
            job_type="scope_verify",
            priority=10,
            payload_json={
                "scope_id": str(scope.id),
                "asset_or_domain": scope.asset_or_domain,
                "proof_method": scope.proof_method,
                "token": scope.token,
            },
            status="queued",
        )
        session.add(job)
        await session.flush()

    return ScopeVerifyEnqueuedResponse(scope_id=scope.id, job_id=job.id, status="queued")


@router.post("/{scope_id}/revoke", response_model=ScopeResponse)
async def revoke_scope(
    scope_id: uuid.UUID,
    user: CurrentUser = Depends(require_admin),
    session: AsyncSession = Depends(get_db_session),
) -> ScopeResponse:
    now = dt.datetime.now(dt.timezone.utc)
    async with session.begin():
        await set_tenant_context(session, user.tenant_id)
        result = await session.execute(
            select(ScopeAuthorization).where(ScopeAuthorization.id == scope_id)
        )
        scope = result.scalar_one_or_none()
        if scope is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scope not found")
        scope.revoked_at = now
        await session.flush()

    return _to_scope_response(scope)
