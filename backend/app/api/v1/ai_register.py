from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, File, HTTPException, Query, Response, UploadFile, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import AiAssetRegister
from app.db.session import get_db_session, set_tenant_context
from app.schemas.ai_register import (
    AiAssetCreateRequest,
    AiAssetCsvImportResponse,
    AiAssetListResponse,
    AiAssetResponse,
    AiAssetUpdateRequest,
)
from app.security.auth import CurrentUser, get_current_user, require_admin
from app.services.ai_register import (
    MAX_CSV_UPLOAD_BYTES,
    compute_ai_register_summary,
    create_manual_ai_asset,
    import_ai_register_csv,
    to_ai_asset_response,
    update_ai_asset,
)

router = APIRouter(prefix="/api/v1/ai-register", tags=["ai-register"])


@router.get("", response_model=AiAssetListResponse)
async def list_ai_assets(
    discovery_source: str | None = Query(default=None),
    service_type: str | None = Query(default=None),
    governance_status: str | None = Query(default=None),
    user: CurrentUser = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> AiAssetListResponse:
    async with session.begin():
        await set_tenant_context(session, user.tenant_id)
        all_res = await session.execute(
            select(AiAssetRegister).order_by(AiAssetRegister.updated_at.desc())
        )
        all_rows = list(all_res.scalars().all())
        summary = compute_ai_register_summary(all_rows)

        filtered = all_rows
        if discovery_source is not None:
            filtered = [r for r in filtered if r.discovery_source == discovery_source]
        if service_type is not None:
            filtered = [r for r in filtered if r.service_type == service_type]
        if governance_status is not None:
            filtered = [r for r in filtered if r.governance_status == governance_status]

    return AiAssetListResponse(
        summary=summary,
        items=[to_ai_asset_response(r) for r in filtered],
    )


@router.post("", response_model=AiAssetResponse, status_code=status.HTTP_201_CREATED)
async def create_ai_asset(
    payload: AiAssetCreateRequest,
    user: CurrentUser = Depends(require_admin),
    session: AsyncSession = Depends(get_db_session),
) -> AiAssetResponse:
    try:
        async with session.begin():
            await set_tenant_context(session, user.tenant_id)
            row = await create_manual_ai_asset(
                session,
                tenant_id=user.tenant_id,
                payload=payload,
            )
    except FileExistsError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return to_ai_asset_response(row)


@router.post("/import-csv", response_model=AiAssetCsvImportResponse)
async def upload_ai_register_csv(
    file: UploadFile = File(...),
    user: CurrentUser = Depends(require_admin),
    session: AsyncSession = Depends(get_db_session),
) -> AiAssetCsvImportResponse:
    raw = await file.read(MAX_CSV_UPLOAD_BYTES + 1)
    if len(raw) > MAX_CSV_UPLOAD_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"CSV upload exceeds maximum allowed size of {MAX_CSV_UPLOAD_BYTES} bytes",
        )
    try:
        async with session.begin():
            await set_tenant_context(session, user.tenant_id)
            result = await import_ai_register_csv(
                session,
                tenant_id=user.tenant_id,
                raw_bytes=raw,
            )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return result


@router.get("/{asset_id}", response_model=AiAssetResponse)
async def get_ai_asset(
    asset_id: uuid.UUID,
    user: CurrentUser = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> AiAssetResponse:
    async with session.begin():
        await set_tenant_context(session, user.tenant_id)
        res = await session.execute(select(AiAssetRegister).where(AiAssetRegister.id == asset_id))
        row = res.scalar_one_or_none()
        if row is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="AI asset not found")
    return to_ai_asset_response(row)


@router.patch("/{asset_id}", response_model=AiAssetResponse)
async def patch_ai_asset(
    asset_id: uuid.UUID,
    payload: AiAssetUpdateRequest,
    user: CurrentUser = Depends(require_admin),
    session: AsyncSession = Depends(get_db_session),
) -> AiAssetResponse:
    try:
        async with session.begin():
            await set_tenant_context(session, user.tenant_id)
            res = await session.execute(
                select(AiAssetRegister).where(AiAssetRegister.id == asset_id)
            )
            row = res.scalar_one_or_none()
            if row is None:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND, detail="AI asset not found"
                )
            updated = await update_ai_asset(session, row=row, payload=payload)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return to_ai_asset_response(updated)


@router.delete(
    "/{asset_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    response_class=Response,
)
async def delete_ai_asset(
    asset_id: uuid.UUID,
    user: CurrentUser = Depends(require_admin),
    session: AsyncSession = Depends(get_db_session),
) -> Response:
    async with session.begin():
        await set_tenant_context(session, user.tenant_id)
        res = await session.execute(select(AiAssetRegister).where(AiAssetRegister.id == asset_id))
        row = res.scalar_one_or_none()
        if row is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="AI asset not found")
        await session.delete(row)
        await session.flush()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
