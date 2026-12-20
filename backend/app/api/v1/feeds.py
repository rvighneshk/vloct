from __future__ import annotations

import datetime as dt
import uuid
from typing import Any

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.db.models import JobQueue
from app.db.session import get_db_session, set_worker_scheduler_context
from app.security.auth import CurrentUser, get_current_user, require_admin
from app.services.feeds import (
    MAX_DECOMPRESSED_FEED_BYTES,
    PINNED_FEED_DOMAINS,
    get_feed_status,
    get_latest_enrichment_timestamp,
    parse_epss_csv_bytes,
    parse_kev_json_bytes,
    upsert_epss_records,
    upsert_kev_records,
)

router = APIRouter(prefix="/api/v1/feeds", tags=["feeds"])


async def _read_upload_capped(upload: UploadFile, max_bytes: int = MAX_DECOMPRESSED_FEED_BYTES) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = await upload.read(65536)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail=f"Uploaded file '{upload.filename}' exceeds 32 MiB safety cap",
            )
        chunks.append(chunk)
    return b"".join(chunks)


@router.get("/status")
async def feed_status(
    _user: CurrentUser = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> dict[str, Any]:
    async with session.begin():
        return await get_feed_status(session)


@router.post("/import-offline")
async def import_offline_feeds(
    kev_file: UploadFile | None = File(default=None),
    epss_file: UploadFile | None = File(default=None),
    _user: CurrentUser = Depends(require_admin),
    session: AsyncSession = Depends(get_db_session),
) -> dict[str, Any]:
    """Import offline CISA KEV JSON and/or FIRST EPSS CSV bundles (supports .gz up to 32 MiB)."""
    if kev_file is None and epss_file is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="At least one of kev_file or epss_file must be provided",
        )

    kev_catalog_version: str | None = None
    kev_records: list[dict[str, Any]] = []
    epss_model_date: dt.date | None = None
    epss_records: list[dict[str, Any]] = []

    if kev_file is not None:
        raw_kev = await _read_upload_capped(kev_file)
        try:
            kev_catalog_version, kev_records = parse_kev_json_bytes(raw_kev)
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    if epss_file is not None:
        raw_epss = await _read_upload_capped(epss_file)
        try:
            epss_model_date, epss_records = parse_epss_csv_bytes(raw_epss)
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    now = dt.datetime.now(dt.timezone.utc)
    async with session.begin():
        kev_upserted = await upsert_kev_records(session, kev_records, now=now)
        epss_upserted = await upsert_epss_records(session, epss_records, now=now)
        enrichment_as_of = await get_latest_enrichment_timestamp(session)

    return {
        "status": "imported",
        "kev_upserted": kev_upserted,
        "kev_catalog_version": kev_catalog_version,
        "epss_upserted": epss_upserted,
        "epss_model_date": epss_model_date.isoformat() if epss_model_date else None,
        "enrichment_as_of": enrichment_as_of.isoformat() if enrichment_as_of else None,
    }


@router.post("/sync-connected", status_code=status.HTTP_202_ACCEPTED)
async def enqueue_connected_feed_sync(
    _user: CurrentUser = Depends(require_admin),
    session: AsyncSession = Depends(get_db_session),
) -> dict[str, Any]:
    """Enqueue a worker-executed feed_sync job (only permitted in connected non-demo mode)."""
    settings = get_settings()
    if settings.DEMO_MODE or settings.VANTAGE_POINT != "connected":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                "Connected CISA KEV / EPSS feed sync is disabled when DEMO_MODE=true or "
                "VANTAGE_POINT != 'connected'; use POST /api/v1/feeds/import-offline instead"
            ),
        )

    job_id = uuid.uuid4()
    async with session.begin():
        await set_worker_scheduler_context(session, True)
        job = JobQueue(
            id=job_id,
            tenant_id=None,
            scan_id=None,
            scope_id=None,
            job_type="feed_sync",
            priority=5,
            payload_json={
                "kev_url": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
                "epss_url": "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
                "authorized_domains": PINNED_FEED_DOMAINS,
            },
            status="queued",
        )
        session.add(job)
        await session.flush()

    return {"status": "queued", "job_id": str(job_id), "job_type": "feed_sync"}
