from __future__ import annotations

import datetime as dt
import uuid
from decimal import Decimal
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.db.models import Scan, ScopeAuthorization
from app.db.session import get_db_session, set_tenant_context, set_worker_scheduler_context
from app.schemas.worker import (
    WorkerClaimRequest,
    WorkerClaimResponse,
    WorkerCompleteRequest,
    WorkerFailRequest,
    WorkerFeedIngestRequest,
    WorkerFeedIngestResponse,
    WorkerHeartbeatRequest,
    WorkerIngestRequest,
    WorkerIngestResponse,
    WorkerScopeVerifyCompleteRequest,
)
from app.security.worker_hmac import (
    VerifiedLease,
    issue_firewall_grant_token,
    issue_lease_token,
    require_scanner_lease,
    require_scanner_token,
)
from app.services.feeds import (
    PINNED_FEED_DOMAINS,
    get_latest_enrichment_timestamp,
    normalize_cve_id,
    upsert_epss_records,
    upsert_kev_records,
)
from app.services.ingest import ingest_worker_batch, run_coverage_safe_auto_closure
from app.services.queue import (
    claim_next_job,
    complete_job,
    fail_job,
    heartbeat_job,
    verify_active_lease,
)

router = APIRouter(prefix="/internal/v1/worker", tags=["internal-worker"])

CURATED_PASSIVE_CT_DOMAINS: list[dict[str, Any]] = [
    {"domain": "crt.sh", "include_subdomains": False},
    {"domain": "api.certspotter.com", "include_subdomains": False},
    {"domain": "rapiddns.io", "include_subdomains": False},
    {"domain": "otx.alienvault.com", "include_subdomains": False},
    {"domain": "urlscan.io", "include_subdomains": False},
]


@router.post("/jobs/claim", response_model=WorkerClaimResponse)
async def claim_job(
    payload: WorkerClaimRequest,
    _scanner_token: str = Depends(require_scanner_token),
    session: AsyncSession = Depends(get_db_session),
) -> WorkerClaimResponse | Response:
    settings = get_settings()
    now = dt.datetime.now(dt.timezone.utc)
    async with session.begin():
        await set_worker_scheduler_context(session, True)
        job = await claim_next_job(
            session,
            worker_id=payload.worker_id,
            job_types=payload.job_types,
            visibility_timeout_seconds=payload.visibility_timeout_seconds,
        )
        if job is None:
            return Response(status_code=status.HTTP_204_NO_CONTENT)

        authorized_domains: list[dict[str, Any]] = []
        passive_grant_token: str | None = None
        if job.tenant_id is not None:
            await set_tenant_context(session, job.tenant_id)

        if job.job_type == "scan" and job.scan_id is not None:
            scan_res = await session.execute(select(Scan).where(Scan.id == job.scan_id))
            scan = scan_res.scalar_one_or_none()
            if scan is not None:
                scan.status = "running"
                if scan.started_at is None:
                    scan.started_at = now
                await session.flush()
            authorized_domains = list(job.payload_json.get("authorized_domains", []))
            if not settings.DEMO_MODE and settings.VANTAGE_POINT == "connected":
                passive_grant_token = issue_firewall_grant_token(
                    job_id=job.id,
                    job_type=job.job_type,
                    phase="passive_ct",
                    authorized_domains=CURATED_PASSIVE_CT_DOMAINS,
                    ttl_seconds=60,
                )
        elif job.job_type == "scope_verify" and job.scope_id is not None:
            domain = str(job.payload_json.get("asset_or_domain", ""))
            if domain:
                authorized_domains = [{"domain": domain, "include_subdomains": False}]
        elif job.job_type == "feed_sync":
            authorized_domains = list(PINNED_FEED_DOMAINS)

        assert job.lease_id is not None
        assert job.visibility_timeout_at is not None

        lease_token = issue_lease_token(
            job_id=job.id,
            lease_id=job.lease_id,
            tenant_id=job.tenant_id,
            role="scanner",
            job_type=job.job_type,
            scan_id=job.scan_id,
            scope_id=job.scope_id,
            ttl_seconds=max(payload.visibility_timeout_seconds * 2, 600),
        )
        firewall_grant_token = issue_firewall_grant_token(
            job_id=job.id,
            job_type=job.job_type,
            phase="active_target" if job.job_type == "scan" else job.job_type,
            authorized_domains=authorized_domains,
            ttl_seconds=max(payload.visibility_timeout_seconds + 120, 300),
        )

        return WorkerClaimResponse(
            job_id=job.id,
            job_type=job.job_type,
            lease_id=job.lease_id,
            lease_token=lease_token,
            firewall_grant_token=firewall_grant_token,
            passive_firewall_grant_token=passive_grant_token,
            payload=job.payload_json,
            visibility_timeout_at=job.visibility_timeout_at,
        )


@router.post("/jobs/{job_id}/heartbeat")
async def heartbeat(
    job_id: uuid.UUID,
    payload: WorkerHeartbeatRequest,
    lease: VerifiedLease = Depends(require_scanner_lease),
    session: AsyncSession = Depends(get_db_session),
) -> dict[str, Any]:
    if lease.job_id != job_id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Lease job_id mismatch")

    async with session.begin():
        if lease.tenant_id is not None:
            await set_tenant_context(session, lease.tenant_id)
        else:
            await set_worker_scheduler_context(session, True)

        job = await verify_active_lease(session, job_id=job_id, lease_id=lease.lease_id)
        if job is None:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Lease is no longer active")
        new_timeout = await heartbeat_job(session, job=job, extend_seconds=payload.extend_seconds)

    return {"status": "ok", "visibility_timeout_at": new_timeout.isoformat()}


@router.post("/jobs/{job_id}/ingest", response_model=WorkerIngestResponse)
async def ingest_results(
    job_id: uuid.UUID,
    payload: WorkerIngestRequest,
    lease: VerifiedLease = Depends(require_scanner_lease),
    session: AsyncSession = Depends(get_db_session),
) -> WorkerIngestResponse:
    if lease.job_id != job_id or lease.job_type != "scan" or lease.tenant_id is None or lease.scan_id is None:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid scan lease")

    async with session.begin():
        await set_tenant_context(session, lease.tenant_id)
        job = await verify_active_lease(session, job_id=job_id, lease_id=lease.lease_id)
        if job is None:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Lease is no longer active")

        scan_res = await session.execute(select(Scan).where(Scan.id == lease.scan_id))
        scan = scan_res.scalar_one_or_none()
        if scan is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")

        response = await ingest_worker_batch(session, scan=scan, payload=payload)
        await heartbeat_job(session, job=job, extend_seconds=180)
        return response


@router.post("/feeds/ingest", response_model=WorkerFeedIngestResponse)
async def ingest_feed_batch(
    payload: WorkerFeedIngestRequest,
    lease: VerifiedLease = Depends(require_scanner_lease),
    session: AsyncSession = Depends(get_db_session),
) -> WorkerFeedIngestResponse:
    """Ingest CISA KEV and/or EPSS rows fetched by scanner-worker during a feed_sync job."""
    if lease.job_type != "feed_sync":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid feed_sync lease")

    now = dt.datetime.now(dt.timezone.utc)
    kev_rows: list[dict[str, Any]] = []
    for item in payload.kev_records:
        cve_id = normalize_cve_id(item.cve_id)
        if not cve_id:
            continue
        kev_rows.append(
            {
                "cve_id": cve_id,
                "vendor_project": item.vendor_project,
                "product": item.product,
                "vulnerability_name": item.vulnerability_name,
                "date_added": item.date_added,
                "short_description": item.short_description,
                "required_action": item.required_action,
                "due_date": item.due_date,
                "known_ransomware_campaign_use": item.known_ransomware_campaign_use,
                "catalog_version": item.catalog_version,
            }
        )

    epss_rows: list[dict[str, Any]] = []
    for item in payload.epss_records:
        cve_id = normalize_cve_id(item.cve_id)
        if not cve_id:
            continue
        epss_rows.append(
            {
                "cve_id": cve_id,
                "epss_score": Decimal(str(item.epss_score)).quantize(Decimal("0.00001")),
                "epss_percentile": Decimal(str(item.epss_percentile)).quantize(Decimal("0.00001")),
                "model_date": item.model_date,
            }
        )

    async with session.begin():
        await set_worker_scheduler_context(session, True)
        job = await verify_active_lease(session, job_id=lease.job_id, lease_id=lease.lease_id)
        if job is None:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Lease is no longer active")

        kev_upserted = await upsert_kev_records(session, kev_rows, now=now)
        epss_upserted = await upsert_epss_records(session, epss_rows, now=now)
        enrichment_as_of = await get_latest_enrichment_timestamp(session)
        await heartbeat_job(session, job=job, extend_seconds=180)

    return WorkerFeedIngestResponse(
        kev_upserted=kev_upserted,
        epss_upserted=epss_upserted,
        enrichment_as_of=enrichment_as_of,
    )


@router.post("/jobs/{job_id}/complete")
async def complete_worker_job(
    job_id: uuid.UUID,
    payload: WorkerCompleteRequest,
    lease: VerifiedLease = Depends(require_scanner_lease),
    session: AsyncSession = Depends(get_db_session),
) -> dict[str, Any]:
    if lease.job_id != job_id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Lease job_id mismatch")

    now = dt.datetime.now(dt.timezone.utc)
    auto_closed = 0
    async with session.begin():
        if lease.tenant_id is not None:
            await set_tenant_context(session, lease.tenant_id)
        else:
            await set_worker_scheduler_context(session, True)

        job = await verify_active_lease(session, job_id=job_id, lease_id=lease.lease_id)
        if job is None:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Lease is no longer active")

        await complete_job(session, job=job)
        if job.job_type == "scan" and job.scan_id is not None:
            scan_res = await session.execute(select(Scan).where(Scan.id == job.scan_id))
            scan = scan_res.scalar_one_or_none()
            if scan is not None:
                if scan.enrichment_as_of is None:
                    scan.enrichment_as_of = await get_latest_enrichment_timestamp(session)
                auto_closed = await run_coverage_safe_auto_closure(session, scan=scan)
                scan.status = "partial" if payload.partial else "completed"
                scan.completed_at = now
                if payload.error_summary:
                    scan.error_summary = payload.error_summary
                await session.flush()

    return {"status": "completed", "job_id": str(job_id), "auto_closed_findings": auto_closed}


@router.post("/jobs/{job_id}/fail")
async def fail_worker_job(
    job_id: uuid.UUID,
    payload: WorkerFailRequest,
    lease: VerifiedLease = Depends(require_scanner_lease),
    session: AsyncSession = Depends(get_db_session),
) -> dict[str, Any]:
    if lease.job_id != job_id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Lease job_id mismatch")

    now = dt.datetime.now(dt.timezone.utc)
    async with session.begin():
        if lease.tenant_id is not None:
            await set_tenant_context(session, lease.tenant_id)
        else:
            await set_worker_scheduler_context(session, True)

        job = await verify_active_lease(session, job_id=job_id, lease_id=lease.lease_id)
        if job is None:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Lease is no longer active")

        new_status = await fail_job(
            session,
            job=job,
            error_summary=payload.error_summary,
            retryable=payload.retryable,
        )
        if job.job_type == "scan" and job.scan_id is not None and new_status in ("failed", "dead_letter"):
            scan_res = await session.execute(select(Scan).where(Scan.id == job.scan_id))
            scan = scan_res.scalar_one_or_none()
            if scan is not None:
                scan.status = "failed"
                scan.completed_at = now
                scan.error_summary = payload.error_summary
                await session.flush()

    return {"status": new_status, "job_id": str(job_id)}


@router.post("/scopes/complete")
async def complete_scope_verification(
    payload: WorkerScopeVerifyCompleteRequest,
    lease: VerifiedLease = Depends(require_scanner_lease),
    session: AsyncSession = Depends(get_db_session),
) -> dict[str, Any]:
    if lease.job_type != "scope_verify" or lease.tenant_id is None or lease.scope_id is None:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid scope_verify lease")

    now = dt.datetime.now(dt.timezone.utc)
    async with session.begin():
        await set_tenant_context(session, lease.tenant_id)
        job = await verify_active_lease(session, job_id=lease.job_id, lease_id=lease.lease_id)
        if job is None:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Lease is no longer active")

        scope_res = await session.execute(
            select(ScopeAuthorization).where(ScopeAuthorization.id == lease.scope_id)
        )
        scope = scope_res.scalar_one_or_none()
        if scope is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scope not found")

        if payload.verified:
            scope.verification_status = "verified"
            scope.verified_at = now
        else:
            scope.verification_status = "failed"

        await complete_job(session, job=job)
        await session.flush()

    return {
        "scope_id": str(lease.scope_id),
        "verification_status": "verified" if payload.verified else "failed",
    }
