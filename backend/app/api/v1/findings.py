from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import Asset, Finding, FindingObservation
from app.db.session import get_db_session, set_tenant_context
from app.schemas.scans import (
    FindingDetailResponse,
    FindingResponse,
    FindingReviewUpdateRequest,
    ObservationSummary,
)
from app.security.auth import CurrentUser, get_current_user

router = APIRouter(prefix="/api/v1/findings", tags=["findings"])


@router.get("", response_model=list[FindingResponse])
async def list_findings(
    scan_id: uuid.UUID | None = Query(default=None),
    severity: str | None = Query(default=None),
    finding_status: str | None = Query(default=None, alias="status"),
    user: CurrentUser = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> list[FindingResponse]:
    async with session.begin():
        await set_tenant_context(session, user.tenant_id)
        stmt = select(Finding, Asset).join(Asset, Finding.asset_id == Asset.id)
        if scan_id is not None:
            stmt = stmt.where(
                Finding.id.in_(
                    select(FindingObservation.finding_id).where(
                        FindingObservation.scan_id == scan_id
                    )
                )
            )
        if severity is not None:
            stmt = stmt.where(Finding.severity == severity)
        if finding_status is not None:
            stmt = stmt.where(Finding.status == finding_status)
        stmt = stmt.order_by(Finding.last_seen.desc())

        result = await session.execute(stmt)
        rows = result.all()

        out: list[FindingResponse] = []
        for finding, asset in rows:
            obs_res = await session.execute(
                select(FindingObservation)
                .where(FindingObservation.finding_id == finding.id)
                .order_by(FindingObservation.observed_at.desc())
                .limit(1)
            )
            latest_obs = obs_res.scalar_one_or_none()
            out.append(
                FindingResponse(
                    id=finding.id,
                    tenant_id=finding.tenant_id,
                    asset_id=finding.asset_id,
                    hostname=asset.hostname,
                    port=asset.port,
                    scheme=asset.scheme,
                    check_id=finding.check_id,
                    title=finding.title,
                    normalized_endpoint=finding.normalized_endpoint,
                    dedup_fingerprint=finding.dedup_fingerprint,
                    cve_id=finding.cve_id,
                    cwe_id=finding.cwe_id,
                    severity=finding.severity,
                    severity_source=finding.severity_source,
                    severity_original=finding.severity_original,
                    confidence=finding.confidence,
                    status=finding.status,
                    human_review_status=finding.human_review_status,
                    first_seen=finding.first_seen,
                    last_seen=finding.last_seen,
                    latest_evidence_sha256_hash=latest_obs.evidence_sha256_hash if latest_obs else None,
                    kev_date_added=latest_obs.kev_date_added if latest_obs else None,
                    epss_score=float(latest_obs.epss_score) if (latest_obs and latest_obs.epss_score is not None) else None,
                    epss_percentile=float(latest_obs.epss_percentile) if (latest_obs and latest_obs.epss_percentile is not None) else None,
                )
            )
    return out


@router.get("/{finding_id}", response_model=FindingDetailResponse)
async def get_finding(
    finding_id: uuid.UUID,
    user: CurrentUser = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> FindingDetailResponse:
    async with session.begin():
        await set_tenant_context(session, user.tenant_id)
        res = await session.execute(
            select(Finding, Asset)
            .join(Asset, Finding.asset_id == Asset.id)
            .where(Finding.id == finding_id)
        )
        row = res.first()
        if row is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found")
        finding, asset = row

        obs_res = await session.execute(
            select(FindingObservation)
            .where(FindingObservation.finding_id == finding.id)
            .order_by(FindingObservation.observed_at.desc())
        )
        observations = list(obs_res.scalars().all())

    return FindingDetailResponse(
        id=finding.id,
        tenant_id=finding.tenant_id,
        asset_id=finding.asset_id,
        hostname=asset.hostname,
        port=asset.port,
        scheme=asset.scheme,
        check_id=finding.check_id,
        title=finding.title,
        normalized_endpoint=finding.normalized_endpoint,
        dedup_fingerprint=finding.dedup_fingerprint,
        cve_id=finding.cve_id,
        cwe_id=finding.cwe_id,
        severity=finding.severity,
        severity_source=finding.severity_source,
        severity_original=finding.severity_original,
        confidence=finding.confidence,
        status=finding.status,
        human_review_status=finding.human_review_status,
        first_seen=finding.first_seen,
        last_seen=finding.last_seen,
        latest_evidence_sha256_hash=observations[0].evidence_sha256_hash if observations else None,
        kev_date_added=observations[0].kev_date_added if observations else None,
        epss_score=float(observations[0].epss_score)
        if (observations and observations[0].epss_score is not None)
        else None,
        epss_percentile=float(observations[0].epss_percentile)
        if (observations and observations[0].epss_percentile is not None)
        else None,
        llm_explanation_json=finding.llm_explanation_json,
        observations=[
            ObservationSummary(
                id=o.id,
                scan_id=o.scan_id,
                tool_run_id=o.tool_run_id,
                template_version=o.template_version,
                kev_date_added=o.kev_date_added,
                epss_score=float(o.epss_score) if o.epss_score is not None else None,
                epss_percentile=float(o.epss_percentile) if o.epss_percentile is not None else None,
                evidence_sha256_hash=o.evidence_sha256_hash,
                observed_at=o.observed_at,
            )
            for o in observations
        ],
    )


@router.patch("/{finding_id}/review", response_model=FindingResponse)
async def update_finding_review_status(
    finding_id: uuid.UUID,
    payload: FindingReviewUpdateRequest,
    user: CurrentUser = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> FindingResponse:
    """Record human Tier-4 review sign-off status for a finding within the caller's tenant."""
    async with session.begin():
        await set_tenant_context(session, user.tenant_id)
        res = await session.execute(
            select(Finding, Asset)
            .join(Asset, Finding.asset_id == Asset.id)
            .where(Finding.id == finding_id)
        )
        row = res.first()
        if row is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found")
        finding, asset = row
        finding.human_review_status = payload.human_review_status
        if payload.human_review_status in ("accepted_risk", "false_positive"):
            finding.status = payload.human_review_status
        await session.flush()

        obs_res = await session.execute(
            select(FindingObservation)
            .where(FindingObservation.finding_id == finding.id)
            .order_by(FindingObservation.observed_at.desc())
            .limit(1)
        )
        latest_obs = obs_res.scalar_one_or_none()

    return FindingResponse(
        id=finding.id,
        tenant_id=finding.tenant_id,
        asset_id=finding.asset_id,
        hostname=asset.hostname,
        port=asset.port,
        scheme=asset.scheme,
        check_id=finding.check_id,
        title=finding.title,
        normalized_endpoint=finding.normalized_endpoint,
        dedup_fingerprint=finding.dedup_fingerprint,
        cve_id=finding.cve_id,
        cwe_id=finding.cwe_id,
        severity=finding.severity,
        severity_source=finding.severity_source,
        severity_original=finding.severity_original,
        confidence=finding.confidence,
        status=finding.status,
        human_review_status=finding.human_review_status,
        first_seen=finding.first_seen,
        last_seen=finding.last_seen,
        latest_evidence_sha256_hash=latest_obs.evidence_sha256_hash if latest_obs else None,
        kev_date_added=latest_obs.kev_date_added if latest_obs else None,
        epss_score=float(latest_obs.epss_score) if (latest_obs and latest_obs.epss_score is not None) else None,
        epss_percentile=float(latest_obs.epss_percentile) if (latest_obs and latest_obs.epss_percentile is not None) else None,
    )
