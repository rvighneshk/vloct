from __future__ import annotations

import datetime as dt
import uuid
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.db.models import Asset, Finding, FindingObservation, JobQueue, Scan, ScopeAuthorization, ToolRun
from app.db.session import get_db_session, set_tenant_context
from app.schemas.scans import (
    FindingResponse,
    ScanCreateRequest,
    ScanDetailResponse,
    ScanJsonSummaryResponse,
    ScanResponse,
    ToolRunResponse,
)
from app.security.auth import CurrentUser, get_current_user, require_admin
from app.security.scope import DEMO_TARGET_HOST, hostname_matches_scope, normalize_hostname

router = APIRouter(prefix="/api/v1/scans", tags=["scans"])


def _to_scan_response(scan: Scan) -> ScanResponse:
    return ScanResponse(
        id=scan.id,
        tenant_id=scan.tenant_id,
        vantage_point=scan.vantage_point,
        scope_snapshot_json=scan.scope_snapshot_json,
        enrichment_as_of=scan.enrichment_as_of,
        status=scan.status,
        triage_status=scan.triage_status,
        created_by_user_id=scan.created_by_user_id,
        started_at=scan.started_at,
        completed_at=scan.completed_at,
        error_summary=scan.error_summary,
        created_at=scan.created_at,
    )


def _to_tool_run_response(tr: ToolRun) -> ToolRunResponse:
    return ToolRunResponse(
        id=tr.id,
        tool_name=tr.tool_name,
        tool_version=tr.tool_version,
        exit_status=tr.exit_status,
        targets_attempted=tr.targets_attempted,
        targets_skipped_json=tr.targets_skipped_json,
        executed_check_ids_json=tr.executed_check_ids_json,
        duration_ms=tr.duration_ms,
        stderr_summary=tr.stderr_summary,
        started_at=tr.started_at,
        completed_at=tr.completed_at,
    )


@router.post("", response_model=ScanResponse, status_code=status.HTTP_201_CREATED)
async def create_scan(
    payload: ScanCreateRequest,
    user: CurrentUser = Depends(require_admin),
    session: AsyncSession = Depends(get_db_session),
) -> ScanResponse:
    settings = get_settings()
    now = dt.datetime.now(dt.timezone.utc)

    normalized_targets = []
    for raw in payload.targets:
        t = normalize_hostname(raw)
        if not t:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Empty target provided")
        if settings.DEMO_MODE and t != DEMO_TARGET_HOST:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"DEMO_MODE=true strictly allows only '{DEMO_TARGET_HOST}'; target '{t}' rejected",
            )
        if not settings.DEMO_MODE and t == DEMO_TARGET_HOST:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="demo-target cannot be scanned when DEMO_MODE=false",
            )
        if t not in normalized_targets:
            normalized_targets.append(t)

    async with session.begin():
        await set_tenant_context(session, user.tenant_id)
        scope_result = await session.execute(
            select(ScopeAuthorization).where(
                ScopeAuthorization.verification_status == "verified",
                ScopeAuthorization.revoked_at.is_(None),
                ScopeAuthorization.ttl_expires_at > now,
            )
        )
        active_scopes = list(scope_result.scalars().all())

        for target in normalized_targets:
            authorized = any(
                hostname_matches_scope(target, sc.asset_or_domain, sc.include_subdomains)
                for sc in active_scopes
            )
            if not authorized:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=f"Target '{target}' has no active verified scope authorization",
                )

        authorized_scope_dicts = [
            {
                "scope_id": str(sc.id),
                "asset_or_domain": sc.asset_or_domain,
                "include_subdomains": sc.include_subdomains,
                "proof_method": sc.proof_method,
                "ttl_expires_at": sc.ttl_expires_at.isoformat(),
            }
            for sc in active_scopes
        ]
        vantage_point = "demo" if settings.DEMO_MODE else settings.VANTAGE_POINT
        scope_snapshot = {
            "demo_mode": settings.DEMO_MODE,
            "vantage_point": vantage_point,
            "captured_at": now.isoformat(),
            "requested_targets": normalized_targets,
            "authorized_scopes": authorized_scope_dicts,
        }

        scan = Scan(
            id=uuid.uuid4(),
            tenant_id=user.tenant_id,
            vantage_point=vantage_point,
            scope_snapshot_json=scope_snapshot,
            status="queued",
            triage_status="not_requested",
            created_by_user_id=user.user_id,
            created_at=now,
        )
        session.add(scan)
        await session.flush()

        job = JobQueue(
            id=uuid.uuid4(),
            tenant_id=user.tenant_id,
            scan_id=scan.id,
            scope_id=None,
            job_type="scan",
            priority=0,
            payload_json={
                "scan_id": str(scan.id),
                "targets": normalized_targets,
                "vantage_point": vantage_point,
                "authorized_domains": [
                    {
                        "domain": sc.asset_or_domain,
                        "include_subdomains": sc.include_subdomains,
                    }
                    for sc in active_scopes
                ],
            },
            status="queued",
        )
        session.add(job)
        await session.flush()

    return _to_scan_response(scan)


@router.get("", response_model=list[ScanResponse])
async def list_scans(
    user: CurrentUser = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> list[ScanResponse]:
    async with session.begin():
        await set_tenant_context(session, user.tenant_id)
        result = await session.execute(select(Scan).order_by(Scan.created_at.desc()))
        scans = list(result.scalars().all())
    return [_to_scan_response(s) for s in scans]


@router.get("/{scan_id}", response_model=ScanDetailResponse)
async def get_scan(
    scan_id: uuid.UUID,
    user: CurrentUser = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> ScanDetailResponse:
    async with session.begin():
        await set_tenant_context(session, user.tenant_id)
        scan_res = await session.execute(select(Scan).where(Scan.id == scan_id))
        scan = scan_res.scalar_one_or_none()
        if scan is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")

        tr_res = await session.execute(
            select(ToolRun).where(ToolRun.scan_id == scan_id).order_by(ToolRun.started_at.asc())
        )
        tool_runs = list(tr_res.scalars().all())

        finding_count_res = await session.execute(
            select(func.count(func.distinct(FindingObservation.finding_id))).where(
                FindingObservation.scan_id == scan_id
            )
        )
        finding_count = int(finding_count_res.scalar_one() or 0)

        asset_count_res = await session.execute(select(func.count(Asset.id)))
        asset_count = int(asset_count_res.scalar_one() or 0)

    base = _to_scan_response(scan)
    return ScanDetailResponse(
        **base.model_dump(),
        tool_runs=[_to_tool_run_response(tr) for tr in tool_runs],
        asset_count=asset_count,
        finding_count=finding_count,
    )


@router.get("/{scan_id}/summary", response_model=ScanJsonSummaryResponse)
async def get_scan_summary(
    scan_id: uuid.UUID,
    user: CurrentUser = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> ScanJsonSummaryResponse:
    async with session.begin():
        await set_tenant_context(session, user.tenant_id)
        scan_res = await session.execute(select(Scan).where(Scan.id == scan_id))
        scan = scan_res.scalar_one_or_none()
        if scan is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")

        tr_res = await session.execute(
            select(ToolRun).where(ToolRun.scan_id == scan_id).order_by(ToolRun.started_at.asc())
        )
        tool_runs = list(tr_res.scalars().all())

        obs_res = await session.execute(
            select(FindingObservation, Finding, Asset)
            .join(Finding, FindingObservation.finding_id == Finding.id)
            .join(Asset, Finding.asset_id == Asset.id)
            .where(FindingObservation.scan_id == scan_id)
            .order_by(Finding.severity.asc(), Finding.title.asc())
        )
        rows = obs_res.all()

        assets_res = await session.execute(select(Asset).order_by(Asset.hostname.asc(), Asset.port.asc()))
        all_assets = list(assets_res.scalars().all())

    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    seen_finding_ids: set[uuid.UUID] = set()
    findings_out: list[FindingResponse] = []

    for obs, finding, asset in rows:
        if finding.id in seen_finding_ids:
            continue
        seen_finding_ids.add(finding.id)
        if finding.severity in severity_counts:
            severity_counts[finding.severity] += 1
        findings_out.append(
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
                latest_evidence_sha256_hash=obs.evidence_sha256_hash,
                kev_date_added=obs.kev_date_added,
                epss_score=float(obs.epss_score) if obs.epss_score is not None else None,
                epss_percentile=float(obs.epss_percentile) if obs.epss_percentile is not None else None,
            )
        )

    coverage_skipped: list[dict[str, Any]] = []
    for tr in tool_runs:
        for skipped in tr.targets_skipped_json or []:
            entry = dict(skipped) if isinstance(skipped, dict) else {"target": str(skipped)}
            entry["tool_name"] = tr.tool_name
            coverage_skipped.append(entry)

    assets_out = [
        {
            "id": str(a.id),
            "hostname": a.hostname,
            "port": a.port,
            "scheme": a.scheme,
            "last_resolved_ip": a.last_resolved_ip,
            "is_cdn_waf": a.is_cdn_waf,
            "tech_stack": a.tech_stack_json,
        }
        for a in all_assets
    ]

    return ScanJsonSummaryResponse(
        scan_id=scan.id,
        tenant_id=scan.tenant_id,
        status=scan.status,
        vantage_point=scan.vantage_point,
        enrichment_as_of=scan.enrichment_as_of,
        started_at=scan.started_at,
        completed_at=scan.completed_at,
        scope_snapshot=scan.scope_snapshot_json,
        severity_counts=severity_counts,
        total_assets=len(assets_out),
        total_findings=len(findings_out),
        tool_runs=[_to_tool_run_response(tr) for tr in tool_runs],
        coverage_skipped=coverage_skipped,
        assets=assets_out,
        findings=findings_out,
    )
