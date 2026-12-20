from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import HTMLResponse
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import CheckCatalog
from app.db.session import get_db_session, set_tenant_context
from app.schemas.reports import CheckCatalogResponse, DeterministicScanReport
from app.security.auth import CurrentUser, get_current_user
from app.services.reporting import build_deterministic_scan_report, render_report_html

router = APIRouter(tags=["reports"])

REPORT_HTML_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'none';",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
}


@router.get("/api/v1/scans/{scan_id}/report.json", response_model=DeterministicScanReport)
async def get_scan_report_json(
    scan_id: uuid.UUID,
    user: CurrentUser = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> DeterministicScanReport:
    async with session.begin():
        await set_tenant_context(session, user.tenant_id)
        report = await build_deterministic_scan_report(session, scan_id=scan_id)
        if report is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")
    return report


@router.get("/api/v1/scans/{scan_id}/report.html", response_class=HTMLResponse)
async def get_scan_report_html(
    scan_id: uuid.UUID,
    user: CurrentUser = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> HTMLResponse:
    async with session.begin():
        await set_tenant_context(session, user.tenant_id)
        report = await build_deterministic_scan_report(session, scan_id=scan_id)
        if report is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")
    html = render_report_html(report)
    return HTMLResponse(content=html, status_code=status.HTTP_200_OK, headers=REPORT_HTML_HEADERS)


@router.get("/api/v1/catalog", response_model=list[CheckCatalogResponse])
async def list_check_catalog(
    _user: CurrentUser = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> list[CheckCatalogResponse]:
    async with session.begin():
        res = await session.execute(select(CheckCatalog).order_by(CheckCatalog.check_id.asc()))
        rows = list(res.scalars().all())
    return [
        CheckCatalogResponse(
            check_id=r.check_id,
            title=r.title,
            default_severity=r.default_severity,
            cwe_id=r.cwe_id,
            category=r.category,
            is_shadow_ai_detector=r.is_shadow_ai_detector,
            ai_service_type=r.ai_service_type,
            deterministic_explanation=r.deterministic_explanation,
            deterministic_remediation=r.deterministic_remediation,
            governance_implication=r.governance_implication,
            regulatory_mappings_json=r.regulatory_mappings_json,
            catalog_version=r.catalog_version,
            updated_at=r.updated_at,
        )
        for r in rows
    ]
