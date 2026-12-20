from __future__ import annotations

import uuid
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import (
    Asset,
    CheckCatalog,
    Finding,
    FindingObservation,
    Scan,
    TriageAuditLog,
)
from app.db.session import get_db_session, set_tenant_context
from app.schemas.scans import (
    FindingDetailResponse,
    FindingResponse,
    FindingReviewUpdateRequest,
    ObservationSummary,
)
from app.security.auth import CurrentUser, get_current_user
from app.security.crypto import build_evidence_aad, decrypt_evidence
from app.security.redaction import redact_evidence_object

router = APIRouter(prefix="/api/v1/findings", tags=["findings"])


def _normalize_model_name(provider_mode: str | None, model_name: str | None) -> str:
    provider = (provider_mode or "").strip().lower()
    raw = (model_name or "").strip()
    if provider and raw.lower().startswith(f"{provider}:"):
        raw = raw.split(":", 1)[1].strip()
    return raw or "unknown"


def _normalize_llm_explanation(raw: dict[str, Any] | None) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    normalized = dict(raw)
    provider = str(normalized.get("provider_mode") or "mock")
    normalized["model_name"] = _normalize_model_name(
        provider, str(normalized.get("model_name") or "")
    )
    return normalized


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
            obs_stmt = select(FindingObservation).where(
                FindingObservation.finding_id == finding.id
            )
            if scan_id is not None:
                obs_stmt = obs_stmt.where(FindingObservation.scan_id == scan_id)
            obs_res = await session.execute(
                obs_stmt.order_by(FindingObservation.observed_at.desc()).limit(1)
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
                    epss_score=float(latest_obs.epss_score)
                    if (latest_obs and latest_obs.epss_score is not None)
                    else None,
                    epss_percentile=float(latest_obs.epss_percentile)
                    if (latest_obs and latest_obs.epss_percentile is not None)
                    else None,
                )
            )
    return out


@router.get("/{finding_id}", response_model=FindingDetailResponse)
async def get_finding(
    finding_id: uuid.UUID,
    scan_id: uuid.UUID | None = Query(default=None),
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

        # Resolve target observation & scan context strictly
        selected_obs: FindingObservation | None = None
        if scan_id is not None:
            selected_obs = next((o for o in observations if o.scan_id == scan_id), None)
        if selected_obs is None and observations:
            selected_obs = observations[0]

        effective_scan_id = scan_id or (selected_obs.scan_id if selected_obs else None)
        scan_triage_status: str | None = None
        scoped_llm_explanation: dict[str, Any] | None = None

        if effective_scan_id is not None:
            scan_res = await session.execute(select(Scan).where(Scan.id == effective_scan_id))
            scan = scan_res.scalar_one_or_none()
            if scan_id is not None and scan is None:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")
            if scan is not None:
                scan_triage_status = scan.triage_status
                # Strictly scope LLM explanation to (scan_id, finding_id) ONLY when scan completed triage
                if scan.triage_status == "completed":
                    audit_res = await session.execute(
                        select(TriageAuditLog)
                        .where(
                            TriageAuditLog.scan_id == scan.id,
                            TriageAuditLog.finding_id == finding.id,
                            TriageAuditLog.validation_outcome == "accepted",
                        )
                        .order_by(TriageAuditLog.created_at.desc())
                        .limit(1)
                    )
                    accepted_audit = audit_res.scalar_one_or_none()
                    if accepted_audit is not None and isinstance(
                        accepted_audit.explanation_json, dict
                    ):
                        scoped_llm_explanation = _normalize_llm_explanation(
                            accepted_audit.explanation_json
                        )
                    elif (
                        isinstance(finding.llm_explanation_json, dict)
                        and finding.llm_explanation_json.get("source") == "llm_validated"
                        and finding.llm_explanation_json.get("scan_id") == str(scan.id)
                    ):
                        scoped_llm_explanation = _normalize_llm_explanation(
                            finding.llm_explanation_json
                        )

        # Decrypt and redact evidence snippet for the selected scan observation
        redacted_evidence_snippet: dict[str, Any] | None = None
        if selected_obs is not None:
            aad = build_evidence_aad(
                tenant_id=finding.tenant_id,
                scan_id=selected_obs.scan_id,
                finding_id=finding.id,
            )
            try:
                decrypted = decrypt_evidence(selected_obs.encrypted_evidence_blob, aad=aad)
                redacted_obj, _ = redact_evidence_object(decrypted, max_str_len=280, max_items=16)
                redacted_evidence_snippet = (
                    redacted_obj if isinstance(redacted_obj, dict) else {"value": redacted_obj}
                )
            except Exception:
                redacted_evidence_snippet = {"note": "Evidence snippet unavailable"}

        # Load CheckCatalog deterministic interpretation & regulatory control tags
        cat_res = await session.execute(
            select(CheckCatalog).where(CheckCatalog.check_id == finding.check_id)
        )
        cat_entry = cat_res.scalar_one_or_none()
        if cat_entry is None and selected_obs is not None and selected_obs.kev_date_added is not None:
            kev_cat_res = await session.execute(
                select(CheckCatalog).where(CheckCatalog.check_id == "generic-kev-cve")
            )
            cat_entry = kev_cat_res.scalar_one_or_none()

        regulatory_mappings = list(cat_entry.regulatory_mappings_json or []) if cat_entry else []
        det_explanation = cat_entry.deterministic_explanation if cat_entry else None
        det_remediation = cat_entry.deterministic_remediation if cat_entry else None
        gov_implication = cat_entry.governance_implication if cat_entry else None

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
        latest_evidence_sha256_hash=selected_obs.evidence_sha256_hash if selected_obs else None,
        kev_date_added=selected_obs.kev_date_added if selected_obs else None,
        epss_score=float(selected_obs.epss_score)
        if (selected_obs and selected_obs.epss_score is not None)
        else None,
        epss_percentile=float(selected_obs.epss_percentile)
        if (selected_obs and selected_obs.epss_percentile is not None)
        else None,
        scan_id=effective_scan_id,
        scan_triage_status=scan_triage_status,
        llm_explanation_json=scoped_llm_explanation,
        redacted_evidence_snippet=redacted_evidence_snippet,
        regulatory_mappings=regulatory_mappings,
        deterministic_explanation=det_explanation,
        deterministic_remediation=det_remediation,
        governance_implication=gov_implication,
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
        epss_score=float(latest_obs.epss_score)
        if (latest_obs and latest_obs.epss_score is not None)
        else None,
        epss_percentile=float(latest_obs.epss_percentile)
        if (latest_obs and latest_obs.epss_percentile is not None)
        else None,
    )
