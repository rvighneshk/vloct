"""Internal triage-worker endpoints (TRIAGE_API_TOKEN + role='triage' X-Lease-Token ONLY).

Strictly isolated from scanner-worker:
- SCANNER_API_TOKEN is rejected with 403.
- Scanner X-Lease-Token (role='scanner') is rejected with 403.
- All untrusted scanner evidence is decrypted, redacted (secrets + Malaysian PII),
  bidi/ANSI stripped, XML-escaped, and wrapped in a per-job nonce-fenced
  <untrusted_scanner_evidence nonce="..."> tag BEFORE leaving this API endpoint.
- Every LLM proposal is validated by triage_validator before persisting or falling back.
"""

from __future__ import annotations

import datetime as dt
import secrets
import uuid
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Response, status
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
from app.db.session import get_db_session, set_tenant_context, set_worker_scheduler_context
from app.schemas.triage import (
    RedactedFindingForTriage,
    TriageAuditDecisionOut,
    TriageClaimRequest,
    TriageClaimResponse,
    TriageFailRequest,
    TriageHeartbeatRequest,
    TriageSubmitRequest,
    TriageSubmitResponse,
)
from app.security.crypto import build_evidence_aad, decrypt_evidence
from app.security.redaction import (
    format_untrusted_evidence_xml,
    redact_text,
)
from app.security.worker_hmac import (
    VerifiedLease,
    issue_lease_token,
    require_triage_lease,
    require_triage_token,
)
from app.services.queue import (
    claim_next_job,
    complete_job,
    fail_job,
    heartbeat_job,
    verify_active_lease,
)
from app.services.reporting import _fallback_interpretation
from app.services.triage_validator import (
    AllowedFindingContext,
    ProposedTriageItem,
    build_stored_llm_explanation,
    extract_cve_tokens,
    validate_proposed_triage_item,
)

router = APIRouter(prefix="/internal/v1/triage", tags=["internal-triage"])


def _normalize_model_name(provider_mode: str, model_name: str) -> str:
    prefix = f"{provider_mode.strip().lower()}:"
    cleaned = model_name.strip()
    if cleaned.lower().startswith(prefix):
        cleaned = cleaned.split(":", 1)[1].strip()
    return cleaned or model_name.strip() or "unknown"


async def _load_already_accepted_finding_ids(
    session: AsyncSession,
    *,
    scan_id: uuid.UUID,
) -> set[uuid.UUID]:
    res = await session.execute(
        select(TriageAuditLog.finding_id).where(
            TriageAuditLog.scan_id == scan_id,
            TriageAuditLog.validation_outcome == "accepted",
            TriageAuditLog.finding_id.is_not(None),
        )
    )
    return {fid for fid in res.scalars().all() if fid is not None}


async def _load_scan_finding_rows(
    session: AsyncSession,
    *,
    scan_id: uuid.UUID,
) -> list[tuple[FindingObservation, Finding, Asset]]:
    res = await session.execute(
        select(FindingObservation, Finding, Asset)
        .join(Finding, FindingObservation.finding_id == Finding.id)
        .join(Asset, Finding.asset_id == Asset.id)
        .where(FindingObservation.scan_id == scan_id)
        .order_by(FindingObservation.observed_at.desc())
    )
    rows = res.all()
    deduped: list[tuple[FindingObservation, Finding, Asset]] = []
    seen: set[uuid.UUID] = set()
    for obs, finding, asset in rows:
        if finding.id in seen:
            continue
        seen.add(finding.id)
        deduped.append((obs, finding, asset))
    return deduped


@router.post("/jobs/claim", response_model=TriageClaimResponse)
async def claim_triage_job(
    payload: TriageClaimRequest,
    _triage_token: str = Depends(require_triage_token),
    session: AsyncSession = Depends(get_db_session),
) -> TriageClaimResponse | Response:
    async with session.begin():
        await set_worker_scheduler_context(session, True)
        job = await claim_next_job(
            session,
            worker_id=payload.worker_id,
            job_types=["triage"],
            visibility_timeout_seconds=payload.visibility_timeout_seconds,
        )
        if job is None:
            return Response(status_code=status.HTTP_204_NO_CONTENT)

        if job.tenant_id is None or job.scan_id is None:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Malformed triage job missing tenant_id or scan_id",
            )

        await set_tenant_context(session, job.tenant_id)
        scan_res = await session.execute(select(Scan).where(Scan.id == job.scan_id))
        scan = scan_res.scalar_one_or_none()
        if scan is None:
            await fail_job(session, job=job, error_summary="Scan not found", retryable=False)
            return Response(status_code=status.HTTP_204_NO_CONTENT)

        scan.triage_status = "running"

        prompt_nonce = secrets.token_hex(12)
        force = bool((job.payload_json or {}).get("force", False))
        already_accepted_ids = (
            set()
            if force
            else await _load_already_accepted_finding_ids(session, scan_id=scan.id)
        )

        cat_res = await session.execute(select(CheckCatalog))
        catalog_map = {c.check_id: c for c in cat_res.scalars().all()}

        obs_rows = await _load_scan_finding_rows(session, scan_id=scan.id)
        findings_out: list[RedactedFindingForTriage] = []
        redaction_counts_by_finding: dict[str, dict[str, int]] = {}

        for obs, finding, asset in obs_rows:
            if not force and finding.id in already_accepted_ids:
                continue
            aad = build_evidence_aad(
                tenant_id=scan.tenant_id,
                scan_id=scan.id,
                finding_id=finding.id,
            )
            try:
                raw_evidence: Any = decrypt_evidence(obs.encrypted_evidence_blob, aad=aad)
            except Exception:
                raw_evidence = {"note": "Evidence unavailable"}

            xml_block, _, counts = format_untrusted_evidence_xml(
                raw_evidence,
                nonce=prompt_nonce,
            )
            safe_title, title_counts = redact_text(finding.title)
            merged_counts = dict(counts)
            for k, v in title_counts.items():
                merged_counts[k] = merged_counts.get(k, 0) + v

            redaction_counts_by_finding[str(finding.id)] = merged_counts
            cat = catalog_map.get(finding.check_id)
            target_label = (
                f"{asset.scheme}://{asset.hostname}:{asset.port}"
                if asset.port
                else f"{asset.scheme}://{asset.hostname}"
            )
            findings_out.append(
                RedactedFindingForTriage(
                    finding_id=finding.id,
                    check_id=finding.check_id,
                    title=safe_title,
                    target=target_label,
                    normalized_endpoint=finding.normalized_endpoint,
                    severity=finding.severity,
                    confidence=finding.confidence,
                    cve_id=finding.cve_id,
                    cwe_id=finding.cwe_id,
                    kev_date_added=obs.kev_date_added,
                    epss_score=float(obs.epss_score) if obs.epss_score is not None else None,
                    is_shadow_ai=bool(cat.is_shadow_ai_detector) if cat else False,
                    ai_service_type=cat.ai_service_type if cat else None,
                    untrusted_evidence_xml=xml_block,
                    redaction_counts=merged_counts,
                )
            )

        # Persist prompt_nonce & redaction counts on job payload for submit-time validation/audit
        updated_payload = dict(job.payload_json or {})
        updated_payload["prompt_nonce"] = prompt_nonce
        updated_payload["redaction_counts_by_finding"] = redaction_counts_by_finding
        job.payload_json = updated_payload
        await session.flush()

        assert job.lease_id is not None
        assert job.visibility_timeout_at is not None

        lease_token = issue_lease_token(
            job_id=job.id,
            lease_id=job.lease_id,
            tenant_id=job.tenant_id,
            role="triage",
            job_type="triage",
            scan_id=job.scan_id,
            scope_id=None,
            ttl_seconds=max(payload.visibility_timeout_seconds * 2, 600),
        )

        return TriageClaimResponse(
            job_id=job.id,
            scan_id=job.scan_id,
            lease_id=job.lease_id,
            lease_token=lease_token,
            prompt_nonce=prompt_nonce,
            findings=findings_out,
            visibility_timeout_at=job.visibility_timeout_at,
        )


@router.post("/jobs/{job_id}/heartbeat")
async def triage_heartbeat(
    job_id: uuid.UUID,
    payload: TriageHeartbeatRequest,
    lease: VerifiedLease = Depends(require_triage_lease),
    session: AsyncSession = Depends(get_db_session),
) -> dict[str, Any]:
    if lease.job_id != job_id or lease.job_type != "triage" or lease.tenant_id is None:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid triage lease")

    async with session.begin():
        await set_tenant_context(session, lease.tenant_id)
        job = await verify_active_lease(session, job_id=job_id, lease_id=lease.lease_id)
        if job is None:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Lease is no longer active")
        new_timeout = await heartbeat_job(session, job=job, extend_seconds=payload.extend_seconds)

    return {"status": "ok", "visibility_timeout_at": new_timeout.isoformat()}


@router.post("/jobs/{job_id}/submit", response_model=TriageSubmitResponse)
async def submit_triage_results(
    job_id: uuid.UUID,
    payload: TriageSubmitRequest,
    lease: VerifiedLease = Depends(require_triage_lease),
    session: AsyncSession = Depends(get_db_session),
) -> TriageSubmitResponse:
    if (
        lease.job_id != job_id
        or lease.job_type != "triage"
        or lease.tenant_id is None
        or lease.scan_id is None
    ):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid triage lease")

    now = dt.datetime.now(dt.timezone.utc)
    decisions_out: list[TriageAuditDecisionOut] = []
    accepted_count = 0
    fallback_count = 0
    rejected_count = 0

    async with session.begin():
        await set_tenant_context(session, lease.tenant_id)
        job = await verify_active_lease(session, job_id=job_id, lease_id=lease.lease_id)
        if job is None:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Lease is no longer active")

        scan_res = await session.execute(select(Scan).where(Scan.id == lease.scan_id))
        scan = scan_res.scalar_one_or_none()
        if scan is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")

        prompt_nonce = str((job.payload_json or {}).get("prompt_nonce") or "")
        force = bool((job.payload_json or {}).get("force", False))
        already_accepted_ids = (
            set()
            if force
            else await _load_already_accepted_finding_ids(session, scan_id=scan.id)
        )
        clean_model_name = _normalize_model_name(payload.provider_mode, payload.model_name)
        redaction_counts_by_finding: dict[str, dict[str, int]] = dict(
            (job.payload_json or {}).get("redaction_counts_by_finding") or {}
        )

        cat_res = await session.execute(select(CheckCatalog))
        catalog_map = {c.check_id: c for c in cat_res.scalars().all()}
        generic_kev_cat = catalog_map.get("generic-kev-cve")

        obs_rows = await _load_scan_finding_rows(session, scan_id=scan.id)
        allowed_by_id: dict[uuid.UUID, AllowedFindingContext] = {}
        finding_model_by_id: dict[uuid.UUID, Finding] = {}

        for obs, finding, asset in obs_rows:
            finding_model_by_id[finding.id] = finding
            allowed_cves: set[str] = set()
            if finding.cve_id:
                allowed_cves.add(finding.cve_id.upper())
            # Also collect any CVE tokens legitimately observed in this finding's title/evidence
            allowed_cves |= extract_cve_tokens(finding.title)
            aad = build_evidence_aad(
                tenant_id=scan.tenant_id,
                scan_id=scan.id,
                finding_id=finding.id,
            )
            try:
                decrypted = decrypt_evidence(obs.encrypted_evidence_blob, aad=aad)
                allowed_cves |= extract_cve_tokens(str(decrypted))
            except Exception:
                pass

            cat = catalog_map.get(finding.check_id)
            if cat is None and obs.kev_date_added is not None:
                cat = generic_kev_cat
            if cat is not None:
                det_source = "check_catalog"
                det_exp = cat.deterministic_explanation
                det_rem = cat.deterministic_remediation
                det_gov = cat.governance_implication
            else:
                det_source = "deterministic_fallback"
                det_exp, det_rem, det_gov = _fallback_interpretation(finding, asset)

            allowed_by_id[finding.id] = AllowedFindingContext(
                finding_id=finding.id,
                check_id=finding.check_id,
                title=finding.title,
                allowed_cves=frozenset(allowed_cves),
                deterministic_source=det_source,  # type: ignore[arg-type]
                deterministic_explanation=det_exp,
                deterministic_remediation=det_rem,
                deterministic_governance=det_gov,
            )

        processed_finding_ids: set[uuid.UUID] = set(already_accepted_ids)

        for raw_proposal in payload.proposals:
            decision = validate_proposed_triage_item(
                ProposedTriageItem(
                    finding_id_raw=raw_proposal.finding_id,
                    explanation=raw_proposal.explanation,
                    remediation=raw_proposal.remediation,
                    governance_note=raw_proposal.governance_note,
                ),
                allowed_by_id=allowed_by_id,
                prompt_nonce=prompt_nonce,
            )

            # Idempotency guard: never append duplicate audit rows for already-accepted (scan_id, finding_id)
            if (
                not force
                and decision.finding_id is not None
                and decision.finding_id in already_accepted_ids
            ):
                continue

            f_redaction = (
                redaction_counts_by_finding.get(str(decision.finding_id), {})
                if decision.finding_id is not None
                else {}
            )

            stored_explanation: dict[str, Any] | None = None
            if decision.accepted and decision.finding_id is not None:
                stored_explanation = build_stored_llm_explanation(
                    decision,
                    scan_id=scan.id,
                    provider_mode=payload.provider_mode,
                    model_name=clean_model_name,
                    prompt_nonce=prompt_nonce,
                    redaction_counts=f_redaction,
                    validated_at=now,
                )

            session.add(
                TriageAuditLog(
                    id=uuid.uuid4(),
                    tenant_id=lease.tenant_id,
                    scan_id=scan.id,
                    finding_id=decision.finding_id,
                    claimed_finding_id_raw=decision.claimed_finding_id_raw,
                    provider_mode=payload.provider_mode,
                    model_name=clean_model_name,
                    prompt_nonce=prompt_nonce or "none",
                    redaction_counts_json=f_redaction,
                    validation_outcome=decision.validation_outcome,
                    rejection_reasons_json=decision.rejection_reasons,
                    explanation_json=stored_explanation,
                    created_at=now,
                )
            )

            if decision.accepted and decision.finding_id is not None:
                processed_finding_ids.add(decision.finding_id)
                finding_obj = finding_model_by_id[decision.finding_id]
                finding_obj.llm_explanation_json = stored_explanation
                accepted_count += 1
            elif decision.finding_id is not None:
                processed_finding_ids.add(decision.finding_id)
                # Explicit deterministic fallback: clear any prior scan LLM slot for safety
                finding_obj = finding_model_by_id[decision.finding_id]
                if (
                    isinstance(finding_obj.llm_explanation_json, dict)
                    and finding_obj.llm_explanation_json.get("scan_id") == str(scan.id)
                ):
                    finding_obj.llm_explanation_json = None
                fallback_count += 1
                rejected_count += 1
            else:
                rejected_count += 1

            decisions_out.append(
                TriageAuditDecisionOut(
                    finding_id=decision.finding_id,
                    claimed_finding_id_raw=decision.claimed_finding_id_raw,
                    validation_outcome=decision.validation_outcome,
                    accepted=decision.accepted,
                    source=decision.source,
                    rejection_reasons=decision.rejection_reasons,
                )
            )

        # Any finding in the scan omitted by the LLM stays deterministic and is audited
        for fid in allowed_by_id:
            if fid not in processed_finding_ids:
                fallback_count += 1
                session.add(
                    TriageAuditLog(
                        id=uuid.uuid4(),
                        tenant_id=lease.tenant_id,
                        scan_id=scan.id,
                        finding_id=fid,
                        claimed_finding_id_raw=str(fid),
                        provider_mode=payload.provider_mode,
                        model_name=clean_model_name,
                        prompt_nonce=prompt_nonce or "none",
                        redaction_counts_json=redaction_counts_by_finding.get(str(fid), {}),
                        validation_outcome="fallback_deterministic",
                        rejection_reasons_json=["Finding omitted by LLM provider; retained deterministic explanation"],
                        explanation_json=None,
                        created_at=now,
                    )
                )

        scan.triage_status = (
            "completed"
            if (accepted_count > 0 or len(already_accepted_ids) > 0)
            else "fallback_deterministic"
        )
        await complete_job(session, job=job)
        await session.flush()

    return TriageSubmitResponse(
        job_id=job_id,
        scan_id=lease.scan_id,
        triage_status=scan.triage_status,
        accepted_count=accepted_count,
        fallback_count=fallback_count,
        rejected_count=rejected_count,
        decisions=decisions_out,
    )


@router.post("/jobs/{job_id}/fail")
async def fail_triage_job(
    job_id: uuid.UUID,
    payload: TriageFailRequest,
    lease: VerifiedLease = Depends(require_triage_lease),
    session: AsyncSession = Depends(get_db_session),
) -> dict[str, Any]:
    if (
        lease.job_id != job_id
        or lease.job_type != "triage"
        or lease.tenant_id is None
        or lease.scan_id is None
    ):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid triage lease")

    now = dt.datetime.now(dt.timezone.utc)
    async with session.begin():
        await set_tenant_context(session, lease.tenant_id)
        job = await verify_active_lease(session, job_id=job_id, lease_id=lease.lease_id)
        if job is None:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Lease is no longer active")

        prompt_nonce = str((job.payload_json or {}).get("prompt_nonce") or "none")
        new_status = await fail_job(
            session,
            job=job,
            error_summary=payload.error_summary,
            retryable=payload.retryable,
        )

        session.add(
            TriageAuditLog(
                id=uuid.uuid4(),
                tenant_id=lease.tenant_id,
                scan_id=lease.scan_id,
                finding_id=None,
                claimed_finding_id_raw=None,
                provider_mode=payload.provider_mode,
                model_name=payload.model_name,
                prompt_nonce=prompt_nonce,
                redaction_counts_json={},
                validation_outcome="provider_error",
                rejection_reasons_json=[payload.error_summary[:512]],
                created_at=now,
            )
        )

        if new_status in ("failed", "dead_letter"):
            scan_res = await session.execute(select(Scan).where(Scan.id == lease.scan_id))
            scan = scan_res.scalar_one_or_none()
            if scan is not None:
                scan.triage_status = "fallback_deterministic"
        await session.flush()

    return {
        "status": new_status,
        "job_id": str(job_id),
        "triage_status": "fallback_deterministic" if new_status in ("failed", "dead_letter") else "queued",
    }
