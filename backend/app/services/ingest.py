from __future__ import annotations

import datetime as dt
import hashlib
import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.db.models import Asset, CheckCatalog, Finding, FindingObservation, Scan, ToolRun
from app.schemas.worker import AssetIngest, WorkerIngestRequest, WorkerIngestResponse
from app.security.crypto import build_evidence_aad, encrypt_evidence
from app.security.scope import hostname_in_scope_snapshot, normalize_hostname


def compute_dedup_fingerprint(
    *,
    tenant_id: uuid.UUID,
    hostname: str,
    port: int,
    scheme: str,
    check_id: str,
    normalized_endpoint: str,
) -> str:
    canonical = f"{tenant_id}|{normalize_hostname(hostname)}|{port}|{scheme.lower()}|{check_id}|{normalized_endpoint}"
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _normalize_endpoint(endpoint: str) -> str:
    ep = (endpoint or "/").strip()
    if not ep:
        return "/"
    if not ep.startswith("/"):
        ep = "/" + ep
    return ep[:512]


async def _upsert_asset(
    session: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    item: AssetIngest,
    now: dt.datetime,
) -> Asset:
    hostname = normalize_hostname(item.hostname)
    scheme = item.scheme.strip().lower()
    stmt = (
        pg_insert(Asset)
        .values(
            id=uuid.uuid4(),
            tenant_id=tenant_id,
            hostname=hostname,
            port=item.port,
            scheme=scheme,
            last_resolved_ip=item.last_resolved_ip,
            is_cdn_waf=item.is_cdn_waf,
            cdn_provider=item.cdn_provider,
            tech_stack_json=item.tech_stack,
            metadata_json=item.metadata,
            first_seen=now,
            last_seen=now,
        )
        .on_conflict_do_update(
            index_elements=["tenant_id", "hostname", "port", "scheme"],
            set_={
                "last_resolved_ip": item.last_resolved_ip
                if item.last_resolved_ip is not None
                else Asset.last_resolved_ip,
                "is_cdn_waf": item.is_cdn_waf,
                "cdn_provider": item.cdn_provider
                if item.cdn_provider is not None
                else Asset.cdn_provider,
                "tech_stack_json": item.tech_stack if item.tech_stack else Asset.tech_stack_json,
                "metadata_json": item.metadata if item.metadata else Asset.metadata_json,
                "last_seen": now,
            },
        )
        .returning(Asset)
    )
    result = await session.execute(stmt)
    return result.scalar_one()


async def ingest_worker_batch(
    session: AsyncSession,
    *,
    scan: Scan,
    payload: WorkerIngestRequest,
) -> WorkerIngestResponse:
    settings = get_settings()
    now = dt.datetime.now(dt.timezone.utc)
    tenant_id = scan.tenant_id

    # 1. Persist ToolRun coverage record
    tr_in = payload.tool_run
    tool_run = ToolRun(
        id=uuid.uuid4(),
        tenant_id=tenant_id,
        scan_id=scan.id,
        tool_name=tr_in.tool_name,
        tool_version=tr_in.tool_version,
        exit_status=tr_in.exit_status,
        targets_attempted=tr_in.targets_attempted,
        targets_skipped_json=[s.model_dump(mode="json") for s in tr_in.targets_skipped],
        executed_check_ids_json=tr_in.executed_check_ids,
        duration_ms=tr_in.duration_ms,
        stderr_summary=tr_in.stderr_summary,
        started_at=tr_in.started_at or now,
        completed_at=tr_in.completed_at or now,
    )
    session.add(tool_run)
    await session.flush()

    rejected_out_of_scope = 0
    assets_upserted = 0
    asset_cache: dict[tuple[str, int, str], Asset] = {}

    # 2. Scope-checked canonical Asset upsert
    for asset_in in payload.assets:
        norm_host = normalize_hostname(asset_in.hostname)
        if not hostname_in_scope_snapshot(
            norm_host, scan.scope_snapshot_json, demo_mode=settings.DEMO_MODE
        ):
            rejected_out_of_scope += 1
            continue
        asset = await _upsert_asset(session, tenant_id=tenant_id, item=asset_in, now=now)
        asset_cache[(asset.hostname, asset.port, asset.scheme)] = asset
        assets_upserted += 1

    # Pre-fetch check_catalog entries referenced in this batch
    check_ids = {f.check_id for f in payload.findings}
    catalog_map: dict[str, CheckCatalog] = {}
    if check_ids:
        cat_result = await session.execute(
            select(CheckCatalog).where(CheckCatalog.check_id.in_(list(check_ids)))
        )
        for row in cat_result.scalars().all():
            catalog_map[row.check_id] = row

    findings_upserted = 0
    observations_created = 0

    # 3. Scope-checked Finding + encrypted/hashed FindingObservation upsert
    for f_in in payload.findings:
        norm_host = normalize_hostname(f_in.hostname)
        if not hostname_in_scope_snapshot(
            norm_host, scan.scope_snapshot_json, demo_mode=settings.DEMO_MODE
        ):
            rejected_out_of_scope += 1
            continue

        scheme = f_in.scheme.strip().lower()
        cache_key = (norm_host, f_in.port, scheme)
        asset = asset_cache.get(cache_key)
        if asset is None:
            asset = await _upsert_asset(
                session,
                tenant_id=tenant_id,
                item=AssetIngest(hostname=norm_host, port=f_in.port, scheme=scheme),
                now=now,
            )
            asset_cache[cache_key] = asset

        norm_ep = _normalize_endpoint(f_in.normalized_endpoint)
        fingerprint = compute_dedup_fingerprint(
            tenant_id=tenant_id,
            hostname=norm_host,
            port=f_in.port,
            scheme=scheme,
            check_id=f_in.check_id,
            normalized_endpoint=norm_ep,
        )

        catalog_entry = catalog_map.get(f_in.check_id)
        if catalog_entry is not None:
            severity = catalog_entry.default_severity
            severity_source = "check_catalog"
            cwe_id = f_in.cwe_id or catalog_entry.cwe_id
        else:
            severity = f_in.severity
            severity_source = "nuclei_template"
            cwe_id = f_in.cwe_id

        existing_result = await session.execute(
            select(Finding).where(
                Finding.tenant_id == tenant_id,
                Finding.dedup_fingerprint == fingerprint,
            )
        )
        finding = existing_result.scalar_one_or_none()
        if finding is None:
            finding = Finding(
                id=uuid.uuid4(),
                tenant_id=tenant_id,
                asset_id=asset.id,
                check_id=f_in.check_id,
                title=f_in.title,
                normalized_endpoint=norm_ep,
                dedup_fingerprint=fingerprint,
                cve_id=f_in.cve_id,
                cwe_id=cwe_id,
                severity=severity,
                severity_source=severity_source,
                severity_original=f_in.severity,
                confidence=f_in.confidence,
                status="open",
                human_review_status="pending",
                first_seen=now,
                last_seen=now,
            )
            session.add(finding)
            await session.flush()
        else:
            finding.last_seen = now
            finding.title = f_in.title
            if f_in.cve_id:
                finding.cve_id = f_in.cve_id
            if cwe_id:
                finding.cwe_id = cwe_id
            if finding.human_review_status == "pending" and finding.status == "fixed":
                finding.status = "open"
            await session.flush()
        findings_upserted += 1

        evidence_payload: dict[str, Any] = dict(f_in.evidence)
        evidence_payload.setdefault("check_id", f_in.check_id)
        evidence_payload.setdefault("hostname", norm_host)
        evidence_payload.setdefault("endpoint", norm_ep)

        aad = build_evidence_aad(
            tenant_id=tenant_id,
            scan_id=scan.id,
            finding_id=finding.id,
        )
        encrypted_blob, sha256_hex = encrypt_evidence(evidence_payload, aad=aad)

        obs_stmt = (
            pg_insert(FindingObservation)
            .values(
                id=uuid.uuid4(),
                tenant_id=tenant_id,
                finding_id=finding.id,
                scan_id=scan.id,
                tool_run_id=tool_run.id,
                template_version=f_in.template_version,
                encrypted_evidence_blob=encrypted_blob,
                evidence_sha256_hash=sha256_hex,
                observed_at=now,
            )
            .on_conflict_do_update(
                index_elements=["scan_id", "tool_run_id", "finding_id"],
                set_={
                    "encrypted_evidence_blob": encrypted_blob,
                    "evidence_sha256_hash": sha256_hex,
                    "observed_at": now,
                },
            )
        )
        await session.execute(obs_stmt)
        observations_created += 1

    await session.flush()
    return WorkerIngestResponse(
        tool_run_id=tool_run.id,
        assets_upserted=assets_upserted,
        findings_upserted=findings_upserted,
        observations_created=observations_created,
        rejected_out_of_scope=rejected_out_of_scope,
    )
