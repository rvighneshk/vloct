from __future__ import annotations

import datetime as dt
import hashlib
import re
import uuid
from typing import Any
from urllib.parse import urlparse

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.db.models import (
    Asset,
    CheckCatalog,
    EpssScore,
    Finding,
    FindingObservation,
    KevCatalog,
    Scan,
    ToolRun,
)
from app.schemas.worker import AssetIngest, WorkerIngestRequest, WorkerIngestResponse
from app.security.crypto import build_evidence_aad, encrypt_evidence
from app.security.scope import hostname_in_scope_snapshot, normalize_hostname
from app.services.ai_register import upsert_auto_discovered_ai_asset
from app.services.feeds import get_latest_enrichment_timestamp, normalize_cve_id

_MULTI_SLASH_RE = re.compile(r"/{2,}")


def normalize_endpoint(endpoint: str) -> str:
    ep = (endpoint or "/").strip()
    if not ep:
        return "/"
    # Drop query string or fragment if present so dedup is deterministic
    ep = ep.split("?", 1)[0].split("#", 1)[0]
    if not ep.startswith("/"):
        ep = "/" + ep
    ep = _MULTI_SLASH_RE.sub("/", ep)
    if len(ep) > 1 and ep.endswith("/"):
        ep = ep.rstrip("/")
    return ep[:512]


def compute_dedup_fingerprint(
    *,
    tenant_id: uuid.UUID,
    hostname: str,
    port: int,
    scheme: str,
    check_id: str,
    normalized_endpoint: str,
) -> str:
    canonical = (
        f"{tenant_id}|{normalize_hostname(hostname)}|{port}|{scheme.lower()}|"
        f"{check_id.strip()}|{normalize_endpoint(normalized_endpoint)}"
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _extract_target_hostname(raw_target: str) -> str:
    s = (raw_target or "").strip()
    if not s:
        return ""
    if "://" in s:
        parsed = urlparse(s)
        return normalize_hostname(parsed.hostname or "")
    # Handle host:port format
    host_part = s.split("/", 1)[0]
    if ":" in host_part and host_part.count(":") == 1:
        host_part = host_part.split(":", 1)[0]
    return normalize_hostname(host_part)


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
                "is_cdn_waf": item.is_cdn_waf if item.is_cdn_waf else Asset.is_cdn_waf,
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

    # Freeze Scan.enrichment_as_of on first ingest if KEV/EPSS feeds are populated
    if scan.enrichment_as_of is None:
        latest_enrichment = await get_latest_enrichment_timestamp(session)
        if latest_enrichment is not None:
            scan.enrichment_as_of = latest_enrichment
            await session.flush()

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

    # Pre-fetch check_catalog, kev_catalog, and epss_scores referenced in this batch
    check_ids = {f.check_id for f in payload.findings}
    catalog_map: dict[str, CheckCatalog] = {}
    if check_ids:
        cat_result = await session.execute(
            select(CheckCatalog).where(CheckCatalog.check_id.in_(list(check_ids)))
        )
        for row in cat_result.scalars().all():
            catalog_map[row.check_id] = row

    cve_ids = {
        norm_cve
        for f in payload.findings
        if (norm_cve := normalize_cve_id(f.cve_id)) is not None
    }
    kev_map: dict[str, KevCatalog] = {}
    epss_map: dict[str, EpssScore] = {}
    if cve_ids:
        kev_res = await session.execute(
            select(KevCatalog).where(KevCatalog.cve_id.in_(list(cve_ids)))
        )
        for row in kev_res.scalars().all():
            kev_map[row.cve_id] = row

        epss_res = await session.execute(
            select(EpssScore).where(EpssScore.cve_id.in_(list(cve_ids)))
        )
        for row in epss_res.scalars().all():
            epss_map[row.cve_id] = row

    findings_upserted = 0
    observations_created = 0

    # 3. Scope-checked Finding + KEV/EPSS enrichment + encrypted/hashed FindingObservation upsert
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

        norm_ep = normalize_endpoint(f_in.normalized_endpoint)
        fingerprint = compute_dedup_fingerprint(
            tenant_id=tenant_id,
            hostname=norm_host,
            port=f_in.port,
            scheme=scheme,
            check_id=f_in.check_id,
            normalized_endpoint=norm_ep,
        )

        norm_cve = normalize_cve_id(f_in.cve_id)
        kev_entry = kev_map.get(norm_cve) if norm_cve else None
        epss_entry = epss_map.get(norm_cve) if norm_cve else None

        catalog_entry = catalog_map.get(f_in.check_id)
        if catalog_entry is not None:
            base_severity = catalog_entry.default_severity
            base_severity_source = "check_catalog"
            cwe_id = f_in.cwe_id or catalog_entry.cwe_id
        else:
            base_severity = f_in.severity
            base_severity_source = "nuclei_template"
            cwe_id = f_in.cwe_id

        if kev_entry is not None:
            resolved_severity = "critical"
            resolved_severity_source = "kev_override"
        else:
            resolved_severity = base_severity
            resolved_severity_source = base_severity_source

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
                cve_id=norm_cve,
                cwe_id=cwe_id,
                severity=resolved_severity,
                severity_source=resolved_severity_source,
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
            if norm_cve:
                finding.cve_id = norm_cve
            if cwe_id:
                finding.cwe_id = cwe_id
            # Apply KEV override on re-observation unless explicitly overridden by a human reviewer
            if kev_entry is not None and finding.severity_source != "human_override":
                finding.severity = "critical"
                finding.severity_source = "kev_override"
            if finding.human_review_status == "pending" and finding.status == "fixed":
                finding.status = "open"
            await session.flush()
        findings_upserted += 1

        evidence_payload: dict[str, Any] = dict(f_in.evidence)
        evidence_payload.setdefault("check_id", f_in.check_id)
        evidence_payload.setdefault("hostname", norm_host)
        evidence_payload.setdefault("endpoint", norm_ep)
        if norm_cve:
            evidence_payload.setdefault("cve_id", norm_cve)
        if kev_entry is not None:
            evidence_payload["kev_date_added"] = kev_entry.date_added.isoformat()
        if epss_entry is not None:
            evidence_payload["epss_score"] = float(epss_entry.epss_score)
            evidence_payload["epss_percentile"] = float(epss_entry.epss_percentile)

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
                kev_date_added=kev_entry.date_added if kev_entry else None,
                epss_score=epss_entry.epss_score if epss_entry else None,
                epss_percentile=epss_entry.epss_percentile if epss_entry else None,
                encrypted_evidence_blob=encrypted_blob,
                evidence_sha256_hash=sha256_hex,
                observed_at=now,
            )
            .on_conflict_do_update(
                index_elements=["scan_id", "tool_run_id", "finding_id"],
                set_={
                    "kev_date_added": kev_entry.date_added if kev_entry else None,
                    "epss_score": epss_entry.epss_score if epss_entry else None,
                    "epss_percentile": epss_entry.epss_percentile if epss_entry else None,
                    "encrypted_evidence_blob": encrypted_blob,
                    "evidence_sha256_hash": sha256_hex,
                    "observed_at": now,
                },
            )
        )
        await session.execute(obs_stmt)
        observations_created += 1

        # Auto-populate hybrid AI Asset Governance Register for Shadow AI detections
        await upsert_auto_discovered_ai_asset(
            session,
            tenant_id=tenant_id,
            asset=asset,
            finding=finding,
            catalog_entry=catalog_entry,
            now=now,
        )

    await session.flush()
    return WorkerIngestResponse(
        tool_run_id=tool_run.id,
        assets_upserted=assets_upserted,
        findings_upserted=findings_upserted,
        observations_created=observations_created,
        rejected_out_of_scope=rejected_out_of_scope,
    )


async def run_coverage_safe_auto_closure(session: AsyncSession, *, scan: Scan) -> int:
    """Transition open findings to 'fixed' ONLY when a successful ToolRun (exit_status == 0)
    cleanly re-ran the exact same check_id against the asset's hostname without skipping it,
    and did not re-observe the finding in this scan.

    Never auto-closes findings on skipped targets (CDN/WAF, timeout, non-FQDN, disabled recon),
    failed tool runs, or human-triaged findings (accepted_risk / false_positive / reviewed).
    """
    tr_res = await session.execute(select(ToolRun).where(ToolRun.scan_id == scan.id))
    tool_runs = list(tr_res.scalars().all())
    if not tool_runs:
        return 0

    cleanly_covered: set[tuple[str, str]] = set()
    skipped_pairs: set[tuple[str, str]] = set()

    for tr in tool_runs:
        executed_checks = {str(cid).strip() for cid in (tr.executed_check_ids_json or []) if str(cid).strip()}
        if not executed_checks:
            continue

        skipped_hosts: set[str] = set()
        for skip_entry in tr.targets_skipped_json or []:
            raw_t = skip_entry.get("target", "") if isinstance(skip_entry, dict) else str(skip_entry)
            h = _extract_target_hostname(str(raw_t))
            if h:
                skipped_hosts.add(h)
                for cid in executed_checks:
                    skipped_pairs.add((h, cid))

        if tr.exit_status != 0:
            continue

        for raw_attempted in tr.targets_attempted or []:
            h = _extract_target_hostname(str(raw_attempted))
            if not h or h in skipped_hosts:
                continue
            for cid in executed_checks:
                cleanly_covered.add((h, cid))

    # Any host+check pair skipped by any tool run in this scan is excluded from closure
    cleanly_covered -= skipped_pairs
    if not cleanly_covered:
        return 0

    obs_res = await session.execute(
        select(FindingObservation.finding_id).where(FindingObservation.scan_id == scan.id)
    )
    observed_ids = set(obs_res.scalars().all())

    open_res = await session.execute(
        select(Finding, Asset)
        .join(Asset, Finding.asset_id == Asset.id)
        .where(
            Finding.tenant_id == scan.tenant_id,
            Finding.status == "open",
            Finding.human_review_status == "pending",
        )
    )

    closed_count = 0
    for finding, asset in open_res.all():
        if finding.id in observed_ids:
            continue
        if (normalize_hostname(asset.hostname), finding.check_id.strip()) in cleanly_covered:
            finding.status = "fixed"
            closed_count += 1

    if closed_count > 0:
        await session.flush()
    return closed_count
