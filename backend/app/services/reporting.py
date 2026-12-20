from __future__ import annotations

import datetime as dt
import hashlib
import re
import uuid
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import (
    AiAssetRegister,
    Asset,
    CheckCatalog,
    Finding,
    FindingObservation,
    Scan,
    Tenant,
    ToolRun,
    TriageAuditLog,
)
from app.schemas.reports import (
    AiRegisterReportSection,
    CoverageSection,
    CoverageToolRunRow,
    DeterministicScanReport,
    FindingReportBlock,
    LlmProvenanceBadge,
    NotAssessedEntry,
    PartitionedRegulatoryMappings,
    RegulatoryFrameworkReference,
    RegulatoryIndexSection,
    ReportExecutiveSummary,
    ReportProvenance,
    ReportRegulatoryMapping,
    Tier1TechnicalEvidence,
    Tier2SecurityInterpretation,
    Tier3GovernanceImplication,
    Tier4ComplianceConclusion,
)
from app.security.crypto import build_evidence_aad, canonical_evidence_bytes, decrypt_evidence
from app.services.ai_register import (
    BUILTIN_SHADOW_AI_DETECTORS,
    compute_ai_register_summary,
    to_ai_asset_response,
)
from app.services.catalog_seed import load_regulatory_catalog

TEMPLATES_DIR = Path(__file__).resolve().parents[1] / "templates"
ENRICHMENT_NOT_IMPORTED_LABEL = "Offline (Not Imported)"

_HTML_LABEL_MAPS: dict[str, dict[str, str]] = {
    "generation_mode": {
        "hybrid_llm_validated": "Hybrid (LLM Validated)",
        "deterministic": "Deterministic (Zero-LLM)",
    },
    "status": {
        "completed": "Completed",
        "partial": "Partial",
        "running": "Running",
        "queued": "Queued",
        "failed": "Failed",
        "not_requested": "Not Requested",
        "fallback_deterministic": "Deterministic Fallback",
    },
    "review_status": {
        "pending": "Pending Review",
        "reviewed": "Reviewed",
        "accepted_risk": "Accepted Risk",
        "false_positive": "False Positive",
    },
    "discovery_source": {
        "nuclei_auto": "Auto-Discovered (Nuclei)",
        "csv_import": "CSV Import",
        "manual": "Manual",
    },
    "hosting_location": {
        "external_discovered": "External (Auto-Discovered)",
        "unknown": "Unknown",
    },
    "governance_status": {
        "registered": "Registered",
        "pending_review": "Pending Review",
        "unverified": "Unverified",
    },
    "service_type": {
        "saas_llm": "SaaS LLM",
        "inference": "Inference",
        "vector_db": "Vector DB",
        "orchestration": "Orchestration",
        "ui": "AI Web UI",
    },
    "data_classification": {
        "public": "Public",
        "internal": "Internal",
        "confidential": "Confidential",
        "restricted": "Restricted",
        "unclassified": "Unclassified",
    },
    "skip_reason": {
        "mode_passive_recon_disabled": "Passive Recon Disabled (Mode)",
        "non_fqdn_demo_host": "Non-FQDN Demo Host",
        "timeout_or_unreachable": "No TLS / Unreachable",
        "cdn_waf_third_party_skipped": "CDN / WAF Third-Party Skipped",
        "dns_nxdomain_or_unresolvable": "DNS Unresolvable (NXDOMAIN)",
        "out_of_scope_or_private_ip": "Out of Scope / Private IP",
        "rate_limit_or_output_cap": "Rate Limit / Output Cap",
    },
    "tier2_source": {
        "llm_validated": "Validated LLM",
        "check_catalog": "Check Catalog",
        "deterministic_fallback": "Deterministic Fallback",
    },
    "severity_source": {
        "nuclei": "Nuclei Template",
        "check_catalog": "Check Catalog",
        "cvss": "CVSS",
        "epss_kev": "KEV / EPSS",
    },
    "confidence": {
        "verified": "Verified",
        "likely": "Likely",
        "informational": "Informational",
    },
    "vantage_point": {
        "demo": "Demo (Isolated)",
        "external_cloud": "External Cloud",
        "offline_import": "Offline Import",
    },
}


def _jinja_format_utc(value: Any, empty: str = "N/A") -> str:
    if value is None or value == "":
        return empty
    if isinstance(value, dt.datetime):
        parsed = value
    elif isinstance(value, str):
        raw = value.strip()
        if not raw:
            return empty
        try:
            parsed = dt.datetime.fromisoformat(raw.replace("Z", "+00:00"))
        except ValueError:
            return raw
    else:
        return str(value)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    else:
        parsed = parsed.astimezone(dt.timezone.utc)
    return parsed.strftime("%Y-%m-%d %H:%M:%S UTC")


_CWE_TOKEN_RE = re.compile(r"\bcwe-(\d+)\b", re.IGNORECASE)


def _jinja_upper_cwe(value: Any) -> str:
    if not value:
        return "None"
    return str(value).strip().upper()


def _jinja_normalize_cwe_text(value: Any) -> str:
    if value is None:
        return ""
    return _CWE_TOKEN_RE.sub(lambda m: f"CWE-{m.group(1)}", str(value))


def _jinja_strip_disclaimer_prefix(value: Any) -> str:
    text = str(value or "").strip()
    prefix = "Non-Conclusive Legal Framing Notice:"
    if text.lower().startswith(prefix.lower()):
        return text[len(prefix) :].strip()
    return text


def _jinja_human_label(value: Any, category: str = "status") -> str:
    if value is None or value == "":
        return "N/A"
    raw = str(value).strip()
    category_map = _HTML_LABEL_MAPS.get(category, {})
    if raw in category_map:
        return category_map[raw]
    lower_raw = raw.lower()
    if lower_raw in category_map:
        return category_map[lower_raw]
    if category == "hosting_location":
        return raw
    return raw.replace("_", " ").title()


def _jinja_format_duration_ms(value: Any) -> str:
    try:
        ms = int(value)
    except (TypeError, ValueError):
        return str(value)
    if ms >= 1000:
        return f"{ms / 1000.0:.1f} s"
    return f"{ms} ms"


def _jinja_format_enrichment_as_of(value: Any) -> str:
    return _jinja_format_utc(value, empty=ENRICHMENT_NOT_IMPORTED_LABEL)


_JINJA_ENV = Environment(
    loader=FileSystemLoader(str(TEMPLATES_DIR)),
    autoescape=select_autoescape(enabled_extensions=("html", "htm", "j2", "xml")),
    trim_blocks=True,
    lstrip_blocks=True,
)
_JINJA_ENV.filters["format_utc"] = _jinja_format_utc
_JINJA_ENV.filters["format_enrichment_as_of"] = _jinja_format_enrichment_as_of
_JINJA_ENV.filters["upper_cwe"] = _jinja_upper_cwe
_JINJA_ENV.filters["normalize_cwe_text"] = _jinja_normalize_cwe_text
_JINJA_ENV.filters["strip_disclaimer_prefix"] = _jinja_strip_disclaimer_prefix
_JINJA_ENV.filters["human_label"] = _jinja_human_label
_JINJA_ENV.filters["format_duration_ms"] = _jinja_format_duration_ms

SEVERITY_ORDER = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}

LEGAL_FRAMING_DISCLAIMER = (
    "Non-Conclusive Legal Framing Notice: This evidence-grounded report records "
    "deterministic technical observations from authorized surface scanning and "
    "organizational AI inventory declarations. Automated observations do not "
    "constitute legal determinations, statutory compliance verdicts, or confirmation "
    "of a personal data breach under Malaysian law (including the Cyber Security Act "
    "2024 [Act 854], PDPA 2010 [Act 709] / PDPA [Amendment] Act 2024 [Act A1727], or "
    "Computer Crimes Act 1997 [Act 563]). Proposed legislation (such as the Proposed "
    "Malaysia AI Governance Bill 2027) is referenced strictly at principle level for "
    "readiness planning until enacted. Final compliance conclusions require human "
    "organizational, Data Protection Officer (DPO), and qualified legal counsel review."
)

TIER_4_DETERMINATION_NOTICE = (
    "Pending organizational, Data Protection Officer (DPO), and qualified Malaysian "
    "legal counsel sign-off. Automated technical observations are indicators only "
    "and do not establish statutory non-compliance or a personal data breach."
)

SKIP_REASON_EXPLANATIONS: dict[str, str] = {
    "cdn_waf_third_party_skipped": (
        "Active infrastructure port scanning was intentionally skipped because the IP "
        "belongs to a third-party CDN/WAF provider outside customer-owned origin scope."
    ),
    "mode_passive_recon_disabled": (
        "Passive internet reconnaissance was disabled by deployment operating mode "
        "(DEMO_MODE, offline_import vantage point, or include_subdomains=false)."
    ),
    "non_fqdn_demo_host": (
        "Target is a non-FQDN or isolated local demo container hostname; public DNS "
        "email security checks (SPF/DMARC/DNSSEC) are not applicable."
    ),
    "dns_nxdomain_or_unresolvable": (
        "Hostname did not resolve to an A record through the pinned DNS responder "
        "(NXDOMAIN or no routable address)."
    ),
    "out_of_scope_or_private_ip": (
        "Target resolved to an out-of-scope domain or restricted private/RFC1918/link-local "
        "address blocked by scope and firewall policy."
    ),
    "timeout_or_unreachable": (
        "Target did not respond within the configured stage timeout or did not establish "
        "a compatible protocol handshake (for example, TLS probe on a plaintext HTTP port)."
    ),
    "rate_limit_or_output_cap": (
        "Stage output was bounded by configured rate limits or memory-safety output caps."
    ),
}

INHERENT_SCOPE_EXCLUSIONS: list[str] = [
    "Authenticated application workflows, role-based authorization logic, and deep active DAST exploitation (deferred beyond v1.0).",
    "Internal private corporate networks, endpoint devices, and east-west services not reachable from the declared scan vantage point.",
    "Undeclared internal or third-party SaaS AI subscriptions not entered into the Hybrid AI Asset Governance Register via CSV or manual registration.",
    "AI model safety, adversarial red-teaming, bias benchmarking, and training-corpus inspection (deferred beyond v1.0).",
    "Legal determination of personal data presence or statutory breach notification triggers (requires DPO and legal counsel investigation).",
]


def _truncate_snippet(obj: Any, *, max_str: int = 240, max_items: int = 12) -> Any:
    if isinstance(obj, str):
        return obj[:max_str] + ("..." if len(obj) > max_str else "")
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for idx, (k, v) in enumerate(obj.items()):
            if idx >= max_items:
                out["_truncated"] = f"{len(obj) - max_items} additional keys omitted"
                break
            out[str(k)[:64]] = _truncate_snippet(v, max_str=max_str, max_items=max_items)
        return out
    if isinstance(obj, list):
        trimmed = [_truncate_snippet(v, max_str=max_str, max_items=max_items) for v in obj[:max_items]]
        if len(obj) > max_items:
            trimmed.append(f"... ({len(obj) - max_items} more items)")
        return trimmed
    return obj


def _partition_mappings(raw_mappings: list[Any]) -> PartitionedRegulatoryMappings:
    existing: list[ReportRegulatoryMapping] = []
    policy: list[ReportRegulatoryMapping] = []
    proposed: list[ReportRegulatoryMapping] = []

    for m in raw_mappings or []:
        if not isinstance(m, dict):
            continue
        status_val = str(m.get("legal_status") or "")
        if status_val not in ("existing_law", "published_policy", "proposed_legislation"):
            continue
        entry = ReportRegulatoryMapping(
            framework_name=str(m.get("framework_name") or ""),
            provision_code=str(m.get("provision_code") or ""),
            legal_status=status_val,  # type: ignore[arg-type]
            effective_date=m.get("effective_date"),
            reviewer=str(m.get("reviewer") or ""),
            mapping_version=str(m.get("mapping_version") or "v1.0.0"),
            rationale=str(m.get("rationale") or ""),
        )
        if status_val == "existing_law":
            existing.append(entry)
        elif status_val == "published_policy":
            policy.append(entry)
        else:
            proposed.append(entry)

    return PartitionedRegulatoryMappings(
        existing_law=existing,
        published_policy=policy,
        proposed_legislation=proposed,
    )


def _fallback_interpretation(finding: Finding, asset: Asset) -> tuple[str, str, str]:
    target = f"{asset.scheme}://{asset.hostname}:{asset.port}" if asset.port else f"{asset.scheme}://{asset.hostname}"
    cve_clause = f" associated with {finding.cve_id}" if finding.cve_id else ""
    explanation = (
        f"Deterministic scanner check '{finding.check_id}' observed '{finding.title}'{cve_clause} "
        f"on {target}{finding.normalized_endpoint} with confidence '{finding.confidence}'. "
        f"Verify exposure scope and confirm whether the service configuration is intentional."
    )
    remediation = (
        "Review the observed endpoint evidence with the system owner, apply vendor security "
        "patches or configuration hardening, and re-run an authorized verification scan to "
        "confirm remediation."
    )
    governance = (
        "Observed external technical finding should be tracked through the organization's "
        "vulnerability management and internal control review workflow."
    )
    return explanation, remediation, governance


async def build_deterministic_scan_report(
    session: AsyncSession,
    *,
    scan_id: uuid.UUID,
) -> DeterministicScanReport | None:
    """Build a complete, evidence-grounded deterministic report for a tenant-scoped scan.

    Requires zero LLM connectivity. Caller must have already set app.current_tenant_id.
    """
    now = dt.datetime.now(dt.timezone.utc)

    scan_res = await session.execute(select(Scan).where(Scan.id == scan_id))
    scan = scan_res.scalar_one_or_none()
    if scan is None:
        return None

    tenant_res = await session.execute(select(Tenant).where(Tenant.id == scan.tenant_id))
    tenant = tenant_res.scalar_one()

    # ToolRuns for Coverage & Not-Assessed
    tr_res = await session.execute(
        select(ToolRun).where(ToolRun.scan_id == scan_id).order_by(ToolRun.started_at.asc())
    )
    tool_runs = list(tr_res.scalars().all())

    # Tenant assets
    assets_res = await session.execute(
        select(Asset).order_by(Asset.hostname.asc(), Asset.port.asc(), Asset.scheme.asc())
    )
    all_assets = list(assets_res.scalars().all())

    # Observations joined with Findings & Assets for this scan
    obs_res = await session.execute(
        select(FindingObservation, Finding, Asset)
        .join(Finding, FindingObservation.finding_id == Finding.id)
        .join(Asset, Finding.asset_id == Asset.id)
        .where(FindingObservation.scan_id == scan_id)
        .order_by(FindingObservation.observed_at.desc())
    )
    obs_rows = obs_res.all()

    # Load all seeded check_catalog rows into memory (compact curated table)
    cat_res = await session.execute(select(CheckCatalog))
    catalog_rows = list(cat_res.scalars().all())
    catalog_map: dict[str, CheckCatalog] = {c.check_id: c for c in catalog_rows}
    catalog_version = (
        catalog_rows[0].catalog_version if catalog_rows else "unseeded"
    )
    generic_kev_catalog = catalog_map.get("generic-kev-cve")

    # Hybrid AI Asset Register (RLS-filtered to current tenant)
    ai_res = await session.execute(
        select(AiAssetRegister).order_by(
            AiAssetRegister.governance_status.desc(),
            AiAssetRegister.discovery_source.asc(),
            AiAssetRegister.service_name.asc(),
        )
    )
    ai_rows = list(ai_res.scalars().all())
    ai_summary = compute_ai_register_summary(ai_rows)

    # Load scan-scoped validated LLM explanations from triage_audit_log (strictly keyed by scan_id, finding_id)
    scan_triage_by_finding: dict[uuid.UUID, dict[str, Any]] = {}
    if scan.triage_status == "completed":
        triage_res = await session.execute(
            select(TriageAuditLog)
            .where(
                TriageAuditLog.scan_id == scan_id,
                TriageAuditLog.validation_outcome == "accepted",
                TriageAuditLog.finding_id.is_not(None),
            )
            .order_by(TriageAuditLog.created_at.desc())
        )
        for audit_row in triage_res.scalars().all():
            if (
                audit_row.finding_id is not None
                and audit_row.finding_id not in scan_triage_by_finding
                and isinstance(audit_row.explanation_json, dict)
            ):
                scan_triage_by_finding[audit_row.finding_id] = audit_row.explanation_json

    # Deduplicate observations per finding_id within this scan (keep latest observation)
    seen_finding_ids: set[uuid.UUID] = set()
    finding_blocks: list[FindingReportBlock] = []
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    kev_flagged_findings = 0
    shadow_ai_findings = 0
    llm_validated_findings = 0

    # Track framework references across findings for the Regulatory Reference Index
    framework_finding_ids: dict[str, set[uuid.UUID]] = {}
    framework_provisions: dict[str, set[str]] = {}
    framework_meta: dict[str, dict[str, Any]] = {}

    # Seed baseline framework metadata from Git YAML if available
    try:
        yaml_doc = load_regulatory_catalog()
        if catalog_version == "unseeded":
            catalog_version = f"{yaml_doc.catalog_version} (file-only)"
        for fw in yaml_doc.frameworks:
            framework_meta[fw.framework_name] = {
                "framework_name": fw.framework_name,
                "legal_status": fw.legal_status,
                "effective_date": fw.effective_date,
                "notes": fw.notes.strip(),
            }
    except Exception:
        pass

    for obs, finding, asset in obs_rows:
        if finding.id in seen_finding_ids:
            continue
        seen_finding_ids.add(finding.id)

        if finding.severity in severity_counts:
            severity_counts[finding.severity] += 1
        if obs.kev_date_added is not None:
            kev_flagged_findings += 1

        # Decrypt and verify SHA-256 integrity of observation evidence blob
        aad = build_evidence_aad(
            tenant_id=scan.tenant_id,
            scan_id=scan.id,
            finding_id=finding.id,
        )
        observed_snippet: dict[str, Any] = {}
        integrity_ok = False
        try:
            decrypted = decrypt_evidence(obs.encrypted_evidence_blob, aad=aad)
            recomputed = hashlib.sha256(canonical_evidence_bytes(decrypted)).hexdigest()
            integrity_ok = recomputed == obs.evidence_sha256_hash
            observed_snippet = _truncate_snippet(decrypted)
        except Exception:
            integrity_ok = False
            observed_snippet = {"note": "Evidence blob decryption failed integrity check"}

        # Resolve CheckCatalog mapping (exact check_id, or generic-kev-cve fallback for KEV CVEs)
        cat_entry = catalog_map.get(finding.check_id)
        if cat_entry is None and obs.kev_date_added is not None:
            cat_entry = generic_kev_catalog

        if cat_entry is not None:
            tier2 = Tier2SecurityInterpretation(
                source="check_catalog",
                explanation=cat_entry.deterministic_explanation,
                remediation=cat_entry.deterministic_remediation,
                provenance_badge="Deterministic (Check Catalog)",
            )
            partitioned = _partition_mappings(cat_entry.regulatory_mappings_json)
            is_shadow_ai = bool(cat_entry.is_shadow_ai_detector) or (
                finding.check_id in BUILTIN_SHADOW_AI_DETECTORS
            )
            ai_service_type = cat_entry.ai_service_type or (
                BUILTIN_SHADOW_AI_DETECTORS[finding.check_id][1]
                if finding.check_id in BUILTIN_SHADOW_AI_DETECTORS
                else None
            )
            gov_summary = cat_entry.governance_implication
        else:
            exp_txt, rem_txt, gov_txt = _fallback_interpretation(finding, asset)
            tier2 = Tier2SecurityInterpretation(
                source="deterministic_fallback",
                explanation=exp_txt,
                remediation=rem_txt,
                provenance_badge="Deterministic (Fallback)",
            )
            partitioned = PartitionedRegulatoryMappings()
            if finding.check_id in BUILTIN_SHADOW_AI_DETECTORS:
                is_shadow_ai = True
                ai_service_type = BUILTIN_SHADOW_AI_DETECTORS[finding.check_id][1]
            else:
                is_shadow_ai = False
                ai_service_type = None
            gov_summary = gov_txt

        # Include provenance-badged validated LLM explanation ONLY when this scan completed triage
        llm_data = scan_triage_by_finding.get(finding.id)
        if llm_data is None and isinstance(finding.llm_explanation_json, dict):
            if finding.llm_explanation_json.get("scan_id") == str(scan.id):
                llm_data = finding.llm_explanation_json

        if (
            scan.triage_status == "completed"
            and isinstance(llm_data, dict)
            and llm_data.get("source") == "llm_validated"
            and llm_data.get("scan_id") == str(scan.id)
            and llm_data.get("explanation")
            and llm_data.get("remediation")
        ):
            provider_mode = str(llm_data.get("provider_mode") or "mock").strip()
            raw_model_name = str(llm_data.get("model_name") or "unknown").strip()
            prefix = f"{provider_mode.lower()}:"
            model_name = (
                raw_model_name.split(":", 1)[1].strip()
                if raw_model_name.lower().startswith(prefix)
                else raw_model_name
            ) or "unknown"
            tier2 = Tier2SecurityInterpretation(
                source="llm_validated",
                explanation=str(llm_data["explanation"]),
                remediation=str(llm_data["remediation"]),
                provenance_badge=f"LLM Validated ({provider_mode} / {model_name})",
                llm_provenance=LlmProvenanceBadge(
                    provider_mode=provider_mode,
                    model_name=model_name,
                    validated_at=str(llm_data.get("validated_at")) if llm_data.get("validated_at") else None,
                    deterministic_fallback_available=bool(
                        llm_data.get("deterministic_fallback_available", True)
                    ),
                    redaction_counts=dict(llm_data.get("redaction_counts") or {}),
                ),
            )
            llm_validated_findings += 1

        if is_shadow_ai:
            shadow_ai_findings += 1

        # Accumulate regulatory framework references
        for mapping in (
            partitioned.existing_law
            + partitioned.published_policy
            + partitioned.proposed_legislation
        ):
            fw_name = mapping.framework_name
            framework_finding_ids.setdefault(fw_name, set()).add(finding.id)
            framework_provisions.setdefault(fw_name, set()).add(mapping.provision_code)
            framework_meta.setdefault(
                fw_name,
                {
                    "framework_name": fw_name,
                    "legal_status": mapping.legal_status,
                    "effective_date": mapping.effective_date,
                    "notes": "",
                },
            )

        target_label = (
            f"{asset.scheme}://{asset.hostname}:{asset.port}"
            if asset.port
            else f"{asset.scheme}://{asset.hostname}"
        )

        finding_blocks.append(
            FindingReportBlock(
                finding_id=finding.id,
                title=finding.title,
                dedup_fingerprint=finding.dedup_fingerprint,
                first_seen=finding.first_seen,
                last_seen=finding.last_seen,
                tier_1_technical_evidence=Tier1TechnicalEvidence(
                    target=target_label,
                    hostname=asset.hostname,
                    port=asset.port,
                    scheme=asset.scheme,
                    normalized_endpoint=finding.normalized_endpoint,
                    check_id=finding.check_id,
                    cve_id=finding.cve_id,
                    cwe_id=finding.cwe_id,
                    severity=finding.severity,
                    severity_source=finding.severity_source,
                    severity_original=finding.severity_original,
                    confidence=finding.confidence,
                    status=finding.status,
                    template_version=obs.template_version,
                    kev_date_added=obs.kev_date_added,
                    epss_score=float(obs.epss_score) if obs.epss_score is not None else None,
                    epss_percentile=float(obs.epss_percentile)
                    if obs.epss_percentile is not None
                    else None,
                    evidence_sha256_hash=obs.evidence_sha256_hash,
                    evidence_integrity_verified=integrity_ok,
                    observed_at=obs.observed_at,
                    observed_snippet=observed_snippet,
                ),
                tier_2_security_interpretation=tier2,
                tier_3_governance_implication=Tier3GovernanceImplication(
                    summary=gov_summary,
                    is_shadow_ai=is_shadow_ai,
                    ai_service_type=ai_service_type,
                    regulatory_mappings=partitioned,
                ),
                tier_4_compliance_conclusion=Tier4ComplianceConclusion(
                    human_review_status=finding.human_review_status,
                    requires_human_signoff=True,
                    determination_notice=TIER_4_DETERMINATION_NOTICE,
                ),
            )
        )

    # Sort deterministically by severity (critical -> info), then check_id, then target
    finding_blocks.sort(
        key=lambda b: (
            SEVERITY_ORDER.get(b.tier_1_technical_evidence.severity, 99),
            b.tier_1_technical_evidence.check_id,
            b.tier_1_technical_evidence.target,
        )
    )

    # Coverage & Not-Assessed section
    tool_run_rows: list[CoverageToolRunRow] = []
    not_assessed_items: list[NotAssessedEntry] = []
    not_assessed_counts_by_reason: dict[str, int] = {}

    for tr in tool_runs:
        attempted = [str(x) for x in (tr.targets_attempted or [])]
        skipped_raw = tr.targets_skipped_json or []
        executed_checks = tr.executed_check_ids_json or []
        tool_run_rows.append(
            CoverageToolRunRow(
                tool_run_id=tr.id,
                tool_name=tr.tool_name,
                tool_version=tr.tool_version,
                exit_status=tr.exit_status,
                targets_attempted_count=len(attempted),
                targets_skipped_count=len(skipped_raw),
                executed_checks_count=len(executed_checks),
                duration_ms=tr.duration_ms,
                started_at=tr.started_at,
                completed_at=tr.completed_at,
                targets_attempted=attempted,
            )
        )
        for skipped in skipped_raw:
            if isinstance(skipped, dict):
                target_str = str(skipped.get("target") or "unknown")
                reason_str = str(skipped.get("reason") or "timeout_or_unreachable")
                detail_str = skipped.get("detail")
            else:
                target_str = str(skipped)
                reason_str = "timeout_or_unreachable"
                detail_str = None
            not_assessed_counts_by_reason[reason_str] = (
                not_assessed_counts_by_reason.get(reason_str, 0) + 1
            )
            not_assessed_items.append(
                NotAssessedEntry(
                    tool_name=tr.tool_name,
                    target=target_str,
                    reason=reason_str,
                    reason_explanation=SKIP_REASON_EXPLANATIONS.get(
                        reason_str,
                        "Target was skipped during stage execution and was not assessed.",
                    ),
                    detail=str(detail_str) if detail_str is not None else None,
                )
            )

    # Build partitioned Regulatory Reference Index
    reg_existing: list[RegulatoryFrameworkReference] = []
    reg_policy: list[RegulatoryFrameworkReference] = []
    reg_proposed: list[RegulatoryFrameworkReference] = []

    for fw_name, meta in framework_meta.items():
        ref = RegulatoryFrameworkReference(
            framework_name=fw_name,
            legal_status=meta["legal_status"],
            effective_date=meta.get("effective_date"),
            notes=meta.get("notes", ""),
            referenced_finding_count=len(framework_finding_ids.get(fw_name, set())),
            referenced_provisions=sorted(framework_provisions.get(fw_name, set())),
        )
        if ref.legal_status == "existing_law":
            reg_existing.append(ref)
        elif ref.legal_status == "published_policy":
            reg_policy.append(ref)
        else:
            reg_proposed.append(ref)

    reg_ref_counts = {
        "existing_law": sum(len(f.tier_3_governance_implication.regulatory_mappings.existing_law) for f in finding_blocks),
        "published_policy": sum(len(f.tier_3_governance_implication.regulatory_mappings.published_policy) for f in finding_blocks),
        "proposed_legislation": sum(len(f.tier_3_governance_implication.regulatory_mappings.proposed_legislation) for f in finding_blocks),
    }

    assets_out = [
        {
            "id": str(a.id),
            "hostname": a.hostname,
            "port": a.port,
            "scheme": a.scheme,
            "last_resolved_ip": a.last_resolved_ip,
            "is_cdn_waf": a.is_cdn_waf,
            "cdn_provider": a.cdn_provider,
            "tech_stack": a.tech_stack_json,
        }
        for a in all_assets
    ]

    llm_used = scan.triage_status == "completed" and llm_validated_findings > 0
    generation_mode = "hybrid_llm_validated" if llm_used else "deterministic"

    # Reconcile Shadow AI KPI consistently with auto-discovered / unverified AI register entries
    shadow_ai_register_count = sum(
        1
        for r in ai_rows
        if r.governance_status == "unverified" or r.discovery_source == "nuclei_auto"
    )
    effective_shadow_ai_count = max(shadow_ai_findings, shadow_ai_register_count)

    return DeterministicScanReport(
        provenance=ReportProvenance(
            generation_mode=generation_mode,
            llm_used=llm_used,
            generated_at=now,
            tenant_id=tenant.id,
            tenant_name=tenant.name,
            tenant_slug=tenant.slug,
            scan_id=scan.id,
            scan_status=scan.status,
            triage_status=scan.triage_status,
            vantage_point=scan.vantage_point,
            enrichment_as_of=scan.enrichment_as_of,
            catalog_version=catalog_version,
            started_at=scan.started_at,
            completed_at=scan.completed_at,
            scope_snapshot=scan.scope_snapshot_json,
            legal_framing_disclaimer=LEGAL_FRAMING_DISCLAIMER,
        ),
        executive_summary=ReportExecutiveSummary(
            total_assets=len(assets_out),
            total_findings=len(finding_blocks),
            severity_counts=severity_counts,
            kev_flagged_findings=kev_flagged_findings,
            shadow_ai_findings=effective_shadow_ai_count,
            ai_register_summary=ai_summary,
            regulatory_reference_counts=reg_ref_counts,
        ),
        findings=finding_blocks,
        ai_asset_register=AiRegisterReportSection(
            summary=ai_summary,
            items=[to_ai_asset_response(r) for r in ai_rows],
        ),
        coverage_and_not_assessed=CoverageSection(
            tool_runs=tool_run_rows,
            not_assessed_items=not_assessed_items,
            not_assessed_counts_by_reason=not_assessed_counts_by_reason,
            inherent_scope_exclusions=INHERENT_SCOPE_EXCLUSIONS,
        ),
        regulatory_index=RegulatoryIndexSection(
            existing_law=reg_existing,
            published_policy=reg_policy,
            proposed_legislation=reg_proposed,
        ),
        assets=assets_out,
    )


def render_report_html(report: DeterministicScanReport) -> str:
    template = _JINJA_ENV.get_template("report_en.html.j2")
    return template.render(report=report)
