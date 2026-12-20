from __future__ import annotations

import datetime as dt
import uuid
from typing import Any, Literal

from pydantic import BaseModel, Field

from app.schemas.ai_register import AiAssetResponse, AiAssetSummaryCounts


class ReportRegulatoryMapping(BaseModel):
    framework_name: str
    provision_code: str
    legal_status: Literal["existing_law", "published_policy", "proposed_legislation"]
    effective_date: str | None = None
    reviewer: str = ""
    mapping_version: str = "v1.0.0"
    rationale: str = ""


class PartitionedRegulatoryMappings(BaseModel):
    existing_law: list[ReportRegulatoryMapping] = Field(default_factory=list)
    published_policy: list[ReportRegulatoryMapping] = Field(default_factory=list)
    proposed_legislation: list[ReportRegulatoryMapping] = Field(default_factory=list)


class Tier1TechnicalEvidence(BaseModel):
    target: str
    hostname: str
    port: int
    scheme: str
    normalized_endpoint: str
    check_id: str
    cve_id: str | None = None
    cwe_id: str | None = None
    severity: str
    severity_source: str
    severity_original: str
    confidence: str
    status: str
    template_version: str
    kev_date_added: dt.date | None = None
    epss_score: float | None = None
    epss_percentile: float | None = None
    evidence_sha256_hash: str
    evidence_integrity_verified: bool
    observed_at: dt.datetime
    observed_snippet: dict[str, Any] = Field(default_factory=dict)


class LlmProvenanceBadge(BaseModel):
    provider_mode: str
    model_name: str
    validated_at: str | None = None
    deterministic_fallback_available: bool = True
    redaction_counts: dict[str, int] = Field(default_factory=dict)


class Tier2SecurityInterpretation(BaseModel):
    source: Literal["check_catalog", "deterministic_fallback", "llm_validated"]
    explanation: str
    remediation: str
    provenance_badge: str = "Deterministic (Check Catalog)"
    llm_provenance: LlmProvenanceBadge | None = None


class Tier3GovernanceImplication(BaseModel):
    summary: str
    is_shadow_ai: bool = False
    ai_service_type: str | None = None
    regulatory_mappings: PartitionedRegulatoryMappings = Field(
        default_factory=PartitionedRegulatoryMappings
    )


class Tier4ComplianceConclusion(BaseModel):
    human_review_status: str
    requires_human_signoff: bool = True
    determination_notice: str


class FindingReportBlock(BaseModel):
    finding_id: uuid.UUID
    title: str
    dedup_fingerprint: str
    first_seen: dt.datetime
    last_seen: dt.datetime
    tier_1_technical_evidence: Tier1TechnicalEvidence
    tier_2_security_interpretation: Tier2SecurityInterpretation
    tier_3_governance_implication: Tier3GovernanceImplication
    tier_4_compliance_conclusion: Tier4ComplianceConclusion


class CoverageToolRunRow(BaseModel):
    tool_run_id: uuid.UUID
    tool_name: str
    tool_version: str
    exit_status: int
    targets_attempted_count: int
    targets_skipped_count: int
    executed_checks_count: int
    duration_ms: int
    started_at: dt.datetime
    completed_at: dt.datetime
    targets_attempted: list[str] = Field(default_factory=list)


class NotAssessedEntry(BaseModel):
    tool_name: str
    target: str
    reason: str
    reason_explanation: str
    detail: str | None = None


class CoverageSection(BaseModel):
    tool_runs: list[CoverageToolRunRow] = Field(default_factory=list)
    not_assessed_items: list[NotAssessedEntry] = Field(default_factory=list)
    not_assessed_counts_by_reason: dict[str, int] = Field(default_factory=dict)
    inherent_scope_exclusions: list[str] = Field(default_factory=list)


class RegulatoryFrameworkReference(BaseModel):
    framework_name: str
    legal_status: Literal["existing_law", "published_policy", "proposed_legislation"]
    effective_date: str | None = None
    notes: str = ""
    referenced_finding_count: int = 0
    referenced_provisions: list[str] = Field(default_factory=list)


class RegulatoryIndexSection(BaseModel):
    existing_law: list[RegulatoryFrameworkReference] = Field(default_factory=list)
    published_policy: list[RegulatoryFrameworkReference] = Field(default_factory=list)
    proposed_legislation: list[RegulatoryFrameworkReference] = Field(default_factory=list)


class ReportExecutiveSummary(BaseModel):
    total_assets: int
    total_findings: int
    severity_counts: dict[str, int]
    kev_flagged_findings: int
    shadow_ai_findings: int
    ai_register_summary: AiAssetSummaryCounts
    regulatory_reference_counts: dict[str, int]


class ReportProvenance(BaseModel):
    report_format_version: str = "1.0.0"
    generation_mode: Literal["deterministic", "hybrid_llm_validated"] = "deterministic"
    llm_used: bool = False
    generated_at: dt.datetime
    tenant_id: uuid.UUID
    tenant_name: str
    tenant_slug: str
    scan_id: uuid.UUID
    scan_status: str
    triage_status: str
    vantage_point: str
    enrichment_as_of: dt.datetime | None = None
    catalog_version: str
    started_at: dt.datetime | None = None
    completed_at: dt.datetime | None = None
    scope_snapshot: dict[str, Any] = Field(default_factory=dict)
    legal_framing_disclaimer: str


class AiRegisterReportSection(BaseModel):
    summary: AiAssetSummaryCounts
    items: list[AiAssetResponse] = Field(default_factory=list)


class DeterministicScanReport(BaseModel):
    provenance: ReportProvenance
    executive_summary: ReportExecutiveSummary
    findings: list[FindingReportBlock] = Field(default_factory=list)
    ai_asset_register: AiRegisterReportSection
    coverage_and_not_assessed: CoverageSection
    regulatory_index: RegulatoryIndexSection
    assets: list[dict[str, Any]] = Field(default_factory=list)


class CheckCatalogResponse(BaseModel):
    check_id: str
    title: str
    default_severity: str
    cwe_id: str | None = None
    category: str
    is_shadow_ai_detector: bool
    ai_service_type: str | None = None
    deterministic_explanation: str
    deterministic_remediation: str
    governance_implication: str
    regulatory_mappings_json: list[dict[str, Any]] = Field(default_factory=list)
    catalog_version: str
    updated_at: dt.datetime
