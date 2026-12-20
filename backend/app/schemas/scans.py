from __future__ import annotations

import datetime as dt
import uuid
from typing import Any

from pydantic import BaseModel, Field


class ScanCreateRequest(BaseModel):
    targets: list[str] = Field(..., min_length=1, max_length=64)


class ToolRunResponse(BaseModel):
    id: uuid.UUID
    tool_name: str
    tool_version: str
    exit_status: int
    targets_attempted: list[Any]
    targets_skipped_json: list[Any]
    executed_check_ids_json: list[Any]
    duration_ms: int
    stderr_summary: str | None
    started_at: dt.datetime
    completed_at: dt.datetime


class ScanResponse(BaseModel):
    id: uuid.UUID
    tenant_id: uuid.UUID
    vantage_point: str
    scope_snapshot_json: dict[str, Any]
    enrichment_as_of: dt.datetime | None
    status: str
    triage_status: str
    created_by_user_id: uuid.UUID
    started_at: dt.datetime | None
    completed_at: dt.datetime | None
    error_summary: str | None
    created_at: dt.datetime


class ScanDetailResponse(ScanResponse):
    tool_runs: list[ToolRunResponse] = Field(default_factory=list)
    asset_count: int = 0
    finding_count: int = 0


class ObservationSummary(BaseModel):
    id: uuid.UUID
    scan_id: uuid.UUID
    tool_run_id: uuid.UUID
    template_version: str
    kev_date_added: dt.date | None = None
    epss_score: float | None = None
    epss_percentile: float | None = None
    evidence_sha256_hash: str
    observed_at: dt.datetime


class FindingResponse(BaseModel):
    id: uuid.UUID
    tenant_id: uuid.UUID
    asset_id: uuid.UUID
    hostname: str | None = None
    port: int | None = None
    scheme: str | None = None
    check_id: str
    title: str
    normalized_endpoint: str
    dedup_fingerprint: str
    cve_id: str | None
    cwe_id: str | None
    severity: str
    severity_source: str
    severity_original: str
    confidence: str
    status: str
    human_review_status: str
    first_seen: dt.datetime
    last_seen: dt.datetime
    latest_evidence_sha256_hash: str | None = None
    kev_date_added: dt.date | None = None
    epss_score: float | None = None
    epss_percentile: float | None = None


class FindingDetailResponse(FindingResponse):
    scan_id: uuid.UUID | None = None
    scan_triage_status: str | None = None
    llm_explanation_json: dict[str, Any] | None = None
    redacted_evidence_snippet: dict[str, Any] | None = None
    regulatory_mappings: list[dict[str, Any]] = Field(default_factory=list)
    deterministic_explanation: str | None = None
    deterministic_remediation: str | None = None
    governance_implication: str | None = None
    observations: list[ObservationSummary] = Field(default_factory=list)


class FindingReviewUpdateRequest(BaseModel):
    human_review_status: str = Field(
        ...,
        pattern=r"^(pending|reviewed|accepted_risk|false_positive)$",
    )


class ScanJsonSummaryResponse(BaseModel):
    scan_id: uuid.UUID
    tenant_id: uuid.UUID
    status: str
    vantage_point: str
    enrichment_as_of: dt.datetime | None
    started_at: dt.datetime | None
    completed_at: dt.datetime | None
    scope_snapshot: dict[str, Any]
    severity_counts: dict[str, int]
    total_assets: int
    total_findings: int
    tool_runs: list[ToolRunResponse]
    coverage_skipped: list[dict[str, Any]]
    assets: list[dict[str, Any]]
    findings: list[FindingResponse]
