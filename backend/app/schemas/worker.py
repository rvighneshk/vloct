from __future__ import annotations

import datetime as dt
import uuid
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field


class SkipReason(str, Enum):
    CDN_WAF_THIRD_PARTY_SKIPPED = "cdn_waf_third_party_skipped"
    MODE_PASSIVE_RECON_DISABLED = "mode_passive_recon_disabled"
    NON_FQDN_DEMO_HOST = "non_fqdn_demo_host"
    DNS_NXDOMAIN_OR_UNRESOLVABLE = "dns_nxdomain_or_unresolvable"
    OUT_OF_SCOPE_OR_PRIVATE_IP = "out_of_scope_or_private_ip"
    TIMEOUT_OR_UNREACHABLE = "timeout_or_unreachable"
    RATE_LIMIT_OR_OUTPUT_CAP = "rate_limit_or_output_cap"


class SkippedTargetRecord(BaseModel):
    target: str = Field(..., max_length=512)
    reason: SkipReason
    detail: str | None = Field(default=None, max_length=512)


class WorkerClaimRequest(BaseModel):
    worker_id: str = Field(..., min_length=1, max_length=64)
    job_types: list[Literal["scan", "scope_verify", "feed_sync"]] = Field(
        default_factory=lambda: ["scan", "scope_verify"]
    )
    visibility_timeout_seconds: int = Field(default=180, ge=30, le=900)


class WorkerClaimResponse(BaseModel):
    job_id: uuid.UUID
    job_type: str
    lease_id: uuid.UUID
    lease_token: str
    firewall_grant_token: str
    passive_firewall_grant_token: str | None = None
    payload: dict[str, Any]
    visibility_timeout_at: dt.datetime


class WorkerHeartbeatRequest(BaseModel):
    extend_seconds: int = Field(default=180, ge=30, le=900)


class ToolRunIngest(BaseModel):
    tool_name: str = Field(..., min_length=1, max_length=64)
    tool_version: str = Field(..., min_length=1, max_length=64)
    exit_status: int
    targets_attempted: list[str] = Field(default_factory=list, max_length=500)
    targets_skipped: list[SkippedTargetRecord] = Field(default_factory=list, max_length=500)
    executed_check_ids: list[str] = Field(default_factory=list, max_length=2000)
    duration_ms: int = Field(default=0, ge=0)
    stderr_summary: str | None = Field(default=None, max_length=4096)
    started_at: dt.datetime | None = None
    completed_at: dt.datetime | None = None


class AssetIngest(BaseModel):
    hostname: str = Field(..., min_length=1, max_length=255)
    port: int = Field(default=0, ge=0, le=65535)
    scheme: str = Field(default="http", min_length=1, max_length=16)
    last_resolved_ip: str | None = Field(default=None, max_length=64)
    is_cdn_waf: bool = False
    cdn_provider: str | None = Field(default=None, max_length=64)
    tech_stack: list[str] = Field(default_factory=list, max_length=100)
    metadata: dict[str, Any] = Field(default_factory=dict)


class FindingIngest(BaseModel):
    hostname: str = Field(..., min_length=1, max_length=255)
    port: int = Field(default=0, ge=0, le=65535)
    scheme: str = Field(default="http", min_length=1, max_length=16)
    check_id: str = Field(..., min_length=1, max_length=128)
    title: str = Field(..., min_length=1, max_length=500)
    normalized_endpoint: str = Field(default="/", max_length=512)
    cve_id: str | None = Field(default=None, max_length=32)
    cwe_id: str | None = Field(default=None, max_length=32)
    severity: Literal["critical", "high", "medium", "low", "info"]
    confidence: Literal["verified", "detected", "inferred"] = "detected"
    template_version: str = Field(default="v1", max_length=64)
    evidence: dict[str, Any] = Field(default_factory=dict)


class WorkerIngestRequest(BaseModel):
    tool_run: ToolRunIngest
    assets: list[AssetIngest] = Field(default_factory=list, max_length=200)
    findings: list[FindingIngest] = Field(default_factory=list, max_length=250)


class WorkerIngestResponse(BaseModel):
    tool_run_id: uuid.UUID
    assets_upserted: int
    findings_upserted: int
    observations_created: int
    rejected_out_of_scope: int


class WorkerCompleteRequest(BaseModel):
    partial: bool = False
    error_summary: str | None = Field(default=None, max_length=2048)


class WorkerFailRequest(BaseModel):
    error_summary: str = Field(..., min_length=1, max_length=2048)
    retryable: bool = True


class WorkerScopeVerifyCompleteRequest(BaseModel):
    verified: bool
    detail: str | None = Field(default=None, max_length=1024)


class KevRecordIn(BaseModel):
    cve_id: str = Field(..., min_length=9, max_length=32)
    vendor_project: str = Field(default="Unknown", max_length=255)
    product: str = Field(default="Unknown", max_length=255)
    vulnerability_name: str = Field(..., max_length=500)
    date_added: dt.date
    short_description: str | None = Field(default=None, max_length=4000)
    required_action: str | None = Field(default=None, max_length=4000)
    due_date: dt.date | None = None
    known_ransomware_campaign_use: str | None = Field(default=None, max_length=64)
    catalog_version: str | None = Field(default=None, max_length=64)


class EpssRecordIn(BaseModel):
    cve_id: str = Field(..., min_length=9, max_length=32)
    epss_score: float = Field(..., ge=0.0, le=1.0)
    epss_percentile: float = Field(..., ge=0.0, le=1.0)
    model_date: dt.date


class WorkerFeedIngestRequest(BaseModel):
    kev_records: list[KevRecordIn] = Field(default_factory=list, max_length=2000)
    epss_records: list[EpssRecordIn] = Field(default_factory=list, max_length=5000)


class WorkerFeedIngestResponse(BaseModel):
    kev_upserted: int
    epss_upserted: int
    enrichment_as_of: dt.datetime | None = None

