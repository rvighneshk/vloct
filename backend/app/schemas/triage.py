from __future__ import annotations

import datetime as dt
import uuid
from typing import Any, Literal

from pydantic import BaseModel, Field


class TriageClaimRequest(BaseModel):
    worker_id: str = Field(..., min_length=1, max_length=64)
    visibility_timeout_seconds: int = Field(default=180, ge=30, le=900)


class RedactedFindingForTriage(BaseModel):
    finding_id: uuid.UUID
    check_id: str
    title: str
    target: str
    normalized_endpoint: str
    severity: str
    confidence: str
    cve_id: str | None = None
    cwe_id: str | None = None
    kev_date_added: dt.date | None = None
    epss_score: float | None = None
    is_shadow_ai: bool = False
    ai_service_type: str | None = None
    untrusted_evidence_xml: str
    redaction_counts: dict[str, int] = Field(default_factory=dict)


class TriageClaimResponse(BaseModel):
    job_id: uuid.UUID
    scan_id: uuid.UUID
    lease_id: uuid.UUID
    lease_token: str
    prompt_nonce: str
    findings: list[RedactedFindingForTriage] = Field(default_factory=list)
    visibility_timeout_at: dt.datetime


class TriageHeartbeatRequest(BaseModel):
    extend_seconds: int = Field(default=180, ge=30, le=900)


class TriageProposalIn(BaseModel):
    finding_id: str = Field(..., min_length=1, max_length=128)
    explanation: str = Field(..., max_length=4000)
    remediation: str = Field(..., max_length=4000)
    governance_note: str = Field(default="", max_length=3000)


class TriageSubmitRequest(BaseModel):
    provider_mode: Literal["mock", "openai_compatible"]
    model_name: str = Field(..., min_length=1, max_length=128)
    proposals: list[TriageProposalIn] = Field(default_factory=list, max_length=250)


class TriageAuditDecisionOut(BaseModel):
    finding_id: uuid.UUID | None
    claimed_finding_id_raw: str
    validation_outcome: str
    accepted: bool
    source: str
    rejection_reasons: list[str] = Field(default_factory=list)


class TriageSubmitResponse(BaseModel):
    job_id: uuid.UUID
    scan_id: uuid.UUID
    triage_status: str
    accepted_count: int
    fallback_count: int
    rejected_count: int
    decisions: list[TriageAuditDecisionOut] = Field(default_factory=list)


class TriageFailRequest(BaseModel):
    error_summary: str = Field(..., min_length=1, max_length=2048)
    provider_mode: Literal["mock", "openai_compatible"] = "mock"
    model_name: str = Field(default="unknown", max_length=128)
    retryable: bool = False


class TriageEnqueueResponse(BaseModel):
    scan_id: uuid.UUID
    job_id: uuid.UUID
    triage_status: str


class TriageAuditLogResponse(BaseModel):
    id: uuid.UUID
    scan_id: uuid.UUID
    finding_id: uuid.UUID | None
    claimed_finding_id_raw: str | None
    provider_mode: str
    model_name: str
    prompt_nonce: str
    redaction_counts_json: dict[str, Any]
    validation_outcome: str
    rejection_reasons_json: list[Any]
    created_at: dt.datetime
