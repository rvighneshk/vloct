from __future__ import annotations

import datetime as dt
import uuid
from typing import Literal

from pydantic import BaseModel, Field

AiServiceType = Literal["inference", "vector_db", "orchestration", "ui", "saas_llm"]
AiDiscoverySource = Literal["nuclei_auto", "csv_import", "manual"]
AiGovernanceStatus = Literal["registered", "pending_review", "unverified"]


class AiAssetCreateRequest(BaseModel):
    service_name: str = Field(..., min_length=2, max_length=255)
    service_type: AiServiceType
    external_endpoint: str | None = Field(default=None, max_length=512)
    business_owner: str | None = Field(default=None, max_length=255)
    technical_owner: str | None = Field(default=None, max_length=255)
    hosting_location: str = Field(default="unknown", min_length=1, max_length=128)
    data_classification: str = Field(default="unclassified", min_length=1, max_length=32)
    approved_use_case: str | None = Field(default=None, max_length=4000)
    governance_status: AiGovernanceStatus = "pending_review"


class AiAssetUpdateRequest(BaseModel):
    service_name: str | None = Field(default=None, min_length=2, max_length=255)
    external_endpoint: str | None = Field(default=None, max_length=512)
    business_owner: str | None = Field(default=None, max_length=255)
    technical_owner: str | None = Field(default=None, max_length=255)
    hosting_location: str | None = Field(default=None, min_length=1, max_length=128)
    data_classification: str | None = Field(default=None, min_length=1, max_length=32)
    approved_use_case: str | None = Field(default=None, max_length=4000)
    governance_status: AiGovernanceStatus | None = None


class AiAssetResponse(BaseModel):
    id: uuid.UUID
    tenant_id: uuid.UUID
    service_name: str
    service_type: AiServiceType
    discovery_source: AiDiscoverySource
    host_asset_id: uuid.UUID | None
    external_endpoint: str | None
    business_owner: str | None
    technical_owner: str | None
    hosting_location: str
    data_classification: str
    approved_use_case: str | None
    governance_status: AiGovernanceStatus
    source_finding_id: uuid.UUID | None
    last_verified_at: dt.datetime
    created_at: dt.datetime
    updated_at: dt.datetime


class AiAssetSummaryCounts(BaseModel):
    total: int = 0
    unverified: int = 0
    pending_review: int = 0
    registered: int = 0
    by_source: dict[str, int] = Field(default_factory=dict)
    by_service_type: dict[str, int] = Field(default_factory=dict)


class AiAssetListResponse(BaseModel):
    summary: AiAssetSummaryCounts
    items: list[AiAssetResponse] = Field(default_factory=list)


class AiAssetCsvImportError(BaseModel):
    row_number: int
    error: str


class AiAssetCsvImportResponse(BaseModel):
    imported_count: int
    rows_skipped: int
    errors: list[AiAssetCsvImportError] = Field(default_factory=list)
    items: list[AiAssetResponse] = Field(default_factory=list)
