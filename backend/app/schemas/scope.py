from __future__ import annotations

import datetime as dt
import uuid
from typing import Literal

from pydantic import BaseModel, Field


class ScopeCreateRequest(BaseModel):
    asset_or_domain: str = Field(..., min_length=1, max_length=255)
    include_subdomains: bool = False
    proof_method: Literal["dns_txt", "file_challenge", "manual_attestation", "demo_mode"]
    ttl_hours: int = Field(default=72, ge=1, le=2160)


class ScopeResponse(BaseModel):
    id: uuid.UUID
    tenant_id: uuid.UUID
    asset_or_domain: str
    include_subdomains: bool
    proof_method: str
    token: str
    verification_status: str
    verified_at: dt.datetime | None
    ttl_expires_at: dt.datetime
    revoked_at: dt.datetime | None
    confirmed_by_user_id: uuid.UUID
    created_at: dt.datetime


class ScopeVerifyEnqueuedResponse(BaseModel):
    scope_id: uuid.UUID
    job_id: uuid.UUID
    status: str
