from __future__ import annotations

import datetime as dt
import uuid
from decimal import Decimal
from typing import Any

from sqlalchemy import (
    Boolean,
    Date,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Integer,
    LargeBinary,
    Numeric,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


class Tenant(Base):
    __tablename__ = "tenants"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    slug: Mapped[str] = mapped_column(String(100), unique=True, nullable=False)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class User(Base):
    __tablename__ = "users"
    __table_args__ = (UniqueConstraint("id", "tenant_id", name="uq_users_id_tenant"),)

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
    )
    email: Mapped[str] = mapped_column(String(255), unique=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(32), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class ScopeAuthorization(Base):
    __tablename__ = "scope_authorization"
    __table_args__ = (
        UniqueConstraint("id", "tenant_id", name="uq_scope_id_tenant"),
        ForeignKeyConstraint(["confirmed_by_user_id", "tenant_id"], ["users.id", "users.tenant_id"]),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
    )
    asset_or_domain: Mapped[str] = mapped_column(String(255), nullable=False)
    include_subdomains: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    proof_method: Mapped[str] = mapped_column(String(32), nullable=False)
    token: Mapped[str] = mapped_column(String(128), nullable=False)
    verification_status: Mapped[str] = mapped_column(String(24), nullable=False, default="pending")
    verified_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    ttl_expires_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    confirmed_by_user_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class Scan(Base):
    __tablename__ = "scans"
    __table_args__ = (
        UniqueConstraint("id", "tenant_id", name="uq_scans_id_tenant"),
        ForeignKeyConstraint(["created_by_user_id", "tenant_id"], ["users.id", "users.tenant_id"]),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
    )
    vantage_point: Mapped[str] = mapped_column(String(32), nullable=False)
    scope_snapshot_json: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    enrichment_as_of: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="queued")
    triage_status: Mapped[str] = mapped_column(String(32), nullable=False, default="not_requested")
    created_by_user_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    started_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    error_summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class ToolRun(Base):
    __tablename__ = "tool_runs"
    __table_args__ = (
        UniqueConstraint("id", "tenant_id", name="uq_tool_runs_id_tenant"),
        ForeignKeyConstraint(["scan_id", "tenant_id"], ["scans.id", "scans.tenant_id"], ondelete="CASCADE"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    scan_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    tool_name: Mapped[str] = mapped_column(String(64), nullable=False)
    tool_version: Mapped[str] = mapped_column(String(64), nullable=False)
    exit_status: Mapped[int] = mapped_column(Integer, nullable=False)
    targets_attempted: Mapped[list[Any]] = mapped_column(JSONB, nullable=False, default=list)
    targets_skipped_json: Mapped[list[Any]] = mapped_column(JSONB, nullable=False, default=list)
    executed_check_ids_json: Mapped[list[Any]] = mapped_column(JSONB, nullable=False, default=list)
    duration_ms: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    stderr_summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    started_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    completed_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class Asset(Base):
    __tablename__ = "assets"
    __table_args__ = (
        UniqueConstraint("tenant_id", "hostname", "port", "scheme", name="uq_assets_natural"),
        UniqueConstraint("id", "tenant_id", name="uq_assets_id_tenant"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
    )
    hostname: Mapped[str] = mapped_column(String(255), nullable=False)
    port: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    scheme: Mapped[str] = mapped_column(String(16), nullable=False, default="dns")
    last_resolved_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    is_cdn_waf: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    cdn_provider: Mapped[str | None] = mapped_column(String(64), nullable=True)
    tech_stack_json: Mapped[list[Any]] = mapped_column(JSONB, nullable=False, default=list)
    metadata_json: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    first_seen: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    last_seen: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class CheckCatalog(Base):
    __tablename__ = "check_catalog"

    check_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    title: Mapped[str] = mapped_column(String(500), nullable=False)
    default_severity: Mapped[str] = mapped_column(String(16), nullable=False)
    cwe_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    category: Mapped[str] = mapped_column(String(64), nullable=False)
    is_shadow_ai_detector: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    ai_service_type: Mapped[str | None] = mapped_column(String(32), nullable=True)
    deterministic_explanation: Mapped[str] = mapped_column(Text, nullable=False)
    deterministic_remediation: Mapped[str] = mapped_column(Text, nullable=False)
    governance_implication: Mapped[str] = mapped_column(Text, nullable=False)
    regulatory_mappings_json: Mapped[list[Any]] = mapped_column(JSONB, nullable=False, default=list)
    catalog_version: Mapped[str] = mapped_column(String(32), nullable=False)
    updated_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class Finding(Base):
    __tablename__ = "findings"
    __table_args__ = (
        UniqueConstraint("tenant_id", "dedup_fingerprint", name="uq_findings_tenant_dedup"),
        UniqueConstraint("id", "tenant_id", name="uq_findings_id_tenant"),
        ForeignKeyConstraint(["asset_id", "tenant_id"], ["assets.id", "assets.tenant_id"], ondelete="CASCADE"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    asset_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    check_id: Mapped[str] = mapped_column(String(128), nullable=False)
    title: Mapped[str] = mapped_column(String(500), nullable=False)
    normalized_endpoint: Mapped[str] = mapped_column(String(512), nullable=False, default="/")
    dedup_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    cve_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    cwe_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    severity_source: Mapped[str] = mapped_column(String(32), nullable=False)
    severity_original: Mapped[str] = mapped_column(String(16), nullable=False)
    confidence: Mapped[str] = mapped_column(String(16), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="open")
    human_review_status: Mapped[str] = mapped_column(String(24), nullable=False, default="pending")
    llm_explanation_json: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    first_seen: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    last_seen: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class FindingObservation(Base):
    __tablename__ = "finding_observations"
    __table_args__ = (
        UniqueConstraint("scan_id", "tool_run_id", "finding_id", name="uq_obs_scan_tool_finding"),
        ForeignKeyConstraint(["finding_id", "tenant_id"], ["findings.id", "findings.tenant_id"], ondelete="CASCADE"),
        ForeignKeyConstraint(["scan_id", "tenant_id"], ["scans.id", "scans.tenant_id"], ondelete="CASCADE"),
        ForeignKeyConstraint(["tool_run_id", "tenant_id"], ["tool_runs.id", "tool_runs.tenant_id"], ondelete="CASCADE"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    finding_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    scan_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    tool_run_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    template_version: Mapped[str] = mapped_column(String(64), nullable=False, default="v1")
    kev_date_added: Mapped[dt.date | None] = mapped_column(Date, nullable=True)
    epss_score: Mapped[Decimal | None] = mapped_column(Numeric(6, 5), nullable=True)
    epss_percentile: Mapped[Decimal | None] = mapped_column(Numeric(6, 5), nullable=True)
    encrypted_evidence_blob: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    evidence_sha256_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    observed_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class JobQueue(Base):
    __tablename__ = "job_queue"
    __table_args__ = (
        ForeignKeyConstraint(["scan_id", "tenant_id"], ["scans.id", "scans.tenant_id"], ondelete="CASCADE"),
        ForeignKeyConstraint(
            ["scope_id", "tenant_id"],
            ["scope_authorization.id", "scope_authorization.tenant_id"],
            ondelete="CASCADE",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=True
    )
    scan_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    scope_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    job_type: Mapped[str] = mapped_column(String(24), nullable=False)
    priority: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    payload_json: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="queued")
    attempt_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    max_attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=3)
    lease_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    worker_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    available_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    started_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    heartbeat_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    visibility_timeout_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class KevCatalog(Base):
    __tablename__ = "kev_catalog"

    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    vendor_project: Mapped[str] = mapped_column(String(255), nullable=False)
    product: Mapped[str] = mapped_column(String(255), nullable=False)
    vulnerability_name: Mapped[str] = mapped_column(String(500), nullable=False)
    date_added: Mapped[dt.date] = mapped_column(Date, nullable=False)
    short_description: Mapped[str | None] = mapped_column(Text, nullable=True)
    required_action: Mapped[str | None] = mapped_column(Text, nullable=True)
    due_date: Mapped[dt.date | None] = mapped_column(Date, nullable=True)
    known_ransomware_campaign_use: Mapped[str | None] = mapped_column(String(64), nullable=True)
    catalog_version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    imported_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class EpssScore(Base):
    __tablename__ = "epss_scores"

    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    epss_score: Mapped[Decimal] = mapped_column(Numeric(6, 5), nullable=False)
    epss_percentile: Mapped[Decimal] = mapped_column(Numeric(6, 5), nullable=False)
    model_date: Mapped[dt.date] = mapped_column(Date, nullable=False)
    imported_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class AiAssetRegister(Base):
    __tablename__ = "ai_asset_register"
    __table_args__ = (
        ForeignKeyConstraint(
            ["host_asset_id", "tenant_id"],
            ["assets.id", "assets.tenant_id"],
        ),
        ForeignKeyConstraint(
            ["source_finding_id", "tenant_id"],
            ["findings.id", "findings.tenant_id"],
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
    )
    service_name: Mapped[str] = mapped_column(String(255), nullable=False)
    service_type: Mapped[str] = mapped_column(String(32), nullable=False)
    discovery_source: Mapped[str] = mapped_column(String(24), nullable=False)
    host_asset_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    external_endpoint: Mapped[str | None] = mapped_column(String(512), nullable=True)
    business_owner: Mapped[str | None] = mapped_column(String(255), nullable=True)
    technical_owner: Mapped[str | None] = mapped_column(String(255), nullable=True)
    hosting_location: Mapped[str] = mapped_column(String(128), nullable=False, default="unknown")
    data_classification: Mapped[str] = mapped_column(String(32), nullable=False, default="unclassified")
    approved_use_case: Mapped[str | None] = mapped_column(Text, nullable=True)
    governance_status: Mapped[str] = mapped_column(String(24), nullable=False, default="unverified")
    source_finding_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    last_verified_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class TriageAuditLog(Base):
    __tablename__ = "triage_audit_log"
    __table_args__ = (
        ForeignKeyConstraint(
            ["scan_id", "tenant_id"],
            ["scans.id", "scans.tenant_id"],
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["finding_id", "tenant_id"],
            ["findings.id", "findings.tenant_id"],
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
    )
    scan_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    finding_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    claimed_finding_id_raw: Mapped[str | None] = mapped_column(String(128), nullable=True)
    provider_mode: Mapped[str] = mapped_column(String(24), nullable=False)
    model_name: Mapped[str] = mapped_column(String(128), nullable=False)
    prompt_nonce: Mapped[str] = mapped_column(String(64), nullable=False)
    redaction_counts_json: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    validation_outcome: Mapped[str] = mapped_column(String(32), nullable=False)
    rejection_reasons_json: Mapped[list[Any]] = mapped_column(JSONB, nullable=False, default=list)
    explanation_json: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


