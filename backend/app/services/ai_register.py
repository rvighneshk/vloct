from __future__ import annotations

import csv
import datetime as dt
import io
import re
import uuid
from typing import Any

from sqlalchemy import func, select, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import AiAssetRegister, Asset, CheckCatalog, Finding
from app.schemas.ai_register import (
    AiAssetCreateRequest,
    AiAssetCsvImportError,
    AiAssetCsvImportResponse,
    AiAssetResponse,
    AiAssetSummaryCounts,
    AiAssetUpdateRequest,
)

MAX_CSV_UPLOAD_BYTES = 2 * 1024 * 1024  # 2 MiB
MAX_CSV_ROWS = 2000

VALID_SERVICE_TYPES = frozenset({"inference", "vector_db", "orchestration", "ui", "saas_llm"})
VALID_GOVERNANCE_STATUSES = frozenset({"registered", "pending_review", "unverified"})

# Built-in fallback mapping so Shadow AI auto-discovery still works even before catalog_seed runs.
BUILTIN_SHADOW_AI_DETECTORS: dict[str, tuple[str, str]] = {
    "ai-ollama-unauth-api": ("Ollama LLM Inference API", "inference"),
    "ai-vllm-openai-models": ("vLLM OpenAI-Compatible Inference API", "inference"),
    "ai-gradio-config-exposure": ("Gradio AI Web Interface", "ui"),
    "ai-langserve-openapi": ("LangServe LLM Orchestration API", "orchestration"),
    "ai-qdrant-collections-unauth": ("Qdrant Vector Database", "vector_db"),
}

_FORMULA_PREFIX_CHARS = ("=", "+", "-", "@", "\t", "\r")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def neutralize_csv_cell(raw_value: str | None, *, max_length: int | None = None) -> str:
    """Sanitize a CSV cell and neutralize spreadsheet formula injection payloads.

    Strips ASCII control characters and prepends a leading apostrophe to any cell
    starting with formula trigger characters (=, +, -, @, tab, CR) so exported or
    downstream spreadsheet tools treat the value strictly as literal text.
    """
    if raw_value is None:
        return ""
    cleaned = _CONTROL_CHAR_RE.sub("", str(raw_value))
    # Strip leading whitespace/tabs/CR before checking formula triggers
    ltrimmed = cleaned.lstrip(" \t\r\n")
    if ltrimmed and ltrimmed[0] in _FORMULA_PREFIX_CHARS:
        cleaned = "'" + ltrimmed.strip()
    else:
        cleaned = cleaned.strip()
    if max_length is not None and len(cleaned) > max_length:
        cleaned = cleaned[:max_length]
    return cleaned


def to_ai_asset_response(row: AiAssetRegister) -> AiAssetResponse:
    return AiAssetResponse(
        id=row.id,
        tenant_id=row.tenant_id,
        service_name=row.service_name,
        service_type=row.service_type,  # type: ignore[arg-type]
        discovery_source=row.discovery_source,  # type: ignore[arg-type]
        host_asset_id=row.host_asset_id,
        external_endpoint=row.external_endpoint,
        business_owner=row.business_owner,
        technical_owner=row.technical_owner,
        hosting_location=row.hosting_location,
        data_classification=row.data_classification,
        approved_use_case=row.approved_use_case,
        governance_status=row.governance_status,  # type: ignore[arg-type]
        source_finding_id=row.source_finding_id,
        last_verified_at=row.last_verified_at,
        created_at=row.created_at,
        updated_at=row.updated_at,
    )


def compute_ai_register_summary(rows: list[AiAssetRegister]) -> AiAssetSummaryCounts:
    by_source = {"nuclei_auto": 0, "csv_import": 0, "manual": 0}
    by_type = {"inference": 0, "vector_db": 0, "orchestration": 0, "ui": 0, "saas_llm": 0}
    unverified = 0
    pending_review = 0
    registered = 0

    for r in rows:
        if r.discovery_source in by_source:
            by_source[r.discovery_source] += 1
        if r.service_type in by_type:
            by_type[r.service_type] += 1
        if r.governance_status == "unverified":
            unverified += 1
        elif r.governance_status == "pending_review":
            pending_review += 1
        elif r.governance_status == "registered":
            registered += 1

    return AiAssetSummaryCounts(
        total=len(rows),
        unverified=unverified,
        pending_review=pending_review,
        registered=registered,
        by_source=by_source,
        by_service_type=by_type,
    )


async def upsert_auto_discovered_ai_asset(
    session: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    asset: Asset,
    finding: Finding,
    catalog_entry: CheckCatalog | None,
    now: dt.datetime,
) -> AiAssetRegister | None:
    """Auto-upsert a Shadow AI finding into ai_asset_register as discovery_source='nuclei_auto'.

    Initial governance_status is 'unverified'. Subsequent re-scans update last_verified_at,
    external_endpoint, and source_finding_id without clobbering human governance sign-off.
    """
    service_type: str | None = None
    label: str | None = None

    if catalog_entry is not None and catalog_entry.is_shadow_ai_detector and catalog_entry.ai_service_type:
        service_type = catalog_entry.ai_service_type
        label = catalog_entry.title
    elif finding.check_id in BUILTIN_SHADOW_AI_DETECTORS:
        label, service_type = BUILTIN_SHADOW_AI_DETECTORS[finding.check_id]

    if not service_type or service_type not in VALID_SERVICE_TYPES:
        return None

    host_port = f"{asset.hostname}:{asset.port}" if asset.port else asset.hostname
    service_name = f"{label} ({host_port})"[:255]
    external_endpoint = f"{asset.scheme}://{host_port}{finding.normalized_endpoint}"[:512]

    stmt = (
        pg_insert(AiAssetRegister)
        .values(
            id=uuid.uuid4(),
            tenant_id=tenant_id,
            service_name=service_name,
            service_type=service_type,
            discovery_source="nuclei_auto",
            host_asset_id=asset.id,
            external_endpoint=external_endpoint,
            business_owner=None,
            technical_owner=None,
            hosting_location="external_discovered",
            data_classification="unclassified",
            approved_use_case=None,
            governance_status="unverified",
            source_finding_id=finding.id,
            last_verified_at=now,
            created_at=now,
            updated_at=now,
        )
        .on_conflict_do_update(
            index_elements=["tenant_id", "host_asset_id", "service_type"],
            index_where=text("discovery_source = 'nuclei_auto' AND host_asset_id IS NOT NULL"),
            set_={
                "external_endpoint": external_endpoint,
                "source_finding_id": finding.id,
                "last_verified_at": now,
                "updated_at": now,
            },
        )
        .returning(AiAssetRegister)
    )
    res = await session.execute(stmt)
    return res.scalar_one()


async def create_manual_ai_asset(
    session: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    payload: AiAssetCreateRequest,
) -> AiAssetRegister:
    now = dt.datetime.now(dt.timezone.utc)
    clean_name = neutralize_csv_cell(payload.service_name, max_length=255)
    if len(clean_name) < 2:
        raise ValueError("service_name must contain at least 2 characters")

    # Enforce uniqueness across manual/csv_import namespace cleanly before insert
    existing_res = await session.execute(
        select(AiAssetRegister).where(
            AiAssetRegister.tenant_id == tenant_id,
            func.lower(AiAssetRegister.service_name) == clean_name.lower(),
            AiAssetRegister.service_type == payload.service_type,
            AiAssetRegister.discovery_source.in_(["csv_import", "manual"]),
        )
    )
    if existing_res.scalar_one_or_none() is not None:
        raise FileExistsError(
            f"AI asset '{clean_name}' ({payload.service_type}) already exists in manual/CSV register"
        )

    row = AiAssetRegister(
        id=uuid.uuid4(),
        tenant_id=tenant_id,
        service_name=clean_name,
        service_type=payload.service_type,
        discovery_source="manual",
        host_asset_id=None,
        external_endpoint=neutralize_csv_cell(payload.external_endpoint, max_length=512) or None,
        business_owner=neutralize_csv_cell(payload.business_owner, max_length=255) or None,
        technical_owner=neutralize_csv_cell(payload.technical_owner, max_length=255) or None,
        hosting_location=neutralize_csv_cell(payload.hosting_location, max_length=128) or "unknown",
        data_classification=neutralize_csv_cell(payload.data_classification, max_length=32) or "unclassified",
        approved_use_case=neutralize_csv_cell(payload.approved_use_case, max_length=4000) or None,
        governance_status=payload.governance_status,
        source_finding_id=None,
        last_verified_at=now,
        created_at=now,
        updated_at=now,
    )
    session.add(row)
    await session.flush()
    return row


async def update_ai_asset(
    session: AsyncSession,
    *,
    row: AiAssetRegister,
    payload: AiAssetUpdateRequest,
) -> AiAssetRegister:
    now = dt.datetime.now(dt.timezone.utc)
    if payload.service_name is not None:
        clean_name = neutralize_csv_cell(payload.service_name, max_length=255)
        if len(clean_name) < 2:
            raise ValueError("service_name must contain at least 2 characters")
        row.service_name = clean_name
    if payload.external_endpoint is not None:
        row.external_endpoint = neutralize_csv_cell(payload.external_endpoint, max_length=512) or None
    if payload.business_owner is not None:
        row.business_owner = neutralize_csv_cell(payload.business_owner, max_length=255) or None
    if payload.technical_owner is not None:
        row.technical_owner = neutralize_csv_cell(payload.technical_owner, max_length=255) or None
    if payload.hosting_location is not None:
        row.hosting_location = neutralize_csv_cell(payload.hosting_location, max_length=128) or "unknown"
    if payload.data_classification is not None:
        row.data_classification = neutralize_csv_cell(payload.data_classification, max_length=32) or "unclassified"
    if payload.approved_use_case is not None:
        row.approved_use_case = neutralize_csv_cell(payload.approved_use_case, max_length=4000) or None
    if payload.governance_status is not None:
        row.governance_status = payload.governance_status
    row.last_verified_at = now
    row.updated_at = now
    await session.flush()
    return row


async def import_ai_register_csv(
    session: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    raw_bytes: bytes,
) -> AiAssetCsvImportResponse:
    if len(raw_bytes) > MAX_CSV_UPLOAD_BYTES:
        raise ValueError(f"CSV upload exceeds maximum allowed size of {MAX_CSV_UPLOAD_BYTES} bytes")

    try:
        text_data = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValueError("CSV file must be valid UTF-8 encoded text") from exc

    reader = csv.DictReader(io.StringIO(text_data))
    if not reader.fieldnames:
        raise ValueError("CSV file is missing a header row")

    normalized_headers = [h.strip().lower() for h in reader.fieldnames if h is not None]
    if "service_name" not in normalized_headers or "service_type" not in normalized_headers:
        raise ValueError("CSV header must include required columns: service_name, service_type")

    now = dt.datetime.now(dt.timezone.utc)
    errors: list[AiAssetCsvImportError] = []
    imported_rows: list[AiAssetRegister] = []
    rows_skipped = 0

    for idx, raw_row in enumerate(reader, start=2):
        if idx - 1 > MAX_CSV_ROWS:
            errors.append(
                AiAssetCsvImportError(
                    row_number=idx,
                    error=f"Exceeded maximum CSV row limit ({MAX_CSV_ROWS}); remaining rows ignored",
                )
            )
            break

        # Normalize keys to lowercase stripped names
        row_map: dict[str, str] = {
            str(k).strip().lower(): (str(v) if v is not None else "")
            for k, v in raw_row.items()
            if k is not None
        }
        if not any(v.strip() for v in row_map.values()):
            continue

        service_name = neutralize_csv_cell(row_map.get("service_name"), max_length=255)
        service_type = (row_map.get("service_type") or "").strip().lower()
        governance_status = (row_map.get("governance_status") or "pending_review").strip().lower()

        if len(service_name) < 2:
            rows_skipped += 1
            errors.append(
                AiAssetCsvImportError(row_number=idx, error="service_name is required (min 2 chars)")
            )
            continue
        if service_type not in VALID_SERVICE_TYPES:
            rows_skipped += 1
            errors.append(
                AiAssetCsvImportError(
                    row_number=idx,
                    error=f"Invalid service_type '{service_type}'; allowed: {sorted(VALID_SERVICE_TYPES)}",
                )
            )
            continue
        if governance_status not in VALID_GOVERNANCE_STATUSES:
            rows_skipped += 1
            errors.append(
                AiAssetCsvImportError(
                    row_number=idx,
                    error=(
                        f"Invalid governance_status '{governance_status}'; "
                        f"allowed: {sorted(VALID_GOVERNANCE_STATUSES)}"
                    ),
                )
            )
            continue

        external_endpoint = neutralize_csv_cell(row_map.get("external_endpoint"), max_length=512) or None
        business_owner = neutralize_csv_cell(row_map.get("business_owner"), max_length=255) or None
        technical_owner = neutralize_csv_cell(row_map.get("technical_owner"), max_length=255) or None
        hosting_location = neutralize_csv_cell(row_map.get("hosting_location"), max_length=128) or "unknown"
        data_classification = (
            neutralize_csv_cell(row_map.get("data_classification"), max_length=32) or "unclassified"
        )
        approved_use_case = neutralize_csv_cell(row_map.get("approved_use_case"), max_length=4000) or None

        stmt = (
            pg_insert(AiAssetRegister)
            .values(
                id=uuid.uuid4(),
                tenant_id=tenant_id,
                service_name=service_name,
                service_type=service_type,
                discovery_source="csv_import",
                host_asset_id=None,
                external_endpoint=external_endpoint,
                business_owner=business_owner,
                technical_owner=technical_owner,
                hosting_location=hosting_location,
                data_classification=data_classification,
                approved_use_case=approved_use_case,
                governance_status=governance_status,
                source_finding_id=None,
                last_verified_at=now,
                created_at=now,
                updated_at=now,
            )
            .on_conflict_do_update(
                index_elements=[
                    AiAssetRegister.tenant_id,
                    func.lower(AiAssetRegister.service_name),
                    AiAssetRegister.service_type,
                ],
                index_where=text("discovery_source IN ('csv_import', 'manual')"),
                set_={
                    "service_name": service_name,
                    "external_endpoint": external_endpoint,
                    "business_owner": business_owner,
                    "technical_owner": technical_owner,
                    "hosting_location": hosting_location,
                    "data_classification": data_classification,
                    "approved_use_case": approved_use_case,
                    "governance_status": governance_status,
                    "last_verified_at": now,
                    "updated_at": now,
                },
            )
            .returning(AiAssetRegister)
        )
        res = await session.execute(stmt)
        imported_rows.append(res.scalar_one())

    await session.flush()
    return AiAssetCsvImportResponse(
        imported_count=len(imported_rows),
        rows_skipped=rows_skipped,
        errors=errors,
        items=[to_ai_asset_response(r) for r in imported_rows],
    )
