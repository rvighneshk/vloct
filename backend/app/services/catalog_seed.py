from __future__ import annotations

import asyncio
import datetime as dt
import re
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field, model_validator
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import CheckCatalog
from app.db.session import dispose_engine, session_scope

DEFAULT_CATALOG_PATH = Path("/app/catalog/malaysia_regulatory_v1.yaml")
LOCAL_FALLBACK_CATALOG_PATH = (
    Path(__file__).resolve().parents[3] / "catalog" / "malaysia_regulatory_v1.yaml"
)

ALLOWED_LEGAL_STATUSES = ("existing_law", "published_policy", "proposed_legislation")
ALLOWED_SEVERITIES = ("critical", "high", "medium", "low", "info")
ALLOWED_AI_SERVICE_TYPES = ("inference", "vector_db", "orchestration", "ui", "saas_llm")

# Prohibited conclusive legal-verdict phrases that automated tooling must never emit.
PROHIBITED_LEGAL_VERDICT_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b(?:confirmed|constitutes|is\s+a)\s+(?:statutory\s+)?(?:personal\s+data\s+)?breach\b", re.I),
    re.compile(r"\bviolates\s+(?:the\s+)?(?:pdpa|act\s*854|act\s*709|act\s*563|cyber\s+security\s+act)\b", re.I),
    re.compile(r"\b(?:legally|statutorily)\s+non[-\s]?compliant\b", re.I),
    re.compile(r"\bis\s+non[-\s]?compliant\s+with\b", re.I),
    re.compile(r"\bin\s+(?:direct\s+)?(?:violation|breach)\s+of\s+(?:the\s+)?(?:pdpa|act\s*854|act\s*709|act\s*563)\b", re.I),
    re.compile(r"\bguilty\s+of\s+(?:an\s+)?offen[cs]e\b", re.I),
)


def find_prohibited_legal_phrases(text_value: str) -> list[str]:
    matches: list[str] = []
    for pattern in PROHIBITED_LEGAL_VERDICT_PATTERNS:
        m = pattern.search(text_value or "")
        if m:
            matches.append(m.group(0))
    return matches


class RegulatoryMappingEntry(BaseModel):
    framework_name: str = Field(..., min_length=2, max_length=255)
    provision_code: str = Field(..., min_length=2, max_length=128)
    legal_status: Literal["existing_law", "published_policy", "proposed_legislation"]
    effective_date: str | None = None
    reviewer: str = Field(..., min_length=2, max_length=255)
    mapping_version: str = Field(..., min_length=1, max_length=32)
    rationale: str = Field(default="", max_length=1000)

    @model_validator(mode="after")
    def _validate_legal_separation(self) -> "RegulatoryMappingEntry":
        if self.legal_status == "proposed_legislation" and self.effective_date is not None:
            raise ValueError(
                f"Proposed legislation '{self.framework_name}' must have effective_date=null until enacted"
            )
        if self.legal_status == "existing_law" and not self.effective_date:
            raise ValueError(
                f"Existing law '{self.framework_name}' must specify an effective_date"
            )
        bad = find_prohibited_legal_phrases(self.rationale)
        if bad:
            raise ValueError(f"Prohibited legal verdict phrase in rationale: {bad}")
        return self


class CatalogFrameworkSummary(BaseModel):
    framework_name: str
    legal_status: Literal["existing_law", "published_policy", "proposed_legislation"]
    effective_date: str | None = None
    notes: str = ""


class CatalogCheckEntry(BaseModel):
    check_id: str = Field(..., min_length=2, max_length=128)
    title: str = Field(..., min_length=2, max_length=500)
    default_severity: Literal["critical", "high", "medium", "low", "info"]
    cwe_id: str | None = Field(default=None, max_length=32)
    category: str = Field(..., min_length=2, max_length=64)
    is_shadow_ai_detector: bool = False
    ai_service_type: Literal["inference", "vector_db", "orchestration", "ui", "saas_llm"] | None = None
    deterministic_explanation: str = Field(..., min_length=10)
    deterministic_remediation: str = Field(..., min_length=10)
    governance_implication: str = Field(..., min_length=10)
    regulatory_mappings: list[RegulatoryMappingEntry] = Field(default_factory=list)

    @model_validator(mode="after")
    def _validate_check(self) -> "CatalogCheckEntry":
        if self.is_shadow_ai_detector and self.ai_service_type is None:
            raise ValueError(
                f"Shadow AI detector '{self.check_id}' must declare ai_service_type"
            )
        if not self.is_shadow_ai_detector and self.ai_service_type is not None:
            raise ValueError(
                f"Non-Shadow-AI check '{self.check_id}' must not set ai_service_type"
            )
        for field_name in (
            "deterministic_explanation",
            "deterministic_remediation",
            "governance_implication",
        ):
            bad = find_prohibited_legal_phrases(getattr(self, field_name))
            if bad:
                raise ValueError(
                    f"Prohibited legal verdict phrase in {self.check_id}.{field_name}: {bad}"
                )
        return self


class RegulatoryCatalogDocument(BaseModel):
    catalog_version: str = Field(..., min_length=2, max_length=32)
    effective_as_of: str | None = None
    default_reviewer: str = ""
    description: str = ""
    frameworks: list[CatalogFrameworkSummary] = Field(default_factory=list)
    checks: list[CatalogCheckEntry] = Field(..., min_length=1)


def resolve_catalog_path(path: Path | str | None = None) -> Path:
    if path is not None:
        return Path(path)
    if DEFAULT_CATALOG_PATH.is_file():
        return DEFAULT_CATALOG_PATH
    if LOCAL_FALLBACK_CATALOG_PATH.is_file():
        return LOCAL_FALLBACK_CATALOG_PATH
    raise FileNotFoundError(
        f"Regulatory catalog YAML not found at {DEFAULT_CATALOG_PATH} or {LOCAL_FALLBACK_CATALOG_PATH}"
    )


def load_regulatory_catalog(path: Path | str | None = None) -> RegulatoryCatalogDocument:
    catalog_path = resolve_catalog_path(path)
    raw_data = yaml.safe_load(catalog_path.read_text(encoding="utf-8"))
    if not isinstance(raw_data, dict):
        raise ValueError(f"Invalid YAML root in {catalog_path}: expected mapping")
    return RegulatoryCatalogDocument.model_validate(raw_data)


async def seed_check_catalog(
    session: AsyncSession,
    *,
    catalog_path: Path | str | None = None,
) -> dict[str, Any]:
    doc = load_regulatory_catalog(catalog_path)
    now = dt.datetime.now(dt.timezone.utc)

    upserted = 0
    shadow_ai_count = 0
    for item in doc.checks:
        mappings_json = [m.model_dump(mode="json") for m in item.regulatory_mappings]
        stmt = (
            pg_insert(CheckCatalog)
            .values(
                check_id=item.check_id,
                title=item.title,
                default_severity=item.default_severity,
                cwe_id=item.cwe_id,
                category=item.category,
                is_shadow_ai_detector=item.is_shadow_ai_detector,
                ai_service_type=item.ai_service_type,
                deterministic_explanation=item.deterministic_explanation.strip(),
                deterministic_remediation=item.deterministic_remediation.strip(),
                governance_implication=item.governance_implication.strip(),
                regulatory_mappings_json=mappings_json,
                catalog_version=doc.catalog_version,
                updated_at=now,
            )
            .on_conflict_do_update(
                index_elements=["check_id"],
                set_={
                    "title": item.title,
                    "default_severity": item.default_severity,
                    "cwe_id": item.cwe_id,
                    "category": item.category,
                    "is_shadow_ai_detector": item.is_shadow_ai_detector,
                    "ai_service_type": item.ai_service_type,
                    "deterministic_explanation": item.deterministic_explanation.strip(),
                    "deterministic_remediation": item.deterministic_remediation.strip(),
                    "governance_implication": item.governance_implication.strip(),
                    "regulatory_mappings_json": mappings_json,
                    "catalog_version": doc.catalog_version,
                    "updated_at": now,
                },
            )
        )
        await session.execute(stmt)
        upserted += 1
        if item.is_shadow_ai_detector:
            shadow_ai_count += 1

    await session.flush()
    return {
        "catalog_version": doc.catalog_version,
        "checks_upserted": upserted,
        "shadow_ai_detectors": shadow_ai_count,
        "frameworks_defined": len(doc.frameworks),
    }


async def _main() -> None:
    try:
        async with session_scope() as session:
            result = await seed_check_catalog(session)
        print(
            f"Seeded check_catalog successfully: version={result['catalog_version']} "
            f"checks={result['checks_upserted']} shadow_ai_detectors={result['shadow_ai_detectors']} "
            f"frameworks={result['frameworks_defined']}"
        )
    finally:
        await dispose_engine()


if __name__ == "__main__":
    asyncio.run(_main())
