from __future__ import annotations

import csv
import datetime as dt
import gzip
import io
import json
import re
from decimal import Decimal, InvalidOperation
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import EpssScore, KevCatalog

MAX_DECOMPRESSED_FEED_BYTES = 32 * 1024 * 1024  # 32 MiB cap
MAX_FEED_ROWS = 300_000
UPSERT_BATCH_SIZE = 500

PINNED_FEED_DOMAINS: list[dict[str, Any]] = [
    {"domain": "www.cisa.gov", "include_subdomains": False},
    {"domain": "epss.cyentia.com", "include_subdomains": False},
    {"domain": "epss.empiricalsecurity.com", "include_subdomains": False},
]

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_EPSS_DATE_RE = re.compile(r"score_date:(\d{4}-\d{2}-\d{2})")


def normalize_cve_id(raw: str | None) -> str | None:
    if not raw:
        return None
    val = raw.strip().upper()
    if not _CVE_RE.match(val):
        return None
    return val[:32]


def safe_decompress_if_gzip(raw: bytes, *, max_bytes: int = MAX_DECOMPRESSED_FEED_BYTES) -> bytes:
    """Decompress gzip payload incrementally with a hard uncompressed byte limit."""
    if len(raw) >= 2 and raw[:2] == b"\x1f\x8b":
        out = bytearray()
        with gzip.GzipFile(fileobj=io.BytesIO(raw), mode="rb") as gz:
            while True:
                chunk = gz.read(65536)
                if not chunk:
                    break
                if len(out) + len(chunk) > max_bytes:
                    raise ValueError(
                        f"Decompressed feed exceeds maximum allowed size ({max_bytes} bytes)"
                    )
                out.extend(chunk)
        return bytes(out)
    if len(raw) > max_bytes:
        raise ValueError(f"Feed payload exceeds maximum allowed size ({max_bytes} bytes)")
    return raw


def _parse_iso_date(raw: Any) -> dt.date | None:
    if raw is None:
        return None
    s = str(raw).strip()
    if not s:
        return None
    try:
        return dt.date.fromisoformat(s[:10])
    except ValueError:
        return None


def parse_kev_json_bytes(raw: bytes) -> tuple[str | None, list[dict[str, Any]]]:
    data_bytes = safe_decompress_if_gzip(raw)
    try:
        doc = json.loads(data_bytes.decode("utf-8"))
    except Exception as exc:
        raise ValueError(f"Invalid CISA KEV JSON: {exc}") from exc

    if not isinstance(doc, dict) or not isinstance(doc.get("vulnerabilities"), list):
        raise ValueError("CISA KEV JSON must contain a top-level 'vulnerabilities' list")

    catalog_version = str(doc.get("catalogVersion") or "")[:64] or None
    records: list[dict[str, Any]] = []
    seen: set[str] = set()

    for item in doc["vulnerabilities"]:
        if len(records) >= MAX_FEED_ROWS:
            break
        if not isinstance(item, dict):
            continue
        cve_id = normalize_cve_id(str(item.get("cveID") or item.get("cve_id") or ""))
        if not cve_id or cve_id in seen:
            continue
        date_added = _parse_iso_date(item.get("dateAdded") or item.get("date_added"))
        if date_added is None:
            continue
        seen.add(cve_id)
        records.append(
            {
                "cve_id": cve_id,
                "vendor_project": str(item.get("vendorProject") or item.get("vendor_project") or "Unknown")[:255],
                "product": str(item.get("product") or "Unknown")[:255],
                "vulnerability_name": str(
                    item.get("vulnerabilityName") or item.get("vulnerability_name") or cve_id
                )[:500],
                "date_added": date_added,
                "short_description": (
                    str(item.get("shortDescription") or item.get("short_description"))[:4000]
                    if (item.get("shortDescription") or item.get("short_description"))
                    else None
                ),
                "required_action": (
                    str(item.get("requiredAction") or item.get("required_action"))[:4000]
                    if (item.get("requiredAction") or item.get("required_action"))
                    else None
                ),
                "due_date": _parse_iso_date(item.get("dueDate") or item.get("due_date")),
                "known_ransomware_campaign_use": (
                    str(
                        item.get("knownRansomwareCampaignUse")
                        or item.get("known_ransomware_campaign_use")
                    )[:64]
                    if (
                        item.get("knownRansomwareCampaignUse")
                        or item.get("known_ransomware_campaign_use")
                    )
                    else None
                ),
                "catalog_version": catalog_version,
            }
        )

    return catalog_version, records


def _parse_probability(raw: Any) -> Decimal | None:
    if raw is None:
        return None
    try:
        val = Decimal(str(raw).strip()).quantize(Decimal("0.00001"))
    except (InvalidOperation, ValueError):
        return None
    if val < Decimal("0") or val > Decimal("1"):
        return None
    return val


def parse_epss_csv_bytes(raw: bytes) -> tuple[dt.date, list[dict[str, Any]]]:
    data_bytes = safe_decompress_if_gzip(raw)
    text = data_bytes.decode("utf-8", errors="replace")
    lines = text.splitlines()

    model_date = dt.datetime.now(dt.timezone.utc).date()
    data_lines: list[str] = []
    for line in lines:
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("#"):
            m = _EPSS_DATE_RE.search(stripped)
            if m:
                parsed = _parse_iso_date(m.group(1))
                if parsed is not None:
                    model_date = parsed
            continue
        data_lines.append(line)

    if not data_lines:
        raise ValueError("EPSS CSV contains no data rows")

    reader = csv.DictReader(io.StringIO("\n".join(data_lines)))
    if not reader.fieldnames:
        raise ValueError("EPSS CSV missing header row")
    field_map = {name.strip().lower(): name for name in reader.fieldnames}
    cve_col = field_map.get("cve") or field_map.get("cve_id")
    epss_col = field_map.get("epss") or field_map.get("epss_score")
    pct_col = field_map.get("percentile") or field_map.get("epss_percentile")
    if not (cve_col and epss_col and pct_col):
        raise ValueError("EPSS CSV must include cve, epss, and percentile columns")

    records: list[dict[str, Any]] = []
    seen: set[str] = set()
    for row in reader:
        if len(records) >= MAX_FEED_ROWS:
            break
        cve_id = normalize_cve_id(row.get(cve_col))
        if not cve_id or cve_id in seen:
            continue
        score = _parse_probability(row.get(epss_col))
        pct = _parse_probability(row.get(pct_col))
        if score is None or pct is None:
            continue
        seen.add(cve_id)
        records.append(
            {
                "cve_id": cve_id,
                "epss_score": score,
                "epss_percentile": pct,
                "model_date": model_date,
            }
        )

    return model_date, records


async def upsert_kev_records(
    session: AsyncSession,
    records: list[dict[str, Any]],
    *,
    now: dt.datetime | None = None,
) -> int:
    if not records:
        return 0
    ts = now or dt.datetime.now(dt.timezone.utc)
    total = 0
    for idx in range(0, len(records), UPSERT_BATCH_SIZE):
        batch = []
        for rec in records[idx : idx + UPSERT_BATCH_SIZE]:
            row = dict(rec)
            row["imported_at"] = ts
            batch.append(row)
        stmt = pg_insert(KevCatalog).values(batch)
        stmt = stmt.on_conflict_do_update(
            index_elements=["cve_id"],
            set_={
                "vendor_project": stmt.excluded.vendor_project,
                "product": stmt.excluded.product,
                "vulnerability_name": stmt.excluded.vulnerability_name,
                "date_added": stmt.excluded.date_added,
                "short_description": stmt.excluded.short_description,
                "required_action": stmt.excluded.required_action,
                "due_date": stmt.excluded.due_date,
                "known_ransomware_campaign_use": stmt.excluded.known_ransomware_campaign_use,
                "catalog_version": stmt.excluded.catalog_version,
                "imported_at": stmt.excluded.imported_at,
            },
        )
        await session.execute(stmt)
        total += len(batch)
    await session.flush()
    return total


async def upsert_epss_records(
    session: AsyncSession,
    records: list[dict[str, Any]],
    *,
    now: dt.datetime | None = None,
) -> int:
    if not records:
        return 0
    ts = now or dt.datetime.now(dt.timezone.utc)
    total = 0
    for idx in range(0, len(records), UPSERT_BATCH_SIZE):
        batch = []
        for rec in records[idx : idx + UPSERT_BATCH_SIZE]:
            row = dict(rec)
            row["imported_at"] = ts
            batch.append(row)
        stmt = pg_insert(EpssScore).values(batch)
        stmt = stmt.on_conflict_do_update(
            index_elements=["cve_id"],
            set_={
                "epss_score": stmt.excluded.epss_score,
                "epss_percentile": stmt.excluded.epss_percentile,
                "model_date": stmt.excluded.model_date,
                "imported_at": stmt.excluded.imported_at,
            },
        )
        await session.execute(stmt)
        total += len(batch)
    await session.flush()
    return total


async def get_latest_enrichment_timestamp(session: AsyncSession) -> dt.datetime | None:
    kev_max = (await session.execute(select(func.max(KevCatalog.imported_at)))).scalar_one_or_none()
    epss_max = (await session.execute(select(func.max(EpssScore.imported_at)))).scalar_one_or_none()
    candidates = [ts for ts in (kev_max, epss_max) if ts is not None]
    return max(candidates) if candidates else None


async def get_feed_status(session: AsyncSession) -> dict[str, Any]:
    kev_row = (
        await session.execute(
            select(
                func.count(KevCatalog.cve_id),
                func.max(KevCatalog.imported_at),
                func.max(KevCatalog.catalog_version),
            )
        )
    ).one()
    epss_row = (
        await session.execute(
            select(
                func.count(EpssScore.cve_id),
                func.max(EpssScore.imported_at),
                func.max(EpssScore.model_date),
            )
        )
    ).one()
    timestamps = [ts for ts in (kev_row[1], epss_row[1]) if ts is not None]
    enrichment_as_of = max(timestamps) if timestamps else None
    return {
        "kev_count": int(kev_row[0] or 0),
        "kev_last_imported_at": kev_row[1].isoformat() if kev_row[1] else None,
        "kev_catalog_version": kev_row[2],
        "epss_count": int(epss_row[0] or 0),
        "epss_last_imported_at": epss_row[1].isoformat() if epss_row[1] else None,
        "epss_model_date": epss_row[2].isoformat() if epss_row[2] else None,
        "enrichment_as_of": enrichment_as_of.isoformat() if enrichment_as_of else None,
    }
