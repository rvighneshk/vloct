from __future__ import annotations

import csv
import datetime as dt
import gzip
import io
import json
import re
from typing import Any
from urllib.parse import urlparse

import dns.resolver
import httpx

from scanner.config import get_worker_settings

MAX_FEED_DECOMPRESSED_BYTES = 32 * 1024 * 1024  # 32 MiB cap
_EPSS_DATE_RE = re.compile(r"score_date:(\d{4}-\d{2}-\d{2})")
_ALLOWED_FEED_HOSTS = {"www.cisa.gov", "epss.cyentia.com", "epss.empiricalsecurity.com"}


async def verify_scope_ownership(
    *,
    asset_or_domain: str,
    proof_method: str,
    token: str,
    pinned_map: dict[str, str],
) -> tuple[bool, str]:
    settings = get_worker_settings()
    if settings.DEMO_MODE:
        return False, "External scope verification is disabled in DEMO_MODE=true"

    if proof_method == "dns_txt":
        dns_host, dns_port_str = settings.PINNED_DNS_SERVER.split(":", 1)
        resolver = dns.resolver.Resolver(configure=False)
        resolver.nameservers = [dns_host]
        resolver.port = int(dns_port_str)
        resolver.lifetime = 5.0
        query_name = f"_strata-verify.{asset_or_domain}"
        try:
            answers = resolver.resolve(query_name, "TXT")
            for rdata in answers:
                txt_value = b"".join(rdata.strings).decode("utf-8", errors="replace").strip()
                if txt_value == token:
                    return True, f"Verified TXT record at {query_name}"
            return False, f"TXT token mismatch at {query_name}"
        except Exception as exc:
            return False, f"DNS TXT lookup failed for {query_name}: {exc}"

    if proof_method == "file_challenge":
        pinned_ip = pinned_map.get(asset_or_domain.lower())
        if not pinned_ip:
            return False, f"No pinned IP resolved for {asset_or_domain}"
        url = f"https://{pinned_ip}/.well-known/strata-verify.txt"
        try:
            async with httpx.AsyncClient(
                timeout=10.0,
                follow_redirects=False,
                verify=False,
            ) as client:
                resp = await client.get(url, headers={"Host": asset_or_domain})
                if resp.status_code == 200 and token in resp.text:
                    return True, f"Verified file challenge on {asset_or_domain} ({pinned_ip})"
                return False, f"File challenge failed with HTTP {resp.status_code}"
        except Exception as exc:
            return False, f"File challenge request error: {exc}"

    return False, f"Unsupported worker proof_method: {proof_method}"


async def _download_capped(url: str, *, max_bytes: int = MAX_FEED_DECOMPRESSED_BYTES) -> bytes:
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if parsed.scheme != "https" or host not in _ALLOWED_FEED_HOSTS:
        raise ValueError(f"Feed URL host '{host}' is not in pinned allowlist")

    buf = bytearray()
    async with httpx.AsyncClient(timeout=30.0, follow_redirects=False) as client:
        async with client.stream("GET", url) as resp:
            resp.raise_for_status()
            async for chunk in resp.aiter_bytes(65536):
                if len(buf) + len(chunk) > max_bytes:
                    raise ValueError(f"Feed download from {host} exceeded {max_bytes} byte cap")
                buf.extend(chunk)
    raw = bytes(buf)
    if len(raw) >= 2 and raw[:2] == b"\x1f\x8b":
        out = bytearray()
        with gzip.GzipFile(fileobj=io.BytesIO(raw), mode="rb") as gz:
            while True:
                chunk = gz.read(65536)
                if not chunk:
                    break
                if len(out) + len(chunk) > max_bytes:
                    raise ValueError(f"Decompressed feed from {host} exceeded {max_bytes} byte cap")
                out.extend(chunk)
        return bytes(out)
    return raw


async def fetch_connected_feeds(
    *,
    kev_url: str | None,
    epss_url: str | None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Fetch and parse CISA KEV JSON and FIRST EPSS CSV.gz inside connected mode."""
    settings = get_worker_settings()
    if settings.DEMO_MODE or settings.VANTAGE_POINT != "connected":
        raise PermissionError("Connected feed fetch is prohibited outside connected non-demo mode")

    kev_records: list[dict[str, Any]] = []
    if kev_url:
        raw_kev = await _download_capped(kev_url)
        doc = json.loads(raw_kev.decode("utf-8"))
        catalog_version = str(doc.get("catalogVersion") or "")[:64] or None
        for item in doc.get("vulnerabilities", []):
            if not isinstance(item, dict):
                continue
            cve_id = str(item.get("cveID") or "").strip().upper()
            date_added = str(item.get("dateAdded") or "").strip()[:10]
            if not cve_id or not date_added:
                continue
            kev_records.append(
                {
                    "cve_id": cve_id,
                    "vendor_project": str(item.get("vendorProject") or "Unknown")[:255],
                    "product": str(item.get("product") or "Unknown")[:255],
                    "vulnerability_name": str(item.get("vulnerabilityName") or cve_id)[:500],
                    "date_added": date_added,
                    "short_description": str(item.get("shortDescription") or "")[:4000] or None,
                    "required_action": str(item.get("requiredAction") or "")[:4000] or None,
                    "due_date": str(item.get("dueDate") or "").strip()[:10] or None,
                    "known_ransomware_campaign_use": str(
                        item.get("knownRansomwareCampaignUse") or ""
                    )[:64]
                    or None,
                    "catalog_version": catalog_version,
                }
            )

    epss_records: list[dict[str, Any]] = []
    if epss_url:
        raw_epss = await _download_capped(epss_url)
        text = raw_epss.decode("utf-8", errors="replace")
        model_date = dt.datetime.now(dt.timezone.utc).date().isoformat()
        data_lines: list[str] = []
        for line in text.splitlines():
            s = line.strip()
            if not s:
                continue
            if s.startswith("#"):
                m = _EPSS_DATE_RE.search(s)
                if m:
                    model_date = m.group(1)
                continue
            data_lines.append(line)
        reader = csv.DictReader(io.StringIO("\n".join(data_lines)))
        for row in reader:
            cve_id = str(row.get("cve") or "").strip().upper()
            if not cve_id:
                continue
            try:
                epss_val = float(row["epss"])
                pct_val = float(row["percentile"])
            except (KeyError, TypeError, ValueError):
                continue
            epss_records.append(
                {
                    "cve_id": cve_id,
                    "epss_score": epss_val,
                    "epss_percentile": pct_val,
                    "model_date": model_date,
                }
            )

    return kev_records, epss_records


def get_pinned_resolvers_path() -> str:
    settings = get_worker_settings()
    path = "/tmp/pinned_resolvers.txt"
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(f"{settings.PINNED_DNS_SERVER}\n")
    return path


def sanitize_header_map(raw: Any) -> dict[str, str]:
    if not isinstance(raw, dict):
        return {}
    out: dict[str, str] = {}
    for k, v in list(raw.items())[:30]:
        out[str(k)[:100]] = str(v)[:300]
    return out
