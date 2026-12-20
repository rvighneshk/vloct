from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from scanner.config import get_worker_settings
from scanner.runner import detect_tool_version, run_jsonl_command
from scanner.stages.scope_and_feeds import get_pinned_resolvers_path

VALID_SEVERITIES = {"critical", "high", "medium", "low", "info"}


@dataclass
class NucleiStageResult:
    tool_run: dict[str, Any]
    findings: list[dict[str, Any]] = field(default_factory=list)


def _normalize_severity(raw: Any) -> str:
    val = str(raw or "info").strip().lower()
    if val in VALID_SEVERITIES:
        return val
    return "info"


def _extract_first_id(raw: Any) -> str | None:
    if isinstance(raw, list) and raw:
        return str(raw[0])[:32]
    if isinstance(raw, str) and raw.strip():
        return raw.strip()[:32]
    return None


def _list_template_ids(dirs: list[str]) -> list[str]:
    ids: list[str] = []
    for d in dirs:
        p = Path(d)
        if not p.is_dir():
            continue
        for yml in sorted(p.rglob("*.yaml")):
            ids.append(yml.stem)
            if len(ids) >= 1000:
                return ids
    return ids


async def run_nuclei_stage(live_urls: list[str]) -> NucleiStageResult:
    settings = get_worker_settings()
    version = await detect_tool_version("nuclei")
    resolvers_path = get_pinned_resolvers_path()
    started_at = dt.datetime.now(dt.timezone.utc)

    template_dirs: list[str] = []
    if settings.DEMO_MODE and Path("/opt/custom-templates/demo").is_dir():
        template_dirs.append("/opt/custom-templates/demo")
    if Path("/opt/custom-templates/shadow_ai").is_dir():
        template_dirs.append("/opt/custom-templates/shadow_ai")
    if Path("/opt/nuclei-templates/http/misconfiguration").is_dir():
        template_dirs.append("/opt/nuclei-templates/http/misconfiguration")
    if Path("/opt/nuclei-templates/http/cves").is_dir():
        template_dirs.append("/opt/nuclei-templates/http/cves")

    executed_check_ids = _list_template_ids(template_dirs)

    targets_attempted: list[str] = []
    targets_skipped: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    stderr_parts: list[str] = []
    total_duration_ms = 0
    worst_exit_status = 0

    concurrency = "5" if settings.DEMO_MODE else "10"
    bulk_size = "5" if settings.DEMO_MODE else "10"
    rate_limit = "25" if settings.DEMO_MODE else "50"

    for live_url in live_urls:
        targets_attempted.append(live_url)
        cmd = [
            "nuclei",
            "-u",
            live_url,
            "-resolvers",
            resolvers_path,
            "-jsonl",
            "-silent",
            "-nc",
            "-duc",
            "-ni",
            "-fhr",
            "-mr",
            "2",
            "-headless=false",
            "-code=false",
            "-c",
            concurrency,
            "-bs",
            bulk_size,
            "-rl",
            rate_limit,
            "-timeout",
            "8",
            "-retries",
            "1",
        ]
        for tdir in template_dirs:
            cmd.extend(["-t", tdir])
        if not settings.DEMO_MODE:
            cmd.append("-lna")

        res = await run_jsonl_command(cmd, timeout_seconds=180)
        total_duration_ms += res.duration_ms
        if res.exit_status != 0:
            worst_exit_status = res.exit_status
        if res.stderr_summary:
            stderr_parts.append(res.stderr_summary)

        if res.timed_out:
            targets_skipped.append(
                {
                    "target": live_url,
                    "reason": "timeout_or_unreachable",
                    "detail": "nuclei exceeded timeout on target",
                }
            )
            continue

        if res.truncated:
            targets_skipped.append(
                {
                    "target": live_url,
                    "reason": "rate_limit_or_output_cap",
                    "detail": "nuclei output truncated at memory safety cap",
                }
            )

        parsed_base = urlparse(live_url)
        base_scheme = (parsed_base.scheme or "http").lower()
        base_host = (parsed_base.hostname or "").lower()
        base_port = parsed_base.port or (443 if base_scheme == "https" else 80)

        for rec in res.records:
            template_id = str(rec.get("template-id") or "unknown-check")[:128]
            info = rec.get("info") if isinstance(rec.get("info"), dict) else {}
            classification = (
                info.get("classification") if isinstance(info.get("classification"), dict) else {}
            )
            matched_at = str(rec.get("matched-at") or live_url)
            parsed_match = urlparse(matched_at)
            hostname = (parsed_match.hostname or base_host).lower()
            scheme = (parsed_match.scheme or base_scheme).lower()
            port = parsed_match.port or base_port
            endpoint = parsed_match.path or "/"

            if template_id not in executed_check_ids and len(executed_check_ids) < 2000:
                executed_check_ids.append(template_id)

            findings.append(
                {
                    "hostname": hostname,
                    "port": int(port),
                    "scheme": scheme,
                    "check_id": template_id,
                    "title": str(info.get("name") or template_id)[:500],
                    "normalized_endpoint": endpoint[:512],
                    "cve_id": _extract_first_id(classification.get("cve-id")),
                    "cwe_id": _extract_first_id(classification.get("cwe-id")),
                    "severity": _normalize_severity(info.get("severity")),
                    "confidence": "verified" if rec.get("extracted-results") else "detected",
                    "template_version": str(rec.get("template-path") or "v10.1.0")[:64],
                    "evidence": {
                        "template_id": template_id,
                        "matched_at": matched_at,
                        "matcher_name": rec.get("matcher-name"),
                        "extracted_results": rec.get("extracted-results"),
                        "ip": rec.get("ip"),
                        "type": rec.get("type"),
                        "timestamp": rec.get("timestamp"),
                    },
                }
            )

    completed_at = dt.datetime.now(dt.timezone.utc)
    tool_run = {
        "tool_name": "nuclei",
        "tool_version": version,
        "exit_status": worst_exit_status,
        "targets_attempted": targets_attempted,
        "targets_skipped": targets_skipped,
        "executed_check_ids": executed_check_ids,
        "duration_ms": total_duration_ms,
        "stderr_summary": "\n".join(stderr_parts)[:2000] if stderr_parts else None,
        "started_at": started_at.isoformat(),
        "completed_at": completed_at.isoformat(),
    }
    return NucleiStageResult(tool_run=tool_run, findings=findings)
