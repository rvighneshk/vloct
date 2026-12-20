from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

from scanner.config import get_worker_settings
from scanner.runner import detect_tool_version, run_jsonl_command
from scanner.stages.scope_and_feeds import sanitize_header_map

HTTPS_PORTS = {443, 8443}
NON_HTTP_PORTS = {22}


@dataclass
class HttpxStageResult:
    tool_run: dict[str, Any]
    assets: list[dict[str, Any]] = field(default_factory=list)
    live_urls: list[str] = field(default_factory=list)


def _target_urls_for_host(
    host: str,
    *,
    demo_mode: bool,
    open_ports: list[int] | None = None,
    is_cdn: bool = False,
) -> list[str]:
    if demo_mode:
        default_ports = [11434] if host == "demo-shadow-ai" else [3000]
        ports = open_ports or default_ports
        return [f"http://{host}:{p}" for p in ports if p not in NON_HTTP_PORTS]

    if is_cdn or not open_ports:
        return [f"https://{host}", f"http://{host}"]

    urls: list[str] = []
    for port in open_ports:
        if port in NON_HTTP_PORTS:
            continue
        if port == 443:
            urls.append(f"https://{host}")
        elif port == 80:
            urls.append(f"http://{host}")
        elif port in HTTPS_PORTS:
            urls.append(f"https://{host}:{port}")
        else:
            urls.append(f"http://{host}:{port}")
    return urls or [f"https://{host}", f"http://{host}"]


async def run_httpx_stage(
    targets: list[str],
    *,
    open_ports_by_host: dict[str, list[int]] | None = None,
    cdn_hosts: dict[str, str] | None = None,
) -> HttpxStageResult:
    settings = get_worker_settings()
    version = await detect_tool_version("httpx")
    started_at = dt.datetime.now(dt.timezone.utc)

    open_ports_by_host = open_ports_by_host or {}
    cdn_hosts = cdn_hosts or {}

    targets_attempted: list[str] = []
    targets_skipped: list[dict[str, Any]] = []
    assets: list[dict[str, Any]] = []
    live_urls: list[str] = []
    stderr_parts: list[str] = []
    total_duration_ms = 0
    worst_exit_status = 0

    deny_cidrs = (
        "172.28.0.0/24,172.28.1.0/24,169.254.0.0/16,127.0.0.0/8"
        if settings.DEMO_MODE
        else "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10,169.254.0.0/16,127.0.0.0/8"
    )

    for host in targets:
        is_cdn = host in cdn_hosts
        cdn_provider = cdn_hosts.get(host)
        candidate_urls = _target_urls_for_host(
            host,
            demo_mode=settings.DEMO_MODE,
            open_ports=open_ports_by_host.get(host),
            is_cdn=is_cdn,
        )
        for target_url in candidate_urls:
            targets_attempted.append(target_url)
            cmd = [
                "httpx",
                "-u",
                target_url,
                "-r",
                settings.PINNED_DNS_SERVER,
                "-json",
                "-silent",
                "-nc",
                "-duc",
                "-status-code",
                "-title",
                "-tech-detect",
                "-web-server",
                "-include-response-header",
                "-fhr",
                "-maxr",
                "2",
                "-timeout",
                "10",
                "-retries",
                "1",
                "-rl",
                "30",
                "-threads",
                "5",
                "-deny",
                deny_cidrs,
            ]
            if not settings.DEMO_MODE:
                cmd.append("-eph")

            res = await run_jsonl_command(cmd, timeout_seconds=60)
            total_duration_ms += res.duration_ms
            if res.exit_status != 0:
                worst_exit_status = res.exit_status
            if res.stderr_summary:
                stderr_parts.append(res.stderr_summary)

            if res.timed_out:
                targets_skipped.append(
                    {
                        "target": target_url,
                        "reason": "timeout_or_unreachable",
                        "detail": "httpx timed out probing target",
                    }
                )
                continue

            if not res.records:
                targets_skipped.append(
                    {
                        "target": target_url,
                        "reason": "timeout_or_unreachable",
                        "detail": "No HTTP response returned by httpx",
                    }
                )
                continue

            for rec in res.records:
                url = str(rec.get("url") or target_url)
                parsed = urlparse(url)
                scheme = (parsed.scheme or "http").lower()
                hostname = (parsed.hostname or host).lower()
                port = parsed.port or (443 if scheme == "https" else 80)
                resolved_ip = str(rec.get("host") or "") or None
                tech = rec.get("tech") or []
                if not isinstance(tech, list):
                    tech = [str(tech)]

                assets.append(
                    {
                        "hostname": hostname,
                        "port": int(port),
                        "scheme": scheme,
                        "last_resolved_ip": resolved_ip,
                        "is_cdn_waf": is_cdn,
                        "cdn_provider": cdn_provider,
                        "tech_stack": [str(t)[:100] for t in tech[:50]],
                        "metadata": {
                            "status_code": rec.get("status_code"),
                            "title": rec.get("title"),
                            "webserver": rec.get("webserver"),
                            "content_type": rec.get("content_type"),
                            "headers": sanitize_header_map(rec.get("header")),
                        },
                    }
                )
                if url not in live_urls:
                    live_urls.append(url)

    completed_at = dt.datetime.now(dt.timezone.utc)
    tool_run = {
        "tool_name": "httpx",
        "tool_version": version,
        "exit_status": worst_exit_status,
        "targets_attempted": targets_attempted,
        "targets_skipped": targets_skipped,
        "executed_check_ids": ["httpx-http-probe"],
        "duration_ms": total_duration_ms,
        "stderr_summary": "\n".join(stderr_parts)[:2000] if stderr_parts else None,
        "started_at": started_at.isoformat(),
        "completed_at": completed_at.isoformat(),
    }
    return HttpxStageResult(tool_run=tool_run, assets=assets, live_urls=live_urls)
