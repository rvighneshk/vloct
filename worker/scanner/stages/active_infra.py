from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field
from typing import Any

from scanner.config import get_worker_settings
from scanner.runner import detect_tool_version, run_jsonl_command

# Safe curated web + Shadow AI ports (Ollama 11434, vLLM/LangServe 8000, Gradio 7860, Qdrant 6333)
CONNECTED_CURATED_PORTS = "80,443,8080,8443,3000,5000,6333,7860,8000,11434,22"
DEMO_CURATED_PORTS = "3000,11434"
TLS_CANDIDATE_PORTS = {443, 8443}
DEPRECATED_TLS_VERSIONS = {"ssl30", "tls10", "tls11", "sslv3", "tlsv1.0", "tlsv1.1"}


@dataclass
class NaabuStageResult:
    tool_run: dict[str, Any]
    open_ports_by_host: dict[str, list[int]] = field(default_factory=dict)
    assets: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class TlsxStageResult:
    tool_run: dict[str, Any]
    assets: list[dict[str, Any]] = field(default_factory=list)
    findings: list[dict[str, Any]] = field(default_factory=list)


async def run_naabu_stage(
    resolved_hosts: dict[str, str],
    *,
    cdn_hosts: dict[str, str],
) -> NaabuStageResult:
    """Rate-limited TCP connect port discovery (-s c) on verified non-CDN IPs.

    Runs strictly without CAP_NET_RAW / raw sockets. Skips third-party CDN/WAF IPs
    with canonical SkipReason 'cdn_waf_third_party_skipped'.
    """
    settings = get_worker_settings()
    version = await detect_tool_version("naabu")
    started_at = dt.datetime.now(dt.timezone.utc)

    targets_attempted: list[str] = []
    targets_skipped: list[dict[str, Any]] = []
    open_ports_by_host: dict[str, list[int]] = {}
    assets: list[dict[str, Any]] = []
    stderr_parts: list[str] = []
    total_duration_ms = 0
    worst_exit_status = 0

    ports_spec = DEMO_CURATED_PORTS if settings.DEMO_MODE else CONNECTED_CURATED_PORTS

    for host, verified_ip in resolved_hosts.items():
        if host in cdn_hosts:
            targets_skipped.append(
                {
                    "target": f"{host} ({verified_ip})",
                    "reason": "cdn_waf_third_party_skipped",
                    "detail": (
                        f"Active port scan skipped for third-party CDN/WAF provider "
                        f"({cdn_hosts[host]})"
                    ),
                }
            )
            continue

        targets_attempted.append(f"{host} ({verified_ip})")
        cmd = [
            "naabu",
            "-host",
            verified_ip,
            "-p",
            ports_spec,
            "-s",
            "c",  # TCP connect mode: zero raw sockets / zero CAP_NET_RAW
            "-json",
            "-silent",
            "-nc",
            "-duc",
            "-rate",
            "50",
            "-c",
            "5",
            "-timeout",
            "2000",
            "-retries",
            "1",
        ]
        res = await run_jsonl_command(cmd, timeout_seconds=60)
        total_duration_ms += res.duration_ms
        if res.exit_status != 0:
            worst_exit_status = res.exit_status
        if res.stderr_summary:
            stderr_parts.append(res.stderr_summary)

        if res.timed_out:
            targets_skipped.append(
                {
                    "target": f"{host} ({verified_ip})",
                    "reason": "timeout_or_unreachable",
                    "detail": "naabu TCP connect scan timed out",
                }
            )
            continue

        found_ports: list[int] = []
        for rec in res.records:
            raw_port = rec.get("port")
            if raw_port is None:
                continue
            try:
                port_int = int(raw_port)
            except (TypeError, ValueError):
                continue
            if 1 <= port_int <= 65535 and port_int not in found_ports:
                found_ports.append(port_int)
                assets.append(
                    {
                        "hostname": host,
                        "port": port_int,
                        "scheme": "tcp",
                        "last_resolved_ip": verified_ip,
                        "is_cdn_waf": False,
                        "cdn_provider": None,
                        "tech_stack": [],
                        "metadata": {
                            "port_discovery": "naabu_tcp_connect",
                            "ip": verified_ip,
                        },
                    }
                )

        found_ports.sort()
        open_ports_by_host[host] = found_ports

    completed_at = dt.datetime.now(dt.timezone.utc)
    return NaabuStageResult(
        tool_run={
            "tool_name": "naabu",
            "tool_version": version,
            "exit_status": worst_exit_status,
            "targets_attempted": targets_attempted,
            "targets_skipped": targets_skipped,
            "executed_check_ids": ["naabu-tcp-connect-ports"],
            "duration_ms": total_duration_ms,
            "stderr_summary": "\n".join(stderr_parts)[:2000] if stderr_parts else None,
            "started_at": started_at.isoformat(),
            "completed_at": completed_at.isoformat(),
        },
        open_ports_by_host=open_ports_by_host,
        assets=assets,
    )


async def run_tlsx_stage(
    resolved_hosts: dict[str, str],
    *,
    open_ports_by_host: dict[str, list[int]],
    cdn_hosts: dict[str, str],
) -> TlsxStageResult:
    """Probes TLS configuration & X.509 certificates using verified IP:port + explicit SNI."""
    settings = get_worker_settings()
    version = await detect_tool_version("tlsx")
    started_at = dt.datetime.now(dt.timezone.utc)

    targets_attempted: list[str] = []
    targets_skipped: list[dict[str, Any]] = []
    assets: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    stderr_parts: list[str] = []
    total_duration_ms = 0
    worst_exit_status = 0

    probe_list: list[tuple[str, str, int]] = []
    for host, ip in resolved_hosts.items():
        if host in cdn_hosts:
            probe_list.append((host, ip, 443))
            continue
        discovered = open_ports_by_host.get(host, [])
        if settings.DEMO_MODE:
            # Probe discovered demo port so tlsx executes cleanly and records plaintext HTTP skip
            default_demo_ports = [11434] if host == "demo-shadow-ai" else [3000]
            ports_to_probe = discovered or default_demo_ports
        else:
            ports_to_probe = [p for p in discovered if p in TLS_CANDIDATE_PORTS]
            if not ports_to_probe and 443 in discovered:
                ports_to_probe = [443]
        for port in ports_to_probe:
            probe_list.append((host, ip, port))

    for host, ip, port in probe_list:
        target_label = f"{host}:{port}"
        targets_attempted.append(target_label)
        cmd = [
            "tlsx",
            "-host",
            f"{ip}:{port}",
            "-sni",
            host,
            "-json",
            "-silent",
            "-nc",
            "-duc",
            "-expired",
            "-self-signed",
            "-mismatched",
            "-tls-version",
            "-cipher",
            "-timeout",
            "5",
            "-retry",
            "1",
        ]
        res = await run_jsonl_command(cmd, timeout_seconds=30)
        total_duration_ms += res.duration_ms
        if res.exit_status != 0:
            worst_exit_status = res.exit_status
        if res.stderr_summary:
            stderr_parts.append(res.stderr_summary)

        if res.timed_out or not res.records:
            targets_skipped.append(
                {
                    "target": target_label,
                    "reason": "timeout_or_unreachable",
                    "detail": "No TLS handshake established (plaintext HTTP or port closed)",
                }
            )
            continue

        for rec in res.records:
            tls_version = str(rec.get("tls_version") or "").lower()
            cipher = str(rec.get("cipher") or "")
            is_expired = bool(rec.get("expired", False))
            is_self_signed = bool(rec.get("self_signed", False))
            is_mismatched = bool(rec.get("mismatched", False))
            not_after = rec.get("not_after")
            subject_an = rec.get("subject_an") or []

            assets.append(
                {
                    "hostname": host,
                    "port": port,
                    "scheme": "https",
                    "last_resolved_ip": ip,
                    "is_cdn_waf": host in cdn_hosts,
                    "cdn_provider": cdn_hosts.get(host),
                    "tech_stack": [],
                    "metadata": {
                        "tls_version": tls_version,
                        "cipher": cipher,
                        "not_after": not_after,
                        "subject_cn": rec.get("subject_cn"),
                        "subject_an": subject_an[:20] if isinstance(subject_an, list) else [],
                    },
                }
            )

            if is_expired:
                findings.append(
                    {
                        "hostname": host,
                        "port": port,
                        "scheme": "https",
                        "check_id": "tls-cert-expired",
                        "title": f"Expired TLS Certificate on {host}:{port}",
                        "normalized_endpoint": "/",
                        "cve_id": None,
                        "cwe_id": "CWE-298",
                        "severity": "high",
                        "confidence": "verified",
                        "template_version": version,
                        "evidence": {
                            "hostname": host,
                            "port": port,
                            "not_after": not_after,
                            "subject_cn": rec.get("subject_cn"),
                        },
                    }
                )

            if is_self_signed:
                findings.append(
                    {
                        "hostname": host,
                        "port": port,
                        "scheme": "https",
                        "check_id": "tls-self-signed-cert",
                        "title": f"Self-Signed TLS Certificate on {host}:{port}",
                        "normalized_endpoint": "/",
                        "cve_id": None,
                        "cwe_id": "CWE-295",
                        "severity": "medium",
                        "confidence": "verified",
                        "template_version": version,
                        "evidence": {
                            "hostname": host,
                            "port": port,
                            "issuer_cn": rec.get("issuer_cn"),
                            "subject_cn": rec.get("subject_cn"),
                        },
                    }
                )

            if is_mismatched:
                findings.append(
                    {
                        "hostname": host,
                        "port": port,
                        "scheme": "https",
                        "check_id": "tls-hostname-mismatch",
                        "title": f"TLS Certificate Hostname Mismatch on {host}:{port}",
                        "normalized_endpoint": "/",
                        "cve_id": None,
                        "cwe_id": "CWE-297",
                        "severity": "medium",
                        "confidence": "verified",
                        "template_version": version,
                        "evidence": {
                            "hostname": host,
                            "port": port,
                            "subject_cn": rec.get("subject_cn"),
                            "subject_an": subject_an[:20] if isinstance(subject_an, list) else [],
                        },
                    }
                )

            if tls_version in DEPRECATED_TLS_VERSIONS:
                findings.append(
                    {
                        "hostname": host,
                        "port": port,
                        "scheme": "https",
                        "check_id": "tls-deprecated-protocol",
                        "title": f"Deprecated TLS Protocol ({tls_version}) on {host}:{port}",
                        "normalized_endpoint": "/",
                        "cve_id": None,
                        "cwe_id": "CWE-327",
                        "severity": "medium",
                        "confidence": "verified",
                        "template_version": version,
                        "evidence": {
                            "hostname": host,
                            "port": port,
                            "tls_version": tls_version,
                            "cipher": cipher,
                        },
                    }
                )

    completed_at = dt.datetime.now(dt.timezone.utc)
    return TlsxStageResult(
        tool_run={
            "tool_name": "tlsx",
            "tool_version": version,
            "exit_status": worst_exit_status,
            "targets_attempted": targets_attempted,
            "targets_skipped": targets_skipped,
            "executed_check_ids": [
                "tlsx-tls-probe",
                "tls-cert-expired",
                "tls-self-signed-cert",
                "tls-hostname-mismatch",
                "tls-deprecated-protocol",
            ],
            "duration_ms": total_duration_ms,
            "stderr_summary": "\n".join(stderr_parts)[:2000] if stderr_parts else None,
            "started_at": started_at.isoformat(),
            "completed_at": completed_at.isoformat(),
        },
        assets=assets,
        findings=findings,
    )
