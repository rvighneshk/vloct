from __future__ import annotations

import asyncio
import datetime as dt
import importlib.metadata
import ipaddress
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import checkdmarc

from scanner.config import get_worker_settings
from scanner.firewall_client import FirewallClient
from scanner.runner import detect_tool_version, run_jsonl_command

OFFLINE_CDNCHECK_DATA = Path("/opt/cdncheck/sources_data.json")
RUNTIME_CDNCHECK_DATA = Path("/tmp/.config/cdncheck/sources_data.json")

CURATED_PASSIVE_CT_HOSTS = [
    "crt.sh",
    "api.certspotter.com",
    "rapiddns.io",
    "otx.alienvault.com",
    "urlscan.io",
]


@dataclass
class SubfinderStageResult:
    tool_run: dict[str, Any]
    discovered_hosts: list[str] = field(default_factory=list)


@dataclass
class DnsxStageResult:
    tool_run: dict[str, Any]
    resolved_hosts: dict[str, str] = field(default_factory=dict)
    assets: list[dict[str, Any]] = field(default_factory=list)
    findings: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class CdncheckStageResult:
    tool_run: dict[str, Any]
    cdn_hosts: dict[str, str] = field(default_factory=dict)
    assets: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class CheckdmarcStageResult:
    tool_run: dict[str, Any]
    findings: list[dict[str, Any]] = field(default_factory=list)


def _normalize_host(raw: str) -> str:
    return raw.strip().lower().rstrip(".")


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _is_fqdn(host: str) -> bool:
    norm = _normalize_host(host)
    if not norm or _is_ip_literal(norm):
        return False
    return "." in norm and not norm.endswith(".local")


def _matches_authorized_domains(host: str, authorized_domains: list[dict[str, Any]]) -> bool:
    norm = _normalize_host(host)
    for entry in authorized_domains:
        dom = _normalize_host(str(entry.get("domain", "")))
        include_sub = bool(entry.get("include_subdomains", False))
        if not dom:
            continue
        if norm == dom:
            return True
        if include_sub and norm.endswith("." + dom):
            return True
    return False


async def run_subfinder_stage(
    targets: list[str],
    *,
    authorized_domains: list[dict[str, Any]],
    passive_firewall_grant_token: str | None,
    firewall: FirewallClient,
) -> SubfinderStageResult:
    settings = get_worker_settings()
    version = await detect_tool_version("subfinder")
    started_at = dt.datetime.now(dt.timezone.utc)

    discovered = [_normalize_host(t) for t in targets if _normalize_host(t)]
    targets_attempted: list[str] = []
    targets_skipped: list[dict[str, Any]] = []
    stderr_parts: list[str] = []
    duration_ms = 0
    exit_status = 0

    if settings.DEMO_MODE or settings.VANTAGE_POINT != "connected":
        for t in discovered:
            targets_skipped.append(
                {
                    "target": t,
                    "reason": "mode_passive_recon_disabled",
                    "detail": (
                        f"Passive subdomain enumeration disabled under "
                        f"DEMO_MODE={settings.DEMO_MODE}, VANTAGE_POINT={settings.VANTAGE_POINT}"
                    ),
                }
            )
        completed_at = dt.datetime.now(dt.timezone.utc)
        return SubfinderStageResult(
            tool_run={
                "tool_name": "subfinder",
                "tool_version": version,
                "exit_status": 0,
                "targets_attempted": [],
                "targets_skipped": targets_skipped,
                "executed_check_ids": ["subfinder-passive-enum"],
                "duration_ms": 0,
                "stderr_summary": None,
                "started_at": started_at.isoformat(),
                "completed_at": completed_at.isoformat(),
            },
            discovered_hosts=discovered,
        )

    # Connected mode: enumerate only domains with include_subdomains=True using short passive_ct grant
    sub_eligible: list[str] = []
    for entry in authorized_domains:
        dom = _normalize_host(str(entry.get("domain", "")))
        if not dom or not _is_fqdn(dom):
            continue
        if bool(entry.get("include_subdomains", False)):
            if dom not in sub_eligible:
                sub_eligible.append(dom)
        else:
            targets_skipped.append(
                {
                    "target": dom,
                    "reason": "mode_passive_recon_disabled",
                    "detail": "Scope does not authorize subdomain enumeration (include_subdomains=false)",
                }
            )

    if sub_eligible and passive_firewall_grant_token:
        try:
            await firewall.activate_allowlist(
                firewall_grant_token=passive_firewall_grant_token,
                hostnames=CURATED_PASSIVE_CT_HOSTS,
            )
            for domain in sub_eligible:
                targets_attempted.append(domain)
                cmd = [
                    "subfinder",
                    "-d",
                    domain,
                    "-json",
                    "-silent",
                    "-nc",
                    "-duc",
                    "-timeout",
                    "10",
                    "-max-time",
                    "1",
                ]
                res = await run_jsonl_command(cmd, timeout_seconds=20)
                duration_ms += res.duration_ms
                if res.exit_status != 0:
                    exit_status = res.exit_status
                if res.stderr_summary:
                    stderr_parts.append(res.stderr_summary)
                if res.timed_out:
                    targets_skipped.append(
                        {
                            "target": domain,
                            "reason": "timeout_or_unreachable",
                            "detail": "subfinder timed out during 15s passive CT window",
                        }
                    )
                    continue
                for rec in res.records:
                    host = _normalize_host(str(rec.get("host") or ""))
                    if host and host not in discovered and _matches_authorized_domains(host, authorized_domains):
                        discovered.append(host)
        finally:
            await firewall.clear_allowlist()

    completed_at = dt.datetime.now(dt.timezone.utc)
    return SubfinderStageResult(
        tool_run={
            "tool_name": "subfinder",
            "tool_version": version,
            "exit_status": exit_status,
            "targets_attempted": targets_attempted,
            "targets_skipped": targets_skipped,
            "executed_check_ids": ["subfinder-passive-enum"],
            "duration_ms": duration_ms,
            "stderr_summary": "\n".join(stderr_parts)[:2000] if stderr_parts else None,
            "started_at": started_at.isoformat(),
            "completed_at": completed_at.isoformat(),
        },
        discovered_hosts=discovered,
    )


async def run_dnsx_stage(hostnames: list[str]) -> DnsxStageResult:
    settings = get_worker_settings()
    version = await detect_tool_version("dnsx")
    started_at = dt.datetime.now(dt.timezone.utc)

    targets_attempted: list[str] = []
    targets_skipped: list[dict[str, Any]] = []
    resolved_hosts: dict[str, str] = {}
    assets: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []

    clean_hosts = []
    for h in hostnames:
        norm = _normalize_host(h)
        if not norm:
            continue
        if _is_ip_literal(norm):
            resolved_hosts[norm] = norm
            continue
        if norm not in clean_hosts:
            clean_hosts.append(norm)

    stderr_summary: str | None = None
    duration_ms = 0
    exit_status = 0

    if clean_hosts:
        targets_file = Path("/tmp/dnsx_targets.txt")
        targets_file.write_text("\n".join(clean_hosts) + "\n", encoding="utf-8")
        targets_attempted.extend(clean_hosts)

        cmd = [
            "dnsx",
            "-l",
            str(targets_file),
            "-r",
            settings.PINNED_DNS_SERVER,
            "-a",
            "-cname",
            "-resp",
            "-json",
            "-silent",
            "-nc",
            "-duc",
            "-retry",
            "1",
            "-t",
            "5",
        ]
        res = await run_jsonl_command(cmd, timeout_seconds=30)
        duration_ms = res.duration_ms
        exit_status = res.exit_status
        stderr_summary = res.stderr_summary

        for rec in res.records:
            host = _normalize_host(str(rec.get("host") or ""))
            if not host:
                continue
            a_records = rec.get("a") or []
            if isinstance(a_records, str):
                a_records = [a_records]
            cname_records = rec.get("cname") or []
            if isinstance(cname_records, str):
                cname_records = [cname_records]

            if a_records:
                first_ip = str(a_records[0]).strip()
                resolved_hosts[host] = first_ip
                assets.append(
                    {
                        "hostname": host,
                        "port": 0,
                        "scheme": "dns",
                        "last_resolved_ip": first_ip,
                        "is_cdn_waf": False,
                        "cdn_provider": None,
                        "tech_stack": [],
                        "metadata": {
                            "a_records": [str(ip) for ip in a_records[:10]],
                            "cname_records": [str(c) for c in cname_records[:10]],
                        },
                    }
                )
            elif cname_records:
                # Dangling CNAME (CNAME exists without an A record)
                findings.append(
                    {
                        "hostname": host,
                        "port": 0,
                        "scheme": "dns",
                        "check_id": "dns-dangling-cname",
                        "title": f"Potential Dangling CNAME Record on {host}",
                        "normalized_endpoint": "/",
                        "cve_id": None,
                        "cwe_id": "CWE-284",
                        "severity": "medium",
                        "confidence": "inferred",
                        "template_version": version,
                        "evidence": {
                            "hostname": host,
                            "cname_records": [str(c) for c in cname_records[:10]],
                            "status_code": rec.get("status_code"),
                        },
                    }
                )

        for host in clean_hosts:
            if host not in resolved_hosts:
                targets_skipped.append(
                    {
                        "target": host,
                        "reason": "dns_nxdomain_or_unresolvable",
                        "detail": "dnsx did not resolve an A record via pinned DNS responder",
                    }
                )

    completed_at = dt.datetime.now(dt.timezone.utc)
    return DnsxStageResult(
        tool_run={
            "tool_name": "dnsx",
            "tool_version": version,
            "exit_status": exit_status,
            "targets_attempted": targets_attempted,
            "targets_skipped": targets_skipped,
            "executed_check_ids": ["dnsx-dns-resolution", "dns-dangling-cname"],
            "duration_ms": duration_ms,
            "stderr_summary": stderr_summary,
            "started_at": started_at.isoformat(),
            "completed_at": completed_at.isoformat(),
        },
        resolved_hosts=resolved_hosts,
        assets=assets,
        findings=findings,
    )


def _prepare_offline_cdncheck_db() -> None:
    if OFFLINE_CDNCHECK_DATA.is_file() and not RUNTIME_CDNCHECK_DATA.is_file():
        RUNTIME_CDNCHECK_DATA.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(OFFLINE_CDNCHECK_DATA, RUNTIME_CDNCHECK_DATA)


async def run_cdncheck_stage(resolved_hosts: dict[str, str]) -> CdncheckStageResult:
    version = await detect_tool_version("cdncheck")
    started_at = dt.datetime.now(dt.timezone.utc)
    _prepare_offline_cdncheck_db()

    targets_attempted: list[str] = []
    targets_skipped: list[dict[str, Any]] = []
    cdn_hosts: dict[str, str] = {}
    assets: list[dict[str, Any]] = []
    stderr_summary: str | None = None
    duration_ms = 0
    exit_status = 0

    unique_ips = sorted({ip for ip in resolved_hosts.values() if ip})
    ip_to_hosts: dict[str, list[str]] = {}
    for host, ip in resolved_hosts.items():
        ip_to_hosts.setdefault(ip, []).append(host)

    if unique_ips:
        settings = get_worker_settings()
        ips_file = Path("/tmp/cdncheck_ips.txt")
        ips_file.write_text("\n".join(unique_ips) + "\n", encoding="utf-8")
        targets_attempted.extend(unique_ips)

        cmd = [
            "cdncheck",
            "-i",
            str(ips_file),
            "-r",
            settings.PINNED_DNS_SERVER,
            "-jsonl",
            "-silent",
            "-nc",
            "-duc",
            "-resp",
        ]
        res = await run_jsonl_command(cmd, timeout_seconds=30)
        duration_ms = res.duration_ms
        exit_status = res.exit_status
        stderr_summary = res.stderr_summary

        for rec in res.records:
            ip = str(rec.get("input") or rec.get("ip") or "").strip()
            is_cdn = bool(rec.get("cdn") or rec.get("waf"))
            provider = str(rec.get("cdn_name") or rec.get("waf_name") or rec.get("cloud_name") or "").strip()
            if ip and is_cdn:
                provider_label = provider or "cdn-waf"
                for host in ip_to_hosts.get(ip, []):
                    cdn_hosts[host] = provider_label
                    assets.append(
                        {
                            "hostname": host,
                            "port": 0,
                            "scheme": "dns",
                            "last_resolved_ip": ip,
                            "is_cdn_waf": True,
                            "cdn_provider": provider_label[:64],
                            "tech_stack": [],
                            "metadata": {
                                "cdncheck": {
                                    "cdn": bool(rec.get("cdn")),
                                    "waf": bool(rec.get("waf")),
                                    "cloud": bool(rec.get("cloud")),
                                    "provider": provider_label,
                                }
                            },
                        }
                    )

    completed_at = dt.datetime.now(dt.timezone.utc)
    return CdncheckStageResult(
        tool_run={
            "tool_name": "cdncheck",
            "tool_version": version,
            "exit_status": exit_status,
            "targets_attempted": targets_attempted,
            "targets_skipped": targets_skipped,
            "executed_check_ids": ["cdncheck-cdn-waf-detect"],
            "duration_ms": duration_ms,
            "stderr_summary": stderr_summary,
            "started_at": started_at.isoformat(),
            "completed_at": completed_at.isoformat(),
        },
        cdn_hosts=cdn_hosts,
        assets=assets,
    )


def _checkdmarc_version() -> str:
    try:
        return importlib.metadata.version("checkdmarc")
    except importlib.metadata.PackageNotFoundError:
        return "unknown"


def _run_checkdmarc_sync(domain: str, nameserver: str) -> dict[str, Any]:
    return checkdmarc.check_domains(
        [domain],
        nameservers=[nameserver],
        timeout=5.0,
        skip_tls=True,
    )


async def run_checkdmarc_stage(targets: list[str]) -> CheckdmarcStageResult:
    settings = get_worker_settings()
    version = _checkdmarc_version()
    started_at = dt.datetime.now(dt.timezone.utc)

    targets_attempted: list[str] = []
    targets_skipped: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    stderr_parts: list[str] = []
    exit_status = 0

    dns_host = settings.PINNED_DNS_SERVER.split(":", 1)[0]

    for raw_target in targets:
        host = _normalize_host(raw_target)
        if not host:
            continue
        if settings.DEMO_MODE or not _is_fqdn(host):
            targets_skipped.append(
                {
                    "target": host,
                    "reason": "non_fqdn_demo_host",
                    "detail": "Non-FQDN or demo container host; SPF/DMARC/DNSSEC email audit skipped",
                }
            )
            continue
        if settings.VANTAGE_POINT != "connected":
            targets_skipped.append(
                {
                    "target": host,
                    "reason": "mode_passive_recon_disabled",
                    "detail": f"DNS email security lookup disabled under VANTAGE_POINT={settings.VANTAGE_POINT}",
                }
            )
            continue

        targets_attempted.append(host)
        try:
            report = await asyncio.wait_for(
                asyncio.to_thread(_run_checkdmarc_sync, host, dns_host),
                timeout=15.0,
            )
        except Exception as exc:
            stderr_parts.append(f"{host}: {exc}")
            targets_skipped.append(
                {
                    "target": host,
                    "reason": "timeout_or_unreachable",
                    "detail": f"checkdmarc query failed: {str(exc)[:200]}",
                }
            )
            continue

        domain_data = report if isinstance(report, dict) else {}
        if "domain" not in domain_data and isinstance(report, list) and report:
            domain_data = report[0]

        dmarc = domain_data.get("dmarc") if isinstance(domain_data.get("dmarc"), dict) else {}
        spf = domain_data.get("spf") if isinstance(domain_data.get("spf"), dict) else {}

        if not dmarc.get("valid", False) and not dmarc.get("record"):
            findings.append(
                {
                    "hostname": host,
                    "port": 0,
                    "scheme": "dns",
                    "check_id": "email-dmarc-missing",
                    "title": f"Missing DMARC Policy Record on {host}",
                    "normalized_endpoint": "/_dmarc",
                    "cve_id": None,
                    "cwe_id": "CWE-290",
                    "severity": "medium",
                    "confidence": "verified",
                    "template_version": version,
                    "evidence": {"domain": host, "dmarc": dmarc},
                }
            )
        else:
            tags = dmarc.get("tags") if isinstance(dmarc.get("tags"), dict) else {}
            policy_val = str((tags.get("p") or {}).get("value") or "").lower()
            if policy_val == "none":
                findings.append(
                    {
                        "hostname": host,
                        "port": 0,
                        "scheme": "dns",
                        "check_id": "email-dmarc-policy-none",
                        "title": f"Non-Enforcing DMARC Policy (p=none) on {host}",
                        "normalized_endpoint": "/_dmarc",
                        "cve_id": None,
                        "cwe_id": "CWE-290",
                        "severity": "low",
                        "confidence": "verified",
                        "template_version": version,
                        "evidence": {"domain": host, "dmarc_record": dmarc.get("record"), "policy": "none"},
                    }
                )

        if not spf.get("valid", False) and not spf.get("record"):
            findings.append(
                {
                    "hostname": host,
                    "port": 0,
                    "scheme": "dns",
                    "check_id": "email-spf-missing",
                    "title": f"Missing SPF Record on {host}",
                    "normalized_endpoint": "/spf",
                    "cve_id": None,
                    "cwe_id": "CWE-290",
                    "severity": "medium",
                    "confidence": "verified",
                    "template_version": version,
                    "evidence": {"domain": host, "spf": spf},
                }
            )
        elif isinstance(spf.get("record"), str) and "+all" in spf["record"]:
            findings.append(
                {
                    "hostname": host,
                    "port": 0,
                    "scheme": "dns",
                    "check_id": "email-spf-permissive",
                    "title": f"Permissive SPF Record (+all) on {host}",
                    "normalized_endpoint": "/spf",
                    "cve_id": None,
                    "cwe_id": "CWE-290",
                    "severity": "high",
                    "confidence": "verified",
                    "template_version": version,
                    "evidence": {"domain": host, "spf_record": spf.get("record")},
                }
            )

    completed_at = dt.datetime.now(dt.timezone.utc)
    duration_ms = int((completed_at - started_at).total_seconds() * 1000)
    return CheckdmarcStageResult(
        tool_run={
            "tool_name": "checkdmarc",
            "tool_version": version,
            "exit_status": exit_status,
            "targets_attempted": targets_attempted,
            "targets_skipped": targets_skipped,
            "executed_check_ids": [
                "email-dmarc-missing",
                "email-dmarc-policy-none",
                "email-spf-missing",
                "email-spf-permissive",
            ],
            "duration_ms": duration_ms,
            "stderr_summary": "\n".join(stderr_parts)[:2000] if stderr_parts else None,
            "started_at": started_at.isoformat(),
            "completed_at": completed_at.isoformat(),
        },
        findings=findings,
    )
