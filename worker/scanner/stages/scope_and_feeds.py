from __future__ import annotations

from typing import Any

import dns.resolver
import httpx

from scanner.config import get_worker_settings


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
