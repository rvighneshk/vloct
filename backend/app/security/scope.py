from __future__ import annotations

import ipaddress
import re
from typing import Any

DEMO_TARGET_HOST = "demo-target"
DEMO_SHADOW_AI_HOST = "demo-shadow-ai"
DEMO_TARGET_HOSTS = frozenset({DEMO_TARGET_HOST, DEMO_SHADOW_AI_HOST})

_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

# Multi-label and bare public suffixes blocked from broad authorization
_BLOCKED_PUBLIC_SUFFIXES = {
    "com",
    "net",
    "org",
    "gov",
    "edu",
    "io",
    "co",
    "my",
    "com.my",
    "net.my",
    "org.my",
    "gov.my",
    "edu.my",
    "mil.my",
    "name.my",
    "co.uk",
    "org.uk",
    "gov.uk",
    "com.sg",
    "gov.sg",
    "com.au",
    "amazonaws.com",
    "cloudfront.net",
    "azurewebsites.net",
    "googleusercontent.com",
    "github.io",
    "local",
    "localhost",
    "internal",
}


def normalize_hostname(raw: str) -> str:
    value = raw.strip().lower().rstrip(".")
    return value


def _is_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def validate_scope_domain(domain: str, *, proof_method: str, demo_mode: bool) -> str:
    norm = normalize_hostname(domain)
    if not norm:
        raise ValueError("asset_or_domain must not be empty")
    if any(ch in norm for ch in ("*", "/", ":", " ", "\t", "\n", "\r", "@")):
        raise ValueError("asset_or_domain must be a bare hostname or domain without wildcards, schemes, or ports")

    if demo_mode:
        if norm not in DEMO_TARGET_HOSTS:
            raise ValueError(
                f"DEMO_MODE=true strictly permits only '{DEMO_TARGET_HOST}' or '{DEMO_SHADOW_AI_HOST}'; external or custom targets are blocked"
            )
        if proof_method != "demo_mode":
            raise ValueError("DEMO_MODE=true requires proof_method='demo_mode'")
        return norm

    # Non-demo (production) safety checks
    if norm in DEMO_TARGET_HOSTS or proof_method == "demo_mode":
        raise ValueError("demo_mode scope is prohibited when DEMO_MODE=false")

    if _is_ip_literal(norm):
        ip_obj = ipaddress.ip_address(norm)
        if not ip_obj.is_global or ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local:
            raise ValueError("Private, loopback, link-local, or non-global IPs cannot be authorized")
        return norm

    if norm in _BLOCKED_PUBLIC_SUFFIXES:
        raise ValueError(f"Public suffix or overly broad domain '{norm}' cannot be authorized")

    labels = norm.split(".")
    if len(labels) < 2:
        raise ValueError("Production scope must be a fully qualified domain name (at least 2 labels)")
    if len(labels) == 2 and f"{labels[0]}.{labels[1]}" in _BLOCKED_PUBLIC_SUFFIXES:
        raise ValueError(f"Public suffix '{norm}' cannot be authorized")
    for label in labels:
        if not _DOMAIN_LABEL_RE.match(label):
            raise ValueError(f"Invalid DNS label '{label}' in '{norm}'")
    return norm


def hostname_matches_scope(hostname: str, scope_domain: str, include_subdomains: bool) -> bool:
    h = normalize_hostname(hostname)
    d = normalize_hostname(scope_domain)
    if not h or not d:
        return False
    if h == d:
        return True
    if include_subdomains and h.endswith("." + d):
        return True
    return False


def hostname_in_scope_snapshot(
    hostname: str,
    scope_snapshot: dict[str, Any],
    *,
    demo_mode: bool,
) -> bool:
    norm = normalize_hostname(hostname)
    if not norm:
        return False
    if demo_mode and norm not in DEMO_TARGET_HOSTS:
        return False
    if not demo_mode and norm in DEMO_TARGET_HOSTS:
        return False

    entries = scope_snapshot.get("authorized_scopes", [])
    for entry in entries:
        domain = str(entry.get("asset_or_domain", ""))
        include_sub = bool(entry.get("include_subdomains", False))
        if hostname_matches_scope(norm, domain, include_sub):
            return True
    return False
