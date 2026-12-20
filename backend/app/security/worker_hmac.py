from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
import uuid
from dataclasses import dataclass
from typing import Any

from fastapi import Depends, Header, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.config import get_settings

_bearer_scheme = HTTPBearer(auto_error=False)


def _sign_compact(payload: dict[str, Any], secret: str) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    payload_b64 = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    sig_hex = hmac.new(
        secret.encode("utf-8"),
        payload_b64.encode("ascii"),
        hashlib.sha256,
    ).hexdigest()
    return f"{payload_b64}.{sig_hex}"


def _verify_compact(token: str, secret: str) -> dict[str, Any]:
    parts = token.split(".")
    if len(parts) != 2:
        raise ValueError("Malformed token")
    payload_b64, sig_hex = parts
    expected = hmac.new(
        secret.encode("utf-8"),
        payload_b64.encode("ascii"),
        hashlib.sha256,
    ).hexdigest()
    if not hmac.compare_digest(sig_hex, expected):
        raise ValueError("Invalid token signature")
    padding = "=" * (-len(payload_b64) % 4)
    raw = base64.urlsafe_b64decode(payload_b64 + padding)
    payload = json.loads(raw.decode("utf-8"))
    if time.time() > float(payload.get("exp", 0)):
        raise ValueError("Token expired")
    return payload


def issue_lease_token(
    *,
    job_id: uuid.UUID,
    lease_id: uuid.UUID,
    tenant_id: uuid.UUID | None,
    role: str,
    job_type: str,
    scan_id: uuid.UUID | None = None,
    scope_id: uuid.UUID | None = None,
    ttl_seconds: int = 600,
) -> str:
    settings = get_settings()
    payload: dict[str, Any] = {
        "job_id": str(job_id),
        "lease_id": str(lease_id),
        "tenant_id": str(tenant_id) if tenant_id else None,
        "role": role,
        "job_type": job_type,
        "scan_id": str(scan_id) if scan_id else None,
        "scope_id": str(scope_id) if scope_id else None,
        "exp": int(time.time()) + ttl_seconds,
    }
    return _sign_compact(payload, settings.WORKER_HMAC_SECRET)


@dataclass(frozen=True)
class VerifiedLease:
    job_id: uuid.UUID
    lease_id: uuid.UUID
    tenant_id: uuid.UUID | None
    role: str
    job_type: str
    scan_id: uuid.UUID | None
    scope_id: uuid.UUID | None


def verify_lease_token(token: str, *, expected_role: str) -> VerifiedLease:
    settings = get_settings()
    try:
        payload = _verify_compact(token, settings.WORKER_HMAC_SECRET)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Invalid lease token: {exc}",
        ) from exc

    if payload.get("role") != expected_role:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Lease token role mismatch",
        )
    return VerifiedLease(
        job_id=uuid.UUID(payload["job_id"]),
        lease_id=uuid.UUID(payload["lease_id"]),
        tenant_id=uuid.UUID(payload["tenant_id"]) if payload.get("tenant_id") else None,
        role=str(payload["role"]),
        job_type=str(payload["job_type"]),
        scan_id=uuid.UUID(payload["scan_id"]) if payload.get("scan_id") else None,
        scope_id=uuid.UUID(payload["scope_id"]) if payload.get("scope_id") else None,
    )


def issue_firewall_grant_token(
    *,
    job_id: uuid.UUID,
    job_type: str,
    phase: str,
    authorized_domains: list[dict[str, Any]],
    ttl_seconds: int = 300,
) -> str:
    settings = get_settings()
    payload = {
        "job_id": str(job_id),
        "job_type": job_type,
        "phase": phase,
        "authorized_domains": authorized_domains,
        "exp": int(time.time()) + ttl_seconds,
    }
    return _sign_compact(payload, settings.FIREWALL_HMAC_SECRET)


async def require_scanner_token(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer_scheme),
) -> str:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing scanner bearer token",
        )
    settings = get_settings()
    presented = credentials.credentials
    if not hmac.compare_digest(presented, settings.SCANNER_API_TOKEN):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: scanner token required",
        )
    return presented


async def require_scanner_lease(
    _token: str = Depends(require_scanner_token),
    x_lease_token: str | None = Header(default=None, alias="X-Lease-Token"),
) -> VerifiedLease:
    if not x_lease_token:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Missing X-Lease-Token header",
        )
    return verify_lease_token(x_lease_token, expected_role="scanner")


async def require_triage_token(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer_scheme),
) -> str:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing triage bearer token",
        )
    settings = get_settings()
    presented = credentials.credentials
    if not hmac.compare_digest(presented, settings.TRIAGE_API_TOKEN):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: triage token required",
        )
    return presented


async def require_triage_lease(
    _token: str = Depends(require_triage_token),
    x_lease_token: str | None = Header(default=None, alias="X-Lease-Token"),
) -> VerifiedLease:
    if not x_lease_token:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Missing X-Lease-Token header",
        )
    return verify_lease_token(x_lease_token, expected_role="triage")
