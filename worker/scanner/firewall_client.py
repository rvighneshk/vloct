from __future__ import annotations

from typing import Any

import httpx

from scanner.config import get_worker_settings


class FirewallClient:
    def __init__(self) -> None:
        settings = get_worker_settings()
        self.base_url = settings.FIREWALL_CONTROL_URL.rstrip("/")

    async def activate_allowlist(
        self,
        *,
        firewall_grant_token: str,
        hostnames: list[str],
    ) -> dict[str, str]:
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.post(
                f"{self.base_url}/allowlist/activate",
                json={
                    "firewall_grant_token": firewall_grant_token,
                    "hostnames": hostnames,
                },
            )
            resp.raise_for_status()
            data: dict[str, Any] = resp.json()
            return dict(data.get("pinned", {}))

    async def clear_allowlist(self) -> None:
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                await client.post(f"{self.base_url}/allowlist/clear", json={})
        except Exception:
            pass
