from __future__ import annotations

import os
import socket
from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class WorkerSettings(BaseSettings):
    model_config = SettingsConfigDict(env_file=None, extra="ignore")

    API_INTERNAL_BASE_URL: str = "http://172.28.1.10:8000"
    FIREWALL_CONTROL_URL: str = "http://127.0.0.1:9900"
    PINNED_DNS_SERVER: str = "127.0.0.1:5353"
    SCANNER_API_TOKEN: str
    DEMO_MODE: bool = True
    VANTAGE_POINT: str = "demo"
    WORKER_ID: str = ""
    POLL_INTERVAL_SECONDS: float = 1.5
    HEARTBEAT_INTERVAL_SECONDS: float = 30.0

    def resolved_worker_id(self) -> str:
        if self.WORKER_ID:
            return self.WORKER_ID
        return f"scanner-{socket.gethostname()}-{os.getpid()}"[:64]


@lru_cache(maxsize=1)
def get_worker_settings() -> WorkerSettings:
    # Enforce zero DB credentials in scanner-worker
    for forbidden in ("DATABASE_URL", "DATABASE_APP_URL", "DATABASE_OWNER_URL", "POSTGRES_PASSWORD"):
        if os.environ.get(forbidden):
            raise RuntimeError(f"SECURITY VIOLATION: {forbidden} must not exist in scanner-worker")
    return WorkerSettings()  # type: ignore[call-arg]
