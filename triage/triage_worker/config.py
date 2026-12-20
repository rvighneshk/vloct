from __future__ import annotations

import os
import socket
from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class TriageWorkerSettings(BaseSettings):
    model_config = SettingsConfigDict(env_file=None, extra="ignore")

    API_INTERNAL_BASE_URL: str = "http://172.28.1.10:8000"
    TRIAGE_API_TOKEN: str
    LLM_MOCK_MODE: bool = True
    LLM_BASE_URL: str = "https://sovereign-llm.internal.my/v1"
    LLM_API_KEY: str = "mock-not-used-when-mock-mode-true"
    LLM_MODEL: str = "qwen2.5-14b-instruct"
    LLM_TIMEOUT_SECONDS: int = 30
    POLL_INTERVAL_SECONDS: float = 2.0
    HEARTBEAT_INTERVAL_SECONDS: float = 30.0
    WORKER_ID: str | None = None

    def resolved_worker_id(self) -> str:
        if self.WORKER_ID:
            return self.WORKER_ID[:64]
        return f"triage-{socket.gethostname()}"[:64]


@lru_cache(maxsize=1)
def get_triage_settings() -> TriageWorkerSettings:
    # Enforce zero-DB-credential invariant inside triage-worker
    for forbidden in ("DATABASE_APP_URL", "DATABASE_OWNER_URL", "POSTGRES_PASSWORD", "SCANNER_API_TOKEN"):
        if os.environ.get(forbidden):
            raise RuntimeError(
                f"SECURITY VIOLATION: Forbidden credential '{forbidden}' detected in triage-worker"
            )
    return TriageWorkerSettings()  # type: ignore[call-arg]
