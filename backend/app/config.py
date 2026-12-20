from __future__ import annotations

import base64
import os
from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=None, extra="ignore")

    DEMO_MODE: bool = True
    VANTAGE_POINT: str = "demo"
    MAX_CONCURRENT_SCANS: int = 1

    # Runtime API uses ONLY strata_app (NOBYPASSRLS)
    DATABASE_APP_URL: str

    JWT_SECRET_KEY: str
    JWT_EXPIRE_MINUTES: int = 480

    SCANNER_API_TOKEN: str
    TRIAGE_API_TOKEN: str
    WORKER_HMAC_SECRET: str
    FIREWALL_HMAC_SECRET: str

    EVIDENCE_ENCRYPTION_KEYS: str
    LLM_MOCK_MODE: bool = True

    def parsed_encryption_keys(self) -> dict[str, bytes]:
        keys: dict[str, bytes] = {}
        for item in self.EVIDENCE_ENCRYPTION_KEYS.split(","):
            item = item.strip()
            if not item:
                continue
            if "=" not in item:
                raise ValueError("Invalid EVIDENCE_ENCRYPTION_KEYS entry; expected key_id=base64")
            key_id, b64_key = item.split("=", 1)
            key_id = key_id.strip()
            raw = base64.urlsafe_b64decode(b64_key.strip())
            if len(raw) != 32:
                raise ValueError(f"Encryption key '{key_id}' must decode to 32 bytes (AES-256)")
            keys[key_id] = raw
        if not keys:
            raise ValueError("EVIDENCE_ENCRYPTION_KEYS must contain at least one active key")
        return keys


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    if os.environ.get("DATABASE_OWNER_URL"):
        raise RuntimeError(
            "SECURITY VIOLATION: DATABASE_OWNER_URL must never be set in runtime api/test environment"
        )
    return Settings()  # type: ignore[call-arg]
