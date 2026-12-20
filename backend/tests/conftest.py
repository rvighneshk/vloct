from __future__ import annotations

import os

import httpx
import pytest
import pytest_asyncio

from app.db.session import dispose_engine

API_BASE_URL = os.environ.get("API_BASE_URL", "http://172.28.1.10:8000").rstrip("/")


@pytest_asyncio.fixture
async def api_client():
    async with httpx.AsyncClient(base_url=API_BASE_URL, timeout=30.0) as client:
        yield client


@pytest_asyncio.fixture(autouse=True)
async def _cleanup_db_pool():
    yield
    await dispose_engine()
