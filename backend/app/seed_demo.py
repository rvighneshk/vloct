"""Idempotent demo tenant & user seeder (executes strictly as strata_app)."""

from __future__ import annotations

import asyncio
import uuid

from sqlalchemy import select

from app.db.models import Tenant, User
from app.db.session import dispose_engine, session_scope, set_auth_lookup_context
from app.security.auth import hash_password

DEMO_TENANTS = [
    {
        "id": uuid.UUID("11111111-1111-1111-1111-111111111111"),
        "name": "Tenant Alpha Sdn Bhd",
        "slug": "tenant-alpha",
        "users": [
            {
                "id": uuid.UUID("11111111-1111-1111-1111-000000000001"),
                "email": "admin@alpha.local",
                "password": "AlphaAdminPassword123!",
                "role": "admin",
            },
            {
                "id": uuid.UUID("11111111-1111-1111-1111-000000000002"),
                "email": "auditor@alpha.local",
                "password": "AlphaAuditorPassword123!",
                "role": "auditor",
            },
        ],
    },
    {
        "id": uuid.UUID("22222222-2222-2222-2222-222222222222"),
        "name": "Tenant Beta Berhad",
        "slug": "tenant-beta",
        "users": [
            {
                "id": uuid.UUID("22222222-2222-2222-2222-000000000001"),
                "email": "admin@beta.local",
                "password": "BetaAdminPassword123!",
                "role": "admin",
            },
            {
                "id": uuid.UUID("22222222-2222-2222-2222-000000000002"),
                "email": "auditor@beta.local",
                "password": "BetaAuditorPassword123!",
                "role": "auditor",
            },
        ],
    },
]


async def seed_demo_data() -> None:
    async with session_scope() as session:
        await set_auth_lookup_context(session, True)
        for t_def in DEMO_TENANTS:
            existing_t = (
                await session.execute(select(Tenant).where(Tenant.slug == t_def["slug"]))
            ).scalar_one_or_none()
            if existing_t is None:
                tenant = Tenant(id=t_def["id"], name=t_def["name"], slug=t_def["slug"])
                session.add(tenant)
                await session.flush()
                tenant_id = tenant.id
            else:
                tenant_id = existing_t.id

            for u_def in t_def["users"]:
                existing_u = (
                    await session.execute(select(User).where(User.email == u_def["email"]))
                ).scalar_one_or_none()
                if existing_u is None:
                    session.add(
                        User(
                            id=u_def["id"],
                            tenant_id=tenant_id,
                            email=u_def["email"],
                            password_hash=hash_password(u_def["password"]),
                            role=u_def["role"],
                            is_active=True,
                        )
                    )
        await session.flush()
    print("[seed_demo] Seeded Tenant Alpha and Tenant Beta idempotently via strata_app")


async def _main() -> None:
    try:
        await seed_demo_data()
    finally:
        await dispose_engine()


if __name__ == "__main__":
    asyncio.run(_main())
