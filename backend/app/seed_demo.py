"""Idempotent demo tenant, user, and declared AI register seeder (executes strictly as strata_app)."""

from __future__ import annotations

import asyncio
import datetime as dt
import uuid

from sqlalchemy import func, select

from app.db.models import AiAssetRegister, Tenant, User
from app.db.session import dispose_engine, session_scope, set_auth_lookup_context, set_tenant_context
from app.security.auth import hash_password
from app.services.catalog_seed import seed_check_catalog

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

DEMO_ALPHA_AI_ASSETS = [
    {
        "id": uuid.UUID("11111111-1111-1111-aaaa-000000000001"),
        "service_name": "Microsoft 365 Copilot",
        "service_type": "saas_llm",
        "discovery_source": "manual",
        "external_endpoint": "https://copilot.microsoft.com",
        "business_owner": "Corporate Operations",
        "technical_owner": "Enterprise IT Platform",
        "hosting_location": "SaaS (MY / SG Region)",
        "data_classification": "internal",
        "approved_use_case": (
            "Approved enterprise productivity assistant for non-restricted internal "
            "documentation and meeting summaries."
        ),
        "governance_status": "registered",
    },
    {
        "id": uuid.UUID("11111111-1111-1111-aaaa-000000000002"),
        "service_name": "Internal HR Policy RAG",
        "service_type": "orchestration",
        "discovery_source": "manual",
        "external_endpoint": "https://hr-rag.internal.alpha.my",
        "business_owner": "People & Culture",
        "technical_owner": "AI Engineering Team",
        "hosting_location": "On-Prem KL Data Centre",
        "data_classification": "confidential",
        "approved_use_case": (
            "Internal HR policy Q&A assistant undergoing DPO PDPA data-minimization "
            "review prior to production approval."
        ),
        "governance_status": "pending_review",
    },
]


async def seed_demo_data() -> None:
    async with session_scope() as session:
        catalog_result = await seed_check_catalog(session)

    alpha_tenant_id: uuid.UUID | None = None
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

            if t_def["slug"] == "tenant-alpha":
                alpha_tenant_id = tenant_id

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

    if alpha_tenant_id is not None:
        now = dt.datetime.now(dt.timezone.utc)
        async with session_scope() as session:
            await set_tenant_context(session, alpha_tenant_id)
            for ai_def in DEMO_ALPHA_AI_ASSETS:
                existing_ai = (
                    await session.execute(
                        select(AiAssetRegister).where(
                            AiAssetRegister.tenant_id == alpha_tenant_id,
                            func.lower(AiAssetRegister.service_name)
                            == ai_def["service_name"].lower(),
                            AiAssetRegister.service_type == ai_def["service_type"],
                            AiAssetRegister.discovery_source.in_(["csv_import", "manual"]),
                        )
                    )
                ).scalar_one_or_none()
                if existing_ai is None:
                    session.add(
                        AiAssetRegister(
                            id=ai_def["id"],
                            tenant_id=alpha_tenant_id,
                            service_name=ai_def["service_name"],
                            service_type=ai_def["service_type"],
                            discovery_source=ai_def["discovery_source"],
                            host_asset_id=None,
                            external_endpoint=ai_def["external_endpoint"],
                            business_owner=ai_def["business_owner"],
                            technical_owner=ai_def["technical_owner"],
                            hosting_location=ai_def["hosting_location"],
                            data_classification=ai_def["data_classification"],
                            approved_use_case=ai_def["approved_use_case"],
                            governance_status=ai_def["governance_status"],
                            source_finding_id=None,
                            last_verified_at=now,
                            created_at=now,
                            updated_at=now,
                        )
                    )
            await session.flush()

    print(
        "[seed_demo] Seeded Tenant Alpha (with 2 declared AI assets), Tenant Beta, and "
        f"check_catalog ({catalog_result['catalog_version']}, {catalog_result['checks_upserted']} checks) "
        "idempotently via strata_app"
    )


async def _main() -> None:
    try:
        await seed_demo_data()
    finally:
        await dispose_engine()


if __name__ == "__main__":
    asyncio.run(_main())
