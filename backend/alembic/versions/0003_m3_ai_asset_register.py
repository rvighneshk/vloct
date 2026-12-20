"""Milestone 3 hybrid ai_asset_register with disjoint partial unique indexes and FORCE RLS.

Revision ID: 0003_m3_ai_asset_register
Revises: 0002_m2_kev_epss_enrichment
Create Date: 2026-12-20
"""

from __future__ import annotations

from alembic import op

revision = "0003_m3_ai_asset_register"
down_revision = "0002_m2_kev_epss_enrichment"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE ai_asset_register (
            id UUID PRIMARY KEY,
            tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            service_name VARCHAR(255) NOT NULL,
            service_type VARCHAR(32) NOT NULL CHECK (
                service_type IN ('inference', 'vector_db', 'orchestration', 'ui', 'saas_llm')
            ),
            discovery_source VARCHAR(24) NOT NULL CHECK (
                discovery_source IN ('nuclei_auto', 'csv_import', 'manual')
            ),
            host_asset_id UUID NULL,
            external_endpoint VARCHAR(512) NULL,
            business_owner VARCHAR(255) NULL,
            technical_owner VARCHAR(255) NULL,
            hosting_location VARCHAR(128) NOT NULL DEFAULT 'unknown',
            data_classification VARCHAR(32) NOT NULL DEFAULT 'unclassified',
            approved_use_case TEXT NULL,
            governance_status VARCHAR(24) NOT NULL DEFAULT 'unverified' CHECK (
                governance_status IN ('registered', 'pending_review', 'unverified')
            ),
            source_finding_id UUID NULL,
            last_verified_at TIMESTAMPTZ NOT NULL DEFAULT now(),
            created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
            updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
            FOREIGN KEY (host_asset_id, tenant_id)
                REFERENCES assets(id, tenant_id)
                ON DELETE SET NULL (host_asset_id),
            FOREIGN KEY (source_finding_id, tenant_id)
                REFERENCES findings(id, tenant_id)
                ON DELETE SET NULL (source_finding_id)
        )
        """
    )

    op.execute("CREATE INDEX ix_ai_asset_register_tenant_status ON ai_asset_register (tenant_id, governance_status)")
    op.execute("CREATE INDEX ix_ai_asset_register_tenant_source ON ai_asset_register (tenant_id, discovery_source)")

    # Disjoint partial unique indexes prevent collisions when Asset deletion nulls host_asset_id
    op.execute(
        """
        CREATE UNIQUE INDEX uq_ai_register_auto_host
            ON ai_asset_register (tenant_id, host_asset_id, service_type)
            WHERE discovery_source = 'nuclei_auto' AND host_asset_id IS NOT NULL
        """
    )
    op.execute(
        """
        CREATE UNIQUE INDEX uq_ai_register_manual_csv
            ON ai_asset_register (tenant_id, lower(service_name), service_type)
            WHERE discovery_source IN ('csv_import', 'manual')
        """
    )

    # Strict tenant Row-Level Security
    op.execute("ALTER TABLE ai_asset_register ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE ai_asset_register FORCE ROW LEVEL SECURITY")
    op.execute(
        """
        CREATE POLICY tenant_isolation_policy ON ai_asset_register
            USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
            WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
        """
    )


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS ai_asset_register CASCADE")
