"""Milestone 2 global CISA KEV and EPSS enrichment tables.

Revision ID: 0002_m2_kev_epss_enrichment
Revises: 0001_m1_core_schema_and_rls
Create Date: 2026-12-20
"""

from __future__ import annotations

from alembic import op

revision = "0002_m2_kev_epss_enrichment"
down_revision = "0001_m1_core_schema_and_rls"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE kev_catalog (
            cve_id VARCHAR(32) PRIMARY KEY,
            vendor_project VARCHAR(255) NOT NULL,
            product VARCHAR(255) NOT NULL,
            vulnerability_name VARCHAR(500) NOT NULL,
            date_added DATE NOT NULL,
            short_description TEXT NULL,
            required_action TEXT NULL,
            due_date DATE NULL,
            known_ransomware_campaign_use VARCHAR(64) NULL,
            catalog_version VARCHAR(64) NULL,
            imported_at TIMESTAMPTZ NOT NULL DEFAULT now()
        )
        """
    )
    op.execute("CREATE INDEX ix_kev_catalog_date_added ON kev_catalog (date_added DESC)")

    op.execute(
        """
        CREATE TABLE epss_scores (
            cve_id VARCHAR(32) PRIMARY KEY,
            epss_score NUMERIC(6,5) NOT NULL CHECK (epss_score >= 0 AND epss_score <= 1),
            epss_percentile NUMERIC(6,5) NOT NULL CHECK (epss_percentile >= 0 AND epss_percentile <= 1),
            model_date DATE NOT NULL,
            imported_at TIMESTAMPTZ NOT NULL DEFAULT now()
        )
        """
    )
    op.execute("CREATE INDEX ix_epss_scores_score ON epss_scores (epss_score DESC)")


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS epss_scores CASCADE")
    op.execute("DROP TABLE IF EXISTS kev_catalog CASCADE")
