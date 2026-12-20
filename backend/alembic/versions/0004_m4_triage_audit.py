"""Milestone 4 triage_audit_log table with composite tenant FKs and FORCE RLS.

Revision ID: 0004_m4_triage_audit
Revises: 0003_m3_ai_asset_register
Create Date: 2026-12-20
"""

from __future__ import annotations

from alembic import op

revision = "0004_m4_triage_audit"
down_revision = "0003_m3_ai_asset_register"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE triage_audit_log (
            id UUID PRIMARY KEY,
            tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            scan_id UUID NOT NULL,
            finding_id UUID NULL,
            claimed_finding_id_raw VARCHAR(128) NULL,
            provider_mode VARCHAR(24) NOT NULL CHECK (
                provider_mode IN ('mock', 'openai_compatible')
            ),
            model_name VARCHAR(128) NOT NULL,
            prompt_nonce VARCHAR(64) NOT NULL,
            redaction_counts_json JSONB NOT NULL DEFAULT '{}'::jsonb,
            validation_outcome VARCHAR(32) NOT NULL CHECK (
                validation_outcome IN (
                    'accepted',
                    'fallback_deterministic',
                    'rejected_unknown_finding',
                    'rejected_cross_tenant',
                    'rejected_fabricated_cve',
                    'rejected_legal_verdict',
                    'rejected_schema',
                    'provider_error'
                )
            ),
            rejection_reasons_json JSONB NOT NULL DEFAULT '[]'::jsonb,
            created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
            FOREIGN KEY (scan_id, tenant_id)
                REFERENCES scans(id, tenant_id)
                ON DELETE CASCADE,
            FOREIGN KEY (finding_id, tenant_id)
                REFERENCES findings(id, tenant_id)
                ON DELETE SET NULL (finding_id)
        )
        """
    )

    op.execute(
        "CREATE INDEX ix_triage_audit_tenant_scan ON triage_audit_log (tenant_id, scan_id, created_at DESC)"
    )
    op.execute(
        "CREATE INDEX ix_triage_audit_tenant_outcome ON triage_audit_log (tenant_id, validation_outcome)"
    )

    op.execute("ALTER TABLE triage_audit_log ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE triage_audit_log FORCE ROW LEVEL SECURITY")
    op.execute(
        """
        CREATE POLICY tenant_isolation_policy ON triage_audit_log
            USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
            WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
        """
    )


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS triage_audit_log CASCADE")
