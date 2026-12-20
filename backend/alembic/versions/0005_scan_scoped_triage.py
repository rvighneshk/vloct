"""Add scan-scoped explanation_json column to triage_audit_log for strict (scan_id, finding_id) isolation.

Revision ID: 0005_scan_scoped_triage
Revises: 0004_m4_triage_audit
Create Date: 2026-12-20
"""

from __future__ import annotations

from alembic import op

revision = "0005_scan_scoped_triage"
down_revision = "0004_m4_triage_audit"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        ALTER TABLE triage_audit_log
            ADD COLUMN IF NOT EXISTS explanation_json JSONB NULL
        """
    )
    op.execute(
        """
        CREATE INDEX IF NOT EXISTS ix_triage_audit_tenant_scan_finding_outcome
            ON triage_audit_log (tenant_id, scan_id, finding_id, validation_outcome, created_at DESC)
        """
    )


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS ix_triage_audit_tenant_scan_finding_outcome")
    op.execute("ALTER TABLE triage_audit_log DROP COLUMN IF EXISTS explanation_json")
