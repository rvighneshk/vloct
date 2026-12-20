"""Milestone 1 core schema, composite tenant FKs, SKIP LOCKED job queue, and FORCE RLS.

Revision ID: 0001_m1_core_schema_and_rls
Revises:
Create Date: 2026-12-20
"""

from __future__ import annotations

from alembic import op

revision = "0001_m1_core_schema_and_rls"
down_revision = None
branch_labels = None
depends_on = None


def _exec_all(statements: list[str]) -> None:
    for stmt in statements:
        op.execute(stmt)


def upgrade() -> None:
    _exec_all(
        [
            # 1. tenants
            """
            CREATE TABLE tenants (
                id UUID PRIMARY KEY,
                name VARCHAR(200) NOT NULL,
                slug VARCHAR(100) UNIQUE NOT NULL,
                created_at TIMESTAMPTZ NOT NULL DEFAULT now()
            )
            """,
            # 2. users
            """
            CREATE TABLE users (
                id UUID PRIMARY KEY,
                tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
                email VARCHAR(255) UNIQUE NOT NULL,
                password_hash VARCHAR(255) NOT NULL,
                role VARCHAR(32) NOT NULL CHECK (role IN ('admin', 'auditor')),
                is_active BOOLEAN NOT NULL DEFAULT TRUE,
                created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
                UNIQUE (id, tenant_id)
            )
            """,
            "CREATE INDEX ix_users_tenant_id ON users (tenant_id)",
            # 3. scope_authorization
            """
            CREATE TABLE scope_authorization (
                id UUID PRIMARY KEY,
                tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
                asset_or_domain VARCHAR(255) NOT NULL,
                include_subdomains BOOLEAN NOT NULL DEFAULT FALSE,
                proof_method VARCHAR(32) NOT NULL CHECK (proof_method IN ('dns_txt', 'file_challenge', 'manual_attestation', 'demo_mode')),
                token VARCHAR(128) NOT NULL,
                verification_status VARCHAR(24) NOT NULL DEFAULT 'pending' CHECK (verification_status IN ('pending', 'verified', 'failed')),
                verified_at TIMESTAMPTZ NULL,
                ttl_expires_at TIMESTAMPTZ NOT NULL,
                revoked_at TIMESTAMPTZ NULL,
                confirmed_by_user_id UUID NOT NULL,
                created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
                UNIQUE (id, tenant_id),
                FOREIGN KEY (confirmed_by_user_id, tenant_id) REFERENCES users(id, tenant_id)
            )
            """,
            "CREATE INDEX ix_scope_authorization_tenant_domain ON scope_authorization (tenant_id, asset_or_domain)",
            # 4. scans
            """
            CREATE TABLE scans (
                id UUID PRIMARY KEY,
                tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
                vantage_point VARCHAR(32) NOT NULL CHECK (vantage_point IN ('connected', 'offline_import', 'demo')),
                scope_snapshot_json JSONB NOT NULL,
                enrichment_as_of TIMESTAMPTZ NULL,
                status VARCHAR(32) NOT NULL CHECK (status IN ('queued', 'running', 'completed', 'partial', 'failed', 'cancelled')),
                triage_status VARCHAR(32) NOT NULL DEFAULT 'not_requested' CHECK (triage_status IN ('not_requested', 'queued', 'running', 'completed', 'fallback_deterministic')),
                created_by_user_id UUID NOT NULL,
                started_at TIMESTAMPTZ NULL,
                completed_at TIMESTAMPTZ NULL,
                error_summary TEXT NULL,
                created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
                UNIQUE (id, tenant_id),
                FOREIGN KEY (created_by_user_id, tenant_id) REFERENCES users(id, tenant_id)
            )
            """,
            "CREATE INDEX ix_scans_tenant_created ON scans (tenant_id, created_at DESC)",
            # 5. tool_runs
            """
            CREATE TABLE tool_runs (
                id UUID PRIMARY KEY,
                tenant_id UUID NOT NULL,
                scan_id UUID NOT NULL,
                tool_name VARCHAR(64) NOT NULL,
                tool_version VARCHAR(64) NOT NULL,
                exit_status INT NOT NULL,
                targets_attempted JSONB NOT NULL DEFAULT '[]'::jsonb,
                targets_skipped_json JSONB NOT NULL DEFAULT '[]'::jsonb,
                executed_check_ids_json JSONB NOT NULL DEFAULT '[]'::jsonb,
                duration_ms INT NOT NULL DEFAULT 0,
                stderr_summary TEXT NULL,
                started_at TIMESTAMPTZ NOT NULL DEFAULT now(),
                completed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
                UNIQUE (id, tenant_id),
                FOREIGN KEY (scan_id, tenant_id) REFERENCES scans(id, tenant_id) ON DELETE CASCADE
            )
            """,
            "CREATE INDEX ix_tool_runs_tenant_scan ON tool_runs (tenant_id, scan_id)",
            # 6. assets
            """
            CREATE TABLE assets (
                id UUID PRIMARY KEY,
                tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
                hostname VARCHAR(255) NOT NULL,
                port INT NOT NULL DEFAULT 0 CHECK (port BETWEEN 0 AND 65535),
                scheme VARCHAR(16) NOT NULL DEFAULT 'dns',
                last_resolved_ip VARCHAR(64) NULL,
                is_cdn_waf BOOLEAN NOT NULL DEFAULT FALSE,
                cdn_provider VARCHAR(64) NULL,
                tech_stack_json JSONB NOT NULL DEFAULT '[]'::jsonb,
                metadata_json JSONB NOT NULL DEFAULT '{}'::jsonb,
                first_seen TIMESTAMPTZ NOT NULL DEFAULT now(),
                last_seen TIMESTAMPTZ NOT NULL DEFAULT now(),
                UNIQUE (tenant_id, hostname, port, scheme),
                UNIQUE (id, tenant_id)
            )
            """,
            "CREATE INDEX ix_assets_tenant_hostname ON assets (tenant_id, hostname)",
            # 7. check_catalog (global versioned reference table; seeded in M3)
            """
            CREATE TABLE check_catalog (
                check_id VARCHAR(128) PRIMARY KEY,
                title VARCHAR(500) NOT NULL,
                default_severity VARCHAR(16) NOT NULL CHECK (default_severity IN ('critical', 'high', 'medium', 'low', 'info')),
                cwe_id VARCHAR(32) NULL,
                category VARCHAR(64) NOT NULL,
                is_shadow_ai_detector BOOLEAN NOT NULL DEFAULT FALSE,
                ai_service_type VARCHAR(32) NULL,
                deterministic_explanation TEXT NOT NULL,
                deterministic_remediation TEXT NOT NULL,
                governance_implication TEXT NOT NULL,
                regulatory_mappings_json JSONB NOT NULL DEFAULT '[]'::jsonb,
                catalog_version VARCHAR(32) NOT NULL,
                updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
            )
            """,
            # 8. findings
            """
            CREATE TABLE findings (
                id UUID PRIMARY KEY,
                tenant_id UUID NOT NULL,
                asset_id UUID NOT NULL,
                check_id VARCHAR(128) NOT NULL,
                title VARCHAR(500) NOT NULL,
                normalized_endpoint VARCHAR(512) NOT NULL DEFAULT '/',
                dedup_fingerprint CHAR(64) NOT NULL,
                cve_id VARCHAR(32) NULL,
                cwe_id VARCHAR(32) NULL,
                severity VARCHAR(16) NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
                severity_source VARCHAR(32) NOT NULL CHECK (severity_source IN ('check_catalog', 'nuclei_template', 'kev_override', 'human_override')),
                severity_original VARCHAR(16) NOT NULL,
                confidence VARCHAR(16) NOT NULL CHECK (confidence IN ('verified', 'detected', 'inferred')),
                status VARCHAR(24) NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'fixed', 'accepted_risk', 'false_positive')),
                human_review_status VARCHAR(24) NOT NULL DEFAULT 'pending' CHECK (human_review_status IN ('pending', 'reviewed', 'accepted_risk', 'false_positive')),
                llm_explanation_json JSONB NULL,
                first_seen TIMESTAMPTZ NOT NULL DEFAULT now(),
                last_seen TIMESTAMPTZ NOT NULL DEFAULT now(),
                UNIQUE (tenant_id, dedup_fingerprint),
                UNIQUE (id, tenant_id),
                FOREIGN KEY (asset_id, tenant_id) REFERENCES assets(id, tenant_id) ON DELETE CASCADE
            )
            """,
            "CREATE INDEX ix_findings_tenant_severity ON findings (tenant_id, severity, status)",
            # 9. finding_observations
            """
            CREATE TABLE finding_observations (
                id UUID PRIMARY KEY,
                tenant_id UUID NOT NULL,
                finding_id UUID NOT NULL,
                scan_id UUID NOT NULL,
                tool_run_id UUID NOT NULL,
                template_version VARCHAR(64) NOT NULL DEFAULT 'v1',
                kev_date_added DATE NULL,
                epss_score NUMERIC(6,5) NULL,
                epss_percentile NUMERIC(6,5) NULL,
                encrypted_evidence_blob BYTEA NOT NULL,
                evidence_sha256_hash CHAR(64) NOT NULL,
                observed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
                UNIQUE (scan_id, tool_run_id, finding_id),
                FOREIGN KEY (finding_id, tenant_id) REFERENCES findings(id, tenant_id) ON DELETE CASCADE,
                FOREIGN KEY (scan_id, tenant_id) REFERENCES scans(id, tenant_id) ON DELETE CASCADE,
                FOREIGN KEY (tool_run_id, tenant_id) REFERENCES tool_runs(id, tenant_id) ON DELETE CASCADE
            )
            """,
            "CREATE INDEX ix_finding_obs_tenant_scan ON finding_observations (tenant_id, scan_id)",
            "CREATE INDEX ix_finding_obs_tenant_finding ON finding_observations (tenant_id, finding_id)",
            # 10. job_queue
            """
            CREATE TABLE job_queue (
                id UUID PRIMARY KEY,
                tenant_id UUID NULL REFERENCES tenants(id) ON DELETE CASCADE,
                scan_id UUID NULL,
                scope_id UUID NULL,
                job_type VARCHAR(24) NOT NULL CHECK (job_type IN ('scan', 'scope_verify', 'feed_sync', 'triage')),
                priority INT NOT NULL DEFAULT 0,
                payload_json JSONB NOT NULL DEFAULT '{}'::jsonb,
                status VARCHAR(24) NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'running', 'completed', 'failed', 'dead_letter', 'cancelled')),
                attempt_count INT NOT NULL DEFAULT 0,
                max_attempts INT NOT NULL DEFAULT 3,
                lease_id UUID NULL,
                worker_id VARCHAR(64) NULL,
                available_at TIMESTAMPTZ NOT NULL DEFAULT now(),
                started_at TIMESTAMPTZ NULL,
                heartbeat_at TIMESTAMPTZ NULL,
                visibility_timeout_at TIMESTAMPTZ NULL,
                completed_at TIMESTAMPTZ NULL,
                last_error TEXT NULL,
                created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
                updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
                FOREIGN KEY (scan_id, tenant_id) REFERENCES scans(id, tenant_id) ON DELETE CASCADE,
                FOREIGN KEY (scope_id, tenant_id) REFERENCES scope_authorization(id, tenant_id) ON DELETE CASCADE,
                CHECK (
                    (job_type = 'feed_sync' AND tenant_id IS NULL AND scan_id IS NULL AND scope_id IS NULL)
                    OR (job_type IN ('scan', 'triage') AND tenant_id IS NOT NULL AND scan_id IS NOT NULL AND scope_id IS NULL)
                    OR (job_type = 'scope_verify' AND tenant_id IS NOT NULL AND scope_id IS NOT NULL AND scan_id IS NULL)
                )
            )
            """,
            """
            CREATE UNIQUE INDEX uq_job_queue_active_scan
                ON job_queue (scan_id, job_type)
                WHERE scan_id IS NOT NULL AND status IN ('queued', 'running')
            """,
            "CREATE INDEX ix_job_queue_claim ON job_queue (status, job_type, priority DESC, available_at ASC, created_at ASC)",
            "CREATE INDEX ix_job_queue_reaper ON job_queue (status, visibility_timeout_at) WHERE status = 'running'",
            # --- Row-Level Security (ENABLE + FORCE RLS on all tenant tables) ---
            "ALTER TABLE tenants ENABLE ROW LEVEL SECURITY",
            "ALTER TABLE tenants FORCE ROW LEVEL SECURITY",
            """
            CREATE POLICY tenants_isolation_policy ON tenants
                USING (
                    id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
                    OR current_setting('app.auth_lookup', true) = 'true'
                )
                WITH CHECK (
                    id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
                    OR current_setting('app.auth_lookup', true) = 'true'
                )
            """,
            "ALTER TABLE users ENABLE ROW LEVEL SECURITY",
            "ALTER TABLE users FORCE ROW LEVEL SECURITY",
            """
            CREATE POLICY users_isolation_policy ON users
                USING (
                    tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
                    OR current_setting('app.auth_lookup', true) = 'true'
                )
                WITH CHECK (
                    tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
                    OR current_setting('app.auth_lookup', true) = 'true'
                )
            """,
        ]
    )

    for table in (
        "scope_authorization",
        "scans",
        "tool_runs",
        "assets",
        "findings",
        "finding_observations",
    ):
        _exec_all(
            [
                f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY",
                f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY",
                f"""
                CREATE POLICY tenant_isolation_policy ON {table}
                    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
                    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
                """,
            ]
        )

    _exec_all(
        [
            "ALTER TABLE job_queue ENABLE ROW LEVEL SECURITY",
            "ALTER TABLE job_queue FORCE ROW LEVEL SECURITY",
            """
            CREATE POLICY job_queue_isolation_policy ON job_queue
                USING (
                    (tenant_id IS NOT NULL AND tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
                    OR current_setting('app.worker_scheduler', true) = 'true'
                )
                WITH CHECK (
                    (tenant_id IS NOT NULL AND tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
                    OR current_setting('app.worker_scheduler', true) = 'true'
                )
            """,
        ]
    )


def downgrade() -> None:
    for table in (
        "job_queue",
        "finding_observations",
        "findings",
        "check_catalog",
        "assets",
        "tool_runs",
        "scans",
        "scope_authorization",
        "users",
        "tenants",
    ):
        op.execute(f"DROP TABLE IF EXISTS {table} CASCADE")
