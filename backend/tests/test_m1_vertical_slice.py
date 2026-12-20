from __future__ import annotations

import asyncio
import datetime as dt
import hashlib
import os
import uuid

import httpx
import pytest
from cryptography.exceptions import InvalidTag
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError

from app.config import get_settings
from app.db.models import Finding, FindingObservation, JobQueue, Scan, ScopeAuthorization
from app.db.session import session_scope, set_tenant_context, set_worker_scheduler_context
from app.security.crypto import build_evidence_aad, canonical_evidence_bytes, decrypt_evidence
from app.security.scope import hostname_matches_scope, validate_scope_domain
from app.services.queue import reap_stale_jobs

TENANT_ALPHA_ID = uuid.UUID("11111111-1111-1111-1111-111111111111")
TENANT_BETA_ID = uuid.UUID("22222222-2222-2222-2222-222222222222")
ALPHA_ADMIN_ID = uuid.UUID("11111111-1111-1111-1111-000000000001")


async def _login(client: httpx.AsyncClient, email: str, password: str) -> str:
    resp = await client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert resp.status_code == 200, f"Login failed for {email}: {resp.text}"
    return str(resp.json()["access_token"])


@pytest.mark.asyncio
async def test_owner_free_runtime_and_rls_privilege_enforcement(api_client: httpx.AsyncClient) -> None:
    # 1. DATABASE_OWNER_URL must never exist in runtime api/test environments
    assert os.environ.get("DATABASE_OWNER_URL") is None
    health = await api_client.get("/api/v1/healthz")
    assert health.status_code == 200

    # 2. Connected DB role must be strata_app (NOSUPERUSER, NOBYPASSRLS)
    async with session_scope() as session:
        role_row = (
            await session.execute(
                text(
                    "SELECT current_user, rolsuper, rolbypassrls "
                    "FROM pg_roles WHERE rolname = current_user"
                )
            )
        ).one()
        assert role_row[0] == "strata_app"
        assert role_row[1] is False
        assert role_row[2] is False

    # 3. strata_app must NOT be able to disable RLS on findings
    with pytest.raises(DBAPIError) as exc_info:
        async with session_scope() as session:
            await session.execute(text("ALTER TABLE findings DISABLE ROW LEVEL SECURITY"))
    assert "must be owner of table" in str(exc_info.value).lower() or "insufficientprivilege" in str(
        exc_info.value
    ).lower()


@pytest.mark.asyncio
async def test_split_tokens_and_body_size_cap(api_client: httpx.AsyncClient) -> None:
    settings = get_settings()

    # TRIAGE_API_TOKEN must be rejected (403) on /internal/v1/worker/*
    resp_triage = await api_client.post(
        "/internal/v1/worker/jobs/claim",
        headers={"Authorization": f"Bearer {settings.TRIAGE_API_TOKEN}"},
        json={"worker_id": "rogue-triage", "job_types": ["scan"]},
    )
    assert resp_triage.status_code == 403

    # Missing auth header rejected with 401
    resp_unauth = await api_client.post(
        "/internal/v1/worker/jobs/claim",
        json={"worker_id": "no-auth", "job_types": ["scan"]},
    )
    assert resp_unauth.status_code == 401

    # > 2 MiB body on /internal/* rejected with 413
    oversized = b"x" * (2 * 1024 * 1024 + 128)
    resp_big = await api_client.post(
        "/internal/v1/worker/jobs/claim",
        headers={
            "Authorization": f"Bearer {settings.SCANNER_API_TOKEN}",
            "Content-Type": "application/json",
        },
        content=oversized,
    )
    assert resp_big.status_code == 413


@pytest.mark.asyncio
async def test_scope_safety_and_demo_mode_lock(api_client: httpx.AsyncClient) -> None:
    alpha_token = await _login(api_client, "admin@alpha.local", "AlphaAdminPassword123!")
    headers = {"Authorization": f"Bearer {alpha_token}"}

    # External domain rejected under DEMO_MODE=true
    resp_ext = await api_client.post(
        "/api/v1/scopes",
        headers=headers,
        json={
            "asset_or_domain": "example.com",
            "include_subdomains": False,
            "proof_method": "dns_txt",
            "ttl_hours": 24,
        },
    )
    assert resp_ext.status_code == 400
    assert "demo-target" in resp_ext.text

    # Pure unit checks for non-demo label-boundary & public-suffix guards
    assert hostname_matches_scope("api.example.com.my", "example.com.my", True) is True
    assert hostname_matches_scope("evil-example.com.my", "example.com.my", True) is False
    assert hostname_matches_scope("api.example.com.my", "example.com.my", False) is False
    with pytest.raises(ValueError):
        validate_scope_domain("com.my", proof_method="dns_txt", demo_mode=False)
    with pytest.raises(ValueError):
        validate_scope_domain("169.254.169.254", proof_method="dns_txt", demo_mode=False)


@pytest.mark.asyncio
async def test_end_to_end_demo_target_scan_rls_and_crypto(api_client: httpx.AsyncClient) -> None:
    alpha_token = await _login(api_client, "admin@alpha.local", "AlphaAdminPassword123!")
    beta_token = await _login(api_client, "admin@beta.local", "BetaAdminPassword123!")
    alpha_headers = {"Authorization": f"Bearer {alpha_token}"}
    beta_headers = {"Authorization": f"Bearer {beta_token}"}

    # 1. Create verified demo-target scope for Tenant Alpha
    scope_id: str | None = None
    scan_id: str | None = None
    try:
        scope_resp = await api_client.post(
            "/api/v1/scopes",
            headers=alpha_headers,
            json={
                "asset_or_domain": "demo-target",
                "include_subdomains": False,
                "proof_method": "demo_mode",
                "ttl_hours": 24,
            },
        )
        assert scope_resp.status_code == 201, scope_resp.text
        scope_data = scope_resp.json()
        scope_id = scope_data["id"]
        assert scope_data["verification_status"] == "verified"

        # 2. Enqueue scan against demo-target
        scan_resp = await api_client.post(
            "/api/v1/scans",
            headers=alpha_headers,
            json={"targets": ["demo-target"]},
        )
        assert scan_resp.status_code == 201, scan_resp.text
        scan_id = scan_resp.json()["id"]

        # 3. Poll until scanner-worker completes sequential httpx + nuclei scan (max 150s)
        final_scan = None
        for _ in range(75):
            poll = await api_client.get(f"/api/v1/scans/{scan_id}", headers=alpha_headers)
            assert poll.status_code == 200
            body = poll.json()
            if body["status"] in ("completed", "partial", "failed"):
                final_scan = body
                break
            await asyncio.sleep(2.0)

        assert final_scan is not None, "Scan did not finish within timeout"
        assert final_scan["status"] in ("completed", "partial"), f"Scan failed: {final_scan}"

        # 4. Verify ToolRun coverage for BOTH httpx and nuclei
        tool_names = {tr["tool_name"] for tr in final_scan["tool_runs"]}
        assert "httpx" in tool_names
        assert "nuclei" in tool_names
        for tr in final_scan["tool_runs"]:
            assert tr["tool_version"] != "unknown"
            assert len(tr["targets_attempted"]) + len(tr["targets_skipped_json"]) >= 1
            if tr["tool_name"] in ("httpx", "nuclei"):
                assert len(tr["targets_attempted"]) >= 1

        # 5. Verify basic JSON summary output
        summary_resp = await api_client.get(f"/api/v1/scans/{scan_id}/summary", headers=alpha_headers)
        assert summary_resp.status_code == 200, summary_resp.text
        summary = summary_resp.json()
        assert summary["vantage_point"] == "demo"
        assert summary["total_assets"] >= 1
        assert summary["total_findings"] >= 1
        assert any(a["hostname"] == "demo-target" and a["port"] == 3000 for a in summary["assets"])
        assert any(f["check_id"] == "juice-shop-surface-version" for f in summary["findings"])

        # 6. Verify RLS cross-tenant isolation (Tenant Beta sees ZERO of Tenant Alpha's data)
        beta_scan_resp = await api_client.get(f"/api/v1/scans/{scan_id}", headers=beta_headers)
        assert beta_scan_resp.status_code == 404
        beta_findings_resp = await api_client.get("/api/v1/findings", headers=beta_headers)
        assert beta_findings_resp.status_code == 200
        assert beta_findings_resp.json() == []

        # Direct PostgreSQL RLS check via strata_app
        async with session_scope() as session:
            # Without app.current_tenant_id set, RLS returns 0 rows
            no_ctx_rows = (await session.execute(select(Finding))).scalars().all()
            assert len(no_ctx_rows) == 0

            # Under Tenant Beta context, RLS returns 0 rows of Tenant Alpha's findings
            await set_tenant_context(session, TENANT_BETA_ID)
            beta_rows = (await session.execute(select(Finding))).scalars().all()
            assert len(beta_rows) == 0

            # Under Tenant Alpha context, verify split Finding / FindingObservation + AES-256-GCM AAD + SHA-256
            await set_tenant_context(session, TENANT_ALPHA_ID)
            obs_rows = (
                await session.execute(
                    select(FindingObservation).where(FindingObservation.scan_id == uuid.UUID(scan_id))
                )
            ).scalars().all()
            assert len(obs_rows) >= 1

            for obs in obs_rows:
                blob = bytes(obs.encrypted_evidence_blob)
                assert blob.startswith(b"v1:"), "Encrypted blob must start with v1: key version prefix"
                aad = build_evidence_aad(
                    tenant_id=obs.tenant_id,
                    scan_id=obs.scan_id,
                    finding_id=obs.finding_id,
                )
                decrypted = decrypt_evidence(blob, aad=aad)
                recomputed_hash = hashlib.sha256(canonical_evidence_bytes(decrypted)).hexdigest()
                assert recomputed_hash == obs.evidence_sha256_hash

                # Wrong AAD (cross-tenant tampering) must fail GCM authentication
                wrong_aad = build_evidence_aad(
                    tenant_id=TENANT_BETA_ID,
                    scan_id=obs.scan_id,
                    finding_id=obs.finding_id,
                )
                with pytest.raises(InvalidTag):
                    decrypt_evidence(blob, aad=wrong_aad)
    finally:
        async with session_scope() as session:
            await set_tenant_context(session, TENANT_ALPHA_ID)
            if scan_id:
                s_obj = (
                    await session.execute(select(Scan).where(Scan.id == uuid.UUID(scan_id)))
                ).scalar_one_or_none()
                if s_obj is not None:
                    await session.delete(s_obj)
            if scope_id:
                sc_obj = (
                    await session.execute(
                        select(ScopeAuthorization).where(ScopeAuthorization.id == uuid.UUID(scope_id))
                    )
                ).scalar_one_or_none()
                if sc_obj is not None:
                    await session.delete(sc_obj)
            await session.flush()


@pytest.mark.asyncio
async def test_stale_lease_reaper_requeues_and_dead_letters() -> None:
    now = dt.datetime.now(dt.timezone.utc)
    expired_at = now - dt.timedelta(minutes=5)

    requeue_job_id = uuid.uuid4()
    dlq_job_id = uuid.uuid4()
    dlq_scan_id = uuid.uuid4()
    temp_scope_id = uuid.uuid4()

    async with session_scope() as session:
        await set_tenant_context(session, TENANT_ALPHA_ID)
        await set_worker_scheduler_context(session, True)

        # Create synthetic scope for a stale scope_verify job (attempt 1 of 3 -> should requeue)
        session.add(
            ScopeAuthorization(
                id=temp_scope_id,
                tenant_id=TENANT_ALPHA_ID,
                asset_or_domain="demo-target",
                include_subdomains=False,
                proof_method="demo_mode",
                token="reaper-test-token",
                verification_status="pending",
                ttl_expires_at=now + dt.timedelta(hours=1),
                confirmed_by_user_id=ALPHA_ADMIN_ID,
            )
        )
        # Create synthetic scan for an exhausted stale scan job (attempt 3 of 3 -> should dead_letter)
        session.add(
            Scan(
                id=dlq_scan_id,
                tenant_id=TENANT_ALPHA_ID,
                vantage_point="demo",
                scope_snapshot_json={"authorized_scopes": []},
                status="running",
                created_by_user_id=ALPHA_ADMIN_ID,
            )
        )
        await session.flush()

        session.add(
            JobQueue(
                id=requeue_job_id,
                tenant_id=TENANT_ALPHA_ID,
                scope_id=temp_scope_id,
                job_type="scope_verify",
                status="running",
                attempt_count=1,
                max_attempts=3,
                lease_id=uuid.uuid4(),
                worker_id="crashed-worker-1",
                visibility_timeout_at=expired_at,
                payload_json={"asset_or_domain": "demo-target"},
            )
        )
        session.add(
            JobQueue(
                id=dlq_job_id,
                tenant_id=TENANT_ALPHA_ID,
                scan_id=dlq_scan_id,
                job_type="scan",
                status="running",
                attempt_count=3,
                max_attempts=3,
                lease_id=uuid.uuid4(),
                worker_id="crashed-worker-2",
                visibility_timeout_at=expired_at,
                payload_json={"targets": ["demo-target"]},
            )
        )
        await session.flush()

        reaped = await reap_stale_jobs(session)
        assert reaped >= 2

        requeued = (
            await session.execute(select(JobQueue).where(JobQueue.id == requeue_job_id))
        ).scalar_one()
        assert requeued.status == "queued"
        assert requeued.lease_id is None
        assert requeued.last_error == "lease_expired_reaped"

        dlq = (
            await session.execute(select(JobQueue).where(JobQueue.id == dlq_job_id))
        ).scalar_one()
        assert dlq.status == "dead_letter"
        assert dlq.last_error == "lease_expired_max_attempts"

        failed_scan = (
            await session.execute(select(Scan).where(Scan.id == dlq_scan_id))
        ).scalar_one()
        assert failed_scan.status == "failed"

        # Clean up synthetic test records completely so dev DB has zero leftover test artifacts
        await session.delete(requeued)
        await session.delete(dlq)
        await session.delete(failed_scan)
        scope_obj = (
            await session.execute(
                select(ScopeAuthorization).where(ScopeAuthorization.id == temp_scope_id)
            )
        ).scalar_one_or_none()
        if scope_obj is not None:
            await session.delete(scope_obj)
        await session.flush()
