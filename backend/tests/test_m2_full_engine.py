from __future__ import annotations

import asyncio
import datetime as dt
import gzip
import uuid
from pathlib import Path

import httpx
import pytest
from sqlalchemy import select

from app.config import get_settings
from app.db.models import Finding, FindingObservation, Scan, ScopeAuthorization
from app.db.session import session_scope, set_tenant_context
from app.schemas.worker import (
    FindingIngest,
    SkippedTargetRecord,
    SkipReason,
    ToolRunIngest,
    WorkerIngestRequest,
)
from app.security.worker_hmac import issue_lease_token
from app.services.feeds import safe_decompress_if_gzip
from app.services.ingest import (
    compute_dedup_fingerprint,
    ingest_worker_batch,
    run_coverage_safe_auto_closure,
)

TENANT_ALPHA_ID = uuid.UUID("11111111-1111-1111-1111-111111111111")
ALPHA_ADMIN_ID = uuid.UUID("11111111-1111-1111-1111-000000000001")

SAMPLE_FEEDS_DIR = Path("/app/catalog/feeds_sample")
KEV_SAMPLE_PATH = SAMPLE_FEEDS_DIR / "cisa_kev_sample.json"
EPSS_SAMPLE_PATH = SAMPLE_FEEDS_DIR / "epss_scores_sample.csv"

EXPECTED_M2_TOOLS = {
    "subfinder",
    "dnsx",
    "cdncheck",
    "checkdmarc",
    "naabu",
    "tlsx",
    "httpx",
    "nuclei",
}

EXPECTED_SHADOW_AI_TEMPLATES = {
    "ai-ollama-unauth-api",
    "ai-vllm-openai-models",
    "ai-gradio-config-exposure",
    "ai-langserve-openapi",
    "ai-qdrant-collections-unauth",
}


async def _login(client: httpx.AsyncClient, email: str, password: str) -> str:
    resp = await client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert resp.status_code == 200, f"Login failed for {email}: {resp.text}"
    return str(resp.json()["access_token"])


async def _ensure_demo_scope(client: httpx.AsyncClient, headers: dict[str, str]) -> str:
    resp = await client.post(
        "/api/v1/scopes",
        headers=headers,
        json={
            "asset_or_domain": "demo-target",
            "include_subdomains": False,
            "proof_method": "demo_mode",
            "ttl_hours": 24,
        },
    )
    assert resp.status_code == 201, resp.text
    assert resp.json()["verification_status"] == "verified"
    return str(resp.json()["id"])


async def _run_and_wait_scan(
    client: httpx.AsyncClient,
    headers: dict[str, str],
    *,
    timeout_polls: int = 90,
) -> dict:
    create_resp = await client.post(
        "/api/v1/scans",
        headers=headers,
        json={"targets": ["demo-target"]},
    )
    assert create_resp.status_code == 201, create_resp.text
    scan_id = create_resp.json()["id"]

    for _ in range(timeout_polls):
        poll = await client.get(f"/api/v1/scans/{scan_id}", headers=headers)
        assert poll.status_code == 200
        body = poll.json()
        if body["status"] in ("completed", "partial", "failed"):
            return body
        await asyncio.sleep(2.0)

    pytest.fail(f"Scan {scan_id} did not complete within {timeout_polls * 2}s")


@pytest.mark.asyncio
async def test_offline_kev_epss_import_and_safety_guards(api_client: httpx.AsyncClient) -> None:
    alpha_token = await _login(api_client, "admin@alpha.local", "AlphaAdminPassword123!")
    headers = {"Authorization": f"Bearer {alpha_token}"}

    # 1. Connected feed sync must be blocked under DEMO_MODE=true
    sync_resp = await api_client.post("/api/v1/feeds/sync-connected", headers=headers)
    assert sync_resp.status_code == 403

    # 2. Internal worker feed ingest must reject wrong job_type lease tokens (e.g., scan lease)
    settings = get_settings()
    wrong_lease = issue_lease_token(
        job_id=uuid.uuid4(),
        lease_id=uuid.uuid4(),
        tenant_id=TENANT_ALPHA_ID,
        role="scanner",
        job_type="scan",
        scan_id=uuid.uuid4(),
    )
    bad_ingest = await api_client.post(
        "/internal/v1/worker/feeds/ingest",
        headers={
            "Authorization": f"Bearer {settings.SCANNER_API_TOKEN}",
            "X-Lease-Token": wrong_lease,
        },
        json={"kev_records": [], "epss_records": []},
    )
    assert bad_ingest.status_code == 403

    # 3. Gzip decompression bomb guard must reject oversized payloads
    oversized_gz = gzip.compress(b"A" * 2048)
    with pytest.raises(ValueError, match="exceeds maximum allowed size"):
        safe_decompress_if_gzip(oversized_gz, max_bytes=1024)

    # 4. Upload offline KEV JSON + gzipped EPSS CSV via multipart endpoint (runs as strata_app)
    assert KEV_SAMPLE_PATH.is_file(), f"Missing {KEV_SAMPLE_PATH}"
    assert EPSS_SAMPLE_PATH.is_file(), f"Missing {EPSS_SAMPLE_PATH}"
    kev_bytes = KEV_SAMPLE_PATH.read_bytes()
    epss_gz_bytes = gzip.compress(EPSS_SAMPLE_PATH.read_bytes())

    upload_resp = await api_client.post(
        "/api/v1/feeds/import-offline",
        headers=headers,
        files={
            "kev_file": ("cisa_kev_sample.json", kev_bytes, "application/json"),
            "epss_file": ("epss_scores_sample.csv.gz", epss_gz_bytes, "application/gzip"),
        },
    )
    assert upload_resp.status_code == 200, upload_resp.text
    body = upload_resp.json()
    assert body["kev_upserted"] >= 6
    assert body["epss_upserted"] >= 8
    assert body["enrichment_as_of"] is not None

    # 5. Feed status endpoint reflects populated tables
    status_resp = await api_client.get("/api/v1/feeds/status", headers=headers)
    assert status_resp.status_code == 200
    st = status_resp.json()
    assert st["kev_count"] >= 6
    assert st["epss_count"] >= 8
    assert st["enrichment_as_of"] is not None


@pytest.mark.asyncio
async def test_kev_epss_enrichment_dedup_and_coverage_safe_auto_closure() -> None:
    """Verifies KEV severity_source='kev_override', EPSS scoring, Scan.enrichment_as_of,
    deterministic dedup_fingerprint normalization, and coverage-safe auto-closure
    (never closing findings on cdn_waf_third_party_skipped or timeout targets).
    """
    now = dt.datetime.now(dt.timezone.utc)
    scope_snapshot = {
        "demo_mode": True,
        "vantage_point": "demo",
        "authorized_scopes": [{"asset_or_domain": "demo-target", "include_subdomains": False}],
    }
    synthetic_check_kev = f"m2-test-kev-{uuid.uuid4().hex[:8]}"
    synthetic_check_epss = f"m2-test-epss-{uuid.uuid4().hex[:8]}"

    # Deterministic fingerprint stability check (trailing slash & query string normalization)
    fp1 = compute_dedup_fingerprint(
        tenant_id=TENANT_ALPHA_ID,
        hostname="DEMO-TARGET.",
        port=3000,
        scheme="HTTP",
        check_id=synthetic_check_kev,
        normalized_endpoint="/api/v1/log4j/",
    )
    fp2 = compute_dedup_fingerprint(
        tenant_id=TENANT_ALPHA_ID,
        hostname="demo-target",
        port=3000,
        scheme="http",
        check_id=synthetic_check_kev,
        normalized_endpoint="/api//v1/log4j?foo=bar",
    )
    assert fp1 == fp2

    async with session_scope() as session:
        await set_tenant_context(session, TENANT_ALPHA_ID)

        # --- Scan A: Ingest a KEV CVE + an EPSS-only CVE ---
        scan_a = Scan(
            id=uuid.uuid4(),
            tenant_id=TENANT_ALPHA_ID,
            vantage_point="demo",
            scope_snapshot_json=scope_snapshot,
            status="running",
            created_by_user_id=ALPHA_ADMIN_ID,
            created_at=now,
        )
        session.add(scan_a)
        await session.flush()

        batch_a = WorkerIngestRequest(
            tool_run=ToolRunIngest(
                tool_name="nuclei",
                tool_version="v3.3.8",
                exit_status=0,
                targets_attempted=["http://demo-target:3000"],
                targets_skipped=[],
                executed_check_ids=[synthetic_check_kev, synthetic_check_epss],
                duration_ms=100,
            ),
            findings=[
                FindingIngest(
                    hostname="demo-target",
                    port=3000,
                    scheme="http",
                    check_id=synthetic_check_kev,
                    title="Synthetic Log4Shell KEV Enrichment Check",
                    normalized_endpoint="/api/v1/log4j/",
                    cve_id="cve-2021-44228",
                    cwe_id="CWE-917",
                    severity="high",
                    confidence="verified",
                    evidence={"matched_at": "http://demo-target:3000/api/v1/log4j"},
                ),
                FindingIngest(
                    hostname="demo-target",
                    port=3000,
                    scheme="http",
                    check_id=synthetic_check_epss,
                    title="Synthetic EPSS-Only CVE Check",
                    normalized_endpoint="/api/v1/epss",
                    cve_id="CVE-2024-0001",
                    severity="medium",
                    confidence="detected",
                    evidence={"matched_at": "http://demo-target:3000/api/v1/epss"},
                ),
            ],
        )
        res_a = await ingest_worker_batch(session, scan=scan_a, payload=batch_a)
        assert res_a.findings_upserted == 2
        assert scan_a.enrichment_as_of is not None

        kev_finding = (
            await session.execute(
                select(Finding).where(Finding.dedup_fingerprint == fp1)
            )
        ).scalar_one()
        assert kev_finding.cve_id == "CVE-2021-44228"
        assert kev_finding.severity == "critical"
        assert kev_finding.severity_source == "kev_override"
        assert kev_finding.severity_original == "high"
        assert kev_finding.status == "open"

        kev_obs = (
            await session.execute(
                select(FindingObservation).where(
                    FindingObservation.finding_id == kev_finding.id,
                    FindingObservation.scan_id == scan_a.id,
                )
            )
        ).scalar_one()
        assert kev_obs.kev_date_added == dt.date(2021, 12, 10)
        assert float(kev_obs.epss_score) == pytest.approx(0.97565, abs=1e-5)
        assert float(kev_obs.epss_percentile) == pytest.approx(0.99999, abs=1e-5)

        epss_fp = compute_dedup_fingerprint(
            tenant_id=TENANT_ALPHA_ID,
            hostname="demo-target",
            port=3000,
            scheme="http",
            check_id=synthetic_check_epss,
            normalized_endpoint="/api/v1/epss",
        )
        epss_finding = (
            await session.execute(
                select(Finding).where(Finding.dedup_fingerprint == epss_fp)
            )
        ).scalar_one()
        assert epss_finding.severity == "medium"
        assert epss_finding.severity_source == "nuclei_template"
        epss_obs = (
            await session.execute(
                select(FindingObservation).where(
                    FindingObservation.finding_id == epss_finding.id,
                    FindingObservation.scan_id == scan_a.id,
                )
            )
        ).scalar_one()
        assert epss_obs.kev_date_added is None
        assert float(epss_obs.epss_score) == pytest.approx(0.12345, abs=1e-5)

        # --- Scan B: Target skipped with cdn_waf_third_party_skipped -> MUST NOT auto-close ---
        scan_b = Scan(
            id=uuid.uuid4(),
            tenant_id=TENANT_ALPHA_ID,
            vantage_point="demo",
            scope_snapshot_json=scope_snapshot,
            status="running",
            created_by_user_id=ALPHA_ADMIN_ID,
            created_at=now,
        )
        session.add(scan_b)
        await session.flush()

        batch_b = WorkerIngestRequest(
            tool_run=ToolRunIngest(
                tool_name="naabu",
                tool_version="v2.3.3",
                exit_status=0,
                targets_attempted=["http://demo-target:3000"],
                targets_skipped=[
                    SkippedTargetRecord(
                        target="demo-target",
                        reason=SkipReason.CDN_WAF_THIRD_PARTY_SKIPPED,
                        detail="Simulated CDN/WAF skip must prevent auto-closure",
                    )
                ],
                executed_check_ids=[synthetic_check_kev, synthetic_check_epss],
                duration_ms=50,
            ),
            findings=[],
        )
        await ingest_worker_batch(session, scan=scan_b, payload=batch_b)
        closed_on_skip = await run_coverage_safe_auto_closure(session, scan=scan_b)
        assert closed_on_skip == 0
        await session.refresh(kev_finding)
        await session.refresh(epss_finding)
        assert kev_finding.status == "open"
        assert epss_finding.status == "open"

        # --- Scan C: Clean re-run of synthetic_check_kev ONLY (not observed) -> closes ONLY kev_finding ---
        scan_c = Scan(
            id=uuid.uuid4(),
            tenant_id=TENANT_ALPHA_ID,
            vantage_point="demo",
            scope_snapshot_json=scope_snapshot,
            status="running",
            created_by_user_id=ALPHA_ADMIN_ID,
            created_at=now,
        )
        session.add(scan_c)
        await session.flush()

        batch_c = WorkerIngestRequest(
            tool_run=ToolRunIngest(
                tool_name="nuclei",
                tool_version="v3.3.8",
                exit_status=0,
                targets_attempted=["http://demo-target:3000"],
                targets_skipped=[],
                executed_check_ids=[synthetic_check_kev],
                duration_ms=80,
            ),
            findings=[],
        )
        await ingest_worker_batch(session, scan=scan_c, payload=batch_c)
        closed_on_clean = await run_coverage_safe_auto_closure(session, scan=scan_c)
        assert closed_on_clean == 1
        await session.refresh(kev_finding)
        await session.refresh(epss_finding)
        assert kev_finding.status == "fixed"
        assert epss_finding.status == "open"  # check_id was NOT in executed_check_ids

        # Clean up synthetic findings/scans so demo tenant state remains clean
        await session.delete(kev_finding)
        await session.delete(epss_finding)
        await session.delete(scan_c)
        await session.delete(scan_b)
        await session.delete(scan_a)
        await session.flush()


@pytest.mark.asyncio
async def test_full_m2_demo_target_pipeline_coverage_and_deduplication(
    api_client: httpx.AsyncClient,
) -> None:
    """Runs two sequential live scans against demo-target through scanner-worker:
    1. Verifies all 8 M2 tools (subfinder, dnsx, cdncheck, checkdmarc, naabu -s c, tlsx, httpx, nuclei)
       emit ToolRun coverage with real versions and canonical SkipReasons.
    2. Verifies all 5 custom Shadow AI templates were loaded into Nuclei's executed_check_ids.
    3. Verifies repeated scan deduplicates onto identical Finding IDs with 2 observations each.
    """
    alpha_token = await _login(api_client, "admin@alpha.local", "AlphaAdminPassword123!")
    headers = {"Authorization": f"Bearer {alpha_token}"}
    scope_id = await _ensure_demo_scope(client=api_client, headers=headers)
    created_scan_ids: list[str] = []

    try:
        # --- Live Scan 1 ---
        scan1 = await _run_and_wait_scan(api_client, headers)
        assert scan1["status"] in ("completed", "partial"), f"Scan 1 failed: {scan1}"
        scan1_id = scan1["id"]
        created_scan_ids.append(scan1_id)

        tool_runs_by_name = {tr["tool_name"]: tr for tr in scan1["tool_runs"]}
        assert EXPECTED_M2_TOOLS.issubset(tool_runs_by_name.keys()), (
            f"Missing M2 ToolRuns: {EXPECTED_M2_TOOLS - set(tool_runs_by_name.keys())}"
        )

        for tool_name in EXPECTED_M2_TOOLS:
            tr = tool_runs_by_name[tool_name]
            assert tr["tool_version"] != "unknown", f"Unknown tool_version for {tool_name}"

        # Verify canonical SkipReasons on passive recon & email audit under DEMO_MODE=true
        sub_skips = tool_runs_by_name["subfinder"]["targets_skipped_json"]
        assert any(s.get("reason") == "mode_passive_recon_disabled" for s in sub_skips), sub_skips

        dmarc_skips = tool_runs_by_name["checkdmarc"]["targets_skipped_json"]
        assert any(s.get("reason") == "non_fqdn_demo_host" for s in dmarc_skips), dmarc_skips

        # Verify dnsx resolved demo-target, cdncheck exited 0, naabu discovered port 3000 in TCP connect mode
        assert "demo-target" in tool_runs_by_name["dnsx"]["targets_attempted"]
        assert tool_runs_by_name["dnsx"]["exit_status"] == 0
        assert tool_runs_by_name["cdncheck"]["exit_status"] == 0
        assert len(tool_runs_by_name["naabu"]["targets_attempted"]) >= 1
        assert tool_runs_by_name["naabu"]["exit_status"] == 0
        assert scan1["status"] == "completed", f"Expected completed status, got: {scan1}"

        # Verify Shadow AI templates are registered in Nuclei's executed_check_ids_json
        nuclei_checks = set(tool_runs_by_name["nuclei"]["executed_check_ids_json"])
        assert EXPECTED_SHADOW_AI_TEMPLATES.issubset(nuclei_checks), (
            f"Missing Shadow AI templates in Nuclei run: {EXPECTED_SHADOW_AI_TEMPLATES - nuclei_checks}"
        )

        # Verify Scan 1 summary has enrichment_as_of, discovered assets (dns, tcp:3000, http:3000), and findings
        summary1_resp = await api_client.get(f"/api/v1/scans/{scan1_id}/summary", headers=headers)
        assert summary1_resp.status_code == 200, summary1_resp.text
        summary1 = summary1_resp.json()
        assert summary1["enrichment_as_of"] is not None
        assert summary1["total_findings"] >= 1
        assert any(a["hostname"] == "demo-target" and a["scheme"] == "tcp" and a["port"] == 3000 for a in summary1["assets"])
        assert any(a["hostname"] == "demo-target" and a["scheme"] == "http" and a["port"] == 3000 for a in summary1["assets"])

        scan1_finding_ids_by_fp = {
            f["dedup_fingerprint"]: f["id"] for f in summary1["findings"]
        }
        assert len(scan1_finding_ids_by_fp) >= 1

        # --- Live Scan 2 (Verify Deterministic Deduplication onto Identical Finding.id) ---
        scan2 = await _run_and_wait_scan(api_client, headers)
        assert scan2["status"] in ("completed", "partial"), f"Scan 2 failed: {scan2}"
        scan2_id = scan2["id"]
        created_scan_ids.append(scan2_id)

        summary2_resp = await api_client.get(f"/api/v1/scans/{scan2_id}/summary", headers=headers)
        assert summary2_resp.status_code == 200, summary2_resp.text
        summary2 = summary2_resp.json()
        scan2_finding_ids_by_fp = {
            f["dedup_fingerprint"]: f["id"] for f in summary2["findings"]
        }

        # Every finding observed in both scans must retain the exact same stable Finding.id
        common_fps = set(scan1_finding_ids_by_fp.keys()) & set(scan2_finding_ids_by_fp.keys())
        assert len(common_fps) >= 1
        for fp in common_fps:
            assert scan1_finding_ids_by_fp[fp] == scan2_finding_ids_by_fp[fp]

            # And each stable Finding must have distinct FindingObservation rows for scan1 and scan2
            detail_resp = await api_client.get(
                f"/api/v1/findings/{scan2_finding_ids_by_fp[fp]}",
                headers=headers,
            )
            assert detail_resp.status_code == 200
            obs_scan_ids = {o["scan_id"] for o in detail_resp.json()["observations"]}
            assert scan1_id in obs_scan_ids
            assert scan2_id in obs_scan_ids
    finally:
        async with session_scope() as session:
            await set_tenant_context(session, TENANT_ALPHA_ID)
            for sid in created_scan_ids:
                s_obj = (
                    await session.execute(select(Scan).where(Scan.id == uuid.UUID(sid)))
                ).scalar_one_or_none()
                if s_obj is not None:
                    await session.delete(s_obj)
            sc_obj = (
                await session.execute(
                    select(ScopeAuthorization).where(ScopeAuthorization.id == uuid.UUID(scope_id))
                )
            ).scalar_one_or_none()
            if sc_obj is not None:
                await session.delete(sc_obj)
            await session.flush()
