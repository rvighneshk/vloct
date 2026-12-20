from __future__ import annotations

import asyncio
import datetime as dt
import json
import uuid
from pathlib import Path

import httpx
import pytest
from pydantic import ValidationError
from sqlalchemy import select

from app.db.models import AiAssetRegister, Asset, CheckCatalog, Finding, Scan, ScopeAuthorization, Tenant, User
from app.db.session import session_scope, set_auth_lookup_context, set_tenant_context
from app.schemas.worker import FindingIngest, ToolRunIngest, WorkerIngestRequest
from app.security.auth import hash_password
from app.services.ai_register import neutralize_csv_cell
from app.services.catalog_seed import (
    RegulatoryMappingEntry,
    find_prohibited_legal_phrases,
    seed_check_catalog,
)
from app.services.ingest import ingest_worker_batch

TENANT_ALPHA_ID = uuid.UUID("11111111-1111-1111-1111-111111111111")
ALPHA_ADMIN_ID = uuid.UUID("11111111-1111-1111-1111-000000000001")

SAMPLE_FEEDS_DIR = Path("/app/catalog/feeds_sample")
KEV_SAMPLE_PATH = SAMPLE_FEEDS_DIR / "cisa_kev_sample.json"
EPSS_SAMPLE_PATH = SAMPLE_FEEDS_DIR / "epss_scores_sample.csv"

EXPECTED_SHADOW_AI_CHECKS = {
    "ai-ollama-unauth-api": "inference",
    "ai-vllm-openai-models": "inference",
    "ai-gradio-config-exposure": "ui",
    "ai-langserve-openapi": "orchestration",
    "ai-qdrant-collections-unauth": "vector_db",
}


async def _login(client: httpx.AsyncClient, email: str, password: str) -> str:
    resp = await client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert resp.status_code == 200, f"Login failed for {email}: {resp.text}"
    return str(resp.json()["access_token"])


async def _ensure_demo_scope(
    client: httpx.AsyncClient,
    headers: dict[str, str],
    domain: str = "demo-target",
) -> str:
    resp = await client.post(
        "/api/v1/scopes",
        headers=headers,
        json={
            "asset_or_domain": domain,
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
    targets: list[str] | None = None,
    timeout_polls: int = 90,
) -> dict:
    create_resp = await client.post(
        "/api/v1/scans",
        headers=headers,
        json={"targets": targets or ["demo-target"]},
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
async def test_check_catalog_regulatory_separation_and_idempotent_seed(
    api_client: httpx.AsyncClient,
) -> None:
    """Verifies check_catalog idempotent seeding from Git YAML and strict separation of
    existing_law, published_policy (including MCCG 2021 Practices 10.1 & 10.2), and
    proposed_legislation (principle-level only, effective_date=None, zero prohibited verdicts).
    """
    async with session_scope() as session:
        first_run = await seed_check_catalog(session)
        second_run = await seed_check_catalog(session)

    assert first_run["catalog_version"] == "malaysia_regulatory_v1.0.0"
    assert first_run["checks_upserted"] == second_run["checks_upserted"]
    assert first_run["shadow_ai_detectors"] == 5

    # Validator must reject proposed legislation pretending to have an effective_date
    with pytest.raises(ValidationError, match="effective_date=null"):
        RegulatoryMappingEntry(
            framework_name="Proposed Malaysia AI Governance Bill (2027)",
            provision_code="AI-BILL-2027-PRIN-TEST",
            legal_status="proposed_legislation",
            effective_date="2027-01-01",
            reviewer="Test",
            mapping_version="v1.0.0",
        )

    # Validator must reject prohibited conclusive legal verdict phrases
    with pytest.raises(ValidationError, match="Prohibited legal verdict phrase"):
        RegulatoryMappingEntry(
            framework_name="PDPA 2010",
            provision_code="PDPA-S9",
            legal_status="existing_law",
            effective_date="2025-06-01",
            reviewer="Test",
            mapping_version="v1.0.0",
            rationale="This exposure is a personal data breach and violates the PDPA.",
        )

    alpha_token = await _login(api_client, "admin@alpha.local", "AlphaAdminPassword123!")
    headers = {"Authorization": f"Bearer {alpha_token}"}
    cat_resp = await api_client.get("/api/v1/catalog", headers=headers)
    assert cat_resp.status_code == 200, cat_resp.text
    catalog_items = cat_resp.json()
    by_id = {item["check_id"]: item for item in catalog_items}

    # Verify all 5 Shadow AI detectors + demo target check are seeded with correct metadata
    for check_id, expected_type in EXPECTED_SHADOW_AI_CHECKS.items():
        assert check_id in by_id, f"Missing Shadow AI check_id {check_id}"
        assert by_id[check_id]["is_shadow_ai_detector"] is True
        assert by_id[check_id]["ai_service_type"] == expected_type

    assert "juice-shop-surface-version" in by_id
    assert by_id["juice-shop-surface-version"]["is_shadow_ai_detector"] is False

    seen_existing: set[str] = set()
    seen_policy: set[str] = set()
    seen_proposed: set[str] = set()
    seen_mccg_provisions: set[str] = set()

    for item in catalog_items:
        for text_field in (
            item["deterministic_explanation"],
            item["deterministic_remediation"],
            item["governance_implication"],
        ):
            assert find_prohibited_legal_phrases(text_field) == []

        for mapping in item["regulatory_mappings_json"]:
            status_val = mapping["legal_status"]
            assert status_val in ("existing_law", "published_policy", "proposed_legislation")
            assert find_prohibited_legal_phrases(mapping.get("rationale", "")) == []
            if status_val == "existing_law":
                assert mapping["effective_date"] is not None
                seen_existing.add(mapping["framework_name"])
            elif status_val == "published_policy":
                seen_policy.add(mapping["framework_name"])
                if "MCCG 2021" in mapping["framework_name"]:
                    seen_mccg_provisions.add(mapping["provision_code"])
            else:
                assert mapping["effective_date"] is None
                seen_proposed.add(mapping["framework_name"])

    assert any("Cyber Security Act 2024" in name for name in seen_existing)
    assert any("PDPA" in name for name in seen_existing)
    assert any("Computer Crimes Act 1997" in name for name in seen_existing)
    assert any("AI Nation 2030" in name for name in seen_policy)
    assert any("AIGE 2024" in name for name in seen_policy)
    assert any("MCCG 2021" in name for name in seen_policy)
    assert any("10.1" in p for p in seen_mccg_provisions)
    assert any("10.2" in p for p in seen_mccg_provisions)
    assert any("Proposed Malaysia AI Governance Bill (2027)" in name for name in seen_proposed)


@pytest.mark.asyncio
async def test_ai_asset_register_collision_free_asset_and_tenant_deletion() -> None:
    """Verifies:
    1. Shadow AI ingest auto-upserts ai_asset_register rows with discovery_source='nuclei_auto'
       and initial governance_status='unverified', and preserves admin sign-off on re-scan.
    2. Multiple auto-discovered Shadow AI rows on distinct Asset hosts with the SAME service_type
       can have their parent Asset rows deleted (nulling host_asset_id & source_finding_id)
       without triggering any unique-index collision on uq_ai_register_auto_host.
    3. Deleting an entire Tenant containing multiple auto-discovered + manual AI register rows
       cascades cleanly with zero unique-index or FK violations.
    """
    now = dt.datetime.now(dt.timezone.utc)
    temp_tenant_id = uuid.uuid4()
    temp_user_id = uuid.uuid4()
    temp_slug = f"m3-del-test-{temp_tenant_id.hex[:8]}"

    # Create disposable tenant + user + two distinct host assets with same service_type='inference'
    async with session_scope() as session:
        await set_auth_lookup_context(session, True)
        await set_tenant_context(session, temp_tenant_id)
        tenant = Tenant(id=temp_tenant_id, name="Temp M3 Deletion Tenant", slug=temp_slug)
        user = User(
            id=temp_user_id,
            tenant_id=temp_tenant_id,
            email=f"admin@{temp_slug}.local",
            password_hash=hash_password("TempPassword123!"),
            role="admin",
            is_active=True,
        )
        session.add(tenant)
        session.add(user)
        await session.flush()

        # Two distinct hosts (distinct port on demo-target to stay 100% within DEMO_MODE scope)
        scan = Scan(
            id=uuid.uuid4(),
            tenant_id=temp_tenant_id,
            vantage_point="demo",
            scope_snapshot_json={
                "demo_mode": True,
                "vantage_point": "demo",
                "authorized_scopes": [{"asset_or_domain": "demo-target", "include_subdomains": False}],
            },
            status="running",
            created_by_user_id=temp_user_id,
            created_at=now,
        )
        session.add(scan)
        await session.flush()

        batch = WorkerIngestRequest(
            tool_run=ToolRunIngest(
                tool_name="nuclei",
                tool_version="v3.3.8",
                exit_status=0,
                targets_attempted=["http://demo-target:11434", "http://demo-target:8000"],
                targets_skipped=[],
                executed_check_ids=["ai-ollama-unauth-api", "ai-vllm-openai-models"],
                duration_ms=120,
            ),
            findings=[
                FindingIngest(
                    hostname="demo-target",
                    port=11434,
                    scheme="http",
                    check_id="ai-ollama-unauth-api",
                    title="Unauthenticated Ollama LLM Inference API Exposure",
                    normalized_endpoint="/api/tags",
                    cwe_id="CWE-306",
                    severity="high",
                    confidence="verified",
                    evidence={"models": ["qwen2.5:14b"]},
                ),
                FindingIngest(
                    hostname="demo-target",
                    port=8000,
                    scheme="http",
                    check_id="ai-vllm-openai-models",
                    title="Unauthenticated vLLM OpenAI-Compatible Inference Endpoint Exposure",
                    normalized_endpoint="/v1/models",
                    cwe_id="CWE-306",
                    severity="high",
                    confidence="verified",
                    evidence={"models": ["llama-3.1-8b"]},
                ),
            ],
        )
        res = await ingest_worker_batch(session, scan=scan, payload=batch)
        assert res.findings_upserted == 2

        ai_rows = list(
            (
                await session.execute(
                    select(AiAssetRegister).where(AiAssetRegister.discovery_source == "nuclei_auto")
                )
            )
            .scalars()
            .all()
        )
        assert len(ai_rows) == 2
        assert all(r.service_type == "inference" for r in ai_rows)
        assert all(r.governance_status == "unverified" for r in ai_rows)
        assert all(r.host_asset_id is not None for r in ai_rows)
        assert all(r.source_finding_id is not None for r in ai_rows)

        # Admin reviews first auto-discovered AI asset -> re-ingest must preserve governance_status
        ai_rows[0].governance_status = "registered"
        ai_rows[0].business_owner = "Head of AI Engineering"
        await session.flush()

        res_again = await ingest_worker_batch(session, scan=scan, payload=batch)
        assert res_again.findings_upserted == 2
        await session.refresh(ai_rows[0])
        assert ai_rows[0].governance_status == "registered"
        assert ai_rows[0].business_owner == "Head of AI Engineering"

        # Delete BOTH parent Asset rows -> host_asset_id & source_finding_id become NULL without collision!
        assets = list((await session.execute(select(Asset))).scalars().all())
        assert len(assets) == 2
        for asset in assets:
            await session.delete(asset)
        await session.flush()

        # Verify both ai_asset_register rows survived with NULL host_asset_id & source_finding_id
        remaining_ai = list(
            (
                await session.execute(
                    select(AiAssetRegister).execution_options(populate_existing=True)
                )
            )
            .scalars()
            .all()
        )
        assert len(remaining_ai) == 2
        assert all(r.host_asset_id is None for r in remaining_ai)
        assert all(r.source_finding_id is None for r in remaining_ai)

        # Also add two new active assets + Shadow AI detections + manual SaaS row, then delete entire Tenant
        res_before_tenant_del = await ingest_worker_batch(session, scan=scan, payload=batch)
        assert res_before_tenant_del.findings_upserted == 2
        session.add(
            AiAssetRegister(
                id=uuid.uuid4(),
                tenant_id=temp_tenant_id,
                service_name="ChatGPT Enterprise",
                service_type="saas_llm",
                discovery_source="manual",
                hosting_location="SaaS (US/SG)",
                data_classification="internal",
                governance_status="registered",
            )
        )
        await session.flush()

        # Deleting the entire Tenant must cascade cleanly with zero unique-index collision
        await session.delete(tenant)
        await session.flush()

        post_del_tenant = (
            await session.execute(select(Tenant).where(Tenant.id == temp_tenant_id))
        ).scalar_one_or_none()
        assert post_del_tenant is None


@pytest.mark.asyncio
async def test_hybrid_ai_register_csv_formula_neutralization_manual_crud_and_rls(
    api_client: httpx.AsyncClient,
) -> None:
    """Verifies CSV import with formula-injection neutralization, manual SaaS CRUD,
    idempotent CSV re-import, RBAC (auditor read-only), and strict RLS isolation
    between Tenant Alpha and Tenant Beta.
    """
    # Unit check on formula neutralization helper
    assert neutralize_csv_cell("=CMD|' /C calc'!A0") == "'=CMD|' /C calc'!A0"
    assert neutralize_csv_cell("+1+1") == "'+1+1"
    assert neutralize_csv_cell("-2+3") == "'-2+3"
    assert neutralize_csv_cell("@SUM(A1:A5)") == "'@SUM(A1:A5)"
    assert neutralize_csv_cell("  \t=HYPERLINK(\"http://x\")") == "'=HYPERLINK(\"http://x\")"
    assert neutralize_csv_cell("Normal SaaS LLM") == "Normal SaaS LLM"

    alpha_admin = await _login(api_client, "admin@alpha.local", "AlphaAdminPassword123!")
    alpha_auditor = await _login(api_client, "auditor@alpha.local", "AlphaAuditorPassword123!")
    beta_admin = await _login(api_client, "admin@beta.local", "BetaAdminPassword123!")

    alpha_headers = {"Authorization": f"Bearer {alpha_admin}"}
    auditor_headers = {"Authorization": f"Bearer {alpha_auditor}"}
    beta_headers = {"Authorization": f"Bearer {beta_admin}"}

    unique_suffix = uuid.uuid4().hex[:6]
    manual_name = f"ChatGPT Team {unique_suffix}"
    created_ai_ids: list[str] = []

    try:
        # 1. Auditor cannot create manual AI asset (403)
        auditor_post = await api_client.post(
            "/api/v1/ai-register",
            headers=auditor_headers,
            json={"service_name": manual_name, "service_type": "saas_llm"},
        )
        assert auditor_post.status_code == 403

        # 2. Admin creates manual SaaS AI entry
        create_resp = await api_client.post(
            "/api/v1/ai-register",
            headers=alpha_headers,
            json={
                "service_name": manual_name,
                "service_type": "saas_llm",
                "external_endpoint": "https://chatgpt.com",
                "business_owner": "Digital Transformation Office",
                "technical_owner": "Enterprise IT Security",
                "hosting_location": "SaaS (OpenAI Enterprise)",
                "data_classification": "internal",
                "approved_use_case": "Drafting non-confidential internal documentation",
                "governance_status": "registered",
            },
        )
        assert create_resp.status_code == 201, create_resp.text
        manual_asset = create_resp.json()
        manual_id = manual_asset["id"]
        created_ai_ids.append(manual_id)
        assert manual_asset["discovery_source"] == "manual"
        assert manual_asset["governance_status"] == "registered"

        # 3. Duplicate manual creation returns 409 Conflict
        dup_resp = await api_client.post(
            "/api/v1/ai-register",
            headers=alpha_headers,
            json={"service_name": manual_name.lower(), "service_type": "saas_llm"},
        )
        assert dup_resp.status_code == 409

        # 4. CSV import with formula injection payloads + valid SaaS/internal rows + 1 invalid row
        csv_content = (
            "service_name,service_type,external_endpoint,business_owner,technical_owner,"
            "hosting_location,data_classification,approved_use_case,governance_status\n"
            f"Microsoft 365 Copilot {unique_suffix},saas_llm,https://copilot.microsoft.com,"
            "Corporate Ops,IT Platform,SaaS (MY/SG Region),confidential,"
            "Approved enterprise productivity assistant,registered\n"
            f"=CMD|' /C calc'!A0 {unique_suffix},orchestration,https://rag.internal.local,"
            "+DangerousOwner,@TechLead,On-Prem KL DC,restricted,=SUM(1+1),pending_review\n"
            "Invalid Row Missing Type,not_a_real_type,,Owner,Tech,MY,internal,Test,pending_review\n"
        ).encode("utf-8")

        csv_resp = await api_client.post(
            "/api/v1/ai-register/import-csv",
            headers=alpha_headers,
            files={"file": ("ai_inventory.csv", csv_content, "text/csv")},
        )
        assert csv_resp.status_code == 200, csv_resp.text
        csv_body = csv_resp.json()
        for item in csv_body["items"]:
            created_ai_ids.append(item["id"])
        assert csv_body["imported_count"] == 2
        assert csv_body["rows_skipped"] == 1
        assert len(csv_body["errors"]) == 1

        # Verify formula-injection payloads were neutralized (leading apostrophe, never raw =/+/@)
        formula_item = next(i for i in csv_body["items"] if i["service_type"] == "orchestration")
        assert formula_item["service_name"].startswith("'=CMD")
        assert formula_item["business_owner"].startswith("'+DangerousOwner")
        assert formula_item["technical_owner"].startswith("'@TechLead")
        assert formula_item["approved_use_case"].startswith("'=SUM(1+1)")
        assert formula_item["discovery_source"] == "csv_import"

        # Re-importing the exact same CSV is idempotent (same IDs updated, not duplicated)
        csv_resp_2 = await api_client.post(
            "/api/v1/ai-register/import-csv",
            headers=alpha_headers,
            files={"file": ("ai_inventory.csv", csv_content, "text/csv")},
        )
        assert csv_resp_2.status_code == 200
        assert {i["id"] for i in csv_resp_2.json()["items"]} == {i["id"] for i in csv_body["items"]}

        # 5. Patch governance status on CSV-imported item
        patch_resp = await api_client.patch(
            f"/api/v1/ai-register/{formula_item['id']}",
            headers=alpha_headers,
            json={"governance_status": "registered", "business_owner": "AI Governance Committee"},
        )
        assert patch_resp.status_code == 200
        assert patch_resp.json()["governance_status"] == "registered"
        assert patch_resp.json()["business_owner"] == "AI Governance Committee"

        # 6. Auditor can list register and see manual + csv_import combined
        list_resp = await api_client.get("/api/v1/ai-register", headers=auditor_headers)
        assert list_resp.status_code == 200
        list_body = list_resp.json()
        listed_ids = {i["id"] for i in list_body["items"]}
        assert manual_id in listed_ids
        assert formula_item["id"] in listed_ids
        assert list_body["summary"]["by_source"]["manual"] >= 1
        assert list_body["summary"]["by_source"]["csv_import"] >= 2

        # 7. Strict RLS isolation: Tenant Beta cannot view, patch, or delete Tenant Alpha's AI register rows
        beta_get = await api_client.get(f"/api/v1/ai-register/{manual_id}", headers=beta_headers)
        assert beta_get.status_code == 404
        beta_patch = await api_client.patch(
            f"/api/v1/ai-register/{manual_id}",
            headers=beta_headers,
            json={"governance_status": "unverified"},
        )
        assert beta_patch.status_code == 404
        beta_list = await api_client.get("/api/v1/ai-register", headers=beta_headers)
        assert beta_list.status_code == 200
        assert manual_id not in {i["id"] for i in beta_list.json()["items"]}
    finally:
        # Clean up ALL test-created AI register entries so dev DB stays completely clean
        for ai_id in created_ai_ids:
            await api_client.delete(f"/api/v1/ai-register/{ai_id}", headers=alpha_headers)


@pytest.mark.asyncio
async def test_m3_demo_target_deterministic_report_json_and_html(
    api_client: httpx.AsyncClient,
) -> None:
    """Runs live demo-target verification end-to-end (zero LLM required):
    - Ensures catalog & offline KEV/EPSS feeds are populated.
    - Executes a real scan against demo-target via scanner-worker.
    - Verifies /report.json and /report.html render 4-tier non-conclusive findings,
      hybrid AI Asset Governance Register, mandatory Coverage & Not-Assessed section,
      strictly partitioned Malaysian Regulatory Reference Index, print-ready HTML CSS,
      and zero prohibited legal verdict phrases.
    """
    alpha_admin = await _login(api_client, "admin@alpha.local", "AlphaAdminPassword123!")
    beta_admin = await _login(api_client, "admin@beta.local", "BetaAdminPassword123!")
    alpha_headers = {"Authorization": f"Bearer {alpha_admin}"}
    beta_headers = {"Authorization": f"Bearer {beta_admin}"}

    # Ensure offline KEV/EPSS sample feeds are loaded so enrichment_as_of is stamped
    upload_resp = await api_client.post(
        "/api/v1/feeds/import-offline",
        headers=alpha_headers,
        files={
            "kev_file": ("cisa_kev_sample.json", KEV_SAMPLE_PATH.read_bytes(), "application/json"),
            "epss_file": ("epss_scores_sample.csv", EPSS_SAMPLE_PATH.read_bytes(), "text/csv"),
        },
    )
    assert upload_resp.status_code == 200, upload_resp.text

    created_scope_ids: list[str] = []
    scan_id: str | None = None
    try:
        created_scope_ids.append(await _ensure_demo_scope(api_client, alpha_headers, "demo-target"))
        created_scope_ids.append(await _ensure_demo_scope(api_client, alpha_headers, "demo-shadow-ai"))
        scan = await _run_and_wait_scan(
            api_client,
            alpha_headers,
            targets=["demo-target", "demo-shadow-ai"],
        )
        assert scan["status"] in ("completed", "partial"), f"Scan failed: {scan}"
        scan_id = scan["id"]

        # Tenant Beta must NOT be able to access Tenant Alpha's JSON or HTML report (RLS)
        assert (await api_client.get(f"/api/v1/scans/{scan_id}/report.json", headers=beta_headers)).status_code == 404
        assert (await api_client.get(f"/api/v1/scans/{scan_id}/report.html", headers=beta_headers)).status_code == 404

        # Fetch deterministic JSON report
        json_resp = await api_client.get(f"/api/v1/scans/{scan_id}/report.json", headers=alpha_headers)
        assert json_resp.status_code == 200, json_resp.text
        report = json_resp.json()

        # 1. Provenance & zero-LLM assertions
        prov = report["provenance"]
        assert prov["generation_mode"] == "deterministic"
        assert prov["llm_used"] is False
        assert prov["vantage_point"] == "demo"
        assert prov["enrichment_as_of"] is not None
        assert prov["catalog_version"] == "malaysia_regulatory_v1.0.0"
        assert prov["scan_id"] == scan_id

        # 2. Findings with 4-tier non-conclusive framing & evidence SHA-256 verification
        assert report["executive_summary"]["total_findings"] >= 2
        assert report["executive_summary"]["shadow_ai_findings"] >= 1
        assert len(report["findings"]) >= 2
        juice_finding = next(
            (
                f
                for f in report["findings"]
                if f["tier_1_technical_evidence"]["check_id"] == "juice-shop-surface-version"
            ),
            None,
        )
        assert juice_finding is not None, "Expected juice-shop-surface-version finding on demo-target"
        assert juice_finding["tier_1_technical_evidence"]["evidence_integrity_verified"] is True
        assert len(juice_finding["tier_1_technical_evidence"]["evidence_sha256_hash"]) == 64
        assert juice_finding["tier_2_security_interpretation"]["source"] == "check_catalog"
        assert len(juice_finding["tier_3_governance_implication"]["regulatory_mappings"]["existing_law"]) >= 1
        assert len(juice_finding["tier_3_governance_implication"]["regulatory_mappings"]["published_policy"]) >= 1
        assert len(juice_finding["tier_3_governance_implication"]["regulatory_mappings"]["proposed_legislation"]) >= 1
        assert juice_finding["tier_4_compliance_conclusion"]["requires_human_signoff"] is True

        shadow_ai_finding = next(
            (
                f
                for f in report["findings"]
                if f["tier_1_technical_evidence"]["check_id"] == "ai-ollama-unauth-api"
            ),
            None,
        )
        assert shadow_ai_finding is not None, "Expected ai-ollama-unauth-api finding on demo-shadow-ai"
        assert shadow_ai_finding["tier_3_governance_implication"]["is_shadow_ai"] is True

        # 3. Hybrid AI Asset Register auto-populated by nuclei_auto from demo-shadow-ai
        assert report["ai_asset_register"]["summary"]["total"] >= 1
        assert report["ai_asset_register"]["summary"]["by_source"]["nuclei_auto"] >= 1

        # 4. Mandatory Coverage & Not-Assessed section
        coverage = report["coverage_and_not_assessed"]
        tool_names = {tr["tool_name"] for tr in coverage["tool_runs"]}
        assert {"subfinder", "dnsx", "cdncheck", "checkdmarc", "naabu", "tlsx", "httpx", "nuclei"}.issubset(
            tool_names
        )
        skip_reasons = {item["reason"] for item in coverage["not_assessed_items"]}
        assert "mode_passive_recon_disabled" in skip_reasons
        assert "non_fqdn_demo_host" in skip_reasons
        assert len(coverage["inherent_scope_exclusions"]) >= 3

        # 5. Strictly partitioned Regulatory Reference Index
        reg_idx = report["regulatory_index"]
        assert any("Cyber Security Act 2024" in f["framework_name"] for f in reg_idx["existing_law"])
        assert any("PDPA" in f["framework_name"] for f in reg_idx["existing_law"])
        assert any("MCCG 2021" in f["framework_name"] for f in reg_idx["published_policy"])
        assert any("AI Nation 2030" in f["framework_name"] for f in reg_idx["published_policy"])
        assert any(
            "Proposed Malaysia AI Governance Bill (2027)" in f["framework_name"]
            and f["effective_date"] is None
            for f in reg_idx["proposed_legislation"]
        )

        # 6. Fetch print-ready EN HTML report & verify headers, structure, and zero prohibited verdicts
        html_resp = await api_client.get(f"/api/v1/scans/{scan_id}/report.html", headers=alpha_headers)
        assert html_resp.status_code == 200, html_resp.text
        assert "text/html" in html_resp.headers.get("content-type", "")
        assert html_resp.headers.get("x-frame-options") == "DENY"
        assert html_resp.headers.get("x-content-type-options") == "nosniff"
        assert "default-src 'none'" in html_resp.headers.get("content-security-policy", "")

        html_text = html_resp.text
        assert "@media print" in html_text
        assert "No (Zero-LLM)" in html_text
        assert "Tier 1 — Technical Evidence (Observed)" in html_text
        assert "Tier 2 — Security Interpretation" in html_text
        assert "Tier 3 — Governance Implication" in html_text
        assert "Tier 4 — Compliance Conclusion" in html_text
        assert "Hybrid AI Asset Governance Register" in html_text
        assert "Coverage &amp; Not-Assessed" in html_text
        assert "Malaysian Regulatory Reference Index" in html_text
        assert "Existing Binding Law" in html_text
        assert "Published Policy &amp; Corporate Governance" in html_text
        assert "Proposed Legislation (Principle-Level Mapping Only" in html_text
        assert "juice-shop-surface-version" in html_text
        assert "ai-ollama-unauth-api" in html_text

        # Zero prohibited conclusive legal verdict phrases in EITHER JSON or HTML output
        json_serialized = json.dumps(report, ensure_ascii=False)
        assert find_prohibited_legal_phrases(json_serialized) == []
        assert find_prohibited_legal_phrases(html_text) == []
    finally:
        async with session_scope() as session:
            await set_tenant_context(session, TENANT_ALPHA_ID)
            if scan_id:
                s_obj = (
                    await session.execute(select(Scan).where(Scan.id == uuid.UUID(scan_id)))
                ).scalar_one_or_none()
                if s_obj is not None:
                    await session.delete(s_obj)
            for sc_id in created_scope_ids:
                sc_obj = (
                    await session.execute(
                        select(ScopeAuthorization).where(ScopeAuthorization.id == uuid.UUID(sc_id))
                    )
                ).scalar_one_or_none()
                if sc_obj is not None:
                    await session.delete(sc_obj)
            await session.flush()
