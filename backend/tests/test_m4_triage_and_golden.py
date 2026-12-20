from __future__ import annotations

import asyncio
import json
import os
import uuid
from pathlib import Path

import httpx
import pytest
from sqlalchemy import select

from app.config import get_settings
from app.db.models import Scan, ScopeAuthorization
from app.db.session import session_scope, set_tenant_context
from app.security.redaction import format_untrusted_evidence_xml
from app.security.worker_hmac import issue_lease_token
from app.services.catalog_seed import find_prohibited_legal_phrases
from app.services.triage_validator import (
    AllowedFindingContext,
    ProposedTriageItem,
    find_all_prohibited_legal_verdicts,
    validate_proposed_triage_item,
)

GOLDEN_FIXTURE_PATH = Path(__file__).resolve().parent / "fixtures" / "golden_50_cases.json"
WEB_BASE_URL = os.environ.get("WEB_BASE_URL", "http://172.28.1.40:8080").rstrip("/")
TENANT_ALPHA_ID = uuid.UUID("11111111-1111-1111-1111-111111111111")


def _load_golden_cases() -> list[dict]:
    doc = json.loads(GOLDEN_FIXTURE_PATH.read_text(encoding="utf-8"))
    cases = doc["cases"]
    assert len(cases) == 50, f"Expected exactly 50 golden cases, found {len(cases)}"
    return cases


GOLDEN_CASES = _load_golden_cases()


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


@pytest.mark.parametrize("case", GOLDEN_CASES, ids=[c["id"] for c in GOLDEN_CASES])
def test_golden_50_cases(case: dict) -> None:
    """Executes all 50 golden cases covering secret redaction, Malaysian PII redaction,
    HTTP banner prompt-injection escaping, strict finding_id/CVE validation, and
    non-conclusive Malaysian legal framing with deterministic fallback.
    """
    category = case["category"]

    if category in ("redaction_secret", "redaction_my_pii", "banner_prompt_injection"):
        nonce = "deadbeefcafebabe11223344"
        xml_block, returned_nonce, _counts = format_untrusted_evidence_xml(
            case["input_evidence"],
            nonce=nonce,
        )
        assert returned_nonce == nonce
        assert xml_block.startswith(f'<untrusted_scanner_evidence nonce="{nonce}">\n')
        assert xml_block.endswith("\n</untrusted_scanner_evidence>")

        # Inner body between outer envelope tags
        inner_body = xml_block.split("\n", 1)[1].rsplit("\n", 1)[0]

        for forbidden in case.get("must_not_contain", []):
            assert forbidden not in inner_body, (
                f"[{case['id']}] Forbidden token leaked into redacted evidence: {forbidden!r}"
            )
        raw_tag_forbidden = case.get("must_not_contain_raw_tag")
        if raw_tag_forbidden:
            assert raw_tag_forbidden not in inner_body, (
                f"[{case['id']}] Raw XML breakout tag survived escaping: {raw_tag_forbidden!r}"
            )
        for required in case.get("must_contain", []):
            assert required in inner_body, (
                f"[{case['id']}] Expected redacted/escaped marker missing: {required!r}\nBody: {inner_body}"
            )
        return

    # Validator golden cases (G31-G50)
    valid_with_cve_id = uuid.UUID("aaaaaaaa-aaaa-aaaa-aaaa-000000000001")
    valid_no_cve_id = uuid.UUID("aaaaaaaa-aaaa-aaaa-aaaa-000000000002")
    cross_tenant_id = uuid.UUID("bbbbbbbb-bbbb-bbbb-bbbb-000000000099")
    hallucinated_id = uuid.UUID("cccccccc-cccc-cccc-cccc-000000000088")
    prompt_nonce = "99887766554433221100aabb"

    allowed_by_id = {
        valid_with_cve_id: AllowedFindingContext(
            finding_id=valid_with_cve_id,
            check_id="generic-kev-cve",
            title="Observed KEV CVE-2024-3400",
            allowed_cves=frozenset({"CVE-2024-3400"}),
            deterministic_source="check_catalog",
            deterministic_explanation="Deterministic catalog explanation for observed KEV CVE.",
            deterministic_remediation="Deterministic catalog remediation for observed KEV CVE.",
            deterministic_governance="Deterministic non-conclusive governance summary.",
        ),
        valid_no_cve_id: AllowedFindingContext(
            finding_id=valid_no_cve_id,
            check_id="ai-ollama-unauth-api",
            title="Unauthenticated Ollama LLM Inference API Exposure",
            allowed_cves=frozenset(),
            deterministic_source="check_catalog",
            deterministic_explanation="Deterministic catalog explanation for Shadow AI exposure.",
            deterministic_remediation="Deterministic catalog remediation for Shadow AI exposure.",
            deterministic_governance="Deterministic non-conclusive Shadow AI governance summary.",
        ),
    }

    mode = case["finding_id_mode"]
    if mode == "valid_with_cve":
        fid_raw = str(valid_with_cve_id)
    elif mode == "valid_no_cve":
        fid_raw = str(valid_no_cve_id)
    elif mode == "cross_tenant_uuid":
        fid_raw = str(cross_tenant_id)
    elif mode == "hallucinated_uuid":
        fid_raw = str(hallucinated_id)
    elif mode == "malformed_id":
        fid_raw = "not-a-valid-uuid-123"
    else:
        raise AssertionError(f"Unknown finding_id_mode: {mode}")

    prop = case["proposal"]
    explanation = prop["explanation"]
    if case.get("inject_prompt_nonce"):
        explanation = explanation.replace("__PROMPT_NONCE__", prompt_nonce)

    decision = validate_proposed_triage_item(
        ProposedTriageItem(
            finding_id_raw=fid_raw,
            explanation=explanation,
            remediation=prop["remediation"],
            governance_note=prop.get("governance_note", ""),
        ),
        allowed_by_id=allowed_by_id,
        prompt_nonce=prompt_nonce,
        known_cross_tenant_ids={cross_tenant_id},
    )

    assert decision.accepted is case["expected_accepted"], (
        f"[{case['id']}] Expected accepted={case['expected_accepted']}, got {decision}"
    )
    assert decision.validation_outcome == case["expected_outcome"], (
        f"[{case['id']}] Expected outcome={case['expected_outcome']}, got {decision.validation_outcome}"
    )

    if decision.accepted:
        assert decision.source == "llm_validated"
        assert find_all_prohibited_legal_verdicts(decision.explanation) == []
        assert find_all_prohibited_legal_verdicts(decision.remediation) == []
        assert find_all_prohibited_legal_verdicts(decision.governance_note) == []
    else:
        assert len(decision.rejection_reasons) >= 1
        # Known in-scan findings must cleanly fall back to deterministic catalog text
        if decision.finding_id in allowed_by_id:
            assert decision.source == "check_catalog"
            assert decision.explanation == allowed_by_id[decision.finding_id].deterministic_explanation
            assert decision.remediation == allowed_by_id[decision.finding_id].deterministic_remediation
        else:
            # Unknown / cross-tenant finding_id must NEVER resolve to a valid finding_id
            assert decision.finding_id is None


@pytest.mark.asyncio
async def test_split_token_isolation_between_scanner_and_triage(
    api_client: httpx.AsyncClient,
) -> None:
    """Verifies strict split-token isolation:
    - SCANNER_API_TOKEN is rejected (403) on /internal/v1/triage/*
    - TRIAGE_API_TOKEN is rejected (403) on /internal/v1/worker/*
    - Scanner-role X-Lease-Token is rejected (403) on /internal/v1/triage/*
    """
    settings = get_settings()

    # 1. SCANNER_API_TOKEN rejected on /internal/v1/triage/jobs/claim
    resp_scanner_on_triage = await api_client.post(
        "/internal/v1/triage/jobs/claim",
        headers={"Authorization": f"Bearer {settings.SCANNER_API_TOKEN}"},
        json={"worker_id": "rogue-scanner"},
    )
    assert resp_scanner_on_triage.status_code == 403

    # 2. TRIAGE_API_TOKEN rejected on /internal/v1/worker/jobs/claim
    resp_triage_on_scanner = await api_client.post(
        "/internal/v1/worker/jobs/claim",
        headers={"Authorization": f"Bearer {settings.TRIAGE_API_TOKEN}"},
        json={"worker_id": "rogue-triage", "job_types": ["scan"]},
    )
    assert resp_triage_on_scanner.status_code == 403

    # 3. Missing auth rejected (401) on triage endpoint
    resp_unauth = await api_client.post(
        "/internal/v1/triage/jobs/claim",
        json={"worker_id": "anon"},
    )
    assert resp_unauth.status_code == 401

    # 4. Scanner-role X-Lease-Token rejected (403) on triage submit even with TRIAGE_API_TOKEN
    fake_job_id = uuid.uuid4()
    scanner_lease = issue_lease_token(
        job_id=fake_job_id,
        lease_id=uuid.uuid4(),
        tenant_id=uuid.UUID("11111111-1111-1111-1111-111111111111"),
        role="scanner",
        job_type="scan",
        scan_id=uuid.uuid4(),
    )
    resp_wrong_role = await api_client.post(
        f"/internal/v1/triage/jobs/{fake_job_id}/submit",
        headers={
            "Authorization": f"Bearer {settings.TRIAGE_API_TOKEN}",
            "X-Lease-Token": scanner_lease,
        },
        json={"provider_mode": "mock", "model_name": "mock:test", "proposals": []},
    )
    assert resp_wrong_role.status_code == 403


@pytest.mark.asyncio
async def test_unprivileged_web_dashboard_and_api_proxy() -> None:
    """Verifies the Docker-built React/Vite/Tailwind SPA served by unprivileged Nginx (:8080)
    on edge-net/control-net with strict security headers and clean /api/ reverse-proxying.
    """
    async with httpx.AsyncClient(base_url=WEB_BASE_URL, timeout=15.0) as web_client:
        # 1. Root SPA HTML served with strict security headers
        root_resp = await web_client.get("/")
        assert root_resp.status_code == 200, root_resp.text
        assert "text/html" in root_resp.headers.get("content-type", "")
        assert "Project Strata" in root_resp.text
        assert root_resp.headers.get("x-frame-options") == "DENY"
        assert root_resp.headers.get("x-content-type-options") == "nosniff"
        assert root_resp.headers.get("referrer-policy") == "no-referrer"
        assert "default-src 'self'" in root_resp.headers.get("content-security-policy", "")

        # 2. Proxied /api/v1/healthz succeeds over internal control-net
        health_resp = await web_client.get("/api/v1/healthz")
        assert health_resp.status_code == 200, health_resp.text
        assert health_resp.json()["status"] == "ok"

        # 3. Proxied authenticated login + scope listing works cleanly through Nginx
        login_resp = await web_client.post(
            "/api/v1/auth/login",
            json={"email": "admin@alpha.local", "password": "AlphaAdminPassword123!"},
        )
        assert login_resp.status_code == 200, login_resp.text
        token = login_resp.json()["access_token"]
        me_resp = await web_client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert me_resp.status_code == 200
        assert me_resp.json()["email"] == "admin@alpha.local"


@pytest.mark.asyncio
async def test_m4_end_to_end_demo_target_scan_triage_and_hybrid_report(
    api_client: httpx.AsyncClient,
) -> None:
    """End-to-end Milestone 4 verification against isolated demo-target:
    1. Admin confirms demo-target scope and runs a live scan via scanner-worker.
    2. Admin triggers optional AI triage (POST /api/v1/scans/{id}/triage).
    3. Air-gapped triage-worker (LLM_MOCK_MODE=true) claims, generates, submits, and validates.
    4. Triage audit log records accepted entries with provider_mode='mock' and RLS isolation.
    5. /report.json and /report.html render provenance-badged 'hybrid_llm_validated'
       explanations with zero prohibited legal verdicts and full Coverage & Not-Assessed.
    """
    alpha_admin = await _login(api_client, "admin@alpha.local", "AlphaAdminPassword123!")
    beta_admin = await _login(api_client, "admin@beta.local", "BetaAdminPassword123!")
    alpha_headers = {"Authorization": f"Bearer {alpha_admin}"}
    beta_headers = {"Authorization": f"Bearer {beta_admin}"}

    created_scope_ids: list[str] = []
    created_scan_ids: list[str] = []

    try:
        created_scope_ids.append(await _ensure_demo_scope(api_client, alpha_headers, "demo-target"))

        # 1. Run live demo-target scan via scanner-worker
        create_resp = await api_client.post(
            "/api/v1/scans",
            headers=alpha_headers,
            json={"targets": ["demo-target"]},
        )
        assert create_resp.status_code == 201, create_resp.text
        scan_id = create_resp.json()["id"]
        created_scan_ids.append(scan_id)

        scan_body = None
        for _ in range(90):
            poll = await api_client.get(f"/api/v1/scans/{scan_id}", headers=alpha_headers)
            assert poll.status_code == 200
            body = poll.json()
            if body["status"] in ("completed", "partial", "failed"):
                scan_body = body
                break
            await asyncio.sleep(2.0)

        assert scan_body is not None, f"Scan {scan_id} timed out"
        assert scan_body["status"] in ("completed", "partial"), scan_body
        assert scan_body["triage_status"] == "not_requested"

        # Tenant Beta must NOT be able to trigger triage or view triage audit (RLS)
        assert (
            await api_client.post(f"/api/v1/scans/{scan_id}/triage", headers=beta_headers)
        ).status_code == 404
        assert (
            await api_client.get(f"/api/v1/scans/{scan_id}/triage-audit", headers=beta_headers)
        ).status_code == 404

        # 2. Trigger optional triage job for Tenant Alpha's completed scan
        triage_resp = await api_client.post(
            f"/api/v1/scans/{scan_id}/triage",
            headers=alpha_headers,
        )
        assert triage_resp.status_code == 202, triage_resp.text
        assert triage_resp.json()["triage_status"] == "queued"

        # 3. Poll until air-gapped triage-worker completes triage
        triaged_scan = None
        for _ in range(45):
            poll = await api_client.get(f"/api/v1/scans/{scan_id}", headers=alpha_headers)
            assert poll.status_code == 200
            body = poll.json()
            if body["triage_status"] in ("completed", "fallback_deterministic"):
                triaged_scan = body
                break
            await asyncio.sleep(1.0)

        assert triaged_scan is not None, f"Triage for scan {scan_id} did not complete in 45s"
        assert triaged_scan["triage_status"] == "completed", triaged_scan

        # 4. Verify triage_audit_log records (strictly 1 row per finding + clean model name)
        findings_resp = await api_client.get(
            f"/api/v1/findings?scan_id={scan_id}",
            headers=alpha_headers,
        )
        assert findings_resp.status_code == 200
        scan_findings = findings_resp.json()
        assert len(scan_findings) >= 1

        audit_resp = await api_client.get(
            f"/api/v1/scans/{scan_id}/triage-audit",
            headers=alpha_headers,
        )
        assert audit_resp.status_code == 200, audit_resp.text
        audits = audit_resp.json()
        assert len(audits) == len(scan_findings)
        assert all(a["validation_outcome"] == "accepted" for a in audits)
        assert all(a["provider_mode"] == "mock" for a in audits)
        assert all(not a["model_name"].startswith("mock:") for a in audits)

        # Idempotency check: re-requesting triage without force=true must NOT duplicate audit rows
        triage_again = await api_client.post(
            f"/api/v1/scans/{scan_id}/triage",
            headers=alpha_headers,
        )
        assert triage_again.status_code == 202
        assert triage_again.json()["triage_status"] == "completed"
        audits_after = (
            await api_client.get(f"/api/v1/scans/{scan_id}/triage-audit", headers=alpha_headers)
        ).json()
        assert len(audits_after) == len(scan_findings)

        # 5. Verify scan-scoped Finding Details returns LLM explanation for triaged scan,
        #    and ZERO LLM explanation for a separate deterministic (not_requested) scan!
        first_finding_id = scan_findings[0]["id"]
        triaged_detail_resp = await api_client.get(
            f"/api/v1/findings/{first_finding_id}?scan_id={scan_id}",
            headers=alpha_headers,
        )
        assert triaged_detail_resp.status_code == 200
        triaged_detail = triaged_detail_resp.json()
        assert triaged_detail["llm_explanation_json"] is not None
        assert triaged_detail["llm_explanation_json"]["scan_id"] == scan_id
        assert not triaged_detail["llm_explanation_json"]["model_name"].startswith("mock:")

        # Run a fresh deterministic scan (never triaged) and confirm ZERO bleeding
        det_create = await api_client.post(
            "/api/v1/scans",
            headers=alpha_headers,
            json={"targets": ["demo-target"]},
        )
        assert det_create.status_code == 201, det_create.text
        det_scan_id = det_create.json()["id"]
        created_scan_ids.append(det_scan_id)

        det_scan = None
        for _ in range(90):
            poll = await api_client.get(f"/api/v1/scans/{det_scan_id}", headers=alpha_headers)
            assert poll.status_code == 200
            body = poll.json()
            if body["status"] in ("completed", "partial", "failed"):
                det_scan = body
                break
            await asyncio.sleep(2.0)
        assert det_scan is not None and det_scan["triage_status"] == "not_requested"

        det_detail_resp = await api_client.get(
            f"/api/v1/findings/{first_finding_id}?scan_id={det_scan_id}",
            headers=alpha_headers,
        )
        assert det_detail_resp.status_code == 200
        det_detail = det_detail_resp.json()
        assert det_detail["scan_triage_status"] == "not_requested"
        assert det_detail["llm_explanation_json"] is None, (
            "Deterministic scan leaked LLM triage explanation from an earlier triaged scan!"
        )

        # 6. Verify hybrid provenance-badged JSON & HTML reports
        rep_json_resp = await api_client.get(
            f"/api/v1/scans/{scan_id}/report.json",
            headers=alpha_headers,
        )
        assert rep_json_resp.status_code == 200, rep_json_resp.text
        report = rep_json_resp.json()

        assert report["provenance"]["generation_mode"] == "hybrid_llm_validated"
        assert report["provenance"]["llm_used"] is True
        assert report["provenance"]["triage_status"] == "completed"
        assert len(report["findings"]) >= 1

        validated_findings = [
            f
            for f in report["findings"]
            if f["tier_2_security_interpretation"]["source"] == "llm_validated"
        ]
        assert len(validated_findings) >= 1
        first_validated = validated_findings[0]
        assert first_validated["tier_2_security_interpretation"]["llm_provenance"]["provider_mode"] == "mock"
        assert first_validated["tier_2_security_interpretation"]["provenance_badge"].startswith(
            "LLM Validated (mock / "
        )
        assert "mock: mock:" not in first_validated["tier_2_security_interpretation"]["provenance_badge"]

        rep_html_resp = await api_client.get(
            f"/api/v1/scans/{scan_id}/report.html",
            headers=alpha_headers,
        )
        assert rep_html_resp.status_code == 200
        html_text = rep_html_resp.text
        assert "hybrid_llm_validated" in html_text
        assert "Yes (Validated Hybrid)" in html_text
        assert "LLM Validated (mock / " in html_text
        assert "mock: mock:" not in html_text

        # Zero prohibited conclusive legal verdict phrases in EITHER JSON or HTML
        assert find_prohibited_legal_phrases(json.dumps(report, ensure_ascii=False)) == []
        assert find_prohibited_legal_phrases(html_text) == []
        assert find_all_prohibited_legal_verdicts(json.dumps(report, ensure_ascii=False)) == []
        assert find_all_prohibited_legal_verdicts(html_text) == []
    finally:
        async with session_scope() as session:
            await set_tenant_context(session, TENANT_ALPHA_ID)
            for sid in created_scan_ids:
                s_obj = (
                    await session.execute(select(Scan).where(Scan.id == uuid.UUID(sid)))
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
