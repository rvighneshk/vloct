"""Deterministic offline mock triage provider (default LLM_MOCK_MODE=true).

Generates evidence-grounded, strictly non-conclusive Malaysian cybersecurity & AI
governance explanations using ONLY the redacted finding fields supplied by `api`.
Zero network calls, zero local LLM weights, zero fabricated CVEs, zero legal verdicts.
"""

from __future__ import annotations

from typing import Any


def generate_mock_proposals(
    findings: list[dict[str, Any]],
    *,
    model_name: str,
) -> tuple[str, str, list[dict[str, str]]]:
    """Return (provider_mode, model_name, proposals) for deterministic local dev/demo."""
    proposals: list[dict[str, str]] = []
    for f in findings:
        finding_id = str(f["finding_id"])
        check_id = str(f.get("check_id") or "unknown-check")
        title = str(f.get("title") or "Observed Finding")
        target = str(f.get("target") or "authorized-target")
        endpoint = str(f.get("normalized_endpoint") or "/")
        severity = str(f.get("severity") or "info").upper()
        cve_id = f.get("cve_id")
        cwe_id = f.get("cwe_id")
        kev_date = f.get("kev_date_added")
        epss_score = f.get("epss_score")
        is_shadow_ai = bool(f.get("is_shadow_ai", False))
        ai_service_type = f.get("ai_service_type")

        cve_clause = f" linked to observed identifier {cve_id}" if cve_id else ""
        cwe_clause = f" ({cwe_id})" if cwe_id else ""
        kev_clause = (
            f" CISA KEV enrichment indicates active exploitation history (added {kev_date})."
            if kev_date
            else ""
        )
        epss_clause = (
            f" Observed EPSS exploit-probability score is {float(epss_score):.5f}."
            if epss_score is not None
            else ""
        )

        if is_shadow_ai:
            explanation = (
                f"[{severity}] External discovery check '{check_id}' identified a potentially "
                f"unauthenticated AI service ('{title}', service type: {ai_service_type or 'ai'}) "
                f"at {target}{endpoint}{cwe_clause}.{kev_clause}{epss_clause} "
                f"Unauthenticated exposure of AI inference, vector, or orchestration interfaces "
                f"increases the risk of unauthorized model invocation, configuration disclosure, "
                f"or unmonitored data handling."
            )
            remediation = (
                "Restrict network access to the AI interface behind an authenticated internal "
                "reverse proxy or private VPC segment, verify whether the service is approved "
                "in the Hybrid AI Asset Governance Register with an assigned business and "
                "technical owner, and re-scan after remediation to confirm closure."
            )
            governance_note = (
                "Non-conclusive governance indicator: requires owner verification under internal "
                "cyber risk controls (MCCG 2021 Practices 10.1/10.2), AI inventory readiness "
                "(AI Nation 2030 Enabler E14 / AIGE 2024 / Proposed Malaysia AI Governance Bill "
                "2027 at principle level only), and DPO/legal review if personal data processing "
                "is confirmed."
            )
        else:
            explanation = (
                f"[{severity}] Authorized surface check '{check_id}' observed '{title}'{cve_clause}"
                f"{cwe_clause} on {target}{endpoint}.{kev_clause}{epss_clause} "
                f"This technical observation indicates an exposed service surface or configuration "
                f"weakness that should be reviewed against organizational hardening baselines."
            )
            remediation = (
                f"Validate the observed behavior on {target}{endpoint} with the asset owner, "
                f"apply vendor patches or configuration hardening to minimize unnecessary exposure "
                f"and banner/version disclosure, and run an authorized follow-up scan to confirm "
                f"remediation."
            )
            governance_note = (
                "Non-conclusive governance indicator: track remediation through organizational "
                "risk management (MCCG 2021 Practices 10.1/10.2) and evaluate relevance to "
                "Cyber Security Act 2024 (Act 854) / PDPA security safeguards with qualified "
                "DPO and legal counsel sign-off."
            )

        proposals.append(
            {
                "finding_id": finding_id,
                "explanation": explanation,
                "remediation": remediation,
                "governance_note": governance_note,
            }
        )

    clean_model = model_name.strip()
    if clean_model.lower().startswith("mock:"):
        clean_model = clean_model.split(":", 1)[1].strip()
    clean_model = clean_model or "qwen2.5-14b-instruct"
    return "mock", clean_model, proposals
