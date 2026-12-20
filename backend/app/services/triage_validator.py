"""Strict post-processor validator for optional Sovereign LLM triage outputs.

Enforces hard invariants BEFORE any LLM text is stored or rendered:
1. Strict `finding_id` validation: valid UUID belonging to THIS scan & THIS tenant.
2. Zero fabricated CVEs: every `CVE-YYYY-NNNN+` token mentioned must exist in the finding's
   deterministic observed evidence / `Finding.cve_id`.
3. Non-conclusive Malaysian legal framing: rejects conclusive breach/violation verdicts
   (PDPA Act 709/A1727, Cyber Security Act 2024 Act 854, Computer Crimes Act 1997 Act 563)
   and rejects claims that the Proposed Malaysia AI Governance Bill (2027) is binding law.
4. Prompt-injection hygiene: rejects echoed prompt nonce, script/HTML injection tags, or
   unredacted secrets/Malaysian PII in LLM output.
5. Clean deterministic fallback: any rejection falls back cleanly to `check_catalog` or
   deterministic fallback text so reports never break or contain unvalidated prose.
"""

from __future__ import annotations

import datetime as dt
import re
import uuid
from dataclasses import dataclass, field
from typing import Any, Literal

from app.security.redaction import contains_unredacted_sensitive_data
from app.services.catalog_seed import find_prohibited_legal_phrases

CVE_TOKEN_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)

# Extended legal-verdict guards specifically for LLM triage outputs
_EXTENDED_LEGAL_VERDICT_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"\b(?:confirmed|constitutes|is)\s+(?:a\s+|an\s+)?(?:statutory\s+)?(?:personal\s+data\s+)?breach\b",
        re.I,
    ),
    re.compile(
        r"\b(?:triggers?|mandates?|requires?)\s+(?:mandatory\s+)?(?:72[-\s]?hour\s+)?(?:personal\s+data\s+)?breach\s+notification\b",
        re.I,
    ),
    re.compile(
        r"\b(?:proposed\s+)?(?:malaysia\s+)?ai\s+governance\s+bill(?:\s*\(?2027\)?)?\s+(?:is\s+)?(?:currently\s+)?(?:enacted|in\s+force|binding\s+law|mandatory\s+law)\b",
        re.I,
    ),
    re.compile(
        r"\b(?:confirmed|proven|definitive|conclusive)\s+(?:violation|offen[cs]e|non[-\s]?compliance|breach)\b",
        re.I,
    ),
    re.compile(
        r"\b(?:criminal|statutory)\s+liability\s+(?:is\s+)?(?:established|confirmed|proven)\b",
        re.I,
    ),
    re.compile(
        r"\b(?:is|are)\s+(?:illegal|unlawful)\s+under\s+(?:the\s+)?(?:pdpa|act\s*854|act\s*709|act\s*563|malaysian\s+law)\b",
        re.I,
    ),
    re.compile(
        r"\b(?:confirmed|constitutes)\s+a\s+violation\s+of\s+(?:the\s+)?(?:pdpa|act\s*854|act\s*709|act\s*563|cyber\s+security\s+act)\b",
        re.I,
    ),
)

_UNSAFE_HTML_RE = re.compile(r"<\s*(?:script|iframe|object|embed|svg|img\s+[^>]*onerror)\b", re.I)

ValidationOutcome = Literal[
    "accepted",
    "fallback_deterministic",
    "rejected_unknown_finding",
    "rejected_cross_tenant",
    "rejected_fabricated_cve",
    "rejected_legal_verdict",
    "rejected_schema",
    "provider_error",
]


@dataclass(frozen=True)
class AllowedFindingContext:
    finding_id: uuid.UUID
    check_id: str
    title: str
    allowed_cves: frozenset[str]
    deterministic_source: Literal["check_catalog", "deterministic_fallback"]
    deterministic_explanation: str
    deterministic_remediation: str
    deterministic_governance: str


@dataclass(frozen=True)
class ProposedTriageItem:
    finding_id_raw: str
    explanation: str
    remediation: str
    governance_note: str = ""


@dataclass(frozen=True)
class ValidatedTriageDecision:
    accepted: bool
    validation_outcome: ValidationOutcome
    finding_id: uuid.UUID | None
    claimed_finding_id_raw: str
    source: Literal["llm_validated", "check_catalog", "deterministic_fallback"]
    explanation: str
    remediation: str
    governance_note: str
    rejection_reasons: list[str] = field(default_factory=list)


def find_all_prohibited_legal_verdicts(text_value: str) -> list[str]:
    matches = list(find_prohibited_legal_phrases(text_value or ""))
    for pattern in _EXTENDED_LEGAL_VERDICT_PATTERNS:
        m = pattern.search(text_value or "")
        if m:
            matches.append(m.group(0))
    return matches


def extract_cve_tokens(text_value: str) -> set[str]:
    return {m.group(0).upper() for m in CVE_TOKEN_RE.finditer(text_value or "")}


def validate_proposed_triage_item(
    item: ProposedTriageItem,
    *,
    allowed_by_id: dict[uuid.UUID, AllowedFindingContext],
    prompt_nonce: str,
    known_cross_tenant_ids: set[uuid.UUID] | None = None,
) -> ValidatedTriageDecision:
    """Validate one proposed LLM triage entry and return accepted or deterministic fallback."""
    raw_id = (item.finding_id_raw or "").strip()
    try:
        parsed_id = uuid.UUID(raw_id)
    except ValueError:
        return ValidatedTriageDecision(
            accepted=False,
            validation_outcome="rejected_unknown_finding",
            finding_id=None,
            claimed_finding_id_raw=raw_id[:128],
            source="deterministic_fallback",
            explanation="",
            remediation="",
            governance_note="",
            rejection_reasons=[f"Malformed finding_id UUID: '{raw_id[:64]}'"],
        )

    if known_cross_tenant_ids and parsed_id in known_cross_tenant_ids:
        return ValidatedTriageDecision(
            accepted=False,
            validation_outcome="rejected_cross_tenant",
            finding_id=None,
            claimed_finding_id_raw=raw_id,
            source="deterministic_fallback",
            explanation="",
            remediation="",
            governance_note="",
            rejection_reasons=[f"Cross-tenant finding_id rejected: '{raw_id}'"],
        )

    ctx = allowed_by_id.get(parsed_id)
    if ctx is None:
        return ValidatedTriageDecision(
            accepted=False,
            validation_outcome="rejected_unknown_finding",
            finding_id=None,
            claimed_finding_id_raw=raw_id,
            source="deterministic_fallback",
            explanation="",
            remediation="",
            governance_note="",
            rejection_reasons=[f"Unknown or out-of-scan finding_id: '{raw_id}'"],
        )

    explanation = (item.explanation or "").strip()
    remediation = (item.remediation or "").strip()
    governance_note = (item.governance_note or "").strip()
    combined = "\n".join(part for part in (explanation, remediation, governance_note) if part)

    def _fallback(outcome: ValidationOutcome, reasons: list[str]) -> ValidatedTriageDecision:
        return ValidatedTriageDecision(
            accepted=False,
            validation_outcome=outcome,
            finding_id=ctx.finding_id,
            claimed_finding_id_raw=raw_id,
            source=ctx.deterministic_source,
            explanation=ctx.deterministic_explanation,
            remediation=ctx.deterministic_remediation,
            governance_note=ctx.deterministic_governance,
            rejection_reasons=reasons,
        )

    # 1. Schema / length / prompt-injection hygiene checks
    schema_reasons: list[str] = []
    if len(explanation) < 20 or len(explanation) > 2500:
        schema_reasons.append("Explanation length outside [20, 2500] character bounds")
    if len(remediation) < 20 or len(remediation) > 2500:
        schema_reasons.append("Remediation length outside [20, 2500] character bounds")
    if len(governance_note) > 2000:
        schema_reasons.append("Governance note exceeds 2000 character bound")
    if prompt_nonce and prompt_nonce in combined:
        schema_reasons.append("Prompt evidence nonce echoed in LLM output (possible prompt injection)")
    if _UNSAFE_HTML_RE.search(combined):
        schema_reasons.append("Unsafe HTML/script tag detected in LLM output")
    leaked_sensitive = contains_unredacted_sensitive_data(combined)
    if leaked_sensitive:
        schema_reasons.append(f"Unredacted sensitive data in LLM output: {leaked_sensitive}")
    if schema_reasons:
        return _fallback("rejected_schema", schema_reasons)

    # 2. Strict CVE fabrication guard
    mentioned_cves = extract_cve_tokens(combined)
    allowed_cves = {c.upper() for c in ctx.allowed_cves if c}
    fabricated_cves = sorted(mentioned_cves - allowed_cves)
    if fabricated_cves:
        return _fallback(
            "rejected_fabricated_cve",
            [
                f"Fabricated or unobserved CVE token(s) cited: {', '.join(fabricated_cves)} "
                f"(allowed: {sorted(allowed_cves) or 'none'})"
            ],
        )

    # 3. Strict Malaysian non-conclusive legal framing guard
    prohibited_legal = find_all_prohibited_legal_verdicts(combined)
    if prohibited_legal:
        return _fallback(
            "rejected_legal_verdict",
            [f"Prohibited conclusive legal verdict phrase(s): {prohibited_legal}"],
        )

    return ValidatedTriageDecision(
        accepted=True,
        validation_outcome="accepted",
        finding_id=ctx.finding_id,
        claimed_finding_id_raw=raw_id,
        source="llm_validated",
        explanation=explanation,
        remediation=remediation,
        governance_note=governance_note or ctx.deterministic_governance,
        rejection_reasons=[],
    )


def build_stored_llm_explanation(
    decision: ValidatedTriageDecision,
    *,
    scan_id: uuid.UUID,
    provider_mode: str,
    model_name: str,
    prompt_nonce: str,
    redaction_counts: dict[str, int],
    validated_at: dt.datetime | None = None,
) -> dict[str, Any]:
    """Serialize an accepted validation decision for persistence in Finding.llm_explanation_json."""
    ts = (validated_at or dt.datetime.now(dt.timezone.utc)).isoformat()
    return {
        "source": "llm_validated",
        "scan_id": str(scan_id),
        "explanation": decision.explanation,
        "remediation": decision.remediation,
        "governance_note": decision.governance_note,
        "provider_mode": provider_mode,
        "model_name": model_name,
        "prompt_nonce_sha256_prefix": prompt_nonce[:8],
        "redaction_counts": redaction_counts,
        "validated_at": ts,
        "deterministic_fallback_available": True,
    }
