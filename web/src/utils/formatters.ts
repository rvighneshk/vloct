export const STATIC_DEMO_TOOLTIP =
  "Requires a self-hosted VLOCT Docker deployment for live execution.";

const SCAN_AND_TRIAGE_STATUS_LABELS: Record<string, string> = {
  completed: "Completed",
  partial: "Partial",
  running: "Running",
  queued: "Queued",
  failed: "Failed",
  not_requested: "Not Requested",
  pending: "Pending Review",
  fallback_deterministic: "Deterministic Fallback",
};

const SCOPE_STATUS_LABELS: Record<string, string> = {
  verified: "Verified",
  pending: "Pending",
  failed: "Failed",
  revoked: "Revoked",
};

const PROOF_METHOD_LABELS: Record<string, string> = {
  demo_mode: "Demo Mode",
  manual_attestation: "Manual Attestation",
  dns_txt: "DNS TXT",
  file_challenge: "File Challenge",
};

const GENERATION_MODE_LABELS: Record<string, string> = {
  hybrid_llm_validated: "Hybrid (LLM Validated)",
  deterministic: "Deterministic (Zero-LLM)",
};

const DISCOVERY_SOURCE_LABELS: Record<string, string> = {
  nuclei_auto: "Auto-Discovered (Nuclei)",
  csv_import: "CSV Import",
  manual: "Manual",
};

const HOSTING_LOCATION_LABELS: Record<string, string> = {
  external_discovered: "External (Auto-Discovered)",
  unknown: "Unknown",
};

const GOVERNANCE_STATUS_LABELS: Record<string, string> = {
  registered: "Registered",
  pending_review: "Pending Review",
  unverified: "Unverified (Shadow AI)",
};

const SERVICE_TYPE_LABELS: Record<string, string> = {
  saas_llm: "SaaS LLM",
  inference: "Inference",
  vector_db: "Vector DB",
  orchestration: "Orchestration",
  ui: "AI Web UI",
};

const DATA_CLASSIFICATION_LABELS: Record<string, string> = {
  public: "Public",
  internal: "Internal",
  confidential: "Confidential",
  restricted: "Restricted",
  unclassified: "Unclassified",
};

const REVIEW_STATUS_LABELS: Record<string, string> = {
  pending: "Pending Review",
  reviewed: "Reviewed",
  accepted_risk: "Accepted Risk",
  false_positive: "False Positive",
};

const SKIP_REASON_LABELS: Record<string, string> = {
  mode_passive_recon_disabled: "Passive Recon Disabled (Mode)",
  non_fqdn_demo_host: "Non-FQDN Demo Host",
  timeout_or_unreachable: "No TLS / Unreachable",
  cdn_waf_third_party_skipped: "CDN / WAF Third-Party Skipped",
  dns_nxdomain_or_unresolvable: "DNS Unresolvable (NXDOMAIN)",
  out_of_scope_or_private_ip: "Out of Scope / Private IP",
  rate_limit_or_output_cap: "Rate Limit / Output Cap",
};

const CONFIDENCE_LABELS: Record<string, string> = {
  verified: "Verified",
  detected: "Detected",
  inferred: "Inferred",
  likely: "Likely",
  informational: "Informational",
};

const VANTAGE_POINT_LABELS: Record<string, string> = {
  demo: "Demo (Isolated)",
  external_cloud: "External Cloud",
  offline_import: "Offline Import",
};

const TRIAGE_OUTCOME_LABELS: Record<string, string> = {
  accepted: "Accepted",
  rejected_hallucinated_id: "Rejected (Hallucinated ID)",
  rejected_cross_tenant: "Rejected (Cross-Tenant)",
  rejected_hallucinated_cve: "Rejected (Hallucinated CVE)",
  rejected_legal_verdict: "Rejected (Legal Verdict)",
  rejected_prompt_injection: "Rejected (Prompt Injection)",
  fallback_deterministic: "Deterministic Fallback",
};

const SEVERITY_RANK: Record<string, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

function titleCaseFallback(raw: string): string {
  return raw
    .replace(/_/g, " ")
    .replace(/\b\w/g, (ch) => ch.toUpperCase());
}

function lookupLabel(
  map: Record<string, string>,
  value?: string | null,
  fallback = "N/A",
  preserveUnknown = false
): string {
  if (!value) return fallback;
  const trimmed = value.trim();
  if (!trimmed) return fallback;
  const exact = map[trimmed] ?? map[trimmed.toLowerCase()];
  if (exact) return exact;
  return preserveUnknown ? trimmed : titleCaseFallback(trimmed);
}

export function formatScanStatus(status?: string | null): string {
  return lookupLabel(SCAN_AND_TRIAGE_STATUS_LABELS, status);
}

export function formatTriageStatus(status?: string | null): string {
  return lookupLabel(SCAN_AND_TRIAGE_STATUS_LABELS, status);
}

export function formatScopeStatus(status?: string | null): string {
  return lookupLabel(SCOPE_STATUS_LABELS, status);
}

export function formatProofMethod(method?: string | null): string {
  return lookupLabel(PROOF_METHOD_LABELS, method);
}

export function formatGenerationMode(mode?: string | null): string {
  return lookupLabel(GENERATION_MODE_LABELS, mode);
}

export function formatDiscoverySource(source?: string | null): string {
  return lookupLabel(DISCOVERY_SOURCE_LABELS, source);
}

export function formatHostingLocation(location?: string | null): string {
  return lookupLabel(HOSTING_LOCATION_LABELS, location, "Unknown", true);
}

export function formatGovernanceStatus(status?: string | null): string {
  return lookupLabel(GOVERNANCE_STATUS_LABELS, status);
}

export function formatServiceType(serviceType?: string | null): string {
  return lookupLabel(SERVICE_TYPE_LABELS, serviceType);
}

export function formatDataClassification(classification?: string | null): string {
  return lookupLabel(DATA_CLASSIFICATION_LABELS, classification, "Unclassified");
}

export function formatReviewStatus(status?: string | null): string {
  return lookupLabel(REVIEW_STATUS_LABELS, status);
}

export function formatSkipReason(reason?: string | null): string {
  return lookupLabel(SKIP_REASON_LABELS, reason, "Skipped");
}

export function formatConfidence(confidence?: string | null): string {
  return lookupLabel(CONFIDENCE_LABELS, confidence);
}

export function formatVantagePoint(vantage?: string | null): string {
  return lookupLabel(VANTAGE_POINT_LABELS, vantage);
}

export function formatTriageOutcome(outcome?: string | null): string {
  return lookupLabel(TRIAGE_OUTCOME_LABELS, outcome);
}

export function formatCweId(cwe?: string | null): string {
  if (!cwe || !cwe.trim()) return "None";
  return cwe.trim().toUpperCase();
}

export function normalizeCweInText(text?: string | null): string {
  if (!text) return "";
  return text.replace(/\bcwe-(\d+)\b/gi, (_, num: string) => `CWE-${num}`);
}

export function formatDurationMs(durationMs: number): string {
  if (!Number.isFinite(durationMs) || durationMs < 0) return "0 ms";
  if (durationMs >= 1000) {
    return `${(durationMs / 1000).toFixed(1)} s`;
  }
  return `${Math.round(durationMs)} ms`;
}

export function sortFindingsBySeverity<T extends { severity: string; title: string }>(
  items: T[]
): T[] {
  return [...items].sort((a, b) => {
    const rankA = SEVERITY_RANK[a.severity.toLowerCase()] ?? 99;
    const rankB = SEVERITY_RANK[b.severity.toLowerCase()] ?? 99;
    if (rankA !== rankB) return rankA - rankB;
    return a.title.localeCompare(b.title);
  });
}
