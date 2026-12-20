export interface AuthUser {
  user_id: string;
  tenant_id: string;
  tenant_name?: string | null;
  tenant_slug?: string | null;
  email: string;
  role: "admin" | "auditor";
}

export interface ScopeItem {
  id: string;
  tenant_id: string;
  asset_or_domain: string;
  include_subdomains: boolean;
  proof_method: "dns_txt" | "file_challenge" | "manual_attestation" | "demo_mode";
  token: string;
  verification_status: "pending" | "verified" | "failed";
  verified_at: string | null;
  ttl_expires_at: string;
  revoked_at: string | null;
  created_at: string;
}

export interface ToolRunItem {
  id: string;
  tool_name: string;
  tool_version: string;
  exit_status: number;
  targets_attempted: string[];
  targets_skipped_json: Array<{ target?: string; reason?: string; detail?: string }>;
  executed_check_ids_json: string[];
  duration_ms: number;
  stderr_summary: string | null;
  started_at: string;
  completed_at: string;
}

export interface ScanItem {
  id: string;
  tenant_id: string;
  vantage_point: string;
  scope_snapshot_json: Record<string, unknown>;
  enrichment_as_of: string | null;
  status: string;
  triage_status: string;
  created_by_user_id: string;
  started_at: string | null;
  completed_at: string | null;
  error_summary: string | null;
  created_at: string;
}

export interface ScanDetail extends ScanItem {
  tool_runs: ToolRunItem[];
  asset_count: number;
  finding_count: number;
}

export interface FindingItem {
  id: string;
  tenant_id: string;
  asset_id: string;
  hostname: string | null;
  port: number | null;
  scheme: string | null;
  check_id: string;
  title: string;
  normalized_endpoint: string;
  dedup_fingerprint: string;
  cve_id: string | null;
  cwe_id: string | null;
  severity: string;
  severity_source: string;
  severity_original: string;
  confidence: string;
  status: string;
  human_review_status: string;
  first_seen: string;
  last_seen: string;
  latest_evidence_sha256_hash: string | null;
  kev_date_added: string | null;
  epss_score: number | null;
  epss_percentile: number | null;
}

export interface RegulatoryMappingTag {
  framework_name: string;
  provision_code: string;
  legal_status: "existing_law" | "published_policy" | "proposed_legislation";
  effective_date?: string | null;
  rationale?: string;
}

export interface FindingDetail extends FindingItem {
  scan_id?: string | null;
  scan_triage_status?: string | null;
  llm_explanation_json: {
    source?: string;
    scan_id?: string;
    explanation?: string;
    remediation?: string;
    governance_note?: string;
    provider_mode?: string;
    model_name?: string;
    validated_at?: string;
  } | null;
  redacted_evidence_snippet?: Record<string, unknown> | null;
  regulatory_mappings?: RegulatoryMappingTag[];
  deterministic_explanation?: string | null;
  deterministic_remediation?: string | null;
  governance_implication?: string | null;
  observations: Array<{
    id: string;
    scan_id: string;
    tool_run_id: string;
    template_version: string;
    kev_date_added: string | null;
    epss_score: number | null;
    epss_percentile: number | null;
    evidence_sha256_hash: string;
    observed_at: string;
  }>;
}

export interface AiAssetItem {
  id: string;
  tenant_id: string;
  service_name: string;
  service_type: "inference" | "vector_db" | "orchestration" | "ui" | "saas_llm";
  discovery_source: "nuclei_auto" | "csv_import" | "manual";
  host_asset_id: string | null;
  external_endpoint: string | null;
  business_owner: string | null;
  technical_owner: string | null;
  hosting_location: string;
  data_classification: string;
  approved_use_case: string | null;
  governance_status: "registered" | "pending_review" | "unverified";
  source_finding_id: string | null;
  last_verified_at: string;
  created_at: string;
  updated_at: string;
}

export interface AiRegisterListResponse {
  summary: {
    total: number;
    unverified: number;
    pending_review: number;
    registered: number;
    by_source: Record<string, number>;
    by_service_type: Record<string, number>;
  };
  items: AiAssetItem[];
}

export interface TriageAuditItem {
  id: string;
  scan_id: string;
  finding_id: string | null;
  claimed_finding_id_raw: string | null;
  provider_mode: string;
  model_name: string;
  prompt_nonce: string;
  redaction_counts_json: Record<string, number>;
  validation_outcome: string;
  rejection_reasons_json: string[];
  created_at: string;
}

export interface ScanReportJson {
  provenance: {
    report_format_version: string;
    generation_mode: "deterministic" | "hybrid_llm_validated";
    llm_used: boolean;
    generated_at: string;
    tenant_name: string;
    tenant_slug: string;
    scan_id: string;
    scan_status: string;
    triage_status: string;
    vantage_point: string;
    enrichment_as_of: string | null;
    catalog_version: string;
    legal_framing_disclaimer: string;
  };
  executive_summary: {
    total_assets: number;
    total_findings: number;
    severity_counts: Record<string, number>;
    kev_flagged_findings: number;
    shadow_ai_findings: number;
    ai_register_summary: {
      total: number;
      unverified: number;
      pending_review: number;
      registered: number;
    };
    regulatory_reference_counts: Record<string, number>;
  };
  findings: Array<{
    finding_id: string;
    title: string;
    tier_1_technical_evidence: {
      target: string;
      normalized_endpoint: string;
      check_id: string;
      severity: string;
      cve_id: string | null;
      evidence_sha256_hash: string;
      evidence_integrity_verified: boolean;
    };
    tier_2_security_interpretation: {
      source: string;
      explanation: string;
      remediation: string;
      provenance_badge: string;
    };
  }>;
  coverage_and_not_assessed: {
    tool_runs: Array<{
      tool_name: string;
      tool_version: string;
      exit_status: number;
      targets_attempted_count: number;
      targets_skipped_count: number;
      executed_checks_count: number;
      duration_ms: number;
    }>;
    not_assessed_items: Array<{
      tool_name: string;
      target: string;
      reason: string;
      reason_explanation: string;
      detail: string | null;
    }>;
    inherent_scope_exclusions: string[];
  };
}

const TOKEN_STORAGE_KEY = "vloct_jwt_token";

export const IS_STATIC_DEMO = import.meta.env.VITE_STATIC_DEMO === "true";

async function loadDemoProvider() {
  return import("../demo/demoProvider");
}

function demoDisabledError(): never {
  throw new Error("Requires a self-hosted VLOCT Docker deployment for live execution.");
}

export function getStoredToken(): string | null {
  return window.sessionStorage.getItem(TOKEN_STORAGE_KEY);
}

export function setStoredToken(token: string | null): void {
  if (token) {
    window.sessionStorage.setItem(TOKEN_STORAGE_KEY, token);
  } else {
    window.sessionStorage.removeItem(TOKEN_STORAGE_KEY);
  }
}

async function apiFetch<T>(path: string, init: RequestInit = {}): Promise<T> {
  const token = getStoredToken();
  const headers = new Headers(init.headers);
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }
  if (init.body && !(init.body instanceof FormData) && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }

  const resp = await fetch(path, { ...init, headers });
  if (!resp.ok) {
    let detail = `HTTP ${resp.status}`;
    try {
      const errBody = await resp.json();
      if (errBody && typeof errBody.detail === "string") {
        detail = errBody.detail;
      }
    } catch {
      // ignore JSON parse failure
    }
    throw new Error(detail);
  }
  if (resp.status === 204) {
    return undefined as T;
  }
  return (await resp.json()) as T;
}

export async function login(email: string, password: string): Promise<AuthUser> {
  if (IS_STATIC_DEMO) {
    const demo = await loadDemoProvider();
    return demo.demoGetMe();
  }
  const data = await apiFetch<{ access_token: string }>("/api/v1/auth/login", {
    method: "POST",
    body: JSON.stringify({ email, password }),
  });
  setStoredToken(data.access_token);
  return getMe();
}

export async function getMe(): Promise<AuthUser> {
  if (IS_STATIC_DEMO) {
    const demo = await loadDemoProvider();
    return demo.demoGetMe();
  }
  return apiFetch<AuthUser>("/api/v1/auth/me");
}

export async function listScopes(): Promise<ScopeItem[]> {
  if (IS_STATIC_DEMO) {
    const demo = await loadDemoProvider();
    return demo.demoListScopes();
  }
  return apiFetch<ScopeItem[]>("/api/v1/scopes");
}

export async function createScope(payload: {
  asset_or_domain: string;
  include_subdomains: boolean;
  proof_method: ScopeItem["proof_method"];
  ttl_hours: number;
}): Promise<ScopeItem> {
  if (IS_STATIC_DEMO) demoDisabledError();
  return apiFetch<ScopeItem>("/api/v1/scopes", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function verifyScope(
  scopeId: string
): Promise<{ scope_id: string; job_id: string; status: string }> {
  if (IS_STATIC_DEMO) demoDisabledError();
  return apiFetch(`/api/v1/scopes/${scopeId}/verify`, { method: "POST" });
}

export async function revokeScope(scopeId: string): Promise<ScopeItem> {
  if (IS_STATIC_DEMO) demoDisabledError();
  return apiFetch<ScopeItem>(`/api/v1/scopes/${scopeId}/revoke`, { method: "POST" });
}

export async function listScans(): Promise<ScanItem[]> {
  if (IS_STATIC_DEMO) {
    const demo = await loadDemoProvider();
    return demo.demoListScans();
  }
  return apiFetch<ScanItem[]>("/api/v1/scans");
}

export async function createScan(targets: string[]): Promise<ScanItem> {
  if (IS_STATIC_DEMO) demoDisabledError();
  return apiFetch<ScanItem>("/api/v1/scans", {
    method: "POST",
    body: JSON.stringify({ targets }),
  });
}

export async function getScanDetail(scanId: string): Promise<ScanDetail> {
  if (IS_STATIC_DEMO) {
    const demo = await loadDemoProvider();
    return demo.demoGetScanDetail(scanId);
  }
  return apiFetch<ScanDetail>(`/api/v1/scans/${scanId}`);
}

export async function triggerScanTriage(
  scanId: string
): Promise<{ scan_id: string; job_id: string; triage_status: string }> {
  if (IS_STATIC_DEMO) demoDisabledError();
  return apiFetch(`/api/v1/scans/${scanId}/triage`, { method: "POST" });
}

export async function listScanTriageAudit(scanId: string): Promise<TriageAuditItem[]> {
  if (IS_STATIC_DEMO) {
    const demo = await loadDemoProvider();
    return demo.demoListScanTriageAudit(scanId);
  }
  return apiFetch<TriageAuditItem[]>(`/api/v1/scans/${scanId}/triage-audit`);
}

export async function listFindings(scanId?: string): Promise<FindingItem[]> {
  if (IS_STATIC_DEMO) {
    const demo = await loadDemoProvider();
    return demo.demoListFindings(scanId);
  }
  const qs = scanId ? `?scan_id=${encodeURIComponent(scanId)}` : "";
  return apiFetch<FindingItem[]>(`/api/v1/findings${qs}`);
}

export function formatModelLabel(providerMode?: string | null, modelName?: string | null): string {
  const provider = (providerMode || "mock").trim();
  let model = (modelName || "unknown").trim();
  const prefix = `${provider.toLowerCase()}:`;
  if (model.toLowerCase().startsWith(prefix)) {
    model = model.slice(prefix.length).trim();
  }
  return `${provider} / ${model || "unknown"}`;
}

export function formatUtcTimestamp(iso?: string | null): string {
  if (!iso) return "N/A";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toISOString().replace("T", " ").slice(0, 19) + " UTC";
}

export async function getFindingDetail(
  findingId: string,
  scanId?: string | null
): Promise<FindingDetail> {
  if (IS_STATIC_DEMO) {
    const demo = await loadDemoProvider();
    return demo.demoGetFindingDetail(findingId, scanId);
  }
  const qs = scanId ? `?scan_id=${encodeURIComponent(scanId)}` : "";
  return apiFetch<FindingDetail>(`/api/v1/findings/${findingId}${qs}`);
}

export async function updateFindingReview(
  findingId: string,
  humanReviewStatus: "pending" | "reviewed" | "accepted_risk" | "false_positive"
): Promise<FindingItem> {
  if (IS_STATIC_DEMO) {
    const demo = await loadDemoProvider();
    return demo.demoUpdateFindingReview(findingId, humanReviewStatus);
  }
  return apiFetch<FindingItem>(`/api/v1/findings/${findingId}/review`, {
    method: "PATCH",
    body: JSON.stringify({ human_review_status: humanReviewStatus }),
  });
}

export async function listAiRegister(): Promise<AiRegisterListResponse> {
  if (IS_STATIC_DEMO) {
    const demo = await loadDemoProvider();
    return demo.demoListAiRegister();
  }
  return apiFetch<AiRegisterListResponse>("/api/v1/ai-register");
}

export async function createAiAsset(payload: {
  service_name: string;
  service_type: AiAssetItem["service_type"];
  external_endpoint?: string;
  business_owner?: string;
  technical_owner?: string;
  hosting_location: string;
  data_classification: string;
  approved_use_case?: string;
  governance_status: AiAssetItem["governance_status"];
}): Promise<AiAssetItem> {
  if (IS_STATIC_DEMO) demoDisabledError();
  return apiFetch<AiAssetItem>("/api/v1/ai-register", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function updateAiAsset(
  assetId: string,
  payload: Partial<{
    business_owner: string;
    technical_owner: string;
    hosting_location: string;
    data_classification: string;
    approved_use_case: string;
    governance_status: AiAssetItem["governance_status"];
  }>
): Promise<AiAssetItem> {
  if (IS_STATIC_DEMO) {
    const demo = await loadDemoProvider();
    return demo.demoUpdateAiAsset(assetId, payload);
  }
  return apiFetch<AiAssetItem>(`/api/v1/ai-register/${assetId}`, {
    method: "PATCH",
    body: JSON.stringify(payload),
  });
}

export async function deleteAiAsset(assetId: string): Promise<void> {
  if (IS_STATIC_DEMO) demoDisabledError();
  return apiFetch<void>(`/api/v1/ai-register/${assetId}`, { method: "DELETE" });
}

export async function uploadAiRegisterCsv(
  file: File
): Promise<{
  imported_count: number;
  rows_skipped: number;
  errors: Array<{ row_number: number; error: string }>;
}> {
  if (IS_STATIC_DEMO) demoDisabledError();
  const form = new FormData();
  form.append("file", file);
  return apiFetch("/api/v1/ai-register/import-csv", {
    method: "POST",
    body: form,
  });
}

export async function fetchScanReportJson(scanId: string): Promise<ScanReportJson> {
  if (IS_STATIC_DEMO) {
    const demo = await loadDemoProvider();
    return demo.demoFetchScanReportJson(scanId);
  }
  return apiFetch<ScanReportJson>(`/api/v1/scans/${scanId}/report.json`);
}

export async function fetchScanReportHtml(scanId: string): Promise<string> {
  if (IS_STATIC_DEMO) {
    const demo = await loadDemoProvider();
    return demo.demoFetchScanReportHtml(scanId);
  }
  const token = getStoredToken();
  const headers = new Headers();
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }
  const resp = await fetch(`/api/v1/scans/${scanId}/report.html`, { headers });
  if (!resp.ok) {
    throw new Error(`Failed to fetch HTML report (HTTP ${resp.status})`);
  }
  return resp.text();
}
