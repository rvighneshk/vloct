import type {
  AiAssetItem,
  AiRegisterListResponse,
  AuthUser,
  FindingDetail,
  FindingItem,
  ScanDetail,
  ScanItem,
  ScanReportJson,
  ScopeItem,
  TriageAuditItem,
} from "../api/client";
import rawSnapshot from "./snapshot.json";

export interface StaticDemoSnapshot {
  hybridScanId: string;
  deterministicScanId: string;
  scopes: ScopeItem[];
  scans: ScanItem[];
  scanDetailsById: Record<string, ScanDetail>;
  findingsByScanId: Record<string, FindingItem[]>;
  findingDetailsByScanAndId: Record<string, Record<string, FindingDetail>>;
  aiRegister: AiRegisterListResponse;
  reportsByScanId: Record<string, ScanReportJson>;
  triageAuditsByScanId: Record<string, TriageAuditItem[]>;
  reportHtmlPathByScanId: Record<string, string>;
}

const state: StaticDemoSnapshot = JSON.parse(
  JSON.stringify(rawSnapshot)
) as StaticDemoSnapshot;

const DEMO_USER: AuthUser = {
  user_id: "11111111-1111-1111-1111-000000000002",
  tenant_id: "11111111-1111-1111-1111-111111111111",
  tenant_name: "Tenant Alpha Sdn Bhd",
  tenant_slug: "tenant-alpha",
  email: "auditor@tenant-alpha.my (DEMO)",
  role: "auditor",
};

function clone<T>(val: T): T {
  return JSON.parse(JSON.stringify(val)) as T;
}

function recomputeAiSummary(items: AiAssetItem[]): AiRegisterListResponse["summary"] {
  const bySource: Record<string, number> = {
    nuclei_auto: 0,
    csv_import: 0,
    manual: 0,
  };
  const byServiceType: Record<string, number> = {
    inference: 0,
    vector_db: 0,
    orchestration: 0,
    ui: 0,
    saas_llm: 0,
  };
  let unverified = 0;
  let pendingReview = 0;
  let registered = 0;

  for (const item of items) {
    if (item.discovery_source in bySource) {
      bySource[item.discovery_source] += 1;
    }
    if (item.service_type in byServiceType) {
      byServiceType[item.service_type] += 1;
    }
    if (item.governance_status === "unverified") unverified += 1;
    else if (item.governance_status === "pending_review") pendingReview += 1;
    else if (item.governance_status === "registered") registered += 1;
  }

  return {
    total: items.length,
    unverified,
    pending_review: pendingReview,
    registered,
    by_source: bySource,
    by_service_type: byServiceType,
  };
}

export async function demoGetMe(): Promise<AuthUser> {
  return clone(DEMO_USER);
}

export async function demoListScopes(): Promise<ScopeItem[]> {
  return clone(state.scopes);
}

export async function demoListScans(): Promise<ScanItem[]> {
  return clone(state.scans);
}

export async function demoGetScanDetail(scanId: string): Promise<ScanDetail> {
  const detail = state.scanDetailsById[scanId];
  if (!detail) {
    throw new Error("Scan not found in static demo snapshot");
  }
  return clone(detail);
}

export async function demoListScanTriageAudit(scanId: string): Promise<TriageAuditItem[]> {
  return clone(state.triageAuditsByScanId[scanId] || []);
}

export async function demoListFindings(scanId?: string): Promise<FindingItem[]> {
  const targetScanId = scanId || state.hybridScanId;
  return clone(state.findingsByScanId[targetScanId] || []);
}

export async function demoGetFindingDetail(
  findingId: string,
  scanId?: string | null
): Promise<FindingDetail> {
  const targetScanId = scanId || state.hybridScanId;
  const perScan = state.findingDetailsByScanAndId[targetScanId] || {};
  const found = perScan[findingId];
  if (!found) {
    throw new Error("Finding not found in static demo snapshot");
  }
  return clone(found);
}

export async function demoUpdateFindingReview(
  findingId: string,
  humanReviewStatus: "pending" | "reviewed" | "accepted_risk" | "false_positive"
): Promise<FindingItem> {
  let updatedItem: FindingItem | null = null;
  const nextStatus =
    humanReviewStatus === "accepted_risk" || humanReviewStatus === "false_positive"
      ? humanReviewStatus
      : "open";

  for (const list of Object.values(state.findingsByScanId)) {
    for (const f of list) {
      if (f.id === findingId) {
        f.human_review_status = humanReviewStatus;
        f.status = nextStatus;
        updatedItem = f;
      }
    }
  }

  for (const perScan of Object.values(state.findingDetailsByScanAndId)) {
    const detail = perScan[findingId];
    if (detail) {
      detail.human_review_status = humanReviewStatus;
      detail.status = nextStatus;
    }
  }

  if (!updatedItem) {
    throw new Error("Finding not found in static demo snapshot");
  }
  return clone(updatedItem);
}

export async function demoListAiRegister(): Promise<AiRegisterListResponse> {
  return clone(state.aiRegister);
}

export async function demoUpdateAiAsset(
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
  const target = state.aiRegister.items.find((i) => i.id === assetId);
  if (!target) {
    throw new Error("AI asset not found in static demo snapshot");
  }
  if (payload.business_owner !== undefined) target.business_owner = payload.business_owner;
  if (payload.technical_owner !== undefined) target.technical_owner = payload.technical_owner;
  if (payload.hosting_location !== undefined) target.hosting_location = payload.hosting_location;
  if (payload.data_classification !== undefined)
    target.data_classification = payload.data_classification;
  if (payload.approved_use_case !== undefined) target.approved_use_case = payload.approved_use_case;
  if (payload.governance_status !== undefined) target.governance_status = payload.governance_status;
  target.updated_at = new Date().toISOString();

  state.aiRegister.summary = recomputeAiSummary(state.aiRegister.items);
  for (const rep of Object.values(state.reportsByScanId)) {
    rep.executive_summary.ai_register_summary = {
      total: state.aiRegister.summary.total,
      unverified: state.aiRegister.summary.unverified,
      pending_review: state.aiRegister.summary.pending_review,
      registered: state.aiRegister.summary.registered,
    };
  }
  return clone(target);
}

export async function demoFetchScanReportJson(scanId: string): Promise<ScanReportJson> {
  const rep = state.reportsByScanId[scanId];
  if (!rep) {
    throw new Error("Report not found in static demo snapshot");
  }
  return clone(rep);
}

export async function demoFetchScanReportHtml(scanId: string): Promise<string> {
  const path = state.reportHtmlPathByScanId[scanId] || "./vloct-demo-report.html";
  const resp = await fetch(path);
  if (!resp.ok) {
    throw new Error(`Failed to load static demo HTML report (${resp.status})`);
  }
  return resp.text();
}
