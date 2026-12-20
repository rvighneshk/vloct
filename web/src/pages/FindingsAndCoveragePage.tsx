import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  FindingDetail,
  FindingItem,
  ScanDetail,
  ScanItem,
  formatModelLabel,
  formatUtcTimestamp,
  getFindingDetail,
  getScanDetail,
  listFindings,
  updateFindingReview,
} from "../api/client";
import { KpiCard } from "../components/KpiCard";
import {
  formatConfidence,
  formatCweId,
  formatDurationMs,
  formatSkipReason,
  normalizeCweInText,
  sortFindingsBySeverity,
} from "../utils/formatters";

interface FindingsAndCoveragePageProps {
  selectedScanId: string | null;
  activeScan: ScanItem | null;
  onRefreshGlobalScans: () => Promise<void>;
}

const SEVERITY_BADGE: Record<string, string> = {
  critical: "bg-[#FEF2F2] text-[#991B1B] border-[#FECACA]",
  high: "bg-[#FEF2F2] text-[#991B1B] border-[#FECACA]",
  medium: "bg-[#FFFBEB] text-[#92400E] border-[#FDE68A]",
  low: "bg-[#F1F5F9] text-[#334155] border-[#CBD5E1]",
  info: "bg-[#F1F5F9] text-[#334155] border-[#CBD5E1]",
};

const LEGAL_STATUS_BADGE: Record<string, { label: string; classes: string }> = {
  existing_law: {
    label: "Existing Binding Law",
    classes: "bg-[#EFF6FF] text-[#1E3A8A] border-[#BFDBFE]",
  },
  published_policy: {
    label: "Published Policy",
    classes: "bg-[#ECFDF5] text-[#065F46] border-[#A7F3D0]",
  },
  proposed_legislation: {
    label: "Proposed",
    classes: "bg-[#FFFBEB] text-[#92400E] border-[#FDE68A]",
  },
};

export const FindingsAndCoveragePage: React.FC<FindingsAndCoveragePageProps> = ({
  selectedScanId,
  activeScan,
  onRefreshGlobalScans,
}) => {
  const [scanDetail, setScanDetail] = useState<ScanDetail | null>(null);
  const [findings, setFindings] = useState<FindingItem[]>([]);
  const [activeFinding, setActiveFinding] = useState<FindingDetail | null>(null);
  const [loadingDrawer, setLoadingDrawer] = useState(false);
  const [copiedField, setCopiedField] = useState<"id" | "hash" | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadScanData = useCallback(async (scanId: string) => {
    setError(null);
    try {
      const [detail, findingList] = await Promise.all([
        getScanDetail(scanId),
        listFindings(scanId),
      ]);
      setScanDetail(detail);
      setFindings(findingList);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load scan findings");
    }
  }, []);

  useEffect(() => {
    // Reset slide-over drawer whenever active scan changes to prevent cross-scan state confusion
    setActiveFinding(null);
    setCopiedField(null);
    if (selectedScanId) {
      void loadScanData(selectedScanId);
    } else {
      setScanDetail(null);
      setFindings([]);
    }
  }, [selectedScanId, loadScanData]);

  useEffect(() => {
    if (!activeFinding) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setActiveFinding(null);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [activeFinding]);

  const sortedFindings = useMemo(() => sortFindingsBySeverity(findings), [findings]);

  const handleInspectFinding = async (findingId: string) => {
    setLoadingDrawer(true);
    setCopiedField(null);
    setError(null);
    try {
      const detail = await getFindingDetail(findingId, selectedScanId);
      setActiveFinding(detail);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load finding detail");
    } finally {
      setLoadingDrawer(false);
    }
  };

  const handleCopyText = async (field: "id" | "hash", value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedField(field);
      window.setTimeout(() => {
        setCopiedField((prev) => (prev === field ? null : prev));
      }, 1800);
    } catch {
      // Fallback for restricted clipboard contexts
      const textarea = document.createElement("textarea");
      textarea.value = value;
      textarea.style.position = "fixed";
      textarea.style.opacity = "0";
      document.body.appendChild(textarea);
      textarea.select();
      document.execCommand("copy");
      document.body.removeChild(textarea);
      setCopiedField(field);
      window.setTimeout(() => {
        setCopiedField((prev) => (prev === field ? null : prev));
      }, 1800);
    }
  };

  const handleReviewChange = async (
    findingId: string,
    reviewStatus: "pending" | "reviewed" | "accepted_risk" | "false_positive"
  ) => {
    try {
      await updateFindingReview(findingId, reviewStatus);
      if (selectedScanId) {
        await loadScanData(selectedScanId);
      }
      if (activeFinding && activeFinding.id === findingId) {
        const refreshed = await getFindingDetail(findingId, selectedScanId);
        setActiveFinding(refreshed);
      }
      await onRefreshGlobalScans();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update review status");
    }
  };

  const critHighCount = sortedFindings.filter(
    (f) => f.severity === "critical" || f.severity === "high"
  ).length;
  const kevCount = sortedFindings.filter((f) => Boolean(f.kev_date_added)).length;
  const skippedTotal = (scanDetail?.tool_runs || []).reduce(
    (acc, tr) => acc + tr.targets_skipped_json.length,
    0
  );

  const activeEndpoint = activeFinding
    ? `${activeFinding.scheme}://${activeFinding.hostname}${activeFinding.port ? `:${activeFinding.port}` : ""}${activeFinding.normalized_endpoint}`
    : "";

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="font-display text-xl font-bold text-[#0F172A]">
            Findings &amp; Coverage Ledger
          </h1>
          <p className="mt-0.5 text-[13px] text-[#475569]">
            Evidence-grounded findings with SHA-256 integrity hashes, KEV/EPSS enrichment, and
            mandatory ToolRun coverage transparency.
          </p>
        </div>
        {selectedScanId && (
          <button
            type="button"
            onClick={() => void loadScanData(selectedScanId)}
            className="rounded-md border border-[#CBD5E1] bg-white px-3 py-1.5 text-xs font-medium text-[#0F172A] hover:bg-[#F1F5F9] transition"
          >
            Refresh Ledger
          </button>
        )}
      </div>

      {error && (
        <div className="rounded-md border border-[#FECACA] bg-[#FEF2F2] px-3.5 py-2 text-xs text-[#991B1B]">
          {error}
        </div>
      )}

      {/* Compact KPI Summary Strip */}
      {scanDetail && (
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
          <KpiCard label="Observed Findings" value={sortedFindings.length} />
          <KpiCard label="Critical / High" value={critHighCount} tone="danger" />
          <KpiCard label="CISA KEV Flagged" value={kevCount} />
          <KpiCard label="Not-Assessed Entries" value={skippedTotal} tone="warning" />
        </div>
      )}

      {/* Observed Findings Table */}
      <div className="rounded-lg border border-[#E2E8F0] bg-white overflow-hidden">
        <div className="border-b border-[#E2E8F0] px-5 py-3 flex items-center justify-between gap-3">
          <h2 className="font-display text-sm font-bold text-[#0F172A]">
            Observed Findings{" "}
            <span className="tabular-nums text-[#64748B] font-semibold">
              ({sortedFindings.length})
            </span>
          </h2>
          {activeScan && (
            <span className="text-xs text-[#64748B]">
              Click <strong className="text-[#0F172A]">Details</strong> to inspect evidence &amp;
              scan-scoped interpretation
            </span>
          )}
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-[13px]">
            <thead className="bg-[#F8FAFC] border-b border-[#E2E8F0] text-[11px] font-semibold uppercase tracking-wider text-[#64748B]">
              <tr>
                <th className="px-4 py-2.5 w-[104px]">Severity</th>
                <th className="px-4 py-2.5">Title &amp; Check ID</th>
                <th className="px-4 py-2.5 min-w-[240px]">Target Endpoint</th>
                <th className="px-4 py-2.5 whitespace-nowrap">CVE / CWE / KEV</th>
                <th className="px-4 py-2.5 whitespace-nowrap">Tier 4 Review</th>
                <th className="px-4 py-2.5 text-right whitespace-nowrap">Inspect</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#E2E8F0] text-[#0F172A]">
              {sortedFindings.map((f) => {
                const isSelected = activeFinding?.id === f.id;
                const endpoint = `${f.scheme}://${f.hostname}${f.port ? `:${f.port}` : ""}${f.normalized_endpoint}`;
                return (
                  <tr
                    key={f.id}
                    className={isSelected ? "bg-[#EFF6FF]/70" : "hover:bg-[#F8FAFC]"}
                  >
                    <td className="px-4 py-2.5 align-top">
                      <span
                        className={`inline-block rounded border px-2 py-0.5 text-[11px] uppercase font-semibold ${
                          SEVERITY_BADGE[f.severity] || SEVERITY_BADGE.info
                        }`}
                      >
                        {f.severity}
                      </span>
                    </td>
                    <td className="px-4 py-2.5 align-top">
                      <div className="font-semibold text-[#0F172A]">{f.title}</div>
                      <div className="font-mono text-[11px] text-[#64748B]">{f.check_id}</div>
                    </td>
                    <td className="px-4 py-2.5 align-top min-w-[240px] max-w-[340px]">
                      <div className="font-mono text-xs text-[#334155] break-words leading-relaxed">
                        {endpoint}
                      </div>
                    </td>
                    <td className="px-4 py-2.5 align-top text-xs text-[#475569] whitespace-nowrap">
                      <div className="font-mono">
                        {f.cve_id || (f.cwe_id ? formatCweId(f.cwe_id) : "—")}
                      </div>
                      {f.cve_id && f.cwe_id && (
                        <div className="font-mono text-[11px] text-[#64748B]">
                          {formatCweId(f.cwe_id)}
                        </div>
                      )}
                      <div className="mt-0.5 flex flex-wrap items-center gap-1">
                        {f.kev_date_added && (
                          <span className="rounded border border-[#FECACA] bg-[#FEF2F2] px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[#991B1B] tabular-nums">
                            KEV {f.kev_date_added}
                          </span>
                        )}
                        {f.epss_score !== null && (
                          <span className="font-mono text-[11px] tabular-nums text-[#64748B]">
                            EPSS {f.epss_score.toFixed(4)}
                          </span>
                        )}
                      </div>
                    </td>
                    <td className="px-4 py-2.5 align-top whitespace-nowrap">
                      <select
                        aria-label={`Tier 4 review status for ${f.title}`}
                        value={f.human_review_status}
                        onChange={(e) =>
                          void handleReviewChange(
                            f.id,
                            e.target.value as
                              | "pending"
                              | "reviewed"
                              | "accepted_risk"
                              | "false_positive"
                          )
                        }
                        className="rounded-md border border-[#CBD5E1] bg-white px-2 py-1 text-xs text-[#0F172A] focus:border-[#1E3A8A] focus:outline-none"
                      >
                        <option value="pending">Pending Review</option>
                        <option value="reviewed">Reviewed</option>
                        <option value="accepted_risk">Accepted Risk</option>
                        <option value="false_positive">False Positive</option>
                      </select>
                    </td>
                    <td className="px-4 py-2.5 align-top text-right whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => void handleInspectFinding(f.id)}
                        className="rounded-md bg-[#1E3A8A] px-3 py-1 text-xs font-semibold text-white hover:bg-[#1E40AF] transition"
                      >
                        Details
                      </button>
                    </td>
                  </tr>
                );
              })}
              {sortedFindings.length === 0 && (
                <tr>
                  <td colSpan={6} className="px-4 py-6 text-center text-xs text-[#64748B]">
                    {selectedScanId
                      ? "No findings observed for this scan."
                      : "Select an active scan from the context bar above."}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Mandatory Coverage & Not-Assessed Tool Runs Table (never pushed down by drawer) */}
      {scanDetail && (
        <div className="rounded-lg border border-[#E2E8F0] bg-white overflow-hidden">
          <div className="border-b border-[#E2E8F0] px-5 py-3 flex items-center justify-between">
            <h2 className="font-display text-sm font-bold text-[#0F172A]">
              Coverage &amp; Not-Assessed Tool Runs{" "}
              <span className="tabular-nums text-[#64748B] font-semibold">
                ({scanDetail.tool_runs.length})
              </span>
            </h2>
            <span className="text-[11px] text-[#64748B]">
              Mandatory auditor transparency ledger
            </span>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-[13px]">
              <thead className="bg-[#F8FAFC] border-b border-[#E2E8F0] text-[11px] font-semibold uppercase tracking-wider text-[#64748B]">
                <tr>
                  <th className="px-4 py-2.5">Tool</th>
                  <th className="px-4 py-2.5">Version</th>
                  <th className="px-4 py-2.5">Exit</th>
                  <th className="px-4 py-2.5">Attempted</th>
                  <th className="px-4 py-2.5">Skipped (Not-Assessed)</th>
                  <th className="px-4 py-2.5 text-right">Duration</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#E2E8F0] text-[#0F172A]">
                {scanDetail.tool_runs.map((tr) => (
                  <tr key={tr.id} className="hover:bg-[#F8FAFC]">
                    <td className="px-4 py-2.5 font-semibold">{tr.tool_name}</td>
                    <td className="px-4 py-2.5 font-mono text-xs text-[#475569]">
                      {tr.tool_version}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-xs tabular-nums">
                      <span
                        className={`inline-block rounded border px-1.5 py-0.5 text-[11px] font-semibold ${
                          tr.exit_status === 0
                            ? "border-[#A7F3D0] bg-[#ECFDF5] text-[#065F46]"
                            : "border-[#FECACA] bg-[#FEF2F2] text-[#991B1B]"
                        }`}
                      >
                        {tr.exit_status}
                      </span>
                    </td>
                    <td className="px-4 py-2.5 font-mono text-xs tabular-nums text-[#334155]">
                      {tr.targets_attempted.length}
                    </td>
                    <td className="px-4 py-2.5">
                      {tr.targets_skipped_json.length === 0 ? (
                        <span className="font-mono text-xs tabular-nums text-[#64748B]">0</span>
                      ) : (
                        <div className="flex flex-wrap gap-1.5">
                          {tr.targets_skipped_json.map((sk, idx) => (
                            <div
                              key={idx}
                              title={sk.reason || undefined}
                              className="inline-flex flex-wrap items-center gap-1.5 rounded border border-[#FDE68A] bg-[#FFFBEB] px-2 py-0.5 text-[11px] text-[#92400E]"
                            >
                              <span className="font-mono">{sk.target}:</span>
                              <strong className="font-semibold">
                                {formatSkipReason(sk.reason)}
                              </strong>
                            </div>
                          ))}
                        </div>
                      )}
                    </td>
                    <td className="px-4 py-2.5 text-right font-mono text-xs tabular-nums text-[#475569] whitespace-nowrap">
                      {formatDurationMs(tr.duration_ms)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Right-Hand Slide-Over Inspector Drawer */}
      {(activeFinding || loadingDrawer) && (
        <div className="fixed inset-0 z-40 flex justify-end">
          {/* Subtle backdrop */}
          <div
            className="fixed inset-0 bg-[#0F172A]/25"
            onClick={() => setActiveFinding(null)}
            aria-hidden="true"
          />

          <aside
            role="dialog"
            aria-label="Finding Details Inspector"
            className="relative z-50 w-full max-w-xl bg-white border-l border-[#E2E8F0] h-full flex flex-col"
          >
            {/* Drawer Header */}
            <div className="px-5 py-4 border-b border-[#E2E8F0] bg-[#F8FAFC] flex items-start justify-between gap-3">
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-[11px] font-semibold uppercase tracking-wider text-[#64748B]">
                    Finding Inspector
                  </span>
                  {activeFinding && (
                    <span
                      className={`inline-block rounded border px-2 py-0.5 text-[11px] uppercase font-semibold ${
                        SEVERITY_BADGE[activeFinding.severity] || SEVERITY_BADGE.info
                      }`}
                    >
                      {activeFinding.severity}
                    </span>
                  )}
                  {activeFinding?.confidence && (
                    <span className="inline-block rounded border border-[#CBD5E1] bg-white px-2 py-0.5 text-[11px] font-medium text-[#334155]">
                      {formatConfidence(activeFinding.confidence)}
                    </span>
                  )}
                </div>
                <h3 className="mt-1 font-display text-base font-bold text-[#0F172A] leading-snug">
                  {loadingDrawer ? "Loading finding details…" : activeFinding?.title}
                </h3>
              </div>
              <button
                type="button"
                onClick={() => setActiveFinding(null)}
                className="rounded-md border border-[#CBD5E1] bg-white px-2.5 py-1 text-xs font-medium text-[#475569] hover:bg-[#F1F5F9] hover:text-[#0F172A] shrink-0"
              >
                Close
              </button>
            </div>

            {/* Drawer Body */}
            <div className="flex-1 overflow-y-auto px-5 py-4 space-y-5">
              {loadingDrawer || !activeFinding ? (
                <div className="py-12 text-center text-xs text-[#64748B]">
                  Decrypting scan-scoped observation and regulatory metadata…
                </div>
              ) : (
                <>
                  {/* Technical Identity & Evidence Hash — Single-Column Stacked Rows */}
                  <div className="rounded-md border border-[#E2E8F0] bg-[#F8FAFC] p-3.5 space-y-3 text-xs">
                    <div>
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-[10px] font-semibold uppercase tracking-wider text-[#64748B]">
                          Finding ID
                        </span>
                        <button
                          type="button"
                          onClick={() => void handleCopyText("id", activeFinding.id)}
                          className="rounded border border-[#CBD5E1] bg-white px-2 py-0.5 text-[10px] font-medium text-[#334155] hover:bg-[#F1F5F9] transition shrink-0"
                        >
                          {copiedField === "id" ? "Copied" : "Copy"}
                        </button>
                      </div>
                      <div className="mt-0.5 font-mono text-[11px] text-[#0F172A] overflow-x-auto whitespace-nowrap">
                        {activeFinding.id}
                      </div>
                    </div>

                    <div>
                      <div className="text-[10px] font-semibold uppercase tracking-wider text-[#64748B]">
                        Check ID
                      </div>
                      <div className="mt-0.5 font-mono text-[11px] text-[#0F172A] overflow-x-auto whitespace-nowrap">
                        {activeFinding.check_id}
                      </div>
                    </div>

                    <div>
                      <div className="text-[10px] font-semibold uppercase tracking-wider text-[#64748B]">
                        Target Endpoint
                      </div>
                      <div className="mt-0.5 font-mono text-[11px] text-[#0F172A] break-words">
                        {activeEndpoint}
                      </div>
                    </div>

                    <div>
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-[10px] font-semibold uppercase tracking-wider text-[#64748B]">
                          Evidence SHA-256 Hash
                        </span>
                        {activeFinding.latest_evidence_sha256_hash && (
                          <button
                            type="button"
                            onClick={() =>
                              void handleCopyText(
                                "hash",
                                activeFinding.latest_evidence_sha256_hash!
                              )
                            }
                            className="rounded border border-[#CBD5E1] bg-white px-2 py-0.5 text-[10px] font-medium text-[#334155] hover:bg-[#F1F5F9] transition shrink-0"
                          >
                            {copiedField === "hash" ? "Copied" : "Copy"}
                          </button>
                        )}
                      </div>
                      <div className="mt-0.5 font-mono text-[11px] text-[#0F172A] overflow-x-auto whitespace-nowrap">
                        {activeFinding.latest_evidence_sha256_hash || "N/A"}
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-3 pt-1.5 border-t border-[#E2E8F0] text-[11px] text-[#475569]">
                      <span>
                        CVE: <strong className="font-mono">{activeFinding.cve_id || "None"}</strong>
                      </span>
                      <span>
                        CWE:{" "}
                        <strong className="font-mono">{formatCweId(activeFinding.cwe_id)}</strong>
                      </span>
                      {activeFinding.kev_date_added && (
                        <span className="rounded border border-[#FECACA] bg-[#FEF2F2] px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[#991B1B] tabular-nums">
                          CISA KEV ({activeFinding.kev_date_added})
                        </span>
                      )}
                      {activeFinding.epss_score !== null && (
                        <span className="font-mono tabular-nums">
                          EPSS: {activeFinding.epss_score.toFixed(5)}
                        </span>
                      )}
                    </div>
                  </div>

                  {/* Tier 4 Human Review Selector */}
                  <div className="rounded-md border border-[#E2E8F0] bg-white p-3.5 flex flex-wrap items-center justify-between gap-3">
                    <div>
                      <div className="text-xs font-semibold text-[#0F172A]">
                        Tier 4 — Compliance Sign-Off Status
                      </div>
                      <div className="text-[11px] text-[#64748B]">
                        Human DPO / CISO review required; automated checks are non-conclusive.
                      </div>
                    </div>
                    <select
                      aria-label="Tier 4 Compliance Sign-Off Status"
                      value={activeFinding.human_review_status}
                      onChange={(e) =>
                        void handleReviewChange(
                          activeFinding.id,
                          e.target.value as
                            | "pending"
                            | "reviewed"
                            | "accepted_risk"
                            | "false_positive"
                        )
                      }
                      className="rounded-md border border-[#CBD5E1] bg-white px-2.5 py-1.5 text-xs font-medium text-[#0F172A] focus:border-[#1E3A8A] focus:outline-none"
                    >
                      <option value="pending">Pending Review</option>
                      <option value="reviewed">Reviewed</option>
                      <option value="accepted_risk">Accepted Risk</option>
                      <option value="false_positive">False Positive</option>
                    </select>
                  </div>

                  {/* Scan-Scoped Triage Explanation OR Explicit Deterministic Notice */}
                  {activeFinding.llm_explanation_json ? (
                    <div className="rounded-md border border-[#A7F3D0] bg-[#ECFDF5]/60 p-4 space-y-2 text-xs">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-display font-bold text-[#065F46]">
                          Validated LLM Triage Explanation
                        </span>
                        <span className="rounded border border-[#A7F3D0] bg-white px-2 py-0.5 font-mono text-[11px] font-medium text-[#065F46]">
                          {formatModelLabel(
                            activeFinding.llm_explanation_json.provider_mode,
                            activeFinding.llm_explanation_json.model_name
                          )}
                        </span>
                      </div>
                      <p className="text-[#0F172A] leading-relaxed">
                        {normalizeCweInText(activeFinding.llm_explanation_json.explanation)}
                      </p>
                      <p className="text-[#334155] leading-relaxed">
                        <strong className="text-[#0F172A]">Remediation:</strong>{" "}
                        {normalizeCweInText(activeFinding.llm_explanation_json.remediation)}
                      </p>
                      {activeFinding.llm_explanation_json.governance_note && (
                        <p className="text-[#475569] leading-relaxed">
                          <strong className="text-[#0F172A]">Governance Note:</strong>{" "}
                          {normalizeCweInText(activeFinding.llm_explanation_json.governance_note)}
                        </p>
                      )}
                      {activeFinding.llm_explanation_json.validated_at && (
                        <div className="pt-1 font-mono text-[10px] tabular-nums text-[#065F46]">
                          Validated:{" "}
                          {formatUtcTimestamp(activeFinding.llm_explanation_json.validated_at)}
                        </div>
                      )}
                    </div>
                  ) : (
                    <div className="rounded-md border border-[#CBD5E1] bg-[#F1F5F9] p-4 space-y-2 text-xs">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-display font-bold text-[#334155]">
                          Deterministic Observation — No LLM Triage
                        </span>
                        <span className="rounded border border-[#CBD5E1] bg-white px-2 py-0.5 text-[10px] font-semibold uppercase text-[#475569]">
                          Zero-LLM Mode
                        </span>
                      </div>
                      {activeFinding.deterministic_explanation ? (
                        <>
                          <p className="text-[#0F172A] leading-relaxed">
                            {normalizeCweInText(activeFinding.deterministic_explanation)}
                          </p>
                          {activeFinding.deterministic_remediation && (
                            <p className="text-[#334155] leading-relaxed">
                              <strong className="text-[#0F172A]">Catalog Remediation:</strong>{" "}
                              {normalizeCweInText(activeFinding.deterministic_remediation)}
                            </p>
                          )}
                        </>
                      ) : (
                        <p className="text-[#475569]">
                          This scan did not run optional AI triage. Interpretation is grounded
                          strictly in deterministic technical observation evidence below.
                        </p>
                      )}
                    </div>
                  )}

                  {/* Redacted Evidence Snippet */}
                  <div>
                    <div className="mb-1.5 flex items-center justify-between">
                      <h4 className="font-display text-xs font-bold uppercase tracking-wider text-[#475569]">
                        Redacted Evidence Snippet
                      </h4>
                      <span className="text-[11px] text-[#64748B]">Secrets &amp; MY PII redacted</span>
                    </div>
                    <pre className="rounded-md border border-[#E2E8F0] bg-[#F8FAFC] p-3 font-mono text-[11px] text-[#0F172A] overflow-x-auto whitespace-pre-wrap break-words max-h-56">
                      {activeFinding.redacted_evidence_snippet
                        ? JSON.stringify(activeFinding.redacted_evidence_snippet, null, 2)
                        : "No evidence snippet recorded for this observation."}
                    </pre>
                  </div>

                  {/* Malaysian Regulatory Control Tags */}
                  <div>
                    <h4 className="mb-2 font-display text-xs font-bold uppercase tracking-wider text-[#475569]">
                      Malaysian Regulatory Control Tags
                    </h4>
                    {activeFinding.regulatory_mappings &&
                    activeFinding.regulatory_mappings.length > 0 ? (
                      <div className="space-y-2">
                        {activeFinding.regulatory_mappings.map((m, idx) => {
                          const style =
                            LEGAL_STATUS_BADGE[m.legal_status] ||
                            LEGAL_STATUS_BADGE.published_policy;
                          return (
                            <div
                              key={`${m.provision_code}-${idx}`}
                              className="rounded-md border border-[#E2E8F0] bg-white p-2.5 text-xs"
                            >
                              <div className="flex items-start justify-between gap-3">
                                <span className="font-semibold text-[#0F172A] leading-snug">
                                  {m.framework_name}
                                </span>
                                <span
                                  className={`shrink-0 rounded border px-1.5 py-0.5 text-[10px] font-semibold whitespace-nowrap ${style.classes}`}
                                >
                                  {style.label}
                                </span>
                              </div>
                              <div className="mt-1 font-mono text-[11px] text-[#1E3A8A]">
                                {m.provision_code}
                              </div>
                              {m.rationale && (
                                <p className="mt-1 text-[11px] text-[#475569] leading-snug">
                                  {m.rationale}
                                </p>
                              )}
                            </div>
                          );
                        })}
                      </div>
                    ) : (
                      <div className="rounded-md border border-[#E2E8F0] bg-[#F8FAFC] px-3 py-2 text-xs text-[#64748B]">
                        No specific regulatory catalog mappings attached to this check ID.
                      </div>
                    )}
                  </div>
                </>
              )}
            </div>
          </aside>
        </div>
      )}
    </div>
  );
};
