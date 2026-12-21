import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { createPortal } from "react-dom";
import {
  FindingDetail,
  FindingItem,
  RegulatoryMappingTag,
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
  critical: "bg-red-500/15 text-red-400 border-red-500/25",
  high: "bg-red-500/15 text-red-400 border-red-500/25",
  medium: "bg-amber-500/15 text-amber-400 border-amber-500/25",
  low: "bg-blue-500/15 text-blue-400 border-blue-500/25",
  info: "bg-blue-500/15 text-blue-400 border-blue-500/25",
};

const LEGAL_STATUS_GROUPS: Array<{
  key: RegulatoryMappingTag["legal_status"];
  label: string;
  headerClasses: string;
  pillClasses: string;
  codeClasses: string;
}> = [
  {
    key: "existing_law",
    label: "Existing Binding Law",
    headerClasses: "text-blue-400",
    pillClasses: "border-blue-500/25 bg-blue-500/[0.08] text-blue-200",
    codeClasses: "text-blue-300",
  },
  {
    key: "published_policy",
    label: "Published Policy",
    headerClasses: "text-emerald-400",
    pillClasses: "border-emerald-500/25 bg-emerald-500/[0.08] text-emerald-200",
    codeClasses: "text-emerald-300",
  },
  {
    key: "proposed_legislation",
    label: "Proposed Legislation",
    headerClasses: "text-amber-300",
    pillClasses: "border-amber-500/25 bg-amber-500/[0.08] text-amber-200",
    codeClasses: "text-amber-300",
  },
];

export const FindingsAndCoveragePage: React.FC<FindingsAndCoveragePageProps> = ({
  selectedScanId,
  activeScan,
  onRefreshGlobalScans,
}) => {
  const [scanDetail, setScanDetail] = useState<ScanDetail | null>(null);
  const [findings, setFindings] = useState<FindingItem[]>([]);
  const [activeFinding, setActiveFinding] = useState<FindingDetail | null>(null);
  const [loadingDrawer, setLoadingDrawer] = useState(false);
  const [copiedField, setCopiedField] = useState<"id" | "hash" | "json" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const activeFindingIdRef = useRef<string | null>(null);

  useEffect(() => {
    activeFindingIdRef.current = activeFinding?.id ?? null;
  }, [activeFinding]);

  const loadScanData = useCallback(
    async (scanId: string, syncGlobal = false) => {
      setError(null);
      try {
        const [detail, findingList] = await Promise.all([
          getScanDetail(scanId),
          listFindings(scanId),
        ]);
        setScanDetail(detail);
        setFindings(findingList);
        if (
          syncGlobal ||
          (activeScan &&
            activeScan.id === scanId &&
            (detail.triage_status !== activeScan.triage_status ||
              detail.status !== activeScan.status))
        ) {
          void onRefreshGlobalScans();
        }
      } catch (err) {
        setError(err instanceof Error ? err.message : "Failed to load scan findings");
      }
    },
    [activeScan, onRefreshGlobalScans]
  );

  // Reset drawer when switching to a different scan
  useEffect(() => {
    setActiveFinding(null);
    setCopiedField(null);
    if (selectedScanId) {
      void loadScanData(selectedScanId);
    } else {
      setScanDetail(null);
      setFindings([]);
    }
  }, [selectedScanId]); // eslint-disable-line react-hooks/exhaustive-deps

  // Re-fetch scan findings & currently open finding detail when triage/scan status transitions
  useEffect(() => {
    if (!selectedScanId || !activeScan || activeScan.id !== selectedScanId) return;
    void loadScanData(selectedScanId);
    const openFindingId = activeFindingIdRef.current;
    if (openFindingId) {
      void getFindingDetail(openFindingId, selectedScanId)
        .then((refreshed) => {
          if (activeFindingIdRef.current === openFindingId) {
            setActiveFinding(refreshed);
          }
        })
        .catch(() => {
          // keep current view if transient refresh fails
        });
    }
  }, [selectedScanId, activeScan?.id, activeScan?.status, activeScan?.triage_status, loadScanData]);

  const isModalOpen = Boolean(activeFinding || loadingDrawer);

  useEffect(() => {
    if (!isModalOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setActiveFinding(null);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [isModalOpen]);

  useEffect(() => {
    if (!isModalOpen) return;
    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    return () => {
      document.body.style.overflow = previousOverflow;
    };
  }, [isModalOpen]);

  const sortedFindings = useMemo(() => sortFindingsBySeverity(findings), [findings]);

  const handleInspectFinding = async (findingId: string) => {
    setLoadingDrawer(true);
    setCopiedField(null);
    setError(null);
    try {
      const detail = await getFindingDetail(findingId, selectedScanId);
      setActiveFinding(detail);
      if (
        selectedScanId &&
        activeScan &&
        activeScan.id === selectedScanId &&
        detail.scan_triage_status &&
        detail.scan_triage_status !== activeScan.triage_status
      ) {
        void onRefreshGlobalScans();
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load finding detail");
    } finally {
      setLoadingDrawer(false);
    }
  };

  const handleRefreshAll = async () => {
    if (!selectedScanId) return;
    await loadScanData(selectedScanId, true);
    if (activeFinding) {
      try {
        const refreshed = await getFindingDetail(activeFinding.id, selectedScanId);
        setActiveFinding(refreshed);
      } catch {
        // loadScanData already reports errors
      }
    }
  };

  const handleCopyText = async (field: "id" | "hash" | "json", value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedField(field);
      window.setTimeout(() => {
        setCopiedField((prev) => (prev === field ? null : prev));
      }, 1800);
    } catch {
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

  const groupedRegulatoryTags = useMemo(() => {
    const mappings = activeFinding?.regulatory_mappings || [];
    return LEGAL_STATUS_GROUPS.map((group) => ({
      ...group,
      items: mappings.filter((m) => m.legal_status === group.key),
    })).filter((group) => group.items.length > 0);
  }, [activeFinding]);

  const evidenceJsonString = useMemo(() => {
    if (!activeFinding?.redacted_evidence_snippet) return "";
    return JSON.stringify(activeFinding.redacted_evidence_snippet, null, 2);
  }, [activeFinding]);

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="font-display text-xl font-bold text-[#F8FAFC]">
            Findings &amp; Coverage Ledger
          </h1>
          <p className="mt-1 text-sm leading-relaxed text-slate-300">
            Evidence-grounded findings with SHA-256 integrity hashes, KEV/EPSS enrichment, and
            mandatory ToolRun coverage transparency.
          </p>
        </div>
        {selectedScanId && (
          <button
            type="button"
            onClick={() => void handleRefreshAll()}
            className="rounded-md border border-white/[0.12] bg-[#111827] px-3.5 py-1.5 text-xs font-medium text-[#E2E8F0] hover:bg-white/[0.06] transition"
          >
            Refresh Ledger
          </button>
        )}
      </div>

      {error && (
        <div className="rounded-md border border-red-500/25 bg-red-500/15 px-3.5 py-2 text-sm text-red-300">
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
      <div className="rounded-xl border border-white/[0.08] bg-[#0B0F19] overflow-hidden">
        <div className="border-b border-white/[0.08] px-5 py-3 flex flex-wrap items-center justify-between gap-3">
          <h2 className="font-display text-sm font-bold text-[#F8FAFC]">
            Observed Findings{" "}
            <span className="tabular-nums text-slate-400 font-semibold">
              ({sortedFindings.length})
            </span>
          </h2>
          {activeScan && (
            <span className="text-xs text-slate-400">
              Click any row or <strong className="text-[#E2E8F0]">Details</strong> to inspect
              evidence &amp; scan-scoped interpretation
            </span>
          )}
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="bg-[#111827] border-b border-white/[0.08] text-xs font-semibold uppercase tracking-wider text-slate-300">
              <tr>
                <th className="px-4 py-3 w-[108px]">Severity</th>
                <th className="px-4 py-3">Title &amp; Check ID</th>
                <th className="px-4 py-3 min-w-[240px]">Target Endpoint</th>
                <th className="px-4 py-3 whitespace-nowrap">CVE / CWE / KEV</th>
                <th className="px-4 py-3 whitespace-nowrap">Tier 4 Review</th>
                <th className="px-4 py-3 text-right whitespace-nowrap">Inspect</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/[0.06] text-[#E2E8F0]">
              {sortedFindings.map((f) => {
                const isSelected = activeFinding?.id === f.id;
                const endpoint = `${f.scheme}://${f.hostname}${f.port ? `:${f.port}` : ""}${f.normalized_endpoint}`;
                return (
                  <tr
                    key={f.id}
                    onClick={() => void handleInspectFinding(f.id)}
                    className={`cursor-pointer transition ${
                      isSelected ? "bg-blue-500/[0.1]" : "hover:bg-[#111827]/75"
                    }`}
                  >
                    <td className="px-4 py-3 align-top">
                      <span
                        className={`inline-block rounded border px-2 py-0.5 text-xs uppercase font-semibold ${
                          SEVERITY_BADGE[f.severity] || SEVERITY_BADGE.info
                        }`}
                      >
                        {f.severity}
                      </span>
                    </td>
                    <td className="px-4 py-3 align-top">
                      <div className="font-semibold text-[#F8FAFC]">{f.title}</div>
                      <div className="mt-0.5 font-mono text-xs text-slate-400">{f.check_id}</div>
                    </td>
                    <td className="px-4 py-3 align-top min-w-[240px] max-w-[360px]">
                      <div className="font-mono text-xs text-[#E2E8F0] break-words leading-relaxed">
                        {endpoint}
                      </div>
                    </td>
                    <td className="px-4 py-3 align-top text-xs text-slate-300 whitespace-nowrap">
                      <div className="font-mono text-[#E2E8F0]">
                        {f.cve_id ||
                          (f.cwe_id ? (
                            formatCweId(f.cwe_id)
                          ) : (
                            <span className="font-sans text-slate-400">None</span>
                          ))}
                      </div>
                      {f.cve_id && f.cwe_id && (
                        <div className="mt-0.5 font-mono text-xs text-slate-400">
                          {formatCweId(f.cwe_id)}
                        </div>
                      )}
                      <div className="mt-1 flex flex-wrap items-center gap-1.5">
                        {f.kev_date_added && (
                          <span className="rounded border border-red-500/25 bg-red-500/15 px-1.5 py-0.5 font-mono text-[11px] font-semibold text-red-400 tabular-nums">
                            KEV {f.kev_date_added}
                          </span>
                        )}
                        {f.epss_score !== null && (
                          <span className="font-mono text-xs tabular-nums text-slate-400">
                            EPSS {f.epss_score.toFixed(4)}
                          </span>
                        )}
                      </div>
                    </td>
                    <td
                      className="px-4 py-3 align-top whitespace-nowrap"
                      onClick={(e) => e.stopPropagation()}
                    >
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
                        className="rounded-md border border-white/[0.12] bg-[#111827] px-2.5 py-1 text-xs text-[#E2E8F0] focus:border-blue-500 focus:outline-none"
                      >
                        <option value="pending">Pending Review</option>
                        <option value="reviewed">Reviewed</option>
                        <option value="accepted_risk">Accepted Risk</option>
                        <option value="false_positive">False Positive</option>
                      </select>
                    </td>
                    <td className="px-4 py-3 align-top text-right whitespace-nowrap">
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          void handleInspectFinding(f.id);
                        }}
                        className="rounded-md bg-blue-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-blue-500 transition"
                      >
                        Details
                      </button>
                    </td>
                  </tr>
                );
              })}
              {sortedFindings.length === 0 && (
                <tr>
                  <td colSpan={6} className="px-4 py-6 text-center text-sm text-slate-400">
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

      {/* Mandatory Coverage & Not-Assessed Tool Runs Table */}
      {scanDetail && (
        <div className="rounded-xl border border-white/[0.08] bg-[#0B0F19] overflow-hidden">
          <div className="border-b border-white/[0.08] px-5 py-3 flex flex-wrap items-center justify-between gap-2">
            <h2 className="font-display text-sm font-bold text-[#F8FAFC]">
              Coverage &amp; Not-Assessed Tool Runs{" "}
              <span className="tabular-nums text-slate-400 font-semibold">
                ({scanDetail.tool_runs.length})
              </span>
            </h2>
            <span className="text-xs text-slate-400">
              Mandatory auditor transparency ledger
            </span>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="bg-[#111827] border-b border-white/[0.08] text-xs font-semibold uppercase tracking-wider text-slate-300">
                <tr>
                  <th className="px-4 py-3">Tool</th>
                  <th className="px-4 py-3">Version</th>
                  <th className="px-4 py-3">Exit</th>
                  <th className="px-4 py-3">Attempted</th>
                  <th className="px-4 py-3">Skipped (Not-Assessed)</th>
                  <th className="px-4 py-3 text-right">Duration</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/[0.06] text-[#E2E8F0]">
                {scanDetail.tool_runs.map((tr) => (
                  <tr key={tr.id} className="hover:bg-[#111827]/70 transition">
                    <td className="px-4 py-3 font-semibold text-[#F8FAFC]">{tr.tool_name}</td>
                    <td className="px-4 py-3 font-mono text-xs text-slate-300">
                      {tr.tool_version}
                    </td>
                    <td className="px-4 py-3 font-mono text-xs tabular-nums">
                      <span
                        className={`inline-block rounded border px-2 py-0.5 text-xs font-semibold ${
                          tr.exit_status === 0
                            ? "border-emerald-500/25 bg-emerald-500/15 text-emerald-400"
                            : "border-red-500/25 bg-red-500/15 text-red-400"
                        }`}
                      >
                        {tr.exit_status}
                      </span>
                    </td>
                    <td className="px-4 py-3 font-mono text-xs tabular-nums text-[#E2E8F0]">
                      {tr.targets_attempted.length}
                    </td>
                    <td className="px-4 py-3">
                      {tr.targets_skipped_json.length === 0 ? (
                        <span className="font-mono text-xs tabular-nums text-slate-400">0</span>
                      ) : (
                        <div className="flex flex-wrap gap-1.5">
                          {tr.targets_skipped_json.map((sk, idx) => (
                            <div
                              key={idx}
                              title={sk.reason || undefined}
                              className="inline-flex flex-wrap items-center gap-1.5 rounded border border-white/10 bg-slate-500/15 px-2.5 py-1 text-xs text-slate-200"
                            >
                              <span className="font-mono text-slate-300">{sk.target}:</span>
                              <strong className="font-semibold text-white">
                                {formatSkipReason(sk.reason)}
                              </strong>
                            </div>
                          ))}
                        </div>
                      )}
                    </td>
                    <td className="px-4 py-3 text-right font-mono text-xs tabular-nums text-slate-300 whitespace-nowrap">
                      {formatDurationMs(tr.duration_ms)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Centered Findings Inspector Modal Dialog rendered via Portal to document.body */}
      {isModalOpen &&
        createPortal(
          <div
            className="fixed inset-0 z-[100] flex items-center justify-center bg-black/70 backdrop-blur-xs p-4 sm:p-6"
            onClick={() => setActiveFinding(null)}
          >
            <div
              role="dialog"
              aria-modal="true"
              aria-label="Finding Details Inspector"
              onClick={(e) => e.stopPropagation()}
              className="w-full max-w-3xl max-h-[88vh] flex flex-col rounded-xl border border-white/10 bg-[#0B1220] shadow-2xl overflow-hidden"
            >
              {/* Sticky Header: Severity, Verification Status, CWE/CVE, Title, Endpoint, Check ID, Copy ID, Close */}
              <div className="shrink-0 px-6 py-4 border-b border-white/10 bg-[#111827]/95 space-y-3">
              <div className="flex items-start justify-between gap-4">
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    {activeFinding && (
                      <span
                        className={`inline-block rounded border px-2 py-0.5 text-xs uppercase font-semibold ${
                          SEVERITY_BADGE[activeFinding.severity] || SEVERITY_BADGE.info
                        }`}
                      >
                        {activeFinding.severity}
                      </span>
                    )}
                    {activeFinding?.confidence && (
                      <span className="inline-block rounded border border-white/10 bg-slate-500/15 px-2 py-0.5 text-xs font-medium text-slate-200">
                        {formatConfidence(activeFinding.confidence)}
                      </span>
                    )}
                    {activeFinding && (
                      <span className="inline-block rounded border border-white/10 bg-[#0B1220] px-2 py-0.5 font-mono text-xs text-slate-200">
                        {activeFinding.cve_id
                          ? `${activeFinding.cve_id} / ${formatCweId(activeFinding.cwe_id)}`
                          : activeFinding.cwe_id
                            ? formatCweId(activeFinding.cwe_id)
                            : "CWE: None"}
                      </span>
                    )}
                    {activeFinding?.kev_date_added && (
                      <span className="rounded border border-red-500/25 bg-red-500/15 px-2 py-0.5 font-mono text-[11px] font-semibold text-red-400 tabular-nums">
                        CISA KEV ({activeFinding.kev_date_added})
                      </span>
                    )}
                    {activeFinding && activeFinding.epss_score !== null && (
                      <span className="rounded border border-white/10 bg-[#0B1220] px-2 py-0.5 font-mono text-[11px] tabular-nums text-slate-300">
                        EPSS {activeFinding.epss_score.toFixed(5)}
                      </span>
                    )}
                  </div>
                  <h3 className="mt-2 font-display text-lg font-bold text-[#F8FAFC] leading-snug">
                    {loadingDrawer ? "Loading finding details..." : activeFinding?.title}
                  </h3>
                </div>
                <button
                  type="button"
                  onClick={() => setActiveFinding(null)}
                  className="rounded-md border border-white/[0.12] bg-[#0B1220] px-3 py-1.5 text-xs font-semibold text-slate-300 hover:bg-white/[0.08] hover:text-white shrink-0 transition"
                >
                  Close
                </button>
              </div>

              {activeFinding && !loadingDrawer && (
                <div className="rounded-lg border border-white/[0.08] bg-[#0B1220]/90 px-3.5 py-2.5 space-y-2 text-xs">
                  <div className="flex flex-wrap items-baseline gap-2">
                    <span className="text-xs font-semibold uppercase tracking-wider text-slate-400 shrink-0">
                      Endpoint
                    </span>
                    <code className="font-mono text-xs text-[#F8FAFC] break-all">
                      {activeEndpoint}
                    </code>
                  </div>
                  <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-white/[0.08] text-xs">
                    <div className="text-slate-300">
                      Check:{" "}
                      <code className="font-mono text-[#F8FAFC]">{activeFinding.check_id}</code>
                    </div>
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-xs text-slate-400" title={activeFinding.id}>
                        ID: {activeFinding.id.slice(0, 12)}...
                      </span>
                      <button
                        type="button"
                        onClick={() => void handleCopyText("id", activeFinding.id)}
                        className="rounded border border-white/[0.12] bg-[#111827] px-2.5 py-1 text-xs font-medium text-[#E2E8F0] hover:bg-white/[0.08] transition"
                      >
                        {copiedField === "id" ? "Copied" : "Copy ID"}
                      </button>
                    </div>
                  </div>
                </div>
              )}
            </div>

              {/* Scrollable Body: Tier 2 -> Tier 3 -> Tier 1 */}
              <div className="flex-1 min-h-0 overflow-y-auto px-6 py-5 space-y-6">
              {loadingDrawer || !activeFinding ? (
                <div className="py-12 text-center text-sm text-slate-400">
                  Decrypting scan-scoped observation and regulatory metadata...
                </div>
              ) : (
                <>
                  {/* Tier 2: Security Interpretation */}
                  <section className="space-y-2.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <h4 className="font-display text-xs font-bold uppercase tracking-wider text-slate-300">
                        Tier 2: Security Interpretation
                      </h4>
                      {activeFinding.llm_explanation_json ? (
                        <span className="rounded border border-emerald-500/25 bg-emerald-500/15 px-2.5 py-0.5 text-xs font-semibold text-emerald-300">
                          Hybrid (LLM Validated)
                        </span>
                      ) : (
                        <span className="rounded border border-white/10 bg-slate-500/15 px-2.5 py-0.5 text-xs font-semibold uppercase text-slate-300">
                          Zero-LLM Mode
                        </span>
                      )}
                    </div>

                    {activeFinding.llm_explanation_json ? (
                      <div className="rounded-lg border border-emerald-500/25 bg-emerald-500/[0.08] p-4 sm:p-5 space-y-3 text-sm">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="font-display text-sm font-bold text-emerald-400">
                            Validated LLM Triage Explanation
                          </span>
                          <span className="rounded border border-emerald-500/25 bg-[#0B1220] px-2.5 py-0.5 font-mono text-xs font-medium text-emerald-300">
                            {formatModelLabel(
                              activeFinding.llm_explanation_json.provider_mode,
                              activeFinding.llm_explanation_json.model_name
                            )}
                          </span>
                        </div>
                        <p className="text-slate-200 leading-relaxed">
                          <strong className="text-[#F8FAFC]">Risk Explanation:</strong>{" "}
                          {normalizeCweInText(activeFinding.llm_explanation_json.explanation)}
                        </p>
                        <p className="text-slate-200 leading-relaxed">
                          <strong className="text-[#F8FAFC]">Recommended Remediation:</strong>{" "}
                          {normalizeCweInText(activeFinding.llm_explanation_json.remediation)}
                        </p>
                        {activeFinding.llm_explanation_json.governance_note && (
                          <p className="text-slate-300 leading-relaxed">
                            <strong className="text-[#F8FAFC]">Governance Note:</strong>{" "}
                            {normalizeCweInText(activeFinding.llm_explanation_json.governance_note)}
                          </p>
                        )}
                        {activeFinding.llm_explanation_json.validated_at && (
                          <div className="pt-1 font-mono text-xs tabular-nums text-emerald-300/90">
                            Validated:{" "}
                            {formatUtcTimestamp(activeFinding.llm_explanation_json.validated_at)}
                          </div>
                        )}
                      </div>
                    ) : (
                      <div className="rounded-lg border border-white/10 bg-[#111827]/75 p-4 sm:p-5 space-y-3 text-sm">
                        <div className="font-display text-sm font-bold text-[#F8FAFC]">
                          Deterministic Observation (No LLM Triage)
                        </div>
                        {activeFinding.deterministic_explanation ? (
                          <>
                            <p className="text-slate-200 leading-relaxed">
                              <strong className="text-[#F8FAFC]">Risk Explanation:</strong>{" "}
                              {normalizeCweInText(activeFinding.deterministic_explanation)}
                            </p>
                            {activeFinding.deterministic_remediation && (
                              <p className="text-slate-200 leading-relaxed">
                                <strong className="text-[#F8FAFC]">Recommended Remediation:</strong>{" "}
                                {normalizeCweInText(activeFinding.deterministic_remediation)}
                              </p>
                            )}
                          </>
                        ) : (
                          <p className="text-slate-300 leading-relaxed">
                            This scan did not run optional AI triage. Interpretation is grounded
                            strictly in deterministic technical observation evidence below.
                          </p>
                        )}
                      </div>
                    )}
                  </section>

                  {/* Tier 3: Malaysian Regulatory Control Tags (Partitioned by Legal Status) */}
                  <section className="space-y-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <h4 className="font-display text-xs font-bold uppercase tracking-wider text-slate-300">
                        Tier 3: Malaysian Regulatory Control Tags
                      </h4>
                      <span className="text-xs text-slate-400">
                        Partitioned by legal status
                      </span>
                    </div>

                    {activeFinding.governance_implication && (
                      <p className="text-sm text-slate-300 leading-relaxed">
                        {normalizeCweInText(activeFinding.governance_implication)}
                      </p>
                    )}

                    {groupedRegulatoryTags.length > 0 ? (
                      <div className="space-y-3">
                        {groupedRegulatoryTags.map((group) => (
                          <div
                            key={group.key}
                            className="rounded-lg border border-white/[0.08] bg-[#111827]/60 p-3.5 space-y-2.5"
                          >
                            <div
                              className={`text-xs font-bold uppercase tracking-wider ${group.headerClasses}`}
                            >
                              {group.label}
                            </div>
                            <div className="flex flex-wrap gap-2">
                              {group.items.map((m, idx) => (
                                <div
                                  key={`${m.provision_code}-${idx}`}
                                  title={m.rationale || `${m.framework_name}: ${m.provision_code}`}
                                  className={`inline-flex flex-col rounded-md border px-3 py-2 text-xs leading-snug ${group.pillClasses}`}
                                >
                                  <span className="font-semibold text-[#F8FAFC]">
                                    {m.framework_name}
                                  </span>
                                  <span className={`mt-0.5 font-mono text-xs ${group.codeClasses}`}>
                                    {m.provision_code}
                                    {m.effective_date ? ` (${m.effective_date})` : ""}
                                  </span>
                                </div>
                              ))}
                            </div>
                          </div>
                        ))}
                      </div>
                    ) : (
                      <div className="rounded-lg border border-white/[0.08] bg-[#111827]/40 px-3.5 py-2.5 text-sm text-slate-400">
                        No specific regulatory catalog mappings attached to this check ID.
                      </div>
                    )}
                  </section>

                  {/* Tier 1: Redacted Evidence Snippet with SHA-256 Hash and Copy JSON */}
                  <section className="space-y-2.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <h4 className="font-display text-xs font-bold uppercase tracking-wider text-slate-300">
                        Tier 1: Redacted Evidence Snippet
                      </h4>
                      <span className="text-xs text-slate-400">
                        Secrets &amp; MY PII redacted
                      </span>
                    </div>

                    <div className="rounded-lg border border-white/10 bg-[#070B14] overflow-hidden">
                      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/[0.08] bg-[#111827]/85 px-3.5 py-2.5 text-xs">
                        <div className="min-w-0 flex-1 flex items-center gap-2">
                          <span className="text-xs font-semibold uppercase tracking-wider text-slate-400 shrink-0">
                            Evidence SHA-256:
                          </span>
                          <code
                            className="font-mono text-xs text-[#E2E8F0] truncate"
                            title={activeFinding.latest_evidence_sha256_hash || "N/A"}
                          >
                            {activeFinding.latest_evidence_sha256_hash || "N/A"}
                          </code>
                        </div>
                        <div className="flex items-center gap-2 shrink-0">
                          {activeFinding.latest_evidence_sha256_hash && (
                            <button
                              type="button"
                              onClick={() =>
                                void handleCopyText(
                                  "hash",
                                  activeFinding.latest_evidence_sha256_hash!
                                )
                              }
                              className="rounded border border-white/[0.12] bg-[#0B1220] px-2.5 py-1 text-xs font-medium text-slate-200 hover:bg-white/[0.08] transition"
                            >
                              {copiedField === "hash" ? "Copied Hash" : "Copy Hash"}
                            </button>
                          )}
                          {evidenceJsonString && (
                            <button
                              type="button"
                              onClick={() => void handleCopyText("json", evidenceJsonString)}
                              className="rounded border border-blue-500/30 bg-blue-500/15 px-2.5 py-1 text-xs font-semibold text-blue-300 hover:bg-blue-500/25 transition"
                            >
                              {copiedField === "json" ? "Copied JSON" : "Copy JSON"}
                            </button>
                          )}
                        </div>
                      </div>
                      <pre className="p-4 font-mono text-xs leading-relaxed text-[#E2E8F0] overflow-x-auto overflow-y-auto whitespace-pre-wrap break-words max-h-[260px]">
                        {evidenceJsonString || "No evidence snippet recorded for this observation."}
                      </pre>
                    </div>
                  </section>
                </>
              )}
            </div>

              {/* Sticky Footer: Tier 4 Compliance Sign-Off Status */}
              {activeFinding && !loadingDrawer && (
                <div className="shrink-0 border-t border-white/10 bg-[#111827]/95 px-6 py-4 flex flex-wrap items-center justify-between gap-3">
                  <div className="min-w-0">
                    <div className="text-sm font-semibold text-[#F8FAFC]">
                      Tier 4: Compliance Sign-Off Status
                    </div>
                    <div className="text-xs text-slate-300 mt-0.5">
                      Human DPO / CISO review required; automated checks are non-conclusive.
                    </div>
                  </div>
                  <select
                    aria-label="Tier 4: Compliance Sign-Off Status"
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
                    className="rounded-md border border-white/[0.14] bg-[#0B1220] px-3 py-2 text-xs font-semibold text-[#F8FAFC] focus:border-blue-500 focus:outline-none"
                  >
                    <option value="pending">Pending Review</option>
                    <option value="reviewed">Reviewed</option>
                    <option value="accepted_risk">Accepted Risk</option>
                    <option value="false_positive">False Positive</option>
                  </select>
                </div>
              )}
            </div>
          </div>,
          document.body
        )}
    </div>
  );
};
