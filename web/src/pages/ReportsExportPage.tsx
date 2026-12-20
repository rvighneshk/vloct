import React, { useCallback, useEffect, useState } from "react";
import {
  ScanItem,
  ScanReportJson,
  TriageAuditItem,
  fetchScanReportHtml,
  fetchScanReportJson,
  formatModelLabel,
  formatUtcTimestamp,
  listScanTriageAudit,
} from "../api/client";
import { KpiCard } from "../components/KpiCard";
import { formatGenerationMode, formatTriageOutcome } from "../utils/formatters";

interface ReportsExportPageProps {
  selectedScanId: string | null;
  activeScan: ScanItem | null;
  onRefreshGlobalScans?: () => Promise<void>;
}

export const ReportsExportPage: React.FC<ReportsExportPageProps> = ({
  selectedScanId,
  activeScan,
  onRefreshGlobalScans,
}) => {
  const [report, setReport] = useState<ScanReportJson | null>(null);
  const [auditLogs, setAuditLogs] = useState<TriageAuditItem[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [downloading, setDownloading] = useState(false);
  const [legalNoticeExpanded, setLegalNoticeExpanded] = useState(false);

  const loadReport = useCallback(
    async (scanId: string) => {
      setError(null);
      try {
        const [rep, audits] = await Promise.all([
          fetchScanReportJson(scanId),
          listScanTriageAudit(scanId),
        ]);
        setReport(rep);
        setAuditLogs(audits);
        if (
          onRefreshGlobalScans &&
          activeScan &&
          activeScan.id === scanId &&
          rep.provenance.triage_status !== activeScan.triage_status
        ) {
          void onRefreshGlobalScans();
        }
      } catch (err) {
        setError(err instanceof Error ? err.message : "Failed to load scan report");
      }
    },
    [activeScan, onRefreshGlobalScans]
  );

  useEffect(() => {
    if (selectedScanId) {
      void loadReport(selectedScanId);
    } else {
      setReport(null);
      setAuditLogs([]);
    }
  }, [selectedScanId, activeScan?.triage_status, loadReport]);

  const handleDownloadJson = () => {
    if (!report) return;
    const blob = new Blob([JSON.stringify(report, null, 2)], {
      type: "application/json;charset=utf-8",
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `vloct-report-${report.provenance.scan_id}.json`;
    link.click();
    URL.revokeObjectURL(url);
  };

  const handleExportHtml = async (openInTab: boolean) => {
    if (!selectedScanId) return;
    setDownloading(true);
    setError(null);
    try {
      const html = await fetchScanReportHtml(selectedScanId);
      const blob = new Blob([html], { type: "text/html;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      if (openInTab) {
        window.open(url, "_blank", "noopener,noreferrer");
      } else {
        const link = document.createElement("a");
        link.href = url;
        link.download = `vloct-report-${selectedScanId}.html`;
        link.click();
      }
      window.setTimeout(() => URL.revokeObjectURL(url), 15000);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to export HTML report");
    } finally {
      setDownloading(false);
    }
  };

  return (
    <div className="space-y-5">
      {/* Page Header Row with Right-Aligned Export Buttons */}
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <h1 className="font-display text-xl font-bold text-[#F8FAFC]">
            Audit Pack &amp; Report Export
          </h1>
          <p className="mt-1 text-sm leading-relaxed text-slate-300">
            Export deterministic or validated hybrid EN HTML/print and JSON evidence packs with
            4-tier Malaysian regulatory framing.
          </p>
        </div>

        {report && (
          <div className="flex flex-wrap items-center justify-end gap-2 shrink-0">
            <button
              type="button"
              onClick={handleDownloadJson}
              className="rounded-md border border-white/[0.1] bg-[#111827] px-3 py-1.5 text-xs font-semibold text-[#E2E8F0] hover:bg-white/[0.06] transition"
            >
              Download JSON
            </button>
            <button
              type="button"
              disabled={downloading}
              onClick={() => void handleExportHtml(false)}
              className="rounded-md bg-blue-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-blue-500 disabled:opacity-50 transition"
            >
              Download HTML Report
            </button>
            <button
              type="button"
              disabled={downloading}
              onClick={() => void handleExportHtml(true)}
              className="rounded-md border border-emerald-500/25 bg-emerald-500/15 px-3 py-1.5 text-xs font-semibold text-emerald-400 hover:bg-emerald-500/25 disabled:opacity-50 transition"
            >
              Open Print-Ready HTML
            </button>
          </div>
        )}
      </div>

      {error && (
        <div className="rounded-md border border-red-500/25 bg-red-500/15 px-3.5 py-2 text-xs text-red-400">
          {error}
        </div>
      )}

      {!report && !error && (
        <div className="rounded-xl border border-white/[0.08] bg-[#0B0F19] px-5 py-8 text-center text-sm text-slate-400">
          {selectedScanId
            ? "Loading report provenance and audit ledger..."
            : "Select an active scan from the context bar above to inspect and export its report."}
        </div>
      )}

      {report && (
        <>
          {/* Compact 2-Line Legal Framing Notice with Expandable Toggle */}
          <div className="rounded-lg border border-amber-500/25 border-l-2 border-l-amber-400 bg-amber-500/[0.06] px-4 py-3 text-xs leading-relaxed text-amber-200/95">
            <div className="flex flex-wrap items-start justify-between gap-2.5">
              <div className="min-w-0 flex-1">
                <strong className="font-semibold text-amber-100">
                  Non-Conclusive Legal Framing:
                </strong>{" "}
                {legalNoticeExpanded ? (
                  <span>
                    {report.provenance.legal_framing_disclaimer.replace(
                      /^Non-Conclusive Legal Framing Notice:\s*/i,
                      ""
                    )}
                  </span>
                ) : (
                  <span>
                    Automated technical observations are evidence indicators only and never
                    constitute statutory compliance verdicts or personal data breach determinations.
                    Human DPO and Malaysian legal counsel review is required for final conclusions.
                  </span>
                )}
              </div>
              <button
                type="button"
                onClick={() => setLegalNoticeExpanded((prev) => !prev)}
                className="shrink-0 rounded border border-amber-400/30 bg-amber-500/10 px-2.5 py-1 text-xs font-semibold text-amber-200 hover:bg-amber-500/20 transition"
              >
                {legalNoticeExpanded ? "Hide full legal notice" : "View full legal notice"}
              </button>
            </div>
          </div>

          {/* Provenance Metadata Bar */}
          <div className="rounded-xl border border-white/[0.08] bg-[#0B0F19] px-4 py-3 flex flex-wrap items-center justify-between gap-2 text-xs">
            <div className="flex flex-wrap items-center gap-2">
              <span
                title={report.provenance.generation_mode}
                className={`rounded border px-2.5 py-1 text-xs font-semibold ${
                  report.provenance.llm_used
                    ? "border-emerald-500/25 bg-emerald-500/15 text-emerald-300"
                    : "border-white/10 bg-slate-500/15 text-slate-200"
                }`}
              >
                Mode: {formatGenerationMode(report.provenance.generation_mode)}
              </span>
              <span className="rounded border border-white/10 bg-slate-500/15 px-2.5 py-1 text-xs font-medium text-slate-200">
                LLM: {report.provenance.llm_used ? "Yes (Validated)" : "No (Zero-LLM)"}
              </span>
              <span className="rounded border border-white/[0.08] bg-[#111827] px-2.5 py-1 font-mono text-xs text-slate-300">
                Catalog: {report.provenance.catalog_version}
              </span>
            </div>
            <div className="text-xs text-slate-400">
              Scan:{" "}
              <code className="font-mono text-[#E2E8F0]">
                {activeScan?.id.slice(0, 12) || report.provenance.scan_id.slice(0, 12)}...
              </code>
            </div>
          </div>

          {/* Left-Aligned KPI Summary Strip */}
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-5">
            <KpiCard label="Assets" value={report.executive_summary.total_assets} />
            <KpiCard label="Findings" value={report.executive_summary.total_findings} />
            <KpiCard
              label="CISA KEV"
              value={report.executive_summary.kev_flagged_findings}
              tone="danger"
            />
            <KpiCard
              label="Shadow AI"
              value={report.executive_summary.shadow_ai_findings}
              tone="warning"
            />
            <KpiCard
              label="Not-Assessed Logged"
              value={report.coverage_and_not_assessed.not_assessed_items.length}
              tone="accent"
            />
          </div>

          {/* Triage Validation & Redaction Audit Log */}
          <div className="rounded-xl border border-white/[0.08] bg-[#0B0F19] overflow-hidden">
            <div className="border-b border-white/[0.08] px-5 py-3 flex flex-wrap items-center justify-between gap-2">
              <h2 className="font-display text-sm font-bold text-[#F8FAFC]">
                Triage Validation &amp; Redaction Audit Log{" "}
                <span className="tabular-nums text-slate-400 font-semibold">
                  ({auditLogs.length})
                </span>
              </h2>
              <span className="text-xs text-slate-400">Scoped strictly to active scan</span>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="bg-[#111827] border-b border-white/[0.08] text-xs font-semibold uppercase tracking-wider text-slate-300">
                  <tr>
                    <th className="px-4 py-3">Timestamp (UTC)</th>
                    <th className="px-4 py-3">Finding ID</th>
                    <th className="px-4 py-3">Provider / Model</th>
                    <th className="px-4 py-3">Outcome</th>
                    <th className="px-4 py-3">Redactions</th>
                    <th className="px-4 py-3">Rejection Reasons</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-white/[0.06] text-[#E2E8F0]">
                  {auditLogs.map((a) => (
                    <tr key={a.id} className="hover:bg-[#111827]/70 transition">
                      <td className="px-4 py-3 font-mono text-xs tabular-nums text-slate-300 whitespace-nowrap">
                        {formatUtcTimestamp(a.created_at)}
                      </td>
                      <td className="px-4 py-3 font-mono text-xs text-[#F8FAFC]">
                        {(a.finding_id || a.claimed_finding_id_raw || "N/A").slice(0, 14)}...
                      </td>
                      <td className="px-4 py-3 font-mono text-xs text-slate-200">
                        {formatModelLabel(a.provider_mode, a.model_name)}
                      </td>
                      <td className="px-4 py-3">
                        <span
                          title={a.validation_outcome}
                          className={`inline-block rounded border px-2 py-0.5 text-xs font-semibold ${
                            a.validation_outcome === "accepted"
                              ? "border-emerald-500/25 bg-emerald-500/15 text-emerald-400"
                              : a.validation_outcome.startsWith("rejected")
                                ? "border-red-500/25 bg-red-500/15 text-red-400"
                                : "border-amber-500/25 bg-amber-500/15 text-amber-300"
                          }`}
                        >
                          {formatTriageOutcome(a.validation_outcome)}
                        </span>
                      </td>
                      <td className="px-4 py-3 font-mono text-xs text-slate-300">
                        {Object.keys(a.redaction_counts_json).length > 0
                          ? JSON.stringify(a.redaction_counts_json)
                          : "none"}
                      </td>
                      <td className="px-4 py-3 text-xs text-slate-300">
                        {a.rejection_reasons_json.length > 0 ? (
                          a.rejection_reasons_json.join("; ")
                        ) : (
                          <span className="text-slate-400">None</span>
                        )}
                      </td>
                    </tr>
                  ))}
                  {auditLogs.length === 0 && (
                    <tr>
                      <td colSpan={6} className="px-4 py-6 text-center text-sm text-slate-400">
                        No LLM triage runs recorded for this scan (100% deterministic report).
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}
    </div>
  );
};
