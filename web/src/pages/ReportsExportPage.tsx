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
}

export const ReportsExportPage: React.FC<ReportsExportPageProps> = ({
  selectedScanId,
  activeScan,
}) => {
  const [report, setReport] = useState<ScanReportJson | null>(null);
  const [auditLogs, setAuditLogs] = useState<TriageAuditItem[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [downloading, setDownloading] = useState(false);

  const loadReport = useCallback(async (scanId: string) => {
    setError(null);
    try {
      const [rep, audits] = await Promise.all([
        fetchScanReportJson(scanId),
        listScanTriageAudit(scanId),
      ]);
      setReport(rep);
      setAuditLogs(audits);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load scan report");
    }
  }, []);

  useEffect(() => {
    if (selectedScanId) {
      void loadReport(selectedScanId);
    } else {
      setReport(null);
      setAuditLogs([]);
    }
  }, [selectedScanId, loadReport]);

  const handleDownloadJson = () => {
    if (!report) return;
    const blob = new Blob([JSON.stringify(report, null, 2)], {
      type: "application/json;charset=utf-8",
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `strata-report-${report.provenance.scan_id}.json`;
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
        link.download = `strata-report-${selectedScanId}.html`;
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
          <h1 className="font-display text-xl font-bold text-[#0F172A]">
            Audit Pack &amp; Report Export
          </h1>
          <p className="mt-0.5 text-[13px] text-[#475569]">
            Export deterministic or validated hybrid EN HTML/print and JSON evidence packs with
            4-tier Malaysian regulatory framing.
          </p>
        </div>

        {report && (
          <div className="flex flex-wrap items-center justify-end gap-2 shrink-0">
            <button
              type="button"
              onClick={handleDownloadJson}
              className="rounded-md border border-[#CBD5E1] bg-white px-3 py-1.5 text-xs font-semibold text-[#0F172A] hover:bg-[#F1F5F9] transition"
            >
              Download JSON
            </button>
            <button
              type="button"
              disabled={downloading}
              onClick={() => void handleExportHtml(false)}
              className="rounded-md border border-[#1E3A8A] bg-[#1E3A8A] px-3 py-1.5 text-xs font-semibold text-white hover:bg-[#1E40AF] disabled:opacity-50 transition"
            >
              Download HTML Report
            </button>
            <button
              type="button"
              disabled={downloading}
              onClick={() => void handleExportHtml(true)}
              className="rounded-md border border-[#A7F3D0] bg-[#ECFDF5] px-3 py-1.5 text-xs font-semibold text-[#065F46] hover:bg-emerald-100 disabled:opacity-50 transition"
            >
              Open Print-Ready HTML
            </button>
          </div>
        )}
      </div>

      {error && (
        <div className="rounded-md border border-[#FECACA] bg-[#FEF2F2] px-3.5 py-2 text-xs text-[#991B1B]">
          {error}
        </div>
      )}

      {!report && !error && (
        <div className="rounded-lg border border-[#E2E8F0] bg-white px-5 py-8 text-center text-xs text-[#64748B]">
          {selectedScanId
            ? "Loading report provenance and audit ledger…"
            : "Select an active scan from the context bar above to inspect and export its report."}
        </div>
      )}

      {report && (
        <>
          {/* Compact Low-Profile Amber-Tinted Hairline Legal Framing Notice */}
          <div className="rounded-md border border-[#FDE68A] border-l-[3px] border-l-[#D97706] bg-[#FFFBEB] px-3.5 py-2 text-[11px] leading-snug text-[#92400E]">
            <strong className="font-semibold">Non-Conclusive Legal Framing:</strong>{" "}
            {report.provenance.legal_framing_disclaimer.replace(
              /^Non-Conclusive Legal Framing Notice:\s*/i,
              ""
            )}
          </div>

          {/* Provenance Metadata Bar */}
          <div className="rounded-lg border border-[#E2E8F0] bg-white px-4 py-3 flex flex-wrap items-center justify-between gap-2 text-xs">
            <div className="flex flex-wrap items-center gap-2">
              <span
                title={report.provenance.generation_mode}
                className={`rounded border px-2 py-0.5 text-[11px] font-semibold ${
                  report.provenance.llm_used
                    ? "border-[#A7F3D0] bg-[#ECFDF5] text-[#065F46]"
                    : "border-[#CBD5E1] bg-[#F1F5F9] text-[#334155]"
                }`}
              >
                Mode: {formatGenerationMode(report.provenance.generation_mode)}
              </span>
              <span className="rounded border border-[#CBD5E1] bg-[#F1F5F9] px-2 py-0.5 text-[11px] font-medium text-[#334155]">
                LLM: {report.provenance.llm_used ? "Yes (Validated)" : "No (Zero-LLM)"}
              </span>
              <span className="rounded border border-[#E2E8F0] bg-[#F8FAFC] px-2 py-0.5 font-mono text-[11px] text-[#475569]">
                Catalog: {report.provenance.catalog_version}
              </span>
            </div>
            <div className="text-[11px] text-[#64748B]">
              Scan:{" "}
              <code className="font-mono text-[#0F172A]">
                {activeScan?.id.slice(0, 12) || report.provenance.scan_id.slice(0, 12)}&hellip;
              </code>
            </div>
          </div>

          {/* Left-Aligned KPI Summary Strip (matches Findings & Coverage exactly) */}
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

          {/* Triage Validation & Redaction Audit Log with Timestamp Column */}
          <div className="rounded-lg border border-[#E2E8F0] bg-white overflow-hidden">
            <div className="border-b border-[#E2E8F0] px-5 py-3 flex items-center justify-between">
              <h2 className="font-display text-sm font-bold text-[#0F172A]">
                Triage Validation &amp; Redaction Audit Log{" "}
                <span className="tabular-nums text-[#64748B] font-semibold">
                  ({auditLogs.length})
                </span>
              </h2>
              <span className="text-[11px] text-[#64748B]">
                Scoped strictly to active scan
              </span>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-[13px]">
                <thead className="bg-[#F8FAFC] border-b border-[#E2E8F0] text-[11px] font-semibold uppercase tracking-wider text-[#64748B]">
                  <tr>
                    <th className="px-4 py-2.5">Timestamp (UTC)</th>
                    <th className="px-4 py-2.5">Finding ID</th>
                    <th className="px-4 py-2.5">Provider / Model</th>
                    <th className="px-4 py-2.5">Outcome</th>
                    <th className="px-4 py-2.5">Redactions</th>
                    <th className="px-4 py-2.5">Rejection Reasons</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#E2E8F0] text-[#0F172A]">
                  {auditLogs.map((a) => (
                    <tr key={a.id} className="hover:bg-[#F8FAFC]">
                      <td className="px-4 py-2.5 font-mono text-xs tabular-nums text-[#475569] whitespace-nowrap">
                        {formatUtcTimestamp(a.created_at)}
                      </td>
                      <td className="px-4 py-2.5 font-mono text-xs text-[#0F172A]">
                        {(a.finding_id || a.claimed_finding_id_raw || "N/A").slice(0, 14)}&hellip;
                      </td>
                      <td className="px-4 py-2.5 font-mono text-xs text-[#334155]">
                        {formatModelLabel(a.provider_mode, a.model_name)}
                      </td>
                      <td className="px-4 py-2.5">
                        <span
                          title={a.validation_outcome}
                          className={`inline-block rounded border px-2 py-0.5 text-[11px] font-semibold ${
                            a.validation_outcome === "accepted"
                              ? "border-[#A7F3D0] bg-[#ECFDF5] text-[#065F46]"
                              : a.validation_outcome.startsWith("rejected")
                                ? "border-[#FECACA] bg-[#FEF2F2] text-[#991B1B]"
                                : "border-[#FDE68A] bg-[#FFFBEB] text-[#92400E]"
                          }`}
                        >
                          {formatTriageOutcome(a.validation_outcome)}
                        </span>
                      </td>
                      <td className="px-4 py-2.5 font-mono text-[11px] text-[#475569]">
                        {Object.keys(a.redaction_counts_json).length > 0
                          ? JSON.stringify(a.redaction_counts_json)
                          : "none"}
                      </td>
                      <td className="px-4 py-2.5 text-xs text-[#475569]">
                        {a.rejection_reasons_json.length > 0
                          ? a.rejection_reasons_json.join("; ")
                          : "—"}
                      </td>
                    </tr>
                  ))}
                  {auditLogs.length === 0 && (
                    <tr>
                      <td colSpan={6} className="px-4 py-6 text-center text-xs text-[#64748B]">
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
