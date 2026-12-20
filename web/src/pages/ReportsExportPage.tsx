import React, { useCallback, useEffect, useState } from "react";
import {
  ScanItem,
  ScanReportJson,
  TriageAuditItem,
  fetchScanReportHtml,
  fetchScanReportJson,
  listScanTriageAudit,
  listScans,
} from "../api/client";

interface ReportsExportPageProps {
  selectedScanId: string | null;
  onChangeScanId: (scanId: string) => void;
}

export const ReportsExportPage: React.FC<ReportsExportPageProps> = ({
  selectedScanId,
  onChangeScanId,
}) => {
  const [scans, setScans] = useState<ScanItem[]>([]);
  const [report, setReport] = useState<ScanReportJson | null>(null);
  const [auditLogs, setAuditLogs] = useState<TriageAuditItem[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [downloading, setDownloading] = useState(false);

  const loadScans = useCallback(async () => {
    const list = await listScans();
    setScans(list);
    if (!selectedScanId && list.length > 0) {
      onChangeScanId(list[0].id);
    }
  }, [onChangeScanId, selectedScanId]);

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
    void loadScans();
  }, [loadScans]);

  useEffect(() => {
    if (selectedScanId) {
      void loadReport(selectedScanId);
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
      window.setTimeout(() => URL.revokeObjectURL(url), 10000);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to export HTML report");
    } finally {
      setDownloading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-bold text-white">Audit Pack &amp; Report Export</h2>
          <p className="text-sm text-slate-400">
            Export deterministic or validated hybrid EN HTML/print and JSON evidence packs with
            4-tier non-conclusive Malaysian legal framing.
          </p>
        </div>
        <select
          value={selectedScanId || ""}
          onChange={(e) => onChangeScanId(e.target.value)}
          className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-white"
        >
          {scans.map((s) => (
            <option key={s.id} value={s.id}>
              {s.id.slice(0, 10)}... ({s.status} / triage: {s.triage_status})
            </option>
          ))}
        </select>
      </div>

      {error && (
        <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-2 text-xs text-rose-200">
          {error}
        </div>
      )}

      {report && (
        <>
          <div className="rounded-xl border border-slate-800 bg-slate-900 p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <div className="flex flex-wrap items-center gap-2">
                  <span className="rounded-full bg-indigo-500/20 px-2.5 py-0.5 text-xs font-semibold text-indigo-300">
                    Mode: {report.provenance.generation_mode}
                  </span>
                  <span className="rounded-full bg-slate-800 px-2.5 py-0.5 text-xs text-slate-200">
                    LLM Used: {report.provenance.llm_used ? "Yes (Validated)" : "No (Zero-LLM)"}
                  </span>
                  <span className="rounded-full bg-slate-800 px-2.5 py-0.5 text-xs text-slate-200">
                    Catalog: {report.provenance.catalog_version}
                  </span>
                </div>
                <div className="mt-2 text-xs text-slate-400">
                  Tenant: <strong className="text-slate-200">{report.provenance.tenant_name}</strong>{" "}
                  &bull; Vantage: <code>{report.provenance.vantage_point}</code> &bull; Enrichment
                  As Of: <code>{report.provenance.enrichment_as_of || "Not populated"}</code>
                </div>
              </div>

              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  onClick={handleDownloadJson}
                  className="rounded-lg bg-slate-800 px-3.5 py-2 text-xs font-semibold text-white hover:bg-slate-700"
                >
                  Download JSON
                </button>
                <button
                  type="button"
                  disabled={downloading}
                  onClick={() => void handleExportHtml(false)}
                  className="rounded-lg bg-indigo-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-indigo-500 disabled:opacity-50"
                >
                  Download HTML Report
                </button>
                <button
                  type="button"
                  disabled={downloading}
                  onClick={() => void handleExportHtml(true)}
                  className="rounded-lg bg-emerald-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-emerald-500 disabled:opacity-50"
                >
                  Open Print-Ready HTML
                </button>
              </div>
            </div>

            <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-xs text-amber-100">
              {report.provenance.legal_framing_disclaimer}
            </div>

            <div className="grid grid-cols-2 gap-3 sm:grid-cols-5 text-center">
              <div className="rounded-lg bg-slate-950 p-3">
                <div className="text-xl font-bold text-white">
                  {report.executive_summary.total_assets}
                </div>
                <div className="text-[11px] text-slate-400">Assets</div>
              </div>
              <div className="rounded-lg bg-slate-950 p-3">
                <div className="text-xl font-bold text-white">
                  {report.executive_summary.total_findings}
                </div>
                <div className="text-[11px] text-slate-400">Findings</div>
              </div>
              <div className="rounded-lg bg-slate-950 p-3">
                <div className="text-xl font-bold text-rose-300">
                  {report.executive_summary.kev_flagged_findings}
                </div>
                <div className="text-[11px] text-slate-400">CISA KEV</div>
              </div>
              <div className="rounded-lg bg-slate-950 p-3">
                <div className="text-xl font-bold text-orange-300">
                  {report.executive_summary.shadow_ai_findings}
                </div>
                <div className="text-[11px] text-slate-400">Shadow AI</div>
              </div>
              <div className="rounded-lg bg-slate-950 p-3">
                <div className="text-xl font-bold text-indigo-300">
                  {report.coverage_and_not_assessed.not_assessed_items.length}
                </div>
                <div className="text-[11px] text-slate-400">Not-Assessed Logged</div>
              </div>
            </div>
          </div>

          <div className="rounded-xl border border-slate-800 bg-slate-900 overflow-hidden">
            <div className="border-b border-slate-800 px-5 py-3">
              <h3 className="text-sm font-semibold text-white">
                Triage Validation &amp; Redaction Audit Log ({auditLogs.length})
              </h3>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-slate-950 text-slate-400 uppercase">
                  <tr>
                    <th className="px-4 py-2.5">Finding ID</th>
                    <th className="px-4 py-2.5">Provider / Model</th>
                    <th className="px-4 py-2.5">Outcome</th>
                    <th className="px-4 py-2.5">Redactions</th>
                    <th className="px-4 py-2.5">Rejection Reasons</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800 text-slate-200">
                  {auditLogs.map((a) => (
                    <tr key={a.id}>
                      <td className="px-4 py-2.5 font-mono">
                        {(a.finding_id || a.claimed_finding_id_raw || "N/A").slice(0, 14)}&hellip;
                      </td>
                      <td className="px-4 py-2.5">
                        {a.provider_mode} / <code>{a.model_name}</code>
                      </td>
                      <td className="px-4 py-2.5">
                        <span
                          className={`rounded-full px-2 py-0.5 ${
                            a.validation_outcome === "accepted"
                              ? "bg-emerald-500/20 text-emerald-300"
                              : "bg-amber-500/20 text-amber-300"
                          }`}
                        >
                          {a.validation_outcome}
                        </span>
                      </td>
                      <td className="px-4 py-2.5 font-mono text-[11px] text-slate-400">
                        {Object.keys(a.redaction_counts_json).length > 0
                          ? JSON.stringify(a.redaction_counts_json)
                          : "none"}
                      </td>
                      <td className="px-4 py-2.5 text-slate-400">
                        {a.rejection_reasons_json.length > 0
                          ? a.rejection_reasons_json.join("; ")
                          : "—"}
                      </td>
                    </tr>
                  ))}
                  {auditLogs.length === 0 && (
                    <tr>
                      <td colSpan={5} className="px-4 py-6 text-center text-slate-500">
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
