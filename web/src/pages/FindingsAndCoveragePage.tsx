import React, { useCallback, useEffect, useState } from "react";
import {
  FindingDetail,
  FindingItem,
  ScanDetail,
  ScanItem,
  getFindingDetail,
  getScanDetail,
  listFindings,
  listScans,
  updateFindingReview,
} from "../api/client";

interface FindingsAndCoveragePageProps {
  selectedScanId: string | null;
  onChangeScanId: (scanId: string) => void;
}

const SEVERITY_BADGE: Record<string, string> = {
  critical: "bg-rose-500/20 text-rose-300 border-rose-500/40",
  high: "bg-orange-500/20 text-orange-300 border-orange-500/40",
  medium: "bg-amber-500/20 text-amber-300 border-amber-500/40",
  low: "bg-sky-500/20 text-sky-300 border-sky-500/40",
  info: "bg-slate-700/50 text-slate-300 border-slate-600",
};

export const FindingsAndCoveragePage: React.FC<FindingsAndCoveragePageProps> = ({
  selectedScanId,
  onChangeScanId,
}) => {
  const [scans, setScans] = useState<ScanItem[]>([]);
  const [scanDetail, setScanDetail] = useState<ScanDetail | null>(null);
  const [findings, setFindings] = useState<FindingItem[]>([]);
  const [activeFinding, setActiveFinding] = useState<FindingDetail | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadScans = useCallback(async () => {
    const list = await listScans();
    setScans(list);
    if (!selectedScanId && list.length > 0) {
      onChangeScanId(list[0].id);
    }
  }, [onChangeScanId, selectedScanId]);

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
    void loadScans();
  }, [loadScans]);

  useEffect(() => {
    if (selectedScanId) {
      void loadScanData(selectedScanId);
    }
  }, [selectedScanId, loadScanData]);

  const handleInspectFinding = async (findingId: string) => {
    try {
      const detail = await getFindingDetail(findingId);
      setActiveFinding(detail);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load finding detail");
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
        const refreshed = await getFindingDetail(findingId);
        setActiveFinding(refreshed);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update review status");
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-bold text-white">Findings &amp; Coverage Ledger</h2>
          <p className="text-sm text-slate-400">
            Evidence-grounded findings with SHA-256 hashes, KEV/EPSS enrichment, and mandatory
            ToolRun coverage transparency.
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

      <div className="rounded-xl border border-slate-800 bg-slate-900 overflow-hidden">
        <div className="border-b border-slate-800 px-5 py-3">
          <h3 className="text-sm font-semibold text-white">Observed Findings ({findings.length})</h3>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-950 text-slate-400 uppercase">
              <tr>
                <th className="px-4 py-2.5">Severity</th>
                <th className="px-4 py-2.5">Title &amp; Check</th>
                <th className="px-4 py-2.5">Target</th>
                <th className="px-4 py-2.5">CVE / KEV / EPSS</th>
                <th className="px-4 py-2.5">Tier 4 Review</th>
                <th className="px-4 py-2.5">Inspect</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800 text-slate-200">
              {findings.map((f) => (
                <tr key={f.id}>
                  <td className="px-4 py-2.5">
                    <span
                      className={`rounded-full border px-2 py-0.5 uppercase font-semibold ${
                        SEVERITY_BADGE[f.severity] || SEVERITY_BADGE.info
                      }`}
                    >
                      {f.severity}
                    </span>
                  </td>
                  <td className="px-4 py-2.5">
                    <div className="font-semibold text-white">{f.title}</div>
                    <div className="font-mono text-[11px] text-slate-400">{f.check_id}</div>
                  </td>
                  <td className="px-4 py-2.5 font-mono text-slate-300">
                    {f.scheme}://{f.hostname}
                    {f.port ? `:${f.port}` : ""}
                    {f.normalized_endpoint}
                  </td>
                  <td className="px-4 py-2.5 text-slate-300">
                    <div>{f.cve_id || "—"}</div>
                    {f.kev_date_added && (
                      <span className="rounded bg-rose-600/30 px-1.5 py-0.5 text-[10px] text-rose-200">
                        KEV {f.kev_date_added}
                      </span>
                    )}
                    {f.epss_score !== null && (
                      <span className="ml-1 text-[11px] text-slate-400">
                        EPSS {f.epss_score.toFixed(4)}
                      </span>
                    )}
                  </td>
                  <td className="px-4 py-2.5">
                    <select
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
                      className="rounded border border-slate-700 bg-slate-950 px-2 py-1 text-xs text-slate-200"
                    >
                      <option value="pending">pending</option>
                      <option value="reviewed">reviewed</option>
                      <option value="accepted_risk">accepted_risk</option>
                      <option value="false_positive">false_positive</option>
                    </select>
                  </td>
                  <td className="px-4 py-2.5">
                    <button
                      type="button"
                      onClick={() => void handleInspectFinding(f.id)}
                      className="rounded bg-indigo-600/80 px-2.5 py-1 text-white hover:bg-indigo-500"
                    >
                      Details
                    </button>
                  </td>
                </tr>
              ))}
              {findings.length === 0 && (
                <tr>
                  <td colSpan={6} className="px-4 py-6 text-center text-slate-500">
                    No findings observed for this scan.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {activeFinding && (
        <div className="rounded-xl border border-indigo-500/40 bg-slate-900 p-5 space-y-3">
          <div className="flex items-start justify-between">
            <div>
              <h3 className="text-base font-bold text-white">{activeFinding.title}</h3>
              <div className="text-xs text-slate-400 font-mono">
                Finding ID: {activeFinding.id} &bull; SHA-256:{" "}
                {activeFinding.latest_evidence_sha256_hash || "N/A"}
              </div>
            </div>
            <button
              type="button"
              onClick={() => setActiveFinding(null)}
              className="rounded bg-slate-800 px-2 py-1 text-xs text-slate-300 hover:bg-slate-700"
            >
              Close
            </button>
          </div>

          {activeFinding.llm_explanation_json && (
            <div className="rounded-lg border border-violet-500/30 bg-violet-500/10 p-3 text-xs space-y-1.5">
              <div className="font-semibold text-violet-200">
                Validated LLM Triage Explanation ({activeFinding.llm_explanation_json.provider_mode}
                : {activeFinding.llm_explanation_json.model_name})
              </div>
              <p className="text-slate-200">{activeFinding.llm_explanation_json.explanation}</p>
              <p className="text-slate-300">
                <strong>Remediation:</strong> {activeFinding.llm_explanation_json.remediation}
              </p>
              {activeFinding.llm_explanation_json.governance_note && (
                <p className="text-slate-400">
                  <strong>Governance Note:</strong>{" "}
                  {activeFinding.llm_explanation_json.governance_note}
                </p>
              )}
            </div>
          )}
        </div>
      )}

      {scanDetail && (
        <div className="rounded-xl border border-slate-800 bg-slate-900 overflow-hidden">
          <div className="border-b border-slate-800 px-5 py-3">
            <h3 className="text-sm font-semibold text-white">
              Coverage &amp; Not-Assessed Tool Runs ({scanDetail.tool_runs.length})
            </h3>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-950 text-slate-400 uppercase">
                <tr>
                  <th className="px-4 py-2.5">Tool</th>
                  <th className="px-4 py-2.5">Version</th>
                  <th className="px-4 py-2.5">Exit</th>
                  <th className="px-4 py-2.5">Attempted</th>
                  <th className="px-4 py-2.5">Skipped (Not-Assessed)</th>
                  <th className="px-4 py-2.5">Duration</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800 text-slate-200">
                {scanDetail.tool_runs.map((tr) => (
                  <tr key={tr.id}>
                    <td className="px-4 py-2.5 font-semibold">{tr.tool_name}</td>
                    <td className="px-4 py-2.5 font-mono text-slate-400">{tr.tool_version}</td>
                    <td className="px-4 py-2.5">{tr.exit_status}</td>
                    <td className="px-4 py-2.5">{tr.targets_attempted.length}</td>
                    <td className="px-4 py-2.5">
                      {tr.targets_skipped_json.length === 0 ? (
                        <span className="text-slate-500">0</span>
                      ) : (
                        <div className="space-y-1">
                          {tr.targets_skipped_json.map((sk, idx) => (
                            <div key={idx} className="font-mono text-[11px] text-amber-300">
                              {sk.target}: {sk.reason}
                            </div>
                          ))}
                        </div>
                      )}
                    </td>
                    <td className="px-4 py-2.5 text-slate-400">{tr.duration_ms} ms</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
};
