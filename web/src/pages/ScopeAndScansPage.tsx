import React, { useCallback, useEffect, useState } from "react";
import {
  AuthUser,
  IS_STATIC_DEMO,
  ScanItem,
  ScopeItem,
  createScan,
  createScope,
  formatUtcTimestamp,
  listScans,
  listScopes,
  revokeScope,
  triggerScanTriage,
  verifyScope,
} from "../api/client";
import {
  STATIC_DEMO_TOOLTIP,
  formatProofMethod,
  formatScanStatus,
  formatScopeStatus,
  formatTriageStatus,
  formatVantagePoint,
} from "../utils/formatters";

interface ScopeAndScansPageProps {
  user: AuthUser;
  selectedScanId: string | null;
  onScansUpdated: () => Promise<void>;
  onSelectScanForInspect: (scanId: string, tab: "findings" | "reports") => void;
}

export const ScopeAndScansPage: React.FC<ScopeAndScansPageProps> = ({
  user,
  selectedScanId,
  onScansUpdated,
  onSelectScanForInspect,
}) => {
  const [scopes, setScopes] = useState<ScopeItem[]>([]);
  const [scans, setScans] = useState<ScanItem[]>([]);
  const [domainInput, setDomainInput] = useState("demo-target");
  const [proofMethod, setProofMethod] = useState<ScopeItem["proof_method"]>("demo_mode");
  const [includeSubdomains, setIncludeSubdomains] = useState(false);
  const [ttlHours, setTtlHours] = useState(24);
  const [scanTarget, setScanTarget] = useState("demo-target, demo-shadow-ai");
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [pendingTriageScanId, setPendingTriageScanId] = useState<string | null>(null);

  const isAdmin = user.role === "admin";
  const showControls = isAdmin || IS_STATIC_DEMO;

  const refresh = useCallback(async () => {
    try {
      const [scopeData, scanData] = await Promise.all([listScopes(), listScans()]);
      setScopes(scopeData);
      setScans(scanData);
      await onScansUpdated();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load scopes and scans");
    }
  }, [onScansUpdated]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  useEffect(() => {
    if (IS_STATIC_DEMO) return;
    const hasActiveJobs = scans.some(
      (s) =>
        s.status === "queued" ||
        s.status === "running" ||
        s.triage_status === "queued" ||
        s.triage_status === "running"
    );
    if (!hasActiveJobs) return;
    const timer = window.setInterval(() => {
      void refresh();
    }, 2000);
    return () => window.clearInterval(timer);
  }, [scans, refresh]);

  useEffect(() => {
    if (!pendingTriageScanId) return;
    const tracked = scans.find((s) => s.id === pendingTriageScanId);
    if (!tracked) return;
    if (tracked.triage_status === "completed") {
      setMessage(
        `AI triage completed for scan ${tracked.id.slice(0, 8)}: Hybrid (LLM Validated) mode is now active.`
      );
      setPendingTriageScanId(null);
    } else if (tracked.triage_status === "fallback_deterministic") {
      setMessage(
        `AI triage fell back to Deterministic (Zero-LLM) mode for scan ${tracked.id.slice(0, 8)}.`
      );
      setPendingTriageScanId(null);
    }
  }, [scans, pendingTriageScanId]);

  const handleCreateScope = async (e: React.FormEvent) => {
    e.preventDefault();
    if (IS_STATIC_DEMO) return;
    setError(null);
    setMessage(null);
    setBusy(true);
    try {
      const created = await createScope({
        asset_or_domain: domainInput.trim(),
        include_subdomains: includeSubdomains,
        proof_method: proofMethod,
        ttl_hours: ttlHours,
      });
      setMessage(
        `Scope '${created.asset_or_domain}' confirmed (${formatScopeStatus(
          created.verification_status
        )}).`
      );
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create scope");
    } finally {
      setBusy(false);
    }
  };

  const handleVerifyScope = async (scopeId: string) => {
    if (IS_STATIC_DEMO) return;
    setError(null);
    setMessage(null);
    try {
      const res = await verifyScope(scopeId);
      setMessage(`Scope verification job queued (${res.job_id}).`);
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to enqueue verification");
    }
  };

  const handleRevokeScope = async (scopeId: string) => {
    if (IS_STATIC_DEMO) return;
    setError(null);
    setMessage(null);
    try {
      await revokeScope(scopeId);
      setMessage("Scope authorization revoked.");
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to revoke scope");
    }
  };

  const handleLaunchScan = async (e: React.FormEvent) => {
    e.preventDefault();
    if (IS_STATIC_DEMO) return;
    setError(null);
    setMessage(null);
    setBusy(true);
    try {
      const targets = scanTarget
        .split(",")
        .map((t) => t.trim())
        .filter(Boolean);
      const created = await createScan(targets);
      setMessage(`Authorized scan queued: ${created.id}`);
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create scan");
    } finally {
      setBusy(false);
    }
  };

  const handleTriggerTriage = async (scanId: string) => {
    if (IS_STATIC_DEMO) return;
    setError(null);
    setMessage(null);
    try {
      const res = await triggerScanTriage(scanId);
      if (res.triage_status === "completed") {
        setPendingTriageScanId(null);
        setMessage(
          `Scan ${scanId.slice(0, 8)} already has validated triage explanations.`
        );
      } else {
        setPendingTriageScanId(scanId);
        setMessage(
          `Optional AI triage queued (${formatTriageStatus(res.triage_status)}) for scan ${scanId.slice(0, 8)}. Polling for completion...`
        );
      }
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to trigger triage");
    }
  };

  const renderScanStatusBadge = (statusVal: string) => {
    if (statusVal === "completed") {
      return "bg-emerald-500/15 text-emerald-400 border-emerald-500/25";
    }
    if (statusVal === "failed") {
      return "bg-red-500/15 text-red-400 border-red-500/25";
    }
    return "bg-amber-500/15 text-amber-300 border-amber-500/25";
  };

  const renderTriageBadge = (triageVal: string) => {
    if (triageVal === "completed") {
      return "bg-emerald-500/15 text-emerald-400 border-emerald-500/25";
    }
    if (triageVal === "queued" || triageVal === "running") {
      return "bg-amber-500/15 text-amber-300 border-amber-500/25";
    }
    return "bg-slate-500/15 text-slate-300 border-white/10";
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="font-display text-xl font-bold text-[#F8FAFC]">
            Scope Authorization &amp; Scan Control
          </h1>
          <p className="mt-1 text-sm leading-relaxed text-slate-300">
            Every external or demo scan requires a verified, unexpired scope authorization before
            enqueueing.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void refresh()}
          className="rounded-md border border-white/[0.12] bg-[#111827] px-3.5 py-1.5 text-xs font-medium text-[#E2E8F0] hover:bg-white/[0.06] transition"
        >
          Refresh Status
        </button>
      </div>

      {message && (
        <div className="rounded-md border border-emerald-500/25 bg-emerald-500/15 px-3.5 py-2 text-xs text-emerald-300">
          {message}
        </div>
      )}
      {error && (
        <div className="rounded-md border border-red-500/25 bg-red-500/15 px-3.5 py-2 text-xs text-red-400">
          {error}
        </div>
      )}

      {showControls && (
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
          <form
            onSubmit={handleCreateScope}
            className="rounded-xl border border-white/[0.08] bg-[#0B0F19] p-5 space-y-3.5"
          >
            <div className="flex items-center justify-between">
              <h2 className="font-display text-sm font-bold text-[#F8FAFC]">
                1. Confirm Authorized Scope
              </h2>
              <span className="text-xs text-slate-400">Fail-closed scope gate</span>
            </div>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-12">
              <div className="sm:col-span-5">
                <label
                  htmlFor="scope-domain-input"
                  className="block text-xs font-medium text-slate-300 mb-1"
                >
                  Asset or Domain
                </label>
                <input
                  id="scope-domain-input"
                  value={domainInput}
                  onChange={(e) => setDomainInput(e.target.value)}
                  required
                  disabled={IS_STATIC_DEMO}
                  className="w-full rounded-md border border-white/[0.12] bg-[#111827] px-3 py-1.5 text-sm font-mono text-[#F8FAFC] focus:border-blue-500 focus:outline-none disabled:opacity-50 disabled:text-slate-300"
                  placeholder="demo-target"
                />
              </div>
              <div className="sm:col-span-7">
                <label
                  htmlFor="scope-proof-method"
                  className="block text-xs font-medium text-slate-300 mb-1"
                >
                  Proof Method
                </label>
                <select
                  id="scope-proof-method"
                  value={proofMethod}
                  onChange={(e) =>
                    setProofMethod(e.target.value as ScopeItem["proof_method"])
                  }
                  disabled={IS_STATIC_DEMO}
                  className="w-full rounded-md border border-white/[0.12] bg-[#111827] px-3 py-1.5 pr-8 text-sm text-[#F8FAFC] focus:border-blue-500 focus:outline-none disabled:opacity-50 disabled:text-slate-300"
                >
                  <option value="demo_mode">Demo Mode (isolated demo-net)</option>
                  <option value="manual_attestation">Manual Attestation</option>
                  <option value="dns_txt">DNS TXT Challenge</option>
                  <option value="file_challenge">HTTP File Challenge</option>
                </select>
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-4 text-xs text-slate-300">
              <label className="inline-flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={includeSubdomains}
                  onChange={(e) => setIncludeSubdomains(e.target.checked)}
                  disabled={IS_STATIC_DEMO}
                  className="rounded border-white/20 bg-[#111827]"
                />
                Include subdomains
              </label>
              <label className="inline-flex items-center gap-2">
                TTL (hours):
                <input
                  type="number"
                  min={1}
                  max={2160}
                  value={ttlHours}
                  onChange={(e) => setTtlHours(Number(e.target.value))}
                  disabled={IS_STATIC_DEMO}
                  className="w-20 rounded-md border border-white/[0.12] bg-[#111827] px-2 py-1 text-xs font-mono tabular-nums text-[#F8FAFC] focus:border-blue-500 focus:outline-none disabled:opacity-50 disabled:text-slate-300"
                />
              </label>
            </div>
            <div className="flex items-center justify-between pt-1">
              <div className="text-xs text-slate-400">
                Demo hosts: <code className="font-mono text-[#E2E8F0]">demo-target</code>,{" "}
                <code className="font-mono text-[#E2E8F0]">demo-shadow-ai</code>
              </div>
              <button
                type="submit"
                disabled={busy || IS_STATIC_DEMO}
                title={IS_STATIC_DEMO ? STATIC_DEMO_TOOLTIP : undefined}
                className="rounded-md bg-blue-600 px-4 py-1.5 text-xs font-semibold text-white hover:bg-blue-500 disabled:opacity-45 disabled:cursor-not-allowed transition"
              >
                Confirm Scope
              </button>
            </div>
          </form>

          <form
            onSubmit={handleLaunchScan}
            className="rounded-xl border border-white/[0.08] bg-[#0B0F19] p-5 space-y-3.5 flex flex-col justify-between"
          >
            <div className="space-y-3">
              <div className="flex items-center justify-between">
                <h2 className="font-display text-sm font-bold text-[#F8FAFC]">
                  2. Launch Authorized Scan
                </h2>
                <span className="text-xs text-slate-400">Zero-DB isolated worker</span>
              </div>
              <p className="text-sm leading-relaxed text-slate-300">
                Executes sequential deterministic scanners (
                <code className="font-mono text-xs text-[#E2E8F0]">
                  dnsx, cdncheck, naabu, tlsx, httpx, nuclei
                </code>
                ) inside non-root{" "}
                <code className="font-mono text-xs text-[#E2E8F0]">scanner-worker</code>.
              </p>
              <div>
                <label
                  htmlFor="scan-target-input"
                  className="block text-xs font-medium text-slate-300 mb-1"
                >
                  Verified Target Hostname(s) (comma-separated)
                </label>
                <input
                  id="scan-target-input"
                  value={scanTarget}
                  onChange={(e) => setScanTarget(e.target.value)}
                  required
                  disabled={IS_STATIC_DEMO}
                  className="w-full rounded-md border border-white/[0.12] bg-[#111827] px-3 py-1.5 text-sm font-mono text-[#F8FAFC] focus:border-blue-500 focus:outline-none disabled:opacity-50 disabled:text-slate-300"
                  placeholder="demo-target, demo-shadow-ai"
                />
              </div>
            </div>
            <div className="flex justify-end pt-1">
              <button
                type="submit"
                disabled={busy || IS_STATIC_DEMO}
                title={IS_STATIC_DEMO ? STATIC_DEMO_TOOLTIP : undefined}
                className="rounded-md bg-blue-600 px-4 py-1.5 text-xs font-semibold text-white hover:bg-blue-500 disabled:opacity-45 disabled:cursor-not-allowed transition"
              >
                Enqueue Authorized Scan
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Authorized Scopes Table */}
      <div className="rounded-xl border border-white/[0.08] bg-[#0B0F19] overflow-hidden">
        <div className="border-b border-white/[0.08] px-5 py-3 flex items-center justify-between">
          <h2 className="font-display text-sm font-bold text-[#F8FAFC]">
            Authorized Scopes{" "}
            <span className="tabular-nums text-slate-400 font-semibold">({scopes.length})</span>
          </h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="bg-[#111827] border-b border-white/[0.08] text-xs font-semibold uppercase tracking-wider text-slate-300">
              <tr>
                <th className="px-4 py-3">Domain / Target</th>
                <th className="px-4 py-3">Proof Method</th>
                <th className="px-4 py-3">Status</th>
                <th className="px-4 py-3">Expires (UTC)</th>
                <th className="px-4 py-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/[0.06] text-[#E2E8F0]">
              {scopes.map((s) => (
                <tr key={s.id} className="hover:bg-[#111827]/70 transition">
                  <td className="px-4 py-3 font-mono text-xs font-medium text-[#F8FAFC]">
                    {s.asset_or_domain}
                  </td>
                  <td className="px-4 py-3 text-xs text-slate-300" title={s.proof_method}>
                    {formatProofMethod(s.proof_method)}
                  </td>
                  <td className="px-4 py-3">
                    {s.revoked_at ? (
                      <span className="inline-block rounded border border-red-500/25 bg-red-500/15 px-2 py-0.5 text-xs font-semibold text-red-400">
                        Revoked
                      </span>
                    ) : (
                      <span
                        title={s.verification_status}
                        className={`inline-block rounded border px-2 py-0.5 text-xs font-semibold ${
                          s.verification_status === "verified"
                            ? "border-emerald-500/25 bg-emerald-500/15 text-emerald-400"
                            : "border-amber-500/25 bg-amber-500/15 text-amber-300"
                        }`}
                      >
                        {formatScopeStatus(s.verification_status)}
                      </span>
                    )}
                  </td>
                  <td className="px-4 py-3 font-mono text-xs tabular-nums text-slate-300">
                    {formatUtcTimestamp(s.ttl_expires_at)}
                  </td>
                  <td className="px-4 py-3 text-right space-x-2">
                    {isAdmin &&
                      !IS_STATIC_DEMO &&
                      !s.revoked_at &&
                      s.verification_status === "pending" &&
                      (s.proof_method === "dns_txt" || s.proof_method === "file_challenge") && (
                        <button
                          type="button"
                          onClick={() => void handleVerifyScope(s.id)}
                          className="rounded bg-blue-600 px-2.5 py-1 text-xs font-medium text-white hover:bg-blue-500 transition"
                        >
                          Verify
                        </button>
                      )}
                    {showControls && !s.revoked_at && (
                      <button
                        type="button"
                        disabled={IS_STATIC_DEMO}
                        title={IS_STATIC_DEMO ? STATIC_DEMO_TOOLTIP : "Revoke scope authorization"}
                        onClick={() => void handleRevokeScope(s.id)}
                        className="rounded border border-red-500/25 bg-red-500/15 px-2.5 py-1 text-xs font-medium text-red-400 hover:bg-red-500/25 disabled:opacity-45 disabled:cursor-not-allowed transition"
                      >
                        Revoke
                      </button>
                    )}
                  </td>
                </tr>
              ))}
              {scopes.length === 0 && (
                <tr>
                  <td colSpan={5} className="px-4 py-6 text-center text-sm text-slate-400">
                    No scope authorizations yet. Confirm a scope above to run scans.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Scan Execution History Table */}
      <div className="rounded-xl border border-white/[0.08] bg-[#0B0F19] overflow-hidden">
        <div className="border-b border-white/[0.08] px-5 py-3 flex items-center justify-between">
          <h2 className="font-display text-sm font-bold text-[#F8FAFC]">
            Scan Execution History{" "}
            <span className="tabular-nums text-slate-400 font-semibold">({scans.length})</span>
          </h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="bg-[#111827] border-b border-white/[0.08] text-xs font-semibold uppercase tracking-wider text-slate-300">
              <tr>
                <th className="px-4 py-3">Scan ID</th>
                <th className="px-4 py-3">Vantage</th>
                <th className="px-4 py-3">Scan Status</th>
                <th className="px-4 py-3">AI Triage</th>
                <th className="px-4 py-3">Created (UTC)</th>
                <th className="px-4 py-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/[0.06] text-[#E2E8F0]">
              {scans.map((scan) => {
                const isSelected = scan.id === selectedScanId;
                const canTriggerTriage =
                  showControls &&
                  (scan.status === "completed" || scan.status === "partial") &&
                  (scan.triage_status === "not_requested" ||
                    scan.triage_status === "fallback_deterministic");
                return (
                  <tr
                    key={scan.id}
                    className={
                      isSelected ? "bg-blue-500/[0.08]" : "hover:bg-[#111827]/70 transition"
                    }
                  >
                    <td className="px-4 py-3 font-mono text-xs text-[#F8FAFC]" title={scan.id}>
                      {scan.id.slice(0, 12)}...
                    </td>
                    <td className="px-4 py-3 text-xs text-slate-300" title={scan.vantage_point}>
                      {formatVantagePoint(scan.vantage_point)}
                    </td>
                    <td className="px-4 py-3">
                      <span
                        title={scan.status}
                        className={`inline-block rounded border px-2 py-0.5 text-xs font-semibold ${renderScanStatusBadge(
                          scan.status
                        )}`}
                      >
                        {formatScanStatus(scan.status)}
                      </span>
                    </td>
                    <td className="px-4 py-3">
                      <span
                        title={scan.triage_status}
                        className={`inline-block rounded border px-2 py-0.5 text-xs font-semibold ${renderTriageBadge(
                          scan.triage_status
                        )}`}
                      >
                        {formatTriageStatus(scan.triage_status)}
                      </span>
                    </td>
                    <td className="px-4 py-3 font-mono text-xs tabular-nums text-slate-300">
                      {formatUtcTimestamp(scan.created_at)}
                    </td>
                    <td className="px-4 py-3 whitespace-nowrap">
                      <div className="flex items-center justify-end gap-1.5">
                        {canTriggerTriage && (
                          <button
                            type="button"
                            disabled={IS_STATIC_DEMO}
                            title={
                              IS_STATIC_DEMO
                                ? STATIC_DEMO_TOOLTIP
                                : "Enqueue optional AI triage for this scan"
                            }
                            onClick={() => void handleTriggerTriage(scan.id)}
                            className="rounded border border-blue-500/25 bg-blue-500/15 px-2.5 py-1 text-xs font-medium text-blue-300 hover:bg-blue-500/25 disabled:opacity-45 disabled:cursor-not-allowed transition"
                          >
                            Run AI Triage
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={() => onSelectScanForInspect(scan.id, "findings")}
                          className="rounded border border-white/[0.12] bg-[#111827] px-2.5 py-1 text-xs font-medium text-[#E2E8F0] hover:bg-white/[0.06] transition"
                        >
                          Findings
                        </button>
                        <button
                          type="button"
                          onClick={() => onSelectScanForInspect(scan.id, "reports")}
                          className="rounded bg-blue-600 px-2.5 py-1 text-xs font-medium text-white hover:bg-blue-500 transition"
                        >
                          Report
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}
              {scans.length === 0 && (
                <tr>
                  <td colSpan={6} className="px-4 py-6 text-center text-sm text-slate-400">
                    No scans executed yet.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
