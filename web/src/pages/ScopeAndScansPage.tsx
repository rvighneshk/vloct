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
      setMessage(
        res.triage_status === "completed"
          ? `Scan ${scanId.slice(0, 8)}… already has validated triage explanations.`
          : `Optional AI triage queued (${formatTriageStatus(res.triage_status)}) for scan ${scanId.slice(0, 8)}…`
      );
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to trigger triage");
    }
  };

  const renderScanStatusBadge = (statusVal: string) => {
    if (statusVal === "completed") {
      return "bg-[#ECFDF5] text-[#065F46] border-[#A7F3D0]";
    }
    if (statusVal === "failed") {
      return "bg-[#FEF2F2] text-[#991B1B] border-[#FECACA]";
    }
    return "bg-[#FFFBEB] text-[#92400E] border-[#FDE68A]";
  };

  const renderTriageBadge = (triageVal: string) => {
    if (triageVal === "completed") {
      return "bg-[#ECFDF5] text-[#065F46] border-[#A7F3D0]";
    }
    if (triageVal === "queued" || triageVal === "running") {
      return "bg-[#FFFBEB] text-[#92400E] border-[#FDE68A]";
    }
    return "bg-[#F1F5F9] text-[#334155] border-[#CBD5E1]";
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="font-display text-xl font-bold text-[#0F172A]">
            Scope Authorization &amp; Scan Control
          </h1>
          <p className="mt-0.5 text-[13px] text-[#475569]">
            Every external or demo scan requires a verified, unexpired scope authorization before
            enqueueing.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void refresh()}
          className="rounded-md border border-[#CBD5E1] bg-white px-3 py-1.5 text-xs font-medium text-[#0F172A] hover:bg-[#F1F5F9] transition"
        >
          Refresh Status
        </button>
      </div>

      {message && (
        <div className="rounded-md border border-[#A7F3D0] bg-[#ECFDF5] px-3.5 py-2 text-xs text-[#065F46]">
          {message}
        </div>
      )}
      {error && (
        <div className="rounded-md border border-[#FECACA] bg-[#FEF2F2] px-3.5 py-2 text-xs text-[#991B1B]">
          {error}
        </div>
      )}

      {showControls && (
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
          <form
            onSubmit={handleCreateScope}
            className="rounded-lg border border-[#E2E8F0] bg-white p-5 space-y-3.5"
          >
            <div className="flex items-center justify-between">
              <h2 className="font-display text-sm font-bold text-[#0F172A]">
                1. Confirm Authorized Scope
              </h2>
              <span className="text-[11px] text-[#64748B]">Fail-closed scope gate</span>
            </div>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-12">
              <div className="sm:col-span-5">
                <label
                  htmlFor="scope-domain-input"
                  className="block text-xs font-medium text-[#475569] mb-1"
                >
                  Asset or Domain
                </label>
                <input
                  id="scope-domain-input"
                  value={domainInput}
                  onChange={(e) => setDomainInput(e.target.value)}
                  required
                  disabled={IS_STATIC_DEMO}
                  className="w-full rounded-md border border-[#CBD5E1] bg-white px-3 py-1.5 text-[13px] font-mono text-[#0F172A] focus:border-[#1E3A8A] focus:outline-none disabled:bg-[#F8FAFC] disabled:text-[#64748B]"
                  placeholder="demo-target"
                />
              </div>
              <div className="sm:col-span-7">
                <label
                  htmlFor="scope-proof-method"
                  className="block text-xs font-medium text-[#475569] mb-1"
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
                  className="w-full rounded-md border border-[#CBD5E1] bg-white px-3 py-1.5 pr-8 text-[13px] text-[#0F172A] focus:border-[#1E3A8A] focus:outline-none disabled:bg-[#F8FAFC] disabled:text-[#64748B]"
                >
                  <option value="demo_mode">Demo Mode (isolated demo-net)</option>
                  <option value="manual_attestation">Manual Attestation</option>
                  <option value="dns_txt">DNS TXT Challenge</option>
                  <option value="file_challenge">HTTP File Challenge</option>
                </select>
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-4 text-xs text-[#475569]">
              <label className="inline-flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={includeSubdomains}
                  onChange={(e) => setIncludeSubdomains(e.target.checked)}
                  disabled={IS_STATIC_DEMO}
                  className="rounded border-[#CBD5E1]"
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
                  className="w-20 rounded-md border border-[#CBD5E1] bg-white px-2 py-1 text-xs font-mono tabular-nums text-[#0F172A] focus:border-[#1E3A8A] focus:outline-none disabled:bg-[#F8FAFC] disabled:text-[#64748B]"
                />
              </label>
            </div>
            <div className="flex items-center justify-between pt-1">
              <div className="text-[11px] text-[#64748B]">
                Demo hosts: <code className="font-mono text-[#0F172A]">demo-target</code>,{" "}
                <code className="font-mono text-[#0F172A]">demo-shadow-ai</code>
              </div>
              <button
                type="submit"
                disabled={busy || IS_STATIC_DEMO}
                title={IS_STATIC_DEMO ? STATIC_DEMO_TOOLTIP : undefined}
                className="rounded-md bg-[#1E3A8A] px-4 py-1.5 text-xs font-semibold text-white hover:bg-[#1E40AF] disabled:opacity-50 disabled:cursor-not-allowed transition"
              >
                Confirm Scope
              </button>
            </div>
          </form>

          <form
            onSubmit={handleLaunchScan}
            className="rounded-lg border border-[#E2E8F0] bg-white p-5 space-y-3.5 flex flex-col justify-between"
          >
            <div className="space-y-3">
              <div className="flex items-center justify-between">
                <h2 className="font-display text-sm font-bold text-[#0F172A]">
                  2. Launch Authorized Scan
                </h2>
                <span className="text-[11px] text-[#64748B]">Zero-DB isolated worker</span>
              </div>
              <p className="text-xs text-[#475569]">
                Executes sequential deterministic scanners (
                <code className="font-mono text-[11px] text-[#0F172A]">
                  dnsx → cdncheck → naabu → tlsx → httpx → nuclei
                </code>
                ) inside non-root <code className="font-mono text-[11px]">scanner-worker</code>.
              </p>
              <div>
                <label
                  htmlFor="scan-target-input"
                  className="block text-xs font-medium text-[#475569] mb-1"
                >
                  Verified Target Hostname(s) (comma-separated)
                </label>
                <input
                  id="scan-target-input"
                  value={scanTarget}
                  onChange={(e) => setScanTarget(e.target.value)}
                  required
                  disabled={IS_STATIC_DEMO}
                  className="w-full rounded-md border border-[#CBD5E1] bg-white px-3 py-1.5 text-[13px] font-mono text-[#0F172A] focus:border-[#1E3A8A] focus:outline-none disabled:bg-[#F8FAFC] disabled:text-[#64748B]"
                  placeholder="demo-target, demo-shadow-ai"
                />
              </div>
            </div>
            <div className="flex justify-end pt-1">
              <button
                type="submit"
                disabled={busy || IS_STATIC_DEMO}
                title={IS_STATIC_DEMO ? STATIC_DEMO_TOOLTIP : undefined}
                className="rounded-md bg-[#1E3A8A] px-4 py-1.5 text-xs font-semibold text-white hover:bg-[#1E40AF] disabled:opacity-50 disabled:cursor-not-allowed transition"
              >
                Enqueue Authorized Scan
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Authorized Scopes Table */}
      <div className="rounded-lg border border-[#E2E8F0] bg-white overflow-hidden">
        <div className="border-b border-[#E2E8F0] px-5 py-3 flex items-center justify-between">
          <h2 className="font-display text-sm font-bold text-[#0F172A]">
            Authorized Scopes{" "}
            <span className="tabular-nums text-[#64748B] font-semibold">({scopes.length})</span>
          </h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-[13px]">
            <thead className="bg-[#F8FAFC] border-b border-[#E2E8F0] text-[11px] font-semibold uppercase tracking-wider text-[#64748B]">
              <tr>
                <th className="px-4 py-2.5">Domain / Target</th>
                <th className="px-4 py-2.5">Proof Method</th>
                <th className="px-4 py-2.5">Status</th>
                <th className="px-4 py-2.5">Expires (UTC)</th>
                <th className="px-4 py-2.5 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#E2E8F0] text-[#0F172A]">
              {scopes.map((s) => (
                <tr key={s.id} className="hover:bg-[#F8FAFC]">
                  <td className="px-4 py-2.5 font-mono text-xs font-medium">{s.asset_or_domain}</td>
                  <td className="px-4 py-2.5 text-xs text-[#475569]" title={s.proof_method}>
                    {formatProofMethod(s.proof_method)}
                  </td>
                  <td className="px-4 py-2.5">
                    {s.revoked_at ? (
                      <span className="inline-block rounded border border-[#FECACA] bg-[#FEF2F2] px-2 py-0.5 text-[11px] font-semibold text-[#991B1B]">
                        Revoked
                      </span>
                    ) : (
                      <span
                        title={s.verification_status}
                        className={`inline-block rounded border px-2 py-0.5 text-[11px] font-semibold ${
                          s.verification_status === "verified"
                            ? "border-[#A7F3D0] bg-[#ECFDF5] text-[#065F46]"
                            : "border-[#FDE68A] bg-[#FFFBEB] text-[#92400E]"
                        }`}
                      >
                        {formatScopeStatus(s.verification_status)}
                      </span>
                    )}
                  </td>
                  <td className="px-4 py-2.5 font-mono text-xs tabular-nums text-[#475569]">
                    {formatUtcTimestamp(s.ttl_expires_at)}
                  </td>
                  <td className="px-4 py-2.5 text-right space-x-2">
                    {isAdmin &&
                      !IS_STATIC_DEMO &&
                      !s.revoked_at &&
                      s.verification_status === "pending" &&
                      (s.proof_method === "dns_txt" || s.proof_method === "file_challenge") && (
                        <button
                          type="button"
                          onClick={() => void handleVerifyScope(s.id)}
                          className="rounded border border-[#1E3A8A] bg-[#1E3A8A] px-2.5 py-1 text-xs font-medium text-white hover:bg-[#1E40AF]"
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
                        className="rounded border border-[#FECACA] bg-[#FEF2F2] px-2.5 py-1 text-xs font-medium text-[#991B1B] hover:bg-red-100 disabled:opacity-45 disabled:cursor-not-allowed"
                      >
                        Revoke
                      </button>
                    )}
                  </td>
                </tr>
              ))}
              {scopes.length === 0 && (
                <tr>
                  <td colSpan={5} className="px-4 py-6 text-center text-xs text-[#64748B]">
                    No scope authorizations yet. Confirm a scope above to run scans.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Scan Execution History Table */}
      <div className="rounded-lg border border-[#E2E8F0] bg-white overflow-hidden">
        <div className="border-b border-[#E2E8F0] px-5 py-3 flex items-center justify-between">
          <h2 className="font-display text-sm font-bold text-[#0F172A]">
            Scan Execution History{" "}
            <span className="tabular-nums text-[#64748B] font-semibold">({scans.length})</span>
          </h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-[13px]">
            <thead className="bg-[#F8FAFC] border-b border-[#E2E8F0] text-[11px] font-semibold uppercase tracking-wider text-[#64748B]">
              <tr>
                <th className="px-4 py-2.5">Scan ID</th>
                <th className="px-4 py-2.5">Vantage</th>
                <th className="px-4 py-2.5">Scan Status</th>
                <th className="px-4 py-2.5">AI Triage</th>
                <th className="px-4 py-2.5">Created (UTC)</th>
                <th className="px-4 py-2.5 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#E2E8F0] text-[#0F172A]">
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
                    className={isSelected ? "bg-[#EFF6FF]/60" : "hover:bg-[#F8FAFC]"}
                  >
                    <td className="px-4 py-2.5 font-mono text-xs text-[#0F172A]" title={scan.id}>
                      {scan.id.slice(0, 12)}&hellip;
                    </td>
                    <td className="px-4 py-2.5 text-xs text-[#475569]" title={scan.vantage_point}>
                      {formatVantagePoint(scan.vantage_point)}
                    </td>
                    <td className="px-4 py-2.5">
                      <span
                        title={scan.status}
                        className={`inline-block rounded border px-2 py-0.5 text-[11px] font-semibold ${renderScanStatusBadge(
                          scan.status
                        )}`}
                      >
                        {formatScanStatus(scan.status)}
                      </span>
                    </td>
                    <td className="px-4 py-2.5">
                      <span
                        title={scan.triage_status}
                        className={`inline-block rounded border px-2 py-0.5 text-[11px] font-semibold ${renderTriageBadge(
                          scan.triage_status
                        )}`}
                      >
                        {formatTriageStatus(scan.triage_status)}
                      </span>
                    </td>
                    <td className="px-4 py-2.5 font-mono text-xs tabular-nums text-[#475569]">
                      {formatUtcTimestamp(scan.created_at)}
                    </td>
                    <td className="px-4 py-2.5 whitespace-nowrap">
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
                            className="rounded border border-[#CBD5E1] bg-[#F1F5F9] px-2.5 py-1 text-xs font-medium text-[#1E3A8A] hover:bg-[#EFF6FF] disabled:opacity-45 disabled:cursor-not-allowed"
                          >
                            Run AI Triage
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={() => onSelectScanForInspect(scan.id, "findings")}
                          className="rounded border border-[#CBD5E1] bg-white px-2.5 py-1 text-xs font-medium text-[#0F172A] hover:bg-[#F1F5F9]"
                        >
                          Findings
                        </button>
                        <button
                          type="button"
                          onClick={() => onSelectScanForInspect(scan.id, "reports")}
                          className="rounded border border-[#1E3A8A] bg-[#1E3A8A] px-2.5 py-1 text-xs font-medium text-white hover:bg-[#1E40AF]"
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
                  <td colSpan={6} className="px-4 py-6 text-center text-xs text-[#64748B]">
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
