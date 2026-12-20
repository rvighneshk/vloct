import React, { useCallback, useEffect, useState } from "react";
import {
  AuthUser,
  ScanItem,
  ScopeItem,
  createScan,
  createScope,
  listScans,
  listScopes,
  revokeScope,
  triggerScanTriage,
  verifyScope,
} from "../api/client";

interface ScopeAndScansPageProps {
  user: AuthUser;
  onSelectScanForInspect: (scanId: string, tab: "findings" | "reports") => void;
}

export const ScopeAndScansPage: React.FC<ScopeAndScansPageProps> = ({
  user,
  onSelectScanForInspect,
}) => {
  const [scopes, setScopes] = useState<ScopeItem[]>([]);
  const [scans, setScans] = useState<ScanItem[]>([]);
  const [domainInput, setDomainInput] = useState("demo-target");
  const [proofMethod, setProofMethod] = useState<ScopeItem["proof_method"]>("demo_mode");
  const [includeSubdomains, setIncludeSubdomains] = useState(false);
  const [ttlHours, setTtlHours] = useState(24);
  const [scanTarget, setScanTarget] = useState("demo-target");
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const isAdmin = user.role === "admin";

  const refresh = useCallback(async () => {
    try {
      const [scopeData, scanData] = await Promise.all([listScopes(), listScans()]);
      setScopes(scopeData);
      setScans(scanData);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load scopes and scans");
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const handleCreateScope = async (e: React.FormEvent) => {
    e.preventDefault();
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
        `Scope '${created.asset_or_domain}' created (${created.verification_status}).`
      );
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create scope");
    } finally {
      setBusy(false);
    }
  };

  const handleVerifyScope = async (scopeId: string) => {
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
    setError(null);
    setMessage(null);
    try {
      await revokeScope(scopeId);
      setMessage("Scope revoked.");
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to revoke scope");
    }
  };

  const handleLaunchScan = async (e: React.FormEvent) => {
    e.preventDefault();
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
    setError(null);
    setMessage(null);
    try {
      const res = await triggerScanTriage(scanId);
      setMessage(`Optional AI triage queued (${res.triage_status}) for scan ${scanId.slice(0, 8)}...`);
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to trigger triage");
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-bold text-white">Scope Authorization &amp; Scan Control</h2>
          <p className="text-sm text-slate-400">
            Every scan requires a verified, unexpired scope record before enqueueing.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void refresh()}
          className="rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700"
        >
          Refresh Status
        </button>
      </div>

      {message && (
        <div className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-4 py-2.5 text-xs text-emerald-200">
          {message}
        </div>
      )}
      {error && (
        <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-2.5 text-xs text-rose-200">
          {error}
        </div>
      )}

      {isAdmin && (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
          <form
            onSubmit={handleCreateScope}
            className="rounded-xl border border-slate-800 bg-slate-900 p-5 space-y-3"
          >
            <h3 className="text-sm font-semibold text-white">1. Confirm Authorized Scope</h3>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <label className="block text-xs text-slate-400 mb-1">Asset or Domain</label>
                <input
                  value={domainInput}
                  onChange={(e) => setDomainInput(e.target.value)}
                  required
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-white"
                  placeholder="demo-target"
                />
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">Proof Method</label>
                <select
                  value={proofMethod}
                  onChange={(e) =>
                    setProofMethod(e.target.value as ScopeItem["proof_method"])
                  }
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-white"
                >
                  <option value="demo_mode">demo_mode (isolated demo-target)</option>
                  <option value="manual_attestation">manual_attestation</option>
                  <option value="dns_txt">dns_txt</option>
                  <option value="file_challenge">file_challenge</option>
                </select>
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-4 text-xs text-slate-300">
              <label className="inline-flex items-center gap-2">
                <input
                  type="checkbox"
                  checked={includeSubdomains}
                  onChange={(e) => setIncludeSubdomains(e.target.checked)}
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
                  className="w-20 rounded border border-slate-700 bg-slate-950 px-2 py-1 text-xs text-white"
                />
              </label>
            </div>
            <button
              type="submit"
              disabled={busy}
              className="rounded-lg bg-indigo-600 px-4 py-2 text-xs font-semibold text-white hover:bg-indigo-500 disabled:opacity-50"
            >
              Confirm &amp; Register Scope
            </button>
          </form>

          <form
            onSubmit={handleLaunchScan}
            className="rounded-xl border border-slate-800 bg-slate-900 p-5 space-y-3"
          >
            <h3 className="text-sm font-semibold text-white">2. Launch Authorized Scan</h3>
            <p className="text-xs text-slate-400">
              Executes sequential lean scanners in isolated `scanner-worker` (zero DB credentials).
            </p>
            <div>
              <label className="block text-xs text-slate-400 mb-1">
                Verified Target Hostname(s) (comma-separated)
              </label>
              <input
                value={scanTarget}
                onChange={(e) => setScanTarget(e.target.value)}
                required
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-white"
                placeholder="demo-target"
              />
            </div>
            <button
              type="submit"
              disabled={busy}
              className="rounded-lg bg-emerald-600 px-4 py-2 text-xs font-semibold text-white hover:bg-emerald-500 disabled:opacity-50"
            >
              Enqueue Authorized Scan
            </button>
          </form>
        </div>
      )}

      <div className="rounded-xl border border-slate-800 bg-slate-900 overflow-hidden">
        <div className="border-b border-slate-800 px-5 py-3">
          <h3 className="text-sm font-semibold text-white">Authorized Scopes ({scopes.length})</h3>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-950 text-slate-400 uppercase">
              <tr>
                <th className="px-4 py-2.5">Domain / Target</th>
                <th className="px-4 py-2.5">Method</th>
                <th className="px-4 py-2.5">Status</th>
                <th className="px-4 py-2.5">Expires (UTC)</th>
                <th className="px-4 py-2.5">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800 text-slate-200">
              {scopes.map((s) => (
                <tr key={s.id}>
                  <td className="px-4 py-2.5 font-mono">{s.asset_or_domain}</td>
                  <td className="px-4 py-2.5">{s.proof_method}</td>
                  <td className="px-4 py-2.5">
                    {s.revoked_at ? (
                      <span className="rounded-full bg-rose-500/20 px-2 py-0.5 text-rose-300">
                        revoked
                      </span>
                    ) : (
                      <span
                        className={`rounded-full px-2 py-0.5 ${
                          s.verification_status === "verified"
                            ? "bg-emerald-500/20 text-emerald-300"
                            : "bg-amber-500/20 text-amber-300"
                        }`}
                      >
                        {s.verification_status}
                      </span>
                    )}
                  </td>
                  <td className="px-4 py-2.5 text-slate-400">
                    {new Date(s.ttl_expires_at).toLocaleString()}
                  </td>
                  <td className="px-4 py-2.5 space-x-2">
                    {isAdmin &&
                      !s.revoked_at &&
                      s.verification_status === "pending" &&
                      (s.proof_method === "dns_txt" || s.proof_method === "file_challenge") && (
                        <button
                          type="button"
                          onClick={() => void handleVerifyScope(s.id)}
                          className="rounded bg-indigo-600/80 px-2 py-1 text-white hover:bg-indigo-500"
                        >
                          Verify
                        </button>
                      )}
                    {isAdmin && !s.revoked_at && (
                      <button
                        type="button"
                        onClick={() => void handleRevokeScope(s.id)}
                        className="rounded bg-rose-600/80 px-2 py-1 text-white hover:bg-rose-500"
                      >
                        Revoke
                      </button>
                    )}
                  </td>
                </tr>
              ))}
              {scopes.length === 0 && (
                <tr>
                  <td colSpan={5} className="px-4 py-6 text-center text-slate-500">
                    No scope authorizations yet. Confirm a scope above to run scans.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      <div className="rounded-xl border border-slate-800 bg-slate-900 overflow-hidden">
        <div className="border-b border-slate-800 px-5 py-3">
          <h3 className="text-sm font-semibold text-white">Scan Execution History ({scans.length})</h3>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-950 text-slate-400 uppercase">
              <tr>
                <th className="px-4 py-2.5">Scan ID</th>
                <th className="px-4 py-2.5">Vantage</th>
                <th className="px-4 py-2.5">Scan Status</th>
                <th className="px-4 py-2.5">AI Triage</th>
                <th className="px-4 py-2.5">Created</th>
                <th className="px-4 py-2.5">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800 text-slate-200">
              {scans.map((scan) => (
                <tr key={scan.id}>
                  <td className="px-4 py-2.5 font-mono">{scan.id.slice(0, 12)}&hellip;</td>
                  <td className="px-4 py-2.5">{scan.vantage_point}</td>
                  <td className="px-4 py-2.5">
                    <span
                      className={`rounded-full px-2 py-0.5 ${
                        scan.status === "completed"
                          ? "bg-emerald-500/20 text-emerald-300"
                          : scan.status === "failed"
                            ? "bg-rose-500/20 text-rose-300"
                            : "bg-amber-500/20 text-amber-300"
                      }`}
                    >
                      {scan.status}
                    </span>
                  </td>
                  <td className="px-4 py-2.5">
                    <span className="rounded-full bg-slate-800 px-2 py-0.5 text-slate-300">
                      {scan.triage_status}
                    </span>
                  </td>
                  <td className="px-4 py-2.5 text-slate-400">
                    {new Date(scan.created_at).toLocaleString()}
                  </td>
                  <td className="px-4 py-2.5 space-x-2">
                    <button
                      type="button"
                      onClick={() => onSelectScanForInspect(scan.id, "findings")}
                      className="rounded bg-slate-800 px-2 py-1 text-slate-200 hover:bg-slate-700"
                    >
                      Findings
                    </button>
                    <button
                      type="button"
                      onClick={() => onSelectScanForInspect(scan.id, "reports")}
                      className="rounded bg-indigo-600/80 px-2 py-1 text-white hover:bg-indigo-500"
                    >
                      Report
                    </button>
                    {isAdmin &&
                      (scan.status === "completed" || scan.status === "partial") &&
                      scan.triage_status !== "queued" &&
                      scan.triage_status !== "running" && (
                        <button
                          type="button"
                          onClick={() => void handleTriggerTriage(scan.id)}
                          className="rounded bg-violet-600/80 px-2 py-1 text-white hover:bg-violet-500"
                        >
                          Run AI Triage
                        </button>
                      )}
                  </td>
                </tr>
              ))}
              {scans.length === 0 && (
                <tr>
                  <td colSpan={6} className="px-4 py-6 text-center text-slate-500">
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
