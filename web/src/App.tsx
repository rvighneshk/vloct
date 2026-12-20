import React, { Suspense, lazy, useCallback, useEffect, useMemo, useState } from "react";
import {
  AuthUser,
  IS_STATIC_DEMO,
  ScanItem,
  formatUtcTimestamp,
  getMe,
  getStoredToken,
  listScans,
  setStoredToken,
} from "./api/client";
import { AiGovernanceRegisterPage } from "./pages/AiGovernanceRegisterPage";
import { FindingsAndCoveragePage } from "./pages/FindingsAndCoveragePage";
import { LoginPage } from "./pages/LoginPage";
import { ReportsExportPage } from "./pages/ReportsExportPage";
import { ScopeAndScansPage } from "./pages/ScopeAndScansPage";
import {
  STATIC_DEMO_TOOLTIP,
  formatGenerationMode,
  formatScanStatus,
  formatVantagePoint,
} from "./utils/formatters";

const LandingPage = lazy(() => import("./pages/LandingPage"));

type ActiveTab = "scopes" | "findings" | "ai-register" | "reports";

function isStaticDemoDashboardHash(hash: string): boolean {
  const normalized = (hash || "").trim().toLowerCase();
  return (
    normalized === "#/demo" ||
    normalized.startsWith("#/demo/") ||
    normalized.startsWith("#/demo?")
  );
}

export const App: React.FC = () => {
  const [showDemoDashboard, setShowDemoDashboard] = useState<boolean>(() =>
    IS_STATIC_DEMO ? isStaticDemoDashboardHash(window.location.hash) : true
  );
  const [user, setUser] = useState<AuthUser | null>(null);
  const [checkingAuth, setCheckingAuth] = useState(true);
  const [activeTab, setActiveTab] = useState<ActiveTab>("scopes");
  const [scans, setScans] = useState<ScanItem[]>([]);
  const [selectedScanId, setSelectedScanId] = useState<string | null>(null);

  useEffect(() => {
    if (!IS_STATIC_DEMO) return;
    const onHashChange = () => {
      const nextIsDemo = isStaticDemoDashboardHash(window.location.hash);
      setShowDemoDashboard(nextIsDemo);
      window.scrollTo({ top: 0 });
    };
    window.addEventListener("hashchange", onHashChange);
    return () => window.removeEventListener("hashchange", onHashChange);
  }, []);

  const refreshGlobalScans = useCallback(async () => {
    try {
      const scanList = await listScans();
      setScans(scanList);
      setSelectedScanId((prev) => {
        if (prev && scanList.some((s) => s.id === prev)) {
          return prev;
        }
        return scanList.length > 0 ? scanList[0].id : null;
      });
    } catch {
      // page-level loaders handle explicit error display
    }
  }, []);

  useEffect(() => {
    if (IS_STATIC_DEMO) {
      getMe()
        .then((me) => setUser(me))
        .finally(() => setCheckingAuth(false));
      return;
    }

    const token = getStoredToken();
    if (!token) {
      setCheckingAuth(false);
      return;
    }
    getMe()
      .then((me) => setUser(me))
      .catch(() => {
        setStoredToken(null);
        setUser(null);
      })
      .finally(() => setCheckingAuth(false));
  }, []);

  useEffect(() => {
    if (user) {
      void refreshGlobalScans();
    } else {
      setScans([]);
      setSelectedScanId(null);
    }
  }, [user, refreshGlobalScans]);

  const activeScan = useMemo(
    () => scans.find((s) => s.id === selectedScanId) || null,
    [scans, selectedScanId]
  );

  if (IS_STATIC_DEMO && !showDemoDashboard) {
    return (
      <Suspense
        fallback={
          <div className="min-h-screen flex items-center justify-center bg-[#F8FAFC] text-[#475569] text-sm">
            Loading VLOCT...
          </div>
        }
      >
        <LandingPage />
      </Suspense>
    );
  }

  if (checkingAuth) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-[#F8FAFC] text-[#475569] text-sm">
        Loading VLOCT...
      </div>
    );
  }

  if (!user) {
    return <LoginPage onAuthenticated={(u) => setUser(u)} />;
  }

  const handleLogout = () => {
    if (IS_STATIC_DEMO) return;
    setStoredToken(null);
    setUser(null);
  };

  const navItems: Array<{ id: ActiveTab; label: string; subtitle: string }> = [
    { id: "scopes", label: "Scope & Scans", subtitle: "Authorization & execution" },
    { id: "findings", label: "Findings & Coverage", subtitle: "Evidence & ToolRun ledger" },
    { id: "ai-register", label: "AI Governance Register", subtitle: "Shadow & declared AI" },
    { id: "reports", label: "Reports & Export", subtitle: "Audit pack & triage log" },
  ];

  const isHybridMode = activeScan?.triage_status === "completed";
  const activeModeKey = isHybridMode ? "hybrid_llm_validated" : "deterministic";
  const tenantDisplayName = user.tenant_name || "Tenant Alpha Sdn Bhd";

  return (
    <div className="min-h-screen bg-[#F8FAFC] text-[#0F172A] flex">
      {/* Fixed 220px Institutional GRC Left Sidebar */}
      <aside className="fixed inset-y-0 left-0 z-30 w-[220px] bg-white border-r border-[#E2E8F0] flex flex-col">
        {/* Brand Header */}
        <div className="px-4 py-4 border-b border-[#E2E8F0]">
          <div className="flex items-center gap-2">
            <span className="font-display inline-flex items-center gap-1 rounded bg-[#1E3A8A] px-2 py-0.5 text-xs font-bold tracking-tight text-white">
              <svg
                className="h-3 w-3 text-blue-200"
                viewBox="0 0 16 16"
                fill="none"
                aria-hidden="true"
              >
                <path
                  d="M2.25 3.25L8 13L13.75 3.25"
                  stroke="currentColor"
                  strokeWidth="2"
                  strokeLinecap="square"
                />
                <path
                  d="M5.25 3.25L8 7.9L10.75 3.25"
                  stroke="currentColor"
                  strokeWidth="1.5"
                  strokeLinecap="square"
                  opacity="0.6"
                />
              </svg>
              VLOCT
            </span>
            <span className="text-[11px] font-medium text-[#64748B]">v1.0 MY</span>
          </div>
          <div className="mt-1.5 font-display text-xs font-semibold leading-snug text-[#0F172A]">
            Sovereign Cyber &amp; AI Governance
          </div>
        </div>

        {/* Pinned Client / Tenant Context Badge */}
        <div className="px-4 py-3 border-b border-[#E2E8F0] bg-[#F8FAFC]">
          <div className="text-[10px] font-semibold uppercase tracking-wider text-[#64748B]">
            Client / Tenant Context
          </div>
          <div className="mt-1 flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full bg-[#065F46] shrink-0" />
            <span
              className="text-xs font-semibold text-[#0F172A] truncate"
              title={tenantDisplayName}
            >
              {tenantDisplayName}
            </span>
          </div>
          {user.tenant_slug && (
            <div className="mt-0.5 font-mono text-[10px] text-[#64748B] truncate">
              {user.tenant_slug}
            </div>
          )}
        </div>

        {/* Navigation Links */}
        <nav className="flex-1 px-2.5 py-3 space-y-1 overflow-y-auto">
          {navItems.map((item) => {
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setActiveTab(item.id)}
                className={`w-full text-left rounded-md px-3 py-2 transition border ${
                  active
                    ? "bg-[#1E3A8A] text-white border-[#1E3A8A]"
                    : "bg-transparent text-[#475569] border-transparent hover:bg-[#F1F5F9] hover:text-[#0F172A]"
                }`}
              >
                <div className="text-[13px] font-semibold leading-tight">{item.label}</div>
                <div
                  className={`text-[11px] mt-0.5 leading-tight ${
                    active ? "text-blue-100" : "text-[#64748B]"
                  }`}
                >
                  {item.subtitle}
                </div>
              </button>
            );
          })}
        </nav>

        {/* Sidebar Footer: User & Sign Out */}
        <div className="p-3.5 border-t border-[#E2E8F0] bg-[#F8FAFC]">
          <div className="flex items-center justify-between gap-2 mb-2">
            <div className="min-w-0">
              <div className="text-xs font-medium text-[#0F172A] truncate" title={user.email}>
                {user.email}
              </div>
              <span className="mt-0.5 inline-block rounded border border-[#CBD5E1] bg-[#F1F5F9] px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-[#334155]">
                {IS_STATIC_DEMO ? "Auditor · Preview" : user.role}
              </span>
            </div>
          </div>
          <button
            type="button"
            disabled={IS_STATIC_DEMO}
            title={IS_STATIC_DEMO ? STATIC_DEMO_TOOLTIP : undefined}
            onClick={handleLogout}
            className="w-full rounded-md border border-[#E2E8F0] bg-white px-3 py-1.5 text-xs font-medium text-[#475569] hover:bg-[#F1F5F9] hover:text-[#0F172A] disabled:opacity-50 disabled:cursor-not-allowed transition"
          >
            {IS_STATIC_DEMO ? "Static Demo Session" : "Sign Out"}
          </button>
        </div>
      </aside>

      {/* Main Content Area offset by 220px */}
      <div className="flex-1 pl-[220px] min-w-0 flex flex-col min-h-screen">
        {/* Subtle Static Demo Mode Banner */}
        {IS_STATIC_DEMO && (
          <div className="bg-[#EFF6FF] border-b border-[#BFDBFE] px-6 py-1.5">
            <div className="mx-auto max-w-[1280px] flex flex-wrap items-center justify-between gap-2 text-[11px] text-[#1E3A8A]">
              <div className="inline-flex flex-wrap items-center gap-2 font-medium">
                <a
                  href="#/"
                  className="inline-flex items-center gap-1 font-semibold text-[#1E3A8A] hover:text-[#1E40AF] underline underline-offset-2"
                >
                  &larr; Back to Overview
                </a>
                <span className="text-[#93C5FD]" aria-hidden="true">
                  |
                </span>
                <span className="inline-block h-1.5 w-1.5 rounded-full bg-[#1E3A8A] shrink-0" />
                <span>
                  VLOCT Interactive Preview &mdash; Real Scan Snapshot (Self-Hosted Docker Required
                  for Live Scans)
                </span>
              </div>
              <span className="hidden sm:inline-block rounded border border-[#BFDBFE] bg-white px-2 py-0.5 text-[10px] font-semibold text-[#1E3A8A]">
                Read-Only Snapshot
              </span>
            </div>
          </div>
        )}

        {/* Global Scan Context Bar (pinned across main content) */}
        <header className="sticky top-0 z-20 bg-white border-b border-[#E2E8F0] px-6 py-2.5">
          <div className="mx-auto max-w-[1280px] flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2.5 min-w-0">
              <label
                htmlFor="global-scan-selector"
                className="text-[11px] font-semibold uppercase tracking-wider text-[#64748B] shrink-0"
              >
                Active Scan
              </label>
              <select
                id="global-scan-selector"
                value={selectedScanId || ""}
                onChange={(e) => setSelectedScanId(e.target.value || null)}
                className="rounded-md border border-[#CBD5E1] bg-white px-2.5 py-1 text-xs font-mono text-[#0F172A] focus:border-[#1E3A8A] focus:outline-none max-w-[380px]"
              >
                {scans.length === 0 ? (
                  <option value="">No scans executed yet</option>
                ) : (
                  scans.map((s) => (
                    <option key={s.id} value={s.id}>
                      {s.id.slice(0, 8)}… · {formatScanStatus(s.status)} ·{" "}
                      {formatGenerationMode(
                        s.triage_status === "completed" ? "hybrid_llm_validated" : "deterministic"
                      )}
                    </option>
                  ))
                )}
              </select>
            </div>

            {activeScan ? (
              <div className="flex flex-wrap items-center gap-2 text-[11px]">
                <span
                  title={activeScan.vantage_point}
                  className="inline-flex items-center gap-1 rounded border border-[#CBD5E1] bg-[#F1F5F9] px-2 py-0.5 text-[#334155]"
                >
                  <span className="text-[#64748B]">Vantage:</span>
                  <strong className="font-medium text-[#0F172A]">
                    {formatVantagePoint(activeScan.vantage_point)}
                  </strong>
                </span>
                <span
                  title={activeModeKey}
                  className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 font-medium ${
                    isHybridMode
                      ? "border-[#A7F3D0] bg-[#ECFDF5] text-[#065F46]"
                      : "border-[#CBD5E1] bg-[#F1F5F9] text-[#334155]"
                  }`}
                >
                  <span className="opacity-75">Mode:</span>
                  <strong>{formatGenerationMode(activeModeKey)}</strong>
                </span>
                <span className="inline-flex items-center gap-1 rounded border border-[#E2E8F0] bg-[#F8FAFC] px-2 py-0.5 text-[#475569]">
                  <span className="text-[#64748B]">Enrichment As Of:</span>
                  <span className="font-mono tabular-nums text-[#0F172A]">
                    {activeScan.enrichment_as_of
                      ? formatUtcTimestamp(activeScan.enrichment_as_of)
                      : "Not populated"}
                  </span>
                </span>
              </div>
            ) : (
              <div className="text-xs text-[#64748B]">
                Launch a scan in Scope &amp; Scans to populate assurance context.
              </div>
            )}
          </div>
        </header>

        {/* Active Page Canvas */}
        <main className="flex-1 px-6 py-6">
          <div className="mx-auto max-w-[1280px]">
            {activeTab === "scopes" && (
              <ScopeAndScansPage
                user={user}
                selectedScanId={selectedScanId}
                onScansUpdated={refreshGlobalScans}
                onSelectScanForInspect={(scanId, tab) => {
                  setSelectedScanId(scanId);
                  setActiveTab(tab);
                }}
              />
            )}
            {activeTab === "findings" && (
              <FindingsAndCoveragePage
                selectedScanId={selectedScanId}
                activeScan={activeScan}
                onRefreshGlobalScans={refreshGlobalScans}
              />
            )}
            {activeTab === "ai-register" && <AiGovernanceRegisterPage user={user} />}
            {activeTab === "reports" && (
              <ReportsExportPage
                selectedScanId={selectedScanId}
                activeScan={activeScan}
              />
            )}
          </div>
        </main>
      </div>
    </div>
  );
};

export default App;
