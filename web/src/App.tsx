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

const NavIcon: React.FC<{ tab: ActiveTab }> = ({ tab }) => {
  switch (tab) {
    case "scopes":
      return (
        <svg className="h-4 w-4 shrink-0" viewBox="0 0 16 16" fill="none" aria-hidden="true">
          <path
            d="M8 1.75L13.25 4.25V7.75C13.25 11 11 13.3 8 14.25C5 13.3 2.75 11 2.75 7.75V4.25L8 1.75Z"
            stroke="currentColor"
            strokeWidth="1.4"
            strokeLinejoin="round"
          />
          <path
            d="M5.75 8L7.25 9.5L10.25 6.5"
            stroke="currentColor"
            strokeWidth="1.4"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        </svg>
      );
    case "findings":
      return (
        <svg className="h-4 w-4 shrink-0" viewBox="0 0 16 16" fill="none" aria-hidden="true">
          <rect
            x="2.5"
            y="2.25"
            width="11"
            height="11.5"
            rx="1.5"
            stroke="currentColor"
            strokeWidth="1.4"
          />
          <path
            d="M5 5.75H11M5 8.25H11M5 10.75H8.5"
            stroke="currentColor"
            strokeWidth="1.4"
            strokeLinecap="round"
          />
        </svg>
      );
    case "ai-register":
      return (
        <svg className="h-4 w-4 shrink-0" viewBox="0 0 16 16" fill="none" aria-hidden="true">
          <rect
            x="2.25"
            y="2.75"
            width="4.75"
            height="4.25"
            rx="1"
            stroke="currentColor"
            strokeWidth="1.4"
          />
          <rect
            x="9"
            y="2.75"
            width="4.75"
            height="4.25"
            rx="1"
            stroke="currentColor"
            strokeWidth="1.4"
          />
          <rect
            x="2.25"
            y="9"
            width="11.5"
            height="4.25"
            rx="1"
            stroke="currentColor"
            strokeWidth="1.4"
          />
        </svg>
      );
    case "reports":
      return (
        <svg className="h-4 w-4 shrink-0" viewBox="0 0 16 16" fill="none" aria-hidden="true">
          <path
            d="M3.75 2.25H9.25L12.25 5.25V13.75H3.75V2.25Z"
            stroke="currentColor"
            strokeWidth="1.4"
            strokeLinejoin="round"
          />
          <path
            d="M9.25 2.25V5.25H12.25"
            stroke="currentColor"
            strokeWidth="1.4"
            strokeLinejoin="round"
          />
          <path
            d="M6 8.5H10M6 11H9"
            stroke="currentColor"
            strokeWidth="1.4"
            strokeLinecap="round"
          />
        </svg>
      );
  }
};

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

  useEffect(() => {
    if (user && !IS_STATIC_DEMO) {
      void refreshGlobalScans();
    }
  }, [activeTab, user, refreshGlobalScans]);

  const hasInFlightScanOrTriage = useMemo(
    () =>
      scans.some(
        (s) =>
          s.status === "queued" ||
          s.status === "running" ||
          s.triage_status === "queued" ||
          s.triage_status === "running"
      ),
    [scans]
  );

  useEffect(() => {
    if (!user || IS_STATIC_DEMO || !hasInFlightScanOrTriage) return;
    const timer = window.setInterval(() => {
      void refreshGlobalScans();
    }, 2000);
    return () => window.clearInterval(timer);
  }, [user, hasInFlightScanOrTriage, refreshGlobalScans]);

  const activeScan = useMemo(
    () => scans.find((s) => s.id === selectedScanId) || null,
    [scans, selectedScanId]
  );

  if (IS_STATIC_DEMO && !showDemoDashboard) {
    return (
      <Suspense
        fallback={
          <div className="min-h-screen flex items-center justify-center bg-[#050811] text-[#94A3B8] text-sm">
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
      <div className="min-h-screen flex items-center justify-center bg-[#070B14] text-[#94A3B8] text-sm">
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
    <div className="min-h-screen bg-[#070B14] text-[#E2E8F0] flex">
      {/* Fixed 236px Obsidian Command Left Sidebar */}
      <aside className="fixed inset-y-0 left-0 z-30 w-[236px] bg-[#0B0F19] border-r border-white/[0.08] flex flex-col">
        {/* Pure Typographic Brand Header */}
        <div className="px-4 py-4 border-b border-white/[0.08]">
          <div className="flex items-baseline justify-between gap-2">
            <span className="font-display text-xl font-extrabold tracking-tight text-[#F8FAFC]">
              VLOCT
            </span>
            <span className="font-mono text-xs font-medium text-slate-400">v1.0 MY</span>
          </div>
          <div className="mt-1 text-xs font-semibold uppercase tracking-wider text-slate-400 leading-snug">
            SOVEREIGN CYBER &amp; AI GOVERNANCE
          </div>
        </div>

        {/* Pinned Client / Tenant Context */}
        <div className="px-4 py-3 border-b border-white/[0.08] bg-[#111827]/45">
          <div className="text-xs font-semibold uppercase tracking-wider text-slate-400">
            Client / Tenant Context
          </div>
          <div className="mt-1 flex items-center gap-2">
            <span className="h-2 w-2 rounded-full bg-emerald-400 shrink-0" />
            <span
              className="text-sm font-semibold text-[#F8FAFC] truncate"
              title={tenantDisplayName}
            >
              {tenantDisplayName}
            </span>
          </div>
          {user.tenant_slug && (
            <div className="mt-0.5 font-mono text-xs text-slate-400 truncate">
              {user.tenant_slug}
            </div>
          )}
        </div>

        {/* Navigation Links */}
        <nav className="flex-1 py-3 space-y-1 overflow-y-auto px-2">
          {navItems.map((item) => {
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setActiveTab(item.id)}
                className={`w-full text-left rounded-r-md px-3 py-2.5 transition flex items-start gap-2.5 border-l-2 ${
                  active
                    ? "bg-blue-500/10 text-blue-400 border-blue-500"
                    : "border-transparent text-slate-300 hover:text-slate-100 hover:bg-white/[0.04]"
                }`}
              >
                <span className="mt-0.5">
                  <NavIcon tab={item.id} />
                </span>
                <span className="min-w-0">
                  <span
                    className={`block text-sm font-semibold leading-tight ${
                      active ? "text-blue-400" : "text-slate-100"
                    }`}
                  >
                    {item.label}
                  </span>
                  <span
                    className={`block text-xs mt-0.5 leading-snug ${
                      active ? "text-blue-300/85" : "text-slate-400"
                    }`}
                  >
                    {item.subtitle}
                  </span>
                </span>
              </button>
            );
          })}
        </nav>

        {/* Sidebar Footer: User & Sign Out */}
        <div className="p-3.5 border-t border-white/[0.08] bg-[#111827]/40">
          <div className="mb-2.5 min-w-0">
            <div className="text-xs font-medium text-[#E2E8F0] truncate" title={user.email}>
              {user.email}
            </div>
            <span className="mt-1 inline-block rounded border border-white/10 bg-slate-500/15 px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wide text-slate-200">
              {IS_STATIC_DEMO ? "Auditor | Preview" : user.role}
            </span>
          </div>
          <button
            type="button"
            disabled={IS_STATIC_DEMO}
            title={IS_STATIC_DEMO ? STATIC_DEMO_TOOLTIP : undefined}
            onClick={handleLogout}
            className="w-full rounded-md border border-white/[0.12] bg-[#111827] px-3 py-1.5 text-xs font-medium text-slate-300 hover:bg-white/[0.06] hover:text-[#F8FAFC] disabled:opacity-50 disabled:cursor-not-allowed transition"
          >
            {IS_STATIC_DEMO ? "Static Demo Session" : "Sign Out"}
          </button>
        </div>
      </aside>

      {/* Main Content Area offset by 236px */}
      <div className="flex-1 pl-[236px] min-w-0 flex flex-col min-h-screen">
        {/* Static Demo Mode Preview Banner */}
        {IS_STATIC_DEMO && (
          <div className="bg-blue-950/55 border-b border-blue-500/25 px-6 py-2 text-blue-100">
            <div className="mx-auto max-w-[1280px] flex flex-wrap items-center justify-between gap-2 text-xs">
              <a
                href="#/"
                className="inline-flex items-center gap-1.5 font-semibold text-blue-200 hover:text-white transition"
              >
                Back to Overview
              </a>
              <div className="inline-flex items-center gap-2 text-blue-100/95 font-medium">
                <span>
                  Interactive Preview Mode: Real Scan Snapshot (Self-Hosted Docker Required for
                  Live Scans)
                </span>
              </div>
            </div>
          </div>
        )}

        {/* Global Scan Context Bar */}
        <header className="sticky top-0 z-20 bg-[#0B0F19] border-b border-white/[0.08] px-6 py-2.5">
          <div className="mx-auto max-w-[1280px] flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2.5 min-w-0">
              <label
                htmlFor="global-scan-selector"
                className="text-xs font-semibold uppercase tracking-wider text-slate-400 shrink-0"
              >
                Active Scan
              </label>
              <select
                id="global-scan-selector"
                value={selectedScanId || ""}
                onChange={(e) => setSelectedScanId(e.target.value || null)}
                className="rounded-md border border-white/[0.12] bg-[#111827] px-2.5 py-1 text-xs font-mono text-[#E2E8F0] focus:border-blue-500 focus:outline-none max-w-[380px]"
              >
                {scans.length === 0 ? (
                  <option value="">No scans executed yet</option>
                ) : (
                  scans.map((s) => (
                    <option key={s.id} value={s.id}>
                      {s.id.slice(0, 8)} / {formatScanStatus(s.status)} /{" "}
                      {formatGenerationMode(
                        s.triage_status === "completed" ? "hybrid_llm_validated" : "deterministic"
                      )}
                    </option>
                  ))
                )}
              </select>
            </div>

            {activeScan ? (
              <div className="flex flex-wrap items-center gap-2 text-xs">
                <span
                  title={activeScan.vantage_point}
                  className="inline-flex items-center gap-1.5 rounded border border-white/10 bg-slate-500/15 px-2.5 py-1 text-slate-200"
                >
                  <span className="text-slate-400">Vantage:</span>
                  <strong className="font-medium text-[#F8FAFC]">
                    {formatVantagePoint(activeScan.vantage_point)}
                  </strong>
                </span>
                <span
                  title={activeModeKey}
                  className={`inline-flex items-center gap-1.5 rounded border px-2.5 py-1 font-medium ${
                    isHybridMode
                      ? "bg-emerald-500/15 text-emerald-300 border-emerald-500/25"
                      : "bg-slate-500/15 text-slate-200 border-white/10"
                  }`}
                >
                  <span className="opacity-80">Mode:</span>
                  <strong>{formatGenerationMode(activeModeKey)}</strong>
                </span>
                <span className="inline-flex items-center gap-1.5 rounded border border-white/[0.08] bg-[#111827] px-2.5 py-1 text-slate-300">
                  <span className="text-slate-400">Enrichment As Of:</span>
                  <span className="font-mono tabular-nums text-[#E2E8F0]">
                    {activeScan.enrichment_as_of
                      ? formatUtcTimestamp(activeScan.enrichment_as_of)
                      : "Offline (Not Imported)"}
                  </span>
                </span>
              </div>
            ) : (
              <div className="text-xs text-slate-400">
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
                  void refreshGlobalScans();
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
                onRefreshGlobalScans={refreshGlobalScans}
              />
            )}
          </div>
        </main>
      </div>
    </div>
  );
};

export default App;
