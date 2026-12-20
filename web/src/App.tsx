import React, { useEffect, useState } from "react";
import { AuthUser, getMe, getStoredToken, setStoredToken } from "./api/client";
import { AiGovernanceRegisterPage } from "./pages/AiGovernanceRegisterPage";
import { FindingsAndCoveragePage } from "./pages/FindingsAndCoveragePage";
import { LoginPage } from "./pages/LoginPage";
import { ReportsExportPage } from "./pages/ReportsExportPage";
import { ScopeAndScansPage } from "./pages/ScopeAndScansPage";

type ActiveTab = "scopes" | "findings" | "ai-register" | "reports";

export const App: React.FC = () => {
  const [user, setUser] = useState<AuthUser | null>(null);
  const [checkingAuth, setCheckingAuth] = useState(true);
  const [activeTab, setActiveTab] = useState<ActiveTab>("scopes");
  const [selectedScanId, setSelectedScanId] = useState<string | null>(null);

  useEffect(() => {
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

  if (checkingAuth) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-slate-950 text-slate-400 text-sm">
        Loading Project Strata...
      </div>
    );
  }

  if (!user) {
    return <LoginPage onAuthenticated={(u) => setUser(u)} />;
  }

  const handleLogout = () => {
    setStoredToken(null);
    setUser(null);
  };

  const navItems: Array<{ id: ActiveTab; label: string }> = [
    { id: "scopes", label: "Scope & Scans" },
    { id: "findings", label: "Findings & Coverage" },
    { id: "ai-register", label: "AI Governance Register" },
    { id: "reports", label: "Reports & Export" },
  ];

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <header className="border-b border-slate-800 bg-slate-900/90">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-4 px-6 py-3.5">
          <div className="flex items-center gap-3">
            <span className="rounded-lg bg-indigo-600 px-2.5 py-1 text-xs font-bold tracking-wider text-white">
              STRATA
            </span>
            <div>
              <div className="text-sm font-bold text-white">
                Sovereign Cybersecurity &amp; AI Governance
              </div>
              <div className="text-[11px] text-slate-400">
                Malaysia Assurance Platform v1.0
              </div>
            </div>
          </div>

          <nav className="flex flex-wrap items-center gap-1.5">
            {navItems.map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => setActiveTab(item.id)}
                className={`rounded-lg px-3 py-1.5 text-xs font-medium transition ${
                  activeTab === item.id
                    ? "bg-indigo-600 text-white"
                    : "text-slate-300 hover:bg-slate-800"
                }`}
              >
                {item.label}
              </button>
            ))}
          </nav>

          <div className="flex items-center gap-3 text-xs">
            <div className="text-right">
              <div className="font-medium text-slate-200">{user.email}</div>
              <div className="text-[11px] uppercase text-indigo-300">{user.role}</div>
            </div>
            <button
              type="button"
              onClick={handleLogout}
              className="rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-700"
            >
              Sign Out
            </button>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-7xl px-6 py-6">
        {activeTab === "scopes" && (
          <ScopeAndScansPage
            user={user}
            onSelectScanForInspect={(scanId, tab) => {
              setSelectedScanId(scanId);
              setActiveTab(tab);
            }}
          />
        )}
        {activeTab === "findings" && (
          <FindingsAndCoveragePage
            selectedScanId={selectedScanId}
            onChangeScanId={setSelectedScanId}
          />
        )}
        {activeTab === "ai-register" && <AiGovernanceRegisterPage user={user} />}
        {activeTab === "reports" && (
          <ReportsExportPage
            selectedScanId={selectedScanId}
            onChangeScanId={setSelectedScanId}
          />
        )}
      </main>
    </div>
  );
};

export default App;
