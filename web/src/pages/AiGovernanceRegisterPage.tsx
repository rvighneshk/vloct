import React, { useCallback, useEffect, useRef, useState } from "react";
import {
  AiAssetItem,
  AiRegisterListResponse,
  AuthUser,
  IS_STATIC_DEMO,
  createAiAsset,
  deleteAiAsset,
  listAiRegister,
  updateAiAsset,
  uploadAiRegisterCsv,
} from "../api/client";
import { KpiCard } from "../components/KpiCard";
import {
  STATIC_DEMO_TOOLTIP,
  formatDataClassification,
  formatDiscoverySource,
  formatGovernanceStatus,
  formatHostingLocation,
  formatServiceType,
} from "../utils/formatters";

interface AiGovernanceRegisterPageProps {
  user: AuthUser;
}

const GOV_STATUS_BADGE: Record<AiAssetItem["governance_status"], string> = {
  registered: "bg-emerald-500/15 text-emerald-400 border-emerald-500/25",
  pending_review: "bg-amber-500/15 text-amber-300 border-amber-500/25",
  unverified: "bg-amber-500/15 text-amber-300 border-amber-500/25",
};

type OpenPanel = "none" | "register" | "csv";

export const AiGovernanceRegisterPage: React.FC<AiGovernanceRegisterPageProps> = ({ user }) => {
  const [data, setData] = useState<AiRegisterListResponse | null>(null);
  const [openPanel, setOpenPanel] = useState<OpenPanel>("none");
  const [serviceName, setServiceName] = useState("");
  const [serviceType, setServiceType] = useState<AiAssetItem["service_type"]>("saas_llm");
  const [externalEndpoint, setExternalEndpoint] = useState("");
  const [businessOwner, setBusinessOwner] = useState("");
  const [technicalOwner, setTechnicalOwner] = useState("");
  const [hostingLocation, setHostingLocation] = useState("Malaysia Sovereign Cloud");
  const [dataClassification, setDataClassification] = useState("internal");
  const [approvedUseCase, setApprovedUseCase] = useState("");
  const [governanceStatus, setGovernanceStatus] =
    useState<AiAssetItem["governance_status"]>("pending_review");
  const [csvFile, setCsvFile] = useState<File | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const isAdmin = user.role === "admin";
  const canEditStatus = isAdmin || IS_STATIC_DEMO;
  const showAdminActions = isAdmin || IS_STATIC_DEMO;

  const refresh = useCallback(async () => {
    try {
      const res = await listAiRegister();
      setData(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load AI asset register");
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (IS_STATIC_DEMO) return;
    setError(null);
    setMessage(null);
    try {
      await createAiAsset({
        service_name: serviceName.trim(),
        service_type: serviceType,
        external_endpoint: externalEndpoint.trim() || undefined,
        business_owner: businessOwner.trim() || undefined,
        technical_owner: technicalOwner.trim() || undefined,
        hosting_location: hostingLocation.trim() || "unknown",
        data_classification: dataClassification.trim() || "unclassified",
        approved_use_case: approvedUseCase.trim() || undefined,
        governance_status: governanceStatus,
      });
      setServiceName("");
      setExternalEndpoint("");
      setBusinessOwner("");
      setTechnicalOwner("");
      setApprovedUseCase("");
      setMessage("AI asset added to governance register.");
      setOpenPanel("none");
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to register AI asset");
    }
  };

  const handleCsvImport = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!csvFile || IS_STATIC_DEMO) return;
    setError(null);
    setMessage(null);
    try {
      const res = await uploadAiRegisterCsv(csvFile);
      setMessage(
        `CSV import complete: imported ${res.imported_count}, skipped ${res.rows_skipped}.`
      );
      setCsvFile(null);
      if (fileInputRef.current) {
        fileInputRef.current.value = "";
      }
      setOpenPanel("none");
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to import CSV");
    }
  };

  const handleStatusChange = async (
    assetId: string,
    nextStatus: AiAssetItem["governance_status"]
  ) => {
    setError(null);
    try {
      await updateAiAsset(assetId, { governance_status: nextStatus });
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update governance status");
    }
  };

  const handleDelete = async (assetId: string) => {
    if (IS_STATIC_DEMO) return;
    setError(null);
    try {
      await deleteAiAsset(assetId);
      setMessage("AI register entry deleted.");
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to delete AI asset");
    }
  };

  const togglePanel = (target: "register" | "csv") => {
    if (IS_STATIC_DEMO) return;
    setOpenPanel((prev) => (prev === target ? "none" : target));
  };

  return (
    <div className="space-y-5">
      {/* Header Row with Action Toggles */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="font-display text-xl font-bold text-[#F8FAFC]">
            Hybrid AI Asset Governance Register
          </h1>
          <p className="mt-1 text-sm leading-relaxed text-slate-300">
            Unifies externally auto-discovered Shadow AI endpoints with declared internal and SaaS
            AI inventory.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {showAdminActions && (
            <>
              <button
                type="button"
                disabled={IS_STATIC_DEMO}
                title={IS_STATIC_DEMO ? STATIC_DEMO_TOOLTIP : "Register a SaaS or internal AI asset"}
                onClick={() => togglePanel("register")}
                className={`rounded-md px-3 py-1.5 text-xs font-semibold transition ${
                  openPanel === "register"
                    ? "border border-blue-500/40 bg-blue-500/15 text-blue-400"
                    : "border border-blue-600 bg-blue-600 text-white hover:bg-blue-500"
                } disabled:opacity-45 disabled:cursor-not-allowed`}
              >
                + Register AI Asset
              </button>
              <button
                type="button"
                disabled={IS_STATIC_DEMO}
                title={IS_STATIC_DEMO ? STATIC_DEMO_TOOLTIP : "Import AI inventory from CSV"}
                onClick={() => togglePanel("csv")}
                className={`rounded-md border px-3 py-1.5 text-xs font-semibold transition ${
                  openPanel === "csv"
                    ? "border-blue-500/40 bg-blue-500/15 text-blue-400"
                    : "border-white/[0.1] bg-[#111827] text-[#E2E8F0] hover:bg-white/[0.06]"
                } disabled:opacity-45 disabled:cursor-not-allowed`}
              >
                Import CSV
              </button>
            </>
          )}
          <button
            type="button"
            onClick={() => void refresh()}
            className="rounded-md border border-white/[0.1] bg-[#111827] px-3 py-1.5 text-xs font-medium text-[#E2E8F0] hover:bg-white/[0.06] transition"
          >
            Refresh Register
          </button>
        </div>
      </div>

      {/* 4 KPI Cards */}
      {data && (
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
          <KpiCard label="Total AI Assets" value={data.summary.total} />
          <KpiCard label="Registered" value={data.summary.registered} tone="success" tinted />
          <KpiCard
            label="Pending Review"
            value={data.summary.pending_review}
            tone="warning"
            tinted
          />
          <KpiCard
            label="Unverified (Shadow AI)"
            value={data.summary.unverified}
            tone="danger"
            tinted
          />
        </div>
      )}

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

      {/* Collapsible Register Form Panel */}
      {isAdmin && !IS_STATIC_DEMO && openPanel === "register" && (
        <form
          onSubmit={handleCreate}
          className="rounded-xl border border-white/[0.1] bg-[#0B0F19] p-5 space-y-4"
        >
          <div className="flex items-center justify-between border-b border-white/[0.08] pb-3">
            <div>
              <h2 className="font-display text-sm font-bold text-[#F8FAFC]">
                Register SaaS or Internal AI Service
              </h2>
              <p className="text-xs text-[#94A3B8]">
                Record organizational ownership, hosting boundary, and PDPA/governance context.
              </p>
            </div>
            <button
              type="button"
              onClick={() => setOpenPanel("none")}
              className="rounded-md border border-white/[0.1] bg-[#111827] px-2.5 py-1 text-xs font-medium text-[#94A3B8] hover:bg-white/[0.06] hover:text-[#F8FAFC]"
            >
              Close
            </button>
          </div>

          <div className="grid grid-cols-1 gap-3.5 sm:grid-cols-2">
            <div>
              <label
                htmlFor="ai-service-name"
                className="block text-xs font-medium text-[#94A3B8] mb-1"
              >
                Service Name
              </label>
              <input
                id="ai-service-name"
                required
                value={serviceName}
                onChange={(e) => setServiceName(e.target.value)}
                placeholder="e.g. Microsoft 365 Copilot / Internal vLLM"
                className="w-full rounded-md border border-white/[0.12] bg-[#111827] px-3 py-1.5 text-sm text-[#F8FAFC] placeholder:text-slate-400 focus:border-blue-500 focus:outline-none"
              />
            </div>

            <div>
              <label
                htmlFor="ai-service-type"
                className="block text-xs font-medium text-[#94A3B8] mb-1"
              >
                Service Type
              </label>
              <select
                id="ai-service-type"
                value={serviceType}
                onChange={(e) =>
                  setServiceType(e.target.value as AiAssetItem["service_type"])
                }
                className="w-full rounded-md border border-white/[0.1] bg-[#111827] px-3 py-1.5 text-xs text-[#F8FAFC] focus:border-blue-500 focus:outline-none"
              >
                <option value="saas_llm">SaaS LLM</option>
                <option value="inference">Inference</option>
                <option value="vector_db">Vector DB</option>
                <option value="orchestration">Orchestration</option>
                <option value="ui">AI Web UI</option>
              </select>
            </div>

            <div>
              <label
                htmlFor="ai-business-owner"
                className="block text-xs font-medium text-[#94A3B8] mb-1"
              >
                Business Owner
              </label>
              <input
                id="ai-business-owner"
                value={businessOwner}
                onChange={(e) => setBusinessOwner(e.target.value)}
                placeholder="e.g. Corporate Operations"
                className="w-full rounded-md border border-white/[0.12] bg-[#111827] px-3 py-1.5 text-sm text-[#F8FAFC] placeholder:text-slate-400 focus:border-blue-500 focus:outline-none"
              />
            </div>

            <div>
              <label
                htmlFor="ai-technical-owner"
                className="block text-xs font-medium text-[#94A3B8] mb-1"
              >
                Technical Owner
              </label>
              <input
                id="ai-technical-owner"
                value={technicalOwner}
                onChange={(e) => setTechnicalOwner(e.target.value)}
                placeholder="e.g. Enterprise IT Platform"
                className="w-full rounded-md border border-white/[0.12] bg-[#111827] px-3 py-1.5 text-sm text-[#F8FAFC] placeholder:text-slate-400 focus:border-blue-500 focus:outline-none"
              />
            </div>

            <div>
              <label
                htmlFor="ai-hosting-location"
                className="block text-xs font-medium text-[#94A3B8] mb-1"
              >
                Hosting Location
              </label>
              <input
                id="ai-hosting-location"
                value={hostingLocation}
                onChange={(e) => setHostingLocation(e.target.value)}
                placeholder="e.g. Malaysia Sovereign Cloud"
                className="w-full rounded-md border border-white/[0.12] bg-[#111827] px-3 py-1.5 text-sm text-[#F8FAFC] placeholder:text-slate-400 focus:border-blue-500 focus:outline-none"
              />
            </div>

            <div>
              <label
                htmlFor="ai-governance-status"
                className="block text-xs font-medium text-[#94A3B8] mb-1"
              >
                Governance Status
              </label>
              <select
                id="ai-governance-status"
                value={governanceStatus}
                onChange={(e) =>
                  setGovernanceStatus(e.target.value as AiAssetItem["governance_status"])
                }
                className="w-full rounded-md border border-white/[0.1] bg-[#111827] px-3 py-1.5 text-xs text-[#F8FAFC] focus:border-blue-500 focus:outline-none"
              >
                <option value="pending_review">Pending Review</option>
                <option value="registered">Registered</option>
                <option value="unverified">Unverified (Shadow AI)</option>
              </select>
            </div>

            <div>
              <label
                htmlFor="ai-endpoint-url"
                className="block text-xs font-medium text-[#94A3B8] mb-1"
              >
                Endpoint URL
              </label>
              <input
                id="ai-endpoint-url"
                value={externalEndpoint}
                onChange={(e) => setExternalEndpoint(e.target.value)}
                placeholder="https://... (optional)"
                className="w-full rounded-md border border-white/[0.12] bg-[#111827] px-3 py-1.5 text-sm font-mono text-[#F8FAFC] placeholder:text-slate-400 focus:border-blue-500 focus:outline-none"
              />
            </div>

            <div>
              <label
                htmlFor="ai-data-classification"
                className="block text-xs font-medium text-[#94A3B8] mb-1"
              >
                Data Classification
              </label>
              <select
                id="ai-data-classification"
                value={dataClassification}
                onChange={(e) => setDataClassification(e.target.value)}
                className="w-full rounded-md border border-white/[0.1] bg-[#111827] px-3 py-1.5 text-xs text-[#F8FAFC] focus:border-blue-500 focus:outline-none"
              >
                <option value="public">Public</option>
                <option value="internal">Internal</option>
                <option value="confidential">Confidential</option>
                <option value="restricted">Restricted</option>
                <option value="unclassified">Unclassified</option>
              </select>
            </div>
          </div>

          <div>
            <label
              htmlFor="ai-use-case"
              className="block text-xs font-medium text-[#94A3B8] mb-1"
            >
              Approved Use Case &amp; Notes
            </label>
            <input
              id="ai-use-case"
              value={approvedUseCase}
              onChange={(e) => setApprovedUseCase(e.target.value)}
              placeholder="Document approved scope, PDPA controls, and DPO notes"
              className="w-full rounded-md border border-white/[0.12] bg-[#111827] px-3 py-1.5 text-sm text-[#F8FAFC] placeholder:text-slate-400 focus:border-blue-500 focus:outline-none"
            />
          </div>

          <div className="flex justify-end gap-2 pt-1">
            <button
              type="button"
              onClick={() => setOpenPanel("none")}
              className="rounded-md border border-white/[0.1] bg-[#111827] px-3.5 py-1.5 text-xs font-medium text-[#94A3B8] hover:bg-white/[0.06]"
            >
              Cancel
            </button>
            <button
              type="submit"
              className="rounded-md bg-blue-600 px-4 py-1.5 text-xs font-semibold text-white hover:bg-blue-500 transition"
            >
              Add AI Asset
            </button>
          </div>
        </form>
      )}

      {/* Collapsible Bulk CSV Import Panel */}
      {isAdmin && !IS_STATIC_DEMO && openPanel === "csv" && (
        <form
          onSubmit={handleCsvImport}
          className="rounded-xl border border-white/[0.1] bg-[#0B0F19] p-5 space-y-4"
        >
          <div className="flex items-center justify-between border-b border-white/[0.08] pb-3">
            <div>
              <h2 className="font-display text-sm font-bold text-[#F8FAFC]">Bulk CSV Import</h2>
              <p className="text-xs text-[#94A3B8]">
                Formula-injection safe import for declared SaaS and internal AI services.
              </p>
            </div>
            <button
              type="button"
              onClick={() => setOpenPanel("none")}
              className="rounded-md border border-white/[0.1] bg-[#111827] px-2.5 py-1 text-xs font-medium text-[#94A3B8] hover:bg-white/[0.06] hover:text-[#F8FAFC]"
            >
              Close
            </button>
          </div>

          <p className="text-xs text-slate-300 leading-relaxed">
            Expected columns:{" "}
            <code className="font-mono text-xs text-[#E2E8F0]">
              service_name, service_type, business_owner, technical_owner, hosting_location,
              data_classification, approved_use_case, governance_status
            </code>
          </p>

          <div>
            <label
              htmlFor="ai-csv-upload"
              className="block text-xs font-medium text-[#94A3B8] mb-1.5"
            >
              CSV Inventory File
            </label>
            <input
              ref={fileInputRef}
              id="ai-csv-upload"
              type="file"
              accept=".csv,text/csv"
              onChange={(e) => setCsvFile(e.target.files?.[0] || null)}
              className="sr-only"
            />
            <label
              htmlFor="ai-csv-upload"
              className="flex flex-col items-center justify-center rounded-lg border-2 border-dashed border-white/[0.12] bg-[#111827]/60 px-4 py-6 text-center cursor-pointer hover:border-blue-500/60 hover:bg-blue-500/[0.06] transition"
            >
              <span className="rounded-md border border-white/[0.12] bg-[#0B0F19] px-3 py-1 text-xs font-semibold text-blue-400">
                {csvFile ? "Change CSV File" : "Select CSV File"}
              </span>
              <span className="mt-2 text-xs text-[#94A3B8]">
                {csvFile ? (
                  <>
                    Selected:{" "}
                    <strong className="font-mono text-[#F8FAFC]">{csvFile.name}</strong> (
                    {(csvFile.size / 1024).toFixed(1)} KB)
                  </>
                ) : (
                  "Click to browse a UTF-8 .csv file (max 2 MiB)"
                )}
              </span>
            </label>
          </div>

          <div className="flex justify-end gap-2">
            <button
              type="button"
              onClick={() => setOpenPanel("none")}
              className="rounded-md border border-white/[0.1] bg-[#111827] px-3.5 py-1.5 text-xs font-medium text-[#94A3B8] hover:bg-white/[0.06]"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={!csvFile}
              className="rounded-md bg-blue-600 px-4 py-1.5 text-xs font-semibold text-white hover:bg-blue-500 disabled:opacity-40 transition"
            >
              Upload &amp; Import CSV
            </button>
          </div>
        </form>
      )}

      {/* Inventory-First AI Register Table Directly Below KPI Strip */}
      <div className="rounded-xl border border-white/[0.08] bg-[#0B0F19] overflow-hidden">
        <div className="border-b border-white/[0.08] px-5 py-3 flex flex-wrap items-center justify-between gap-2">
          <h2 className="font-display text-sm font-bold text-[#F8FAFC]">
            Registered &amp; Auto-Discovered AI Inventory{" "}
            <span className="tabular-nums text-slate-400 font-semibold">
              ({data?.items.length || 0})
            </span>
          </h2>
          {IS_STATIC_DEMO && (
            <span className="text-xs text-slate-400">
              Status changes are interactive in-memory during preview
            </span>
          )}
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="bg-[#111827] border-b border-white/[0.08] text-xs font-semibold uppercase tracking-wider text-slate-300">
              <tr>
                <th className="px-4 py-3">Service</th>
                <th className="px-4 py-3">Type / Source</th>
                <th className="px-4 py-3">Owners</th>
                <th className="px-4 py-3">Location &amp; Data</th>
                <th className="px-4 py-3">Governance Status</th>
                {isAdmin && <th className="px-4 py-3 text-right">Actions</th>}
              </tr>
            </thead>
            <tbody className="divide-y divide-white/[0.06] text-[#E2E8F0]">
              {(data?.items || []).map((item) => (
                <tr key={item.id} className="hover:bg-[#111827]/70 transition">
                  <td className="px-4 py-3 align-top">
                    <div className="font-semibold text-[#F8FAFC]">{item.service_name}</div>
                    {item.external_endpoint && (
                      <div className="mt-0.5 font-mono text-xs text-slate-400 break-words">
                        {item.external_endpoint}
                      </div>
                    )}
                    {item.approved_use_case && (
                      <div className="mt-1 text-xs text-slate-300 leading-relaxed max-w-md">
                        {item.approved_use_case}
                      </div>
                    )}
                  </td>
                  <td className="px-4 py-3 align-top text-xs">
                    <div className="font-medium text-[#E2E8F0]" title={item.service_type}>
                      {formatServiceType(item.service_type)}
                    </div>
                    <span
                      title={item.discovery_source}
                      className={`mt-1.5 inline-block rounded border px-2 py-0.5 text-[11px] font-semibold ${
                        item.discovery_source === "nuclei_auto"
                          ? "border-red-500/25 bg-red-500/15 text-red-400"
                          : "border-white/10 bg-slate-500/15 text-slate-200"
                      }`}
                    >
                      {formatDiscoverySource(item.discovery_source)}
                    </span>
                  </td>
                  <td className="px-4 py-3 align-top text-xs space-y-0.5">
                    <div className="text-[#E2E8F0]">
                      <span className="text-slate-400">B:</span>{" "}
                      {item.business_owner || "Unassigned"}
                    </div>
                    <div className="text-slate-300">
                      <span className="text-slate-400">T:</span>{" "}
                      {item.technical_owner || "Unassigned"}
                    </div>
                  </td>
                  <td className="px-4 py-3 align-top text-xs space-y-0.5">
                    <div className="text-[#E2E8F0]" title={item.hosting_location}>
                      {formatHostingLocation(item.hosting_location)}
                    </div>
                    <div className="text-slate-400" title={item.data_classification}>
                      {formatDataClassification(item.data_classification)}
                    </div>
                  </td>
                  <td className="px-4 py-3 align-top">
                    {canEditStatus ? (
                      <select
                        aria-label={`Governance status for ${item.service_name}`}
                        value={item.governance_status}
                        onChange={(e) =>
                          void handleStatusChange(
                            item.id,
                            e.target.value as AiAssetItem["governance_status"]
                          )
                        }
                        className={`rounded-md border px-2.5 py-1 text-xs font-semibold focus:outline-none ${
                          GOV_STATUS_BADGE[item.governance_status]
                        }`}
                      >
                        <option value="registered">Registered</option>
                        <option value="pending_review">Pending Review</option>
                        <option value="unverified">Unverified (Shadow AI)</option>
                      </select>
                    ) : (
                      <span
                        title={item.governance_status}
                        className={`inline-block rounded border px-2 py-0.5 text-xs font-semibold ${
                          GOV_STATUS_BADGE[item.governance_status]
                        }`}
                      >
                        {formatGovernanceStatus(item.governance_status)}
                      </span>
                    )}
                  </td>
                  {isAdmin && (
                    <td className="px-4 py-3 align-top text-right">
                      <button
                        type="button"
                        disabled={IS_STATIC_DEMO}
                        title={IS_STATIC_DEMO ? STATIC_DEMO_TOOLTIP : "Delete AI register entry"}
                        onClick={() => void handleDelete(item.id)}
                        className="rounded border border-red-500/25 bg-red-500/15 px-2.5 py-1 text-xs font-medium text-red-400 hover:bg-red-500/25 disabled:opacity-40 disabled:cursor-not-allowed transition"
                      >
                        Delete
                      </button>
                    </td>
                  )}
                </tr>
              ))}
              {(!data || data.items.length === 0) && (
                <tr>
                  <td
                    colSpan={isAdmin ? 6 : 5}
                    className="px-4 py-6 text-center text-sm text-slate-400"
                  >
                    No AI assets recorded yet. Run a scan against demo-shadow-ai or click + Register
                    AI Asset above.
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
