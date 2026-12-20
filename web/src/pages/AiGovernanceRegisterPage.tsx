import React, { useCallback, useEffect, useState } from "react";
import {
  AiAssetItem,
  AiRegisterListResponse,
  AuthUser,
  createAiAsset,
  deleteAiAsset,
  listAiRegister,
  updateAiAsset,
  uploadAiRegisterCsv,
} from "../api/client";

interface AiGovernanceRegisterPageProps {
  user: AuthUser;
}

export const AiGovernanceRegisterPage: React.FC<AiGovernanceRegisterPageProps> = ({ user }) => {
  const [data, setData] = useState<AiRegisterListResponse | null>(null);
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

  const isAdmin = user.role === "admin";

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
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to register AI asset");
    }
  };

  const handleCsvImport = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!csvFile) return;
    setError(null);
    setMessage(null);
    try {
      const res = await uploadAiRegisterCsv(csvFile);
      setMessage(
        `CSV import complete: imported=${res.imported_count}, skipped=${res.rows_skipped}.`
      );
      setCsvFile(null);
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
    setError(null);
    try {
      await deleteAiAsset(assetId);
      setMessage("AI register entry deleted.");
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to delete AI asset");
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-xl font-bold text-white">Hybrid AI Asset Governance Register</h2>
        <p className="text-sm text-slate-400">
          Combines externally auto-discovered Shadow AI services (<code>nuclei_auto</code>) with
          declared internal and SaaS AI inventory (<code>manual</code>, <code>csv_import</code>).
        </p>
      </div>

      {data && (
        <div className="grid grid-cols-2 gap-4 sm:grid-cols-4">
          <div className="rounded-xl border border-slate-800 bg-slate-900 p-4">
            <div className="text-xs text-slate-400">Total AI Assets</div>
            <div className="mt-1 text-2xl font-bold text-white">{data.summary.total}</div>
          </div>
          <div className="rounded-xl border border-emerald-500/30 bg-slate-900 p-4">
            <div className="text-xs text-emerald-300">Registered</div>
            <div className="mt-1 text-2xl font-bold text-emerald-200">
              {data.summary.registered}
            </div>
          </div>
          <div className="rounded-xl border border-amber-500/30 bg-slate-900 p-4">
            <div className="text-xs text-amber-300">Pending Review</div>
            <div className="mt-1 text-2xl font-bold text-amber-200">
              {data.summary.pending_review}
            </div>
          </div>
          <div className="rounded-xl border border-rose-500/30 bg-slate-900 p-4">
            <div className="text-xs text-rose-300">Unverified (Shadow AI)</div>
            <div className="mt-1 text-2xl font-bold text-rose-200">{data.summary.unverified}</div>
          </div>
        </div>
      )}

      {message && (
        <div className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-4 py-2 text-xs text-emerald-200">
          {message}
        </div>
      )}
      {error && (
        <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-2 text-xs text-rose-200">
          {error}
        </div>
      )}

      {isAdmin && (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
          <form
            onSubmit={handleCreate}
            className="lg:col-span-2 rounded-xl border border-slate-800 bg-slate-900 p-5 space-y-3"
          >
            <h3 className="text-sm font-semibold text-white">Register SaaS or Internal AI Service</h3>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <input
                required
                value={serviceName}
                onChange={(e) => setServiceName(e.target.value)}
                placeholder="Service Name (e.g. Enterprise Claude / Internal vLLM)"
                className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-white"
              />
              <select
                value={serviceType}
                onChange={(e) =>
                  setServiceType(e.target.value as AiAssetItem["service_type"])
                }
                className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-white"
              >
                <option value="saas_llm">saas_llm</option>
                <option value="inference">inference</option>
                <option value="vector_db">vector_db</option>
                <option value="orchestration">orchestration</option>
                <option value="ui">ui</option>
              </select>
              <input
                value={businessOwner}
                onChange={(e) => setBusinessOwner(e.target.value)}
                placeholder="Business Owner"
                className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-white"
              />
              <input
                value={technicalOwner}
                onChange={(e) => setTechnicalOwner(e.target.value)}
                placeholder="Technical Owner"
                className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-white"
              />
              <input
                value={hostingLocation}
                onChange={(e) => setHostingLocation(e.target.value)}
                placeholder="Hosting Location"
                className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-white"
              />
              <select
                value={governanceStatus}
                onChange={(e) =>
                  setGovernanceStatus(e.target.value as AiAssetItem["governance_status"])
                }
                className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-white"
              >
                <option value="pending_review">pending_review</option>
                <option value="registered">registered</option>
                <option value="unverified">unverified</option>
              </select>
              <input
                value={externalEndpoint}
                onChange={(e) => setExternalEndpoint(e.target.value)}
                placeholder="Endpoint URL (optional)"
                className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-white"
              />
              <input
                value={dataClassification}
                onChange={(e) => setDataClassification(e.target.value)}
                placeholder="Data Classification (public/internal/confidential)"
                className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-white"
              />
            </div>
            <input
              value={approvedUseCase}
              onChange={(e) => setApprovedUseCase(e.target.value)}
              placeholder="Approved Use Case & PDPA/Governance Notes"
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-white"
            />
            <button
              type="submit"
              className="rounded-lg bg-indigo-600 px-4 py-2 text-xs font-semibold text-white hover:bg-indigo-500"
            >
              Add AI Asset
            </button>
          </form>

          <form
            onSubmit={handleCsvImport}
            className="rounded-xl border border-slate-800 bg-slate-900 p-5 space-y-3"
          >
            <h3 className="text-sm font-semibold text-white">Bulk CSV Import</h3>
            <p className="text-xs text-slate-400">
              Columns: <code>service_name, service_type, business_owner, technical_owner, hosting_location, data_classification, approved_use_case, governance_status</code>. Formula-injection safe.
            </p>
            <input
              type="file"
              accept=".csv,text/csv"
              onChange={(e) => setCsvFile(e.target.files?.[0] || null)}
              className="block w-full text-xs text-slate-300"
            />
            <button
              type="submit"
              disabled={!csvFile}
              className="rounded-lg bg-emerald-600 px-4 py-2 text-xs font-semibold text-white hover:bg-emerald-500 disabled:opacity-50"
            >
              Upload &amp; Import CSV
            </button>
          </form>
        </div>
      )}

      <div className="rounded-xl border border-slate-800 bg-slate-900 overflow-hidden">
        <div className="border-b border-slate-800 px-5 py-3">
          <h3 className="text-sm font-semibold text-white">
            Registered &amp; Auto-Discovered AI Inventory ({data?.items.length || 0})
          </h3>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-950 text-slate-400 uppercase">
              <tr>
                <th className="px-4 py-2.5">Service</th>
                <th className="px-4 py-2.5">Type / Source</th>
                <th className="px-4 py-2.5">Owners</th>
                <th className="px-4 py-2.5">Location &amp; Data</th>
                <th className="px-4 py-2.5">Status</th>
                {isAdmin && <th className="px-4 py-2.5">Actions</th>}
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800 text-slate-200">
              {(data?.items || []).map((item) => (
                <tr key={item.id}>
                  <td className="px-4 py-2.5">
                    <div className="font-semibold text-white">{item.service_name}</div>
                    {item.external_endpoint && (
                      <div className="font-mono text-[11px] text-slate-400">
                        {item.external_endpoint}
                      </div>
                    )}
                  </td>
                  <td className="px-4 py-2.5 font-mono">
                    <div>{item.service_type}</div>
                    <div className="text-[11px] text-slate-400">{item.discovery_source}</div>
                  </td>
                  <td className="px-4 py-2.5">
                    <div>B: {item.business_owner || "Unassigned"}</div>
                    <div className="text-slate-400">T: {item.technical_owner || "Unassigned"}</div>
                  </td>
                  <td className="px-4 py-2.5">
                    <div>{item.hosting_location}</div>
                    <div className="text-slate-400">{item.data_classification}</div>
                  </td>
                  <td className="px-4 py-2.5">
                    {isAdmin ? (
                      <select
                        value={item.governance_status}
                        onChange={(e) =>
                          void handleStatusChange(
                            item.id,
                            e.target.value as AiAssetItem["governance_status"]
                          )
                        }
                        className="rounded border border-slate-700 bg-slate-950 px-2 py-1 text-xs text-white"
                      >
                        <option value="registered">registered</option>
                        <option value="pending_review">pending_review</option>
                        <option value="unverified">unverified</option>
                      </select>
                    ) : (
                      <span className="rounded-full bg-slate-800 px-2 py-0.5">
                        {item.governance_status}
                      </span>
                    )}
                  </td>
                  {isAdmin && (
                    <td className="px-4 py-2.5">
                      <button
                        type="button"
                        onClick={() => void handleDelete(item.id)}
                        className="rounded bg-rose-600/80 px-2 py-1 text-white hover:bg-rose-500"
                      >
                        Delete
                      </button>
                    </td>
                  )}
                </tr>
              ))}
              {(!data || data.items.length === 0) && (
                <tr>
                  <td colSpan={isAdmin ? 6 : 5} className="px-4 py-6 text-center text-slate-500">
                    No AI assets recorded yet.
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
