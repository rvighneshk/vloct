import React from "react";
import rawSnapshot from "../demo/snapshot.json";
import type { StaticDemoSnapshot } from "../demo/demoProvider";

const snapshot = rawSnapshot as unknown as StaticDemoSnapshot;

const hybridReport = snapshot.reportsByScanId[snapshot.hybridScanId];
const hybridFindings = snapshot.findingsByScanId[snapshot.hybridScanId] || [];

const ollamaFinding =
  hybridFindings.find((f) => f.check_id === "ai-ollama-unauth-api") || hybridFindings[0];
const secondaryFinding =
  hybridFindings.find((f) => f.check_id === "juice-shop-surface-version") || hybridFindings[1];

const totalAssets = hybridReport?.executive_summary.total_assets ?? 6;
const totalFindings = hybridReport?.executive_summary.total_findings ?? 4;
const shadowAiFindings = hybridReport?.executive_summary.shadow_ai_findings ?? 1;
const notAssessedItems = hybridReport?.coverage_and_not_assessed.not_assessed_items ?? [];
const toolRuns = hybridReport?.coverage_and_not_assessed.tool_runs ?? [];
const aiRegisterSummary = hybridReport?.executive_summary.ai_register_summary ?? {
  total: 3,
  unverified: 1,
  pending_review: 1,
  registered: 1,
};

const notAssessedTools = Array.from(new Set(notAssessedItems.map((item) => item.tool_name)));

function truncateHash(hash?: string | null): string {
  if (!hash) return "0647f3f82603…bcb8d2b2";
  if (hash.length <= 24) return hash;
  return `${hash.slice(0, 16)}…${hash.slice(-8)}`;
}

function scrollToSection(e: React.MouseEvent<HTMLAnchorElement>, sectionId: string) {
  e.preventDefault();
  const el = document.getElementById(sectionId);
  if (el) {
    el.scrollIntoView({ behavior: "smooth", block: "start" });
  }
}

export const LandingPage: React.FC = () => {
  return (
    <div className="min-h-screen bg-[#F8FAFC] text-[#0F172A] flex flex-col">
      {/* Sticky Top Navbar */}
      <header className="sticky top-0 z-30 border-b border-[#E2E8F0] bg-white/95 backdrop-blur-sm">
        <div className="mx-auto max-w-[1200px] px-5 sm:px-6 h-16 flex items-center justify-between gap-4">
          {/* Geometric Wordmark */}
          <a
            href="#/"
            onClick={(e) => {
              e.preventDefault();
              window.scrollTo({ top: 0, behavior: "smooth" });
            }}
            className="flex items-center gap-2.5 shrink-0"
          >
            <span className="font-display inline-flex items-center gap-1.5 rounded bg-[#1E3A8A] px-2.5 py-1 text-xs font-bold tracking-tight text-white">
              <svg
                className="h-3.5 w-3.5 text-blue-200"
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
            <span className="hidden sm:inline-block border-l border-[#E2E8F0] pl-2.5 text-xs font-medium text-[#475569]">
              Sovereign Cyber &amp; AI Governance
            </span>
          </a>

          {/* Section Anchor Links */}
          <nav className="hidden lg:flex items-center gap-6 text-[13px] font-medium text-[#475569]">
            <a
              href="#capabilities"
              onClick={(e) => scrollToSection(e, "capabilities")}
              className="hover:text-[#0F172A] transition"
            >
              Capabilities
            </a>
            <a
              href="#sovereignty"
              onClick={(e) => scrollToSection(e, "sovereignty")}
              className="hover:text-[#0F172A] transition"
            >
              Sovereignty
            </a>
            <a
              href="#malaysia-readiness"
              onClick={(e) => scrollToSection(e, "malaysia-readiness")}
              className="hover:text-[#0F172A] transition"
            >
              Malaysia Readiness
            </a>
            <a
              href="#deployment"
              onClick={(e) => scrollToSection(e, "deployment")}
              className="hover:text-[#0F172A] transition"
            >
              Deployment
            </a>
          </nav>

          {/* Right-Aligned CTAs */}
          <div className="flex items-center gap-2.5 shrink-0">
            <a
              href="./vloct-demo-report.html"
              target="_blank"
              rel="noopener noreferrer"
              className="hidden sm:inline-flex items-center rounded-md border border-[#CBD5E1] bg-white px-3 py-1.5 text-xs font-semibold text-[#0F172A] hover:bg-[#F1F5F9] transition"
            >
              View Sample Report
            </a>
            <a
              href="#/demo"
              className="inline-flex items-center gap-1.5 rounded-md bg-[#1E3A8A] px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-[#1E40AF] transition"
            >
              Launch Interactive Demo
              <svg className="h-3.5 w-3.5" viewBox="0 0 16 16" fill="none" aria-hidden="true">
                <path
                  d="M3.5 8H12.5M9 4.5L12.5 8L9 11.5"
                  stroke="currentColor"
                  strokeWidth="1.6"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                />
              </svg>
            </a>
          </div>
        </div>
      </header>

      <main className="flex-1">
        {/* Hero Section — 2-Column Asymmetric Layout */}
        <section className="border-b border-[#E2E8F0] bg-white">
          <div className="mx-auto max-w-[1200px] px-5 sm:px-6 py-12 lg:py-16 grid grid-cols-1 lg:grid-cols-12 gap-10 lg:gap-12 items-center">
            {/* Left Copy Column */}
            <div className="lg:col-span-6 space-y-6">
              <div className="inline-flex items-center gap-2 rounded-full border border-[#BFDBFE] bg-[#EFF6FF] px-3 py-1 text-xs font-semibold text-[#1E3A8A]">
                <span className="h-1.5 w-1.5 rounded-full bg-[#1E3A8A]" />
                Self-Hosted Appliance &middot; Built for Malaysia
              </div>

              <h1 className="font-display text-3xl sm:text-4xl lg:text-[40px] font-bold tracking-tight text-[#0F172A] leading-[1.15]">
                Evidence-Grounded Cyber &amp; AI Governance. Zero Data Egress.
              </h1>

              <p className="text-[15px] leading-relaxed text-[#475569] max-w-xl">
                VLOCT is a self-hosted Docker platform for Malaysian enterprises, GLCs, and
                NACSA-approved auditors to map external attack surfaces, unify Shadow AI
                governance, and generate audit-ready evidence packs—without telemetry leaving your
                infrastructure.
              </p>

              {/* Primary CTAs */}
              <div className="flex flex-wrap items-center gap-3 pt-1">
                <a
                  href="#/demo"
                  className="inline-flex items-center gap-2 rounded-md bg-[#1E3A8A] px-5 py-2.5 text-[13px] font-semibold text-white hover:bg-[#1E40AF] transition"
                >
                  Launch Interactive Demo
                  <svg className="h-4 w-4" viewBox="0 0 16 16" fill="none" aria-hidden="true">
                    <path
                      d="M3.5 8H12.5M9 4.5L12.5 8L9 11.5"
                      stroke="currentColor"
                      strokeWidth="1.6"
                      strokeLinecap="round"
                      strokeLinejoin="round"
                    />
                  </svg>
                </a>
                <a
                  href="./vloct-demo-report.html"
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-2 rounded-md border border-[#CBD5E1] bg-white px-4 py-2.5 text-[13px] font-semibold text-[#0F172A] hover:bg-[#F8FAFC] transition"
                >
                  <svg
                    className="h-4 w-4 text-[#475569]"
                    viewBox="0 0 16 16"
                    fill="none"
                    aria-hidden="true"
                  >
                    <path
                      d="M4 2.5H9.5L12.5 5.5V13.5H4V2.5Z"
                      stroke="currentColor"
                      strokeWidth="1.5"
                      strokeLinejoin="round"
                    />
                    <path
                      d="M9.5 2.5V5.5H12.5"
                      stroke="currentColor"
                      strokeWidth="1.5"
                      strokeLinejoin="round"
                    />
                  </svg>
                  Open Sample Audit Report
                </a>
              </div>

              {/* 3-Item Trust Strip */}
              <div className="pt-2 border-t border-[#E2E8F0] flex flex-wrap items-center gap-x-5 gap-y-2 text-xs font-medium text-[#475569]">
                <span className="inline-flex items-center gap-1.5">
                  <svg
                    className="h-3.5 w-3.5 text-[#065F46]"
                    viewBox="0 0 16 16"
                    fill="none"
                    aria-hidden="true"
                  >
                    <path
                      d="M3.5 8.5L6.5 11.5L12.5 4.5"
                      stroke="currentColor"
                      strokeWidth="1.8"
                      strokeLinecap="round"
                      strokeLinejoin="round"
                    />
                  </svg>
                  100% Air-Gap Capable
                </span>
                <span className="text-[#CBD5E1]" aria-hidden="true">
                  &middot;
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <svg
                    className="h-3.5 w-3.5 text-[#065F46]"
                    viewBox="0 0 16 16"
                    fill="none"
                    aria-hidden="true"
                  >
                    <path
                      d="M3.5 8.5L6.5 11.5L12.5 4.5"
                      stroke="currentColor"
                      strokeWidth="1.8"
                      strokeLinecap="round"
                      strokeLinejoin="round"
                    />
                  </svg>
                  Zero Client App Credentials
                </span>
                <span className="text-[#CBD5E1]" aria-hidden="true">
                  &middot;
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <svg
                    className="h-3.5 w-3.5 text-[#065F46]"
                    viewBox="0 0 16 16"
                    fill="none"
                    aria-hidden="true"
                  >
                    <path
                      d="M3.5 8.5L6.5 11.5L12.5 4.5"
                      stroke="currentColor"
                      strokeWidth="1.8"
                      strokeLinecap="round"
                      strokeLinejoin="round"
                    />
                  </svg>
                  Deterministic by Default
                </span>
              </div>
            </div>

            {/* Right Column — Browser-Framed Live Product Preview Card */}
            <div className="lg:col-span-6">
              <div className="rounded-lg border border-[#CBD5E1] bg-white shadow-sm overflow-hidden">
                {/* Minimal Browser Chrome */}
                <div className="border-b border-[#E2E8F0] bg-[#F8FAFC] px-4 py-2.5 flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2 min-w-0">
                    <div className="flex items-center gap-1.5 shrink-0" aria-hidden="true">
                      <span className="h-2.5 w-2.5 rounded-full bg-[#CBD5E1]" />
                      <span className="h-2.5 w-2.5 rounded-full bg-[#CBD5E1]" />
                      <span className="h-2.5 w-2.5 rounded-full bg-[#CBD5E1]" />
                    </div>
                    <div className="ml-2 rounded border border-[#E2E8F0] bg-white px-2.5 py-0.5 font-mono text-[11px] text-[#475569] truncate">
                      vloct.local / findings-and-coverage
                    </div>
                  </div>
                  <span className="inline-flex items-center gap-1 rounded border border-[#A7F3D0] bg-[#ECFDF5] px-2 py-0.5 text-[10px] font-semibold text-[#065F46] shrink-0">
                    <span className="h-1.5 w-1.5 rounded-full bg-[#065F46]" />
                    Snapshot Verified
                  </span>
                </div>

                {/* Preview Body */}
                <div className="p-4 sm:p-5 space-y-4">
                  {/* Top Context Line */}
                  <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
                    <div className="flex items-center gap-2">
                      <span className="font-semibold text-[#0F172A]">Tenant Alpha Sdn Bhd</span>
                      <span className="text-[#CBD5E1]">|</span>
                      <span className="font-mono text-[#64748B]">
                        Scan {snapshot.hybridScanId.slice(0, 8)}&hellip;
                      </span>
                    </div>
                    <span className="rounded border border-[#BFDBFE] bg-[#EFF6FF] px-2 py-0.5 font-semibold text-[#1E3A8A]">
                      {toolRuns.length} Tools Logged
                    </span>
                  </div>

                  {/* Mini KPI Row (Real Snapshot Metrics) */}
                  <div className="grid grid-cols-4 gap-2">
                    <div className="rounded-md border border-[#E2E8F0] bg-[#F8FAFC] px-2.5 py-2">
                      <div className="text-[10px] font-semibold uppercase tracking-wider text-[#64748B]">
                        Assets
                      </div>
                      <div className="mt-0.5 font-display text-lg font-bold tabular-nums text-[#0F172A]">
                        {totalAssets}
                      </div>
                    </div>
                    <div className="rounded-md border border-[#E2E8F0] bg-[#F8FAFC] px-2.5 py-2">
                      <div className="text-[10px] font-semibold uppercase tracking-wider text-[#64748B]">
                        Findings
                      </div>
                      <div className="mt-0.5 font-display text-lg font-bold tabular-nums text-[#1E3A8A]">
                        {totalFindings}
                      </div>
                    </div>
                    <div className="rounded-md border border-[#FECACA] bg-[#FEF2F2]/70 px-2.5 py-2">
                      <div className="text-[10px] font-semibold uppercase tracking-wider text-[#991B1B]">
                        Shadow AI
                      </div>
                      <div className="mt-0.5 font-display text-lg font-bold tabular-nums text-[#991B1B]">
                        {shadowAiFindings}
                      </div>
                    </div>
                    <div className="rounded-md border border-[#FDE68A] bg-[#FFFBEB]/70 px-2.5 py-2">
                      <div className="text-[10px] font-semibold uppercase tracking-wider text-[#92400E]">
                        Not-Assessed
                      </div>
                      <div className="mt-0.5 font-display text-lg font-bold tabular-nums text-[#92400E]">
                        {notAssessedItems.length}
                      </div>
                    </div>
                  </div>

                  {/* Primary Highlighted Finding: HIGH Unauthenticated Ollama Shadow AI */}
                  {ollamaFinding && (
                    <div className="rounded-md border border-[#FECACA] bg-[#FEF2F2]/40 p-3.5 space-y-2">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="inline-block rounded border border-[#FECACA] bg-[#FEF2F2] px-2 py-0.5 text-[10px] font-bold uppercase tracking-wider text-[#991B1B]">
                            {ollamaFinding.severity}
                          </span>
                          <span className="inline-block rounded border border-[#FDE68A] bg-[#FFFBEB] px-2 py-0.5 text-[10px] font-semibold text-[#92400E]">
                            Shadow AI &middot; Inference
                          </span>
                          <span className="inline-block rounded border border-[#CBD5E1] bg-[#F1F5F9] px-2 py-0.5 font-mono text-[10px] text-[#334155]">
                            {ollamaFinding.cwe_id || "CWE-306"}
                          </span>
                        </div>
                        <span className="inline-flex items-center gap-1 text-[10px] font-semibold text-[#065F46]">
                          <span className="h-1.5 w-1.5 rounded-full bg-[#065F46]" />
                          Integrity Verified
                        </span>
                      </div>

                      <div className="font-display text-[13px] font-bold text-[#0F172A] leading-snug">
                        {ollamaFinding.title}
                      </div>

                      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
                        <code className="font-mono text-[#334155]">
                          {ollamaFinding.hostname}:{ollamaFinding.port}
                          {ollamaFinding.normalized_endpoint}
                        </code>
                        <span className="inline-flex items-center gap-1 rounded border border-[#E2E8F0] bg-white px-2 py-0.5 font-mono text-[10px] text-[#475569]">
                          <span className="text-[#64748B]">SHA-256:</span>
                          <span className="text-[#0F172A] font-medium">
                            {truncateHash(ollamaFinding.latest_evidence_sha256_hash)}
                          </span>
                        </span>
                      </div>
                    </div>
                  )}

                  {/* Secondary Observed Finding Row */}
                  {secondaryFinding && (
                    <div className="rounded-md border border-[#E2E8F0] bg-white px-3.5 py-2.5 flex flex-wrap items-center justify-between gap-2">
                      <div className="min-w-0">
                        <div className="flex items-center gap-2">
                          <span className="inline-block rounded border border-[#CBD5E1] bg-[#F1F5F9] px-1.5 py-0.5 text-[10px] font-bold uppercase text-[#334155]">
                            {secondaryFinding.severity}
                          </span>
                          <span className="text-xs font-semibold text-[#0F172A] truncate">
                            {secondaryFinding.title}
                          </span>
                        </div>
                        <div className="mt-1 font-mono text-[10px] text-[#64748B] truncate">
                          {secondaryFinding.hostname}:{secondaryFinding.port}
                          {secondaryFinding.normalized_endpoint}
                        </div>
                      </div>
                      <span className="font-mono text-[10px] text-[#64748B] shrink-0">
                        {truncateHash(secondaryFinding.latest_evidence_sha256_hash)}
                      </span>
                    </div>
                  )}

                  {/* Mandatory Coverage & Not-Assessed Footer Bar */}
                  <div className="rounded-md border border-[#E2E8F0] bg-[#F8FAFC] px-3.5 py-2.5 flex flex-wrap items-center justify-between gap-2 text-[11px]">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="inline-flex items-center rounded border border-[#FDE68A] bg-[#FFFBEB] px-2 py-0.5 text-[10px] font-semibold text-[#92400E]">
                        Not-Assessed Ledger: {notAssessedItems.length}
                      </span>
                      <span className="text-[#475569]">
                        Explicitly logged ({notAssessedTools.join(", ")})
                      </span>
                    </div>
                    <span className="font-mono text-[10px] text-[#64748B]">
                      AI Register: {aiRegisterSummary.total} ({aiRegisterSummary.unverified}{" "}
                      unverified)
                    </span>
                  </div>

                  {/* Interactive Preview Link */}
                  <div className="pt-1 flex items-center justify-between text-xs">
                    <span className="text-[#64748B]">
                      Real scan data from isolated demo targets
                    </span>
                    <a
                      href="#/demo"
                      className="font-semibold text-[#1E3A8A] hover:text-[#1E40AF] inline-flex items-center gap-1"
                    >
                      Inspect in Live Demo &rarr;
                    </a>
                  </div>
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* Three Core Pillars Grid */}
        <section id="capabilities" className="scroll-mt-20 py-14 lg:py-16 border-b border-[#E2E8F0]">
          <div className="mx-auto max-w-[1200px] px-5 sm:px-6">
            <div className="max-w-2xl">
              <div className="text-[11px] font-semibold uppercase tracking-wider text-[#1E3A8A]">
                Core Capabilities
              </div>
              <h2 className="mt-1.5 font-display text-2xl sm:text-[26px] font-bold tracking-tight text-[#0F172A]">
                Built for Auditability, Not Black-Box Risk Scores
              </h2>
              <p className="mt-2 text-sm text-[#475569]">
                Every scan enforces strict network isolation, cryptographic evidence integrity, and
                transparent coverage boundaries from discovery to board reporting.
              </p>
            </div>

            <div className="mt-8 grid grid-cols-1 md:grid-cols-3 gap-5">
              {/* Pillar 1 */}
              <article className="rounded-lg border border-[#E2E8F0] bg-white p-6 flex flex-col justify-between">
                <div>
                  <div className="inline-flex h-9 w-9 items-center justify-center rounded-md border border-[#BFDBFE] bg-[#EFF6FF] text-[#1E3A8A]">
                    <svg className="h-5 w-5" viewBox="0 0 20 20" fill="none" aria-hidden="true">
                      <path
                        d="M10 2.5L16.5 5.5V9.75C16.5 13.75 13.75 16.65 10 17.75C6.25 16.65 3.5 13.75 3.5 9.75V5.5L10 2.5Z"
                        stroke="currentColor"
                        strokeWidth="1.6"
                        strokeLinejoin="round"
                      />
                      <path
                        d="M7.25 10L9.1 11.85L12.75 8.2"
                        stroke="currentColor"
                        strokeWidth="1.6"
                        strokeLinecap="round"
                        strokeLinejoin="round"
                      />
                    </svg>
                  </div>
                  <h3 className="mt-4 font-display text-base font-bold text-[#0F172A]">
                    Network-Isolated Deterministic Scanning
                  </h3>
                  <p className="mt-2 text-[13px] leading-relaxed text-[#475569]">
                    8-tool lean engine running sequentially on an egress-only{" "}
                    <code className="font-mono text-xs text-[#0F172A]">scan-net</code> with zero
                    database credentials, non-root read-only containers, and fail-closed scope
                    authorization.
                  </p>
                </div>
                <div className="mt-5 pt-4 border-t border-[#E2E8F0] flex flex-wrap gap-1.5">
                  {[
                    "subfinder",
                    "dnsx",
                    "cdncheck",
                    "checkdmarc",
                    "naabu",
                    "tlsx",
                    "httpx",
                    "nuclei",
                  ].map((tool) => (
                    <span
                      key={tool}
                      className="rounded border border-[#E2E8F0] bg-[#F8FAFC] px-1.5 py-0.5 font-mono text-[10px] text-[#334155]"
                    >
                      {tool}
                    </span>
                  ))}
                </div>
              </article>

              {/* Pillar 2 */}
              <article className="rounded-lg border border-[#E2E8F0] bg-white p-6 flex flex-col justify-between">
                <div>
                  <div className="inline-flex h-9 w-9 items-center justify-center rounded-md border border-[#BFDBFE] bg-[#EFF6FF] text-[#1E3A8A]">
                    <svg className="h-5 w-5" viewBox="0 0 20 20" fill="none" aria-hidden="true">
                      <rect
                        x="3.5"
                        y="3"
                        width="13"
                        height="14"
                        rx="1.5"
                        stroke="currentColor"
                        strokeWidth="1.6"
                      />
                      <path
                        d="M6.5 7H13.5M6.5 10H13.5M6.5 13H10.5"
                        stroke="currentColor"
                        strokeWidth="1.6"
                        strokeLinecap="round"
                      />
                    </svg>
                  </div>
                  <h3 className="mt-4 font-display text-base font-bold text-[#0F172A]">
                    Mandatory Coverage &amp; Chain of Custody
                  </h3>
                  <p className="mt-2 text-[13px] leading-relaxed text-[#475569]">
                    Every finding carries a SHA-256 integrity hash, offline CISA KEV/EPSS
                    enrichment, and an explicit{" "}
                    <strong className="font-semibold text-[#0F172A]">Not-Assessed</strong> ledger so
                    skipped, timed-out, or CDN-fronted assets never masquerade as &ldquo;100%
                    secure.&rdquo;
                  </p>
                </div>
                <div className="mt-5 pt-4 border-t border-[#E2E8F0] flex flex-wrap gap-1.5 text-[10px] font-semibold">
                  <span className="rounded border border-[#A7F3D0] bg-[#ECFDF5] px-2 py-0.5 text-[#065F46]">
                    SHA-256 Evidence Hash
                  </span>
                  <span className="rounded border border-[#CBD5E1] bg-[#F1F5F9] px-2 py-0.5 text-[#334155]">
                    Offline KEV / EPSS
                  </span>
                  <span className="rounded border border-[#FDE68A] bg-[#FFFBEB] px-2 py-0.5 text-[#92400E]">
                    Not-Assessed Ledger
                  </span>
                </div>
              </article>

              {/* Pillar 3 */}
              <article className="rounded-lg border border-[#E2E8F0] bg-white p-6 flex flex-col justify-between">
                <div>
                  <div className="inline-flex h-9 w-9 items-center justify-center rounded-md border border-[#BFDBFE] bg-[#EFF6FF] text-[#1E3A8A]">
                    <svg className="h-5 w-5" viewBox="0 0 20 20" fill="none" aria-hidden="true">
                      <rect
                        x="3"
                        y="3.5"
                        width="6"
                        height="5.5"
                        rx="1"
                        stroke="currentColor"
                        strokeWidth="1.6"
                      />
                      <rect
                        x="11"
                        y="3.5"
                        width="6"
                        height="5.5"
                        rx="1"
                        stroke="currentColor"
                        strokeWidth="1.6"
                      />
                      <rect
                        x="3"
                        y="11"
                        width="14"
                        height="5.5"
                        rx="1"
                        stroke="currentColor"
                        strokeWidth="1.6"
                      />
                    </svg>
                  </div>
                  <h3 className="mt-4 font-display text-base font-bold text-[#0F172A]">
                    Hybrid AI Asset Governance Register
                  </h3>
                  <p className="mt-2 text-[13px] leading-relaxed text-[#475569]">
                    Automatically flags externally exposed Shadow AI endpoints (
                    <code className="font-mono text-xs text-[#0F172A]">nuclei_auto</code>) alongside
                    declared internal and SaaS AI tools via manual registration or formula-safe CSV
                    import in one unified board-ready inventory.
                  </p>
                </div>
                <div className="mt-5 pt-4 border-t border-[#E2E8F0] flex flex-wrap gap-1.5 text-[10px] font-semibold">
                  <span className="rounded border border-[#FECACA] bg-[#FEF2F2] px-2 py-0.5 text-[#991B1B]">
                    Shadow AI Auto-Discovery
                  </span>
                  <span className="rounded border border-[#CBD5E1] bg-[#F1F5F9] px-2 py-0.5 text-[#334155]">
                    Formula-Safe CSV Import
                  </span>
                </div>
              </article>
            </div>
          </div>
        </section>

        {/* Sovereign Architecture Strip — Deterministic vs. Optional Hybrid LLM */}
        <section id="sovereignty" className="scroll-mt-20 py-14 lg:py-16 bg-white border-b border-[#E2E8F0]">
          <div className="mx-auto max-w-[1200px] px-5 sm:px-6">
            <div className="max-w-2xl">
              <div className="text-[11px] font-semibold uppercase tracking-wider text-[#1E3A8A]">
                Sovereign Architecture
              </div>
              <h2 className="mt-1.5 font-display text-2xl sm:text-[26px] font-bold tracking-tight text-[#0F172A]">
                Zero-LLM by Default. Optional Sovereign AI Triage.
              </h2>
              <p className="mt-2 text-sm text-[#475569]">
                Operate completely offline without an LLM, or connect your own in-country
                OpenAI-compatible inference server behind strict validation and redaction controls.
              </p>
            </div>

            <div className="mt-8 grid grid-cols-1 md:grid-cols-2 gap-6">
              {/* Deterministic Card */}
              <div className="rounded-lg border border-[#E2E8F0] bg-[#F8FAFC] p-6 flex flex-col justify-between">
                <div>
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="rounded border border-[#CBD5E1] bg-white px-2.5 py-0.5 text-[11px] font-semibold text-[#334155]">
                      Default Mode
                    </span>
                    <span className="font-mono text-[11px] text-[#64748B]">
                      8&ndash;16 GB RAM Linux Host
                    </span>
                  </div>
                  <h3 className="mt-4 font-display text-lg font-bold text-[#0F172A]">
                    Zero-LLM Deterministic Mode (Default)
                  </h3>
                  <p className="mt-2 text-[13px] leading-relaxed text-[#475569]">
                    Full print-ready HTML and JSON audit packs generated with zero AI dependencies.
                    Backed by a Git-versioned Malaysian regulatory catalog and PostgreSQL 16 (
                    <code className="font-mono text-xs text-[#0F172A]">SKIP LOCKED</code>) queue—no
                    Redis, no GPU, no external API calls.
                  </p>
                </div>
                <ul className="mt-5 pt-4 border-t border-[#E2E8F0] space-y-2 text-xs text-[#334155]">
                  <li className="flex items-start gap-2">
                    <span className="mt-1 h-1.5 w-1.5 rounded-full bg-[#1E3A8A] shrink-0" />
                    <span>
                      Complete 4-tier non-conclusive HTML &amp; JSON audit packs with zero LLM
                      runtime required.
                    </span>
                  </li>
                  <li className="flex items-start gap-2">
                    <span className="mt-1 h-1.5 w-1.5 rounded-full bg-[#1E3A8A] shrink-0" />
                    <span>
                      Reproducible deterministic explanations, remediation guidance, and regulatory
                      references.
                    </span>
                  </li>
                  <li className="flex items-start gap-2">
                    <span className="mt-1 h-1.5 w-1.5 rounded-full bg-[#1E3A8A] shrink-0" />
                    <span>
                      Supports both connected cloud-VM scanning and offline air-gapped feed imports.
                    </span>
                  </li>
                </ul>
              </div>

              {/* Optional Sovereign LLM Card */}
              <div className="rounded-lg border border-[#BFDBFE] bg-[#EFF6FF]/40 p-6 flex flex-col justify-between">
                <div>
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="rounded border border-[#A7F3D0] bg-[#ECFDF5] px-2.5 py-0.5 text-[11px] font-semibold text-[#065F46]">
                      Optional Hybrid Mode
                    </span>
                    <span className="font-mono text-[11px] text-[#1E3A8A]">
                      OpenAI-Compatible Endpoint
                    </span>
                  </div>
                  <h3 className="mt-4 font-display text-lg font-bold text-[#0F172A]">
                    Optional Sovereign LLM Triage
                  </h3>
                  <p className="mt-2 text-[13px] leading-relaxed text-[#475569]">
                    Connects to any self-hosted or in-country OpenAI-compatible endpoint with
                    automatic PII/secret redaction, prompt-injection escaping, strict{" "}
                    <code className="font-mono text-xs text-[#0F172A]">finding_id</code>{" "}
                    validation, and a per-scan Triage Audit Log.
                  </p>
                </div>
                <ul className="mt-5 pt-4 border-t border-[#BFDBFE] space-y-2 text-xs text-[#334155]">
                  <li className="flex items-start gap-2">
                    <span className="mt-1 h-1.5 w-1.5 rounded-full bg-[#065F46] shrink-0" />
                    <span>
                      AI writes plain-language explanations only—never altering counts, dates,
                      severities, or CVE IDs.
                    </span>
                  </li>
                  <li className="flex items-start gap-2">
                    <span className="mt-1 h-1.5 w-1.5 rounded-full bg-[#065F46] shrink-0" />
                    <span>
                      Fail-closed validator rejects hallucinated IDs, cross-tenant references, or
                      conclusive legal verdicts.
                    </span>
                  </li>
                  <li className="flex items-start gap-2">
                    <span className="mt-1 h-1.5 w-1.5 rounded-full bg-[#065F46] shrink-0" />
                    <span>
                      Every triage run records provider, model, redaction counts, and rejection
                      reasons per scan.
                    </span>
                  </li>
                </ul>
              </div>
            </div>
          </div>
        </section>

        {/* Malaysia Regulatory Readiness Matrix */}
        <section
          id="malaysia-readiness"
          className="scroll-mt-20 py-14 lg:py-16 border-b border-[#E2E8F0]"
        >
          <div className="mx-auto max-w-[1200px] px-5 sm:px-6">
            <div className="max-w-2xl">
              <div className="text-[11px] font-semibold uppercase tracking-wider text-[#1E3A8A]">
                Malaysia Regulatory Readiness Matrix
              </div>
              <h2 className="mt-1.5 font-display text-2xl sm:text-[26px] font-bold tracking-tight text-[#0F172A]">
                Legally Disciplined Reference Partitioning
              </h2>
              <p className="mt-2 text-sm text-[#475569]">
                VLOCT strictly separates enacted statutes, published national governance policies,
                and proposed bills—so technical findings never overstate legal conclusions.
              </p>
            </div>

            <div className="mt-8 grid grid-cols-1 md:grid-cols-3 gap-5">
              {/* Column 1: Existing Binding Law */}
              <div className="rounded-lg border border-[#E2E8F0] bg-white p-6">
                <span className="inline-block rounded border border-[#BFDBFE] bg-[#EFF6FF] px-2.5 py-0.5 text-[11px] font-semibold text-[#1E3A8A]">
                  Existing Binding Law
                </span>
                <ul className="mt-4 space-y-3.5 text-[13px]">
                  <li className="border-b border-[#E2E8F0] pb-3">
                    <div className="font-semibold text-[#0F172A]">
                      Cyber Security Act 2024 (Act 854)
                    </div>
                    <p className="mt-0.5 text-xs text-[#475569]">
                      NCII risk assessment evidence and NACSA-approved audit support.
                    </p>
                  </li>
                  <li className="border-b border-[#E2E8F0] pb-3">
                    <div className="font-semibold text-[#0F172A]">
                      PDPA 2010 &amp; Amendment Act 2024 (Act A1727)
                    </div>
                    <p className="mt-0.5 text-xs text-[#475569]">
                      Security principle indicators supporting DPO review; exposure is never equated
                      to a statutory breach.
                    </p>
                  </li>
                  <li>
                    <div className="font-semibold text-[#0F172A]">
                      Computer Crimes Act 1997 (Act 563)
                    </div>
                    <p className="mt-0.5 text-xs text-[#475569]">
                      Enforced fail-closed scope authorization and ownership verification before any
                      active probe runs.
                    </p>
                  </li>
                </ul>
              </div>

              {/* Column 2: Published Policy & Governance */}
              <div className="rounded-lg border border-[#E2E8F0] bg-white p-6">
                <span className="inline-block rounded border border-[#A7F3D0] bg-[#ECFDF5] px-2.5 py-0.5 text-[11px] font-semibold text-[#065F46]">
                  Published Policy &amp; Governance
                </span>
                <ul className="mt-4 space-y-3.5 text-[13px]">
                  <li className="border-b border-[#E2E8F0] pb-3">
                    <div className="font-semibold text-[#0F172A]">
                      MCCG 2021 (Practices 10.1 &amp; 10.2)
                    </div>
                    <p className="mt-0.5 text-xs text-[#475569]">
                      Board-level risk management and internal control visibility for Bursa PLCs and
                      GLCs.
                    </p>
                  </li>
                  <li className="border-b border-[#E2E8F0] pb-3">
                    <div className="font-semibold text-[#0F172A]">
                      National Guidelines on AI Governance &amp; Ethics (AIGE 2024)
                    </div>
                    <p className="mt-0.5 text-xs text-[#475569]">
                      Accountability, robustness, security, and transparency alignment for deployed
                      AI services.
                    </p>
                  </li>
                  <li>
                    <div className="font-semibold text-[#0F172A]">
                      AI Nation 2030 (Enabler E14)
                    </div>
                    <p className="mt-0.5 text-xs text-[#475569]">
                      Corporate AI inventory visibility and governance register oversight.
                    </p>
                  </li>
                </ul>
              </div>

              {/* Column 3: Forward Readiness */}
              <div className="rounded-lg border border-[#E2E8F0] bg-white p-6 flex flex-col justify-between">
                <div>
                  <span className="inline-block rounded border border-[#FDE68A] bg-[#FFFBEB] px-2.5 py-0.5 text-[11px] font-semibold text-[#92400E]">
                    Forward Readiness (Principle-Level Only)
                  </span>
                  <div className="mt-4 space-y-3">
                    <div>
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-semibold text-[13px] text-[#0F172A]">
                          Proposed Malaysia AI Governance Bill (2027)
                        </span>
                      </div>
                      <div className="mt-1.5">
                        <span className="inline-block rounded border border-[#FDE68A] bg-[#FFFBEB] px-2 py-0.5 font-mono text-[10px] font-semibold text-[#92400E]">
                          Status: Proposed &middot; Not Yet Enacted
                        </span>
                      </div>
                      <p className="mt-2.5 text-xs leading-relaxed text-[#475569]">
                        Mapped strictly at principle level for forward-looking AI inventory,
                        ownership, and access governance readiness. Enforced in the catalog schema
                        with <code className="font-mono text-[11px] text-[#0F172A]">effective_date = null</code>{" "}
                        until formally enacted into law.
                      </p>
                    </div>
                  </div>
                </div>
                <div className="mt-5 pt-3.5 border-t border-[#E2E8F0] text-[11px] text-[#64748B]">
                  Catalog version:{" "}
                  <code className="font-mono text-[#0F172A]">
                    {hybridReport?.provenance.catalog_version || "malaysia_regulatory_v1.0.0"}
                  </code>
                </div>
              </div>
            </div>

            {/* Compact Hairline Legal Note */}
            <div className="mt-6 rounded-md border border-[#FDE68A] border-l-[3px] border-l-[#D97706] bg-[#FFFBEB] px-4 py-3 text-xs leading-relaxed text-[#92400E]">
              <strong className="font-semibold">Non-Conclusive Legal Framing:</strong> VLOCT is
              self-hosted assessment and governance software operated by the client or their
              appointed auditor; automated technical observations are non-conclusive and require
              human DPO and qualified Malaysian legal counsel sign-off.
            </div>
          </div>
        </section>

        {/* Self-Hosted Evaluation CTA */}
        <section id="deployment" className="scroll-mt-20 py-14 lg:py-16">
          <div className="mx-auto max-w-[1200px] px-5 sm:px-6">
            <div className="rounded-lg border border-[#CBD5E1] bg-white p-7 sm:p-10">
              <div className="max-w-2xl">
                <div className="text-[11px] font-semibold uppercase tracking-wider text-[#1E3A8A]">
                  Self-Hosted Deployment
                </div>
                <h2 className="mt-1.5 font-display text-2xl sm:text-[26px] font-bold tracking-tight text-[#0F172A]">
                  Evaluate VLOCT on Your Own Infrastructure
                </h2>
                <p className="mt-2 text-sm text-[#475569]">
                  Run the full Docker Compose appliance inside your own VPC or air-gapped host with
                  zero external SaaS dependencies.
                </p>
              </div>

              {/* 3-Step Self-Hosted Trial */}
              <div className="mt-7 grid grid-cols-1 md:grid-cols-3 gap-4">
                <div className="rounded-md border border-[#E2E8F0] bg-[#F8FAFC] p-4">
                  <div className="font-mono text-[11px] font-semibold text-[#1E3A8A]">STEP 01</div>
                  <div className="mt-1 font-display text-sm font-bold text-[#0F172A]">
                    Deploy Docker Appliance
                  </div>
                  <p className="mt-1 text-xs text-[#475569]">
                    Launch isolated PostgreSQL 16, API, unprivileged Nginx UI, and zero-DB{" "}
                    <code className="font-mono text-[11px]">scanner-worker</code> on an 8&ndash;16
                    GB Linux host.
                  </p>
                </div>

                <div className="rounded-md border border-[#E2E8F0] bg-[#F8FAFC] p-4">
                  <div className="font-mono text-[11px] font-semibold text-[#1E3A8A]">STEP 02</div>
                  <div className="mt-1 font-display text-sm font-bold text-[#0F172A]">
                    Verify Owned Scope
                  </div>
                  <p className="mt-1 text-xs text-[#475569]">
                    Confirm domain ownership via DNS TXT, HTTP file challenge, or documented
                    attestation before any scan executes.
                  </p>
                </div>

                <div className="rounded-md border border-[#E2E8F0] bg-[#F8FAFC] p-4">
                  <div className="font-mono text-[11px] font-semibold text-[#1E3A8A]">STEP 03</div>
                  <div className="mt-1 font-display text-sm font-bold text-[#0F172A]">
                    Export HTML / JSON Evidence Pack
                  </div>
                  <p className="mt-1 text-xs text-[#475569]">
                    Generate print-ready EN HTML and structured JSON reports with SHA-256 chain of
                    custody and Coverage &amp; Not-Assessed logs.
                  </p>
                </div>
              </div>

              {/* Action Buttons */}
              <div className="mt-7 flex flex-wrap items-center gap-3">
                <a
                  href="#/demo"
                  className="inline-flex items-center gap-2 rounded-md bg-[#1E3A8A] px-5 py-2.5 text-[13px] font-semibold text-white hover:bg-[#1E40AF] transition"
                >
                  Explore the Interactive Demo
                  <svg className="h-4 w-4" viewBox="0 0 16 16" fill="none" aria-hidden="true">
                    <path
                      d="M3.5 8H12.5M9 4.5L12.5 8L9 11.5"
                      stroke="currentColor"
                      strokeWidth="1.6"
                      strokeLinecap="round"
                      strokeLinejoin="round"
                    />
                  </svg>
                </a>
                <a
                  href="./vloct-demo-report.html"
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center rounded-md border border-[#CBD5E1] bg-white px-4 py-2.5 text-[13px] font-semibold text-[#0F172A] hover:bg-[#F8FAFC] transition"
                >
                  Download Sample HTML Pack
                </a>
                <a
                  href="./vloct-demo-report.json"
                  download="vloct-demo-report.json"
                  className="inline-flex items-center rounded-md border border-[#CBD5E1] bg-white px-4 py-2.5 text-[13px] font-semibold text-[#0F172A] hover:bg-[#F8FAFC] transition"
                >
                  Download Sample JSON Pack
                </a>
              </div>
            </div>
          </div>
        </section>
      </main>

      {/* Minimal Footer */}
      <footer className="border-t border-[#E2E8F0] bg-white">
        <div className="mx-auto max-w-[1200px] px-5 sm:px-6 py-5 flex flex-wrap items-center justify-between gap-3 text-xs text-[#64748B]">
          <div className="font-medium text-[#475569]">
            VLOCT &mdash; Sovereign Cybersecurity &amp; AI Governance (v1.0 Malaysia)
          </div>
          <div>Non-Conclusive Evidence Software &middot; Self-Hosted Appliance</div>
        </div>
      </footer>
    </div>
  );
};

export default LandingPage;
