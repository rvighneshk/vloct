import React from "react";
import rawSnapshot from "../demo/snapshot.json";
import type { StaticDemoSnapshot } from "../demo/demoProvider";
import { formatCweId } from "../utils/formatters";

const snapshot = rawSnapshot as unknown as StaticDemoSnapshot;
const hybridFindings = snapshot.findingsByScanId[snapshot.hybridScanId] || [];

const ollamaFinding =
  hybridFindings.find((f) => f.check_id === "ai-ollama-unauth-api") || hybridFindings[0];

const heroCwe = formatCweId(ollamaFinding?.cwe_id || "CWE-306");
const heroEndpoint = ollamaFinding
  ? `${ollamaFinding.hostname}:${ollamaFinding.port}${ollamaFinding.normalized_endpoint}`
  : "demo-shadow-ai:11434/api/tags";

function truncateHash(hash?: string | null): string {
  if (!hash) return "0647f3f826031da5...bcb8d2b2";
  if (hash.length <= 27) return hash;
  return `${hash.slice(0, 16)}...${hash.slice(-8)}`;
}

const heroHash = truncateHash(ollamaFinding?.latest_evidence_sha256_hash);

function scrollToSection(e: React.MouseEvent<HTMLAnchorElement>, sectionId: string) {
  e.preventDefault();
  const el = document.getElementById(sectionId);
  if (el) {
    el.scrollIntoView({ behavior: "smooth", block: "start" });
  }
}

export const LandingPage: React.FC = () => {
  return (
    <div className="min-h-screen bg-[#050811] text-[#E2E8F0] flex flex-col">
      {/* Sticky Top Navbar */}
      <header className="sticky top-0 z-30 bg-[#050811]/85 backdrop-blur-md border-b border-white/[0.08]">
        <div className="mx-auto max-w-[1200px] px-5 sm:px-6 h-16 flex items-center justify-between gap-4">
          {/* Pure Typographic Wordmark */}
          <a
            href="#/"
            onClick={(e) => {
              e.preventDefault();
              window.scrollTo({ top: 0, behavior: "smooth" });
            }}
            className="font-display text-xl font-extrabold tracking-tight text-[#F8FAFC] shrink-0 hover:opacity-90 transition"
          >
            VLOCT
          </a>

          {/* Center Frosted Pill Nav */}
          <nav
            aria-label="Primary sections"
            className="hidden md:flex items-center gap-1 rounded-full bg-white/[0.04] border border-white/[0.08] px-2 py-1"
          >
            {[
              { id: "overview", label: "Overview" },
              { id: "capabilities", label: "Capabilities" },
              { id: "compliance", label: "Compliance" },
              { id: "architecture", label: "Architecture" },
            ].map((item) => (
              <a
                key={item.id}
                href={`#${item.id}`}
                onClick={(e) => scrollToSection(e, item.id)}
                className="rounded-full px-3.5 py-1.5 text-sm font-medium text-slate-300 hover:text-white hover:bg-white/[0.06] transition"
              >
                {item.label}
              </a>
            ))}
          </nav>

          {/* Right CTAs */}
          <div className="flex items-center gap-4 shrink-0">
            <a
              href="./vloct-demo-report.html"
              target="_blank"
              rel="noopener noreferrer"
              className="hidden sm:inline-block text-sm font-medium text-slate-300 hover:text-white transition"
            >
              Sample Report
            </a>
            <a
              href="#/demo"
              className="inline-flex items-center rounded-full bg-white px-4 py-1.5 text-sm font-semibold text-[#050811] hover:bg-slate-200 transition"
            >
              Launch Demo
            </a>
          </div>
        </div>
      </header>

      <main className="flex-1">
        {/* Hero Section: Sovereign Aurora Asymmetric 2-Column */}
        <section id="overview" className="aurora-hero-backdrop scroll-mt-16">
          {/* Pure-CSS Radial Aurora + Fluted Glass Streaks */}
          <div className="pointer-events-none absolute inset-0 aurora-glow-layer" aria-hidden="true" />
          <div className="pointer-events-none absolute inset-0 aurora-fluted-glass" aria-hidden="true" />
          <div
            className="pointer-events-none absolute inset-x-0 bottom-0 h-28 bg-gradient-to-t from-[#050811] to-transparent"
            aria-hidden="true"
          />

          <div className="relative mx-auto max-w-[1200px] px-5 sm:px-6 py-16 sm:py-20 lg:py-24 grid grid-cols-1 lg:grid-cols-12 gap-12 lg:gap-10 items-center">
            {/* Left Column */}
            <div className="lg:col-span-6 space-y-6">
              <div className="inline-flex items-center rounded-full border border-blue-500/30 bg-blue-950/60 px-3.5 py-1 text-xs font-semibold tracking-wider uppercase text-blue-200">
                SELF-HOSTED APPLIANCE | MALAYSIA ACT 854 READY
              </div>

              <h1 className="font-display text-4xl sm:text-5xl font-bold tracking-tight text-white leading-[1.08]">
                Sovereign Cyber &amp; AI Governance.
              </h1>

              <p className="text-base leading-relaxed text-slate-300 max-w-lg">
                Self-hosted, evidence-grounded attack surface mapping and Shadow AI governance for
                regulated enterprises, with zero telemetry and zero data egress.
              </p>

              <div className="flex flex-wrap items-center gap-3 pt-1">
                <a
                  href="#/demo"
                  className="inline-flex items-center rounded-full bg-blue-600 hover:bg-blue-500 text-white px-6 py-3 text-sm font-semibold transition shadow-lg shadow-blue-950/40"
                >
                  Launch Interactive Demo
                </a>
                <a
                  href="./vloct-demo-report.html"
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center rounded-full border border-white/[0.14] bg-white/[0.05] hover:bg-white/[0.09] px-5 py-3 text-sm font-semibold text-slate-100 backdrop-blur-md transition"
                >
                  Open Sample Report
                </a>
              </div>

              {/* Clean Border/Background Capability Pills */}
              <div className="pt-2 flex flex-wrap items-center gap-2.5 text-xs text-slate-200">
                {["Zero-LLM Baseline", "Air-Gapped Capable", "Full Cryptographic Proof"].map(
                  (label) => (
                    <span
                      key={label}
                      className="inline-flex items-center rounded-md border border-white/[0.12] bg-white/[0.05] px-3 py-1.5 text-xs font-medium text-slate-200"
                    >
                      {label}
                    </span>
                  )
                )}
              </div>
            </div>

            {/* Right Column: Cleanly Stacked Frosted Glass Evidence Cards (Zero Vertical Overlap) */}
            <div className="lg:col-span-6 relative lg:pl-4">
              <div className="mx-auto max-w-[520px] flex flex-col gap-4">
                {/* Top Card: Shadow AI Exposure: HIGH */}
                <div className="w-full rounded-2xl bg-white/[0.05] backdrop-blur-xl border border-white/[0.12] p-5 sm:p-6 shadow-2xl">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="inline-flex items-center rounded-full bg-red-500/15 border border-red-500/30 px-2.5 py-0.5 text-xs font-semibold uppercase tracking-wider text-red-400">
                      HIGH RISK
                    </span>
                    <span className="rounded-md bg-white/[0.07] border border-white/[0.12] px-2.5 py-0.5 font-mono text-xs font-medium text-slate-200">
                      {heroCwe}
                    </span>
                  </div>

                  <h2 className="mt-4 font-display text-lg font-bold tracking-tight text-white">
                    Shadow AI Exposure: HIGH
                  </h2>

                  <div className="mt-4 space-y-2.5 text-sm">
                    <div className="flex flex-wrap items-baseline justify-between gap-2 border-b border-white/[0.08] pb-2.5">
                      <span className="text-slate-300">Endpoint</span>
                      <code className="font-mono text-xs text-slate-100 break-all">
                        {heroEndpoint}
                      </code>
                    </div>
                    <div className="flex flex-wrap items-baseline justify-between gap-2">
                      <span className="text-slate-300">Service</span>
                      <span className="font-medium text-slate-100">Unauthenticated Ollama API</span>
                    </div>
                  </div>

                  {/* Exposure Severity Bar */}
                  <div className="mt-5">
                    <div className="flex items-center justify-between text-xs uppercase tracking-wider text-slate-300 mb-2">
                      <span>Exposure Severity</span>
                      <span className="font-mono font-semibold text-red-400">HIGH</span>
                    </div>
                    <div className="h-2 w-full rounded-full bg-white/[0.08] overflow-hidden">
                      <div className="h-full w-4/5 rounded-full bg-gradient-to-r from-red-500/85 to-red-400" />
                    </div>
                  </div>
                </div>

                {/* Bottom Card: SHA-256 Evidence Verified (Subtle Horizontal Offset, Zero Collision) */}
                <div className="w-full sm:w-[92%] sm:self-end rounded-2xl bg-[#0B0F19]/90 backdrop-blur-xl border border-white/[0.12] p-5 shadow-2xl">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2.5">
                      <span className="inline-flex h-7 w-7 items-center justify-center rounded-full bg-emerald-500/15 border border-emerald-500/30 text-emerald-400 shrink-0">
                        <svg
                          className="h-4 w-4"
                          viewBox="0 0 16 16"
                          fill="none"
                          aria-hidden="true"
                        >
                          <path
                            d="M8 1.75L13 4.25V7.75C13 10.9 10.9 13.2 8 14.25C5.1 13.2 3 10.9 3 7.75V4.25L8 1.75Z"
                            stroke="currentColor"
                            strokeWidth="1.5"
                            strokeLinejoin="round"
                          />
                        </svg>
                      </span>
                      <div>
                        <div className="font-display text-sm font-bold text-white leading-tight">
                          SHA-256 Evidence Verified
                        </div>
                        <div className="text-xs text-slate-300 mt-0.5">
                          Cryptographic Chain of Custody
                        </div>
                      </div>
                    </div>
                    <span className="inline-flex items-center rounded-full bg-emerald-500/15 border border-emerald-500/30 px-2.5 py-0.5 text-xs font-semibold text-emerald-300 shrink-0">
                      Verified Evidence Pack
                    </span>
                  </div>

                  <div className="mt-3.5 rounded-lg bg-white/[0.04] border border-white/[0.08] px-3 py-2 font-mono text-xs text-slate-100 tabular-nums overflow-x-auto whitespace-nowrap">
                    <span className="text-slate-400">SHA-256: </span>
                    {heroHash}
                  </div>
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* Monochrome Regulatory Strip */}
        <section
          aria-label="Malaysian regulatory frameworks"
          className="border-y border-white/[0.08] bg-[#050811]"
        >
          <div className="mx-auto max-w-[1200px] px-5 sm:px-6 py-4">
            <div className="flex flex-wrap items-center justify-center sm:justify-between gap-x-6 gap-y-2 text-xs sm:text-sm font-medium tracking-wide text-slate-300">
              <span>Act 854</span>
              <span className="hidden sm:inline text-white/20" aria-hidden="true">
                |
              </span>
              <span>PDPA 2024</span>
              <span className="hidden sm:inline text-white/20" aria-hidden="true">
                |
              </span>
              <span>MCCG 2021</span>
              <span className="hidden sm:inline text-white/20" aria-hidden="true">
                |
              </span>
              <span>AIGE 2024</span>
              <span className="hidden sm:inline text-white/20" aria-hidden="true">
                |
              </span>
              <span>AI Bill 2027 (Proposed)</span>
            </div>
          </div>
        </section>

        {/* Core Capabilities */}
        <section id="capabilities" className="scroll-mt-20 py-16 sm:py-20">
          <div className="mx-auto max-w-[1200px] px-5 sm:px-6">
            <div className="text-center max-w-2xl mx-auto">
              <div className="text-xs font-semibold uppercase tracking-widest text-blue-400">
                Core Capabilities
              </div>
              <h2 className="mt-2 font-display text-2xl sm:text-3xl font-bold tracking-tight text-white">
                Audit-Grade Surface &amp; AI Governance
              </h2>
              <p className="mt-3 text-base leading-relaxed text-slate-300">
                Engineered for verifiable security evidence, transparent scope boundaries, and
                unified AI oversight.
              </p>
            </div>

            <div className="mt-10 grid grid-cols-1 md:grid-cols-3 gap-5">
              {/* Card 1 */}
              <article className="rounded-xl bg-[#0B0F19] border border-white/[0.08] p-6">
                <div className="inline-flex h-10 w-10 items-center justify-center rounded-lg bg-blue-500/10 border border-blue-500/20 text-blue-400">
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
                <h3 className="mt-5 font-display text-base font-bold text-[#F8FAFC]">
                  Network-Isolated Scanning
                </h3>
                <p className="mt-2 text-sm leading-relaxed text-slate-300">
                  Non-root, read-only scanners run sequentially in an egress-isolated network with
                  zero database credentials. Every target requires verified ownership authorization
                  before active probing.
                </p>
              </article>

              {/* Card 2 */}
              <article className="rounded-xl bg-[#0B0F19] border border-white/[0.08] p-6">
                <div className="inline-flex h-10 w-10 items-center justify-center rounded-lg bg-blue-500/10 border border-blue-500/20 text-blue-400">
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
                <h3 className="mt-5 font-display text-base font-bold text-[#F8FAFC]">
                  Mandatory Coverage Ledger
                </h3>
                <p className="mt-2 text-sm leading-relaxed text-slate-300">
                  Observations are SHA-256 hashed and enriched offline with CISA KEV and EPSS feeds.
                  Skipped, unreachable, and CDN-fronted assets are logged explicitly as
                  Not-Assessed.
                </p>
              </article>

              {/* Card 3 */}
              <article className="rounded-xl bg-[#0B0F19] border border-white/[0.08] p-6">
                <div className="inline-flex h-10 w-10 items-center justify-center rounded-lg bg-blue-500/10 border border-blue-500/20 text-blue-400">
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
                <h3 className="mt-5 font-display text-base font-bold text-[#F8FAFC]">
                  Hybrid AI Asset Register
                </h3>
                <p className="mt-2 text-sm leading-relaxed text-slate-300">
                  Unify auto-discovered Shadow AI endpoints with declared SaaS and internal models
                  in one board-ready register tracking owners, hosting boundaries, and review
                  status.
                </p>
              </article>
            </div>
          </div>
        </section>

        {/* Sovereign Architecture */}
        <section
          id="architecture"
          className="scroll-mt-20 py-16 sm:py-20 border-t border-white/[0.06]"
        >
          <div className="mx-auto max-w-[1200px] px-5 sm:px-6">
            <div className="max-w-2xl">
              <div className="text-xs font-semibold uppercase tracking-widest text-blue-400">
                Sovereign Architecture
              </div>
              <h2 className="mt-2 font-display text-2xl sm:text-3xl font-bold tracking-tight text-white">
                Zero-LLM by Default. Optional Sovereign AI Triage.
              </h2>
              <p className="mt-3 text-base leading-relaxed text-slate-300">
                Deploy fully offline without AI runtime dependencies, or attach your own in-country
                inference endpoint behind strict redaction and validation guardrails.
              </p>
            </div>

            <div className="mt-10 grid grid-cols-1 md:grid-cols-2 gap-6">
              {/* Deterministic Mode */}
              <div className="rounded-xl bg-[#0B0F19] border border-white/[0.08] p-6 sm:p-7 flex flex-col justify-between">
                <div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                      Default Baseline
                    </span>
                    <span className="font-mono text-xs text-slate-400">8-16 GB Host</span>
                  </div>
                  <h3 className="mt-3 font-display text-lg font-bold text-white">
                    Zero-LLM Deterministic Mode (Default)
                  </h3>
                  <p className="mt-2.5 text-sm leading-relaxed text-slate-300">
                    Produces print-ready HTML and JSON audit packs with zero AI dependencies on a
                    lean PostgreSQL appliance, requiring no GPU, no cloud APIs, and full air-gapped
                    reproducibility.
                  </p>
                </div>
                <ul className="mt-6 pt-5 border-t border-white/[0.08] list-disc pl-5 space-y-2 text-sm leading-relaxed text-slate-300 marker:text-blue-400">
                  <li>
                    Complete audit packs with deterministic remediation and Malaysian regulatory
                    citations.
                  </li>
                  <li>Zero external API calls or model weights required on the host appliance.</li>
                </ul>
              </div>

              {/* Optional Sovereign LLM Mode */}
              <div className="rounded-xl bg-[#0B0F19] border border-blue-500/30 p-6 sm:p-7 flex flex-col justify-between">
                <div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-semibold uppercase tracking-wider text-blue-400">
                      Optional Extension
                    </span>
                    <span className="font-mono text-xs text-slate-400">
                      In-Country Endpoint
                    </span>
                  </div>
                  <h3 className="mt-3 font-display text-lg font-bold text-white">
                    Optional Sovereign LLM Triage
                  </h3>
                  <p className="mt-2.5 text-sm leading-relaxed text-slate-300">
                    Connects to your private OpenAI-compatible server with automated PII/secret
                    redaction, prompt-injection controls, and fail-closed schema validation logged
                    per scan.
                  </p>
                </div>
                <ul className="mt-6 pt-5 border-t border-white/[0.08] list-disc pl-5 space-y-2 text-sm leading-relaxed text-slate-300 marker:text-emerald-400">
                  <li>
                    Drafts plain-language explanations only; never alters severities, counts, or
                    CVEs.
                  </li>
                  <li>
                    Automatically rejects hallucinated IDs, cross-tenant data, and legal verdicts.
                  </li>
                </ul>
              </div>
            </div>
          </div>
        </section>

        {/* Malaysia Regulatory Readiness Matrix */}
        <section
          id="compliance"
          className="scroll-mt-20 py-16 sm:py-20 border-t border-white/[0.06]"
        >
          <div className="mx-auto max-w-[1200px] px-5 sm:px-6">
            <div className="max-w-2xl">
              <div className="text-xs font-semibold uppercase tracking-widest text-blue-400">
                Malaysia Regulatory Readiness Matrix
              </div>
              <h2 className="mt-2 font-display text-2xl sm:text-3xl font-bold tracking-tight text-white">
                Legally Disciplined Reference Partitioning
              </h2>
              <p className="mt-3 text-base leading-relaxed text-slate-300">
                Enacted statutes, published national guidelines, and proposed legislation are
                strictly separated so technical findings never overstate legal conclusions.
              </p>
            </div>

            <div className="mt-10 grid grid-cols-1 md:grid-cols-3 gap-5">
              {/* Column 1 */}
              <div className="rounded-xl bg-[#0B0F19] border border-white/[0.08] p-6">
                <div className="text-xs font-semibold uppercase tracking-wider text-blue-400">
                  Existing Binding Law
                </div>
                <ul className="mt-5 space-y-4 text-sm">
                  <li className="border-b border-white/[0.08] pb-3.5">
                    <div className="font-semibold text-[#F8FAFC]">
                      Cyber Security Act 2024 (Act 854)
                    </div>
                    <p className="mt-1.5 text-sm leading-relaxed text-slate-300">
                      NCII risk assessment evidence supporting NACSA-approved audits.
                    </p>
                  </li>
                  <li className="border-b border-white/[0.08] pb-3.5">
                    <div className="font-semibold text-[#F8FAFC]">
                      PDPA 2010 &amp; Amendment Act 2024
                    </div>
                    <p className="mt-1.5 text-sm leading-relaxed text-slate-300">
                      Security-principle indicators for DPO review without equating exposure to a
                      statutory breach.
                    </p>
                  </li>
                  <li>
                    <div className="font-semibold text-[#F8FAFC]">
                      Computer Crimes Act 1997 (Act 563)
                    </div>
                    <p className="mt-1.5 text-sm leading-relaxed text-slate-300">
                      Fail-closed scope authorization and ownership proof before active probing.
                    </p>
                  </li>
                </ul>
              </div>

              {/* Column 2 */}
              <div className="rounded-xl bg-[#0B0F19] border border-white/[0.08] p-6">
                <div className="text-xs font-semibold uppercase tracking-wider text-emerald-400">
                  Published Policy &amp; Governance
                </div>
                <ul className="mt-5 space-y-4 text-sm">
                  <li className="border-b border-white/[0.08] pb-3.5">
                    <div className="font-semibold text-[#F8FAFC]">
                      MCCG 2021 (Practices 10.1 &amp; 10.2)
                    </div>
                    <p className="mt-1.5 text-sm leading-relaxed text-slate-300">
                      Board-level risk oversight and internal control reporting for PLCs and GLCs.
                    </p>
                  </li>
                  <li className="border-b border-white/[0.08] pb-3.5">
                    <div className="font-semibold text-[#F8FAFC]">
                      AI Governance &amp; Ethics (AIGE 2024)
                    </div>
                    <p className="mt-1.5 text-sm leading-relaxed text-slate-300">
                      Accountability, robustness, and security alignment for enterprise AI assets.
                    </p>
                  </li>
                  <li>
                    <div className="font-semibold text-[#F8FAFC]">
                      AI Nation 2030 (Enabler E14)
                    </div>
                    <p className="mt-1.5 text-sm leading-relaxed text-slate-300">
                      Structured organizational AI inventory and Shadow AI visibility.
                    </p>
                  </li>
                </ul>
              </div>

              {/* Column 3 */}
              <div className="rounded-xl bg-[#0B0F19] border border-white/[0.08] p-6 flex flex-col justify-between">
                <div>
                  <div className="text-xs font-semibold uppercase tracking-wider text-amber-400">
                    Forward Readiness: Principle-Level Only
                  </div>
                  <div className="mt-5">
                    <div className="font-semibold text-sm text-[#F8FAFC]">
                      Proposed Malaysia AI Governance Bill (2027)
                    </div>
                    <p className="mt-2 text-sm leading-relaxed text-slate-300">
                      Mapped strictly at principle level for forward-looking AI inventory,
                      ownership, and access governance readiness. Treated explicitly as proposed
                      legislation and never cited as an enacted statutory mandate.
                    </p>
                  </div>
                </div>
                <div className="mt-6 pt-4 border-t border-white/[0.08] text-xs font-medium text-slate-400">
                  Status: Proposed | Not Yet Enacted
                </div>
              </div>
            </div>

            {/* Hairline Non-Conclusive Legal Framing Notice */}
            <div className="mt-6 rounded-lg border border-amber-500/25 border-l-2 border-l-amber-400 bg-amber-500/[0.06] px-4 py-3.5 text-sm leading-relaxed text-amber-200/95">
              <strong className="font-semibold text-amber-100">
                Non-Conclusive Legal Framing:
              </strong>{" "}
              VLOCT is self-hosted assessment and governance software operated by the client or
              their appointed auditor. Automated technical observations are non-conclusive and
              require human DPO and qualified Malaysian legal counsel sign-off.
            </div>
          </div>
        </section>

        {/* Self-Hosted Evaluation CTA */}
        <section className="py-16 sm:py-20 border-t border-white/[0.06]">
          <div className="mx-auto max-w-[1200px] px-5 sm:px-6">
            <div className="rounded-2xl bg-[#0B0F19] border border-white/[0.08] p-7 sm:p-10">
              <div className="max-w-xl">
                <div className="text-xs font-semibold uppercase tracking-widest text-blue-400">
                  Self-Hosted Evaluation
                </div>
                <h2 className="mt-2 font-display text-2xl sm:text-3xl font-bold tracking-tight text-white">
                  Deploy on Your Own Infrastructure
                </h2>
                <p className="mt-2 text-base leading-relaxed text-slate-300">
                  Run the complete appliance inside your VPC or air-gapped environment in three
                  verifiable steps.
                </p>
              </div>

              {/* Compact 3-Step Horizontal Flow */}
              <div className="mt-8 grid grid-cols-1 md:grid-cols-3 gap-4">
                {[
                  {
                    step: "01",
                    title: "Deploy Docker Appliance",
                    desc: "Launch isolated database, API, UI, and zero-credential scanner containers on an 8-16 GB Linux host.",
                  },
                  {
                    step: "02",
                    title: "Verify Owned Scope",
                    desc: "Confirm domain ownership via DNS TXT, HTTP challenge, or documented attestation before probing.",
                  },
                  {
                    step: "03",
                    title: "Export Audit Pack",
                    desc: "Generate print-ready HTML and structured JSON packs with SHA-256 chain of custody.",
                  },
                ].map((item) => (
                  <div
                    key={item.step}
                    className="rounded-xl bg-[#111827]/75 border border-white/[0.08] p-5"
                  >
                    <div className="font-mono text-xs font-semibold text-blue-400">
                      {item.step}
                    </div>
                    <div className="mt-1.5 font-display text-base font-bold text-[#F8FAFC]">
                      {item.title}
                    </div>
                    <p className="mt-2 text-sm leading-relaxed text-slate-300">{item.desc}</p>
                  </div>
                ))}
              </div>

              {/* Closing CTA Buttons */}
              <div className="mt-8 flex flex-wrap items-center gap-3">
                <a
                  href="#/demo"
                  className="inline-flex items-center rounded-full bg-blue-600 hover:bg-blue-500 px-6 py-2.5 text-sm font-semibold text-white transition"
                >
                  Launch Interactive Demo
                </a>
                <a
                  href="./vloct-demo-report.html"
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center rounded-full border border-white/[0.14] bg-white/[0.05] hover:bg-white/[0.09] px-5 py-2.5 text-sm font-semibold text-slate-100 transition"
                >
                  Download HTML Pack
                </a>
                <a
                  href="./vloct-demo-report.json"
                  download="vloct-demo-report.json"
                  className="inline-flex items-center rounded-full border border-white/[0.14] bg-white/[0.05] hover:bg-white/[0.09] px-5 py-2.5 text-sm font-semibold text-slate-100 transition"
                >
                  Download JSON Pack
                </a>
              </div>
            </div>
          </div>
        </section>
      </main>

      {/* Clean Single-Line Footer */}
      <footer className="border-t border-white/[0.08] bg-[#050811]">
        <div className="mx-auto max-w-[1200px] px-5 sm:px-6 py-5 flex flex-wrap items-center justify-between gap-3 text-xs text-slate-400">
          <div className="flex items-center gap-3">
            <span className="font-display text-sm font-extrabold tracking-tight text-[#F8FAFC]">
              VLOCT
            </span>
            <span>Sovereign Cybersecurity &amp; AI Governance (v1.0 Malaysia)</span>
          </div>
          <div>Non-Conclusive Evidence Software | Self-Hosted Appliance</div>
        </div>
      </footer>
    </div>
  );
};

export default LandingPage;
