# Project Specification: Sovereign Cybersecurity & AI Governance Assurance Platform (v1.0 — Malaysia)

**Document Purpose:** Hardened, lean v1.0 specification covering product positioning, Malaysian regulatory strategy, network-isolated architecture, finalized Web/Infra tooling, split data model, hybrid AI Asset Governance Register, Sovereign LLM boundaries, vertical milestones, and a validation checklist for Carbon.

---

## 1. Executive Summary & Positioning

This project (v1.0) is a **Sovereign Cybersecurity & AI Governance Platform** tailored for Malaysia’s enterprise and public-sector ecosystem. Packaged as a self-hosted Docker Compose appliance, it unites three core pillars:

1. **External Attack Surface Visibility:** Deterministic discovery and assessment of internet-facing infrastructure, DNS/email security, TLS, web services, and known CVEs—with explicit **Coverage & Not-Assessed** reporting.
2. **Hybrid AI Asset Governance Register:** Combines automated discovery of exposed self-hosted AI endpoints (Ollama, vLLM, Gradio, LangServe, Qdrant) with CSV/manual registration of internal and SaaS AI tools (e.g., ChatGPT Team, Copilot, internal RAG apps) into one unified organizational AI inventory.
3. **Sovereign Compliance Intelligence:** Translates deterministic technical evidence into auditor-ready evidence packs and versioned Malaysian regulatory mappings—keeping all scan telemetry inside Malaysia with an optional, model-agnostic local/sovereign LLM for plain-language explanations.

*(Deferred to v1.1 / v2.0: OWASP ZAP Deep DAST is deferred to v1.1; AI Safety & Red-Teaming (`PyRIT`, `ModelScan`, multilingual jailbreak benchmarks) is deferred to v2.0 until v1.0 has paying customers.)*

---

## 2. Malaysian Regulatory & Commercial Strategy

### 2.1 Clear Separation of Law, Policy, and Proposed Legislation

The platform must never misrepresent policy aspirations or proposed bills as binding law:

* **Existing Law:** Personal Data Protection Act 2010 & Personal Data Protection (Amendment) Act 2024 *(commenced in stages: 1 January 2025 and 1 June 2025 for breach notification and DPO duties)*; Computer Crimes Act 1997; Cyber Security Act 2024 (Act 854).
* **Published Policy & Corporate Governance:** National AI Action Plan 2026–2030 (*AI Nation 2030* — including Enabler E14 proposing corporate governance updates), AIGE guidelines, and existing Bursa Malaysia MCCG disclosures *(verify exact MCCG provision codes against official text before encoding)*.
* **Proposed Legislation:** Malaysia’s proposed AI Governance Bill *(draft finalized Sept 2026; tabling planned Q1 2027)*—mapped at **principle level only** until enacted.

### 2.2 Non-Conclusive Legal Framing

Automated scanners cannot issue legal verdicts. All reports and UI outputs must strictly separate:

1. **Technical Evidence (Observed):** Raw scanner observation (e.g., *unauthenticated Ollama API detected on port 11434*).
2. **Security Interpretation:** Potential exposure or unauthorized access risk.
3. **Governance Implication:** Absent from approved AI Asset Governance Register; requires owner and security review.
4. **Compliance Conclusion:** Requires organizational/legal assessment (human sign-off). *Never map an exposed service directly to a "personal data breach."*

### 2.3 Cyber Security Act 2024 (Act 854) & Channel Strategy

* Under Act 854, **NACSA-licensed cybersecurity service providers** (penetration testing and managed SOC monitoring) and **NACSA-approved auditors** (conducting biennial NCII audits) are distinct categories. The licensing scope also covers anyone advertising or holding themselves out as a provider.
* **Commercial Structuring:**
  * License v1.0 strictly as a **self-hosted software appliance** operated by the customer's internal team, or via a B2B2B channel to **NACSA-approved auditors and licensed service providers**.
  * **Strict Operational Guardrails:** Never run "demo scans" on a prospect's live domain, never operate the tool on a customer's behalf during onboarding, and strip pentest-adjacent marketing copy. Obtain formal Malaysian legal counsel review on product naming and service boundaries prior to commercial launch.
* **Computer Crimes Act 1997:** DNS TXT verification proves DNS control, not third-party CNAME/IP ownership. Active scanning requires a **human-confirmed scope snapshot** stored in `scope_authorization` with a TTL and revocation flag before Tier 2 execution. *(Do not describe DNS TXT verification as "cryptographic" in sales material.)*

---

## 3. Technical Architecture (v1.0)

### 3.1 Vantage Point & Operating Modes

To prevent misleading external-surface claims and air-gap contradictions, the platform supports two explicit modes stamped as `vantage_point` on every `Scan`:

* **`connected` Mode:** Deployed on an external network segment or Malaysian cloud VM for true external attack-surface scanning (passive recon + active checks + daily KEV/EPSS sync).
* **`offline-import` Mode:** For air-gapped environments—user supplies the verified asset list and offline CISA KEV / EPSS / Nuclei template bundles; passive internet recon is disabled.

### 3.2 Hardened Control, Execution & Intelligence Planes

* **Control Plane (`api`, `db`):** Python 3.12, FastAPI, Pydantic v2, SQLAlchemy 2.0, **PostgreSQL 16** (serving as both primary DB and transactional job queue via `SKIP LOCKED`—no Redis/ARQ). Includes `tenant_id` (representing client engagements for audit firms) with Postgres Row-Level Security (RLS) and two roles (`admin`, `auditor`).
* **Execution Plane (`scanner-worker`):**
  * Single lean multi-stage image bundling the finalized ProjectDiscovery Go binaries + `checkdmarc`.
  * **Network-Layer SSRF & Isolation:** Runs on an egress-only `scan-net` with default-deny firewall rules for RFC1918, link-local (`169.254.169.254`), and Docker bridge IPs. Resolves DNS once and passes verified IPs to tools.
  * **Zero DB Credentials:** `scanner-worker` has no database credentials or direct access to `db`; it pulls jobs and pushes JSONL results through a narrow, authenticated `api` ingest channel.
  * **Container Hardening:** Non-root user, read-only root filesystem, `cap_drop: [ALL]`, `no-new-privileges`, `naabu` in **TCP connect mode** (no `NET_RAW` or `setcap`), strict per-target rate limits, output size caps, and process-group kills on timeout.
  * **Demo Gate:** `demo-target` (`OWASP Juice Shop`) lives on `demo-net` and is accessible only when `DEMO_MODE=true` is explicitly enabled.
* **Intelligence Plane (`triage-worker` — Optional):**
  * OpenAI-compatible LLM gateway (`LLM_BASE_URL`, `LLM_API_KEY`, `LLM_MODEL`, `LLM_MOCK_MODE=true`).
  * **Deterministic First:** Mock mode produces a complete, valid report from deterministic templates with zero LLM dependency.
  * **Strict LLM Boundaries:** When enabled, the real LLM *only* fills plain-language explanation and remediation slots. Code fills all counts, dates, severities, and CVE IDs. Attacker-controlled banners/titles are redacted (PII/secrets) and escaped/truncated before prompting to prevent prompt injection. A post-processor rejects any LLM claim referencing a `finding_id` not present in that tenant and scan.
  * **Model Strategy:** Probe `json_schema` / constrained-decoding support at startup. Validate against one 50-case golden set using mock mode + one real open-weight model (7B–14B or external 24B–30B GPU).
* **Presentation Plane (`web`):** Minimal React + Vite + Tailwind (Nginx) dashboard for scope confirmation, scan triggering, Findings/Coverage review, AI Asset Governance Register management, and EN HTML/print + JSON report export.

### 3.3 Deployment Resource Profiles

* **Development Profile (8 GB RAM):** Accounts for Docker Desktop VM overhead (\~6 GB usable). Uses Postgres `SKIP LOCKED` (no Redis), sequential scanning, and `LLM_MOCK_MODE=true`.
* **Standard Customer Appliance (16 GB+ RAM):** Production single-tenant workloads; optional Sovereign LLM inference is provisioned externally on a dedicated Malaysian GPU server or approved sovereign endpoint.

---

## 4. Finalized Lean v1.0 Tooling Matrix

| Stage | Attack Surface | Tool | Function & Output |
| :--- | :--- | :--- | :--- |
| **Passive Recon** | Subdomains & DNS | `subfinder` + `dnsx` | Subdomain discovery, live DNS resolution, dangling CNAME / takeover detection. *(Disabled in `offline-import` mode.)* |
| **Passive Recon** | Cloud / WAF / CDN | `cdncheck` | Tags CDN/WAF IPs so port scans skip third-party infrastructure and log them under **Not-Assessed**. |
| **Passive Recon** | Email Security | `checkdmarc` + `dnspython` | Audits SPF, DKIM, DMARC, DNSSEC, and MTA-STS policies. |
| **Active Infra** | Network Ports | `naabu` *(connect mode)* | Rate-limited TCP connect port discovery on verified non-CDN IPs (no raw sockets / `setcap`). |
| **Active Infra** | TLS / SSL | `tlsx` | Certificate expiry, weak ciphers, deprecated TLS versions, SAN extraction. |
| **Active Web** | HTTP & Tech Stack | `httpx` | Status codes, security headers (CSP, HSTS), and tech-stack fingerprinting. |
| **Active Web & AI** | CVEs, Misconfigs & Shadow AI | `nuclei` + curated YAML | Deterministic checks for CISA KEVs, misconfigs, and custom Shadow AI templates (Ollama, vLLM, Gradio, LangServe, Qdrant). |
| **Enrichment** | Exploitability | **Postgres KEV + EPSS tables** | Daily/offline import of CISA KEV JSON and EPSS CSV; freezes `enrichment_as_of` per report. |

*(Explicitly Cut from v1.0: OWASP ZAP \[deferred to v1.1\], `nmap`, `interactsh`, `urlfinder`, headless `katana`/Chromium, `vulnx`, Redis/ARQ, LLM attack-path chaining, LLM cross-tool deduplication, and Bahasa Malaysia PDF generation.)*

---

## 5. Hardened Core Data Models (PostgreSQL 16)

1. **`scope_authorization`:** `id`, `tenant_id`, `asset_or_domain`, `proof_method` (`dns_txt`, `file_challenge`, `manual_attestation`, `demo_mode`), `token`, `verified_at`, `ttl_expires_at`, `revoked_at`, `confirmed_by_user_id`. Re-checked before every active scan.
2. **`Scan` & `ToolRun`:**
   * `Scan`: `id`, `tenant_id`, `vantage_point` (`connected`, `offline_import`, `demo`), `scope_snapshot_json`, `enrichment_as_of`, `status`, `started_at`, `completed_at`.
   * `ToolRun`: `id`, `scan_id`, `tool_name`, `tool_version`, `exit_status`, `targets_attempted`, `targets_skipped_json` (drives the mandatory **Coverage & Not-Assessed** report section).
3. **Canonical `Asset`:** Keyed by `(tenant_id, hostname, port, scheme)` so cloud IP churn does not create duplicate assets.
4. **Split `Finding` & `FindingObservation`:**
   * `Finding` (stable lifecycle): `id`, `tenant_id`, `asset_id`, `check_id`, `dedup_fingerprint` (`tenant + canonical_asset + check_id + normalized_endpoint`), `severity`, `severity_source`, `severity_original`, `confidence` (`verified`, `detected`, `inferred`), `status` (`open`, `fixed`, `accepted_risk`, `false_positive`), `first_seen`, `last_seen`, `human_review_status`. *(Auto-closure only occurs after a successful re-run of the same `check_id`.)*
   * `FindingObservation` (per-scan evidence): `id`, `finding_id`, `scan_id`, `tool_run_id`, `template_version`, `kev_date_added`, `epss_score`, `encrypted_evidence_blob`, `evidence_sha256_hash`, `observed_at`.
5. **`check_catalog` (Versioned Regulatory Mapping Engine):** Seeded from versioned YAML in Git (no bespoke admin UI). Maps `check_id` → default severity, CWE, and Malaysian regulatory provisions (`framework_name`, `provision_code`, `legal_status`, `effective_date`, `reviewer`, `mapping_version`).
6. **`ai_asset_register` (Hybrid AI Governance Register):** `id`, `tenant_id`, `service_name`, `service_type` (`inference`, `vector_db`, `orchestration`, `ui`, `saas_llm`), `discovery_source` (`nuclei_auto`, `csv_import`, `manual`), `host_asset_id`, `business_owner`, `technical_owner`, `hosting_location`, `data_classification`, `approved_use_case`, `governance_status` (`registered`, `pending_review`, `unverified`), `last_verified_at`.

---

## 6. Vertical v1.0 Implementation Milestones

* **Milestone 1 — Thin Vertical Slice (Demoable End-to-End):** Docker Compose (8 GB dev limits), Postgres 16 + `SKIP LOCKED` job queue, FastAPI with basic tenant isolation (`tenant_id` + RLS), `scope_authorization`, isolated `scanner-worker` (zero DB creds, `scan-net`, connect mode) running `httpx` + `nuclei` against `demo-target` (`DEMO_MODE=true`) → persists `Scan`, `ToolRun`, `Finding`, `FindingObservation` (encrypted + hashed evidence) → outputs basic JSON summary.
* **Milestone 2 — Full Lean Scan Engine & Offline KEV/EPSS:** Add `subfinder`, `dnsx`, `cdncheck`, `checkdmarc`, `naabu` (connect mode), `tlsx`, custom Shadow AI Nuclei templates, Postgres CISA KEV + EPSS tables, and deterministic deduplication.
* **Milestone 3 — Governance Register, Regulatory YAML & Deterministic Report:** Seed `check_catalog` from versioned Malaysian regulatory YAML in Git, build hybrid `ai_asset_register` (auto-populated + CSV/manual import), and generate a complete, evidence-grounded EN HTML/print + JSON report—including a **Coverage & Not-Assessed** section—with zero LLM required.
* **Milestone 4 — Optional Sovereign LLM Explanations & Minimal Dashboard:** Add OpenAI-compatible `triage-worker` (PII/secret redaction, banner escaping, `finding_id` validator, 50-case golden test set, mock + one real model) and minimal React/Vite dashboard for scope approval, register management, and report export.

---

## 7. Validation & Research Checklist (For Carbon)

1. **Network-Layer Isolation & Zero-Cred Scanner:** Design the exact Docker Compose network topology (`control-net`, egress-only `scan-net`, gated `demo-net`), firewall/egress rules blocking RFC1918/link-local/Docker bridges, and the narrow authenticated ingest API between `scanner-worker` and `api`.
2. **Postgres `SKIP LOCKED` Job Queue:** Validate the exact SQLAlchemy 2.0 / `asyncpg` worker polling pattern, visibility timeouts, stale-job recovery, and graceful shutdown without Redis.
3. **Open-Source Licensing Audit:** Confirm commercial self-hosted Docker redistribution terms for `subfinder`, `dnsx`, `cdncheck`, `naabu`, `tlsx`, `httpx`, `nuclei`, `nuclei-templates`, and `checkdmarc` (Apache 2.0), plus disabling update-check/telemetry phone-home flags.
4. **Evidence Encryption & Redaction:** Specify lightweight at-rest encryption (e.g., Fernet/AES-GCM) + SHA-256 hashing for `FindingObservation` blobs, plus deterministic regex redaction for secrets/PII before optional LLM triage.
5. **8 GB RAM Resource Caps:** Validate exact `mem_limit` values for `db`, `api`, `scanner-worker`, `triage-worker`, `web`, and `demo-target` so everything runs cleanly inside Docker Desktop's \~6 GB usable VM budget.