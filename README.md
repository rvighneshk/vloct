<div align="center">

# VLOCT

**Sovereign Attack Surface Mapping & Shadow AI Governance Appliance (Malaysia v1.0)**

Self-hosted, zero-egress external attack surface discovery, Shadow AI governance, and audit-grade evidence reporting for Malaysian NCII entities, regulated enterprises, and NACSA-licensed audit teams.

![Version](https://img.shields.io/badge/version-v1.0.0--mvp-0F172A?style=flat-square)
![Deployment](https://img.shields.io/badge/deployment-Docker%20Compose-1D4ED8?style=flat-square)
![Isolation](https://img.shields.io/badge/isolation-PostgreSQL%20Forced%20RLS-0F766E?style=flat-square)
![Telemetry](https://img.shields.io/badge/telemetry-Zero%20Egress-15803D?style=flat-square)
![Catalog](https://img.shields.io/badge/catalog-malaysia__regulatory__v1.0.0-4338CA?style=flat-square)
![Stack](https://img.shields.io/badge/stack-FastAPI%20%7C%20React%20%7C%20TypeScript-334155?style=flat-square)

[Overview](#overview) | [Capabilities](#core-capabilities) | [Screenshots](#screenshots) | [Architecture](#architecture-and-security-controls) | [Regulatory Matrix](#malaysian-regulatory-reference-partitioning) | [Quick Start](#quick-start-docker) | [Roadmap](#roadmap-v10-to-v30)

</div>

---

## Overview

Malaysian National Critical Information Infrastructure (NCII) entities, Bursa-listed enterprises, GLCs, and NACSA-licensed audit teams face two overlapping exposure problems: unmanaged internet-facing services and unsanctioned Shadow AI infrastructure (exposed Ollama, vLLM, Gradio, LangServe, and Qdrant endpoints) deployed outside formal IT governance. Most SaaS attack-surface platforms require sending asset inventories, findings, and raw HTTP evidence to external clouds, creating data-sovereignty and confidentiality conflicts.

VLOCT packages deterministic external attack surface mapping, a hybrid AI Asset Governance Register, and a versioned Malaysian regulatory reference catalog into a single self-hosted Docker Compose appliance. It operates with zero outbound telemetry by default, runs within an 8-16 GB RAM envelope, and produces tamper-evident HTML and JSON audit packs suitable for internal risk committees and NACSA-approved audit workflows.

## Core Capabilities

| Capability | Implementation in VLOCT v1.0 |
| --- | --- |
| Fail-Closed Scope Authorization | Active scanning is blocked until an administrator registers and explicitly confirms target scope. Demo verification is separately gated via `DEMO_MODE=true` and `VANTAGE_POINT=demo` against isolated internal containers on `demo-net`. |
| Isolated Scanner Pipeline (8 Tools) | Sequential execution inside a non-root, read-only `scanner-worker` (`cap_drop: [ALL]`, zero DB credentials) pinned through `scan-firewall`: `subfinder` (`v2.6.7`), `dnsx` (`v1.2.1`), `cdncheck` (`v1.1.29`, offline sources), `checkdmarc` (`5.7.1`), `naabu` (`v2.3.3`, TCP connect mode `-s c`), `tlsx` (`v1.1.7`), `httpx` (`v1.6.10`), and `nuclei` (`v3.3.8`, curated templates `v10.1.0` + 5 Shadow AI templates). |
| Cryptographic Evidence & Coverage Ledger | Canonical JSON evidence is encrypted at rest with AES-GCM (versioned keyring via `EVIDENCE_ENCRYPTION_KEYS`, AAD bound to `tenant_id`, `scan_id`, and `finding_id`) and hashed with SHA-256. Offline CISA KEV and EPSS feeds enrich findings, and every scan records a mandatory `ToolRun` Coverage and Not-Assessed ledger so skipped, unreachable, or CDN-fronted assets are explicitly documented. |
| Hybrid AI Asset Governance Register | Reconciles auto-discovered external Shadow AI exposures (`inference`, `vector_db`, `orchestration`, `ui`) with manually declared or CSV-imported internal and SaaS AI systems (`saas_llm`), tracking business owner, technical owner, hosting location, data classification, approved use case, and governance status. |
| Zero-LLM Default + Optional Sovereign Triage | Generates complete deterministic HTML and JSON audit packs with zero AI runtime dependencies by default (`LLM_MOCK_MODE=true`). An opt-in `triage-worker` with `docker-compose.sovereign-llm.yml` connects to a customer-hosted OpenAI-compatible gateway over a `/32`-pinned `triage-firewall`, enforcing secret/PII redaction, prompt-injection boundaries, and fail-closed schema validation. |
| Multi-Tenant PostgreSQL Forced RLS | Strict tenant boundaries enforced inside PostgreSQL 16 via forced Row-Level Security (RLS) and split database roles (`strata_owner` restricted to one-shot `db-migrate`; `strata_app` with `NOSUPERUSER NOBYPASSRLS` for runtime `api` and `test-runner`). |

## Screenshots

> Place exported PNG captures in `docs/screenshots/` using the filenames below to render them inline.

| Landing Page & Overview | Findings Inspector (4-Tier Evidence View) |
| :---: | :---: |
| ![VLOCT Landing Page](docs/screenshots/landing-page.png) | ![VLOCT Findings Inspector](docs/screenshots/findings-inspector.png) |
| **Hybrid AI Asset Governance Register** | **Audit Pack Report Export (HTML / JSON)** |
| ![VLOCT AI Asset Governance Register](docs/screenshots/ai-register.png) | ![VLOCT Audit Report](docs/screenshots/audit-report.png) |

## Architecture and Security Controls

VLOCT uses five isolated Docker bridge networks (`db-net`, `control-net`, `scan-net`, `demo-net`, `edge-net`) and PostgreSQL 16 `SKIP LOCKED` job queues (no Redis or external message brokers) with explicit container memory limits across every service.

| Domain | Controls Enforced |
| --- | --- |
| Database & Tenancy | PostgreSQL 16.6 (`db-net`, `internal: true`) with forced RLS on tenant-scoped tables. `api` refuses startup if `DATABASE_OWNER_URL` is present and runs strictly as `strata_app` (`NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS`). Only the one-shot `db-migrate` container executes Alembic migrations as `strata_owner`. |
| Scanner Isolation | `scanner-worker` holds zero PostgreSQL credentials and shares `scan-firewall`'s network namespace (`network_mode: "service:scan-firewall"`). `scan-firewall` enforces default-deny egress blocking RFC1918, link-local (`169.254.169.254`), and Docker bridge ranges, allowing only HMAC-signed per-job grants (`FIREWALL_HMAC_SECRET`). All tools run as UID `10001`, read-only rootfs, `cap_drop: [ALL]`, `no-new-privileges:true`, no `shell=True`, and TCP connect port scanning (`naabu -s c`). |
| Web & API Hardening | Unprivileged Nginx (`nginxinc/nginx-unprivileged:1.27-alpine`, UID `101`, read-only rootfs) binds exclusively to `127.0.0.1:8080` with strict `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, and `Referrer-Policy: no-referrer` headers. FastAPI enforces Argon2 password hashing (`pwdlib[argon2]`), HS256 JWT user auth (`admin` and `auditor` roles), split worker bearer tokens (`SCANNER_API_TOKEN`, `TRIAGE_API_TOKEN`), short-lived HMAC lease tokens (`WORKER_HMAC_SECRET`), and a 2 MiB body size cap on `/internal/*` routes. |
| Evidence Integrity | Every technical finding stores canonicalized JSON encrypted with AES-GCM (`EVIDENCE_ENCRYPTION_KEYS`) and bound via AAD (`tenant_id|scan_id|finding_id`), paired with a SHA-256 digest verified during report export. `triage-worker` is air-gapped on `control-net` by default; external sovereign LLM egress requires explicit opt-in via `docker-compose.sovereign-llm.yml`. |

> **Internal Naming Note:** All user-facing UI surfaces, API metadata, and audit reports use **VLOCT**. Internal PostgreSQL database (`strata`), role (`strata_owner`, `strata_app`), local API image (`strata-api:local`), and Alembic migration identifiers intentionally retain `strata` in v1.0 to preserve Row-Level Security (RLS) policy and migration stability.

## Malaysian Regulatory Reference Partitioning

Technical checks are mapped from `catalog/malaysia_regulatory_v1.yaml` (catalog version `malaysia_regulatory_v1.0.0`, effective as of `2026-12-20`) seeded into PostgreSQL (`check_catalog`). References are strictly partitioned into three legal categories so policy guidance and proposed bills are never presented as binding statutory law:

| Legal Status | Framework | Effective Date | Role in VLOCT v1.0 |
| --- | --- | --- | --- |
| Existing Binding Law (`existing_law`) | Cyber Security Act 2024 (Act 854) | `2024-08-26` | Governs NCII risk assessments, incident readiness, and NACSA-regulated cybersecurity services. Technical evidence supports internal or NACSA-approved audit review. |
| Existing Binding Law (`existing_law`) | Personal Data Protection Act 2010 (Act 709) & PDPA (Amendment) Act 2024 (Act A1727) | `2025-06-01` (staged: `2025-01-01`, `2025-04-01`, `2025-06-01`) | Flags technical security-principle indicators for DPO review (including mandatory breach-notification and DPO-appointment duties effective `2025-06-01`). Technical exposure alone is never equated to a personal data breach. |
| Existing Binding Law (`existing_law`) | Computer Crimes Act 1997 (Act 563) | `2000-06-01` | Governs unauthorized access to computer material and anchors mandatory human-confirmed scope authorization prior to active assessment. |
| Published Policy & Governance (`published_policy`) | National AI Action Plan 2026-2030 (AI Nation 2030) | `2026-01-01` | Published national policy framework; Enabler E14 emphasizes corporate AI governance, inventory visibility, and accountability controls. |
| Published Policy & Governance (`published_policy`) | National Guidelines on AI Governance and Ethics (AIGE 2024) | `2024-09-20` | Published Malaysian guidelines outlining responsible AI principles: Accountability, Robustness & Security, Privacy, and Transparency. |
| Published Policy & Governance (`published_policy`) | Malaysian Code on Corporate Governance (MCCG 2021) | `2021-04-28` | Securities Commission Malaysia corporate governance code; Principle B, Practices 10.1 and 10.2 address board-level risk management and internal control frameworks. |
| Proposed Legislation (`proposed_legislation`) | Proposed Malaysia AI Governance Bill (2027) | Not enacted (`null`, planned tabling 2027) | Mapped strictly at principle level for forward-looking readiness only; not binding law until enacted. |

> **Non-Conclusive Legal Framing Notice:** VLOCT is self-hosted assessment and governance software operated by the client organization or its appointed auditor. Automated technical observations, regulatory control mappings, and optional LLM triage outputs are non-conclusive technical indicators only and never constitute legal advice, compliance determinations, or confirmed statutory data breaches. Tier 4 regulatory interpretation and sign-off require review by a human Data Protection Officer (DPO) and qualified Malaysian legal counsel.

## Quick Start (Docker)

All Python, React/Vite, PostgreSQL, and scanner toolchains run strictly inside Docker containers.

### Prerequisites

- Docker Engine with Docker Compose v2
- 8-16 GB RAM host (8 GB minimum for local development with `LLM_MOCK_MODE=true` and `MAX_CONCURRENT_SCANS=1`; 16 GB+ recommended for production appliances)

### 1. Configure `.env`

Copy `.env.example` at the repository root:

```bash
cp .env.example .env
```

On Windows PowerShell:

```powershell
Copy-Item .env.example .env
```

The default `.env.example` configures `DEMO_MODE=true`, `VANTAGE_POINT=demo`, `MAX_CONCURRENT_SCANS=1`, and `LLM_MOCK_MODE=true`. Replace all placeholder database passwords, JWT/worker/firewall secrets, and `EVIDENCE_ENCRYPTION_KEYS` before any non-local deployment.

### 2. Start the Stack and Run Migrations

Bring up the core services (`db`, `db-migrate`, `api`, `scan-firewall`, `scanner-worker`), Web UI and triage worker (`--profile full`), and the isolated internal demo targets (`--profile demo`, running `demo-target` OWASP Juice Shop and `demo-shadow-ai` mock Ollama on `demo-net`):

```bash
docker compose --profile full --profile demo up -d --build
```

`db-migrate` runs `alembic upgrade head` automatically before `api` starts. To run Alembic migrations explicitly at any time:

```bash
docker compose run --rm db-migrate
```

### 3. Seed the Regulatory Catalog and Demo Tenants

Seed `check_catalog` (`catalog/malaysia_regulatory_v1.yaml`), two isolated demo tenants, four demo users, and two sample declared AI assets in Tenant Alpha idempotently via `strata_app`:

```bash
docker compose exec api python -m app.seed_demo
```

For production deployments where demo tenants should not be created, seed only the regulatory catalog:

```bash
docker compose exec api python -m app.services.catalog_seed
```

### 4. Open the Web UI

Navigate to `http://127.0.0.1:8080` in your browser. Nginx listens only on localhost (`127.0.0.1:8080`) and proxies `/api/` internally to `api` over `control-net`.

### Seeded Demo Accounts

`backend/app/seed_demo.py` inserts the accounts below idempotently using fixed local development passwords hashed with Argon2 on first insert. Existing users matched by email are left untouched and their password hashes are not overwritten on re-runs:

| Email | Initial Password | Role | Tenant |
| --- | --- | --- | --- |
| `admin@alpha.local` | `AlphaAdminPassword123!` | `admin` | Tenant Alpha Sdn Bhd (`tenant-alpha`) |
| `auditor@alpha.local` | `AlphaAuditorPassword123!` | `auditor` | Tenant Alpha Sdn Bhd (`tenant-alpha`) |
| `admin@beta.local` | `BetaAdminPassword123!` | `admin` | Tenant Beta Berhad (`tenant-beta`) |
| `auditor@beta.local` | `BetaAuditorPassword123!` | `auditor` | Tenant Beta Berhad (`tenant-beta`) |

### Run Backend Tests in Docker

Execute `pytest` via the dedicated ephemeral `test-runner` container so tests do not share the `api` container's 320 MB memory limit with `uvicorn`:

```bash
docker compose --profile test run --rm test-runner pytest -v -o cache_dir=/tmp/pytest_cache
```

### Preview the Static Landing Page & Interactive Snapshot Demo (`VITE_STATIC_DEMO=true`)

Build and serve the zero-backend static preview (`#/` overview landing page and `#/demo` interactive snapshot dashboard) strictly inside Docker:

```bash
docker build --build-arg VITE_STATIC_DEMO=true -f web/Dockerfile.web -t vloct-web:static-demo web
docker run --rm -p 127.0.0.1:8081:8080 vloct-web:static-demo
```

Open `http://127.0.0.1:8081/` for the landing page and `http://127.0.0.1:8081/#/demo` for the interactive snapshot demo.

### Clean Shutdown

Stop and remove all containers across all active Compose profiles cleanly:

```bash
docker compose --profile "*" down --remove-orphans
```

## v1.0 Scope Boundaries

The following capabilities are explicitly deferred beyond VLOCT v1.0:

- **Authenticated DAST:** No credentialed web/API crawling, session-based vulnerability testing, headless browser automation, or OWASP ZAP integration.
- **Internal East-West Scanning:** No internal corporate subnet collectors, Active Directory enumeration, or host-based endpoint agents.
- **Undeclared SaaS AI Discovery:** External scanning detects internet-exposed self-hosted AI infrastructure only; SaaS AI tools require CSV import or manual entry in v1.0.
- **AI Model Adversarial Red-Teaming:** No prompt-injection fuzzing, jailbreak benchmarking, model-inversion testing, or weight-file scanning.
- **Automated Legal or Breach Determinations:** No automated statutory compliance verdicts, confirmed personal data breach declarations, or automated regulator filings.

## Roadmap (v1.0 to v3.0)

VLOCT's multi-release roadmap aligns with NACSA's **AI Systems Cyber Security Framework (AISCF)** three-asset model (`AI Infra & Apps`, `AI Data`, `AI Model`) and the **Malaysia Cyber Security Strategy (MCSS) 2025-2030**:

| Release | Target Stage | AISCF / MCSS Alignment & Key Deliverables |
| --- | --- | --- |
| **v1.0** | Shipped | External attack surface and Shadow AI baseline (`AI Infra & Apps`), Hybrid AI Asset Governance Register, SHA-256 tamper-evident HTML/JSON audit packs, PostgreSQL 16 forced RLS, zero-LLM deterministic baseline + hybrid sovereign LLM triage, and `malaysia_regulatory_v1.0.0`. |
| **v1.5** | Pilot-Ready | Sovereign Connected mode (one-way allowlisted pull of CISA KEV, FIRST EPSS, curated Nuclei templates, and signed YAML catalogs with zero outbound tenant data) plus opt-in strict air-gapped bundles; `malaysia_regulatory_v1.1.0` adding **NACSA AISCF** (with Appendix A ISO/IEC 27001 and ISO/IEC 42001 auto-mapping) and **MCSS 2025-2030** alignment; PQC/TLS cryptography inventory via `tlsx`; scheduled scans and exposure drift alerts; NC4 6-hour incident evidence draft export (`P.U. (A) 220/2024`); live on-prem vLLM/Ollama triage; SSO/OIDC. |
| **v2.0** | Enterprise & MSME | Internal east-west collector nodes (`AI Infra & Apps` and `AI Data` internal topology), authenticated web/API DAST, passive SaaS Shadow AI discovery via offline firewall/DNS/IdP log analysis, and a lightweight MSME self-assessment mode. |
| **v3.0** | AI Assurance | Full `AI Model` and `AI Data` adversarial red-teaming (prompt injection, jailbreaking, model inversion, system prompt leakage, and agentic tool misuse aligned with AISCF `VV02`/`CR06`, OWASP LLM Top 10, and MITRE ATLAS), CI/CD release gates, and enacted Malaysian AI legislation checklists. |

## Tech Stack

| Layer | Technologies & Pinned Versions |
| --- | --- |
| Backend API & Triage | Python `3.12.8`, FastAPI `0.115.6`, Uvicorn `0.32.1`, Pydantic `2.10.3`, SQLAlchemy `2.0.36` (async) + `asyncpg` `0.30.0`, Alembic `1.14.0`, `cryptography` `44.0.0`, PyJWT `2.10.1`, `pwdlib[argon2]` `0.2.1`, Jinja2 `3.1.4`, PyYAML `6.0.2`, `httpx` `0.28.1` |
| Frontend & Edge Proxy | React `18.3.1`, TypeScript `5.7.2`, Vite `5.4.11`, Tailwind CSS `3.4.17`, self-hosted Fontsource (`Inter`, `Manrope`, `JetBrains Mono` `5.1.1`), Node `20.18-alpine` (build), `nginxinc/nginx-unprivileged:1.27-alpine` (runtime) |
| Database & Job Queue | PostgreSQL `16.6-alpine` with Forced Row-Level Security (RLS) and `SKIP LOCKED` transactional queues |
| Scanner Pipeline | `subfinder` `v2.6.7`, `dnsx` `v1.2.1`, `cdncheck` `v1.1.29`, `checkdmarc` `5.7.1` (`dnspython` `2.7.0`), `naabu` `v2.3.3`, `tlsx` `v1.1.7`, `httpx` `v1.6.10`, `nuclei` `v3.3.8` (`nuclei-templates` `v10.1.0` + custom Shadow AI templates) |
| Testing & Verification | `pytest` `8.3.4`, `pytest-asyncio` `0.24.0`, isolated `test-runner` container, `demo-target` (`bkimminich/juice-shop:v17.1.1`), and `demo-shadow-ai` mock Ollama service |
