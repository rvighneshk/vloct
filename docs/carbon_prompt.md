# Research & Implementation Planning Prompt (For Carbon)

Read the attached project specification (`docs/ai_nation_2030_audit_platform_spec.md`) and workspace rules (`AGENTS.md`) for our hardened, lean v1.0 **Sovereign Cybersecurity & AI Governance Platform** tailored for Malaysia.

Your goal is to act as a **Principal Security Architect and Technical Researcher**. Please execute two tasks:

---

## Task 1 — Deep Validation & Gap Analysis

Thoroughly research and validate every item in **Section 7 (Validation & Research Checklist)**, plus flag any remaining architectural, security, or 8 GB RAM blindspots. Specifically verify:

1. **Network-Layer Isolation & Zero-Cred Scanner:** Design the exact Docker Compose network topology (`control-net`, egress-only `scan-net`, gated `demo-net`), egress filtering (blocking RFC1918, `169.254.169.254`, Docker bridges), DNS-resolve-once flow, `naabu` TCP connect mode flags, and the narrow authenticated ingest API between `scanner-worker` and `api`.
2. **Postgres `SKIP LOCKED` Queue:** Design the exact transactional job queue schema and Python `asyncpg`/SQLAlchemy 2.0 worker loop (heartbeat, visibility timeout, stale-job recovery, sequential active-scan locking) so we eliminate Redis/ARQ cleanly.
3. **Open-Source Licensing & Anti-Phone-Home:** Verify commercial self-hosted redistribution terms for `subfinder`, `dnsx`, `cdncheck`, `naabu`, `tlsx`, `httpx`, `nuclei`, `nuclei-templates`, and `checkdmarc`, and document exact CLI flags/env vars to disable auto-updates and telemetry phone-home.
4. **Evidence Integrity & LLM Guardrails:** Specify at-rest encryption + SHA-256 hashing for `FindingObservation` evidence blobs, deterministic secret/PII redaction and prompt-injection escaping, and the post-processor validator that rejects any LLM claim citing nonexistent `finding_id`s.
5. **8 GB RAM Dev Sizing:** Provide exact `mem_limit` settings for every service in `docker-compose.yml` to run comfortably within Docker Desktop's \~6 GB usable VM budget.

---

## Task 2 — Detailed Implementation Plan (Ready for Gemini Neon)

Based on your validated findings, produce a complete, step-by-step, file-by-file implementation plan covering **Vertical Milestones 1 through 4** and save it to `docs/implementation_plan.md`. For each milestone, specify:

* Exact files to create/edit, pinned package versions, and required environment variables (`DEMO_MODE`, `LLM_BASE_URL`, `LLM_API_KEY`, `LLM_MODEL`, `LLM_MOCK_MODE`).
* Exact SQLAlchemy 2.0 models (`scope_authorization`, `Scan`, `ToolRun`, `Asset`, `Finding`, `FindingObservation`, `check_catalog`, `ai_asset_register`, `job_queue`), Postgres RLS policies, and FastAPI endpoints.
* Exact Docker Compose configuration (with 8 GB dev memory caps and `demo` profile) and hardened multi-stage `Dockerfile.worker` (non-root, read-only rootfs, `cap_drop: [ALL]`).
* Concrete verification tests (using only the isolated `demo-target` container under `DEMO_MODE=true`) to prove each vertical milestone works end-to-end before moving to the next.

Format `docs/implementation_plan.md` cleanly so **Gemini Neon** can execute it milestone by milestone without ambiguity.