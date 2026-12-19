# A-to-Z Execution Guide (Antigravity: Carbon → Opus 5.5 → Neon)

Follow these steps in order to move cleanly from planning to a working, hardened v1.0 **Sovereign Cybersecurity & AI Governance Platform** while conserving Claude quota and staying within an 8 GB RAM Docker-only workflow.

---

## Phase A: Local Workspace Setup

1. **Create the project directory and initialize Git:**

   ```bash
   mkdir -p my-audit-platform/docs
   cd my-audit-platform
   git init
   ```
2. **Place all five synchronized markdown files in their exact paths:**
   * `my-audit-platform/AGENTS.md`
   * `my-audit-platform/PROJECT_OVERVIEW.md`
   * `my-audit-platform/docs/ai_nation_2030_audit_platform_spec.md`
   * `my-audit-platform/docs/carbon_prompt.md`
   * `my-audit-platform/docs/execution_guide.md`
3. **Verify Docker is running** (`docker info`) and commit the initial scaffold:

   ```bash
   git add AGENTS.md PROJECT_OVERVIEW.md docs/
   git commit -m "chore: add hardened v1.0 spec, workspace rules, overview, and execution guide"
   ```

---

## Phase B1: Deep Research & Planning with Carbon (High Thinking)

1. Open `my-audit-platform/` in **Antigravity** (or run `agy` in the project root).
2. Select **Carbon** with **High Thinking** enabled.
3. Switch mode to **Planning** (`/plan`) and set your artifact review policy to **Request Review**.
4. **Paste this exact prompt into Carbon:**

   ```text
   /plan Read @AGENTS.md, @docs/ai_nation_2030_audit_platform_spec.md, and follow all instructions in @docs/carbon_prompt.md. Do NOT write application code yet. Complete Task 1 (Validation & Gap Analysis) in your response, save Task 2 (the full Milestone 1–4 Implementation Plan) to docs/implementation_plan.md, and then stop for my review.
   ```

---

## Phase B2: Surgical 1-Turn Red-Flag Check with Claude Opus 5.5

To conserve Claude quota, run **strictly one turn** in a fresh chat—never ask Opus 5.5 to rewrite the plan.

1. Open a **new chat** in Antigravity and select **Claude Opus 5.5**.
2. **Paste this exact 1-turn prompt:**

   ```text
   Read ONLY @AGENTS.md and @docs/implementation_plan.md. Act as a ruthless blocker filter. List ONLY fatal security holes (SSRF, container escape, DB credential leaks), 8 GB RAM / Docker crashes, or database schema contradictions in a maximum of 10 concise bullet points. No praise, no minor style nits, and do NOT rewrite or edit any files.
   ```
3. **Patch via Carbon (if blockers exist):**
   * If Opus 5.5 flags real blockers, switch back to your **Carbon** chat, paste those bullets, and tell Carbon: *"Patch `docs/implementation_plan.md` to resolve these blockers, then stop."*
4. **Commit the validated plan:**

   ```bash
   git add docs/implementation_plan.md
   git commit -m "docs: add Carbon-validated and Opus-checked v1.0 implementation plan"
   ```

---

## Phase C: Vertical Milestone Execution with Gemini Neon (High Thinking)

> **Golden Rule:** Always open a **fresh chat** for each milestone, select **Gemini Neon** (High Thinking for M1 and M4; Standard/High for M2 and M3), verify the Docker containers locally against `demo-target`, and commit to Git before moving to the next milestone.

### Milestone 1 — Thin Vertical Slice (Demoable End-to-End)

**Prompt for Neon (New Chat):**

```text
Read @AGENTS.md and @docs/implementation_plan.md. Execute ONLY Milestone 1 (Docker Compose with 8 GB dev memory caps, Postgres 16 + SKIP LOCKED job queue, FastAPI with basic tenant_id + RLS, scope_authorization, hardened zero-DB-cred scanner-worker running httpx + nuclei against demo-target under DEMO_MODE=true, split Finding/FindingObservation with encrypted + hashed evidence, ToolRun coverage logging, and basic JSON summary). Run the Milestone 1 Docker verification steps against demo-target and show me the test output. Do not start Milestone 2 until I confirm.
```

**After verification passes:**

```bash
git add .
git commit -m "feat(m1): thin vertical slice with isolated scanner, split finding schema, and postgres queue"
```

### Milestone 2 — Full Lean Scan Engine & Offline KEV/EPSS

**Prompt for Neon (New Chat):**

```text
Read @AGENTS.md and @docs/implementation_plan.md. Execute ONLY Milestone 2 (add subfinder, dnsx, cdncheck, checkdmarc, naabu in TCP connect mode, tlsx, custom Shadow AI Nuclei YAML templates, Postgres CISA KEV + EPSS enrichment tables, and deterministic deduplication fingerprints). Run the Milestone 2 verification tests inside Docker against demo-target and show me the ingested findings and ToolRun coverage output. Do not start Milestone 3 until I confirm.
```

**After verification passes:**

```bash
git add .
git commit -m "feat(m2): full lean scan engine, shadow AI templates, and offline KEV/EPSS enrichment"
```

### Milestone 3 — Governance Register, Regulatory YAML & Deterministic Report

**Prompt for Neon (New Chat):**

```text
Read @AGENTS.md and @docs/implementation_plan.md. Execute ONLY Milestone 3 (seed check_catalog from versioned Malaysian regulatory YAML in Git, build hybrid ai_asset_register supporting auto-discovered external AI + CSV/manual internal/SaaS AI import, and generate a complete evidence-grounded EN HTML/print + JSON report with a Coverage & Not-Assessed section—zero LLM required). Run the Milestone 3 verification against demo-target and show me the generated report summary. Do not start Milestone 4 until I confirm.
```

**After verification passes:**

```bash
git add .
git commit -m "feat(m3): hybrid AI governance register, versioned regulatory YAML, and deterministic reporting"
```

### Milestone 4 — Optional Sovereign LLM Explanations & Minimal Dashboard

**Prompt for Neon (New Chat):**

```text
Read @AGENTS.md and @docs/implementation_plan.md. Execute ONLY Milestone 4 (optional OpenAI-compatible triage-worker with PII/secret redaction, banner escaping, strict finding_id validator, 50-case golden test set, LLM_MOCK_MODE=true default, and minimal React/Vite dashboard built in Docker for scope confirmation, AI register management, and report export). Run the Milestone 4 end-to-end demo verification against demo-target and show me the output.
```

**After verification passes:**

```bash
git add .
git commit -m "feat(m4): optional sovereign LLM explanation worker and minimal web dashboard"
```