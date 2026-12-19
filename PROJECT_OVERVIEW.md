# Project Overview: Sovereign Cybersecurity & AI Governance Platform (Malaysia)

## 1. Elevator Pitch

A self-hosted **Sovereign Cybersecurity & AI Governance Platform** built in Malaysia for Malaysian enterprises, Bursa PLCs, GLCs, and cybersecurity audit firms. Packaged as a lean, network-isolated Docker Compose appliance, it combines deterministic external attack-surface visibility, a **hybrid AI Asset Governance Register** (auto-discovered external AI + manual/CSV internal & SaaS AI inventory), and a **versioned Malaysian regulatory mapping engine**—with an optional, model-agnostic sovereign LLM that never sends sensitive security telemetry outside Malaysia.

**Tagline:** *Built in Malaysia. Deployed on your infrastructure. Designed for enterprise trust.*

---

## 2. Three Core Product Pillars (v1.0)

1. **External Attack Surface Visibility (With Coverage Honesty):**
   * Deterministic scanning using `subfinder`, `dnsx`, `cdncheck`, `checkdmarc`, `naabu` (TCP connect mode), `tlsx`, `httpx`, and `nuclei`, enriched against local Postgres **CISA KEV + EPSS** tables.
   * Supports two explicit modes stamped on every scan: **`connected`** (external segment / cloud VM) and **`offline-import`** (air-gapped asset + feed import).
   * Every report includes a mandatory **Coverage & Not-Assessed** section so CDN-skipped or timed-out targets never falsely read as "secure."
2. **Hybrid AI Asset Governance Register:**
   * Automatically logs exposed self-hosted AI endpoints (Ollama, vLLM, Gradio, LangServe, Qdrant) as *Unverified External Exposure*.
   * Supports CSV/manual import of internal and SaaS AI tools (ChatGPT Team, Copilot, internal RAG apps) so boards and auditors get one unified AI inventory (Service, Owner, Hosting Location, Governance Status).
3. **Sovereign Compliance Intelligence:**
   * Backed by versioned Malaysian regulatory YAML in Git seeded into Postgres (`check_catalog`), separating existing law (**Cyber Security Act 2024**, **PDPA 2010 + 2024 Amendment**), published policy (**AI Nation 2030**, AIGE, MCCG), and proposed legislation (**2027 AI Governance Bill** mapped at principle level only).
   * Enforces **non-conclusive legal framing** (separating technical evidence from governance implications and human legal sign-off) and exports evidence-grounded **EN HTML/print + JSON** reports.

*(Roadmap: v1.1 adds opt-in OWASP ZAP Deep DAST; v2.0 adds AI Safety & Red-Teaming with `PyRIT`, `ModelScan`, and Malaysian multilingual benchmarks once v1.0 has paying users.)*

---

## 3. Hardened Architecture & Sovereign LLM

* **Lean Stack:** Python 3.12, FastAPI, Pydantic v2, SQLAlchemy 2.0, **PostgreSQL 16** (primary DB + `SKIP LOCKED` job queue—no Redis/ARQ), React + Vite + Tailwind (Nginx).
* **Network-Layer Isolation:** `scanner-worker` has **zero DB credentials**, runs non-root with a read-only rootfs and dropped capabilities on an egress-only `scan-net` blocking RFC1918/link-local/Docker bridges, and returns results via a narrow authenticated ingest endpoint.
* **Split Data Model:** Separates stable `Finding` lifecycles from per-scan `FindingObservation` evidence blobs (encrypted at rest + SHA-256 hashed).
* **Optional Sovereign LLM:** Deterministic templates produce complete reports with zero LLM required. When enabled via `.env` (`LLM_BASE_URL`, `LLM_MODEL`), the LLM *only* writes plain-language explanations—never generating counts, dates, severities, or CVE IDs, with PII redaction, banner escaping, and strict `finding_id` validation.
* **Deployment Profiles:** **8 GB RAM** (Dev + mock LLM, sequential scans) | **16 GB+ RAM** (Standard customer appliance + external Sovereign GPU inference).

---

## 4. Commercial & Go-To-Market Strategy

* **Primary First-Revenue Channel:** **NACSA-approved auditors** (biennial NCII audits) and **NACSA-licensed cybersecurity service providers** (Act 854). Positioning the platform as an auditor productivity and evidence-pack engine avoids competing head-on with consultancies while accelerating enterprise trust.
* **Legal Hygiene:** License strictly as a self-hosted software appliance, never run "demo scans" on prospects' live domains, and obtain formal Malaysian legal review on Act 854 naming and boundaries before launch.
* **Three Pre-v2.0 Validation Gates:** (1) Clean, low-noise attack surface + AI inventory, (2) Evidence-backed reports that real auditors use, (3) 2–3 paying Malaysian cybersecurity audit firms.