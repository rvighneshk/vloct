# Sovereign Cybersecurity & AI Governance Platform (v1.0 — Malaysia)
## Complete Milestone 1–4 Implementation Plan (Ready for Gemini Neon)

> [!IMPORTANT]
> **Execution Rule for Gemini Neon:** Implement **strictly ONE milestone per session**. All builds, database migrations, frontend compilations, scanner builds, and `pytest` suites must execute **inside Docker containers** (`AGENTS.md` Rule 1). Never install Python, Node.js, Go, or scanner binaries on the Windows host, never mount `/var/run/docker.sock`, and never target any external/third-party domain or IP during development or automated verification (`DEMO_MODE=true` targets `demo-target` exclusively). Build Docker images **sequentially** (never parallel `docker compose up --build`) to stay safely inside WSL2's ~4 GB default VM allocation on an 8 GB host.

---

## 1. Global Architecture, Network Topology & 8 GB Host Resource Budget

### 1.1 Five-Network Zero-Trust Topology & Per-Job Dynamic Egress Pinning

To eliminate DB credential leaks, SSRF from DB-connected services, DNS-rebinding/redirect scope escapes, cross-worker privilege escalation, and Docker port-publishing conflicts:

1. **Owner Credentials Isolated to One-Shot `db-migrate`:** `DATABASE_OWNER_URL` (`strata_owner`) exists **only** in the ephemeral `db-migrate` container (`restart: "no"`), which runs `alembic upgrade head` and exits before `api` starts. Runtime `api` holds **only** `DATABASE_APP_URL` (`strata_app` with `NOBYPASSRLS`) and cannot disable or alter RLS policies.
2. **`api` Is 100% Air-Gapped (`internal: true` Only):** `api` attaches only to `db-net` (`internal: true`) and `control-net` (`internal: true`), publishes **no** host ports, and initiates **zero** outbound internet requests. External network operations (`dns_txt` proof, `file_challenge` proof, and `connected`-mode CISA KEV / EPSS sync) execute as jobs on `scanner-worker` behind `scan-firewall`.
3. **Per-Job `/32` IP Allowlist & Loopback Pinning DNS (`scan-firewall`):** `scan-firewall` (`CAP_NET_ADMIN` only, `read_only: true`, `/tmp` + `/run` `tmpfs`) shares its network namespace with `scanner-worker` (`UID 10001`, `cap_drop: [ALL]`). Rather than permitting TCP to arbitrary public IPs in `connected` mode, `scan-firewall` routes target traffic through a dynamic `SCAN_ALLOWLIST` chain (default `DROP`) + a loopback pinning DNS responder (`127.0.0.1:5353`) driven only by `FIREWALL_HMAC_SECRET`-signed job grants from `api`. Direct UDP/TCP `:53` egress from `UID 10001` is dropped by netfilter, preventing DNS rebinding and third-party redirect escapes.
4. **Split Worker Credentials & Air-Gapped Default Triage:** `scanner-worker` holds `SCANNER_API_TOKEN` (scoped solely to `/internal/v1/worker/*`), while `triage-worker` holds `TRIAGE_API_TOKEN` (scoped solely to `/internal/v1/triage/*`). By default (`LLM_MOCK_MODE=true`), `triage-worker` sits **only** on `control-net` (`internal: true`) with zero internet/LAN/IMDS access; external Sovereign LLM egress requires the explicit `docker-compose.sovereign-llm.yml` override with a dedicated `/32`-pinned `triage-firewall`.
5. **Clean Host Port Publishing via `edge-net` (`web` Only):** Only `web` (`nginxinc/nginx-unprivileged:1.27-alpine`, `UID 101`, zero DB credentials) attaches to `edge-net` (`internal: false`) to publish `127.0.0.1:8080:8080` to the host while reverse-proxying `/api/` over internal `control-net` to `api:8000`.

```mermaid
flowchart LR
    subgraph Host["8 GB Dev Host (WSL2 ~4 GB Default VM)"]
        Web["web (nginx-unprivileged:1.27-alpine)\n96m cap | 127.0.0.1:8080 -> :8080"]
        API["api (FastAPI / strata_app NOBYPASSRLS)\n320m cap | 172.28.0.10 & 172.28.1.10\nNO owner creds | NO internet"]
        Migrate["db-migrate (one-shot alembic)\n192m cap | strata_owner | exits 0"]
        DB[("db (PostgreSQL 16.6)\n384m cap | 172.28.0.5\nFORCE RLS + SKIP LOCKED")]
        Triage["triage-worker (UID 10002)\n160m cap | TRIAGE_API_TOKEN\ncontrol-net ONLY (air-gapped default)"]
        Test["test-runner (one-shot pytest)\n256m cap | profile: test"]
        subgraph ScanNS["Shared NetNS (scan-firewall: 48m, CAP_NET_ADMIN)"]
            FW["scan-firewall\nSCAN_ALLOWLIST (/32 per-job)\n+ 127.0.0.1:5353 pinned DNS"]
            Worker["scanner-worker (960m cap)\nUID 10001 | read_only | cap_drop: ALL\nSCANNER_API_TOKEN | Zero DB Creds"]
        end
        Demo["demo-target (OWASP Juice Shop)\n496m cap | 172.28.3.10:3000\nProfile: demo ONLY"]
    end

    Web -->|"edge-net (127.0.0.1:8080)"| Web
    Web -->|"control-net (internal: true)"| API
    Test -.->|"control-net + db-net (strata_app)"| API
    Migrate -.->|"db-net (one-shot DDL)"| DB
    API -->|"db-net (internal: true)"| DB
    Triage -->|"control-net (/internal/v1/triage/*)"| API
    Worker -->|"control-net (/internal/v1/worker/*)"| API
    FW -->|"demo-net (internal: true, DEMO_MODE=true)"| Demo
    FW -.->|"scan-net (per-job verified /32 IPs ONLY)"| Ext(("In-Scope Verified\nPublic /32 IPs"))
```

| Network Name | Driver & Mode | Subnet | Attached Services | Security Purpose |
| :--- | :--- | :--- | :--- | :--- |
| `db-net` | `bridge` (`internal: true`) | `172.28.0.0/24` | `db` (`172.28.0.5`), `api` (`172.28.0.10`), one-shot `db-migrate` & `test-runner` | Isolates PostgreSQL 16; workers, `web`, and `demo-target` have zero L2/L3 route to `db`. |
| `control-net` | `bridge` (`internal: true`) | `172.28.1.0/24` | `api` (`172.28.1.10`), `scan-firewall` (`172.28.1.20`), `triage-worker` (`172.28.1.30`), `web` (`172.28.1.40`), `test-runner` | Air-gapped internal bus for reverse-proxied user API requests and split-token worker channels. |
| `scan-net` | `bridge` (`internal: false`) | `172.28.2.0/24` | `scan-firewall` (`172.28.2.20`) | Egress interface for `connected` jobs; locked down to per-job verified `/32` IPs in `SCAN_ALLOWLIST` (completely dropped when `DEMO_MODE=true` or `VANTAGE_POINT=offline_import`). |
| `demo-net` | `bridge` (`internal: true`) | `172.28.3.0/24` | `scan-firewall` (`172.28.3.20`), `demo-target` (`172.28.3.10`, `profiles: ["demo"]`) | Air-gapped verification subnet; allowed only when `DEMO_MODE=true`. |
| `edge-net` *(M4)* | `bridge` (`internal: false`) | `172.28.5.0/24` | `web` (`172.28.5.40`, `profiles: ["m4", "full"]`) | Allows Docker to bind `127.0.0.1:8080:8080` cleanly on a non-internal network without exposing `api` or `db` to internet egress. |

### 1.2 Realistic 8 GB Host / ~4 GB WSL2 VM Budget

On an 8 GB Windows host, WSL2 defaults to **50% of host RAM (~4.0 GB total VM memory, ~3.4–3.6 GB usable after kernel + `dockerd`)**. To prevent build-time and runtime OOM kills (`Exit Code 137`):

* **Zero Go Compilation on the Dev Host:** `Dockerfile.worker` copies pre-compiled Alpine binaries directly from official pinned `projectdiscovery/<tool>:<tag>` images onto `python:3.12.8-alpine3.20` (with `libpcap` installed for `naabu`), reducing worker image build RAM from > 2 GB to **< 150 MB** and eliminating `naabu` CGO/`libpcap` compile errors.
* **Sequential Image Builds & Bounded Vite Heap:** Images are built sequentially (`docker compose build <service>`), and `Dockerfile.web` caps Node build heap at `NODE_OPTIONS="--max-old-space-size=512"`.
* **Runtime Cgroup Accounting (Including `tmpfs`):** Linux charges `tmpfs` usage to each container's memory cgroup. `scanner-worker` keeps `/tmp` `tmpfs` at `32m`, sets `GOMEMLIMIT=420MiB` and `GOGC=40`, loads only a **KEV + high-signal curated Nuclei subset (~750 templates)**, and runs inside a **`960m`** hard cap. `pytest` runs in a separate ephemeral `test-runner` (`256m`) rather than sharing `api`'s `320m` cgroup with `uvicorn`.

| Service | Lifecycle | Base Image | `mem_limit` / `memswap_limit` | Steady RSS / Peak RSS | Key Memory-Control Settings |
| :--- | :--- | :--- | :---: | :---: | :--- |
| `db` | Always-on | `postgres:16.6-alpine` (`Dockerfile.db`) | **`384m`** | ~55 MB / ~180 MB | `shared_buffers=96MB`, `work_mem=4MB`, `maintenance_work_mem=32MB`, `max_connections=35` |
| `api` | Always-on | `python:3.12.8-slim-bookworm` | **`320m`** | ~90 MB / ~175 MB | `uvicorn --workers 1 --limit-concurrency 64`, `pool_size=5, max_overflow=5` (no `pytest` inside `api`) |
| `scan-firewall` | Always-on | `python:3.12.8-alpine3.20` | **`48m`** | ~18 MB / ~28 MB | Netfilter init + stdlib loopback allowlist & `127.0.0.1:5353` DNS pinning daemon; `/tmp` `4m` + `/run` `4m` |
| `scanner-worker` | Always-on | `python:3.12.8-alpine3.20` | **`960m`** | ~55 MB / ~380 MB | `GOMEMLIMIT=420MiB`, `GOGC=40`, `/tmp` `tmpfs` `32m`, sequential tools, ~750 curated templates (`-c 10 -bs 10`) |
| `triage-worker` *(M4)* | Always-on | `python:3.12.8-slim-bookworm` | **`160m`** | ~45 MB / ~95 MB | `LLM_MOCK_MODE=true` default; `/tmp` `tmpfs` `16m`; zero local LLM weights |
| `web` *(M4)* | Always-on | `nginxinc/nginx-unprivileged:1.27-alpine` | **`96m`** | ~14 MB / ~35 MB | `worker_processes 1;`, `/tmp` `tmpfs` `16m`; build stage uses `NODE_OPTIONS=--max-old-space-size=512` |
| `demo-target` *(demo)* | Demo profile | `bkimminich/juice-shop:v17.1.1` | **`496m`** | ~185 MB / ~350 MB | `NODE_OPTIONS=--max-old-space-size=320`, `NODE_ENV=unsafe` |
| **Always-On Total** | **All 7 active** | — | **`2,464m` (~2.41 GB)** | **~462 MB / ~1.24 GB** | **Fits comfortably inside WSL2's ~3.5 GB usable (~4.0 GB total) VM** |
| `db-migrate` | One-shot init | Reuses `api` image | `192m` | — / ~95 MB | Runs `alembic upgrade head` and exits `0` **before** `api` starts |
| `test-runner` | One-shot test | Reuses `api` image | `256m` | — / ~130 MB | `profiles: ["test"]`; executes `pytest` against `api` + `db` (`strata_app`) and exits |

### 1.3 Complete Repository Layout (Milestones 1–4)

```text
project-strata/
├── .gitattributes                           # [M1] Enforces LF line endings across all scripts/Dockerfiles/YAML/SQL
├── .gitignore                               # [M1]
├── .env.example                             # [M1]
├── THIRD_PARTY_NOTICES.md                   # [M1] MIT, Apache-2.0, and ISC attribution notices
├── docker-compose.yml                       # [M1-M4] Core hardened stack (air-gapped triage-worker default)
├── docker-compose.sovereign-llm.yml         # [M4] Optional 16 GB+ override adding /32-pinned triage-firewall for live LLM_BASE_URL
├── catalog/
│   ├── malaysia_regulatory_v1.yaml          # [M3] Versioned Malaysian law/policy/bill mappings
│   └── feeds_sample/                        # [M2] Offline deterministic KEV JSON + EPSS CSV fixtures
│       ├── cisa_kev_sample.json
│       └── epss_scores_sample.csv
├── infra/
│   ├── db/
│   │   ├── Dockerfile.db                    # [M1] postgres:16.6-alpine + tr -d '\r' CRLF-proof init script copy
│   │   └── 01_init_roles.sh                 # [M1] Creates strata_owner & strata_app + GRANT CREATE + ALTER DEFAULT PRIVILEGES
│   └── firewall/
│       ├── Dockerfile.firewall              # [M1] python:3.12.8-alpine3.20 + iptables + iptables-legacy + tr -d '\r'
│       ├── firewall-init.sh                 # [M1] Base OUTPUT lockdown + SCAN_ALLOWLIST chain + starts firewall_daemon.py
│       └── firewall_daemon.py               # [M1-M2] 127.0.0.1:9900 HMAC grant verifier (/32 allowlist) + 127.0.0.1:5353 DNS pinner
├── backend/
│   ├── Dockerfile.api                       # [M1] Non-root FastAPI + Alembic + pytest image (UID 10000)
│   ├── requirements.txt                     # [M1] Pinned Python 3.12 packages
│   ├── alembic.ini                          # [M1]
│   ├── alembic/
│   │   ├── env.py                           # [M1] Uses DATABASE_OWNER_URL (run exclusively by one-shot db-migrate)
│   │   └── versions/
│   │       ├── 0001_m1_core_schema_and_rls.py
│   │       ├── 0002_m2_kev_epss_enrichment.py
│   │       ├── 0003_m3_ai_asset_register.py
│   │       └── 0004_m4_triage_audit.py
│   ├── app/
│   │   ├── __init__.py
│   │   ├── main.py                          # [M1] FastAPI entrypoint + 2 MB internal body cap middleware
│   │   ├── config.py                        # [M1] Runtime settings (DATABASE_APP_URL ONLY; refuses DATABASE_OWNER_URL)
│   │   ├── seed_demo.py                     # [M1] Seeds Tenant Alpha & Tenant Beta via strata_app
│   │   ├── db/
│   │   │   ├── session.py                   # [M1] AsyncEngine (strata_app) + parameterized set_config() helpers
│   │   │   └── models.py                    # [M1-M4] SQLAlchemy 2.0 typed models
│   │   ├── security/
│   │   │   ├── auth.py                      # [M1] JWT bearer auth (admin, auditor) + Argon2id hashing
│   │   │   ├── worker_hmac.py               # [M1] Separate SCANNER_API_TOKEN / TRIAGE_API_TOKEN + role-bound X-Lease-Token + FIREWALL_HMAC_SECRET grants
│   │   │   ├── crypto.py                    # [M1] AES-256-GCM (v1: key ID + AAD) + SHA-256 hashing
│   │   │   ├── scope.py                     # [M1] Label-boundary scope verifier + public-suffix guard + DEMO_MODE lock
│   │   │   └── redaction.py                 # [M4] Secrets + Malaysian PII redaction + bidi/XML escaping
│   │   ├── services/
│   │   │   ├── queue.py                     # [M1] Advisory-locked stale reaper + SKIP LOCKED claimer
│   │   │   ├── ingest.py                    # [M1-M2] Scope cross-check, Asset/Finding upsert, dedup, auto-closure, KEV/EPSS join
│   │   │   ├── feeds.py                     # [M2] Offline bundle loader + worker-delegated connected KEV/EPSS ingest
│   │   │   ├── catalog_seed.py              # [M3] Git YAML -> check_catalog idempotent seeder
│   │   │   ├── ai_register.py               # [M3] Shadow AI auto-upsert + CSV/manual register service
│   │   │   ├── reporting.py                 # [M3] Deterministic EN HTML/print + JSON report engine
│   │   │   └── triage_validator.py          # [M4] Post-processor finding_id / CVE / legal-verdict validator
│   │   ├── templates/
│   │   │   └── report_en.html.j2            # [M3] Auditor-ready print-CSS HTML report template
│   │   ├── schemas/
│   │   │   ├── auth.py                      # [M1]
│   │   │   ├── scope.py                     # [M1]
│   │   │   ├── scans.py                     # [M1]
│   │   │   ├── worker.py                    # [M1] Unified SkipReason enum + 2 MB-capped ingest/verify/feed schemas
│   │   │   ├── ai_register.py               # [M3]
│   │   │   └── reports.py                   # [M3-M4]
│   │   └── api/
│   │       ├── v1/
│   │       │   ├── auth.py                  # [M1]
│   │       │   ├── scopes.py                # [M1] Enqueues scope_verify jobs for dns_txt / file_challenge
│   │       │   ├── scans.py                 # [M1]
│   │       │   ├── findings.py              # [M1-M2]
│   │       │   ├── feeds.py                 # [M2] Offline upload + enqueues feed_sync job in connected mode
│   │       │   ├── ai_register.py           # [M3]
│   │       │   └── reports.py               # [M3]
│   │       └── internal/
│   │           ├── worker.py                # [M1-M2] Requires SCANNER_API_TOKEN + role=scanner X-Lease-Token
│   │           └── triage.py                # [M4] Requires TRIAGE_API_TOKEN + role=triage X-Lease-Token
│   └── tests/
│       ├── conftest.py
│       ├── test_m1_vertical_slice.py
│       ├── test_m2_full_engine.py
│       ├── test_m3_governance_report.py
│       ├── test_m4_triage_and_golden.py
│       └── fixtures/
│           └── golden_50_cases.json
├── worker/
│   ├── Dockerfile.worker                    # [M1-M2] Pre-built official ProjectDiscovery Alpine binaries + libpcap + UID 10001
│   ├── requirements.worker.txt              # [M1-M2] httpx, pydantic, pydantic-settings, dnspython, checkdmarc
│   ├── prune_templates.py                   # [M1-M2] Build-time script keeping only KEV CVEs + curated misconfig/exposure/SSL/DNS templates (~750 total)
│   ├── custom_templates/
│   │   ├── demo/
│   │   │   └── juice-shop-surface.yaml      # [M1]
│   │   └── shadow_ai/                       # [M2]
│   │       ├── ai-ollama-unauth-api.yaml
│   │       ├── ai-vllm-openai-models.yaml
│   │       ├── ai-gradio-config-exposure.yaml
│   │       ├── ai-langserve-openapi.yaml
│   │       └── ai-qdrant-collections-unauth.yaml
│   └── scanner/
│       ├── __init__.py
│       ├── main.py                          # [M1-M2] Handles scan, scope_verify, and feed_sync jobs sequentially
│       ├── config.py                        # [M1]
│       ├── firewall_client.py               # [M1-M2] Calls http://127.0.0.1:9900 with api-signed firewall_grant_token
│       ├── runner.py                        # [M1] create_subprocess_exec, start_new_session, pgid kill, streamed JSONL caps
│       └── stages/
│           ├── scope_and_feeds.py           # [M1-M2] Executes dns_txt, IP-pinned file_challenge, and connected KEV/EPSS fetch
│           ├── httpx_stage.py               # [M1]
│           ├── nuclei_stage.py              # [M1-M2]
│           ├── passive_recon.py             # [M2] subfinder + dnsx + cdncheck + checkdmarc
│           └── active_infra.py              # [M2] naabu (-s c) + tlsx (-host IP:port -sni FQDN)
├── triage/                                  # [M4] Zero-DB-cred optional Sovereign LLM worker (TRIAGE_API_TOKEN only)
│   ├── Dockerfile.triage
│   ├── requirements.triage.txt
│   └── triage_worker/
│       ├── __init__.py
│       ├── main.py
│       ├── mock_provider.py
│       └── openai_provider.py
└── web/                                     # [M4] Unprivileged Nginx 1.27 (:8080) + React 18 / Vite 5 / Tailwind 3 SPA
    ├── Dockerfile.web
    ├── nginx.conf                           # [M4] listen 8080; pid /tmp/nginx.pid; all *_temp_path under /tmp
    ├── package.json
    ├── tsconfig.json
    ├── vite.config.ts
    ├── tailwind.config.js
    ├── postcss.config.js
    ├── index.html
    └── src/
        ├── main.tsx
        ├── App.tsx
        ├── api/client.ts
        └── pages/
            ├── LoginPage.tsx
            ├── ScopeAndScansPage.tsx
            ├── FindingsAndCoveragePage.tsx
            ├── AiGovernanceRegisterPage.tsx
            └── ReportsExportPage.tsx
```

### 1.4 Required Environment Variables (`.env.example`)

```dotenv
# --- Operating Mode & Legal Safety Gate ---
DEMO_MODE=true
VANTAGE_POINT=demo                           # connected | offline_import | demo
MAX_CONCURRENT_SCANS=1                       # Keep at 1 on 8 GB dev hosts

# --- PostgreSQL 16 Credentials ---
POSTGRES_DB=strata
POSTGRES_SUPER_PASSWORD=local_super_change_me
POSTGRES_OWNER_USER=strata_owner
POSTGRES_OWNER_PASSWORD=local_owner_change_me
POSTGRES_APP_USER=strata_app
POSTGRES_APP_PASSWORD=local_app_change_me
# Used ONLY by one-shot db-migrate (NEVER mounted into api, scanner-worker, triage-worker, or web)
DATABASE_OWNER_URL=postgresql+asyncpg://strata_owner:local_owner_change_me@db:5432/strata
# Used by runtime api & one-shot test-runner (NOSUPERUSER NOBYPASSRLS)
DATABASE_APP_URL=postgresql+asyncpg://strata_app:local_app_change_me@db:5432/strata

# --- Control Plane Auth, Split Worker Tokens & Firewall Grant Secret ---
JWT_SECRET_KEY=dev_jwt_secret_replace_with_32_byte_hex_in_prod_0123456789abcdef
JWT_EXPIRE_MINUTES=480
SCANNER_API_TOKEN=dev_scanner_token_replace_with_32_byte_hex_1111222233334444
TRIAGE_API_TOKEN=dev_triage_token_replace_with_32_byte_hex_5555666677778888
WORKER_HMAC_SECRET=dev_worker_lease_hmac_replace_with_32_byte_hex_fedcba9876543210
FIREWALL_HMAC_SECRET=dev_firewall_grant_hmac_replace_with_32_byte_hex_9999aaaabbbbcccc
# Comma-separated keyring: active key first. 32 raw bytes URL-safe base64 encoded (44 chars).
EVIDENCE_ENCRYPTION_KEYS=v1=MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=

# --- Optional Sovereign LLM Gateway (Milestone 4) ---
LLM_MOCK_MODE=true
LLM_BASE_URL=https://sovereign-llm.internal.my/v1
LLM_API_KEY=mock-not-used-when-mock-mode-true
LLM_MODEL=qwen2.5-14b-instruct
LLM_TIMEOUT_SECONDS=30
```

### 1.5 Pinned Package & Pre-Built Binary Versions

* **Backend (`backend/requirements.txt`):**
  * `fastapi==0.115.6`, `uvicorn[standard]==0.32.1`, `pydantic==2.10.3`, `pydantic-settings==2.6.1`, `sqlalchemy[asyncio]==2.0.36`, `asyncpg==0.30.0`, `alembic==1.14.0`, `cryptography==44.0.0`, `pyjwt==2.10.1`, `pwdlib[argon2]==0.2.1`, `pyyaml==6.0.2`, `jinja2==3.1.4`, `python-multipart==0.0.19`, `httpx==0.28.1`, `pytest==8.3.4`, `pytest-asyncio==0.24.0`
* **Scanner Worker (`worker/requirements.worker.txt` — prebuilt `musllinux` / pure-Python wheels on Alpine 3.20):**
  * `httpx==0.28.1`, `pydantic==2.10.3`, `pydantic-settings==2.6.1`, `dnspython==2.7.0` *(ISC)*, `checkdmarc==5.7.1` *(Apache-2.0)*
* **Pre-Built Official ProjectDiscovery Alpine Binaries (`COPY --from=...` in `worker/Dockerfile.worker`):**
  * `projectdiscovery/httpx:v1.6.10` *(MIT)*
  * `projectdiscovery/nuclei:v3.3.7` *(MIT)*
  * `projectdiscovery/subfinder:v2.6.7` *(MIT — added in M2)*
  * `projectdiscovery/dnsx:v1.2.1` *(MIT — added in M2)*
  * `projectdiscovery/cdncheck:v1.1.0` *(MIT — added in M2)*
  * `projectdiscovery/naabu:v2.3.3` *(MIT, runs with Alpine `libpcap` in `-s c` TCP connect mode — added in M2)*
  * `projectdiscovery/tlsx:v1.1.7` *(MIT — added in M2)*
  * `projectdiscovery/nuclei-templates` pinned tag `v10.1.0` *(MIT — filtered by `prune_templates.py` to ~750 KEV + curated templates)*

---

## 2. Database Role Bootstrap, Schema, Composite Tenant FKs, RLS & Queue

### 2.1 CRLF-Proof PostgreSQL 16 Role Bootstrap (`infra/db/Dockerfile.db` & `01_init_roles.sh`)

To prevent Windows `CRLF` checkout corruption and satisfy PostgreSQL 15/16 `public` schema ownership + future M1–M4 migration grants:

* **`infra/db/Dockerfile.db`:**
  ```dockerfile
  FROM postgres:16.6-alpine
  COPY 01_init_roles.sh /tmp/01_init_roles.sh
  RUN tr -d '\r' < /tmp/01_init_roles.sh > /docker-entrypoint-initdb.d/01_init_roles.sh && \
      chmod 0755 /docker-entrypoint-initdb.d/01_init_roles.sh && \
      rm /tmp/01_init_roles.sh
  ```
* **`infra/db/01_init_roles.sh`:**
  ```sh
  #!/bin/sh
  set -eu

  psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<-EOSQL
      CREATE ROLE ${POSTGRES_OWNER_USER} WITH LOGIN PASSWORD '${POSTGRES_OWNER_PASSWORD}' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
      CREATE ROLE ${POSTGRES_APP_USER}   WITH LOGIN PASSWORD '${POSTGRES_APP_PASSWORD}'   NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;

      REVOKE CREATE ON SCHEMA public FROM PUBLIC;
      GRANT CONNECT ON DATABASE ${POSTGRES_DB} TO ${POSTGRES_OWNER_USER}, ${POSTGRES_APP_USER};
      GRANT USAGE, CREATE ON SCHEMA public TO ${POSTGRES_OWNER_USER};
      GRANT USAGE ON SCHEMA public TO ${POSTGRES_APP_USER};

      ALTER DEFAULT PRIVILEGES FOR ROLE ${POSTGRES_OWNER_USER} IN SCHEMA public
          GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO ${POSTGRES_APP_USER};
      ALTER DEFAULT PRIVILEGES FOR ROLE ${POSTGRES_OWNER_USER} IN SCHEMA public
          GRANT USAGE, SELECT, UPDATE ON SEQUENCES TO ${POSTGRES_APP_USER};
  EOSQL
  ```
* **Runtime Enforcement:** `db-migrate` connects as `strata_owner` (owning all tables created across M1–M4 so `ALTER DEFAULT PRIVILEGES FOR ROLE strata_owner` automatically grants DML to `strata_app`), then terminates. `api` connects exclusively as `strata_app` (`NOBYPASSRLS`) and sets transaction-local context via parameterized `SELECT set_config('app.current_tenant_id', :tenant_id, true)`.

### 2.2 Complete SQLAlchemy 2.0 & PostgreSQL 16 Data Model Specification

Every tenant table enforces `ENABLE ROW LEVEL SECURITY` + `FORCE ROW LEVEL SECURITY` with `tenant_isolation_policy`:
`USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid) WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)` (unless explicitly extended below for `tenants`, `users`, and `job_queue`).

1. **`tenants` & `users`:**
   * `tenants`: `id UUID PK`, `name VARCHAR(200) NOT NULL`, `slug VARCHAR(100) UNIQUE NOT NULL`, `created_at TIMESTAMPTZ DEFAULT now()`. RLS: `id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid OR current_setting('app.auth_lookup', true) = 'true'`.
   * `users`: `id UUID PK`, `tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE`, `email VARCHAR(255) UNIQUE NOT NULL`, `password_hash VARCHAR(255) NOT NULL`, `role VARCHAR(32) CHECK (role IN ('admin', 'auditor'))`, `is_active BOOL DEFAULT TRUE`, `created_at TIMESTAMPTZ DEFAULT now()`, `UNIQUE (id, tenant_id)`. RLS: `tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid OR current_setting('app.auth_lookup', true) = 'true'`.
2. **`scope_authorization`:**
   * `id UUID PK`, `tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE`, `asset_or_domain VARCHAR(255) NOT NULL`, `include_subdomains BOOL NOT NULL DEFAULT FALSE`, `proof_method VARCHAR(32) NOT NULL CHECK (proof_method IN ('dns_txt', 'file_challenge', 'manual_attestation', 'demo_mode'))`, `token VARCHAR(128) NOT NULL`, `verification_status VARCHAR(24) NOT NULL DEFAULT 'pending' CHECK (verification_status IN ('pending', 'verified', 'failed'))`, `verified_at TIMESTAMPTZ NULL`, `ttl_expires_at TIMESTAMPTZ NOT NULL`, `revoked_at TIMESTAMPTZ NULL`, `confirmed_by_user_id UUID NOT NULL`, `created_at TIMESTAMPTZ DEFAULT now()`, `UNIQUE (id, tenant_id)`, `FOREIGN KEY (confirmed_by_user_id, tenant_id) REFERENCES users(id, tenant_id)`.
3. **`scans` (`Scan`):**
   * `id UUID PK`, `tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE`, `vantage_point VARCHAR(32) NOT NULL CHECK (vantage_point IN ('connected', 'offline_import', 'demo'))`, `scope_snapshot_json JSONB NOT NULL`, `enrichment_as_of TIMESTAMPTZ NULL`, `status VARCHAR(32) NOT NULL CHECK (status IN ('queued', 'running', 'completed', 'partial', 'failed', 'cancelled'))`, `triage_status VARCHAR(32) NOT NULL DEFAULT 'not_requested' CHECK (triage_status IN ('not_requested', 'queued', 'running', 'completed', 'fallback_deterministic'))`, `created_by_user_id UUID NOT NULL`, `started_at TIMESTAMPTZ NULL`, `completed_at TIMESTAMPTZ NULL`, `error_summary TEXT NULL`, `created_at TIMESTAMPTZ DEFAULT now()`, `UNIQUE (id, tenant_id)`, `FOREIGN KEY (created_by_user_id, tenant_id) REFERENCES users(id, tenant_id)`.
4. **`tool_runs` (`ToolRun`) & Unified `SkipReason` Enum:**
   * `id UUID PK`, `tenant_id UUID NOT NULL`, `scan_id UUID NOT NULL`, `tool_name VARCHAR(64) NOT NULL`, `tool_version VARCHAR(64) NOT NULL`, `exit_status INT NOT NULL`, `targets_attempted JSONB NOT NULL DEFAULT '[]'`, `targets_skipped_json JSONB NOT NULL DEFAULT '[]'`, `executed_check_ids_json JSONB NOT NULL DEFAULT '[]'`, `duration_ms INT NOT NULL DEFAULT 0`, `stderr_summary TEXT NULL`, `started_at TIMESTAMPTZ DEFAULT now()`, `completed_at TIMESTAMPTZ DEFAULT now()`, `UNIQUE (id, tenant_id)`, `FOREIGN KEY (scan_id, tenant_id) REFERENCES scans(id, tenant_id) ON DELETE CASCADE`.
   * **Canonical `SkipReason` Enum (defined once in M1 `backend/app/schemas/worker.py` for M1–M4):**
     `cdn_waf_third_party_skipped` | `mode_passive_recon_disabled` | `non_fqdn_demo_host` | `dns_nxdomain_or_unresolvable` | `out_of_scope_or_private_ip` | `timeout_or_unreachable` | `rate_limit_or_output_cap`.
5. **`assets` (Canonical `Asset`):**
   * `id UUID PK`, `tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE`, `hostname VARCHAR(255) NOT NULL`, `port INT NOT NULL DEFAULT 0 CHECK (port BETWEEN 0 AND 65535)`, `scheme VARCHAR(16) NOT NULL DEFAULT 'dns'`, `last_resolved_ip VARCHAR(64) NULL`, `is_cdn_waf BOOL NOT NULL DEFAULT FALSE`, `cdn_provider VARCHAR(64) NULL`, `tech_stack_json JSONB NOT NULL DEFAULT '[]'`, `metadata_json JSONB NOT NULL DEFAULT '{}'`, `first_seen TIMESTAMPTZ DEFAULT now()`, `last_seen TIMESTAMPTZ DEFAULT now()`, `UNIQUE (tenant_id, hostname, port, scheme)`, `UNIQUE (id, tenant_id)`.
6. **`findings` (Stable Lifecycle `Finding`):**
   * `id UUID PK`, `tenant_id UUID NOT NULL`, `asset_id UUID NOT NULL`, `check_id VARCHAR(128) NOT NULL` *(left-joined to `check_catalog.check_id`)*, `title VARCHAR(500) NOT NULL`, `normalized_endpoint VARCHAR(512) NOT NULL DEFAULT '/'`, `dedup_fingerprint CHAR(64) NOT NULL`, `cve_id VARCHAR(32) NULL`, `cwe_id VARCHAR(32) NULL`, `severity VARCHAR(16) NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info'))`, `severity_source VARCHAR(32) NOT NULL CHECK (severity_source IN ('check_catalog', 'nuclei_template', 'kev_override', 'human_override'))`, `severity_original VARCHAR(16) NOT NULL`, `confidence VARCHAR(16) NOT NULL CHECK (confidence IN ('verified', 'detected', 'inferred'))`, `status VARCHAR(24) NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'fixed', 'accepted_risk', 'false_positive'))`, `human_review_status VARCHAR(24) NOT NULL DEFAULT 'pending' CHECK (human_review_status IN ('pending', 'reviewed', 'accepted_risk', 'false_positive'))`, `llm_explanation_json JSONB NULL`, `first_seen TIMESTAMPTZ DEFAULT now()`, `last_seen TIMESTAMPTZ DEFAULT now()`, `UNIQUE (tenant_id, dedup_fingerprint)`, `UNIQUE (id, tenant_id)`, `FOREIGN KEY (asset_id, tenant_id) REFERENCES assets(id, tenant_id) ON DELETE CASCADE`.
7. **`finding_observations` (`FindingObservation`):**
   * `id UUID PK`, `tenant_id UUID NOT NULL`, `finding_id UUID NOT NULL`, `scan_id UUID NOT NULL`, `tool_run_id UUID NOT NULL`, `template_version VARCHAR(64) NOT NULL DEFAULT 'v1'`, `kev_date_added DATE NULL`, `epss_score NUMERIC(6,5) NULL`, `epss_percentile NUMERIC(6,5) NULL`, `encrypted_evidence_blob BYTEA NOT NULL`, `evidence_sha256_hash CHAR(64) NOT NULL`, `observed_at TIMESTAMPTZ DEFAULT now()`, `UNIQUE (scan_id, tool_run_id, finding_id)`, composite FKs to `findings(id, tenant_id)`, `scans(id, tenant_id)`, and `tool_runs(id, tenant_id)` with `ON DELETE CASCADE`.
8. **`check_catalog` (Global Versioned Reference Table — Created in M1, Seeded in M3):**
   * `check_id VARCHAR(128) PK`, `title VARCHAR(500) NOT NULL`, `default_severity VARCHAR(16) NOT NULL`, `cwe_id VARCHAR(32) NULL`, `category VARCHAR(64) NOT NULL`, `is_shadow_ai_detector BOOL NOT NULL DEFAULT FALSE`, `ai_service_type VARCHAR(32) NULL`, `deterministic_explanation TEXT NOT NULL`, `deterministic_remediation TEXT NOT NULL`, `governance_implication TEXT NOT NULL`, `regulatory_mappings_json JSONB NOT NULL DEFAULT '[]'`, `catalog_version VARCHAR(32) NOT NULL`, `updated_at TIMESTAMPTZ DEFAULT now()`.
9. **`job_queue` (PostgreSQL 16 `SKIP LOCKED` Queue — Tenant + System Jobs):**
   * `id UUID PK`, `tenant_id UUID NULL REFERENCES tenants(id) ON DELETE CASCADE` *(non-null for `scan`, `scope_verify`, `triage`; null only for global `feed_sync`)*, `scan_id UUID NULL`, `scope_id UUID NULL`, `job_type VARCHAR(24) NOT NULL CHECK (job_type IN ('scan', 'scope_verify', 'feed_sync', 'triage'))`, `priority INT NOT NULL DEFAULT 0`, `payload_json JSONB NOT NULL DEFAULT '{}'`, `status VARCHAR(24) NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'running', 'completed', 'failed', 'dead_letter', 'cancelled'))`, `attempt_count INT NOT NULL DEFAULT 0`, `max_attempts INT NOT NULL DEFAULT 3`, `lease_id UUID NULL`, `worker_id VARCHAR(64) NULL`, `available_at TIMESTAMPTZ NOT NULL DEFAULT now()`, `started_at TIMESTAMPTZ NULL`, `heartbeat_at TIMESTAMPTZ NULL`, `visibility_timeout_at TIMESTAMPTZ NULL`, `completed_at TIMESTAMPTZ NULL`, `last_error TEXT NULL`, `created_at TIMESTAMPTZ DEFAULT now()`, `updated_at TIMESTAMPTZ DEFAULT now()`.
   * `FOREIGN KEY (scan_id, tenant_id) REFERENCES scans(id, tenant_id) ON DELETE CASCADE`
   * `FOREIGN KEY (scope_id, tenant_id) REFERENCES scope_authorization(id, tenant_id) ON DELETE CASCADE`
   * `CHECK ((job_type = 'feed_sync' AND tenant_id IS NULL AND scan_id IS NULL AND scope_id IS NULL) OR (job_type IN ('scan', 'triage') AND tenant_id IS NOT NULL AND scan_id IS NOT NULL AND scope_id IS NULL) OR (job_type = 'scope_verify' AND tenant_id IS NOT NULL AND scope_id IS NOT NULL AND scan_id IS NULL))` *(prevents `MATCH SIMPLE` partial-NULL bypass of composite tenant FKs)*
   * `CREATE UNIQUE INDEX uq_job_queue_active_scan ON job_queue (scan_id, job_type) WHERE scan_id IS NOT NULL AND status IN ('queued', 'running');`
   * **RLS Policy on `job_queue`:**
     ```sql
     CREATE POLICY job_queue_isolation_policy ON job_queue
       USING (
         (tenant_id IS NOT NULL AND tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
         OR current_setting('app.worker_scheduler', true) = 'true'
       )
       WITH CHECK (
         (tenant_id IS NOT NULL AND tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
         OR current_setting('app.worker_scheduler', true) = 'true'
       );
     ```
10. **`kev_catalog` & `epss_scores` (Milestone 2 Global Enrichment Tables):**
    * `kev_catalog`: `cve_id VARCHAR(32) PK`, `vendor_project`, `product`, `vulnerability_name`, `date_added DATE NOT NULL`, `short_description`, `required_action`, `due_date DATE NULL`, `known_ransomware_campaign_use`, `catalog_version`, `imported_at TIMESTAMPTZ DEFAULT now()`.
    * `epss_scores`: `cve_id VARCHAR(32) PK`, `epss_score NUMERIC(6,5) NOT NULL`, `epss_percentile NUMERIC(6,5) NOT NULL`, `model_date DATE NOT NULL`, `imported_at TIMESTAMPTZ DEFAULT now()`.
11. **`ai_asset_register` (Milestone 3 Hybrid Register — Collision-Safe Disjoint Indexes):**
    * `id UUID PK`, `tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE`, `service_name VARCHAR(255) NOT NULL`, `service_type VARCHAR(32) NOT NULL CHECK (service_type IN ('inference', 'vector_db', 'orchestration', 'ui', 'saas_llm'))`, `discovery_source VARCHAR(24) NOT NULL CHECK (discovery_source IN ('nuclei_auto', 'csv_import', 'manual'))`, `host_asset_id UUID NULL`, `external_endpoint VARCHAR(512) NULL`, `business_owner VARCHAR(255) NULL`, `technical_owner VARCHAR(255) NULL`, `hosting_location VARCHAR(128) NOT NULL DEFAULT 'unknown'`, `data_classification VARCHAR(32) NOT NULL DEFAULT 'unclassified'`, `approved_use_case TEXT NULL`, `governance_status VARCHAR(24) NOT NULL DEFAULT 'unverified' CHECK (governance_status IN ('registered', 'pending_review', 'unverified'))`, `source_finding_id UUID NULL`, `last_verified_at TIMESTAMPTZ NOT NULL DEFAULT now()`, `created_at TIMESTAMPTZ DEFAULT now()`, `updated_at TIMESTAMPTZ DEFAULT now()`.
    * `FOREIGN KEY (host_asset_id, tenant_id) REFERENCES assets(id, tenant_id) ON DELETE SET NULL (host_asset_id)`
    * `FOREIGN KEY (source_finding_id, tenant_id) REFERENCES findings(id, tenant_id) ON DELETE SET NULL (source_finding_id)`
    * **Disjoint Partial Unique Indexes (Prevents Collision When `Asset` Deletion Nulls `host_asset_id`):**
      ```sql
      CREATE UNIQUE INDEX uq_ai_register_auto_host
          ON ai_asset_register (tenant_id, host_asset_id, service_type)
          WHERE discovery_source = 'nuclei_auto' AND host_asset_id IS NOT NULL;

      CREATE UNIQUE INDEX uq_ai_register_manual_csv
          ON ai_asset_register (tenant_id, lower(service_name), service_type)
          WHERE discovery_source IN ('csv_import', 'manual');
      ```

---

## 3. Hardened Compose, Per-Job Egress Firewall & Pre-Built Worker Blueprint

### 3.1 `infra/firewall/firewall-init.sh` & `firewall_daemon.py`

* **`Dockerfile.firewall`:** Built on `python:3.12.8-alpine3.20` with `apk add --no-cache iptables iptables-legacy` and `tr -d '\r'` applied to `firewall-init.sh` and `firewall_daemon.py` during `docker build`. Mounts **both** `/tmp` (`4m`) and `/run` (`4m`) as writable `tmpfs` so `iptables-legacy`'s `/run/xtables.lock` always succeeds under `read_only: true`.
* **`firewall-init.sh`:**
  ```sh
  #!/bin/sh
  set -eu

  if iptables-nft -L OUTPUT >/dev/null 2>&1; then
      export IPT="iptables-nft"
      export IP6T="ip6tables-nft"
  elif iptables-legacy -L OUTPUT >/dev/null 2>&1; then
      export IPT="iptables-legacy"
      export IP6T="ip6tables-legacy"
  else
      echo "FATAL: No working iptables backend in kernel" >&2
      exit 1
  fi

  # 1. Drop all non-loopback IPv6 (blocks ::ffff:0:0/96 IPv4-mapped IPv6 & fe80::/10 link-local SSRF)
  $IP6T -F OUTPUT
  $IP6T -P OUTPUT DROP
  $IP6T -A OUTPUT -o lo -j ACCEPT

  # 2. Reset IPv4 OUTPUT & create dynamic per-job SCAN_ALLOWLIST chain
  $IPT -F OUTPUT
  $IPT -P OUTPUT DROP
  $IPT -N SCAN_ALLOWLIST 2>/dev/null || $IPT -F SCAN_ALLOWLIST

  # 3. Allow loopback (127.0.0.1:9900 control, 127.0.0.1:5353 pinned DNS, 127.0.0.11:53 Docker DNS for UID 0) & established replies
  $IPT -A OUTPUT -o lo -j ACCEPT
  $IPT -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  $IPT -A OUTPUT ! -o lo -d 127.0.0.0/8 -j REJECT

  # 4. Block scanner-worker (UID 10001) from bypassing 127.0.0.1:5353 via direct external UDP/TCP port 53
  $IPT -A OUTPUT -m owner --uid-owner 10001 -p udp --dport 53 -j REJECT
  $IPT -A OUTPUT -m owner --uid-owner 10001 -p tcp --dport 53 -j REJECT

  # 5. Allow narrow control-plane channel ONLY to api (172.28.1.10:8000)
  $IPT -A OUTPUT -d 172.28.1.10/32 -p tcp --dport 8000 -j ACCEPT

  # 6. Mode-specific base rules before jumping to per-job SCAN_ALLOWLIST
  if [ "${DEMO_MODE:-false}" = "true" ]; then
      # DEMO_MODE: allow ONLY demo-target (172.28.3.10:3000); SCAN_ALLOWLIST remains empty and external internet is DROPPED
      $IPT -A OUTPUT -d 172.28.3.10/32 -p tcp --dport 3000 -j ACCEPT
  else
      # Production: unconditionally REJECT all private, link-local/IMDS, CGNAT, Docker bridge, TEST-NET, and multicast CIDRs
      for CIDR in \
          0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 169.254.0.0/16 172.16.0.0/12 \
          192.0.0.0/24 192.0.2.0/24 192.168.0.0/16 198.18.0.0/15 \
          198.51.100.0/24 203.0.113.0/24 224.0.0.0/4 240.0.0.0/4; do
          $IPT -A OUTPUT -d "$CIDR" -j REJECT
      done
      # Allow ONLY scan-firewall daemon (UID 0) upstream UDP/TCP 53 resolution during grant activation
      if [ "${VANTAGE_POINT:-connected}" = "connected" ]; then
          $IPT -A OUTPUT -m owner --uid-owner 0 -p udp --dport 53 -j ACCEPT
          $IPT -A OUTPUT -m owner --uid-owner 0 -p tcp --dport 53 -j ACCEPT
          $IPT -A OUTPUT -j SCAN_ALLOWLIST
      fi
  fi

  exec python /usr/local/bin/firewall_daemon.py
  ```
* **`firewall_daemon.py` (Python stdlib only, ~18 MB RSS, writes `/tmp/firewall_ready` once listeners bind):**
  * **`127.0.0.1:9900` (`POST /allowlist/activate` & `POST /allowlist/clear`):** Accepts `firewall_grant_token` (HMAC-SHA256 signed by `api` with `FIREWALL_HMAC_SECRET`, encoding `job_id`, `job_type`, `phase`, `authorized_domains`, `exp`). `scanner-worker` does **not** possess `FIREWALL_HMAC_SECRET`.
    * Verifies HMAC + expiry, validates that every requested hostname satisfies strict label-boundary matching against `authorized_domains` (or pinned CISA/FIRST feed domains for `job_type='feed_sync'`, or curated passive CT domains during the 15-second `phase='passive_ct'`), resolves A records once via `127.0.0.11:53` (rejecting any private/IMDS/CGNAT/bridge IP when `DEMO_MODE=false`), flushes `SCAN_ALLOWLIST`, inserts exact `-d <verified_ip>/32 -p tcp -j ACCEPT` rules into `SCAN_ALLOWLIST`, freezes `(hostname -> verified_ip)` in memory, and auto-flushes `SCAN_ALLOWLIST` on `/allowlist/clear` or `exp`.
  * **`127.0.0.1:5353` (Loopback Authoritative Pinning DNS Responder):** Answers DNS queries from `scanner-worker` (`dnsx`, `httpx`, `nuclei`, `checkdmarc`): returns the frozen `verified_ip` for allowlisted hostnames (or resolves `demo-target -> 172.28.3.10` in `DEMO_MODE=true`), forwards TXT/MX/NS/CAA/CNAME queries strictly for in-scope `authorized_domains` (and `_dmarc.`/`_mta-sts.`/`_strata-verify.` subdomains), and returns `REFUSED` for every out-of-scope domain.

### 3.2 Complete `docker-compose.yml` (8 GB Host Safe + Split Tokens + One-Shot `db-migrate` & `test-runner`)

```yaml
services:
  db:
    build:
      context: ./infra/db
      dockerfile: Dockerfile.db
    restart: unless-stopped
    environment:
      POSTGRES_DB: ${POSTGRES_DB:-strata}
      POSTGRES_PASSWORD: ${POSTGRES_SUPER_PASSWORD}
      POSTGRES_OWNER_USER: ${POSTGRES_OWNER_USER:-strata_owner}
      POSTGRES_OWNER_PASSWORD: ${POSTGRES_OWNER_PASSWORD}
      POSTGRES_APP_USER: ${POSTGRES_APP_USER:-strata_app}
      POSTGRES_APP_PASSWORD: ${POSTGRES_APP_PASSWORD}
    command:
      - "postgres"
      - "-c"
      - "shared_buffers=96MB"
      - "-c"
      - "work_mem=4MB"
      - "-c"
      - "maintenance_work_mem=32MB"
      - "-c"
      - "effective_cache_size=192MB"
      - "-c"
      - "max_connections=35"
    volumes:
      - pgdata:/var/lib/postgresql/data
    networks:
      db-net:
        ipv4_address: 172.28.0.5
    expose:
      - "5432"
    mem_limit: 384m
    memswap_limit: 384m
    deploy:
      resources:
        limits:
          cpus: "1.0"
          memory: 384M
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -h 127.0.0.1 -p 5432 -U ${POSTGRES_APP_USER:-strata_app} -d ${POSTGRES_DB:-strata}"]
      interval: 5s
      timeout: 3s
      retries: 15

  db-migrate:
    build:
      context: .
      dockerfile: backend/Dockerfile.api
    image: strata-api:local
    restart: "no"
    depends_on:
      db:
        condition: service_healthy
    user: "10000:10000"
    command: ["alembic", "upgrade", "head"]
    environment:
      DATABASE_OWNER_URL: ${DATABASE_OWNER_URL}
      HOME: /tmp
      PYTHONDONTWRITEBYTECODE: "1"
    networks:
      - db-net
    read_only: true
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=16m,uid=10000,gid=10000,mode=1777
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    mem_limit: 192m
    memswap_limit: 192m

  api:
    image: strata-api:local
    build:
      context: .
      dockerfile: backend/Dockerfile.api
    restart: unless-stopped
    depends_on:
      db:
        condition: service_healthy
      db-migrate:
        condition: service_completed_successfully
    user: "10000:10000"
    init: true
    environment:
      DEMO_MODE: ${DEMO_MODE:-true}
      VANTAGE_POINT: ${VANTAGE_POINT:-demo}
      MAX_CONCURRENT_SCANS: ${MAX_CONCURRENT_SCANS:-1}
      # NOTE: DATABASE_OWNER_URL is intentionally OMITTED so api cannot bypass or alter RLS
      DATABASE_APP_URL: ${DATABASE_APP_URL}
      JWT_SECRET_KEY: ${JWT_SECRET_KEY}
      JWT_EXPIRE_MINUTES: ${JWT_EXPIRE_MINUTES:-480}
      SCANNER_API_TOKEN: ${SCANNER_API_TOKEN}
      TRIAGE_API_TOKEN: ${TRIAGE_API_TOKEN}
      WORKER_HMAC_SECRET: ${WORKER_HMAC_SECRET}
      FIREWALL_HMAC_SECRET: ${FIREWALL_HMAC_SECRET}
      EVIDENCE_ENCRYPTION_KEYS: ${EVIDENCE_ENCRYPTION_KEYS}
      LLM_MOCK_MODE: ${LLM_MOCK_MODE:-true}
      HOME: /tmp
      PYTHONDONTWRITEBYTECODE: "1"
    expose:
      - "8000"
    networks:
      db-net:
        ipv4_address: 172.28.0.10
      control-net:
        ipv4_address: 172.28.1.10
    read_only: true
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=32m,uid=10000,gid=10000,mode=1777
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    mem_limit: 320m
    memswap_limit: 320m
    deploy:
      resources:
        limits:
          cpus: "1.0"
          memory: 320M
    healthcheck:
      test: ["CMD", "python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz')"]
      interval: 5s
      timeout: 3s
      retries: 10

  scan-firewall:
    build:
      context: ./infra/firewall
      dockerfile: Dockerfile.firewall
    restart: unless-stopped
    environment:
      DEMO_MODE: ${DEMO_MODE:-true}
      VANTAGE_POINT: ${VANTAGE_POINT:-demo}
      FIREWALL_HMAC_SECRET: ${FIREWALL_HMAC_SECRET}
      PYTHONDONTWRITEBYTECODE: "1"
    cap_drop:
      - ALL
    cap_add:
      - NET_ADMIN
    security_opt:
      - no-new-privileges:true
    read_only: true
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=4m
      - /run:rw,noexec,nosuid,nodev,size=4m
    networks:
      control-net:
        ipv4_address: 172.28.1.20
      scan-net:
        ipv4_address: 172.28.2.20
      demo-net:
        ipv4_address: 172.28.3.20
    mem_limit: 48m
    memswap_limit: 48m
    deploy:
      resources:
        limits:
          cpus: "0.15"
          memory: 48M
    healthcheck:
      test: ["CMD", "test", "-f", "/tmp/firewall_ready"]
      interval: 2s
      timeout: 2s
      retries: 10

  scanner-worker:
    build:
      context: ./worker
      dockerfile: Dockerfile.worker
    restart: unless-stopped
    depends_on:
      api:
        condition: service_healthy
      scan-firewall:
        condition: service_healthy
    network_mode: "service:scan-firewall"
    user: "10001:10001"
    init: true
    read_only: true
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=32m,uid=10001,gid=10001,mode=1777
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    stop_grace_period: 20s
    environment:
      API_INTERNAL_BASE_URL: http://172.28.1.10:8000
      FIREWALL_CONTROL_URL: http://127.0.0.1:9900
      PINNED_DNS_SERVER: 127.0.0.1:5353
      SCANNER_API_TOKEN: ${SCANNER_API_TOKEN}
      DEMO_MODE: ${DEMO_MODE:-true}
      VANTAGE_POINT: ${VANTAGE_POINT:-demo}
      GOMEMLIMIT: 420MiB
      GOGC: "40"
      PDCP_API_KEY: ""
      DISABLE_NUCLEI_UPDATE_CHECK: "true"
    mem_limit: 960m
    memswap_limit: 960m
    deploy:
      resources:
        limits:
          cpus: "1.50"
          memory: 960M

  # Added in Milestone 4: Air-gapped on control-net ONLY by default (zero internet / IMDS / LAN access)
  triage-worker:
    build:
      context: ./triage
      dockerfile: Dockerfile.triage
    profiles: ["m4", "full"]
    restart: unless-stopped
    depends_on:
      api:
        condition: service_healthy
    user: "10002:10002"
    init: true
    read_only: true
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=16m,uid=10002,gid=10002,mode=1777
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    environment:
      API_INTERNAL_BASE_URL: http://172.28.1.10:8000
      TRIAGE_API_TOKEN: ${TRIAGE_API_TOKEN}
      LLM_MOCK_MODE: ${LLM_MOCK_MODE:-true}
      LLM_BASE_URL: ${LLM_BASE_URL}
      LLM_API_KEY: ${LLM_API_KEY}
      LLM_MODEL: ${LLM_MODEL}
      LLM_TIMEOUT_SECONDS: ${LLM_TIMEOUT_SECONDS:-30}
      HOME: /tmp
      PYTHONDONTWRITEBYTECODE: "1"
    networks:
      control-net:
        ipv4_address: 172.28.1.30
    mem_limit: 160m
    memswap_limit: 160m
    deploy:
      resources:
        limits:
          cpus: "0.50"
          memory: 160M

  # Added in Milestone 4: Unprivileged Nginx (:8080) attached to edge-net so host port 127.0.0.1:8080 binds cleanly
  web:
    build:
      context: ./web
      dockerfile: Dockerfile.web
    profiles: ["m4", "full"]
    restart: unless-stopped
    depends_on:
      api:
        condition: service_healthy
    user: "101:101"
    ports:
      - "127.0.0.1:8080:8080"
    read_only: true
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=16m,uid=101,gid=101,mode=1777
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    networks:
      control-net:
        ipv4_address: 172.28.1.40
      edge-net:
        ipv4_address: 172.28.5.40
    mem_limit: 96m
    memswap_limit: 96m
    deploy:
      resources:
        limits:
          cpus: "0.50"
          memory: 96M

  demo-target:
    image: bkimminich/juice-shop:v17.1.1
    profiles: ["demo"]
    restart: unless-stopped
    environment:
      NODE_ENV: unsafe
      NODE_OPTIONS: "--max-old-space-size=320"
    networks:
      demo-net:
        ipv4_address: 172.28.3.10
    expose:
      - "3000"
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    mem_limit: 496m
    memswap_limit: 496m
    deploy:
      resources:
        limits:
          cpus: "1.0"
          memory: 496M

  # Ephemeral pytest container so tests never share api's 320m cgroup with uvicorn
  test-runner:
    image: strata-api:local
    profiles: ["test"]
    restart: "no"
    depends_on:
      api:
        condition: service_healthy
    user: "10000:10000"
    environment:
      API_BASE_URL: http://172.28.1.10:8000
      WEB_BASE_URL: http://172.28.1.40:8080
      DATABASE_APP_URL: ${DATABASE_APP_URL}
      DEMO_MODE: ${DEMO_MODE:-true}
      EVIDENCE_ENCRYPTION_KEYS: ${EVIDENCE_ENCRYPTION_KEYS}
      JWT_SECRET_KEY: ${JWT_SECRET_KEY}
      SCANNER_API_TOKEN: ${SCANNER_API_TOKEN}
      TRIAGE_API_TOKEN: ${TRIAGE_API_TOKEN}
      WORKER_HMAC_SECRET: ${WORKER_HMAC_SECRET}
      FIREWALL_HMAC_SECRET: ${FIREWALL_HMAC_SECRET}
      LLM_MOCK_MODE: ${LLM_MOCK_MODE:-true}
      HOME: /tmp
      PYTHONDONTWRITEBYTECODE: "1"
    networks:
      - db-net
      - control-net
    read_only: true
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=32m,uid=10000,gid=10000,mode=1777
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    mem_limit: 256m
    memswap_limit: 256m

networks:
  db-net:
    driver: bridge
    internal: true
    ipam:
      config:
        - subnet: 172.28.0.0/24
  control-net:
    driver: bridge
    internal: true
    ipam:
      config:
        - subnet: 172.28.1.0/24
  scan-net:
    driver: bridge
    internal: false
    ipam:
      config:
        - subnet: 172.28.2.0/24
  demo-net:
    driver: bridge
    internal: true
    ipam:
      config:
        - subnet: 172.28.3.0/24
  edge-net:
    driver: bridge
    internal: false
    ipam:
      config:
        - subnet: 172.28.5.0/24

volumes:
  pgdata:
```

### 3.3 Pre-Built Multi-Stage `worker/Dockerfile.worker` (Zero Go Compile RAM + Alpine `libpcap`)

```dockerfile
# Pull official pre-compiled ProjectDiscovery Alpine binaries (0 MB Go compiler RAM, native musl + libpcap ABI match)
FROM projectdiscovery/httpx:v1.6.10 AS pd-httpx
FROM projectdiscovery/nuclei:v3.3.7 AS pd-nuclei
# M2 uncomments / adds:
# FROM projectdiscovery/subfinder:v2.6.7 AS pd-subfinder
# FROM projectdiscovery/dnsx:v1.2.1 AS pd-dnsx
# FROM projectdiscovery/cdncheck:v1.1.0 AS pd-cdncheck
# FROM projectdiscovery/naabu:v2.3.3 AS pd-naabu
# FROM projectdiscovery/tlsx:v1.1.7 AS pd-tlsx

FROM python:3.12.8-alpine3.20 AS template-curator
RUN apk add --no-cache git
COPY prune_templates.py /tmp/prune_templates.py
RUN git clone --branch v10.1.0 --depth 1 https://github.com/projectdiscovery/nuclei-templates.git /opt/nuclei-templates && \
    python /tmp/prune_templates.py /opt/nuclei-templates

FROM python:3.12.8-alpine3.20 AS runtime
# libpcap (~400 KB) satisfies precompiled naabu shared library linkage while running -s c connect mode without CAP_NET_RAW
RUN apk add --no-cache ca-certificates libpcap && \
    addgroup -g 10001 -S scanner && \
    adduser -u 10001 -S -G scanner -h /tmp -s /sbin/nologin scanner

COPY --from=pd-httpx /usr/local/bin/httpx /usr/local/bin/httpx
COPY --from=pd-nuclei /usr/local/bin/nuclei /usr/local/bin/nuclei
COPY --from=template-curator /opt/nuclei-templates /opt/nuclei-templates

WORKDIR /app
COPY requirements.worker.txt /app/requirements.worker.txt
RUN pip install --no-cache-dir -r /app/requirements.worker.txt

COPY custom_templates /opt/custom-templates
COPY scanner /app/scanner

ENV HOME=/tmp \
    XDG_CONFIG_HOME=/tmp/.config \
    XDG_CACHE_HOME=/tmp/.cache \
    TMPDIR=/tmp \
    GOMEMLIMIT=420MiB \
    GOGC=40 \
    PDCP_API_KEY="" \
    DISABLE_NUCLEI_UPDATE_CHECK="true" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN httpx -version && nuclei -version
USER 10001:10001
ENTRYPOINT ["python", "-m", "scanner.main"]
```

*(Note: `prune_templates.py` deletes `.git/`, `headless/`, `code/`, `javascript/`, `helpers/`, `cloud/`, `workflows/`, and retains **only** `http/cves/` templates carrying `classification.cve-id` / `tags: kev` plus curated high-signal `http/misconfiguration/`, `http/exposures/`, `ssl/`, and `dns/` templates—capping total templates at **<= 800 files** so Nuclei's peak heap stays < 280 MB across M1–M4.)*

---

## 4. Milestone-by-Milestone Execution Plan (Milestones 1–4)

---

### Milestone 1 — Thin Vertical Slice (Demoable End-to-End)

#### M1 Goal
Stand up the hardened Docker Compose topology (`db`, one-shot `db-migrate`, air-gapped `api` running strictly as `strata_app`, `scan-firewall` with `SCAN_ALLOWLIST` + `127.0.0.1:5353` pinned DNS, zero-DB-cred `scanner-worker`, `demo-target`, and `test-runner`), `scope_authorization` (including worker-delegated `dns_txt` / `file_challenge` verification jobs), sequential `httpx` + `nuclei` execution against `demo-target` (`DEMO_MODE=true`), split `Finding` / `FindingObservation` (AES-256-GCM AAD encrypted + SHA-256 hashed), `ToolRun` coverage logging, and JSON summary output.

#### M1 Files to Create
1. **Root & Infrastructure:**
   * `[NEW] .gitattributes` (`* text=auto eol=lf` + explicit `eol=lf` on `*.sh`, `*.py`, `*.sql`, `*.yml`, `*.yaml`, `Dockerfile*`)
   * `[NEW] .gitignore`, `[NEW] .env.example`, `[NEW] THIRD_PARTY_NOTICES.md`, `[NEW] docker-compose.yml`
   * `[NEW] infra/db/Dockerfile.db` & `[NEW] infra/db/01_init_roles.sh`
   * `[NEW] infra/firewall/Dockerfile.firewall`, `[NEW] infra/firewall/firewall-init.sh`, & `[NEW] infra/firewall/firewall_daemon.py`
2. **Backend (`backend/`):**
   * `[NEW] backend/Dockerfile.api` & `[NEW] backend/requirements.txt`
   * `[NEW] backend/alembic.ini`, `[NEW] backend/alembic/env.py`, & `[NEW] backend/alembic/versions/0001_m1_core_schema_and_rls.py`
   * `[NEW] backend/app/{config.py,main.py,seed_demo.py}` (`config.py` asserts `DATABASE_OWNER_URL` is absent in runtime `api` mode; `main.py` exposes both `GET /healthz` for container healthchecks and `GET /api/v1/healthz` for reverse-proxied health probes)
   * `[NEW] backend/app/db/{session.py,models.py}`
   * `[NEW] backend/app/security/{auth.py,worker_hmac.py,crypto.py,scope.py}` (`worker_hmac.py` enforces separate `SCANNER_API_TOKEN` vs `TRIAGE_API_TOKEN`, role-bound `X-Lease-Token`, and `FIREWALL_HMAC_SECRET` job grants)
   * `[NEW] backend/app/services/{queue.py,ingest.py}`
   * `[NEW] backend/app/schemas/{auth.py,scope.py,scans.py,worker.py}` (`worker.py` defines the complete canonical `SkipReason` enum)
   * `[NEW] backend/app/api/v1/{auth.py,scopes.py,scans.py,findings.py}`
   * `[NEW] backend/app/api/internal/worker.py`
   * `[NEW] backend/tests/{conftest.py,test_m1_vertical_slice.py}`
3. **Scanner Worker (`worker/`):**
   * `[NEW] worker/Dockerfile.worker`, `[NEW] worker/requirements.worker.txt`, & `[NEW] worker/prune_templates.py`
   * `[NEW] worker/custom_templates/demo/juice-shop-surface.yaml`
   * `[NEW] worker/scanner/{config.py,firewall_client.py,runner.py,main.py}`
   * `[NEW] worker/scanner/stages/{scope_and_feeds.py,httpx_stage.py,nuclei_stage.py}`

#### M1 Pinned-DNS & Same-Host-Redirect CLI Invocations
Before executing stages, `scanner-worker` writes `/tmp/pinned_resolvers.txt` containing `127.0.0.1:5353` and calls `firewall_client.activate_allowlist(firewall_grant_token, hostnames)`.
* **`httpx` (`httpx_stage.py`):**
  ```python
  cmd = [
      "httpx", "-u", target_url,
      "-r", "127.0.0.1:5353",
      "-json", "-silent", "-nc", "-duc",
      "-status-code", "-title", "-tech-detect", "-web-server", "-include-response-header",
      "-fhr", "-maxr", "2",          # Strictly pin redirects to exact same in-scope host
      "-timeout", "10", "-retries", "1", "-rl", "30", "-threads", "5",
      "-deny", "172.28.0.0/24,172.28.1.0/24,169.254.0.0/16,127.0.0.0/8",
  ]
  if not settings.DEMO_MODE:
      cmd.extend(["-eph", "-deny", "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10,169.254.0.0/16,127.0.0.0/8"])
  ```
* **`nuclei` (`nuclei_stage.py`, executed sequentially AFTER `httpx` completes):**
  ```python
  cmd = [
      "nuclei", "-u", live_http_url,
      "-resolvers", "/tmp/pinned_resolvers.txt",
      "-jsonl", "-silent", "-nc", "-duc", "-ni",
      "-fhr", "-mr", "2",            # Strictly pin redirects to exact same in-scope host
      "-headless=false", "-code=false",
      "-t", "/opt/custom-templates/demo",
      "-t", "/opt/nuclei-templates/http/misconfiguration",
      "-c", "10", "-bs", "10", "-rl", "50", "-timeout", "8", "-retries", "1",
  ]
  if not settings.DEMO_MODE:
      cmd.append("-lna")
  ```

#### M1 Verification Plan (Sequential Docker Build + Ephemeral `test-runner`)
1. Build images **sequentially** (preventing parallel build spikes inside WSL2's ~4 GB VM), then start the `demo` profile (which automatically runs one-shot `db-migrate` as `strata_owner` before starting `api` as `strata_app`):
   ```powershell
   docker compose build db
   docker compose build api
   docker compose build scan-firewall
   docker compose build scanner-worker
   docker compose --profile demo up -d
   ```
2. Seed demo tenants using `test-runner` (`strata_app`) and execute the M1 test suite:
   ```powershell
   docker compose --profile test run --rm test-runner python -m app.seed_demo
   docker compose --profile test run --rm test-runner pytest -o cache_dir=/tmp/pytest_cache tests/test_m1_vertical_slice.py -v
   ```
   * **Assertions verified by `test_m1_vertical_slice.py`:**
     1. **Owner-Free Runtime & RLS Enforcement:** `api` holds no `DATABASE_OWNER_URL`, connects as `strata_app`, fails `ALTER TABLE findings DISABLE ROW LEVEL SECURITY` with `InsufficientPrivilegeError`, and completely isolates `Tenant Alpha` from `Tenant Beta`.
     2. **Split Token & Firewall Enforcement:** `TRIAGE_API_TOKEN` is rejected (`403`) on `/internal/v1/worker/*`; `scanner-worker` runs as `UID 10001` with `CapEff=0`, `read_only` rootfs, zero DB env vars, blocked direct `:53` UDP/TCP egress, and blocked access to `db:5432`, `169.254.169.254`, and un-allowlisted IPs.
     3. **Live `demo-target` Scan & Crypto Integrity:** End-to-end scan on `demo-target` completes, records `ToolRun` coverage for `httpx` and `nuclei`, persists canonical `Asset` + `Finding` + AES-256-GCM AAD `FindingObservation` (`v1:` prefix + matching `evidence_sha256_hash`), and passes stale-lease reaper tests.

---

### Milestone 2 — Full Lean Scan Engine & Offline KEV/EPSS

#### M2 Goal
Expand `scanner-worker` with pre-built official binaries for `subfinder`, `dnsx`, `cdncheck` (with offline `sources_data.json`), `checkdmarc`, `naabu` (`-s c` connect mode with Alpine `libpcap`), `tlsx`, and the 5 custom Shadow AI Nuclei YAML templates (Ollama, vLLM, Gradio, LangServe, Qdrant); add `kev_catalog` + `epss_scores` enrichment (supporting both offline bundle upload on `api` and worker-executed `feed_sync` jobs in `connected` mode); and enforce deterministic `dedup_fingerprint` + coverage-safe auto-closure.

#### M2 Files to Create / Modify
1. **Database & Backend (`backend/`, `catalog/`):**
   * `[NEW] backend/alembic/versions/0002_m2_kev_epss_enrichment.py`
   * `[MODIFY] backend/app/db/models.py` (adds `KevCatalog`, `EpssScore`)
   * `[NEW] catalog/feeds_sample/{cisa_kev_sample.json,epss_scores_sample.csv}`
   * `[NEW] backend/app/services/feeds.py` & `[NEW] backend/app/api/v1/feeds.py` (`POST /api/v1/feeds/import-offline` parses uploaded offline bundles directly; `POST /api/v1/feeds/sync-connected` enqueues a `feed_sync` job executed by `scanner-worker` against hardcoded CISA/FIRST domains with 32 MB GZIP decompression cap)
   * `[MODIFY] backend/app/api/internal/worker.py` (adds `/internal/v1/worker/feeds/ingest` & `/internal/v1/worker/scopes/complete` requiring `SCANNER_API_TOKEN` + matching `job_type` in `X-Lease-Token`)
   * `[MODIFY] backend/app/services/ingest.py` (freezes `Scan.enrichment_as_of`, joins `kev_catalog`/`epss_scores`, applies `severity_source='kev_override'`, and runs coverage-safe auto-closure)
   * `[NEW] backend/tests/test_m2_full_engine.py`
2. **Scanner Worker & Shadow AI Templates (`worker/`):**
   * `[MODIFY] worker/Dockerfile.worker` (copies pre-built `subfinder:v2.6.7`, `dnsx:v1.2.1`, `cdncheck:v1.1.0` — running `HOME=/tmp XDG_CONFIG_HOME=/tmp/.config cdncheck -i 1.1.1.1 -duc -jsonl` at build time and saving `/tmp/.config/cdncheck/sources_data.json` to `/opt/cdncheck/sources_data.json` — plus `naabu:v2.3.3` and `tlsx:v1.1.7`; verifies all 7 binaries with `<tool> -version` at build time)
   * `[MODIFY] worker/scanner/stages/scope_and_feeds.py` (adds `feed_sync` execution)
   * `[NEW] worker/scanner/stages/passive_recon.py` (`subfinder` during 15s `passive_ct` grant in `connected` mode; `dnsx -r 127.0.0.1:5353`; `cdncheck` offline; `checkdmarc` via `127.0.0.1:5353`)
   * `[NEW] worker/scanner/stages/active_infra.py` (activates `active_target` `/32` `SCAN_ALLOWLIST` for non-CDN IPs; runs `naabu -host <verified_ip> -s c -json -silent -nc -duc` and `tlsx -host <verified_ip>:<port> -sni <fqdn> -json -silent -nc -duc`)
   * `[MODIFY] worker/scanner/stages/nuclei_stage.py` (adds `/opt/custom-templates/shadow_ai` + pruned KEV CVE templates)
   * `[NEW] worker/custom_templates/shadow_ai/{ai-ollama-unauth-api.yaml,ai-vllm-openai-models.yaml,ai-gradio-config-exposure.yaml,ai-langserve-openapi.yaml,ai-qdrant-collections-unauth.yaml}`

#### M2 Verification Plan (Sequential Build + Docker-Only Tests)
1. Build updated images sequentially and apply M2 migration via one-shot `db-migrate`:
   ```powershell
   docker compose build api
   docker compose build scanner-worker
   docker compose --profile demo up -d
   ```
2. Validate all 7 pre-built tools and custom Shadow AI templates inside `scanner-worker`, then run M2 `pytest` via `test-runner`:
   ```powershell
   docker compose exec scanner-worker nuclei -validate -duc -ni -t /opt/custom-templates/shadow_ai
   docker compose --profile test run --rm test-runner pytest -o cache_dir=/tmp/pytest_cache tests/test_m2_full_engine.py -v
   ```
   * **Assertions verified by `test_m2_full_engine.py`:**
     1. All 7 binaries (`subfinder`, `dnsx`, `cdncheck`, `naabu -s c`, `tlsx`, `httpx`, `nuclei`) run cleanly as `UID 10001` with `cap_drop: [ALL]` and peak container memory stays well under `960m`.
     2. Offline KEV + EPSS import populates `kev_catalog` and `epss_scores` (`strata_app` granted automatically via `ALTER DEFAULT PRIVILEGES`), stamps `Scan.enrichment_as_of`, and enriches CVE findings with `kev_date_added`, `epss_score`, and `severity_source='kev_override'`.
     3. Sequential `demo-target` scan logs `ToolRun` coverage across all stages (using canonical `SkipReason` values `mode_passive_recon_disabled`, `non_fqdn_demo_host`, and `cdn_waf_third_party_skipped`), deduplicates repeated scans onto identical `Finding.id`s, and never falsely auto-closes skipped targets.

---

### Milestone 3 — Governance Register, Regulatory YAML & Deterministic Report

#### M3 Goal
Seed `check_catalog` from versioned Malaysian regulatory YAML in Git (`catalog/malaysia_regulatory_v1.yaml`), implement the collision-safe hybrid `ai_asset_register` (`nuclei_auto` + CSV/manual SaaS & internal AI inventory), and build the deterministic, zero-LLM EN HTML/print + JSON report engine enforcing 4-tier non-conclusive legal framing and a mandatory **Coverage & Not-Assessed** section.

#### M3 Files to Create / Modify
1. **Regulatory Catalog (`catalog/`):**
   * `[NEW] catalog/malaysia_regulatory_v1.yaml` — separates:
     * `existing_law`: **Cyber Security Act 2024 (Act 854)** (commenced `2024-08-26`); **PDPA 2010 (Act 709) & PDPA (Amendment) Act 2024 (Act A1727)** (commenced `2025-01-01`, `2025-04-01`, `2025-06-01` — never equating service exposure to a confirmed personal data breach); **Computer Crimes Act 1997 (Act 563)**.
     * `published_policy`: **AI Nation 2030** (Enabler E14), **AIGE 2024**, and **MCCG 2021** (**Principle B, Practices 10.1 & 10.2**).
     * `proposed_legislation`: **Proposed Malaysia AI Governance Bill (2027)** mapped at **principle level only**.
2. **Database & Backend (`backend/`):**
   * `[NEW] backend/alembic/versions/0003_m3_ai_asset_register.py` (creates `ai_asset_register` with disjoint `uq_ai_register_auto_host` and `uq_ai_register_manual_csv` partial unique indexes + `FORCE ROW LEVEL SECURITY`)
   * `[MODIFY] backend/app/db/models.py` (adds `AiAssetRegister`)
   * `[NEW] backend/app/services/catalog_seed.py`
   * `[NEW] backend/app/services/ai_register.py` (auto-upserts Shadow AI findings as `discovery_source='nuclei_auto'`, `governance_status='unverified'`; supports CSV import with formula-injection neutralization + manual SaaS/internal CRUD)
   * `[NEW] backend/app/services/reporting.py` & `[NEW] backend/app/templates/report_en.html.j2` (renders 4-tier non-conclusive finding blocks + **Coverage & Not-Assessed** table + `vantage_point` & `enrichment_as_of` provenance)
   * `[NEW] backend/app/schemas/{ai_register.py,reports.py}` & `[NEW] backend/app/api/v1/{ai_register.py,reports.py}`
   * `[NEW] backend/tests/test_m3_governance_report.py`

#### M3 Verification Plan (Sequential Build + Docker-Only Tests)
1. Rebuild `api` sequentially, run `db-migrate` automatically via `up -d`, seed `check_catalog`, and execute M3 `pytest`:
   ```powershell
   docker compose build api
   docker compose --profile demo up -d
   docker compose --profile test run --rm test-runner python -m app.services.catalog_seed
   docker compose --profile test run --rm test-runner pytest -o cache_dir=/tmp/pytest_cache tests/test_m3_governance_report.py -v
   ```
   * **Assertions verified by `test_m3_governance_report.py`:**
     1. `check_catalog` enforces strict separation of `existing_law`, `published_policy` (MCCG 2021 Practices 10.1/10.2), and `proposed_legislation`.
     2. Auto-discovered Shadow AI rows on multiple distinct hosts can have their parent `Asset` rows (or entire `Tenant`) deleted without triggering any unique-index collision on `ai_asset_register`.
     3. CSV + manual SaaS entries combine with `nuclei_auto` discoveries in one RLS-isolated register, and `/report.json` + `/report.html` render complete evidence-grounded reports (including **Coverage & Not-Assessed**) with zero LLM container running and zero prohibited legal verdict phrases.

---

### Milestone 4 — Optional Sovereign LLM Explanations & Minimal Dashboard

#### M4 Goal
Add the air-gapped-by-default, split-token `triage-worker` (`TRIAGE_API_TOKEN`, `LLM_MOCK_MODE=true` default, optional `docker-compose.sovereign-llm.yml` `/32`-pinned egress override for live Malaysian Sovereign GPU endpoints), deterministic secret + Malaysian PII redaction, Unicode/XML prompt-injection escaping, post-processor `finding_id`/CVE/legal-framing validation with deterministic fallback, the 50-case golden test suite, and the unprivileged Nginx (`127.0.0.1:8080` on `edge-net`) React + Vite + Tailwind auditor dashboard.

#### M4 Files to Create / Modify
1. **Backend Redaction, Validator & Triage Router (`backend/`):**
   * `[NEW] backend/alembic/versions/0004_m4_triage_audit.py` (`triage_audit_log` with `FORCE ROW LEVEL SECURITY`)
   * `[NEW] backend/app/security/redaction.py` (redacts credentials/JWTs/keys + Malaysian MyKad NRICs, `+60` phones, emails, Luhn cards; strips control/ANSI/Unicode-bidi chars; XML-escapes and wraps inside `<untrusted_scanner_evidence nonce="...">`)
   * `[NEW] backend/app/services/triage_validator.py` (rejects unknown/cross-tenant `finding_id`s, fabricated `CVE-*` tokens, and conclusive legal verdicts, falling back cleanly to `check_catalog` deterministic text)
   * `[NEW] backend/app/api/internal/triage.py` (requires `TRIAGE_API_TOKEN` + `role=triage` `X-Lease-Token`; rejects `SCANNER_API_TOKEN` with `403`)
   * `[MODIFY] backend/app/services/reporting.py` (includes provenance-badged validated explanation slots)
   * `[NEW] backend/tests/fixtures/golden_50_cases.json` & `[NEW] backend/tests/test_m4_triage_and_golden.py`
2. **Triage Worker & Optional Sovereign Egress Override (`triage/`, root):**
   * `[NEW] triage/Dockerfile.triage`, `[NEW] triage/requirements.triage.txt`, & `[NEW] triage/triage_worker/{main.py,mock_provider.py,openai_provider.py}`
   * `[NEW] docker-compose.sovereign-llm.yml` (opt-in override for 16 GB+ customer deployments when `LLM_MOCK_MODE=false`: pairs `triage-worker` with `triage-firewall` allowing TCP egress solely to `LLM_BASE_URL`'s resolved `/32` IP + port while blocking all RFC1918/IMDS/bridges)
3. **Unprivileged Web Dashboard (`web/` — Built Sequentially Inside Docker):**
   * `[NEW] web/Dockerfile.web`:
     ```dockerfile
     FROM node:20.18-alpine AS build
     WORKDIR /app
     ENV NODE_OPTIONS="--max-old-space-size=512"
     COPY package.json ./
     RUN npm install --no-audit --no-fund
     COPY tsconfig.json vite.config.ts tailwind.config.js postcss.config.js index.html ./
     COPY src ./src
     RUN npm run build

     FROM nginxinc/nginx-unprivileged:1.27-alpine AS runtime
     COPY nginx.conf /etc/nginx/nginx.conf
     COPY --from=build /app/dist /usr/share/nginx/html
     USER 101:101
     EXPOSE 8080
     CMD ["nginx", "-g", "daemon off;"]
     ```
   * `[NEW] web/nginx.conf` (configures `worker_processes 1;`, `pid /tmp/nginx.pid;`, all five `*_temp_path` directives under `/tmp/`, `listen 8080;`, security headers `CSP`/`X-Frame-Options: DENY`/`X-Content-Type-Options: nosniff`, SPA fallback, and `location /api/` → `proxy_pass http://172.28.1.10:8000/api/;`)
   * `[NEW] web/{package.json,tsconfig.json,vite.config.ts,tailwind.config.js,postcss.config.js,index.html}` & `web/src/` (`LoginPage.tsx`, `ScopeAndScansPage.tsx`, `FindingsAndCoveragePage.tsx`, `AiGovernanceRegisterPage.tsx`, `ReportsExportPage.tsx`)

#### M4 Verification Plan (Sequential Build + 8 GB Budget Audit + Full Golden & E2E Suite)
1. Build images **sequentially** (never parallel `--build`) and bring up `demo` + `m4` profiles:
   ```powershell
   docker compose build api
   docker compose build triage-worker
   docker compose build web
   docker compose --profile demo --profile m4 up -d
   ```
2. Verify container memory limits (`<= 2.41 GB` aggregate cap across all 7 active services) and host port `127.0.0.1:8080` responsiveness:
   ```powershell
   docker stats --no-stream --format "table {{.Name}}\t{{.MemUsage}}\t{{.MemPerc}}"
   Invoke-WebRequest -UseBasicParsing http://127.0.0.1:8080/ | Select-Object StatusCode
   Invoke-WebRequest -UseBasicParsing http://127.0.0.1:8080/api/v1/healthz | Select-Object StatusCode
   ```
3. Run the complete M1–M4 regression + 50-case golden suite in the isolated `test-runner` container:
   ```powershell
   docker compose --profile test run --rm test-runner python -m app.services.catalog_seed
   docker compose --profile test run --rm test-runner pytest -o cache_dir=/tmp/pytest_cache tests/ -v
   ```
   * **Assertions verified by `test_m4_triage_and_golden.py`:**
     1. All 50 golden cases pass (100% redaction of secrets + Malaysian MyKad/phones/emails, neutralization of HTTP banner/title prompt injections, hard rejection + deterministic fallback on hallucinated/cross-tenant `finding_id`s, fabricated CVEs, or conclusive PDPA/Act 854 legal verdicts).
     2. `SCANNER_API_TOKEN` cannot access `/internal/v1/triage/*` and `TRIAGE_API_TOKEN` cannot access `/internal/v1/worker/*`; default `triage-worker` has zero outbound internet route (`control-net` `internal: true` only).
     3. `web` (`nginxinc/nginx-unprivileged:1.27-alpine`, `UID 101`, `read_only: true`) serves the compiled SPA and proxies `/api/` cleanly on `http://127.0.0.1:8080` with strict security headers and zero `/var` write errors.
