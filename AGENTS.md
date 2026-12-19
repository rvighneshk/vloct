# Workspace Rules

All agents (Carbon, Claude Opus 5.5, and Neon) working in this repository must strictly follow these constraints on every turn:

1. **Docker-Only Toolchains:**

   * Run all Python, frontend (React/Vite/Tailwind), and scanner builds strictly inside Docker containers.
   * Never install Node.js, npm, Go, Java, or security binaries directly on the host machine.

2. **8 GB RAM Development Budget (Lean Stack):**

   * Use **PostgreSQL 16 (`SKIP LOCKED`)** as the job queue—do **not** add Redis or ARQ.
   * Do **not** include OWASP ZAP, headless Chromium (`katana`), `nmap`, `interactsh`, `urlfinder`, or `vulnx` in v1.0.
   * Enforce explicit memory limits (`mem_limit` / `deploy.resources.limits.memory`) in `docker-compose.yml` for all services (accounting for Docker Desktop VM overhead).
   * Run heavy active scanners (`naabu`, `httpx`, `nuclei`) **sequentially** rather than concurrently on the 8 GB dev host.
   * Default to deterministic mock LLM mode (`LLM_MOCK_MODE=true`) during local dev—never run a heavy local LLM container on the 8 GB dev machine.

3. **Strict Network Isolation, Scope & Legal Safety:**

   * Never scan external or third-party domains/IPs during development or testing.
   * All automated verification tests must target **only** the isolated internal `demo-target` container (`OWASP Juice Shop`) via an explicit, separately gated `DEMO_MODE`.
   * Never mount `/var/run/docker.sock` inside any container.
   * **Zero DB Credentials in Scanner:** `scanner-worker` must not hold PostgreSQL credentials; it runs on an isolated `scan-net` (egress-only with default-deny for RFC1918, link-local `169.254.169.254`, and Docker bridges) and returns results via a narrow, authenticated ingest endpoint.
   * Run `scanner-worker` as non-root with a read-only root filesystem, dropped Linux capabilities (`cap_drop: [ALL]`), `no-new-privileges`, `naabu` in TCP connect mode (no `NET_RAW`/`setcap`), and process-group kills on timeout.
   * Never use `shell=True` in Python subprocess calls; always use `asyncio.create_subprocess_exec(*args)` with output size caps and streamed JSONL parsing.

4. **Vertical Milestone Execution:**

   * Implement **only one milestone per session**.
   * Stop after completing the milestone's verification steps and wait for explicit user confirmation before proceeding to the next milestone.
   * Keep code modular, typed (Pydantic v2 / SQLAlchemy 2.0), and cleanly formatted.