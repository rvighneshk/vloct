from __future__ import annotations

import asyncio
import logging
import signal
from typing import Any

import httpx

from scanner.config import get_worker_settings
from scanner.firewall_client import FirewallClient
from scanner.stages.httpx_stage import run_httpx_stage
from scanner.stages.nuclei_stage import run_nuclei_stage
from scanner.stages.scope_and_feeds import verify_scope_ownership

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [scanner-worker] %(levelname)s %(message)s",
)
logger = logging.getLogger("scanner-worker")


class ScannerWorker:
    def __init__(self) -> None:
        self.settings = get_worker_settings()
        self.worker_id = self.settings.resolved_worker_id()
        self.api_base = self.settings.API_INTERNAL_BASE_URL.rstrip("/")
        self.firewall = FirewallClient()
        self.stop_event = asyncio.Event()

    def _auth_headers(self, lease_token: str | None = None) -> dict[str, str]:
        headers = {"Authorization": f"Bearer {self.settings.SCANNER_API_TOKEN}"}
        if lease_token:
            headers["X-Lease-Token"] = lease_token
        return headers

    async def _heartbeat_loop(
        self,
        client: httpx.AsyncClient,
        *,
        job_id: str,
        lease_token: str,
        done_event: asyncio.Event,
    ) -> None:
        while not done_event.is_set():
            try:
                await asyncio.wait_for(
                    done_event.wait(),
                    timeout=self.settings.HEARTBEAT_INTERVAL_SECONDS,
                )
                break
            except asyncio.TimeoutError:
                pass
            try:
                resp = await client.post(
                    f"{self.api_base}/internal/v1/worker/jobs/{job_id}/heartbeat",
                    headers=self._auth_headers(lease_token),
                    json={"extend_seconds": 180},
                )
                if resp.status_code != 200:
                    logger.warning("Heartbeat returned HTTP %s for job %s", resp.status_code, job_id)
            except Exception as exc:
                logger.warning("Heartbeat error for job %s: %s", job_id, exc)

    async def _ingest_batch(
        self,
        client: httpx.AsyncClient,
        *,
        job_id: str,
        lease_token: str,
        tool_run: dict[str, Any],
        assets: list[dict[str, Any]] | None = None,
        findings: list[dict[str, Any]] | None = None,
    ) -> None:
        resp = await client.post(
            f"{self.api_base}/internal/v1/worker/jobs/{job_id}/ingest",
            headers=self._auth_headers(lease_token),
            json={
                "tool_run": tool_run,
                "assets": assets or [],
                "findings": findings or [],
            },
        )
        resp.raise_for_status()

    async def _handle_scan_job(self, client: httpx.AsyncClient, claim: dict[str, Any]) -> None:
        job_id = str(claim["job_id"])
        lease_token = str(claim["lease_token"])
        firewall_grant = str(claim["firewall_grant_token"])
        payload = claim.get("payload", {})
        targets = [str(t) for t in payload.get("targets", [])]

        done_event = asyncio.Event()
        hb_task = asyncio.create_task(
            self._heartbeat_loop(client, job_id=job_id, lease_token=lease_token, done_event=done_event)
        )
        try:
            pinned = await self.firewall.activate_allowlist(
                firewall_grant_token=firewall_grant,
                hostnames=targets,
            )
            logger.info("Job %s allowlist activated: %s", job_id, pinned)

            # Stage 1: httpx (sequential)
            httpx_res = await run_httpx_stage(targets)
            await self._ingest_batch(
                client,
                job_id=job_id,
                lease_token=lease_token,
                tool_run=httpx_res.tool_run,
                assets=httpx_res.assets,
                findings=[],
            )
            logger.info(
                "Job %s httpx complete: live_urls=%d assets=%d",
                job_id,
                len(httpx_res.live_urls),
                len(httpx_res.assets),
            )

            # Stage 2: nuclei (sequential AFTER httpx)
            nuclei_res = await run_nuclei_stage(httpx_res.live_urls)
            await self._ingest_batch(
                client,
                job_id=job_id,
                lease_token=lease_token,
                tool_run=nuclei_res.tool_run,
                assets=[],
                findings=nuclei_res.findings,
            )
            logger.info(
                "Job %s nuclei complete: findings=%d",
                job_id,
                len(nuclei_res.findings),
            )

            partial = bool(httpx_res.tool_run["exit_status"] != 0 or nuclei_res.tool_run["exit_status"] != 0)
            comp = await client.post(
                f"{self.api_base}/internal/v1/worker/jobs/{job_id}/complete",
                headers=self._auth_headers(lease_token),
                json={"partial": partial, "error_summary": None},
            )
            comp.raise_for_status()
            logger.info("Job %s completed (partial=%s)", job_id, partial)
        except Exception as exc:
            logger.exception("Job %s failed: %s", job_id, exc)
            try:
                await client.post(
                    f"{self.api_base}/internal/v1/worker/jobs/{job_id}/fail",
                    headers=self._auth_headers(lease_token),
                    json={"error_summary": str(exc)[:1800], "retryable": True},
                )
            except Exception as fail_exc:
                logger.error("Failed to report job failure for %s: %s", job_id, fail_exc)
        finally:
            done_event.set()
            await hb_task
            await self.firewall.clear_allowlist()

    async def _handle_scope_verify_job(self, client: httpx.AsyncClient, claim: dict[str, Any]) -> None:
        job_id = str(claim["job_id"])
        lease_token = str(claim["lease_token"])
        firewall_grant = str(claim["firewall_grant_token"])
        payload = claim.get("payload", {})
        domain = str(payload.get("asset_or_domain", ""))
        proof_method = str(payload.get("proof_method", ""))
        token = str(payload.get("token", ""))

        try:
            pinned: dict[str, str] = {}
            if not self.settings.DEMO_MODE and domain:
                pinned = await self.firewall.activate_allowlist(
                    firewall_grant_token=firewall_grant,
                    hostnames=[domain],
                )
            verified, detail = await verify_scope_ownership(
                asset_or_domain=domain,
                proof_method=proof_method,
                token=token,
                pinned_map=pinned,
            )
            resp = await client.post(
                f"{self.api_base}/internal/v1/worker/scopes/complete",
                headers=self._auth_headers(lease_token),
                json={"verified": verified, "detail": detail},
            )
            resp.raise_for_status()
            logger.info("Scope verify job %s completed: verified=%s (%s)", job_id, verified, detail)
        except Exception as exc:
            logger.exception("Scope verify job %s failed: %s", job_id, exc)
            try:
                await client.post(
                    f"{self.api_base}/internal/v1/worker/jobs/{job_id}/fail",
                    headers=self._auth_headers(lease_token),
                    json={"error_summary": str(exc)[:1800], "retryable": False},
                )
            except Exception:
                pass
        finally:
            await self.firewall.clear_allowlist()

    async def run_forever(self) -> None:
        logger.info(
            "Starting scanner-worker id=%s demo_mode=%s vantage_point=%s api=%s",
            self.worker_id,
            self.settings.DEMO_MODE,
            self.settings.VANTAGE_POINT,
            self.api_base,
        )
        async with httpx.AsyncClient(timeout=30.0) as client:
            while not self.stop_event.is_set():
                try:
                    resp = await client.post(
                        f"{self.api_base}/internal/v1/worker/jobs/claim",
                        headers=self._auth_headers(),
                        json={
                            "worker_id": self.worker_id,
                            "job_types": ["scan", "scope_verify"],
                            "visibility_timeout_seconds": 180,
                        },
                    )
                    if resp.status_code == 204:
                        await asyncio.sleep(self.settings.POLL_INTERVAL_SECONDS)
                        continue
                    resp.raise_for_status()
                    claim = resp.json()
                except Exception as exc:
                    logger.warning("Claim poll error: %s", exc)
                    await asyncio.sleep(self.settings.POLL_INTERVAL_SECONDS * 2)
                    continue

                job_type = claim.get("job_type")
                if job_type == "scan":
                    await self._handle_scan_job(client, claim)
                elif job_type == "scope_verify":
                    await self._handle_scope_verify_job(client, claim)
                else:
                    logger.warning("Unknown job_type claimed: %s", job_type)


def main() -> None:
    worker = ScannerWorker()
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)

    def _handle_stop() -> None:
        logger.info("Received stop signal, draining worker loop")
        worker.stop_event.set()

    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, _handle_stop)
        except NotImplementedError:
            pass

    try:
        loop.run_until_complete(worker.run_forever())
    finally:
        loop.close()


if __name__ == "__main__":
    main()
