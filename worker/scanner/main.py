from __future__ import annotations

import asyncio
import logging
import signal
from typing import Any

import httpx

from scanner.config import get_worker_settings
from scanner.firewall_client import FirewallClient
from scanner.stages.active_infra import run_naabu_stage, run_tlsx_stage
from scanner.stages.httpx_stage import run_httpx_stage
from scanner.stages.nuclei_stage import run_nuclei_stage
from scanner.stages.passive_recon import (
    run_cdncheck_stage,
    run_checkdmarc_stage,
    run_dnsx_stage,
    run_subfinder_stage,
)
from scanner.stages.scope_and_feeds import fetch_connected_feeds, verify_scope_ownership

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [scanner-worker] %(levelname)s %(message)s",
)
logger = logging.getLogger("scanner-worker")

FEED_INGEST_CHUNK_SIZE = 1000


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
        passive_grant = claim.get("passive_firewall_grant_token")
        payload = claim.get("payload", {})
        targets = [str(t) for t in payload.get("targets", [])]
        authorized_domains = list(payload.get("authorized_domains", []))

        done_event = asyncio.Event()
        hb_task = asyncio.create_task(
            self._heartbeat_loop(client, job_id=job_id, lease_token=lease_token, done_event=done_event)
        )
        stage_exit_codes: list[int] = []

        try:
            # Stage 1: subfinder (passive CT recon; disabled in demo & offline_import modes)
            sub_res = await run_subfinder_stage(
                targets,
                authorized_domains=authorized_domains,
                passive_firewall_grant_token=str(passive_grant) if passive_grant else None,
                firewall=self.firewall,
            )
            stage_exit_codes.append(int(sub_res.tool_run["exit_status"]))
            await self._ingest_batch(
                client,
                job_id=job_id,
                lease_token=lease_token,
                tool_run=sub_res.tool_run,
            )
            candidate_hosts = sub_res.discovered_hosts or targets
            logger.info("Job %s subfinder complete: candidates=%d", job_id, len(candidate_hosts))

            # Activate active_target /32 SCAN_ALLOWLIST + loopback DNS pinning for candidate hosts
            pinned = await self.firewall.activate_allowlist(
                firewall_grant_token=firewall_grant,
                hostnames=candidate_hosts,
            )
            logger.info("Job %s allowlist activated: %s", job_id, pinned)

            # Stage 2: dnsx (pinned DNS resolution via 127.0.0.1:5353)
            dns_res = await run_dnsx_stage(candidate_hosts)
            stage_exit_codes.append(int(dns_res.tool_run["exit_status"]))
            await self._ingest_batch(
                client,
                job_id=job_id,
                lease_token=lease_token,
                tool_run=dns_res.tool_run,
                assets=dns_res.assets,
                findings=dns_res.findings,
            )
            resolved_hosts = dns_res.resolved_hosts or dict(pinned)
            logger.info("Job %s dnsx complete: resolved=%d", job_id, len(resolved_hosts))

            # Stage 3: cdncheck (offline CDN/WAF tagging)
            cdn_res = await run_cdncheck_stage(resolved_hosts)
            stage_exit_codes.append(int(cdn_res.tool_run["exit_status"]))
            await self._ingest_batch(
                client,
                job_id=job_id,
                lease_token=lease_token,
                tool_run=cdn_res.tool_run,
                assets=cdn_res.assets,
            )
            logger.info("Job %s cdncheck complete: cdn_hosts=%d", job_id, len(cdn_res.cdn_hosts))

            # Stage 4: checkdmarc (SPF/DMARC/DNSSEC audit; skips non-FQDN demo-target)
            dmarc_res = await run_checkdmarc_stage(candidate_hosts)
            stage_exit_codes.append(int(dmarc_res.tool_run["exit_status"]))
            await self._ingest_batch(
                client,
                job_id=job_id,
                lease_token=lease_token,
                tool_run=dmarc_res.tool_run,
                findings=dmarc_res.findings,
            )
            logger.info("Job %s checkdmarc complete: findings=%d", job_id, len(dmarc_res.findings))

            # Stage 5: naabu (TCP connect mode -s c on non-CDN verified IPs)
            naabu_res = await run_naabu_stage(resolved_hosts, cdn_hosts=cdn_res.cdn_hosts)
            stage_exit_codes.append(int(naabu_res.tool_run["exit_status"]))
            await self._ingest_batch(
                client,
                job_id=job_id,
                lease_token=lease_token,
                tool_run=naabu_res.tool_run,
                assets=naabu_res.assets,
            )
            logger.info("Job %s naabu complete: open_ports=%s", job_id, naabu_res.open_ports_by_host)

            # Stage 6: tlsx (TLS/SSL probe via verified IP:port + SNI)
            tls_res = await run_tlsx_stage(
                resolved_hosts,
                open_ports_by_host=naabu_res.open_ports_by_host,
                cdn_hosts=cdn_res.cdn_hosts,
            )
            stage_exit_codes.append(int(tls_res.tool_run["exit_status"]))
            await self._ingest_batch(
                client,
                job_id=job_id,
                lease_token=lease_token,
                tool_run=tls_res.tool_run,
                assets=tls_res.assets,
                findings=tls_res.findings,
            )
            logger.info("Job %s tlsx complete: findings=%d", job_id, len(tls_res.findings))

            # Stage 7: httpx (sequential HTTP probe & tech-stack detection)
            httpx_res = await run_httpx_stage(
                list(resolved_hosts.keys()) or candidate_hosts,
                open_ports_by_host=naabu_res.open_ports_by_host,
                cdn_hosts=cdn_res.cdn_hosts,
            )
            stage_exit_codes.append(int(httpx_res.tool_run["exit_status"]))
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

            # Stage 8: nuclei (sequential AFTER httpx; curated KEV CVEs + misconfigs + Shadow AI + demo)
            nuclei_res = await run_nuclei_stage(httpx_res.live_urls)
            stage_exit_codes.append(int(nuclei_res.tool_run["exit_status"]))
            await self._ingest_batch(
                client,
                job_id=job_id,
                lease_token=lease_token,
                tool_run=nuclei_res.tool_run,
                assets=[],
                findings=nuclei_res.findings,
            )
            logger.info("Job %s nuclei complete: findings=%d", job_id, len(nuclei_res.findings))

            partial = any(code != 0 for code in stage_exit_codes)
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

    async def _handle_feed_sync_job(self, client: httpx.AsyncClient, claim: dict[str, Any]) -> None:
        job_id = str(claim["job_id"])
        lease_token = str(claim["lease_token"])
        firewall_grant = str(claim["firewall_grant_token"])
        payload = claim.get("payload", {})
        kev_url = payload.get("kev_url")
        epss_url = payload.get("epss_url")
        feed_hosts = [
            str(entry.get("domain"))
            for entry in payload.get("authorized_domains", [])
            if isinstance(entry, dict) and entry.get("domain")
        ]

        try:
            if self.settings.DEMO_MODE or self.settings.VANTAGE_POINT != "connected":
                raise PermissionError("feed_sync job rejected when DEMO_MODE=true or non-connected")

            if feed_hosts:
                await self.firewall.activate_allowlist(
                    firewall_grant_token=firewall_grant,
                    hostnames=feed_hosts,
                )

            kev_records, epss_records = await fetch_connected_feeds(
                kev_url=str(kev_url) if kev_url else None,
                epss_url=str(epss_url) if epss_url else None,
            )

            for idx in range(0, len(kev_records), FEED_INGEST_CHUNK_SIZE):
                resp = await client.post(
                    f"{self.api_base}/internal/v1/worker/feeds/ingest",
                    headers=self._auth_headers(lease_token),
                    json={"kev_records": kev_records[idx : idx + FEED_INGEST_CHUNK_SIZE], "epss_records": []},
                )
                resp.raise_for_status()

            for idx in range(0, len(epss_records), FEED_INGEST_CHUNK_SIZE):
                resp = await client.post(
                    f"{self.api_base}/internal/v1/worker/feeds/ingest",
                    headers=self._auth_headers(lease_token),
                    json={"kev_records": [], "epss_records": epss_records[idx : idx + FEED_INGEST_CHUNK_SIZE]},
                )
                resp.raise_for_status()

            comp = await client.post(
                f"{self.api_base}/internal/v1/worker/jobs/{job_id}/complete",
                headers=self._auth_headers(lease_token),
                json={"partial": False, "error_summary": None},
            )
            comp.raise_for_status()
            logger.info(
                "Feed sync job %s completed: kev=%d epss=%d",
                job_id,
                len(kev_records),
                len(epss_records),
            )
        except Exception as exc:
            logger.exception("Feed sync job %s failed: %s", job_id, exc)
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
                            "job_types": ["scan", "scope_verify", "feed_sync"],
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
                elif job_type == "feed_sync":
                    await self._handle_feed_sync_job(client, claim)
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
