"""Air-gapped-by-default triage worker polling /internal/v1/triage/*."""

from __future__ import annotations

import asyncio
import logging
import signal
from typing import Any

import httpx

from triage_worker.config import get_triage_settings
from triage_worker.mock_provider import generate_mock_proposals
from triage_worker.openai_provider import generate_openai_compatible_proposals

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [triage-worker] %(levelname)s %(message)s",
)
logger = logging.getLogger("triage-worker")


class TriageWorker:
    def __init__(self) -> None:
        self.settings = get_triage_settings()
        self.worker_id = self.settings.resolved_worker_id()
        self.api_base = self.settings.API_INTERNAL_BASE_URL.rstrip("/")
        self.stop_event = asyncio.Event()

    def _auth_headers(self, lease_token: str | None = None) -> dict[str, str]:
        headers = {"Authorization": f"Bearer {self.settings.TRIAGE_API_TOKEN}"}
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
                    f"{self.api_base}/internal/v1/triage/jobs/{job_id}/heartbeat",
                    headers=self._auth_headers(lease_token),
                    json={"extend_seconds": 180},
                )
                if resp.status_code != 200:
                    logger.warning("Triage heartbeat returned HTTP %s for job %s", resp.status_code, job_id)
            except Exception as exc:
                logger.warning("Triage heartbeat error for job %s: %s", job_id, exc)

    async def _handle_triage_job(self, client: httpx.AsyncClient, claim: dict[str, Any]) -> None:
        job_id = str(claim["job_id"])
        scan_id = str(claim["scan_id"])
        lease_token = str(claim["lease_token"])
        findings = list(claim.get("findings", []))

        done_event = asyncio.Event()
        hb_task = asyncio.create_task(
            self._heartbeat_loop(
                client,
                job_id=job_id,
                lease_token=lease_token,
                done_event=done_event,
            )
        )

        provider_mode = "mock" if self.settings.LLM_MOCK_MODE else "openai_compatible"
        model_name = self.settings.LLM_MODEL

        try:
            if self.settings.LLM_MOCK_MODE:
                provider_mode, model_name, proposals = generate_mock_proposals(
                    findings,
                    model_name=self.settings.LLM_MODEL,
                )
            else:
                provider_mode, model_name, proposals = await generate_openai_compatible_proposals(
                    findings,
                    base_url=self.settings.LLM_BASE_URL,
                    api_key=self.settings.LLM_API_KEY,
                    model_name=self.settings.LLM_MODEL,
                    timeout_seconds=self.settings.LLM_TIMEOUT_SECONDS,
                )

            submit_resp = await client.post(
                f"{self.api_base}/internal/v1/triage/jobs/{job_id}/submit",
                headers=self._auth_headers(lease_token),
                json={
                    "provider_mode": provider_mode,
                    "model_name": model_name,
                    "proposals": proposals,
                },
            )
            submit_resp.raise_for_status()
            summary = submit_resp.json()
            logger.info(
                "Triage job %s (scan %s) submitted: status=%s accepted=%s fallback=%s rejected=%s",
                job_id,
                scan_id,
                summary.get("triage_status"),
                summary.get("accepted_count"),
                summary.get("fallback_count"),
                summary.get("rejected_count"),
            )
        except Exception as exc:
            logger.exception("Triage job %s failed (falling back deterministically): %s", job_id, exc)
            try:
                await client.post(
                    f"{self.api_base}/internal/v1/triage/jobs/{job_id}/fail",
                    headers=self._auth_headers(lease_token),
                    json={
                        "error_summary": str(exc)[:1800],
                        "provider_mode": provider_mode,
                        "model_name": model_name,
                        "retryable": False,
                    },
                )
            except Exception as fail_exc:
                logger.error("Failed to report triage failure for job %s: %s", job_id, fail_exc)
        finally:
            done_event.set()
            await hb_task

    async def run_forever(self) -> None:
        logger.info(
            "Starting triage-worker id=%s mock_mode=%s model=%s api=%s",
            self.worker_id,
            self.settings.LLM_MOCK_MODE,
            self.settings.LLM_MODEL,
            self.api_base,
        )
        async with httpx.AsyncClient(timeout=30.0) as client:
            while not self.stop_event.is_set():
                try:
                    resp = await client.post(
                        f"{self.api_base}/internal/v1/triage/jobs/claim",
                        headers=self._auth_headers(),
                        json={
                            "worker_id": self.worker_id,
                            "visibility_timeout_seconds": 180,
                        },
                    )
                    if resp.status_code == 204:
                        await asyncio.sleep(self.settings.POLL_INTERVAL_SECONDS)
                        continue
                    resp.raise_for_status()
                    claim = resp.json()
                except Exception as exc:
                    logger.warning("Triage claim poll error: %s", exc)
                    await asyncio.sleep(self.settings.POLL_INTERVAL_SECONDS * 2)
                    continue

                await self._handle_triage_job(client, claim)


def main() -> None:
    worker = TriageWorker()
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)

    def _handle_stop() -> None:
        logger.info("Received stop signal, draining triage-worker loop")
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
