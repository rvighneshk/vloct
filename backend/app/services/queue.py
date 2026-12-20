from __future__ import annotations

import datetime as dt
import uuid
from collections.abc import Sequence

from sqlalchemy import select, text, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import JobQueue, Scan
from app.db.session import set_tenant_context, set_worker_scheduler_context

REAPER_ADVISORY_LOCK_KEY = 7189001


async def reap_stale_jobs(session: AsyncSession) -> int:
    """Reap running jobs whose visibility_timeout_at has passed.

    Must be invoked inside an active transaction with app.worker_scheduler = 'true'.
    """
    await set_worker_scheduler_context(session, True)
    await session.execute(
        text("SELECT pg_advisory_xact_lock(:key)"),
        {"key": REAPER_ADVISORY_LOCK_KEY},
    )

    now = dt.datetime.now(dt.timezone.utc)
    result = await session.execute(
        select(JobQueue)
        .where(
            JobQueue.status == "running",
            JobQueue.visibility_timeout_at.is_not(None),
            JobQueue.visibility_timeout_at < now,
        )
        .with_for_update(skip_locked=True)
    )
    stale_jobs = list(result.scalars().all())
    reaped_count = 0

    for job in stale_jobs:
        reaped_count += 1
        if job.attempt_count < job.max_attempts:
            job.status = "queued"
            job.lease_id = None
            job.worker_id = None
            job.visibility_timeout_at = None
            job.available_at = now
            job.last_error = "lease_expired_reaped"
            job.updated_at = now
        else:
            job.status = "dead_letter"
            job.lease_id = None
            job.visibility_timeout_at = None
            job.completed_at = now
            job.last_error = "lease_expired_max_attempts"
            job.updated_at = now
            if job.scan_id is not None and job.tenant_id is not None:
                await set_tenant_context(session, job.tenant_id)
                if job.job_type == "triage":
                    await session.execute(
                        update(Scan)
                        .where(Scan.id == job.scan_id, Scan.triage_status.in_(("queued", "running")))
                        .values(triage_status="fallback_deterministic")
                    )
                else:
                    await session.execute(
                        update(Scan)
                        .where(Scan.id == job.scan_id, Scan.status.in_(("queued", "running")))
                        .values(
                            status="failed",
                            completed_at=now,
                            error_summary="Scan job dead-lettered after lease timeout exceeded max attempts",
                        )
                    )

    await session.flush()
    return reaped_count


async def claim_next_job(
    session: AsyncSession,
    *,
    worker_id: str,
    job_types: Sequence[str],
    visibility_timeout_seconds: int = 180,
) -> JobQueue | None:
    """Claim one queued job using PostgreSQL FOR UPDATE SKIP LOCKED."""
    await set_worker_scheduler_context(session, True)
    await reap_stale_jobs(session)

    now = dt.datetime.now(dt.timezone.utc)
    stmt = (
        select(JobQueue)
        .where(
            JobQueue.status == "queued",
            JobQueue.available_at <= now,
            JobQueue.job_type.in_(list(job_types)),
        )
        .order_by(JobQueue.priority.desc(), JobQueue.created_at.asc())
        .limit(1)
        .with_for_update(skip_locked=True)
    )
    result = await session.execute(stmt)
    job = result.scalar_one_or_none()
    if job is None:
        return None

    job.status = "running"
    job.attempt_count += 1
    job.lease_id = uuid.uuid4()
    job.worker_id = worker_id
    if job.started_at is None:
        job.started_at = now
    job.heartbeat_at = now
    job.visibility_timeout_at = now + dt.timedelta(seconds=visibility_timeout_seconds)
    job.updated_at = now
    await session.flush()
    return job


async def verify_active_lease(
    session: AsyncSession,
    *,
    job_id: uuid.UUID,
    lease_id: uuid.UUID,
) -> JobQueue | None:
    result = await session.execute(
        select(JobQueue).where(
            JobQueue.id == job_id,
            JobQueue.lease_id == lease_id,
            JobQueue.status == "running",
        )
    )
    return result.scalar_one_or_none()


async def heartbeat_job(
    session: AsyncSession,
    *,
    job: JobQueue,
    extend_seconds: int = 180,
) -> dt.datetime:
    now = dt.datetime.now(dt.timezone.utc)
    new_timeout = now + dt.timedelta(seconds=extend_seconds)
    job.heartbeat_at = now
    job.visibility_timeout_at = new_timeout
    job.updated_at = now
    await session.flush()
    return new_timeout


async def complete_job(session: AsyncSession, *, job: JobQueue) -> None:
    now = dt.datetime.now(dt.timezone.utc)
    job.status = "completed"
    job.completed_at = now
    job.visibility_timeout_at = None
    job.updated_at = now
    await session.flush()


async def fail_job(
    session: AsyncSession,
    *,
    job: JobQueue,
    error_summary: str,
    retryable: bool = True,
) -> str:
    now = dt.datetime.now(dt.timezone.utc)
    job.last_error = error_summary
    job.updated_at = now
    if retryable and job.attempt_count < job.max_attempts:
        job.status = "queued"
        job.lease_id = None
        job.worker_id = None
        job.visibility_timeout_at = None
        job.available_at = now + dt.timedelta(seconds=5)
        await session.flush()
        return "queued"

    job.status = "dead_letter" if retryable else "failed"
    job.lease_id = None
    job.visibility_timeout_at = None
    job.completed_at = now
    await session.flush()
    return job.status
