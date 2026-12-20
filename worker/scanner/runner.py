from __future__ import annotations

import asyncio
import json
import os
import re
import signal
import time
from dataclasses import dataclass, field
from typing import Any

MAX_STDOUT_BYTES = 4 * 1024 * 1024  # 4 MiB
MAX_STDERR_BYTES = 64 * 1024  # 64 KiB
MAX_JSONL_RECORDS = 2000

_VERSION_CACHE: dict[str, str] = {}
_VERSION_RE = re.compile(r"v?\d+\.\d+\.\d+")


@dataclass
class SubprocessJsonlResult:
    exit_status: int
    records: list[dict[str, Any]] = field(default_factory=list)
    stderr_summary: str | None = None
    duration_ms: int = 0
    timed_out: bool = False
    truncated: bool = False


def _kill_process_group(pid: int, sig: signal.Signals) -> None:
    try:
        pgid = os.getpgid(pid)
        os.killpg(pgid, sig)
    except ProcessLookupError:
        pass
    except OSError:
        pass


async def _read_stream_capped(
    stream: asyncio.StreamReader | None,
    *,
    max_bytes: int,
) -> bytes:
    if stream is None:
        return b""
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = await stream.read(4096)
        if not chunk:
            break
        remaining = max_bytes - total
        if remaining > 0:
            chunks.append(chunk[:remaining])
            total += min(len(chunk), remaining)
    return b"".join(chunks)


async def _read_jsonl_stream_capped(
    stream: asyncio.StreamReader | None,
    *,
    max_bytes: int,
    max_records: int,
) -> tuple[list[dict[str, Any]], bool]:
    if stream is None:
        return [], False
    records: list[dict[str, Any]] = []
    total_bytes = 0
    truncated = False

    while True:
        line = await stream.readline()
        if not line:
            break
        total_bytes += len(line)
        if total_bytes > max_bytes or len(records) >= max_records:
            truncated = True
            # Drain remaining output without storing to avoid broken pipe stalls
            continue
        text = line.decode("utf-8", errors="replace").strip()
        if not text:
            continue
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                records.append(parsed)
        except json.JSONDecodeError:
            continue

    return records, truncated


async def run_jsonl_command(
    args: list[str],
    *,
    timeout_seconds: int = 120,
    max_stdout_bytes: int = MAX_STDOUT_BYTES,
    max_stderr_bytes: int = MAX_STDERR_BYTES,
    max_records: int = MAX_JSONL_RECORDS,
) -> SubprocessJsonlResult:
    """Execute a scanner binary via asyncio.create_subprocess_exec (never shell=True),
    streaming JSONL stdout with strict memory caps and process-group kill on timeout.
    """
    start = time.monotonic()
    proc = await asyncio.create_subprocess_exec(
        *args,
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        start_new_session=True,
    )

    stdout_task = asyncio.create_task(
        _read_jsonl_stream_capped(
            proc.stdout,
            max_bytes=max_stdout_bytes,
            max_records=max_records,
        )
    )
    stderr_task = asyncio.create_task(
        _read_stream_capped(proc.stderr, max_bytes=max_stderr_bytes)
    )

    timed_out = False
    try:
        await asyncio.wait_for(proc.wait(), timeout=timeout_seconds)
    except asyncio.TimeoutError:
        timed_out = True
        _kill_process_group(proc.pid, signal.SIGTERM)
        try:
            await asyncio.wait_for(proc.wait(), timeout=3.0)
        except asyncio.TimeoutError:
            _kill_process_group(proc.pid, signal.SIGKILL)
            await proc.wait()

    records, truncated = await stdout_task
    stderr_bytes = await stderr_task
    duration_ms = int((time.monotonic() - start) * 1000)

    stderr_text = stderr_bytes.decode("utf-8", errors="replace").strip()
    if len(stderr_text) > 2000:
        stderr_text = stderr_text[:2000] + "... [truncated]"

    exit_status = proc.returncode if proc.returncode is not None else -1
    if timed_out and exit_status == 0:
        exit_status = 124

    return SubprocessJsonlResult(
        exit_status=exit_status,
        records=records,
        stderr_summary=stderr_text or None,
        duration_ms=duration_ms,
        timed_out=timed_out,
        truncated=truncated,
    )


async def detect_tool_version(binary: str) -> str:
    if binary in _VERSION_CACHE:
        return _VERSION_CACHE[binary]
    try:
        proc = await asyncio.create_subprocess_exec(
            binary,
            "-version",
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            start_new_session=True,
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=10)
        combined = (stdout + b"\n" + stderr).decode("utf-8", errors="replace")
        match = _VERSION_RE.search(combined)
        version = match.group(0) if match else "unknown"
    except Exception:
        version = "unknown"
    _VERSION_CACHE[binary] = version
    return version
