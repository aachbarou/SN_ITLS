"""Concurrent TCP connect scanning with status classification."""

from __future__ import annotations

import asyncio
import errno
import logging
import time
from collections import Counter
from typing import Iterable

from .events import EventSink, emit_event
from .models import PortResult

LOG = logging.getLogger(__name__)

_FILTERED_ERRNOS = {
    errno.EACCES,
    errno.EPERM,
    errno.ENETUNREACH,
    errno.EHOSTUNREACH,
    errno.ENETDOWN,
    errno.EHOSTDOWN,
    errno.ECONNRESET,
}


def _classify_exception(exc: BaseException) -> tuple[str, str]:
    if isinstance(exc, ConnectionRefusedError):
        return "closed", "connection refused"
    if isinstance(exc, (asyncio.TimeoutError, TimeoutError)):
        return "timeout", "connect timeout"
    if isinstance(exc, OSError):
        if exc.errno == errno.ECONNREFUSED:
            return "closed", "connection refused"
        if exc.errno in _FILTERED_ERRNOS:
            return "filtered", exc.strerror or str(exc)
        return "filtered", exc.strerror or str(exc)
    return "error", f"{type(exc).__name__}: {exc}"


async def _attempt(ip: str, port: int, timeout: float) -> tuple[str, float | None, str | None]:
    started = time.perf_counter()
    writer: asyncio.StreamWriter | None = None
    try:
        _, writer = await asyncio.wait_for(asyncio.open_connection(host=ip, port=port), timeout=timeout)
        latency = (time.perf_counter() - started) * 1000
        return "open", round(latency, 3), None
    except Exception as exc:
        latency = (time.perf_counter() - started) * 1000
        status, detail = _classify_exception(exc)
        return status, round(latency, 3), detail
    finally:
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass


async def _scan_one(
    ip: str,
    port: int,
    timeout: float,
    retries: int,
    semaphore: asyncio.Semaphore,
    event_sink: EventSink | None = None,
    target_label: str | None = None,
) -> PortResult:
    async with semaphore:
        event_target = target_label or ip
        emit_event(
            event_sink,
            "TCP",
            f"Testing {ip}:{port}...",
            target=event_target,
            level="muted",
        )
        last_status = "error"
        last_latency: float | None = None
        last_error: str | None = None
        attempts = max(1, retries)
        for attempt in range(1, attempts + 1):
            status, latency, error = await _attempt(ip, port, timeout)
            last_status, last_latency, last_error = status, latency, error
            if status == "open":
                result = PortResult(ip, port, status, latency, None, attempt)
                emit_event(
                    event_sink,
                    "TCP",
                    f"{ip}:{port} OPEN ({latency:.1f} ms)" if latency is not None else f"{ip}:{port} OPEN",
                    target=event_target,
                    level="success",
                    elapsed_ms=latency,
                )
                return result
        result = PortResult(ip, port, last_status, last_latency, last_error, attempts)
        level = {"closed": "muted", "filtered": "warning", "timeout": "warning"}.get(last_status, "error")
        latency_text = f" ({last_latency:.1f} ms)" if last_latency is not None else ""
        emit_event(
            event_sink,
            "TCP",
            f"{ip}:{port} {last_status.upper()}{latency_text}" + (f" — {last_error}" if last_error else ""),
            target=event_target,
            level=level,
            elapsed_ms=last_latency,
        )
        return result


async def _scan_all(
    endpoints: list[tuple[str, int]],
    timeout: float,
    retries: int,
    concurrency: int,
    event_sink: EventSink | None = None,
    target_label: str | None = None,
) -> list[PortResult]:
    semaphore = asyncio.Semaphore(max(1, concurrency))
    tasks = [
        asyncio.create_task(_scan_one(ip, port, timeout, retries, semaphore, event_sink, target_label))
        for ip, port in endpoints
    ]
    return list(await asyncio.gather(*tasks))


def scan_ports(
    ips: Iterable[str],
    ports: Iterable[int],
    timeout: float = 5.0,
    concurrency: int = 20,
    retries: int = 1,
    event_sink: EventSink | None = None,
    target_label: str | None = None,
) -> list[PortResult]:
    if timeout <= 0:
        raise ValueError("TCP timeout must be positive")
    endpoints = [(ip, int(port)) for ip in ips for port in ports]
    if not endpoints:
        return []
    results = asyncio.run(
        _scan_all(endpoints, timeout, max(1, retries), max(1, concurrency), event_sink, target_label)
    )
    LOG.debug("TCP scan completed for %d endpoints", len(results))
    return results


def summarize_tcp(results: Iterable[PortResult]) -> dict[str, object]:
    rows = list(results)
    counts = Counter(row.status for row in rows)
    open_latencies = [row.latency_ms for row in rows if row.status == "open" and row.latency_ms is not None]
    return {
        "open": counts.get("open", 0),
        "closed": counts.get("closed", 0),
        "filtered": counts.get("filtered", 0),
        "timeout": counts.get("timeout", 0),
        "error": counts.get("error", 0),
        "total": len(rows),
        "min_open_latency_ms": min(open_latencies) if open_latencies else None,
        "max_open_latency_ms": max(open_latencies) if open_latencies else None,
        "reachable": counts.get("open", 0) > 0,
    }
