import asyncio
import math
import socket
import ssl
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from urllib.parse import urlparse

import httpx
from cryptography import x509

from app.models import Monitor
from app.schemas import parse_tcp_target


@dataclass(slots=True)
class ProbeOutcome:
    status: str  # "up" | "degraded" | "down"
    status_code: int | None = None
    response_time_ms: float | None = None
    ssl_days_remaining: int | None = None
    ssl_expires_at: datetime | None = None
    error_message: str | None = None


def _inspect_tls_sync(
    hostname: str, port: int, timeout: float
) -> tuple[int | None, datetime | None]:
    context = ssl.create_default_context()
    with socket.create_connection((hostname, port), timeout=timeout) as sock:
        with context.wrap_socket(sock, server_hostname=hostname) as ssock:
            der_cert = ssock.getpeercert(binary_form=True)
            if not der_cert:
                return None, None
            cert = x509.load_der_x509_certificate(der_cert)
            expires_at = cert.not_valid_after_utc
            remaining_seconds = (expires_at - datetime.now(UTC)).total_seconds()
            days_remaining = math.floor(remaining_seconds / 86400)
            return days_remaining, expires_at


async def inspect_tls_certificate(
    hostname: str, port: int = 443, timeout: float = 5.0
) -> tuple[int | None, datetime | None]:
    try:
        return await asyncio.to_thread(_inspect_tls_sync, hostname, port, timeout)
    except Exception:
        return None, None


async def check_http(
    monitor: Monitor, client: httpx.AsyncClient | None = None
) -> ProbeOutcome:
    start = time.perf_counter()
    owns_client = client is None
    if owns_client:
        client = httpx.AsyncClient(follow_redirects=True)

    try:
        assert client is not None
        response = await client.request(
            method=monitor.http_method,
            url=monitor.target,
            timeout=monitor.timeout_seconds,
            headers={"User-Agent": "PulseWatch-Monitor/1.0"},
        )
        elapsed_ms = round((time.perf_counter() - start) * 1000, 2)

        if not (monitor.expected_status_min <= response.status_code <= monitor.expected_status_max):
            return ProbeOutcome(
                status="down",
                status_code=response.status_code,
                response_time_ms=elapsed_ms,
                error_message=(
                    f"Unexpected HTTP {response.status_code} "
                    f"(expected {monitor.expected_status_min}-{monitor.expected_status_max})"
                ),
            )

        if monitor.keyword and monitor.http_method != "HEAD":
            if monitor.keyword not in response.text:
                return ProbeOutcome(
                    status="down",
                    status_code=response.status_code,
                    response_time_ms=elapsed_ms,
                    error_message=f"Expected keyword '{monitor.keyword}' not found",
                )

        ssl_days: int | None = None
        ssl_expires: datetime | None = None
        parsed = urlparse(monitor.target)
        if parsed.scheme == "https" and monitor.check_ssl and parsed.hostname:
            ssl_days, ssl_expires = await inspect_tls_certificate(
                parsed.hostname,
                parsed.port or 443,
                timeout=min(monitor.timeout_seconds, 5.0),
            )

        if monitor.latency_threshold_ms and elapsed_ms > monitor.latency_threshold_ms:
            return ProbeOutcome(
                status="degraded",
                status_code=response.status_code,
                response_time_ms=elapsed_ms,
                ssl_days_remaining=ssl_days,
                ssl_expires_at=ssl_expires,
                error_message=(
                    f"High latency: {elapsed_ms:.0f} ms > {monitor.latency_threshold_ms} ms"
                ),
            )

        return ProbeOutcome(
            status="up",
            status_code=response.status_code,
            response_time_ms=elapsed_ms,
            ssl_days_remaining=ssl_days,
            ssl_expires_at=ssl_expires,
        )

    except httpx.TimeoutException:
        elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
        return ProbeOutcome(
            status="down",
            response_time_ms=elapsed_ms,
            error_message=f"Request timed out after {monitor.timeout_seconds}s",
        )
    except httpx.RequestError as exc:
        elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
        return ProbeOutcome(
            status="down",
            response_time_ms=elapsed_ms,
            error_message=str(exc)[:480] or exc.__class__.__name__,
        )
    finally:
        if owns_client and client is not None:
            await client.aclose()


async def check_tcp(monitor: Monitor) -> ProbeOutcome:
    start = time.perf_counter()
    try:
        host, port = parse_tcp_target(monitor.target)
    except ValueError as exc:
        return ProbeOutcome(status="down", error_message=str(exc))

    writer = None
    try:
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port),
            timeout=monitor.timeout_seconds,
        )
        elapsed_ms = round((time.perf_counter() - start) * 1000, 2)

        if monitor.latency_threshold_ms and elapsed_ms > monitor.latency_threshold_ms:
            return ProbeOutcome(
                status="degraded",
                response_time_ms=elapsed_ms,
                error_message=(
                    f"High TCP connect latency: {elapsed_ms:.0f} ms > "
                    f"{monitor.latency_threshold_ms} ms"
                ),
            )

        return ProbeOutcome(status="up", response_time_ms=elapsed_ms)
    except TimeoutError:
        elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
        return ProbeOutcome(
            status="down",
            response_time_ms=elapsed_ms,
            error_message=f"TCP connection timed out after {monitor.timeout_seconds}s",
        )
    except OSError as exc:
        elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
        return ProbeOutcome(
            status="down",
            response_time_ms=elapsed_ms,
            error_message=str(exc)[:480] or exc.__class__.__name__,
        )
    finally:
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass


async def execute_check(
    monitor: Monitor, client: httpx.AsyncClient | None = None
) -> ProbeOutcome:
    if monitor.monitor_type == "tcp":
        return await check_tcp(monitor)
    return await check_http(monitor, client=client)
