import asyncio
import json
import math
import socket
import ssl
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from urllib.parse import urlparse

import httpx
from cryptography import x509
from cryptography.x509.oid import NameOID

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


def _inspect_tls_details_sync(hostname: str, port: int, timeout: float) -> dict:
    context = ssl.create_default_context()
    with socket.create_connection((hostname, port), timeout=timeout) as sock:
        with context.wrap_socket(sock, server_hostname=hostname) as ssock:
            der_cert = ssock.getpeercert(binary_form=True)
            if not der_cert:
                return {"error": "No peer certificate presented"}
            cert = x509.load_der_x509_certificate(der_cert)
            expires_at = cert.not_valid_after_utc
            valid_from = cert.not_valid_before_utc
            days_remaining = math.floor((expires_at - datetime.now(UTC)).total_seconds() / 86400)

            subject_cn = None
            issuer_cn = None
            for attr in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME):
                subject_cn = str(attr.value)
            for oid in (NameOID.ORGANIZATION_NAME, NameOID.COMMON_NAME):
                attrs = cert.issuer.get_attributes_for_oid(oid)
                if attrs:
                    issuer_cn = str(attrs[0].value)
                    break

            san_list: list[str] = []
            try:
                ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
                san_list = [str(name) for name in ext.value.get_values_for_type(x509.DNSName)]
            except x509.ExtensionNotFound:
                pass

            return {
                "subject_cn": subject_cn,
                "issuer": issuer_cn,
                "valid_from": valid_from.isoformat(),
                "valid_until": expires_at.isoformat(),
                "days_remaining": days_remaining,
                "expires_at_dt": expires_at,
                "san": san_list[:15],
                "error": None,
            }


async def inspect_tls_certificate(
    hostname: str, port: int = 443, timeout: float = 5.0
) -> tuple[int | None, datetime | None]:
    try:
        details = await asyncio.to_thread(_inspect_tls_details_sync, hostname, port, timeout)
        return details.get("days_remaining"), details.get("expires_at_dt")
    except Exception:
        return None, None


async def inspect_tls_details(hostname: str, port: int = 443, timeout: float = 5.0) -> dict:
    try:
        details = await asyncio.to_thread(_inspect_tls_details_sync, hostname, port, timeout)
        details.pop("expires_at_dt", None)
        return details
    except Exception as exc:
        return {"error": str(exc)[:300] or exc.__class__.__name__}


def _evaluate_keyword_or_json(response_text: str, rule: str) -> str | None:
    if not rule.startswith("json:"):
        if rule not in response_text:
            return f"Expected keyword '{rule}' not found"
        return None

    expr = rule[5:].strip()
    if "=" not in expr:
        return "Invalid JSON rule format (expected json:path=value)"
    path_expr, expected = expr.split("=", 1)
    path_parts = [p for p in path_expr.strip().split(".") if p]
    if not path_parts:
        return "Invalid JSON rule path"

    try:
        current: object = json.loads(response_text)
    except json.JSONDecodeError:
        return "Response body is not valid JSON"

    for part in path_parts:
        if isinstance(current, dict) and part in current:
            current = current[part]
        elif isinstance(current, list) and part.isdigit() and int(part) < len(current):
            current = current[int(part)]
        else:
            return f"JSON path '{path_expr.strip()}' not found"

    actual_str = (
        str(current).lower() if isinstance(current, bool) else str(current)
    )
    expected_norm = expected.strip().lower() if isinstance(current, bool) else expected.strip()
    if actual_str != expected_norm:
        return (
            f"JSON '{path_expr.strip()}' was '{current}' "
            f"(expected '{expected.strip()}')"
        )
    return None


async def check_http(
    monitor: Monitor, client: httpx.AsyncClient | None = None
) -> ProbeOutcome:
    start = time.perf_counter()
    owns_client = client is None
    if owns_client:
        client = httpx.AsyncClient(follow_redirects=True)

    try:
        assert client is not None
        headers = {"User-Agent": "PulseWatch-Monitor/1.0"}
        if monitor.custom_headers_json:
            try:
                extra = json.loads(monitor.custom_headers_json)
                if isinstance(extra, dict):
                    headers.update({str(k): str(v) for k, v in extra.items()})
            except json.JSONDecodeError:
                pass

        response = await client.request(
            method=monitor.http_method,
            url=monitor.target,
            timeout=monitor.timeout_seconds,
            headers=headers,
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
            mismatch = _evaluate_keyword_or_json(response.text, monitor.keyword)
            if mismatch is not None:
                return ProbeOutcome(
                    status="down",
                    status_code=response.status_code,
                    response_time_ms=elapsed_ms,
                    error_message=mismatch[:480],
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


async def check_dns(monitor: Monitor) -> ProbeOutcome:
    host = monitor.target.strip()
    start = time.perf_counter()
    loop = asyncio.get_running_loop()
    try:
        infos = await asyncio.wait_for(
            loop.getaddrinfo(host, None),
            timeout=monitor.timeout_seconds,
        )
        elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
        ips = sorted({info[4][0] for info in infos if info[4]})
        if not ips:
            return ProbeOutcome(
                status="down",
                response_time_ms=elapsed_ms,
                error_message=f"DNS resolved no addresses for {host}",
            )

        if monitor.keyword and monitor.keyword not in ", ".join(ips):
            return ProbeOutcome(
                status="down",
                response_time_ms=elapsed_ms,
                error_message=f"Expected IP '{monitor.keyword}' not in resolved [{', '.join(ips)}]",
            )

        if monitor.latency_threshold_ms and elapsed_ms > monitor.latency_threshold_ms:
            return ProbeOutcome(
                status="degraded",
                response_time_ms=elapsed_ms,
                error_message=(
                    f"High DNS latency: {elapsed_ms:.0f} ms > {monitor.latency_threshold_ms} ms"
                ),
            )

        return ProbeOutcome(status="up", response_time_ms=elapsed_ms)
    except TimeoutError:
        elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
        return ProbeOutcome(
            status="down",
            response_time_ms=elapsed_ms,
            error_message=f"DNS resolution timed out after {monitor.timeout_seconds}s",
        )
    except OSError as exc:
        elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
        return ProbeOutcome(
            status="down",
            response_time_ms=elapsed_ms,
            error_message=str(exc)[:480] or exc.__class__.__name__,
        )


async def execute_check(
    monitor: Monitor, client: httpx.AsyncClient | None = None
) -> ProbeOutcome:
    if monitor.monitor_type == "tcp":
        return await check_tcp(monitor)
    if monitor.monitor_type == "dns":
        return await check_dns(monitor)
    return await check_http(monitor, client=client)


async def run_full_diagnostics(target: str, timeout_seconds: float = 8.0) -> dict:
    """Instant DNS + HTTP + TLS inspection for arbitrary target (like Detector404 tools)."""
    raw = target.strip()
    if raw.startswith(("http://", "https://")):
        parsed = urlparse(raw)
        host = parsed.hostname or raw
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        http_url: str | None = raw
        check_tls = parsed.scheme == "https"
    elif ":" in raw and not raw.startswith("["):
        host, port = parse_tcp_target(raw)
        http_url = f"https://{raw}" if port == 443 else f"http://{raw}" if port == 80 else None
        check_tls = port == 443
    else:
        host = raw
        port = 443
        http_url = f"https://{host}"
        check_tls = True

    # 1. DNS lookup
    dns_result: dict = {"host": host, "ips": [], "latency_ms": None, "error": None}
    t_dns = time.perf_counter()
    try:
        infos = await asyncio.wait_for(
            asyncio.get_running_loop().getaddrinfo(host, None),
            timeout=timeout_seconds,
        )
        dns_result["latency_ms"] = round((time.perf_counter() - t_dns) * 1000, 2)
        dns_result["ips"] = sorted({info[4][0] for info in infos if info[4]})
    except Exception as exc:
        dns_result["latency_ms"] = round((time.perf_counter() - t_dns) * 1000, 2)
        dns_result["error"] = str(exc)[:300] or exc.__class__.__name__

    # 2. TCP port reachability
    tcp_result: dict = {
        "host": host,
        "port": port,
        "reachable": False,
        "latency_ms": None,
        "error": None,
    }
    t_tcp = time.perf_counter()
    tcp_writer = None
    try:
        _, tcp_writer = await asyncio.wait_for(
            asyncio.open_connection(host, port),
            timeout=min(timeout_seconds, 5.0),
        )
        tcp_result["latency_ms"] = round((time.perf_counter() - t_tcp) * 1000, 2)
        tcp_result["reachable"] = True
    except Exception as exc:
        tcp_result["latency_ms"] = round((time.perf_counter() - t_tcp) * 1000, 2)
        tcp_result["error"] = str(exc)[:300] or exc.__class__.__name__
    finally:
        if tcp_writer is not None:
            tcp_writer.close()
            try:
                await tcp_writer.wait_closed()
            except Exception:
                pass

    # 3. HTTP probe (if applicable)
    http_result: dict | None = None
    if http_url:
        http_result = {
            "url": http_url,
            "status_code": None,
            "final_url": None,
            "latency_ms": None,
            "server": None,
            "content_type": None,
            "error": None,
        }
        t_http = time.perf_counter()
        try:
            async with httpx.AsyncClient(follow_redirects=True, timeout=timeout_seconds) as client:
                resp = await client.get(http_url, headers={"User-Agent": "PulseWatch-Diag/1.0"})
                http_result["latency_ms"] = round((time.perf_counter() - t_http) * 1000, 2)
                http_result["status_code"] = resp.status_code
                http_result["final_url"] = str(resp.url)
                http_result["server"] = resp.headers.get("server")
                http_result["content_type"] = resp.headers.get("content-type")
        except Exception as exc:
            http_result["latency_ms"] = round((time.perf_counter() - t_http) * 1000, 2)
            http_result["error"] = str(exc)[:300] or exc.__class__.__name__

    # 4. TLS certificate inspection (if HTTPS or 443)
    tls_result: dict | None = None
    if check_tls and host:
        tls_result = await inspect_tls_details(host, port=port, timeout=min(timeout_seconds, 5.0))

    if http_url:
        suggested = {"name": host, "monitor_type": "http", "target": http_url}
    else:
        suggested = {"name": f"{host}:{port}", "monitor_type": "tcp", "target": f"{host}:{port}"}

    return {
        "target": raw,
        "checked_at": datetime.now(UTC).isoformat(),
        "dns": dns_result,
        "tcp": tcp_result,
        "http": http_result,
        "tls": tls_result,
        "suggested_monitor": suggested,
    }
