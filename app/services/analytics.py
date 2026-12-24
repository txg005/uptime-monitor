import csv
import io
import math
from datetime import datetime, timedelta

from sqlalchemy import case, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import CheckResult, Incident, Monitor, utc_now

PERIOD_DELTAS: dict[str, timedelta] = {
    "24h": timedelta(hours=24),
    "7d": timedelta(days=7),
    "30d": timedelta(days=30),
}


def parse_period(period: str) -> timedelta:
    return PERIOD_DELTAS.get(period, PERIOD_DELTAS["24h"])


def compute_p95(values: list[float]) -> float | None:
    if not values:
        return None
    sorted_vals = sorted(values)
    index = max(0, math.ceil(0.95 * len(sorted_vals)) - 1)
    return round(sorted_vals[index], 2)


def _compute_incident_downtime_seconds(
    incidents: list[Incident], window_start: datetime, window_end: datetime
) -> float:
    total = 0.0
    for inc in incidents:
        end = inc.resolved_at or window_end
        overlap_start = max(inc.started_at, window_start)
        overlap_end = min(end, window_end)
        if overlap_end > overlap_start:
            total += (overlap_end - overlap_start).total_seconds()
    return total


async def compute_bulk_uptime_24h(
    session: AsyncSession, monitor_ids: list[int]
) -> dict[int, float | None]:
    if not monitor_ids:
        return {}
    cutoff = utc_now() - timedelta(hours=24)
    stmt = (
        select(
            CheckResult.monitor_id,
            func.count(CheckResult.id).label("total"),
            func.sum(
                case((CheckResult.status.in_(["up", "degraded"]), 1), else_=0)
            ).label("healthy"),
        )
        .where(CheckResult.monitor_id.in_(monitor_ids), CheckResult.checked_at >= cutoff)
        .group_by(CheckResult.monitor_id)
    )
    rows = (await session.execute(stmt)).all()
    result: dict[int, float | None] = {mid: None for mid in monitor_ids}
    for monitor_id, total, healthy in rows:
        if total:
            result[monitor_id] = round((healthy / total) * 100, 2)
    return result


async def compute_monitor_metrics(
    session: AsyncSession,
    monitor_id: int,
    period: str = "24h",
    bucket_count: int = 30,
    now: datetime | None = None,
) -> dict:
    window_end = now or utc_now()
    delta = parse_period(period)
    window_start = window_end - delta

    checks = (
        await session.scalars(
            select(CheckResult)
            .where(
                CheckResult.monitor_id == monitor_id,
                CheckResult.checked_at >= window_start,
                CheckResult.checked_at <= window_end,
            )
            .order_by(CheckResult.checked_at.asc())
        )
    ).all()

    incidents = (
        await session.scalars(
            select(Incident).where(
                Incident.monitor_id == monitor_id,
                Incident.started_at <= window_end,
                (Incident.resolved_at.is_(None)) | (Incident.resolved_at >= window_start),
            )
        )
    ).all()

    total_checks = len(checks)
    up_checks = sum(1 for c in checks if c.status == "up")
    degraded_checks = sum(1 for c in checks if c.status == "degraded")
    down_checks = sum(1 for c in checks if c.status == "down")

    uptime_checks_pct = (
        round(((up_checks + degraded_checks) / total_checks) * 100, 2)
        if total_checks > 0
        else None
    )

    window_seconds = delta.total_seconds()
    downtime_seconds = _compute_incident_downtime_seconds(incidents, window_start, window_end)
    sla_time_pct = round(max(0.0, (1.0 - downtime_seconds / window_seconds)) * 100, 3)

    latencies = [
        c.response_time_ms
        for c in checks
        if c.response_time_ms is not None and c.status != "down"
    ]
    latency_stats = {
        "min_ms": round(min(latencies), 2) if latencies else None,
        "avg_ms": round(sum(latencies) / len(latencies), 2) if latencies else None,
        "p95_ms": compute_p95(latencies),
        "max_ms": round(max(latencies), 2) if latencies else None,
    }

    bucket_delta = delta / bucket_count
    buckets: list[dict] = []
    check_idx = 0
    for idx in range(bucket_count):
        b_start = window_start + idx * bucket_delta
        b_end = window_start + (idx + 1) * bucket_delta
        b_checks: list[CheckResult] = []
        while check_idx < total_checks:
            chk = checks[check_idx]
            if chk.checked_at < b_end or idx == bucket_count - 1:
                b_checks.append(chk)
                check_idx += 1
            else:
                break

        if not b_checks:
            b_status = "no_data"
            avg_lat = None
        else:
            b_down = sum(1 for c in b_checks if c.status == "down")
            b_deg = sum(1 for c in b_checks if c.status == "degraded")
            if b_down > 0:
                b_status = "down"
            elif b_deg > 0:
                b_status = "degraded"
            else:
                b_status = "up"
            b_lats = [c.response_time_ms for c in b_checks if c.response_time_ms is not None]
            avg_lat = round(sum(b_lats) / len(b_lats), 2) if b_lats else None

        buckets.append(
            {
                "start": b_start.isoformat(),
                "end": b_end.isoformat(),
                "status": b_status,
                "avg_latency_ms": avg_lat,
                "checks_count": len(b_checks),
                "down_count": sum(1 for c in b_checks if c.status == "down"),
            }
        )

    return {
        "monitor_id": monitor_id,
        "period": period,
        "window_start": window_start.isoformat(),
        "window_end": window_end.isoformat(),
        "total_checks": total_checks,
        "up_checks": up_checks,
        "degraded_checks": degraded_checks,
        "down_checks": down_checks,
        "uptime_checks_pct": uptime_checks_pct,
        "sla_time_pct": sla_time_pct,
        "downtime_seconds": round(downtime_seconds, 1),
        "incidents_count": len(incidents),
        "latency": latency_stats,
        "buckets": buckets,
    }


def generate_sla_csv(
    monitor: Monitor, checks: list[CheckResult], metrics: dict, period: str
) -> str:
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["Monitor", monitor.name])
    writer.writerow(["Target", monitor.target])
    writer.writerow(["Type", monitor.monitor_type])
    writer.writerow(["Period", period])
    writer.writerow(["Uptime (Checks %)", metrics["uptime_checks_pct"] or "N/A"])
    writer.writerow(["SLA (Time-based %)", metrics["sla_time_pct"]])
    writer.writerow(["Downtime (s)", metrics["downtime_seconds"]])
    writer.writerow(["Avg Latency (ms)", metrics["latency"]["avg_ms"] or "N/A"])
    writer.writerow(["P95 Latency (ms)", metrics["latency"]["p95_ms"] or "N/A"])
    writer.writerow([])
    writer.writerow(
        [
            "checked_at_utc",
            "status",
            "status_code",
            "response_time_ms",
            "ssl_days_remaining",
            "error_message",
        ]
    )
    for chk in checks:
        writer.writerow(
            [
                chk.checked_at.isoformat(),
                chk.status,
                chk.status_code if chk.status_code is not None else "",
                chk.response_time_ms if chk.response_time_ms is not None else "",
                chk.ssl_days_remaining if chk.ssl_days_remaining is not None else "",
                chk.error_message or "",
            ]
        )
    return output.getvalue()


async def generate_summary_sla_csv(
    session: AsyncSession, monitors: list[Monitor], period: str
) -> str:
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        [
            "monitor_id",
            "name",
            "type",
            "target",
            "current_status",
            "period",
            "total_checks",
            "uptime_checks_pct",
            "sla_time_pct",
            "downtime_seconds",
            "incidents_count",
            "avg_latency_ms",
            "p95_latency_ms",
            "ssl_days_remaining",
        ]
    )
    for mon in monitors:
        m = await compute_monitor_metrics(session, mon.id, period=period)
        writer.writerow(
            [
                mon.id,
                mon.name,
                mon.monitor_type,
                mon.target,
                mon.current_status,
                period,
                m["total_checks"],
                m["uptime_checks_pct"] if m["uptime_checks_pct"] is not None else "N/A",
                m["sla_time_pct"],
                m["downtime_seconds"],
                m["incidents_count"],
                m["latency"]["avg_ms"] if m["latency"]["avg_ms"] is not None else "N/A",
                m["latency"]["p95_ms"] if m["latency"]["p95_ms"] is not None else "N/A",
                mon.last_ssl_days_remaining if mon.last_ssl_days_remaining is not None else "",
            ]
        )
    return output.getvalue()
