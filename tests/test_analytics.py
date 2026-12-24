from datetime import UTC, datetime, timedelta

import pytest

from app.models import CheckResult, Incident, Monitor
from app.services.analytics import compute_monitor_metrics, compute_p95, generate_sla_csv


def test_compute_p95():
    assert compute_p95([]) is None
    vals = [float(i) for i in range(1, 101)]  # 1..100
    assert compute_p95(vals) == 95.0


@pytest.mark.asyncio
async def test_metrics_sla_and_csv(test_app):
    session_factory = test_app.state.session_factory
    now = datetime(2026, 12, 24, 12, 0, 0, tzinfo=UTC)

    async with session_factory() as session:
        monitor = Monitor(name="SLA Target", monitor_type="http", target="https://api.example.com")
        session.add(monitor)
        await session.flush()

        # 4 checks in 24h: 2 up, 1 degraded, 1 down => 75% check uptime
        checks = [
            CheckResult(
                monitor_id=monitor.id,
                checked_at=now - timedelta(hours=10),
                status="up",
                status_code=200,
                response_time_ms=100.0,
            ),
            CheckResult(
                monitor_id=monitor.id,
                checked_at=now - timedelta(hours=6),
                status="degraded",
                status_code=200,
                response_time_ms=900.0,
            ),
            CheckResult(
                monitor_id=monitor.id,
                checked_at=now - timedelta(hours=4),
                status="down",
                status_code=502,
                response_time_ms=50.0,
                error_message="Bad Gateway",
            ),
            CheckResult(
                monitor_id=monitor.id,
                checked_at=now - timedelta(hours=1),
                status="up",
                status_code=200,
                response_time_ms=200.0,
            ),
        ]
        # 1 resolved incident lasting 1 hour out of 24h => 23/24 = 95.833%
        incident = Incident(
            monitor_id=monitor.id,
            status="resolved",
            started_at=now - timedelta(hours=4),
            resolved_at=now - timedelta(hours=3),
            duration_seconds=3600,
            cause="Bad Gateway",
        )
        session.add_all(checks + [incident])
        await session.commit()

        metrics = await compute_monitor_metrics(
            session, monitor.id, period="24h", bucket_count=24, now=now
        )

        assert metrics["total_checks"] == 4
        assert metrics["up_checks"] == 2
        assert metrics["degraded_checks"] == 1
        assert metrics["down_checks"] == 1
        assert metrics["uptime_checks_pct"] == 75.0
        assert metrics["downtime_seconds"] == 3600.0
        assert metrics["sla_time_pct"] == 95.833
        assert metrics["latency"]["min_ms"] == 100.0
        assert metrics["latency"]["max_ms"] == 900.0
        assert metrics["latency"]["avg_ms"] == 400.0
        assert metrics["latency"]["p95_ms"] == 900.0
        assert len(metrics["buckets"]) == 24

        csv_text = generate_sla_csv(monitor, checks, metrics, "24h")
        assert "SLA Target" in csv_text
        assert "95.833" in csv_text
        assert "Bad Gateway" in csv_text
