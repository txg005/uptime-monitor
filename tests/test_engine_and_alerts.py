import json
from datetime import timedelta

import pytest
from sqlalchemy import select

from app.models import AlertChannel, AlertLog, CheckResult, Incident, Monitor, utc_now
from app.services.checker import ProbeOutcome
from app.services.monitor_engine import (
    EventBroadcaster,
    prune_old_checks,
    record_check_result,
)


@pytest.mark.asyncio
async def test_failure_threshold_incident_lifecycle_and_webhook(test_app, local_http_server):
    session_factory = test_app.state.session_factory
    broadcaster = EventBroadcaster()
    queue = broadcaster.subscribe()

    async with session_factory() as session:
        monitor = Monitor(
            name="Checkout API",
            monitor_type="http",
            target=f"{local_http_server['base_url']}/ok",
            failure_threshold=2,
            ssl_warn_days=14,
            current_status="up",
        )
        channel = AlertChannel(
            name="Test Webhook",
            channel_type="webhook",
            config_json=json.dumps({"url": f"{local_http_server['base_url']}/webhook"}),
            is_enabled=True,
            notify_on_down=True,
            notify_on_recovery=True,
            notify_on_ssl_warn=True,
        )
        session.add_all([monitor, channel])
        await session.commit()
        await session.refresh(monitor)

        # 1st failure: below threshold -> stays 'up', no incident opened
        await record_check_result(
            session,
            monitor,
            ProbeOutcome(status="down", status_code=503, error_message="HTTP 503"),
            broadcaster=broadcaster,
        )
        assert monitor.consecutive_failures == 1
        assert monitor.current_status == "up"
        assert (await session.scalars(select(Incident))).all() == []
        assert len(local_http_server["webhooks"]) == 0

        # 2nd failure: hits threshold -> transitions to 'down', opens incident, fires webhook
        await record_check_result(
            session,
            monitor,
            ProbeOutcome(status="down", status_code=503, error_message="HTTP 503"),
            broadcaster=broadcaster,
        )
        assert monitor.consecutive_failures == 2
        assert monitor.current_status == "down"
        incidents = (await session.scalars(select(Incident))).all()
        assert len(incidents) == 1
        assert incidents[0].status == "open"
        assert len(local_http_server["webhooks"]) == 1
        assert local_http_server["webhooks"][0]["event"] == "down"

        # Recovery check: transitions to 'up', resolves incident, fires recovery webhook
        await record_check_result(
            session,
            monitor,
            ProbeOutcome(status="up", status_code=200, response_time_ms=42.0),
            broadcaster=broadcaster,
        )
        assert monitor.consecutive_failures == 0
        assert monitor.current_status == "up"
        await session.refresh(incidents[0])
        assert incidents[0].status == "resolved"
        assert incidents[0].resolved_at is not None
        assert len(local_http_server["webhooks"]) == 2
        assert local_http_server["webhooks"][1]["event"] == "recovery"

        logs = (await session.scalars(select(AlertLog))).all()
        assert len(logs) == 2
        assert all(log.delivery_status == "sent" for log in logs)

    # Broadcaster pushed 3 SSE updates
    assert queue.qsize() == 3


@pytest.mark.asyncio
async def test_ssl_warning_deduplicated_within_24h(test_app):
    session_factory = test_app.state.session_factory
    async with session_factory() as session:
        monitor = Monitor(
            name="TLS Service",
            monitor_type="http",
            target="https://example.com",
            ssl_warn_days=14,
        )
        session.add(monitor)
        await session.commit()
        await session.refresh(monitor)

        await record_check_result(
            session,
            monitor,
            ProbeOutcome(status="up", status_code=200, response_time_ms=30.0, ssl_days_remaining=5),
        )
        await record_check_result(
            session,
            monitor,
            ProbeOutcome(status="up", status_code=200, response_time_ms=28.0, ssl_days_remaining=5),
        )

        ssl_logs = (
            await session.scalars(
                select(AlertLog).where(AlertLog.event_type == "ssl_warning")
            )
        ).all()
        assert len(ssl_logs) == 1
        assert monitor.last_ssl_days_remaining == 5


@pytest.mark.asyncio
async def test_maintenance_window_suppresses_incidents_and_alerts(test_app):
    session_factory = test_app.state.session_factory
    async with session_factory() as session:
        monitor = Monitor(
            name="Planned Upgrade API",
            monitor_type="http",
            target="https://upgrade.example.com",
            failure_threshold=1,
            maintenance_until=utc_now() + timedelta(minutes=30),
        )
        session.add(monitor)
        await session.commit()
        await session.refresh(monitor)

        await record_check_result(
            session,
            monitor,
            ProbeOutcome(status="down", status_code=503, error_message="Deploy restart"),
        )
        assert monitor.current_status == "maintenance"
        assert monitor.consecutive_failures == 0
        assert (await session.scalars(select(Incident))).all() == []

        # Once maintenance window expires, failure opens an incident normally
        monitor.maintenance_until = utc_now() - timedelta(seconds=1)
        await record_check_result(
            session,
            monitor,
            ProbeOutcome(status="down", status_code=503, error_message="Real outage"),
        )
        assert monitor.current_status == "down"
        assert monitor.maintenance_until is None
        incidents = (await session.scalars(select(Incident))).all()
        assert len(incidents) == 1


@pytest.mark.asyncio
async def test_prune_old_checks_retention(test_app):
    session_factory = test_app.state.session_factory
    now = utc_now()
    async with session_factory() as session:
        mon = Monitor(name="Retention Mon", monitor_type="http", target="https://example.com")
        session.add(mon)
        await session.flush()
        session.add_all(
            [
                CheckResult(
                    monitor_id=mon.id,
                    checked_at=now - timedelta(days=45),
                    status="up",
                    response_time_ms=10.0,
                ),
                CheckResult(
                    monitor_id=mon.id,
                    checked_at=now - timedelta(days=1),
                    status="up",
                    response_time_ms=12.0,
                ),
            ]
        )
        await session.commit()

    deleted = await prune_old_checks(session_factory, retention_days=30)
    assert deleted == 1
    async with session_factory() as session:
        remaining = (await session.scalars(select(CheckResult))).all()
        assert len(remaining) == 1
