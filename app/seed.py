import asyncio
import random
from datetime import timedelta

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import Settings, get_settings
from app.database import create_engine_and_sessionmaker, init_db
from app.models import AlertLog, CheckResult, Incident, Monitor, User, utc_now
from app.security import hash_password


async def ensure_default_admin(session: AsyncSession, settings: Settings) -> User:
    existing = await session.scalar(
        select(User).where(User.username == settings.admin_username)
    )
    if existing is not None:
        return existing

    admin = User(
        username=settings.admin_username,
        password_hash=hash_password(settings.admin_password),
        role="admin",
    )
    session.add(admin)
    await session.commit()
    await session.refresh(admin)
    return admin


async def seed_demo_data(session: AsyncSession) -> bool:
    """Populate realistic sample monitors and 24h history if database has no monitors."""
    count = await session.scalar(select(func.count(Monitor.id)))
    if count and count > 0:
        return False

    now = utc_now()
    rng = random.Random(42)

    monitors = [
        Monitor(
            name="Primary API Gateway",
            monitor_type="http",
            target="https://httpbin.org/status/200",
            http_method="GET",
            expected_status_min=200,
            expected_status_max=299,
            interval_seconds=60,
            timeout_seconds=10.0,
            latency_threshold_ms=800,
            failure_threshold=2,
            check_ssl=True,
            ssl_warn_days=14,
            is_active=True,
            current_status="up",
            last_checked_at=now - timedelta(seconds=20),
            last_ssl_days_remaining=64,
            last_response_time_ms=142.5,
        ),
        Monitor(
            name="Corporate Portal",
            monitor_type="http",
            target="https://example.com",
            http_method="GET",
            expected_status_min=200,
            expected_status_max=299,
            keyword="Example Domain",
            interval_seconds=60,
            timeout_seconds=10.0,
            latency_threshold_ms=1000,
            failure_threshold=2,
            check_ssl=True,
            ssl_warn_days=14,
            is_active=True,
            current_status="up",
            last_checked_at=now - timedelta(seconds=35),
            last_ssl_days_remaining=88,
            last_response_time_ms=98.3,
        ),
        Monitor(
            name="Public DNS (TCP 443)",
            monitor_type="tcp",
            target="1.1.1.1:443",
            interval_seconds=30,
            timeout_seconds=5.0,
            latency_threshold_ms=250,
            failure_threshold=2,
            check_ssl=False,
            is_active=True,
            current_status="up",
            last_checked_at=now - timedelta(seconds=10),
            last_response_time_ms=21.4,
        ),
        Monitor(
            name="Staging Payment Webhook",
            monitor_type="http",
            target="https://httpbin.org/delay/1",
            http_method="GET",
            expected_status_min=200,
            expected_status_max=299,
            interval_seconds=120,
            timeout_seconds=5.0,
            latency_threshold_ms=500,
            failure_threshold=2,
            check_ssl=True,
            is_active=True,
            current_status="degraded",
            last_checked_at=now - timedelta(seconds=45),
            last_ssl_days_remaining=11,
            last_response_time_ms=1050.8,
            last_error="High latency: 1051 ms > 500 ms",
        ),
    ]
    session.add_all(monitors)
    await session.flush()

    # Generate 24h sample check history (every 30 minutes = 48 points per monitor).
    for mon in monitors:
        base_lat = mon.last_response_time_ms or 120.0
        for step in range(48, 0, -1):
            ts = now - timedelta(minutes=step * 30)
            is_incident_window = mon.name == "Primary API Gateway" and step in (20, 19)
            if is_incident_window:
                status = "down"
                code = 503
                lat = 410.0
                err = "Unexpected HTTP 503 (expected 200-299)"
            elif mon.name == "Staging Payment Webhook" and step <= 6:
                status = "degraded"
                code = 200
                lat = round(base_lat + rng.uniform(-80, 180), 2)
                err = f"High latency: {lat:.0f} ms > 500 ms"
            else:
                status = "up"
                code = 200 if mon.monitor_type == "http" else None
                lat = round(max(12.0, base_lat + rng.uniform(-35, 45)), 2)
                err = None

            session.add(
                CheckResult(
                    monitor_id=mon.id,
                    checked_at=ts,
                    status=status,
                    status_code=code,
                    response_time_ms=lat,
                    ssl_days_remaining=mon.last_ssl_days_remaining,
                    error_message=err,
                )
            )

    inc = Incident(
        monitor_id=monitors[0].id,
        status="resolved",
        started_at=now - timedelta(hours=10),
        resolved_at=now - timedelta(hours=9, minutes=30),
        duration_seconds=1800,
        cause="Unexpected HTTP 503 (expected 200-299)",
    )
    session.add(inc)
    await session.flush()

    session.add_all(
        [
            AlertLog(
                monitor_id=monitors[0].id,
                incident_id=inc.id,
                event_type="down",
                delivery_status="recorded",
                message="[DOWN] Primary API Gateway: Unexpected HTTP 503 (expected 200-299)",
                created_at=now - timedelta(hours=10),
            ),
            AlertLog(
                monitor_id=monitors[0].id,
                incident_id=inc.id,
                event_type="recovery",
                delivery_status="recorded",
                message="[RECOVERY] Primary API Gateway is UP after 1800s",
                created_at=now - timedelta(hours=9, minutes=30),
            ),
            AlertLog(
                monitor_id=monitors[3].id,
                event_type="ssl_warning",
                delivery_status="recorded",
                message="[SSL WARNING] Staging Payment Webhook: certificate expires in 11 day(s)",
                created_at=now - timedelta(hours=2),
            ),
        ]
    )
    await session.commit()
    return True


async def _run_cli_seed() -> None:
    settings = get_settings()
    engine, session_factory = create_engine_and_sessionmaker(settings.database_url)
    await init_db(engine)
    async with session_factory() as session:
        await ensure_default_admin(session, settings)
        created = await seed_demo_data(session)
    await engine.dispose()
    print("Demo seed completed." if created else "Monitors already exist; skipped demo seed.")


if __name__ == "__main__":
    asyncio.run(_run_cli_seed())
