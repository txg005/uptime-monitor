import asyncio
import logging
from datetime import datetime, timedelta
from weakref import WeakKeyDictionary

import httpx
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.models import CheckResult, Incident, Monitor, utc_now
from app.services.checker import ProbeOutcome, execute_check
from app.services.notifier import dispatch_alert

logger = logging.getLogger(__name__)

_WRITE_LOCKS: WeakKeyDictionary[async_sessionmaker[AsyncSession], asyncio.Lock] = (
    WeakKeyDictionary()
)


def _get_write_lock(session_factory: async_sessionmaker[AsyncSession]) -> asyncio.Lock:
    lock = _WRITE_LOCKS.get(session_factory)
    if lock is None:
        lock = asyncio.Lock()
        _WRITE_LOCKS[session_factory] = lock
    return lock


class EventBroadcaster:
    """In-memory pub/sub for pushing live check updates over SSE."""

    def __init__(self) -> None:
        self._subscribers: set[asyncio.Queue[dict]] = set()

    def subscribe(self) -> asyncio.Queue[dict]:
        queue: asyncio.Queue[dict] = asyncio.Queue(maxsize=100)
        self._subscribers.add(queue)
        return queue

    def unsubscribe(self, queue: asyncio.Queue[dict]) -> None:
        self._subscribers.discard(queue)

    def publish(self, event: dict) -> None:
        for queue in list(self._subscribers):
            if queue.full():
                try:
                    queue.get_nowait()
                except asyncio.QueueEmpty:
                    pass
            try:
                queue.put_nowait(event)
            except asyncio.QueueFull:
                pass


async def record_check_result(
    session: AsyncSession,
    monitor: Monitor,
    outcome: ProbeOutcome,
    broadcaster: EventBroadcaster | None = None,
    alert_client: httpx.AsyncClient | None = None,
) -> CheckResult:
    now = utc_now()
    check = CheckResult(
        monitor_id=monitor.id,
        checked_at=now,
        status=outcome.status,
        status_code=outcome.status_code,
        response_time_ms=outcome.response_time_ms,
        ssl_days_remaining=outcome.ssl_days_remaining,
        ssl_expires_at=outcome.ssl_expires_at,
        error_message=outcome.error_message,
    )
    session.add(check)

    monitor.last_checked_at = now
    monitor.last_response_time_ms = outcome.response_time_ms
    if outcome.ssl_days_remaining is not None:
        monitor.last_ssl_days_remaining = outcome.ssl_days_remaining
    monitor.last_error = outcome.error_message

    if monitor.maintenance_until is not None and monitor.maintenance_until <= now:
        monitor.maintenance_until = None
    in_maintenance = monitor.maintenance_until is not None and monitor.maintenance_until > now

    open_incident = await session.scalar(
        select(Incident)
        .where(Incident.monitor_id == monitor.id, Incident.status == "open")
        .order_by(Incident.started_at.desc())
    )

    if in_maintenance:
        monitor.consecutive_failures = 0
        monitor.current_status = "maintenance"
    elif outcome.status == "down":
        monitor.consecutive_failures += 1
        if monitor.consecutive_failures >= monitor.failure_threshold:
            monitor.current_status = "down"
            if open_incident is None:
                cause = outcome.error_message or "Service unreachable"
                incident = Incident(
                    monitor_id=monitor.id,
                    status="open",
                    started_at=now,
                    cause=cause[:500],
                )
                session.add(incident)
                await session.flush()
                await dispatch_alert(
                    session=session,
                    event_type="down",
                    monitor=monitor,
                    incident=incident,
                    message=f"[DOWN] {monitor.name} ({monitor.target}): {cause}",
                    client=alert_client,
                )
    else:
        monitor.consecutive_failures = 0
        monitor.current_status = outcome.status
        if open_incident is not None:
            open_incident.status = "resolved"
            open_incident.resolved_at = now
            open_incident.duration_seconds = max(
                0, int((now - open_incident.started_at).total_seconds())
            )
            await dispatch_alert(
                session=session,
                event_type="recovery",
                monitor=monitor,
                incident=open_incident,
                message=(
                    f"[RECOVERY] {monitor.name} ({monitor.target}) is {outcome.status.upper()} "
                    f"after {open_incident.duration_seconds}s"
                ),
                client=alert_client,
            )

    if (
        outcome.ssl_days_remaining is not None
        and outcome.ssl_days_remaining <= monitor.ssl_warn_days
    ):
        should_warn = (
            monitor.last_ssl_warn_at is None
            or (now - monitor.last_ssl_warn_at) >= timedelta(hours=24)
        )
        if should_warn:
            monitor.last_ssl_warn_at = now
            await dispatch_alert(
                session=session,
                event_type="ssl_warning",
                monitor=monitor,
                message=(
                    f"[SSL WARNING] {monitor.name} ({monitor.target}): "
                    f"certificate expires in {outcome.ssl_days_remaining} day(s)"
                ),
                client=alert_client,
            )

    await session.commit()
    await session.refresh(check)
    await session.refresh(monitor)

    if broadcaster is not None:
        broadcaster.publish(
            {
                "type": "monitor_updated",
                "monitor_id": monitor.id,
                "status": monitor.current_status,
                "response_time_ms": monitor.last_response_time_ms,
                "checked_at": now.isoformat(),
            }
        )

    return check


async def run_single_check(
    session_factory: async_sessionmaker[AsyncSession],
    monitor_id: int,
    broadcaster: EventBroadcaster | None = None,
    http_client: httpx.AsyncClient | None = None,
) -> tuple[Monitor, CheckResult] | None:
    async with session_factory() as session:
        monitor = await session.get(Monitor, monitor_id)
        if monitor is None:
            return None
        probe_snapshot = Monitor(
            id=monitor.id,
            name=monitor.name,
            monitor_type=monitor.monitor_type,
            target=monitor.target,
            http_method=monitor.http_method,
            expected_status_min=monitor.expected_status_min,
            expected_status_max=monitor.expected_status_max,
            keyword=monitor.keyword,
            custom_headers_json=monitor.custom_headers_json,
            interval_seconds=monitor.interval_seconds,
            timeout_seconds=monitor.timeout_seconds,
            latency_threshold_ms=monitor.latency_threshold_ms,
            failure_threshold=monitor.failure_threshold,
            check_ssl=monitor.check_ssl,
            ssl_warn_days=monitor.ssl_warn_days,
        )

    # Probe outside the DB transaction so slow network I/O never locks SQLite.
    outcome = await execute_check(probe_snapshot, client=http_client)

    # Serialize short SQLite write commits per session factory to avoid WAL snapshot conflicts.
    async with _get_write_lock(session_factory):
        async with session_factory() as session:
            monitor = await session.get(Monitor, monitor_id)
            if monitor is None:
                return None
            check = await record_check_result(
                session=session,
                monitor=monitor,
                outcome=outcome,
                broadcaster=broadcaster,
                alert_client=http_client,
            )
            return monitor, check


async def record_push_heartbeat(
    session_factory: async_sessionmaker[AsyncSession],
    push_token: str,
    broadcaster: EventBroadcaster | None = None,
) -> tuple[Monitor, CheckResult] | None:
    async with _get_write_lock(session_factory):
        async with session_factory() as session:
            monitor = await session.scalar(
                select(Monitor).where(Monitor.push_token == push_token)
            )
            if monitor is None or not monitor.is_active:
                return None
            check = await record_check_result(
                session=session,
                monitor=monitor,
                outcome=ProbeOutcome(status="up", response_time_ms=0.0),
                broadcaster=broadcaster,
            )
            return monitor, check


async def prune_old_checks(
    session_factory: async_sessionmaker[AsyncSession],
    retention_days: int,
) -> int:
    if retention_days <= 0:
        return 0
    cutoff = utc_now() - timedelta(days=retention_days)
    async with _get_write_lock(session_factory):
        async with session_factory() as session:
            result = await session.execute(
                delete(CheckResult).where(CheckResult.checked_at < cutoff)
            )
            await session.commit()
            return result.rowcount or 0


class MonitorScheduler:
    """Periodic background scheduler running due checks concurrently."""

    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        broadcaster: EventBroadcaster,
        tick_seconds: float = 2.0,
        max_concurrent: int = 20,
        retention_days: int = 30,
    ) -> None:
        self.session_factory = session_factory
        self.broadcaster = broadcaster
        self.tick_seconds = tick_seconds
        self.retention_days = retention_days
        self._semaphore = asyncio.Semaphore(max_concurrent)
        self._in_flight: set[int] = set()
        self._tasks: set[asyncio.Task] = set()
        self._stop_event = asyncio.Event()
        self._loop_task: asyncio.Task | None = None
        self._http_client: httpx.AsyncClient | None = None
        self._last_prune_at: datetime | None = None

    def start(self) -> None:
        if self._loop_task is not None:
            return
        self._http_client = httpx.AsyncClient(follow_redirects=True)
        self._stop_event.clear()
        self._loop_task = asyncio.create_task(self._run_loop(), name="monitor-scheduler")

    async def stop(self) -> None:
        self._stop_event.set()
        if self._loop_task is not None:
            self._loop_task.cancel()
            try:
                await self._loop_task
            except asyncio.CancelledError:
                pass
            self._loop_task = None

        if self._tasks:
            for task in list(self._tasks):
                task.cancel()
            await asyncio.gather(*self._tasks, return_exceptions=True)
            self._tasks.clear()

        if self._http_client is not None:
            await self._http_client.aclose()
            self._http_client = None

    async def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                await self._dispatch_due_monitors()
                now = utc_now()
                if self.retention_days > 0 and (
                    self._last_prune_at is None
                    or (now - self._last_prune_at) >= timedelta(hours=1)
                ):
                    await prune_old_checks(self.session_factory, self.retention_days)
                    self._last_prune_at = now
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("MonitorScheduler tick failed")

            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=self.tick_seconds)
            except TimeoutError:
                pass

    async def _dispatch_due_monitors(self) -> None:
        now = utc_now()
        async with self.session_factory() as session:
            monitors = (
                await session.scalars(select(Monitor).where(Monitor.is_active.is_(True)))
            ).all()

        for monitor in monitors:
            if monitor.id in self._in_flight:
                continue

            if monitor.monitor_type == "push":
                ref_time = monitor.last_checked_at or monitor.created_at
                if (now - ref_time).total_seconds() >= monitor.interval_seconds:
                    self._in_flight.add(monitor.id)
                    task = asyncio.create_task(
                        self._mark_push_missed(monitor.id, monitor.interval_seconds)
                    )
                    self._tasks.add(task)
                    task.add_done_callback(self._tasks.discard)
                continue

            is_due = (
                monitor.last_checked_at is None
                or (now - monitor.last_checked_at).total_seconds() >= monitor.interval_seconds
            )
            if not is_due:
                continue

            self._in_flight.add(monitor.id)
            task = asyncio.create_task(self._run_guarded(monitor.id))
            self._tasks.add(task)
            task.add_done_callback(self._tasks.discard)

    async def _mark_push_missed(self, monitor_id: int, interval_seconds: int) -> None:
        try:
            async with _get_write_lock(self.session_factory):
                async with self.session_factory() as session:
                    monitor = await session.get(Monitor, monitor_id)
                    if monitor is None or not monitor.is_active:
                        return
                    outcome = ProbeOutcome(
                        status="down",
                        error_message=f"Heartbeat missed (expected every {interval_seconds}s)",
                    )
                    await record_check_result(
                        session=session,
                        monitor=monitor,
                        outcome=outcome,
                        broadcaster=self.broadcaster,
                        alert_client=self._http_client,
                    )
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("Push timeout evaluation failed for monitor_id=%s", monitor_id)
        finally:
            self._in_flight.discard(monitor_id)

    async def _run_guarded(self, monitor_id: int) -> None:
        try:
            async with self._semaphore:
                await run_single_check(
                    session_factory=self.session_factory,
                    monitor_id=monitor_id,
                    broadcaster=self.broadcaster,
                    http_client=self._http_client,
                )
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("Scheduled check failed for monitor_id=%s", monitor_id)
        finally:
            self._in_flight.discard(monitor_id)
