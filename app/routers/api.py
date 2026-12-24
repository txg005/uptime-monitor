import asyncio
import html
import json
import secrets
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from fastapi.responses import JSONResponse, PlainTextResponse, StreamingResponse
from pydantic import ValidationError
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import Settings
from app.deps import (
    get_app_settings,
    get_broadcaster,
    get_db,
    require_admin,
)
from app.models import AlertChannel, AlertLog, CheckResult, Incident, Monitor, User, utc_now
from app.schemas import (
    AlertChannelCreate,
    AlertChannelRead,
    AlertChannelUpdate,
    AlertLogRead,
    ChangePasswordRequest,
    CheckResultRead,
    DiagnoseRequest,
    IncidentRead,
    LoginRequest,
    MaintenanceRequest,
    MonitorBase,
    MonitorCreate,
    MonitorImportRequest,
    MonitorRead,
    MonitorUpdate,
    PeriodType,
    UserRead,
)
from app.security import (
    SESSION_COOKIE_NAME,
    SESSION_TTL_SECONDS,
    create_session_token,
    hash_password,
    verify_password,
)
from app.services.analytics import (
    compute_bulk_uptime_24h,
    compute_monitor_metrics,
    generate_sla_csv,
    generate_summary_sla_csv,
    parse_period,
)
from app.services.checker import run_full_diagnostics
from app.services.monitor_engine import (
    EventBroadcaster,
    prune_old_checks,
    record_push_heartbeat,
    run_single_check,
)
from app.services.notifier import mask_channel_config, send_test_alert

router = APIRouter(prefix="/api", tags=["api"])


def _mask_headers(headers: dict[str, str] | None) -> dict[str, str] | None:
    if not headers:
        return None
    sensitive_tokens = ("auth", "token", "key", "secret", "cookie", "pass")
    return {
        k: ("***" if any(s in k.lower() for s in sensitive_tokens) else v)
        for k, v in headers.items()
    }


def _to_monitor_read(monitor: Monitor, uptime_24h: float | None = None) -> MonitorRead:
    headers = json.loads(monitor.custom_headers_json) if monitor.custom_headers_json else None
    return MonitorRead(
        id=monitor.id,
        name=monitor.name,
        monitor_type=monitor.monitor_type,  # type: ignore[arg-type]
        target=monitor.target,
        http_method=monitor.http_method,  # type: ignore[arg-type]
        expected_status_min=monitor.expected_status_min,
        expected_status_max=monitor.expected_status_max,
        keyword=monitor.keyword,
        custom_headers=_mask_headers(headers),
        interval_seconds=monitor.interval_seconds,
        timeout_seconds=monitor.timeout_seconds,
        latency_threshold_ms=monitor.latency_threshold_ms,
        failure_threshold=monitor.failure_threshold,
        check_ssl=monitor.check_ssl,
        ssl_warn_days=monitor.ssl_warn_days,
        is_active=monitor.is_active,
        current_status=monitor.current_status,
        consecutive_failures=monitor.consecutive_failures,
        push_token=monitor.push_token,
        maintenance_until=monitor.maintenance_until,
        last_checked_at=monitor.last_checked_at,
        last_ssl_days_remaining=monitor.last_ssl_days_remaining,
        last_response_time_ms=monitor.last_response_time_ms,
        last_error=monitor.last_error,
        created_at=monitor.created_at,
        updated_at=monitor.updated_at,
        uptime_24h=uptime_24h,
    )


def _to_channel_read(channel: AlertChannel) -> AlertChannelRead:
    config = json.loads(channel.config_json)
    return AlertChannelRead(
        id=channel.id,
        name=channel.name,
        channel_type=channel.channel_type,
        config_masked=mask_channel_config(channel.channel_type, config),
        is_enabled=channel.is_enabled,
        notify_on_down=channel.notify_on_down,
        notify_on_recovery=channel.notify_on_recovery,
        notify_on_ssl_warn=channel.notify_on_ssl_warn,
        created_at=channel.created_at,
    )


async def _get_monitor_or_404(db: AsyncSession, monitor_id: int) -> Monitor:
    monitor = await db.get(Monitor, monitor_id)
    if monitor is None:
        raise HTTPException(status_code=404, detail="Monitor not found")
    return monitor


# --- Public endpoints ---


@router.get("/health")
async def health_check(
    request: Request,
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> dict:
    total = await db.scalar(select(func.count(Monitor.id))) or 0
    checks_count = await db.scalar(select(func.count(CheckResult.id))) or 0
    scheduler = getattr(request.app.state, "scheduler", None)
    scheduler_running = bool(
        scheduler is not None
        and scheduler._loop_task is not None
        and not scheduler._loop_task.done()
    )
    return {
        "status": "ok",
        "scheduler_running": scheduler_running,
        "monitors_count": total,
        "checks_count": checks_count,
        "retention_days": settings.history_retention_days,
        "timestamp": utc_now().isoformat(),
    }


@router.get("/status")
async def public_status(db: AsyncSession = Depends(get_db)) -> dict:
    monitors = (
        await db.scalars(
            select(Monitor).where(Monitor.is_active.is_(True)).order_by(Monitor.name.asc())
        )
    ).all()
    uptimes = await compute_bulk_uptime_24h(db, [m.id for m in monitors])

    down_count = sum(1 for m in monitors if m.current_status == "down")
    degraded_count = sum(1 for m in monitors if m.current_status == "degraded")

    if not monitors:
        overall = "operational"
    elif down_count == len(monitors):
        overall = "major_outage"
    elif down_count > 0:
        overall = "partial_outage"
    elif degraded_count > 0:
        overall = "degraded"
    else:
        overall = "operational"

    open_incidents_rows = (
        await db.execute(
            select(Incident, Monitor.name)
            .join(Monitor, Incident.monitor_id == Monitor.id)
            .where(Incident.status == "open")
            .order_by(Incident.started_at.desc())
        )
    ).all()

    recent_cutoff = utc_now() - timedelta(days=7)
    recent_incidents_rows = (
        await db.execute(
            select(Incident, Monitor.name)
            .join(Monitor, Incident.monitor_id == Monitor.id)
            .where(Incident.status == "resolved", Incident.started_at >= recent_cutoff)
            .order_by(Incident.started_at.desc())
            .limit(10)
        )
    ).all()

    return {
        "overall_status": overall,
        "generated_at": utc_now().isoformat(),
        "monitors": [
            {
                "id": m.id,
                "name": m.name,
                "monitor_type": m.monitor_type,
                "current_status": m.current_status,
                "uptime_24h": uptimes.get(m.id),
                "last_response_time_ms": m.last_response_time_ms,
                "last_checked_at": m.last_checked_at.isoformat() if m.last_checked_at else None,
            }
            for m in monitors
        ],
        "active_incidents": [
            {
                "id": inc.id,
                "monitor_id": inc.monitor_id,
                "monitor_name": mon_name,
                "started_at": inc.started_at.isoformat(),
                "cause": inc.cause,
            }
            for inc, mon_name in open_incidents_rows
        ],
        "recent_incidents": [
            {
                "id": inc.id,
                "monitor_id": inc.monitor_id,
                "monitor_name": mon_name,
                "started_at": inc.started_at.isoformat(),
                "resolved_at": inc.resolved_at.isoformat() if inc.resolved_at else None,
                "duration_seconds": inc.duration_seconds,
                "cause": inc.cause,
            }
            for inc, mon_name in recent_incidents_rows
        ],
    }


@router.api_route("/push/{push_token}", methods=["GET", "POST"])
async def receive_push_heartbeat(
    push_token: str,
    request: Request,
    broadcaster: EventBroadcaster = Depends(get_broadcaster),
) -> dict:
    result = await record_push_heartbeat(
        session_factory=request.app.state.session_factory,
        push_token=push_token,
        broadcaster=broadcaster,
    )
    if result is None:
        raise HTTPException(status_code=404, detail="Active push monitor not found")
    monitor, check = result
    return {
        "ok": True,
        "monitor_id": monitor.id,
        "status": monitor.current_status,
        "checked_at": check.checked_at.isoformat(),
    }


# --- Authentication ---


@router.post("/auth/login", response_model=UserRead)
async def login(
    payload: LoginRequest,
    response: Response,
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> UserRead:
    user = await db.scalar(select(User).where(User.username == payload.username.strip()))
    if user is None or not verify_password(payload.password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
        )

    token = create_session_token(
        user_id=user.id,
        username=user.username,
        role=user.role,
        secret_key=settings.secret_key,
    )
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        max_age=SESSION_TTL_SECONDS,
        httponly=True,
        samesite="lax",
    )
    return UserRead(id=user.id, username=user.username, role=user.role)


@router.post("/auth/logout")
async def logout(response: Response) -> dict:
    response.delete_cookie(SESSION_COOKIE_NAME)
    return {"ok": True}


@router.get("/auth/me", response_model=UserRead)
async def me(user: User = Depends(require_admin)) -> UserRead:
    return UserRead(id=user.id, username=user.username, role=user.role)


@router.post("/auth/change-password")
async def change_password(
    payload: ChangePasswordRequest,
    user: User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> dict:
    if not verify_password(payload.current_password, user.password_hash):
        raise HTTPException(status_code=400, detail="Current password is incorrect")
    user.password_hash = hash_password(payload.new_password)
    await db.commit()
    return {"ok": True}


# --- Dashboard summary & SSE ---


@router.get("/summary")
async def dashboard_summary(
    _admin: User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> dict:
    monitors = (await db.scalars(select(Monitor))).all()
    open_incidents = (
        await db.scalar(select(func.count(Incident.id)).where(Incident.status == "open")) or 0
    )
    uptimes = await compute_bulk_uptime_24h(db, [m.id for m in monitors])
    valid_uptimes = [v for v in uptimes.values() if v is not None]
    latencies = [
        m.last_response_time_ms
        for m in monitors
        if m.last_response_time_ms is not None and m.is_active and m.current_status != "down"
    ]

    return {
        "total": len(monitors),
        "up": sum(1 for m in monitors if m.is_active and m.current_status == "up"),
        "degraded": sum(1 for m in monitors if m.is_active and m.current_status == "degraded"),
        "down": sum(1 for m in monitors if m.is_active and m.current_status == "down"),
        "paused": sum(1 for m in monitors if not m.is_active or m.current_status == "paused"),
        "open_incidents": open_incidents,
        "avg_uptime_24h": round(sum(valid_uptimes) / len(valid_uptimes), 2)
        if valid_uptimes
        else None,
        "avg_latency_ms": round(sum(latencies) / len(latencies), 1) if latencies else None,
    }


@router.get("/events")
async def sse_events(
    request: Request,
    _admin: User = Depends(require_admin),
    broadcaster: EventBroadcaster = Depends(get_broadcaster),
) -> StreamingResponse:
    queue = broadcaster.subscribe()

    async def event_stream():
        try:
            yield f"data: {json.dumps({'type': 'connected'})}\n\n"
            while True:
                if await request.is_disconnected():
                    break
                try:
                    event = await asyncio.wait_for(queue.get(), timeout=15.0)
                    yield f"data: {json.dumps(event)}\n\n"
                except TimeoutError:
                    yield ": keepalive\n\n"
        finally:
            broadcaster.unsubscribe(queue)

    return StreamingResponse(
        event_stream(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


# --- Monitors CRUD & Checks ---


@router.get("/monitors", response_model=list[MonitorRead])
async def list_monitors(
    _admin: User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> list[MonitorRead]:
    monitors = (await db.scalars(select(Monitor).order_by(Monitor.id.asc()))).all()
    uptimes = await compute_bulk_uptime_24h(db, [m.id for m in monitors])
    return [_to_monitor_read(mon, uptimes.get(mon.id)) for mon in monitors]


@router.post("/monitors", response_model=MonitorRead, status_code=status.HTTP_201_CREATED)
async def create_monitor(
    payload: MonitorCreate,
    _admin: User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> MonitorRead:
    data = payload.model_dump()
    custom_headers = data.pop("custom_headers", None)
    data["custom_headers_json"] = json.dumps(custom_headers) if custom_headers else None

    if data["monitor_type"] == "push":
        token = secrets.token_urlsafe(16)
        data["push_token"] = token
        if data["target"] == "heartbeat":
            data["target"] = f"/api/push/{token}"

    initial_status = "paused" if not data["is_active"] else "unknown"
    monitor = Monitor(**data, current_status=initial_status)
    db.add(monitor)
    await db.commit()
    await db.refresh(monitor)
    return _to_monitor_read(monitor)


@router.get("/monitors/export.json")
async def export_monitors_json(
    _admin: User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> JSONResponse:
    monitors = (await db.scalars(select(Monitor).order_by(Monitor.id.asc()))).all()
    exported = [
        {
            "name": m.name,
            "monitor_type": m.monitor_type,
            "target": "heartbeat" if m.monitor_type == "push" else m.target,
            "http_method": m.http_method,
            "expected_status_min": m.expected_status_min,
            "expected_status_max": m.expected_status_max,
            "keyword": m.keyword,
            "interval_seconds": m.interval_seconds,
            "timeout_seconds": m.timeout_seconds,
            "latency_threshold_ms": m.latency_threshold_ms,
            "failure_threshold": m.failure_threshold,
            "check_ssl": m.check_ssl,
            "ssl_warn_days": m.ssl_warn_days,
            "is_active": m.is_active,
        }
        for m in monitors
    ]
    return JSONResponse(
        content={"version": 1, "exported_at": utc_now().isoformat(), "monitors": exported},
        headers={"Content-Disposition": 'attachment; filename="pulsewatch-monitors.json"'},
    )


@router.post("/monitors/import", status_code=status.HTTP_201_CREATED)
async def import_monitors_json(
    payload: MonitorImportRequest,
    _admin: User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> dict:
    existing_pairs = set(
        (await db.execute(select(Monitor.name, Monitor.target))).all()
    )
    created_count = 0
    skipped_count = 0

    for item in payload.monitors:
        data = item.model_dump()
        custom_headers = data.pop("custom_headers", None)
        data["custom_headers_json"] = json.dumps(custom_headers) if custom_headers else None

        if data["monitor_type"] == "push":
            token = secrets.token_urlsafe(16)
            data["push_token"] = token
            if data["target"] == "heartbeat":
                data["target"] = f"/api/push/{token}"

        pair = (data["name"], data["target"])
        if pair in existing_pairs:
            skipped_count += 1
            continue

        initial_status = "paused" if not data["is_active"] else "unknown"
        db.add(Monitor(**data, current_status=initial_status))
        existing_pairs.add(pair)
        created_count += 1

    await db.commit()
    return {
        "created": created_count,
        "skipped": skipped_count,
        "total": len(payload.monitors),
    }


@router.get("/monitors/{monitor_id}", response_model=MonitorRead)
async def get_monitor(
    monitor_id: int,
    _admin: User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> MonitorRead:
    monitor = await _get_monitor_or_404(db, monitor_id)
    uptimes = await compute_bulk_uptime_24h(db, [monitor.id])
    return _to_monitor_read(monitor, uptimes.get(monitor.id))


@router.patch("/monitors/{monitor_id}", response_model=MonitorRead)
async def update_monitor(
    monitor_id: int,
    payload: MonitorUpdate,
    _admin: User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> MonitorRead:
    monitor = await _get_monitor_or_404(db, monitor_id)
    updates = payload.model_dump(exclude_unset=True)
    existing_headers = (
        json.loads(monitor.custom_headers_json) if monitor.custom_headers_json else None
    )

    merged = {
        "name": monitor.name,
        "monitor_type": monitor.monitor_type,
        "target": monitor.target,
        "http_method": monitor.http_method,
        "expected_status_min": monitor.expected_status_min,
        "expected_status_max": monitor.expected_status_max,
        "keyword": monitor.keyword,
        "custom_headers": existing_headers,
        "interval_seconds": monitor.interval_seconds,
        "timeout_seconds": monitor.timeout_seconds,
        "latency_threshold_ms": monitor.latency_threshold_ms,
        "failure_threshold": monitor.failure_threshold,
        "check_ssl": monitor.check_ssl,
        "ssl_warn_days": monitor.ssl_warn_days,
        "is_active": monitor.is_active,
        **updates,
    }
    try:
        validated = MonitorBase.model_validate(merged)
    except ValidationError as exc:
        raise HTTPException(status_code=422, detail=exc.errors()) from exc

    was_active = monitor.is_active
    validated_data = validated.model_dump()
    custom_headers = validated_data.pop("custom_headers", None)
    for key, val in validated_data.items():
        setattr(monitor, key, val)
    if "custom_headers" in updates:
        monitor.custom_headers_json = json.dumps(custom_headers) if custom_headers else None

    if monitor.monitor_type == "push" and not monitor.push_token:
        monitor.push_token = secrets.token_urlsafe(16)
        monitor.target = f"/api/push/{monitor.push_token}"

    if was_active and not monitor.is_active:
        monitor.current_status = "paused"
        monitor.consecutive_failures = 0
    elif not was_active and monitor.is_active and monitor.current_status == "paused":
        monitor.current_status = "unknown"

    await db.commit()
    await db.refresh(monitor)
    uptimes = await compute_bulk_uptime_24h(db, [monitor.id])
    return _to_monitor_read(monitor, uptimes.get(monitor.id))


@router.delete("/monitors/{monitor_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_monitor(
    monitor_id: int,
    _admin: User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> Response:
    monitor = await _get_monitor_or_404(db, monitor_id)
    await db.delete(monitor)
    await db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/monitors/{monitor_id}/toggle", response_model=MonitorRead)
async def toggle_monitor(
    monitor_id: int,
    _admin: User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> MonitorRead:
    monitor = await _get_monitor_or_404(db, monitor_id)
    monitor.is_active = not monitor.is_active
    if not monitor.is_active:
        monitor.current_status = "paused"
        monitor.consecutive_failures = 0
    else:
        monitor.current_status = "unknown"
    await db.commit()
    await db.refresh(monitor)
    return _to_monitor_read(monitor)


@router.post("/monitors/{monitor_id}/maintenance", response_model=MonitorRead)
async def set_monitor_maintenance(
    monitor_id: int,
    payload: MaintenanceRequest,
    _admin: User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> MonitorRead:
    monitor = await _get_monitor_or_404(db, monitor_id)
    if payload.minutes > 0:
        monitor.maintenance_until = utc_now() + timedelta(minutes=payload.minutes)
        monitor.current_status = "maintenance"
        monitor.consecutive_failures = 0
    else:
        monitor.maintenance_until = None
        monitor.current_status = "unknown" if monitor.is_active else "paused"
    await db.commit()
    await db.refresh(monitor)
    return _to_monitor_read(monitor)


@router.post("/monitors/{monitor_id}/check")
async def trigger_manual_check(
    monitor_id: int,
    request: Request,
    _admin: User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
    broadcaster: EventBroadcaster = Depends(get_broadcaster),
) -> dict:
    monitor = await _get_monitor_or_404(db, monitor_id)
    if monitor.monitor_type == "push":
        raise HTTPException(
            status_code=400,
            detail="Push monitors expect passive heartbeats at /api/push/{token}",
        )
    result = await run_single_check(
        session_factory=request.app.state.session_factory,
        monitor_id=monitor_id,
        broadcaster=broadcaster,
    )
    if result is None:
        raise HTTPException(status_code=404, detail="Monitor not found")
    updated_monitor, check = result
    return {
        "monitor": _to_monitor_read(updated_monitor),
        "check": CheckResultRead.model_validate(check),
    }


@router.post("/diagnose")
async def diagnose_target(
    payload: DiagnoseRequest,
    _admin: User = Depends(require_admin),
) -> dict:
    return await run_full_diagnostics(payload.target, timeout_seconds=payload.timeout_seconds)


@router.get("/monitors/{monitor_id}/badge.svg")
async def monitor_status_badge(
    monitor_id: int,
    db: AsyncSession = Depends(get_db),
) -> Response:
    monitor = await _get_monitor_or_404(db, monitor_id)
    uptimes = await compute_bulk_uptime_24h(db, [monitor.id])
    up_pct = uptimes.get(monitor.id)

    palette = {
        "up": ("UP", "#10b981"),
        "degraded": ("DEGRADED", "#f59e0b"),
        "down": ("DOWN", "#ef4444"),
        "maintenance": ("MAINT", "#8b5cf6"),
        "paused": ("PAUSED", "#64748b"),
        "unknown": ("PENDING", "#64748b"),
    }
    status_word, color = palette.get(monitor.current_status, ("UNKNOWN", "#64748b"))
    right_text = f"{status_word} {up_pct}%" if up_pct is not None else status_word
    left_text = html.escape(monitor.name[:32])
    right_esc = html.escape(right_text)

    left_w = max(72, len(left_text) * 7 + 16)
    right_w = max(64, len(right_esc) * 7 + 16)
    total_w = left_w + right_w

    svg = (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{total_w}" height="20" '
        f'role="img" aria-label="{left_text}: {right_esc}">'
        f'<rect width="{left_w}" height="20" rx="3" fill="#1e293b"/>'
        f'<rect x="{left_w}" width="{right_w}" height="20" rx="3" fill="{color}"/>'
        f'<rect x="{left_w}" width="4" height="20" fill="{color}"/>'
        f'<g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,sans-serif" '
        f'font-size="11" font-weight="600">'
        f'<text x="{left_w / 2:.1f}" y="14">{left_text}</text>'
        f'<text x="{left_w + right_w / 2:.1f}" y="14">{right_esc}</text>'
        f"</g></svg>"
    )
    return Response(
        content=svg,
        media_type="image/svg+xml",
        headers={"Cache-Control": "no-cache, max-age=0"},
    )


@router.get("/monitors/{monitor_id}/checks", response_model=list[CheckResultRead])
async def list_monitor_checks(
    monitor_id: int,
    limit: int = Query(default=50, ge=1, le=500),
    _admin: User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> list[CheckResultRead]:
    await _get_monitor_or_404(db, monitor_id)
    checks = (
        await db.scalars(
            select(CheckResult)
            .where(CheckResult.monitor_id == monitor_id)
            .order_by(CheckResult.checked_at.desc())
            .limit(limit)
        )
    ).all()
    return [CheckResultRead.model_validate(c) for c in checks]


@router.get("/monitors/{monitor_id}/metrics")
async def get_monitor_metrics(
    monitor_id: int,
    period: PeriodType = "24h",
    buckets: int = Query(default=30, ge=6, le=90),
    _admin: User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> dict:
    await _get_monitor_or_404(db, monitor_id)
    return await compute_monitor_metrics(db, monitor_id, period=period, bucket_count=buckets)


@router.get("/monitors/{monitor_id}/report.csv")
async def export_monitor_csv(
    monitor_id: int,
    period: PeriodType = "24h",
    _admin: User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> PlainTextResponse:
    monitor = await _get_monitor_or_404(db, monitor_id)
    cutoff = utc_now() - parse_period(period)
    checks = (
        await db.scalars(
            select(CheckResult)
            .where(CheckResult.monitor_id == monitor_id, CheckResult.checked_at >= cutoff)
            .order_by(CheckResult.checked_at.desc())
        )
    ).all()
    metrics = await compute_monitor_metrics(db, monitor_id, period=period)
    csv_body = generate_sla_csv(monitor, list(checks), metrics, period)
    filename = f"sla-report-monitor-{monitor_id}-{period}.csv"
    return PlainTextResponse(
        content=csv_body,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/reports/summary.csv")
async def export_summary_csv(
    period: PeriodType = "24h",
    _admin: User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> PlainTextResponse:
    monitors = (await db.scalars(select(Monitor).order_by(Monitor.id.asc()))).all()
    csv_body = await generate_summary_sla_csv(db, list(monitors), period)
    filename = f"sla-summary-{period}.csv"
    return PlainTextResponse(
        content=csv_body,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


# --- Incidents ---


@router.get("/incidents", response_model=list[IncidentRead])
async def list_incidents(
    status_filter: str | None = Query(default=None, alias="status"),
    monitor_id: int | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    _admin: User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> list[IncidentRead]:
    stmt = (
        select(Incident, Monitor.name)
        .join(Monitor, Incident.monitor_id == Monitor.id)
        .order_by(Incident.started_at.desc())
        .limit(limit)
    )
    if status_filter in ("open", "resolved"):
        stmt = stmt.where(Incident.status == status_filter)
    if monitor_id is not None:
        stmt = stmt.where(Incident.monitor_id == monitor_id)

    rows = (await db.execute(stmt)).all()
    result: list[IncidentRead] = []
    for inc, mon_name in rows:
        dto = IncidentRead.model_validate(inc)
        dto.monitor_name = mon_name
        result.append(dto)
    return result


@router.post("/incidents/{incident_id}/resolve", response_model=IncidentRead)
async def resolve_incident_manually(
    incident_id: int,
    _admin: User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> IncidentRead:
    inc = await db.get(Incident, incident_id)
    if inc is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    if inc.status != "resolved":
        now = utc_now()
        inc.status = "resolved"
        inc.resolved_at = now
        inc.duration_seconds = max(0, int((now - inc.started_at).total_seconds()))
        await db.commit()
        await db.refresh(inc)
    mon = await db.get(Monitor, inc.monitor_id)
    dto = IncidentRead.model_validate(inc)
    dto.monitor_name = mon.name if mon else None
    return dto


# --- Alert Channels & Logs ---


@router.get("/alerts/channels", response_model=list[AlertChannelRead])
async def list_alert_channels(
    _admin: User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> list[AlertChannelRead]:
    channels = (await db.scalars(select(AlertChannel).order_by(AlertChannel.id.asc()))).all()
    return [_to_channel_read(c) for c in channels]


@router.post(
    "/alerts/channels", response_model=AlertChannelRead, status_code=status.HTTP_201_CREATED
)
async def create_alert_channel(
    payload: AlertChannelCreate,
    _admin: User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> AlertChannelRead:
    channel = AlertChannel(
        name=payload.name,
        channel_type=payload.channel_type,
        config_json=json.dumps(payload.config),
        is_enabled=payload.is_enabled,
        notify_on_down=payload.notify_on_down,
        notify_on_recovery=payload.notify_on_recovery,
        notify_on_ssl_warn=payload.notify_on_ssl_warn,
    )
    db.add(channel)
    await db.commit()
    await db.refresh(channel)
    return _to_channel_read(channel)


@router.patch("/alerts/channels/{channel_id}", response_model=AlertChannelRead)
async def update_alert_channel(
    channel_id: int,
    payload: AlertChannelUpdate,
    _admin: User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> AlertChannelRead:
    channel = await db.get(AlertChannel, channel_id)
    if channel is None:
        raise HTTPException(status_code=404, detail="Alert channel not found")

    updates = payload.model_dump(exclude_unset=True)
    if "config" in updates and updates["config"] is not None:
        # Re-validate via AlertChannelCreate
        try:
            validated = AlertChannelCreate(
                name=updates.get("name", channel.name),
                channel_type=channel.channel_type,  # type: ignore[arg-type]
                config=updates.pop("config"),
            )
            channel.config_json = json.dumps(validated.config)
        except ValidationError as exc:
            raise HTTPException(status_code=422, detail=exc.errors()) from exc

    for key, val in updates.items():
        setattr(channel, key, val)

    await db.commit()
    await db.refresh(channel)
    return _to_channel_read(channel)


@router.delete("/alerts/channels/{channel_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_alert_channel(
    channel_id: int,
    _admin: User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> Response:
    channel = await db.get(AlertChannel, channel_id)
    if channel is None:
        raise HTTPException(status_code=404, detail="Alert channel not found")
    await db.delete(channel)
    await db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/alerts/channels/{channel_id}/test", response_model=AlertLogRead)
async def test_alert_channel(
    channel_id: int,
    _admin: User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> AlertLogRead:
    channel = await db.get(AlertChannel, channel_id)
    if channel is None:
        raise HTTPException(status_code=404, detail="Alert channel not found")
    log = await send_test_alert(db, channel)
    return AlertLogRead.model_validate(log)


@router.get("/alerts/logs", response_model=list[AlertLogRead])
async def list_alert_logs(
    limit: int = Query(default=100, ge=1, le=500),
    _admin: User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> list[AlertLogRead]:
    rows = (
        await db.execute(
            select(AlertLog, Monitor.name)
            .outerjoin(Monitor, AlertLog.monitor_id == Monitor.id)
            .order_by(AlertLog.created_at.desc())
            .limit(limit)
        )
    ).all()
    result: list[AlertLogRead] = []
    for log, mon_name in rows:
        dto = AlertLogRead.model_validate(log)
        dto.monitor_name = mon_name
        result.append(dto)
    return result


@router.post("/system/prune")
async def prune_history_now(
    request: Request,
    _admin: User = Depends(require_admin),
    settings: Settings = Depends(get_app_settings),
) -> dict:
    deleted = await prune_old_checks(
        request.app.state.session_factory, settings.history_retention_days
    )
    return {"deleted": deleted, "retention_days": settings.history_retention_days}
