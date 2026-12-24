from datetime import timedelta
from pathlib import Path

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import Settings
from app.deps import get_app_settings, get_current_user_optional, get_db
from app.models import Incident, Monitor, User, utc_now
from app.security import (
    SESSION_COOKIE_NAME,
    SESSION_TTL_SECONDS,
    create_session_token,
    verify_password,
)
from app.services.analytics import compute_monitor_metrics

TEMPLATES_DIR = Path(__file__).resolve().parent.parent / "templates"
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

router = APIRouter(include_in_schema=False)


def _login_redirect() -> RedirectResponse:
    return RedirectResponse(url="/login", status_code=303)


@router.get("/login", response_class=HTMLResponse)
async def login_page(
    request: Request,
    user: User | None = Depends(get_current_user_optional),
):
    if user is not None:
        return RedirectResponse(url="/", status_code=303)
    return templates.TemplateResponse(
        request=request,
        name="login.html",
        context={"error": None, "user": None, "active_page": "login"},
    )


@router.post("/login")
async def login_submit(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
):
    user = await db.scalar(select(User).where(User.username == username.strip()))
    if user is None or not verify_password(password, user.password_hash):
        return templates.TemplateResponse(
            request=request,
            name="login.html",
            context={
                "error": "Неверный логин или пароль",
                "user": None,
                "active_page": "login",
            },
            status_code=401,
        )

    token = create_session_token(
        user_id=user.id,
        username=user.username,
        role=user.role,
        secret_key=settings.secret_key,
    )
    resp = RedirectResponse(url="/", status_code=303)
    resp.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        max_age=SESSION_TTL_SECONDS,
        httponly=True,
        samesite="lax",
    )
    return resp


@router.get("/", response_class=HTMLResponse)
async def dashboard_page(
    request: Request,
    user: User | None = Depends(get_current_user_optional),
):
    if user is None:
        return _login_redirect()
    return templates.TemplateResponse(
        request=request,
        name="dashboard.html",
        context={"user": user, "active_page": "dashboard"},
    )


@router.get("/monitors/{monitor_id}", response_class=HTMLResponse)
async def monitor_detail_page(
    monitor_id: int,
    request: Request,
    user: User | None = Depends(get_current_user_optional),
    db: AsyncSession = Depends(get_db),
):
    if user is None:
        return _login_redirect()
    monitor = await db.get(Monitor, monitor_id)
    if monitor is None:
        raise HTTPException(status_code=404, detail="Monitor not found")
    return templates.TemplateResponse(
        request=request,
        name="monitor_detail.html",
        context={"user": user, "monitor": monitor, "active_page": "dashboard"},
    )


@router.get("/incidents", response_class=HTMLResponse)
async def incidents_page(
    request: Request,
    user: User | None = Depends(get_current_user_optional),
):
    if user is None:
        return _login_redirect()
    return templates.TemplateResponse(
        request=request,
        name="incidents.html",
        context={"user": user, "active_page": "incidents"},
    )


@router.get("/settings", response_class=HTMLResponse)
async def settings_page(
    request: Request,
    user: User | None = Depends(get_current_user_optional),
):
    if user is None:
        return _login_redirect()
    return templates.TemplateResponse(
        request=request,
        name="settings.html",
        context={"user": user, "active_page": "settings"},
    )


@router.get("/tools", response_class=HTMLResponse)
async def diagnostics_page(
    request: Request,
    user: User | None = Depends(get_current_user_optional),
):
    if user is None:
        return _login_redirect()
    return templates.TemplateResponse(
        request=request,
        name="tools.html",
        context={"user": user, "active_page": "tools"},
    )


@router.get("/status", response_class=HTMLResponse)
async def public_status_page(
    request: Request,
    user: User | None = Depends(get_current_user_optional),
    db: AsyncSession = Depends(get_db),
):
    monitors = (
        await db.scalars(
            select(Monitor).where(Monitor.is_active.is_(True)).order_by(Monitor.name.asc())
        )
    ).all()

    service_cards: list[dict] = []
    for mon in monitors:
        metrics = await compute_monitor_metrics(db, mon.id, period="24h", bucket_count=30)
        service_cards.append(
            {
                "monitor": mon,
                "uptime_24h": metrics["uptime_checks_pct"],
                "sla_24h": metrics["sla_time_pct"],
                "avg_latency_ms": metrics["latency"]["avg_ms"],
                "buckets": metrics["buckets"],
            }
        )

    down_count = sum(1 for m in monitors if m.current_status == "down")
    degraded_count = sum(1 for m in monitors if m.current_status == "degraded")
    if not monitors:
        overall = ("operational", "Сервисы ещё не добавлены")
    elif down_count == len(monitors):
        overall = ("major_outage", "Критическая недоступность сервисов")
    elif down_count > 0:
        overall = ("partial_outage", "Наблюдается частичная недоступность")
    elif degraded_count > 0:
        overall = ("degraded", "Зафиксирована деградация производительности")
    else:
        overall = ("operational", "Все системы работают в штатном режиме")

    open_incidents = (
        await db.execute(
            select(Incident, Monitor.name)
            .join(Monitor, Incident.monitor_id == Monitor.id)
            .where(Incident.status == "open")
            .order_by(Incident.started_at.desc())
        )
    ).all()

    recent_cutoff = utc_now() - timedelta(days=7)
    recent_incidents = (
        await db.execute(
            select(Incident, Monitor.name)
            .join(Monitor, Incident.monitor_id == Monitor.id)
            .where(Incident.status == "resolved", Incident.started_at >= recent_cutoff)
            .order_by(Incident.started_at.desc())
            .limit(10)
        )
    ).all()

    return templates.TemplateResponse(
        request=request,
        name="status.html",
        context={
            "user": user,
            "active_page": "status",
            "overall_code": overall[0],
            "overall_label": overall[1],
            "service_cards": service_cards,
            "open_incidents": open_incidents,
            "recent_incidents": recent_incidents,
        },
    )
