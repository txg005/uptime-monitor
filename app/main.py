from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

from app.config import Settings, get_settings
from app.database import create_engine_and_sessionmaker, init_db
from app.routers import api, web
from app.seed import ensure_default_admin
from app.services.monitor_engine import EventBroadcaster, MonitorScheduler

STATIC_DIR = Path(__file__).resolve().parent / "static"


def create_app(settings: Settings | None = None) -> FastAPI:
    app_settings = settings or get_settings()
    engine, session_factory = create_engine_and_sessionmaker(app_settings.database_url)
    broadcaster = EventBroadcaster()
    scheduler = MonitorScheduler(
        session_factory=session_factory,
        broadcaster=broadcaster,
        tick_seconds=app_settings.scheduler_tick_seconds,
        max_concurrent=app_settings.max_concurrent_checks,
        retention_days=app_settings.history_retention_days,
    )

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        await init_db(engine)
        async with session_factory() as session:
            await ensure_default_admin(session, app_settings)

        if app_settings.enable_scheduler:
            scheduler.start()
        try:
            yield
        finally:
            await scheduler.stop()
            await engine.dispose()

    application = FastAPI(
        title=app_settings.app_name,
        description="Web service availability monitoring system",
        version="1.0.0",
        lifespan=lifespan,
    )
    application.state.settings = app_settings
    application.state.engine = engine
    application.state.session_factory = session_factory
    application.state.broadcaster = broadcaster
    application.state.scheduler = scheduler

    application.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
    application.include_router(api.router)
    application.include_router(web.router)
    return application


app = create_app()
