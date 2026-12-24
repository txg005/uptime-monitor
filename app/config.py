from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "PulseWatch"
    database_url: str = "sqlite+aiosqlite:///./uptime_monitor.db"
    secret_key: str = "pulsewatch-dev-secret-key-change-in-production"
    admin_username: str = "admin"
    admin_password: str = "admin123"
    scheduler_tick_seconds: float = 2.0
    max_concurrent_checks: int = 20
    history_retention_days: int = 30
    enable_scheduler: bool = True

    model_config = SettingsConfigDict(
        env_prefix="PULSEWATCH_",
        env_file=".env",
        extra="ignore",
    )


def get_settings() -> Settings:
    return Settings()
