from datetime import datetime
from typing import Literal
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, Field, model_validator

MonitorType = Literal["http", "tcp", "dns", "push"]
HttpMethod = Literal["GET", "HEAD", "POST"]
MonitorStatus = Literal["unknown", "up", "degraded", "down", "paused", "maintenance"]
ChannelType = Literal["webhook", "telegram"]
PeriodType = Literal["24h", "7d", "30d"]


def parse_tcp_target(target: str) -> tuple[str, int]:
    """Parse 'host:port' or '[ipv6]:port' into (host, port)."""
    value = target.strip()
    if value.startswith("["):
        if "]:" not in value:
            raise ValueError("IPv6 TCP target must use [host]:port format")
        host_part, port_str = value[1:].split("]:", 1)
    else:
        if ":" not in value:
            raise ValueError("TCP target must use host:port format")
        host_part, port_str = value.rsplit(":", 1)

    host = host_part.strip()
    if not host:
        raise ValueError("TCP target host cannot be empty")
    try:
        port = int(port_str)
    except ValueError as exc:
        raise ValueError("TCP port must be an integer") from exc
    if not (1 <= port <= 65535):
        raise ValueError("TCP port must be between 1 and 65535")
    return host, port


class MonitorBase(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    monitor_type: MonitorType = "http"
    target: str = Field(default="heartbeat", min_length=1, max_length=512)
    http_method: HttpMethod = "GET"
    expected_status_min: int = Field(default=200, ge=100, le=599)
    expected_status_max: int = Field(default=299, ge=100, le=599)
    keyword: str | None = Field(default=None, max_length=256)
    custom_headers: dict[str, str] | None = None
    interval_seconds: int = Field(default=60, ge=10, le=3600)
    timeout_seconds: float = Field(default=10.0, ge=1.0, le=60.0)
    latency_threshold_ms: int | None = Field(default=None, ge=50, le=60000)
    failure_threshold: int = Field(default=2, ge=1, le=10)
    check_ssl: bool = True
    ssl_warn_days: int = Field(default=14, ge=1, le=90)
    is_active: bool = True

    @model_validator(mode="after")
    def validate_target_and_ranges(self) -> "MonitorBase":
        self.name = self.name.strip()
        self.target = self.target.strip()
        if self.keyword is not None:
            self.keyword = self.keyword.strip() or None
        if self.custom_headers is not None:
            cleaned = {
                str(k).strip(): str(v).strip()
                for k, v in self.custom_headers.items()
                if str(k).strip()
            }
            self.custom_headers = cleaned or None

        if self.expected_status_min > self.expected_status_max:
            raise ValueError("expected_status_min cannot exceed expected_status_max")

        if self.monitor_type == "http":
            parsed = urlparse(self.target)
            if parsed.scheme not in ("http", "https") or not parsed.netloc:
                raise ValueError("HTTP target must be a valid http:// or https:// URL")
        elif self.monitor_type == "tcp":
            parse_tcp_target(self.target)
        elif self.monitor_type == "dns":
            if "://" in self.target or "/" in self.target or " " in self.target:
                raise ValueError("DNS target must be a hostname (e.g. example.com)")
        return self


class MonitorCreate(MonitorBase):
    pass


class MonitorUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=120)
    monitor_type: MonitorType | None = None
    target: str | None = Field(default=None, min_length=1, max_length=512)
    http_method: HttpMethod | None = None
    expected_status_min: int | None = Field(default=None, ge=100, le=599)
    expected_status_max: int | None = Field(default=None, ge=100, le=599)
    keyword: str | None = Field(default=None, max_length=256)
    custom_headers: dict[str, str] | None = None
    interval_seconds: int | None = Field(default=None, ge=10, le=3600)
    timeout_seconds: float | None = Field(default=None, ge=1.0, le=60.0)
    latency_threshold_ms: int | None = Field(default=None, ge=50, le=60000)
    failure_threshold: int | None = Field(default=None, ge=1, le=10)
    check_ssl: bool | None = None
    ssl_warn_days: int | None = Field(default=None, ge=1, le=90)
    is_active: bool | None = None


class MonitorRead(MonitorBase):
    model_config = ConfigDict(from_attributes=True)

    id: int
    current_status: str
    consecutive_failures: int
    push_token: str | None = None
    maintenance_until: datetime | None = None
    last_checked_at: datetime | None
    last_ssl_days_remaining: int | None
    last_response_time_ms: float | None
    last_error: str | None
    created_at: datetime
    updated_at: datetime
    uptime_24h: float | None = None


class MaintenanceRequest(BaseModel):
    minutes: int = Field(ge=0, le=10080)


class DiagnoseRequest(BaseModel):
    target: str = Field(min_length=1, max_length=512)
    timeout_seconds: float = Field(default=8.0, ge=1.0, le=30.0)


class MonitorImportRequest(BaseModel):
    monitors: list[MonitorCreate] = Field(min_length=1, max_length=200)


class CheckResultRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    monitor_id: int
    checked_at: datetime
    status: str
    status_code: int | None
    response_time_ms: float | None
    ssl_days_remaining: int | None
    ssl_expires_at: datetime | None
    error_message: str | None


class IncidentRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    monitor_id: int
    monitor_name: str | None = None
    status: str
    started_at: datetime
    resolved_at: datetime | None
    duration_seconds: int | None
    cause: str


class AlertChannelCreate(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    channel_type: ChannelType
    config: dict[str, str]
    is_enabled: bool = True
    notify_on_down: bool = True
    notify_on_recovery: bool = True
    notify_on_ssl_warn: bool = True

    @model_validator(mode="after")
    def validate_channel_config(self) -> "AlertChannelCreate":
        self.name = self.name.strip()
        if self.channel_type == "webhook":
            url = (self.config.get("url") or "").strip()
            parsed = urlparse(url)
            if parsed.scheme not in ("http", "https") or not parsed.netloc:
                raise ValueError("Webhook config requires a valid http(s) 'url'")
            self.config = {"url": url}
        elif self.channel_type == "telegram":
            bot_token = (self.config.get("bot_token") or "").strip()
            chat_id = (self.config.get("chat_id") or "").strip()
            if not bot_token or not chat_id:
                raise ValueError("Telegram config requires 'bot_token' and 'chat_id'")
            self.config = {"bot_token": bot_token, "chat_id": chat_id}
        return self


class AlertChannelUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=120)
    is_enabled: bool | None = None
    notify_on_down: bool | None = None
    notify_on_recovery: bool | None = None
    notify_on_ssl_warn: bool | None = None
    config: dict[str, str] | None = None


class AlertChannelRead(BaseModel):
    id: int
    name: str
    channel_type: str
    config_masked: dict[str, str]
    is_enabled: bool
    notify_on_down: bool
    notify_on_recovery: bool
    notify_on_ssl_warn: bool
    created_at: datetime


class AlertLogRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    monitor_id: int | None
    monitor_name: str | None = None
    incident_id: int | None
    channel_id: int | None
    event_type: str
    delivery_status: str
    message: str
    error_detail: str | None
    created_at: datetime


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(min_length=1, max_length=128)
    new_password: str = Field(min_length=6, max_length=128)


class UserRead(BaseModel):
    id: int
    username: str
    role: str
