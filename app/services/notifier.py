import json
from urllib.parse import urlparse

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import AlertChannel, AlertLog, Incident, Monitor, utc_now


def mask_channel_config(channel_type: str, config: dict[str, str]) -> dict[str, str]:
    if channel_type == "webhook":
        url = config.get("url", "")
        parsed = urlparse(url)
        if parsed.path and len(parsed.path) > 16:
            return {"url": f"{parsed.scheme}://{parsed.netloc}/...{parsed.path[-6:]}"}
        return {"url": url}

    if channel_type == "telegram":
        token = config.get("bot_token", "")
        masked_token = f"{token[:6]}...{token[-4:]}" if len(token) > 12 else "***"
        return {"bot_token": masked_token, "chat_id": config.get("chat_id", "")}

    return {}


def _channel_matches_event(channel: AlertChannel, event_type: str) -> bool:
    if not channel.is_enabled:
        return False
    if event_type == "down":
        return channel.notify_on_down
    if event_type == "recovery":
        return channel.notify_on_recovery
    if event_type == "ssl_warning":
        return channel.notify_on_ssl_warn
    return True


async def _deliver_to_channel(
    channel: AlertChannel,
    event_type: str,
    message: str,
    monitor: Monitor | None,
    incident: Incident | None,
    client: httpx.AsyncClient,
) -> tuple[str, str | None]:
    config = json.loads(channel.config_json)
    try:
        if channel.channel_type == "webhook":
            payload = {
                "event": event_type,
                "message": message,
                "timestamp": utc_now().isoformat(),
                "monitor": (
                    {
                        "id": monitor.id,
                        "name": monitor.name,
                        "target": monitor.target,
                        "status": monitor.current_status,
                    }
                    if monitor
                    else None
                ),
                "incident_id": incident.id if incident else None,
            }
            resp = await client.post(config["url"], json=payload, timeout=5.0)
            resp.raise_for_status()
            return "sent", None

        if channel.channel_type == "telegram":
            api_url = f"https://api.telegram.org/bot{config['bot_token']}/sendMessage"
            resp = await client.post(
                api_url,
                json={"chat_id": config["chat_id"], "text": message},
                timeout=5.0,
            )
            resp.raise_for_status()
            return "sent", None

        return "failed", f"Unsupported channel_type: {channel.channel_type}"
    except Exception as exc:
        return "failed", str(exc)[:480]


async def dispatch_alert(
    session: AsyncSession,
    event_type: str,
    monitor: Monitor,
    message: str,
    incident: Incident | None = None,
    client: httpx.AsyncClient | None = None,
) -> list[AlertLog]:
    channels = (await session.scalars(select(AlertChannel))).all()
    matching = [ch for ch in channels if _channel_matches_event(ch, event_type)]

    if not matching:
        log = AlertLog(
            monitor_id=monitor.id,
            incident_id=incident.id if incident else None,
            channel_id=None,
            event_type=event_type,
            delivery_status="recorded",
            message=message,
        )
        session.add(log)
        return [log]

    owns_client = client is None
    if owns_client:
        client = httpx.AsyncClient()

    logs: list[AlertLog] = []
    try:
        assert client is not None
        for channel in matching:
            delivery_status, err = await _deliver_to_channel(
                channel=channel,
                event_type=event_type,
                message=message,
                monitor=monitor,
                incident=incident,
                client=client,
            )
            log = AlertLog(
                monitor_id=monitor.id,
                incident_id=incident.id if incident else None,
                channel_id=channel.id,
                event_type=event_type,
                delivery_status=delivery_status,
                message=message,
                error_detail=err,
            )
            session.add(log)
            logs.append(log)
    finally:
        if owns_client and client is not None:
            await client.aclose()

    return logs


async def send_test_alert(
    session: AsyncSession,
    channel: AlertChannel,
    client: httpx.AsyncClient | None = None,
) -> AlertLog:
    message = f"[PulseWatch] Test notification via '{channel.name}'"
    owns_client = client is None
    if owns_client:
        client = httpx.AsyncClient()

    try:
        assert client is not None
        delivery_status, err = await _deliver_to_channel(
            channel=channel,
            event_type="test",
            message=message,
            monitor=None,
            incident=None,
            client=client,
        )
    finally:
        if owns_client and client is not None:
            await client.aclose()

    log = AlertLog(
        monitor_id=None,
        incident_id=None,
        channel_id=channel.id,
        event_type="test",
        delivery_status=delivery_status,
        message=message,
        error_detail=err,
    )
    session.add(log)
    await session.commit()
    await session.refresh(log)
    return log
