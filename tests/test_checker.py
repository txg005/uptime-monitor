import pytest

from app.models import Monitor
from app.services.checker import check_http, check_tcp


def _make_http_monitor(**overrides) -> Monitor:
    defaults = dict(
        id=1,
        name="Test HTTP",
        monitor_type="http",
        target="http://127.0.0.1:8000/ok",
        http_method="GET",
        expected_status_min=200,
        expected_status_max=299,
        keyword=None,
        interval_seconds=60,
        timeout_seconds=2.0,
        latency_threshold_ms=None,
        failure_threshold=2,
        check_ssl=False,
        ssl_warn_days=14,
    )
    defaults.update(overrides)
    return Monitor(**defaults)


@pytest.mark.asyncio
async def test_http_check_up_and_keyword(local_http_server):
    base = local_http_server["base_url"]
    mon = _make_http_monitor(target=f"{base}/ok", keyword="healthy")
    outcome = await check_http(mon)

    assert outcome.status == "up"
    assert outcome.status_code == 200
    assert outcome.response_time_ms is not None and outcome.response_time_ms >= 0
    assert outcome.error_message is None


@pytest.mark.asyncio
async def test_http_check_unexpected_status(local_http_server):
    base = local_http_server["base_url"]
    mon = _make_http_monitor(target=f"{base}/fail")
    outcome = await check_http(mon)

    assert outcome.status == "down"
    assert outcome.status_code == 503
    assert "Unexpected HTTP 503" in (outcome.error_message or "")


@pytest.mark.asyncio
async def test_http_check_keyword_mismatch(local_http_server):
    base = local_http_server["base_url"]
    mon = _make_http_monitor(target=f"{base}/bad-body", keyword="healthy")
    outcome = await check_http(mon)

    assert outcome.status == "down"
    assert outcome.status_code == 200
    assert "keyword" in (outcome.error_message or "").lower()


@pytest.mark.asyncio
async def test_http_check_degraded_on_latency_threshold(local_http_server):
    base = local_http_server["base_url"]
    mon = _make_http_monitor(target=f"{base}/slow", latency_threshold_ms=50)
    outcome = await check_http(mon)

    assert outcome.status == "degraded"
    assert outcome.status_code == 200
    assert outcome.response_time_ms is not None and outcome.response_time_ms > 50
    assert "High latency" in (outcome.error_message or "")


@pytest.mark.asyncio
async def test_http_check_connection_error(unused_tcp_port):
    mon = _make_http_monitor(target=f"http://127.0.0.1:{unused_tcp_port}/ok", timeout_seconds=1.0)
    outcome = await check_http(mon)

    assert outcome.status == "down"
    assert outcome.status_code is None
    assert outcome.error_message is not None


@pytest.mark.asyncio
async def test_tcp_check_up_and_down(local_tcp_server, unused_tcp_port):
    host, port = local_tcp_server
    mon_up = Monitor(
        id=2,
        name="TCP Up",
        monitor_type="tcp",
        target=f"{host}:{port}",
        timeout_seconds=2.0,
    )
    up_outcome = await check_tcp(mon_up)
    assert up_outcome.status == "up"
    assert up_outcome.response_time_ms is not None

    mon_down = Monitor(
        id=3,
        name="TCP Down",
        monitor_type="tcp",
        target=f"127.0.0.1:{unused_tcp_port}",
        timeout_seconds=1.0,
    )
    down_outcome = await check_tcp(mon_down)
    assert down_outcome.status == "down"
    assert down_outcome.error_message is not None
