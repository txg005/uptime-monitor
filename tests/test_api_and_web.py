import asyncio
from pathlib import Path

import httpx
import pytest
from sqlalchemy import select

from app.config import Settings
from app.main import create_app
from app.models import CheckResult, Monitor


@pytest.mark.asyncio
async def test_public_and_protected_access_control(client):
    assert (await client.get("/api/health")).status_code == 200
    assert (await client.get("/api/status")).status_code == 200
    assert (await client.get("/status")).status_code == 200

    # Protected API rejects anonymous calls
    assert (await client.get("/api/monitors")).status_code == 401
    assert (await client.get("/api/summary")).status_code == 401

    # Protected web page redirects to login
    dash_resp = await client.get("/", follow_redirects=False)
    assert dash_resp.status_code == 303
    assert dash_resp.headers["location"] == "/login"

    # Bad login fails
    bad_login = await client.post(
        "/api/auth/login", json={"username": "admin", "password": "wrong"}
    )
    assert bad_login.status_code == 401


@pytest.mark.asyncio
async def test_monitor_crud_manual_check_and_csv(auth_client, local_http_server):
    base = local_http_server["base_url"]

    # Validation rejects malformed target
    invalid = await auth_client.post(
        "/api/monitors",
        json={"name": "Bad", "monitor_type": "http", "target": "not-a-url"},
    )
    assert invalid.status_code == 422

    # Create monitor
    created = await auth_client.post(
        "/api/monitors",
        json={
            "name": "Local Service",
            "monitor_type": "http",
            "target": f"{base}/dynamic",
            "failure_threshold": 1,
            "check_ssl": False,
        },
    )
    assert created.status_code == 201
    mon_id = created.json()["id"]

    # Trigger manual check -> UP
    check_resp = await auth_client.post(f"/api/monitors/{mon_id}/check")
    assert check_resp.status_code == 200
    assert check_resp.json()["check"]["status"] == "up"
    assert check_resp.json()["monitor"]["current_status"] == "up"

    # Flip server to 503 and trigger manual check -> DOWN + Incident
    local_http_server["dynamic_state"]["code"] = 503
    fail_resp = await auth_client.post(f"/api/monitors/{mon_id}/check")
    assert fail_resp.status_code == 200
    assert fail_resp.json()["monitor"]["current_status"] == "down"

    # Verify incidents API & manual resolve
    incidents = (await auth_client.get(f"/api/incidents?monitor_id={mon_id}")).json()
    assert len(incidents) == 1
    assert incidents[0]["status"] == "open"

    resolved = await auth_client.post(f"/api/incidents/{incidents[0]['id']}/resolve")
    assert resolved.status_code == 200
    assert resolved.json()["status"] == "resolved"

    # Verify metrics & CSV export
    metrics = await auth_client.get(f"/api/monitors/{mon_id}/metrics?period=24h")
    assert metrics.status_code == 200
    assert metrics.json()["total_checks"] == 2

    csv_resp = await auth_client.get(f"/api/monitors/{mon_id}/report.csv?period=24h")
    assert csv_resp.status_code == 200
    assert "text/csv" in csv_resp.headers["content-type"]
    assert "Local Service" in csv_resp.text

    # Toggle pause/resume & PATCH & DELETE
    paused = await auth_client.post(f"/api/monitors/{mon_id}/toggle")
    assert paused.json()["current_status"] == "paused"

    patched = await auth_client.patch(
        f"/api/monitors/{mon_id}", json={"name": "Renamed Service", "interval_seconds": 30}
    )
    assert patched.status_code == 200
    assert patched.json()["name"] == "Renamed Service"

    deleted = await auth_client.delete(f"/api/monitors/{mon_id}")
    assert deleted.status_code == 204
    assert (await auth_client.get(f"/api/monitors/{mon_id}")).status_code == 404


@pytest.mark.asyncio
async def test_alert_channel_crud_and_live_webhook_test(auth_client, local_http_server):
    base = local_http_server["base_url"]
    created = await auth_client.post(
        "/api/alerts/channels",
        json={
            "name": "Ops Webhook",
            "channel_type": "webhook",
            "config": {"url": f"{base}/webhook/secret-token-123456"},
        },
    )
    assert created.status_code == 201
    ch = created.json()
    assert "..." in ch["config_masked"]["url"]

    test_resp = await auth_client.post(f"/api/alerts/channels/{ch['id']}/test")
    assert test_resp.status_code == 200
    assert test_resp.json()["delivery_status"] == "sent"
    assert len(local_http_server["webhooks"]) == 1

    logs = (await auth_client.get("/api/alerts/logs")).json()
    assert len(logs) >= 1

    assert (await auth_client.delete(f"/api/alerts/channels/{ch['id']}")).status_code == 204


@pytest.mark.asyncio
async def test_all_web_pages_render_without_template_errors(client, auth_client, local_http_server):
    # Login page renders
    login_page = await client.get("/login")
    assert login_page.status_code == 200
    assert "PulseWatch" in login_page.text

    # Create monitor so detail page and status page have content
    created = await auth_client.post(
        "/api/monitors",
        json={
            "name": "UI Render Target",
            "monitor_type": "http",
            "target": f"{local_http_server['base_url']}/ok",
            "check_ssl": False,
        },
    )
    assert created.status_code == 201
    mon_id = created.json()["id"]
    await auth_client.post(f"/api/monitors/{mon_id}/check")

    for path in ["/", f"/monitors/{mon_id}", "/incidents", "/settings", "/status"]:
        resp = await auth_client.get(path)
        assert resp.status_code == 200, f"Failed rendering {path}"
        assert "PulseWatch" in resp.text


@pytest.mark.asyncio
async def test_change_password_summary_csv_and_xss_escaping(
    client, auth_client, local_http_server
):
    # Global summary CSV export & XSS escaping in SSR templates
    xss_name = "<script>alert('xss')</script>"
    created = await auth_client.post(
        "/api/monitors",
        json={
            "name": xss_name,
            "monitor_type": "http",
            "target": f"{local_http_server['base_url']}/ok",
            "check_ssl": False,
        },
    )
    assert created.status_code == 201
    mon_id = created.json()["id"]
    await auth_client.post(f"/api/monitors/{mon_id}/check")

    summary_csv = await auth_client.get("/api/reports/summary.csv?period=24h")
    assert summary_csv.status_code == 200
    assert "sla_time_pct" in summary_csv.text
    assert xss_name in summary_csv.text

    # SSR pages escape monitor name safely (no raw <script> tag)
    status_html = (await client.get("/status")).text
    assert "<script>alert('xss')</script>" not in status_html
    assert "&lt;script&gt;" in status_html

    detail_html = (await auth_client.get(f"/monitors/{mon_id}")).text
    assert "<script>alert('xss')</script>" not in detail_html
    assert "&lt;script&gt;" in detail_html

    # Change password validation & re-login
    bad_change = await auth_client.post(
        "/api/auth/change-password",
        json={"current_password": "wrong", "new_password": "new-password-456"},
    )
    assert bad_change.status_code == 400

    ok_change = await auth_client.post(
        "/api/auth/change-password",
        json={"current_password": "test-password-123", "new_password": "new-password-456"},
    )
    assert ok_change.status_code == 200

    relogin = await client.post(
        "/api/auth/login",
        json={"username": "admin", "password": "new-password-456"},
    )
    assert relogin.status_code == 200


@pytest.mark.asyncio
async def test_summary_checks_telegram_form_login_and_seed(
    client, auth_client, test_app
):
    from app.seed import seed_demo_data

    # Seed demo data into DB and verify idempotence
    async with test_app.state.session_factory() as session:
        first = await seed_demo_data(session)
        second = await seed_demo_data(session)
        assert first is True
        assert second is False

    # Dashboard summary and checks list
    summary = await auth_client.get("/api/summary")
    assert summary.status_code == 200
    assert summary.json()["total"] == 4

    monitors = (await auth_client.get("/api/monitors")).json()
    first_id = monitors[0]["id"]
    checks = await auth_client.get(f"/api/monitors/{first_id}/checks?limit=10")
    assert checks.status_code == 200
    assert len(checks.json()) >= 10

    # Telegram channel creation, masking, and PATCH update
    tg = await auth_client.post(
        "/api/alerts/channels",
        json={
            "name": "Ops Telegram",
            "channel_type": "telegram",
            "config": {"bot_token": "123456:SECRET_TOKEN_VALUE", "chat_id": "-10012345"},
        },
    )
    assert tg.status_code == 201
    assert tg.json()["config_masked"]["bot_token"].startswith("123456...")
    tg_id = tg.json()["id"]

    patched_tg = await auth_client.patch(
        f"/api/alerts/channels/{tg_id}",
        json={"is_enabled": False, "name": "Ops Telegram Disabled"},
    )
    assert patched_tg.status_code == 200
    assert patched_tg.json()["is_enabled"] is False

    # Form-based login (failure and success) + logout
    bad_form = await client.post(
        "/login", data={"username": "admin", "password": "bad"}, follow_redirects=False
    )
    assert bad_form.status_code == 401

    ok_form = await client.post(
        "/login",
        data={"username": "admin", "password": "test-password-123"},
        follow_redirects=False,
    )
    assert ok_form.status_code == 303
    assert ok_form.headers["location"] == "/"

    logout_resp = await auth_client.post("/api/auth/logout")
    assert logout_resp.status_code == 200


@pytest.mark.asyncio
async def test_push_heartbeat_maintenance_headers_and_diagnostics(
    client, auth_client, local_http_server
):
    # Create monitor with masked custom header
    http_mon = await auth_client.post(
        "/api/monitors",
        json={
            "name": "Authed API",
            "monitor_type": "http",
            "target": f"{local_http_server['base_url']}/auth-header",
            "custom_headers": {"X-Api-Key": "secret-42"},
            "check_ssl": False,
        },
    )
    assert http_mon.status_code == 201
    assert http_mon.json()["custom_headers"]["X-Api-Key"] == "***"
    http_check = await auth_client.post(f"/api/monitors/{http_mon.json()['id']}/check")
    assert http_check.status_code == 200
    assert http_check.json()["check"]["status"] == "up"

    # Push / Heartbeat monitor
    push_mon = await auth_client.post(
        "/api/monitors",
        json={
            "name": "Nightly Backup Cron",
            "monitor_type": "push",
            "interval_seconds": 300,
        },
    )
    assert push_mon.status_code == 201
    push_id = push_mon.json()["id"]
    token = push_mon.json()["push_token"]
    assert token

    # Manual active check is rejected for passive push monitor
    bad_manual = await auth_client.post(f"/api/monitors/{push_id}/check")
    assert bad_manual.status_code == 400

    # Anonymous cron heartbeat sets status to UP
    hb = await client.post(f"/api/push/{token}")
    assert hb.status_code == 200
    assert hb.json()["status"] == "up"

    # Maintenance toggle & public status page
    maint = await auth_client.post(
        f"/api/monitors/{push_id}/maintenance", json={"minutes": 45}
    )
    assert maint.status_code == 200
    assert maint.json()["current_status"] == "maintenance"

    pub_status = await client.get("/api/status")
    assert pub_status.status_code == 200
    assert pub_status.json()["overall_status"] == "operational"

    clear_maint = await auth_client.post(
        f"/api/monitors/{push_id}/maintenance", json={"minutes": 0}
    )
    assert clear_maint.status_code == 200
    assert clear_maint.json()["maintenance_until"] is None

    # Diagnostics endpoint & /tools page
    diag = await auth_client.post(
        "/api/diagnose",
        json={"target": f"{local_http_server['base_url']}/ok"},
    )
    assert diag.status_code == 200
    assert diag.json()["http"]["status_code"] == 200

    tools_html = await auth_client.get("/tools")
    assert tools_html.status_code == 200
    assert "Диагностика" in tools_html.text


@pytest.mark.asyncio
async def test_svg_badge_and_monitors_export_import(client, auth_client, local_http_server):
    created = await auth_client.post(
        "/api/monitors",
        json={
            "name": "Badge Target",
            "monitor_type": "http",
            "target": f"{local_http_server['base_url']}/ok",
            "check_ssl": False,
        },
    )
    assert created.status_code == 201
    mon_id = created.json()["id"]
    await auth_client.post(f"/api/monitors/{mon_id}/check")

    badge = await client.get(f"/api/monitors/{mon_id}/badge.svg")
    assert badge.status_code == 200
    assert "image/svg+xml" in badge.headers["content-type"]
    assert "Badge Target" in badge.text
    assert "UP 100.0%" in badge.text

    exported = await auth_client.get("/api/monitors/export.json")
    assert exported.status_code == 200
    data = exported.json()
    assert len(data["monitors"]) == 1

    imported = await auth_client.post(
        "/api/monitors/import",
        json={
            "monitors": [
                data["monitors"][0],  # duplicate -> skipped
                {
                    "name": "Imported DNS",
                    "monitor_type": "dns",
                    "target": "localhost",
                    "interval_seconds": 120,
                },
            ]
        },
    )
    assert imported.status_code == 201
    assert imported.json() == {"created": 1, "skipped": 1, "total": 2}

    prune_resp = await auth_client.post("/api/system/prune")
    assert prune_resp.status_code == 200
    assert prune_resp.json()["deleted"] == 0
    assert prune_resp.json()["retention_days"] == 30


@pytest.mark.asyncio
async def test_background_scheduler_executes_checks(tmp_path: Path, local_http_server):
    settings = Settings(
        database_url=f"sqlite+aiosqlite:///{(tmp_path / 'sched.db').as_posix()}",
        secret_key="sched-secret",
        scheduler_tick_seconds=0.1,
        enable_scheduler=True,
    )
    app = create_app(settings)
    async with app.router.lifespan_context(app):
        async with app.state.session_factory() as session:
            mon = Monitor(
                name="Auto Checked",
                monitor_type="http",
                target=f"{local_http_server['base_url']}/ok",
                interval_seconds=10,
                check_ssl=False,
            )
            session.add(mon)
            await session.commit()
            await session.refresh(mon)
            mon_id = mon.id

        # Wait up to 3s for background scheduler to run initial check
        for _ in range(30):
            async with app.state.session_factory() as session:
                checks = (
                    await session.scalars(
                        select(CheckResult).where(CheckResult.monitor_id == mon_id)
                    )
                ).all()
                if checks:
                    assert checks[0].status == "up"
                    break
            await asyncio.sleep(0.1)
        else:
            pytest.fail("Background scheduler did not run check within timeout")

        # Health endpoint confirms scheduler is active
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as ac:
            health = await ac.get("/api/health")
            assert health.json()["scheduler_running"] is True
