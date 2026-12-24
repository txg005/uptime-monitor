import json
import socket
import ssl
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from app.models import Monitor
from app.services.checker import (
    check_dns,
    check_http,
    check_tcp,
    inspect_tls_certificate,
    inspect_tls_details,
    run_full_diagnostics,
)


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


@pytest.mark.asyncio
async def test_http_check_with_custom_headers(local_http_server):
    base = local_http_server["base_url"]
    mon = _make_http_monitor(
        target=f"{base}/auth-header",
        custom_headers_json=json.dumps({"X-Api-Key": "secret-42"}),
    )
    outcome = await check_http(mon)
    assert outcome.status == "up"
    assert outcome.status_code == 200


@pytest.mark.asyncio
async def test_dns_check_and_full_diagnostics(local_http_server):
    mon_ok = Monitor(
        id=4,
        name="DNS Localhost",
        monitor_type="dns",
        target="localhost",
        keyword="127.0.0.1",
        timeout_seconds=2.0,
    )
    ok_res = await check_dns(mon_ok)
    assert ok_res.status == "up"

    mon_mismatch = Monitor(
        id=5,
        name="DNS Mismatch",
        monitor_type="dns",
        target="localhost",
        keyword="8.8.8.8",
        timeout_seconds=2.0,
    )
    bad_res = await check_dns(mon_mismatch)
    assert bad_res.status == "down"

    diag = await run_full_diagnostics(f"{local_http_server['base_url']}/ok")
    assert diag["dns"]["ips"]
    assert diag["tcp"]["reachable"] is True
    assert diag["http"]["status_code"] == 200
    assert diag["tls"] is None
    assert diag["suggested_monitor"]["monitor_type"] == "http"


@pytest.mark.asyncio
async def test_http_json_path_assertion(local_http_server):
    base = local_http_server["base_url"]
    ok_mon = _make_http_monitor(
        target=f"{base}/json-health", keyword="json:db.healthy=true"
    )
    assert (await check_http(ok_mon)).status == "up"

    bad_mon = _make_http_monitor(
        target=f"{base}/json-health", keyword="json:status=degraded"
    )
    bad_res = await check_http(bad_mon)
    assert bad_res.status == "down"
    assert "JSON 'status'" in (bad_res.error_message or "")


@pytest.mark.asyncio
async def test_http_timeout(local_http_server):
    base = local_http_server["base_url"]
    mon = _make_http_monitor(target=f"{base}/very-slow", timeout_seconds=0.3)
    outcome = await check_http(mon)
    assert outcome.status == "down"
    assert "timed out" in (outcome.error_message or "").lower()


@pytest.mark.asyncio
async def test_tls_certificate_inspection_against_local_ssl_server(tmp_path: Path, monkeypatch):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "PulseWatch Test CA"),
            x509.NameAttribute(NameOID.COMMON_NAME, "localhost"),
        ]
    )
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_path = tmp_path / "cert.pem"
    key_path = tmp_path / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )

    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    sock.listen(5)
    port = sock.getsockname()[1]
    stop = threading.Event()

    def _serve():
        sock.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            try:
                with server_ctx.wrap_socket(conn, server_side=True) as sconn:
                    sconn.settimeout(0.5)
                    try:
                        sconn.recv(16)
                    except OSError:
                        pass
            except OSError:
                pass

    thread = threading.Thread(target=_serve, daemon=True)
    thread.start()

    client_ctx = ssl.create_default_context(cafile=str(cert_path))
    monkeypatch.setattr(ssl, "create_default_context", lambda: client_ctx)

    try:
        details = await inspect_tls_details("localhost", port=port, timeout=3.0)
        assert details["error"] is None
        assert details["subject_cn"] == "localhost"
        assert details["issuer"] == "PulseWatch Test CA"
        assert "localhost" in details["san"]
        assert 28 <= details["days_remaining"] <= 30

        days, exp = await inspect_tls_certificate("localhost", port=port, timeout=3.0)
        assert days is not None and 28 <= days <= 30
        assert exp is not None
    finally:
        stop.set()
        sock.close()
        thread.join(timeout=2)
