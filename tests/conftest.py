import json
import socket
import threading
import time
from collections.abc import AsyncIterator, Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import httpx
import pytest
import pytest_asyncio

from app.config import Settings
from app.main import create_app


class _TestHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True


def _make_handler(received_webhooks: list[dict], dynamic_state: dict):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def do_GET(self):
            if self.path == "/ok":
                body = b'{"status":"healthy","service":"pulsewatch-test"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/slow":
                time.sleep(0.18)
                body = b"slow-ok"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/very-slow":
                time.sleep(1.3)
                body = b"too-late"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/bad-body":
                body = b"maintenance mode"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/json-health":
                body = b'{"status":"ok","db":{"healthy":true}}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/auth-header":
                if self.headers.get("X-Api-Key") == "secret-42":
                    body = b"authorized"
                    self.send_response(200)
                else:
                    body = b"unauthorized"
                    self.send_response(401)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/dynamic":
                code = dynamic_state.get("code", 200)
                body = b"dynamic-ok" if code == 200 else b"service unavailable"
                self.send_response(code)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                self.send_response(503)
                self.end_headers()
                self.wfile.write(b"unavailable")

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length else b"{}"
            try:
                received_webhooks.append(json.loads(raw.decode("utf-8")))
            except json.JSONDecodeError:
                received_webhooks.append({"raw": raw.decode("utf-8", errors="replace")})
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")

    return Handler


@pytest.fixture()
def local_http_server() -> Iterator[dict]:
    webhooks: list[dict] = []
    dynamic_state = {"code": 200}
    server = _TestHTTPServer(("127.0.0.1", 0), _make_handler(webhooks, dynamic_state))
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield {
            "base_url": f"http://127.0.0.1:{port}",
            "port": port,
            "webhooks": webhooks,
            "dynamic_state": dynamic_state,
        }
    finally:
        server.shutdown()
        server.server_close()


@pytest.fixture()
def local_tcp_server() -> Iterator[tuple[str, int]]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    sock.listen(5)
    port = sock.getsockname()[1]
    stop = threading.Event()

    def _accept_loop():
        sock.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = sock.accept()
                conn.close()
            except TimeoutError:
                continue
            except OSError:
                break

    thread = threading.Thread(target=_accept_loop, daemon=True)
    thread.start()
    try:
        yield "127.0.0.1", port
    finally:
        stop.set()
        sock.close()


@pytest.fixture()
def unused_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest_asyncio.fixture()
async def test_app(tmp_path: Path) -> AsyncIterator:
    db_file = tmp_path / "test_uptime.db"
    settings = Settings(
        database_url=f"sqlite+aiosqlite:///{db_file.as_posix()}",
        secret_key="test-secret-key",
        admin_username="admin",
        admin_password="test-password-123",
        enable_scheduler=False,
    )
    app = create_app(settings)
    # Manually run startup/shutdown via LifespanManager-compatible context
    async with app.router.lifespan_context(app):
        yield app


@pytest_asyncio.fixture()
async def client(test_app) -> AsyncIterator[httpx.AsyncClient]:
    transport = httpx.ASGITransport(app=test_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac


@pytest_asyncio.fixture()
async def auth_client(test_app) -> AsyncIterator[httpx.AsyncClient]:
    transport = httpx.ASGITransport(app=test_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as ac:
        resp = await ac.post(
            "/api/auth/login",
            json={"username": "admin", "password": "test-password-123"},
        )
        assert resp.status_code == 200
        yield ac
