"""Reproducible concurrency & API load benchmark for PulseWatch (Section 4.5)."""

import asyncio
import math
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.config import Settings  # noqa: E402
from app.main import create_app  # noqa: E402
from app.models import Monitor  # noqa: E402
from app.services.monitor_engine import run_single_check  # noqa: E402


class _BenchHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def do_GET(self):
        body = b'{"status":"ok"}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _p95(values: list[float]) -> float:
    s = sorted(values)
    idx = max(0, math.ceil(0.95 * len(s)) - 1)
    return s[idx]


async def main() -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _BenchHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmpdir:
            db_path = Path(tmpdir) / "bench.db"
            settings = Settings(
                database_url=f"sqlite+aiosqlite:///{db_path.as_posix()}",
                secret_key="bench-secret",
                enable_scheduler=False,
            )
            app = create_app(settings)

            async with app.router.lifespan_context(app):
                async with app.state.session_factory() as session:
                    monitors = [
                        Monitor(
                            name=f"Service-{i}",
                            monitor_type="http",
                            target=f"http://127.0.0.1:{port}/health",
                            check_ssl=False,
                        )
                        for i in range(25)
                    ]
                    session.add_all(monitors)
                    await session.commit()
                    monitor_ids = [m.id for m in monitors]

                # 1. Concurrent probe execution (50 probes, max concurrency 20, shared client)
                sem = asyncio.Semaphore(20)
                probe_latencies: list[float] = []
                probe_errors = 0

                async with httpx.AsyncClient() as shared_client:

                    async def _probe(mid: int) -> None:
                        nonlocal probe_errors
                        t0 = time.perf_counter()
                        async with sem:
                            res = await run_single_check(
                                app.state.session_factory, mid, http_client=shared_client
                            )
                        dt_ms = (time.perf_counter() - t0) * 1000
                        probe_latencies.append(dt_ms)
                        if res is None or res[1].status != "up":
                            probe_errors += 1

                    probe_start = time.perf_counter()
                    await asyncio.gather(*[_probe(mid) for mid in (monitor_ids * 2)])
                    probe_total_s = time.perf_counter() - probe_start

                # 2. API throughput benchmark (200 concurrent/batched GET /api/status)
                transport = httpx.ASGITransport(app=app)
                api_latencies: list[float] = []
                api_errors = 0

                async with httpx.AsyncClient(
                    transport=transport, base_url="http://bench"
                ) as api_client:
                    api_sem = asyncio.Semaphore(25)

                    async def _hit_api() -> None:
                        nonlocal api_errors
                        t0 = time.perf_counter()
                        async with api_sem:
                            resp = await api_client.get("/api/status")
                        api_latencies.append((time.perf_counter() - t0) * 1000)
                        if resp.status_code != 200:
                            api_errors += 1

                    api_start = time.perf_counter()
                    await asyncio.gather(*[_hit_api() for _ in range(200)])
                    api_total_s = time.perf_counter() - api_start

                print("=== PulseWatch Load Benchmark ===")
                print(
                    f"Probes (50 concurrent, sem=20): "
                    f"total={probe_total_s:.3f}s, "
                    f"throughput={50 / probe_total_s:.1f} checks/s, "
                    f"avg={sum(probe_latencies) / len(probe_latencies):.2f}ms, "
                    f"p95={_p95(probe_latencies):.2f}ms, "
                    f"max={max(probe_latencies):.2f}ms, "
                    f"errors={probe_errors}"
                )
                print(
                    f"API GET /api/status (200 requests, conc=25): "
                    f"total={api_total_s:.3f}s, "
                    f"throughput={200 / api_total_s:.1f} req/s, "
                    f"avg={sum(api_latencies) / len(api_latencies):.2f}ms, "
                    f"p95={_p95(api_latencies):.2f}ms, "
                    f"max={max(api_latencies):.2f}ms, "
                    f"errors={api_errors}"
                )
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    asyncio.run(main())
