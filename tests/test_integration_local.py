import asyncio
import http.server
import socket
import socketserver
import threading
from contextlib import closing
from typing import Iterator

import pytest

from netsnoop.net.http import http_inspect
from netsnoop.net.scan import scan_ports


class _SimpleHandler(http.server.BaseHTTPRequestHandler):
    def do_HEAD(self):  # noqa: N802 - required by BaseHTTPRequestHandler
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()

    def do_GET(self):  # noqa: N802 - required by BaseHTTPRequestHandler
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/")
            self.end_headers()
            return

        body = b"ok"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):  # pragma: no cover - silence noisy server logs
        return


def _find_free_port() -> int:
    with closing(socket.socket(socket.AF_INET, socket.SOCK_STREAM)) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@pytest.fixture(scope="module")
def http_server() -> Iterator[str]:
    port = _find_free_port()
    server = socketserver.TCPServer(("127.0.0.1", port), _SimpleHandler)
    server.allow_reuse_address = True

    thread = threading.Thread(target=server.serve_forever)
    thread.daemon = True
    thread.start()

    yield f"http://127.0.0.1:{port}"

    server.shutdown()
    server.server_close()
    thread.join()


def test_http_inspect_handles_redirects(http_server: str):
    report = http_inspect(f"{http_server}/redirect", method="GET", timeout=2.0)

    assert report.error is None
    assert report.hops[-1].status == 200
    assert report.hops[0].status == 302


def test_scan_ports_detects_open_port():
    async def _run() -> tuple[dict[int, str], int]:
        async def handle_echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
            data = await reader.read(1024)
            writer.write(data)
            await writer.drain()
            writer.close()

        server = await asyncio.start_server(handle_echo, "127.0.0.1", 0)
        host, port = server.sockets[0].getsockname()[:2]
        report = await scan_ports(host, ports=[port, port + 1], timeout=0.5, concurrency=2)
        server.close()
        await server.wait_closed()
        statuses = {finding.port: finding.status for finding in report.findings}
        return statuses, port

    statuses, open_port = asyncio.run(_run())
    assert statuses[open_port] == "open"
    assert statuses[open_port + 1] in {"closed", "filtered"}
