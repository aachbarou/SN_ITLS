from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from sni_scanner.http_analysis import check_http


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802 - stdlib API
        if self.path == "/":
            self.send_response(302)
            self.send_header("Location", "/final")
            self.end_headers()
            return
        if self.path == "/cross":
            self.send_response(302)
            self.send_header("Location", "http://example.invalid/final")
            self.end_headers()
            return
        if self.path == "/loop":
            self.send_response(302)
            self.send_header("Location", "/loop")
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Server", "test-server")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, format: str, *args: object) -> None:
        return


@pytest.fixture()
def http_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_follows_same_site_redirect(http_server: ThreadingHTTPServer) -> None:
    result = check_http(
        "127.0.0.1",
        scheme="http",
        port=http_server.server_port,
        follow="same-site",
        timeout=2.0,
    )
    assert result.status_code == 200
    assert "test-server" in (result.server or "")
    assert len(result.redirect_chain) == 2
    assert result.redirect_chain[0].followed is True


def test_blocks_cross_site_redirect_by_default(http_server: ThreadingHTTPServer) -> None:
    result = check_http(
        "127.0.0.1",
        scheme="http",
        port=http_server.server_port,
        path="/cross",
        follow="same-site",
        timeout=2.0,
    )
    assert result.status_code == 302
    assert result.redirect_chain[-1].followed is False
    assert "cross-site" in (result.redirect_chain[-1].blocked_reason or "")


def test_redirects_can_be_disabled(http_server: ThreadingHTTPServer) -> None:
    result = check_http(
        "127.0.0.1",
        scheme="http",
        port=http_server.server_port,
        follow="none",
        timeout=2.0,
    )
    assert result.status_code == 302
    assert len(result.redirect_chain) == 1
    assert result.redirect_chain[0].blocked_reason == "redirects disabled"
