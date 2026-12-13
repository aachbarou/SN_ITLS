from __future__ import annotations

import socket

from sni_scanner.port_scan import scan_ports, summarize_tcp


def _free_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def test_scan_open_and_closed_ports() -> None:
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(5)
    open_port = listener.getsockname()[1]
    closed_port = _free_port()
    try:
        results = scan_ports(["127.0.0.1"], [open_port, closed_port], timeout=1.0, concurrency=4)
    finally:
        listener.close()
    statuses = {row.port: row.status for row in results}
    assert statuses[open_port] == "open"
    assert statuses[closed_port] in {"closed", "filtered"}
    summary = summarize_tcp(results)
    assert summary["open"] == 1
    assert summary["reachable"] is True
