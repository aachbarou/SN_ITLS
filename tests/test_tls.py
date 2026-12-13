from __future__ import annotations

import socket
import ssl
import subprocess
import threading
from pathlib import Path

import pytest

from sni_scanner.tls_analysis import certificate_hostname_match, decode_der_certificate, tls_handshake


class _TLSServer:
    def __init__(self, cert: Path, key: Path) -> None:
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(cert, key)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(10)
        self.sock.settimeout(0.5)
        self.port = self.sock.getsockname()[1]
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self) -> None:
        while not self.stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except (socket.timeout, OSError):
                continue
            try:
                with self.context.wrap_socket(conn, server_side=True) as tls:
                    tls.recv(1)
            except (ssl.SSLError, OSError):
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

    def close(self) -> None:
        self.stop.set()
        self.sock.close()
        self.thread.join(timeout=2)


@pytest.fixture()
def tls_server(tmp_path: Path) -> _TLSServer:
    cert = tmp_path / "cert.pem"
    key = tmp_path / "key.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            "-days",
            "1",
            "-subj",
            "/CN=example.test",
            "-addext",
            "subjectAltName=DNS:example.test,DNS:*.example.test",
        ],
        check=True,
        capture_output=True,
    )
    server = _TLSServer(cert, key)
    try:
        yield server
    finally:
        server.close()


def test_tls_handshake_extracts_certificate(tls_server: _TLSServer) -> None:
    result = tls_handshake("127.0.0.1", tls_server.port, "example.test", timeout=2.0, verify=False)
    assert result.success is True
    assert result.tls_version in {"TLSv1.2", "TLSv1.3"}
    assert result.certificate is not None
    assert "example.test" in result.certificate.subject
    assert result.hostname_match is True
    assert result.certificate_verified is False


def test_tls_hostname_mismatch_is_detected(tls_server: _TLSServer) -> None:
    result = tls_handshake("127.0.0.1", tls_server.port, "other.test", timeout=2.0, verify=False)
    assert result.success is True
    assert result.hostname_match is False
    assert result.mismatch_reason


def test_self_signed_verification_failure_still_collects_diagnostics(tls_server: _TLSServer) -> None:
    result = tls_handshake("127.0.0.1", tls_server.port, "example.test", timeout=2.0, verify=True)
    assert result.success is True
    assert result.certificate is not None
    assert result.certificate_verified is False
    assert result.verification_error


def test_tls_versions_can_be_required(tls_server: _TLSServer) -> None:
    result = tls_handshake(
        "127.0.0.1", tls_server.port, "example.test", timeout=2.0, verify=False, tls_version="1.2"
    )
    assert result.success is True
    assert result.tls_version == "TLSv1.2"


def test_decode_invalid_der_still_reports_fingerprint() -> None:
    assert certificate_hostname_match(None, None) == (None, None)
    assert decode_der_certificate(b"not-a-certificate").sha256 is not None
