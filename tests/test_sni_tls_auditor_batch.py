"""Network-free tests for batch HTTPS/TLS checks and CSV output."""

from __future__ import annotations

import csv
import io
import socket
import ssl

from sni_tls_auditor import cli
from sni_tls_auditor.batch import (
    CSV_FIELDS,
    BatchResult,
    check_https,
    read_targets,
    write_csv,
)
from sni_tls_auditor.models import CertificateInfo


CERT = CertificateInfo(subject="CN=example.test", subject_cn="example.test", sha256="aa" * 32)


class FakeRawSocket:
    def __init__(self) -> None:
        self.connected_to: tuple[str, int] | None = None
        self.timeout: float | None = None
        self.closed = False

    def settimeout(self, timeout: float) -> None:
        self.timeout = timeout

    def connect(self, address: tuple[str, int]) -> None:
        self.connected_to = address

    def close(self) -> None:
        self.closed = True


class FakeTlsSocket:
    def __init__(self, response: bytes = b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n") -> None:
        self._response = response
        self.sent = b""
        self.timeout: float | None = None
        self.closed = False

    def settimeout(self, timeout: float) -> None:
        self.timeout = timeout

    def version(self) -> str:
        return "TLSv1.3"

    def getpeercert(self, binary_form: bool = False) -> bytes | dict[str, object]:
        return b"fake-der" if binary_form else {}

    def sendall(self, data: bytes) -> None:
        self.sent += data

    def makefile(self, mode: str) -> io.BytesIO:
        return io.BytesIO(self._response)

    def close(self) -> None:
        self.closed = True


class FakeContext:
    def __init__(self, tls_socket: FakeTlsSocket, fail: bool = False) -> None:
        self.tls_socket = tls_socket
        self.fail = fail
        self.server_hostname: str | None = None

    def wrap_socket(self, raw: FakeRawSocket, server_hostname: str | None = None) -> FakeTlsSocket:
        self.server_hostname = server_hostname
        if self.fail:
            raise ssl.SSLError("simulated handshake failure")
        return self.tls_socket


def _resolver(host: str, port: int, *, type: int = socket.SOCK_STREAM):
    assert host == "example.test"
    assert port == 443
    assert type == socket.SOCK_STREAM
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.10", 443))]


def test_read_targets_skips_empty_lines_and_comments(tmp_path) -> None:
    path = tmp_path / "targets.txt"
    path.write_text("example.test\n\n# comment\n  other.test  \n", encoding="utf-8")

    assert read_targets(path) == ["example.test", "other.test"]


def test_check_https_uses_custom_sni_and_http_host_separately() -> None:
    raw = FakeRawSocket()
    tls = FakeTlsSocket()
    context = FakeContext(tls)
    captured: dict[str, object] = {}

    def context_factory(verify_tls: bool):
        captured["verify_tls"] = verify_tls
        return context

    result = check_https(
        "example.test",
        "custom.test",
        timeout=1.0,
        verify_tls=False,
        resolver=_resolver,
        socket_factory=lambda family, socktype, proto: raw,
        context_factory=context_factory,
        certificate_decoder=lambda der: CERT,
    )

    assert result.domain == "example.test"
    assert result.sni_used == "custom.test"
    assert result.resolved_ip == "192.0.2.10"
    assert result.tls_status == "success"
    assert result.tls_version == "TLSv1.3"
    assert result.response_code == 204
    assert result.certificate_subject == "CN=example.test"
    assert context.server_hostname == "custom.test"
    assert b"Host: example.test\r\n" in tls.sent
    assert captured["verify_tls"] is False


def test_check_https_records_handshake_failure() -> None:
    raw = FakeRawSocket()
    tls = FakeTlsSocket()
    context = FakeContext(tls, fail=True)

    result = check_https(
        "example.test",
        timeout=1.0,
        resolver=_resolver,
        socket_factory=lambda family, socktype, proto: raw,
        context_factory=lambda verify_tls: context,
        certificate_decoder=lambda der: CERT,
    )

    assert result.tls_status == "failure"
    assert result.resolved_ip == "192.0.2.10"
    assert "TLS handshake failed" in result.error


def test_write_csv_uses_exact_requested_columns(tmp_path) -> None:
    path = tmp_path / "results.csv"
    result = BatchResult(
        domain="example.test",
        sni_used="custom.test",
        resolved_ip="192.0.2.10",
        tls_status="success",
        tls_version="TLSv1.3",
        response_code=200,
        timestamp="2026-12-15T00:00:00+00:00",
    )

    write_csv([result], path)

    with path.open(newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        rows = list(reader)

    assert reader.fieldnames == list(CSV_FIELDS)
    assert rows == [
        {
            "domain": "example.test",
            "sni_used": "custom.test",
            "resolved_ip": "192.0.2.10",
            "tls_status": "success",
            "tls_version": "TLSv1.3",
            "response_code": "200",
            "timestamp": "2026-12-15T00:00:00+00:00",
        }
    ]


def test_cli_batch_mode_reads_targets_and_writes_csv(monkeypatch, tmp_path, capsys) -> None:
    targets = tmp_path / "targets.txt"
    targets.write_text("example.test\n\nother.test\n", encoding="utf-8")
    output = tmp_path / "results.csv"

    def fake_check_https(domain, sni=None, *, timeout=5.0, verify_tls=False):
        return BatchResult(
            domain=domain,
            sni_used=sni or domain,
            resolved_ip="192.0.2.10",
            tls_status="success",
            tls_version="TLSv1.3",
            response_code=200,
            timestamp="2026-12-15T00:00:00+00:00",
            certificate_subject="CN=example.test",
        )

    monkeypatch.setattr(cli, "check_https", fake_check_https)
    rc = cli.main(
        [
            "--authorized",
            "--targets-file",
            str(targets),
            "--sni",
            "custom.test",
            "--csv-output",
            str(output),
            "--rate-limit",
            "0",
        ]
    )

    captured = capsys.readouterr()
    assert rc == 0
    assert "HTTPS/TLS BATCH RESULTS" in captured.out
    assert "certificate_subject=CN=example.test" in captured.out
    assert "AUTHORIZED TARGETS ONLY" in captured.err
    assert "CSV written to" in captured.err

    with output.open(newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    assert [row["domain"] for row in rows] == ["example.test", "other.test"]
    assert {row["sni_used"] for row in rows} == {"custom.test"}
