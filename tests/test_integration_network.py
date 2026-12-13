from __future__ import annotations

import os

import pytest

from sni_scanner.dns_analysis import DNSAnalyzer
from sni_scanner.http_analysis import check_http
from sni_scanner.tls_analysis import tls_handshake


pytestmark = pytest.mark.skipif(
    os.environ.get("SNI_SCANNER_INTEGRATION") != "1",
    reason="set SNI_SCANNER_INTEGRATION=1 to run light public-network integration tests",
)


def test_public_dns_example_com() -> None:
    result = DNSAnalyzer(timeout=5.0).analyze("example.com")
    assert result.ipv4 or result.ipv6
    assert any(record.record_type == "A" for record in result.records)


def test_public_tls_and_http_example_com() -> None:
    dns = DNSAnalyzer(timeout=5.0).analyze("example.com")
    ip = dns.ipv4[0]
    tls = tls_handshake(ip, 443, "example.com", timeout=8.0, verify=True)
    assert tls.success is True
    assert tls.certificate is not None
    assert tls.hostname_match is True
    http = check_http("example.com", scheme="https", ip=ip, timeout=8.0)
    assert http.status_code is not None
