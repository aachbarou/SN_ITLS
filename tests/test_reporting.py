from __future__ import annotations

import csv
import io
import json

from sni_scanner.models import (
    CDNResult,
    CertificateInfo,
    DNSRecord,
    DNSResult,
    HTTPResult,
    PortResult,
    TLSResult,
    TargetResult,
)
from sni_scanner.reporting import build_report, render_csv, render_html, render_json, render_text


def _target() -> TargetResult:
    dns = DNSResult(
        hostname="example.com",
        records=[DNSRecord("example.com", "A", "104.16.0.1", ttl=300, resolver="system")],
        ipv4=["104.16.0.1"],
        total_elapsed_ms=12.5,
    )
    return TargetResult(
        target="example.com",
        target_type="domain",
        timestamp="2026-01-01T00:00:00+00:00",
        resolved_ips={"ipv4": ["104.16.0.1"], "ipv6": []},
        dns=dns,
        ports=[PortResult("104.16.0.1", 443, "open", 10.0)],
        tcp_connectivity={"open": 1, "closed": 0, "filtered": 0, "timeout": 0, "total": 1},
        tls=[
            TLSResult(
                ip="104.16.0.1",
                port=443,
                sni="example.com",
                success=True,
                tls_version="TLSv1.3",
                certificate=CertificateInfo(subject="CN=example.com", issuer="Test CA", not_after="2027-01-01"),
                certificate_verified=True,
                hostname_match=True,
            )
        ],
        http=[HTTPResult(url="https://example.com", status_code=200, headers={"server": "test"})],
        cdn=CDNResult(provider="Cloudflare", detected=True, confidence=0.9, methods=["cname"]),
        sni_hostname="example.com",
        latencies={"dns_ms": 12.5, "tcp_min_open_ms": 10.0},
        detection_confidence=0.9,
        diagnostic_conclusion="reachable",
        notes=["unsafe <script>alert(1)</script>"],
    )


def test_json_report_round_trip() -> None:
    report = build_report("full", "2026-01-01T00:00:00+00:00", [_target()])
    data = json.loads(render_json(report))
    assert data["targets"][0]["target"] == "example.com"
    assert data["targets"][0]["cdn"]["provider"] == "Cloudflare"
    assert data["summary"]["reachable"] == 1


def test_csv_report_has_required_columns() -> None:
    report = build_report("full", "2026-01-01T00:00:00+00:00", [_target()])
    rows = list(csv.DictReader(io.StringIO(render_csv(report))))
    assert rows[0]["cdn_provider"] == "Cloudflare"
    assert rows[0]["http_status"] == "200"
    assert rows[0]["diagnostic_conclusion"] == "reachable"
    assert "cert_issuer" in rows[0]


def test_html_report_escapes_untrusted_values() -> None:
    report = build_report("full", "2026-01-01T00:00:00+00:00", [_target()])
    rendered = render_html(report)
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in rendered
    assert "<script>alert(1)</script>" not in rendered
    assert "Cloudflare" in rendered


def test_text_report_contains_summary() -> None:
    report = build_report("full", "2026-01-01T00:00:00+00:00", [_target()])
    rendered = render_text(report)
    assert "Provider: Cloudflare" in rendered
    assert "Conclusion: reachable" in rendered
