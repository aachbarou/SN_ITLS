from __future__ import annotations

from sni_scanner.cdn import identify_cdn
from sni_scanner.cloudflare import CloudflareRanges
from sni_scanner.models import ASNInfo, CertificateInfo, DNSResult, HTTPResult, TLSResult


def _dns(cnames: list[str] | None = None, ns: list[str] | None = None) -> DNSResult:
    return DNSResult(hostname="example.com", cnames=cnames or [], ns=ns or [])


def test_cname_identifies_cloudflare() -> None:
    result = identify_cdn(
        hostname="example.com",
        dns=_dns(cnames=["site.cloudflare.net"]),
    )
    assert result.detected is True
    assert result.provider == "Cloudflare"
    assert "cname" in result.methods
    assert result.confidence_label in {"medium", "high"}


def test_asn_alone_does_not_identify_cloudflare() -> None:
    result = identify_cdn(
        hostname="example.com",
        dns=_dns(),
        asn_infos=[ASNInfo(ip="104.16.0.1", asns=["13335"], as_name="CLOUDFLARENET")],
    )
    assert result.detected is False
    assert result.provider == "Unknown"
    assert result.confidence <= 0.35


def test_official_range_alone_does_not_identify_cloudflare() -> None:
    ranges = CloudflareRanges(ipv4=["104.16.0.0/13"], ipv6=["2606:4700::/32"])
    result = identify_cdn(
        hostname="example.com",
        dns=_dns(),
        asn_infos=[ASNInfo(ip="104.16.0.1", asns=[])],
        ranges=ranges,
    )
    assert result.detected is False
    assert result.provider == "Unknown"
    assert result.cloudflare is not None
    assert result.cloudflare["any_ip_in_official_ranges"] is True


def test_strong_http_header_identifies_cloudfront() -> None:
    result = identify_cdn(
        hostname="example.com",
        dns=_dns(),
        http_results=[HTTPResult(url="https://example.com", headers={"x-amz-cf-id": "abc"})],
    )
    assert result.detected is True
    assert result.provider == "Amazon CloudFront"
    assert "http_header" in result.methods


def test_cloudflare_session_details_are_reported() -> None:
    result = identify_cdn(
        hostname="example.com",
        dns=_dns(ns=["elliott.ns.cloudflare.com"]),
        http_results=[HTTPResult(url="https://example.com", headers={"cf-ray": "abc-CDG"})],
        tls_results=[
            TLSResult(
                ip="104.16.0.1",
                port=443,
                sni="example.com",
                success=True,
                certificate=CertificateInfo(issuer="Cloudflare TLS Issuing ECC CA 3"),
            )
        ],
    )
    assert result.provider == "Cloudflare"
    assert result.cloudflare is not None
    assert result.cloudflare["http_header_cloudflare"] is True
    assert result.cloudflare["tls_handshake_ok"] is True
    assert result.confidence_label in {"medium", "high"}


def test_no_signals_returns_unknown() -> None:
    result = identify_cdn(hostname="example.com", dns=_dns())
    assert result.provider == "Unknown"
    assert result.detected is False
    assert result.confidence == 0.0
