"""Coordinate DNS, TCP, ASN, TLS, HTTP, and CDN analysis for a target."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Iterable

from .asn import ASNLookup
from .cdn import identify_cdn
from .cloudflare import CloudflareRanges
from .config import (
    DEFAULT_CONCURRENCY,
    DEFAULT_DNS_TIMEOUT,
    DEFAULT_HTTP_TIMEOUT,
    DEFAULT_MAX_IPS,
    DEFAULT_MAX_REDIRECTS,
    DEFAULT_PORTS,
    DEFAULT_RETRIES,
    DEFAULT_TCP_TIMEOUT,
)
from .dns_analysis import DNSAnalyzer
from .events import EventSink, emit_event
from .http_analysis import check_http
from .models import DNSResult, TargetResult
from .port_scan import scan_ports, summarize_tcp
from .tls_analysis import tls_handshake_versions
from .utils import classify_reachability, utc_now_iso, validate_target

LOG = logging.getLogger(__name__)


@dataclass
class AnalysisOptions:
    ports: list[int] = field(default_factory=lambda: list(DEFAULT_PORTS))
    tcp_timeout: float = DEFAULT_TCP_TIMEOUT
    dns_timeout: float = DEFAULT_DNS_TIMEOUT
    http_timeout: float = DEFAULT_HTTP_TIMEOUT
    concurrency: int = DEFAULT_CONCURRENCY
    retries: int = DEFAULT_RETRIES
    resolvers: list[str] = field(default_factory=list)
    max_ips: int = DEFAULT_MAX_IPS
    tls_ports: list[int] = field(default_factory=lambda: [443])
    tls_versions: list[str] = field(default_factory=lambda: ["auto"])
    verify_tls: bool = True
    follow_redirects: str = "same-site"
    max_redirects: int = DEFAULT_MAX_REDIRECTS
    rdap: bool = False
    ip_override: str | None = None
    sni: str | None = None
    check_http_plain: bool = True
    https_port: int = 443
    http_port: int = 80


def _limit_ips(ipv4: Iterable[str], ipv6: Iterable[str], maximum: int) -> tuple[list[str], list[str]]:
    v4 = list(dict.fromkeys(ipv4))[: max(1, maximum)]
    v6 = list(dict.fromkeys(ipv6))[: max(1, maximum)]
    return v4, v6


def _dns_blocked(dns: DNSResult | None) -> bool:
    if dns is None:
        return False
    if dns.resolved_ips:
        return False
    return bool(dns.errors) or dns.hostname not in {record.name for record in dns.records}


def _conclusion_from_tls_http(
    tls_results: list,
    http_results: list,
    dns_failed: bool,
) -> str:
    if dns_failed:
        return "inconclusive"
    if any(result.success for result in tls_results):
        return "reachable"
    if any(result.status_code is not None for result in http_results):
        return "reachable"
    if tls_results or http_results:
        return "unreachable"
    return "inconclusive"


def analyze_target(
    target: str,
    mode: str,
    options: AnalysisOptions,
    *,
    asn_lookup: ASNLookup | None = None,
    ranges: CloudflareRanges | None = None,
    event_sink: EventSink | None = None,
) -> TargetResult:
    normalized, target_type = validate_target(target)
    emit_event(
        event_sink,
        "TARGET",
        f"Starting {mode} analysis",
        target=normalized,
        phase="start",
        progress=0.0,
    )
    try:
        result = _analyze_target(
            normalized,
            target_type,
            mode,
            options,
            asn_lookup=asn_lookup,
            ranges=ranges,
            event_sink=event_sink,
        )
    except Exception as exc:
        emit_event(
            event_sink,
            "TARGET",
            f"Analysis failed: {type(exc).__name__}: {exc}",
            target=normalized,
            level="error",
            phase="error",
            progress=100.0,
        )
        raise
    emit_event(
        event_sink,
        "TARGET",
        f"Analysis complete: {result.diagnostic_conclusion}",
        target=normalized,
        level="success" if result.diagnostic_conclusion == "reachable" else "warning",
        phase="complete",
        progress=100.0,
        data={"conclusion": result.diagnostic_conclusion},
    )
    return result


def _mode_modules(mode: str) -> list[str]:
    return {
        "dns": ["DNS"],
        "scan": ["DNS", "TCP"],
        "ports": ["DNS", "TCP"],
        "tls": ["DNS", "TLS"],
        "http": ["DNS", "HTTP"],
        "cdn": ["DNS", "ASN", "TLS", "HTTP", "CDN"],
        "full": ["DNS", "ASN", "TCP", "TLS", "HTTP", "CDN"],
        "iam": ["DNS", "ASN", "TCP", "TLS", "HTTP", "CDN"],
    }.get(mode, ["DNS"])


def _analyze_target(
    normalized: str,
    target_type: str,
    mode: str,
    options: AnalysisOptions,
    *,
    asn_lookup: ASNLookup | None,
    ranges: CloudflareRanges | None,
    event_sink: EventSink | None,
) -> TargetResult:
    timestamp = utc_now_iso()
    result = TargetResult(target=normalized, target_type=target_type, timestamp=timestamp)
    modules = _mode_modules(mode)
    completed_modules = 0

    def stage_complete(module: str, detail: str, level: str = "success") -> None:
        nonlocal completed_modules
        completed_modules += 1
        progress = (completed_modules / max(1, len(modules))) * 100.0
        emit_event(
            event_sink,
            "TARGET",
            f"{module} stage complete: {detail}",
            target=normalized,
            level=level,
            phase="progress",
            progress=progress,
        )

    dns: DNSResult | None = None
    if target_type == "domain":
        analyzer = DNSAnalyzer(options.resolvers, timeout=options.dns_timeout)
        dns = analyzer.analyze(normalized, event_sink=event_sink)
        result.dns = dns
    else:
        dns = DNSResult(hostname=normalized, note="literal IP target; DNS queries skipped")
        if ":" in normalized:
            dns.ipv6.append(normalized)
        else:
            dns.ipv4.append(normalized)
        result.dns = dns

    ipv4, ipv6 = _limit_ips(dns.ipv4, dns.ipv6, options.max_ips)
    if options.ip_override:
        override = validate_target(options.ip_override)
        if override[1] != "ip":
            raise ValueError(f"IP override is not an IP address: {options.ip_override!r}")
        if ":" in override[0]:
            ipv4 = []
            ipv6 = [override[0]]
        else:
            ipv4 = [override[0]]
            ipv6 = []
        result.notes.append(f"Explicit IP override used for network tests: {override[0]}")
    result.resolved_ips = {"ipv4": ipv4, "ipv6": ipv6}
    ips = [*ipv4, *ipv6]
    dns_failed = target_type == "domain" and not ips
    if dns_failed:
        result.notes.append("DNS resolution returned no A or AAAA addresses.")
    stage_complete(
        "DNS",
        f"{len(ipv4)} IPv4 and {len(ipv6)} IPv6 address(es)" if ips else "no A/AAAA addresses",
        level="success" if ips else "warning",
    )

    if mode in {"cdn", "full", "iam"}:
        lookup = asn_lookup or ASNLookup(timeout=options.dns_timeout)
        emit_event(
            event_sink,
            "ASN",
            f"Looking up ASN and allocation data for {len(ips)} address(es)",
            target=normalized,
            phase="start",
        )
        for ip in ips:
            info = lookup.lookup(ip, rdap=options.rdap)
            result.asn.append(info)
            if info.asns:
                asns = ", ".join(f"AS{value}" for value in info.asns)
                emit_event(
                    event_sink,
                    "ASN",
                    f"{ip}: {asns}" + (f" ({info.as_name})" if info.as_name else ""),
                    target=normalized,
                    level="success" if not info.error else "warning",
                )
            else:
                emit_event(
                    event_sink,
                    "ASN",
                    f"{ip}: no ASN result" + (f" — {info.error}" if info.error else ""),
                    target=normalized,
                    level="warning",
                )
        stage_complete("ASN", f"{len(result.asn)} address(es) checked")

    if mode in {"scan", "ports", "full", "iam"}:
        result.tested_ports = list(options.ports)
        if ips:
            emit_event(
                event_sink,
                "TCP",
                f"Testing {len(ips) * len(options.ports)} endpoint(s) across {len(options.ports)} port(s)",
                target=normalized,
                phase="start",
            )
            result.ports = scan_ports(
                ips,
                options.ports,
                timeout=options.tcp_timeout,
                concurrency=options.concurrency,
                retries=options.retries,
                event_sink=event_sink,
                target_label=normalized,
            )
        result.tcp_connectivity = summarize_tcp(result.ports)
        stage_complete(
            "TCP",
            f"{result.tcp_connectivity.get('open', 0)} open, "
            f"{result.tcp_connectivity.get('closed', 0)} closed, "
            f"{result.tcp_connectivity.get('filtered', 0)} filtered, "
            f"{result.tcp_connectivity.get('timeout', 0)} timeout",
        )

    sni_hostname = options.sni or (normalized if target_type == "domain" else None)
    result.sni_hostname = sni_hostname
    if mode in {"tls", "cdn", "full", "iam"} and ips:
        tls_ports = options.tls_ports
        if result.ports:
            open_tls_ports = {
                row.port
                for row in result.ports
                if row.status == "open" and row.port in set(tls_ports)
            }
            if open_tls_ports:
                tls_ports = [port for port in tls_ports if port in open_tls_ports]
        emit_event(
            event_sink,
            "TLS",
            f"Testing TLS with SNI {sni_hostname or '(none)'} on {len(ips) * len(tls_ports)} endpoint(s)",
            target=normalized,
            phase="start",
        )
        for ip in ips:
            for port in tls_ports:
                result.tls.extend(
                    tls_handshake_versions(
                        ip,
                        port,
                        sni_hostname,
                        options.tcp_timeout,
                        options.tls_versions,
                        options.verify_tls,
                        event_sink=event_sink,
                        target_label=normalized,
                    )
                )
        successful_tls = [row for row in result.tls if row.success]
        stage_complete(
            "TLS",
            f"{len(successful_tls)}/{len(result.tls)} handshake(s) succeeded"
            if result.tls
            else "no endpoints tested",
            level="success" if successful_tls else "warning",
        )

    if mode == "http" and ips:
        emit_event(
            event_sink,
            "HTTP",
            "Starting HTTP/HTTPS connectivity checks",
            target=normalized,
            phase="start",
        )
        result.http.append(
            check_http(
                normalized,
                scheme="https",
                port=options.https_port,
                ip=ips[0],
                timeout=options.http_timeout,
                follow=options.follow_redirects,
                max_redirects=options.max_redirects,
                verify_tls=options.verify_tls,
                event_sink=event_sink,
                target_label=normalized,
            )
        )
        if options.check_http_plain:
            result.http.append(
                check_http(
                    normalized,
                    scheme="http",
                    port=options.http_port,
                    ip=ips[0],
                    timeout=options.http_timeout,
                    follow=options.follow_redirects,
                    max_redirects=options.max_redirects,
                    verify_tls=False,
                    event_sink=event_sink,
                    target_label=normalized,
                )
            )

    if mode in {"cdn", "full", "iam"} and ips:
        emit_event(
            event_sink,
            "HTTP",
            "Starting HTTPS and optional HTTP checks",
            target=normalized,
            phase="start",
        )
        https_result = check_http(
            normalized,
            scheme="https",
            port=options.https_port,
            ip=ips[0],
            timeout=options.http_timeout,
            follow=options.follow_redirects,
            max_redirects=options.max_redirects,
            verify_tls=options.verify_tls,
            event_sink=event_sink,
            target_label=normalized,
        )
        result.http.append(https_result)
        if mode in {"full", "iam"} and options.check_http_plain:
            result.http.append(
                check_http(
                    normalized,
                    scheme="http",
                    port=options.http_port,
                    ip=ips[0],
                    timeout=options.http_timeout,
                    follow=options.follow_redirects,
                    max_redirects=options.max_redirects,
                    verify_tls=False,
                    event_sink=event_sink,
                    target_label=normalized,
                )
            )
        statuses = ", ".join(
            f"{row.status_code if row.status_code is not None else 'failed'}"
            for row in result.http
        )
        stage_complete("HTTP", statuses or "no HTTP responses")

    if mode in {"cdn", "full", "iam"}:
        emit_event(
            event_sink,
            "CDN",
            "Correlating DNS, ASN, HTTP header, certificate, and IP-allocation evidence",
            target=normalized,
            phase="start",
        )
        result.cdn = identify_cdn(
            hostname=normalized,
            dns=dns,
            asn_infos=result.asn,
            tls_results=result.tls,
            http_results=result.http,
            ranges=ranges,
        )
        result.detection_confidence = result.cdn.confidence
        result.notes.extend(result.cdn.notes)
        if result.cdn.detected:
            emit_event(
                event_sink,
                "CDN",
                f"Provider: {result.cdn.provider} "
                f"({result.cdn.confidence_label} confidence, {result.cdn.confidence:.2f})",
                target=normalized,
                level="success",
            )
        else:
            top = result.cdn.candidates[0] if result.cdn.candidates else None
            detail = (
                f"best candidate {top['provider']} at {top['confidence']:.2f} lacked sufficient evidence"
                if top
                else "no CDN-specific signals observed"
            )
            emit_event(
                event_sink,
                "CDN",
                f"Provider: Unknown — {detail}",
                target=normalized,
                level="warning",
            )
        for evidence in result.cdn.evidence[:5]:
            emit_event(
                event_sink,
                "CDN",
                f"{evidence.method}: {evidence.evidence}",
                target=normalized,
                level="success" if evidence.strong else "muted",
            )
        cloudflare = result.cdn.cloudflare or {}
        if any(
            cloudflare.get(key)
            for key in (
                "asn_cloudflare",
                "any_ip_in_official_ranges",
                "cname_cloudflare",
                "ns_cloudflare",
                "http_header_cloudflare",
                "tls_handshake_ok",
            )
        ):
            emit_event(
                event_sink,
                "CDN",
                "Cloudflare observations: "
                f"ASN={cloudflare.get('asn_cloudflare')}, "
                f"official-range={cloudflare.get('any_ip_in_official_ranges')}, "
                f"CNAME={cloudflare.get('cname_cloudflare')}, "
                f"HTTP-header={cloudflare.get('http_header_cloudflare')}, "
                f"TLS-ok={cloudflare.get('tls_handshake_ok')}",
                target=normalized,
                level="success" if result.cdn.provider == "Cloudflare" else "muted",
            )
        stage_complete(
            "CDN",
            result.cdn.provider if result.cdn.detected else "insufficient evidence",
            level="success" if result.cdn.detected else "warning",
        )

    for tls_result in result.tls:
        if tls_result.success and tls_result.hostname_match is False:
            result.notes.append(
                f"TLS certificate hostname mismatch for {tls_result.ip}:{tls_result.port}: "
                f"{tls_result.mismatch_reason}"
            )
        if tls_result.success and not tls_result.certificate_verified:
            reason = tls_result.verification_error or "certificate verification did not succeed"
            result.notes.append(f"TLS certificate chain/hostname verification failed: {reason}")

    result.latencies = {
        "dns_ms": dns.total_elapsed_ms if dns else None,
        "tcp_min_open_ms": result.tcp_connectivity.get("min_open_latency_ms"),
        "tls_min_handshake_ms": min(
            [row.handshake_latency_ms for row in result.tls if row.success and row.handshake_latency_ms is not None],
            default=None,
        ),
        "http_ms": min(
            [row.response_time_ms for row in result.http if row.response_time_ms is not None],
            default=None,
        ),
    }

    if result.ports:
        result.diagnostic_conclusion = classify_reachability(
            [row.status for row in result.ports], dns_failed=dns_failed
        )
    elif mode in {"tls", "http", "cdn", "full", "iam"}:
        result.diagnostic_conclusion = _conclusion_from_tls_http(result.tls, result.http, dns_failed)
    else:
        result.diagnostic_conclusion = "inconclusive"

    LOG.info(
        "%s: %s, %d IP(s), %d open port(s), CDN=%s",
        normalized,
        result.diagnostic_conclusion,
        len(ips),
        result.tcp_connectivity.get("open", 0),
        result.cdn.provider if result.cdn and result.cdn.detected else "Unknown",
    )
    return result
