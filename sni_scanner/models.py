"""Typed data structures shared by scanners, reports, and tests."""

from __future__ import annotations

import dataclasses
from dataclasses import dataclass, field
from datetime import date, datetime
from ipaddress import IPv4Address, IPv6Address
from typing import Any


def to_jsonable(value: Any) -> Any:
    """Convert dataclasses, dates, IP objects, and containers to JSON-safe values."""
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return {item.name: to_jsonable(getattr(value, item.name)) for item in dataclasses.fields(value)}
    if isinstance(value, dict):
        return {str(key): to_jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [to_jsonable(item) for item in value]
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, (IPv4Address, IPv6Address)):
        return str(value)
    return value


@dataclass
class DNSRecord:
    name: str
    record_type: str
    value: str
    ttl: int | None = None
    resolver: str | None = None
    elapsed_ms: float | None = None


@dataclass
class DNSQuery:
    resolver: str
    record_type: str
    status: str
    elapsed_ms: float
    records: list[DNSRecord] = field(default_factory=list)
    error: str | None = None


@dataclass
class DNSResult:
    hostname: str
    resolvers: list[str] = field(default_factory=list)
    queries: list[DNSQuery] = field(default_factory=list)
    records: list[DNSRecord] = field(default_factory=list)
    ipv4: list[str] = field(default_factory=list)
    ipv6: list[str] = field(default_factory=list)
    cnames: list[str] = field(default_factory=list)
    ns: list[str] = field(default_factory=list)
    mx: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    total_elapsed_ms: float = 0.0
    note: str | None = None

    @property
    def resolved_ips(self) -> list[str]:
        return [*self.ipv4, *self.ipv6]


@dataclass
class PortResult:
    ip: str
    port: int
    status: str
    latency_ms: float | None = None
    error: str | None = None
    attempts: int = 1


@dataclass
class ASNInfo:
    ip: str
    asns: list[str] = field(default_factory=list)
    prefix: str | None = None
    country: str | None = None
    registry: str | None = None
    allocated: str | None = None
    as_name: str | None = None
    raw: str | None = None
    rdap: dict[str, Any] | None = None
    error: str | None = None


@dataclass
class CertificateInfo:
    subject: str | None = None
    issuer: str | None = None
    sans: list[str] = field(default_factory=list)
    not_before: str | None = None
    not_after: str | None = None
    serial: str | None = None
    version: int | None = None
    sha256: str | None = None
    days_remaining: int | None = None


@dataclass
class TLSResult:
    ip: str
    port: int
    sni: str | None
    success: bool
    tls_version: str | None = None
    cipher: str | None = None
    alpn: str | None = None
    certificate: CertificateInfo | None = None
    certificate_verified: bool = False
    verification_error: str | None = None
    hostname_match: bool | None = None
    mismatch_reason: str | None = None
    handshake_latency_ms: float | None = None
    requested_tls_version: str = "auto"
    error: str | None = None


@dataclass
class HTTPRedirect:
    url: str
    status_code: int | None = None
    location: str | None = None
    followed: bool = False
    blocked_reason: str | None = None


@dataclass
class HTTPResult:
    url: str
    method: str = "GET"
    status_code: int | None = None
    reason: str | None = None
    headers: dict[str, str] = field(default_factory=dict)
    redirect_chain: list[HTTPRedirect] = field(default_factory=list)
    server: str | None = None
    response_time_ms: float | None = None
    body_bytes: int = 0
    tls_verified: bool | None = None
    tls_error: str | None = None
    ip: str | None = None
    final_url: str | None = None
    error: str | None = None


@dataclass
class CDNSignal:
    provider: str
    method: str
    weight: float
    evidence: str
    strong: bool = False


@dataclass
class CDNResult:
    provider: str = "Unknown"
    detected: bool = False
    confidence: float = 0.0
    confidence_label: str = "none"
    methods: list[str] = field(default_factory=list)
    evidence: list[CDNSignal] = field(default_factory=list)
    candidates: list[dict[str, Any]] = field(default_factory=list)
    cloudflare: dict[str, Any] | None = None
    disclaimer: str = ""
    notes: list[str] = field(default_factory=list)


@dataclass
class DiscoveryHost:
    hostname: str
    sources: list[str] = field(default_factory=list)
    relationship: str = "subdomain"
    dns_verified: bool = False
    reachable: bool | None = None
    ips: list[str] = field(default_factory=list)
    cname_targets: list[str] = field(default_factory=list)
    tls_ok: bool | None = None
    status: str = "discovered"
    dns_error: str | None = None


@dataclass
class TargetResult:
    target: str
    target_type: str
    timestamp: str
    resolved_ips: dict[str, list[str]] = field(default_factory=dict)
    dns: DNSResult | None = None
    asn: list[ASNInfo] = field(default_factory=list)
    ports: list[PortResult] = field(default_factory=list)
    tested_ports: list[int] = field(default_factory=list)
    tcp_connectivity: dict[str, Any] = field(default_factory=dict)
    tls: list[TLSResult] = field(default_factory=list)
    http: list[HTTPResult] = field(default_factory=list)
    cdn: CDNResult | None = None
    sni_hostname: str | None = None
    latencies: dict[str, Any] = field(default_factory=dict)
    detection_confidence: float = 0.0
    diagnostic_conclusion: str = "inconclusive"
    notes: list[str] = field(default_factory=list)


@dataclass
class Report:
    command: str
    generated_at: str
    targets: list[TargetResult] = field(default_factory=list)
    summary: dict[str, Any] = field(default_factory=dict)
    discovery: list[DiscoveryHost] = field(default_factory=list)
    iam: dict[str, Any] | None = None
    options: dict[str, Any] = field(default_factory=dict)
    disclaimers: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    tool: str = "sni-scanner"
    version: str = "2.0.0"

    def to_dict(self) -> dict[str, Any]:
        return to_jsonable(self)
