"""Passive hostname discovery through public CT and DNS data."""

from __future__ import annotations

import json
import logging
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Iterable

from .config import USER_AGENT
from .dns_analysis import DNSAnalyzer
from .events import EventSink, emit_event
from .models import DiscoveryHost
from .port_scan import scan_ports
from .tls_analysis import tls_handshake
from .utils import RateLimiter, normalize_hostname, validate_hostname

LOG = logging.getLogger(__name__)


@dataclass
class DiscoveryResult:
    seed: str
    hosts: list[DiscoveryHost] = field(default_factory=list)
    sources_used: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def _fetch_json(url: str, timeout: float, max_bytes: int = 20_000_000) -> object:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        raw = response.read(max_bytes)
    return json.loads(raw.decode("utf-8", errors="replace"))


def _crt_sh(seed: str, timeout: float, limiter: RateLimiter) -> tuple[list[str], str | None]:
    query = urllib.parse.urlencode({"q": f"%.{seed}", "output": "json"})
    url = f"https://crt.sh/?{query}"
    limiter.wait()
    try:
        data = _fetch_json(url, timeout)
    except urllib.error.HTTPError as exc:
        return [], f"crt.sh HTTP {exc.code}"
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        return [], f"crt.sh: {type(exc).__name__}: {exc}"
    names: list[str] = []
    if isinstance(data, list):
        for entry in data:
            if not isinstance(entry, dict):
                continue
            for field_name in ("name_value", "common_name"):
                value = entry.get(field_name)
                if not value:
                    continue
                for name in str(value).splitlines():
                    clean = name.strip().lower().lstrip("*.").rstrip(".")
                    if clean:
                        names.append(clean)
    return names, None


def _certspotter(seed: str, timeout: float, limiter: RateLimiter) -> tuple[list[str], str | None]:
    query = urllib.parse.urlencode(
        {"domain": seed, "include_subdomains": "true", "expand": "dns_names"}
    )
    url = f"https://api.certspotter.com/v1/issuances?{query}"
    limiter.wait()
    try:
        data = _fetch_json(url, timeout)
    except urllib.error.HTTPError as exc:
        return [], f"certspotter HTTP {exc.code}"
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        return [], f"certspotter: {type(exc).__name__}: {exc}"
    names: list[str] = []
    if isinstance(data, list):
        for entry in data:
            if not isinstance(entry, dict):
                continue
            for name in entry.get("dns_names", []) or []:
                clean = str(name).strip().lower().lstrip("*.").rstrip(".")
                if clean:
                    names.append(clean)
    return names, None


def _in_scope(name: str, seed: str) -> bool:
    return name == seed or name.endswith("." + seed)


def discover_hostnames(
    seed: str,
    *,
    sources: Iterable[str] = ("crt.sh", "dns"),
    user_hostnames: Iterable[str] = (),
    limit: int = 250,
    timeout: float = 15.0,
    rate_limit_seconds: float = 2.0,
    verify: bool = False,
    tls_verify: bool = False,
    dns_analyzer: DNSAnalyzer | None = None,
    tcp_timeout: float = 5.0,
    concurrency: int = 20,
    event_sink: EventSink | None = None,
) -> DiscoveryResult:
    seed = validate_hostname(seed)
    requested_sources = [source.strip().lower() for source in sources if source.strip()]
    result = DiscoveryResult(seed=seed, sources_used=requested_sources)
    records: dict[str, DiscoveryHost] = {}
    analyzer = dns_analyzer or DNSAnalyzer(timeout=min(timeout, 5.0))
    limiter = RateLimiter(rate_limit_seconds)
    emit_event(
        event_sink,
        "DISCOVERY",
        f"Passive discovery started (sources: {', '.join(requested_sources) or 'none'})",
        target=seed,
        phase="start",
    )

    def add(name: str, source: str, relationship: str = "subdomain") -> None:
        try:
            normalized = normalize_hostname(name)
        except ValueError:
            return
        if not _in_scope(normalized, seed):
            return
        if normalized not in records:
            records[normalized] = DiscoveryHost(hostname=normalized)
        if source not in records[normalized].sources:
            records[normalized].sources.append(source)

    add(seed, "seed", "seed")
    for source in requested_sources:
        emit_event(event_sink, "DISCOVERY", f"Querying source: {source}", target=seed)
        if source == "dns":
            dns = analyzer.analyze(seed)
            for cname in dns.cnames:
                try:
                    normalized = normalize_hostname(cname)
                except ValueError:
                    continue
                if _in_scope(normalized, seed):
                    add(normalized, "dns", "cname-target")
            LOG.info("DNS source found %d CNAME names for %s", len(dns.cnames), seed)
            emit_event(
                event_sink,
                "DISCOVERY",
                f"DNS source: {len(dns.cnames)} CNAME relationship(s)",
                target=seed,
                level="success",
            )
        elif source == "crt.sh":
            names, error = _crt_sh(seed, timeout, limiter)
            if error:
                result.errors.append(error)
                emit_event(event_sink, "DISCOVERY", error, target=seed, level="warning")
            for name in names:
                if _in_scope(name, seed):
                    add(name, "crt.sh")
            LOG.info("crt.sh source returned %d in-scope names for %s", len(names), seed)
            emit_event(
                event_sink,
                "DISCOVERY",
                f"crt.sh: {len([name for name in names if _in_scope(name, seed)])} in-scope name(s)",
                target=seed,
                level="success",
            )
        elif source == "certspotter":
            names, error = _certspotter(seed, timeout, limiter)
            if error:
                result.errors.append(error)
                emit_event(event_sink, "DISCOVERY", error, target=seed, level="warning")
            for name in names:
                if _in_scope(name, seed):
                    add(name, "certspotter")
            LOG.info("Cert Spotter returned %d in-scope names for %s", len(names), seed)
            emit_event(
                event_sink,
                "DISCOVERY",
                f"Cert Spotter: {len([name for name in names if _in_scope(name, seed)])} in-scope name(s)",
                target=seed,
                level="success",
            )
        else:
            result.errors.append(f"unknown discovery source: {source}")
            emit_event(event_sink, "DISCOVERY", f"Unknown source: {source}", target=seed, level="warning")

    for value in user_hostnames:
        stripped = value.strip()
        if not stripped:
            continue
        add(stripped, "user")

    ordered = [records[seed], *[records[name] for name in sorted(records) if name != seed]]
    if len(ordered) > limit:
        result.errors.append(f"discovery output truncated to {limit} hostnames")
        ordered = ordered[:limit]

    if verify:
        for index, host in enumerate(ordered, start=1):
            emit_event(
                event_sink,
                "DISCOVERY",
                f"Verifying {host.hostname} ({index}/{len(ordered)})",
                target=seed,
                progress=((index - 1) / max(1, len(ordered))) * 100,
            )
            dns = analyzer.analyze(host.hostname)
            host.ips = dns.resolved_ips
            host.cname_targets = dns.cnames
            host.dns_verified = bool(host.ips)
            if dns.errors:
                host.dns_error = "; ".join(dns.errors[:3])
            if not host.ips:
                host.status = "unresolved"
                emit_event(
                    event_sink,
                    "DISCOVERY",
                    f"{host.hostname}: unresolved",
                    target=seed,
                    level="warning",
                    progress=(index / max(1, len(ordered))) * 100,
                )
                continue
            host.status = "dns_verified"
            port_results = scan_ports(host.ips, [443], timeout=tcp_timeout, concurrency=concurrency)
            host.reachable = any(row.status == "open" for row in port_results)
            if host.reachable:
                host.status = "reachable"
                if tls_verify:
                    tls_results = [
                        tls_handshake(ip, 443, host.hostname, timeout=tcp_timeout, verify=True)
                        for ip in host.ips
                    ]
                    host.tls_ok = any(row.success for row in tls_results)
                emit_event(
                    event_sink,
                    "DISCOVERY",
                    f"{host.hostname}: reachable ({', '.join(host.ips[:3])})",
                    target=seed,
                    level="success",
                    progress=(index / max(1, len(ordered))) * 100,
                )
            else:
                host.status = "unreachable"
                emit_event(
                    event_sink,
                    "DISCOVERY",
                    f"{host.hostname}: unresolved at TCP 443",
                    target=seed,
                    level="warning",
                    progress=(index / max(1, len(ordered))) * 100,
                )
    else:
        dns = analyzer.analyze(seed)
        records[seed].ips = dns.resolved_ips
        records[seed].cname_targets = dns.cnames
        records[seed].dns_verified = bool(dns.resolved_ips)
        if records[seed].dns_verified:
            records[seed].status = "dns_verified"

    result.hosts = ordered
    reachable = sum(1 for host in ordered if host.reachable)
    emit_event(
        event_sink,
        "DISCOVERY",
        f"Discovery complete: {len(ordered)} hostname(s), {reachable} reachable",
        target=seed,
        level="success",
        phase="complete",
        progress=100.0,
    )
    return result
