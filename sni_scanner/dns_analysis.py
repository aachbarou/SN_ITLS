"""DNS resolution with per-resolver timing, TTLs, and error handling."""

from __future__ import annotations

import logging
import time
from typing import Iterable

import dns.exception
import dns.rdatatype
import dns.resolver

from .events import EventSink, emit_event
from .models import DNSQuery, DNSRecord, DNSResult
from .utils import parse_ip

LOG = logging.getLogger(__name__)

RECORD_TYPES = ("A", "AAAA", "CNAME", "NS", "MX")


def _format_rdata(rdata: object, record_type: str) -> str:
    if record_type == "MX":
        exchange = str(rdata.exchange).rstrip(".") or "."
        return f"{rdata.preference} {exchange}"
    if record_type in {"NS", "CNAME"}:
        return str(rdata.target).rstrip(".")
    return str(rdata)


def _records_from_answer(
    answer: dns.resolver.Answer,
    hostname: str,
    record_type: str,
    resolver_label: str,
    elapsed_ms: float,
) -> list[DNSRecord]:
    records: list[DNSRecord] = []
    response = getattr(answer, "response", None)
    rrsets = list(getattr(response, "answer", []) or [])
    if not rrsets and getattr(answer, "rrset", None) is not None:
        rrsets = [answer.rrset]
    wanted = dns.rdatatype.from_text(record_type)
    for rrset in rrsets:
        if int(rrset.rdtype) != int(wanted):
            continue
        for rdata in rrset:
            records.append(
                DNSRecord(
                    name=str(rrset.name).rstrip(".") or hostname,
                    record_type=record_type,
                    value=_format_rdata(rdata, record_type),
                    ttl=getattr(rrset, "ttl", None),
                    resolver=resolver_label,
                    elapsed_ms=round(elapsed_ms, 3),
                )
            )
    return records


def _query_one(
    resolver: dns.resolver.Resolver,
    resolver_label: str,
    hostname: str,
    record_type: str,
    timeout: float,
) -> DNSQuery:
    started = time.perf_counter()
    try:
        answer = resolver.resolve(
            hostname,
            record_type,
            search=False,
            lifetime=timeout,
            raise_on_no_answer=False,
        )
        elapsed_ms = (time.perf_counter() - started) * 1000
        if answer is None:
            return DNSQuery(resolver_label, record_type, "no_answer", round(elapsed_ms, 3))
        records = _records_from_answer(answer, hostname, record_type, resolver_label, elapsed_ms)
        status = "ok" if records else "no_answer"
        return DNSQuery(
            resolver=resolver_label,
            record_type=record_type,
            status=status,
            elapsed_ms=round(elapsed_ms, 3),
            records=records,
        )
    except dns.resolver.NXDOMAIN as exc:
        elapsed_ms = (time.perf_counter() - started) * 1000
        return DNSQuery(resolver_label, record_type, "nxdomain", round(elapsed_ms, 3), error=str(exc))
    except (dns.resolver.Timeout, dns.exception.Timeout) as exc:
        elapsed_ms = (time.perf_counter() - started) * 1000
        return DNSQuery(resolver_label, record_type, "timeout", round(elapsed_ms, 3), error=str(exc))
    except dns.resolver.NoNameservers as exc:
        elapsed_ms = (time.perf_counter() - started) * 1000
        return DNSQuery(resolver_label, record_type, "no_nameservers", round(elapsed_ms, 3), error=str(exc))
    except dns.resolver.NoAnswer as exc:
        elapsed_ms = (time.perf_counter() - started) * 1000
        return DNSQuery(resolver_label, record_type, "no_answer", round(elapsed_ms, 3), error=str(exc))
    except Exception as exc:  # malformed replies and resolver library errors
        elapsed_ms = (time.perf_counter() - started) * 1000
        return DNSQuery(
            resolver_label,
            record_type,
            "error",
            round(elapsed_ms, 3),
            error=f"{type(exc).__name__}: {exc}",
        )


class DNSAnalyzer:
    def __init__(
        self,
        nameservers: Iterable[str] | None = None,
        timeout: float = 3.0,
        record_types: Iterable[str] = RECORD_TYPES,
    ) -> None:
        if timeout <= 0:
            raise ValueError("DNS timeout must be positive")
        self.timeout = timeout
        self.record_types = tuple(record_types)
        self._resolvers: list[tuple[str, dns.resolver.Resolver]] = []
        configured = list(nameservers or [])
        if configured:
            for nameserver in configured:
                ns = nameserver.strip()
                if parse_ip(ns) is None:
                    raise ValueError(f"invalid resolver IP: {nameserver!r}")
                resolver = dns.resolver.Resolver(configure=False)
                resolver.nameservers = [ns]
                resolver.timeout = timeout
                resolver.lifetime = timeout
                self._resolvers.append((ns, resolver))
        else:
            resolver = dns.resolver.Resolver(configure=True)
            resolver.timeout = timeout
            resolver.lifetime = timeout
            label = "system"
            self._resolvers.append((label, resolver))

    @property
    def resolvers(self) -> list[str]:
        return [label for label, _ in self._resolvers]

    def analyze(self, hostname: str, *, event_sink: EventSink | None = None) -> DNSResult:
        started = time.perf_counter()
        result = DNSResult(hostname=hostname, resolvers=self.resolvers)
        direct_ip = parse_ip(hostname)
        if direct_ip is not None:
            emit_event(
                event_sink,
                "DNS",
                "Literal IP target; DNS queries skipped",
                target=hostname,
                level="muted",
                phase="complete",
            )
            result.note = "target is a literal IP; DNS queries skipped"
            if ":" in direct_ip:
                result.ipv6.append(direct_ip)
            else:
                result.ipv4.append(direct_ip)
            result.total_elapsed_ms = round((time.perf_counter() - started) * 1000, 3)
            return result

        emit_event(
            event_sink,
            "DNS",
            f"Resolving {hostname} via {', '.join(self.resolvers)}",
            target=hostname,
            phase="start",
        )

        for resolver_label, resolver in self._resolvers:
            for record_type in self.record_types:
                query = _query_one(resolver, resolver_label, hostname, record_type, self.timeout)
                result.queries.append(query)
                result.records.extend(query.records)
                if query.status == "ok":
                    for record in query.records:
                        emit_event(
                            event_sink,
                            "DNS",
                            f"{record.record_type} {record.value} (TTL {record.ttl}, {record.elapsed_ms:.1f} ms)",
                            target=hostname,
                            level="success",
                            elapsed_ms=record.elapsed_ms,
                        )
                elif query.status == "no_answer":
                    emit_event(
                        event_sink,
                        "DNS",
                        f"{record_type}: no answer via {resolver_label}",
                        target=hostname,
                        level="debug",
                    )
                if query.error and query.status not in {"no_answer"}:
                    result.errors.append(f"{resolver_label} {record_type}: {query.status}: {query.error}")
                    emit_event(
                        event_sink,
                        "DNS",
                        f"{record_type} via {resolver_label}: {query.status}",
                        target=hostname,
                        level="warning",
                    )

        seen_values: set[tuple[str, str]] = set()
        for record in result.records:
            key = (record.record_type, record.value)
            if key in seen_values:
                continue
            seen_values.add(key)
            if record.record_type == "A" and parse_ip(record.value):
                result.ipv4.append(record.value)
            elif record.record_type == "AAAA" and parse_ip(record.value):
                result.ipv6.append(record.value)
            elif record.record_type == "CNAME":
                result.cnames.append(record.value)
            elif record.record_type == "NS":
                result.ns.append(record.value)
            elif record.record_type == "MX":
                result.mx.append(record.value)
        result.ipv4 = list(dict.fromkeys(result.ipv4))
        result.ipv6 = list(dict.fromkeys(result.ipv6))
        result.cnames = list(dict.fromkeys(result.cnames))
        result.ns = list(dict.fromkeys(result.ns))
        result.mx = list(dict.fromkeys(result.mx))
        result.total_elapsed_ms = round((time.perf_counter() - started) * 1000, 3)
        emit_event(
            event_sink,
            "DNS",
            f"Resolved {len(result.ipv4)} IPv4 and {len(result.ipv6)} IPv6 address(es) in {result.total_elapsed_ms:.1f} ms",
            target=hostname,
            level="success" if result.resolved_ips else "warning",
            phase="complete",
            elapsed_ms=result.total_elapsed_ms,
        )
        LOG.debug(
            "DNS %s: %d IPv4, %d IPv6, %d errors in %.1f ms",
            hostname,
            len(result.ipv4),
            len(result.ipv6),
            len(result.errors),
            result.total_elapsed_ms,
        )
        return result
