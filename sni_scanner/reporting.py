"""JSON, CSV, TXT, and HTML report generation."""

from __future__ import annotations

import csv
import html
import io
import json
from collections import Counter
from pathlib import Path
from typing import Any, Iterable

from .models import Report, TargetResult


def _unique(values: Iterable[Any]) -> list[Any]:
    return list(dict.fromkeys(values))


def _dns_values(target: TargetResult, record_type: str) -> list[str]:
    if not target.dns:
        return []
    return [record.value for record in target.dns.records if record.record_type == record_type]


def _tls_certificate(target: TargetResult):
    for result in target.tls:
        if result.certificate is not None:
            return result
    return target.tls[0] if target.tls else None


def _https_result(target: TargetResult):
    for result in target.http:
        if result.url.startswith("https://"):
            return result
    return target.http[0] if target.http else None


def build_summary(targets: Iterable[TargetResult], discovery: Iterable[Any] = ()) -> dict[str, Any]:
    rows = list(targets)
    discovery_rows = list(discovery)
    provider_counts = Counter(
        row.cdn.provider for row in rows if row.cdn is not None and row.cdn.detected
    )
    conclusions = Counter(row.diagnostic_conclusion for row in rows)
    return {
        "targets": len(rows),
        "reachable": conclusions.get("reachable", 0),
        "unreachable": conclusions.get("unreachable", 0),
        "inconclusive": conclusions.get("inconclusive", 0),
        "dns_resolved_targets": sum(1 for row in rows if row.resolved_ips.get("ipv4") or row.resolved_ips.get("ipv6")),
        "cdn_detected_targets": sum(1 for row in rows if row.cdn is not None and row.cdn.detected),
        "cdn_providers": dict(provider_counts),
        "open_tcp_endpoints": sum(row.tcp_connectivity.get("open", 0) for row in rows),
        "tls_success_targets": sum(1 for row in rows if any(item.success for item in row.tls)),
        "http_success_targets": sum(1 for row in rows if any(item.status_code is not None for item in row.http)),
        "discovered_hostnames": len(discovery_rows),
        "reachable_discovered_hostnames": sum(1 for row in discovery_rows if getattr(row, "reachable", None) is True),
    }


def build_report(
    command: str,
    generated_at: str,
    targets: Iterable[TargetResult],
    *,
    options: dict[str, Any] | None = None,
    discovery: Iterable[Any] = (),
    iam: dict[str, Any] | None = None,
    disclaimers: Iterable[str] = (),
    errors: Iterable[str] = (),
    version: str = "2.0.0",
) -> Report:
    target_list = list(targets)
    discovery_list = list(discovery)
    return Report(
        command=command,
        generated_at=generated_at,
        targets=target_list,
        summary=build_summary(target_list, discovery_list),
        discovery=discovery_list,
        iam=iam,
        options=options or {},
        disclaimers=list(disclaimers),
        errors=list(errors),
        version=version,
    )


def render_json(report: Report, indent: int = 2) -> str:
    return json.dumps(report.to_dict(), indent=indent, ensure_ascii=False, default=str)


def _first_open_endpoints(target: TargetResult) -> list[str]:
    return [f"{row.ip}:{row.port}" for row in target.ports if row.status == "open"]


def _closed_count(target: TargetResult, status: str) -> int:
    return sum(1 for row in target.ports if row.status == status)


def _csv_rows(report: Report) -> list[dict[str, Any]]:
    comparison_by_target: dict[str, dict[str, Any]] = {}
    if report.iam:
        for item in report.iam.get("comparisons", []) or []:
            comparison_by_target[item.get("target", "")] = item
    rows: list[dict[str, Any]] = []
    for target in report.targets:
        tls = _tls_certificate(target)
        cert = tls.certificate if tls else None
        http = _https_result(target)
        cloudflare = target.cdn.cloudflare if target.cdn and target.cdn.cloudflare else {}
        comparison = comparison_by_target.get(target.target, {})
        rows.append(
            {
                "target": target.target,
                "target_type": target.target_type,
                "timestamp": target.timestamp,
                "resolved_ipv4": ";".join(target.resolved_ips.get("ipv4", [])),
                "resolved_ipv6": ";".join(target.resolved_ips.get("ipv6", [])),
                "dns_a": ";".join(_unique(_dns_values(target, "A"))),
                "dns_aaaa": ";".join(_unique(_dns_values(target, "AAAA"))),
                "dns_cname": ";".join(_unique(_dns_values(target, "CNAME"))),
                "dns_ns": ";".join(_unique(_dns_values(target, "NS"))),
                "dns_mx": ";".join(_unique(_dns_values(target, "MX"))),
                "cdn_provider": target.cdn.provider if target.cdn else "",
                "cdn_detected": target.cdn.detected if target.cdn else "",
                "cdn_confidence": target.cdn.confidence if target.cdn else "",
                "cdn_confidence_label": target.cdn.confidence_label if target.cdn else "",
                "cdn_methods": ";".join(target.cdn.methods) if target.cdn else "",
                "cdn_evidence": " | ".join(item.evidence for item in target.cdn.evidence) if target.cdn else "",
                "asn": ";".join(f"{row.ip}=AS{','.join(row.asns)}" for row in target.asn if row.asns),
                "asn_names": ";".join(row.as_name or "" for row in target.asn if row.as_name),
                "cloudflare_asn": cloudflare.get("asn_cloudflare", ""),
                "cloudflare_official_range": cloudflare.get("any_ip_in_official_ranges", ""),
                "tested_ports": ";".join(str(port) for port in target.tested_ports),
                "tcp_open": ";".join(_first_open_endpoints(target)),
                "tcp_closed_count": _closed_count(target, "closed"),
                "tcp_filtered_count": _closed_count(target, "filtered"),
                "tcp_timeout_count": _closed_count(target, "timeout"),
                "tls_status": "success" if tls and tls.success else ("failure" if tls else ""),
                "sni_hostname": target.sni_hostname or (tls.sni if tls else ""),
                "tls_version": tls.tls_version if tls else "",
                "tls_cipher": tls.cipher if tls else "",
                "tls_verified": tls.certificate_verified if tls else "",
                "tls_hostname_match": tls.hostname_match if tls else "",
                "cert_subject": cert.subject if cert else "",
                "cert_issuer": cert.issuer if cert else "",
                "cert_sans": ";".join(cert.sans) if cert else "",
                "cert_not_before": cert.not_before if cert else "",
                "cert_not_after": cert.not_after if cert else "",
                "http_url": http.url if http else "",
                "http_status": http.status_code if http else "",
                "http_server": http.server if http else "",
                "http_redirects": len(http.redirect_chain) if http else "",
                "latency_dns_ms": target.latencies.get("dns_ms", ""),
                "latency_tcp_ms": target.latencies.get("tcp_min_open_ms", ""),
                "latency_tls_ms": target.latencies.get("tls_min_handshake_ms", ""),
                "latency_http_ms": target.latencies.get("http_ms", ""),
                "detection_confidence": target.detection_confidence,
                "diagnostic_conclusion": target.diagnostic_conclusion,
                "iam_comparison": comparison.get("classification", ""),
                "notes": " | ".join(target.notes),
            }
        )
    return rows


def render_csv(report: Report) -> str:
    output = io.StringIO()
    rows = _csv_rows(report)
    fieldnames = list(rows[0].keys()) if rows else ["target", "timestamp", "diagnostic_conclusion"]
    writer = csv.DictWriter(output, fieldnames=fieldnames, extrasaction="ignore")
    writer.writeheader()
    writer.writerows(rows)
    return output.getvalue()


def _text_target(target: TargetResult) -> str:
    lines: list[str] = [f"=== {target.target} ({target.target_type}) ==="]
    ipv4 = ", ".join(target.resolved_ips.get("ipv4", [])) or "-"
    ipv6 = ", ".join(target.resolved_ips.get("ipv6", [])) or "-"
    lines.append(f"Resolved IPv4: {ipv4}")
    lines.append(f"Resolved IPv6: {ipv6}")
    if target.dns and target.dns.queries:
        lines.append("DNS:")
        for record in target.dns.records:
            ttl = f" ttl={record.ttl}" if record.ttl is not None else ""
            resolver = f" via={record.resolver}" if record.resolver else ""
            lines.append(f"  {record.record_type:<5} {record.value}{ttl}{resolver}")
        if not target.dns.records:
            lines.append("  no records returned")
        for error in target.dns.errors[:5]:
            lines.append(f"  error: {error}")
    if target.asn:
        lines.append("ASN / allocation:")
        for row in target.asn:
            asns = ", ".join(f"AS{asn}" for asn in row.asns) or "unknown"
            parts = [f"{row.ip} -> {asns}"]
            if row.prefix:
                parts.append(f"prefix={row.prefix}")
            if row.country:
                parts.append(f"country={row.country}")
            if row.registry:
                parts.append(f"registry={row.registry}")
            if row.allocated:
                parts.append(f"allocated={row.allocated}")
            if row.as_name:
                parts.append(f"name={row.as_name}")
            lines.append("  " + " | ".join(parts))
    if target.ports:
        lines.append("TCP:")
        for row in target.ports:
            latency = f" ({row.latency_ms:.1f} ms)" if row.latency_ms is not None else ""
            error = f" - {row.error}" if row.error else ""
            lines.append(f"  {row.ip}:{row.port} {row.status}{latency}{error}")
    if target.tls:
        lines.append("TLS:")
        for row in target.tls:
            if row.success:
                lines.append(
                    f"  {row.ip}:{row.port} SNI={row.sni or '(none)'} {row.tls_version or '?'} "
                    f"{row.cipher or '?'} handshake={row.handshake_latency_ms or 0:.1f} ms "
                    f"verified={row.certificate_verified} hostname_match={row.hostname_match}"
                )
                if row.verification_error:
                    lines.append(f"    verification: {row.verification_error}")
                if row.certificate:
                    cert = row.certificate
                    lines.append(f"    subject: {cert.subject}")
                    lines.append(f"    issuer: {cert.issuer}")
                    lines.append(f"    SANs: {', '.join(cert.sans) or '-'}")
                    lines.append(f"    validity: {cert.not_before} -> {cert.not_after}")
                if row.mismatch_reason:
                    lines.append(f"    mismatch: {row.mismatch_reason}")
            else:
                lines.append(f"  {row.ip}:{row.port} SNI={row.sni or '(none)'} FAILED: {row.error}")
    if target.http:
        lines.append("HTTP:")
        for row in target.http:
            if row.status_code is not None:
                lines.append(
                    f"  {row.url} -> {row.status_code} {row.reason or ''} "
                    f"({row.response_time_ms or 0:.1f} ms) server={row.server or '-'} "
                    f"tls_verified={row.tls_verified}"
                )
                if len(row.redirect_chain) > 1:
                    for hop in row.redirect_chain:
                        mark = "followed" if hop.followed else (hop.blocked_reason or "final")
                        lines.append(f"    redirect {hop.status_code}: {hop.url} -> {hop.location} [{mark}]")
                if row.tls_error:
                    lines.append(f"    TLS verification error: {row.tls_error}")
            else:
                lines.append(f"  {row.url} FAILED: {row.error}")
    if target.cdn:
        cdn = target.cdn
        lines.append("CDN:")
        lines.append(
            f"  Provider: {cdn.provider} (detected={cdn.detected}, confidence={cdn.confidence_label} "
            f"{cdn.confidence:.2f})"
        )
        lines.append(f"  Methods: {', '.join(cdn.methods) or 'none'}")
        for item in cdn.evidence:
            lines.append(f"  - [{item.method}] {item.evidence} (weight={item.weight:.2f}, strong={item.strong})")
        if cdn.cloudflare:
            cloudflare = cdn.cloudflare
            lines.append(
                "  Cloudflare: "
                f"ASN13335={cloudflare.get('asn_cloudflare')}, "
                f"official_ranges={cloudflare.get('any_ip_in_official_ranges')}, "
                f"cname={cloudflare.get('cname_cloudflare')}, "
                f"header={cloudflare.get('http_header_cloudflare')}"
            )
    lines.append(f"Latency: {json.dumps(target.latencies, ensure_ascii=False)}")
    lines.append(f"Conclusion: {target.diagnostic_conclusion}")
    for note in _unique(target.notes):
        lines.append(f"Note: {note}")
    lines.append("")
    return "\n".join(lines)


def render_text(report: Report) -> str:
    lines = [
        f"{report.tool} {report.version}",
        f"Generated: {report.generated_at}",
        f"Command: {report.command}",
        f"Summary: {json.dumps(report.summary, ensure_ascii=False)}",
        "",
    ]
    for target in report.targets:
        lines.append(_text_target(target))
    if report.discovery:
        lines.append("=== Passive hostname discovery ===")
        for host in report.discovery:
            lines.append(
                f"  {host.hostname:<45} status={host.status:<14} dns={host.dns_verified} "
                f"reachable={host.reachable} sources={','.join(host.sources)} "
                f"ips={','.join(host.ips) or '-'}"
            )
        lines.append("")
    if report.iam:
        lines.append("=== Maroc Telecom *6 diagnostic comparison ===")
        lines.append(report.iam.get("disclaimer", ""))
        for note in report.iam.get("notes", []) or []:
            lines.append(f"  {note}")
        for item in report.iam.get("comparisons", []) or []:
            lines.append(
                f"  {item.get('target')}: {item.get('classification')} "
                f"(current={item.get('current_conclusion')}, baseline={item.get('baseline_conclusion')})"
            )
            for note in item.get("notes", []) or []:
                lines.append(f"    {note}")
        lines.append("")
    if report.disclaimers:
        lines.append("=== Disclaimers ===")
        for disclaimer in _unique(report.disclaimers):
            lines.append(f"- {disclaimer}")
        lines.append("")
    if report.errors:
        lines.append("=== Errors ===")
        for error in report.errors:
            lines.append(f"- {error}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def _e(value: Any) -> str:
    return html.escape("" if value is None else str(value))


def _html_table(headers: list[str], rows: Iterable[Iterable[Any]]) -> str:
    row_html = "\n".join(
        "<tr>" + "".join(f"<td>{_e(value)}</td>" for value in row) + "</tr>" for row in rows
    )
    head_html = "".join(f"<th>{_e(header)}</th>" for header in headers)
    return f"<table><thead><tr>{head_html}</tr></thead><tbody>{row_html}</tbody></table>"


def _html_target(target: TargetResult) -> str:
    sections: list[str] = [
        f'<section class="target"><h2>{_e(target.target)} <span class="muted">({_e(target.target_type)})</span></h2>',
        f'<p><strong>Conclusion:</strong> <span class="badge { _e(target.diagnostic_conclusion) }">'
        f'{_e(target.diagnostic_conclusion)}</span></p>',
        f'<p><strong>Resolved IPv4:</strong> {_e(", ".join(target.resolved_ips.get("ipv4", [])) or "-")}<br>'
        f'<strong>Resolved IPv6:</strong> {_e(", ".join(target.resolved_ips.get("ipv6", [])) or "-")}</p>',
    ]
    if target.dns and target.dns.records:
        sections.append("<h3>DNS</h3>")
        sections.append(
            _html_table(
                ["Type", "Value", "TTL", "Resolver", "Elapsed ms"],
                [
                    (row.record_type, row.value, row.ttl, row.resolver, row.elapsed_ms)
                    for row in target.dns.records
                ],
            )
        )
    if target.asn:
        sections.append("<h3>ASN / allocation</h3>")
        sections.append(
            _html_table(
                ["IP", "ASNs", "Prefix", "Country", "Registry", "Allocated", "Name", "RDAP"],
                [
                    (
                        row.ip,
                        ",".join(row.asns),
                        row.prefix,
                        row.country,
                        row.registry,
                        row.allocated,
                        row.as_name,
                        json.dumps(row.rdap, ensure_ascii=False) if row.rdap else "",
                    )
                    for row in target.asn
                ],
            )
        )
    if target.ports:
        sections.append("<h3>TCP ports</h3>")
        sections.append(
            _html_table(
                ["IP", "Port", "Status", "Latency ms", "Error"],
                [(row.ip, row.port, row.status, row.latency_ms, row.error) for row in target.ports],
            )
        )
    if target.tls:
        sections.append("<h3>TLS / SNI</h3>")
        tls_rows = []
        for row in target.tls:
            cert = row.certificate
            tls_rows.append(
                (
                    f"{row.ip}:{row.port}",
                    row.sni or "",
                    row.success,
                    row.tls_version or "",
                    row.cipher or "",
                    row.certificate_verified,
                    row.hostname_match,
                    row.handshake_latency_ms,
                    cert.subject if cert else "",
                    cert.issuer if cert else "",
                    "; ".join(cert.sans) if cert else "",
                    cert.not_after if cert else "",
                    row.mismatch_reason or row.verification_error or row.error or "",
                )
            )
        sections.append(
            _html_table(
                [
                    "Endpoint",
                    "SNI",
                    "Success",
                    "TLS",
                    "Cipher",
                    "Verified",
                    "Hostname match",
                    "Handshake ms",
                    "Subject",
                    "Issuer",
                    "SANs",
                    "Not after",
                    "Detail",
                ],
                tls_rows,
            )
        )
    if target.http:
        sections.append("<h3>HTTP</h3>")
        sections.append(
            _html_table(
                ["URL", "Status", "Server", "TLS verified", "Response ms", "Redirects", "Error"],
                [
                    (
                        row.url,
                        row.status_code,
                        row.server or "",
                        row.tls_verified,
                        row.response_time_ms,
                        " -> ".join(
                            f"{hop.status_code}:{hop.location or hop.url}" for hop in row.redirect_chain
                        ),
                        row.error or row.tls_error or "",
                    )
                    for row in target.http
                ],
            )
        )
    if target.cdn:
        cdn = target.cdn
        sections.append("<h3>CDN identification</h3>")
        sections.append(
            f'<p><strong>Provider:</strong> {_e(cdn.provider)} '
            f'(detected={_e(cdn.detected)}, confidence={_e(cdn.confidence_label)} '
            f'{cdn.confidence:.2f})</p>'
        )
        if cdn.evidence:
            sections.append(
                _html_table(
                    ["Method", "Weight", "Strong", "Evidence"],
                    [(item.method, f"{item.weight:.2f}", item.strong, item.evidence) for item in cdn.evidence],
                )
            )
        if cdn.cloudflare:
            sections.append(
                f'<p><strong>Cloudflare:</strong> {_e(json.dumps(cdn.cloudflare, ensure_ascii=False))}</p>'
            )
    if target.notes:
        sections.append("<h3>Notes</h3><ul>")
        sections.extend(f"<li>{_e(note)}</li>" for note in _unique(target.notes))
        sections.append("</ul>")
    sections.append("</section>")
    return "\n".join(sections)


def render_html(report: Report) -> str:
    summary_cards = "".join(
        f'<div class="card"><div class="value">{_e(value)}</div><div class="label">{_e(key.replace("_", " "))}</div></div>'
        for key, value in report.summary.items()
        if not isinstance(value, dict)
    )
    discovery_html = ""
    if report.discovery:
        discovery_html = "<section><h2>Passive hostname discovery</h2>" + _html_table(
            ["Hostname", "Status", "DNS verified", "Reachable", "TLS", "Sources", "IPs"],
            [
                (
                    host.hostname,
                    host.status,
                    host.dns_verified,
                    host.reachable,
                    host.tls_ok,
                    ", ".join(host.sources),
                    ", ".join(host.ips),
                )
                for host in report.discovery
            ],
        ) + "</section>"
    iam_html = ""
    if report.iam:
        iam_html = (
            '<section><h2>Maroc Telecom *6 diagnostic comparison</h2>'
            f'<p class="warning">{_e(report.iam.get("disclaimer", ""))}</p>'
            + (
                "<ul>"
                + "".join(f"<li>{_e(note)}</li>" for note in report.iam.get("notes", []) or [])
                + "</ul>"
                if report.iam.get("notes")
                else ""
            )
            + _html_table(
                ["Target", "Classification", "Current", "Baseline", "Notes"],
                [
                    (
                        item.get("target"),
                        item.get("classification"),
                        item.get("current_conclusion"),
                        item.get("baseline_conclusion"),
                        " | ".join(item.get("notes", []) or []),
                    )
                    for item in report.iam.get("comparisons", []) or []
                ],
            )
            + "</section>"
        )
    disclaimers = ""
    if report.disclaimers:
        disclaimers = (
            '<section><h2>Disclaimers</h2><ul>'
            + "".join(f"<li>{_e(item)}</li>" for item in _unique(report.disclaimers))
            + "</ul></section>"
        )
    errors = ""
    if report.errors:
        errors = (
            '<section><h2>Errors</h2><ul>'
            + "".join(f"<li>{_e(item)}</li>" for item in report.errors)
            + "</ul></section>"
        )
    targets_html = "\n".join(_html_target(target) for target in report.targets)
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{_e(report.tool)} report - {_e(report.generated_at)}</title>
<style>
:root {{ color-scheme: light dark; }}
body {{ font-family: system-ui, -apple-system, Segoe UI, sans-serif; margin: 0; padding: 2rem; line-height: 1.45; background: #f6f7f9; color: #1b1f24; }}
main {{ max-width: 1400px; margin: 0 auto; }}
h1, h2, h3 {{ margin-bottom: .4rem; }}
h2 {{ margin-top: 2rem; border-bottom: 1px solid #ccd2da; padding-bottom: .3rem; }}
.muted {{ color: #667085; font-weight: normal; font-size: .8em; }}
.cards {{ display: flex; flex-wrap: wrap; gap: .75rem; margin: 1rem 0; }}
.card {{ background: white; border: 1px solid #d8dee7; border-radius: 10px; padding: .75rem 1rem; min-width: 140px; }}
.card .value {{ font-size: 1.5rem; font-weight: 700; }}
.card .label {{ color: #667085; text-transform: capitalize; }}
section.target, section {{ background: white; border: 1px solid #d8dee7; border-radius: 12px; padding: 1rem 1.25rem; margin: 1rem 0; }}
table {{ border-collapse: collapse; width: 100%; margin: .75rem 0 1.25rem; display: block; overflow-x: auto; }}
th, td {{ border: 1px solid #d8dee7; padding: .4rem .55rem; text-align: left; vertical-align: top; font-size: .9rem; }}
th {{ background: #eef1f5; }}
.badge {{ padding: .15rem .5rem; border-radius: 99px; font-weight: 600; }}
.badge.reachable {{ background: #d9f7e4; color: #095a2b; }}
.badge.unreachable {{ background: #ffe2e2; color: #8a1d1d; }}
.badge.inconclusive {{ background: #fff1cc; color: #6d4b00; }}
.warning {{ background: #fff1cc; border-left: 4px solid #d69e00; padding: .75rem 1rem; }}
footer {{ color: #667085; margin-top: 2rem; font-size: .85rem; }}
@media (prefers-color-scheme: dark) {{
  body {{ background: #111418; color: #e6e9ee; }}
  .card, section.target, section {{ background: #1a1f26; border-color: #303743; }}
  th {{ background: #242b34; }}
  th, td {{ border-color: #303743; }}
  .badge.reachable {{ background: #123c26; color: #93e6b3; }}
  .badge.unreachable {{ background: #4a1e1e; color: #ffb3b3; }}
  .badge.inconclusive {{ background: #4a3a12; color: #ffd98a; }}
}}
</style>
</head>
<body>
<main>
<h1>{_e(report.tool)} <span class="muted">v{_e(report.version)}</span></h1>
<p>Generated {_e(report.generated_at)} · Command {_e(report.command)}</p>
<div class="cards">{summary_cards}</div>
{targets_html}
{discovery_html}
{iam_html}
{disclaimers}
{errors}
<footer>Generated by {_e(report.tool)}. Treat reachability results as observations, not billing or authorization proof.</footer>
</main>
</body>
</html>
"""


def serialize_report(report: Report, fmt: str) -> str:
    fmt = "text" if fmt == "txt" else fmt
    if fmt == "json":
        return render_json(report)
    if fmt == "csv":
        return render_csv(report)
    if fmt == "html":
        return render_html(report)
    if fmt == "text":
        return render_text(report)
    raise ValueError(f"unsupported report format: {fmt}")


def write_report(report: Report, fmt: str, output: str | Path) -> Path:
    path = Path(output)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(serialize_report(report, fmt), encoding="utf-8")
    return path
