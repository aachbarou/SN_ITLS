"""End-of-scan summary panels built only from completed results."""

from __future__ import annotations

from collections import Counter

from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from ..models import Report, TargetResult


def _dns_summary(target: TargetResult) -> str:
    if target.dns is None:
        return "Not tested"
    v4 = len(target.resolved_ips.get("ipv4", []))
    v6 = len(target.resolved_ips.get("ipv6", []))
    if v4 or v6:
        return f"Successful ({v4} IPv4, {v6} IPv6)"
    if target.dns.errors:
        return f"No answer ({target.dns.errors[0][:80]})"
    return "No A/AAAA records"


def _cdn_summary(target: TargetResult) -> str:
    if target.cdn is None:
        return "Not tested"
    if target.cdn.detected:
        return f"{target.cdn.provider} ({target.cdn.confidence_label}, {target.cdn.confidence:.2f})"
    return "Unknown / insufficient evidence"


def _tcp_summary(target: TargetResult) -> str:
    if not target.tested_ports:
        return "Not tested"
    open_rows = [row for row in target.ports if row.status == "open"]
    if not open_rows:
        return f"No open ports ({len(target.ports)} tested)"
    endpoints = ", ".join(f"{row.ip}:{row.port}" for row in open_rows[:4])
    suffix = f" (+{len(open_rows) - 4} more)" if len(open_rows) > 4 else ""
    return f"{len(open_rows)} open — {endpoints}{suffix}"


def _tls_summary(target: TargetResult) -> str:
    if not target.tls:
        return "Not tested"
    successful = [row for row in target.tls if row.success]
    if not successful:
        error = target.tls[0].error or "handshake failed"
        return f"Failed — {error[:90]}"
    versions = ", ".join(sorted({row.tls_version or "unknown" for row in successful}))
    verified = any(row.certificate_verified for row in successful)
    mismatched = any(row.hostname_match is False for row in successful)
    cert = "mismatch" if mismatched else ("verified" if verified else "unverified")
    return f"{versions}; certificate {cert}"


def _http_summary(target: TargetResult) -> str:
    if not target.http:
        return "Not tested"
    statuses = []
    for row in target.http:
        if row.status_code is not None:
            statuses.append(f"{row.status_code} {row.reason or ''}".strip())
        else:
            statuses.append("failed")
    return ", ".join(statuses)


def _single_target_panel(target: TargetResult, duration_seconds: float | None) -> Panel:
    table = Table.grid(padding=(0, 2))
    table.add_column(style="muted", width=15)
    table.add_column(style="title")
    table.add_row("Target", target.target)
    table.add_row("DNS", _dns_summary(target))
    if target.asn:
        asns = ", ".join(
            f"AS{asn}" for row in target.asn for asn in (row.asns or ["unknown"])
        )
        table.add_row("ASN", asns)
    table.add_row("CDN", _cdn_summary(target))
    table.add_row("TCP", _tcp_summary(target))
    table.add_row("TLS", _tls_summary(target))
    table.add_row("HTTP", _http_summary(target))
    table.add_row("Conclusion", Text(target.diagnostic_conclusion, style={
        "reachable": "success",
        "unreachable": "error",
        "inconclusive": "warning",
    }.get(target.diagnostic_conclusion, "label")))
    if duration_seconds is not None:
        table.add_row("Duration", f"{duration_seconds:.2f} seconds")
    if target.notes:
        table.add_row("Notes", target.notes[0][:140])
    style = "success" if target.diagnostic_conclusion == "reachable" else "cyan"
    return Panel(table, title="SCAN COMPLETE", border_style=style, padding=(0, 2))


def _multi_target_table(targets: list[TargetResult]) -> Panel:
    table = Table(box=None, header_style="muted", pad_edge=False)
    table.add_column("Target", style="title")
    table.add_column("DNS")
    table.add_column("CDN")
    table.add_column("TCP")
    table.add_column("TLS")
    table.add_column("HTTP")
    table.add_column("Conclusion")
    for target in targets:
        table.add_row(
            target.target,
            _dns_summary(target),
            _cdn_summary(target),
            _tcp_summary(target),
            _tls_summary(target),
            _http_summary(target),
            Text(target.diagnostic_conclusion, style={
                "reachable": "success",
                "unreachable": "error",
                "inconclusive": "warning",
            }.get(target.diagnostic_conclusion, "label")),
        )
    return Panel(table, title="SCAN COMPLETE", border_style="cyan", padding=(0, 1))


def render_summary(report: Report, console, *, duration_seconds: float | None = None) -> None:
    """Print a concise summary derived from the completed report."""
    if len(report.targets) == 1:
        console.print(_single_target_panel(report.targets[0], duration_seconds))
    elif report.targets:
        console.print(_multi_target_table(report.targets))

    if report.discovery:
        counts = Counter(host.status for host in report.discovery)
        text = Text()
        text.append(f"Discovered hostnames: {len(report.discovery)}\n", style="title")
        for status, count in sorted(counts.items()):
            text.append(f"  {status}: {count}\n", style="success" if status == "reachable" else "label")
        console.print(Panel(text, title="DISCOVERY COMPLETE", border_style="cyan"))

    if report.iam:
        counts = Counter(item.get("classification", "inconclusive") for item in report.iam.get("comparisons", []))
        text = Text()
        text.append("Zero-rating assessment: NOT ASSESSED\n", style="warning")
        if counts:
            for name, count in sorted(counts.items()):
                text.append(f"  {name}: {count}\n", style="label")
        else:
            text.append("No baseline comparison was supplied.\n", style="muted")
        console.print(Panel(text, title="MAROC TELECOM *6 DIAGNOSTIC", border_style="warning"))

    if report.errors:
        text = Text()
        for error in report.errors[:8]:
            text.append(f"• {error}\n", style="error")
        if len(report.errors) > 8:
            text.append(f"… and {len(report.errors) - 8} more\n", style="muted")
        console.print(Panel(text, title="ERRORS", border_style="error"))
