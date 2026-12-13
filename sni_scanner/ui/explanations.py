"""Optional educational explanations tied to modules actually executed."""

from __future__ import annotations

from rich.console import Group
from rich.panel import Panel
from rich.text import Text

from ..models import Report

_EXPLANATIONS = {
    "DNS": (
        "We are querying DNS to discover the addresses and service records associated with the target hostname.",
        "A domain can resolve to multiple IPv4/IPv6 addresses, often CDN infrastructure. CNAME, NS, and MX records also reveal routing and mail relationships.",
    ),
    "ASN": (
        "We are mapping each observed IP address to its public ASN, prefix, registry, and allocation metadata.",
        "ASN and allocation data describe network ownership. They are supporting evidence only and do not by themselves prove which service hosts a website.",
    ),
    "CDN": (
        "We are combining CNAME/NS patterns, HTTP response headers, TLS issuer data, ASN/RDAP ownership, and official Cloudflare ranges.",
        "CDN identification is an inference from independent signals, not a confirmed contractual fact. A provider is reported only when strong evidence and sufficient confidence are present.",
    ),
    "TCP": (
        "We are opening ordinary TCP connections to the requested ports and measuring how each endpoint responds.",
        "Open, closed, filtered, and timeout states describe network reachability. An open port is not proof that a service, subscription, or billing exemption applies.",
    ),
    "TLS": (
        "We are establishing a TLS connection and sending the requested hostname through the SNI extension.",
        "One IP can serve many hostnames. SNI lets the TLS endpoint select the intended certificate. We then inspect protocol, cipher, validity, SANs, and hostname matching.",
    ),
    "HTTP": (
        "We are sending an HTTP or HTTPS request and recording the status, headers, redirects, and timing.",
        "Status codes and headers show how the server responds, while redirect policies reveal authority and host routing behavior. Cross-site redirects are not followed by default.",
    ),
    "DISCOVERY": (
        "We are collecting hostnames from public Certificate Transparency data, DNS CNAME relationships, and user-provided lists.",
        "Discovered names are not assumed reachable. DNS and optional TCP/TLS verification separate observations from verified reachability.",
    ),
    "IAM": (
        "We are comparing reachability observations between a normal connection profile and a Maroc Telecom *6 profile.",
        "A difference or non-difference is not proof of zero-rating or billing inclusion. Interface switching is manual, and identical results are acceptable.",
    ),
}


def _module_results(report: Report, module: str) -> str:
    if module == "DNS":
        resolved = [target for target in report.targets if target.resolved_ips.get("ipv4") or target.resolved_ips.get("ipv6")]
        if not resolved:
            return "No target resolved to A/AAAA addresses."
        first = resolved[0]
        return f"{first.target}: {', '.join([*first.resolved_ips.get('ipv4', []), *first.resolved_ips.get('ipv6', [])])[:220]}"
    if module == "ASN":
        rows = [
            f"{asn.ip} → AS{','.join(asn.asns) if asn.asns else 'unknown'}"
            for target in report.targets
            for asn in target.asn
        ]
        return "; ".join(rows[:6]) or "No ASN data."
    if module == "CDN":
        rows = [
            f"{target.target}: {target.cdn.provider} ({target.cdn.confidence_label})"
            for target in report.targets
            if target.cdn
        ]
        return "; ".join(rows[:6]) or "No CDN evidence."
    if module == "TCP":
        endpoints = [
            f"{row.ip}:{row.port} {row.status}"
            for target in report.targets
            for row in target.ports
        ]
        return "; ".join(endpoints[:10]) or "No TCP results."
    if module == "TLS":
        rows = [
            f"{row.ip}:{row.port} {row.tls_version or 'failed'} SNI={row.sni or '-'} verified={row.certificate_verified}"
            for target in report.targets
            for row in target.tls
        ]
        return "; ".join(rows[:8]) or "No TLS results."
    if module == "HTTP":
        rows = [
            f"{row.url} → {row.status_code if row.status_code is not None else 'failed'}"
            for target in report.targets
            for row in target.http
        ]
        return "; ".join(rows[:8]) or "No HTTP results."
    if module == "DISCOVERY":
        return f"{len(report.discovery)} discovered; {sum(1 for host in report.discovery if host.reachable)} reachable."
    if module == "IAM":
        comparisons = report.iam.get("comparisons", []) if report.iam else []
        if not comparisons:
            return "No baseline comparison."
        return "; ".join(f"{item.get('target')}: {item.get('classification')}" for item in comparisons[:8])
    return "No result data."


def render_explanations(report: Report, console) -> None:
    """Print educational panels for modules that actually produced results."""
    present: list[str] = []
    if any(target.dns is not None for target in report.targets):
        present.append("DNS")
    if any(target.asn for target in report.targets):
        present.append("ASN")
    if any(target.cdn is not None for target in report.targets):
        present.append("CDN")
    if any(target.ports or target.tested_ports for target in report.targets):
        present.append("TCP")
    if any(target.tls for target in report.targets):
        present.append("TLS")
    if any(target.http for target in report.targets):
        present.append("HTTP")
    if report.discovery:
        present.append("DISCOVERY")
    if report.iam:
        present.append("IAM")

    for module in present:
        what, why = _EXPLANATIONS[module]
        text = Text()
        text.append("What we are doing:\n", style="bold cyan")
        text.append(what + "\n\n", style="label")
        text.append("Why it matters:\n", style="bold cyan")
        text.append(why + "\n\n", style="label")
        text.append("Result (actual observations):\n", style="bold cyan")
        text.append(_module_results(report, module), style="success")
        console.print(Panel(text, title=f"{module} MODULE", border_style="cyan", padding=(0, 1)))
