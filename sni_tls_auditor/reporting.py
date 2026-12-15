"""JSON and human-readable reporting for TLS/SNI audit results."""

from __future__ import annotations

import json
import textwrap
from pathlib import Path
from typing import Any, Iterable

from .models import AuditReport, Finding, ProbeResult, SniSummary


def render_json(report: AuditReport, indent: int = 2) -> str:
    """Serialize the complete audit report as JSON."""

    return json.dumps(report.to_dict(), indent=indent, ensure_ascii=False)


def _join(values: Iterable[str] | None, empty: str = "none") -> str:
    items = [str(item) for item in (values or []) if item]
    return ", ".join(items) if items else empty


def _label_sni(sni: str | None) -> str:
    return sni if sni else "(no SNI)"


def _yes_no_unknown(value: bool | None, *, yes: str = "yes", no: str = "no", unknown: str = "not checked") -> str:
    if value is True:
        return yes
    if value is False:
        return no
    return unknown


def _ms(value: float | None) -> str:
    return "n/a" if value is None else f"{value:.2f} ms"


def _wrapped(prefix: str, text: str, width: int = 78) -> list[str]:
    return textwrap.wrap(
        text,
        width=width,
        initial_indent=prefix,
        subsequent_indent=" " * len(prefix),
        break_long_words=False,
        break_on_hyphens=False,
    ) or [prefix.rstrip()]


def _render_finding(lines: list[str], finding: Finding) -> None:
    lines.append(
        f"[{finding.severity.upper():6}] {finding.code}: {finding.title}"
    )
    lines.append(f"         SNI: {_label_sni(finding.sni)}")
    lines.extend(_wrapped("         ", finding.detail))


def _render_probe(lines: list[str], index: int, probe: ProbeResult) -> None:
    status = "OK" if probe.success else "FAIL"
    requested = probe.requested_version or "-"
    cipher_note = f" cipher={probe.requested_cipher}" if probe.requested_cipher else ""
    lines.append(
        f"  [{index:03d}] {status:4} kind={probe.kind:7} "
        f"sni={_label_sni(probe.sni)} version={requested}{cipher_note}"
    )
    if probe.success:
        lines.append(
            f"        negotiated={probe.negotiated_version or 'unknown'} "
            f"cipher={probe.negotiated_cipher or 'unknown'} "
            f"hostname_match={_yes_no_unknown(probe.hostname_match)} "
            f"connect={_ms(probe.connect_ms)} handshake={_ms(probe.handshake_ms)} "
            f"total={_ms(probe.total_ms)}"
        )
        if probe.remote_address:
            lines.append(f"        remote={probe.remote_address}")
    else:
        lines.append(
            f"        phase={probe.error_phase or 'unknown'} "
            f"type={probe.error_type or 'unknown'} "
            f"connect={_ms(probe.connect_ms)} handshake={_ms(probe.handshake_ms)} "
            f"total={_ms(probe.total_ms)}"
        )
        if probe.local_policy_limited:
            lines.append("        note=local OpenSSL policy may have prevented this probe")
        if probe.error:
            lines.extend(_wrapped("        error=", probe.error))


def _render_sni_summary(lines: list[str], summary: SniSummary) -> None:
    role = " (baseline)" if summary.baseline else ""
    lines.append(f"SNI: {_label_sni(summary.sni)}{role}")
    lines.append(f"  Supported TLS versions: {_join(summary.supported_versions)}")
    if summary.rejected_versions:
        lines.append(f"  Rejected TLS versions: {_join(summary.rejected_versions)}")
    if summary.inconclusive_versions:
        lines.append(
            f"  Inconclusive (local policy): {_join(summary.inconclusive_versions)}"
        )

    certificate = summary.certificate
    if certificate is None:
        lines.append("  Certificate: not presented or not available")
    else:
        lines.append(f"  Certificate subject: {certificate.subject or 'unknown'}")
        lines.append(f"  Certificate issuer: {certificate.issuer or 'unknown'}")
        lines.append(f"  SHA-256 fingerprint: {certificate.sha256 or 'unknown'}")
        lines.append(f"  SANs: {_join(certificate.sans)}")
        lines.append(
            f"  Validity: {certificate.not_before or 'unknown'} -> "
            f"{certificate.not_after or 'unknown'} "
            f"({certificate.days_remaining if certificate.days_remaining is not None else 'unknown'} days remaining)"
        )
        if summary.certificate_changed_from_baseline is not None:
            lines.append(
                "  Certificate differs from baseline: "
                + _yes_no_unknown(summary.certificate_changed_from_baseline)
            )

    lines.append(
        f"  Hostname match: {_yes_no_unknown(summary.hostname_match, unknown='not compared')}"
    )
    if summary.hostname_match_reason:
        lines.extend(_wrapped("  Hostname detail: ", summary.hostname_match_reason))
    lines.append(
        f"  Chain verification: {_yes_no_unknown(summary.chain_verified, yes='verified', no='failed')}"
    )
    if summary.chain_error:
        lines.extend(_wrapped("  Chain error: ", summary.chain_error))
    lines.append(f"  Observed ciphers: {_join(summary.observed_ciphers)}")
    if not summary.cipher_scan_performed:
        lines.append("  Accepted TLS 1.2 ciphers: scan not run")
    elif summary.accepted_tls12_ciphers:
        lines.append(
            f"  Accepted TLS 1.2 ciphers ({len(summary.accepted_tls12_ciphers)}): "
            f"{_join(summary.accepted_tls12_ciphers)}"
        )
    else:
        lines.append("  Accepted TLS 1.2 ciphers: none accepted")
    lines.append("")


def render_text(report: AuditReport) -> str:
    """Render a human-readable audit report."""

    summary: dict[str, Any] = report.summary
    lines: list[str] = []
    lines.append("=" * 78)
    lines.append("TLS/SNI AUDIT REPORT")
    lines.append("=" * 78)
    lines.append(report.authorization_notice)
    lines.append("")
    lines.append(f"Target: {report.target_host}:{report.target_port}")
    lines.append(f"Generated: {report.generated_at}")
    lines.append(f"Baseline SNI: {_label_sni(report.baseline_sni)}")
    lines.append(
        f"SNI values: {_join(_label_sni(item) for item in report.sni_values)}"
    )
    options = report.options
    lines.append(
        "Options: "
        f"timeout={options.get('timeout_seconds')}s, "
        f"rate_limit={options.get('rate_limit_probes_per_second')}/s, "
        f"tls_versions={_join(options.get('tls_versions'))}, "
        f"cipher_scan={_yes_no_unknown(options.get('enumerate_ciphers'), yes='on', no='off')}, "
        f"chain_verify={_yes_no_unknown(options.get('verify_chain'), yes='on', no='off')}"
    )
    lines.append("")
    lines.append("SUMMARY")
    lines.append(
        f"  Probes: {summary.get('probes_total', 0)} total, "
        f"{summary.get('probes_successful', 0)} successful, "
        f"{summary.get('probes_failed', 0)} failed, "
        f"{summary.get('inconclusive_probes', 0)} locally inconclusive"
    )
    lines.append(f"  Supported TLS versions: {_join(summary.get('supported_versions'))}")
    lines.append(
        f"  Weak TLS versions accepted: {_join(summary.get('weak_versions_supported'))}"
    )
    lines.append(f"  Observed ciphers: {_join(summary.get('observed_ciphers'))}")
    lines.append(f"  Weak ciphers observed: {_join(summary.get('weak_ciphers_observed'))}")
    lines.append(f"  Hostname mismatches: {summary.get('hostname_mismatches', 0)}")
    lines.append(
        f"  Certificate chain failures: {summary.get('chain_failures', 0)} "
        f"of {summary.get('chain_checks', 0)} checks"
    )
    severity_counts = summary.get("findings_by_severity", {}) or {}
    lines.append(
        f"  Findings: {summary.get('findings_total', 0)} total "
        f"(high={severity_counts.get('high', 0)}, medium={severity_counts.get('medium', 0)}, "
        f"low={severity_counts.get('low', 0)}, info={severity_counts.get('info', 0)})"
    )
    lines.append(f"  Highest severity: {summary.get('highest_severity', 'none')}")
    lines.append(f"  Duration: {_ms(summary.get('duration_ms'))}")
    lines.append("")

    if report.errors:
        lines.append("PROBE / DISCOVERY ERRORS")
        for error in report.errors:
            lines.extend(_wrapped("  - ", error))
        lines.append("")

    lines.append("SNI RESULTS")
    for sni_summary in report.sni_summaries:
        _render_sni_summary(lines, sni_summary)

    lines.append("FINDINGS")
    if not report.findings:
        lines.append("  No findings were produced by the configured checks.")
        lines.append("")
    else:
        for finding in report.findings:
            _render_finding(lines, finding)
        lines.append("")

    lines.append("PROBES")
    if not report.probes:
        lines.append("  No probes were run.")
    else:
        for index, probe in enumerate(report.probes, start=1):
            _render_probe(lines, index, probe)
    lines.append("")

    lines.append("LIMITATIONS")
    for limitation in report.limitations:
        lines.extend(_wrapped("  - ", limitation))

    return "\n".join(lines).rstrip() + "\n"


def render_report(report: AuditReport, fmt: str) -> str:
    if fmt == "json":
        return render_json(report)
    if fmt == "text":
        return render_text(report)
    raise ValueError(f"unsupported report format: {fmt!r}")


def write_report(report: AuditReport, output: str | Path, fmt: str) -> Path:
    """Write a rendered report to disk and return the resolved path."""

    path = Path(output)
    path.parent.mkdir(parents=True, exist_ok=True)
    rendered = render_report(report, fmt)
    path.write_text(rendered.rstrip() + "\n", encoding="utf-8")
    return path
