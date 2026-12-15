"""Unit tests for JSON and text report rendering."""

from __future__ import annotations

import json

from sni_tls_auditor.models import (
    AuditReport,
    CertificateInfo,
    Finding,
    ProbeResult,
    SniSummary,
)
from sni_tls_auditor.reporting import render_json, render_text, write_report


def _report() -> AuditReport:
    certificate = CertificateInfo(
        subject="CN=example.test",
        subject_cn="example.test",
        issuer="CN=Test CA",
        sans=["DNS:example.test"],
        san_present=True,
        not_after="2027-01-01T00:00:00+00:00",
        sha256="aa" * 32,
        days_remaining=200,
    )
    probe = ProbeResult(
        kind="version",
        sni="example.test",
        requested_version="TLSv1.2",
        success=True,
        remote_address="192.0.2.10:443",
        negotiated_version="TLSv1.2",
        negotiated_cipher="ECDHE-RSA-AES256-GCM-SHA384",
        certificate=certificate,
        hostname_match=True,
        connect_ms=1.25,
        handshake_ms=8.5,
        total_ms=9.75,
    )
    summary = SniSummary(
        sni="example.test",
        baseline=True,
        supported_versions=["TLSv1.2"],
        observed_ciphers=["ECDHE-RSA-AES256-GCM-SHA384"],
        accepted_tls12_ciphers=["ECDHE-RSA-AES256-GCM-SHA384"],
        certificate=certificate,
        hostname_match=True,
        chain_verified=True,
    )
    finding = Finding(
        code="TLS_WEAK_VERSION",
        severity="high",
        title="Weak TLS version accepted: TLSv1.0",
        detail="Example detail for a reviewable finding.",
        sni="example.test",
    )
    return AuditReport(
        generated_at="2026-12-15T00:00:00+00:00",
        target_host="example.test",
        target_port=443,
        sni_values=["example.test"],
        baseline_sni="example.test",
        options={
            "timeout_seconds": 5.0,
            "rate_limit_probes_per_second": 5.0,
            "tls_versions": ["TLSv1.0", "TLSv1.2"],
            "enumerate_ciphers": True,
            "verify_chain": True,
        },
        probes=[probe],
        sni_summaries=[summary],
        findings=[finding],
        summary={
            "probes_total": 1,
            "probes_successful": 1,
            "probes_failed": 0,
            "inconclusive_probes": 0,
            "supported_versions": ["TLSv1.2"],
            "weak_versions_supported": ["TLSv1.0"],
            "observed_ciphers": ["ECDHE-RSA-AES256-GCM-SHA384"],
            "weak_ciphers_observed": [],
            "hostname_mismatches": 0,
            "chain_checks": 1,
            "chain_failures": 0,
            "findings_total": 1,
            "findings_by_severity": {"info": 0, "low": 0, "medium": 0, "high": 1},
            "highest_severity": "high",
            "duration_ms": 12.5,
        },
        errors=["example discovery error"],
        limitations=["Example limitation."],
    )


def test_json_report_has_stable_structure() -> None:
    data = json.loads(render_json(_report()))

    assert data["tool"] == "sni-tls-auditor"
    assert data["authorization"]["acknowledged"] is True
    assert data["target"] == {"host": "example.test", "port": 443}
    assert data["probes"][0]["negotiated_version"] == "TLSv1.2"
    assert data["findings"][0]["code"] == "TLS_WEAK_VERSION"


def test_text_report_contains_summary_findings_and_timing() -> None:
    rendered = render_text(_report())

    assert "TLS/SNI AUDIT REPORT" in rendered
    assert "AUTHORIZED TARGETS ONLY" in rendered
    assert "SUMMARY" in rendered
    assert "Weak TLS version accepted: TLSv1.0" in rendered
    assert "total=9.75 ms" in rendered
    assert "example discovery error" in rendered
    assert "Example limitation." in rendered


def test_write_report_creates_parent_directory(tmp_path) -> None:
    output = tmp_path / "nested" / "audit.json"
    path = write_report(_report(), output, "json")

    assert path == output
    assert output.exists()
    assert json.loads(output.read_text(encoding="utf-8"))["target"]["host"] == "example.test"
