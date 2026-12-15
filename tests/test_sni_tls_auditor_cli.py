"""CLI tests that stub the auditor so no network is touched."""

from __future__ import annotations

import json

import pytest

from sni_tls_auditor import cli
from sni_tls_auditor.models import AuditReport, Finding, ProbeResult, SniSummary


def _report() -> AuditReport:
    return AuditReport(
        generated_at="2026-12-15T00:00:00+00:00",
        target_host="example.test",
        target_port=443,
        sni_values=["example.test"],
        baseline_sni="example.test",
        options={
            "timeout_seconds": 5.0,
            "rate_limit_probes_per_second": 5.0,
            "tls_versions": ["TLSv1.2"],
            "enumerate_ciphers": False,
            "verify_chain": False,
        },
        probes=[
            ProbeResult(
                kind="version",
                sni="example.test",
                requested_version="TLSv1.2",
                success=True,
                negotiated_version="TLSv1.2",
                negotiated_cipher="ECDHE-RSA-AES256-GCM-SHA384",
                hostname_match=True,
            )
        ],
        sni_summaries=[SniSummary(sni="example.test", baseline=True, supported_versions=["TLSv1.2"])],
        findings=[
            Finding(
                code="TLS_WEAK_VERSION",
                severity="high",
                title="Weak TLS version accepted: TLSv1.0",
                detail="Example finding.",
                sni="example.test",
            )
        ],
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
            "chain_checks": 0,
            "chain_failures": 0,
            "findings_total": 1,
            "findings_by_severity": {"info": 0, "low": 0, "medium": 0, "high": 1},
            "highest_severity": "high",
            "duration_ms": 1.0,
        },
    )


class StubAuditor:
    captured: dict[str, object] = {}

    def __init__(self, *args, **kwargs) -> None:
        StubAuditor.captured = {"args": args, "kwargs": kwargs}

    def audit(self) -> AuditReport:
        return _report()


def test_cli_prints_warning_and_requires_authorization(capsys) -> None:
    with pytest.raises(SystemExit) as excinfo:
        cli.main(["example.test"])

    assert excinfo.value.code == 2
    stderr = capsys.readouterr().err
    assert "AUTHORIZED TARGETS ONLY" in stderr
    assert "--authorized is required" in stderr


def test_cli_renders_json_with_stubbed_auditor(monkeypatch, capsys) -> None:
    monkeypatch.setattr(cli, "TlsSniAuditor", StubAuditor)

    rc = cli.main(
        [
            "--authorized",
            "--format",
            "json",
            "--no-cipher-scan",
            "--no-verify-chain",
            "--sni",
            "example.test",
            "example.test",
        ]
    )

    captured = capsys.readouterr()
    assert rc == 0
    data = json.loads(captured.out)
    assert data["target"]["host"] == "example.test"
    assert data["findings"][0]["code"] == "TLS_WEAK_VERSION"
    assert "AUTHORIZED TARGETS ONLY" in captured.err
    assert StubAuditor.captured["kwargs"]["sni_values"] == ["example.test"]


def test_cli_fail_on_returns_two_when_threshold_is_met(monkeypatch, capsys) -> None:
    monkeypatch.setattr(cli, "TlsSniAuditor", StubAuditor)

    rc = cli.main(["--authorized", "--fail-on", "high", "example.test"])

    captured = capsys.readouterr()
    assert rc == 2
    assert "fail-on threshold reached" in captured.err


def test_cli_writes_report_file(monkeypatch, tmp_path, capsys) -> None:
    monkeypatch.setattr(cli, "TlsSniAuditor", StubAuditor)
    output = tmp_path / "audit.json"

    rc = cli.main(["--authorized", "--format", "json", "-o", str(output), "example.test"])

    captured = capsys.readouterr()
    assert rc == 0
    assert captured.out == ""
    assert output.exists()
    assert "Report written to" in captured.err
    assert json.loads(output.read_text(encoding="utf-8"))["target"]["host"] == "example.test"
