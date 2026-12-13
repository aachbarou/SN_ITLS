from __future__ import annotations

import json
from pathlib import Path

from sni_scanner.iam import compare_with_baseline
from sni_scanner.models import PortResult, TargetResult
from sni_scanner.reporting import build_report


def _target(conclusion: str, open_port: bool = True) -> TargetResult:
    return TargetResult(
        target="example.com",
        target_type="domain",
        timestamp="2026-01-01T00:00:00+00:00",
        resolved_ips={"ipv4": ["104.16.0.1"], "ipv6": []},
        ports=[PortResult("104.16.0.1", 443, "open" if open_port else "closed")],
        tcp_connectivity={"open": 1 if open_port else 0},
        diagnostic_conclusion=conclusion,
        latencies={"dns_ms": 20.0, "tcp_min_open_ms": 10.0 if open_port else None},
    )


def _write_baseline(path: Path, target: TargetResult) -> None:
    report = build_report("full", "2026-01-01T00:00:00+00:00", [target])
    path.write_text(json.dumps(report.to_dict(), indent=2), encoding="utf-8")


def test_iam_comparison_never_claims_zero_rating(tmp_path: Path) -> None:
    baseline_path = tmp_path / "baseline.json"
    _write_baseline(baseline_path, _target("reachable"))
    comparison = compare_with_baseline([_target("reachable")], baseline_path)
    assert comparison["zero_rating_assessment"] == "not_assessed"
    assert comparison["conclusive"] is False
    assert comparison["comparisons"][0]["classification"] == "reachable_in_both"


def test_iam_comparison_marks_difference_without_billing_claim(tmp_path: Path) -> None:
    baseline_path = tmp_path / "baseline.json"
    _write_baseline(baseline_path, _target("unreachable", open_port=False))
    comparison = compare_with_baseline([_target("reachable")], baseline_path)
    item = comparison["comparisons"][0]
    assert item["classification"] == "reachable_only_in_current_profile"
    assert any("not evidence" in note for note in item["notes"])
    assert comparison["zero_rating_assessment"] == "not_assessed"
