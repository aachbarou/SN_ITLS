"""Maroc Telecom *6 observational comparison mode."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterable

from .config import IAM_DISCLAIMER
from .models import TargetResult


def load_baseline(path: str | Path) -> tuple[dict[str, dict[str, Any]], str | None]:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return {}, f"unable to load baseline report: {type(exc).__name__}: {exc}"
    targets = data.get("targets") if isinstance(data, dict) else None
    if not isinstance(targets, list):
        return {}, "baseline report does not contain a targets list"
    mapped: dict[str, dict[str, Any]] = {}
    for item in targets:
        if isinstance(item, dict) and item.get("target"):
            mapped[str(item["target"])] = item
    return mapped, None


def _open_endpoints(target: dict[str, Any] | TargetResult) -> set[str]:
    if isinstance(target, TargetResult):
        rows = target.ports
        return {f"{row.ip}:{row.port}" for row in rows if row.status == "open"}
    endpoints: set[str] = set()
    for row in target.get("ports", []) or []:
        if isinstance(row, dict) and row.get("status") == "open":
            endpoints.add(f"{row.get('ip')}:{row.get('port')}")
    return endpoints


def _tls_endpoints(target: dict[str, Any] | TargetResult) -> set[str]:
    if isinstance(target, TargetResult):
        return {f"{row.ip}:{row.port}" for row in target.tls if row.success}
    endpoints: set[str] = set()
    for row in target.get("tls", []) or []:
        if isinstance(row, dict) and row.get("success"):
            endpoints.add(f"{row.get('ip')}:{row.get('port')}")
    return endpoints


def _http_statuses(target: dict[str, Any] | TargetResult) -> dict[str, Any]:
    if isinstance(target, TargetResult):
        return {row.url: row.status_code for row in target.http}
    return {
        str(row.get("url")): row.get("status_code")
        for row in target.get("http", []) or []
        if isinstance(row, dict)
    }


def _latency(target: dict[str, Any] | TargetResult) -> dict[str, Any]:
    if isinstance(target, TargetResult):
        return dict(target.latencies)
    value = target.get("latencies")
    return value if isinstance(value, dict) else {}


def compare_with_baseline(
    current_targets: Iterable[TargetResult],
    baseline_path: str | Path,
    *,
    current_profile: str = "current",
    baseline_profile: str = "baseline",
) -> dict[str, Any]:
    baseline, error = load_baseline(baseline_path)
    comparisons: list[dict[str, Any]] = []
    for current in current_targets:
        baseline_target = baseline.get(current.target)
        if baseline_target is None:
            comparisons.append(
                {
                    "target": current.target,
                    "classification": "inconclusive",
                    "current_conclusion": current.diagnostic_conclusion,
                    "baseline_conclusion": "not_found",
                    "current_open_endpoints": sorted(_open_endpoints(current)),
                    "baseline_open_endpoints": [],
                    "only_in_current": [],
                    "only_in_baseline": [],
                    "tls_only_in_current": [],
                    "tls_only_in_baseline": [],
                    "http_status_differences": {},
                    "latency_delta_ms": {},
                    "notes": ["Target is absent from the baseline report; comparison is inconclusive."],
                }
            )
            continue
        current_conclusion = current.diagnostic_conclusion
        baseline_conclusion = str(baseline_target.get("diagnostic_conclusion", "inconclusive"))
        current_open = _open_endpoints(current)
        baseline_open = _open_endpoints(baseline_target)
        current_tls = _tls_endpoints(current)
        baseline_tls = _tls_endpoints(baseline_target)
        current_http = _http_statuses(current)
        baseline_http = _http_statuses(baseline_target)
        current_latency = _latency(current)
        baseline_latency = _latency(baseline_target)
        latency_delta: dict[str, Any] = {}
        for key, value in current_latency.items():
            other = baseline_latency.get(key)
            if isinstance(value, (int, float)) and isinstance(other, (int, float)):
                latency_delta[key] = round(value - other, 3)

        if "inconclusive" in {current_conclusion, baseline_conclusion}:
            classification = "inconclusive"
        elif current_conclusion == "reachable" and baseline_conclusion == "reachable":
            classification = "reachable_in_both"
        elif current_conclusion == "reachable" and baseline_conclusion == "unreachable":
            classification = "reachable_only_in_current_profile"
        elif current_conclusion == "unreachable" and baseline_conclusion == "reachable":
            classification = "reachable_only_in_baseline_profile"
        else:
            classification = "unreachable_in_both"

        notes: list[str] = []
        if classification.endswith("only_in_current_profile"):
            notes.append(
                "The target was reachable in the current profile and not in the baseline profile. "
                "This is not evidence of *6 inclusion or zero-rating."
            )
        if classification.endswith("only_in_baseline_profile"):
            notes.append(
                "The target was reachable in the baseline profile and not in the current profile. "
                "Consider retesting, because transient filtering or CDN address changes can cause differences."
            )
        if current_open != baseline_open:
            notes.append("Open TCP endpoint sets differ between profiles.")
        if current_http != baseline_http:
            notes.append("HTTP status codes differ between profiles.")
        comparisons.append(
            {
                "target": current.target,
                "classification": classification,
                "current_conclusion": current_conclusion,
                "baseline_conclusion": baseline_conclusion,
                "current_open_endpoints": sorted(current_open),
                "baseline_open_endpoints": sorted(baseline_open),
                "only_in_current": sorted(current_open - baseline_open),
                "only_in_baseline": sorted(baseline_open - current_open),
                "tls_only_in_current": sorted(current_tls - baseline_tls),
                "tls_only_in_baseline": sorted(baseline_tls - current_tls),
                "http_status_differences": {
                    url: {"current": current_http.get(url), "baseline": baseline_http.get(url)}
                    for url in sorted(set(current_http) | set(baseline_http))
                    if current_http.get(url) != baseline_http.get(url)
                },
                "latency_delta_ms": latency_delta,
                "notes": notes,
            }
        )
    return {
        "mode": "iam",
        "current_profile": current_profile,
        "baseline_profile": baseline_profile,
        "baseline_path": str(baseline_path),
        "zero_rating_assessment": "not_assessed",
        "conclusive": False,
        "disclaimer": IAM_DISCLAIMER,
        "comparisons": comparisons,
        "errors": [error] if error else [],
    }
