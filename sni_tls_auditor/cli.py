"""Command-line interface for the defensive TLS/SNI auditor."""

from __future__ import annotations

import argparse
import logging
import sys
from typing import Sequence

from . import __version__
from .batch import BatchResult, check_https, read_targets, render_batch_summary, write_csv
from .models import AUTHORIZATION_NOTICE, SEVERITY_ORDER
from .probe import RateLimiter, TlsSniAuditor, normalize_sni, parse_tls_versions
from .reporting import render_report, write_report

LOG = logging.getLogger(__name__)


def _positive_float(value: str) -> float:
    try:
        parsed = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a number") from exc
    if parsed <= 0:
        raise argparse.ArgumentTypeError("must be greater than zero")
    return parsed


def _nonnegative_float(value: str) -> float:
    try:
        parsed = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a number") from exc
    if parsed < 0:
        raise argparse.ArgumentTypeError("must be zero or greater")
    return parsed


def _port(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be an integer") from exc
    if not 1 <= parsed <= 65535:
        raise argparse.ArgumentTypeError("must be between 1 and 65535")
    return parsed


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sni-tls-auditor",
        description=(
            "Defensive TLS/SNI auditor for systems you own or are explicitly "
            "authorized to test. It sends active handshakes; it does not attempt "
            "authentication bypass or exploitation."
        ),
        epilog=(
            "Audit example: python -m sni_tls_auditor --authorized --sni www.example.test "
            "--sni old.example.test --baseline-sni www.example.test 192.0.2.10. "
            "Batch example: python -m sni_tls_auditor --authorized --targets-file targets.txt "
            "--csv-output results.csv"
        ),
    )
    parser.add_argument(
        "target",
        nargs="?",
        help=(
            "authorized target hostname or IP for single-target audit mode; omit "
            "to use --targets-file or the default targets.txt batch mode"
        ),
    )
    parser.add_argument(
        "--targets-file",
        help=(
            "batch mode: read domains from this file, one per line; empty lines "
            "are skipped (default: targets.txt when no target is given)"
        ),
    )
    parser.add_argument(
        "-p",
        "--port",
        type=_port,
        default=443,
        help="target TCP port in audit mode (batch mode always uses 443)",
    )
    parser.add_argument(
        "--sni",
        action="append",
        default=[],
        metavar="NAME",
        help="SNI DNS name to test; repeat in audit mode, at most once in batch mode",
    )
    parser.add_argument(
        "--baseline-sni",
        help="SNI used as the comparison baseline (defaults to the first SNI)",
    )
    parser.add_argument(
        "-t",
        "--timeout",
        type=_positive_float,
        default=5.0,
        help="connect and handshake timeout in seconds (default: 5.0)",
    )
    parser.add_argument(
        "--rate-limit",
        type=_nonnegative_float,
        default=5.0,
        help="maximum probes per second; 0 disables rate limiting (default: 5.0)",
    )
    parser.add_argument(
        "--tls-versions",
        default="1.0,1.1,1.2,1.3",
        help=(
            "comma-separated TLS versions to test: 1.0,1.1,1.2,1.3, "
            "or aliases all/modern/legacy (default: 1.0,1.1,1.2,1.3)"
        ),
    )
    parser.add_argument(
        "--cipher-scan",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="enumerate TLS 1.2 cipher suites when TLS 1.2 is supported (default: enabled)",
    )
    parser.add_argument(
        "--verify-chain",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="perform one trust-chain verification per SNI (default: enabled)",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="report format (default: text)",
    )
    parser.add_argument("-o", "--output", help="audit mode: write the report to a file instead of stdout")
    parser.add_argument(
        "--csv-output",
        help="batch mode: CSV output path (default: sni_tls_results.csv)",
    )
    parser.add_argument(
        "--verify-tls",
        action=argparse.BooleanOptionalAction,
        default=False,
        help=(
            "batch mode: verify certificate chain and hostname (default: disabled "
            "so lab/self-signed certificates can still be inspected)"
        ),
    )
    parser.add_argument(
        "--fail-on",
        choices=("none", "low", "medium", "high"),
        default="none",
        help="return exit code 2 when a finding at or above this severity exists",
    )
    parser.add_argument(
        "--authorized",
        action="store_true",
        help="acknowledge that you own the target or have explicit written permission",
    )
    parser.add_argument("-v", "--verbose", action="count", default=0, help="increase diagnostic logging")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def _run_audit_mode(args: argparse.Namespace) -> int:
    if args.target is None:
        raise ValueError("audit mode requires a target")

    tls_versions = parse_tls_versions(args.tls_versions)
    sni_values = [normalize_sni(item) for item in args.sni]
    baseline_sni = normalize_sni(args.baseline_sni) if args.baseline_sni else None
    if baseline_sni is not None and baseline_sni not in sni_values:
        sni_values.insert(0, baseline_sni)

    auditor = TlsSniAuditor(
        args.target,
        port=args.port,
        sni_values=sni_values,
        timeout=args.timeout,
        tls_versions=tls_versions,
        enumerate_ciphers=args.cipher_scan,
        verify_chain=args.verify_chain,
        rate_limit=args.rate_limit,
        baseline_sni=baseline_sni,
    )
    report = auditor.audit()

    rendered = render_report(report, args.format)
    if args.output:
        path = write_report(report, args.output, args.format)
        print(f"Report written to {path}", file=sys.stderr)
    else:
        print(rendered, end="" if rendered.endswith("\n") else "\n")

    if args.fail_on != "none":
        highest = str(report.summary.get("highest_severity", "none"))
        if SEVERITY_ORDER.get(highest, -1) >= SEVERITY_ORDER[args.fail_on]:
            print(
                f"fail-on threshold reached: highest severity is {highest}",
                file=sys.stderr,
            )
            return 2
    return 0


def _run_batch_mode(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    if args.output:
        parser.error("--output is for audit mode; use --csv-output in batch mode")
    if args.baseline_sni:
        parser.error("--baseline-sni is only valid in audit mode")
    if args.port != 443:
        parser.error("batch HTTPS mode always uses port 443")
    if len(args.sni) > 1:
        parser.error("batch mode accepts at most one --sni value")

    custom_sni = normalize_sni(args.sni[0]) if args.sni else None
    targets_path = args.targets_file or "targets.txt"
    try:
        domains = read_targets(targets_path)
    except OSError as exc:
        print(f"error: cannot read {targets_path}: {exc}", file=sys.stderr)
        return 2
    if not domains:
        print(f"error: no non-empty domains found in {targets_path}", file=sys.stderr)
        return 2

    limiter = RateLimiter(args.rate_limit)
    results: list[BatchResult] = []
    for domain in domains:
        limiter.wait()
        results.append(
            check_https(
                domain,
                custom_sni,
                timeout=args.timeout,
                verify_tls=args.verify_tls,
            )
        )

    csv_path = write_csv(results, args.csv_output or "sni_tls_results.csv")
    print(render_batch_summary(results), end="")
    print(f"CSV written to {csv_path}", file=sys.stderr)
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point. The authorization warning is emitted before parsing."""

    print(AUTHORIZATION_NOTICE, file=sys.stderr)
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.authorized:
        parser.error(
            "--authorized is required. Use this tool only on systems you own or "
            "have explicit written permission to test."
        )
    if args.target is not None and args.targets_file:
        parser.error("choose either a positional target or --targets-file, not both")
    if args.csv_output and args.target is not None and not args.targets_file:
        parser.error(
            "--csv-output requires --targets-file, or omit the positional target "
            "to use targets.txt"
        )

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.WARNING,
        format="%(levelname)s %(name)s: %(message)s",
    )

    try:
        if args.target is None or args.targets_file:
            return _run_batch_mode(args, parser)
        return _run_audit_mode(args)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 130
    except Exception as exc:  # pragma: no cover - defensive top-level guard
        LOG.exception("unexpected audit failure")
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
