"""Command-line interface for the upgraded SNI Scanner."""

from __future__ import annotations

import argparse
import logging
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from .asn import ASNLookup
from .cloudflare import get_cloudflare_ranges
from .config import (
    CDN_DISCLAIMER,
    DEFAULT_CLOUDFLARE_CACHE_TTL,
    DEFAULT_CONCURRENCY,
    DEFAULT_DISCOVERY_LIMIT,
    DEFAULT_DNS_TIMEOUT,
    DEFAULT_HTTP_TIMEOUT,
    DEFAULT_MAX_IPS,
    DEFAULT_MAX_REDIRECTS,
    DEFAULT_PORTS,
    DEFAULT_RETRIES,
    DEFAULT_TCP_TIMEOUT,
    DISCOVERY_DISCLAIMER,
    IAM_DISCLAIMER,
    VERSION,
)
from .discovery import discover_hostnames
from .iam import compare_with_baseline
from .logging_setup import configure_logging
from .models import TargetResult
from .orchestrator import AnalysisOptions, analyze_target
from .reporting import build_report, serialize_report, write_report
from .ui.banner import print_banner
from .ui.console import make_console
from .ui.explanations import render_explanations
from .ui.menu import interactive_menu
from .ui.progress import make_event_sink
from .ui.summary import render_summary
from .utils import (
    parse_ports,
    parse_ip,
    read_targets,
    utc_now_iso,
    validate_target,
)

LOG = logging.getLogger(__name__)


def _add_output_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--format", choices=["text", "json", "csv", "txt", "html"], default="text")
    parser.add_argument("-o", "--output", help="write the report to this file")
    parser.add_argument("-v", "--verbose", action="count", default=0, help="increase log verbosity")
    parser.add_argument("-q", "--quiet", action="store_true", help="suppress progress output")
    parser.add_argument("--log-file", help="append logs to this file")
    parser.add_argument("--explain", action="store_true", help="print educational module explanations")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colour output")


def _add_target_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("-d", "--domain", action="append", default=[], help="target domain (repeatable)")
    parser.add_argument("-f", "--file", help="file with one domain or IP per line ('-' for stdin)")
    parser.add_argument("targets", nargs="*", help="additional domains or IP addresses")


def _add_network_args(parser: argparse.ArgumentParser, *, dns: bool = True) -> None:
    parser.add_argument("-t", "--timeout", type=float, default=DEFAULT_TCP_TIMEOUT, help="TCP/TLS connect timeout in seconds")
    if dns:
        parser.add_argument("--dns-timeout", type=float, default=DEFAULT_DNS_TIMEOUT, help="DNS query timeout in seconds")
    parser.add_argument("--http-timeout", type=float, default=DEFAULT_HTTP_TIMEOUT, help="HTTP timeout in seconds")
    parser.add_argument("--concurrency", type=int, default=DEFAULT_CONCURRENCY, help="maximum concurrent operations")
    parser.add_argument("-r", "--retries", type=int, default=DEFAULT_RETRIES, help="TCP connect attempts per endpoint")
    parser.add_argument("--max-ips", type=int, default=DEFAULT_MAX_IPS, help="maximum IPs tested per address family")
    if dns:
        parser.add_argument("--resolver", action="append", default=[], help="DNS resolver IP (repeatable)")


def _add_tls_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--tls-version",
        choices=["auto", "1.2", "1.3", "both"],
        default="auto",
        help="TLS version to require; 'both' tests 1.2 and 1.3 separately",
    )
    parser.add_argument("--no-verify-tls", dest="verify_tls", action="store_false", help="skip certificate chain verification")
    parser.set_defaults(verify_tls=True)


def _add_http_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--follow-redirects",
        choices=["none", "same-site", "all"],
        default="same-site",
        help="redirect policy; cross-site redirects are blocked by default",
    )
    parser.add_argument("--max-redirects", type=int, default=DEFAULT_MAX_REDIRECTS, help="maximum redirect hops")
    parser.add_argument("--no-plain-http", dest="check_http_plain", action="store_false", help="skip the port 80 check")
    parser.add_argument("--https-port", type=int, default=443, help="TCP port for HTTPS checks")
    parser.add_argument("--http-port", type=int, default=80, help="TCP port for plain HTTP checks")
    parser.set_defaults(check_http_plain=True)


def _add_cdn_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--rdap", dest="rdap", action="store_true", help="enable public RDAP allocation lookups")
    parser.add_argument("--no-rdap", dest="rdap", action="store_false", help="disable public RDAP allocation lookups")
    parser.set_defaults(rdap=True)
    parser.add_argument("--no-cloudflare-ranges", dest="cloudflare_ranges", action="store_false", help="skip official Cloudflare IP range verification")
    parser.add_argument("--refresh-cloudflare-ranges", action="store_true", help="force refresh of the cached Cloudflare range snapshot")
    parser.add_argument("--cloudflare-timeout", type=float, default=10.0, help="Cloudflare range download timeout")
    parser.set_defaults(cloudflare_ranges=True)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scanner.py",
        description="SNI Scanner: DNS, TCP, CDN, TLS/SNI, HTTP, passive discovery, and *6 diagnostics.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    parser.add_argument("--menu", action="store_true", help="show the interactive menu")
    parser.add_argument("--explain", dest="global_explain", action="store_true", help="print educational module explanations")
    parser.add_argument("--no-color", dest="global_no_color", action="store_true", help="disable ANSI colour output")
    parser.add_argument("--verbose", dest="global_verbose", action="count", default=0, help="increase log verbosity")
    parser.add_argument("--quiet", dest="global_quiet", action="store_true", help="suppress progress and summary output")
    subparsers = parser.add_subparsers(dest="command")

    scan = subparsers.add_parser("scan", help="DNS resolution and TCP port scan")
    _add_target_args(scan)
    _add_network_args(scan)
    scan.add_argument("-p", "--ports", default=",".join(str(port) for port in DEFAULT_PORTS))
    _add_output_args(scan)

    dns_parser = subparsers.add_parser("dns", help="A, AAAA, CNAME, NS, and MX analysis")
    _add_target_args(dns_parser)
    dns_parser.add_argument("--dns-timeout", type=float, default=DEFAULT_DNS_TIMEOUT)
    dns_parser.add_argument("--resolver", action="append", default=[])
    _add_output_args(dns_parser)

    cdn = subparsers.add_parser("cdn", help="multi-signal CDN identification")
    _add_target_args(cdn)
    _add_network_args(cdn)
    _add_tls_args(cdn)
    _add_http_args(cdn)
    _add_cdn_args(cdn)
    cdn.add_argument("--tls-port", action="append", type=int, default=[], help="TLS port to test (repeatable; default 443)")
    _add_output_args(cdn)

    tls = subparsers.add_parser("tls", help="TLS handshake and certificate test with explicit SNI")
    _add_target_args(tls)
    tls.add_argument("-i", "--ip", help="explicit IP address to connect to")
    tls.add_argument("--sni", help="explicit SNI hostname (defaults to the target domain)")
    tls.add_argument("-p", "--port", type=int, default=443, help="TCP port for the TLS handshake")
    tls.add_argument("-t", "--timeout", type=float, default=DEFAULT_TCP_TIMEOUT)
    tls.add_argument("--concurrency", type=int, default=DEFAULT_CONCURRENCY)
    tls.add_argument("--max-ips", type=int, default=DEFAULT_MAX_IPS)
    tls.add_argument("--resolver", action="append", default=[])
    tls.add_argument("--dns-timeout", type=float, default=DEFAULT_DNS_TIMEOUT)
    _add_tls_args(tls)
    _add_output_args(tls)

    ports = subparsers.add_parser("ports", help="concurrent TCP port scanning")
    _add_target_args(ports)
    _add_network_args(ports)
    ports.add_argument("-p", "--ports", default=",".join(str(port) for port in DEFAULT_PORTS))
    _add_output_args(ports)

    http = subparsers.add_parser("http", help="HTTP/HTTPS connectivity, status, redirects, and headers")
    _add_target_args(http)
    _add_network_args(http)
    _add_http_args(http)
    _add_output_args(http)

    full = subparsers.add_parser("full", help="complete DNS, TCP, CDN, TLS/SNI, and HTTP analysis")
    _add_target_args(full)
    _add_network_args(full)
    _add_tls_args(full)
    _add_http_args(full)
    _add_cdn_args(full)
    full.add_argument("-p", "--ports", default=",".join(str(port) for port in DEFAULT_PORTS))
    full.add_argument("--tls-port", action="append", type=int, default=[], help="TLS port to test (repeatable; default 443)")
    _add_output_args(full)

    iam = subparsers.add_parser("iam", help="Maroc Telecom *6 observational diagnostic mode")
    _add_target_args(iam)
    _add_network_args(iam)
    _add_tls_args(iam)
    _add_http_args(iam)
    _add_cdn_args(iam)
    iam.add_argument("-p", "--ports", default=",".join(str(port) for port in DEFAULT_PORTS))
    iam.add_argument("--tls-port", action="append", type=int, default=[], help="TLS port to test (repeatable; default 443)")
    iam.add_argument("--baseline", help="baseline JSON report from the comparison profile")
    iam.add_argument("--profile", choices=["normal", "subscription", "unspecified"], default="unspecified")
    iam.add_argument("--baseline-profile", default="normal")
    _add_output_args(iam)

    discover = subparsers.add_parser("discover", help="passive hostname discovery from public sources")
    discover.add_argument("-d", "--domain", required=True, help="seed domain")
    discover.add_argument(
        "--source",
        action="append",
        choices=["crt.sh", "certspotter", "dns"],
        help="public source to use (repeatable; default crt.sh and dns)",
    )
    discover.add_argument("--hostnames", help="user-provided hostname list file")
    discover.add_argument("--limit", type=int, default=DEFAULT_DISCOVERY_LIMIT)
    discover.add_argument("--timeout", type=float, default=15.0, help="public source HTTP timeout")
    discover.add_argument("--dns-timeout", type=float, default=DEFAULT_DNS_TIMEOUT)
    discover.add_argument("--tcp-timeout", type=float, default=DEFAULT_TCP_TIMEOUT)
    discover.add_argument("--resolver", action="append", default=[])
    discover.add_argument("--concurrency", type=int, default=DEFAULT_CONCURRENCY)
    discover.add_argument("--rate-limit", type=float, default=2.0, help="seconds between public source requests")
    discover.add_argument("--verify", action="store_true", help="resolve and TCP-check discovered hostnames")
    discover.add_argument("--verify-tls", action="store_true", help="also verify TLS on reachable hostnames")
    _add_output_args(discover)
    return parser


def _collect_targets(args: argparse.Namespace, *, include_ip_override: bool = False) -> list[str]:
    inline: list[str] = []
    for value in getattr(args, "domain", []) or []:
        inline.extend(part.strip() for part in value.split(",") if part.strip())
    inline.extend(getattr(args, "targets", []) or [])
    raw = read_targets(getattr(args, "file", None), inline)
    if include_ip_override and not raw and getattr(args, "ip", None):
        raw = [args.ip]
    targets: list[str] = []
    invalid: list[str] = []
    for value in raw:
        try:
            normalized, _ = validate_target(value)
            if normalized not in targets:
                targets.append(normalized)
        except ValueError as exc:
            invalid.append(f"{value}: {exc}")
    if invalid:
        LOG.warning("Ignoring %d invalid target(s): %s", len(invalid), "; ".join(invalid))
    return targets


def _tls_versions(value: str) -> list[str]:
    return ["1.2", "1.3"] if value == "both" else [value]


def _validate_common(args: argparse.Namespace) -> None:
    for name in ("timeout", "dns_timeout", "http_timeout", "tcp_timeout", "cloudflare_timeout"):
        value = getattr(args, name, None)
        if value is not None and value <= 0:
            raise ValueError(f"{name.replace('_', '-')} must be positive")
    concurrency = getattr(args, "concurrency", None)
    if concurrency is not None and not 1 <= concurrency <= 512:
        raise ValueError("concurrency must be between 1 and 512")
    max_ips = getattr(args, "max_ips", None)
    if max_ips is not None and max_ips < 1:
        raise ValueError("max-ips must be at least 1")
    retries = getattr(args, "retries", None)
    if retries is not None and retries < 1:
        raise ValueError("retries must be at least 1")
    max_redirects = getattr(args, "max_redirects", None)
    if max_redirects is not None and max_redirects < 0:
        raise ValueError("max-redirects must be zero or greater")
    limit = getattr(args, "limit", None)
    if limit is not None and limit < 1:
        raise ValueError("limit must be at least 1")
    rate_limit = getattr(args, "rate_limit", None)
    if rate_limit is not None and rate_limit < 0:
        raise ValueError("rate-limit must be zero or greater")
    for resolver in getattr(args, "resolver", []) or []:
        if parse_ip(resolver) is None:
            raise ValueError(f"invalid resolver IP: {resolver!r}")
    port = getattr(args, "port", None)
    if port is not None:
        parse_ports([port])
    for port in getattr(args, "tls_port", []) or []:
        parse_ports([port])
    for name in ("https_port", "http_port"):
        port = getattr(args, name, None)
        if port is not None:
            parse_ports([port])


def _options_from_args(args: argparse.Namespace, mode: str) -> AnalysisOptions:
    ports = parse_ports(getattr(args, "ports", ",".join(str(port) for port in DEFAULT_PORTS)))
    if mode == "tls":
        tls_ports = [args.port]
    else:
        tls_ports = list(getattr(args, "tls_port", []) or [])
        if not tls_ports:
            tls_ports = [443]
    return AnalysisOptions(
        ports=ports,
        tcp_timeout=getattr(args, "timeout", DEFAULT_TCP_TIMEOUT),
        dns_timeout=getattr(args, "dns_timeout", DEFAULT_DNS_TIMEOUT),
        http_timeout=getattr(args, "http_timeout", DEFAULT_HTTP_TIMEOUT),
        concurrency=getattr(args, "concurrency", DEFAULT_CONCURRENCY),
        retries=getattr(args, "retries", DEFAULT_RETRIES),
        resolvers=list(getattr(args, "resolver", []) or []),
        max_ips=getattr(args, "max_ips", DEFAULT_MAX_IPS),
        tls_ports=tls_ports,
        tls_versions=_tls_versions(getattr(args, "tls_version", "auto")),
        verify_tls=bool(getattr(args, "verify_tls", True)),
        follow_redirects=getattr(args, "follow_redirects", "same-site"),
        max_redirects=getattr(args, "max_redirects", DEFAULT_MAX_REDIRECTS),
        rdap=bool(getattr(args, "rdap", False)),
        ip_override=getattr(args, "ip", None),
        sni=getattr(args, "sni", None),
        check_http_plain=bool(getattr(args, "check_http_plain", True)),
        https_port=getattr(args, "https_port", 443),
        http_port=getattr(args, "http_port", 80),
    )


def _analyze_many(
    targets: list[str],
    mode: str,
    options: AnalysisOptions,
    asn_lookup: ASNLookup | None,
    ranges,
    event_sink=None,
) -> tuple[list[TargetResult], list[str]]:
    errors: list[str] = []
    results: dict[str, TargetResult] = {}
    workers = max(1, min(options.concurrency, len(targets)))
    executor = ThreadPoolExecutor(max_workers=workers)
    futures = {
        executor.submit(
            analyze_target,
            target,
            mode,
            options,
            asn_lookup=asn_lookup,
            ranges=ranges,
            event_sink=event_sink,
        ): target
        for target in targets
    }
    interrupted = False
    try:
        for future in as_completed(futures):
            target = futures[future]
            try:
                results[target] = future.result()
            except Exception as exc:
                LOG.exception("Analysis failed for %s", target)
                normalized, target_type = validate_target(target)
                results[target] = TargetResult(
                    target=normalized,
                    target_type=target_type,
                    timestamp=utc_now_iso(),
                    diagnostic_conclusion="inconclusive",
                    notes=[f"analysis failed: {type(exc).__name__}: {exc}"],
                )
                errors.append(f"{target}: {type(exc).__name__}: {exc}")
    except KeyboardInterrupt:
        interrupted = True
        for future in futures:
            future.cancel()
        raise
    finally:
        executor.shutdown(wait=not interrupted, cancel_futures=interrupted)
    return [results[target] for target in targets if target in results], errors


def _write_or_print(report, args: argparse.Namespace) -> None:
    rendered = serialize_report(report, args.format)
    if args.output:
        path = write_report(report, args.format, args.output)
        if not args.quiet:
            print(f"Report written to {path}", file=sys.stderr)
    else:
        print(rendered, end="" if rendered.endswith("\n") else "\n")


def _run_discover(
    args: argparse.Namespace,
    *,
    console,
    verbose: int,
    quiet: bool,
    explain: bool,
) -> int:
    _validate_common(args)
    user_hostnames = read_targets(args.hostnames) if args.hostnames else []
    sources = args.source or ["crt.sh", "dns"]
    sink = make_event_sink(
        console,
        total_targets=1,
        enabled_modules=["DISCOVERY"],
        verbose=bool(verbose),
        quiet=quiet,
    )
    started = time.monotonic()
    sink.start()
    try:
        result = discover_hostnames(
            args.domain,
            sources=sources,
            user_hostnames=user_hostnames,
            limit=args.limit,
            timeout=args.timeout,
            rate_limit_seconds=args.rate_limit,
            verify=args.verify or args.verify_tls,
            tls_verify=args.verify_tls,
            dns_analyzer=None,
            tcp_timeout=args.tcp_timeout,
            concurrency=args.concurrency,
            event_sink=sink.emit,
        )
    finally:
        sink.stop()
    duration = time.monotonic() - started
    report = build_report(
        "discover",
        utc_now_iso(),
        [],
        options={"sources": sources, "verify": args.verify, "limit": args.limit},
        discovery=result.hosts,
        disclaimers=[DISCOVERY_DISCLAIMER],
        errors=result.errors,
    )
    _write_or_print(report, args)
    if not quiet:
        render_summary(report, console, duration_seconds=duration)
        if explain:
            render_explanations(report, console)
    return 0


def _run_analysis(
    args: argparse.Namespace,
    mode: str,
    *,
    console,
    verbose: int,
    quiet: bool,
    explain: bool,
) -> int:
    _validate_common(args)
    targets = _collect_targets(args, include_ip_override=(mode == "tls"))
    if not targets:
        raise ValueError("no valid targets supplied; use -d, -f, a positional target, or -i for TLS")
    options = _options_from_args(args, mode)

    asn_lookup = None
    ranges = None
    errors: list[str] = []
    if mode in {"cdn", "full", "iam"}:
        asn_lookup = ASNLookup(timeout=options.dns_timeout)
        if getattr(args, "cloudflare_ranges", True):
            ranges = get_cloudflare_ranges(
                timeout=getattr(args, "cloudflare_timeout", 10.0),
                ttl_seconds=DEFAULT_CLOUDFLARE_CACHE_TTL,
                force_refresh=getattr(args, "refresh_cloudflare_ranges", False),
            )
            if ranges.errors:
                errors.extend(f"Cloudflare ranges: {item}" for item in ranges.errors)
            if ranges.stale:
                errors.append("Cloudflare range verification used a stale cached snapshot.")

    enabled_modules = {
        "dns": ["DNS"],
        "scan": ["DNS", "TCP"],
        "ports": ["DNS", "TCP"],
        "tls": ["DNS", "TLS"],
        "http": ["DNS", "HTTP"],
        "cdn": ["DNS", "ASN", "TLS", "HTTP", "CDN"],
        "full": ["DNS", "ASN", "TCP", "TLS", "HTTP", "CDN"],
        "iam": ["DNS", "ASN", "TCP", "TLS", "HTTP", "CDN"],
    }.get(mode, ["DNS"])
    sink = make_event_sink(
        console,
        total_targets=len(targets),
        enabled_modules=enabled_modules,
        verbose=bool(verbose),
        quiet=quiet,
    )
    started = time.monotonic()
    sink.start()
    try:
        results, analysis_errors = _analyze_many(
            targets,
            mode,
            options,
            asn_lookup,
            ranges,
            event_sink=sink.emit,
        )
    finally:
        sink.stop()
    duration = time.monotonic() - started
    errors.extend(analysis_errors)
    disclaimers: list[str] = []
    iam: dict | None = None
    if mode in {"cdn", "full", "iam"}:
        disclaimers.append(CDN_DISCLAIMER)
    if mode == "iam":
        disclaimers.append(IAM_DISCLAIMER)
        if args.baseline:
            iam = compare_with_baseline(
                results,
                args.baseline,
                current_profile=args.profile,
                baseline_profile=args.baseline_profile,
            )
            errors.extend(iam.get("errors", []) or [])
        else:
            iam = {
                "mode": "iam",
                "current_profile": args.profile,
                "zero_rating_assessment": "not_assessed",
                "conclusive": False,
                "disclaimer": IAM_DISCLAIMER,
                "comparisons": [],
                "errors": [],
                "notes": [
                    "No baseline report was supplied. Results describe reachability only and cannot "
                    "establish *6 inclusion or zero-rating."
                ],
            }

    report = build_report(
        mode,
        utc_now_iso(),
        results,
        options={
            "ports": options.ports,
            "tcp_timeout": options.tcp_timeout,
            "dns_timeout": options.dns_timeout,
            "http_timeout": options.http_timeout,
            "concurrency": options.concurrency,
            "retries": options.retries,
            "resolvers": options.resolvers,
            "max_ips": options.max_ips,
            "tls_ports": options.tls_ports,
            "tls_versions": options.tls_versions,
            "verify_tls": options.verify_tls,
            "follow_redirects": options.follow_redirects,
            "max_redirects": options.max_redirects,
            "rdap": options.rdap,
            "ip_override": options.ip_override,
            "sni": options.sni,
            "check_http_plain": options.check_http_plain,
            "https_port": options.https_port,
            "http_port": options.http_port,
        },
        iam=iam,
        disclaimers=disclaimers,
        errors=errors,
        version=VERSION,
    )
    _write_or_print(report, args)
    if not quiet:
        render_summary(report, console, duration_seconds=duration)
        if explain:
            render_explanations(report, console)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    verbose = int(getattr(args, "global_verbose", 0) or 0) + int(getattr(args, "verbose", 0) or 0)
    quiet = bool(getattr(args, "global_quiet", False) or getattr(args, "quiet", False))
    explain = bool(getattr(args, "global_explain", False) or getattr(args, "explain", False))
    no_color = bool(getattr(args, "global_no_color", False) or getattr(args, "no_color", False))
    args.verbose = verbose
    args.quiet = quiet
    args.explain = explain
    console = make_console(stderr=True, no_color=no_color)
    configure_logging(verbose, quiet, getattr(args, "log_file", None), console=console)
    if args.command is None:
        print_banner(console, no_color=no_color)
        if args.menu or (sys.stdin.isatty() and console.is_terminal):
            try:
                return interactive_menu(console)
            except KeyboardInterrupt:
                console.print("interrupted", style="warning")
                return 130
        console.print(
            "No command supplied. Use --help for command syntax, or run in a terminal for the interactive menu.",
            style="warning",
        )
        parser.print_help()
        return 2
    try:
        if args.command == "discover":
            return _run_discover(args, console=console, verbose=verbose, quiet=quiet, explain=explain)
        mode = args.command
        return _run_analysis(
            args,
            mode,
            console=console,
            verbose=verbose,
            quiet=quiet,
            explain=explain,
        )
    except ValueError as exc:
        console.print(f"error: {exc}", style="error")
        return 2
    except KeyboardInterrupt:
        console.print("interrupted", style="warning")
        return 130
    except Exception as exc:
        LOG.exception("unexpected failure")
        console.print(f"error: {type(exc).__name__}: {exc}", style="error")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
