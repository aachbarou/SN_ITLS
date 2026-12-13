from __future__ import annotations

import io
import sys

from rich.console import Console

from sni_scanner import cli
from sni_scanner.config import VERSION
from sni_scanner.events import ScanEvent
from sni_scanner.models import DNSResult, PortResult, TargetResult
from sni_scanner.orchestrator import AnalysisOptions, analyze_target
from sni_scanner.reporting import build_report
from sni_scanner.ui.banner import print_banner
from sni_scanner.ui.console import THEME
from sni_scanner.ui.explanations import render_explanations
from sni_scanner.ui.menu import interactive_menu
from sni_scanner.ui.progress import PlainEventSink, ScanDisplayState
from sni_scanner.ui.summary import render_summary


def _console() -> tuple[Console, io.StringIO]:
    buffer = io.StringIO()
    console = Console(file=buffer, force_terminal=False, width=120, theme=THEME)
    return console, buffer


def test_banner_uses_actual_version_and_python() -> None:
    console, buffer = _console()
    print_banner(console)
    output = buffer.getvalue()
    assert f"Version: {VERSION}" in output
    assert f"Python: {sys.version.split()[0]}" in output
    assert "Authorized Security Testing Only" in output
    assert "S N I   S C A N N E R" in output
    assert "powered by aachbaro__plx" in output


def test_display_state_uses_real_event_order_and_completion() -> None:
    state = ScanDisplayState(1, ["DNS", "TCP"])
    state.apply(ScanEvent("TARGET", "Starting full analysis", target="example.com", phase="start", progress=0.0))
    state.apply(ScanEvent("DNS", "Resolving", target="example.com", phase="start"))
    state.apply(ScanEvent("DNS", "Resolved", target="example.com", phase="complete"))
    state.apply(ScanEvent("TARGET", "DNS stage complete", target="example.com", progress=50.0))
    snapshot = state.snapshot()
    assert snapshot["targets"]["example.com"]["modules"]["DNS"] == "COMPLETE"
    assert snapshot["targets"]["example.com"]["modules"]["TCP"] == "WAITING"
    assert snapshot["aggregate_progress"] == 50.0

    state.apply(ScanEvent("TARGET", "Analysis complete", target="example.com", phase="complete", progress=100.0))
    final = state.snapshot()
    assert final["targets"]["example.com"]["done"] is True
    assert final["targets"]["example.com"]["modules"]["TCP"] == "N/A"
    assert final["aggregate_progress"] == 100.0


def test_plain_event_sink_respects_quiet_and_verbose() -> None:
    quiet_console, quiet_buffer = _console()
    quiet_sink = PlainEventSink(quiet_console, verbose=True, quiet=True)
    quiet_sink.emit(ScanEvent("DNS", "warning", level="warning"))
    assert quiet_buffer.getvalue() == ""

    verbose_console, verbose_buffer = _console()
    verbose_sink = PlainEventSink(verbose_console, verbose=True)
    verbose_sink.emit(ScanEvent("DNS", "A record found", target="example.com", level="success"))
    assert "A record found" in verbose_buffer.getvalue()

    normal_console, normal_buffer = _console()
    normal_sink = PlainEventSink(normal_console, verbose=False)
    normal_sink.emit(ScanEvent("DNS", "A record found", target="example.com", level="success"))
    assert normal_buffer.getvalue() == ""


def test_orchestrator_emits_target_lifecycle_events_for_literal_ip() -> None:
    events: list[ScanEvent] = []
    result = analyze_target("127.0.0.1", "dns", AnalysisOptions(), event_sink=events.append)
    assert result.resolved_ips["ipv4"] == ["127.0.0.1"]
    assert events[0].module == "TARGET"
    assert events[0].phase == "start"
    assert not any(event.module == "DNS" for event in events)
    assert events[-1].module == "TARGET"
    assert events[-1].phase == "complete"
    assert events[-1].progress == 100.0


def test_summary_and_explanations_use_actual_result_fields() -> None:
    target = TargetResult(
        target="example.com",
        target_type="domain",
        timestamp="2026-01-01T00:00:00+00:00",
        resolved_ips={"ipv4": ["192.0.2.10"], "ipv6": []},
        dns=DNSResult(hostname="example.com", ipv4=["192.0.2.10"]),
        ports=[PortResult("192.0.2.10", 443, "open", latency_ms=12.5)],
        tested_ports=[443],
        tcp_connectivity={"open": 1},
        diagnostic_conclusion="reachable",
    )
    report = build_report("ports", "2026-01-01T00:00:00+00:00", [target])
    console, buffer = _console()

    render_summary(report, console, duration_seconds=1.25)
    output = buffer.getvalue()
    assert "example.com" in output
    assert "1 open" in output
    assert "reachable" in output
    assert "CDN" in output and "Not tested" in output

    buffer.seek(0)
    buffer.truncate(0)
    render_explanations(report, console)
    explanations = buffer.getvalue()
    assert "DNS MODULE" in explanations
    assert "192.0.2.10" in explanations
    assert "TCP MODULE" in explanations
    assert "OPEN" not in explanations
    assert "192.0.2.10:443 open" in explanations


def test_cli_parser_preserves_commands_and_accepts_global_flags() -> None:
    parser = cli._build_parser()
    assert parser.parse_args(["full", "-f", "targets.txt"]).command == "full"
    assert parser.parse_args(["dns", "-d", "example.com"]).command == "dns"
    tls = parser.parse_args(["tls", "-d", "example.com", "-p", "443"])
    assert tls.command == "tls" and tls.port == 443
    http = parser.parse_args(["http", "-d", "example.com"])
    assert http.command == "http"
    global_args = parser.parse_args(["--no-color", "--explain", "--verbose", "dns", "-d", "example.com"])
    assert global_args.global_no_color is True
    assert global_args.global_explain is True
    assert global_args.global_verbose == 1


def test_no_argument_noninteractive_launch_shows_banner_and_help(monkeypatch, capsys) -> None:
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    result = cli.main([])
    captured = capsys.readouterr()
    assert result == 2
    assert "S N I   S C A N N E R" in captured.err
    assert "No command supplied" in captured.err
    assert "usage: scanner.py" in captured.out


def test_menu_delegates_http_choice_to_real_cli(monkeypatch) -> None:
    class FakeConsole:
        is_terminal = True

        def print(self, *args, **kwargs) -> None:
            return None

        def input(self, *args, **kwargs) -> str:
            return ""

    calls: list[list[str]] = []
    monkeypatch.setattr("sni_scanner.ui.menu.Prompt.ask", lambda *args, **kwargs: next(choices))
    monkeypatch.setattr("sni_scanner.ui.menu._ask_target_args", lambda console: ["-d", "example.com"])
    monkeypatch.setattr("sni_scanner.cli.main", lambda argv: calls.append(argv) or 0)
    choices = iter(["6", "0"])
    result = interactive_menu(FakeConsole())
    assert result == 0
    assert calls == [["http", "-d", "example.com"]]


def test_main_handles_keyboard_interrupt(monkeypatch, capsys) -> None:
    def interrupted(*args, **kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr(cli, "_run_analysis", interrupted)
    result = cli.main(["dns", "-d", "example.com"])
    captured = capsys.readouterr()
    assert result == 130
    assert "interrupted" in captured.err
