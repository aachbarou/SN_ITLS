"""Interactive startup menu that delegates to existing CLI commands."""

from __future__ import annotations

import sys
from pathlib import Path

from rich.panel import Panel
from rich.prompt import Confirm, Prompt
from rich.table import Table
from rich.text import Text

from ..config import (
    DEFAULT_CONCURRENCY,
    DEFAULT_DISCOVERY_LIMIT,
    DEFAULT_DNS_TIMEOUT,
    DEFAULT_HTTP_TIMEOUT,
    DEFAULT_MAX_IPS,
    DEFAULT_PORTS,
    DEFAULT_TCP_TIMEOUT,
    VERSION,
    cache_dir,
)

MENU_ITEMS: tuple[tuple[str, str], ...] = (
    ("1", "Full Network Analysis"),
    ("2", "DNS Intelligence"),
    ("3", "CDN Detection"),
    ("4", "TLS / SNI Analyzer"),
    ("5", "TCP Port Scanner"),
    ("6", "HTTP Analyzer"),
    ("7", "Passive Hostname Discovery"),
    ("8", "Maroc Telecom *6 Diagnostics"),
    ("9", "View Configuration"),
    ("0", "Exit"),
)


def render_menu(console) -> None:
    table = Table(box=None, show_header=False, pad_edge=False)
    table.add_column(style="brand", width=3)
    table.add_column(style="title")
    for key, label in MENU_ITEMS:
        table.add_row(f"[{key}]", label)
    console.print(Panel(table, title="MAIN MENU", border_style="cyan", padding=(0, 2)))


def _ask_target_args(console) -> list[str]:
    default = "targets.txt"
    while True:
        value = Prompt.ask("Target file, domain, or IP", default=default, console=console).strip()
        if not value:
            continue
        if value == "-":
            return ["-f", "-"]
        path = Path(value).expanduser()
        if path.is_file():
            return ["-f", str(path)]
        if path.suffix.lower() in {".txt", ".list"} or "/" in value or "\\" in value:
            console.print(Text(f"File not found: {value}", style="error"))
            continue
        return ["-d", value]


def _ask_tls_args(console) -> list[str]:
    domain = Prompt.ask("Target domain (optional)", default="", console=console).strip()
    ip = Prompt.ask("Explicit destination IP (optional)", default="", console=console).strip()
    port = Prompt.ask("TLS port", default="443", console=console).strip()
    if not domain and not ip:
        console.print(Text("A domain or explicit IP is required for TLS/SNI testing.", style="warning"))
        return []
    argv: list[str] = ["tls"]
    if domain:
        argv.extend(["-d", domain])
    if ip:
        argv.extend(["-i", ip])
    argv.extend(["-p", port])
    return argv


def _ask_discover_args(console) -> list[str]:
    domain = Prompt.ask("Seed domain", console=console).strip()
    if not domain:
        console.print(Text("A seed domain is required.", style="warning"))
        return []
    argv = ["discover", "-d", domain]
    if Confirm.ask("Verify DNS and TCP reachability?", default=True, console=console):
        argv.append("--verify")
    return argv


def _ask_iam_args(console) -> list[str]:
    argv = ["iam", *_ask_target_args(console), "--profile", "subscription"]
    baseline = Prompt.ask("Baseline JSON report (optional)", default="", console=console).strip()
    if baseline:
        if Path(baseline).expanduser().is_file():
            argv.extend(["--baseline", baseline])
        else:
            console.print(Text(f"Baseline not found: {baseline} (continuing without comparison)", style="warning"))
    return argv


def view_configuration(console) -> None:
    table = Table(box=None, show_header=False, pad_edge=False)
    table.add_column(style="muted", width=22)
    table.add_column(style="title")
    table.add_row("Version", VERSION)
    table.add_row("Python", sys.version.split()[0])
    table.add_row("Default ports", ",".join(str(port) for port in DEFAULT_PORTS))
    table.add_row("TCP timeout", f"{DEFAULT_TCP_TIMEOUT:g}s")
    table.add_row("DNS timeout", f"{DEFAULT_DNS_TIMEOUT:g}s")
    table.add_row("HTTP timeout", f"{DEFAULT_HTTP_TIMEOUT:g}s")
    table.add_row("Concurrency", str(DEFAULT_CONCURRENCY))
    table.add_row("Max IPs / family", str(DEFAULT_MAX_IPS))
    table.add_row("Discovery limit", str(DEFAULT_DISCOVERY_LIMIT))
    table.add_row("Cache directory", str(cache_dir()))
    table.add_row("Report formats", "text, json, csv, txt, html")
    console.print(Panel(table, title="CONFIGURATION", border_style="cyan", padding=(0, 2)))


def interactive_menu(console) -> int:
    """Run the interactive menu until the user exits."""
    if not console.is_terminal:
        console.print(Text("Interactive menu requires a terminal. Use a subcommand such as: python3 scanner.py full -f targets.txt", style="warning"))
        return 2

    # Imported lazily to avoid a module cycle during CLI construction.
    from ..cli import main as cli_main

    while True:
        render_menu(console)
        try:
            choice = Prompt.ask("Select an option", choices=[key for key, _ in MENU_ITEMS], default="0", console=console)
        except (EOFError, KeyboardInterrupt):
            console.print(Text("\nExiting.", style="muted"))
            return 0
        if choice == "0":
            console.print(Text("Exit requested.", style="muted"))
            return 0
        if choice == "9":
            view_configuration(console)
        else:
            try:
                if choice == "1":
                    argv = ["full", *_ask_target_args(console)]
                elif choice == "2":
                    argv = ["dns", *_ask_target_args(console)]
                elif choice == "3":
                    argv = ["cdn", *_ask_target_args(console)]
                elif choice == "4":
                    argv = _ask_tls_args(console)
                elif choice == "5":
                    ports = Prompt.ask(
                        "Ports",
                        default=",".join(str(port) for port in DEFAULT_PORTS),
                        console=console,
                    )
                    argv = ["ports", *_ask_target_args(console), "-p", ports]
                elif choice == "6":
                    argv = ["http", *_ask_target_args(console)]
                elif choice == "7":
                    argv = _ask_discover_args(console)
                elif choice == "8":
                    argv = _ask_iam_args(console)
                else:
                    argv = []
                if argv:
                    result = cli_main(argv)
                    if result not in {0, 130}:
                        console.print(Text(f"Command exited with status {result}.", style="warning"))
            except KeyboardInterrupt:
                console.print(Text("\nScan interrupted. Returning to menu.", style="warning"))
            except Exception as exc:
                console.print(Text(f"Menu action failed: {type(exc).__name__}: {exc}", style="error"))
        try:
            console.input("[dim]Press Enter to return to the menu...[/]")
        except (EOFError, KeyboardInterrupt):
            return 0
