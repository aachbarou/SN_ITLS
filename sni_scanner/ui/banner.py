"""Professional startup banner."""

from __future__ import annotations

import platform
import sys
from pathlib import Path

from rich.console import Group
from rich.panel import Panel
from rich.text import Text

from ..config import VERSION

_ASCII = r"""
  ███████╗███╗   ██╗██╗
  ██╔════╝████╗  ██║██║
  ███████╗██╔██╗ ██║██║
  ╚════██║██║╚██╗██║██║
  ███████║██║ ╚████║██║
  ╚══════╝╚═╝  ╚═══╝╚═╝
"""


def _platform_name() -> str:
    try:
        for line in Path("/etc/os-release").read_text(encoding="utf-8").splitlines():
            if line.startswith("PRETTY_NAME="):
                return line.split("=", 1)[1].strip().strip('"')
    except OSError:
        pass
    return platform.platform()


def print_banner(console, *, no_color: bool = False) -> None:
    """Render the startup banner with real version and environment details."""
    art = Text(_ASCII.strip("\n"), style="brand")
    title = Text("S N I   S C A N N E R", style="bold cyan", justify="center")
    divider = Text("━" * 35, style="brand.dim", justify="center")
    tagline = Text(
        "DNS • CDN • TLS • SNI • HTTP • NETWORK INTELLIGENCE",
        style="bold white",
        justify="center",
    )
    powered = Text("powered by aachbaro__plx", style="bold green", justify="center")
    details = Text(justify="center")
    details.append(f"Version: {VERSION}\n", style="label")
    details.append(f"Platform: {_platform_name()}\n", style="muted")
    details.append(f"Python: {sys.version.split()[0]}\n", style="muted")
    details.append("\nAuthorized Security Testing Only", style="warning")
    body = Group(art, Text(""), title, divider, tagline, Text(""), powered, Text(""), details)
    console.print(Panel(body, border_style="brand" if not no_color else "white", padding=(0, 2)))
