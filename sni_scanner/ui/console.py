"""Console construction and shared colour styles."""

from __future__ import annotations

from rich.console import Console
from rich.theme import Theme


THEME = Theme(
    {
        "brand": "bold cyan",
        "brand.dim": "cyan",
        "success": "green",
        "warning": "yellow",
        "error": "bold red",
        "muted": "grey62",
        "label": "white",
        "module": "cyan",
        "title": "bold white",
    }
)


def make_console(
    *,
    stderr: bool = False,
    no_color: bool = False,
    force_terminal: bool | None = None,
    width: int | None = None,
) -> Console:
    """Build a Rich console suitable for interactive or redirected output."""
    return Console(
        theme=THEME,
        stderr=stderr,
        no_color=no_color,
        force_terminal=force_terminal,
        width=width,
        highlight=False,
        markup=True,
        soft_wrap=False,
    )


def style_for_level(level: str) -> str:
    return {
        "success": "success",
        "warning": "warning",
        "warn": "warning",
        "error": "error",
        "debug": "muted",
        "muted": "muted",
    }.get(level, "label")
