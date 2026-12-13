"""Rich logging integration shared with the Live console."""

from __future__ import annotations

import logging


def make_rich_handler(console) -> logging.Handler | None:
    try:
        from rich.logging import RichHandler
    except ImportError:
        return None
    return RichHandler(
        console=console,
        show_time=True,
        show_path=False,
        markup=False,
        rich_tracebacks=True,
        log_time_format="%H:%M:%S",
    )
