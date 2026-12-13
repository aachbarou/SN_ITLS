"""Logging configuration for CLI use."""

from __future__ import annotations

import logging
from pathlib import Path


def configure_logging(
    verbosity: int = 0,
    quiet: bool = False,
    log_file: str | None = None,
    *,
    console=None,
) -> None:
    if quiet:
        level = logging.ERROR
    elif verbosity >= 2:
        level = logging.DEBUG
    elif verbosity == 1:
        level = logging.INFO
    else:
        level = logging.WARNING

    handler: logging.Handler | None = None
    if console is not None:
        from .ui.logger import make_rich_handler

        handler = make_rich_handler(console)
    handlers: list[logging.Handler] = [handler or logging.StreamHandler()]
    if log_file:
        Path(log_file).parent.mkdir(parents=True, exist_ok=True)
        handlers.append(logging.FileHandler(log_file, encoding="utf-8"))

    logging.basicConfig(
        level=level,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        handlers=handlers,
        force=True,
    )
