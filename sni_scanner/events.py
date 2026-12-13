"""Thread-safe-ish event records used by scanners and terminal UIs.

The scanner modules only produce events describing work that actually
happened. UI code decides how to render them.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable


@dataclass
class ScanEvent:
    module: str
    message: str
    target: str | None = None
    level: str = "info"
    phase: str = "progress"
    progress: float | None = None
    elapsed_ms: float | None = None
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    data: dict[str, Any] = field(default_factory=dict)


EventSink = Callable[[ScanEvent], None]


def emit_event(
    sink: EventSink | None,
    module: str,
    message: str,
    *,
    target: str | None = None,
    level: str = "info",
    phase: str = "progress",
    progress: float | None = None,
    elapsed_ms: float | None = None,
    data: dict[str, Any] | None = None,
) -> None:
    if sink is None:
        return
    sink(
        ScanEvent(
            module=module.upper(),
            message=message,
            target=target,
            level=level,
            phase=phase,
            progress=progress,
            elapsed_ms=elapsed_ms,
            data=data or {},
        )
    )
