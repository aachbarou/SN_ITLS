"""Live, non-fabricated scan progress rendering."""

from __future__ import annotations

import queue
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any

from rich.console import Group
from rich.live import Live
from rich.panel import Panel
from rich.progress_bar import ProgressBar
from rich.table import Table
from rich.text import Text

from ..events import ScanEvent
from .console import style_for_level

_STATUS_STYLES = {
    "WAITING": "muted",
    "RUNNING": "warning",
    "COMPLETE": "success",
    "ERROR": "error",
    "N/A": "muted",
}


@dataclass
class _TargetState:
    target: str
    progress: float = 0.0
    done: bool = False
    status: str = "RUNNING"
    modules: dict[str, str] = field(default_factory=dict)
    last_event: str = ""


class ScanDisplayState:
    """Thread-safe state derived only from emitted scanner events."""

    def __init__(self, total_targets: int, enabled_modules: list[str], verbose: bool = False) -> None:
        self.total_targets = max(0, total_targets)
        self.enabled_modules = list(enabled_modules)
        self.verbose = verbose
        self.started_at = time.monotonic()
        self.targets: dict[str, _TargetState] = {}
        self.events: deque[ScanEvent] = deque(maxlen=10 if verbose else 7)
        self.errors = 0
        self._lock = threading.Lock()

    def apply(self, event: ScanEvent) -> None:
        with self._lock:
            self.events.append(event)
            if event.level == "error":
                self.errors += 1
            if not event.target:
                return
            state = self.targets.get(event.target)
            if state is None:
                state = _TargetState(
                    target=event.target,
                    modules={module: "WAITING" for module in self.enabled_modules},
                )
                self.targets[event.target] = state
            state.last_event = event.message
            module = event.module.upper()
            if module == "TARGET":
                if event.phase in {"complete", "error"} or event.level == "error":
                    state.done = True
                    state.status = "ERROR" if event.phase == "error" or event.level == "error" else "COMPLETE"
                    state.progress = 100.0
                    for name, status in state.modules.items():
                        if status == "WAITING":
                            state.modules[name] = "N/A"
            else:
                if event.phase == "start":
                    state.modules[module] = "RUNNING"
                elif event.phase == "complete":
                    state.modules[module] = "COMPLETE"
                elif event.phase == "error" or event.level == "error":
                    state.modules[module] = "ERROR"
                elif module in state.modules and state.modules[module] == "WAITING":
                    state.modules[module] = "RUNNING"
            if event.progress is not None:
                state.progress = max(state.progress, min(100.0, max(0.0, float(event.progress))))

    @property
    def aggregate_progress(self) -> float:
        with self._lock:
            if self.total_targets <= 0:
                return 0.0
            total = sum(state.progress for state in self.targets.values())
            return min(100.0, total / self.total_targets)

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "targets": {
                    name: {
                        "progress": state.progress,
                        "done": state.done,
                        "status": state.status,
                        "modules": dict(state.modules),
                        "last_event": state.last_event,
                    }
                    for name, state in self.targets.items()
                },
                "events": list(self.events),
                "errors": self.errors,
                "aggregate_progress": min(100.0, sum(s.progress for s in self.targets.values()) / self.total_targets)
                if self.total_targets > 0
                else 0.0,
            }

    def _current_target(self) -> str | None:
        with self._lock:
            for event in reversed(self.events):
                if event.target:
                    return event.target
        return None

    def render(self) -> Group:
        with self._lock:
            targets = {
                name: _TargetState(
                    target=state.target,
                    progress=state.progress,
                    done=state.done,
                    status=state.status,
                    modules=dict(state.modules),
                    last_event=state.last_event,
                )
                for name, state in self.targets.items()
            }
            events = list(self.events)
            errors = self.errors
            aggregate = min(100.0, sum(s.progress for s in targets.values()) / self.total_targets) if self.total_targets else 0.0
        current = None
        for event in reversed(events):
            if event.target:
                current = event.target
                break
        completed = sum(1 for state in targets.values() if state.done)
        elapsed = time.monotonic() - self.started_at

        header = Panel(
            Text("SNI SCANNER  ·  LIVE ANALYSIS", style="brand", justify="center"),
            border_style="brand",
            padding=(0, 1),
        )
        target_line = Text()
        target_line.append("TARGET: ", style="muted")
        target_line.append(current or "waiting for target", style="title")
        progress_bar = ProgressBar(
            total=100,
            completed=aggregate,
            width=42,
            complete_style="green",
            finished_style="green",
            pulse_style="cyan",
        )
        progress_text = Text()
        progress_text.append("SCAN PROGRESS  ", style="muted")
        progress_text.append(f"{aggregate:5.1f}%", style="success" if aggregate >= 100 else "warning")

        module_table = Table(box=None, show_header=True, header_style="muted", pad_edge=False)
        module_table.add_column("Module", style="module", width=12)
        module_table.add_column("Status", width=12)
        current_state = targets.get(current) if current else None
        for module in self.enabled_modules:
            status = current_state.modules.get(module, "WAITING") if current_state else "WAITING"
            module_table.add_row(module, Text(status, style=_STATUS_STYLES.get(status, "label")))

        event_table = Table(box=None, show_header=True, header_style="muted", pad_edge=False)
        event_table.add_column("Time", width=8, style="muted")
        event_table.add_column("Module", width=10, style="module")
        event_table.add_column("Event", overflow="ellipsis", no_wrap=True)
        for event in events:
            when = event.timestamp.astimezone().strftime("%H:%M:%S")
            message = Text(event.message, style=style_for_level(event.level), overflow="ellipsis", no_wrap=True)
            event_table.add_row(when, event.module, message)
        if not events:
            event_table.add_row("--:--:--", "WAIT", Text("Waiting for the first scanner event...", style="muted"))

        stats = Table.grid(padding=(0, 2))
        stats.add_column(style="muted")
        stats.add_column(style="title")
        stats.add_row("Targets", str(self.total_targets))
        stats.add_row("Completed", str(completed))
        stats.add_row("Errors", Text(str(errors), style="error" if errors else "success"))
        stats.add_row("Elapsed", f"{int(elapsed // 60):02d}:{int(elapsed % 60):02d}")

        return Group(
            header,
            target_line,
            Text(""),
            progress_text,
            progress_bar,
            Text(""),
            module_table,
            Text(""),
            Text("LIVE EVENTS", style="muted"),
            event_table,
            Text(""),
            stats,
        )


class LiveScanUI:
    """Consumes scanner events and renders a Rich Live dashboard."""

    def __init__(
        self,
        console,
        *,
        total_targets: int,
        enabled_modules: list[str],
        verbose: bool = False,
    ) -> None:
        self.console = console
        self.state = ScanDisplayState(total_targets, enabled_modules, verbose)
        self._queue: queue.Queue[ScanEvent | None] = queue.Queue()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._consume, name="sni-scanner-ui", daemon=True)
        self._live = Live(
            get_renderable=self.state.render,
            console=console,
            refresh_per_second=8,
            transient=False,
            redirect_stdout=False,
            redirect_stderr=False,
        )

    def start(self) -> None:
        self._live.start()
        self._thread.start()

    def emit(self, event: ScanEvent) -> None:
        self._queue.put(event)

    def _consume(self) -> None:
        while not self._stop.is_set() or not self._queue.empty():
            try:
                event = self._queue.get(timeout=0.1)
            except queue.Empty:
                continue
            if event is None:
                continue
            self.state.apply(event)

    def stop(self) -> None:
        self._stop.set()
        try:
            self._queue.put_nowait(None)
        except queue.Full:
            pass
        self._thread.join(timeout=2.0)
        while True:
            try:
                event = self._queue.get_nowait()
            except queue.Empty:
                break
            if event is not None:
                self.state.apply(event)
        try:
            self._live.refresh()
            self._live.stop()
        except Exception:
            pass


class PlainEventSink:
    """Non-interactive event sink for redirected output and verbose mode."""

    def __init__(self, console, *, verbose: bool = False, quiet: bool = False) -> None:
        self.console = console
        self.verbose = verbose
        self.quiet = quiet
        self._lock = threading.Lock()

    def start(self) -> None:
        return

    def stop(self) -> None:
        return

    def emit(self, event: ScanEvent) -> None:
        if self.quiet:
            return
        important = event.level in {"error", "warning", "warn"}
        if not important and not self.verbose:
            return
        when = event.timestamp.astimezone().strftime("%H:%M:%S")
        target = f" {event.target}" if event.target else ""
        line = Text()
        line.append(f"[{when}] ", style="muted")
        line.append(f"[{event.module}]", style="module")
        line.append(f"{target} ", style="title")
        line.append(event.message, style=style_for_level(event.level))
        with self._lock:
            self.console.print(line)


def make_event_sink(
    console,
    *,
    total_targets: int,
    enabled_modules: list[str],
    verbose: bool = False,
    quiet: bool = False,
    force_plain: bool = False,
) -> LiveScanUI | PlainEventSink:
    if not force_plain and not quiet and console.is_terminal:
        return LiveScanUI(
            console,
            total_targets=total_targets,
            enabled_modules=enabled_modules,
            verbose=verbose,
        )
    return PlainEventSink(console, verbose=verbose, quiet=quiet)
