"""
The event bus: every finding of a run is published here as it happens, in order, with a sequence number per
analysis. The database writer, the progress log (CLI and desktop app) and anything else (a live view, a test)
subscribe to it.

An event keeps the row shape the database has always stored, (type, timestamp, severity, details), so reports,
exports and the test corpus read the same data. Stage messages (the progress log) and screenshots are published
too, but not stored as events: stages go to the log file, screenshots to their own folder, and live events
(the eBPF trace while it's written) are replaced by the full parse at the end.
"""

import asyncio
import inspect
import logging
from dataclasses import dataclass, field

KINDS = ("process", "file", "registry", "network", "yara", "stage", "screenshot")
# live: the eBPF trace read while the run goes on (yemu/core/live.py), a preview the final parse replaces
NOT_STORED = frozenset({"stage", "screenshot", "live"})

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class Event:
    analysis_id: int | None
    seq: int
    type: str  # the stored event type: "process", "file", "network", "yara", "error", ...
    timestamp: float
    severity: str
    data: dict = field(default_factory=dict)

    @property
    def kind(self):
        """One of KINDS, or "other" (errors, syscalls and the like). A live event is the kind of what it shows."""
        kind = self.data.get("type") if self.type == "live" else self.type
        return kind if kind in KINDS else "other"

    @property
    def row(self):
        """The (type, timestamp, severity, details) row the database stores."""
        return self.type, self.timestamp, self.severity, self.data


class EventBus:
    def __init__(self):
        self._subscribers = []
        self._seq = {}
        self._tasks = set()

    def subscribe(self, callback):
        """callback(events: list[Event]), plain or async. Returns a function that unsubscribes it."""
        self._subscribers.append(callback)
        return lambda: self._subscribers.remove(callback) if callback in self._subscribers else None

    async def publish(self, analysis_id, rows):
        """Publish [(type, timestamp, severity, details), ...] as one batch, waiting for async subscribers (the
        database writer); returns the events. A failing subscriber is logged and skipped: it never stops the run."""
        events, pending = self._deliver(analysis_id, rows)
        for callback, result in pending:
            try:
                await result
            except Exception as e:  # noqa: BLE001
                _failed(callback, e)
        return events

    def publish_nowait(self, analysis_id, rows):
        """The same, from synchronous code: async subscribers run as tasks on the running loop."""
        events, pending = self._deliver(analysis_id, rows)
        for _, result in pending:
            try:
                task = asyncio.get_running_loop().create_task(result)
            except RuntimeError:  # no loop: nothing can run it
                result.close()
                continue
            self._tasks.add(task)
            task.add_done_callback(self._tasks.discard)
        return events

    def _deliver(self, analysis_id, rows):
        if not rows:
            return [], []
        start = self._seq.get(analysis_id, 0)
        events = [Event(analysis_id, start + i + 1, t, ts, sev, d) for i, (t, ts, sev, d) in enumerate(rows)]
        self._seq[analysis_id] = start + len(events)
        pending = []
        for callback in list(self._subscribers):
            try:
                result = callback(events)
            except Exception as e:  # noqa: BLE001
                _failed(callback, e)
                continue
            if inspect.isawaitable(result):
                pending.append((callback, result))
        return events, pending


def _failed(callback, error):
    log.warning(f"event subscriber {getattr(callback, '__qualname__', callback)} failed: {error}")


def for_run(db, ui_callback=None, subscribers=()):
    """A run's bus: its events go to the database, its stages to ui_callback, and both to the subscribers."""
    bus = EventBus()
    bus.subscribe(database_writer(db))
    if ui_callback:
        bus.subscribe(progress_log(ui_callback))
    for subscriber in subscribers:
        bus.subscribe(subscriber)
    return bus


def database_writer(db):
    """Stores each batch's events in the analysis's events table, as before (stages and screenshots aside)."""

    async def write(events):
        by_analysis: dict[int, list] = {}
        for e in events:
            if e.analysis_id and e.type not in NOT_STORED:
                by_analysis.setdefault(e.analysis_id, []).append(e.row)
        for analysis_id, rows in by_analysis.items():
            await db.add_events(analysis_id, rows)

    return write


def progress_log(ui_callback):
    """Hands stage events to a ui_callback(message, severity): the CLI's output or the app's log."""

    def show(events):
        for e in events:
            if e.type == "stage":
                try:
                    ui_callback(e.data["msg"], e.severity)
                except Exception as error:  # a closed pipe or a destroyed window must not abort the analysis
                    log.debug(f"ui_callback failed: {error}")

    return show
