"""
The Analyze page's live view of a running analysis: process tree, network, file and registry changes, detections
and the score so far, fed by the run's event bus.

Every string here comes from the guest and is hostile: items are plain text (never rich text, links or tooltips),
cut to MAX_TEXT and stripped of control characters. Events arrive on the analysis loop's thread; they're queued and
drawn in batches on the Qt thread, so thousands of them don't freeze the window.
"""

import collections
import re
import time

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QHBoxLayout,
    QHeaderView,
    QTabWidget,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from yemu.core import heuristics
from yemu.core.stages.common import fake_ips
from yemu.core.threat_scorer import ThreatScorer, rule_scores
from yemu.gui.widgets import label

DRAW_EVERY_MS = 250
MAX_PER_DRAW = 2000  # events taken off the queue per draw; the rest wait for the next one
MAX_ROWS = 5000  # per table; more are counted, not shown
MAX_TEXT = 300
SCORE_EVERY_S = 2.0
# file and registry actions that only read: most of any trace, hidden unless asked for
READS = frozenset({"open", "read", "stat", "access", "query", "enumerate", "close", "load"})
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f  ‪-‮⁦-⁩]")


def plain(value):
    """A guest string as one line of plain text."""
    text = _CONTROL.sub(" ", str(value if value is not None else ""))
    return text if len(text) <= MAX_TEXT else text[: MAX_TEXT - 1] + "…"


def _behaviour(event):
    """The event's behaviour dict (process, file, registry, network; live or final), or None."""
    data = event.data
    if event.kind in ("process", "file", "registry", "network") and data.get("action"):
        return data
    return None


def _process_name(data):
    return data.get("process_name") or data.get("exe_path") or "?"


class _Table(QTreeWidget):
    def __init__(self, headers, stretch, widths=()):
        super().__init__()
        self.setHeaderLabels(headers)
        self.setRootIsDecorated(False)
        self.setUniformRowHeights(True)
        self.setTextElideMode(Qt.TextElideMode.ElideMiddle)
        self.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.header().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        self.header().setSectionResizeMode(stretch, QHeaderView.ResizeMode.Stretch)
        self.header().setStretchLastSection(False)
        for col, width in enumerate(widths):
            self.setColumnWidth(col, width)

    def add(self, values, parent=None):
        item = QTreeWidgetItem([plain(v) for v in values])
        if parent is None:
            self.addTopLevelItem(item)
        else:
            parent.addChild(item)
        return item


class LivePanel(QWidget):
    """subscriber() goes to the Orchestrator; reset() before each run."""

    def __init__(self, ctx, parent=None):
        super().__init__(parent)
        self.ctx = ctx
        self._queue: collections.deque = collections.deque()  # appended on the analysis thread, drained here
        self._run = 0  # counts reset()s: a score computed for an earlier run is dropped
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        head = QHBoxLayout()
        head.addWidget(label("Live analysis", "SectionTitle"))
        head.addStretch(1)
        self.score = label("", "Muted")
        head.addWidget(self.score)
        lay.addLayout(head)
        self.tabs = QTabWidget()
        self.procs = _Table(["Process", "PID", "Command line"], 2, (200, 70))
        self.procs.setRootIsDecorated(True)
        self.net = _Table(["Action", "Destination", "Port", "Process"], 1, (90, 0, 60, 180))
        self.files = _Table(["Action", "Path", "Process"], 1, (90, 0, 180))
        self.detections = _Table(["Detection", "Detail"], 1, (180,))
        for table, title in (
            (self.procs, "Processes"),
            (self.net, "Network"),
            (self.files, "Files and registry"),
            (self.detections, "Detections"),
        ):
            self.tabs.addTab(table, title)
        lay.addWidget(self.tabs, 1)
        foot = QHBoxLayout()
        self.show_reads = QCheckBox("Show reads")
        self.show_reads.setToolTip("Files and registry keys the sample only opened or read (most of any trace)")
        self.show_reads.toggled.connect(self._refill_files)
        foot.addWidget(self.show_reads)
        foot.addStretch(1)
        self.hidden = label("", "Muted")
        foot.addWidget(self.hidden)
        lay.addLayout(foot)
        self.timer = QTimer(self)
        self.timer.setInterval(DRAW_EVERY_MS)
        self.timer.timeout.connect(self.drain)
        self.reset()

    # --- the analysis thread ---
    def subscriber(self):
        queue = self._queue

        def take(events):
            queue.extend(events)  # deque.extend is atomic: nothing else runs on this thread for the panel

        return take

    # --- the Qt thread ---
    def reset(self):
        self._run += 1
        self._queue.clear()
        self._seen: set = set()
        self._items: dict = {}  # pid -> its row in the process tree
        self._files: list = []  # every file/registry row, reads included: the filter redraws from here
        self._behaviour: list = []
        self._yara: list = []
        self._reasons: set = set()
        self._dirty = False
        self._scored_at = 0.0
        self._scoring = False
        self._over: collections.Counter = collections.Counter()
        for table in (self.procs, self.net, self.files, self.detections):
            table.clear()
        self.score.setText("")
        self.hidden.setText("")

    def start(self):
        self.reset()
        self.timer.start()

    def stop(self):
        self.drain()
        self.timer.stop()
        self._score(force=True)

    def drain(self):
        batch: list = []
        while self._queue and len(batch) < MAX_PER_DRAW:
            batch.append(self._queue.popleft())
        if batch:
            for table in (self.procs, self.net, self.files, self.detections):
                table.setUpdatesEnabled(False)
            try:
                for event in batch:
                    self._add(event)
            finally:
                for table in (self.procs, self.net, self.files, self.detections):
                    table.setUpdatesEnabled(True)
            self._show_hidden()
        self._score()

    def _add(self, event):
        if event.kind == "yara":
            data = event.data
            key: tuple = ("yara", data.get("rule"), data.get("source"), data.get("pid"))
            if key not in self._seen:
                self._seen.add(key)
                self._yara.append(data)
                where = data.get("source") or "?"
                if data.get("pid") not in (None, "", "N/A"):
                    where += f", {_process_name(data)} ({data.get('pid')})"
                self._row(self.detections, [f"YARA: {data.get('rule')}", where])
                self._dirty = True
            return
        data = _behaviour(event)
        if data is None:
            return
        kind, action, pid = event.kind, data.get("action"), str(data.get("pid", ""))
        if kind == "process":
            key = ("process", action, pid, data.get("child_pid"), data.get("path"))
        elif kind == "network":
            key = ("network", action, pid, data.get("dst_ip"), data.get("dst_port"), data.get("domain"))
        else:
            key = (kind, action, pid, data.get("path") or data.get("key"), data.get("value"))
        if key in self._seen:  # the final parse repeats what the live view already showed
            return
        self._seen.add(key)
        self._behaviour.append(data)
        self._dirty = True
        if kind == "process":
            self._process(data)
        elif kind == "network":
            where = data.get("dst_ip") or data.get("domain") or data.get("query") or data.get("path") or ""
            self._row(self.net, [action, where, data.get("dst_port", ""), f"{_process_name(data)} ({pid})"])
        else:
            row = (action, data.get("path") or data.get("key") or "", f"{_process_name(data)} ({pid})")
            self._files.append(row)
            if action not in READS or self.show_reads.isChecked():
                self._row(self.files, list(row))

    def _process(self, data):
        pid = str(data.get("pid", ""))
        if data.get("action") == "fork" and data.get("child_pid"):
            pid, parent = str(data["child_pid"]), pid
        elif data.get("action") in ("execute", "start", "create"):
            parent = str(data.get("ppid", ""))
        else:
            return
        values = [_process_name(data), pid, data.get("cmdline") or data.get("path") or ""]
        item = self._items.get(pid)
        if item is not None:  # an exec in a forked child: the row now shows what it runs
            if data.get("action") != "fork":
                for col, value in enumerate(values):
                    item.setText(col, plain(value))
            return
        if len(self._items) >= MAX_ROWS:
            self._over[self.procs] += 1
            return
        under = self._items.get(parent)
        item = self.procs.add(values, under)
        if under is not None:
            under.setExpanded(True)
        self._items[pid] = item

    def _row(self, table, values):
        if table.topLevelItemCount() >= MAX_ROWS:
            self._over[table] += 1
            return
        table.add(values)

    def _refill_files(self, *_):
        self.files.clear()
        self._over[self.files] = 0
        self.files.setUpdatesEnabled(False)
        try:
            for row in self._files:
                if row[0] not in READS or self.show_reads.isChecked():
                    self._row(self.files, list(row))
        finally:
            self.files.setUpdatesEnabled(True)
        self._show_hidden()

    def _show_hidden(self):
        over = sum(self._over.values())
        self.hidden.setText(f"{over:,} more rows not shown" if over else "")

    # --- the score so far ---
    def _score(self, force=False):
        now = time.monotonic()
        if not self._dirty or self._scoring or (not force and now - self._scored_at < SCORE_EVERY_S):
            return
        self._dirty, self._scoring, self._scored_at = False, True, now
        config = self.ctx.config
        events, yara, run = list(self._behaviour), list(self._yara), self._run

        def compute():
            found = heuristics.analyse(events, fake_ips=fake_ips(config["fakenet"]))
            found["yara_scores"] = list(rule_scores(yara).values())
            return run, ThreatScorer(config["scoring"]).compute(found), found.get("reasons", [])

        self.ctx.bridge.call_sync(compute, on_result=self._scored, on_error=self._score_failed)

    def _scored(self, result):
        self._scoring = False
        run, score, reasons = result
        if run != self._run:
            return
        self.score.setText(f"Score so far: {score}")
        self.score.setToolTip("From what the run has shown so far; capa, memory forensics and lookups come at the end")
        for reason in reasons:
            text = reason.get("text", "") if isinstance(reason, dict) else str(reason)
            if text and text not in self._reasons:
                self._reasons.add(text)
                self._row(self.detections, [f"Behaviour: {reason.get('kind', '')}".rstrip(": "), text])
        if self._dirty:
            self._score()

    def _score_failed(self, _error):
        self._scoring = False
