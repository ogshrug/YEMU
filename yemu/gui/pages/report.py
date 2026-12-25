import asyncio
import html
import json
from datetime import datetime
from typing import Any

from PySide6.QtCore import QAbstractTableModel, QModelIndex, QSize, QSortFilterProxyModel, Qt, QTimer, Signal
from PySide6.QtGui import QColor, QGuiApplication, QIcon, QPixmap
from PySide6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QFileDialog,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMenu,
    QPlainTextEdit,
    QSizePolicy,
    QTableView,
    QTabWidget,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from yemu.core import process_graph, similarity
from yemu.core.report_model import SIGMA_SCORED, archive_text, build_report, internet_text, static_rows, url_text
from yemu.gui import theme
from yemu.gui.graph_view import ProcessGraphView
from yemu.gui.widgets import (
    MessageBox,
    PathLabel,
    ScoreGauge,
    StatCard,
    VerdictBadge,
    button,
    card,
    change_filter,
    human_size,
    human_time,
    label,
    plain_tip,
    show_status,
)

STEP_NAMES = {
    "open": "Opened", "run": "Ran", "page": "Opened page", "download": "Downloaded", "link-failed": "Link failed",
    "click": "Clicked", "skipped": "Skipped", "open-failed": "Couldn't open",
}  # fmt: skip


class _EventFilter(QSortFilterProxyModel):
    """Free-text match across all columns plus an optional exact match on the type column."""

    def __init__(self):
        super().__init__()
        self.text = ""
        self.type = ""
        self.pid = ""  # the Behaviour tab: only this process's events (a click in the graph)

    def set_filter(self, text, event_type, pid=""):
        def apply():
            self.text = text.lower()
            self.type = event_type
            self.pid = pid

        change_filter(self, apply)

    def filterAcceptsRow(self, row, parent):
        m = self.sourceModel()
        if self.type and m.index(row, 1, parent).data() != self.type:
            return False
        if self.pid and m.index(row, 2, parent).data() != self.pid:
            return False
        if not self.text:
            return True
        return any(self.text in str(m.index(row, c, parent).data() or "").lower() for c in range(m.columnCount()))

    def sort(self, column, order=Qt.SortOrder.AscendingOrder):
        # the proxy's own sort calls the Python data() hundreds of thousands of times for 20k events;
        # the source model sorts its row list instead and the proxy keeps that order
        self.sourceModel().sort(column, order)


class _RowModel(QAbstractTableModel):
    """Read-only rows of display values; far lighter than one QStandardItem per cell for 20k events."""

    def __init__(self, headers):
        super().__init__()
        self.headers = headers
        self.rows: list[list] = []
        self.sort_key: tuple[int, Qt.SortOrder] | None = None

    def set_rows(self, rows):
        self.beginResetModel()
        self.rows = rows
        if self.sort_key:
            self._sort_rows(*self.sort_key)
        self.endResetModel()

    def _sort_rows(self, column, order):
        # Python's sort is stable, also with reverse=True, like Qt's
        self.rows.sort(key=lambda row: str(row[column]), reverse=order == Qt.SortOrder.DescendingOrder)

    def sort(self, column, order=Qt.SortOrder.AscendingOrder):
        self.sort_key = (column, order)
        self.layoutAboutToBeChanged.emit()
        # keep selections on the same rows (persistent indexes) across the reorder
        old = self.persistentIndexList()
        old_rows = [self.rows[i.row()] for i in old]
        self._sort_rows(column, order)
        new_pos = {id(row): n for n, row in enumerate(self.rows)}
        self.changePersistentIndexList(
            old, [self.index(new_pos[id(row)], i.column()) for row, i in zip(old_rows, old, strict=True)]
        )
        self.layoutChanged.emit()

    def rowCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self.rows)

    def columnCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self.headers)

    def data(self, index, role=Qt.ItemDataRole.DisplayRole):
        if role not in (Qt.ItemDataRole.DisplayRole, Qt.ItemDataRole.ToolTipRole) or not index.isValid():
            return None
        value = self.rows[index.row()][index.column()]
        if role == Qt.ItemDataRole.ToolTipRole:  # the whole text of a cell that is cut short
            return value if len(str(value)) > 60 else None
        return value

    def headerData(self, section, orientation, role=Qt.ItemDataRole.DisplayRole):
        if role != Qt.ItemDataRole.DisplayRole or orientation != Qt.Orientation.Horizontal:
            return None
        return self.headers[section]


class Filmstrip(QWidget):
    """The guest's screen while the sample ran: one large frame above a strip of thumbnails."""

    def __init__(self, parent=None):
        super().__init__(parent)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(12, 12, 12, 12)
        lay.setSpacing(8)
        self.view = QLabel()
        self.view.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.view.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Ignored)
        self.view.setMinimumHeight(160)
        lay.addWidget(self.view, 1)
        self.caption = label("", "Muted")
        self.caption.setAlignment(Qt.AlignmentFlag.AlignCenter)
        lay.addWidget(self.caption)
        self.strip = QListWidget()
        self.strip.setObjectName("Plain")
        self.strip.setViewMode(QListWidget.ViewMode.IconMode)
        self.strip.setFlow(QListWidget.Flow.LeftToRight)
        self.strip.setWrapping(False)
        self.strip.setMovement(QListWidget.Movement.Static)
        self.strip.setIconSize(QSize(144, 90))
        self.strip.setSpacing(4)
        self.strip.setFixedHeight(136)
        self.strip.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
        self.strip.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.strip.currentRowChanged.connect(self._show)
        lay.addWidget(self.strip)
        self.frames: list[tuple[QPixmap, float]] = []

    def set_frames(self, frames):
        self.strip.clear()
        self.frames = [(QPixmap(f["path"]), f["t"]) for f in frames]
        self.frames = [(pixmap, t) for pixmap, t in self.frames if not pixmap.isNull()]
        for pixmap, t in self.frames:
            item = QListWidgetItem(QIcon(pixmap.scaled(144, 90, Qt.AspectRatioMode.KeepAspectRatio)), f"+{t:.0f} s")
            item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            self.strip.addItem(item)
        if self.frames:
            self.strip.setCurrentRow(0)
        else:
            self.view.clear()
            self.caption.setText("")

    def _show(self, row):
        if not 0 <= row < len(self.frames):
            return
        pixmap, t = self.frames[row]
        self.view.setPixmap(
            pixmap.scaled(
                self.view.size(), Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation
            )
        )
        self.caption.setText(
            f"Screenshot {row + 1} of {len(self.frames)}, {t:.0f} s after the sample started  ·  "
            f"{pixmap.width()}×{pixmap.height()}"
        )

    def resizeEvent(self, event):
        super().resizeEvent(event)
        self._show(self.strip.currentRow())


def _table(headers, stretch_col):
    model = _RowModel(headers)
    proxy = _EventFilter()
    proxy.setSourceModel(model)
    view = QTableView()
    view.setModel(proxy)
    view.setSortingEnabled(True)
    view.setAlternatingRowColors(True)
    view.setShowGrid(False)
    # long paths and command lines: one line, cut in the middle so both ends (drive, file name) stay visible
    view.setWordWrap(False)
    view.setTextElideMode(Qt.TextElideMode.ElideMiddle)
    view.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    view.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    view.verticalHeader().hide()
    view.verticalHeader().setDefaultSectionSize(28)
    view.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
    # sizing a column asks the Python model for ~8 roles per sampled cell; Qt's default of 1000 sampled rows
    # (plus the visible ones) costs about 0.3 s on every refill or sort
    view.horizontalHeader().setResizeContentsPrecision(200)
    view.horizontalHeader().setSectionResizeMode(stretch_col, QHeaderView.ResizeMode.Stretch)
    return model, proxy, view


def _clock(ts):
    """Event times as wall-clock time: epoch seconds (strace -ttt), or seconds since midnight (older -tt runs)."""
    ts = float(ts or 0)
    if ts < 1000:  # pipeline-relative markers (e.g. "Execution started")
        return f"+{ts:.3f}s"
    if ts >= 86400:
        return datetime.fromtimestamp(ts).strftime("%H:%M:%S.%f")[:-3]
    h, rem = divmod(ts, 3600)
    m, s = divmod(rem, 60)
    return f"{int(h):02d}:{int(m):02d}:{s:06.3f}"


EXPORTS = [
    ("JSON (everything)", "json"),
    ("HTML report (one file)", "html"),
    ("STIX 2.1 bundle", "stix"),
    ("MISP event", "misp"),
]
EXPORT_FILES = {
    "json": ("Export JSON", "JSON (*.json)"),
    "html": ("Export HTML report", "HTML (*.html)"),
    "stix": ("Export STIX 2.1 bundle", "STIX JSON (*.json)"),
    "misp": ("Export MISP event", "MISP JSON (*.json)"),
}


def _raw_json(report):
    # "behaviour" is only a filtered copy of "events"; leaving it out halves the text
    return json.dumps({k: v for k, v in report.items() if k not in ("raw_details", "behaviour")}, indent=2, default=str)


class ReportPage(QWidget):
    back = Signal()

    def __init__(self, ctx, parent=None):
        super().__init__(parent)
        self.setObjectName("Page")
        self.ctx = ctx
        self.report = None
        self.raw: tuple[Any, list] = (None, [])
        self._raw_pending: str | None = None
        self._requested = None

        root = QVBoxLayout(self)
        root.setContentsMargins(28, 20, 28, 24)
        root.setSpacing(14)

        top = QHBoxLayout()
        back = button("Back", "back", "Flat")
        back.clicked.connect(self.back.emit)
        top.addWidget(back)
        top.addStretch(1)
        self.export_json = button("Export", "download")  # JSON, HTML, STIX 2.1, MISP
        menu = QMenu(self.export_json)
        for text, fmt in EXPORTS:
            menu.addAction(text).setData(fmt)
        menu.triggered.connect(self._export_action)
        self.export_json.setMenu(menu)
        self.export_pdf = button("Export PDF", "download", "Primary")
        self.export_pdf.clicked.connect(self._export_pdf)
        top.addWidget(self.export_json)
        top.addWidget(self.export_pdf)
        root.addLayout(top)

        header, hl = card(margins=20, spacing=20, horizontal=True)
        self.gauge = ScoreGauge(120)
        hl.addWidget(self.gauge)
        info = QVBoxLayout()
        info.setSpacing(6)
        title_row = QHBoxLayout()
        self.title = label("", "PageTitle", selectable=True)
        self.badge = VerdictBadge()
        title_row.addWidget(self.title)
        title_row.addSpacing(8)
        title_row.addWidget(self.badge)
        title_row.addStretch(1)
        info.addLayout(title_row)
        meta = QGridLayout()
        meta.setHorizontalSpacing(16)
        meta.setVerticalSpacing(4)
        self.meta = {}
        self.meta_names = {}
        where = ("Fetched from", "Unpacked from", "Internet")  # shown when the run has them
        for i, key in enumerate(("SHA-256", "MD5", "Size", "Started", "Finished", *where)):
            self.meta_names[key] = label(key, "Muted")
            meta.addWidget(self.meta_names[key], i, 0)
            # where the sample came from can be a long URL or path: cut in the middle, in full in the tooltip
            val = PathLabel("") if key in where else label("", selectable=True)
            if key in ("SHA-256", "MD5"):
                val.setProperty("mono", True)
                # a clipped hash is worse than a wider page: never shrink below the text
                val.setSizePolicy(QSizePolicy.Policy.Minimum, QSizePolicy.Policy.Preferred)
            meta.addWidget(val, i, 1)
            self.meta[key] = val
        copy = button("", "copy", "Flat")
        copy.setToolTip("Copy SHA-256")
        copy.setAccessibleName("Copy SHA-256")
        copy.clicked.connect(
            lambda: QGuiApplication.clipboard().setText(self.report["sha256"]) if self.report else None
        )
        meta.addWidget(copy, 0, 2)
        meta.setColumnStretch(1, 1)
        info.addLayout(meta)
        hl.addLayout(info, 1)
        root.addWidget(header)

        self.status_banner = label("", wrap=True, rich=True)
        self.status_banner.hide()
        root.addWidget(self.status_banner)

        stats = QHBoxLayout()
        stats.setSpacing(12)
        self.s_yara = StatCard("YARA hits", accent=theme.VERDICT_COLORS["malicious"])
        self.s_proc = StatCard("Processes")
        self.s_file = StatCard("Files changed")
        self.s_net = StatCard("Network IOCs")
        for s in (self.s_yara, self.s_proc, self.s_file, self.s_net):
            stats.addWidget(s)
        root.addLayout(stats)

        self.tabs = QTabWidget()
        self.tabs.setObjectName("ReportTabs")
        root.addWidget(self.tabs, 1)

        # Overview: process tree + errors
        ov = QWidget()
        ovl = QVBoxLayout(ov)
        ovl.setContentsMargins(12, 12, 12, 12)
        ovl.addWidget(label("Why this verdict", "SectionTitle"))
        self.findings = QTreeWidget()
        self.findings.setHeaderLabels(["Finding", "Detail"])
        self.findings.setRootIsDecorated(False)
        self.findings.header().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.findings.setMaximumHeight(170)
        ovl.addWidget(self.findings)
        ovl.addWidget(label("Process tree", "SectionTitle"))
        self.proc_tree = QTreeWidget()
        self.proc_tree.setHeaderLabels(["Process", "PID", "Command line"])
        self.proc_tree.header().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        ovl.addWidget(self.proc_tree, 1)
        self.errors = label("", wrap=True)
        self.errors.setStyleSheet(f"color: {theme.VERDICT_COLORS['malicious']};")
        ovl.addWidget(self.errors)
        self.tabs.addTab(ov, "Overview")

        # Graph: processes, what they dropped and reached; a click shows that node's events
        gw = QWidget()
        gl = QVBoxLayout(gw)
        gl.setContentsMargins(12, 12, 12, 12)
        gl.addWidget(
            label(
                "Arrows: grey spawned, red injected or ran a dropped file, amber (dashed) dropped a file, blue "
                "(dashed) connected. Click a node to see its events; drag to move around.",
                "Muted",
                wrap=True,
            )
        )
        self.graph = ProcessGraphView(theme.colors(ctx.config["ui"]["theme"]))
        self.graph.node_clicked.connect(self._graph_clicked)
        gl.addWidget(self.graph, 1)
        self.graph_note = label("", "Muted")
        gl.addWidget(self.graph_note)
        self.tabs.addTab(gw, "Graph")

        # YARA
        self.yara_tree = QTreeWidget()
        self.yara_tree.setHeaderLabels(["Rule / string", "Source", "Details"])
        self.yara_tree.header().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.tabs.addTab(self.yara_tree, "YARA")

        # Static: the file's type, headers, sections, imports and the indicators written in it
        self.static_tree = QTreeWidget()
        self.static_tree.setHeaderLabels(["Item", "Value"])
        self.static_tree.header().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.static_tree.setColumnWidth(0, 220)  # fits "Imported functions", "Appended data", ...
        self.tabs.addTab(self.static_tree, "Static")

        # ATT&CK: techniques by tactic, what the run showed apart from what capa says the code could do
        self.attack_tree = QTreeWidget()
        self.attack_tree.setHeaderLabels(["Technique", "Seen in the run", "Possible (capa)"])
        self.attack_tree.header().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self.attack_tree.setColumnWidth(1, 150)
        self.attack_tree.setColumnWidth(2, 150)
        self.tabs.addTab(self.attack_tree, "ATT&&CK")

        # Capabilities (capa): what the code can do, with MITRE ATT&CK techniques and MBC behaviours
        self.capa_tree = QTreeWidget()
        self.capa_tree.setHeaderLabels(["Capability", "ATT&CK", "MBC"])
        self.capa_tree.header().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self.capa_tree.setColumnWidth(1, 260)
        self.capa_tree.setColumnWidth(2, 260)
        self.tabs.addTab(self.capa_tree, "Capabilities")

        # Memory: what Volatility found in the guest's RAM at the end of the run (hidden when it didn't run)
        self.memory_tree = QTreeWidget()
        self.memory_tree.setHeaderLabels(["Found in memory", "Process", "Detail"])
        self.memory_tree.header().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.memory_tree.setColumnWidth(0, 360)
        self.memory_tree.setColumnWidth(1, 220)
        self.tabs.addTab(self.memory_tree, "Memory")

        # Alerts: Suricata's network signatures over the capture (hidden when it didn't run)
        self.alerts_tree = QTreeWidget()
        self.alerts_tree.setHeaderLabels(["Signature", "Category", "Severity", "From", "To"])
        self.alerts_tree.header().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        for col, width in ((1, 200), (2, 70), (3, 150), (4, 150)):
            self.alerts_tree.setColumnWidth(col, width)
        self.tabs.addTab(self.alerts_tree, "Alerts")

        # Sigma: the community rules that matched the run's events (hidden when they didn't run)
        self.sigma_tree = QTreeWidget()
        self.sigma_tree.setHeaderLabels(["Sigma rule", "Level", "Author", "Matched"])
        self.sigma_tree.header().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        for col, width in ((1, 90), (2, 260), (3, 360)):
            self.sigma_tree.setColumnWidth(col, width)
        self.tabs.addTab(self.sigma_tree, "Sigma")

        # Config: malware configurations decoded from the sample, its dropped files or memory (hidden when none)
        self.config_tree = QTreeWidget()
        self.config_tree.setHeaderLabels(["Configuration", "Value"])
        self.config_tree.header().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.config_tree.setColumnWidth(0, 320)
        self.tabs.addTab(self.config_tree, "Config")

        # Interaction: what the run opened, followed and clicked for the user (hidden when it did nothing)
        self.interaction_tree = QTreeWidget()
        self.interaction_tree.setHeaderLabels(["Step", "Detail"])
        self.interaction_tree.setColumnWidth(0, 300)
        self.tabs.addTab(self.interaction_tree, "Interaction")

        # Behaviour
        bw = QWidget()
        bl = QVBoxLayout(bw)
        bl.setContentsMargins(12, 12, 12, 12)
        bar = QHBoxLayout()
        self.b_search = QLineEdit()
        self.b_search.setPlaceholderText("Filter events (path, command, IP...)")
        self.b_search.setClearButtonEnabled(True)
        self.b_type = QComboBox()
        self.b_type.addItems(["All types", "process", "file", "registry", "network"])
        bar.addWidget(self.b_search, 1)
        self.b_pid = button("")
        self.b_pid.setToolTip("Show every process's events again")
        self.b_pid.clicked.connect(lambda: self._show_pid(""))
        self.b_pid.hide()
        bar.addWidget(self.b_pid)
        bar.addWidget(self.b_type)
        bl.addLayout(bar)
        self.b_model, self.b_proxy, self.b_view = _table(["Time", "Type", "PID", "Process", "Event"], 4)
        bl.addWidget(self.b_view, 1)
        self.b_search.textChanged.connect(self._filter_behaviour)
        self.b_type.currentTextChanged.connect(self._filter_behaviour)
        self.tabs.addTab(bw, "Behaviour")

        # Files: what the sample's processes changed (strace), then every file changed on disk during the run
        fw = QWidget()
        fl = QVBoxLayout(fw)
        fl.setContentsMargins(12, 12, 12, 12)
        bar = QHBoxLayout()
        self.f_search = QLineEdit()
        self.f_search.setPlaceholderText("Filter files (path, process...)")
        self.f_search.setClearButtonEnabled(True)
        self.f_source = QComboBox()
        self.f_source.addItem("All changes", "")
        self.f_source.addItem("By the sample", "sample")
        self.f_source.addItem("On disk (includes guest OS activity)", "disk diff")
        bar.addWidget(self.f_search, 1)
        bar.addWidget(self.f_source)
        fl.addLayout(bar)
        self.f_model, self.f_proxy, self.f_view = _table(["Change", "Seen by", "Path", "Process"], 2)
        fl.addWidget(self.f_view, 1)
        self.f_search.textChanged.connect(self._filter_files)
        self.f_source.currentIndexChanged.connect(self._filter_files)
        self.tabs.addTab(fw, "Files")

        # Network
        self.n_model, _, self.n_view = _table(["Type", "Value", "Source", "Process"], 1)
        self.tabs.addTab(self.n_view, "Network")

        # Similar: earlier analyses with a close TLSH or shared indicators, YARA rules or dropped files
        sw = QWidget()
        sl = QVBoxLayout(sw)
        sl.setContentsMargins(12, 12, 12, 12)
        self.similar_note = label("", "Muted")
        self.similar_note.setWordWrap(True)
        sl.addWidget(self.similar_note)
        self.s_model, _, self.s_view = _table(["Analysis", "Verdict", "Score", "File", "Why"], 4)
        self.s_view.setSortingEnabled(False)  # ranked: closest first
        self.s_view.setTextElideMode(Qt.TextElideMode.ElideRight)
        self.s_view.doubleClicked.connect(self._open_similar)
        sl.addWidget(self.s_view, 1)
        self._similar_ids: list[int] = []
        self.similar_tab = sw
        self.tabs.addTab(sw, "Similar")

        # Screenshots of the guest while the sample ran (hidden when a run has none)
        self.filmstrip = Filmstrip()
        self.tabs.addTab(self.filmstrip, "Screenshots")

        # Raw
        self.raw_view = QPlainTextEdit()
        self.raw_view.setObjectName("Code")
        self.raw_view.setReadOnly(True)
        self.tabs.addTab(self.raw_view, "Raw JSON")
        self.tabs.currentChanged.connect(self._on_tab)

    def show_search(self):
        """The Files tab's filter when it's open, otherwise Behaviour's."""
        if self.tabs.currentWidget() is self.f_view.parentWidget():
            return self.f_search
        self.tabs.setCurrentWidget(self.b_view.parentWidget())
        return self.b_search

    # --- loading ---
    def load(self, analysis_id):
        async def fetch():
            details = await self.ctx.db.get_analysis_details(analysis_id)
            events = await self.ctx.db.get_analysis_events(analysis_id)
            if not details:
                return details, events, None, ""
            # building the report and its JSON text takes seconds for large runs: keep it off both threads
            report = await asyncio.to_thread(build_report, details, events)
            return details, events, report, await asyncio.to_thread(_raw_json, report)

        # a slow load must not overwrite a report that was opened after it
        self._requested = analysis_id
        self._clear(f"Loading analysis #{analysis_id}...")
        self.ctx.bridge.call(
            fetch(),
            lambda result: self._show(result) if self._requested == analysis_id else None,
            lambda e: (
                MessageBox.warning(self, "YEMU", f"Could not load analysis #{analysis_id}: {e}")
                if self._requested == analysis_id
                else None
            ),
        )

    def _clear(self, title):
        """Empties the page so the previous report is never shown (or exported) under a new one."""
        self.report = None
        self.raw = (None, [])
        self._raw_pending = None
        self.title.setText(title)
        self.badge.set_verdict("unknown")
        self.gauge.set_score(0, "unknown")
        for value in self.meta.values():
            value.set_path("-") if isinstance(value, PathLabel) else value.setText("-")
        for stat in (self.s_yara, self.s_proc, self.s_file, self.s_net):
            stat.set_value(0)
        self.status_banner.hide()
        self.errors.setText("")
        self.findings.clear()
        self.proc_tree.clear()
        self.yara_tree.clear()
        self.static_tree.clear()
        self.attack_tree.clear()
        self.alerts_tree.clear()
        self.sigma_tree.clear()
        self.config_tree.clear()
        self.interaction_tree.clear()
        self.b_model.set_rows([])
        self._show_pid("")
        self.graph.set_graph({"nodes": [], "edges": [], "truncated": 0})
        self.graph_note.setText("")
        self.f_model.set_rows([])
        self.n_model.set_rows([])
        self.s_model.set_rows([])
        self._similar_ids = []
        self.similar_note.setText("Looking for similar analyses...")
        self.tabs.setTabText(self.tabs.indexOf(self.similar_tab), "Similar")
        self.raw_view.clear()
        self.tabs.setCurrentIndex(0)
        self.tabs.setEnabled(False)
        self.export_json.setEnabled(False)
        self.export_pdf.setEnabled(False)

    def _show(self, result):
        details, events, report, raw_text = result
        if not details:
            MessageBox.warning(self, "YEMU", "That analysis no longer exists.")
            self.back.emit()
            return
        self.raw = (details, events)
        r = self.report = report
        self.tabs.setEnabled(True)
        self.export_json.setEnabled(True)
        self.export_pdf.setEnabled(True)
        self.gauge.set_score(r["score"], r["verdict"])
        self.badge.set_verdict(r["verdict"])
        self.title.setText(f"#{r['id']}  {r['filename']}")
        self.meta["SHA-256"].setText(r["sha256"] or "-")
        self.meta["MD5"].setText(r["md5"] or "-")
        self.meta["Size"].setText(human_size(r["size_bytes"]))
        self.meta["Started"].setText(human_time(r["started_at"]))
        self.meta["Finished"].setText(human_time(r["finished_at"]))
        fetched = url_text(r.get("url"))
        self.meta["Fetched from"].set_path(fetched)
        for widget in (self.meta["Fetched from"], self.meta_names["Fetched from"]):
            widget.setVisible(bool(fetched))
        online = internet_text(r.get("internet"))
        self.meta["Internet"].set_path(online)
        for widget in (self.meta["Internet"], self.meta_names["Internet"]):
            widget.setVisible(bool(online))
        from_archive = archive_text(r.get("archive"))
        self.meta["Unpacked from"].set_path(from_archive)
        for widget in (self.meta["Unpacked from"], self.meta_names["Unpacked from"]):
            widget.setVisible(bool(from_archive))
        # memory matches are recorded per process; like the score, count each rule once
        self.s_yara.set_value(len({m.get("rule") for m in r["yara_matches"]}))
        self.s_proc.set_value(len(r["processes"]))
        self.s_file.set_value(len({f["path"] for f in r["changed_files"]}))
        self.s_net.set_value(len(r["iocs"]))

        self._fill_process_tree(r["processes"])
        graph = process_graph.build([{**e["details"], "type": e["type"]} for e in r["behaviour"]])
        self.graph.colors = theme.colors(self.ctx.config["ui"]["theme"])
        self.graph.set_graph(graph)
        self.graph_note.setText(
            f"{graph['truncated']:,} more processes, files and hosts aren't drawn; the tabs list them."
            if graph["truncated"]
            else ""
        )
        self._fill_findings(r)
        self._fill_static(r["static"])
        self._fill_capa(r["capa"], r["capa_error"])
        self._fill_attack(r["attack"])
        self._fill_memory(r["memory"])
        self._fill_dumps(r["process_dumps"])
        self.tabs.setTabVisible(self.tabs.indexOf(self.memory_tree), bool(r["memory"] or r["process_dumps"]))
        self._fill_alerts(r["suricata"])
        self.tabs.setTabVisible(self.tabs.indexOf(self.alerts_tree), bool(r["suricata"]))
        self._fill_sigma(r["sigma"])
        self.tabs.setTabVisible(self.tabs.indexOf(self.sigma_tree), bool(r["sigma"]))
        self._fill_configs(r["configs"])
        self.tabs.setTabVisible(self.tabs.indexOf(self.config_tree), bool(r["configs"]))
        self._fill_interaction(r["interaction"])
        self.tabs.setTabVisible(self.tabs.indexOf(self.interaction_tree), bool(r["interaction"]))
        self.filmstrip.set_frames(r["screenshots"])
        self.tabs.setTabVisible(self.tabs.indexOf(self.filmstrip), bool(r["screenshots"]))
        if r["status"] in ("failed", "timeout", "interrupted", "running"):
            color = theme.VERDICT_COLORS["suspicious" if r["status"] in ("interrupted", "running") else "malicious"]
            self.status_banner.setText(
                f"<b>Analysis {html.escape(r['status'])}.</b> {html.escape(r['error'] or '')} "
                "The verdict below may be based on partial results."
            )
            self.status_banner.setStyleSheet(
                f"QLabel {{ color: {color}; border: 1px solid {color}; border-radius: 8px; padding: 8px 12px; }}"
            )
            self.status_banner.show()
        else:
            self.status_banner.hide()
        self.errors.setText("\n".join(f"Error: {e}" for e in r["errors"]))
        self._fill_yara(r["yara_matches"])

        self.b_model.set_rows(
            [[_clock(e["timestamp"]), e["type"], str(e["pid"]), e["process"], e["description"]] for e in r["behaviour"]]
        )
        self.n_model.set_rows([[ioc["type"], ioc["value"], ioc["source"], ioc["process"]] for ioc in r["iocs"]])
        self.f_model.set_rows(
            [
                [
                    f["action"],
                    "disk diff" if f["source"] in ("fsdiff", "diskdiff") else "sample",
                    f["path"],
                    f["process"],
                ]
                for f in r["changed_files"]
            ]
        )
        self.b_view.sortByColumn(0, Qt.SortOrder.AscendingOrder)
        # a large dump takes seconds to lay out, so it waits until the Raw JSON tab is opened
        self.raw_view.clear()
        self._raw_pending = raw_text
        self.tabs.setCurrentIndex(0)
        self._load_similar(r["id"])

    def _load_similar(self, analysis_id):
        def show(rows):
            if self._requested != analysis_id:
                return
            self._similar_ids = [row["id"] for row in rows]
            self.s_model.set_rows(
                [[f"#{x['id']}", x["verdict"], str(x["score"]), x["filename"], "; ".join(x["reasons"])] for x in rows]
            )
            self.tabs.setTabText(self.tabs.indexOf(self.similar_tab), f"Similar ({len(rows)})" if rows else "Similar")
            self.similar_note.setText(
                "Earlier analyses like this one, closest first: by TLSH (the file's bytes) and by the YARA rules, "
                "indicators and dropped files they share. Double-click one to open it."
                if rows
                else "No earlier analysis shares this file's TLSH, YARA rules, indicators or dropped files."
            )

        def failed(e):
            if self._requested == analysis_id:
                self.similar_note.setText(f"Could not look for similar analyses: {e}")

        self.ctx.bridge.call(similarity.similar(self.ctx.db, analysis_id), show, failed)

    def _open_similar(self, index):
        if 0 <= index.row() < len(self._similar_ids):
            self.load(self._similar_ids[index.row()])

    def _on_tab(self, index):
        if self.tabs.widget(index) is self.raw_view and self._raw_pending is not None:
            text, report = self._raw_pending, self.report
            self._raw_pending = None
            # laying out a large dump takes about a second: paint the tab switch and a placeholder first
            self.raw_view.setPlainText("Loading...")
            self.tabs.repaint()
            QTimer.singleShot(0, lambda: self.raw_view.setPlainText(text) if self.report is report else None)

    def _fill_process_tree(self, processes):
        self.proc_tree.clear()
        by_pid: dict[str, dict] = {}
        for p in processes:
            by_pid.setdefault(str(p["pid"]), p)
        items = {}
        for pid, p in by_pid.items():
            it = QTreeWidgetItem([p["name"] or "?", pid, p["cmdline"]])
            items[pid] = it
        for pid, p in by_pid.items():
            parent = items.get(str(p["ppid"]))
            (
                parent.addChild(items[pid])
                if parent and parent is not items[pid]
                else self.proc_tree.addTopLevelItem(items[pid])
            )
        self.proc_tree.expandAll()
        self.proc_tree.resizeColumnToContents(0)

    def _fill_findings(self, r):
        self.findings.clear()
        colors = {
            "persistence": theme.VERDICT_COLORS["malicious"],
            "network": theme.VERDICT_COLORS["malicious"],
            "intel": theme.VERDICT_COLORS["malicious"],
            "suspicious": theme.VERDICT_COLORS["suspicious"],
        }
        hits: dict[tuple, list[str]] = {}
        for m in r["yara_matches"]:
            pids = hits.setdefault((m.get("rule"), m.get("source", "?")), [])
            if m.get("pid") not in (None, "", "N/A") and str(m["pid"]) not in pids:
                pids.append(str(m["pid"]))
        rows = [
            ("yara", f"{rule} ({source}" + (f", PID {', '.join(pids)})" if pids else ")"))
            for (rule, source), pids in hits.items()
        ]
        rows += [(f["kind"], f["text"]) for f in r["findings"]]
        if not rows:
            rows = [("none", "No YARA hits or suspicious behaviour were recorded.")]
        for kind, text in rows:
            it = QTreeWidgetItem([kind.capitalize(), text])
            color = colors.get(kind) or (theme.VERDICT_COLORS["malicious"] if kind == "yara" else None)
            if color:
                it.setForeground(0, QColor(color))
            self.findings.addTopLevelItem(it)
        self.findings.resizeColumnToContents(0)

    def _fill_static(self, static):
        self.static_tree.clear()
        if not static:
            self.static_tree.addTopLevelItem(QTreeWidgetItem(["No static analysis for this run", ""]))
            return
        red = QColor(theme.VERDICT_COLORS["malicious"])

        def group(title, rows):
            top = QTreeWidgetItem([title, str(len(rows)) if title != "File" else ""])
            for name, value in rows:
                top.addChild(QTreeWidgetItem([str(name), str(value)]))
            self.static_tree.addTopLevelItem(top)
            return top

        group("File", static_rows(static, (self.report or {}).get("archive"), (self.report or {}).get("url")))
        strong = static.get("strong", [])
        signals = group("Signals", [("scored" if s in strong else "note", s) for s in static.get("signals", [])])
        for i in range(signals.childCount()):
            if signals.child(i).text(0) == "scored":
                signals.child(i).setForeground(1, red)
        sections = []
        for s in static.get("sections", []):
            text = f"{human_size(s['size'])}, entropy {s['entropy']}" + (", executable" if s.get("executable") else "")
            sections.append((s["name"] or "?", text))
        group("Sections", sections)
        imports = static.get("imports") or {}
        group("Imported libraries", [(name, "") for name in imports.get("libraries", [])])
        shown = imports.get("functions", [])
        more = imports.get("function_count", len(shown)) - len(shown)
        group("Imported functions", [(name, "") for name in shown] + ([(f"... {more} more", "")] if more > 0 else []))
        ind = static.get("indicators") or {}
        found = [("URL", u) for u in ind.get("urls", [])] + [("IP address", i) for i in ind.get("ips", [])]
        group("Indicators", found + [("Registry key", k) for k in ind.get("registry", [])])
        self.static_tree.expandToDepth(0)
        for i in range(2, self.static_tree.topLevelItemCount()):  # long lists start folded
            item = self.static_tree.topLevelItem(i)
            if item is not None and item.childCount() > 12:
                item.setExpanded(False)

    def _fill_dumps(self, dumps):
        if not dumps:
            return
        top = QTreeWidgetItem([f"Dumped from the sample's processes ({len(dumps)})", "", ""])
        for d in dumps:
            notes = [d["perms"], d["backing"], f"{d['size']:,} bytes" + (" (cut)" if d["truncated"] else "")]
            if d["header"]:
                notes.append(f"holds an {d['header']} file")
            if d["yara"]:
                notes.append("YARA: " + ", ".join(d["yara"]))
            if not d["scored"]:
                notes.append("not counted" + (" (empty)" if d.get("zero") else " (a JIT runtime)"))
            item = QTreeWidgetItem(
                [f"{d['start']}-{d['end']}", f"{d['process'] or '?'} ({d['pid']})", "  ".join(notes)]
            )
            tip = f"SHA-256 {d['sha256']}\nFirst bytes: {d['first_bytes']}\nSaved as captures/<id>-dumps/{d['file']}"
            item.setToolTip(0, plain_tip(tip))
            item.setToolTip(2, plain_tip(tip))
            top.addChild(item)
        self.memory_tree.addTopLevelItem(top)
        top.setExpanded(True)

    def _fill_configs(self, found):
        self.config_tree.clear()
        for c in found:
            top = QTreeWidgetItem([c["family"] + (f" {c['version']}" if c["version"] else ""), f"from {c['source']}"])
            rows = [("C2", f"{x['host']}:{x['port']}" if x["port"] else x["host"]) for x in c["c2"]]
            rows += [(f"Key ({k['kind']})", k["value"]) for k in c["keys"]]
            rows += [(name, c[key]) for name, key in (("Campaign", "campaign_id"), ("Mutex", "mutex")) if c[key]]
            rows += [(k.replace("_", " ").capitalize(), v) for k, v in c["other"].items() if v]
            for name, value in rows:
                item = QTreeWidgetItem([name, value])
                item.setToolTip(1, plain_tip(value))
                top.addChild(item)
            self.config_tree.addTopLevelItem(top)
            top.setExpanded(True)

    def _fill_memory(self, memory):
        tree = self.memory_tree
        tree.clear()
        if not memory:
            return

        def group(title, rows, expanded=True):
            top = QTreeWidgetItem([title, "", ""])
            for cells, tip in rows:
                item = QTreeWidgetItem(cells)
                if tip:
                    item.setToolTip(0, plain_tip(tip))
                    item.setToolTip(2, plain_tip(tip))
                top.addChild(item)
            tree.addTopLevelItem(top)
            top.setExpanded(expanded)

        def who(row):
            return f"{row.get('process') or row.get('name') or '?'} ({row.get('pid')})" + (
                "  [sample]" if row.get("sample") else ""
            )

        injected = memory.get("injected", [])
        group(
            f"Injected code ({len(injected)})",
            [
                (
                    [f"{i['start']}-{i['end']}", who(i),
                     " ".join(x for x in (i["protection"], f"holds an {i['header']} file" if i["header"] else "",
                                          i.get("path", "")) if x)],
                    i.get("hexdump", ""),
                )
                for i in injected
            ],
        )  # fmt: skip
        if memory.get("hidden"):
            group(
                f"Hidden processes ({len(memory['hidden'])})",
                [(["", who(h), "in memory, not in the process list"], "") for h in memory["hidden"]],
            )
        if memory.get("kind") == "linux" and "syscalls" in memory.get("checked", []):
            hooks = memory.get("hooks", [])
            group(
                f"Hooked system calls ({len(hooks)})",
                [
                    ([f"{h['table']} #{h['index']}", "", f"handler at {h['handler']}, outside the kernel"], "")
                    for h in hooks
                ],
            )
        sockets = memory.get("sockets", [])
        group(
            f"Network sockets ({memory.get('socket_count', len(sockets))})",
            [([f"{x['proto']} {x['local']} -> {x['remote']}", who(x), x["state"]], "") for x in sockets],
            expanded=any(x["sample"] or x["public"] for x in sockets),
        )
        processes = memory.get("processes", [])
        group(
            f"Processes ({memory.get('process_count', len(processes))})",
            [([str(p["pid"]), who(p), f"parent {p['ppid']}"], "") for p in processes],
            expanded=False,
        )
        for key, why in memory.get("errors", {}).items():
            tree.addTopLevelItem(QTreeWidgetItem([f"Not checked: {key}", "", why]))
        took = sum(memory.get("seconds", {}).values())
        if took:
            tree.addTopLevelItem(QTreeWidgetItem([f"Volatility took {took:.0f} s of checks", "", ""]))

    def _fill_attack(self, matrix):
        self.attack_tree.clear()
        if not matrix:
            self.attack_tree.addTopLevelItem(
                QTreeWidgetItem(["No ATT&CK techniques: nothing the run or capa found maps to one"])
            )
            return
        tactics: dict[str, QTreeWidgetItem] = {}
        for t in matrix:
            tactic = t["tactic"] or "Other"
            if tactic not in tactics:
                tactics[tactic] = QTreeWidgetItem([tactic, "", ""])
                self.attack_tree.addTopLevelItem(tactics[tactic])
            seen, could = len(t["observed"]), len(t["possible"])
            item = QTreeWidgetItem([
                f"{t['id']} {t['name']}",
                f"yes, {seen} finding{'s' * (seen != 1)}" if seen else "",
                f"{could} capabilit{'ies' if could != 1 else 'y'}" if could else "",
            ])  # fmt: skip
            for text in t["observed"]:
                item.addChild(QTreeWidgetItem([text, "seen", ""]))
            for name in t["possible"]:
                item.addChild(QTreeWidgetItem([name, "", "possible"]))
            tactics[tactic].addChild(item)
        for tactic in tactics.values():
            n = sum(bool(child.text(1)) for i in range(tactic.childCount()) if (child := tactic.child(i)))
            tactic.setText(1, f"{n} technique{'s' * (n != 1)} seen" if n else "")
            tactic.setExpanded(True)

    def _fill_alerts(self, found):
        self.alerts_tree.clear()
        if not found:
            return
        rules = found.get("rules") or {}
        groups = (
            ("alerts", "In the capture"),
            ("decrypted_alerts", "In the fake internet's decrypted HTTPS (HTTPS is encrypted in the capture)"),
        )
        for key, title in groups:
            alerts = found.get(key) or []
            group = QTreeWidgetItem([f"{title}: {len(alerts)}", "", "", "", ""])
            for a in alerts:
                group.addChild(QTreeWidgetItem([
                    f"{a['signature']} (sid {a['sid']})", a["category"], str(a["severity"] or ""), a["src"], a["dst"],
                ]))  # fmt: skip
            self.alerts_tree.addTopLevelItem(group)
            group.setFirstColumnSpanned(True)
            group.setExpanded(True)
        note = f"Rules: {rules.get('rules', 0):,} ({rules.get('source', '?')}, {str(rules.get('updated', ''))[:10]}). "
        note += "Severity-1 alerts outside ET's INFO, POLICY and HUNTING rules count toward the score, once."
        for error in found.get("errors") or []:
            note += f" Failed: {error}"
        item = QTreeWidgetItem([note, "", "", "", ""])
        self.alerts_tree.addTopLevelItem(item)
        item.setFirstColumnSpanned(True)

    def _fill_sigma(self, found):
        self.sigma_tree.clear()
        if not found:
            return
        for m in found.get("matches") or []:
            example = "; ".join(f"{k}={v}" for k, v in list((m.get("example") or {}).items())[:3])
            item = QTreeWidgetItem([m["title"], m["level"], m["author"], f"{m['count']}x: {example}"])
            item.setToolTip(0, plain_tip("\n".join([m.get("id", ""), *m.get("references", [])])))
            item.setToolTip(3, plain_tip(example))
            self.sigma_tree.addTopLevelItem(item)
        rules = found.get("rules") or {}
        note = f"{len(found.get('matches') or [])} of {rules.get('rules', 0):,} rules matched (SigmaHQ "
        note += f"{rules.get('release', '?')}, Detection Rule License 1.1). {SIGMA_SCORED}"
        if found.get("error"):
            note += f" Failed: {found['error']}"
        item = QTreeWidgetItem([note, "", "", ""])
        self.sigma_tree.addTopLevelItem(item)
        item.setFirstColumnSpanned(True)

    def _fill_interaction(self, it):
        self.interaction_tree.clear()
        if not it:
            return
        if it.get("root") == "email":
            mail = QTreeWidgetItem(["Email", it.get("subject") or "(no subject)"])
            mail.addChild(QTreeWidgetItem(["From", it.get("sender", "")]))
            self.interaction_tree.addTopLevelItem(mail)
            mail.setExpanded(True)
        files = [(f["name"], f"{f['size']:,} bytes, {f['kind']}, from {f['from']}") for f in it.get("files") or []]
        links = []
        for lk in it.get("links") or []:
            wrapped = f" (unwrapped from {lk['wrapped']})" if lk.get("wrapped") else ""
            links.append((lk["url"], f"from {lk['from']}{wrapped}"))
        steps = [(STEP_NAMES.get(s["kind"], s["kind"]), s["text"]) for s in it.get("steps") or []]
        sections = (("Attachments", files), ("Links", links), ("Steps", steps))
        for title, rows in sections:
            if not rows:
                continue
            top = QTreeWidgetItem([f"{title} ({len(rows)})", ""])
            for a, b in rows:
                child = QTreeWidgetItem([a, b])
                child.setToolTip(0, plain_tip(a))
                child.setToolTip(1, plain_tip(b))
                top.addChild(child)
            self.interaction_tree.addTopLevelItem(top)
            top.setExpanded(True)

    def _fill_capa(self, capa, error=""):
        self.capa_tree.clear()
        if error:
            self.capa_tree.addTopLevelItem(QTreeWidgetItem([f"capa didn't finish, so nothing is listed: {error}"]))
            return
        if not capa:
            self.capa_tree.addTopLevelItem(QTreeWidgetItem(["No capa results (only PE and ELF files are analysed)"]))
            return

        def ids(entries):
            return ", ".join(f"{e['id']} {e['name']}" for e in entries)

        techniques = QTreeWidgetItem([f"ATT&CK techniques ({len(capa.get('techniques', []))})", "", ""])
        for t in capa.get("techniques", []):
            item = QTreeWidgetItem([f"{t['id']} {t['name']}", t.get("category", ""), ""])
            for name in t.get("capabilities", []):
                item.addChild(QTreeWidgetItem([name, "", ""]))
            techniques.addChild(item)
        self.capa_tree.addTopLevelItem(techniques)
        groups: dict[str, QTreeWidgetItem] = {}
        for c in capa.get("capabilities", []):
            area = (c.get("namespace") or "other").split("/")[0]
            if area not in groups:
                groups[area] = QTreeWidgetItem([area, "", ""])
                self.capa_tree.addTopLevelItem(groups[area])
            item = QTreeWidgetItem([c["name"], ids(c.get("attack", [])), ids(c.get("mbc", []))])
            item.setToolTip(0, plain_tip(c.get("namespace", "")))
            item.setToolTip(1, plain_tip(item.text(1)))  # long lists are cut off in the column
            item.setToolTip(2, plain_tip(item.text(2)))
            groups[area].addChild(item)
        for area, item in groups.items():
            item.setText(0, f"{area} ({item.childCount()})")
        more = capa.get("total", 0) - len(capa.get("capabilities", []))
        if more > 0:
            self.capa_tree.addTopLevelItem(QTreeWidgetItem([f"... {more} more not shown", "", ""]))
        self.capa_tree.expandToDepth(0)

    def _fill_yara(self, matches):
        self.yara_tree.clear()
        red = QColor(theme.VERDICT_COLORS["malicious"])
        for m in matches:
            desc = (m.get("meta") or {}).get("description", "")
            where = m.get("process_name") if m.get("source") == "memory" else ""
            top = QTreeWidgetItem([m.get("rule", "?"), m.get("source", ""), desc or where])
            top.setForeground(0, red)
            f = theme.mono_font(top.font(0))
            f.setBold(True)
            top.setFont(0, f)
            if m.get("tags"):
                top.addChild(QTreeWidgetItem(["tags", "", ", ".join(m["tags"])]))
            if m.get("source") == "memory":
                top.addChild(
                    QTreeWidgetItem(
                        ["process", f"PID {m.get('pid')}", f"{m.get('exe_path', '')} {m.get('cmdline', '')}"]
                    )
                )
            for s in m.get("strings", [])[:50]:
                top.addChild(
                    QTreeWidgetItem(
                        [s.get("identifier", ""), s.get("offset", ""), s.get("printable") or s.get("data", "")]
                    )
                )
            self.yara_tree.addTopLevelItem(top)
        self.yara_tree.expandToDepth(0)
        self.yara_tree.resizeColumnToContents(0)

    def _filter_files(self):
        self.f_proxy.set_filter(self.f_search.text(), self.f_source.currentData())

    def _filter_behaviour(self):
        t = self.b_type.currentText()
        self.b_proxy.set_filter(self.b_search.text(), "" if t.startswith("All") else t, self.b_proxy.pid)

    def _show_pid(self, pid):
        self.b_pid.setText(f"PID {pid} only" if pid else "")
        self.b_pid.setVisible(bool(pid))
        t = self.b_type.currentText()
        self.b_proxy.set_filter(self.b_search.text(), "" if t.startswith("All") else t, pid)

    def _graph_clicked(self, kind, value):
        """A process: its events only; a file or host: events that mention it."""
        if kind == "process":
            self.b_search.clear()
            self._show_pid(value)
        else:
            self._show_pid("")
            self.b_search.setText(value)
        self.tabs.setCurrentIndex(self.tabs.indexOf(self.b_view.parentWidget()))

    # --- export ---
    def _export_action(self, action):
        self._export(action.data())

    def _export(self, fmt):
        if not self.report:
            return
        from yemu.core import export

        title, pattern = EXPORT_FILES[fmt]
        suggested = f"yemu_report_{self.report['id']}{export.FORMATS[fmt]}"
        path, _ = QFileDialog.getSaveFileName(self, title, suggested, pattern)
        if not path:
            return
        if not path.lower().endswith(export.FORMATS[fmt].rsplit(".", 1)[-1]):
            path += export.FORMATS[fmt]
        self.export_json.setEnabled(False)

        def done(_):
            self.export_json.setEnabled(True)
            show_status(self, f"Saved {path}", 5000)

        def failed(e):
            self.export_json.setEnabled(True)
            MessageBox.warning(self, "YEMU", f"Export failed: {e}")

        self.ctx.bridge.call_sync(export.write, self.report, fmt, path, on_result=done, on_error=failed)

    def _export_pdf(self):
        if not self.report:
            return
        path, _ = QFileDialog.getSaveFileName(self, "Export PDF", f"yemu_report_{self.report['id']}.pdf", "PDF (*.pdf)")
        if not path:
            return
        if not path.lower().endswith(".pdf"):
            path += ".pdf"
        from yemu.core.report_generator import PDFGenerator

        details, events = self.raw
        self.export_pdf.setEnabled(False)

        def done(_):
            self.export_pdf.setEnabled(True)
            show_status(self, f"PDF saved to {path}", 5000)

        def failed(e):
            self.export_pdf.setEnabled(True)
            MessageBox.warning(self, "YEMU", f"PDF export failed: {e}")

        self.ctx.bridge.call_sync(PDFGenerator(path).generate, details, events, on_result=done, on_error=failed)
