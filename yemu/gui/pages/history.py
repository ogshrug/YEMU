import logging

from PySide6.QtCore import QSortFilterProxyModel, Qt, Signal
from PySide6.QtGui import QColor, QKeySequence, QShortcut, QStandardItem, QStandardItemModel
from PySide6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMenu,
    QMessageBox,
    QStackedWidget,
    QTableView,
    QVBoxLayout,
    QWidget,
)

from yemu.gui import theme
from yemu.gui.widgets import (
    EmptyState,
    MessageBox,
    StatCard,
    button,
    change_filter,
    human_time,
    page_header,
    plain_tip,
    show_status,
)

logger = logging.getLogger(__name__)

COLUMNS = ["ID", "File", "Verdict", "Score", "Status", "Started", "Found"]
FOUND = 6  # the column a search inside the analyses fills
SEARCH_HINT = (
    "Press Enter to search inside every analysis: hashes, domains, IPs, URLs, file paths, registry keys, command "
    "lines, ATT&CK IDs and rule names."
)
# palette token per run status
STATUS_COLORS = {"failed": "danger", "timeout": "danger", "interrupted": "warn", "running": "accent"}


class _Filter(QSortFilterProxyModel):
    def __init__(self):
        super().__init__()
        self.text = ""
        self.verdict = ""
        self.ids = None  # the analyses a search inside them found, or None

    def filterAcceptsRow(self, row, parent):
        m = self.sourceModel()
        name = m.index(row, 1, parent).data() or ""
        verdict = m.index(row, 2, parent).data() or ""
        if self.verdict and verdict.lower() != self.verdict:
            return False
        if self.ids is not None:
            return m.index(row, 0, parent).data() in self.ids
        return self.text.lower() in f"{name} {m.index(row, 0, parent).data()}".lower()


class HistoryPage(QWidget):
    open_report = Signal(int)

    def __init__(self, ctx, parent=None):
        super().__init__(parent)
        self.setObjectName("Page")
        self.ctx = ctx
        self._reloads = 0  # each reload's number: only the newest one's rows are shown
        self.loading = False
        root = QVBoxLayout(self)
        root.setContentsMargins(28, 24, 28, 24)
        root.setSpacing(16)
        root.addLayout(
            page_header(
                "History", "Every analysis run on this machine. Double-click a row (or press Enter) to open its report."
            )
        )

        stats = QHBoxLayout()
        stats.setSpacing(12)
        self.stat_total = StatCard("Analyses")
        self.stat_mal = StatCard("Malicious", accent=theme.VERDICT_COLORS["malicious"])
        self.stat_sus = StatCard("Suspicious", accent=theme.VERDICT_COLORS["suspicious"])
        self.stat_clean = StatCard("Clean", accent=theme.VERDICT_COLORS["clean"])
        for s in (self.stat_total, self.stat_mal, self.stat_sus, self.stat_clean):
            stats.addWidget(s)
        root.addLayout(stats)

        bar = QHBoxLayout()
        self.search = QLineEdit()
        self.search.setPlaceholderText("File name or ID; Enter searches hashes, domains, paths, keys, rules...")
        self.search.setClearButtonEnabled(True)
        muted = theme.colors(ctx.config["ui"]["theme"])["muted"]
        self.search.addAction(theme.icon("search", muted, 16), QLineEdit.ActionPosition.LeadingPosition)
        self.verdict = QComboBox()
        self.verdict.addItems(["All verdicts", "Malicious", "Suspicious", "Clean", "Manual", "Unknown"])
        refresh = button("Refresh", "refresh")
        refresh.clicked.connect(self.refresh)
        bar.addWidget(self.search, 1)
        bar.addWidget(self.verdict)
        self.delete_btn = button("Delete", "trash", "Danger", color=theme.active()["danger"])
        self.delete_btn.setToolTip("Delete the selected analyses with their reports, captures and screenshots")
        self.delete_btn.clicked.connect(self.delete_selected)
        self.delete_btn.setEnabled(False)
        bar.addWidget(refresh)
        bar.addWidget(self.delete_btn)
        root.addLayout(bar)
        self.hint = QLabel(SEARCH_HINT)
        self.hint.setObjectName("Muted")
        self.hint.setWordWrap(True)
        self.hint.setTextFormat(Qt.TextFormat.PlainText)
        root.addWidget(self.hint)

        self.model = QStandardItemModel(0, len(COLUMNS))
        self.model.setHorizontalHeaderLabels(COLUMNS)
        self.proxy = _Filter()
        self.proxy.setSourceModel(self.model)
        self.table = QTableView()
        self.table.setModel(self.proxy)
        self.table.setSortingEnabled(True)
        self.table.setAlternatingRowColors(True)
        self.table.setShowGrid(False)
        self.table.setWordWrap(False)
        self.table.setTextElideMode(Qt.TextElideMode.ElideMiddle)  # keeps "(+N more)" in view
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.verticalHeader().hide()
        self.table.verticalHeader().setDefaultSectionSize(34)
        h = self.table.horizontalHeader()
        h.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        for col, width in ((0, 60), (2, 120), (3, 70), (4, 110), (5, 170)):
            h.setSectionResizeMode(col, QHeaderView.ResizeMode.Fixed)
            self.table.setColumnWidth(col, width)
        h.setSectionResizeMode(FOUND, QHeaderView.ResizeMode.Stretch)
        self.table.setColumnHidden(FOUND, True)
        self.table.doubleClicked.connect(self._open)
        self.table.selectionModel().selectionChanged.connect(
            lambda *_: self.delete_btn.setEnabled(bool(self._selected()))
        )
        self.table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self._menu)
        for key, act in (
            ("Return", lambda: self._open(self.table.currentIndex())),
            ("Enter", lambda: self._open(self.table.currentIndex())),
            ("Delete", self.delete_selected),
        ):
            QShortcut(QKeySequence(key), self.table, context=Qt.ShortcutContext.WidgetShortcut).activated.connect(act)

        self.stack = QStackedWidget()
        self.stack.addWidget(self.table)
        self.stack.addWidget(
            EmptyState("history", "No analyses yet", "Run one from the Analyze page and it will show up here.")
        )
        self.stack.addWidget(EmptyState("search", "Nothing matches", "Change the search or the verdict filter."))
        root.addWidget(self.stack, 1)

        self.search.textChanged.connect(self._filter)
        self.search.returnPressed.connect(self._search_inside)
        self.verdict.currentTextChanged.connect(self._filter)
        ctx.analyses_changed.connect(self.refresh)

    def _filter(self):
        v = self.verdict.currentText().lower()

        def apply():
            self.proxy.text = self.search.text()
            self.proxy.verdict = "" if v.startswith("all") else v
            if self.sender() is self.search:  # typing again: back to file names and IDs
                self.proxy.ids = None
                self._show_found_column(False)
                self.hint.setText(SEARCH_HINT)

        change_filter(self.proxy, apply)
        self._show_state()

    def _show_state(self):
        """The table, or why it's empty."""
        self.stack.setCurrentIndex(1 if not self.model.rowCount() else 0 if self.proxy.rowCount() else 2)

    def _search_inside(self):
        from yemu.core import search

        query = self.search.text().strip()
        if len(query) < 2 or not self.ctx.db_ready:
            return
        self.hint.setText(f"Searching every analysis for {query}...")
        self.ctx.bridge.call(
            search.search(self.ctx.db, query),
            lambda result: self._show_found(query, *result),
            lambda e: self.hint.setText(f"Search failed: {e}"),
        )

    def _show_found(self, query, kind, rows):
        from yemu.core import search

        if query != self.search.text().strip():
            return  # the text changed while it ran
        found = {r["id"]: r for r in rows}
        for row in range(self.model.rowCount()):
            r = found.get(self.model.item(row, 0).data(Qt.ItemDataRole.DisplayRole))
            text = tip = ""
            if r:
                lines = [search.describe(m) for m in r["matches"]]
                more = r["total"] - len(r["matches"])
                text = lines[0][:200] + (f"  (+{r['total'] - 1} more)" if r["total"] > 1 else "")
                tip = "\n".join(line[:300] for line in lines) + (f"\nand {more} more" if more > 0 else "")
            item = QStandardItem(text)
            item.setToolTip(plain_tip(tip))
            self.model.setItem(row, FOUND, item)
        as_kind = f" (as a {search.KINDS[kind]})" if kind else ""
        n = len(rows)
        self.hint.setText(
            f"{n} analys{'is' if n == 1 else 'es'} contain {query}{as_kind}."
            if n
            else f"No analysis contains {query}{as_kind}."
        )

        def apply():
            self.proxy.ids = set(found)

        change_filter(self.proxy, apply)
        self._show_found_column(True)
        self._show_state()

    def _show_found_column(self, show):
        h = self.table.horizontalHeader()
        h.setSectionResizeMode(1, QHeaderView.ResizeMode.Interactive if show else QHeaderView.ResizeMode.Stretch)
        if show:
            self.table.setColumnWidth(1, 220)
        self.table.setColumnHidden(FOUND, not show)

    def refresh(self):
        if not self.ctx.db_ready:
            return
        # reloads overlap (a run ends while the page opens): one that comes back late must not replace a newer list
        self._reloads += 1
        number, self.loading = self._reloads, True

        def done(rows):
            if number == self._reloads:
                self.loading = False
                self._populate(rows)

        def failed(error):
            if number == self._reloads:
                self.loading = False
            logger.error(f"Could not load the analyses: {error}")

        self.ctx.bridge.call(self.ctx.db.get_recent_analyses(limit=1000), done, failed)

    def _populate(self, rows):
        self.model.removeRows(0, self.model.rowCount())
        counts = {"malicious": 0, "suspicious": 0, "clean": 0}
        for r in rows or []:
            verdict = (r.get("verdict") or "unknown").lower()
            counts[verdict] = counts.get(verdict, 0) + 1
            id_item = QStandardItem()
            id_item.setData(r["id"], Qt.ItemDataRole.DisplayRole)
            score = QStandardItem()
            score.setData(r.get("threat_score") or 0, Qt.ItemDataRole.DisplayRole)
            v_item = QStandardItem(verdict.capitalize())
            v_item.setForeground(QColor(theme.VERDICT_COLORS.get(verdict, theme.VERDICT_COLORS["unknown"])))
            f = v_item.font()
            f.setBold(True)
            v_item.setFont(f)
            status = r.get("status") or ""
            s_item = QStandardItem(status)
            if status in STATUS_COLORS:
                s_item.setForeground(QColor(theme.colors(self.ctx.config["ui"]["theme"])[STATUS_COLORS[status]]))
            self.model.appendRow(
                [
                    id_item,
                    QStandardItem(r.get("filename") or ""),
                    v_item,
                    score,
                    s_item,
                    QStandardItem(human_time(r.get("started_at"))),
                    QStandardItem(""),
                ]
            )
        self.table.sortByColumn(0, Qt.SortOrder.DescendingOrder)
        self.stat_total.set_value(len(rows or []))
        self.stat_mal.set_value(counts["malicious"])
        self.stat_sus.set_value(counts["suspicious"])
        self.stat_clean.set_value(counts["clean"])
        self._show_state()
        if self.proxy.ids is not None:  # a search inside the analyses was showing: run it again over the new list
            self._search_inside()

    def _selected(self):
        return sorted(self.proxy.index(i.row(), 0).data() for i in self.table.selectionModel().selectedRows())

    def _menu(self, pos):
        index = self.table.indexAt(pos)
        if not index.isValid():
            return
        menu = QMenu(self)
        menu.addAction("Open report", lambda: self._open(index))
        menu.addAction("Delete...", self.delete_selected)
        menu.exec(self.table.viewport().mapToGlobal(pos))

    def delete_selected(self):
        ids = self._selected()
        if not ids:
            return
        what = f"analysis #{ids[0]}" if len(ids) == 1 else f"{len(ids)} analyses"
        if (
            MessageBox.question(
                self,
                f"Delete {what}?",
                f"Delete {what} with the reports, network captures, screenshots and dropped files? "
                "This can't be undone.",
                default=QMessageBox.StandardButton.No,
            )
            != QMessageBox.StandardButton.Yes
        ):
            return
        from yemu.core import removal

        async def delete():
            problems = []
            for i in ids:
                try:
                    await removal.delete_analysis(self.ctx.db, i)
                except Exception as e:  # noqa: BLE001  (the others can still be deleted)
                    problems.append(f"#{i}: {e}")
            return problems

        def done(problems):
            self.ctx.analyses_changed.emit()
            if problems:
                MessageBox.warning(self, "YEMU", "Not deleted:\n" + "\n".join(problems[:10]))
            else:
                show_status(self, f"Deleted {what}")

        self.delete_btn.setEnabled(False)
        self.ctx.bridge.call(delete(), done, lambda e: MessageBox.warning(self, "YEMU", f"Could not delete: {e}"))

    def _open(self, index):
        if not index.isValid():
            return
        analysis_id = self.proxy.index(index.row(), 0).data()
        if analysis_id is not None:
            self.open_report.emit(int(analysis_id))
