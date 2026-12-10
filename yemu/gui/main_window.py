from typing import Any

from PySide6.QtCore import QSize, Qt
from PySide6.QtGui import QIcon, QKeySequence, QShortcut
from PySide6.QtWidgets import (
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from yemu import __version__
from yemu.gui import theme
from yemu.gui.pages.analyze import AnalyzePage
from yemu.gui.pages.fakenet import FakenetPage
from yemu.gui.pages.history import HistoryPage
from yemu.gui.pages.report import ReportPage
from yemu.gui.pages.rules import RulesPage
from yemu.gui.pages.settings import SettingsPage
from yemu.gui.pages.vms import VMsPage
from yemu.gui.widgets import BrandLogo, MessageBox

NAV = [
    ("analyze", "Analyze"),
    ("history", "History"),
    ("vms", "VMs"),
    ("rules", "YARA rules"),
    ("fakenet", "Fake internet"),
    ("settings", "Settings"),
]


LOGO_HEIGHT = 44  # the lockup's box, padding included: the wordmark stays readable and the mark sits over the nav


def _nav_icon(name, colors):
    ic = QIcon()
    for mode, color in ((QIcon.Mode.Normal, colors["sidebar_text"]), (QIcon.Mode.Selected, colors["accent_fg"])):
        ic.addPixmap(theme.icon(name, color, 18).pixmap(QSize(18, 18)), mode)
    return ic


class MainWindow(QMainWindow):
    def __init__(self, ctx):
        super().__init__()
        self.ctx = ctx
        self.setWindowTitle("YEMU")
        # fit the screen's free area: on a 1366x768 or 1024x768 display a fixed size ran under the taskbar
        free = self.screen().availableGeometry()
        self.setMinimumSize(min(1040, free.width()), min(680, free.height()))
        self.resize(min(1320, free.width()), min(860, free.height()))
        self.colors = theme.colors(ctx.config["ui"]["theme"], ctx.config["ui"]["accent"])

        central = QWidget()
        self.setCentralWidget(central)
        row = QHBoxLayout(central)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(0)

        # sidebar
        side = QWidget()
        side.setObjectName("Sidebar")
        side.setFixedWidth(220)
        sl = QVBoxLayout(side)
        sl.setContentsMargins(12, 22, 12, 16)
        sl.setSpacing(4)
        self.logo = BrandLogo("horizontal", LOGO_HEIGHT)
        sl.addWidget(self.logo)
        sub = QLabel("Malware analysis sandbox")
        sub.setObjectName("BrandSub")
        sub.setContentsMargins(4, 0, 0, 0)
        sl.addWidget(sub)
        sl.addSpacing(18)
        self.nav = QListWidget()
        self.nav.setObjectName("Nav")
        self.nav.setIconSize(QSize(18, 18))
        self.nav.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        for key, text in NAV:
            item = QListWidgetItem(_nav_icon(key, self.colors), f"  {text}")
            item.setData(Qt.ItemDataRole.UserRole, key)
            item.setSizeHint(QSize(0, 40))
            self.nav.addItem(item)
        sl.addWidget(self.nav, 1)
        self.update_btn = QPushButton()
        self.update_btn.setObjectName("Primary")
        self.update_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.update_btn.hide()
        self.update_btn.clicked.connect(self._show_update)
        sl.addWidget(self.update_btn)
        self._release = None
        self.footer = QLabel()
        self.footer.setObjectName("SidebarFooter")
        self.footer.setWordWrap(True)
        sl.addWidget(self.footer)
        row.addWidget(side)

        # pages
        self.stack = QStackedWidget()
        row.addWidget(self.stack, 1)
        self.pages: dict[str, Any] = {
            "analyze": AnalyzePage(ctx),
            "history": HistoryPage(ctx),
            "vms": VMsPage(ctx),
            "rules": RulesPage(ctx),
            "fakenet": FakenetPage(ctx),
            "settings": SettingsPage(ctx),
            "report": ReportPage(ctx),
        }
        for page in self.pages.values():
            self.stack.addWidget(page)
        self.nav.currentRowChanged.connect(lambda r: self.show_page(NAV[r][0]))
        self.pages["analyze"].open_report.connect(self.open_report)
        self.pages["history"].open_report.connect(self.open_report)
        self.pages["report"].back.connect(self._report_back)
        self._report_origin = "history"

        self.backend_status = QLabel()
        self.statusBar().addPermanentWidget(self.backend_status)
        ctx.backend_changed.connect(self._update_status)
        ctx.update_available.connect(self._on_update_available)
        ctx.rules_updated.connect(self._on_rules_updated)
        ctx.config_changed.connect(self._apply_theme)
        # Qt centres table headers but the cells are left-aligned; line them up everywhere
        for header in self.findChildren(QHeaderView):
            if header.orientation() == Qt.Orientation.Horizontal:
                header.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        ctx.log.message.connect(self._on_log)

        QShortcut(QKeySequence.StandardKey.Open, self).activated.connect(
            lambda: (self.show_page("analyze"), self.pages["analyze"].browse())
        )
        for i in range(len(NAV)):
            QShortcut(QKeySequence(f"Ctrl+{i + 1}"), self).activated.connect(lambda i=i: self.nav.setCurrentRow(i))

        self.nav.setCurrentRow(0)
        self._update_status()

    def _open_sample(self):
        self.show_page("analyze")
        self.pages["analyze"].browse()

    def show_page(self, key):
        keys = [k for k, _ in NAV]
        if key in keys and self.nav.currentRow() != keys.index(key):
            self.nav.setCurrentRow(keys.index(key))  # keeps the sidebar in step; comes back here
            return
        self.stack.setCurrentWidget(self.pages[key])
        if key == "history":
            self.pages["history"].refresh()
        elif key == "rules":
            self.pages["rules"].refresh()

    def open_report(self, analysis_id):
        self._report_origin = NAV[self.nav.currentRow()][0] if self.nav.currentRow() >= 0 else "history"
        self.pages["report"].load(analysis_id)
        self.stack.setCurrentWidget(self.pages["report"])

    def _report_back(self):
        self.show_page(self._report_origin)

    def _on_update_available(self, release):
        self._release = release
        self.update_btn.setText(f"Update to {release['version']}")
        self.update_btn.show()

    def _show_update(self):
        from yemu.gui.update_dialog import UpdateDialog

        if self._release:
            UpdateDialog(self.ctx, self._release, self).exec()

    def _on_rules_updated(self, result):
        failed = ", ".join(f["set_name"] for f in result["failed"])
        self.statusBar().showMessage(
            f"YARA rules updated: {len(result['synced'])} set(s) synced" + (f"; failed: {failed}" if failed else ""),
            8000,
        )
        self.pages["rules"].refresh()

    def _update_status(self):
        label = self.ctx.backend_label()
        dot = self.colors["ok"] if self.ctx.backend.name != "mock" else self.colors["warn"]
        self.backend_status.setText(f"<span style='color:{dot}'>●</span> Backend: {label}   ")
        self.footer.setText(f"v{__version__} · {label}")

    def _apply_theme(self):
        from PySide6.QtWidgets import QApplication

        ui = self.ctx.config["ui"]
        if theme.colors(ui["theme"], ui["accent"]) is self.colors:
            return  # config saved without a theme change: skip the restyle
        self.colors = theme.apply(QApplication.instance(), ui["theme"], self, accent=ui["accent"])
        for i, (key, _) in enumerate(NAV):
            self.nav.item(i).setIcon(_nav_icon(key, self.colors))

    def _on_log(self, msg, severity):
        if severity == "CRITICAL":
            self.statusBar().showMessage(msg, 8000)

    def closeEvent(self, event):
        if (
            self.ctx.analysis_running
            and MessageBox.question(
                self, "Analysis running", "An analysis is still running. Quit anyway? The VM will be left running."
            )
            != QMessageBox.StandardButton.Yes
        ):
            event.ignore()
            return
        self.ctx.shutdown()
        event.accept()
