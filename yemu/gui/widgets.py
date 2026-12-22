import html
from datetime import datetime

from PySide6.QtCore import QEvent, QRectF, QSize, Qt, Signal
from PySide6.QtGui import QColor, QFont, QIcon, QPainter, QPen, QTextCharFormat, QTextCursor
from PySide6.QtWidgets import (
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from yemu.gui import theme

_Button = QMessageBox.StandardButton


class MessageBox:
    """QMessageBox's static dialogs, but the text is always plain. Qt renders text that looks like HTML as rich text,
    and these texts carry error messages, file names and guest output that can contain anything."""

    @staticmethod
    def _show(icon, parent, title, text, buttons, default=_Button.NoButton):
        box = QMessageBox(icon, title, text, buttons, parent)
        box.setTextFormat(Qt.TextFormat.PlainText)
        if default != _Button.NoButton:
            box.setDefaultButton(default)
        box.exec()
        clicked = box.clickedButton()
        return box.standardButton(clicked) if clicked else _Button.NoButton

    @staticmethod
    def information(parent, title, text, buttons=_Button.Ok, default=_Button.NoButton):
        return MessageBox._show(QMessageBox.Icon.Information, parent, title, text, buttons, default)

    @staticmethod
    def warning(parent, title, text, buttons=_Button.Ok, default=_Button.NoButton):
        return MessageBox._show(QMessageBox.Icon.Warning, parent, title, text, buttons, default)

    @staticmethod
    def critical(parent, title, text, buttons=_Button.Ok, default=_Button.NoButton):
        return MessageBox._show(QMessageBox.Icon.Critical, parent, title, text, buttons, default)

    @staticmethod
    def question(parent, title, text, buttons=_Button.Yes | _Button.No, default=_Button.NoButton):
        return MessageBox._show(QMessageBox.Icon.Question, parent, title, text, buttons, default)


def change_filter(proxy, apply):
    """Run apply() (which changes what the proxy filters on), then re-filter. Qt 6.10 replaced
    invalidateFilter() with begin/endFilterChange(); older Qt only has the former."""
    if hasattr(proxy, "endFilterChange"):
        proxy.beginFilterChange()
        apply()
        proxy.endFilterChange()
    else:
        apply()
        proxy.invalidateFilter()


def card(parent=None, margins=16, spacing=10, horizontal=False):
    frame = QFrame(parent)
    frame.setObjectName("Card")
    layout = (QHBoxLayout if horizontal else QVBoxLayout)(frame)
    layout.setContentsMargins(margins, margins, margins, margins)
    layout.setSpacing(spacing)
    return frame, layout


def label(text="", object_name=None, wrap=False, selectable=False, rich=False):
    lbl = QLabel(text)
    # plain text unless asked: file names and errors can carry attacker-chosen "<html>"
    lbl.setTextFormat(Qt.TextFormat.RichText if rich else Qt.TextFormat.PlainText)
    if object_name:
        lbl.setObjectName(object_name)
    lbl.setWordWrap(wrap)
    if selectable:
        lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
    return lbl


def plain_tip(text):
    """Tooltip text shown as it is. Qt has no plain-text tooltips: text that looks like HTML is drawn as HTML, and an
    <img> in a sample's file name would load a file or a network share."""
    return f"<qt>{html.escape(str(text)).replace(chr(10), '<br>')}</qt>" if text else ""


def button(text, icon_name=None, object_name=None, color=None):
    btn = QPushButton(text)
    if icon_name:
        c = theme.active()
        icon = theme.icon(icon_name, color or (c["accent_text"] if object_name == "Primary" else c["muted"]), 16)
        icon.addPixmap(theme.icon(icon_name, c["muted"], 16).pixmap(QSize(16, 16)), QIcon.Mode.Disabled)
        btn.setIcon(icon)
    if object_name:
        btn.setObjectName(object_name)
    btn.setCursor(Qt.CursorShape.PointingHandCursor)
    return btn


def show_status(widget, message, timeout=5000):
    """Show a message in the status bar of the widget's main window, if it has one."""
    from PySide6.QtWidgets import QMainWindow

    win = widget.window()
    if isinstance(win, QMainWindow):
        win.statusBar().showMessage(message, timeout)


def page_header(title, subtitle=""):
    box = QVBoxLayout()
    box.setSpacing(2)
    box.addWidget(label(title, "PageTitle"))
    if subtitle:
        box.addWidget(label(subtitle, "PageSubtitle", wrap=True))
    return box


def human_size(n):
    n = float(n or 0)
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024


def human_time(value):
    if not value:
        return "-"
    try:
        dt = value if isinstance(value, datetime) else datetime.fromisoformat(str(value))
        return dt.strftime("%Y-%m-%d %H:%M:%S")
    except ValueError:
        return str(value)


class VerdictBadge(QLabel):
    def __init__(self, verdict="unknown", parent=None):
        super().__init__(parent)
        self.setObjectName("Badge")
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.set_verdict(verdict)

    def set_verdict(self, verdict):
        verdict = (verdict or "unknown").lower()
        self.setText(verdict.upper())
        # styled per verdict by theme.stylesheet(); a dynamic property needs a re-polish to apply
        self.setProperty("verdict", verdict if verdict in theme.VERDICT_COLORS else "unknown")
        self.style().unpolish(self)
        self.style().polish(self)


class ScoreGauge(QWidget):
    """Circular 0-100 gauge coloured by verdict."""

    def __init__(self, size=120, parent=None):
        super().__init__(parent)
        self._score = 0
        self._verdict = "unknown"
        self._size = size
        self.setFixedSize(size, size)

    def set_score(self, score, verdict):
        self._score = max(0, min(100, int(score or 0)))
        self._verdict = verdict or "unknown"
        self.update()

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        pen_w = self._size * 0.09
        rect = QRectF(pen_w / 2 + 2, pen_w / 2 + 2, self._size - pen_w - 4, self._size - pen_w - 4)
        track = QColor(self.palette().color(self.foregroundRole()))
        track.setAlpha(28)
        p.setPen(QPen(track, pen_w, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        p.drawArc(rect, 225 * 16, -270 * 16)
        color = QColor(theme.VERDICT_COLORS.get(self._verdict, theme.VERDICT_COLORS["unknown"]))
        p.setPen(QPen(color, pen_w, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        p.drawArc(rect, 225 * 16, int(-270 * 16 * self._score / 100))
        p.setPen(self.palette().color(self.foregroundRole()))
        f = QFont(self.font())
        f.setPixelSize(int(self._size * 0.26))
        f.setBold(True)
        p.setFont(f)
        p.drawText(
            self.rect().adjusted(0, -int(self._size * 0.06), 0, 0), Qt.AlignmentFlag.AlignCenter, str(self._score)
        )
        f.setPixelSize(max(9, int(self._size * 0.09)))
        f.setBold(False)
        p.setFont(f)
        muted = QColor(self.palette().color(self.foregroundRole()))
        muted.setAlpha(140)
        p.setPen(muted)
        p.drawText(self.rect().adjusted(0, int(self._size * 0.32), 0, 0), Qt.AlignmentFlag.AlignCenter, "/ 100")


class StatCard(QFrame):
    def __init__(self, title, value="0", accent=None, parent=None):
        super().__init__(parent)
        self.setObjectName("Card")
        lay = QVBoxLayout(self)
        lay.setContentsMargins(16, 12, 16, 12)
        lay.setSpacing(2)
        self.value = label(str(value), "StatValue")
        self.accent = accent  # the value's colour when it isn't zero (a YARA hit is bad news; none is not)
        lay.addWidget(label(title, "StatLabel"))
        lay.addWidget(self.value)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.set_value(value)

    def set_value(self, value):
        self.value.setText(str(value))
        self.value.setStyleSheet(f"color: {self.accent};" if self.accent and str(value) not in ("0", "") else "")


class VScrollArea(QScrollArea):
    """Scrolls up and down only, and is as wide as its content needs (a plain QScrollArea would clip it)."""

    def __init__(self, widget, parent=None):
        super().__init__(parent)
        self.setWidgetResizable(True)
        self.setFrameShape(QFrame.Shape.NoFrame)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.setWidget(widget)
        widget.installEventFilter(self)

    def _width(self, hint):
        bar = self.verticalScrollBar().sizeHint().width()
        return hint.width() + bar + 2 * self.frameWidth()

    def minimumSizeHint(self):
        inner = w.minimumSizeHint() if (w := self.widget()) else QSize()
        return QSize(self._width(inner), super().minimumSizeHint().height())

    def sizeHint(self):
        inner = w.sizeHint() if (w := self.widget()) else QSize()
        return QSize(self._width(inner), super().sizeHint().height())

    def eventFilter(self, obj, event):
        if obj is self.widget() and event.type() == QEvent.Type.LayoutRequest:
            self.updateGeometry()  # the content's minimum width changed (a long hash, a new row)
        return super().eventFilter(obj, event)


class PathLabel(QLabel):
    """A file path that shrinks with its column: elided in the middle, the full path in the tooltip."""

    def __init__(self, path, parent=None):
        super().__init__(parent)
        self.setTextFormat(Qt.TextFormat.PlainText)  # a URL or a file name in an archive can hold "<img>"
        self.full = str(path)
        self.setToolTip(plain_tip(self.full))
        self.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.setMinimumWidth(120)
        self.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.setText(self.full)

    def set_path(self, path):
        self.full = str(path)
        self.setToolTip(plain_tip(self.full))
        self.setText(self.fontMetrics().elidedText(self.full, Qt.TextElideMode.ElideMiddle, max(self.width(), 120)))
        self.updateGeometry()

    def sizeHint(self):
        return QSize(self.fontMetrics().horizontalAdvance(self.full) + 4, super().sizeHint().height())

    def resizeEvent(self, event):
        super().resizeEvent(event)
        self.setText(self.fontMetrics().elidedText(self.full, Qt.TextElideMode.ElideMiddle, self.width()))


class BrandLogo(QLabel):
    """The YEMU lockup, ink or sand to match the theme; repaints itself when the window is restyled."""

    def __init__(self, kind, height, parent=None):
        super().__init__(parent)
        self.kind, self.logo_height, self.dark = kind, height, None
        self.setAccessibleName("YEMU")
        self._paint()

    def _paint(self):
        dark = theme.active()["dark"]
        if dark != self.dark:
            self.dark = dark
            self.setPixmap(theme.logo(self.kind, self.logo_height, dark))

    def changeEvent(self, event):
        if event.type() == QEvent.Type.StyleChange:
            self._paint()
        super().changeEvent(event)


class DropZone(QFrame):
    """Dashed drop target that also opens a file picker when clicked."""

    file_selected = Signal(str)
    browse_requested = Signal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self._accent = None
        self.setObjectName("DropZone")
        self.setAcceptDrops(True)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFocusPolicy(Qt.FocusPolicy.TabFocus)
        self.setAccessibleName("Choose a sample")
        self.setMinimumHeight(170)
        lay = QVBoxLayout(self)
        lay.setAlignment(Qt.AlignmentFlag.AlignCenter)
        lay.setSpacing(6)
        self.icon = QLabel()
        self.icon.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._paint_icon()
        self.title = label("Drop a sample here", "SectionTitle")
        self.title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.hint = label(
            "or click to browse. Any file, or a zip or 7z to unpack; it is copied into the VM, never run on this host.",
            "Muted",
            wrap=True,
        )
        self.hint.setAlignment(Qt.AlignmentFlag.AlignCenter)
        for w in (self.icon, self.title, self.hint):
            lay.addWidget(w)
        self._set_active(False)

    def _paint_icon(self):
        color = theme.active()["accent_fg"]
        if color != self._accent:
            self._accent = color
            self.icon.setPixmap(theme.icon("analyze", color, 36).pixmap(QSize(36, 36)))

    def changeEvent(self, event):
        if event.type() == QEvent.Type.StyleChange:  # the window was restyled for a new theme or accent
            self._paint_icon()
        super().changeEvent(event)

    def _set_active(self, active):
        self.setProperty("active", active)
        self.style().unpolish(self)
        self.style().polish(self)

    def mousePressEvent(self, event):
        if event.button() == Qt.MouseButton.LeftButton:
            self.browse_requested.emit()

    def keyPressEvent(self, event):
        if event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter, Qt.Key.Key_Space):
            self.browse_requested.emit()
        else:
            super().keyPressEvent(event)

    def dragEnterEvent(self, event):
        if event.mimeData().hasUrls() and any(u.isLocalFile() for u in event.mimeData().urls()):
            event.acceptProposedAction()
            self._set_active(True)

    def dragLeaveEvent(self, _):
        self._set_active(False)

    def dropEvent(self, event):
        self._set_active(False)
        for url in event.mimeData().urls():
            if url.isLocalFile():
                self.file_selected.emit(url.toLocalFile())
                break


class StageTracker(QWidget):
    """The pipeline's stages in two columns, read downwards: pending, active, done, warned or failed."""

    SYMBOLS = {"pending": "○", "active": "◉", "done": "✓", "warn": "!", "failed": "✕", "skipped": "–"}
    # palette token per state
    COLORS = {
        "pending": "muted",
        "active": "accent",
        "done": "ok",
        "warn": "warn",
        "failed": "danger",
        "skipped": "muted",
    }

    def __init__(self, stages, parent=None):
        super().__init__(parent)
        self.stages = stages
        self.rows = {}
        lay = QGridLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setHorizontalSpacing(16)
        lay.setVerticalSpacing(6)
        half = (len(stages) + 1) // 2
        for n, (key, title) in enumerate(stages):
            row = QHBoxLayout()
            mark = QLabel()
            mark.setFixedWidth(18)
            mark.setAlignment(Qt.AlignmentFlag.AlignCenter)
            text = QLabel(title)
            row.addWidget(mark)
            row.addWidget(text, 1)
            lay.addLayout(row, n % half, n // half)
            self.rows[key] = (mark, text)
        self.reset()

    def reset(self):
        for key in self.rows:
            self.set_state(key, "pending")

    def set_state(self, key, state):
        if key not in self.rows:
            return
        mark, text = self.rows[key]
        c = theme.active()
        mark.setText(self.SYMBOLS[state])
        mark.setStyleSheet(f"color: {c[self.COLORS[state]]}; font-weight: 700;")
        text.setStyleSheet(
            "font-weight: 600;"
            if state == "active"
            else (f"color: {c['muted']};" if state in ("pending", "skipped") else "")
        )
        self.states = getattr(self, "states", {})
        self.states[key] = state

    def state(self, key):
        return getattr(self, "states", {}).get(key)


class LogView(QPlainTextEdit):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("Log")
        self.setReadOnly(True)
        self.setMaximumBlockCount(5000)
        self.setLineWrapMode(QPlainTextEdit.LineWrapMode.WidgetWidth)

    def append_line(self, msg, severity="INFO"):
        fmt = QTextCharFormat()
        color = theme.SEVERITY_COLORS.get(severity)
        if color:
            fmt.setForeground(QColor(color))
        cursor = self.textCursor()
        cursor.movePosition(QTextCursor.MoveOperation.End)
        stamp = datetime.now().strftime("%H:%M:%S")
        cursor.insertText(f"{stamp}  {msg}\n", fmt)
        self.setTextCursor(cursor)
        self.ensureCursorVisible()


class EmptyState(QWidget):
    def __init__(self, icon_name, title, hint, parent=None):
        super().__init__(parent)
        lay = QVBoxLayout(self)
        lay.setAlignment(Qt.AlignmentFlag.AlignCenter)
        ic = QLabel()
        ic.setAlignment(Qt.AlignmentFlag.AlignCenter)
        ic.setPixmap(theme.icon(icon_name, theme.active()["muted"], 40).pixmap(QSize(40, 40)))
        t = label(title, "SectionTitle")
        t.setAlignment(Qt.AlignmentFlag.AlignCenter)
        h = label(hint, "Muted", wrap=True)
        h.setAlignment(Qt.AlignmentFlag.AlignCenter)
        for w in (ic, t, h):
            lay.addWidget(w)
