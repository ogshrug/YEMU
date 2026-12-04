"""Colours, stylesheet and line icons for the YEMU desktop app."""

from PySide6.QtCore import QByteArray, Qt
from PySide6.QtGui import QColor, QGuiApplication, QIcon, QPainter, QPalette, QPixmap
from PySide6.QtSvg import QSvgRenderer

# "Lab bench": warm paper and graphite neutrals with a petrol-teal accent. Teal stays clear of every
# verdict colour, so an interactive element is never read as a verdict.
LIGHT = {
    "bg": "#f3f1ec",
    "surface": "#fbfaf7",
    "surface_alt": "#ebe8e1",
    "border": "#d9d4ca",
    "text": "#1d1c1a",
    "muted": "#645f57",
    "accent": "#0a6b6a",
    "accent_hover": "#085756",
    "accent_text": "#ffffff",
    "accent_soft": "#d6e9e6",
    "sidebar": "#e9e5dd",
    "sidebar_text": "#4a463f",
    "sidebar_active": "#dcd7cc",
    "code_bg": "#f8f6f1",
    "ok": "#2b7a2f",
    "warn": "#9a5800",
    "danger": "#b3261e",
}
DARK = {
    "bg": "#131210",
    "surface": "#1b1a17",
    "surface_alt": "#23211e",
    "border": "#34312c",
    "text": "#ece7de",
    "muted": "#a29b8f",
    "accent": "#3fbfb6",
    "accent_hover": "#5fd0c7",
    "accent_text": "#0c1a19",
    "accent_soft": "#183230",
    "sidebar": "#0e0d0c",
    "sidebar_text": "#b3ac9f",
    "sidebar_active": "#221f1c",
    "code_bg": "#171614",
    "ok": "#5cbf62",
    "warn": "#e0a03a",
    "danger": "#f06a5c",
}

# one radius scale for every rounded corner: controls and panels, and small marks (checkboxes, bars, badges)
RADIUS = 4
RADIUS_SM = 2

VERDICT_COLORS = {
    "clean": "#2f9e44",
    "suspicious": "#c27a10",
    "malicious": "#d9412f",
    "manual": "#4c6ef5",
    "unknown": "#857f75",
}
SEVERITY_COLORS = {"INFO": None, "WARN": VERDICT_COLORS["suspicious"], "CRITICAL": VERDICT_COLORS["malicious"]}

# YARA editor highlighting, one per theme
SYNTAX_LIGHT = {
    "kw": "#0a6b6a",
    "str": "#4f7a12",
    "var": "#8a4a0c",
    "num": "#a3341f",
    "cmt": "#7a746a",
    "hex": "#7a5c00",
}
SYNTAX_DARK = {
    "kw": "#5fd0c7",
    "str": "#b5cf6b",
    "var": "#e0a060",
    "num": "#f08a6e",
    "cmt": "#8a847a",
    "hex": "#e6c35c",
}

# Minimal 24px line icons (feather-style); "currentColor" is replaced at render time
_ICONS = {
    "analyze": '<path d="M12 3v12M7 8l5-5 5 5"/><path d="M5 15v4a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2v-4"/>',
    "history": '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
    "rules": '<path d="M4 4h16v16H4z"/><path d="M8 9h8M8 13h8M8 17h5"/>',
    "vms": '<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/>',
    "settings": '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z"/>',
    "fakenet": '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.5 2.7 3.8 5.7 3.8 9s-1.3 6.3-3.8 9c-2.5-2.7-3.8-5.7-3.8-9s1.3-6.3 3.8-9z"/>',
    "file": '<path d="M14 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z"/><path d="M14 3v6h6"/>',
    "play": '<path d="M7 4l13 8-13 8z"/>',
    "stop": '<rect x="6" y="6" width="12" height="12" rx="1"/>',
    "plus": '<path d="M12 5v14M5 12h14"/>',
    "refresh": '<path d="M20 11a8 8 0 1 0-2.3 5.7"/><path d="M20 4v7h-7"/>',
    "trash": '<path d="M4 7h16M10 11v6M14 11v6M6 7l1 13h10l1-13M9 7V4h6v3"/>',
    "monitor": '<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8"/>',
    "save": '<path d="M5 3h11l5 5v11a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2z"/><path d="M7 3v5h8M7 21v-7h10v7"/>',
    "check": '<path d="M5 12l5 5L20 7"/>',
    "download": '<path d="M12 4v12M7 11l5 5 5-5"/><path d="M5 20h14"/>',
    "back": '<path d="M15 5l-7 7 7 7"/>',
    "folder": '<path d="M3 6a2 2 0 0 1 2-2h4l2 3h8a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/>',
    "shield": '<path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z"/>',
    "search": '<circle cx="11" cy="11" r="7"/><path d="M20 20l-4-4"/>',
    "copy": '<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V5a2 2 0 0 1 2-2h8"/>',
}


def _render(svg, size):
    renderer = QSvgRenderer(QByteArray(svg.encode()))
    ratio = 2
    pix = QPixmap(size * ratio, size * ratio)
    pix.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pix)
    renderer.render(painter)
    painter.end()
    pix.setDevicePixelRatio(ratio)
    return QIcon(pix)


def _line_svg(body, color, width):
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="{color}" '
        f'stroke-width="{width}" stroke-linecap="round" stroke-linejoin="round">{body}</svg>'
    )


def icon(name, color, size=20):
    return _render(_line_svg(_ICONS.get(name, _ICONS["file"]), color, 1.8), size)


def rgba(hex_color, alpha):
    """Stylesheet rgba() from a palette hex colour (Qt reads 8-digit hex as #AARRGGBB)."""
    q = QColor(hex_color)
    return f"rgba({q.red()},{q.green()},{q.blue()},{alpha})"


def is_dark(preference="system"):
    if preference in ("light", "dark"):
        return preference == "dark"
    hints = QGuiApplication.styleHints()
    if hasattr(hints, "colorScheme"):
        return hints.colorScheme() == Qt.ColorScheme.Dark
    return QGuiApplication.palette().color(QPalette.ColorRole.Window).lightness() < 128


def colors(preference="system"):
    return DARK if is_dark(preference) else LIGHT


_active: dict | None = None


def active():
    """The palette last passed to apply(), for widgets that have no AppContext."""
    if _active is None:
        raise RuntimeError("theme.apply() has not been called yet")
    return _active


def _check_image(color):
    """Qt stylesheets need a file for indicator images; write a checkmark per colour once."""
    from yemu import paths

    path = paths.cache_dir() / "ui" / f"check-{color.lstrip('#')}.svg"
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(_line_svg('<path d="M5 12l5 5L20 7"/>', color, 3), encoding="utf-8")
    return path.as_posix()


def stylesheet(c):
    check = _check_image(c["accent_text"])
    r, rs = RADIUS, RADIUS_SM
    badges = "\n".join(
        f'    QLabel#Badge[verdict="{v}"] {{ color: {col}; background: {rgba(col, 0.12)}; '
        f'border: 1px solid {rgba(col, 0.45)}; }}'
        for v, col in VERDICT_COLORS.items()
    )
    return f"""
    * {{ font-family: "Segoe UI", "Inter", "Cantarell", "Noto Sans", "Ubuntu", "Helvetica Neue", Arial, sans-serif; font-size: 13px; }}
    QMainWindow, QWidget#Page, QDialog {{ background: {c['bg']}; color: {c['text']}; }}
    QWidget {{ color: {c['text']}; }}
    QLabel#Muted, QLabel[muted="true"] {{ color: {c['muted']}; }}
    QLabel#PageTitle {{ font-size: 22px; font-weight: 600; letter-spacing: -0.3px; }}
    QLabel#PageSubtitle {{ color: {c['muted']}; font-size: 13px; }}
    QLabel#SectionTitle {{ font-size: 14px; font-weight: 600; }}
    QLabel#StatValue {{ font-family: "Cascadia Mono", "JetBrains Mono", "DejaVu Sans Mono", Consolas, monospace;
        font-size: 24px; font-weight: 600; }}
    QLabel#StatLabel {{ color: {c['muted']}; font-size: 11px; font-weight: 600; text-transform: uppercase; letter-spacing: 1px; }}

    QFrame#Card {{ background: {c['surface']}; border: 1px solid {c['border']}; border-radius: {r}px; }}
    QFrame#Banner {{ background: {c['accent_soft']}; border-left: 3px solid {c['accent']}; border-radius: {r}px; }}
    QFrame#WarnBanner {{ background: {rgba(c['warn'], 0.10)}; border: 1px solid {rgba(c['warn'], 0.40)};
        border-left: 3px solid {c['warn']}; border-radius: {r}px; }}
    QFrame#DropZone {{ border: 2px dashed {rgba(c['muted'], 0.45)}; border-radius: {r}px; background: transparent; }}
    QFrame#DropZone[active="true"] {{ border-color: {c['accent']}; background: {rgba(c['accent'], 0.08)}; }}
    QLabel#Badge {{ border-radius: {rs}px; padding: 3px 10px; font-weight: 700; font-size: 11px; letter-spacing: 1px; }}
{badges}

    QWidget#Sidebar {{ background: {c['sidebar']}; border-right: 1px solid {c['border']}; }}
    QLabel#Brand {{ color: {c['text']}; font-size: 18px; font-weight: 700; letter-spacing: 3px; }}
    QLabel#BrandSub {{ color: {c['sidebar_text']}; font-size: 11px; }}
    QListWidget#Nav {{ background: transparent; border: none; outline: none; }}
    QListWidget#Nav::item {{ color: {c['sidebar_text']}; padding: 10px 12px 10px 9px; margin: 2px 4px;
        border-left: 3px solid transparent; border-radius: {r}px; }}
    QListWidget#Nav::item:hover {{ background: {c['sidebar_active']}; }}
    QListWidget#Nav::item:selected {{ background: {c['sidebar_active']}; color: {c['text']}; font-weight: 600;
        border-left: 3px solid {c['accent']}; }}
    QLabel#SidebarFooter {{ color: {c['sidebar_text']}; font-size: 11px; }}

    QPushButton {{ background: {c['surface']}; border: 1px solid {c['border']}; border-radius: {r}px; padding: 7px 14px; }}
    QPushButton:hover {{ border-color: {c['muted']}; }}
    QPushButton:focus {{ border-color: {c['accent']}; }}
    QPushButton:pressed {{ background: {c['surface_alt']}; }}
    QPushButton:disabled {{ color: {c['muted']}; background: {c['surface_alt']}; }}
    QPushButton#Primary {{ background: {c['accent']}; color: {c['accent_text']}; border: 1px solid {c['accent']}; font-weight: 600; }}
    QPushButton#Primary:hover {{ background: {c['accent_hover']}; border-color: {c['accent_hover']}; }}
    QPushButton#Primary:focus {{ border-color: {c['text']}; }}
    QPushButton#Primary:disabled {{ background: {c['border']}; border-color: {c['border']}; color: {c['muted']}; }}
    QPushButton#Danger {{ color: {c['danger']}; }}
    QPushButton#Danger:hover, QPushButton#Danger:focus {{ border-color: {c['danger']}; }}
    QPushButton#Flat {{ background: transparent; border: 1px solid transparent; padding: 4px 8px; }}
    QPushButton#Flat:hover {{ color: {c['accent']}; }}
    QPushButton#Flat:focus {{ border-color: {c['accent']}; }}

    QSpinBox {{ background: {c['surface']}; border: 1px solid {c['border']}; border-radius: {r}px; padding: 5px 4px 5px 8px; min-height: 20px; }}
    QSpinBox:focus {{ border-color: {c['accent']}; }}
    QLineEdit, QComboBox, QPlainTextEdit, QTextEdit {{
        background: {c['surface']}; border: 1px solid {c['border']}; border-radius: {r}px; padding: 6px 8px;
        selection-background-color: {c['accent']}; selection-color: {c['accent_text']}; }}
    QLineEdit:hover, QComboBox:hover, QSpinBox:hover {{ border-color: {c['muted']}; }}
    QLineEdit:focus, QComboBox:focus, QPlainTextEdit:focus, QTextEdit:focus {{ border-color: {c['accent']}; }}
    QLineEdit:disabled, QComboBox:disabled, QSpinBox:disabled {{ color: {c['muted']}; background: {c['surface_alt']}; }}
    QComboBox::drop-down {{ border: none; width: 22px; }}
    QComboBox QAbstractItemView {{ background: {c['surface']}; border: 1px solid {c['border']}; selection-background-color: {c['accent_soft']}; selection-color: {c['text']}; }}
    QPlainTextEdit#Code, QPlainTextEdit#Log, QTextEdit#Code {{ background: {c['code_bg']}; font-family: "Cascadia Mono", "JetBrains Mono", "DejaVu Sans Mono", Consolas, monospace; font-size: 12px; }}

    QCheckBox {{ spacing: 8px; }}
    QCheckBox::indicator {{ width: 16px; height: 16px; border: 1px solid {c['muted']}; border-radius: {rs}px; background: {c['surface']}; }}
    QCheckBox::indicator:hover, QCheckBox::indicator:focus {{ border-color: {c['accent']}; }}
    QCheckBox::indicator:checked {{ background: {c['accent']}; border-color: {c['accent']}; image: url({check}); }}
    QTableView, QTreeWidget, QListWidget#Plain {{ background: {c['surface']}; border: 1px solid {c['border']}; border-radius: {r}px;
        gridline-color: {c['border']}; alternate-background-color: {c['surface_alt']};
        selection-background-color: {c['accent_soft']}; selection-color: {c['text']}; }}
    QTableView:focus, QTreeWidget:focus, QListWidget#Plain:focus {{ border-color: {c['accent']}; }}
    QHeaderView::section {{ background: {c['surface_alt']}; color: {c['muted']}; border: none; border-bottom: 1px solid {c['border']};
        padding: 6px 8px; font-weight: 600; font-size: 11px; text-transform: uppercase; }}
    QTabWidget::pane {{ border: 1px solid {c['border']}; border-radius: {r}px; background: {c['surface']}; top: -1px; }}
    QTabBar::tab {{ background: transparent; color: {c['muted']}; padding: 8px 14px; border: none; border-bottom: 2px solid transparent; }}
    QTabBar::tab:hover {{ color: {c['text']}; }}
    QTabBar::tab:selected {{ color: {c['text']}; border-bottom: 2px solid {c['accent']}; }}
    QProgressBar {{ background: {c['surface_alt']}; border: none; border-radius: {rs}px; height: 8px; text-align: center; color: transparent; }}
    QProgressBar::chunk {{ background: {c['accent']}; border-radius: {rs}px; }}
    QStatusBar {{ background: {c['surface']}; border-top: 1px solid {c['border']}; color: {c['muted']}; }}
    QScrollArea {{ border: none; background: transparent; }}
    QSplitter::handle {{ background: {c['border']}; }}
    QToolTip {{ background: {c['surface']}; color: {c['text']}; border: 1px solid {c['border']}; border-radius: {rs}px; padding: 4px; }}
    """


def apply(app, preference="system", root=None):
    """Palette on the app, stylesheet on root (the main window). QApplication.setStyleSheet restyles every widget
    Qt knows about and took ~300 ms per theme switch; a window stylesheet does the same tree in ~50 ms."""
    global _active
    c = colors(preference)
    if app.style().name().lower() != "fusion":
        app.setStyle("Fusion")  # repolishes every widget, so only when it isn't Fusion already
    pal = QPalette()
    pal.setColor(QPalette.ColorRole.Window, QColor(c["bg"]))
    pal.setColor(QPalette.ColorRole.WindowText, QColor(c["text"]))
    pal.setColor(QPalette.ColorRole.Base, QColor(c["surface"]))
    pal.setColor(QPalette.ColorRole.AlternateBase, QColor(c["surface_alt"]))
    pal.setColor(QPalette.ColorRole.Text, QColor(c["text"]))
    pal.setColor(QPalette.ColorRole.Button, QColor(c["surface"]))
    pal.setColor(QPalette.ColorRole.ButtonText, QColor(c["text"]))
    pal.setColor(QPalette.ColorRole.Highlight, QColor(c["accent"]))
    pal.setColor(QPalette.ColorRole.HighlightedText, QColor(c["accent_text"]))
    pal.setColor(QPalette.ColorRole.PlaceholderText, QColor(c["muted"]))
    pal.setColor(QPalette.ColorRole.ToolTipBase, QColor(c["surface"]))
    pal.setColor(QPalette.ColorRole.ToolTipText, QColor(c["text"]))
    app.setPalette(pal)
    if root is not None:
        root.setStyleSheet(stylesheet(c))
    _active = c
    return c
