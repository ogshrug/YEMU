"""Colours, stylesheet and line icons for the YEMU desktop app."""

import logging
from pathlib import Path

from PySide6.QtCore import QByteArray, Qt
from PySide6.QtGui import QColor, QFont, QFontDatabase, QGuiApplication, QIcon, QPainter, QPalette, QPixmap
from PySide6.QtSvg import QSvgRenderer

logger = logging.getLogger(__name__)

# Brand neutrals (yemu-brand-kit tokens): ink #121212 and sand #F3EDE2, hairline borders, warm muted text.
# The accent is mixed in per theme by colors(); these hold everything that doesn't depend on it.
LIGHT = {
    "bg": "#ffffff",
    "surface": "#f3ede2",
    "field": "#ffffff",  # inputs and buttons, so they stand out on sand cards
    "surface_alt": "#e9e2d5",
    "border": "#e4dfd5",
    "text": "#121212",
    "muted": "#5b574f",
    "sidebar": "#f3ede2",
    "sidebar_text": "#4a463f",
    "sidebar_active": "#e6dece",
    "code_bg": "#faf7f1",
    "ok": "#2b7a2f",
    "warn": "#8f5200",
    "danger": "#b3261e",
    "orange": "#c2570c",  # Close and report's fill
    "on_fill": "#ffffff",  # text on the orange and danger fills
}
DARK = {
    "bg": "#121212",
    "surface": "#1c1c1c",
    "field": "#1c1c1c",
    "surface_alt": "#242424",
    "border": "#2e2e2e",
    "text": "#f3ede2",
    "muted": "#bdb7ab",
    "sidebar": "#0c0c0c",
    "sidebar_text": "#bdb7ab",
    "sidebar_active": "#262626",
    "code_bg": "#181818",
    "ok": "#5cbf62",
    "warn": "#e0a03a",
    "danger": "#f06a5c",
    "orange": "#f08a24",
    "on_fill": "#121212",
}

# Accent themes: (name, fill, text on the fill). Four more in the kit sat too close to the verdict colours.
ACCENTS = {
    "terracotta": ("Terracotta", "#a8401f", "#fff3e6"),
    "deep-teal": ("Deep teal", "#0f5c5a", "#e6faf7"),
    "violet": ("Violet", "#6b3fd4", "#f5f0ff"),
    "cyan": ("Cyan", "#19c3e6", "#04222b"),
}
DEFAULT_ACCENT = "terracotta"

# surfaces the accent is drawn on as text or a thin line, so it must stand out against each of them
ACCENT_SURFACES = ("bg", "surface", "surface_alt", "sidebar", "sidebar_active")
TEXT_CONTRAST = 4.5  # WCAG AA for text
LINE_CONTRAST = 3.0  # WCAG for graphics: focus rings, underlines, selection bars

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
    "keyboard": '<rect x="2" y="6" width="20" height="12" rx="2"/><path d="M6 10h.01M10 10h.01M14 10h.01M18 10h.01M7 14h10"/>',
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
    "external": '<path d="M14 4h6v6M20 4l-9 9"/><path d="M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5"/>',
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


def swatch(color, size=14):
    """A filled circle in color, for colour pickers."""
    return _render(
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><circle cx="12" cy="12" r="10" fill="{color}"/></svg>',
        size,
    )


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


def _mix(a, b, t):
    """Blend hex colour a towards b by t (0..1)."""
    qa, qb = QColor(a), QColor(b)
    return QColor(
        round(qa.red() + (qb.red() - qa.red()) * t),
        round(qa.green() + (qb.green() - qa.green()) * t),
        round(qa.blue() + (qb.blue() - qa.blue()) * t),
    ).name()


def _luminance(hex_color):
    q = QColor(hex_color)

    def channel(v):
        v /= 255
        return v / 12.92 if v <= 0.03928 else ((v + 0.055) / 1.055) ** 2.4

    return 0.2126 * channel(q.red()) + 0.7152 * channel(q.green()) + 0.0722 * channel(q.blue())


def contrast(a, b):
    """WCAG contrast ratio of two hex colours."""
    hi, lo = sorted((_luminance(a), _luminance(b)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


def _readable(color, base, minimum):
    """The accent itself where it reaches the ratio on every accent surface, else the least tint towards the
    text colour that does: a dark accent on ink or a pale one on sand keeps its hue without failing contrast."""
    for step in range(21):
        c = _mix(color, base["text"], step / 20)
        if all(contrast(c, base[k]) >= minimum for k in ACCENT_SURFACES):
            return c
    return base["text"]


_palettes: dict = {}


def _palette(dark, accent):
    key = (dark, accent if accent in ACCENTS else DEFAULT_ACCENT)
    if key not in _palettes:
        base = DARK if dark else LIGHT
        _, fill, on_fill = ACCENTS[key[1]]
        _palettes[key] = {
            **base,
            "dark": dark,
            "accent_key": key[1],
            "accent": fill,  # fills only: primary buttons, checked boxes, progress, selection
            "accent_text": on_fill,  # text and icons on an accent fill
            # away from the foreground, so hovering never costs the button's text any contrast
            "accent_hover": _mix(fill, "#000000" if _luminance(on_fill) > 0.5 else "#ffffff", 0.15),
            "accent_soft": _mix(base["surface"], fill, 0.16),
            "accent_fg": _readable(fill, base, TEXT_CONTRAST),  # accent as text or a small icon
            "accent_line": _readable(fill, base, LINE_CONTRAST),  # focus rings, underlines, selection bars
        }
    return _palettes[key]


def colors(preference="system", accent=None):
    """The palette for a light/dark preference and an accent key (the last applied accent when None).
    Returns the same dict for the same pair, so callers can compare by identity."""
    return _palette(is_dark(preference), _accent if accent is None else accent)


_active: dict | None = None
_accent = DEFAULT_ACCENT
_icon_accent: str | None = None


def active():
    """The palette last passed to apply(), for widgets that have no AppContext."""
    if _active is None:
        raise RuntimeError("theme.apply() has not been called yet")
    return _active


ASSETS_DIR = Path(__file__).resolve().parent / "assets"
FONTS_DIR = ASSETS_DIR / "fonts"
# the brand kit draws every logo in ink on sand; the other colourings are the same file with these swapped
INK, SAND = "#121212", "#F3EDE2"


def brand_svg(name, ink=INK, sand=SAND):
    """A brand-kit SVG from the assets folder with its ink and sand recoloured."""
    svg = (ASSETS_DIR / name).read_text(encoding="utf-8")
    return svg.replace(INK, "{ink}").replace(SAND, sand).replace("{ink}", ink)


def _svg_pixmap(svg, height, ratio=2):
    renderer = QSvgRenderer(QByteArray(svg.encode()))
    size = renderer.defaultSize()
    width = round(height * size.width() / size.height())  # keep the logo's proportions
    pix = QPixmap(width * ratio, height * ratio)
    pix.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pix)
    renderer.render(painter)
    painter.end()
    pix.setDevicePixelRatio(ratio)
    return pix


def logo(kind, height, dark):
    """The horizontal or stacked lockup: ink on light surfaces, sand on dark ones (brand rule: never the accent)."""
    return _svg_pixmap(brand_svg(f"yemu-logo-{kind}.svg", ink=SAND if dark else INK), height)


def app_icon(accent=None):
    """The app icon on the accent's fill with its foreground, at the sizes window managers ask for."""
    _, fill, on_fill = ACCENTS.get(accent or _accent, ACCENTS[DEFAULT_ACCENT])
    svg = brand_svg("yemu.svg", ink=fill, sand=on_fill)
    ic = QIcon()
    for size in (16, 24, 32, 48, 64, 128, 256):
        ic.addPixmap(_svg_pixmap(svg, size, ratio=1))
    return ic


_fonts_loaded = False


def load_fonts():
    """Register the bundled Inter and JetBrains Mono once; the stylesheet falls back to system fonts without them."""
    global _fonts_loaded
    if _fonts_loaded:
        return
    _fonts_loaded = True
    for path in sorted(FONTS_DIR.glob("*.ttf")):
        if QFontDatabase.addApplicationFont(str(path)) < 0:
            logger.warning(f"Could not load the font {path.name}")


def _check_image(color):
    """Qt stylesheets need a file for indicator images; write a checkmark per colour once."""
    from yemu import paths

    path = paths.cache_dir() / "ui" / f"check-{color.lstrip('#')}.svg"
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(_line_svg('<path d="M5 12l5 5L20 7"/>', color, 3), encoding="utf-8")
    return path.as_posix()


MONO = '"JetBrains Mono", "Cascadia Mono", "DejaVu Sans Mono", Consolas, monospace'


def mono_font(base=None):
    """A copy of base (or the default font) in the code face, for hashes and rule names in items and tables."""
    f = QFont(base) if base is not None else QFont()
    f.setFamilies(["JetBrains Mono", "Cascadia Mono", "DejaVu Sans Mono", "Consolas"])
    f.setStyleHint(QFont.StyleHint.Monospace)
    return f


def stylesheet(c):
    check = _check_image(c["accent_text"])
    r, rs = RADIUS, RADIUS_SM
    badges = "\n".join(
        f'    QLabel#Badge[verdict="{v}"] {{ color: {col}; background: {rgba(col, 0.12)}; '
        f'border: 1px solid {rgba(col, 0.45)}; }}'
        for v, col in VERDICT_COLORS.items()
    )
    return f"""
    * {{ font-family: "Inter", "Segoe UI", "Cantarell", "Noto Sans", "Ubuntu", "Helvetica Neue", Arial, sans-serif; font-size: 13px; }}
    QMainWindow, QWidget#Page, QDialog {{ background: {c['bg']}; color: {c['text']}; }}
    QWidget {{ color: {c['text']}; }}
    QLabel#Muted, QLabel[muted="true"] {{ color: {c['muted']}; }}
    QLabel[mono="true"] {{ font-family: {MONO}; font-size: 12px; }}
    QLabel#PageTitle {{ font-size: 22px; font-weight: 600; letter-spacing: -0.3px; }}
    QLabel#PageSubtitle {{ color: {c['muted']}; font-size: 13px; }}
    QLabel#SectionTitle {{ font-size: 14px; font-weight: 600; }}
    QLabel#StatValue {{ font-family: {MONO};
        font-size: 24px; font-weight: 600; }}
    QLabel#StatLabel {{ color: {c['muted']}; font-size: 11px; font-weight: 600; text-transform: uppercase; letter-spacing: 1px; }}

    QFrame#Card {{ background: {c['surface']}; border: 1px solid {c['border']}; border-radius: {r}px; }}
    QFrame#Banner {{ background: {c['accent_soft']}; border-left: 3px solid {c['accent_line']}; border-radius: {r}px; }}
    QFrame#WarnBanner {{ background: {rgba(c['warn'], 0.10)}; border: 1px solid {rgba(c['warn'], 0.40)};
        border-left: 3px solid {c['warn']}; border-radius: {r}px; }}
    QFrame#DropZone {{ border: 2px dashed {rgba(c['muted'], 0.45)}; border-radius: {r}px; background: transparent; }}
    QFrame#DropZone[active="true"] {{ border-color: {c['accent_line']}; background: {rgba(c['accent'], 0.08)}; }}
    QFrame#DropZone:focus {{ border-color: {c['accent_line']}; }}
    QLabel#Badge {{ border-radius: {rs}px; padding: 3px 10px; font-weight: 700; font-size: 11px; letter-spacing: 1px; }}
{badges}

    QWidget#Sidebar {{ background: {c['sidebar']}; border-right: 1px solid {c['border']}; }}
    QLabel#BrandSub {{ color: {c['sidebar_text']}; font-size: 11px; }}
    QListWidget#Nav {{ background: transparent; border: none; outline: none; }}
    QListWidget#Nav::item {{ color: {c['sidebar_text']}; padding: 10px 12px 10px 9px; margin: 2px 4px;
        border-left: 3px solid transparent; border-radius: {r}px; }}
    QListWidget#Nav::item:hover {{ background: {c['sidebar_active']}; }}
    QListWidget#Nav::item:selected {{ background: {c['sidebar_active']}; color: {c['text']}; font-weight: 600;
        border-left: 3px solid {c['accent_line']}; }}
    QListWidget#Nav::item:selected:focus {{ border: 1px solid {c['accent_line']}; border-left-width: 3px; }}
    QLabel#SidebarFooter {{ color: {c['sidebar_text']}; font-size: 11px; }}

    QPushButton {{ background: {c['field']}; border: 1px solid {c['border']}; border-radius: {r}px; padding: 7px 14px; }}
    QPushButton:hover {{ border-color: {c['muted']}; }}
    QPushButton:focus {{ border-color: {c['accent_line']}; }}
    QPushButton:pressed {{ background: {c['surface_alt']}; }}
    QPushButton:disabled {{ color: {c['muted']}; background: {c['surface_alt']}; }}
    QPushButton#Primary {{ background: {c['accent']}; color: {c['accent_text']}; border: 1px solid {c['accent']}; font-weight: 600; }}
    QPushButton#Primary:hover {{ background: {c['accent_hover']}; border-color: {c['accent_hover']}; }}
    QPushButton#Primary:focus {{ border-color: {c['text']}; }}
    QPushButton#Primary:disabled {{ background: {c['border']}; border-color: {c['border']}; color: {c['muted']}; }}
    QPushButton#Danger {{ color: {c['danger']}; }}
    QPushButton#Finish, QPushButton#Kill {{ color: {c['on_fill']}; font-weight: 600; }}
    QPushButton#Finish {{ background: {c['orange']}; border: 1px solid {c['orange']}; }}
    QPushButton#Kill {{ background: {c['danger']}; border: 1px solid {c['danger']}; }}
    QPushButton#Finish:focus, QPushButton#Kill:focus {{ border-color: {c['text']}; }}
    QPushButton#Finish:disabled, QPushButton#Kill:disabled {{ background: {c['border']}; border-color: {c['border']};
        color: {c['muted']}; }}
    QPushButton#Danger:disabled {{ color: {c['muted']}; }}
    QPushButton#Danger:hover, QPushButton#Danger:focus {{ border-color: {c['danger']}; }}
    QPushButton#Flat {{ background: transparent; border: 1px solid transparent; padding: 4px 8px; }}
    QPushButton#Flat:hover {{ color: {c['accent_fg']}; }}
    QPushButton#Flat:focus {{ border-color: {c['accent_line']}; }}

    QSpinBox {{ background: {c['field']}; border: 1px solid {c['border']}; border-radius: {r}px; padding: 5px 4px 5px 8px; min-height: 20px; }}
    QSpinBox:focus {{ border-color: {c['accent_line']}; }}
    QLineEdit, QComboBox, QPlainTextEdit, QTextEdit {{
        background: {c['field']}; border: 1px solid {c['border']}; border-radius: {r}px; padding: 6px 8px;
        selection-background-color: {c['accent']}; selection-color: {c['accent_text']}; }}
    QLineEdit:hover, QComboBox:hover, QSpinBox:hover {{ border-color: {c['muted']}; }}
    QLineEdit:focus, QComboBox:focus, QPlainTextEdit:focus, QTextEdit:focus {{ border-color: {c['accent_line']}; }}
    QLineEdit:disabled, QComboBox:disabled, QSpinBox:disabled {{ color: {c['muted']}; background: {c['surface_alt']}; }}
    QComboBox::drop-down {{ border: none; width: 22px; }}
    QComboBox QAbstractItemView {{ background: {c['field']}; border: 1px solid {c['border']}; selection-background-color: {c['accent_soft']}; selection-color: {c['text']}; }}
    QPlainTextEdit#Code, QPlainTextEdit#Log, QTextEdit#Code {{ background: {c['code_bg']}; font-family: {MONO}; font-size: 12px; }}

    QCheckBox {{ spacing: 8px; }}
    QCheckBox::indicator {{ width: 16px; height: 16px; border: 1px solid {c['muted']}; border-radius: {rs}px; background: {c['field']}; }}
    QCheckBox::indicator:hover, QCheckBox::indicator:focus {{ border-color: {c['accent_line']}; }}
    QCheckBox::indicator:checked {{ background: {c['accent']}; border-color: {c['accent']}; image: url({check}); }}
    QRadioButton {{ spacing: 8px; }}
    QRadioButton::indicator {{ width: 14px; height: 14px; border: 1px solid {c['muted']}; border-radius: 8px; background: {c['field']}; }}
    QRadioButton::indicator:hover, QRadioButton::indicator:focus {{ border-color: {c['accent_line']}; }}
    QRadioButton::indicator:checked {{ border-color: {c['accent']};
        background: qradialgradient(cx:0.5, cy:0.5, radius:0.5, fx:0.5, fy:0.5, stop:0 {c['accent']}, stop:0.45 {c['accent']}, stop:0.55 {c['field']}, stop:1 {c['field']}); }}
    QTableView, QTreeWidget, QListWidget#Plain {{ background: {c['field']}; border: 1px solid {c['border']}; border-radius: {r}px;
        gridline-color: {c['border']}; alternate-background-color: {c['surface_alt']};
        selection-background-color: {c['accent_soft']}; selection-color: {c['text']}; }}
    QTableView:focus, QTreeWidget:focus, QListWidget#Plain:focus {{ border-color: {c['accent_line']}; }}
    QTreeView::item {{ padding: 3px 0; }}
    QTableView::item {{ padding: 0 4px; }}
    QTableView::item:selected {{ background: {c['accent_soft']}; color: {c['text']}; }}
    QTreeView::item:selected, QListWidget#Plain::item:selected {{ background: {c['accent_soft']}; color: {c['text']}; }}
    QListWidget#Plain::item {{ padding: 5px 6px; }}
    /* a tree or table that is a whole report tab sits in the pane's frame already */
    QTabWidget#ReportTabs > QStackedWidget > QTreeWidget, QTabWidget#ReportTabs > QStackedWidget > QTableView,
    QTabWidget#ReportTabs > QStackedWidget > QPlainTextEdit {{ border: none; border-radius: 0; }}
    QHeaderView::section {{ background: {c['surface_alt']}; color: {c['muted']}; border: none; border-bottom: 1px solid {c['border']};
        padding: 6px 8px; font-weight: 600; font-size: 11px; text-transform: uppercase; }}
    QTabWidget::pane {{ border: 1px solid {c['border']}; border-radius: {r}px; background: {c['surface']}; top: -1px; }}
    QTabBar::tab {{ background: transparent; color: {c['muted']}; padding: 8px 14px; border: none; border-bottom: 2px solid transparent; }}
    QTabBar::tab:hover {{ color: {c['text']}; }}
    QTabBar::tab:selected {{ color: {c['text']}; border-bottom: 2px solid {c['accent_line']}; }}
    QProgressBar {{ background: {c['surface_alt']}; border: none; border-radius: {rs}px; height: 8px; text-align: center; color: transparent; }}
    QProgressBar::chunk {{ background: {c['accent_line']}; border-radius: {rs}px; }}
    QStatusBar {{ background: {c['surface']}; border-top: 1px solid {c['border']}; color: {c['muted']}; }}
    QScrollArea {{ border: none; background: transparent; }}
    QSplitter::handle {{ background: transparent; }}
    QToolTip {{ background: {c['surface']}; color: {c['text']}; border: 1px solid {c['border']}; border-radius: {rs}px; padding: 4px; }}
    """


def apply(app, preference="system", root=None, accent=None):
    """Palette on the app, stylesheet on root (the main window). QApplication.setStyleSheet restyles every widget
    Qt knows about and took ~300 ms per theme switch; a window stylesheet does the same tree in ~50 ms."""
    global _active, _accent, _icon_accent
    if accent is not None:
        _accent = accent if accent in ACCENTS else DEFAULT_ACCENT
    load_fonts()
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
    if _icon_accent != _accent:
        app.setWindowIcon(app_icon(_accent))
        _icon_accent = _accent
    _active = c  # before the restyle: widgets re-read active() on their StyleChange event
    if root is not None:
        root.setStyleSheet(stylesheet(c))
    return c
