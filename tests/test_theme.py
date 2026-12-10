import pytest

pytest.importorskip("PySide6.QtWidgets")

from yemu import config as yemu_config  # noqa: E402
from yemu.gui import theme  # noqa: E402

PALETTES = {f"{mode}-{accent}": theme.colors(mode, accent) for mode in ("light", "dark") for accent in theme.ACCENTS}

# (foreground, background) pairs that carry text or meaning and must reach WCAG AA (4.5:1)
PAIRS = [
    ("text", "bg"),
    ("text", "surface"),
    ("text", "surface_alt"),
    ("text", "accent_soft"),
    ("text", "field"),
    ("muted", "field"),
    ("muted", "bg"),
    ("muted", "surface"),
    ("muted", "surface_alt"),
    ("accent_text", "accent"),
    ("accent_text", "accent_hover"),
    ("sidebar_text", "sidebar"),
    ("sidebar_text", "sidebar_active"),
    ("accent_fg", "bg"),
    ("accent_fg", "surface"),
    ("accent_fg", "surface_alt"),
    ("accent_fg", "sidebar_active"),
    ("danger", "surface"),
    ("warn", "surface"),
    ("ok", "surface"),
]
# focus rings, underlines and the progress bar: graphics, 3:1
LINES = [("accent_line", k) for k in ("bg", "surface", "surface_alt", "sidebar", "sidebar_active")]


def test_palettes_have_the_same_tokens():
    assert theme.LIGHT.keys() == theme.DARK.keys()
    assert len({frozenset(p) for p in PALETTES.values()}) == 1


@pytest.mark.parametrize("name", PALETTES)
@pytest.mark.parametrize("fg,bg", PAIRS)
def test_palette_contrast_meets_wcag_aa(name, fg, bg):
    c = PALETTES[name]
    assert theme.contrast(c[fg], c[bg]) >= 4.5, f"{name}: {fg} on {bg}"


@pytest.mark.parametrize("name", PALETTES)
@pytest.mark.parametrize("fg,bg", LINES)
def test_accent_lines_meet_wcag_graphics(name, fg, bg):
    c = PALETTES[name]
    assert theme.contrast(c[fg], c[bg]) >= 3.0, f"{name}: {fg} on {bg}"


def test_accent_is_used_as_is_where_it_passes_and_tinted_where_it_fails():
    # the kit's contrast table: terracotta reads as text on sand, not on ink; cyan the other way round
    assert theme.colors("light", "terracotta")["accent_fg"] == "#a8401f"
    assert theme.colors("dark", "cyan")["accent_fg"] == "#19c3e6"
    assert theme.colors("dark", "terracotta")["accent_fg"] != "#a8401f"
    assert theme.colors("light", "cyan")["accent_fg"] != "#19c3e6"
    # the fill never changes: buttons keep the brand colour with its own foreground
    assert theme.colors("dark", "terracotta")["accent"] == "#a8401f"


def test_accents_match_the_config_choices_and_default():
    assert tuple(theme.ACCENTS) == yemu_config.CHOICES[("ui", "accent")]
    assert theme.DEFAULT_ACCENT == yemu_config.DEFAULTS["ui"]["accent"]


def test_colors_is_cached_per_mode_and_accent():
    assert theme.colors("dark", "violet") is theme.colors("dark", "violet")
    assert theme.colors("dark", "violet") is not theme.colors("dark", "cyan")
    assert theme.colors("light", "nope") is theme.colors("light", theme.DEFAULT_ACCENT)


@pytest.fixture
def qapp():
    from PySide6.QtWidgets import QApplication

    return QApplication.instance() or QApplication([])


def test_brand_assets_recolour_and_keep_their_proportions(qapp):
    svg = theme.brand_svg("yemu-logo-horizontal.svg", ink=theme.SAND)
    assert theme.INK not in svg and theme.SAND in svg
    # the accent icon is the kit's neutral icon with the accent fill and its foreground swapped in
    _, fill, on_fill = theme.ACCENTS["violet"]
    icon = theme.brand_svg("yemu.svg", ink=fill, sand=on_fill)
    assert f'fill="{fill}"' in icon and on_fill in icon and theme.INK not in icon
    pix = theme.logo("horizontal", 44, dark=True)
    assert pix.height() == 88 and 2.3 < pix.width() / pix.height() < 2.6  # 2x for high-DPI, not squashed
    sizes = {s.width() for s in theme.app_icon("cyan").availableSizes()}
    assert {16, 32, 256} <= sizes
