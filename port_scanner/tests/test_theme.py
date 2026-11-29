"""The colours must stay readable. These checks use the standard contrast rules
(4.5 is the usual minimum for text, 7 is comfortable), so a bad colour change is caught."""
import re

from core.models import Severity
from gui import theme

EXPECTED_KEYS = {"bg", "surface", "input", "border", "text", "muted", "dim", "accent", "accent_hover",
                 "accent_dark", "accent_text", "heading_bg", "heading_fg", "btn", "btn_hover",
                 "btn_pressed", "progress"}


def test_the_chosen_theme_exists():
    assert theme.THEME_NAME in theme.PALETTES
    assert {"maroon", "ember", "slate"} <= set(theme.PALETTES)


def test_every_palette_is_complete_and_uses_real_colours():
    for name, palette in theme.PALETTES.items():
        assert set(palette) == EXPECTED_KEYS, name
        for key, value in palette.items():
            assert re.fullmatch(r"#[0-9a-f]{6}", value), f"{name}.{key} = {value}"


def test_contrast_calculation():
    assert round(theme.contrast_ratio("#000000", "#ffffff"), 1) == 21.0
    assert theme.contrast_ratio("#777777", "#777777") == 1.0
    assert theme.contrast_ratio("#ffffff", "#000000") == theme.contrast_ratio("#000000", "#ffffff")


def test_text_is_easy_to_read_on_every_surface():
    for name, p in theme.PALETTES.items():
        for surface in ("bg", "surface", "input", "btn", "btn_hover"):
            assert theme.contrast_ratio(p["text"], p[surface]) >= 7, (name, surface)
        for surface in ("bg", "surface"):
            assert theme.contrast_ratio(p["muted"], p[surface]) >= 4.5, (name, "muted on", surface)
        assert theme.contrast_ratio(p["heading_fg"], p["heading_bg"]) >= 4.5, name
        assert theme.contrast_ratio(p["heading_fg"], p["bg"]) >= 4.5, name     # the Target: line


def test_accent_buttons_have_readable_text_in_every_state():
    for name, p in theme.PALETTES.items():
        for state in ("accent", "accent_hover", "accent_dark"):
            assert theme.contrast_ratio(p["accent_text"], p[state]) >= 4.5, (name, state)
        assert theme.contrast_ratio(p["accent_text"], p["heading_bg"]) >= 4.5, name


def test_every_risk_row_is_readable_on_every_palette():
    assert set(theme.RISK_STYLES) == {Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW}
    for severity, (background, foreground) in theme.RISK_STYLES.items():
        assert theme.contrast_ratio(foreground, background) >= 4.5, severity


def test_risk_rows_are_clearly_different_from_each_other_and_the_background():
    backgrounds = [bg for bg, _ in theme.RISK_STYLES.values()]
    assert len(set(backgrounds)) == 4
    for p in theme.PALETTES.values():
        for bg in backgrounds:
            assert bg != p["surface"]


def test_the_clicked_row_is_readable_and_unlike_any_risk_colour():
    background, foreground = theme.PICKED
    assert theme.contrast_ratio(foreground, background) >= 7
    assert background not in [bg for bg, _ in theme.RISK_STYLES.values()]
    for p in theme.PALETTES.values():
        assert theme.contrast_ratio(background, p["surface"]) >= 7       # stands out from the table


def test_details_box_settings():
    options = theme.text_options(theme.PALETTES["maroon"])
    assert options["background"] == theme.PALETTES["maroon"]["surface"]
    assert options["foreground"] == theme.PALETTES["maroon"]["text"]
    assert options["relief"] == "flat"