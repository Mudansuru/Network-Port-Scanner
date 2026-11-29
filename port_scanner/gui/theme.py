"""The look of the window: dark surfaces with one accent colour. No gradients.

To try another look, change THEME_NAME below to "maroon", "ember" or "slate".
Everything else (table colours, buttons, bars, text boxes) follows from the palette.
"""
from __future__ import annotations

from core.models import Severity

THEME_NAME = "maroon"       # "maroon" (black + deep red), "ember" (black + burnt orange), "slate" (dark teal)

FONT = ("Segoe UI", 10)
FONT_BOLD = ("Segoe UI", 10, "bold")
FONT_TITLE = ("Segoe UI Semibold", 20)

PALETTES = {
    "maroon": dict(
        bg="#0e0e10", surface="#17171a", input="#1f1f23", border="#2c2c31",
        text="#ececee", muted="#a2a2aa", dim="#5f5f68",
        accent="#8a1f2f", accent_hover="#a02537", accent_dark="#6b1724", accent_text="#ffffff",
        heading_bg="#2a1418", heading_fg="#ecd0d4",
        btn="#26262a", btn_hover="#34343a", btn_pressed="#1b1b1f", progress="#b02a3d"),
    "ember": dict(
        bg="#0f0e0d", surface="#181615", input="#211e1c", border="#2f2b28",
        text="#efebe8", muted="#a7a09a", dim="#645e58",
        accent="#a84c08", accent_hover="#bd5a0f", accent_dark="#8a3e06", accent_text="#ffffff",
        heading_bg="#2b1c10", heading_fg="#f0d6bf",
        btn="#2a2623", btn_hover="#38332f", btn_pressed="#1d1a18", progress="#d9671a"),
    "slate": dict(
        bg="#0d1214", surface="#151b1e", input="#1c2327", border="#29333a",
        text="#e8eef0", muted="#9aa8ae", dim="#56646a",
        accent="#1d7a6f", accent_hover="#218074", accent_dark="#165f57", accent_text="#ffffff",
        heading_bg="#13282b", heading_fg="#c9e6e2",
        btn="#1f282c", btn_hover="#2b373d", btn_pressed="#151c1f", progress="#2aa396"),
}

# Table rows by risk: a dark tint with light text, so colour means "risk" and nothing else.
# (A row with no findings uses the palette's own surface colour.)
RISK_STYLES = {
    Severity.CRITICAL: ("#4a1119", "#ffc2c9"),
    Severity.HIGH: ("#4d2c0b", "#ffd9ae"),
    Severity.MEDIUM: ("#453c0b", "#fff0a6"),
    Severity.LOW: ("#123a22", "#bff0cf"),
}
PICKED = ("#e9e9ec", "#101012")       # the row you clicked: light, so it never looks like a risk colour


def _luminance(color: str) -> float:
    r, g, b = (int(color.lstrip("#")[i:i + 2], 16) / 255 for i in (0, 2, 4))
    f = lambda c: c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4
    return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b)


def contrast_ratio(color_a: str, color_b: str) -> float:
    """How readable one colour is on another: 4.5 is the usual minimum, 7 is comfortable."""
    lighter, darker = sorted((_luminance(color_a), _luminance(color_b)), reverse=True)
    return (lighter + 0.05) / (darker + 0.05)


def text_options(p: dict) -> dict:
    """Settings for the plain tk.Text box (the details panel), which ttk styles do not reach."""
    return dict(background=p["surface"], foreground=p["text"], insertbackground=p["text"],
                selectbackground=p["accent"], selectforeground=p["accent_text"],
                relief="flat", borderwidth=0, highlightthickness=1,
                highlightbackground=p["border"], highlightcolor=p["border"],
                padx=12, pady=10, spacing1=1, spacing3=1)


def apply(root, name: str | None = None) -> dict:
    """Style every widget of the window. Returns the palette in use."""
    from tkinter import ttk                      # imported here so the colours above work without Tk

    p = PALETTES[name or THEME_NAME]
    root.configure(background=p["bg"])
    style = ttk.Style(root)
    style.theme_use("clam")                      # the only built-in theme that allows full colouring

    style.configure(".", background=p["bg"], foreground=p["text"], fieldbackground=p["input"],
                    bordercolor=p["border"], lightcolor=p["border"], darkcolor=p["border"],
                    troughcolor=p["input"], focuscolor=p["accent_hover"], font=FONT)

    style.configure("TFrame", background=p["bg"])
    style.configure("TLabel", background=p["bg"], foreground=p["text"])
    style.configure("Title.TLabel", font=FONT_TITLE, foreground=p["text"])
    style.configure("Muted.TLabel", foreground=p["muted"])
    style.configure("Target.TLabel", font=("Segoe UI Semibold", 11), foreground=p["heading_fg"])
    style.configure("Status.TLabel", foreground=p["muted"])
    style.configure("Summary.TLabel", font=FONT_BOLD, foreground=p["text"])

    style.configure("TLabelframe", background=p["bg"], bordercolor=p["border"],
                    lightcolor=p["border"], darkcolor=p["border"], relief="solid", borderwidth=1)
    style.configure("TLabelframe.Label", background=p["bg"], foreground=p["muted"], font=FONT_BOLD)

    style.configure("TEntry", fieldbackground=p["input"], foreground=p["text"], insertcolor=p["text"],
                    bordercolor=p["border"], lightcolor=p["input"], darkcolor=p["input"], padding=(7, 6))
    style.map("TEntry",
              bordercolor=[("focus", p["accent_hover"])], lightcolor=[("focus", p["accent_hover"])],
              fieldbackground=[("disabled", p["bg"])], foreground=[("disabled", p["dim"])])

    style.configure("TCheckbutton", background=p["bg"], foreground=p["text"], focuscolor=p["bg"],
                    indicatorbackground=p["input"], indicatorforeground=p["accent_text"],
                    bordercolor=p["muted"], padding=(2, 3))
    style.map("TCheckbutton",
              background=[("active", p["bg"])], foreground=[("disabled", p["dim"])],
              indicatorbackground=[("selected", p["accent"]), ("disabled", p["bg"])],
              indicatorforeground=[("selected", p["accent_text"])])

    style.configure("TButton", background=p["btn"], foreground=p["text"], bordercolor=p["border"],
                    lightcolor=p["btn"], darkcolor=p["btn"], padding=(14, 8), relief="flat", focuscolor=p["btn"])
    style.map("TButton",
              background=[("disabled", p["bg"]), ("pressed", p["btn_pressed"]), ("active", p["btn_hover"])],
              foreground=[("disabled", p["dim"])], bordercolor=[("disabled", p["border"]), ("focus", p["muted"])])
    style.configure("Accent.TButton", background=p["accent"], foreground=p["accent_text"],
                    bordercolor=p["accent"], lightcolor=p["accent"], darkcolor=p["accent"],
                    padding=(22, 10), font=FONT_BOLD, focuscolor=p["accent"])
    style.map("Accent.TButton",
              background=[("disabled", p["btn"]), ("pressed", p["accent_dark"]), ("active", p["accent_hover"])],
              foreground=[("disabled", p["dim"])],
              bordercolor=[("disabled", p["btn"]), ("pressed", p["accent_dark"]), ("active", p["accent_hover"])],
              lightcolor=[("pressed", p["accent_dark"]), ("active", p["accent_hover"])],
              darkcolor=[("pressed", p["accent_dark"]), ("active", p["accent_hover"])])

    style.configure("Horizontal.TProgressbar", troughcolor=p["input"], background=p["progress"],
                    bordercolor=p["border"], lightcolor=p["progress"], darkcolor=p["progress"], thickness=10)

    style.configure("Treeview", background=p["surface"], fieldbackground=p["surface"], foreground=p["text"],
                    bordercolor=p["border"], lightcolor=p["surface"], darkcolor=p["surface"],
                    rowheight=30, borderwidth=0, font=FONT)
    style.configure("Treeview.Heading", background=p["heading_bg"], foreground=p["heading_fg"],
                    bordercolor=p["border"], lightcolor=p["heading_bg"], darkcolor=p["heading_bg"],
                    relief="flat", padding=(10, 7), font=FONT_BOLD)
    style.map("Treeview.Heading", background=[("active", p["accent_dark"])],
              foreground=[("active", p["accent_text"])])

    for orient in ("Vertical", "Horizontal"):
        style.configure(f"{orient}.TScrollbar", background=p["btn_hover"], troughcolor=p["bg"],
                        bordercolor=p["bg"], lightcolor=p["btn_hover"], darkcolor=p["btn_hover"],
                        arrowcolor=p["muted"], gripcount=0, relief="flat")
        style.map(f"{orient}.TScrollbar", background=[("active", p["dim"])])

    style.configure("TPanedwindow", background=p["bg"])
    return p


def dark_title_bar(root) -> None:
    """Best effort: make the Windows title bar dark too. Quietly does nothing elsewhere."""
    try:
        import ctypes
        root.update_idletasks()
        handle = ctypes.windll.user32.GetParent(root.winfo_id())
        value = ctypes.c_int(1)
        for attribute in (20, 19):               # 20 = Windows 11 / newer 10, 19 = older 10
            ctypes.windll.dwmapi.DwmSetWindowAttribute(handle, attribute, ctypes.byref(value),
                                                       ctypes.sizeof(value))
    except Exception:
        pass