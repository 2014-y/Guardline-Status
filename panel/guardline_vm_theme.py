"""外观：把面板的主题色和深浅色换算成虚拟机工作台的配色。"""
from __future__ import annotations

import re


def _norm_hex6(val: str, fallback: str = "#8b5cf6") -> str:
    s = str(val or "").strip().lower()
    if re.match(r"^#[0-9a-f]{6}$", s):
        return s
    if re.match(r"^#[0-9a-f]{3}$", s):
        return "#" + "".join(c * 2 for c in s[1:])
    return fallback


def _hex_to_rgb(h: str) -> tuple[int, int, int]:
    h = _norm_hex6(h, "#000000")
    return int(h[1:3], 16), int(h[3:5], 16), int(h[5:7], 16)


def _hex_mix(a: str, b: str, weight: float) -> str:
    ra, ga, ba = _hex_to_rgb(a)
    rb, gb, bb = _hex_to_rgb(b)
    w = max(0.0, min(1.0, float(weight)))
    r = max(0, min(255, int(round(ra + (rb - ra) * w))))
    g = max(0, min(255, int(round(ga + (gb - ga) * w))))
    bl = max(0, min(255, int(round(ba + (bb - ba) * w))))
    return f"#{r:02x}{g:02x}{bl:02x}"


def _hex_lum(h: str) -> float:
    rgb = [c / 255.0 for c in _hex_to_rgb(h)]
    lin = [(v / 12.92 if v <= 0.04045 else ((v + 0.055) / 1.055) ** 2.4) for v in rgb]
    return lin[0] * 0.2126 + lin[1] * 0.7152 + lin[2] * 0.0722


def _bg_is_dark(h: str) -> bool:
    """自定义底色算深色还是浅色，算法与主面板 applyCustomThemeVars 相同。"""
    r, g, b = _hex_to_rgb(h)
    return (0.299 * r + 0.587 * g + 0.114 * b) / 255.0 < 0.52


_GL_DARK_PALETTES: dict[str, dict[str, str]] = {
    "claude": {"page": "#000000", "rail": "#000000", "card": "#141416", "block": "#1f1f22", "input": "#0c0c0e", "text": "#f3f3f5", "muted": "#9a9aa3", "accent": "#ea7047", "on_accent": "#ffffff"},
    "blue": {"page": "#000000", "rail": "#000000", "card": "#141416", "block": "#1f1f22", "input": "#0c0c0e", "text": "#f3f3f5", "muted": "#9a9aa3", "accent": "#2f7cf6", "on_accent": "#ffffff"},
    "amber": {"page": "#000000", "rail": "#000000", "card": "#141416", "block": "#1f1f22", "input": "#0c0c0e", "text": "#f3f3f5", "muted": "#9a9aa3", "accent": "#f09436", "on_accent": "#231202"},
    "cyan": {"page": "#000000", "rail": "#000000", "card": "#141416", "block": "#1f1f22", "input": "#0c0c0e", "text": "#f3f3f5", "muted": "#9a9aa3", "accent": "#06b6d4", "on_accent": "#042329"},
    "emerald": {"page": "#000000", "rail": "#000000", "card": "#141416", "block": "#1f1f22", "input": "#0c0c0e", "text": "#f3f3f5", "muted": "#9a9aa3", "accent": "#10b981", "on_accent": "#04261b"},
    "violet": {"page": "#000000", "rail": "#000000", "card": "#141416", "block": "#1f1f22", "input": "#0c0c0e", "text": "#f3f3f5", "muted": "#9a9aa3", "accent": "#8b5cf6", "on_accent": "#ffffff"},
    "rose": {"page": "#000000", "rail": "#000000", "card": "#141416", "block": "#1f1f22", "input": "#0c0c0e", "text": "#f3f3f5", "muted": "#9a9aa3", "accent": "#f43f5e", "on_accent": "#ffffff"},
    "indigo": {"page": "#000000", "rail": "#000000", "card": "#141416", "block": "#1f1f22", "input": "#0c0c0e", "text": "#f3f3f5", "muted": "#9a9aa3", "accent": "#6366f1", "on_accent": "#ffffff"},
}


_GL_LIGHT_PALETTES: dict[str, dict[str, str]] = {
    "claude": {"page": "#ffffff", "rail": "#ffffff", "card": "#ffffff", "block": "#f3f0f1", "input": "#ffffff", "text": "#18181b", "muted": "#62626b", "accent": "#d6582f", "on_accent": "#ffffff"},
    "blue": {"page": "#ffffff", "rail": "#ffffff", "card": "#ffffff", "block": "#eaf1fc", "input": "#ffffff", "text": "#18181b", "muted": "#62626b", "accent": "#1f6feb", "on_accent": "#ffffff"},
    "amber": {"page": "#ffffff", "rail": "#ffffff", "card": "#ffffff", "block": "#f3f0f0", "input": "#ffffff", "text": "#18181b", "muted": "#62626b", "accent": "#c26a05", "on_accent": "#ffffff"},
    "cyan": {"page": "#ffffff", "rail": "#ffffff", "card": "#ffffff", "block": "#eef1f4", "input": "#ffffff", "text": "#18181b", "muted": "#62626b", "accent": "#0e7f9c", "on_accent": "#ffffff"},
    "emerald": {"page": "#ffffff", "rail": "#ffffff", "card": "#ffffff", "block": "#eef1f2", "input": "#ffffff", "text": "#18181b", "muted": "#62626b", "accent": "#04815b", "on_accent": "#ffffff"},
    "violet": {"page": "#ffffff", "rail": "#ffffff", "card": "#ffffff", "block": "#f1eff6", "input": "#ffffff", "text": "#18181b", "muted": "#62626b", "accent": "#7c3aed", "on_accent": "#ffffff"},
    "rose": {"page": "#ffffff", "rail": "#ffffff", "card": "#ffffff", "block": "#f4eef1", "input": "#ffffff", "text": "#18181b", "muted": "#62626b", "accent": "#e11d48", "on_accent": "#ffffff"},
    "indigo": {"page": "#ffffff", "rail": "#ffffff", "card": "#ffffff", "block": "#f0eff6", "input": "#ffffff", "text": "#18181b", "muted": "#62626b", "accent": "#4f46e5", "on_accent": "#ffffff"},
}


def _derive_single_variant_theme(variant: str, accent_name: str, custom_primary: str, custom_bg: str) -> tuple[dict, dict[str, str]]:
    is_dark = (variant == "dark")
    table = _GL_DARK_PALETTES if is_dark else _GL_LIGHT_PALETTES
    if accent_name == "custom":
        pri = _norm_hex6(custom_primary, "#2f7cf6")
        bg_raw = _norm_hex6(custom_bg, "") if str(custom_bg or "").strip() else ""
        ok_bg = bg_raw and (_bg_is_dark(bg_raw) == is_dark)
        page = bg_raw if ok_bg else ("#000000" if is_dark else "#ffffff")
        # 与主面板 applyCustomThemeVars 使用相同的混色比例
        if is_dark:
            rail, card = page, _hex_mix(page, "#ffffff", 0.045)
            block, inp = _hex_mix(page, "#ffffff", 0.085), _hex_mix(page, "#ffffff", 0.022)
            text, muted = "#f6f8fb", _hex_mix(page, "#94a3b8", 0.72)
            if not ok_bg:  # 没自己选底色：和面板一样用纯黑底、深灰卡片
                base = _GL_DARK_PALETTES["blue"]
                rail, card, block, inp, muted = base["rail"], base["card"], base["block"], base["input"], base["muted"]
        else:
            rail, card = page, _hex_mix(page, "#ffffff", 0.78)
            block, inp = _hex_mix(page, "#000000", 0.036), _hex_mix(page, "#ffffff", 0.45)
            text, muted = "#151922", "#5b6577"
            if not ok_bg:  # 没自己选底色：和面板一样用纯白底
                page, rail, card = "#ffffff", "#ffffff", "#ffffff"
                block, inp = _hex_mix("#ffffff", pri, 0.095), "#ffffff"
        on_acc = "#141619" if _hex_lum(pri) > 0.42 else "#ffffff"
        pal = {"page": page, "rail": rail, "card": card, "block": block, "input": inp, "text": text, "muted": muted, "accent": pri, "on_accent": on_acc}
    else:
        pal = dict(table.get(accent_name) or table["blue"])

    surface = pal["card"] if not is_dark else pal["page"]
    chrome = pal["rail"] if not is_dark else pal["card"]
    chrome_dark = pal["block"]
    ink = pal["text"]
    accent = pal["accent"]
    on_accent = pal["on_accent"]
    strong = "#ffffff" if is_dark else "#0d0f14"
    line = _hex_mix(chrome, ink, 0.075 if is_dark else 0.09)
    hover = _hex_mix(chrome, ink, 0.05)
    selected = _hex_mix(chrome, ink, 0.09 if is_dark else 0.075)
    selection = _hex_mix(surface, accent, 0.30 if is_dark else 0.22)
    success = "#34d399" if is_dark else "#16a34a"
    warning = "#fbbf24" if is_dark else "#d97706"
    danger = "#f87171" if is_dark else "#dc2626"

    colors = {
        "chrome": chrome,
        "chromeDark": chrome_dark,
        "sidebar": pal["rail"],
        "sidebarInk": ink,
        "toolbar": pal["page"],
        "toolbarInk": ink,
        "strong": strong,
        "muted": pal["muted"],
        "line": line,
        "input": pal["input"],
        "button": accent,
        "buttonInk": on_accent,
        "accentInk": on_accent,
        "link": accent,
        "focus": accent,
        "hover": hover,
        "selected": selected,
        "selection": selection,
        "success": success,
        "warning": warning,
        "danger": danger,
        "inactive": "#8a8a93",
    }
    terminal = {
        "background": pal["page"],
        "foreground": ink,
        "cursor": accent,
        "cursorAccent": pal["page"],
        "selectionBackground": selection,
    }
    theme_obj = {
        "preset": "custom",
        "accent": accent,
        "surface": surface,
        "ink": ink,
        "contrast": 58 if is_dark else 46,
        "opaqueWindows": True,
        "fonts": {"ui": "", "code": ""},
        "colors": colors,
        "terminal": terminal,
    }
    ra, ga, ba = _hex_to_rgb(accent)
    css_vars = {
        "--paper": surface,
        "--gl-card": pal["card"],
        "--surface": surface,
        "--chrome": chrome,
        "--chrome-dark": chrome_dark,
        "--sidebar": pal["rail"],
        "sidebar_bg": pal["rail"],
        "--sidebar-ink": ink,
        "--toolbar": pal["page"],
        "--toolbar-ink": ink,
        "--ink": ink,
        "--strong": strong,
        "--muted": pal["muted"],
        "--accent": accent,
        "--accent-ink": on_accent,
        "--accent-ring": f"rgba({ra}, {ga}, {ba}, 0.26)",
        "--button": accent,
        "--button-ink": on_accent,
        "--line": line,
        "--border": line,
        "--input": pal["input"],
        "--hover": hover,
        "--selected": selected,
        "--selection": selection,
        "--link": accent,
        "--focus": accent,
        "--success": success,
        "--warning": warning,
        "--danger": danger,
        "--inactive": "#8a8a93",
    }
    css_vars.pop("sidebar_bg", None)
    return theme_obj, css_vars


def build_guardline_cage_appearance(state: dict) -> tuple[dict, dict[str, str], str]:
    """根据 Guardline 面板当前主题/强调色/自定义色/字号/隐私开关生成 Cage Appearance 对象、即时 CSS 变量表与原生容器底色。"""
    mode = "light" if str(state.get("theme") or "dark") == "light" else "dark"
    accent_name = str(state.get("accent") or "blue").strip().lower()
    c_pri = str(state.get("custom_primary") or "#2f7cf6")
    c_bg = str(state.get("custom_bg") or "")
    own_bg = _norm_hex6(c_bg, "") if accent_name == "custom" and c_bg.strip() else ""
    if own_bg:   # 用了自定义底色时，面板按底色决定深浅，不看“浅色/暗夜”开关；这里跟着面板实际的样子走
        mode = "dark" if _bg_is_dark(own_bg) else "light"
    priv = bool(state.get("privacy_mode", False))
    try:
        fscale = max(0.9, min(1.25, float(state.get("font_scale") or 1.0)))
    except Exception:
        fscale = 1.0
    ui_fs = max(12, min(20, int(round(14 * fscale))))
    code_fs = max(11, min(19, int(round(13 * fscale))))

    dark_theme, dark_css = _derive_single_variant_theme("dark", accent_name, c_pri, c_bg)
    light_theme, light_css = _derive_single_variant_theme("light", accent_name, c_pri, c_bg)
    active_css = light_css if mode == "light" else dark_css
    bg_hex = active_css["--paper"]

    appearance_doc = {
        "customThemes": [],
        "mode": mode,
        "lightTheme": light_theme,
        "darkTheme": dark_theme,
        "uiFontSize": ui_fs,
        "codeFontSize": code_fs,
        "pointerCursors": True,
        "fontSmoothing": True,
        "reducedMotion": "system",
        "syncGuestTheme": True,
        "blurStatusNetwork": priv,
    }
    return appearance_doc, active_css, bg_hex
