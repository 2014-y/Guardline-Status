# -*- coding: utf-8 -*-
"""Guardline Status 桌面悬浮窗（迷你胶囊 + 点击展开双形态 · 原生分层透明窗口 UpdateLayeredWindow）。

特性：
1. 迷你胶囊形态：仅占桌面一小条（如「🟢 AI 20:37:42 · US New_York」），不遮挡工作区、不在任务栏新增图标、不抢键盘焦点；
2. 点击展开形态：点击胶囊原地展开为精简透视卡片，实时秒级对照「AI 眼里时间/时区」与「你电脑的时间时间」、语言出口一致性、隔离内核与底层钩子状态，并支持一键实测钩子或直达主面板详情；
3. 零延迟拖拽与偏好记忆：任意拖拽自动记忆屏幕坐标；开启「后台自动跟随 IP 时区」时自动浮现，用户手动点 × 关闭后记住偏好不再强弹。
"""
from __future__ import annotations

import ctypes
from ctypes import wintypes
import json
import sys
import threading
import time
from typing import Callable


IS_WIN = (ctypes.sizeof(ctypes.c_void_p) > 0) and hasattr(ctypes, "windll")
IS_MAC = (sys.platform == "darwin")
_MAC_HUD_DELEGATE_CLS = None


if IS_WIN:
    _u32 = ctypes.windll.user32
    _gdi32 = ctypes.windll.gdi32

    class _POINT(ctypes.Structure):
        _fields_ = [("x", ctypes.c_long), ("y", ctypes.c_long)]

    class _SIZE(ctypes.Structure):
        _fields_ = [("cx", ctypes.c_long), ("cy", ctypes.c_long)]

    class _BLENDFUNCTION(ctypes.Structure):
        _fields_ = [
            ("BlendOp", ctypes.c_ubyte),
            ("BlendFlags", ctypes.c_ubyte),
            ("SourceConstantAlpha", ctypes.c_ubyte),
            ("AlphaFormat", ctypes.c_ubyte),
        ]

    _u32.UpdateLayeredWindow.argtypes = [
        wintypes.HWND, wintypes.HDC, ctypes.POINTER(_POINT), ctypes.POINTER(_SIZE),
        wintypes.HDC, ctypes.POINTER(_POINT), wintypes.COLORREF,
        ctypes.POINTER(_BLENDFUNCTION), wintypes.DWORD,
    ]
    _u32.UpdateLayeredWindow.restype = wintypes.BOOL
    _u32.GetDC.argtypes = [wintypes.HWND]
    _u32.GetDC.restype = wintypes.HDC
    _u32.ReleaseDC.argtypes = [wintypes.HWND, wintypes.HDC]
    _u32.ReleaseDC.restype = ctypes.c_int
    _u32.SetWindowPos.argtypes = [
        wintypes.HWND, wintypes.HWND, ctypes.c_int, ctypes.c_int,
        ctypes.c_int, ctypes.c_int, ctypes.c_uint,
    ]
    _u32.SetWindowPos.restype = wintypes.BOOL
    _gdi32.CreateCompatibleDC.argtypes = [wintypes.HDC]
    _gdi32.CreateCompatibleDC.restype = wintypes.HDC
    _gdi32.SelectObject.argtypes = [wintypes.HDC, wintypes.HGDIOBJ]
    _gdi32.SelectObject.restype = wintypes.HGDIOBJ
    _gdi32.DeleteObject.argtypes = [wintypes.HGDIOBJ]
    _gdi32.DeleteObject.restype = wintypes.BOOL
    _gdi32.DeleteDC.argtypes = [wintypes.HDC]
    _gdi32.DeleteDC.restype = wintypes.BOOL


def _accent_rgb(val) -> tuple[int, int, int]:
    s = str(val or "").strip().lstrip("#")
    try:
        if len(s) == 6:
            return int(s[:2], 16), int(s[2:4], 16), int(s[4:], 16)
    except ValueError:
        pass
    return 47, 124, 246


def _short_city_from_iana(iana: str) -> str:
    if not iana:
        return ""
    tail = iana.split("/")[-1].replace("_", " ")
    return tail[:16]


class FloatHudController:
    """线程安全的桌面悬浮窗控制器（跨线程调用自动切回 WinForms UI 线程）。"""

    def __init__(
        self,
        gui_invoke: Callable[[Callable[[], None]], None],
        get_state: Callable[[], dict],
        on_user_close: Callable[[], None],
        on_toggle_expanded: Callable[[bool], None],
        on_save_pos: Callable[[int, int], None],
        on_open_panel_aiview: Callable[[], None],
        on_run_probe_or_enable: Callable[[bool], dict],
    ):
        self._gui_invoke = gui_invoke
        self._get_state = get_state
        self._on_user_close = on_user_close
        self._on_toggle_expanded = on_toggle_expanded
        self._on_save_pos = on_save_pos
        self._on_open_panel_aiview = on_open_panel_aiview
        self._on_run_probe_or_enable = on_run_probe_or_enable

        self._form = None
        self._hwnd: int = 0
        self._mac_panel = None
        self._mac_wv = None
        self._mac_delegate = None
        self._mac_html_loaded: bool = False
        self._visible: bool = False
        self._expanded: bool = False
        self._pos: tuple[int, int] | None = None
        self._disposed: bool = False
        self._dragging: bool = False
        self._moved: bool = False
        self._down_cursor = (0, 0)
        self._down_win = (0, 0)
        self._hover_zone: str = ""
        self._hit_zones: dict[str, tuple[int, int, int, int]] = {}
        self._probe_flash_txt: str = ""
        self._probe_flash_until: float = 0.0
        self._cached_snap: dict = {}
        self._last_snap_ts: float = 0.0
        self._stop_evt = threading.Event()
        self._ticker_started = False

    @property
    def is_visible(self) -> bool:
        return bool(self._visible and not self._disposed)

    def configure(self, expanded: bool = False, pos: list | tuple | None = None):
        self._expanded = bool(expanded)
        if isinstance(pos, (list, tuple)) and len(pos) == 2:
            try:
                self._pos = (int(pos[0]), int(pos[1]))
            except Exception:
                self._pos = None

    def show(self):
        if not (IS_WIN or IS_MAC) or self._disposed:
            return
        self._visible = True
        self._refresh_snapshot_async(force=True)
        if not self._ticker_started:
            self._ticker_started = True
            threading.Thread(target=self._tick_loop, daemon=True, name="gl-float-hud-tick").start()
        if IS_MAC:
            self._gui_invoke(self._mac_ensure_and_show)
        else:
            self._gui_invoke(self._ui_ensure_and_show)

    def hide(self):
        self._visible = False
        if not (IS_WIN or IS_MAC) or self._disposed:
            return
        if IS_MAC:
            self._gui_invoke(self._mac_hide)
        else:
            self._gui_invoke(self._ui_hide)

    def refresh_now(self):
        if not self._visible or self._disposed:
            return
        self._refresh_snapshot_async(force=True)

    def destroy(self):
        self._disposed = True
        self._visible = False
        self._stop_evt.set()
        if not (IS_WIN or IS_MAC):
            return
        def _do():
            if IS_WIN and self._form is not None:
                try:
                    self._form.Close()
                    self._form.Dispose()
                except Exception:
                    pass
                self._form = None
                self._hwnd = 0
            elif IS_MAC and self._mac_panel is not None:
                try:
                    self._mac_panel.orderOut_(None)
                    self._mac_panel.close()
                except Exception:
                    pass
                self._mac_panel = None
                self._mac_wv = None
        try:
            self._gui_invoke(_do)
        except Exception:
            pass

    def _refresh_snapshot_async(self, force: bool = False):
        now = time.monotonic()
        if not force and (now - self._last_snap_ts) < 2.5:
            return
        self._last_snap_ts = now
        def _bg():
            try:
                st = self._get_state() or {}
                self._cached_snap = st
                if self._visible and not self._disposed:
                    self._gui_invoke(self._mac_render if IS_MAC else self._ui_render)
            except Exception:
                pass
        threading.Thread(target=_bg, daemon=True).start()

    def _tick_loop(self):
        while not self._stop_evt.wait(1.0):
            if self._disposed:
                break
            if not self._visible:
                continue
            if (time.monotonic() - self._last_snap_ts) >= 5.0:
                self._refresh_snapshot_async(force=True)
            elif not self._dragging:
                try:
                    self._gui_invoke(self._mac_render if IS_MAC else self._ui_render)
                except Exception:
                    pass

    # ---------------- WinForms UI Thread Methods ----------------
    def _ui_dpi_scale(self) -> float:
        try:
            if self._hwnd:
                dpi = _u32.GetDpiForWindow(ctypes.c_void_p(self._hwnd))
                if dpi and dpi >= 72:
                    return float(dpi) / 96.0
        except Exception:
            pass
        try:
            if self._form is not None and getattr(self._form, "DeviceDpi", 0) >= 72:
                return float(self._form.DeviceDpi) / 96.0
        except Exception:
            pass
        return 1.0

    def _ui_clamp_pos(self, x: int, y: int, w: int, h: int) -> tuple[int, int]:
        from System.Windows.Forms import Screen
        from System.Drawing import Rectangle
        scr = Screen.FromRectangle(Rectangle(x, y, max(w, 40), max(h, 24)))
        wa = scr.WorkingArea
        nx = max(int(wa.Left + 4), min(int(x), int(wa.Right - w - 4)))
        ny = max(int(wa.Top + 4), min(int(y), int(wa.Bottom - h - 4)))
        return nx, ny

    def _ui_default_pos(self, w: int, h: int) -> tuple[int, int]:
        from System.Windows.Forms import Screen
        wa = Screen.PrimaryScreen.WorkingArea
        # 放在标题栏下面：窗口最大化后，右上角的最小化、还原、关闭按钮不能被挡住
        return int(wa.Right - w - 22), int(wa.Top + 64 * self._ui_dpi_scale())

    def _ui_ensure_and_show(self):
        if self._disposed or not self._visible:
            return
        from System.Windows.Forms import Form, FormBorderStyle, FormStartPosition, Cursors
        if self._form is None:
            f = Form()
            f.Text = "Guardline AI HUD"
            f.FormBorderStyle = getattr(FormBorderStyle, "None")
            f.ShowInTaskbar = False
            f.TopMost = True
            f.StartPosition = FormStartPosition.Manual
            f.Cursor = Cursors.Hand
            f.CreateControl()
            hwnd = int(f.Handle.ToInt64())
            self._hwnd = hwnd
            # WS_EX_LAYERED (0x80000) | WS_EX_TOOLWINDOW (0x80) | WS_EX_TOPMOST (0x8) | WS_EX_NOACTIVATE (0x08000000)
            GWL_EXSTYLE = -20
            ex = _u32.GetWindowLongW(ctypes.c_void_p(hwnd), GWL_EXSTYLE)
            _u32.SetWindowLongW(ctypes.c_void_p(hwnd), GWL_EXSTYLE, ex | 0x00080000 | 0x00000080 | 0x08000000)

            f.MouseDown += self._on_mouse_down
            f.MouseMove += self._on_mouse_move
            f.MouseUp += self._on_mouse_up
            f.MouseLeave += self._on_mouse_leave
            self._form = f

        sc = self._ui_dpi_scale()
        w, h = self._target_pixel_size(sc)
        if self._pos is None:
            self._pos = self._ui_default_pos(w, h)
        else:
            self._pos = self._ui_clamp_pos(self._pos[0], self._pos[1], w, h)
        # SW_SHOWNOACTIVATE = 4, HWND_TOPMOST = -1, SWP_NOACTIVATE = 0x0010 | SWP_SHOWWINDOW = 0x0040
        _u32.SetWindowPos(
            ctypes.c_void_p(self._hwnd), ctypes.c_void_p(-1),
            self._pos[0], self._pos[1], w, h, 0x0010 | 0x0040,
        )
        self._ui_render()

    def _ui_hide(self):
        if self._hwnd:
            # SWP_HIDEWINDOW = 0x0080 | SWP_NOMOVE = 0x0002 | SWP_NOSIZE = 0x0001 | SWP_NOACTIVATE = 0x0010
            _u32.SetWindowPos(ctypes.c_void_p(self._hwnd), ctypes.c_void_p(0), 0, 0, 0, 0, 0x0080 | 0x0002 | 0x0001 | 0x0010)

    def _target_pixel_size(self, sc: float) -> tuple[int, int]:
        if self._expanded:
            return int(round(344 * sc)), int(round(260 * sc))
        return int(round(292 * sc)), int(round(48 * sc))

    @staticmethod
    def _rounded_path(x: float, y: float, w: float, h: float, r: float):
        from System.Drawing.Drawing2D import GraphicsPath
        gp = GraphicsPath()
        d = min(r * 2.0, w, h)
        if d <= 1.0:
            from System.Drawing import RectangleF
            gp.AddRectangle(RectangleF(float(x), float(y), float(w), float(h)))
            return gp
        gp.AddArc(float(x), float(y), float(d), float(d), 180.0, 90.0)
        gp.AddArc(float(x + w - d), float(y), float(d), float(d), 270.0, 90.0)
        gp.AddArc(float(x + w - d), float(y + h - d), float(d), float(d), 0.0, 90.0)
        gp.AddArc(float(x), float(y + h - d), float(d), float(d), 90.0, 90.0)
        gp.CloseFigure()
        return gp

    @classmethod
    def _draw_ai_icon(cls, gr, x: float, y: float, sz: float, col):
        from System.Drawing import Pen, SolidBrush
        from System.Drawing.Drawing2D import LineCap
        u = sz / 12.0
        sw = max(1.15, 1.35 * u)
        p = Pen(col, float(sw))
        p.StartCap = LineCap.Round
        p.EndCap = LineCap.Round
        b = SolidBrush(col)
        hp = cls._rounded_path(x + 1.3 * u, y + 3.2 * u, 9.4 * u, 7.2 * u, 2.2 * u)
        gr.DrawPath(p, hp)
        hp.Dispose()
        gr.DrawLine(p, float(x + 6.0 * u), float(y + 1.2 * u), float(x + 6.0 * u), float(y + 3.2 * u))
        gr.FillEllipse(b, float(x + 5.1 * u), float(y + 0.3 * u), float(1.8 * u), float(1.8 * u))
        gr.FillEllipse(b, float(x + 3.5 * u), float(y + 5.8 * u), float(1.65 * u), float(1.65 * u))
        gr.FillEllipse(b, float(x + 6.85 * u), float(y + 5.8 * u), float(1.65 * u), float(1.65 * u))
        b.Dispose()
        p.Dispose()

    @classmethod
    def _draw_monitor_icon(cls, gr, x: float, y: float, sz: float, col):
        from System.Drawing import Pen
        from System.Drawing.Drawing2D import LineCap
        u = sz / 12.0
        sw = max(1.15, 1.35 * u)
        p = Pen(col, float(sw))
        p.StartCap = LineCap.Round
        p.EndCap = LineCap.Round
        sp = cls._rounded_path(x + 1.1 * u, y + 1.6 * u, 9.8 * u, 6.7 * u, 1.6 * u)
        gr.DrawPath(p, sp)
        sp.Dispose()
        gr.DrawLine(p, float(x + 6.0 * u), float(y + 8.4 * u), float(x + 6.0 * u), float(y + 10.6 * u))
        gr.DrawLine(p, float(x + 3.4 * u), float(y + 10.6 * u), float(x + 8.6 * u), float(y + 10.6 * u))
        p.Dispose()

    @staticmethod
    def _draw_chevron(gr, cx: float, cy: float, r: float, up: bool, col, stroke: float):
        from System.Drawing import Pen, PointF
        from System.Drawing.Drawing2D import LineCap, LineJoin
        from System import Array
        p = Pen(col, float(max(1.2, stroke)))
        p.StartCap = LineCap.Round
        p.EndCap = LineCap.Round
        p.LineJoin = LineJoin.Round
        dy = r * 0.58
        y_edge = (cy + dy) if up else (cy - dy)
        y_tip = (cy - dy) if up else (cy + dy)
        pts = Array[PointF]([PointF(float(cx - r), float(y_edge)), PointF(float(cx), float(y_tip)), PointF(float(cx + r), float(y_edge))])
        gr.DrawLines(p, pts)
        p.Dispose()

    @staticmethod
    def _draw_close_x(gr, cx: float, cy: float, r: float, col, stroke: float):
        from System.Drawing import Pen
        from System.Drawing.Drawing2D import LineCap
        p = Pen(col, float(max(1.2, stroke)))
        p.StartCap = LineCap.Round
        p.EndCap = LineCap.Round
        gr.DrawLine(p, float(cx - r), float(cy - r), float(cx + r), float(cy + r))
        gr.DrawLine(p, float(cx + r), float(cy - r), float(cx - r), float(cy + r))
        p.Dispose()

    @staticmethod
    def _draw_bolt(gr, cx: float, cy: float, sz: float, col):
        from System.Drawing import SolidBrush, PointF
        from System import Array
        u = sz / 12.0
        pts = Array[PointF]([
            PointF(float(cx + 0.9 * u), float(cy - 5.2 * u)),
            PointF(float(cx - 3.5 * u), float(cy + 0.6 * u)),
            PointF(float(cx - 0.3 * u), float(cy + 0.6 * u)),
            PointF(float(cx - 0.9 * u), float(cy + 5.2 * u)),
            PointF(float(cx + 3.5 * u), float(cy - 0.6 * u)),
            PointF(float(cx + 0.3 * u), float(cy - 0.6 * u)),
        ])
        b = SolidBrush(col)
        gr.FillPolygon(b, pts)
        b.Dispose()

    def _ui_render(self):
        if self._disposed or not self._visible or not self._hwnd or self._form is None:
            return
        from System.Drawing import (
            Bitmap, Graphics, Color, SolidBrush, Pen, Font, FontStyle,
            RectangleF, StringFormat, StringFormatFlags, StringAlignment, StringTrimming,
        )
        from System.Drawing.Imaging import PixelFormat
        from System.Drawing.Drawing2D import SmoothingMode
        from System.Drawing.Text import TextRenderingHint

        sc = self._ui_dpi_scale()
        bw, bh = self._target_pixel_size(sc)
        if self._pos is None:
            self._pos = self._ui_default_pos(bw, bh)
        px, py = self._ui_clamp_pos(self._pos[0], self._pos[1], bw, bh)
        self._pos = (px, py)

        snap = self._cached_snap or {}
        is_light = (snap.get("theme") == "light")
        sim_on = bool(snap.get("sim_active"))
        aligned = bool(snap.get("exit_aligned", sim_on))
        ai_tz = str(snap.get("ai_tz") or "")
        host_tz = str(snap.get("host_tz") or "")
        ai_time = str(snap.get("ai_time") or "--:--:--")
        host_time = str(snap.get("host_time") or "--:--:--")
        ai_off = str(snap.get("ai_offset") or "")
        cc = str(snap.get("country") or "").upper()
        locale = str(snap.get("locale") or "en-US")
        k_short = str(snap.get("kernel_short") or "Firefox")
        chrome_ok = bool(snap.get("chrome_aligned"))

        # Compute live ticking second offset from snapshot timestamp
        snap_mono = float(snap.get("_mono") or 0.0)
        if snap_mono > 0:
            ai_clk_fn = snap.get("_fmt_ai")
            host_clk_fn = snap.get("_fmt_host")
            if callable(ai_clk_fn):
                try:
                    ai_time = ai_clk_fn()
                except Exception:
                    pass
            if callable(host_clk_fn):
                try:
                    host_time = host_clk_fn()
                except Exception:
                    pass

        bmp = Bitmap(bw, bh, PixelFormat.Format32bppArgb)
        gr = Graphics.FromImage(bmp)
        gr.SmoothingMode = SmoothingMode.AntiAlias
        gr.TextRenderingHint = TextRenderingHint.AntiAliasGridFit
        gr.Clear(Color.FromArgb(0, 0, 0, 0))

        # 主按钮颜色跟随面板主题色
        acc = _accent_rgb(snap.get("accent"))
        if is_light:
            bg_col = Color.FromArgb(248, 255, 255, 255)
            inset_col = Color.FromArgb(235, 238, 241, 246)
            bd_col = Color.FromArgb(75, 16, 185, 129) if sim_on else Color.FromArgb(65, 120, 113, 108)
            tx_main = Color.FromArgb(255, 24, 24, 27)
            tx_sub = Color.FromArgb(255, 100, 100, 110)
            tx_muted = Color.FromArgb(255, 140, 140, 150)
            btn_bg = Color.FromArgb(240, 226, 231, 239)
            btn_hov = Color.FromArgb(250, 211, 218, 229)
        else:
            bg_col = Color.FromArgb(244, 20, 20, 22)
            inset_col = Color.FromArgb(230, 31, 31, 34)
            bd_col = Color.FromArgb(105, 52, 211, 153) if sim_on else Color.FromArgb(95, 245, 158, 11)
            tx_main = Color.FromArgb(255, 244, 244, 248)
            tx_sub = Color.FromArgb(255, 180, 180, 188)
            tx_muted = Color.FromArgb(255, 142, 142, 150)
            btn_bg = Color.FromArgb(235, 44, 44, 48)
            btn_hov = Color.FromArgb(248, 58, 58, 63)

        dot_col = Color.FromArgb(255, 16, 185, 129) if sim_on else Color.FromArgb(255, 245, 158, 11)
        dot_halo = Color.FromArgb(56, 16, 185, 129) if sim_on else Color.FromArgb(56, 245, 158, 11)
        pri_bg = Color.FromArgb(245, *acc)
        pri_hov = Color.FromArgb(255, *(min(255, c + 22) for c in acc))

        pad = 5.0 * sc
        cw = float(bw) - pad * 2.0
        ch = float(bh) - pad * 2.0
        rad = (ch / 2.0) if not self._expanded else (15.0 * sc)

        # Soft ambient drop shadow
        for si, sa in ((3.0 * sc, 18), (1.5 * sc, 32)):
            sp = self._rounded_path(pad - si * 0.3, pad + si * 0.7, cw + si * 0.6, ch + si * 0.4, rad + si * 0.5)
            sb = SolidBrush(Color.FromArgb(sa, 0, 0, 0))
            gr.FillPath(sb, sp)
            sb.Dispose()
            sp.Dispose()

        card_path = self._rounded_path(pad, pad, cw, ch, rad)
        b_bg = SolidBrush(bg_col)
        p_bd = Pen(bd_col, float(max(1.0, 1.25 * sc)))
        gr.FillPath(b_bg, card_path)
        gr.DrawPath(p_bd, card_path)
        b_bg.Dispose()
        p_bd.Dispose()
        card_path.Dispose()

        sf_left = StringFormat()
        sf_left.Alignment = StringAlignment.Near
        sf_left.LineAlignment = StringAlignment.Center
        sf_left.Trimming = StringTrimming.EllipsisCharacter
        sf_left.FormatFlags = StringFormatFlags.NoWrap

        sf_center = StringFormat()
        sf_center.Alignment = StringAlignment.Center
        sf_center.LineAlignment = StringAlignment.Center
        sf_center.FormatFlags = StringFormatFlags.NoWrap

        self._hit_zones.clear()
        b_main = SolidBrush(tx_main)
        b_sub = SolidBrush(tx_sub)
        b_muted = SolidBrush(tx_muted)
        b_dot = SolidBrush(dot_col)
        b_halo = SolidBrush(dot_halo)

        if not self._expanded:
            # -------- 迷你胶囊形态 --------
            cy = pad + ch / 2.0
            dx = pad + 14.0 * sc
            gr.FillEllipse(b_halo, float(dx - 6.5 * sc), float(cy - 6.5 * sc), float(13.0 * sc), float(13.0 * sc))
            gr.FillEllipse(b_dot, float(dx - 3.6 * sc), float(cy - 3.6 * sc), float(7.2 * sc), float(7.2 * sc))

            city = _short_city_from_iana(ai_tz if sim_on else host_tz)
            label = f"出口 {ai_time} · {(cc + ' ') if (sim_on and cc) else ''}{city}" if sim_on else f"未开启 · 本机 {host_time[:5]}"
            f_cap = Font("Segoe UI", float(9.0), FontStyle.Bold)
            txt_x = dx + 10.0 * sc
            close_w = 22.0 * sc
            chev_w = 16.0 * sc
            close_x = pad + cw - close_w - 7.0 * sc
            chev_x = close_x - chev_w - 2.0 * sc
            gr.DrawString(label, f_cap, b_main, RectangleF(float(txt_x), float(pad), float(chev_x - txt_x), float(ch)), sf_left)
            f_cap.Dispose()

            self._draw_chevron(gr, chev_x + chev_w / 2.0, cy, 3.6 * sc, False, tx_sub, 1.55 * sc)

            # Close button circle
            cl_rect = (int(close_x), int(cy - 10 * sc), int(close_w), int(20 * sc))
            self._hit_zones["close"] = cl_rect
            if self._hover_zone == "close":
                b_ch = SolidBrush(btn_hov)
                gr.FillEllipse(b_ch, float(cl_rect[0]), float(cl_rect[1]), float(cl_rect[2]), float(cl_rect[3]))
                b_ch.Dispose()
            self._draw_close_x(
                gr,
                cl_rect[0] + cl_rect[2] / 2.0,
                cl_rect[1] + cl_rect[3] / 2.0,
                3.6 * sc,
                tx_muted if self._hover_zone != "close" else tx_main,
                1.55 * sc,
            )
        else:
            # -------- 展开详情卡片形态 --------
            ix = pad + 13.0 * sc
            iw = cw - 26.0 * sc
            hy = pad + 9.0 * sc
            hh = 24.0 * sc

            # Header
            gr.FillEllipse(b_halo, float(ix), float(hy + hh / 2 - 5.5 * sc), float(11.0 * sc), float(11.0 * sc))
            gr.FillEllipse(b_dot, float(ix + 2.3 * sc), float(hy + hh / 2 - 3.2 * sc), float(6.4 * sc), float(6.4 * sc))
            f_hd = Font("Microsoft YaHei UI", float(9.0), FontStyle.Bold)
            st_txt = "正在跟随出口" if sim_on else "未开启"
            gr.DrawString(f"Guardline · {st_txt}", f_hd, b_main, RectangleF(float(ix + 15 * sc), float(hy), float(iw - 62 * sc), float(hh)), sf_left)
            f_hd.Dispose()

            cl_rect = (int(pad + cw - 31 * sc), int(hy + 1 * sc), int(22 * sc), int(22 * sc))
            co_rect = (int(cl_rect[0] - 24 * sc), int(hy + 1 * sc), int(22 * sc), int(22 * sc))
            self._hit_zones["close"] = cl_rect
            self._hit_zones["collapse"] = co_rect
            for zname, zr in (("collapse", co_rect), ("close", cl_rect)):
                if self._hover_zone == zname:
                    bh_b = SolidBrush(btn_hov)
                    gr.FillEllipse(bh_b, float(zr[0]), float(zr[1]), float(zr[2]), float(zr[3]))
                    bh_b.Dispose()
                zcx = zr[0] + zr[2] / 2.0
                zcy = zr[1] + zr[3] / 2.0
                zcol = tx_sub if self._hover_zone != zname else tx_main
                if zname == "collapse":
                    self._draw_chevron(gr, zcx, zcy, 3.8 * sc, True, zcol, 1.6 * sc)
                else:
                    self._draw_close_x(gr, zcx, zcy, 3.8 * sc, zcol, 1.6 * sc)

            # Dual Clock Box
            box_y = hy + hh + 6.0 * sc
            box_h = 56.0 * sc
            bp = self._rounded_path(ix, box_y, iw, box_h, 10.0 * sc)
            bi = SolidBrush(inset_col)
            gr.FillPath(bi, bp)
            bi.Dispose()
            bp.Dispose()

            half_w = iw / 2.0
            p_div = Pen(Color.FromArgb(36, 150, 150, 165), 1.0)
            gr.DrawLine(p_div, float(ix + half_w), float(box_y + 9 * sc), float(ix + half_w), float(box_y + box_h - 9 * sc))
            p_div.Dispose()

            f_lbl = Font("Microsoft YaHei UI", float(8.25), FontStyle.Bold)
            f_clk = Font("Consolas", float(12.0), FontStyle.Bold)
            f_tz = Font("Segoe UI", float(8.25), FontStyle.Regular)

            # Left: AI Clock (with crisp vector AI robot icon — zero emoji tofu boxes)
            ico_sz = 11.5 * sc
            self._draw_ai_icon(gr, ix + 9 * sc, box_y + 5.8 * sc, ico_sz, dot_col if sim_on else tx_sub)
            gr.DrawString("对外时间", f_lbl, b_dot if sim_on else b_sub,
                          RectangleF(float(ix + 23.5 * sc), float(box_y + 4 * sc), float(half_w - 28 * sc), float(15 * sc)), sf_left)
            gr.DrawString(ai_time if sim_on else host_time, f_clk, b_main,
                          RectangleF(float(ix + 9 * sc), float(box_y + 19 * sc), float(half_w - 14 * sc), float(20 * sc)), sf_left)
            ai_sub_line = f"{_short_city_from_iana(ai_tz)} {ai_off}".strip() if sim_on else "与系统一致"
            gr.DrawString(ai_sub_line, f_tz, b_sub,
                          RectangleF(float(ix + 9 * sc), float(box_y + 38 * sc), float(half_w - 14 * sc), float(15 * sc)), sf_left)

            # Right: Host Clock (with crisp vector desktop monitor icon — zero emoji tofu boxes)
            rx = ix + half_w + 10 * sc
            self._draw_monitor_icon(gr, rx, box_y + 5.8 * sc, ico_sz, tx_muted)
            gr.DrawString("系统时间", f_lbl, b_muted,
                          RectangleF(float(rx + 14.5 * sc), float(box_y + 4 * sc), float(half_w - 28 * sc), float(15 * sc)), sf_left)
            gr.DrawString(host_time, f_clk, b_sub,
                          RectangleF(float(rx), float(box_y + 19 * sc), float(half_w - 14 * sc), float(20 * sc)), sf_left)
            gr.DrawString(f"{_short_city_from_iana(host_tz)} · 未更改", f_tz, b_muted,
                          RectangleF(float(rx), float(box_y + 38 * sc), float(half_w - 14 * sc), float(15 * sc)), sf_left)
            f_clk.Dispose()
            f_tz.Dispose()

            # 4 Key-Value Status Rows (including AI Virtual Geolocation)
            ry = box_y + box_h + 6.0 * sc
            rh = 22.0 * sc
            f_kv = Font("Microsoft YaHei UI", float(8.25), FontStyle.Regular)
            f_kv_b = Font("Microsoft YaHei UI", float(8.25), FontStyle.Bold)
            sf_right = StringFormat()
            sf_right.Alignment = StringAlignment.Far
            sf_right.LineAlignment = StringAlignment.Center
            sf_right.Trimming = StringTrimming.EllipsisCharacter
            sf_right.FormatFlags = StringFormatFlags.NoWrap

            flash_ok = (time.monotonic() < self._probe_flash_until and self._probe_flash_txt)
            geo_txt = str(snap.get("ai_geo_label") or ("跟随出口" if sim_on else "未开启"))
            geo_ok = bool(snap.get("ai_geo_active", sim_on))
            rows = [
                ("语言", f"{locale} · {'与出口一致' if aligned else '与出口不一致'}" if sim_on else f"系统默认（{locale}）"),
                ("位置", geo_txt),
                ("独立浏览器", f"{k_short} · {'Chrome 已同步' if chrome_ok else '可以使用'}"),
                ("软件时区", self._probe_flash_txt if flash_ok else ("已生效" if sim_on else "未开启")),
            ]
            for rk, rv in rows:
                gr.DrawString(rk, f_kv, b_muted, RectangleF(float(ix + 2 * sc), float(ry), float(92 * sc), float(rh)), sf_left)
                row_brush = b_dot if ((flash_ok and rk == "软件时区") or (sim_on and aligned and rk == "语言") or (geo_ok and rk == "位置")) else b_main
                gr.DrawString(rv, f_kv_b, row_brush,
                              RectangleF(float(ix + 92 * sc), float(ry), float(iw - 94 * sc), float(rh)), sf_right)
                ry += rh
            sf_right.Dispose()
            f_kv.Dispose()

            # Bottom 2 Action Buttons
            by = pad + ch - 35.0 * sc
            bh_btn = 26.0 * sc
            bw_btn = (iw - 8.0 * sc) / 2.0
            r1 = (int(ix), int(by), int(bw_btn), int(bh_btn))
            r2 = (int(ix + bw_btn + 8.0 * sc), int(by), int(bw_btn), int(bh_btn))
            self._hit_zones["probe"] = r1
            self._hit_zones["open_panel"] = r2

            p1 = self._rounded_path(r1[0], r1[1], r1[2], r1[3], 8.0 * sc)
            b1_col = (pri_hov if self._hover_zone == "probe" else pri_bg) if not sim_on else (btn_hov if self._hover_zone == "probe" else btn_bg)
            b1 = SolidBrush(b1_col)
            gr.FillPath(b1, p1)
            b1.Dispose()
            p1.Dispose()
            white_col = Color.FromArgb(255, 255, 255, 255)
            b_white = SolidBrush(white_col)
            btn1_txt = "立即开启" if not sim_on else "检测"
            btn1_col = white_col if not sim_on else tx_main
            txt_sz = gr.MeasureString(btn1_txt, f_kv_b)
            bolt_gap = 12.0 * sc
            start_x1 = r1[0] + (r1[2] - (txt_sz.Width + bolt_gap)) / 2.0
            self._draw_bolt(gr, start_x1 + 4.5 * sc, r1[1] + r1[3] / 2.0, 10.5 * sc, btn1_col)
            gr.DrawString(btn1_txt, f_kv_b, b_white if not sim_on else b_main,
                          RectangleF(float(start_x1 + bolt_gap), float(r1[1]), float(txt_sz.Width + 6 * sc), float(r1[3])), sf_left)

            p2 = self._rounded_path(r2[0], r2[1], r2[2], r2[3], 8.0 * sc)
            b2 = SolidBrush(btn_hov if self._hover_zone == "open_panel" else btn_bg)
            gr.FillPath(b2, p2)
            b2.Dispose()
            p2.Dispose()
            gr.DrawString("打开面板 →", f_kv_b, b_main,
                          RectangleF(float(r2[0]), float(r2[1]), float(r2[2]), float(r2[3])), sf_center)
            b_white.Dispose()
            f_kv_b.Dispose()
            f_lbl.Dispose()

        b_main.Dispose()
        b_sub.Dispose()
        b_muted.Dispose()
        b_dot.Dispose()
        b_halo.Dispose()
        sf_left.Dispose()
        sf_center.Dispose()
        gr.Dispose()

        # Commit 32bpp ARGB bitmap via Win32 UpdateLayeredWindow (zero GDI leak)
        screen_dc = _u32.GetDC(None)
        mem_dc = _gdi32.CreateCompatibleDC(screen_dc)
        hbmp = bmp.GetHbitmap(Color.FromArgb(0, 0, 0, 0)).ToInt64()
        old_obj = _gdi32.SelectObject(mem_dc, ctypes.c_void_p(hbmp))
        try:
            pt_dst = _POINT(px, py)
            sz = _SIZE(bw, bh)
            pt_src = _POINT(0, 0)
            blend = _BLENDFUNCTION(0, 0, 255, 1)  # AC_SRC_OVER=0, AC_SRC_ALPHA=1
            _u32.UpdateLayeredWindow(
                ctypes.c_void_p(self._hwnd), screen_dc, ctypes.byref(pt_dst), ctypes.byref(sz),
                mem_dc, ctypes.byref(pt_src), 0, ctypes.byref(blend), 2,  # ULW_ALPHA=2
            )
        finally:
            _gdi32.SelectObject(mem_dc, old_obj)
            _gdi32.DeleteObject(ctypes.c_void_p(hbmp))
            _gdi32.DeleteDC(mem_dc)
            _u32.ReleaseDC(None, screen_dc)
            bmp.Dispose()

    def _hit_test(self, x: int, y: int) -> str:
        for name, (rx, ry, rw, rh) in self._hit_zones.items():
            if rx <= x <= rx + rw and ry <= y <= ry + rh:
                return name
        return ""

    def _on_mouse_down(self, sender, e):
        from System.Windows.Forms import MouseButtons, Cursor
        if e.Button != MouseButtons.Left:
            return
        cp = Cursor.Position
        self._dragging = True
        self._moved = False
        self._down_cursor = (int(cp.X), int(cp.Y))
        self._down_win = self._pos or (0, 0)

    def _on_mouse_move(self, sender, e):
        from System.Windows.Forms import Cursor
        if self._dragging:
            cp = Cursor.Position
            dx = int(cp.X) - self._down_cursor[0]
            dy = int(cp.Y) - self._down_cursor[1]
            if not self._moved and (abs(dx) >= 4 or abs(dy) >= 4):
                self._moved = True
            if self._moved and self._hwnd:
                nx = self._down_win[0] + dx
                ny = self._down_win[1] + dy
                self._pos = (nx, ny)
                # SWP_NOSIZE=1 | SWP_NOACTIVATE=0x10
                _u32.SetWindowPos(ctypes.c_void_p(self._hwnd), ctypes.c_void_p(-1), nx, ny, 0, 0, 0x0001 | 0x0010)
            return

        hz = self._hit_test(int(e.X), int(e.Y))
        if hz != self._hover_zone:
            self._hover_zone = hz
            self._ui_render()

    def _on_mouse_leave(self, sender, e):
        if not self._dragging and self._hover_zone:
            self._hover_zone = ""
            self._ui_render()

    def _on_mouse_up(self, sender, e):
        from System.Windows.Forms import MouseButtons
        if e.Button != MouseButtons.Left:
            return
        was_moved = self._moved
        self._dragging = False
        self._moved = False
        if was_moved:
            sc = self._ui_dpi_scale()
            bw, bh = self._target_pixel_size(sc)
            if self._pos:
                self._pos = self._ui_clamp_pos(self._pos[0], self._pos[1], bw, bh)
                self._ui_render()
                p = self._pos
                threading.Thread(target=self._on_save_pos, args=(p[0], p[1]), daemon=True).start()
            return

        zone = self._hit_test(int(e.X), int(e.Y))
        if zone == "close":
            self._visible = False
            self._ui_hide()
            threading.Thread(target=self._on_user_close, daemon=True).start()
            return
        if zone == "open_panel":
            threading.Thread(target=self._on_open_panel_aiview, daemon=True).start()
            return
        if zone == "probe":
            sim_on = bool((self._cached_snap or {}).get("sim_active"))
            self._probe_flash_txt = "正在检查…" if sim_on else "正在开启…"
            self._probe_flash_until = time.monotonic() + 4.0
            self._ui_render()
            def _do_act():
                try:
                    r = self._on_run_probe_or_enable(not sim_on) or {}
                    hp = r.get("hook_probe") or {}
                    if hp.get("ok"):
                        ms = hp.get("elapsed_ms")
                        self._probe_flash_txt = f"已生效 · {hp.get('utc_offset') or 'OK'}" + (f" ({ms}ms)" if ms is not None else "")
                    else:
                        self._probe_flash_txt = "已是最新"
                    self._probe_flash_until = time.monotonic() + 5.0
                    self._refresh_snapshot_async(force=True)
                except Exception:
                    pass
            threading.Thread(target=_do_act, daemon=True).start()
            return

        # Toggle mini-capsule <-> expanded detail card
        self._expanded = not self._expanded
        self._hover_zone = ""
        sc = self._ui_dpi_scale()
        bw, bh = self._target_pixel_size(sc)
        if self._pos:
            self._pos = self._ui_clamp_pos(self._pos[0], self._pos[1], bw, bh)
            _u32.SetWindowPos(
                ctypes.c_void_p(self._hwnd), ctypes.c_void_p(-1),
                self._pos[0], self._pos[1], bw, bh, 0x0010 | 0x0040,
            )
        self._ui_render()
        exp = self._expanded
        threading.Thread(target=self._on_toggle_expanded, args=(exp,), daemon=True).start()

    # ---------------- macOS Cocoa NSPanel + Transparent WKWebView HUD ----------------
    def _mac_build_state_payload(self) -> dict:
        snap = self._cached_snap or {}
        sim_on = bool(snap.get("sim_active"))
        ai_tz = str(snap.get("ai_tz") or "")
        host_tz = str(snap.get("host_tz") or "")
        ai_time = str(snap.get("ai_time") or "--:--:--")
        host_time = str(snap.get("host_time") or "--:--:--")
        snap_mono = float(snap.get("_mono") or 0.0)
        if snap_mono > 0:
            if callable(snap.get("_fmt_ai")):
                try:
                    ai_time = snap["_fmt_ai"]()
                except Exception:
                    pass
            if callable(snap.get("_fmt_host")):
                try:
                    host_time = snap["_fmt_host"]()
                except Exception:
                    pass
        flash_ok = (time.monotonic() < self._probe_flash_until and self._probe_flash_txt)
        return {
            "expanded": self._expanded,
            "theme": str(snap.get("theme") or "dark"),
            "accent": "#%02x%02x%02x" % _accent_rgb(snap.get("accent")),
            "sim_active": sim_on,
            "exit_aligned": bool(snap.get("exit_aligned", sim_on)),
            "ai_tz": ai_tz,
            "ai_city": _short_city_from_iana(ai_tz if sim_on else host_tz),
            "host_tz": host_tz,
            "host_city": _short_city_from_iana(host_tz),
            "ai_time": ai_time,
            "host_time": host_time,
            "ai_offset": str(snap.get("ai_offset") or ""),
            "country": str(snap.get("country") or "").upper(),
            "locale": str(snap.get("locale") or "en-US"),
            "kernel_short": str(snap.get("kernel_short") or "Firefox"),
            "chrome_aligned": bool(snap.get("chrome_aligned")),
            "geo_label": str(snap.get("ai_geo_label") or ("跟随出口" if sim_on else "未开启")),
            "geo_active": bool(snap.get("ai_geo_active", sim_on)),
            "hook_text": self._probe_flash_txt if flash_ok else ("已生效" if sim_on else "未开启"),
            "flash_ok": bool(flash_ok),
        }

    def _mac_clamp_frame(self, x: int, y_top: int, w: int, h: int) -> tuple[int, int, float, float]:
        import AppKit  # type: ignore
        scr = AppKit.NSScreen.mainScreen()
        if scr is None:
            return x, y_top, float(x), float(y_top)
        full = scr.frame()
        vis = scr.visibleFrame()
        # Convert top-left (x, y_top) <-> Cocoa bottom-left origin
        min_x = int(vis.origin.x + 4)
        max_x = int(vis.origin.x + vis.size.width - w - 4)
        top_menu = int(full.size.height - (vis.origin.y + vis.size.height))
        min_y_top = max(4, top_menu + 4)
        max_y_top = int(full.size.height - vis.origin.y - h - 4)
        nx = max(min_x, min(int(x), max(min_x, max_x)))
        ny_top = max(min_y_top, min(int(y_top), max(min_y_top, max_y_top)))
        cocoa_y = float(full.size.height - ny_top - h)
        return nx, ny_top, float(nx), cocoa_y

    def _mac_ensure_and_show(self):
        if self._disposed or not self._visible:
            return
        import AppKit  # type: ignore
        import WebKit  # type: ignore
        global _MAC_HUD_DELEGATE_CLS

        w, h = (344, 260) if self._expanded else (292, 48)
        if self._pos is None:
            scr = AppKit.NSScreen.mainScreen()
            if scr is not None:
                full = scr.frame()
                vis = scr.visibleFrame()
                top_menu = int(full.size.height - (vis.origin.y + vis.size.height))
                self._pos = (int(vis.origin.x + vis.size.width - w - 22), top_menu + 62)
            else:
                self._pos = (960, 84)

        nx, ny_top, cx, cy = self._mac_clamp_frame(self._pos[0], self._pos[1], w, h)
        self._pos = (nx, ny_top)

        if self._mac_panel is None:
            if _MAC_HUD_DELEGATE_CLS is None:
                from objc import super as objc_super  # type: ignore

                class _GLMacHudDelegate(AppKit.NSObject):
                    def initWithHud_(self, hud):
                        self = objc_super(_GLMacHudDelegate, self).init()
                        if self is None:
                            return None
                        self._hud = hud
                        return self

                    def userContentController_didReceiveScriptMessage_(self, controller, message):
                        try:
                            raw = message.body()
                            doc = json.loads(str(raw)) if isinstance(raw, str) else dict(raw or {})
                            self._hud._mac_on_js_msg(doc)
                        except Exception:
                            pass

                    def webView_didFinishNavigation_(self, webview, nav):
                        self._hud._mac_html_loaded = True
                        self._hud._mac_render()

                    def webViewWebContentProcessDidTerminate_(self, webview):
                        # 网页进程被系统收回后悬浮窗会变成全透明，1 秒后重新载入
                        self._hud._mac_html_loaded = False
                        print(f"[hud] {time.strftime('%Y-%m-%d %H:%M:%S')} 悬浮窗进程退出，重新载入")
                        self.performSelector_withObject_afterDelay_("glReload:", None, 1.0)

                    def glReload_(self, _arg):
                        hud = self._hud
                        if not hud._disposed and hud._mac_wv is not None:
                            hud._mac_wv.loadHTMLString_baseURL_(_MAC_HUD_HTML, None)

                _MAC_HUD_DELEGATE_CLS = _GLMacHudDelegate

            style_borderless = getattr(AppKit, "NSWindowStyleMaskBorderless", 0)
            style_nonact = getattr(AppKit, "NSWindowStyleMaskNonActivatingPanel", 1 << 7)
            panel = AppKit.NSPanel.alloc().initWithContentRect_styleMask_backing_defer_(
                AppKit.NSMakeRect(cx, cy, float(w), float(h)),
                style_borderless | style_nonact,
                AppKit.NSBackingStoreBuffered,
                False,
            )
            panel.setReleasedWhenClosed_(False)
            panel.setFloatingPanel_(True)
            panel.setLevel_(getattr(AppKit, "NSFloatingWindowLevel", 3))
            panel.setHidesOnDeactivate_(False)
            panel.setOpaque_(False)
            panel.setHasShadow_(False)
            panel.setBackgroundColor_(AppKit.NSColor.clearColor())
            beh = getattr(AppKit, "NSWindowCollectionBehaviorCanJoinAllSpaces", 1 << 0) | getattr(
                AppKit, "NSWindowCollectionBehaviorFullScreenAuxiliary", 1 << 8
            )
            panel.setCollectionBehavior_(beh)

            cfg = WebKit.WKWebViewConfiguration.alloc().init()
            self._mac_delegate = _MAC_HUD_DELEGATE_CLS.alloc().initWithHud_(self)
            cfg.userContentController().addScriptMessageHandler_name_(self._mac_delegate, "glHud")
            wv = WebKit.WKWebView.alloc().initWithFrame_configuration_(
                AppKit.NSMakeRect(0.0, 0.0, float(w), float(h)), cfg
            )
            wv.setNavigationDelegate_(self._mac_delegate)
            wv.setAutoresizingMask_(AppKit.NSViewWidthSizable | AppKit.NSViewHeightSizable)
            for k, val in (("drawsBackground", False), ("drawsTransparentBackground", True)):
                try:
                    wv.setValue_forKey_(val, k)
                except Exception:
                    pass
            panel.setContentView_(wv)
            self._mac_panel = panel
            self._mac_wv = wv
            self._mac_html_loaded = False
            wv.loadHTMLString_baseURL_(_MAC_HUD_HTML, None)

        self._mac_panel.setFrame_display_(AppKit.NSMakeRect(cx, cy, float(w), float(h)), True)
        self._mac_panel.orderFrontRegardless()
        self._mac_render()

    def _mac_hide(self):
        if self._mac_panel is not None:
            try:
                self._mac_panel.orderOut_(None)
            except Exception:
                pass

    def _mac_render(self):
        if self._disposed or not self._visible or self._mac_wv is None or not self._mac_html_loaded:
            return
        try:
            payload_js = json.dumps(self._mac_build_state_payload(), ensure_ascii=False)
            self._mac_wv.evaluateJavaScript_completionHandler_(
                f"window.__glHudUpdate && window.__glHudUpdate({payload_js});", None
            )
        except Exception:
            pass

    def _mac_on_js_msg(self, doc: dict):
        act = str(doc.get("act") or "")
        if act == "drag_start":
            self._dragging = True
            self._moved = False
            self._down_cursor = (int(doc.get("sx") or 0), int(doc.get("sy") or 0))
            self._down_win = self._pos or (0, 0)
            return
        if act == "drag_move":
            if not self._dragging or self._mac_panel is None:
                return
            import AppKit  # type: ignore
            sx = int(doc.get("sx") or 0)
            sy = int(doc.get("sy") or 0)
            dx = sx - self._down_cursor[0]
            dy = sy - self._down_cursor[1]
            if not self._moved and (abs(dx) >= 4 or abs(dy) >= 4):
                self._moved = True
            if self._moved:
                w, h = (344, 260) if self._expanded else (292, 48)
                nx, ny_top, cx, cy = self._mac_clamp_frame(self._down_win[0] + dx, self._down_win[1] + dy, w, h)
                self._pos = (nx, ny_top)
                self._mac_panel.setFrameOrigin_(AppKit.NSMakePoint(cx, cy))
            return
        if act == "drag_end":
            was_moved = self._moved
            self._dragging = False
            self._moved = False
            if was_moved and self._pos:
                p = self._pos
                threading.Thread(target=self._on_save_pos, args=(p[0], p[1]), daemon=True).start()
                return
            zone = str(doc.get("zone") or "")
            if zone == "close":
                self._visible = False
                self._mac_hide()
                threading.Thread(target=self._on_user_close, daemon=True).start()
                return
            if zone == "open_panel":
                threading.Thread(target=self._on_open_panel_aiview, daemon=True).start()
                return
            if zone == "probe":
                sim_on = bool((self._cached_snap or {}).get("sim_active"))
                self._probe_flash_txt = "正在检查…" if sim_on else "正在开启…"
                self._probe_flash_until = time.monotonic() + 4.0
                self._mac_render()
                def _do_act():
                    try:
                        r = self._on_run_probe_or_enable(not sim_on) or {}
                        hp = r.get("hook_probe") or {}
                        if hp.get("ok"):
                            ms = hp.get("elapsed_ms")
                            self._probe_flash_txt = f"已生效 · {hp.get('utc_offset') or 'OK'}" + (f" ({ms}ms)" if ms is not None else "")
                        else:
                            self._probe_flash_txt = "已是最新"
                        self._probe_flash_until = time.monotonic() + 5.0
                        self._refresh_snapshot_async(force=True)
                    except Exception:
                        pass
                threading.Thread(target=_do_act, daemon=True).start()
                return
            # Toggle capsule <-> card
            self._expanded = not self._expanded
            import AppKit  # type: ignore
            w, h = (344, 260) if self._expanded else (292, 48)
            if self._pos and self._mac_panel is not None:
                nx, ny_top, cx, cy = self._mac_clamp_frame(self._pos[0], self._pos[1], w, h)
                self._pos = (nx, ny_top)
                self._mac_panel.setFrame_display_(AppKit.NSMakeRect(cx, cy, float(w), float(h)), True)
            self._mac_render()
            exp = self._expanded
            threading.Thread(target=self._on_toggle_expanded, args=(exp,), daemon=True).start()


_MAC_HUD_HTML = r"""<!doctype html>
<html><head><meta charset="utf-8"><style>
* { box-sizing: border-box; user-select: none; -webkit-user-select: none; margin: 0; padding: 0; }
html, body { width: 100%; height: 100%; background: transparent; overflow: hidden; font-family: -apple-system, BlinkMacSystemFont, "PingFang SC", sans-serif; }
.wrap { width: 100%; height: 100%; padding: 4px; cursor: pointer; }
.card {
  width: 100%; height: 100%;
  background: rgba(20, 20, 22, 0.985);
  border: 1.25px solid rgba(52, 211, 153, 0.42);
  box-shadow: 0 1px 3px rgba(0, 0, 0, 0.34); /* 留边只有 4px，阴影不能超出，否则会被窗口切成方块 */
  color: #f4f4f8;
  display: flex; flex-direction: column; justify-content: space-between;
}
.card.warn { border-color: rgba(245, 158, 11, 0.42); }
.card.light { box-shadow: 0 1px 3px rgba(24, 44, 84, 0.2); background: rgba(255, 255, 255, 0.97); color: #18181b; border-color: rgba(16, 185, 129, 0.35); }
.card.light.warn { border-color: rgba(120, 113, 108, 0.3); }
.capsule { border-radius: 999px; flex-direction: row; align-items: center; padding: 0 10px 0 12px; }
.capsule > * + *, .hd > * + *, .row > * + * { margin-left: 8px; } /* macOS 11 自带的网页内核不认弹性布局的 gap */
.expanded { border-radius: 15px; padding: 9px 13px 10px; }
.dot { width: 8px; height: 8px; border-radius: 50%; background: #10b981; box-shadow: 0 0 0 3px rgba(16, 185, 129, 0.22); flex-shrink: 0; }
.warn .dot { background: #f59e0b; box-shadow: 0 0 0 3px rgba(245, 158, 11, 0.22); }
.cap-txt { flex: 1; font-size: 12px; font-weight: 650; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.ibtn { width: 22px; height: 22px; border-radius: 50%; display: grid; place-items: center; color: #9ca3af; font-size: 12px; flex-shrink: 0; }
.ibtn:hover { background: rgba(128, 128, 145, 0.22); color: inherit; }
.hd { display: flex; align-items: center; height: 22px; }
.hd-t { flex: 1; font-size: 12px; font-weight: 700; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.clocks { display: grid; grid-template-columns: 1fr 1fr; background: rgba(38, 38, 41, 0.9); border-radius: 10px; padding: 6px 10px; gap: 10px; margin: 5px 0; }
.light .clocks { background: rgba(238, 241, 246, 0.95); }
.clk-col:first-child { border-right: 1px solid rgba(150, 150, 165, 0.18); padding-right: 8px; }
.clk-lbl { font-size: 11px; font-weight: 700; color: #10b981; }
.warn .clk-lbl.ai { color: #a1a1aa; }
.clk-lbl.host { color: #8e8e9e; }
.clk-val { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 16px; font-weight: 700; margin: 2px 0 1px; }
.clk-sub { font-size: 11px; color: #a6a6b8; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.light .clk-sub { color: #646470; }
.rows { margin: 2px 0 5px; }
.row + .row { margin-top: 3px; }
.row { display: flex; align-items: center; justify-content: space-between; height: 20px; font-size: 11px; }
.rk { color: #8e8e9e; flex-shrink: 0; }
.rv { font-weight: 650; text-align: right; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.rv.ok { color: #10b981; }
.acts { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; }
.abtn { height: 26px; border-radius: 8px; background: rgba(52, 52, 56, 0.95); display: flex; align-items: center; justify-content: center; font-size: 12px; font-weight: 650; }
.light .abtn { background: rgba(226, 231, 239, 0.95); }
.abtn:hover { filter: brightness(1.1); }
.abtn.pri { background: var(--acc, #2f7cf6); color: #fff; }
</style></head><body>
<div class="wrap" id="root"></div>
<script>
const post = (o) => { try { window.webkit.messageHandlers.glHud.postMessage(JSON.stringify(o)); } catch (_) {} };
let downZone = '';
document.addEventListener('mousedown', (e) => {
  if (e.button !== 0) return;
  const z = e.target.closest('[data-zone]');
  downZone = z ? z.getAttribute('data-zone') : '';
  post({act: 'drag_start', sx: e.screenX, sy: e.screenY});
});
window.addEventListener('mousemove', (e) => {
  if (e.buttons === 1) post({act: 'drag_move', sx: e.screenX, sy: e.screenY});
});
window.addEventListener('mouseup', (e) => {
  if (e.button !== 0) return;
  post({act: 'drag_end', zone: downZone});
  downZone = '';
});
const esc = (s) => String(s || '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
window.__glHudUpdate = (s) => {
  const root = document.getElementById('root');
  if (s.accent) root.style.setProperty('--acc', s.accent);
  const cls = ['card', s.expanded ? 'expanded' : 'capsule', s.theme === 'light' ? 'light' : '', s.sim_active ? '' : 'warn'].filter(Boolean).join(' ');
  if (!s.expanded) {
    const lbl = s.sim_active
      ? `出口 ${s.ai_time} · ${s.country ? s.country + ' ' : ''}${s.ai_city}`
      : `未开启 · 本机 ${(s.host_time || '').slice(0, 5)}`;
    root.innerHTML = `<div class="${cls}">
      <i class="dot"></i>
      <span class="cap-txt">${esc(lbl)}</span>
      <span class="ibtn" title="展开详情">▾</span>
      <span class="ibtn" data-zone="close" title="关闭悬浮窗">✕</span>
    </div>`;
    return;
  }
  root.innerHTML = `<div class="${cls}">
    <div class="hd">
      <i class="dot"></i>
      <span class="hd-t">Guardline · ${s.sim_active ? '正在跟随出口' : '未开启'}</span>
      <span class="ibtn" data-zone="collapse" title="收起">▴</span>
      <span class="ibtn" data-zone="close" title="关闭悬浮窗">✕</span>
    </div>
    <div class="clocks">
      <div class="clk-col">
        <div class="clk-lbl ai">对外时间</div>
        <div class="clk-val">${esc(s.sim_active ? s.ai_time : s.host_time)}</div>
        <div class="clk-sub">${esc(s.sim_active ? (s.ai_city + ' ' + s.ai_offset).trim() : '与系统一致')}</div>
      </div>
      <div class="clk-col">
        <div class="clk-lbl host">系统时间</div>
        <div class="clk-val" style="opacity:0.82">${esc(s.host_time)}</div>
        <div class="clk-sub">${esc(s.host_city + ' · 未更改')}</div>
      </div>
    </div>
    <div class="rows">
      <div class="row"><span class="rk">语言</span><span class="rv ${s.sim_active && s.exit_aligned ? 'ok' : ''}">${esc(s.sim_active ? (s.locale + ' · ' + (s.exit_aligned ? '与出口一致' : '与出口不一致')) : ('系统默认（' + s.locale + '）'))}</span></div>
      <div class="row"><span class="rk">位置</span><span class="rv ${s.geo_active ? 'ok' : ''}">${esc(s.geo_label)}</span></div>
      <div class="row"><span class="rk">独立浏览器</span><span class="rv">${esc(s.kernel_short + ' · ' + (s.chrome_aligned ? 'Chrome 已同步' : '可以使用'))}</span></div>
      <div class="row"><span class="rk">软件时区</span><span class="rv ${s.flash_ok ? 'ok' : ''}">${esc(s.hook_text)}</span></div>
    </div>
    <div class="acts">
      <div class="abtn ${s.sim_active ? '' : 'pri'}" data-zone="probe">⚡ ${s.sim_active ? '检测' : '立即开启'}</div>
      <div class="abtn" data-zone="open_panel">打开面板 →</div>
    </div>
  </div>`;
};
</script></body></html>"""
