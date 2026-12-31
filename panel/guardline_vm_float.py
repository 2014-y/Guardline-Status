"""窗口分离：把虚拟机画面从面板里搬到单独的窗口，关掉窗口就收回面板。

搬的是同一个画面，不重新加载，里面正在做的事不会断。只在用户点了按钮后才会分离。
"""
from __future__ import annotations

import json
import threading

from guardline_vm_common import IS_MAC, IS_WIN
from guardline_vm_theme import _hex_to_rgb, build_guardline_cage_appearance

TITLE = "Guardline 虚拟机"
MIN_W, MIN_H = 860, 560


class VMFloatMixin:
    """单独窗口。所有 _ui_ 开头的函数都在界面线程里执行。"""

    # ---- 面板调用 ----
    def float_set(self, on: bool) -> dict:
        if on:
            if not self._running or self._host_panel is None:
                return {"ok": False, "error": "请先启动虚拟机，再分离窗口。"}
            err = self._ui_wait(self._ui_float_open)
        else:
            err = self._ui_wait(lambda: self._ui_float_close(front=True))
        if err:
            return {"ok": False, "error": "分离窗口失败，请重试。" if on else "收回窗口失败，请重试。", "floating": self._floating}
        return {"ok": True, "floating": self._floating}

    def float_focus(self) -> dict:
        self._gui_invoke(self._ui_float_focus)
        return {"ok": self._floating}

    def _ui_wait(self, fn) -> str:
        """在界面线程里做完再返回；返回错误说明，没有错误就是空。"""
        box, done = {"err": "timeout"}, threading.Event()

        def go():
            try:
                fn()
                box["err"] = ""
            except Exception as ex:
                box["err"] = str(ex) or type(ex).__name__
                self._last_error = f"分离窗口：{box['err']}"
            finally:
                done.set()

        self._gui_invoke(go)
        done.wait(10.0)
        return box["err"]

    # ---- 窗口里那一条标签上的按钮 ----
    def _on_float_action(self, act: str) -> None:
        if not self._floating:
            return
        if act == "glFloatDock":
            self._gui_invoke(lambda: self._ui_float_close(front=True))
        elif act == "glFloatPin":
            self._float_pin = not self._float_pin
            self._gui_invoke(self._ui_float_pin)

    def _float_changed(self) -> None:
        """告诉面板和画面：现在分没分离。"""
        self.sync_theme()
        win = self._main_win
        if win is None:
            return
        js = f"window.cageOnFloat && window.cageOnFloat({json.dumps(self._floating)})"

        def push():
            try:
                win.evaluate_js(js)
            except Exception:
                pass

        threading.Thread(target=push, daemon=True).start()

    # ---- 分离 / 收回 ----
    def _ui_float_open(self) -> None:
        if self._floating:
            self._ui_float_focus()
            return
        (self._ui_float_open_mac if IS_MAC else self._ui_float_open_win)()
        self._floating = True
        self._ui_float_pin()
        self._float_changed()

    def _ui_float_close(self, front: bool = False) -> None:
        if not self._floating:
            return
        if IS_MAC:
            self._ui_float_close_mac(front)
        else:
            self._ui_float_close_win(front)

    def _ui_float_focus(self) -> None:
        if not self._floating or self._float_win is None:
            return
        if IS_MAC:
            import AppKit  # type: ignore
            if self._float_win.isMiniaturized():
                self._float_win.deminiaturize_(None)
            self._float_win.makeKeyAndOrderFront_(None)
            AppKit.NSApplication.sharedApplication().activateIgnoringOtherApps_(True)
            return
        from System.Windows.Forms import FormWindowState
        if self._float_win.WindowState == FormWindowState.Minimized:
            self._float_win.WindowState = FormWindowState.Normal
        self._float_win.Activate()
        self._wv.Focus()

    def _ui_float_pin(self) -> None:
        if self._float_win is not None:
            if IS_MAC:
                self._float_win.setLevel_(3 if self._float_pin else 0)
            else:
                self._float_win.TopMost = bool(self._float_pin)
        self.sync_theme()

    def _ui_float_fullscreen(self) -> None:
        """F11：单独窗口铺满整个屏幕，再按一次还原。"""
        w = self._float_win
        if w is None:
            return
        if IS_MAC:
            w.toggleFullScreen_(None)
            return
        from System.Windows.Forms import FormBorderStyle, FormWindowState
        if self._float_full is None:
            self._float_full = w.WindowState
            w.WindowState = FormWindowState.Normal  # 先还原再去边框，否则任务栏会露出来
            w.FormBorderStyle = getattr(FormBorderStyle, "None")
            w.WindowState = FormWindowState.Maximized
        else:
            old, self._float_full = self._float_full, None
            w.WindowState = FormWindowState.Normal
            w.FormBorderStyle = FormBorderStyle.Sizable
            w.WindowState = old

    def _ui_float_dispose(self) -> None:
        """面板退出时用。"""
        w, self._float_win, self._floating = self._float_win, None, False
        if w is None:
            return
        if IS_MAC:
            w.setDelegate_(None)
            w.orderOut_(None)
        else:
            self._float_save(w)
            w.Dispose()

    # ---- Windows ----
    def _float_file(self):
        return self._app_dir / "vm_window.json"

    def _float_save(self, w) -> None:
        from System.Windows.Forms import FormWindowState
        try:
            r = w.Bounds if (w.WindowState == FormWindowState.Normal and self._float_full is None) else w.RestoreBounds
            self._float_file().write_text(json.dumps({"x": r.X, "y": r.Y, "w": r.Width, "h": r.Height}), encoding="utf-8")
        except Exception:
            pass

    def _float_destination(self, form):
        """按保存时的标题栏找到原屏幕，屏幕已移除则改用面板所在屏幕。"""
        from System.Drawing import Rectangle
        from System.Windows.Forms import Screen
        try:
            d = json.loads(self._float_file().read_text("utf-8"))
            r = Rectangle(int(d["x"]), int(d["y"]), int(d["w"]), int(d["h"]))
            if r.Width > 0 and r.Height > 0:
                for s in Screen.AllScreens:
                    if s.WorkingArea.Contains(r.X + r.Width // 2, r.Y):
                        return s.WorkingArea, r
        except Exception:
            pass
        return Screen.FromControl(form).WorkingArea, None

    @staticmethod
    def _float_layout(area, saved, dpi):
        """先限制最小尺寸及窗口大小，再按工作区的实际原点收回越界部分。"""
        from System.Drawing import Rectangle, Size
        k = max(1.0, dpi / 96.0)
        minimum = Size(min(int(MIN_W * k), area.Width), min(int(MIN_H * k), area.Height))
        if saved is None:
            w = max(minimum.Width, min(int(1280 * k), int(area.Width * 0.9)))
            h = max(minimum.Height, min(int(840 * k), int(area.Height * 0.9)))
            x, y = area.X + (area.Width - w) // 2, area.Y + (area.Height - h) // 2
        else:
            w = min(area.Width, max(minimum.Width, saved.Width))
            h = min(area.Height, max(minimum.Height, saved.Height))
            x = max(area.X, min(saved.X, area.X + area.Width - w))
            y = max(area.Y, min(saved.Y, area.Y + area.Height - h))
        return minimum, Rectangle(x, y, w, h)

    def _ui_float_open_win(self) -> None:
        from System.Windows.Forms import DockStyle, Form, FormStartPosition, FormWindowState
        main = self._main_win.native
        w = self._float_win
        if w is None or w.IsDisposed:
            w = Form()
            w.Text = TITLE
            w.StartPosition = FormStartPosition.Manual
            w.Icon = main.Icon

            def closing(_s, e):
                # 只有面板退出或电脑关机才真的关；别的情况都是收回，否则画面会跟着窗口一起没了
                if self._closing or str(e.CloseReason) in ("WindowsShutDown", "ApplicationExitCall"):
                    return
                e.Cancel = True
                self._ui_float_close()

            w.FormClosing += closing
            self._float_win = w
        # 收回后再次分离时，屏幕和工作区也可能已变化。
        normal = w.WindowState == FormWindowState.Normal
        if normal:
            area, saved = self._float_destination(main)
            w.MinimumSize, w.Bounds = self._float_layout(area, saved, main.DeviceDpi)
        self._ui_float_paint()
        # 创建窗口句柄或移到另一台显示器后，按目标屏幕的实际 DPI 校正。
        if normal and w.DeviceDpi != main.DeviceDpi:
            w.MinimumSize, w.Bounds = self._float_layout(area, saved, w.DeviceDpi)
        w.Controls.Add(self._host_panel)
        self._host_panel.Dock = DockStyle.Fill
        self._host_panel.Visible = True
        w.Show()
        w.Activate()
        self._wv.Focus()

    def _ui_float_close_win(self, front: bool) -> None:
        from System.Windows.Forms import DockStyle
        w = self._float_win
        if self._float_full is not None:
            self._ui_float_fullscreen()
        self._float_save(w)
        self._floating = False
        self._host_panel.Visible = False
        self._host_panel.Dock = getattr(DockStyle, "None")
        self._main_win.native.Controls.Add(self._host_panel)
        w.Hide()
        self._ui_apply_bounds()
        self._float_changed()
        if front:
            self._float_front()

    def _ui_float_paint(self) -> None:
        """窗口标题栏跟着面板的深浅色。"""
        w = self._float_win
        if w is None:
            return
        app_doc, _, bg_hex = build_guardline_cage_appearance(self._get_theme_state())
        r, g, b = _hex_to_rgb(bg_hex)
        if IS_MAC:
            import AppKit  # type: ignore
            dark = app_doc.get("mode") != "light"
            w.setAppearance_(AppKit.NSAppearance.appearanceNamed_("NSAppearanceNameDarkAqua" if dark else "NSAppearanceNameAqua"))
            w.setBackgroundColor_(AppKit.NSColor.colorWithSRGBRed_green_blue_alpha_(r / 255.0, g / 255.0, b / 255.0, 1.0))
            return
        import ctypes
        from System.Drawing import Color
        w.BackColor = Color.FromArgb(255, r, g, b)
        hwnd = ctypes.c_void_p(int(w.Handle.ToInt64()))
        for attr, val in ((20, int(app_doc.get("mode") != "light")), (35, r | g << 8 | b << 16)):  # 深色标题栏；Win11 还能直接指定颜色
            v = ctypes.c_int(val)
            ctypes.windll.dwmapi.DwmSetWindowAttribute(hwnd, attr, ctypes.byref(v), 4)

    def _float_front(self) -> None:
        """收回后把面板带到最前面。"""
        try:
            self._panel_front()
        except Exception:
            pass

    # ---- Mac ----
    def _ui_float_open_mac(self) -> None:
        import AppKit  # type: ignore
        w = self._float_win
        if w is None:
            mask = (
                AppKit.NSTitledWindowMask
                | AppKit.NSClosableWindowMask
                | AppKit.NSMiniaturizableWindowMask
                | AppKit.NSResizableWindowMask
            )
            w = AppKit.NSWindow.alloc().initWithContentRect_styleMask_backing_defer_(
                AppKit.NSMakeRect(140.0, 90.0, 1280.0, 840.0), mask, AppKit.NSBackingStoreBuffered, False
            )
            w.setReleasedWhenClosed_(False)
            w.setTitle_(TITLE)
            w.setMinSize_(AppKit.NSSize(float(MIN_W), float(MIN_H)))
            w.setCollectionBehavior_(1 << 7)  # 绿色按钮可以全屏
            w.center()
            w.setFrameAutosaveName_("GuardlineVMWindow")
            w.setDelegate_(self._mac_delegate)
            self._float_win = w
        self._ui_float_paint()
        host, box = self._host_panel, w.contentView()
        host.removeFromSuperview()
        host.setAutoresizingMask_(AppKit.NSViewWidthSizable | AppKit.NSViewHeightSizable)
        host.setFrame_(box.bounds())
        host.setHidden_(False)
        box.addSubview_(host)
        if self._wv is not None:
            self._wv.setFrame_(host.bounds())
        w.makeKeyAndOrderFront_(None)
        w.makeFirstResponder_(self._wv)
        AppKit.NSApplication.sharedApplication().activateIgnoringOtherApps_(True)

    def _ui_float_close_mac(self, front: bool) -> None:
        w = self._float_win
        if int(w.styleMask()) & (1 << 14):  # 全屏时先退出全屏，等动画结束再收回
            self._float_full = "front" if front else "quiet"
            w.toggleFullScreen_(None)
            return
        self._floating = False
        host = self._host_panel
        host.setHidden_(True)
        host.removeFromSuperview()
        host.setAutoresizingMask_(0)
        self._main_win.native.contentView().addSubview_(host)
        w.orderOut_(None)
        self._mac_apply_bounds()
        self._float_changed()
        if front:
            self._float_front()

    def _on_mac_left_fullscreen(self) -> None:
        how, self._float_full = self._float_full, None
        if how:
            self._ui_float_close(front=how == "front")
