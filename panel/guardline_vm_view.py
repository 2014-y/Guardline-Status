"""画面嵌入：把工作台放进面板窗口，处理文件、剪贴板等请求。"""
from __future__ import annotations

import json
import os
import re
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

from isolation_data import plain_err
from guardline_vm_common import (
    IS_MAC,
    IS_WIN,
    _ensure_cage_private_dir,
    _write_cage_private_json,
)
from guardline_vm_clip import CLIP_ACTIONS, VMClipMixin
from guardline_vm_skin import build_skin_script
from guardline_vm_theme import _hex_to_rgb, build_guardline_cage_appearance


_MAC_CAGE_DELEGATE_CLS = None


def _own_name(name) -> str:
    """导出文件的默认名字统一用 guardline 开头。"""
    return re.sub(r"(?i)(claude-)?cage", "guardline", Path(str(name)).name)


# 把配色存进虚拟机（里面的桌面和终端也会跟着变）
_APPEARANCE_SYNC_JS = r"""
(() => { try {
  const app = @@APP@@;
  try { localStorage.setItem('cage-appearance', JSON.stringify(app)); } catch (_) {}
  if (location.protocol !== 'http:' || location.hostname !== 'localhost') return;
  fetch('/api/client/context').then(r => r.ok ? r.json() : null).then(c => {
    if (c && c.mode === 'local' && c.connection_id) fetch('/api/appearance', { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Cage-Connection': c.connection_id }, body: JSON.stringify(app) }).catch(() => {});
  }).catch(() => {});
} catch (_) {} })();
"""


CAGE_BRIDGE_SCRIPT = r"""
(() => {
  if (window !== window.top || location.protocol !== 'http:' || location.hostname !== 'localhost') return;
  window.cageNativeIMEAvailable = true;
  const pending = new Map();
  const fileActions = new Set([
    'uploadHostFiles', 'chooseUploadFiles', 'clipboardSyncRead', 'clipboardSyncWrite',
    'saveBrowserDownload', 'browserDownloadAction', 'desktopFileAction', 'exportDiagnostics',
    'importTheme', 'exportTheme', 'saveRecoveryKey', 'shareLocalProject', 'chooseFolder',
  ]);
  chrome.webview.addEventListener('message', ({data}) => {
    const item = pending.get(data.id); if (!item) return;
    pending.delete(data.id); clearTimeout(item.timer);
    data.error ? item.reject(new Error(data.error)) : item.resolve(data.result);
  });
  const cage = {postMessage(request) { return new Promise((resolve, reject) => {
    const id = crypto.randomUUID();
    const timer = setTimeout(() => { pending.delete(id); reject(new Error('原生操作超时，请重试')); }, fileActions.has(request.action) ? 3600000 : 240000);
    pending.set(id, {resolve, reject, timer}); chrome.webview.postMessage({id, request});
  }); }};
  Object.defineProperty(window, 'webkit', {value: {messageHandlers: {cage}}, writable: false});
  window.addEventListener('keydown', (e) => {
    if (e.key === 'F11') {
      e.preventDefault();
      e.stopPropagation();
      chrome.webview.postMessage({id: '', request: {action: 'togglePanelFullscreen'}});
    }
  }, true);
})();
"""


CAGE_MAC_BRIDGE_SCRIPT = r"""
(() => {
  if (window !== window.top || location.protocol !== 'http:' || location.hostname !== 'localhost') return;
  window.cageNativeIMEAvailable = true;
  const rawHandler = window.webkit && window.webkit.messageHandlers && window.webkit.messageHandlers.glCage;
  if (!rawHandler) return;
  const glPost = (obj) => {
    try { rawHandler.postMessage(JSON.stringify(obj)); } catch (_) {}
  };
  const pending = new Map();
  const fileActions = new Set([
    'uploadHostFiles', 'chooseUploadFiles', 'clipboardSyncRead', 'clipboardSyncWrite',
    'saveBrowserDownload', 'browserDownloadAction', 'desktopFileAction', 'exportDiagnostics',
    'importTheme', 'exportTheme', 'saveRecoveryKey', 'shareLocalProject', 'chooseFolder',
  ]);
  window.__glCageReply = (data) => {
    if (!data || !data.id) return;
    const item = pending.get(data.id); if (!item) return;
    pending.delete(data.id); clearTimeout(item.timer);
    data.error ? item.reject(new Error(data.error)) : item.resolve(data.result);
  };
  const cage = {postMessage(request) { return new Promise((resolve, reject) => {
    const id = (typeof crypto !== 'undefined' && crypto.randomUUID)
      ? crypto.randomUUID()
      : (Date.now().toString(36) + '-' + Math.random().toString(36).slice(2));
    const timer = setTimeout(() => { pending.delete(id); reject(new Error('原生操作超时，请重试')); }, fileActions.has(request.action) ? 3600000 : 240000);
    pending.set(id, {resolve, reject, timer});
    glPost({id, request});
  }); }};
  try {
    Object.defineProperty(window.webkit.messageHandlers, 'cage', {value: cage, configurable: true});
  } catch (_) {
    try { Object.defineProperty(window, 'webkit', {value: {messageHandlers: {cage}}, configurable: true}); } catch (_2) {}
  }
  window.addEventListener('keydown', (e) => {
    if (e.key === 'F11') {
      e.preventDefault();
      e.stopPropagation();
      glPost({id: '', request: {action: 'togglePanelFullscreen'}});
    }
  }, true);
})();
"""


def _get_mac_cage_delegate_cls():
    global _MAC_CAGE_DELEGATE_CLS
    if _MAC_CAGE_DELEGATE_CLS is not None:
        return _MAC_CAGE_DELEGATE_CLS
    import AppKit  # type: ignore
    from objc import super as objc_super  # type: ignore

    class _GLMacCageDelegate(AppKit.NSObject):
        def webViewWebContentProcessDidTerminate_(self, wv):
            # 系统收回了画面的网页进程：重新载入，否则画面一直空白
            print("[vm] 画面进程退出，重新载入")
            from PyObjCTools import AppHelper
            AppHelper.callLater(1.0, wv.reload)

        def initWithBridge_(self, bridge):
            self = objc_super(_GLMacCageDelegate, self).init()
            if self is None:
                return None
            self._bridge = bridge
            return self

        def userContentController_didReceiveScriptMessage_(self, controller, message):
            try:
                if str(message.name() or "") != "glCage":
                    return
                wv = message.webView()
                cur_url = str(wv.URL().absoluteString() or "") if (wv is not None and wv.URL() is not None) else ""
                if not self._bridge._is_workbench_uri(cur_url):
                    return
                raw_body = message.body()
                env = json.loads(str(raw_body)) if isinstance(raw_body, str) else dict(raw_body or {})
                self._bridge._dispatch_incoming_bridge_message(env)
            except Exception:
                pass

        def webView_didFinishNavigation_(self, webview, nav):
            try:
                self._bridge.sync_theme()
            except Exception:
                pass

        def webView_createWebViewWithConfiguration_forNavigationAction_windowFeatures_(self, webview, config, action, features):
            try:
                req = action.request()
                u = str(req.URL().absoluteString() or "") if (req is not None and req.URL() is not None) else ""
                if u.startswith(("https://", "http://")) and not self._bridge._is_workbench_uri(u):
                    subprocess.Popen(["open", u])
            except Exception:
                pass
            return None

        def windowShouldClose_(self, sender):
            try:
                self._bridge._ui_float_close()
            except Exception:
                pass
            return False

        def windowDidExitFullScreen_(self, note):
            try:
                self._bridge._on_mac_left_fullscreen()
            except Exception:
                pass

        def webView_decidePolicyForNavigationAction_decisionHandler_(self, webview, action, handler):
            try:
                req = action.request()
                u = str(req.URL().absoluteString() or "") if (req is not None and req.URL() is not None) else ""
                if u and not u.startswith("about:") and not self._bridge._is_workbench_uri(u):
                    if u.startswith(("https://", "http://")):
                        subprocess.Popen(["open", u])
                    handler(0)  # WKNavigationActionPolicyCancel
                    return
            except Exception:
                pass
            handler(1)  # WKNavigationActionPolicyAllow

    _MAC_CAGE_DELEGATE_CLS = _GLMacCageDelegate
    return _MAC_CAGE_DELEGATE_CLS


class VMViewMixin(VMClipMixin):
    """画面嵌入与工作台请求。"""

    def _get_theme_state(self, override: dict | None = None) -> dict:
        base = {}
        try:
            base = dict(self._theme_provider() or {})
        except Exception:
            base = {}
        if isinstance(override, dict):
            for k, v in override.items():
                if v is not None:
                    base[k] = v
        return base

    def sync_theme(self, override: dict | None = None) -> dict:
        """将主面板当前深浅主题、主题强调色、自定义背景色、字号与隐私打码状态实时同步至内置 Cage。"""
        st = self._get_theme_state(override)
        app_doc, css_vars, bg_hex = build_guardline_cage_appearance(st)
        prof_dir = self._config_path().parent
        try:
            _ensure_cage_private_dir(prof_dir)
            _write_cage_private_json(prof_dir / "appearance.json", app_doc)
        except Exception:
            pass

        if (IS_WIN or IS_MAC) and (self._host_panel is not None or self._wv is not None):
            r_c, g_c, b_c = _hex_to_rgb(bg_hex)
            js_code = self._skin_script(app_doc, css_vars)
            sync_js = js_code + _APPEARANCE_SYNC_JS.replace("@@APP@@", json.dumps(app_doc, ensure_ascii=False))

            def _apply_ui():
                try:
                    self._ui_float_paint()
                except Exception:
                    pass
                try:
                    if IS_WIN:
                        from System.Drawing import Color
                        col = Color.FromArgb(255, r_c, g_c, b_c)
                        if self._host_panel is not None and not self._host_panel.IsDisposed:
                            self._host_panel.BackColor = col
                        if self._wv is not None and not self._wv.IsDisposed:
                            self._wv.DefaultBackgroundColor = col
                            if self._wv_ready and self._wv.CoreWebView2 is not None:
                                self._wv.CoreWebView2.ExecuteScriptAsync(sync_js)
                    elif IS_MAC:
                        import AppKit  # type: ignore
                        ns_col = AppKit.NSColor.colorWithSRGBRed_green_blue_alpha_(r_c / 255.0, g_c / 255.0, b_c / 255.0, 1.0)
                        if self._host_panel is not None and self._host_panel.layer() is not None:
                            self._host_panel.layer().setBackgroundColor_(ns_col.CGColor())
                        if self._wv is not None:
                            self._wv.evaluateJavaScript_completionHandler_(sync_js, None)
                except Exception:
                    pass

            try:
                self._gui_invoke(_apply_ui)
            except Exception:
                pass
        return {"ok": True, "mode": app_doc["mode"], "surface": bg_hex, "accent": css_vars.get("--accent", "")}

    def _skin_script(self, app_doc=None, css_vars=None, *, boot: bool = False) -> str:
        if app_doc is None or css_vars is None:
            app_doc, css_vars, _ = build_guardline_cage_appearance(self._get_theme_state())
        return build_skin_script(css_vars, app_doc, boot=boot, floating=self._floating, pin=self._float_pin)

    def _run_workbench_js(self, js: str) -> None:
        """在工作台画面里执行一小段脚本（切换页面用）。"""
        def go():
            try:
                if IS_WIN and self._wv_ready and self._wv is not None and self._wv.CoreWebView2 is not None:
                    self._wv.CoreWebView2.ExecuteScriptAsync(js)
                elif IS_MAC and self._wv is not None:
                    self._wv.evaluateJavaScript_completionHandler_(js, None)
            except Exception:
                pass

        try:
            self._gui_invoke(go)
        except Exception:
            pass

    def _show_panel_notice(self, req: dict) -> None:
        """虚拟机里的任务提醒，直接显示在面板上。"""
        win = self._main_win
        text = " · ".join(t for t in (str(req.get(k) or "").strip() for k in ("title", "body")) if t)
        if win is None or not text:
            return
        text = re.sub(r"\bCage\b", "Guardline 虚拟机", text)[:160]
        js = f"window.toast && toast({json.dumps(text, ensure_ascii=False)}, 6000)"

        def push():
            try:
                win.evaluate_js(js)
            except Exception:
                pass

        threading.Thread(target=push, daemon=True).start()

    def pick_folder(self) -> str:
        """弹出选文件夹窗口，返回路径；取消返回空。"""
        box = {"v": ""}
        done = threading.Event()

        def go():
            try:
                box["v"] = str(self._handle_ui_bridge_action("chooseFolder", {}) or "")
            except Exception:
                pass
            finally:
                done.set()

        self._gui_invoke(go)
        done.wait(600)
        return box["v"]

    def _dialog_owner(self):
        """选文件之类的窗口要盖在用户正看着的那个窗口上面。"""
        if self._floating and self._float_win is not None:
            return self._float_win
        return self._main_win.native if self._main_win else None

    def bind_window(self, main_win) -> None:
        self._main_win = main_win

    def sync_bounds(self, visible: bool, x: float, y: float, w: float, h: float) -> dict:
        self._want_visible = bool(visible)
        fx, fy, fw, fh = float(x or 0), float(y or 0), float(w or 0), float(h or 0)
        if 0.02 < fw <= 1.05 and 0.02 < fh <= 1.05:
            self._last_bounds = (fx, fy, fw, fh)
            self._bounds_are_ratio = True
        elif fw > 20 and fh > 20:
            self._last_bounds = (fx, fy, fw, fh)
            self._bounds_are_ratio = False
        if IS_WIN and self._host_panel is not None:
            self._gui_invoke(self._ui_apply_bounds)
        elif IS_MAC and self._host_panel is not None:
            self._gui_invoke(self._mac_apply_bounds)
        return {"ok": True}

    # ---------------- WinForms Embedded WebView2 Hosting ----------------
    def _is_workbench_uri(self, uri_str: str) -> bool:
        try:
            u = urllib.parse.urlsplit(str(uri_str or ""))
            return u.scheme == "http" and u.hostname == "localhost" and int(u.port or 0) == self._expected_port
        except Exception:
            return False

    def _ui_hide_panel(self):
        self._ui_float_close()
        if IS_WIN and self._host_panel is not None:
            self._host_panel.Visible = False
        elif IS_MAC:
            if self._host_panel is not None:
                self._host_panel.setHidden_(True)

    @staticmethod
    def _mac_full_refresh(WebKit, cfg) -> None:
        """系统默认把网页画面限制在 60 帧；高刷屏上放开（老系统没有这个开关就跳过）。"""
        try:
            prefs = cfg.preferences()
            if not WebKit.WKPreferences.respondsToSelector_("_features") or not prefs.respondsToSelector_("_setEnabled:forFeature:"):
                return
            for f in WebKit.WKPreferences._features():
                if str(f.key()) == "PreferPageRenderingUpdatesNear60FPSEnabled":
                    prefs._setEnabled_forFeature_(False, f)
        except Exception:
            pass

    def _create_mac_wkwebview(self, frame_rect):
        import Foundation  # type: ignore
        import WebKit  # type: ignore
        cfg = WebKit.WKWebViewConfiguration.alloc().init()
        ucc = cfg.userContentController()
        if self._mac_delegate is None:
            cls = _get_mac_cage_delegate_cls()
            self._mac_delegate = cls.alloc().initWithBridge_(self)
        ucc.addScriptMessageHandler_name_(self._mac_delegate, "glCage")
        inj_time = getattr(WebKit, "WKUserScriptInjectionTimeAtDocumentStart", 0)
        us = WebKit.WKUserScript.alloc().initWithSource_injectionTime_forMainFrameOnly_(
            CAGE_MAC_BRIDGE_SCRIPT, inj_time, True
        )
        ucc.addUserScript_(us)
        skin = WebKit.WKUserScript.alloc().initWithSource_injectionTime_forMainFrameOnly_(
            self._skin_script(boot=True), inj_time, True
        )
        ucc.addUserScript_(skin)
        self._mac_full_refresh(WebKit, cfg)
        wv = WebKit.WKWebView.alloc().initWithFrame_configuration_(frame_rect, cfg)
        wv.setUIDelegate_(self._mac_delegate)
        wv.setNavigationDelegate_(self._mac_delegate)
        return wv, Foundation

    def _mac_apply_bounds(self):
        if self._floating or self._host_panel is None or self._main_win is None or not getattr(self._main_win, "native", None):
            return
        import AppKit  # type: ignore
        ns_win = self._main_win.native
        parent_view = ns_win.contentView()
        if parent_view is None:
            return
        pf = parent_view.bounds()
        cw, ch = float(pf.size.width), float(pf.size.height)
        bx, by, bw, bh = self._last_bounds
        if self._bounds_are_ratio:
            x = bx * cw
            y = by * ch
            w = bw * cw
            h = bh * ch
        else:
            x, y, w, h = float(bx), float(by), float(bw), float(bh)
        show = bool(self._want_visible and self._running and self._workbench_url and w > 40 and h > 40)
        if show:
            cocoa_y = y if parent_view.isFlipped() else max(0.0, ch - y - h)
            self._host_panel.setFrame_(AppKit.NSMakeRect(x, cocoa_y, w, h))
            if self._wv is not None:
                self._wv.setFrame_(AppKit.NSMakeRect(0.0, 0.0, w, h))
            if self._host_panel.isHidden():
                self._host_panel.setHidden_(False)
        else:
            if not self._host_panel.isHidden():
                self._host_panel.setHidden_(True)

    def _mac_mount_and_navigate(self, url: str):
        if self._main_win is None or not getattr(self._main_win, "native", None):
            return
        import AppKit  # type: ignore
        import Foundation  # type: ignore
        ns_win = self._main_win.native
        parent_view = ns_win.contentView()
        if parent_view is None:
            return
        self._pending_nav_url = url
        if self._host_panel is None:
            _, _, bg_hex = build_guardline_cage_appearance(self._get_theme_state())
            r_c, g_c, b_c = _hex_to_rgb(bg_hex)
            rect0 = AppKit.NSMakeRect(0.0, 0.0, 400.0, 300.0)
            container = AppKit.NSView.alloc().initWithFrame_(rect0)
            container.setWantsLayer_(True)
            ns_col = AppKit.NSColor.colorWithSRGBRed_green_blue_alpha_(r_c / 255.0, g_c / 255.0, b_c / 255.0, 1.0)
            if container.layer() is not None:
                container.layer().setBackgroundColor_(ns_col.CGColor())
            container.setHidden_(True)
            wv, _ = self._create_mac_wkwebview(rect0)
            wv.setAutoresizingMask_(AppKit.NSViewWidthSizable | AppKit.NSViewHeightSizable)
            container.addSubview_(wv)
            parent_view.addSubview_(container)
            self._host_panel = container
            self._wv = wv
            self._wv_ready = True
        ns_url = Foundation.NSURL.URLWithString_(url)
        if ns_url is not None and self._wv is not None:
            self._wv.loadRequest_(Foundation.NSURLRequest.requestWithURL_(ns_url))
        self._mac_apply_bounds()

    def _ui_apply_bounds(self):
        if self._floating or self._host_panel is None:
            return
        from System.Drawing import Rectangle
        bx, by, bw, bh = self._last_bounds
        if self._bounds_are_ratio and self._main_win is not None and getattr(self._main_win, "native", None):
            cs = self._main_win.native.ClientSize
            cw, ch = int(cs.Width), int(cs.Height)
            x = int(round(bx * cw))
            y = int(round(by * ch))
            w = int(round(bw * cw))
            h = int(round(bh * ch))
        else:
            x, y, w, h = int(round(bx)), int(round(by)), int(round(bw)), int(round(bh))
        show = bool(self._want_visible and self._running and self._workbench_url and w > 40 and h > 40)
        if show:
            self._host_panel.Bounds = Rectangle(x, y, w, h)
            if not self._host_panel.Visible:
                self._host_panel.Visible = True
            self._host_panel.BringToFront()
        else:
            if self._host_panel.Visible:
                self._host_panel.Visible = False

    def _ui_mount_and_navigate(self, url: str):
        if self._main_win is None or not getattr(self._main_win, "native", None):
            return
        form = self._main_win.native
        self._pending_nav_url = url

        if self._host_panel is None:
            from System.Windows.Forms import Panel
            from System.Drawing import Color

            _, _, bg_hex = build_guardline_cage_appearance(self._get_theme_state())
            r_c, g_c, b_c = _hex_to_rgb(bg_hex)
            bg_col = Color.FromArgb(255, r_c, g_c, b_c)

            pnl = Panel()
            pnl.BackColor = bg_col
            pnl.Visible = False
            form.Controls.Add(pnl)
            if not self._resize_hooked:
                self._resize_hooked = True
                form.Resize += lambda s, ev: self._ui_apply_bounds()
            self._host_panel = pnl
            self._ui_new_wv()
        elif self._wv_dead:
            self._wv_fails = []
            self._ui_new_wv()
        elif self._wv_ready and self._wv is not None and self._wv.CoreWebView2 is not None:
            self._wv.CoreWebView2.Navigate(url)

        self._ui_apply_bounds()

    def _ui_new_wv(self):
        """在画面区域里新建网页组件：第一次打开，或者上一个启动失败、中途退出之后。"""
        from System.Windows.Forms import DockStyle
        from Microsoft.Web.WebView2.WinForms import WebView2, CoreWebView2CreationProperties
        old, self._wv, self._wv_ready, self._wv_dead = self._wv, None, False, False
        if old is not None:
            try:
                self._host_panel.Controls.Remove(old)
                old.Dispose()
            except Exception:
                pass
        wv = WebView2()
        wv.Dock = DockStyle.Fill
        wv.DefaultBackgroundColor = self._host_panel.BackColor
        props = CoreWebView2CreationProperties()
        udf = (self._app_dir / "cage_webview2").resolve()
        udf.mkdir(parents=True, exist_ok=True)
        props.UserDataFolder = str(udf)
        wv.CreationProperties = props
        wv.CoreWebView2InitializationCompleted += self._on_wv_init_completed
        self._host_panel.Controls.Add(wv)
        self._wv = wv
        wv.EnsureCoreWebView2Async(None)

    def _ui_wv_lost(self, why: str):
        """画面组件启动失败或中途退出：自动重建，连着失败多次才报错。"""
        if self._closing or self._host_panel is None:
            return
        now = time.time()
        self._wv_ready = False
        self._wv_fails = [t for t in self._wv_fails if now - t < 120.0] + [now]
        n = len(self._wv_fails)
        print(f"[vm] 画面组件{why}（第 {n} 次）")
        if n > 8:
            self._wv_dead = True
            self._last_error = "虚拟机画面加载失败，请重启面板后重试。"
            return

        def again():
            if not self._closing and self._host_panel is not None and not self._wv_ready:
                self._ui_new_wv()

        t = threading.Timer(min(0.4 * 2 ** (n - 1), 10.0), lambda: self._gui_invoke(again))
        t.daemon = True
        t.start()

    def on_ui_rebuilt(self):
        """面板界面重新载入后回到首页，嵌在里面的画面要先收起来，等用户再打开虚拟机页面。"""
        self._want_visible = False
        (self._mac_apply_bounds if IS_MAC else self._ui_apply_bounds)()

    def _on_wv_init_completed(self, sender, e):
        try:
            if self._wv is None or not self._wv.Equals(sender):
                return  # 已经被换掉的旧组件
            if not e.IsSuccess or self._wv.CoreWebView2 is None:
                self._ui_wv_lost("启动失败")
                return
            core = self._wv.CoreWebView2

            def process_failed(_s, ev):
                kind = str(ev.ProcessFailedKind)
                if kind in ("BrowserProcessExited", "RenderProcessExited"):
                    self._gui_invoke(lambda: self._ui_wv_lost(f"退出 {kind}"))

            core.ProcessFailed += process_failed
            s = core.Settings
            s.AreDefaultContextMenusEnabled = False
            s.IsStatusBarEnabled = False
            s.IsPasswordAutosaveEnabled = False
            s.IsGeneralAutofillEnabled = False
            core.NewWindowRequested += self._on_wv_new_window
            core.NavigationStarting += self._on_wv_nav_starting
            core.NavigationCompleted += self._on_wv_nav_completed
            core.WebMessageReceived += self._on_wv_message
            core.AddScriptToExecuteOnDocumentCreatedAsync(CAGE_BRIDGE_SCRIPT)
            core.AddScriptToExecuteOnDocumentCreatedAsync(self._skin_script(boot=True))
            self._wv_ready = True
            if self._pending_nav_url:
                core.Navigate(self._pending_nav_url)
            self._ui_apply_bounds()
        except Exception as ex:
            self._last_error = f"虚拟机画面加载失败：{plain_err(ex)}"

    def _on_wv_new_window(self, sender, e):
        try:
            e.Handled = True
            uri = str(getattr(e, "Uri", "") or "")
            if uri.startswith(("https://", "http://")) and not self._is_workbench_uri(uri):
                os.startfile(uri)
        except Exception:
            pass

    def _on_wv_nav_starting(self, sender, e):
        try:
            uri = str(getattr(e, "Uri", "") or "")
            if uri and not uri.startswith("about:") and not self._is_workbench_uri(uri):
                e.Cancel = True
        except Exception:
            pass

    def _on_wv_nav_completed(self, sender, e):
        try:
            self.sync_theme()
        except Exception:
            pass

    def _post_reply(self, msg_id: str, result=None, error: str = ""):
        if not msg_id or self._wv is None:
            return
        payload = {"id": msg_id, "error": error} if error else {"id": msg_id, "result": result}
        raw = json.dumps(payload, ensure_ascii=False)
        def _send():
            try:
                if IS_WIN:
                    if self._wv is not None and not self._wv.IsDisposed and self._wv.CoreWebView2 is not None:
                        self._wv.CoreWebView2.PostWebMessageAsJson(raw)
                elif IS_MAC:
                    js = f"window.__glCageReply && window.__glCageReply({raw});"
                    self._wv.evaluateJavaScript_completionHandler_(js, None)
            except Exception:
                pass
        self._gui_invoke(_send)

    def _remember_files(self, paths: list[str]) -> dict:
        if not paths or len(paths) > 100:
            raise ValueError("请选择 1 至 100 个文件")
        clean: list[str] = []
        for p in paths:
            fp = Path(p)
            if not fp.is_file():
                raise ValueError("请选择普通本机文件")
            clean.append(str(fp))
        now = time.time()
        expired = [k for k, (_, exp) in self._file_selections.items() if exp <= now]
        for k in expired:
            self._file_selections.pop(k, None)
        sel_id = str(uuid.uuid4())
        self._file_selections[sel_id] = (clean, now + 600.0)
        return {"fileSelection": sel_id, "count": len(clean)}

    def _dispatch_incoming_bridge_message(self, env: dict):
        try:
            msg_id = str(env.get("id") or "")
            req = env.get("request") or {}
            act = str(req.get("action") or "")
            if act in ("glFloatDock", "glFloatPin"):
                self._on_float_action(act)
                return
            if act == "togglePanelFullscreen":
                if self._floating:
                    self._gui_invoke(self._ui_float_fullscreen)
                elif self._main_win is not None:
                    try:
                        self._main_win.evaluate_js("if(window.toggleCageFullscreen) window.toggleCageFullscreen();")
                    except Exception:
                        pass
                if msg_id:
                    self._post_reply(msg_id, result=True)
                return
            if act == "glApi":
                self._on_page_reply(req)
                return
            if act == "glState":
                self._on_nav_state(req.get("state"))
                return
            if act == "glFps":
                self._on_frame_rate(req)
                return
            if act == "glNote":
                print(f"[vm] {time.strftime('%Y-%m-%d %H:%M:%S')} {str(req.get('note') or '')[:40]} {str(req.get('how') or '')[:20]} #{int(req.get('n') or 0)}")
                return
            if not msg_id:
                return
        except Exception:
            return

        # Fast UI-thread actions (dialogs & clipboard)
        if act in ("chooseFolder", "chooseUploadFiles", "clipboardRead", "clipboardWrite", "importTheme", "exportTheme", "saveRecoveryKey"):
            try:
                res = self._handle_ui_bridge_action(act, req)
                self._post_reply(msg_id, result=res)
            except Exception as ex:
                self._post_reply(msg_id, error=plain_err(ex))
            return

        # Background CLI / control actions
        threading.Thread(target=self._handle_bg_bridge_action, args=(msg_id, act, req), daemon=True).start()

    def _on_wv_message(self, sender, e):
        try:
            src = str(getattr(e, "Source", "") or "")
            if not self._is_workbench_uri(src):
                return
            env = json.loads(str(e.WebMessageAsJson))
        except Exception:
            return
        self._dispatch_incoming_bridge_message(env)

    def _handle_ui_bridge_action(self, act: str, req: dict):
        if IS_MAC:
            import AppKit  # type: ignore
            if act == "chooseFolder":
                dlg = AppKit.NSOpenPanel.openPanel()
                purpose = str(req.get("purpose") or "")
                dlg.setMessage_("请选择用于保存镜像和虚拟磁盘的空文件夹。" if purpose == "environmentStorage" else "仅此文件夹会与 Guardline 虚拟机共享，请选择项目目录。")
                dlg.setCanChooseDirectories_(True)
                dlg.setCanChooseFiles_(False)
                dlg.setCanCreateDirectories_(True)
                dlg.setAllowsMultipleSelection_(False)
                return str(dlg.URL().path()) if (dlg.runModal() == 1 and dlg.URL() is not None) else ""
            if act == "chooseUploadFiles":
                dlg = AppKit.NSOpenPanel.openPanel()
                dlg.setMessage_("选择要上传到 Guardline 虚拟机的本机文件")
                dlg.setCanChooseFiles_(True)
                dlg.setCanChooseDirectories_(False)
                dlg.setAllowsMultipleSelection_(bool(req.get("multiple")))
                if dlg.runModal() != 1:
                    return {"canceled": True}
                return self._remember_files([str(u.path()) for u in (dlg.URLs() or []) if u is not None])
            if act == "clipboardRead":
                pb = AppKit.NSPasteboard.generalPasteboard()
                s = pb.stringForType_(AppKit.NSPasteboardTypeString)
                return str(s) if s is not None else ""
            if act == "clipboardWrite":
                txt = str(req.get("text") or "")
                pb = AppKit.NSPasteboard.generalPasteboard()
                pb.clearContents()
                if txt:
                    pb.setString_forType_(txt, AppKit.NSPasteboardTypeString)
                return True
            if act == "importTheme":
                dlg = AppKit.NSOpenPanel.openPanel()
                dlg.setMessage_("导入 Guardline 虚拟机主题 (.json)")
                dlg.setCanChooseFiles_(True)
                dlg.setCanChooseDirectories_(False)
                dlg.setAllowsMultipleSelection_(False)
                if dlg.runModal() != 1 or dlg.URL() is None:
                    return ""
                return Path(str(dlg.URL().path())).read_text("utf-8")
            if act == "exportTheme":
                txt = str(req.get("text") or "")
                dlg = AppKit.NSSavePanel.savePanel()
                dlg.setTitle_("导出主题")
                dlg.setNameFieldStringValue_(_own_name(req.get("filename") or "guardline-theme.json"))
                if dlg.runModal() != 1 or dlg.URL() is None:
                    return False
                Path(str(dlg.URL().path())).write_text(txt, encoding="utf-8")
                return True
            if act == "saveRecoveryKey":
                key = str(req.get("key") or "")
                dlg = AppKit.NSSavePanel.savePanel()
                dlg.setTitle_("保存账户恢复密钥")
                dlg.setNameFieldStringValue_("账户恢复密钥.txt")
                if dlg.runModal() != 1 or dlg.URL() is None:
                    return False
                Path(str(dlg.URL().path())).write_text(key + "\n", encoding="utf-8")
                return True
            return True

        from System.Windows.Forms import FolderBrowserDialog, OpenFileDialog, SaveFileDialog, DialogResult, Clipboard
        form = self._dialog_owner()

        if act == "chooseFolder":
            dlg = FolderBrowserDialog()
            purpose = str(req.get("purpose") or "")
            dlg.Description = "请选择用于保存镜像和虚拟磁盘的空文件夹。" if purpose == "environmentStorage" else "仅此文件夹会与 Guardline 虚拟机共享，请选择项目目录。"
            dlg.UseDescriptionForTitle = True
            dlg.ShowNewFolderButton = True
            return str(dlg.SelectedPath) if dlg.ShowDialog(form) == DialogResult.OK else ""

        if act == "chooseUploadFiles":
            dlg = OpenFileDialog()
            dlg.Title = "选择要上传到 Guardline 虚拟机的本机文件"
            dlg.Multiselect = bool(req.get("multiple"))
            dlg.CheckFileExists = True
            if dlg.ShowDialog(form) != DialogResult.OK:
                return {"canceled": True}
            return self._remember_files([str(x) for x in dlg.FileNames])

        if act == "clipboardRead":
            return str(Clipboard.GetText() or "") if Clipboard.ContainsText() else ""

        if act == "clipboardWrite":
            txt = str(req.get("text") or "")
            if txt:
                Clipboard.SetText(txt)
            else:
                Clipboard.Clear()
            return True

        if act == "importTheme":
            dlg = OpenFileDialog()
            dlg.Filter = "Guardline 虚拟机主题 (*.json)|*.json"
            dlg.Title = "导入主题"
            if dlg.ShowDialog(form) != DialogResult.OK:
                return ""
            return Path(str(dlg.FileName)).read_text("utf-8")

        if act == "exportTheme":
            txt = str(req.get("text") or "")
            dlg = SaveFileDialog()
            dlg.Filter = "Guardline 虚拟机主题 (*.json)|*.json"
            dlg.Title = "导出主题"
            dlg.FileName = _own_name(req.get("filename") or "guardline-theme.json")
            if dlg.ShowDialog(form) != DialogResult.OK:
                return False
            Path(str(dlg.FileName)).write_text(txt, encoding="utf-8")
            return True

        if act == "saveRecoveryKey":
            key = str(req.get("key") or "")
            dlg = SaveFileDialog()
            dlg.Filter = "文本文件 (*.txt)|*.txt"
            dlg.Title = "保存账户恢复密钥"
            dlg.FileName = "账户恢复密钥.txt"
            if dlg.ShowDialog(form) != DialogResult.OK:
                return False
            Path(str(dlg.FileName)).write_text(key + "\n", encoding="utf-8")
            return True

        return True

    def _handle_bg_bridge_action(self, msg_id: str, act: str, req: dict):
        try:
            if act == "workbenchReady":
                self._post_reply(msg_id, result=True)
                try:
                    self.sync_theme()
                except Exception:
                    pass
                return
            if act in CLIP_ACTIONS:
                self._post_reply(msg_id, result=self._clip_action(act, req))
                return
            if act == "appearance" or act == "refreshLanguage" or act == "focusWindow":
                self._post_reply(msg_id, result=True)
                return
            if act == "accountDevice":
                self._post_reply(msg_id, result={"supported": False})
                return
            if act in ("notificationStatus", "requestNotificationPermission"):
                self._post_reply(msg_id, result={"supported": True, "permission": "authorized", "canOpenSettings": True, "sound": False})
                return
            if act == "showNotification":
                self._show_panel_notice(req)
                self._post_reply(msg_id, result={"delivered": True, "permission": "authorized"})
                return
            if act == "appUpdate":
                op = str(req.get("operation") or "status").strip()
                res_up = self._handle_app_update_action(op)
                self._post_reply(msg_id, result=res_up)
                return
            if act == "remoteInput":
                ret_focus = bool(req.get("returnFocus"))
                self._post_reply(msg_id, result={"returnedFocus": True} if ret_focus else True)
                return
            if act == "appReference":
                self._post_reply(msg_id, result=True)  # 不再跳转到外部网站
                return
            if act == "refreshSession":
                rc, doc, err = self._run_cage_json(["desktop", "--json"], timeout=45.0)
                if rc != 0 or not doc.get("url"):
                    raise RuntimeError(str(doc.get("message") or err or "会话刷新失败"))
                self._workbench_url = str(doc["url"])
                u = urllib.parse.urlsplit(self._workbench_url)
                if u.port:
                    self._expected_port = int(u.port)
                self._post_reply(msg_id, result={"url": self._workbench_url})
                return
            if act == "reconnect":
                self.start_embedded(boot=False)  # 页面自己重连，不是用户点的：只接回画面，不开机
                self._post_reply(msg_id, result=True)
                return
            if act == "uploadHostFiles":
                target = str(req.get("target") or "")
                uid = str(req.get("id") or "")
                sel = str(req.get("selection") or "")
                conn = str(req.get("connection_id") or "local") or "local"
                ent = self._file_selections.pop(sel, None)
                if not ent or ent[1] <= time.time():
                    raise RuntimeError("文件选择已过期，请重新选择文件")
                rc, doc, err = self._run_cage_json(["upload-files", "--json", "--connection", conn, target, uid, *ent[0]], timeout=600.0)
                if rc != 0:
                    raise RuntimeError(str(doc.get("message") or err or "上传文件失败"))
                self._post_reply(msg_id, result=doc)
                return
            if act in ("saveBrowserDownload", "browserDownloadAction"):
                did = str(req.get("id") or "")
                op = "save" if act == "saveBrowserDownload" else str(req.get("operation") or "")
                conn = str(req.get("connection_id") or "local") or "local"
                args = ["browser-file", "--json", "--connection", conn, op, did]
                if op == "save":
                    fname = re.sub(r'[<>:"/\\|?*]', "_", Path(str(req.get("name") or "download")).name)
                    chosen_holder: list[str] = []
                    done_evt = threading.Event()
                    def _pick_save():
                        try:
                            if IS_MAC:
                                import AppKit  # type: ignore
                                dlg = AppKit.NSSavePanel.savePanel()
                                dlg.setTitle_("将下载另存为到本机")
                                dlg.setNameFieldStringValue_(fname)
                                if dlg.runModal() == 1 and dlg.URL() is not None:
                                    chosen_holder.append(str(dlg.URL().path()))
                            else:
                                from System.Windows.Forms import SaveFileDialog, DialogResult
                                dlg = SaveFileDialog()
                                dlg.Title = "将下载另存为到本机"
                                dlg.FileName = fname
                                dlg.OverwritePrompt = True
                                if dlg.ShowDialog(self._dialog_owner()) == DialogResult.OK:
                                    chosen_holder.append(str(dlg.FileName))
                        finally:
                            done_evt.set()
                    self._gui_invoke(_pick_save)
                    done_evt.wait(300.0)
                    if not chosen_holder:
                        self._post_reply(msg_id, result={"canceled": True})
                        return
                    args.append(chosen_holder[0])
                rc, doc, err = self._run_cage_json(args, timeout=600.0)
                if rc != 0:
                    raise RuntimeError(str(doc.get("message") or err or "下载文件操作失败"))
                self._post_reply(msg_id, result=doc)
                return
            if act == "desktopFileAction":
                fid = str(req.get("id") or "")
                conn = str(req.get("connection_id") or "local") or "local"
                rc, doc, err = self._run_cage_json(["desktop-file", "--json", "--connection", conn, fid], timeout=300.0)
                if rc != 0:
                    raise RuntimeError(str(doc.get("message") or err or "打开本机文件失败"))
                self._post_reply(msg_id, result=doc)
                return
            if act == "exportDiagnostics":
                conn = str(req.get("connection_id") or "local") or "local"
                chosen_holder = []
                done_evt = threading.Event()
                def _pick_diag():
                    try:
                        if IS_MAC:
                            import AppKit  # type: ignore
                            dlg = AppKit.NSSavePanel.savePanel()
                            dlg.setTitle_("导出 Guardline 虚拟机诊断包")
                            dlg.setNameFieldStringValue_("guardline-diagnostics.zip")
                            if dlg.runModal() == 1 and dlg.URL() is not None:
                                chosen_holder.append(str(dlg.URL().path()))
                        else:
                            from System.Windows.Forms import SaveFileDialog, DialogResult
                            dlg = SaveFileDialog()
                            dlg.Title = "导出 Guardline 虚拟机诊断包"
                            dlg.Filter = "诊断包 (*.zip)|*.zip"
                            dlg.FileName = "guardline-diagnostics.zip"
                            if dlg.ShowDialog(self._dialog_owner()) == DialogResult.OK:
                                chosen_holder.append(str(dlg.FileName))
                    finally:
                        done_evt.set()
                self._gui_invoke(_pick_diag)
                done_evt.wait(300.0)
                if not chosen_holder:
                    self._post_reply(msg_id, result={"canceled": True})
                    return
                rc, doc, err = self._run_cage_json(["diagnostics", "--json", "--connection", conn, chosen_holder[0]], timeout=90.0)
                if rc != 0:
                    raise RuntimeError(str(doc.get("message") or err or "导出诊断包失败"))
                self._post_reply(msg_id, result=doc)
                return
            if act == "quitNow":
                self.stop_all()
                self._post_reply(msg_id, result=True)
                return
            if act == "openNotificationSettings":
                if IS_WIN:
                    os.startfile("ms-settings:notifications")
                else:
                    subprocess.Popen(["open", "x-apple.systempreferences:com.apple.Notifications-Settings.extension"])
                self._post_reply(msg_id, result=True)
                return
            # 没做的功能要如实说，不能回“成功”（以前剪贴板就是这样悄悄失效的）
            self._post_reply(msg_id, error="该功能在面板中暂不可用")
        except Exception as ex:
            self._post_reply(msg_id, error=plain_err(ex))

    def _core_semver(self) -> str:
        root = self._find_or_unpack_engine(allow_unpack=False)
        raw = self._controller_ver or "0.2.8"
        if root and (root / "version.txt").is_file():
            try:
                vtxt = (root / "version.txt").read_text("utf-8", "replace").strip()
                if vtxt:
                    raw = vtxt.split("-gl", 1)[0].strip() or raw
            except Exception:
                pass
        return raw

    def _handle_app_update_action(self, operation: str) -> dict:
        """工作台里的更新请求一律不联网、不下载：虚拟机组件只随 Guardline 面板一起更新。"""
        return {"phase": "current", "currentVersion": self._core_semver(), "message": "随 Guardline 面板一起更新"}
