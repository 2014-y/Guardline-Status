"""界面自恢复（只用于 Windows）。

窗口里的界面由 Edge WebView2 组件绘制。组件启动失败，或用到一半进程退出时，pywebview 只记一行日志，
窗口从此就是一块纯色。这里接管这几种情况：自动重建组件并重新载入界面；还没恢复时在窗口里显示文字说明。

用法：在 webview.start 之前调用 install()。
"""
from __future__ import annotations

import ctypes
import os
import shutil
import tempfile
import threading
import time
import uuid

RETRY_DELAYS = (0.3, 1.0, 2.0, 4.0, 8.0, 15.0)   # 第几次失败后等多久再重建；之后一直按最后一个间隔重试
FAIL_WINDOW = 120.0                               # 只统计最近这段时间内的失败
NOTICE_AFTER = 4.0                                # 这么久还没显示出界面，就先显示文字
STALL_AFTER = (40.0, 60.0, 90.0)                  # 既不成功也不报错，等这么久按失败处理

STATS = {"fails": 0, "last": ""}                    # 本次运行里界面组件出过几次问题，给修复中心看

TEXT_WAIT = "界面正在加载，请稍候"
TEXT_RETRY = "界面正在恢复，请稍候"
TEXT_STUCK = ("界面组件暂时无法启动，正在自动重试\n\n"
              "如果长时间没有恢复，请重新启动电脑；\n仍然无效时，请修复 Microsoft Edge WebView2 运行时")


def _log(*a):
    print("[webview]", time.strftime("%Y-%m-%d %H:%M:%S"), *a, flush=True)


def _on_ui(form, fn):
    """在界面线程上执行；窗口已经关闭就什么也不做。"""
    from System import Action

    def run():
        try:
            if not (form.IsDisposed or form.Disposing):
                fn()
        except Exception as e:
            _log("界面线程:", repr(e)[:300])

    try:
        if form.IsDisposed or form.Disposing or not form.IsHandleCreated:
            return
        form.BeginInvoke(Action(run))
    except Exception:
        pass


def _later(sec, form, fn):
    t = threading.Timer(sec, lambda: _on_ui(form, fn))
    t.daemon = True
    t.start()


def _state(browser) -> dict:
    """每个窗口一份，重建组件之后接着用。"""
    w = browser.pywebview_window
    st = getattr(w, "_gl_view", None)
    if st is None:
        st = {"fails": [], "label": None, "stall": 0, "tmp": None, "n": 0}
        w._gl_view = st
    return st


def _is_current(browser) -> bool:
    return not browser._gl_gone and getattr(browser.form, "browser", None) is browser


# ---- 文字说明 ----
def _show_note(browser, text):
    from System.Drawing import Color, ContentAlignment, Font
    from System.Windows.Forms import DockStyle, Label
    st, form = _state(browser), browser.form
    lb = st["label"]
    if lb is None or lb.IsDisposed:
        h = (browser.pywebview_window.background_color or "#000000").lstrip("#")
        r, g, b = (int(h[i:i + 2], 16) for i in (0, 2, 4))
        lb = Label()
        lb.Dock = DockStyle.Fill
        lb.AutoSize = False
        lb.TextAlign = ContentAlignment.MiddleCenter
        lb.BackColor = Color.FromArgb(255, r, g, b)
        lb.ForeColor = Color.FromArgb(255, 60, 60, 67) if (r * 299 + g * 587 + b * 114) > 128000 else Color.FromArgb(255, 200, 200, 206)
        lb.Font = Font("Microsoft YaHei UI", 11.0)

        def drag(_s, _e):   # 窗口没有标题栏，按住文字区域也能拖动
            u32 = ctypes.windll.user32
            u32.ReleaseCapture()
            u32.SendMessageW(ctypes.c_void_p(int(form.Handle.ToInt64())), 0xA1, ctypes.c_void_p(2), None)

        lb.MouseDown += drag
        st["label"] = lb
        form.Controls.Add(lb)
    lb.Text = text
    lb.BringToFront()


def _hide_note(browser):
    st = _state(browser)
    lb, st["label"] = st["label"], None
    if lb is not None:
        if browser.form.Controls.Contains(lb):
            browser.form.Controls.Remove(lb)
        lb.Dispose()


# ---- 组件用的临时目录 ----
TMP_PREFIX = "gl-ui-"


def _bases():
    out = [tempfile.gettempdir()]
    lad = os.environ.get("LOCALAPPDATA")
    if lad:
        out.append(os.path.join(lad, "RouterPanel", "ui-temp"))
    return out


def _new_folder(n):
    """只起名字，不建目录，由组件自己建。
    不能用 tempfile.mkdtemp：它把权限收紧到当前身份，面板以管理员身份运行时，降权运行的组件读写不了，永远启动不了。
    两个位置轮换，其中一个不能写时另一个还能用。"""
    b = _bases()
    return os.path.join(b[n % len(b)], TMP_PREFIX + uuid.uuid4().hex[:10])


def _clean_old():
    """清掉以前没删干净的临时目录；一天以内的可能还在用，不动。"""
    for base in _bases():
        try:
            names = [x for x in os.listdir(base) if x.startswith(TMP_PREFIX)]
        except OSError:
            continue
        for x in names:
            p = os.path.join(base, x)
            try:
                if time.time() - os.path.getmtime(p) > 86400:
                    shutil.rmtree(p, ignore_errors=True)
            except OSError:
                pass


# ---- 失败与重建 ----
def _fail(browser, why):
    """只在界面线程上调用。同一个组件只处理一次。"""
    if browser._gl_failing or not _is_current(browser):
        return
    browser._gl_failing = True
    st, now = _state(browser), time.monotonic()
    st["fails"] = [t for t in st["fails"] if now - t < FAIL_WINDOW] + [now]
    n = len(st["fails"])
    STATS["fails"] += 1
    STATS["last"] = str(why)[:200]
    delay = RETRY_DELAYS[min(n, len(RETRY_DELAYS)) - 1]
    _log(f"{why}；{delay} 秒后重建界面（第 {n} 次）")
    _show_note(browser, TEXT_STUCK if n >= 4 else TEXT_RETRY)
    _later(delay, browser.form, lambda: _rebuild(browser))


def _rebuild(old):
    if not _is_current(old):
        return
    from webview import _state as wv_state
    form, win, st = old.form, old.pywebview_window, _state(old)
    old._gl_gone = True
    folder, stale = old.user_data_folder, st["tmp"]
    if wv_state.get("private_mode", True):
        # 换一个新的临时目录：旧目录可能还被没退干净的组件进程占着
        folder = st["tmp"] = _new_folder(st["n"])
        st["n"] += 1
    if win.real_url and old.url:
        win.real_url = old.url
    idx = form.Controls.GetChildIndex(old.webview, False)
    try:
        new = type(old)(form, win, folder)
    except Exception as e:
        old._gl_gone, old._gl_failing = False, False
        _fail(old, f"重建界面出错：{e!r}"[:300])
        return
    form.browser, form.webview = new, new.webview
    if idx >= 0:
        form.Controls.SetChildIndex(new.webview, idx)   # 保持原来的前后次序，不盖住虚拟机画面
    try:
        form.Controls.Remove(old.webview)
        old.webview.Dispose()
    except Exception as e:
        _log("释放旧组件:", repr(e)[:200])
    if st["label"] is not None:
        st["label"].BringToFront()
    if stale:
        t = threading.Timer(6.0, lambda: shutil.rmtree(stale, ignore_errors=True))
        t.daemon = True
        t.start()
    hook = getattr(win, "_gl_on_rebuild", None)
    if hook is not None:
        hook()


def install() -> bool:
    try:
        import webview.platforms.edgechromium as ec
    except Exception as e:
        _log("界面自恢复没有启用:", repr(e)[:200])
        return False
    cls = ec.EdgeChrome
    if getattr(cls, "_gl_guard", False):
        return True
    init0, ready0, nav0 = cls.__init__, cls.on_webview_ready, cls.on_navigation_completed

    def __init__(self, form, window, cache_dir):
        self._gl_ok = self._gl_gone = self._gl_failing = False
        self.pywebview_window = window
        st = _state(self)
        init0(self, form, window, cache_dir)

        def notice():
            if _is_current(self) and not self._gl_ok and not self._gl_failing and st["label"] is None:
                _show_note(self, TEXT_WAIT)

        def stalled():
            if _is_current(self) and not self._gl_ok and not self._gl_failing:
                st["stall"] += 1
                _fail(self, "界面组件没有响应")

        _later(NOTICE_AFTER, form, notice)
        _later(STALL_AFTER[min(st["stall"], len(STALL_AFTER) - 1)], form, stalled)

    def on_webview_ready(self, sender, args):
        if self._gl_gone:
            return
        if not args.IsSuccess:
            why = "界面组件启动失败：" + " ".join(str(args.InitializationException).split())[:160]
            _on_ui(self.form, lambda: _fail(self, why))   # 找不到运行时会在构造途中就报失败，等窗口建好再处理
            return
        try:
            sender.CoreWebView2.ProcessFailed += lambda _s, e: on_process_failed(self, e)
            ready0(self, sender, args)
        except Exception as e:
            why = f"界面组件初始化出错：{e!r}"[:300]
            _on_ui(self.form, lambda: _fail(self, why))

    def on_process_failed(self, e):
        kind = str(e.ProcessFailedKind)
        if kind in ("BrowserProcessExited", "RenderProcessExited"):
            _on_ui(self.form, lambda: _fail(self, f"界面组件进程退出：{kind}"))   # 不能在它自己的事件里释放它
        else:
            _log("界面组件进程异常:", kind)

    def on_navigation_completed(self, sender, args):
        if self._gl_gone:
            return
        nav0(self, sender, args)
        if not self._gl_ok:
            self._gl_ok = True
            _state(self)["stall"] = 0
            _later(0.25, self.form, lambda: _is_current(self) and _hide_note(self))

    cls.__init__ = __init__
    cls.on_webview_ready = on_webview_ready
    cls.on_navigation_completed = on_navigation_completed
    cls._gl_guard = True
    threading.Thread(target=_clean_old, daemon=True).start()
    return True
