"""Guardline 虚拟机：启动、停止、状态。"""
from __future__ import annotations

import ctypes
import errno
import json
import os
import shutil
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path
from typing import Callable

from guardline_vm_common import (
    CAGE_BIN_NAME,
    cage_config_path,
    CREATE_NO_WINDOW,
    IS_MAC,
    IS_WIN,
    _mac_cage_unsupported_reason,
)
from guardline_vm_net import GuardlineSocksBridge, SharedEgress, VMNetworkMixin
from guardline_vm_host import VMHostMixin
from guardline_vm_view import VMViewMixin
from guardline_vm_float import VMFloatMixin
from guardline_vm_ctl import VMControlMixin
from isolation_data import plain_err

ENGINE_VER = "0.2.8-gl5"  # 和 vendor/engines 里的组件一起改


class GuardlineVM(VMNetworkMixin, VMHostMixin, VMViewMixin, VMFloatMixin, VMControlMixin):
    """Guardline 虚拟机。只有用户点了启动才会运行。"""

    def __init__(
        self,
        res_dir: Path,
        app_dir: Path,
        gui_invoke: Callable[[Callable[[], None]], None],
        egress_provider: Callable[[], dict] | None = None,
        theme_provider: Callable[[], dict] | None = None,
        egress_live: Callable[[], dict] | None = None,
    ):
        self._res_dir = res_dir
        self._app_dir = app_dir
        self._gui_invoke = gui_invoke
        self._egress_provider: Callable[[], dict] = egress_provider or (lambda: {})
        self._theme_provider: Callable[[], dict] = theme_provider or (lambda: {})
        self._lock = threading.Lock()

        state_file, old_state = self._app_dir / "vm_bridge_state.json", self._app_dir / "cage_bridge_state.json"
        try:
            if old_state.is_file() and not state_file.exists():
                old_state.replace(state_file)
        except OSError:
            state_file = old_state
        self._socks_bridge = GuardlineSocksBridge(state_file, SharedEgress(lambda: self._egress_provider(), egress_live))

        self._cage_root: Path | None = None
        self._unpack_lock = threading.Lock()
        self._unpack_err: str = ""
        self._guest_os_cache: dict | None = None
        self._guest_os_ts: float = 0.0
        self._probe_lock = threading.Lock()

        self._workbench_url: str = ""
        self._expected_port: int = 0
        self._controller_ver: str = ""
        self._controller_pid: int = 0
        self._running: bool = False
        self._starting: bool = False
        self._last_error: str = ""

        # WinForms child Panel + WebView2 (Windows) / Cocoa WKWebView subview (macOS)
        self._main_win = None
        self._host_panel = None
        self._wv = None
        self._mac_delegate = None
        self._panel_front: Callable[[], object] = lambda: None  # 把面板带到最前面
        self._floating: bool = False  # 画面现在是不是在单独的窗口里
        self._float_win = None
        self._float_pin: bool = False
        self._float_full = None
        self._wv_ready: bool = False
        self._live_ses: tuple = (0, None, 0.0)   # 只读查询共用的会话：(控制程序编号, 会话, 建立时间)
        self._ses_lock = threading.Lock()
        self._ses_bad: dict[str, float] = {}     # 重建会话后仍失败的查询：上次失败的时间
        self._wv_fails: list[float] = []  # 画面组件最近几次启动失败或退出的时间
        self._wv_dead: bool = False
        self._pending_nav_url: str = ""
        self._want_visible: bool = False
        self._last_bounds: tuple[float, float, float, float] = (0.0, 0.0, 0.0, 0.0)
        self._bounds_are_ratio: bool = False
        self._resize_hooked: bool = False
        self._file_selections: dict[str, tuple[list[str], float]] = {}
        self._closing: bool = False
        self._follow_state: str = ""
        self._hdd_cache: dict[str, bool] = {}
        if IS_WIN or IS_MAC:
            threading.Thread(target=self._bridge_watchdog, name="gl-cage-net-watch", daemon=True).start()

    def set_egress_provider(self, provider: Callable[[], dict]) -> None:
        self._egress_provider = provider

    def set_theme_provider(self, provider: Callable[[], dict]) -> None:
        self._theme_provider = provider

    def _config_path(self) -> Path:
        return cage_config_path()

    def _bundled_zip_candidates(self) -> list[Path]:
        zname = "claude_cage_win64.zip" if IS_WIN else "claude_cage_mac.zip"
        return [
            self._res_dir / "vendor" / "engines" / zname,
            Path(__file__).resolve().parent / "vendor" / "engines" / zname,
            self._res_dir / "bundled_engines" / zname,
            self._res_dir.parent / "Resources" / "bundled_engines" / zname,
        ]

    @staticmethod
    def _engine_ver(d: Path) -> str:
        try:
            return (d / "version.txt").read_text("utf-8", "replace").strip()
        except OSError:
            return ""

    def _unpack_dst(self) -> Path:
        if IS_WIN:
            return Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "Programs" / "RouterPanel" / "engines" / "claude_cage"
        return self._app_dir / "engines" / "claude_cage"

    def _unpack_engine(self, zp: Path, dst: Path) -> None:
        """解压虚拟机组件。版本号文件最先删、最后写：中途断电、关面板、硬盘满了，下次会重新解压，不会拿半套程序去用。"""
        dst.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(zp, "r") as zf:
            infos = zf.infolist()
            need = sum(i.file_size for i in infos) + 200 * 1024 * 1024
            if not (dst / "resources" / CAGE_BIN_NAME).is_file() and shutil.disk_usage(dst).free < need:
                raise OSError(errno.ENOSPC, "no space")
            if (dst / "resources" / CAGE_BIN_NAME).is_file() and shutil.disk_usage(dst).free < 200 * 1024 * 1024:
                raise OSError(errno.ENOSPC, "no space")   # 覆盖旧版本，不用再占一整份
            self._stop_before_swap(dst / "resources" / CAGE_BIN_NAME)
            ver = dst / "version.txt"
            ver.unlink(missing_ok=True)
            for i in infos:
                if i.filename == "version.txt":
                    continue
                zf.extract(i, dst)
                mode = (i.external_attr >> 16) & 0o777
                if not IS_WIN and mode & 0o111 and not i.is_dir():
                    os.chmod(dst / i.filename, mode | 0o600)
            if not IS_WIN:
                for rel_bin in ("cage", "mihomo"):
                    bp = dst / "resources" / rel_bin
                    if bp.is_file():
                        os.chmod(bp, 0o755)
            tmp = dst / ".version.tmp"
            tmp.write_text(ENGINE_VER, encoding="utf-8")
            os.replace(tmp, ver)

    def _find_or_unpack_engine(self, allow_unpack: bool = False) -> Path | None:
        if self._cage_root and (self._cage_root / "resources" / CAGE_BIN_NAME).is_file():
            return self._cage_root

        exe_parent = Path(sys.executable).resolve().parent
        unpack_dst = self._unpack_dst()
        if IS_WIN:
            cands = [
                exe_parent / "engines" / "claude_cage",
                unpack_dst,
                self._res_dir / "engines" / "claude_cage",
                Path(__file__).resolve().parent / "engines" / "claude_cage",
                Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "Programs" / "Cage",
            ]
        else:
            cands = [
                unpack_dst,
                exe_parent / "engines" / "claude_cage",
                self._res_dir / "engines" / "claude_cage",
                self._res_dir.parent / "Resources" / "engines" / "claude_cage",
                Path(__file__).resolve().parent / "engines" / "claude_cage",
                Path("/Applications/Cage.app/Contents"),
            ]

        zp = next((z for z in self._bundled_zip_candidates() if z.is_file()), None)
        if allow_unpack and zp and (IS_WIN or IS_MAC):
            with self._unpack_lock:   # 几处同时要用时只解压一次，其余的等它做完
                if self._engine_ver(unpack_dst) != ENGINE_VER or not (unpack_dst / "resources" / CAGE_BIN_NAME).is_file():
                    try:
                        self._unpack_engine(zp, unpack_dst)
                        self._unpack_err = ""
                    except Exception as e:
                        print(f"[vm] {time.strftime('%Y-%m-%d %H:%M:%S')} unpack {e!r}"[:400])
                        self._unpack_err = "虚拟机组件不完整，请重新安装面板。" if isinstance(e, zipfile.BadZipFile) else f"虚拟机组件未就绪：{plain_err(e)}。"

        for c in cands:
            try:
                if (c / "resources" / CAGE_BIN_NAME).is_file():
                    if zp and c == unpack_dst and self._engine_ver(c) != ENGINE_VER:
                        continue   # 旧版本，或者上次没解压完：等用户点“启动”时换成新的
                    if not IS_WIN:
                        for rel_bin in ("cage", "mihomo"):
                            bp = c / "resources" / rel_bin
                            if bp.is_file() and not os.access(bp, os.X_OK):
                                try:
                                    os.chmod(bp, 0o755)
                                except Exception:
                                    pass
                    self._cage_root = c.resolve()
                    return self._cage_root
            except Exception:
                pass
        return None

    def _stop_before_swap(self, old_bin: Path) -> None:
        """换组件前虚拟机还开着就先正常关机，不能直接覆盖正在运行的程序。"""
        try:
            if old_bin.is_file() and self._is_controller_alive()[0]:
                subprocess.run([str(old_bin), "stop"], cwd=str(old_bin.parent.parent), env={**os.environ, "CLAUDE_CAGE_CONFIG": str(self._config_path())}, stdin=subprocess.DEVNULL, capture_output=True,
                               timeout=75, **({"creationflags": 0x08000000} if IS_WIN else {}))
        except Exception:
            pass

    def _has_bundled_zip(self) -> bool:
        return any(z.is_file() for z in self._bundled_zip_candidates())

    def _run_cage_json(self, args: list[str], timeout: float = 45.0, stdin: str | None = None) -> tuple[int, dict, str]:
        root = self._find_or_unpack_engine(allow_unpack=True)
        if not root:
            return -1, {}, self._unpack_err or "未找到虚拟机组件，请重新安装面板。"
        cage_exe = root / "resources" / CAGE_BIN_NAME
        bport = self._socks_bridge.ensure_started()
        env = os.environ.copy()
        env["CLAUDE_CAGE_CONFIG"] = str(self._config_path())
        env["GUARDLINE_CAGE_BRIDGE"] = f"127.0.0.1:{bport}"
        if args and args[0] == "desktop":
            env["CAGE_DESKTOP_OWNER_PID"] = str(os.getpid())
        try:
            r = subprocess.run(
                [str(cage_exe), *args],
                cwd=str(root),
                env=env,
                capture_output=True,
                **({"input": stdin} if stdin is not None else {"stdin": subprocess.DEVNULL}),
                text=True,
                encoding="utf-8",
                errors="replace",
                creationflags=CREATE_NO_WINDOW,
                timeout=timeout,
            )
            out = (r.stdout or "").strip()
            doc = {}
            if out:
                try:
                    doc = json.loads(out)
                except Exception:
                    for ln in reversed(out.splitlines()):
                        ln = ln.strip()
                        if ln.startswith("{") and ln.endswith("}"):
                            try:
                                doc = json.loads(ln)
                                break
                            except Exception:
                                pass
            err_txt = (r.stderr or "").strip()
            return r.returncode, (doc if isinstance(doc, dict) else {}), err_txt
        except subprocess.TimeoutExpired:
            return -2, {}, "等待 Guardline 虚拟机后台响应超时"
        except Exception as e:
            return -3, {}, str(e)

    def _is_controller_alive(self) -> tuple[bool, int]:
        cfg_root = self._config_path().parent
        for sub in (cfg_root, cfg_root / "desktop-entry"):
            ctrl = sub / "control.json"
            if not ctrl.is_file():
                continue
            try:
                doc = json.loads(ctrl.read_text("utf-8", "replace"))
                pid = int(doc.get("pid") or 0)
                if pid > 0 and self._is_cage_pid_alive(pid):
                    return True, pid
            except Exception:
                pass
        return False, 0

    def live_on(self) -> bool:
        """独立环境此刻是否开着。只看控制程序还在不在，很轻，任何页面都能随时问。"""
        if not self._running:
            return False
        if self._is_controller_alive()[0]:
            return True
        self._running = False
        self._workbench_url = ""
        if self._floating:
            self._gui_invoke(self._ui_hide_panel)
        return False

    def live_run(self) -> bool | None:
        """虚拟机本体是否开着；正在开机、关机或问不到时返回 None。定时检查用，不会反复运行程序。"""
        ok, d = self._ctl_get("/api/status?view=runtime", 4.0, gap=60.0)
        if not ok or not isinstance(d, dict) or (d.get("job") or {}).get("running") or "vm_running" not in d:
            return None
        return bool(d["vm_running"])

    @staticmethod
    def _is_cage_pid_alive(pid: int) -> bool:
        if pid <= 0:
            return False
        if IS_WIN:
            PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
            SYNCHRONIZE = 0x00100000
            h = ctypes.windll.kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, False, int(pid))
            if not h:
                return False
            try:
                res = ctypes.windll.kernel32.WaitForSingleObject(ctypes.c_void_p(h), 0)
                if res != 0x00000102:  # WAIT_TIMEOUT -> running
                    return False
                buf = ctypes.create_unicode_buffer(1024)
                sz = ctypes.c_uint32(1024)
                if ctypes.windll.kernel32.QueryFullProcessImageNameW(ctypes.c_void_p(h), 0, buf, ctypes.byref(sz)):
                    exe_name = Path(buf.value).name.lower()
                    return exe_name in ("cage.exe",)
                return True
            finally:
                ctypes.windll.kernel32.CloseHandle(ctypes.c_void_p(h))
        try:
            os.kill(pid, 0)
            return True
        except OSError:
            return False

    def _probe_host(self, force: bool) -> None:
        # 同一时刻只运行一次检测。手动重试不受后台轮询的冷却时间限制。
        previous = self._guest_os_cache
        with self._probe_lock:
            if self._guest_os_cache is not previous:
                return
            if not force and self._guest_os_cache is not None:
                if not self._guest_os_cache.get("probe_error") or time.monotonic() - self._guest_os_ts < 30:
                    return
            rc, doc, _ = self._run_cage_json(["guest-os", "--json"], timeout=12.0)
            if not doc or (rc and "hostCheckPassed" not in doc and not doc.get("workbenchSupport")):
                # 超时和空响应不能说明 Windows 功能被关闭。
                doc = {"probe_error": True}
            self._guest_os_cache = doc
            self._guest_os_ts = time.monotonic()

    def status(self, probe_virt: bool = False) -> dict:
        root = self._find_or_unpack_engine(allow_unpack=False)
        bundled_ready = (root is not None) or self._has_bundled_zip()
        ver = ENGINE_VER
        if root and (root / "version.txt").is_file():
            try:
                ver = (root / "version.txt").read_text("utf-8", "replace").strip() or ver
            except Exception:
                pass

        if IS_WIN or IS_MAC:
            self._socks_bridge.ensure_started()

        alive, cpid = self._is_controller_alive()
        if not alive and self._running:
            self._running = False
            self._workbench_url = ""
            if self._floating:
                self._gui_invoke(self._ui_hide_panel)

        if root:
            self._probe_host(probe_virt)

        gos = self._guest_os_cache or {}
        _mac_block = _mac_cage_unsupported_reason()
        if _mac_block:
            gos = {"hostCheckPassed": False, "workbenchSupport": "unsupported-host", "detail": _mac_block}
        way = self.egress_now()
        b_mode, b_label = way["mode"], way["label"]
        res_info = self.resources_read()
        return {
            "ok": True,
            "platform": "macos" if IS_MAC else "windows",
            "bundled": bundled_ready,
            "unpacked": root is not None,
            "engine_dir": str(root) if root else "",
            "version": ver,
            "running": bool(self._running and self._workbench_url),
            "controller_alive": alive,
            "controller_pid": cpid or self._controller_pid,
            "starting": self._starting,
            "floating": self._floating,
            "url_port": self._expected_port if self._running else 0,
            "virt_checked": "hostCheckPassed" in gos,
            "virt_passed": bool(gos.get("hostCheckPassed")),
            "virt_support": str(gos.get("workbenchSupport") or ""),
            "virt_detail": self._virt_text(gos),
            "virt_fix": self._virt_fix_kind(gos),
            "bridge_port": self._socks_bridge.port,
            "bridge_mode": b_mode,
            "bridge_label": b_label,
            "bridge_why": way["why"],
            "bridge_selected": self._is_bridge_selected(),
            "first_run": bool(self._running and self._vm_first_run()),
            "nav": self._nav_state if self._running else {},
            "resources": res_info,
            "fitness": self.host_fitness(),
            "browser_env": {**self._env_browser(), "state": self._follow_state},
            "last_error": self._last_error,
        }

    def start_embedded(self, _skip_auto_sync: bool = False, boot: bool = True) -> dict:
        if not (IS_WIN or IS_MAC):
            return {"ok": False, "error": "当前系统暂不支持 Guardline 虚拟机。"}
        _blk = self._host_unsupported_reason()
        if _blk:
            return {"ok": False, "error": _blk, "unsupported": True}
        _unfit = "" if _skip_auto_sync else self._fitness_block()
        if _unfit:
            return {"ok": False, "error": _unfit, "unfit": True, "fitness": self.host_fitness()}
        if not _skip_auto_sync and not self._is_controller_alive()[0]:   # 没有可用出口就不开机；已经在运行的照常打开
            way = self.egress_ready()
            if way["mode"] == "blocked":
                return {"ok": False, "no_egress": True, "why": way["why"], "error": way["label"]}
        with self._lock:
            if self._starting:
                return {"ok": True, "starting": True, "message": "正在启动 Guardline 虚拟机…"}
            self._starting = True
            self._last_error = ""

        try:
            root = self._find_or_unpack_engine(allow_unpack=True)
            if not root:
                self._last_error = self._unpack_err or "未找到虚拟机组件，请重新安装面板。"
                return {"ok": False, "error": self._last_error}

            if not _skip_auto_sync:
                try:
                    self.sync_guardline_env(force_select_bridge=False)
                except Exception:
                    pass
            try:
                self.sync_theme()
            except Exception:
                pass

            # Ensure Cage's managed proxy is started if a valid route (such as Guardline Bridge) is selected
            if self._is_bridge_selected():
                self._run_cage_json(["proxy-start"], timeout=25.0)

            rc, doc, err_txt = self._run_cage_json(["desktop", "--json"], timeout=60.0)
            st = str(doc.get("status") or "")
            url = str(doc.get("url") or "").strip()
            if rc != 0 or st == "error" or not url:
                raw = str(doc.get("message") or err_txt or "")
                print(f"[vm] {time.strftime('%Y-%m-%d %H:%M:%S')} desktop rc={rc} {raw[:300]}")
                msg = self._vm_error(raw) if raw else "Guardline 虚拟机启动失败，请重试。"
                self._last_error = msg
                return {"ok": False, "error": msg}

            u = urllib.parse.urlsplit(url)
            if u.scheme != "http" or u.hostname != "localhost" or not u.port:
                self._last_error = "Guardline 虚拟机启动异常，请重试"
                return {"ok": False, "error": self._last_error}

            self._workbench_url = url
            self._expected_port = int(u.port)
            ctrl = doc.get("controller") or {}
            self._controller_ver = str(ctrl.get("version") or "0.2.8")
            self._controller_pid = int(ctrl.get("pid") or 0)
            self._running = True
            self._keep_core_bg()
            booting = self._boot_vm_bg() if boot else False

            if IS_MAC:
                self._gui_invoke(lambda: self._mac_mount_and_navigate(url))
            else:
                self._gui_invoke(lambda: self._ui_mount_and_navigate(url))
            res = self.status(probe_virt=False)
            res["booting"] = booting
            res["message"] = "正在启动，约需 1 分钟" if booting else "虚拟机已打开"
            return res
        finally:
            with self._lock:
                self._starting = False

    def stop_all(self) -> dict:
        self._want_visible = False
        self._running = False
        self._workbench_url = ""
        self._expected_port = 0
        if IS_WIN or IS_MAC:
            self._gui_invoke(self._ui_hide_panel)
        root = self._find_or_unpack_engine(allow_unpack=False)
        if not root:   # 刚升级、还没换新组件，但旧的虚拟机还开着：用旧组件正常关机，不能直接断电
            self._stop_before_swap(self._unpack_dst() / "resources" / CAGE_BIN_NAME)
        stop_err = ""
        if root and (root / "resources" / CAGE_BIN_NAME).is_file():
            rc, _doc, err = self._run_cage_json(["stop"], timeout=45.0)
            if rc != 0 and err:
                stop_err = err
        # Also terminate any leftover desktop-entry / serve cage binary recorded in control.json so controller_alive becomes False cleanly
        cfg_root = self._config_path().parent
        for sub in (cfg_root / "desktop-entry", cfg_root):
            ctrl = sub / "control.json"
            if not ctrl.is_file():
                continue
            try:
                doc = json.loads(ctrl.read_text("utf-8", "replace"))
                pid = int(doc.get("pid") or 0)
                if pid > 0 and self._is_cage_pid_alive(pid):
                    if IS_WIN:
                        PROCESS_TERMINATE = 0x0001
                        h = ctypes.windll.kernel32.OpenProcess(PROCESS_TERMINATE, False, pid)
                        if h:
                            ctypes.windll.kernel32.TerminateProcess(ctypes.c_void_p(h), 0)
                            ctypes.windll.kernel32.CloseHandle(ctypes.c_void_p(h))
                    else:
                        import signal
                        os.kill(pid, signal.SIGTERM)
            except Exception:
                pass
        if stop_err:
            return {"ok": False, "error": f"未能完全停止：{self._vm_error(stop_err)}", "state": self.status(False)}
        st = self.status(False)
        st["message"] = "已停止 Guardline 虚拟机"
        return st

    def shutdown(self) -> None:
        self._closing = True
        self._want_visible = False
        self._socks_bridge.stop()
        if IS_WIN and self._host_panel is not None:
            def _disp():
                try:
                    if self._wv is not None:
                        self._wv.Dispose()
                        self._wv = None
                    if self._host_panel is not None:
                        self._host_panel.Dispose()
                        self._host_panel = None
                    self._ui_float_dispose()
                except Exception:
                    pass
            try:
                self._gui_invoke(_disp)
            except Exception:
                pass
        elif IS_MAC and self._host_panel is not None:
            def _disp_mac():
                try:
                    if self._wv is not None:
                        self._wv.removeFromSuperview()
                        self._wv = None
                    if self._host_panel is not None:
                        self._host_panel.removeFromSuperview()
                        self._host_panel = None
                    self._ui_float_dispose()
                except Exception:
                    pass
            try:
                self._gui_invoke(_disp_mac)
            except Exception:
                pass
