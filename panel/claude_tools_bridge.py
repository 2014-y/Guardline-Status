# -*- coding: utf-8 -*-
"""Guardline Status 内嵌 Claude Tools (多账号与用量管理) 宿主守护与本地 HTTP 反向代理桥。"""
from __future__ import annotations

import http.client
import json
import os
import subprocess
import threading
import time
import urllib.parse
from pathlib import Path


class ClaudeToolsBridge:
    """管理无界面子进程 WorkspaceHost.exe（Windows）或进程内原生引擎 MacClaudeToolsEngine（macOS），并将 /ct/* 请求转发处理。"""

    def __init__(self, res_dir: Path, app_dir: Path, initial_paused: bool = True):
        self._res_dir = res_dir
        self._app_dir = app_dir
        self._url_file = app_dir / f"ws_host_{os.getpid()}.url"
        self._lock = threading.Lock()
        self._proc: subprocess.Popen | None = None
        self._port: int = 0
        self._token: str = ""
        self._stopped = False
        self._paused = bool(initial_paused)
        self._pause_reason = "正在核验本机代理与出口 IP 一致性…" if initial_paused else ""
        self._mac_engine = None
        if os.name != "nt":
            from claude_tools_mac import MacClaudeToolsEngine
            self._mac_engine = MacClaudeToolsEngine(res_dir, app_dir, embed_mode=True)

    def _find_host_exe(self) -> Path | None:
        candidates = [
            self._res_dir / "WorkspaceHost.exe",
            Path(__file__).resolve().parent / "WorkspaceHost.exe",
            self._res_dir / "ClaudeToolsHost.exe",
            Path(__file__).resolve().parent / "ClaudeToolsHost.exe",
        ]
        for p in candidates:
            if p.exists():
                return p
        return None

    def start_async(self) -> None:
        if self._mac_engine is not None:
            return
        threading.Thread(target=self._safe_warm, daemon=True).start()

    def _safe_warm(self) -> None:
        try:
            self.ensure_ready(timeout=15.0)
        except Exception:
            pass

    def _is_alive_http(self, port: int, token: str) -> bool:
        if port <= 0 or not token:
            return False
        conn = None
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=1.5)
            conn.request(
                "POST",
                "/api/ping",
                body=b"{}",
                headers={
                    "Host": f"localhost:{port}",
                    "X-Token": token,
                    "Content-Type": "application/json",
                },
            )
            resp = conn.getresponse()
            raw = resp.read()
            return resp.status == 200 and b'"ok":true' in raw
        except Exception:
            return False
        finally:
            if conn:
                try:
                    conn.close()
                except Exception:
                    pass

    def ensure_ready(self, timeout: float = 15.0) -> tuple[int, str]:
        with self._lock:
            if self._stopped:
                raise RuntimeError("账号中心服务已停止")
            if self._paused:
                raise PermissionError(self._pause_reason or "安全熔断：检测到代理或出口 IP 异常，账号中心内核已暂停")
            if self._proc and self._proc.poll() is None and self._port > 0 and self._token:
                return self._port, self._token

            # 清理旧残留进程与临时 URL 文件
            if self._proc:
                try:
                    self._proc.terminate()
                except Exception:
                    pass
                self._proc = None
            self._port = 0
            self._token = ""
            try:
                if self._url_file.exists():
                    self._url_file.unlink()
            except Exception:
                pass

            exe = self._find_host_exe()
            if not exe:
                # 开发环境下若尚未编译，尝试即时调用内置 csc 编译一次
                build_py = Path(__file__).resolve().parent / "claude_tools" / "build_host.py"
                if build_py.exists():
                    from claude_tools.build_host import build_claude_host
                    exe = build_claude_host()
            if not exe or not exe.exists():
                raise FileNotFoundError("未找到内嵌组件 WorkspaceHost.exe")

            self._app_dir.mkdir(parents=True, exist_ok=True)
            cmd = [
                str(exe),
                "--guardline-embed",
                "--parent-pid",
                str(os.getpid()),
                "--url-file",
                str(self._url_file),
            ]
            self._proc = subprocess.Popen(
                cmd,
                cwd=str(exe.parent),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=0x08000000,
            )

            deadline = time.monotonic() + max(1.5, timeout)
            while time.monotonic() < deadline:
                if self._proc.poll() is not None:
                    raise RuntimeError(f"账号中心后台启动异常退出 (code={self._proc.returncode})")
                if self._url_file.exists():
                    try:
                        raw_url = self._url_file.read_text("utf-8").strip()
                        u = urllib.parse.urlsplit(raw_url)
                        qs = urllib.parse.parse_qs(u.query)
                        port = int(u.port or 0)
                        tok = (qs.get("t") or [""])[0]
                        if port > 0 and len(tok) >= 16 and self._is_alive_http(port, tok):
                            self._port = port
                            self._token = tok
                            return port, tok
                    except Exception:
                        pass
                time.sleep(0.06)

            raise TimeoutError("等待账号中心本地服务就绪超时")

    def handle_http(self, method: str, ct_subpath: str, query_str: str = "", body: bytes = b"") -> tuple[int, bytes, str, bool]:
        """转发 /ct/<ct_subpath> 请求至 ClaudeToolsHost，返回 (status, bytes, content_type, cacheable)。"""
        with self._lock:
            is_paused = self._paused
            reason = self._pause_reason or "安全熔断：检测到代理或出口 IP 异常，账号中心已禁用并暂停内核"
        if is_paused:
            if method == "POST":
                err = json.dumps({"ok": False, "blocked": True, "error": reason}, ensure_ascii=False).encode("utf-8")
                return 200, err, "application/json; charset=utf-8", False
            return 403, reason.encode("utf-8"), "text/plain; charset=utf-8", False
        if self._mac_engine is not None:
            return self._mac_engine.handle_http(method, ct_subpath, query_str, body)
        port, tok = self.ensure_ready(timeout=15.0)
        sub = "/" + (ct_subpath or "").lstrip("/")

        if method == "GET":
            if sub in ("/", "/index.html"):
                target_path = f"/?t={tok}"
                if query_str:
                    # 保留 embed=1&theme=... 等前端参数，但将 t 替换为后端内部 token
                    filtered = [
                        kv for kv in query_str.split("&")
                        if kv and not kv.startswith("t=")
                    ]
                    if filtered:
                        target_path += "&" + "&".join(filtered)
                cacheable = False
            elif sub in ("/favicon.ico", "/logo.png", "/font.woff2"):
                target_path = sub
                cacheable = sub == "/font.woff2"
            else:
                return 404, b"not found", "text/plain; charset=utf-8", False

            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            try:
                conn.request("GET", target_path, headers={"Host": f"localhost:{port}"})
                resp = conn.getresponse()
                data = resp.read()
                ctype = resp.getheader("Content-Type") or "application/octet-stream"
                return resp.status, data, ctype, cacheable
            finally:
                conn.close()

        if method == "POST" and sub.startswith("/api/"):
            # /api/cli/usage 等官方余量查询最长可达 75s
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=85)
            try:
                conn.request(
                    "POST",
                    sub,
                    body=body or b"{}",
                    headers={
                        "Host": f"localhost:{port}",
                        "X-Token": tok,
                        "Content-Type": "application/json; charset=utf-8",
                        "Content-Length": str(len(body or b"{}")),
                    },
                )
                resp = conn.getresponse()
                data = resp.read()
                ctype = resp.getheader("Content-Type") or "application/json; charset=utf-8"
                return resp.status, data, ctype, False
            finally:
                conn.close()

        return 405, b'{"ok":false,"error":"method not allowed"}', "application/json; charset=utf-8", False

    @staticmethod
    def _kill_host_proc(proc: subprocess.Popen | None) -> None:
        if not proc or proc.poll() is not None:
            return
        try:
            proc.terminate()
            proc.wait(timeout=1.2)
        except Exception:
            pass
        if proc.poll() is None and os.name == "nt":
            try:
                # 严禁加 /T：WorkspaceHost 子进程包含用户已打开的独立浏览器（Firefox / FP-Chromium）、Claude 桌面端与 CLI 终端窗口
                subprocess.run(
                    ["taskkill", "/F", "/PID", str(proc.pid)],
                    capture_output=True,
                    timeout=2.5,
                    creationflags=0x08000000,
                )
            except Exception:
                pass
        if proc.poll() is None:
            try:
                proc.kill()
            except Exception:
                pass

    def pause(self, reason: str = "") -> None:
        """安全熔断：立即终止 WorkspaceHost.exe 宿主服务，阻断账号刷新与接口请求（不误杀用户已打开的浏览器或客户端窗口）。"""
        with self._lock:
            self._paused = True
            self._pause_reason = reason or "检测到本机开启代理或出口 IP 不一致，账号中心内核已暂停"
            proc = self._proc
            self._proc = None
            self._port = 0
            self._token = ""
        self._kill_host_proc(proc)
        try:
            if self._url_file.exists():
                self._url_file.unlink()
        except Exception:
            pass

    def resume(self) -> None:
        """解除熔断：允许账号中心按需重新拉起内核。"""
        with self._lock:
            if self._stopped:
                return
            self._paused = False
            self._pause_reason = ""

    @property
    def is_paused(self) -> bool:
        with self._lock:
            return self._paused

    def stop(self) -> None:
        with self._lock:
            self._stopped = True
            proc = self._proc
            self._proc = None
            self._port = 0
            self._token = ""
        if proc and proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=1.5)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        try:
            if self._url_file.exists():
                self._url_file.unlink()
        except Exception:
            pass
