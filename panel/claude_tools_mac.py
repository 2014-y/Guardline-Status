# -*- coding: utf-8 -*-
"""Guardline Status 账号中心（macOS / POSIX 原生多账号切号、会话同步、Token 统计与缓存管理引擎）。

完整对标 Windows 端 WorkspaceHost (Server.cs / Desktop.cs / ClaudeSwitcher.cs / Usage.cs / Live.cs / Proxy.cs / Extras.cs)，
纯进程内运行，零外部依赖，支持 Cython 编译为 Universal2 (x86_64 + arm64) 原生机器码。
"""
from __future__ import annotations

import datetime
import hashlib
import hmac
import json
import os
import random
import re
import secrets
import shutil
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
from pathlib import Path
from typing import Any


def _write_file_safe(path, data):
    """先写临时文件再整体替换：写到一半断电或被强制结束，原来的文件都还是好的。"""
    path = Path(path)
    raw = data if isinstance(data, bytes) else data.encode("utf-8")
    tmp = path.with_name(f".{path.name}.{os.getpid()}-{threading.get_ident()}.tmp")
    try:
        with open(tmp, "wb") as fp:
            fp.write(raw)
            fp.flush()
            os.fsync(fp.fileno())
        for _ in range(25):
            try:
                os.replace(tmp, path)
                return
            except PermissionError:
                time.sleep(0.04)  # 杀毒或同步软件正在读这个文件，稍等再换
        path.write_bytes(raw)
    finally:
        try:
            tmp.unlink()
        except OSError:
            pass


def _decrypt_glui(dat_path: Path) -> bytes:
    from cryptography.hazmat.primitives import padding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    blob = dat_path.read_bytes()
    if len(blob) < 6 + 16 + 16 + 32 or blob[:6] != b"GLUI1\x00":
        raise ValueError("Invalid ct_ui.dat header")
    seed = bytes(((i * 37 + 0x5A) & 0xFF) for i in range(64))
    ek = hashlib.sha256(b"GL-RP-UI-AES|" + seed).digest()
    mk = hashlib.sha256(b"GL-RP-UI-MAC|" + seed).digest()
    body, tag = blob[:-32], blob[-32:]
    if not hmac.compare_digest(tag, hmac.new(mk, body, hashlib.sha256).digest()):
        raise ValueError("ct_ui.dat MAC mismatch")
    iv, ct = body[6:22], body[22:]
    dec = Cipher(algorithms.AES(ek), modes.CBC(iv)).decryptor()
    padded = dec.update(ct) + dec.finalize()
    unpad = padding.PKCS7(128).unpadder()
    comp = unpad.update(padded) + unpad.finalize()
    return zlib.decompress(comp)


def _mac_system_proxy_active() -> tuple[bool, str]:
    """检测 macOS 系统代理（HTTP / HTTPS / SOCKS / PAC）是否开启。"""
    try:
        r = subprocess.run(["scutil", "--proxy"], capture_output=True, text=True, timeout=2.5)
        txt = r.stdout or ""
        kv: dict[str, str] = {}
        for ln in txt.splitlines():
            if ":" in ln:
                k, v = ln.split(":", 1)
                kv[k.strip()] = v.strip()
        if kv.get("HTTPEnable") == "1" and kv.get("HTTPProxy"):
            return True, f"HTTP 代理 ({kv.get('HTTPProxy')}:{kv.get('HTTPPort', '')})"
        if kv.get("HTTPSEnable") == "1" and kv.get("HTTPSProxy"):
            return True, f"HTTPS 代理 ({kv.get('HTTPSProxy')}:{kv.get('HTTPSPort', '')})"
        if kv.get("SOCKSEnable") == "1" and kv.get("SOCKSProxy"):
            return True, f"SOCKS 代理 ({kv.get('SOCKSProxy')}:{kv.get('SOCKSPort', '')})"
        if kv.get("ProxyAutoConfigEnable") == "1" and kv.get("ProxyAutoConfigURLString"):
            return True, "PAC 自动代理脚本"
    except Exception:
        pass
    return False, ""


def _ensure_direct_safe(embed_mode: bool = True) -> None:
    if not embed_mode:
        return
    on, desc = _mac_system_proxy_active()
    if on:
        raise RuntimeError(f"安全熔断：检测到 macOS 系统{desc}处于开启状态，已阻断账号请求以防泄露")


def _now_ms() -> int:
    return int(time.time() * 1000)


def _now_str(fmt: str = "%Y/%m/%d %H:%M:%S") -> str:
    return datetime.datetime.now().strftime(fmt)


def _is_link(p: Path) -> bool:
    try:
        return p.is_symlink()
    except OSError:
        return False


def _remove_links_recursive(root: Path) -> None:
    if not root.exists() or _is_link(root):
        return
    try:
        for sub in list(root.iterdir()):
            if _is_link(sub):
                sub.unlink(missing_ok=True)
            elif sub.is_dir():
                _remove_links_recursive(sub)
    except OSError:
        pass


def _has_links_recursive(root: Path) -> bool:
    if not root.exists():
        return False
    if _is_link(root):
        return True
    try:
        for sub in root.iterdir():
            if _is_link(sub) or (sub.is_dir() and _has_links_recursive(sub)):
                return True
    except OSError:
        pass
    return False


def _measure_dir(root: Path) -> tuple[int, int]:
    if not root.exists() or _is_link(root):
        return 0, 0
    if root.is_file():
        try:
            return root.stat().st_size, 1
        except OSError:
            return 0, 0
    size = 0
    files = 0
    stack = [root]
    while stack:
        d = stack.pop()
        try:
            for entry in os.scandir(d):
                if entry.is_symlink():
                    continue
                if entry.is_file(follow_symlinks=False):
                    try:
                        size += entry.stat(follow_symlinks=False).st_size
                        files += 1
                    except OSError:
                        pass
                elif entry.is_dir(follow_symlinks=False):
                    stack.append(Path(entry.path))
        except OSError:
            pass
    return size, files


_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,100}\.[A-Za-z]{2,12}")
_QUOTED_EMAIL_RE = re.compile(r"""["':<\s\x00]([A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,100}\.[A-Za-z]{2,10})(?=["'>,\s\x00;])""")
_KNOWN_TLDS = {
    "com","net","org","edu","gov","mil","int","io","ai","co","me","cc","tv","app","dev","xyz","top","vip","pro","icu",
    "info","biz","name","mobi","live","online","site","tech","cloud","club","team","work","email","protonmail",
    "cn","jp","kr","tw","hk","mo","sg","my","id","th","vn","ph","in","uk","de","fr","it","es","nl","ch","at","be","se",
    "no","dk","fi","pl","cz","ru","ua","tr","il","ae","au","nz","ca","us","mx","br","ar","cl","za",
}
_TRIM_BASE_TLDS = ("com","net","org","edu","gov","io","ai","co","me","cn","jp","kr","tw","hk","sg","uk","de","fr","ru","au","ca","us")
_EMAIL_CACHE: dict[str, tuple[float, str]] = {}


def _sanitize_email_candidate(raw: str) -> str:
    if not raw:
        return ""
    e = raw.strip().lower()
    if e.count("@") != 1:
        return ""
    user, dom = e.split("@", 1)
    if not user or "." not in dom:
        return ""
    head, tld = dom.rsplit(".", 1)
    if not head or not tld:
        return ""
    if tld not in _KNOWN_TLDS:
        fixed = next((bt for bt in _TRIM_BASE_TLDS if len(tld) > len(bt) and tld.startswith(bt)), None)
        if not fixed:
            return ""
        dom = f"{head}.{fixed}"
        e = f"{user}@{dom}"
    if (
        dom == "anthropic.com" or dom.endswith(".anthropic.com")
        or dom == "claude.ai" or dom.endswith(".claude.ai")
        or "example." in e or "sentry" in e or "statsig" in e or "intercom" in e or "segment." in e
        or dom.endswith((".png", ".svg", ".js", ".css"))
    ):
        return ""
    return e


def _detect_email(profile_dir: Path) -> str:
    try:
        cfg_p = profile_dir / "config.json"
        if cfg_p.is_file():
            try:
                raw_cfg = " " + cfg_p.read_text("utf-8", "ignore") + " "
                for qm in _QUOTED_EMAIL_RE.finditer(raw_cfg):
                    em = _sanitize_email_candidate(qm.group(1))
                    if em:
                        return em
            except Exception:
                pass
        roots = [
            profile_dir / "IndexedDB" / "https_claude.ai_0.indexeddb.blob",
            profile_dir / "IndexedDB" / "https_claude.ai_0.indexeddb.leveldb",
            profile_dir / "Local Storage" / "leveldb",
        ]
        files: list[Path] = []
        for r in roots:
            if r.is_dir():
                for f in r.rglob("*"):
                    try:
                        if f.is_file() and f.stat().st_size < 8 * 1024 * 1024:
                            files.append(f)
                    except OSError:
                        pass
        if not files:
            return ""
        stamp = max((f.stat().st_mtime for f in files), default=0.0)
        key = str(profile_dir)
        cached = _EMAIL_CACHE.get(key)
        if cached and cached[0] == stamp:
            return cached[1]
        counts: dict[str, int] = {}
        for f in files:
            try:
                b = f.read_bytes()
            except OSError:
                continue
            for enc in ("utf-8", "utf-16-le"):
                txt = b.decode(enc, "ignore")
                for qm in _QUOTED_EMAIL_RE.finditer(txt):
                    em = _sanitize_email_candidate(qm.group(1))
                    if em:
                        counts[em] = counts.get(em, 0) + 10
                for m in _EMAIL_RE.finditer(txt):
                    em = _sanitize_email_candidate(m.group(0))
                    if em:
                        counts[em] = counts.get(em, 0) + 1
        best = max(counts.items(), key=lambda kv: kv[1])[0] if counts else ""
        _EMAIL_CACHE[key] = (stamp, best)
        return best
    except Exception:
        return ""


def _read_keychain_claude_cred() -> dict | None:
    """读取 macOS Keychain 中 Claude Code 存储的 OAuth 凭证（仅本机只读查询额度使用，绝不落盘或外传）。"""
    for svc in ("Claude Code-credentials", "Claude Code"):
        try:
            r = subprocess.run(
                ["security", "find-generic-password", "-s", svc, "-w"],
                capture_output=True, text=True, timeout=3,
            )
            if r.returncode == 0 and (r.stdout or "").strip():
                obj = json.loads(r.stdout.strip())
                if isinstance(obj, dict):
                    return obj
        except Exception:
            pass
    return None


class _QuotaReader:
    _cache: dict[str, tuple[float, dict | None]] = {}
    _lock = threading.Lock()

    @classmethod
    def read(cls, profile_dir: Path) -> dict | None:
        p = profile_dir / "plan-usage-history.json"
        if not p.is_file():
            return None
        try:
            mt = p.stat().st_mtime
            key = str(p)
            with cls._lock:
                if key in cls._cache and cls._cache[key][0] == mt:
                    return cls._cache[key][1]
            root = json.loads(p.read_text("utf-8", "ignore"))
            raw_samples = root.get("samples") or []
            samples = []
            for s in raw_samples:
                if isinstance(s, dict) and "t" in s and isinstance(s.get("u"), dict):
                    samples.append({
                        "t": int(s["t"]),
                        "org": str(s.get("org") or ""),
                        "u": s["u"],
                    })
            samples.sort(key=lambda x: x["t"])
            if not samples:
                return None
            last = samples[-1]
            fh = int(last["u"]["fh"]) if last["u"].get("fh") is not None else -1
            sd = int(last["u"]["sd"]) if last["u"].get("sd") is not None else -1
            mine = [s for s in samples if s["org"] == last["org"]]

            def _est(ukey: str, win_ms: int) -> int:
                def _v(i: int) -> int:
                    val = mine[i]["u"].get(ukey)
                    return int(val) if val is not None else 0
                n = len(mine)
                if n == 0 or _v(n - 1) <= 0:
                    return 0
                k = n - 1
                while k > 0 and _v(k - 1) > 0 and _v(k - 1) <= _v(k) + 2 and mine[k]["t"] - mine[k - 1]["t"] < win_ms:
                    k -= 1
                start = mine[k - 1]["t"] if (k > 0 and _v(k - 1) == 0 and mine[k]["t"] - mine[k - 1]["t"] <= 30 * 60000) else mine[k]["t"]
                start -= start % (30 * 60000)
                return start + win_ms

            five_reset = _est("fh", 5 * 3600 * 1000)
            seven_reset = 0
            now_ms = _now_ms()
            for i in range(len(mine) - 1, 0, -1):
                a0 = int(mine[i - 1]["u"].get("sd") or 0)
                b0 = int(mine[i]["u"].get("sd") or 0)
                if a0 - b0 >= 5 and b0 <= 2:
                    anchor = mine[i]["t"] - (mine[i]["t"] % 3600000)
                    week = 7 * 24 * 3600000
                    while anchor <= now_ms:
                        anchor += week
                    seven_reset = anchor
                    break

            cut8 = last["t"] - 8 * 24 * 3600 * 1000
            out_samples = []
            pf, ps = -2, -2
            for s in mine:
                if s["t"] < cut8:
                    continue
                f1 = int(s["u"]["fh"]) if s["u"].get("fh") is not None else -1
                s1 = int(s["u"]["sd"]) if s["u"].get("sd") is not None else -1
                if f1 == pf and s1 == ps:
                    continue
                pf, ps = f1, s1
                out_samples.append([s["t"], f1, s1])

            from_ms = last["t"] - 7 * 24 * 3600 * 1000
            recent = []
            bucket = -1
            for s in mine:
                if s["t"] < from_ms:
                    continue
                b = s["t"] // (3600 * 1000 * 3)
                if b == bucket:
                    continue
                bucket = b
                recent.append([
                    int((s["t"] - from_ms) // 60000),
                    int(s["u"].get("fh") or 0),
                    int(s["u"].get("sd") or 0),
                ])

            q = {
                "_org": last["org"],
                "fiveHour": fh,
                "sevenDay": sd,
                "t": last["t"],
                "fiveReset": five_reset,
                "sevenReset": seven_reset,
                "recent": recent,
                "samples": out_samples,
            }
            with cls._lock:
                cls._cache[key] = (mt, q)
            return q
        except Exception:
            return None

    @staticmethod
    def to_json(q: dict | None) -> dict | None:
        if not q:
            return None
        return {k: v for k, v in q.items() if not k.startswith("_")}


# 默认模型定价（美元 / 百万 Token）
def _p(k: str, i: float, o: float, cr: float) -> dict:
    return {"Key": k, "Input": i, "Output": o, "CacheRead": cr, "CacheWrite5m": round(i * 1.25, 4), "CacheWrite1h": round(i * 2.0, 4)}


DEFAULT_PRICES = [
    _p("claude-fable-5-1", 10, 50, 0.25), _p("claude-mythos-5-1", 10, 50, 0.25), _p("claude-fable-5", 10, 50, 1.0),
    _p("claude-opus-5-5", 4, 20, 0.20), _p("claude-opus-5", 5, 25, 0.50),
    _p("claude-opus-4-8", 5, 25, 0.50), _p("claude-opus-4-7", 5, 25, 0.50),
    _p("claude-opus-4-6", 5, 25, 0.50), _p("claude-opus-4-5", 5, 25, 0.50),
    _p("claude-sonnet-5-5", 2, 10, 0.20), _p("claude-sonnet-5", 2, 10, 0.20),
    _p("claude-sonnet-4-6", 3, 15, 0.30), _p("claude-sonnet-4-5", 3, 15, 0.30),
    _p("claude-haiku-5-5", 0.10, 0.50, 0.01), _p("claude-haiku-4-5", 1, 5, 0.10),
]

DESKTOP_CACHE_DIRS = (
    "Cache", "Code Cache", "GPUCache", "DawnCache", "DawnGraphiteCache",
    "DawnWebGPUCache", "GrShaderCache", "GraphiteDawnCache", "ShaderCache",
    "GPUPersistentCache", "Crashpad", "logs",
)
DESKTOP_CACHE_ITEMS = (
    ("Cache", "网页缓存"), ("Code Cache", "脚本编译缓存"), ("GPUCache", "GPU 缓存"),
    ("DawnCache", "图形缓存"), ("DawnGraphiteCache", "图形缓存（Graphite）"),
    ("DawnWebGPUCache", "图形缓存（WebGPU）"), ("GrShaderCache", "着色器缓存"),
    ("GraphiteDawnCache", "着色器缓存（Graphite）"), ("ShaderCache", "着色器缓存（旧版）"),
    ("GPUPersistentCache", "GPU 持久缓存"), ("Service Worker/CacheStorage", "Service Worker 缓存"),
    ("Service Worker/ScriptCache", "Service Worker 脚本缓存"), ("Crashpad", "崩溃报告"), ("logs", "运行日志"),
)
CODE_CACHE_ITEMS = (
    ("cache", "终端 CLI 缓存"), ("stats-cache.json", "使用统计缓存"), ("telemetry", "本地遥测缓存"),
    ("paste-cache", "粘贴缓存"), ("statsig", "实验特性与遥测缓存"), ("downloads", "CLI 下载缓存"),
)


class MacClaudeToolsEngine:
    """macOS 原生 Claude 多账号切号与用量管理服务（兼容 /ct/* 全部 HTTP 与 API 契约）。"""

    MARKER = ".cs-profile"
    SHARED_DIRS = ("projects", "file-history", "todos", "plans", "skills")
    COPY_FILES = ("settings.json", "CLAUDE.md")
    CONFIG_KEYS = (
        "userThemeMode", "windowControlsZoomFactor", "locale", "bootFrameLayout",
        "bootSidebarPlaceholder", "bootPlaceholderColors", "quickWindowPosition",
    )
    WHOLE_FILES = ("window-state.json", "Preferences", "ccd-session-presets.json", "claude_desktop_config.json")

    def __init__(self, res_dir: Path, app_dir: Path, embed_mode: bool = True):
        self.res_dir = res_dir
        self.app_dir = app_dir
        self.embed_mode = embed_mode
        self.home = Path(os.environ.get("CLAUDE_SWITCHER_HOME") or str(Path.home())).resolve()
        app_sup = Path(os.environ.get("CLAUDE_SWITCHER_APPDATA") or str(self.home / "Library" / "Application Support"))
        self.state_dir = app_dir / "ClaudeSwitcher"
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.active_dir = app_sup / "Claude"
        self.profiles_dir = app_sup / "Claude-profiles"
        self.cli_main_dir = self.home / ".claude"
        self.cli_accounts_dir = self.home / ".claude-accounts"

        self._lock = threading.RLock()
        self._switch_lock = threading.RLock()
        self._stats_lock = threading.Lock()
        self._ui_cache: bytes | None = None
        self._last_sync = ""
        self._last_launch_mode = "desktop"
        self._build_tag = str(int(time.time() * 1000))
        self._cli_cache: tuple[float, dict] = (0.0, {"installed": False, "path": "", "version": ""})
        self._stats_file_cache: dict[str, tuple[int, float, list[dict]]] = {}
        self._stats_all: list[dict] = []
        self._stats_acct_map: dict[str, str] = {}
        self._stats_ready = False
        self._stats_scanning = False
        self._stats_last_scan = 0.0
        self._stats_prog = (0, 0)
        self._live_backoff: dict[str, float] = {}
        self._live_last: dict[str, dict] = {}
        self._enforce_direct_proxy_cfg()

    # -------------------------------------------------------- 静态资源加载
    def _load_ui_bytes(self) -> bytes:
        if self._ui_cache is not None:
            return self._ui_cache
        for cand_dat in (self.res_dir / "ct_ui.dat", Path(__file__).resolve().parent / "ct_ui.dat"):
            if cand_dat.is_file():
                self._ui_cache = _decrypt_glui(cand_dat)
                return self._ui_cache
        for cand_html in (
            self.res_dir / "claude_tools" / "ui.html",
            Path(__file__).resolve().parent / "claude_tools" / "ui.html",
        ):
            if cand_html.is_file():
                self._ui_cache = cand_html.read_bytes()
                return self._ui_cache
        return b"<html><body><h3>Claude Tools UI resource missing</h3></body></html>"

    def _load_asset(self, sub: str) -> tuple[bytes, str]:
        mapping = {
            "/favicon.ico": (("claude_tools/app.ico", "icon.ico", "icon.png"), "image/x-icon"),
            "/logo.png": (("claude_tools/icon-256.png", "ct_logo.png", "icon.png"), "image/png"),
            "/font.woff2": (("claude_tools/fonts/zcool-kuaile.woff2", "ct_font.woff2", "InterVariable-Latin.woff2"), "font/woff2"),
        }
        rels, ctype = mapping.get(sub, ((), "application/octet-stream"))
        for r in rels:
            for base in (self.res_dir, Path(__file__).resolve().parent):
                p = base / r
                if p.is_file():
                    return p.read_bytes(), ctype
        return b"", ctype

    def handle_http(self, method: str, ct_subpath: str, query_str: str = "", body: bytes = b"") -> tuple[int, bytes, str, bool]:
        sub = "/" + (ct_subpath or "").lstrip("/")
        if method == "GET":
            if sub in ("/", "/index.html"):
                raw_html = self._load_ui_bytes()
                try:
                    init_js = json.dumps(self._state(), ensure_ascii=False).replace("</", "<\\/")
                    inj = f"<script>window.__INIT_STATE__={init_js};</script></head>".encode("utf-8")
                    raw_html = raw_html.replace(b"</head>", inj, 1)
                except Exception:
                    pass
                return 200, raw_html, "text/html; charset=utf-8", False
            if sub in ("/favicon.ico", "/logo.png", "/font.woff2"):
                data, ctype = self._load_asset(sub)
                return (200 if data else 404), data, ctype, (sub == "/font.woff2")
            return 404, b"not found", "text/plain; charset=utf-8", False

        if method == "POST" and sub.startswith("/api/"):
            api_name = sub[5:]
            try:
                args = json.loads(body.decode("utf-8")) if body else {}
                if not isinstance(args, dict):
                    args = {}
            except Exception:
                args = {}
            try:
                res = self._dispatch_api(api_name, args)
                payload = json.dumps({"ok": True, "data": res}, ensure_ascii=False).encode("utf-8")
                return 200, payload, "application/json; charset=utf-8", False
            except Exception as exc:
                payload = json.dumps({"ok": False, "error": str(exc) or exc.__class__.__name__}, ensure_ascii=False).encode("utf-8")
                return 200, payload, "application/json; charset=utf-8", False

        return 405, b'{"ok":false,"error":"method not allowed"}', "application/json; charset=utf-8", False

    # -------------------------------------------------------- 设置与操作日志
    def _settings_defaults(self) -> dict:
        return {
            "trayMode": False,
            "preferWebKernelOpen": True,
            "confirmSwitch": True,
            "warnActiveSessions": True,
            "autoOpenAfterSwitch": False,
            "maskDefault": True,
            "notify": True,
            "syncSessions": True,
            "autoMerge": True,
            "syncClientSettings": True,
            "userName": "",
            "hiddenMenus": "",
            "weeklyResets": "",
            "autoStart": False,
        }

    def _settings_get(self) -> dict:
        d = self._settings_defaults()
        p = self.state_dir / "settings.json"
        if p.is_file():
            try:
                raw = json.loads(p.read_text("utf-8"))
                if isinstance(raw, dict):
                    d.update(raw)
            except Exception:
                pass
        d["stateDir"] = str(self.state_dir)
        d["profilesDir"] = str(self.profiles_dir)
        d["cliDir"] = str(self.cli_accounts_dir)
        d["exe"] = sys.executable
        d["version"] = "2.0.0-macOS"
        return d

    def _settings_set(self, key: str, val: Any) -> dict:
        defaults = self._settings_defaults()
        if key not in defaults:
            raise RuntimeError(f"未知设置：{key}")
        p = self.state_dir / "settings.json"
        cur = self._settings_defaults()
        if p.is_file():
            try:
                raw = json.loads(p.read_text("utf-8"))
                if isinstance(raw, dict):
                    cur.update(raw)
            except Exception:
                pass
        cur[key] = bool(val) if isinstance(defaults[key], bool) else val
        _write_file_safe(p, json.dumps(cur, ensure_ascii=False, indent=2))
        return self._settings_get()

    def _log_add(self, action: str, target: str, ok: bool, detail: str = "", ms: int = 0) -> None:
        try:
            entry = {
                "t": _now_str("%Y/%m/%d %H:%M:%S"),
                "action": str(action or ""),
                "target": str(target or ""),
                "ok": bool(ok),
                "detail": str(detail or ""),
                "ms": int(ms or 0),
            }
            with self._lock:
                with open(self.state_dir / "log.jsonl", "a", encoding="utf-8") as fp:
                    fp.write(json.dumps(entry, ensure_ascii=False) + "\n")
        except Exception:
            pass

    def _log_read(self, limit: int = 500) -> list[dict]:
        p = self.state_dir / "log.jsonl"
        if not p.is_file():
            return []
        out = []
        try:
            lines = p.read_text("utf-8", "ignore").splitlines()
            for ln in reversed(lines[-limit:]):
                try:
                    out.append(json.loads(ln))
                except Exception:
                    pass
        except Exception:
            pass
        return out

    def _log_count_today(self, action: str) -> int:
        today = _now_str("%Y/%m/%d")
        return sum(
            1 for e in self._log_read(2000)
            if str(e.get("t", "")).startswith(today) and e.get("action") == action and e.get("ok")
        )

    def _logged(self, action: str, target: str, fn, detail_fn=None):
        t0 = time.monotonic()
        try:
            res = fn()
            ms = int((time.monotonic() - t0) * 1000)
            self._log_add(action, target, True, detail_fn() if detail_fn else "", ms)
            return res
        except Exception as exc:
            ms = int((time.monotonic() - t0) * 1000)
            self._log_add(action, target, False, str(exc), ms)
            raise

    # -------------------------------------------------------- 代理池（内嵌模式强制直连保护）
    def _proxy_defaults(self) -> dict:
        return {
            "enabled": False, "mode": "weighted", "rotateSec": 300,
            "globalEnabled": False, "globalUrl": "", "qos": True,
            "applyQuota": False, "applyCli": False, "applyDesktop": False,
            "items": [],
        }

    def _proxy_get(self) -> dict:
        d = self._proxy_defaults()
        p = self.state_dir / "proxies.json"
        if p.is_file():
            try:
                raw = json.loads(p.read_text("utf-8"))
                if isinstance(raw, dict):
                    d.update(raw)
            except Exception:
                pass
        if not isinstance(d.get("items"), list):
            d["items"] = []
        return d

    def _enforce_direct_proxy_cfg(self) -> None:
        if not self.embed_mode:
            return
        d = self._proxy_get()
        if any(bool(d.get(k)) for k in ("enabled", "globalEnabled", "applyQuota", "applyCli", "applyDesktop")):
            for k in ("enabled", "globalEnabled", "applyQuota", "applyCli", "applyDesktop"):
                d[k] = False
            _write_file_safe(self.state_dir / "proxies.json", json.dumps(d, ensure_ascii=False))

    def _proxy_save(self, cfg_json: str) -> dict:
        d = json.loads(cfg_json or "{}")
        if not isinstance(d, dict):
            raise RuntimeError("代理配置格式无效")
        full = self._proxy_defaults()
        for k in list(full.keys()):
            if k in d:
                full[k] = d[k]
        if self.embed_mode and (full.get("enabled") or full.get("globalEnabled")):
            for k in ("enabled", "globalEnabled", "applyQuota", "applyCli", "applyDesktop"):
                full[k] = False
            _write_file_safe(self.state_dir / "proxies.json", json.dumps(full, ensure_ascii=False))
            raise RuntimeError("防泄露保护联动：内嵌模式下严禁为账号开启本机或上游代理，已自动保持直连关闭")
        _write_file_safe(self.state_dir / "proxies.json", json.dumps(full, ensure_ascii=False))
        return full

    # -------------------------------------------------------- Claude Desktop (macOS) 多账号存储与一键切号
    def _read_marker(self, d: Path) -> tuple[str, str, str] | None:
        mp = d / self.MARKER
        if not mp.is_file():
            return None
        raw_lines = [x.strip() for x in mp.read_text("utf-8", "ignore").splitlines()]
        lines = [x for x in raw_lines if x]
        if not lines:
            return None
        return lines[0], (lines[1] if len(lines) > 1 else lines[0]), (lines[2] if len(lines) > 2 else "")

    def _write_marker(self, d: Path, pid: str, remark: str, preferred_mode: str | None = None) -> None:
        d.mkdir(parents=True, exist_ok=True)
        if preferred_mode is None:
            prev = self._read_marker(d)
            preferred_mode = prev[2] if prev and len(prev) > 2 else ""
        if preferred_mode:
            _write_file_safe(d / self.MARKER, f"{pid}\n{remark}\n{preferred_mode}\n")
        else:
            _write_file_safe(d / self.MARKER, f"{pid}\n{remark}\n")

    def _new_desktop_id(self, exclude: str | None = None) -> str:
        n = 1
        while True:
            cid = f"p{n}"
            if cid != exclude and not (self.profiles_dir / cid).exists():
                return cid
            n += 1

    def _ensure_active_marker(self) -> tuple[str, str] | None:
        if not self.active_dir.is_dir():
            return None
        m = self._read_marker(self.active_dir)
        if m:
            return m
        email = _detect_email(self.active_dir)
        if not self._desktop_has_login(self.active_dir) and not email:
            return None
        pid = self._new_desktop_id()
        self._write_marker(self.active_dir, pid, email or "账号 1")
        return self._read_marker(self.active_dir)

    @staticmethod
    def _desktop_has_login(d: Path) -> bool:
        try:
            cfg = d / "config.json"
            if cfg.is_file() and "oauth:tokenCache" in cfg.read_text("utf-8", "ignore"):
                return True
            if (d / "Cookies").exists() or (d / "Local Storage" / "leveldb").is_dir():
                return bool(_detect_email(d))
        except Exception:
            pass
        return False

    def _inspect_web_kernel_profiles(self, account_id: str) -> tuple[bool, str]:
        if not account_id:
            return False, ""
        root = self.profiles_dir / "web-kernels"
        if not root.is_dir():
            return False, ""
        prefix = re.sub(r"[^A-Za-z0-9_\-]", "_", f"{account_id}_").lower()
        dirs = sorted(
            [p for p in root.iterdir() if p.is_dir() and p.name.lower().startswith(prefix)],
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
        logged_in = False
        email = ""
        for wd in dirs:
            if not logged_in:
                for rel in ("cookies.sqlite", "cookies.sqlite-wal", "Default/Cookies", "Default/Network/Cookies", "Cookies"):
                    cf = wd / rel
                    if cf.is_file():
                        try:
                            if cf.stat().st_size <= 48 * 1024 * 1024 and b"sessionKey" in cf.read_bytes():
                                logged_in = True
                                break
                        except OSError:
                            pass
            if not email:
                email = _detect_email(wd / "Default") or _detect_email(wd)
                if not email and (wd / "storage" / "default" / "https+++claude.ai").is_dir():
                    email = _detect_email(wd / "storage" / "default" / "https+++claude.ai")
            if logged_in and email:
                break
        return logged_in, email

    def _should_open_in_web_kernel(self, p: dict | None) -> bool:
        if self._claude_app_bundle() is None:
            return True
        if p:
            raw_m = str(p.get("_rawMode") or "").lower()
            if raw_m == "web":
                return True
            if raw_m == "desktop":
                return False
            if p.get("webLoggedIn") and not p.get("desktopLoggedIn"):
                return True
            if p.get("desktopLoggedIn") and not p.get("webLoggedIn"):
                return False
        return bool(self._settings_get().get("preferWebKernelOpen", True))

    def _launch_preferred(self, pid: str = "", custom_url: str = "") -> None:
        profiles = self._desktop_load()
        target = next((x for x in profiles if x["id"] == pid), None) if pid else next((x for x in profiles if x["active"]), None)
        if self._should_open_in_web_kernel(target):
            w_url = custom_url or ("https://claude.ai/login" if (not target or not target.get("webLoggedIn")) else "https://claude.ai/new")
            self._launch_web_in_selected_kernel(w_url, target["id"] if target else "default")
        else:
            d_url = custom_url or ("https://claude.ai/login" if (not target or not target.get("desktopLoggedIn")) else "https://claude.ai/new")
            self._desktop_launch(d_url)

    def _make_desktop_profile(self, d: Path, m: tuple, active: bool) -> dict:
        mp = d / self.MARKER
        try:
            lu = datetime.datetime.fromtimestamp(mp.stat().st_mtime).strftime("%Y/%m/%d %H:%M")
            lu_ts = mp.stat().st_mtime
        except OSError:
            lu = _now_str("%Y/%m/%d %H:%M")
            lu_ts = 0.0
        sess_cnt = 0
        sdir = d / "claude-code-sessions"
        if sdir.is_dir():
            try:
                sess_cnt = sum(1 for f in sdir.rglob("*") if f.is_file() and not f.name.startswith("deleted_"))
            except OSError:
                pass
        q = _QuotaReader.read(d)
        desk_logged_in = self._desktop_has_login(d)
        web_logged_in, web_email = self._inspect_web_kernel_profiles(m[0])
        logged_in = desk_logged_in or web_logged_in
        email = _detect_email(d) or web_email
        raw_mode = m[2] if len(m) > 2 else ""
        try:
            has_oauth = "oauth:tokenCache" in (d / "config.json").read_text("utf-8", "ignore")
        except OSError:
            has_oauth = False
        prof = {
            "id": m[0],
            "remark": m[1],
            "email": email,
            "active": active,
            "lastUsed": lu,
            "_ts": lu_ts,
            "_rawMode": raw_mode,
            "sessions": sess_cnt,
            "dir": str(d),
            "loggedIn": logged_in,
            "desktopLoggedIn": desk_logged_in,
            "webLoggedIn": web_logged_in,
            "quota": _QuotaReader.to_json(q),
            "live": bool(_read_keychain_claude_cred() or (self.cli_main_dir / ".credentials.json").is_file()),
            "tier": ({"label": "Free", "inferred": True, "orgType": "", "rateTier": "", "billing": "", "t": 0}
                     if (desk_logged_in and not has_oauth) else None),
        }
        prof["preferredMode"] = "web" if self._should_open_in_web_kernel(prof) else "desktop"
        return prof

    def _desktop_load(self) -> list[dict]:
        out: list[dict] = []
        am = self._ensure_active_marker()
        if am:
            out.append(self._make_desktop_profile(self.active_dir, am, True))
        if self.profiles_dir.is_dir():
            for sub in sorted(self.profiles_dir.iterdir()):
                if not sub.is_dir():
                    continue
                m = self._read_marker(sub)
                if not m or (am and m[0] == am[0]):
                    continue
                out.append(self._make_desktop_profile(sub, m, False))
        out.sort(key=lambda x: (not x["active"], -x["_ts"]))
        return out

    @staticmethod
    def _claude_app_bundle() -> Path | None:
        for p in (Path("/Applications/Claude.app"), Path.home() / "Applications" / "Claude.app"):
            if p.is_dir():
                return p
        return None

    @staticmethod
    def _desktop_pids() -> list[int]:
        pids: list[int] = []
        try:
            r = subprocess.run(["ps", "-axo", "pid=,args="], capture_output=True, text=True, timeout=3)
            for ln in (r.stdout or "").splitlines():
                parts = ln.strip().split(None, 1)
                if len(parts) == 2 and parts[0].isdigit():
                    pid = int(parts[0])
                    cmd = parts[1]
                    if "/Claude.app/Contents/MacOS/Claude" in cmd:
                        pids.append(pid)
        except Exception:
            pass
        return pids

    def _desktop_is_running(self) -> bool:
        return len(self._desktop_pids()) > 0

    def _desktop_close(self) -> None:
        if not self._desktop_is_running():
            return
        try:
            subprocess.run(["osascript", "-e", 'tell application "Claude" to quit'], capture_output=True, timeout=4)
        except Exception:
            pass
        for _ in range(25):
            if not self._desktop_is_running():
                time.sleep(0.3)
                return
            time.sleep(0.12)
        for pid in self._desktop_pids():
            try:
                os.kill(pid, 15)
            except OSError:
                pass
        for _ in range(20):
            if not self._desktop_is_running():
                break
            time.sleep(0.15)

    @staticmethod
    def _active_exit_ip_timezone() -> str:
        try:
            p = Path.home() / "Library" / "Application Support" / "RouterPanel" / "exit_region_env.json"
            if not p.is_file():
                return ""
            d = json.loads(p.read_text("utf-8"))
            if not isinstance(d, dict) or not d.get("enabled"):
                return ""
            tz = str(d.get("tz") or "").strip()
            if not tz or tz.lower() == "asia/shanghai":
                return ""
            return tz
        except Exception:
            return ""

    def _selected_browser_kernel(self) -> dict:
        iso_dir = self.app_dir.parent / "RouterPanel" / "isolation"
        if not iso_dir.is_dir():
            iso_dir = Path.home() / "Library" / "Application Support" / "RouterPanel" / "isolation"
        json_p = iso_dir / "browser_engine.json"
        kid = "fp_chromium"
        name = "Fingerprint-Chromium（指纹隔离内核）"
        short_name = "指纹 Chromium"
        family = "chromium"
        exe_path = ""
        chr_ext = str(iso_dir / "extensions" / "Claude-区域环境插件")
        gk_ext = str(iso_dir / "extensions" / "Claude-区域环境插件-Gecko")
        lang = "en-US"
        tz = ""
        if json_p.is_file():
            try:
                d = json.loads(json_p.read_text("utf-8"))
                if isinstance(d, dict):
                    kid = str(d.get("kernel_id") or kid)
                    name = str(d.get("name") or name)
                    short_name = str(d.get("short_name") or short_name)
                    family = str(d.get("family") or family)
                    exe_path = str(d.get("exe_path") or "")
                    chr_ext = str(d.get("chromium_ext_dir") or chr_ext)
                    gk_ext = str(d.get("gecko_ext_dir") or gk_ext)
                    lang = str(d.get("language") or lang)
                    tz = str(d.get("timezone") or tz)
            except Exception:
                pass
        if not exe_path or not Path(exe_path).is_file():
            cands = (
                [
                    iso_dir / "engines/firefox/Firefox.app/Contents/MacOS/firefox",
                    Path("/Applications/Firefox.app/Contents/MacOS/firefox"),
                ]
                if (family == "gecko" or kid == "firefox")
                else [
                    iso_dir / "engines/fp_chromium/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing",
                    Path.home() / "Library/Caches/RouterPanel/MacBrowser/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing",
                    Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
                    Path("/Applications/Brave Browser.app/Contents/MacOS/Brave Browser"),
                ]
            )
            hit = next((p for p in cands if p.is_file()), None)
            exe_path = str(hit) if hit else ""
        return {
            "id": kid,
            "name": name,
            "shortName": short_name,
            "family": family,
            "exePath": exe_path,
            "chromiumExtDir": chr_ext,
            "geckoExtDir": gk_ext,
            "language": lang or "en-US",
            "timezone": tz,
            "ready": bool(exe_path and Path(exe_path).is_file()),
        }

    def _launch_web_in_selected_kernel(self, url: str = "https://claude.ai/new", account_id: str = "") -> None:
        _ensure_direct_safe(self.embed_mode)
        url = url or "https://claude.ai/new"
        k = self._selected_browser_kernel()
        self._last_web_kernel_name = str(k.get("shortName") or k.get("name") or "独立浏览器")
        if os.environ.get("CLAUDE_SWITCHER_TEST") == "1":
            self._last_launch_mode = "web"
            return
        exe_path = str(k.get("exePath") or "")
        kid = str(k.get("id") or "fp_chromium")
        fam = str(k.get("family") or "chromium")
        lang = str(k.get("language") or "en-US")
        tz = self._active_exit_ip_timezone() or str(k.get("timezone") or "")
        if not account_id:
            am = self._read_marker(self.active_dir) if self.active_dir.is_dir() else None
            account_id = am[0] if am else "default"
        safe_tag = re.sub(r"[^A-Za-z0-9_\-]", "_", f"{account_id}_{kid}")
        web_prof = self.profiles_dir / "web-kernels" / safe_tag
        web_prof.mkdir(parents=True, exist_ok=True)
        launch_env = dict(os.environ)
        if tz:
            launch_env["TZ"] = tz

        if exe_path and Path(exe_path).is_file():
            if fam == "gecko":
                ujs = [
                    'user_pref("browser.shell.checkDefaultBrowser", false);',
                    'user_pref("datareporting.policy.dataSubmissionPolicyBypassNotification", true);',
                    'user_pref("trailhead.firstrun.didSeeAboutWelcome", true);',
                    'user_pref("browser.aboutwelcome.enabled", false);',
                    'user_pref("xpinstall.signatures.required", false);',
                    'user_pref("network.http.http3.enable", false);',
                    'user_pref("network.trr.mode", 5);',
                    'user_pref("media.peerconnection.ice.default_address_only", true);',
                    'user_pref("media.peerconnection.ice.no_host", true);',
                    f'user_pref("intl.accept_languages", "{lang},en-US,en");',
                    'user_pref("permissions.default.geo", 2);',
                    'user_pref("geo.enabled", false);',
                    'user_pref("network.protocol-handler.external.claude", true);',
                    'user_pref("network.protocol-handler.warn-external.claude", false);',
                ]
                if not (web_prof / ".parentlock").exists():
                    try:
                        (web_prof / "user.js").write_text("\n".join(ujs) + "\n", "utf-8")
                    except OSError:
                        pass
                subprocess.Popen(
                    [exe_path, "-profile", str(web_prof), "-foreground", url],
                    env=launch_env,
                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                )
                self._last_launch_mode = "web"
                return
            if fam == "webkit":
                app_root = Path(exe_path)
                for par in app_root.parents:
                    if par.suffix.lower() == ".app":
                        app_root = par
                        break
                cmd_wk = ["open"]
                if tz:
                    cmd_wk.extend(["--env", f"TZ={tz}"])
                cmd_wk.extend(["-a", str(app_root), url])
                subprocess.Popen(cmd_wk, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                self._last_launch_mode = "web"
                return
            args = [
                f"--user-data-dir={web_prof}",
                "--profile-directory=Default",
                f"--lang={lang}",
                f"--accept-lang={lang},en",
                "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
                "--disable-quic",
                "--no-first-run",
                "--no-default-browser-check",
            ]
            if kid == "fp_chromium" and tz:
                args.append(f"--timezone={tz}")
            chr_ext = str(k.get("chromiumExtDir") or "")
            if chr_ext and (Path(chr_ext) / "manifest.json").is_file() and kid != "chrome":
                args.append("--disable-features=DisableLoadExtensionCommandLineSwitch")
                args.append(f"--load-extension={chr_ext}")
            args.append(url)
            subprocess.Popen(
                [exe_path, *args],
                env=launch_env,
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            self._last_launch_mode = "web"
            return
        subprocess.run(["open", url], check=False, timeout=5)
        self._last_launch_mode = "web"

    def _desktop_launch(self, fallback_web_url: str | None = "https://claude.ai/new") -> None:
        _ensure_direct_safe(self.embed_mode)
        if os.environ.get("CLAUDE_SWITCHER_TEST") == "1":
            self._last_launch_mode = "web" if (os.environ.get("CLAUDE_SWITCHER_TEST_NO_EXE") == "1" and fallback_web_url) else "desktop"
            return
        was_running = self._desktop_is_running()
        app = self._claude_app_bundle()
        if not app:
            if fallback_web_url:
                self._launch_web_in_selected_kernel(fallback_web_url)
                return
            raise RuntimeError("未检测到 /Applications/Claude.app，可点击「内核网页版打开」使用所选浏览器内核登录，或先安装 Claude 桌面客户端")
        if was_running:
            subprocess.run(["open", "-a", str(app)], check=False, timeout=5)
            self._last_launch_mode = "focus"
            return
        ip_tz = self._active_exit_ip_timezone()
        if ip_tz:
            r = subprocess.run(["open", "--env", f"TZ={ip_tz}", "-a", str(app)], capture_output=True, check=False, timeout=5)
            if r.returncode == 0:
                self._last_launch_mode = "desktop"
                return
        subprocess.run(["open", "-a", str(app)], check=False, timeout=5)
        self._last_launch_mode = "desktop"

    def _sync_client_settings(self, from_dir: Path, to_dir: Path) -> str:
        n = 0
        src_cfg = from_dir / "config.json"
        dst_cfg = to_dir / "config.json"
        if src_cfg.is_file():
            try:
                a = json.loads(src_cfg.read_text("utf-8", "ignore"))
                b = json.loads(dst_cfg.read_text("utf-8", "ignore")) if dst_cfg.is_file() else {}
                if isinstance(a, dict) and isinstance(b, dict):
                    changed = False
                    for k in self.CONFIG_KEYS:
                        if k in a:
                            b[k] = a[k]
                            changed = True
                            n += 1
                    if changed:
                        _write_file_safe(dst_cfg, json.dumps(b, ensure_ascii=False, indent=2))
            except Exception:
                pass
        for fn in self.WHOLE_FILES:
            s = from_dir / fn
            if s.is_file():
                try:
                    shutil.copy2(s, to_dir / fn)
                    n += 1
                except OSError:
                    pass
        return "已同步客户端设置（字号、主题、窗口布局等）" if n > 0 else ""

    def _target_session_dir(self, profile_dir: Path) -> Path | None:
        root = profile_dir / "claude-code-sessions"
        if not root.is_dir():
            return None
        acc_id = ""
        cfg_p = profile_dir / "config.json"
        if cfg_p.is_file():
            m = re.search(r'"lastKnownAccountUuid"\s*:\s*"([^"]+)"', cfg_p.read_text("utf-8", "ignore"))
            if m:
                acc_id = m.group(1)
        q = _QuotaReader.read(profile_dir)
        q_org = q.get("_org", "") if q else ""
        if acc_id and (root / acc_id).is_dir():
            orgs = [d for d in (root / acc_id).iterdir() if d.is_dir()]
            if orgs:
                for d in orgs:
                    if q_org and d.name.lower() == q_org.lower():
                        return d
                return max(orgs, key=lambda d: d.stat().st_mtime)
        org_dirs = [o for a in root.iterdir() if a.is_dir() for o in a.iterdir() if o.is_dir()]
        if not org_dirs:
            return None
        for d in org_dirs:
            if q_org and d.name.lower() == q_org.lower():
                return d
        return max(org_dirs, key=lambda d: d.stat().st_mtime)

    def _sync_sessions(self, from_dir: Path, to_dir: Path) -> tuple[str, int, int]:
        target = self._target_session_dir(to_dir)
        if not target:
            return "新账号尚无会话目录（首次登录后再切换即可自动同步）", 0, 0
        src_root = from_dir / "claude-code-sessions"
        to_root = to_dir / "claude-code-sessions"
        if not src_root.is_dir():
            return "", 0, 0
        existing = {f.name.lower() for f in target.glob("local_*.json")}
        deleted: set[str] = set()
        for r in (src_root, to_root):
            if r.is_dir():
                for df in r.rglob("deleted_*"):
                    deleted.add(df.name[8:].lower())
        removed = 0
        for did in deleted:
            if not list(to_root.rglob(f"deleted_{did}")):
                try:
                    (target / f"deleted_{did}").write_text(str(_now_ms()), "utf-8")
                except OSError:
                    pass
            for lf in list(to_root.rglob(f"local_{did}.json")):
                try:
                    lf.unlink()
                    removed += 1
                    existing.discard(lf.name.lower())
                except OSError:
                    pass
        copied = 0
        for f in src_root.rglob("local_*.json"):
            nm = f.name
            if nm.lower() in existing:
                continue
            sid = f.stem[6:].lower()
            if sid in deleted:
                continue
            try:
                shutil.copy2(f, target / nm)
                existing.add(nm.lower())
                copied += 1
            except OSError:
                pass
        msg = "会话记录已是最新" if copied == 0 else f"已同步 {copied} 条会话记录"
        if removed > 0:
            msg += f"，同步删除 {removed} 条"
        return msg, copied, removed

    def _find_stored_desktop(self, pid: str) -> Path:
        if self.profiles_dir.is_dir():
            for d in self.profiles_dir.iterdir():
                if d.is_dir():
                    m = self._read_marker(d)
                    if m and m[0] == pid:
                        return d
        raise RuntimeError("找不到该账号存档")

    def _find_any_desktop(self, pid: str) -> Path:
        am = self._ensure_active_marker()
        if am and am[0] == pid:
            return self.active_dir
        return self._find_stored_desktop(pid)

    def _desktop_switch_core(self, prepare_target, open_explicit: bool = False, fallback_url: str | None = "https://claude.ai/new") -> None:
        _ensure_direct_safe(self.embed_mode)
        with self._switch_lock:
            self._last_launch_mode = "none"
            self.profiles_dir.mkdir(parents=True, exist_ok=True)
            self.active_dir.parent.mkdir(parents=True, exist_ok=True)
            am = self._ensure_active_marker()
            parked: Path | None = None
            if am:
                parked = self.profiles_dir / am[0]
                if parked.exists():
                    raise RuntimeError(f"存档目录已存在：{parked}")
            target: Path = prepare_target()
            self._desktop_close()
            moved_out = False
            try:
                if am and parked is not None:
                    shutil.move(str(self.active_dir), str(parked))
                    moved_out = True
                elif self.active_dir.is_dir():
                    for sub_nm in ("claude-code-sessions", "scratch-workspaces"):
                        s_sub = self.active_dir / sub_nm
                        d_sub = target / sub_nm
                        if s_sub.is_dir() and not d_sub.exists():
                            try:
                                shutil.move(str(s_sub), str(d_sub))
                            except Exception:
                                pass
                    for f_nm in ("claude_desktop_config.json", "window-state.json", "ccd-session-presets.json", "config.json"):
                        s_f = self.active_dir / f_nm
                        d_f = target / f_nm
                        if s_f.is_file() and not d_f.exists():
                            try:
                                shutil.copy2(s_f, d_f)
                            except Exception:
                                pass
                    shutil.rmtree(self.active_dir)
                shutil.move(str(target), str(self.active_dir))
                m = self._read_marker(self.active_dir)
                if m:
                    self._write_marker(self.active_dir, m[0], m[1])
                st = self._settings_get()
                sync_msgs = []
                if parked is not None and st.get("syncSessions"):
                    s_msg, _, _ = self._sync_sessions(parked, self.active_dir)
                    if s_msg:
                        sync_msgs.append(s_msg)
                if parked is not None and st.get("syncClientSettings"):
                    c_msg = self._sync_client_settings(parked, self.active_dir)
                    if c_msg:
                        sync_msgs.append(c_msg)
                self._last_sync = "；".join(sync_msgs)
            except Exception:
                if moved_out and parked is not None and not self.active_dir.exists() and parked.exists():
                    try:
                        shutil.move(str(parked), str(self.active_dir))
                    except Exception:
                        pass
                raise
            if open_explicit:
                try:
                    self._desktop_launch(fallback_url)
                except Exception:
                    if fallback_url:
                        try:
                            self._launch_web_in_selected_kernel(fallback_url)
                        except Exception:
                            pass

    def _desktop_switch(self, pid: str, force_launch: bool = False, force_desktop: bool = False) -> None:
        am = self._ensure_active_marker()
        if am and am[0] == pid:
            if force_launch:
                if force_desktop:
                    self._desktop_launch("https://claude.ai/new")
                else:
                    self._launch_preferred(pid)
            else:
                self._last_launch_mode = "none"
            return
        target = self._find_stored_desktop(pid)
        self._desktop_switch_core(lambda: target, open_explicit=False)
        if force_launch:
            if force_desktop:
                self._desktop_launch("https://claude.ai/new")
            else:
                self._launch_preferred(pid)

    def _desktop_add(self, remark: str, login_mode: str = "auto", open_now: bool = True) -> None:
        remark = (remark or "").strip() or "新账号"
        lm = (login_mode or "auto").strip().lower()
        force_web = (lm == "web") or (lm == "auto" and (bool(self._settings_get().get("preferWebKernelOpen", True)) or self._claude_app_bundle() is None))
        created_id = [""]

        def _prep() -> Path:
            am = self._read_marker(self.active_dir) if self.active_dir.is_dir() else None
            nid = self._new_desktop_id(am[0] if am else None)
            created_id[0] = nid
            d = self.profiles_dir / nid
            d.mkdir(parents=True, exist_ok=True)
            self._write_marker(d, nid, remark, "web" if force_web else "desktop")
            cfg_mcp = self.active_dir / "claude_desktop_config.json"
            if cfg_mcp.is_file():
                shutil.copy2(cfg_mcp, d / "claude_desktop_config.json")
            return d

        self._desktop_switch_core(_prep, open_explicit=bool(open_now and not force_web), fallback_url="https://claude.ai/login")
        if open_now and force_web:
            self._launch_web_in_selected_kernel("https://claude.ai/login", created_id[0])

    def _desktop_rename(self, pid: str, remark: str) -> None:
        remark = (remark or "").strip()
        if not remark:
            return
        d = self._find_any_desktop(pid)
        m = self._read_marker(d)
        if not m:
            raise RuntimeError("账号标记缺失")
        mp = d / self.MARKER
        old_mt = mp.stat().st_mtime if mp.exists() else time.time()
        self._write_marker(d, m[0], remark)
        os.utime(mp, (old_mt, old_mt))

    def _clear_active_auth_keep_sessions(self, d: Path) -> None:
        if not d.is_dir():
            return
        _remove_links_recursive(d)
        if _has_links_recursive(d):
            raise RuntimeError(f"目录内仍有符号链接未拆除，已停止：{d}")
        cfg_p = d / "config.json"
        safe_cfg: dict[str, Any] = {}
        if cfg_p.is_file():
            try:
                raw = json.loads(cfg_p.read_text("utf-8", "ignore"))
                if isinstance(raw, dict):
                    for k in self.CONFIG_KEYS:
                        if k in raw:
                            safe_cfg[k] = raw[k]
            except Exception:
                pass
        keep_dirs = {"claude-code-sessions", "scratch-workspaces"}
        keep_files = {"claude_desktop_config.json", "window-state.json", "ccd-session-presets.json"}
        for item in list(d.iterdir()):
            if item.is_dir() and item.name in keep_dirs:
                continue
            if item.is_file() and item.name in keep_files:
                continue
            if item.is_dir() and not item.is_symlink():
                shutil.rmtree(item)
            else:
                item.unlink(missing_ok=True)
        if safe_cfg:
            _write_file_safe(cfg_p, json.dumps(safe_cfg, ensure_ascii=False))

    def _close_web_kernel_processes(self, target_dir: Path) -> None:
        try:
            marker = str(target_dir)
            r = subprocess.run(["ps", "-axo", "pid=,args="], capture_output=True, text=True, timeout=3)
            killed = False
            for ln in (r.stdout or "").splitlines():
                parts = ln.strip().split(None, 1)
                if len(parts) == 2 and parts[0].isdigit() and marker in parts[1]:
                    pid = int(parts[0])
                    if pid != os.getpid():
                        try:
                            os.kill(pid, 15)
                            killed = True
                        except OSError:
                            pass
            if killed:
                time.sleep(0.35)
        except Exception:
            pass

    def _desktop_delete(self, pid: str) -> None:
        with self._switch_lock:
            wk_root = self.profiles_dir / "web-kernels"
            if wk_root.is_dir():
                pref = re.sub(r"[^A-Za-z0-9_\-]", "_", f"{pid}_").lower()
                for wd in list(wk_root.iterdir()):
                    if wd.is_dir() and wd.name.lower().startswith(pref):
                        self._close_web_kernel_processes(wd)
                        shutil.rmtree(wd, ignore_errors=True)
            am = self._ensure_active_marker()
            if am and am[0] == pid:
                candidates: list[dict] = []
                if self.profiles_dir.is_dir():
                    for sub in self.profiles_dir.iterdir():
                        if sub.is_dir():
                            sm = self._read_marker(sub)
                            if sm and sm[0] != pid:
                                candidates.append(self._make_desktop_profile(sub, sm, False))
                candidates.sort(key=lambda x: x.get("_ts", 0.0), reverse=True)
                nxt = candidates[0] if candidates else None
                self._desktop_close()
                self._last_launch_mode = "none"
                self._live_last.pop(pid, None)
                if nxt:
                    nxt_dir = Path(nxt["dir"])
                    st = self._settings_get()
                    if st.get("syncSessions"):
                        try:
                            self._sync_sessions(self.active_dir, nxt_dir)
                        except Exception:
                            pass
                    if st.get("syncClientSettings"):
                        try:
                            self._sync_client_settings(self.active_dir, nxt_dir)
                        except Exception:
                            pass
                    _remove_links_recursive(self.active_dir)
                    if _has_links_recursive(self.active_dir):
                        raise RuntimeError(f"目录内仍有符号链接未拆除，已停止：{self.active_dir}")
                    shutil.rmtree(self.active_dir)
                    shutil.move(str(nxt_dir), str(self.active_dir))
                    nm = self._read_marker(self.active_dir)
                    if nm:
                        self._write_marker(self.active_dir, nm[0], nm[1])
                    # 删除账号时仅静默切回剩余存档，绝不自动启动客户端或浏览器
                else:
                    self._clear_active_auth_keep_sessions(self.active_dir)
                return
            d = self._find_stored_desktop(pid)
            if d.resolve().parent != self.profiles_dir.resolve():
                raise RuntimeError("存档路径异常，已拒绝删除")
            _remove_links_recursive(d)
            if _has_links_recursive(d):
                raise RuntimeError(f"存档内仍有符号链接未拆除，已停止：{d}")
            self._live_last.pop(pid, None)
            shutil.rmtree(d)

    def _desktop_merge_all(self) -> str:
        with self._switch_lock:
            profiles = self._desktop_load()
            if len(profiles) < 2:
                raise RuntimeError("至少需要两个桌面账号才能合并会话记录")
            copied = removed = skipped = 0
            for to_p in profiles:
                to_d = Path(to_p["dir"])
                if not self._target_session_dir(to_d):
                    skipped += 1
                    continue
                for fr_p in profiles:
                    if fr_p["id"] == to_p["id"]:
                        continue
                    _, c, r = self._sync_sessions(Path(fr_p["dir"]), to_d)
                    copied += c
                    removed += r
            msg = f"已合并 {len(profiles)} 个账号：补齐 {copied} 条会话记录"
            if removed:
                msg += f"，同步删除 {removed} 条"
            if skipped:
                msg += "；部分未登录账号已跳过"
            return msg

    def _best_desktop_account(self) -> dict | None:
        inactives = [p for p in self._desktop_load() if not p["active"]]
        if not inactives:
            return None

        def _score(p: dict) -> tuple[int, int]:
            q = p.get("quota") or {}
            sd = q.get("sevenDay", -1)
            fh = q.get("fiveHour", -1)
            return (999 if sd is None or sd < 0 else int(sd), 999 if fh is None or fh < 0 else int(fh))

        inactives.sort(key=_score)
        return inactives[0]

    # -------------------------------------------------------- 终端 CLI 多账号管理与切号（~/.claude-accounts）
    def _cli_fill_account(self, d: Path, json_path: Path, folder: str, remark: str) -> dict:
        logged_in = (d / ".credentials.json").is_file() or (folder == "default" and _read_keychain_claude_cred() is not None)
        email = ""
        for cand in (json_path, d / ".claude.json"):
            if cand.is_file():
                m = re.search(r'"emailAddress"\s*:\s*"([^"]+)"', cand.read_text("utf-8", "ignore"))
                if m:
                    email = m.group(1)
                    break
        return {
            "id": folder,
            "remark": remark,
            "email": email,
            "loggedIn": logged_in,
            "isDefault": folder == "default",
            "dir": str(d),
        }

    def _cli_connect_shared(self, acc_dir: Path) -> None:
        self.cli_main_dir.mkdir(parents=True, exist_ok=True)
        for sd in self.SHARED_DIRS:
            target = self.cli_main_dir / sd
            link = acc_dir / sd
            target.mkdir(parents=True, exist_ok=True)
            if _is_link(link):
                continue
            if link.is_dir():
                for entry in list(link.iterdir()):
                    dst = target / entry.name
                    if not dst.exists():
                        shutil.move(str(entry), str(dst))
                if not any(link.iterdir()):
                    link.rmdir()
                else:
                    link.rename(acc_dir / f"{sd}.bak-{_now_str('%Y%m%d%H%M%S')}")
            os.symlink(str(target), str(link))

    def _cli_load(self) -> list[dict]:
        out = [self._cli_fill_account(self.cli_main_dir, self.home / ".claude.json", "default", "原始账号")]
        if self.cli_accounts_dir.is_dir():
            for d in sorted(self.cli_accounts_dir.iterdir(), key=lambda p: p.name.lower()):
                if not d.is_dir():
                    continue
                rf = d / ".remark"
                remark = rf.read_text("utf-8", "ignore").strip() if rf.is_file() else d.name
                out.append(self._cli_fill_account(d, d / ".claude.json", d.name, remark or d.name))
        return out

    def _cli_create(self, remark: str) -> dict:
        remark = (remark or "").strip() or "终端新账号"
        self.cli_accounts_dir.mkdir(parents=True, exist_ok=True)
        n = 1
        while (self.cli_accounts_dir / f"acc{n}").exists():
            n += 1
        d = self.cli_accounts_dir / f"acc{n}"
        d.mkdir(parents=True, exist_ok=True)
        (d / ".remark").write_text(remark, "utf-8")
        for fn in self.COPY_FILES:
            src = self.cli_main_dir / fn
            if src.is_file():
                shutil.copy2(src, d / fn)
        self._cli_connect_shared(d)
        return self._cli_fill_account(d, d / ".claude.json", f"acc{n}", remark)

    def _cli_rename(self, folder: str, remark: str) -> None:
        if folder == "default":
            raise RuntimeError("原始账号不能修改备注")
        d = self.cli_accounts_dir / folder
        if not d.is_dir():
            raise RuntimeError("找不到该终端账号")
        (d / ".remark").write_text((remark or "").strip() or folder, "utf-8")

    def _cli_delete(self, folder: str) -> None:
        if folder == "default":
            raise RuntimeError("原始账号不能删除")
        d = (self.cli_accounts_dir / folder).resolve()
        if d.parent != self.cli_accounts_dir.resolve() or not d.is_dir():
            raise RuntimeError("路径异常，已拒绝删除")
        _remove_links_recursive(d)
        if _has_links_recursive(d):
            raise RuntimeError(f"共享目录链接尚未完全解除，已停止：{d}")
        shutil.rmtree(d)

    def _cli_repair(self) -> None:
        for a in self._cli_load():
            if not a["isDefault"]:
                self._cli_connect_shared(Path(a["dir"]))

    def _find_claude_cli(self) -> str | None:
        cands = [
            self.home / ".local" / "bin" / "claude",
            Path("/opt/homebrew/bin/claude"),
            Path("/usr/local/bin/claude"),
            self.home / ".npm-global" / "bin" / "claude",
        ]
        for p in os.environ.get("PATH", "").split(":"):
            if p.strip():
                cands.append(Path(p.strip()) / "claude")
        for c in cands:
            try:
                if c.is_file() and os.access(c, os.X_OK):
                    return str(c)
            except OSError:
                pass
        return None

    def _cli_status(self, force: bool = False) -> dict:
        now = time.monotonic()
        if not force and now - self._cli_cache[0] < 30.0:
            return dict(self._cli_cache[1])
        path = self._find_claude_cli()
        ver = ""
        ver_cache_f = self.state_dir / "cli-version-cache.json"
        if path:
            mtime_ns = 0
            try:
                mtime_ns = Path(path).stat().st_mtime_ns
            except Exception:
                pass
            if not force and ver_cache_f.is_file():
                try:
                    cd = json.loads(ver_cache_f.read_text("utf-8"))
                    if cd.get("path") == path and cd.get("mtime_ns") == mtime_ns and cd.get("version"):
                        ver = str(cd["version"])
                except Exception:
                    pass
            if force or not ver:
                def _probe_bg(p_str: str, mt: int) -> str:
                    try:
                        r = subprocess.run([p_str, "--version"], capture_output=True, text=True, timeout=6)
                        v = (r.stdout or r.stderr or "").strip().splitlines()[0] if (r.stdout or r.stderr) else ""
                        if v:
                            try:
                                self.state_dir.mkdir(parents=True, exist_ok=True)
                                ver_cache_f.write_text(json.dumps({"path": p_str, "mtime_ns": mt, "version": v}, ensure_ascii=False), "utf-8")
                            except Exception:
                                pass
                            self._cli_cache = (time.monotonic(), {"installed": True, "path": p_str, "version": v})
                        return v
                    except Exception:
                        return ""
                if force:
                    ver = _probe_bg(path, mtime_ns)
                else:
                    threading.Thread(target=_probe_bg, args=(path, mtime_ns), daemon=True).start()
        res = {"installed": bool(path), "path": path or "", "version": ver}
        self._cli_cache = (now, res)
        return dict(res)

    def _cli_install(self) -> None:
        script = (
            'tell application "Terminal"\n'
            '  activate\n'
            '  do script "echo \'正在通过官方脚本安装 Claude Code CLI...\'; curl -fsSL https://claude.ai/install.sh | bash; echo \'安装完成，请返回 Guardline 面板点击重新检测。\'"\n'
            'end tell'
        )
        subprocess.run(["osascript", "-e", script], check=False, timeout=8)

    def _ensure_mac_browser_helper(self) -> Path:
        helper = self.state_dir / "guardline-open-url.py"
        code = (
            "#!/usr/bin/env python3\n"
            "import json, os, re, subprocess, sys\n"
            "from pathlib import Path\n"
            "url = sys.argv[1] if len(sys.argv) > 1 else ''\n"
            "if not url.startswith(('http://', 'https://')):\n"
            "    sys.exit(1)\n"
            "iso = Path.home() / 'Library/Application Support/RouterPanel/isolation'\n"
            "bj = iso / 'browser_engine.json'\n"
            "cfg = json.loads(bj.read_text('utf-8')) if bj.is_file() else {}\n"
            "kid = str(cfg.get('kernel_id') or 'fp_chromium')\n"
            "fam = str(cfg.get('family') or 'chromium')\n"
            "exe = str(cfg.get('exe_path') or '')\n"
            "lang = str(cfg.get('language') or 'en-US')\n"
            "tz = os.environ.get('TZ') or str(cfg.get('timezone') or '')\n"
            "acc = 'cli_' + Path(os.environ['CLAUDE_CONFIG_DIR']).name if os.environ.get('CLAUDE_CONFIG_DIR') else 'default'\n"
            "pdir = Path.home() / 'Library/Application Support/Claude-profiles/web-kernels' / re.sub(r'[^A-Za-z0-9_\\-]', '_', f'{acc}_{kid}')\n"
            "pdir.mkdir(parents=True, exist_ok=True)\n"
            "env = dict(os.environ)\n"
            "if tz: env['TZ'] = tz\n"
            "if exe and Path(exe).is_file():\n"
            "    if fam == 'gecko':\n"
            "        subprocess.Popen([exe, '-profile', str(pdir), '-foreground', url], env=env)\n"
            "        sys.exit(0)\n"
            "    if fam == 'webkit':\n"
            "        app = next((p for p in Path(exe).parents if p.suffix.lower() == '.app'), Path(exe))\n"
            "        subprocess.Popen(['open', '-a', str(app), url], env=env)\n"
            "        sys.exit(0)\n"
            "    subprocess.Popen([exe, f'--user-data-dir={pdir}', '--profile-directory=Default', f'--lang={lang}', '--force-webrtc-ip-handling-policy=disable_non_proxied_udp', '--disable-quic', '--no-first-run', '--no-default-browser-check', url], env=env)\n"
            "    sys.exit(0)\n"
            "subprocess.run(['open', url], check=False)\n"
        )
        helper.write_text(code, "utf-8")
        try:
            helper.chmod(0o755)
        except OSError:
            pass
        return helper

    def _cli_launch(self, folder: str, proj_dir: str, mode: str) -> None:
        _ensure_direct_safe(self.embed_mode)
        acc = next((x for x in self._cli_load() if x["id"] == folder), None)
        if not acc:
            raise RuntimeError("找不到该终端账号")
        proj = Path((proj_dir or "").strip().strip('"'))
        if not proj_dir or not proj.is_dir():
            raise RuntimeError("请先选择一个存在的项目文件夹")
        st = self._cli_status(False)
        if not st["installed"]:
            st = self._cli_status(True)
        if not st["installed"]:
            raise RuntimeError("尚未检测到 claude 终端命令，请先点击「一键安装」")
        extra = " --resume" if mode == "resume" else (" --continue" if mode == "continue" else "")
        env_part = "" if acc["isDefault"] else f"CLAUDE_CONFIG_DIR={self._sh_quote(acc['dir'])} "
        helper = self._ensure_mac_browser_helper()
        env_part = f"BROWSER={self._sh_quote(str(helper))} " + env_part
        ip_tz = self._active_exit_ip_timezone()
        if ip_tz:
            env_part = f"TZ={self._sh_quote(ip_tz)} " + env_part
        unset_px = "unset HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy; "
        sh_cmd = f"cd {self._sh_quote(str(proj))} && {unset_px}{env_part}{self._sh_quote(st['path'])}{extra}"
        osa_cmd = sh_cmd.replace("\\", "\\\\").replace('"', '\\"')
        osa = f'tell application "Terminal"\n  activate\n  do script "{osa_cmd}"\nend tell'
        subprocess.run(["osascript", "-e", osa], check=False, timeout=8)
        self._save_recent_dir(str(proj))

    @staticmethod
    def _sh_quote(s: str) -> str:
        return "'" + s.replace("'", "'\"'\"'") + "'"

    def _load_recent_dirs(self) -> list[str]:
        rf = self.cli_accounts_dir / "recent-dirs.txt"
        out = []
        if rf.is_file():
            for ln in rf.read_text("utf-8", "ignore").splitlines():
                p = ln.strip()
                if p and Path(p).is_dir() and p not in out:
                    out.append(p)
        if not out and self.home.is_dir():
            out.append(str(self.home))
        return out[:12]

    def _save_recent_dir(self, d: str) -> None:
        self.cli_accounts_dir.mkdir(parents=True, exist_ok=True)
        cur = [x for x in self._load_recent_dirs() if x != d]
        cur.insert(0, d)
        (self.cli_accounts_dir / "recent-dirs.txt").write_text("\n".join(cur[:15]), "utf-8")

    def _pick_dir(self, start: str = "") -> str:
        osa = 'POSIX path of (choose folder with prompt "选择项目文件夹")'
        if start and Path(start).is_dir():
            safe_p = start.replace("\\", "\\\\").replace('"', '\\"')
            osa = f'POSIX path of (choose folder with prompt "选择项目文件夹" default location (POSIX file "{safe_p}"))'
        try:
            r = subprocess.run(["osascript", "-e", osa], capture_output=True, text=True, timeout=60)
            if r.returncode == 0 and (r.stdout or "").strip():
                return r.stdout.strip().rstrip("/")
        except Exception:
            pass
        return ""

    # -------------------------------------------------------- 官方实时额度查询
    def _query_oauth_usage_by_token(self, tok: str) -> dict:
        _ensure_direct_safe(self.embed_mode)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        req = urllib.request.Request(
            "https://api.anthropic.com/api/oauth/usage",
            headers={
                "Authorization": f"Bearer {tok}",
                "anthropic-beta": "oauth-2025-04-20",
                "User-Agent": "claude-tools",
            },
        )
        try:
            with opener.open(req, timeout=16) as resp:
                d = json.loads(resp.read().decode("utf-8", "ignore"))
        except urllib.error.HTTPError as e:
            if e.code == 401:
                raise RuntimeError("登录凭证已失效，请重新完成官方授权登录")
            if e.code == 429:
                raise RuntimeError("官方接口限流，请稍后再试")
            raise RuntimeError(f"连接官方服务器失败：HTTP {e.code}")

        def _win(name: str) -> dict | None:
            w = d.get(name) if isinstance(d, dict) else None
            if not isinstance(w, dict) or w.get("utilization") is None:
                return None
            reset_ms = 0
            ra = w.get("resets_at")
            if isinstance(ra, str) and ra:
                try:
                    dt = datetime.datetime.fromisoformat(ra.replace("Z", "+00:00"))
                    reset_ms = int(dt.timestamp() * 1000)
                except Exception:
                    pass
            return {"used": int(round(float(w["utilization"]))), "resetAt": reset_ms}

        return {"session": _win("five_hour"), "week": _win("seven_day"), "at": _now_str("%H:%M:%S")}

    def _cli_usage(self, folder: str) -> dict:
        _ensure_direct_safe(self.embed_mode)
        acc = next((x for x in self._cli_load() if x["id"] == folder), None)
        if not acc:
            raise RuntimeError("找不到该终端账号")
        cred_obj = None
        cred_p = Path(acc["dir"]) / ".credentials.json"
        if cred_p.is_file():
            try:
                cred_obj = json.loads(cred_p.read_text("utf-8", "ignore"))
            except Exception:
                pass
        elif acc["isDefault"]:
            cred_obj = _read_keychain_claude_cred()
        if isinstance(cred_obj, dict):
            oauth = cred_obj.get("claudeAiOauth") if isinstance(cred_obj.get("claudeAiOauth"), dict) else cred_obj
            tok = str(oauth.get("accessToken") or "").strip()
            if tok:
                return self._query_oauth_usage_by_token(tok)
        raise RuntimeError("该终端账号尚未登录或本地未找到可用 OAuth 令牌")

    def _desktop_usage(self, pid: str) -> dict:
        now = time.time()
        if pid in self._live_backoff and now < self._live_backoff[pid]:
            ans = dict(self._live_last.get(pid) or {"session": None, "week": None, "hist": []})
            ans["nextAt"] = int(self._live_backoff[pid] * 1000)
            return ans
        err = None
        try:
            d = self._find_any_desktop(pid)
            q = _QuotaReader.read(d)
            if q and (q.get("fiveHour", -1) >= 0 or q.get("sevenDay", -1) >= 0):
                res = {
                    "session": {"used": q["fiveHour"], "resetAt": q.get("fiveReset", 0)} if q.get("fiveHour", -1) >= 0 else None,
                    "week": {"used": q["sevenDay"], "resetAt": q.get("sevenReset", 0)} if q.get("sevenDay", -1) >= 0 else None,
                    "at": _now_str("%H:%M:%S"),
                    "hist": q.get("samples", []),
                }
                self._live_last[pid] = res
            else:
                kc = _read_keychain_claude_cred()
                oauth = kc.get("claudeAiOauth") if isinstance(kc, dict) and isinstance(kc.get("claudeAiOauth"), dict) else kc
                tok = str((oauth or {}).get("accessToken") or "").strip()
                if not tok:
                    raise RuntimeError("尚未读取到该桌面账号的本地配额样本或授权凭证")
                res = self._query_oauth_usage_by_token(tok)
                res["hist"] = []
                self._live_last[pid] = res
        except Exception as exc:
            err = str(exc)
        nxt = now + 120.0
        self._live_backoff[pid] = nxt
        ans = dict(self._live_last.get(pid) or {"session": None, "week": None, "hist": []})
        ans["error"] = err
        ans["nextAt"] = int(nxt * 1000)
        return ans

    # -------------------------------------------------------- 会话列表与 Token 统计
    def _all_sessions(self) -> list[dict]:
        profiles = self._desktop_load()
        if not any(p.get("active") for p in profiles) and (self.active_dir / "claude-code-sessions").is_dir():
            profiles = [*profiles, {"id": "_local", "remark": "本地保留会话", "dir": str(self.active_dir), "active": False}]
        org_labels: dict[str, str] = {}
        for p in profiles:
            q = _QuotaReader.read(Path(p["dir"]))
            if q and q.get("_org") and q["_org"] not in org_labels:
                org_labels[q["_org"]] = p["remark"]
        deleted: set[str] = set()
        for p in profiles:
            r = Path(p["dir"]) / "claude-code-sessions"
            if r.is_dir():
                for df in r.rglob("deleted_*"):
                    deleted.add(df.name[8:].lower())
        seen: set[str] = set()
        out: list[dict] = []
        str_re = re.compile(r'"(sessionId|cliSessionId|title|model|cwd)":"((?:[^"\\]|\\.)*)"')
        num_re = re.compile(r'"(createdAt|lastActivityAt)":(\d+)')
        arch_re = re.compile(r'"isArchived":(true|false)')
        for p in profiles:
            r = Path(p["dir"]) / "claude-code-sessions"
            if not r.is_dir():
                continue
            for f in r.rglob("local_*.json"):
                try:
                    with open(f, "rb") as fp:
                        head = fp.read(16384).decode("utf-8", "ignore")
                    cut = head.find('"remoteMcpServersConfig"')
                    if cut > 0:
                        head = head[:cut]
                    fields: dict[str, str] = {}
                    for m in str_re.finditer(head):
                        if m.group(1) not in fields:
                            try:
                                fields[m.group(1)] = json.loads('"' + m.group(2) + '"')
                            except Exception:
                                fields[m.group(1)] = m.group(2)
                    sid = fields.get("sessionId")
                    if not sid or sid in seen:
                        continue
                    clean_id = sid[6:] if sid.startswith("local_") else sid
                    if clean_id.lower() in deleted:
                        continue
                    seen.add(sid)
                    nums: dict[str, int] = {}
                    for m in num_re.finditer(head):
                        if m.group(1) not in nums:
                            nums[m.group(1)] = int(m.group(2))
                    am = arch_re.search(head)
                    org = f.parent.name
                    out.append({
                        "id": sid,
                        "cli": fields.get("cliSessionId", ""),
                        "title": fields.get("title", ""),
                        "model": fields.get("model", ""),
                        "cwd": fields.get("cwd", ""),
                        "account": org_labels.get(org, f"其他账号 · {org[:8]}"),
                        "profile": p["remark"],
                        "created": nums.get("createdAt", 0),
                        "last": nums.get("lastActivityAt", 0),
                        "archived": bool(am and am.group(1) == "true"),
                    })
                except Exception:
                    continue
        out.sort(key=lambda x: x["last"], reverse=True)
        return out

    def _recent_active_sessions(self, minutes: int = 60) -> list[dict]:
        now = _now_ms()
        out = []
        for s in self._all_sessions():
            if s["archived"] or s["last"] <= 0:
                continue
            diff_min = (now - s["last"]) // 60000
            if 0 <= diff_min <= minutes:
                out.append({
                    "title": s["title"] or "未命名会话",
                    "minutes": int(diff_min),
                    "origin": s["profile"],
                })
                if len(out) >= 5:
                    break
        return out

    # -------------------------------------------------------- 定价与 Token 统计
    def _pricing_all(self) -> list[dict]:
        p = self.state_dir / "pricing.json"
        if p.is_file():
            try:
                lst = json.loads(p.read_text("utf-8"))
                if isinstance(lst, list) and lst:
                    return lst
            except Exception:
                pass
        return [dict(x) for x in DEFAULT_PRICES]

    def _pricing_save(self, raw_list: list) -> list[dict]:
        clean = []
        for d in raw_list or []:
            if isinstance(d, dict) and str(d.get("Key") or "").strip():
                clean.append({
                    "Key": str(d["Key"]).strip(),
                    "Input": float(d.get("Input") or 0),
                    "Output": float(d.get("Output") or 0),
                    "CacheRead": float(d.get("CacheRead") or 0),
                    "CacheWrite5m": float(d.get("CacheWrite5m") or 0),
                    "CacheWrite1h": float(d.get("CacheWrite1h") or 0),
                })
        _write_file_safe(self.state_dir / "pricing.json", json.dumps(clean, ensure_ascii=False, indent=2))
        return self._pricing_all()

    def _pricing_find(self, prices: list[dict], model: str) -> dict | None:
        if not model:
            return None
        ml = model.lower()
        hits = [p for p in prices if p.get("Key") and ml.startswith(p["Key"].lower())]
        hits.sort(key=lambda p: len(p["Key"]), reverse=True)
        return hits[0] if hits else None

    @staticmethod
    def _cost_of(rec: dict, price: dict | None) -> float:
        if not price:
            return 0.0
        return (
            rec["in"] * price["Input"]
            + rec["out"] * price["Output"]
            + rec["cr"] * price["CacheRead"]
            + rec["cw5"] * price["CacheWrite5m"]
            + rec["cw1"] * price["CacheWrite1h"]
        ) / 1e6

    def _scan_transcripts(self) -> None:
        try:
            root = self.cli_main_dir / "projects"
            files: list[tuple[Path, str]] = []
            if root.is_dir():
                for proj in root.iterdir():
                    if not proj.is_dir():
                        continue
                    for jf in proj.glob("*.jsonl"):
                        files.append((jf, jf.stem))
                    for sd in proj.iterdir():
                        sub = sd / "subagents"
                        if sub.is_dir():
                            for jf in sub.glob("*.jsonl"):
                                files.append((jf, sd.name))
            self._stats_prog = (0, len(files))
            recs: list[dict] = []
            id_re = re.compile(r'"id":"(msg_[^"]+)"')
            mod_re = re.compile(r'"model":"([^"]+)"')
            ts_re = re.compile(r'"timestamp":"([^"]+)"')
            cwd_re = re.compile(r'"cwd":"((?:[^"\\]|\\.)*)"')
            in_re = re.compile(r'"input_tokens":(\d+)')
            out_re = re.compile(r'"output_tokens":(\d+)')
            cr_re = re.compile(r'"cache_read_input_tokens":(\d+)')
            cw_re = re.compile(r'"cache_creation_input_tokens":(\d+)')
            cw5_re = re.compile(r'"ephemeral_5m_input_tokens":(\d+)')
            cw1_re = re.compile(r'"ephemeral_1h_input_tokens":(\d+)')

            def _num(rx, s: str) -> int:
                m = rx.search(s)
                return int(m.group(1)) if m else 0

            for idx, (fp, sid) in enumerate(files, 1):
                try:
                    st = fp.stat()
                    ck = str(fp)
                    cached = self._stats_file_cache.get(ck)
                    if cached and cached[0] == st.st_size and cached[1] == st.st_mtime:
                        recs.extend(cached[2])
                        self._stats_prog = (idx, len(files))
                        continue
                    msgs: dict[str, dict] = {}
                    order: list[str] = []
                    cwd = ""
                    prev_ts = 0.0
                    anon = 0
                    for line in fp.read_text("utf-8", "ignore").splitlines():
                        if not cwd:
                            cm = cwd_re.search(line)
                            if cm:
                                cwd = cm.group(1).replace("\\\\", "\\")
                        ts_val = 0.0
                        tm = ts_re.search(line)
                        if tm:
                            try:
                                ts_val = datetime.datetime.fromisoformat(tm.group(1).replace("Z", "+00:00")).timestamp()
                            except Exception:
                                ts_val = 0.0
                        if '"type":"assistant"' in line and '"usage":{' in line:
                            ui = line.find('"usage":{')
                            head, usage = line[:ui], line[ui:]
                            mm = mod_re.search(head)
                            model = mm.group(1) if mm else "unknown"
                            if model != "<synthetic>":
                                im = id_re.search(line)
                                mid = im.group(1) if im else f"anon{anon}"
                                anon += 1
                                cw = _num(cw_re, usage)
                                cw5 = _num(cw5_re, usage)
                                cw1 = _num(cw1_re, usage)
                                if cw5 + cw1 == 0:
                                    cw5 = cw
                                if mid not in msgs:
                                    msgs[mid] = {
                                        "session": sid, "model": model, "ts": ts_val,
                                        "secs": max(0.0, ts_val - prev_ts) if (ts_val and prev_ts) else 0.0,
                                        "in": 0, "out": 0, "cr": 0, "cw5": 0, "cw1": 0, "cwd": "",
                                    }
                                    order.append(mid)
                                r = msgs[mid]
                                r["in"] = _num(in_re, usage)
                                r["out"] = max(r["out"], _num(out_re, usage))
                                r["cr"] = _num(cr_re, usage)
                                r["cw5"] = cw5
                                r["cw1"] = cw1
                        elif ts_val > 0:
                            prev_ts = ts_val
                    parsed = []
                    for mid in order:
                        r = msgs[mid]
                        if r["ts"] > 0:
                            r["cwd"] = cwd
                            parsed.append(r)
                    self._stats_file_cache[ck] = (st.st_size, st.st_mtime, parsed)
                    recs.extend(parsed)
                except Exception:
                    pass
                self._stats_prog = (idx, len(files))

            acct_map = {s["cli"]: s["account"] for s in self._all_sessions() if s.get("cli")}
            recs.sort(key=lambda x: x["ts"])
            with self._stats_lock:
                self._stats_all = recs
                self._stats_acct_map = acct_map
                self._stats_ready = True
                self._stats_last_scan = time.time()
        finally:
            with self._stats_lock:
                self._stats_scanning = False

    def _stats_query(self, args: dict) -> dict:
        force = str(args.get("force", "")).lower() == "true"
        with self._stats_lock:
            if not self._stats_scanning and (force or not self._stats_ready or time.time() - self._stats_last_scan > 60.0):
                self._stats_scanning = True
                threading.Thread(target=self._scan_transcripts, daemon=True).start()
                if not self._stats_ready:
                    time.sleep(0.25)
            src = list(self._stats_all)
            amap = dict(self._stats_acct_map)
            ready = self._stats_ready
            scanning = self._stats_scanning
            done, tot = self._stats_prog
            scanned_at = datetime.datetime.fromtimestamp(self._stats_last_scan).strftime("%H:%M:%S") if self._stats_last_scan else ""

        res: dict[str, Any] = {
            "scanning": scanning,
            "ready": ready,
            "progress": 0 if tot == 0 else int(done * 100 / tot),
            "scannedAt": scanned_at if ready else "",
        }
        if not ready:
            return res

        prices = self._pricing_all()
        rng = str(args.get("range") or "7d")
        now_dt = datetime.datetime.now()
        today_start = now_dt.replace(hour=0, minute=0, second=0, microsecond=0)
        if rng == "today":
            from_ts = today_start.timestamp()
        elif rng == "30d":
            from_ts = (today_start - datetime.timedelta(days=29)).timestamp()
        elif rng == "all":
            from_ts = 0.0
        else:
            rng = "7d"
            from_ts = (today_start - datetime.timedelta(days=6)).timestamp()

        model_f = str(args.get("model") or "")
        acct_f = str(args.get("account") or "")

        def _acct(r: dict) -> str:
            return amap.get(r["session"], "终端 CLI / 其他")

        def _proj(r: dict) -> str:
            c = r.get("cwd") or ""
            if not c:
                return "(未知)"
            if "scratch-workspaces" in c:
                return "(临时会话)"
            return c

        def _sum(items: list[dict], name: str) -> dict:
            n = len(items)
            i = sum(x["in"] for x in items)
            o = sum(x["out"] for x in items)
            cr = sum(x["cr"] for x in items)
            cw = sum(x["cw5"] + x["cw1"] for x in items)
            cost = sum(self._cost_of(x, self._pricing_find(prices, x["model"])) for x in items)
            prompt = i + cr + cw
            return {
                "name": name, "requests": n, "input": i, "output": o,
                "cacheRead": cr, "cacheWrite": cw, "total": i + o + cr + cw,
                "cost": round(cost, 4),
                "hitRate": 0 if prompt == 0 else round(cr * 100.0 / prompt, 1),
            }

        in_range = [r for r in src if r["ts"] >= from_ts]
        sel = [r for r in in_range if (not model_f or r["model"] == model_f) and (not acct_f or _acct(r) == acct_f)]
        res["range"] = rng
        res["summary"] = _sum(sel, "summary")
        res["models"] = sorted({r["model"] for r in in_range})
        res["accounts"] = sorted({_acct(r) for r in in_range})

        trend = []
        if rng == "today":
            for h in range(now_dt.hour + 1):
                trend.append(_sum([r for r in sel if datetime.datetime.fromtimestamp(r["ts"]).hour == h], f"{h:02d}:00"))
        else:
            first_dt = datetime.datetime.fromtimestamp(min((r["ts"] for r in sel), default=today_start.timestamp())).replace(hour=0, minute=0, second=0, microsecond=0) if rng == "all" else datetime.datetime.fromtimestamp(from_ts)
            if (today_start - first_dt).days > 120:
                first_dt = today_start - datetime.timedelta(days=119)
            by_day: dict[str, list[dict]] = {}
            for r in sel:
                dk = datetime.datetime.fromtimestamp(r["ts"]).strftime("%m/%d")
                by_day.setdefault(dk, []).append(r)
            cur_d = first_dt
            while cur_d <= today_start:
                dk = cur_d.strftime("%m/%d")
                trend.append(_sum(by_day.get(dk, []), dk))
                cur_d += datetime.timedelta(days=1)
        res["trend"] = trend

        by_mod: dict[str, list[dict]] = {}
        by_acc: dict[str, list[dict]] = {}
        by_prj: dict[str, list[dict]] = {}
        for r in sel:
            by_mod.setdefault(r["model"], []).append(r)
            by_acc.setdefault(_acct(r), []).append(r)
            by_prj.setdefault(_proj(r), []).append(r)
        res["byModel"] = sorted([_sum(v, k) for k, v in by_mod.items()], key=lambda x: (-x["cost"], -x["total"]))
        res["byAccount"] = sorted([_sum(v, k) for k, v in by_acc.items()], key=lambda x: -x["total"])
        res["byProject"] = sorted([_sum(v, k) for k, v in by_prj.items()], key=lambda x: -x["total"])[:30]

        logs = []
        for r in sorted(sel, key=lambda x: x["ts"], reverse=True)[:5000]:
            secs = r["secs"]
            spd = (r["out"] / secs) if (0.8 <= secs <= 900 and r["out"] > 20) else 0
            p_hit = self._pricing_find(prices, r["model"])
            logs.append({
                "t": datetime.datetime.fromtimestamp(r["ts"]).strftime("%H:%M:%S" if rng == "today" else "%m/%d %H:%M:%S"),
                "model": r["model"],
                "account": _acct(r),
                "project": _proj(r),
                "input": r["in"],
                "output": r["out"],
                "cacheRead": r["cr"],
                "cacheWrite": r["cw5"] + r["cw1"],
                "cost": round(self._cost_of(r, p_hit), 4),
                "speed": round(spd),
                "secs": round(secs, 1),
                "priced": p_hit is not None,
            })
        res["logs"] = logs
        today_recs = [r for r in src if r["ts"] >= today_start.timestamp()]
        res["today"] = _sum(today_recs, "today")
        res["todayHourly"] = [
            -1 if h > now_dt.hour else _sum([r for r in today_recs if datetime.datetime.fromtimestamp(r["ts"]).hour == h], "h")["total"]
            for h in range(24)
        ]
        month_start = today_start.replace(day=1).timestamp()
        res["month"] = _sum([r for r in src if r["ts"] >= month_start], "month")
        res["sessions"] = len({r["session"] for r in sel})
        return res

    # -------------------------------------------------------- 存储扫描与缓存清理
    def _storage_scan(self) -> dict:
        t0 = time.monotonic()
        items = []
        for p in self._desktop_load():
            pd = Path(p["dir"])
            sz, fc = _measure_dir(pd)
            csz = sum(_measure_dir(pd / c)[0] for c in DESKTOP_CACHE_DIRS)
            items.append({
                "kind": "desktop", "id": p["id"], "name": p["remark"], "path": p["dir"],
                "note": "订阅账号存档 · 当前生效" if p["active"] else "订阅账号隔离存档",
                "exists": pd.is_dir(), "size": sz, "files": fc, "active": p["active"], "cache": csz,
            })
        for kind, name, path, note in (
            ("projects", "对话记录（所有账号共用）", self.cli_main_dir / "projects", "本地共享项目会话目录，会话内容和 Token 统计均来自此处"),
            ("cli", "终端账号目录", self.cli_accounts_dir, "终端 CLI 各账号独立登录与配置（共享对话记录不重复计算）"),
            ("tool", "本地引擎数据", self.state_dir, "设置、操作日志、定价与统计缓存"),
        ):
            sz, fc = _measure_dir(path)
            items.append({
                "kind": kind, "id": "", "name": name, "path": str(path), "note": note,
                "exists": path.is_dir(), "size": sz, "files": fc, "active": False, "cache": 0,
            })
        return {
            "items": items,
            "total": sum(x["size"] for x in items),
            "cleanable": sum(x["cache"] for x in items if not x["active"]),
            "scannedAt": _now_str("%H:%M:%S"),
            "ms": int((time.monotonic() - t0) * 1000),
        }

    def _storage_clean_inactive(self, target_id: str = "") -> int:
        targets = [p for p in self._desktop_load() if not p["active"] and (not target_id or p["id"] == target_id)]
        if not targets:
            raise RuntimeError("没有可清理的已保存非活跃账号" if not target_id else "当前使用中的账号不能直接清存储，请先切换到其他账号")
        freed = 0
        for p in targets:
            pd = Path(p["dir"])
            for c in DESKTOP_CACHE_DIRS:
                cd = pd / c
                if cd.is_dir() and not _is_link(cd):
                    before = _measure_dir(cd)[0]
                    _remove_links_recursive(cd)
                    shutil.rmtree(cd, ignore_errors=True)
                    freed += before
        return freed

    def _cache_build(self) -> list[dict]:
        out = []

        def _add(cid: str, grp: str, lbl: str, p: Path, needs_close: bool):
            if not p.exists() or _is_link(p):
                return
            sz, fc = _measure_dir(p)
            if sz <= 0:
                return
            out.append({
                "id": cid, "group": grp, "label": lbl, "path": str(p),
                "size": sz, "files": fc, "needsClose": needs_close,
            })

        for p in self._desktop_load():
            pd = Path(p["dir"])
            grp = f"订阅账号 · {p['remark']}" + ("（当前生效）" if p["active"] else "")
            for rel, lbl in DESKTOP_CACHE_ITEMS:
                _add(f"desk|{p['id']}|{rel}", grp, lbl, pd / rel, p["active"])
        roots = [(self.cli_main_dir, "终端 CLI · 默认工作目录")]
        for a in self._cli_load():
            if not a["isDefault"]:
                roots.append((Path(a["dir"]), f"终端账号 · {a['remark']}"))
        for i, (rd, grp) in enumerate(roots):
            for rel, lbl in CODE_CACHE_ITEMS:
                _add(f"code|{i}|{rel}", grp, lbl, rd / rel, False)
        return out

    def _cache_scan(self) -> dict:
        items = self._cache_build()
        return {"items": items, "total": sum(x["size"] for x in items), "scannedAt": _now_str("%H:%M:%S")}

    def _cache_clean(self, ids: list[str]) -> str:
        by_id = {x["id"]: x for x in self._cache_build()}
        sel = [by_id[i] for i in (ids or []) if i in by_id]
        if not sel:
            raise RuntimeError("没有选中可清理的缓存项")
        need_close = any(x["needsClose"] for x in sel) and self._desktop_is_running()
        if need_close:
            self._desktop_close()
        freed = 0
        for x in sel:
            p = Path(x["path"])
            if not p.exists() or _is_link(p):
                continue
            before = _measure_dir(p)[0]
            if p.is_file():
                p.unlink(missing_ok=True)
            else:
                _remove_links_recursive(p)
                shutil.rmtree(p, ignore_errors=True)
            freed += before
        return f"清理了 {len(sel)} 项缓存，释放 {freed / 1048576:.1f} MB"

    # -------------------------------------------------------- 状态聚合与 API 路由分发
    def _state(self) -> dict:
        desktop = [{k: v for k, v in p.items() if not k.startswith("_")} for p in self._desktop_load()]
        cli = self._cli_load()
        best = self._best_desktop_account()
        recent = list(self._load_recent_dirs())
        for s in self._all_sessions():
            c = s.get("cwd") or ""
            if c and "scratch-workspaces" not in c and c not in recent and Path(c).is_dir():
                recent.append(c)
                if len(recent) >= 12:
                    break
        app_installed = self._claude_app_bundle() is not None
        bk = self._selected_browser_kernel()
        return {
            "desktop": desktop,
            "desktopRunning": self._desktop_is_running(),
            "desktopInstalled": app_installed,
            "desktopEdition": "macOS 桌面版" if app_installed else "macOS 待安装（支持预建切号）",
            "desktopDataDir": str(self.active_dir),
            "browserKernel": {
                "id": bk["id"],
                "name": bk["name"],
                "shortName": bk["shortName"],
                "family": bk["family"],
                "ready": bk["ready"],
            },
            "cli": cli,
            "recent": recent[:12],
            "cliStatus": self._cli_status(False),
            "best": best["id"] if best else None,
            "switchesToday": self._log_count_today("切换桌面账号") + self._log_count_today("切换并打开账号") + self._log_count_today("智能切号"),
            "settings": self._settings_get(),
            "lastSync": self._last_sync,
            "build": self._build_tag,
            "now": _now_ms(),
        }

    def _diagnose_report(self) -> str:
        lines = [
            f"Guardline 账号中心诊断信息 (macOS)  {_now_str('%Y-%m-%d %H:%M:%S')}",
            "（不含登录令牌、Cookie 与对话正文）",
            "",
            f"系统平台：{sys.platform} ({os.uname().machine})",
            f"Claude.app 安装：{'已安装 (/Applications/Claude.app)' if self._claude_app_bundle() else '未安装'}",
            f"当前数据目录：{self.active_dir} ({'存在' if self.active_dir.is_dir() else '尚不存在'})",
            f"隔离存档目录：{self.profiles_dir} ({'存在' if self.profiles_dir.is_dir() else '尚不存在'})",
            f"终端 CLI 状态：{json.dumps(self._cli_status(True), ensure_ascii=False)}",
            f"桌面账号数量：{len(self._desktop_load())} 个",
            f"终端账号数量：{len(self._cli_load())} 个",
        ]
        return "\n".join(lines) + "\n"

    def _dispatch_api(self, name: str, a: dict) -> Any:
        s = lambda k: str(a.get(k) or "")
        if name == "ping":
            return self._build_tag
        if name == "state":
            return self._state()
        if name in ("ui/show", "ui/theme"):
            return None

        # 代理池
        if name == "proxy/get":
            return self._proxy_get()
        if name == "proxy/save":
            r = self._proxy_save(s("cfg"))
            self._log_add("代理设置", "保存", True, f"代理池 {len(r.get('items') or [])} 个", 0)
            return r
        if name == "proxy/import":
            return {"cfg": self._proxy_get(), "added": 0, "bad": []}
        if name in ("proxy/test", "proxy/testUrl"):
            return self._proxy_get()

        # Claude 桌面客户端多账号切号
        if name == "desktop/switch":
            cur = next((x for x in self._desktop_load() if x["active"]), None)
            tgt = next((x for x in self._desktop_load() if x["id"] == s("id")), None)
            lbl = f"{cur['remark'] if cur else '无'} → {tgt['remark'] if tgt else s('id')}"
            rv = a.get("launch")
            force_launch = rv if isinstance(rv, bool) else str(rv or "").strip().lower() in ("true", "1", "yes")
            rfd = a.get("forceDesktop")
            force_desk = rfd if isinstance(rfd, bool) else str(rfd or "").strip().lower() in ("true", "1", "yes")
            act_lbl = "切换并打开账号" if force_launch else "切换桌面账号"
            self._logged(act_lbl, lbl, lambda: self._desktop_switch(s("id"), force_launch=force_launch, force_desktop=force_desk), lambda: self._last_sync)
            st = self._state()
            st["launchMode"] = getattr(self, "_last_launch_mode", "none")
            st["webKernelName"] = getattr(self, "_last_web_kernel_name", "")
            return st
        if name == "desktop/switchCheck":
            return self._recent_active_sessions(60) if self._settings_get().get("warnActiveSessions") else []
        if name == "desktop/best":
            best = self._best_desktop_account()
            if not best:
                raise RuntimeError("没有可以切换的其他备用账号")
            self._logged("智能切号", best["remark"], lambda: self._desktop_switch(best["id"], force_launch=False), lambda: self._last_sync)
            st = self._state()
            st["launchMode"] = getattr(self, "_last_launch_mode", "none")
            return st
        if name == "desktop/add":
            lmode = s("loginMode")
            ro = a.get("open")
            open_now = True if ro is None else (ro if isinstance(ro, bool) else str(ro).strip().lower() in ("true", "1", "yes"))
            self._logged("添加桌面账号", s("remark") or "新账号", lambda: self._desktop_add(s("remark"), lmode, open_now), lambda: self._last_sync)
            st = self._state()
            st["launchMode"] = getattr(self, "_last_launch_mode", "desktop")
            st["webKernelName"] = getattr(self, "_last_web_kernel_name", "")
            return st
        if name == "desktop/rename":
            self._logged("修改备注", s("remark"), lambda: self._desktop_rename(s("id"), s("remark")))
            return self._state()
        if name == "desktop/delete":
            self._logged("删除桌面账号", s("id"), lambda: self._desktop_delete(s("id")))
            return self._state()
        if name == "desktop/open":
            d = self._find_any_desktop(s("id"))
            subprocess.run(["open", str(d)], check=False, timeout=5)
            return None
        if name == "desktop/merge":
            msg = self._logged("合并会话记录", "所有桌面账号", self._desktop_merge_all)
            st = self._state()
            st["mergeResult"] = msg
            return st
        if name == "desktop/launch":
            req_id = s("id")
            rfd = a.get("forceDesktop")
            force_desk = rfd if isinstance(rfd, bool) else str(rfd or "").strip().lower() in ("true", "1", "yes")
            profiles = self._desktop_load()
            cur = next((x for x in profiles if x["id"] == req_id), None) if req_id else next((x for x in profiles if x["active"]), None)
            if force_desk:
                target_url = "https://claude.ai/login" if (cur and not cur.get("desktopLoggedIn")) else "https://claude.ai/new"
                self._logged(
                    "打开桌面 App",
                    cur["remark"] if cur else "Claude.app",
                    lambda: self._desktop_launch(target_url),
                    lambda: "未安装桌面端，已用所选内核打开网页版" if getattr(self, "_last_launch_mode", "") == "web" else "",
                )
            else:
                self._logged(
                    "打开账号",
                    cur["remark"] if cur else "Claude",
                    lambda: self._launch_preferred(cur["id"] if cur else ""),
                    lambda: f"使用内核：{getattr(self, '_last_web_kernel_name', '')}" if getattr(self, "_last_launch_mode", "") == "web" else "",
                )
            st = self._state()
            st["launchMode"] = getattr(self, "_last_launch_mode", "desktop")
            st["webKernelName"] = getattr(self, "_last_web_kernel_name", "")
            return st
        if name == "desktop/launchWeb":
            req_id = s("id")
            profiles = self._desktop_load()
            target = next((x for x in profiles if x["id"] == req_id), None) if req_id else next((x for x in profiles if x["active"]), None)
            custom_url = s("url")
            web_url = custom_url or ("https://claude.ai/login" if (not target or not target.get("loggedIn")) else "https://claude.ai/new")
            acc_tag = target["id"] if target else "default"
            self._logged(
                "内核网页打开",
                target["remark"] if target else "网页登录",
                lambda: self._launch_web_in_selected_kernel(web_url, acc_tag),
                lambda: f"使用内核：{getattr(self, '_last_web_kernel_name', '')}",
            )
            st = self._state()
            st["launchMode"] = "web"
            st["webKernelName"] = getattr(self, "_last_web_kernel_name", "")
            return st
        if name == "desktop/usage":
            return self._desktop_usage(s("id"))

        # 终端 Claude Code CLI 多账号管理
        if name == "cli/add":
            self._logged("添加终端账号", s("remark") or "新账号", lambda: self._cli_create(s("remark")))
            return self._state()
        if name == "cli/rename":
            self._logged("修改终端备注", s("remark"), lambda: self._cli_rename(s("id"), s("remark")))
            return self._state()
        if name == "cli/delete":
            self._logged("删除终端账号", s("id"), lambda: self._cli_delete(s("id")))
            return self._state()
        if name == "cli/repair":
            self._logged("修复共享链接", "全部终端账号", self._cli_repair)
            return self._state()
        if name == "cli/launch":
            self._logged("启动终端会话", f"{s('id')} @ {s('dir')}", lambda: self._cli_launch(s("id"), s("dir"), s("mode")))
            return self._state()
        if name == "pickDir":
            return self._pick_dir(s("start"))
        if name == "cli/status":
            return self._cli_status(True)
        if name == "cli/usage":
            return self._cli_usage(s("id"))
        if name == "cli/install":
            self._logged("安装终端 CLI", "官方安装脚本", self._cli_install)
            return None
        if name == "openPath":
            p = Path(s("path"))
            if not p.exists():
                raise RuntimeError(f"目录不存在：{p}")
            subprocess.run(["open", str(p)], check=False, timeout=5)
            return None

        # 会话、Token 统计、定价、存储与缓存清理、设置与日志
        if name == "sessions":
            return self._all_sessions()[:1000]
        if name == "stats":
            return self._stats_query(a)
        if name == "pricing":
            return self._pricing_all()
        if name == "pricing/set":
            res = self._pricing_save(a.get("list") or [])
            self._log_add("修改定价", f"{len(res)} 个模型", True, "", 0)
            return res
        if name == "pricing/reset":
            (self.state_dir / "pricing.json").unlink(missing_ok=True)
            return self._pricing_all()
        if name == "storage/scan":
            return self._storage_scan()
        if name == "storage/clean":
            freed = self._logged(
                "清理账号缓存", s("id") or "全部非活跃账号",
                lambda: self._storage_clean_inactive(s("id")),
            )
            sc = self._storage_scan()
            sc["freed"] = freed
            return sc
        if name == "cache/scan":
            return self._cache_scan()
        if name == "cache/clean":
            ids = [str(x) for x in (a.get("ids") or [])]
            msg = self._logged("清理缓存", f"{len(ids)} 项", lambda: self._cache_clean(ids))
            sc = self._cache_scan()
            sc["message"] = msg
            return sc
        if name == "i18n/s2t":
            return {}
        if name == "logs":
            return self._log_read(500)
        if name == "logs/clear":
            (self.state_dir / "log.jsonl").unlink(missing_ok=True)
            return None
        if name == "logs/add":
            act = s("action")
            if act in ("刷新全部数据", "查询官方额度", "自动查询官方额度"):
                self._log_add(act, s("target"), s("ok") != "0", s("detail"), int(a.get("ms") or 0))
            return None
        if name == "settings":
            return self._settings_get()
        if name == "settings/set":
            return self._settings_set(s("key"), a.get("value"))
        if name == "diag/export":
            desk = self.home / "Desktop"
            out_f = (desk if desk.is_dir() else self.app_dir) / "Guardline-账号中心诊断.txt"
            out_f.write_text(self._diagnose_report(), "utf-8-sig")
            subprocess.run(["open", "-R", str(out_f)], check=False, timeout=5)
            return str(out_f)

        raise RuntimeError(f"未知接口：{name}")
