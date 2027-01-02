# -*- coding: utf-8 -*-
"""Guardline Status 桌面终端 —— 支持 Guardline 网关自动发现、账号权限登录、一键无线桥接与全景安全监控。

运行：  pythonw router_panel.py
自检：  python router_panel.py --check
界面：  ui.html（pywebview / Edge WebView2 无边框全景窗口渲染）
密码使用 Windows DPAPI 加密保存在 %APPDATA%\\RouterPanel\\config.json，仅当前 Windows 账户可解密。
无线桥接仅操作 wwan 上游接口，全程绝不触碰 OpenClash 配置、分流规则及出口防护。
"""
import base64
import calendar
from concurrent.futures import ThreadPoolExecutor
import contextlib
import csv
import ctypes
import datetime
import hashlib
import hmac
import http.server
import ipaddress
import json
import os
import re
import secrets
import shlex
import socket
import sqlite3
import ssl
import subprocess
import sys
import threading
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from collections import deque
from pathlib import Path

import paramiko

import audit_client
import mac_deployment
from local_monitor import LocalNetMonitor, bundle_ca, default_next_hop

IS_WIN = sys.platform == "win32"
IS_MAC = sys.platform == "darwin"
_deployment = None
HERE = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
if IS_MAC and "SSL_CERT_FILE" not in os.environ:
    for _ca in (HERE / "cacert.pem", Path("/etc/ssl/cert.pem")):
        if _ca.is_file():
            os.environ["SSL_CERT_FILE"] = str(_ca)
            break
elif IS_WIN and (HERE / "cacert.pem").is_file():
    bundle_ca(HERE / "cacert.pem")

from claude_tools_bridge import ClaudeToolsBridge
from guardline_vm import GuardlineVM
from repair_center import RepairCenter
from net_portal import PortalCenter
from guardline_vm_net import pick_egress
from float_hud import FloatHudController
from guardline_vm_theme import _derive_single_variant_theme
from isolation_data import QuietServer, plain_err
from isolation_hub import IsolationHub

if IS_WIN:
    import ctypes.wintypes
    import winreg
else:
    class _DummyWinReg:
        HKEY_LOCAL_MACHINE = 0
        HKEY_CURRENT_USER = 0
        KEY_READ = 0
        REG_SZ = 1
    winreg = _DummyWinReg()  # type: ignore

if IS_MAC:
    APP_DIR = Path.home() / "Library" / "Application Support" / "RouterPanel"
else:
    APP_DIR = Path(os.environ.get("APPDATA", str(Path.home()))) / "RouterPanel"
CFG_PATH = APP_DIR / "config.json"
KNOWN_HOSTS = APP_DIR / "known_hosts"
TRAFFIC_DB = APP_DIR / "traffic.db"
ICON = HERE / "icon.ico"
ICON_PNG = HERE / "icon.png"

FAST_INTERVAL = 2.0      # 秒：网速 / CPU / 内存 / 无线终端 / 代理连接
SLOW_EVERY = 8           # 每 N 次快速刷新做一次完整刷新（约 16 秒）
SECTION_RE = re.compile(r"^[A-Za-z0-9_]+$")


# ----------------------------------------------------------------- 本机绑定加密（Windows DPAPI / macOS 硬件 UUID 派生）
if IS_WIN:
    class _Blob(ctypes.Structure):
        _fields_ = [("cbData", ctypes.wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    _crypt32_dll = ctypes.WinDLL("crypt32", use_last_error=True)
    _k32_dll = ctypes.WinDLL("kernel32", use_last_error=True)
    _ver_dll = ctypes.WinDLL("version", use_last_error=True)
    _u32_dll = ctypes.WinDLL("user32", use_last_error=True)

    for _cfn in (_crypt32_dll.CryptProtectData, _crypt32_dll.CryptUnprotectData):
        _cfn.argtypes = [
            ctypes.POINTER(_Blob), ctypes.c_wchar_p, ctypes.POINTER(_Blob),
            ctypes.c_void_p, ctypes.c_void_p, ctypes.wintypes.DWORD, ctypes.POINTER(_Blob),
        ]
        _cfn.restype = ctypes.wintypes.BOOL

    _k32_dll.LocalFree.argtypes = [ctypes.c_void_p]
    _k32_dll.LocalFree.restype = ctypes.c_void_p
    _k32_dll.CreateToolhelp32Snapshot.argtypes = [ctypes.wintypes.DWORD, ctypes.wintypes.DWORD]
    _k32_dll.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
    _k32_dll.Process32FirstW.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    _k32_dll.Process32FirstW.restype = ctypes.wintypes.BOOL
    _k32_dll.Process32NextW.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    _k32_dll.Process32NextW.restype = ctypes.wintypes.BOOL
    _k32_dll.OpenProcess.argtypes = [ctypes.wintypes.DWORD, ctypes.wintypes.BOOL, ctypes.wintypes.DWORD]
    _k32_dll.OpenProcess.restype = ctypes.c_void_p
    _k32_dll.QueryFullProcessImageNameW.argtypes = [
        ctypes.c_void_p, ctypes.wintypes.DWORD, ctypes.c_wchar_p, ctypes.POINTER(ctypes.wintypes.DWORD),
    ]
    _k32_dll.QueryFullProcessImageNameW.restype = ctypes.wintypes.BOOL
    _k32_dll.CloseHandle.argtypes = [ctypes.c_void_p]
    _k32_dll.CloseHandle.restype = ctypes.wintypes.BOOL

    _ver_dll.GetFileVersionInfoSizeW.argtypes = [ctypes.c_wchar_p, ctypes.POINTER(ctypes.wintypes.DWORD)]
    _ver_dll.GetFileVersionInfoSizeW.restype = ctypes.wintypes.DWORD
    _ver_dll.GetFileVersionInfoW.argtypes = [ctypes.c_wchar_p, ctypes.wintypes.DWORD, ctypes.wintypes.DWORD, ctypes.c_void_p]
    _ver_dll.GetFileVersionInfoW.restype = ctypes.wintypes.BOOL
    _ver_dll.VerQueryValueW.argtypes = [
        ctypes.c_void_p, ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_uint),
    ]
    _ver_dll.VerQueryValueW.restype = ctypes.wintypes.BOOL

    _u32_dll.LoadImageW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_uint, ctypes.c_int, ctypes.c_int, ctypes.c_uint]
    _u32_dll.LoadImageW.restype = ctypes.c_void_p
    _u32_dll.SendMessageW.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_size_t, ctypes.c_void_p]
    _u32_dll.SendMessageW.restype = ctypes.c_ssize_t
    _u32_dll.MonitorFromPoint.argtypes = [ctypes.wintypes.POINT, ctypes.c_void_p if False else ctypes.wintypes.DWORD]
    _u32_dll.MonitorFromPoint.restype = ctypes.c_void_p
    _u32_dll.GetThreadDesktop.argtypes = [ctypes.wintypes.DWORD]
    _u32_dll.GetThreadDesktop.restype = ctypes.c_void_p
else:
    _crypt32_dll = _k32_dll = _ver_dll = _u32_dll = None


def _dpapi(data: bytes, encrypt: bool) -> bytes:
    buf = ctypes.create_string_buffer(data, max(1, len(data)))
    inp = _Blob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    out = _Blob()
    fn = _crypt32_dll.CryptProtectData if encrypt else _crypt32_dll.CryptUnprotectData
    if not fn(ctypes.byref(inp), None, None, None, None, 0, ctypes.byref(out)):
        raise OSError("DPAPI 加解密失败")
    try:
        return ctypes.string_at(out.pbData, out.cbData) if out.cbData else b""
    finally:
        _ = buf  # 确保输入缓冲区在原生调用全程不被 GC 提前回收
        if out.pbData:
            _k32_dll.LocalFree(ctypes.cast(out.pbData, ctypes.c_void_p))


_POSIX_MACHINE_KEY: bytes | None = None


def _posix_machine_keys() -> tuple[bytes, bytes]:
    global _POSIX_MACHINE_KEY
    if _POSIX_MACHINE_KEY is None:
        hw_id = ""
        if IS_MAC:
            try:
                r = subprocess.run(
                    ["ioreg", "-rd1", "-c", "IOPlatformExpertDevice"],
                    capture_output=True, text=True, timeout=3,
                )
                m = re.search(r'"IOPlatformUUID"\s*=\s*"([^"]+)"', r.stdout or "")
                if m:
                    hw_id = m.group(1).strip()
            except Exception:
                pass
        if not hw_id:
            hw_id = f"{socket.gethostname()}|{Path.home()}"
        uid_s = str(os.getuid()) if hasattr(os, "getuid") else "0"
        _POSIX_MACHINE_KEY = hashlib.pbkdf2_hmac(
            "sha256",
            f"GL-RP-MAC-CFG|{hw_id}|{uid_s}".encode("utf-8"),
            b"GuardlineStatusMacCfgV3",
            60000,
            dklen=32,
        )
    aes_k = hashlib.sha256(b"AES|" + _POSIX_MACHINE_KEY).digest()
    mac_k = hashlib.sha256(b"MAC|" + _POSIX_MACHINE_KEY).digest()
    return aes_k, mac_k


def protect(s: str) -> str:
    if _deployment is not None:
        return _deployment.router_panel.protect(s)
    if IS_WIN:
        return base64.b64encode(_dpapi(s.encode("utf-8"), True)).decode()
    from cryptography.hazmat.primitives import padding as _pad
    from cryptography.hazmat.primitives.ciphers import Cipher as _Cipher, algorithms as _alg, modes as _modes
    aes_k, mac_k = _posix_machine_keys()
    iv = secrets.token_bytes(16)
    p = _pad.PKCS7(128).padder()
    pt = p.update(s.encode("utf-8")) + p.finalize()
    enc = _Cipher(_alg.AES(aes_k), _modes.CBC(iv)).encryptor()
    body = b"GLMCFG1\x00" + iv + (enc.update(pt) + enc.finalize())
    tag = hmac.new(mac_k, body, hashlib.sha256).digest()
    return base64.b64encode(body + tag).decode("ascii")


def unprotect(s: str) -> str:
    if _deployment is not None:
        return _deployment.router_panel.unprotect(s)
    if IS_WIN:
        return _dpapi(base64.b64decode(s), False).decode("utf-8")
    from cryptography.hazmat.primitives import padding as _pad
    from cryptography.hazmat.primitives.ciphers import Cipher as _Cipher, algorithms as _alg, modes as _modes
    blob = base64.b64decode(s)
    if len(blob) < 8 + 16 + 16 + 32 or blob[:8] != b"GLMCFG1\x00":
        raise ValueError("Invalid protected config secret")
    aes_k, mac_k = _posix_machine_keys()
    body, tag = blob[:-32], blob[-32:]
    if not hmac.compare_digest(tag, hmac.new(mac_k, body, hashlib.sha256).digest()):
        raise ValueError("Config secret MAC mismatch")
    iv, ct = body[8:24], body[24:]
    dec = _Cipher(_alg.AES(aes_k), _modes.CBC(iv)).decryptor()
    padded = dec.update(ct) + dec.finalize()
    u = _pad.PKCS7(128).unpadder()
    return (u.update(padded) + u.finalize()).decode("utf-8")


CFG_BAK = APP_DIR / "config.bak.json"
CFG_RECOVERED: list = []   # 本次启动时设置文件是坏的
_CFG_LOCK = threading.RLock()
_CFG_LAST = b""


def _replace_file(path: Path, data: bytes, sync: bool = True):
    """先写临时文件再整体替换：写到一半断电、被强制结束或磁盘满，原文件都还是好的。"""
    tmp = path.with_name(f".{path.name}.tmp")
    with open(tmp, "wb") as fp:
        fp.write(data)
        if sync:
            fp.flush()
            os.fsync(fp.fileno())
    for _ in range(25):
        try:
            os.replace(tmp, path)
            return
        except PermissionError:
            time.sleep(0.04)  # 杀毒或同步软件正在读这个文件，稍等再换
    path.write_bytes(data)
    try:
        tmp.unlink()
    except OSError:
        pass


def _read_cfg_file(path: Path) -> dict | None:
    for _ in range(25):
        try:
            d = json.loads(path.read_text("utf-8-sig"))
            return d if isinstance(d, dict) else None
        except FileNotFoundError:
            return None
        except OSError:
            time.sleep(0.04)  # 文件被别的程序占用，不能当成“没有配置”
        except Exception:
            return None
    return None


def _clean_cfg(c: dict) -> dict:
    """把类型不对的字段改回能用的值：一处坏数据不能让面板打不开。"""
    def port_of(v):
        try:
            p = int(v)
        except (TypeError, ValueError):
            return 22
        return p if 1 <= p <= 65535 else 22

    if "port" in c:
        c["port"] = port_of(c["port"])
    if "saved_routers" in c:
        rows = c["saved_routers"] if isinstance(c["saved_routers"], list) else []
        c["saved_routers"] = [
            dict(x, port=port_of(x.get("port", 22)), user=str(x.get("user") or "user"))
            for x in rows if isinstance(x, dict) and isinstance(x.get("host"), str) and x["host"].strip()
        ]
    if "saved_wifi" in c:
        rows = c["saved_wifi"] if isinstance(c["saved_wifi"], list) else []
        c["saved_wifi"] = [x for x in rows if isinstance(x, dict) and isinstance(x.get("ssid"), str) and x["ssid"].strip()]
    if "aliases" in c:
        al = c["aliases"] if isinstance(c["aliases"], dict) else {}
        c["aliases"] = {str(k): v for k, v in al.items() if isinstance(v, str)}
    for k in ("host", "user", "ssh_user", "auth_mode", "key_path", "password", "privacy_consent_at", "theme", "theme_mode", "accent"):
        if k in c and not isinstance(c[k], str):
            c.pop(k)
    for k, typ in (("custom_theme", dict), ("nav_order", (list, tuple))):
        if k in c and not isinstance(c[k], typ):
            c.pop(k)
    if "font_scale" in c:
        try:
            v = float(c["font_scale"])
            c["font_scale"] = v if 0.9 <= v <= 1.25 else 1.0
        except (TypeError, ValueError):
            c.pop("font_scale")
    if "glass_clear" in c:
        c["glass_clear"] = norm_glass_clear(c["glass_clear"])
    pos = c.get("float_hud_pos")
    if "float_hud_pos" in c and not (isinstance(pos, (list, tuple)) and len(pos) == 2 and all(isinstance(x, (int, float)) for x in pos)):
        c.pop("float_hud_pos")
    return c


def load_cfg() -> dict:
    with _CFG_LOCK:
        d = _read_cfg_file(CFG_PATH)
        if d is None and CFG_PATH.exists():
            d = _read_cfg_file(CFG_BAK)
            CFG_RECOVERED.append(1)
            print(f"[cfg] {time.strftime('%Y-%m-%d %H:%M:%S')} 配置文件损坏，{'已用备份恢复' if d else '已恢复默认设置'}")
        return _clean_cfg(d or {})


def save_cfg(cfg: dict):
    global _CFG_LAST
    with _CFG_LOCK:
        for i in range(20):
            try:
                raw = json.dumps(cfg, ensure_ascii=False, indent=2).encode("utf-8")
                break
            except RuntimeError:  # 别的线程正好在改这份设置
                if i == 19:
                    raise
                time.sleep(0.01)
        if raw == _CFG_LAST and CFG_PATH.exists():
            return  # 没有变化，不用再写一遍
        try:
            APP_DIR.mkdir(parents=True, exist_ok=True)
            _replace_file(CFG_PATH, raw)
            _CFG_LAST = raw
        except OSError as e:
            # 磁盘满、目录不可写时设置仍在本次运行里生效，不能让登录或切换跟着失败
            print(f"[cfg] {time.strftime('%Y-%m-%d %H:%M:%S')} 设置写入磁盘失败：{e}")
            return
        try:
            _replace_file(CFG_BAK, raw, sync=False)
        except OSError:
            pass


DEFAULT_NAV_ORDER = (
    "config", "overview", "bridge", "wlan", "proxy", "traffic",
    "conns", "devices", "cage", "isolation",
    "coreproxy", "remote", "about", "repair", "tools",
)


def norm_glass_clear(v) -> int:
    """玻璃透明度 0（实心）～100（全透），缺省 90。"""
    try:
        return max(0, min(100, int(round(float(v)))))
    except (TypeError, ValueError, OverflowError):
        return 90


def norm_nav_order(raw) -> list[str]:
    valid = set(DEFAULT_NAV_ORDER)
    out: list[str] = []
    had_raw = isinstance(raw, (list, tuple)) and len(raw) > 0
    if had_raw:
        for x in raw:
            s = str(x or "").strip()
            if s in valid and s not in out:
                out.append(s)
    for d in DEFAULT_NAV_ORDER:
        if d not in out:
            if d == "cage" and "isolation" in out:
                out.insert(out.index("isolation"), "cage")
            elif d == "repair" and "tools" in out:
                out.insert(out.index("tools"), "repair")   # 旧配置里没有这一项：放在“设置中心”上面
            else:
                out.append(d)
    return out


RUN_REG_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
RUN_REG_NAME = "GuardlineStatus"


def _autostart_cmd() -> str:
    if getattr(sys, "frozen", False):
        exe = Path(sys.executable).resolve()
        return f'"{exe}" --autostart'
    py_exe = Path(sys.executable).resolve()
    pyw = py_exe.with_name("pythonw.exe")
    runner = pyw if pyw.exists() else py_exe
    script = Path(__file__).resolve()
    return f'"{runner}" "{script}" --autostart'


def _mac_launch_agent_plist() -> Path:
    return Path.home() / "Library" / "LaunchAgents" / "com.guardline.status.plist"


def is_autostart_enabled() -> bool:
    if IS_MAC:
        return _mac_launch_agent_plist().is_file()
    if not IS_WIN:
        return False
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_REG_KEY, 0, winreg.KEY_READ) as k:
            val, _ = winreg.QueryValueEx(k, RUN_REG_NAME)
            return bool(str(val or "").strip())
    except Exception:
        return False


def apply_autostart(enabled: bool) -> bool:
    if IS_MAC:
        try:
            plist = _mac_launch_agent_plist()
            if enabled:
                plist.parent.mkdir(parents=True, exist_ok=True)
                exe = str(Path(sys.executable).resolve())
                args_xml = f"<string>{exe}</string>\n    <string>--autostart</string>"
                if not getattr(sys, "frozen", False):
                    script = str(Path(__file__).resolve())
                    args_xml = f"<string>{exe}</string>\n    <string>{script}</string>\n    <string>--autostart</string>"
                plist.write_text(
                    '<?xml version="1.0" encoding="UTF-8"?>\n'
                    '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
                    '<plist version="1.0"><dict>\n'
                    '  <key>Label</key><string>com.guardline.status</string>\n'
                    f'  <key>ProgramArguments</key><array>\n    {args_xml}\n  </array>\n'
                    '  <key>RunAtLoad</key><true/>\n'
                    '</dict></plist>\n',
                    encoding="utf-8",
                )
            elif plist.exists():
                plist.unlink()
            return bool(enabled)
        except Exception as e:
            print("apply_autostart mac failed:", e)
            return is_autostart_enabled()
    if not IS_WIN:
        return False
    try:
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, RUN_REG_KEY) as k:
            if enabled:
                winreg.SetValueEx(k, RUN_REG_NAME, 0, winreg.REG_SZ, _autostart_cmd())
            else:
                try:
                    winreg.DeleteValue(k, RUN_REG_NAME)
                except FileNotFoundError:
                    pass
        return bool(enabled)
    except Exception as e:
        print("apply_autostart failed:", e)
        return is_autostart_enabled()


def system_theme() -> str:
    """电脑现在用的是深色还是浅色；读不到就按浅色（两个系统的出厂设置）。"""
    try:
        if IS_WIN:
            import winreg
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize") as k:
                return "light" if int(winreg.QueryValueEx(k, "AppsUseLightTheme")[0]) else "dark"
        if IS_MAC:
            r = subprocess.run(["/usr/bin/defaults", "read", "-g", "AppleInterfaceStyle"], capture_output=True, text=True, timeout=3)
            return "dark" if "dark" in (r.stdout or "").lower() else "light"
    except Exception:
        pass
    return "light"


def icon_data_uri() -> str:
    p = ICON_PNG if ICON_PNG.exists() else (HERE / "icon_96.png")
    if p.exists():
        return "data:image/png;base64," + base64.b64encode(p.read_bytes()).decode("ascii")
    return ""


def font_data_uri(filename: str) -> str:
    p = HERE / filename
    if p.exists():
        return "data:font/woff2;base64," + base64.b64encode(p.read_bytes()).decode("ascii")
    return ""


# ----------------------------------------------------------------- 远程协助客户端探测与唤起 (ToDesk / 向日葵)
REMOTE_APPS = {
    "todesk": {
        "id": "todesk",
        "name": "ToDesk",
        "vendor": "海南有趣科技",
        "download_url": "https://www.todesk.com/download.html",
        "home_url": "https://www.todesk.com/",
        "exes": ("ToDesk.exe",),
        "proc_names": ("todesk.exe",),
        "services": ("ToDesk_Service",),
        "app_paths": ("ToDesk.exe",),
        "reg_keys": (
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\ToDesk"),
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\ToDesk"),
            (winreg.HKEY_CURRENT_USER, r"Software\ToDesk"),
        ),
        "uninstall_kw": ("todesk",),
        "shortcut_kw": ("todesk",),
        "drive_rel_paths": (
            r"Program Files\ToDesk\ToDesk.exe",
            r"Program Files (x86)\ToDesk\ToDesk.exe",
            r"ToDesk\ToDesk.exe",
        ),
        "env_rel_paths": (
            ("LOCALAPPDATA", r"ToDesk\ToDesk.exe"),
            ("LOCALAPPDATA", r"Programs\ToDesk\ToDesk.exe"),
            ("APPDATA", r"ToDesk\ToDesk.exe"),
        ),
    },
    "sunlogin": {
        "id": "sunlogin",
        "name": "向日葵远程控制",
        "vendor": "贝锐向日葵 (Oray)",
        "download_url": "https://sunlogin.oray.com/download",
        "home_url": "https://sunlogin.oray.com/",
        "exes": ("SunloginClient.exe", "AweSun.exe"),
        "proc_names": ("sunloginclient.exe", "awesun.exe"),
        "services": ("AweSunService", "SunloginService", "OraySunloginService"),
        "app_paths": ("SunloginClient.exe", "AweSun.exe"),
        "reg_keys": (
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Oray\SunLogin\SunloginClient"),
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Oray\SunLogin\SunloginClient"),
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Oray\AweSun"),
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Oray\AweSun"),
            (winreg.HKEY_CURRENT_USER, r"Software\Oray\SunLogin\SunloginClient"),
            (winreg.HKEY_CURRENT_USER, r"Software\Oray\AweSun"),
        ),
        "uninstall_kw": ("向日葵", "sunlogin", "awesun"),
        "shortcut_kw": ("向日葵", "sunlogin", "awesun"),
        "drive_rel_paths": (
            r"Program Files\Oray\SunLogin\SunloginClient\SunloginClient.exe",
            r"Program Files (x86)\Oray\SunLogin\SunloginClient\SunloginClient.exe",
            r"Program Files\Oray\AweSun\AweSun.exe",
            r"Program Files (x86)\Oray\AweSun\AweSun.exe",
            r"Program Files\AweSun\AweSun.exe",
            r"Program Files\SunloginClient\SunloginClient.exe",
            r"Oray\SunLogin\SunloginClient\SunloginClient.exe",
            r"AweSun\AweSun.exe",
            r"SunloginClient\SunloginClient.exe",
        ),
        "env_rel_paths": (
            ("LOCALAPPDATA", r"Oray\SunLogin\SunloginClient\SunloginClient.exe"),
            ("LOCALAPPDATA", r"Oray\AweSun\AweSun.exe"),
            ("LOCALAPPDATA", r"Programs\AweSun\AweSun.exe"),
            ("APPDATA", r"Oray\SunLogin\SunloginClient\SunloginClient.exe"),
            ("PROGRAMDATA", r"Oray\SunLogin\SunloginClient\SunloginClient.exe"),
        ),
    },
    "uuremote": {
        "id": "uuremote",
        "name": "UU远程",
        "vendor": "网易 (原 GameViewer)",
        "download_url": "https://uuyc.163.com/",
        "home_url": "https://uuyc.163.com/",
        "exes": ("GameViewer.exe",),
        "proc_names": ("gameviewer.exe",),
        "services": ("GameViewerService", "GameViewer"),
        "app_paths": ("GameViewer.exe",),
        "reg_keys": (
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Uninstall\GameViewer"),
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\GameViewer"),
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\GameViewer"),
            (winreg.HKEY_CURRENT_USER, r"Software\NetEase\GameViewer"),
        ),
        "uninstall_kw": ("uu远程", "gameviewer"),
        "shortcut_kw": ("uu远程", "gameviewer", "uu remote"),
        "drive_rel_paths": (
            r"Program Files\GameViewer\GameViewer.exe",
            r"Program Files (x86)\GameViewer\GameViewer.exe",
            r"Program Files\Netease\GameViewer\GameViewer.exe",
            r"Program Files (x86)\Netease\GameViewer\GameViewer.exe",
            r"GameViewer\GameViewer.exe",
        ),
        "env_rel_paths": (
            ("LOCALAPPDATA", r"GameViewer\GameViewer.exe"),
            ("LOCALAPPDATA", r"Programs\GameViewer\GameViewer.exe"),
            ("APPDATA", r"GameViewer\GameViewer.exe"),
        ),
    },
}


def _running_process_map() -> dict[str, str]:
    """枚举当前进程名与完整路径（Windows 用 Win32 快照，macOS 用 ps）。"""
    out: dict[str, str] = {}
    if not IS_WIN:
        try:
            r = subprocess.run(["ps", "-ax", "-o", "comm="], capture_output=True, text=True, timeout=3)
            for ln in (r.stdout or "").splitlines():
                p = ln.strip()
                if p:
                    out[Path(p).name.lower()] = p
        except Exception:
            pass
        return out
    try:
        snap = _k32_dll.CreateToolhelp32Snapshot(0x00000002, 0)  # TH32CS_SNAPPROCESS
        if not snap or snap == ctypes.c_void_p(-1).value:
            return out

        class _PE32W(ctypes.Structure):
            _fields_ = [
                ("dwSize", ctypes.wintypes.DWORD),
                ("cntUsage", ctypes.wintypes.DWORD),
                ("th32ProcessID", ctypes.wintypes.DWORD),
                ("th32DefaultHeapID", ctypes.c_size_t),
                ("th32ModuleID", ctypes.wintypes.DWORD),
                ("cntThreads", ctypes.wintypes.DWORD),
                ("th32ParentProcessID", ctypes.wintypes.DWORD),
                ("pcPriClassBase", ctypes.c_long),
                ("dwFlags", ctypes.wintypes.DWORD),
                ("szExeFile", ctypes.c_wchar * 260),
            ]

        try:
            pe = _PE32W()
            pe.dwSize = ctypes.sizeof(_PE32W)
            ok = _k32_dll.Process32FirstW(snap, ctypes.byref(pe))
            while ok:
                name_low = (pe.szExeFile or "").strip().lower()
                if name_low and name_low not in out:
                    full_p = ""
                    hproc = _k32_dll.OpenProcess(0x1000, False, pe.th32ProcessID)  # PROCESS_QUERY_LIMITED_INFORMATION
                    if hproc:
                        try:
                            buf = ctypes.create_unicode_buffer(1024)
                            sz = ctypes.wintypes.DWORD(1024)
                            if _k32_dll.QueryFullProcessImageNameW(hproc, 0, buf, ctypes.byref(sz)):
                                full_p = buf.value
                        finally:
                            _k32_dll.CloseHandle(hproc)
                    out[name_low] = full_p
                ok = _k32_dll.Process32NextW(snap, ctypes.byref(pe))
        finally:
            _k32_dll.CloseHandle(snap)
    except Exception:
        pass
    return out


def _file_version_str(exe_path: Path) -> str:
    """读取本地可执行文件 PE 版本号作为注册表版本号缺失时的兜底。"""
    try:
        p_str = str(exe_path)
        dummy = ctypes.wintypes.DWORD(0)
        sz = _ver_dll.GetFileVersionInfoSizeW(p_str, ctypes.byref(dummy))
        if not sz:
            return ""
        buf = ctypes.create_string_buffer(sz)
        if not _ver_dll.GetFileVersionInfoW(p_str, 0, sz, buf):
            return ""
        ptr = ctypes.c_void_p()
        ln = ctypes.c_uint(0)
        if not _ver_dll.VerQueryValueW(buf, "\\", ctypes.byref(ptr), ctypes.byref(ln)) or ln.value < 52 or not ptr.value:
            return ""
        vals = (ctypes.wintypes.DWORD * 13).from_address(ptr.value)
        ms, ls = vals[2], vals[3]
        parts = [ms >> 16, ms & 0xFFFF, ls >> 16, ls & 0xFFFF]
        while len(parts) > 3 and parts[-1] == 0:
            parts.pop()
        return ".".join(str(x) for x in parts)
    except Exception:
        return ""


def _resolve_target_exe_from_hint(raw: str, target_exes: tuple[str, ...]) -> Path | None:
    """从注册表命令行、图标路径或安装目录字符串中定位真实存在的主程序 .exe（兼容含空格未加引号路径）。"""
    s = os.path.expandvars((raw or "").strip())
    if not s:
        return None
    low_targets = {e.lower(): e for e in target_exes}
    cand_paths: list[Path] = []

    m_q = re.match(r'^\s*"([^"]+?\.exe)"', s, re.I)
    if m_q:
        cand_paths.append(Path(m_q.group(1).strip()))
    else:
        m_u = re.match(r'^\s*([A-Za-z]:\\.+?\.exe)(?:[\s,]|$)', s, re.I)
        if m_u:
            cand_paths.append(Path(m_u.group(1).strip()))

    cleaned = s.strip('"').split(",")[0].strip()
    if cleaned and re.match(r'^[A-Za-z]:\\', cleaned):
        cand_paths.append(Path(cleaned))

    for cp in cand_paths:
        try:
            if cp.suffix.lower() == ".exe":
                if cp.name.lower() in low_targets and cp.is_file():
                    return cp
                parent = cp.parent
                for te in target_exes:
                    alt = parent / te
                    if alt.is_file():
                        return alt
            elif cp.is_dir():
                for te in target_exes:
                    alt = cp / te
                    if alt.is_file():
                        return alt
        except Exception:
            continue
    return None


def _fixed_drive_roots() -> list[Path]:
    roots: list[Path] = []
    try:
        mask = ctypes.windll.kernel32.GetLogicalDrives()
        for idx in range(26):
            if mask & (1 << idx):
                drv = f"{chr(65 + idx)}:\\"
                dtype = ctypes.windll.kernel32.GetDriveTypeW(drv)
                if dtype == 3:  # DRIVE_FIXED
                    roots.append(Path(drv))
    except Exception:
        roots = [Path("C:\\"), Path("D:\\")]
    return roots or [Path("C:\\")]


def probe_remote_app(app_id: str, proc_map: dict[str, str] | None = None) -> dict:
    """探测指定远程控制客户端是否已安装、本地路径、版本号与运行状态。"""
    spec = REMOTE_APPS.get((app_id or "").strip().lower())
    if not spec:
        return {"ok": False, "error": "未知的远程协助工具"}

    if proc_map is None:
        proc_map = _running_process_map()

    if not IS_WIN:
        mac_bundles = {
            "todesk": ("/Applications/ToDesk.app", "todesk"),
            "sunlogin": ("/Applications/SunloginClient.app", "sunloginclient"),
            "uuremote": ("/Applications/UU远程.app", "gameviewer"),
        }
        b_path, p_kw = mac_bundles.get(spec["id"], ("", ""))
        bp = Path(b_path) if b_path else None
        inst = bool(bp and bp.exists())
        running = any(p_kw in k for k in proc_map) if p_kw else False
        return {
            "id": spec["id"],
            "name": spec["name"],
            "vendor": spec["vendor"],
            "installed": inst,
            "running": running,
            "version": "",
            "exe_path": str(bp) if inst else "",
            "install_dir": "/Applications" if inst else "",
            "download_url": spec["download_url"],
            "home_url": spec["home_url"],
        }

    target_exes = spec["exes"]
    found_exe: Path | None = None
    reg_version = ""

    # 1. 优先检查正在运行的进程（兼容免安装绿色版）
    is_running = False
    for pn in spec["proc_names"]:
        if pn in proc_map:
            is_running = True
            p_str = proc_map.get(pn) or ""
            if p_str and not found_exe:
                found_exe = _resolve_target_exe_from_hint(p_str, target_exes)

    # 2. 检查 Uninstall 注册表（同时获取精确安装目录与版本号）
    uninstall_roots = (
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
    )
    for hive, subkey in uninstall_roots:
        try:
            with winreg.OpenKey(hive, subkey) as uk:
                idx = 0
                while True:
                    try:
                        kname = winreg.EnumKey(uk, idx)
                        idx += 1
                    except OSError:
                        break
                    try:
                        with winreg.OpenKey(uk, kname) as sk:
                            disp = ""
                            try:
                                disp = str(winreg.QueryValueEx(sk, "DisplayName")[0] or "")
                            except Exception:
                                pass
                            hay = f"{kname} {disp}".lower()
                            if not any(kw in hay for kw in spec["uninstall_kw"]):
                                continue
                            if not reg_version:
                                try:
                                    reg_version = str(winreg.QueryValueEx(sk, "DisplayVersion")[0] or "").strip()
                                except Exception:
                                    pass
                            if not found_exe:
                                for val_name in ("DisplayIcon", "InstallLocation", "UninstallString", "ExePath"):
                                    try:
                                        raw_v = str(winreg.QueryValueEx(sk, val_name)[0] or "")
                                    except Exception:
                                        continue
                                    hit = _resolve_target_exe_from_hint(raw_v, target_exes)
                                    if hit:
                                        found_exe = hit
                                        break
                    except Exception:
                        continue
        except Exception:
            continue

    # 3. 检查 Windows 系统服务 ImagePath（兼容卸载项缺失或绿色服务注册版）
    if not found_exe:
        for svc in spec["services"]:
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, rf"SYSTEM\CurrentControlSet\Services\{svc}") as sk:
                    img, _ = winreg.QueryValueEx(sk, "ImagePath")
                    hit = _resolve_target_exe_from_hint(str(img or ""), target_exes)
                    if hit:
                        found_exe = hit
                        break
            except Exception:
                continue

    # 4. 检查 App Paths 与软件专属注册表项
    if not found_exe:
        for ap in spec["app_paths"]:
            for hive in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER):
                try:
                    with winreg.OpenKey(hive, rf"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\{ap}") as sk:
                        for vname in ("", "Path"):
                            try:
                                raw_v = str(winreg.QueryValueEx(sk, vname)[0] or "")
                            except Exception:
                                continue
                            hit = _resolve_target_exe_from_hint(raw_v, target_exes)
                            if hit:
                                found_exe = hit
                                break
                        if found_exe:
                            break
                except Exception:
                    continue
            if found_exe:
                break

    if not found_exe:
        for hive, subkey in spec["reg_keys"]:
            try:
                with winreg.OpenKey(hive, subkey) as sk:
                    for vname in ("ExePath", "InstPath", "InstallPath", "InstallLocation", "Path", ""):
                        try:
                            raw_v = str(winreg.QueryValueEx(sk, vname)[0] or "")
                        except Exception:
                            continue
                        hit = _resolve_target_exe_from_hint(raw_v, target_exes)
                        if hit:
                            found_exe = hit
                            break
                    if found_exe:
                        break
            except Exception:
                continue

    # 5. 扫描固定磁盘常见目录与用户目录
    if not found_exe:
        for env_key, rel in spec["env_rel_paths"]:
            base = os.environ.get(env_key, "")
            if base:
                cand = Path(base) / rel
                if cand.is_file():
                    found_exe = cand
                    break
    if not found_exe:
        for root in _fixed_drive_roots():
            for rel in spec["drive_rel_paths"]:
                cand = root / rel
                if cand.is_file():
                    found_exe = cand
                    break
            if found_exe:
                break

    # 6. 兜底扫描桌面与开始菜单 .lnk 快捷方式目标路径
    if not found_exe:
        lnk_dirs = [
            Path(os.environ.get("USERPROFILE", "")) / "Desktop",
            Path(os.environ.get("PUBLIC", r"C:\Users\Public")) / "Desktop",
            Path(os.environ.get("APPDATA", "")) / r"Microsoft\Windows\Start Menu\Programs",
            Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData")) / r"Microsoft\Windows\Start Menu\Programs",
        ]
        for ld in lnk_dirs:
            if not ld.is_dir():
                continue
            try:
                for lnk in ld.rglob("*.lnk"):
                    if not any(kw in lnk.stem.lower() for kw in spec["shortcut_kw"]):
                        continue
                    raw_bytes = lnk.read_bytes()[:8192]
                    for txt in (raw_bytes.decode("utf-16-le", "ignore"), raw_bytes.decode("mbcs", "ignore")):
                        for m in re.finditer(r"[A-Za-z]:\\[^\x00-\x1f\"<>|?*]+?\.exe", txt, re.I):
                            hit = _resolve_target_exe_from_hint(m.group(0), target_exes)
                            if hit:
                                found_exe = hit
                                break
                        if found_exe:
                            break
                    if found_exe:
                        break
            except Exception:
                continue
            if found_exe:
                break

    ver = reg_version or (_file_version_str(found_exe) if found_exe else "")
    return {
        "id": spec["id"],
        "name": spec["name"],
        "vendor": spec["vendor"],
        "installed": bool(found_exe),
        "running": bool(is_running),
        "version": ver,
        "exe_path": str(found_exe) if found_exe else "",
        "install_dir": str(found_exe.parent) if found_exe else "",
        "download_url": spec["download_url"],
        "home_url": spec["home_url"],
    }


def _shell_execute_open(target: str, workdir: str | None = None) -> tuple[bool, int]:
    """打开本地程序或外部网页（Windows 走 ShellExecuteW，macOS 走 open）。"""
    if not IS_WIN:
        try:
            cmd = ["open", target] if IS_MAC else ["xdg-open", target]
            r = subprocess.run(cmd, cwd=workdir or None, capture_output=True, timeout=5)
            return r.returncode == 0, r.returncode
        except Exception:
            return False, -1
    try:
        sh32 = ctypes.windll.shell32
        sh32.ShellExecuteW.argtypes = [
            ctypes.c_void_p,
            ctypes.c_wchar_p,
            ctypes.c_wchar_p,
            ctypes.c_wchar_p,
            ctypes.c_wchar_p,
            ctypes.c_int,
        ]
        sh32.ShellExecuteW.restype = ctypes.c_void_p
        rc = sh32.ShellExecuteW(None, "open", target, None, workdir, 1)
        code = int(rc or 0)
        return code > 32, code
    except Exception:
        return False, 0


def open_or_download_remote_app(app_id: str, force_web: bool = False) -> dict:
    """若本机已安装对应远程控制软件则直接唤起，未安装（或指定访问官网）则打开官方下载引导页。"""
    info = probe_remote_app(app_id)
    if info.get("error"):
        return info

    if not force_web and info["installed"] and info["exe_path"]:
        exe_p = Path(info["exe_path"])
        ok, code = _shell_execute_open(str(exe_p), str(exe_p.parent))
        if ok:
            return {
                "ok": True,
                "action": "launched",
                "app": info,
                "message": f"正在打开 {info['name']}…",
            }
        if code == 5:  # SE_ERR_ACCESSDENIED (例如用户取消了 UAC 提权弹窗)
            return {
                "ok": False,
                "action": "cancelled",
                "app": info,
                "error": f"已取消启动 {info['name']}",
            }

    url = info["download_url"]
    ok, _ = _shell_execute_open(url, None)
    if not ok:
        webbrowser.open(url)
    return {
        "ok": True,
        "action": "download",
        "app": info,
        "url": url,
        "message": (
            f"已打开 {info['name']} 官方网站"
            if force_web
            else f"未检测到 {info['name']}，已打开官网下载页面"
        ),
    }


# ----------------------------------------------------------------- Guardline网关自动发现 & UBUS 登录验证
def parse_host_port(raw: str, default_port: int = 22) -> tuple[str, int]:
    raw = (raw or "").strip()
    raw = re.sub(r"^https?://", "", raw).split("/")[0].strip()
    if ":" in raw and raw.count(":") == 1:
        h, p = raw.rsplit(":", 1)
        if p.isdigit() and 1 <= int(p) <= 65535:
            return h.strip(), int(p)
    return raw, int(default_port or 22)


def _win_default_gateways() -> list[str]:
    gws = []
    if IS_WIN:
        try:
            r = subprocess.run(["route", "print", "-4"], capture_output=True,
                               timeout=3, creationflags=0x08000000)
            txt = (r.stdout or b"").decode("ascii", "ignore")
            for line in txt.splitlines():
                parts = line.split()
                if len(parts) >= 4 and parts[0] == "0.0.0.0" and parts[1] == "0.0.0.0":
                    gw = parts[2]
                    if re.match(r"^\d+\.\d+\.\d+\.\d+$", gw) and gw not in gws:
                        gws.append(gw)
        except Exception:
            pass
    else:
        try:
            r = subprocess.run(["route", "-n", "get", "default"], capture_output=True, text=True, timeout=3)
            for line in (r.stdout or "").splitlines():
                m = re.search(r"gateway:\s*(\d+\.\d+\.\d+\.\d+)", line)
                if m and m.group(1) not in gws:
                    gws.append(m.group(1))
        except Exception:
            pass
        try:
            r2 = subprocess.run(["ifconfig"], capture_output=True, text=True, timeout=3)
            for m in re.finditer(r"\binet\s+(\d+\.\d+\.\d+)\.\d+\b", r2.stdout or ""):
                pfx = m.group(1)
                if pfx.startswith(("192.168.", "10.", "172.")):
                    cand = pfx + ".1"
                    if cand not in gws:
                        gws.append(cand)
        except Exception:
            pass
    # 根据本机网卡网段补充 `.1` 候选网关
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if ip.startswith(("192.168.", "10.", "172.")):
                cand = ip.rsplit(".", 1)[0] + ".1"
                if cand not in gws:
                    gws.append(cand)
    except Exception:
        pass
    return gws


def _probe_gateway(ip: str, is_default: bool) -> dict | None:
    ssh_ok = False
    try:
        with socket.create_connection((ip, 22), timeout=0.65):
            ssh_ok = True
    except Exception:
        pass
    title = ""
    is_openwrt = False
    for path in ("/cgi-bin/luci/", "/"):
        try:
            req = urllib.request.Request(f"http://{ip}{path}", headers={"User-Agent": "RouterPanel/3"})
            with urllib.request.urlopen(req, timeout=0.8) as resp:
                body = resp.read(8192).decode("utf-8", "ignore")
        except urllib.error.HTTPError as e:
            try:
                body = e.read(8192).decode("utf-8", "ignore")
            except Exception:
                body = ""
        except Exception:
            body = ""
        if body:
            m = re.search(r"<title[^>]*>([^<]+)</title>", body, re.I)
            if m:
                title = m.group(1).split("|")[0].split("-")[0].strip()
            if any(k in body.lower() for k in ("luci", "openwrt", "guardline", "istoreos", "immortalwrt")):
                is_openwrt = True
            if title:
                break
    if not (ssh_ok or is_openwrt or is_default):
        return None
    raw_t = (title if (is_openwrt or ssh_ok) else "").strip()
    if raw_t.lower() in ("openwrt", "luci", "immortalwrt", "istoreos"):
        raw_t = "Guardline"
    clean_title = raw_t or ("Guardline" if (is_openwrt or ssh_ok) else "默认网关")
    return {"host": ip, "title": clean_title,
            "is_default": is_default, "openwrt": is_openwrt, "ssh": ssh_ok}


def detect_gateways() -> list[dict]:
    defaults = _win_default_gateways()
    cands = list(defaults)
    for common in ("192.168.88.1", "192.168.1.1", "192.168.5.1", "192.168.31.1", "10.0.0.1"):
        if common not in cands:
            cands.append(common)
    out = []
    with ThreadPoolExecutor(max_workers=8) as ex:
        futs = [ex.submit(_probe_gateway, ip, ip in defaults) for ip in cands[:10]]
        for f in futs:
            try:
                r = f.result()
                if r and (r["ssh"] or r["openwrt"] or r["is_default"]):
                    out.append(r)
            except Exception:
                pass
    out.sort(key=lambda x: (not x["is_default"], not x["openwrt"], not x["ssh"], x["host"]))
    return out


def verify_ubus_web_login(host: str, username: str, password: str) -> bool:
    """兼容仅在 OpenWrt rpcd/LuCI 中修改了登录账号名（而系统 SSH 底层仍为 root 同密码）的Guardline。"""
    payload = json.dumps({
        "jsonrpc": "2.0", "id": 1, "method": "call",
        "params": ["00000000000000000000000000000000", "session", "login",
                   {"username": username, "password": password}],
    }).encode("utf-8")
    for scheme in ("http", "https"):
        try:
            req = urllib.request.Request(f"{scheme}://{host}/ubus", data=payload,
                                         headers={"Content-Type": "application/json"})
            ctx = None
            if scheme == "https":
                import ssl
                ctx = ssl._create_unverified_context()
            with urllib.request.urlopen(req, timeout=3, context=ctx) as resp:
                res = json.loads(resp.read().decode("utf-8", "ignore"))
                code_and_data = res.get("result") or []
                if len(code_and_data) >= 2 and code_and_data[0] == 0 and code_and_data[1].get("ubus_rpc_session"):
                    return True
        except Exception:
            continue
    return False


# ----------------------------------------------------------------- 角色与受限 RPC 辅助
def _glrpc_cmd(op: str, payload: dict | None = None) -> str:
    if payload is None:
        return f"GLRPC {op}"
    raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    b64 = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    return f"GLRPC {op} {b64}"


def _glrpc_refused(res) -> str:
    """设备明确拒绝时返回说明；正常或连接瞬断时返回空。"""
    rc, out, err = res
    txt = f"{err or ''} {out or ''}"
    if rc == 126 or "ERR_FORBIDDEN" in txt:
        return "当前设备版本不支持此操作，请先升级设备"
    return "设备未接受此次修改，请稍后重试" if re.search(r"\bERR_[A-Z]", txt) else ""


def _default_admin_key_path() -> str:
    if _deployment is not None:
        return _deployment.router_panel._default_admin_key_path()
    cand = os.environ.get("GL_ADMIN_KEY_PATH", "").strip()
    return cand if cand and Path(cand).expanduser().is_file() else ""


def _embedded_admin_key_file() -> Path | None:
    if _deployment is not None:
        return _deployment.router_panel._embedded_admin_key_file()
    return None


def _embedded_rpc_capsule_file() -> Path | None:
    if _deployment is not None:
        return _deployment.router_panel._embedded_rpc_capsule_file()
    for p in (HERE / "rpc_capsule.dat", HERE / ".rpc_capsule.dat"):
        if p.is_file():
            return p
    return None


def _unlock_embedded_admin_pkey(admin_pass: str):
    if _deployment is not None:
        return _deployment.router_panel._unlock_embedded_admin_pkey(admin_pass)
    raise ValueError("源码版未内置管理员密钥，请选择密钥文件")


def _load_ssh_pkey(key_path: str, passphrase: str = ""):
    if key_path == "__EMBEDDED__":
        return _unlock_embedded_admin_pkey(passphrase)
    kp = str(Path(key_path).expanduser())
    pw = passphrase or None
    last_err = None
    for kcls in (
        getattr(paramiko, "Ed25519Key", None),
        getattr(paramiko, "ECDSAKey", None),
        getattr(paramiko, "RSAKey", None),
    ):
        if kcls is None:
            continue
        try:
            return kcls.from_private_key_file(kp, password=pw)
        except paramiko.PasswordRequiredException:
            raise
        except Exception as e:
            last_err = e
    raise ValueError(f"无法读取管理员私钥文件（{last_err or key_path}）")


def _sign_hw_cert_if_available(hwid_hex: str, expected_ip: str) -> str:
    """设备证书的签名密钥不随源码提供，此处交由设备端处理。"""
    if _deployment is not None:
        return _deployment.router_panel._sign_hw_cert_if_available(hwid_hex, expected_ip)
    return "MIGRATE"


# ----------------------------------------------------------------- SSH 连接
_KH_LOCK = threading.Lock()


def _read_known_hosts() -> list:
    """逐行读已记住的设备指纹：坏掉的行跳过，好的照常生效。"""
    try:
        with _KH_LOCK:
            txt = KNOWN_HOSTS.read_bytes().decode("utf-8", "replace")
    except OSError:
        return []
    out = []
    for n, ln in enumerate(txt.splitlines(), 1):
        try:
            e = paramiko.hostkeys.HostKeyEntry.from_line(ln.strip(), n) if ln.strip()[:1] not in ("", "#") else None
        except Exception:
            e = None
        if e is not None and e.key is not None:
            out += [(h, e.key) for h in e.hostnames]
    return out


class _TrustOnLoginPolicy(paramiko.MissingHostKeyPolicy):
    def __init__(self, allow_replace: bool = False):
        self.allow_replace = allow_replace

    def missing_host_key(self, client, hostname, key):
        client.get_host_keys().add(hostname, key.get_name(), key)
        rows = [(h, k) for h, k in _read_known_hosts() if h != hostname] + [(hostname, key)]
        try:
            APP_DIR.mkdir(parents=True, exist_ok=True)
            with _KH_LOCK:
                _replace_file(KNOWN_HOSTS, "".join(f"{h} {k.get_name()} {k.get_base64()}\n" for h, k in rows).encode("utf-8"))
        except OSError as e:
            print("known_hosts:", e)  # 磁盘写不进去时不影响这次连接


class Router:
    def __init__(self, host, user, password, port=22, ssh_user=None, trust_new_key=False, key_path: str = ""):
        self.host = host
        self.port = int(port or 22)
        self.user = user                 # 界面展示的登录用户名
        self.ssh_user = ssh_user or user # 实际 SSH 认证用户名
        self.password = password
        self.key_path = (key_path or "").strip()
        self.trust_new_key = trust_new_key
        self.cli = None
        self.dead = False                # 已退出或换了设备：不再重连
        self.lock = threading.Lock()

    def _connect(self):
        c, t0 = paramiko.SSHClient(), time.time()
        try:
            self._open(c)
        except BaseException as e:
            c.close()  # 登录失败时也要断开，否则每次失败都会留下一条连接
            if self.dead or time.time() - t0 > 4 or not _just_dropped(e):
                raise
            time.sleep(0.8)  # 刚连上就被断开：设备正忙或网络抖了一下，再试一次多半就好
            c = paramiko.SSHClient()
            try:
                self._open(c)
            except BaseException:
                c.close()
                raise
        self.cli = c
        if self.dead:
            self.close()
            raise ConnectionAbortedError("connection closed")

    def _open(self, c):
        if self.dead:
            raise ConnectionAbortedError("connection closed")
        name = self.host if self.port == 22 else f"[{self.host}]:{self.port}"
        for h, k in _read_known_hosts():
            if not (self.trust_new_key and h == name):
                c.get_host_keys().add(h, k.get_name(), k)
        c.set_missing_host_key_policy(_TrustOnLoginPolicy(self.trust_new_key))
        kw = {
            "port": self.port,
            "username": self.ssh_user,
            "timeout": 8,
            "banner_timeout": 8,
            "auth_timeout": 8,
            "look_for_keys": False,
            "allow_agent": False,
        }
        if self.key_path:
            kw["pkey"] = _load_ssh_pkey(self.key_path, self.password or "")
        else:
            kw["password"] = self.password
        try:
            c.connect(self.host, **kw)
        except paramiko.BadHostKeyException:
            if not self.trust_new_key:
                raise
            # 用户主动登录新刷机/换机的同 IP Guardline时，更新该 IP 指纹
            hk = c.get_host_keys()
            hk.clear()
            c.connect(self.host, **kw)
        self.trust_new_key = False
        c.get_transport().set_keepalive(15)

    def shutdown(self):
        self.dead = True
        self.close()

    def close(self):
        try:
            if self.cli:
                self.cli.close()
        except Exception:
            pass
        self.cli = None

    def run(self, cmd, timeout=20, stdin_data=None):
        with self.lock:
            cli = self.cli
            t = cli.get_transport() if cli else None
            if not t or not t.is_active():
                self.close()
                self._connect()
                cli = self.cli
            if cli is None:  # 刚连上就被另一处关掉了
                raise ConnectionAbortedError("connection closed")
            try:
                sin, out, err = cli.exec_command(cmd, timeout=timeout)
                if stdin_data is not None:
                    raw = stdin_data.encode("utf-8") if isinstance(stdin_data, str) else stdin_data
                    sin.channel.sendall(raw)
                    sin.channel.shutdown_write()
                data = out.read().decode("utf-8", "replace")
                edata = err.read().decode("utf-8", "replace")
                if not out.channel.status_event.wait(max(5, timeout or 20)):
                    raise socket.timeout("timed out")  # 设备没给结束信号就掉线了，不能一直等
                return out.channel.recv_exit_status(), data, edata
            except Exception:
                self.close()
                raise


_DROPPED_RE = re.compile(
    r"banner|EOF|reset by peer|1005[34]|session not active|socket is closed|connection (?:closed|lost|dropped)|channel closed", re.I)


def _just_dropped(e) -> bool:
    """连接是被中途断开的（不是密码错、地址不对、设备没开机）。"""
    if isinstance(e, (paramiko.AuthenticationException, paramiko.BadHostKeyException, socket.timeout, TimeoutError,
                      ConnectionRefusedError, socket.gaierror)):
        return False
    return isinstance(e, (EOFError, ConnectionError)) or bool(_DROPPED_RE.search(str(e)))


def _login_err(e) -> str:
    return _net_err(e).replace("，正在自动重连", "，请重试")


def _net_err(e) -> str:
    """把连接类英文报错换成看得懂的中文；其他错误保留原文。"""
    s = str(e) or e.__class__.__name__
    if isinstance(e, paramiko.BadHostKeyException):
        return "设备身份信息已变更，请重新登录"
    if isinstance(e, paramiko.AuthenticationException):
        return "登录已失效，请重新登录"
    if isinstance(e, (socket.timeout, TimeoutError)) or re.search(r"timed? ?out|10060", s, re.I):
        return "设备无响应，请稍后重试"
    if re.search(r"unreachable|no route|10051|10065|10050|Errno 50\]", s, re.I):
        return "本机未接入设备网络"
    if re.search(r"Unable to connect to port", s, re.I):
        return "设备无响应，请确认本机已接入设备网络"
    if isinstance(e, ConnectionRefusedError) or re.search(r"refused|10061", s, re.I):
        return "设备拒绝连接，可能正在重启"
    if isinstance(e, socket.gaierror) or re.search(r"getaddrinfo|11001", s, re.I):
        return "设备地址无效"
    if isinstance(e, (EOFError, ConnectionError)) or _DROPPED_RE.search(s):
        return "与设备的连接已断开，正在自动重连"
    return plain_err(e)


# ----------------------------------------------------------------- 采集脚本
CLASH_API = r"""
S=$(uci -q get openclash.config.dashboard_password); P=$(uci -q get openclash.config.cn_port)
c_alive() { pidof clash clash_meta mihomo >/dev/null 2>&1; }
capi() { c_alive && curl -s -m 4 -H "Authorization: Bearer $S" "http://127.0.0.1:${P:-9090}$1"; }
"""

# 设备自己的代理入口，放在 $PX 里
PROXY_SH = (
    "U=$(uci -q get openclash.@authentication[0].username); PW=$(uci -q get openclash.@authentication[0].password); "
    "MP=$(uci -q get openclash.config.mixed_port); MP=${MP:-7893}; "
    'if [ -n "$U" ]; then PX="http://$U:$PW@127.0.0.1:$MP"; else PX="http://127.0.0.1:$MP"; fi; '
)

FAST_CMD = CLASH_API + r"""
echo @@NETDEV; cat /proc/net/dev
echo @@STAT; head -n1 /proc/stat
echo @@MEM; head -n5 /proc/meminfo
echo @@LOAD; cat /proc/loadavg
echo @@UPTIME; cat /proc/uptime
echo @@TEMP; cat /sys/class/thermal/thermal_zone0/temp 2>/dev/null
echo @@CONNTRACK; cat /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null
echo @@BRSTATE; cat /tmp/rp_bridge.state 2>/dev/null
echo @@GATE; if [ ! -x /etc/openclash/custom/ipguard.sh ]; then echo none; elif [ -f /tmp/ipguard.open ]; then echo open; elif [ -d /tmp/ipguard.run ]; then echo checking; else echo closed; fi
echo @@IPGUARD; cat /tmp/ipguard.last 2>/dev/null
for o in $(ubus list 'hostapd.*' 2>/dev/null); do echo "@@HOSTAPD ${o#hostapd.}"; ubus call "$o" get_clients 2>/dev/null; done
echo @@NFTCNT; nft list counters table inet rp_traffic 2>/dev/null
echo @@RPTSTATE; cat /tmp/rp_traffic/prev.state 2>/dev/null
echo @@CLASHCONN; capi /connections
echo
echo @@END
"""

SLOW_CMD = CLASH_API + r"""
PF="/tmp/rp_ping.$$"
( ping -c1 -W1 223.5.5.5 2>&1 | tail -n1 > "$PF" ) &
CP=$(uci -q get openclash.config.config_path); CP=${CP:-/etc/openclash/config/sub.yaml}
echo @@BOARD; ubus call system board
echo @@IFACES; ubus call network.interface dump
echo @@WIRELESS; ubus call network.wireless status
echo @@LEASES; cat /tmp/dhcp.leases 2>/dev/null
echo @@NEIGH; ip neigh show dev br-lan
for i in $(iwinfo 2>/dev/null | awk '/ESSID/{print $1}'); do echo "@@IWINFO $i"; iwinfo "$i" info; done
echo @@CLASH; if [ -x /etc/init.d/openclash ]; then if c_alive; then echo running; else echo stopped; fi; else echo none; fi
echo @@MACFILTER; uci -q show wireless | grep -E '\.(macfilter|maclist)='
echo @@UCIWIFI; uci -q show wireless
echo @@CLASHVER; capi /version
echo
echo @@CLASHCFG; capi /configs
echo
echo @@CLASHPROXIES; capi /proxies
echo
echo @@CLASHRULES
RM=$(date -r "$CP" +%s 2>/dev/null)
if [ -n "$RM" ] && [ -f /tmp/rp_rcnt ] && [ "$(head -n1 /tmp/rp_rcnt 2>/dev/null)" = "$RM" ]; then
  tail -n1 /tmp/rp_rcnt 2>/dev/null
else
  RC=$(capi /rules | tr '{' '\n' | grep -c '"proxy":')
  [ -n "$RM" ] && [ "${RC:-0}" -gt 0 ] 2>/dev/null && printf "%s\n%s\n" "$RM" "$RC" > /tmp/rp_rcnt
  echo "${RC:-0}"
fi
echo @@CLASHUCI; uci -q get openclash.config.en_mode; echo "$CP"
echo @@CLASHSUB
echo "sub_url=$(if [ -x /usr/sbin/gl-core ]; then /usr/sbin/gl-core get-url 2>/dev/null; else uci -q get openclash.@config_subscribe[0].address; fi)"
echo "has_url=$(if [ -f /etc/guardline-vault/url.vault ] || [ -n "$(uci -q get openclash.@config_subscribe[0].address)" ]; then echo 1; else echo 0; fi)"
echo "sub_name=$(uci -q get openclash.@config_subscribe[0].name)"
echo "sub_ua=$(uci -q get openclash.@config_subscribe[0].sub_ua)"
echo "cfg_path=$CP"
echo "cfg_mtime=$(date -r "$CP" '+%Y-%m-%d %H:%M:%S' 2>/dev/null)"
echo "cfg_size=$(wc -c < "$CP" 2>/dev/null | tr -d ' ')"
echo "guardline=$(if [ -x /usr/sbin/gl-core ] || { [ -x /usr/sbin/guard-unlock ] && [ -f /etc/openclash/custom/mainland-policy.rb ]; }; then echo 1; else echo 0; fi)"
echo "expected_ip=$(if [ -x /usr/sbin/gl-core ]; then /usr/sbin/gl-core expected 2>/dev/null; elif [ -f /etc/openclash/custom/expected.conf ]; then sed -n 's/^EXPECTED=//p' /etc/openclash/custom/expected.conf | head -n1; else sed -n 's/^EXPECTED=//p' /etc/openclash/custom/ipguard.sh 2>/dev/null | head -n1; fi)"
echo "seal_gen=$(cat /etc/guard-seal/CURRENT 2>/dev/null)"
echo "device_code=$(/usr/sbin/gl-audit code 2>/dev/null || cat /etc/gl_audit/device_code 2>/dev/null)"
echo @@IPV6OFF; cat /proc/sys/net/ipv6/conf/all/disable_ipv6 2>/dev/null
echo @@USBNET; for n in /sys/class/net/*; do d=$(basename "$n"); readlink -f "$n/device" 2>/dev/null | grep -q '/usb' && echo "$d"; done
echo @@RPBLOCK; cat /etc/rp_traffic/blocked_macs.txt 2>/dev/null
echo @@UCINET; uci -q show network.lan; uci -q show network.wan; uci -q show network.wwan
echo @@UCIDHCP; uci -q show dhcp.lan
wait
echo @@PING; cat "$PF" 2>/dev/null; rm -f "$PF"
echo @@END
"""


def split_sections(text):
    secs, cur, buf = {}, None, []
    for line in text.splitlines():
        if line.startswith("@@"):
            if cur:
                secs.setdefault(cur[0], []).append((cur[1], "\n".join(buf)))
            name, _, arg = line[2:].partition(" ")
            cur, buf = (name, arg.strip()), []
        else:
            buf.append(line)
    if cur:
        secs.setdefault(cur[0], []).append((cur[1], "\n".join(buf)))
    return secs


def _one(secs, name):
    return secs.get(name, [("", "")])[0][1]


def _json(s, default):
    try:
        return json.loads(s)
    except Exception:
        return default


def _num(v, d=0):
    if isinstance(v, bool) or v is None:
        return d
    if not isinstance(v, (int, float)):
        try:
            v = float(v)
        except (TypeError, ValueError):
            return d
        if -1e18 < v < 1e18 and v.is_integer():
            v = int(v)
    return v if -1e18 < v < 1e18 else d


def _s(v) -> str:
    if isinstance(v, (list, tuple)):
        v = v[0] if v else ""
    return v if isinstance(v, str) else ("" if v is None or isinstance(v, (dict, bool)) else str(v))


def _dict(v) -> dict:
    return v if isinstance(v, dict) else {}


def _dicts(v) -> list:
    return [x for x in v if isinstance(x, dict)] if isinstance(v, list) else []


def _subdicts(v) -> dict:
    return {str(k): x for k, x in v.items() if isinstance(x, dict)} if isinstance(v, dict) else {}


def _norm_conns(d):
    """代理连接表：保证数字是数字、列表是列表，后面各处就不用再逐个判断。"""
    if not isinstance(d, dict):
        return None
    rows = []
    for c in _dicts(d.get("connections")):
        md = _dict(c.get("metadata"))
        ch = c.get("chains")
        rows.append(dict(
            c, id=_s(c.get("id")), download=_num(c.get("download")), upload=_num(c.get("upload")),
            start=_s(c.get("start")), rule=_s(c.get("rule")), rulePayload=_s(c.get("rulePayload")),
            metadata={k: _s(v) for k, v in md.items()},
            chains=[_s(x) for x in ch if _s(x)] if isinstance(ch, list) else [],
        ))
    return dict(d, connections=rows, downloadTotal=_num(d.get("downloadTotal")), uploadTotal=_num(d.get("uploadTotal")))


def _norm_ifaces(v) -> list:
    out = []
    for i in _dicts(v):
        name = _s(i.get("interface"))
        if not name:
            continue
        addr = lambda k: [dict(a, address=_s(a.get("address"))) for a in _dicts(i.get(k)) if _s(a.get("address"))]
        out.append(dict(
            i, interface=name, proto=_s(i.get("proto")), device=_s(i.get("device")), l3_device=_s(i.get("l3_device")),
            uptime=_num(i.get("uptime")), metric=_num(i.get("metric"), 99),
            route=[dict(r, target=_s(r.get("target")), nexthop=_s(r.get("nexthop"))) for r in _dicts(i.get("route"))],
            **{"ipv4-address": addr("ipv4-address"), "ipv6-address": addr("ipv6-address")},
        ))
    return out


def _norm_radios(v) -> dict:
    out = {}
    for k, rd in _subdicts(v).items():
        cfg = _dict(rd.get("config"))
        out[k] = dict(rd, config=dict(cfg, band=_s(cfg.get("band"))), interfaces=[
            dict(x, config=dict(_dict(x.get("config")), ssid=_s(_dict(x.get("config")).get("ssid"))))
            for x in _dicts(rd.get("interfaces"))
        ])
    return out


def _norm_proxies(v) -> dict:
    out = {}
    for k, p in _subdicts(v).items():
        q = dict(p, type=_s(p.get("type")), now=_s(p.get("now")),
                 history=[dict(h, delay=int(_num(h.get("delay")))) for h in _dicts(p.get("history"))])
        if "all" in p:
            q["all"] = [_s(x) for x in p["all"] if _s(x)] if isinstance(p["all"], list) else []
        if "extra" in p:
            q["extra"] = {n: dict(x, history=[dict(h, delay=int(_num(h.get("delay")))) for h in _dicts(x.get("history"))])
                          for n, x in _subdicts(p["extra"]).items()}
        out[k] = q
    return out


def _norm_clients(v) -> dict:
    out = {}
    for mac, c in _subdicts(v).items():
        b = _dict(c.get("bytes"))
        sig = c.get("signal")
        out[mac.lower()] = dict(c, bytes=dict(b, rx=_num(b.get("rx")), tx=_num(b.get("tx"))),
                                signal=sig if isinstance(sig, (int, float)) and not isinstance(sig, bool) and sig else None)
    return out


def _live_clients(by_if: dict) -> dict:
    """手机、电脑换频段后，旧频段会残留一条没有信号的过期记录：每台设备只算在它真正连着的那个频段上。"""
    best = {}
    for ifn, cl in by_if.items():
        for mac, c in cl.items():
            if c.get("assoc") is False:
                continue
            rank = (c.get("authorized") is not False, c["signal"] is not None)
            if mac not in best or rank >= best[mac][0]:
                best[mac] = (rank, ifn)
    return {ifn: {mac: c for mac, c in cl.items() if best.get(mac, (None, None))[1] == ifn} for ifn, cl in by_if.items()}


def parse_fast(text):
    s = split_sections(text)
    ipg_raw = _one(s, "IPGUARD").strip()
    ipg = {}
    if ipg_raw:
        m_ip = re.search(r"\bip=([^\s]+)", ipg_raw)
        m_exp = re.search(r"\bexpected=([^\s]+)", ipg_raw)
        m_grp = re.search(r"\bgroup=([^\s]+)", ipg_raw)
        m_lock = re.search(r"\blocked=(\d)", ipg_raw)
        m_own = re.search(r"\bown=(\S+)", ipg_raw)   # 新固件：自有服务器签名核验到的出口（老固件没有这个字段）
        own = m_own.group(1) if m_own and re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", m_own.group(1)) else ""
        parts = m_ip.group(1).split("/") if m_ip else []
        probes = [x for x in parts if x and x not in ("-", "none")]
        expected = m_exp.group(1) if m_exp else ""
        uniq = []
        for x in probes:
            if x not in uniq:
                uniq.append(x)
        wrong = [x for x in uniq if expected and x != expected]
        matched = sum(1 for x in probes if expected and x == expected)
        if own and expected and own != expected and own not in wrong:
            wrong.append(own)
        if wrong:
            exit_ip = max(wrong, key=lambda z: probes.count(z))
        else:
            exit_ip = probes[0] if probes else (own or expected)
        if wrong:
            reason = "mismatch"
        elif not probes and not own:
            reason = "no_data"
        else:
            reason = ""
        ipg = {
            "exit_ip": exit_ip,
            "expected": expected if expected not in ("-", "none", "auto", "any", "0.0.0.0") else "",
            "probe_ips": uniq,
            "mismatch": bool(wrong),
            "reason": reason,
            "locked": bool(m_lock and m_lock.group(1) == "1"),
            "probes_ok": matched if expected else len(probes),
            "probes_total": len(parts) if parts else 5,
            "group": m_grp.group(1) if m_grp else "",
            "time": ipg_raw[:19] if len(ipg_raw) >= 19 else "",
            "own": own,
            "fw_node_save": bool(m_own),   # 新固件才会把面板选的节点保存在路由器上
        }
    r = {"t": time.time(), "netdev": {}, "cpu": None, "mem": {}, "load": [], "uptime": 0,
         "temp": None, "conntrack": None, "clients": {}, "clash_conn": None,
         "br_state": _one(s, "BRSTATE").strip(), "gate": _one(s, "GATE").strip(), "ipguard": ipg}
    for line in _one(s, "NETDEV").splitlines()[2:]:
        if ":" in line:
            name, rest = line.split(":", 1)
            f = rest.split()
            if len(f) >= 9:
                r["netdev"][name.strip()] = (_num(f[0]), _num(f[8]))
    try:
        cpu = [int(x) for x in _one(s, "STAT").split()[1:]]
        r["cpu"] = cpu if len(cpu) >= 5 else None
    except Exception:
        pass
    for line in _one(s, "MEM").splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            try:
                r["mem"][k.strip()] = int(v.split()[0])
            except Exception:
                pass
    r["load"] = _one(s, "LOAD").split()[:3]
    try:
        r["uptime"] = float(_one(s, "UPTIME").split()[0])
    except Exception:
        pass
    t = _one(s, "TEMP").strip()
    if t.lstrip("-").isdigit():
        r["temp"] = int(t) / 1000
    c = _one(s, "CONNTRACK").strip()
    if c.isdigit():
        r["conntrack"] = int(c)
    for ifn, body in s.get("HOSTAPD", []):
        r["clients"][ifn] = _norm_clients(_dict(_json(body, {})).get("clients"))
    r["clients"] = _live_clients(r["clients"])
    nft_raw = _one(s, "NFTCNT")
    if nft_raw:
        cnts = {}
        cur_nm = ""
        for ln in nft_raw.splitlines():
            p = ln.split()
            if len(p) >= 2 and p[0] == "counter":
                cur_nm = p[1]
            elif cur_nm and len(p) >= 4 and p[0] == "packets" and p[2] == "bytes" and p[3].isdigit():
                cnts[cur_nm] = int(p[3])
                cur_nm = ""
        if cnts:
            r["nft_cnt"] = (
                cnts.get("rx_proxy", 0),
                cnts.get("tx_proxy", 0),
                cnts.get("rx_direct", 0),
                cnts.get("tx_direct", 0),
            )
    rpt_prev = _one(s, "RPTSTATE").split()
    if len(rpt_prev) >= 4 and all(x.isdigit() for x in rpt_prev[:4]):
        r["rpt_prev"] = tuple(int(x) for x in rpt_prev[:4])
    r["clash_conn"] = _norm_conns(_json(_one(s, "CLASHCONN").strip(), None))
    return r


def parse_iwinfo(body):
    d = {}
    for key, pat in [("essid", r'ESSID: "(.*)"'), ("bssid", r"Access Point: ([0-9A-Fa-f:]{17})"),
                     ("mode", r"Mode: (\S+)"), ("channel", r"Channel: (\d+)"),
                     ("htmode", r"HT Mode: (\S+)"), ("signal", r"Signal: (-?\d+) dBm"),
                     ("bitrate", r"Bit Rate: (.+)"), ("txpower", r"Tx-Power: (\d+) dBm"),
                     ("quality", r"Link Quality: (\S+)")]:
        m = re.search(pat, body)
        if m:
            d[key] = m.group(1).strip()
    return d


def parse_slow(text):
    s = split_sections(text)
    csub = {}
    for line in _one(s, "CLASHSUB").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            csub[k.strip()] = v.strip()
    board = _dict(_json(_one(s, "BOARD"), {}))
    board = dict(board, release=_dict(board.get("release")))
    r = {"board": board,
         "ifaces": _norm_ifaces(_dict(_json(_one(s, "IFACES"), {})).get("interface")),
         "wireless": _norm_radios(_json(_one(s, "WIRELESS"), {})),
         "leases": [], "neigh": {}, "iwinfo": {}, "ping": None, "clash": None, "macfilter": {},
         "clash_ver": _dict(_json(_one(s, "CLASHVER").strip(), {})),
         "clash_cfg": _dict(_json(_one(s, "CLASHCFG").strip(), {})),
         "clash_proxies": _norm_proxies(_dict(_json(_one(s, "CLASHPROXIES").strip(), {})).get("proxies")),
         "clash_rules": int(_one(s, "CLASHRULES").strip()) if _one(s, "CLASHRULES").strip().isdigit() else 0,
         "clash_uci": _one(s, "CLASHUCI").split(),
         "clash_sub": csub,
         "ipv6_off": _one(s, "IPV6OFF").strip() == "1",
         "usb_net": set(_one(s, "USBNET").split()),
         "rp_blocked": {
             ln.strip().lower()
             for ln in _one(s, "RPBLOCK").splitlines()
             if re.match(r"^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}$", ln.strip())
         },
         "uci_wifi": parse_uci_show(_one(s, "UCIWIFI"), "wireless"),
         "uci_net": parse_uci_show(_one(s, "UCINET"), "network"),
         "uci_dhcp": parse_uci_show(_one(s, "UCIDHCP"), "dhcp")}
    for line in _one(s, "LEASES").splitlines():
        f = line.split()
        if len(f) >= 4:
            r["leases"].append({"mac": f[1].lower(), "ip": f[2], "host": "" if f[3] == "*" else f[3]})
    for line in _one(s, "NEIGH").splitlines():
        f = line.split()
        if "lladdr" in f[:-1]:
            r["neigh"][f[f.index("lladdr") + 1].lower()] = (f[0], f[-1])
    for ifn, body in s.get("IWINFO", []):
        r["iwinfo"][ifn] = parse_iwinfo(body)
    m = re.search(r"= [\d.]+/([\d.]+)/", _one(s, "PING"))
    r["ping"] = float(m.group(1)) if m else None
    r["clash"] = _one(s, "CLASH").strip() or None
    for line in _one(s, "MACFILTER").splitlines():
        m = re.match(r"wireless\.([^.]+)\.(macfilter|maclist)=(.*)", line)
        if m:
            sec, key, val = m.groups()
            d = r["macfilter"].setdefault(sec, {"macfilter": "", "maclist": []})
            vals = [v.lower() for v in re.findall(r"'([^']*)'", val)] or [val]
            d["macfilter" if key == "macfilter" else "maclist"] = vals[0] if key == "macfilter" else vals
    return r


def ap_list(slow):
    """从 UCI 读取全部本机发射 AP（含已临时关闭的频段），并补充运行时接口状态。"""
    slow = slow or {}
    uci = slow.get("uci_wifi") or {}
    if uci:
        runtime = {}
        for radio, rd in (slow.get("wireless") or {}).items():
            for itf in rd.get("interfaces", []):
                runtime[itf.get("section")] = (itf.get("ifname"), rd)
        out = []
        for sec, d in uci.items():
            if d.get(".type") != "wifi-iface" or d.get("mode") != "ap":
                continue
            radio = d.get("device", "")
            r_uci = uci.get(radio) or {}
            band = r_uci.get("band", "")
            cfg = {
                "ssid": d.get("ssid", ""),
                "encryption": d.get("encryption", "psk2"),
                "key": d.get("key", ""),
                "hidden": str(d.get("hidden", "0")) == "1",
                "disabled": str(d.get("disabled", "0")) == "1" or str(r_uci.get("disabled", "0")) == "1",
                "device": radio,
            }
            ifname, rd = runtime.get(sec, (None, (slow.get("wireless") or {}).get(radio, {})))
            out.append((sec, ifname, band, radio, cfg, rd))
        if out:
            return out
    out = []
    for radio, rd in (slow.get("wireless") or {}).items():
        band = rd.get("config", {}).get("band", "")
        for itf in rd.get("interfaces", []):
            cfg = itf.get("config", {})
            if cfg.get("mode") == "ap":
                out.append((itf.get("section"), itf.get("ifname"), band, radio, cfg, rd))
    return out


def parse_uci_show(text, pkg):
    """解析 `uci show <pkg>` 输出为 {section: {".type": t, opt: 值或列表}}，保持原顺序。"""
    secs = {}
    for line in (text or "").splitlines():
        m = re.match(rf"^{pkg}\.([^.=]+)(?:\.([^=]+))?=(.*)$", line.strip())
        if not m:
            continue
        sec, opt, raw = m.groups()
        vals = re.findall(r"'((?:[^']|'\\'')*)'", raw)
        vals = [v.replace("'\\''", "'") for v in vals] or [raw]
        d = secs.setdefault(sec, {})
        if opt is None:
            d[".type"] = vals[0]
        elif opt in ("ssid", "key", "encryption", "device", "mode", "disabled", "band", "country"):
            d[opt] = vals[0]
        else:
            d[opt] = vals[0] if len(vals) == 1 else vals
    return secs


def sta_list(slow):
    """从 UCI 读取全部 STA（含已禁用的），并补充运行时接口名。
    注意：netifd 的 network.wireless status 不会列出已禁用接口，不能只靠它判断。"""
    slow = slow or {}
    uci = slow.get("uci_wifi") or {}
    runtime = {}
    for radio, rd in slow.get("wireless", {}).items():
        for itf in rd.get("interfaces", []):
            runtime[itf.get("section")] = (itf.get("ifname"), rd)
    out = []
    for sec, d in uci.items():
        if d.get(".type") != "wifi-iface" or d.get("mode") != "sta":
            continue
        radio = d.get("device", "")
        band = (uci.get(radio) or {}).get("band", "")
        net = d.get("network", "")
        cfg = {"ssid": d.get("ssid", ""), "encryption": d.get("encryption", "none"), "key": d.get("key", ""),
               "disabled": d.get("disabled", "0") == "1", "network": net if isinstance(net, list) else [net],
               "device": radio}
        ifname, rd = runtime.get(sec, (None, slow.get("wireless", {}).get(radio, {})))
        out.append((sec, ifname, band, radio, cfg, rd))
    return out


def _legacy_sta_list(slow):
    out = []
    for radio, rd in (slow or {}).get("wireless", {}).items():
        band = rd.get("config", {}).get("band", "")
        for itf in rd.get("interfaces", []):
            cfg = itf.get("config", {})
            if cfg.get("mode") == "sta":
                out.append((itf.get("section"), itf.get("ifname"), band, radio, cfg, rd))
    return out


def band_name(b):
    return {"2g": "2.4G", "5g": "5G", "6g": "6G", "60g": "60G", 2: "2.4G", 5: "5G", 6: "6G"}.get(b, str(b or "?"))


def local_ips():
    ips = set()
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ips.add(info[4][0])
    except Exception:
        pass
    return ips


IFACE_LABEL = {"wan": "有线 WAN", "wwan": "无线桥接", "wan6": "IPv6 WAN", "lan": "局域网"}
GROUP_TYPES = {"Selector", "URLTest", "Fallback", "LoadBalance", "Relay", "Smart"}
BUILTIN_TYPES = {"Direct", "Reject", "RejectDrop", "Pass", "PassRule", "Compatible", "Dns"}
PROTO_NAME = {"Vless": "VLESS", "Vmess": "VMess", "Trojan": "Trojan", "Shadowsocks": "SS", "ShadowsocksR": "SSR",
              "Hysteria": "Hysteria", "Hysteria2": "Hysteria2", "Tuic": "TUIC", "AnyTLS": "AnyTLS",
              "WireGuard": "WireGuard", "Socks5": "SOCKS5", "Http": "HTTP", "Snell": "Snell", "Ssh": "SSH"}
GROUP_NAME = {"Selector": "手动选择", "URLTest": "自动测速", "Fallback": "故障转移", "LoadBalance": "负载均衡",
              "Relay": "链式代理", "Smart": "智能策略"}


def node_history(p):
    hist = p.get("history") or []
    if not hist:
        for v in (p.get("extra") or {}).values():
            if v.get("history"):
                hist = v["history"]
                break
    return hist


def node_delay(p):
    hist = node_history(p)
    return None if not hist else hist[-1].get("delay", 0)


def node_region(name):
    n = re.sub(r"[\U0001F1E6-\U0001F1FF]", "", name).strip()
    m = re.match(r"([^\d\s\-_|·]+)", n)
    return m.group(1) if m else "其他"


def pad_series(seq, min_len=24):
    lst = list(seq)
    if not lst:
        return [(0, 0)] * min_len
    if len(lst) < min_len:
        return [(0, 0)] * (min_len - len(lst)) + lst
    return lst


def normalize_scan_signal(sig, qual, qual_max):
    """修复部分 MT7981 驱动近距离 >0dBm 时溢出为 -254 或偏高的问题，返回 (dBm, 0~100 质量百分比)。"""
    qpct = int(round((qual or 0) * 100 / max(1, qual_max or 70)))
    qpct = max(0, min(100, qpct))
    if sig is None or sig < -115 or sig > -20:
        sig = int(-92 + qpct * 0.60)
    return max(-96, min(-25, int(sig))), qpct


def parse_scan_encryption(enc: dict) -> tuple[str, str]:
    """将 iwinfo scan 的加密结构转为 (uci_encryption, 友好说明)。"""
    if not enc or not enc.get("enabled"):
        return "none", "开放网络"
    auth = [a.lower() for a in (enc.get("authentication") or [])]
    wpa = enc.get("wpa") or []
    if "8021x" in auth or "eap" in auth:
        return "eap", "企业认证 (802.1X)"
    if "sae" in auth and "psk" not in auth:
        return "sae", "WPA3"
    if 2 in wpa and 3 in wpa:
        return "psk2", "WPA2 / WPA3"
    if 2 in wpa:
        return "psk2", "WPA2"
    if 1 in wpa:
        return "psk", "WPA"
    return "psk2", "WPA2"


def _iw_escape_ssid(ssid: str) -> str:
    """生成与 Linux `iw dev <if> link` (print_ssid_escaped) 完全一致的十六进制转义字符串，兼容中文/Emoji/首尾空格/反斜杠。"""
    raw = (ssid or "").encode("utf-8")
    out = []
    n = len(raw)
    for i, b in enumerate(raw):
        if 0x21 <= b <= 0x7E and b != 0x5C:
            out.append(chr(b))
        elif b == 0x20 and 0 < i < n - 1:
            out.append(" ")
        else:
            out.append(f"\\x{b:02x}")
    return "".join(out)


_CDN_NETS = [ipaddress.ip_network(x) for x in (
    "104.16.0.0/12", "172.64.0.0/13", "173.245.48.0/20", "108.162.192.0/18",
    "190.93.240.0/20", "198.41.128.0/17", "162.158.0.0/15", "188.114.96.0/20",
    "197.234.240.0/22", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
    "141.101.64.0/18", "13.32.0.0/15", "13.35.0.0/16", "13.224.0.0/14",
    "3.160.0.0/11", "143.204.0.0/16", "52.84.0.0/15", "99.84.0.0/16",
    "205.251.192.0/19",
)]
_FAKEIP_NET = ipaddress.ip_network("198.18.0.0/15")
_UDP_PROXY_TYPES = {"hysteria", "hysteria2", "tuic", "wireguard"}


def _is_valid_ipv4(s: str, public_only: bool = False) -> bool:
    try:
        ip = ipaddress.IPv4Address((s or "").strip())
    except Exception:
        return False
    if public_only:
        if ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip in _FAKEIP_NET:
            return False
    return True


_LAN_NETS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "0.0.0.0/8", "240.0.0.0/4")]


def _is_exit_ipv4(s: str) -> bool:
    """能当上网出口的公网地址：局域网、运营商内网、保留地址都不算。"""
    return _is_valid_ipv4(s, public_only=True) and not any(ipaddress.IPv4Address(s.strip()) in n for n in _LAN_NETS)


def _is_cdn_ipv4(s: str) -> bool:
    try:
        ip = ipaddress.IPv4Address((s or "").strip())
        return any(ip in net for net in _CDN_NETS)
    except Exception:
        return False


def mask_ip_text(s: str) -> str:
    if not s:
        return ""
    return re.sub(
        r"(?<![vV\d.])\b((?:25[0-5]|2[0-4]\d|1?\d?\d))\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.((?:25[0-5]|2[0-4]\d|1?\d?\d))\b(?![.\d])",
        r"\1.***.***.\2",
        str(s),
    )


def parse_sub_headers(hdr_text: str) -> dict:
    """解析 Clash 订阅响应头中的流量信息 (subscription-userinfo) 与配置名。"""
    meta = {}
    for raw in (hdr_text or "").splitlines():
        if ":" not in raw:
            continue
        k, v = raw.split(":", 1)
        kl = k.strip().lower()
        val = v.strip()
        if kl == "subscription-userinfo":
            info = {}
            for part in val.split(";"):
                if "=" in part:
                    pk, pv = part.split("=", 1)
                    pk, pv = pk.strip().lower(), pv.strip()
                    if pv.isdigit():
                        info[pk] = int(pv)
            if info:
                meta["userinfo"] = info
        elif kl == "profile-title":
            if val.lower().startswith("base64:"):
                try:
                    meta["profile_title"] = base64.b64decode(val[7:].strip()).decode("utf-8", "ignore").strip()
                except Exception:
                    pass
            elif val:
                meta["profile_title"] = val
    return meta


class SubUpdateError(Exception):
    """更新节点时能直接给用户看的失败说明。"""


def _plain_reason(e) -> str:
    """把底层异常说成人话；很多超时异常本身没有文字，直接拼出来会是空的。"""
    if isinstance(e, urllib.error.HTTPError):
        return f"服务器返回 {e.code}"
    if isinstance(e, urllib.error.URLError) and isinstance(getattr(e, "reason", None), Exception):
        e = e.reason
    if isinstance(e, (socket.timeout, TimeoutError)) or "timed out" in str(e):
        return "等待超时"
    if isinstance(e, socket.gaierror):
        return "域名解析失败"
    if isinstance(e, (EOFError, ConnectionError, OSError, paramiko.SSHException)):
        return "连接中断"
    return (str(e) or type(e).__name__).strip()[:160]


def _embedded_ipv4(dom: str) -> str:
    """sslip.io / nip.io 这类域名的 IP 就写在名字里，不必查询。"""
    m = re.search(r"(?:^|[.-])(\d{1,3})[.-](\d{1,3})[.-](\d{1,3})[.-](\d{1,3})\.(?:sslip|nip)\.io\.?$", (dom or "").strip().lower())
    ip = ".".join(m.groups()) if m else ""
    return ip if _is_valid_ipv4(ip, public_only=True) else ""


def _doh_answer_ip(text: str) -> str:
    d = _json((text or "").strip(), {})
    for item in (d.get("Answer") or []) if isinstance(d, dict) else []:
        cand = str(item.get("data") or "").strip()
        if item.get("type") == 1 and _is_valid_ipv4(cand, public_only=True):
            return cand
    return ""


DOH_URLS = ("https://223.5.5.5/resolve?type=1&name=", "https://1.12.12.12/resolve?type=1&name=")


def resolve_real_ipv4(dom: str) -> str:
    """在本机查域名的真实 IP。电脑开着代理软件时系统查询会拿到 198.18 开头的假地址，这时改用加密查询。"""
    ip = _embedded_ipv4(dom)
    if ip:
        return ip
    try:
        for info in socket.getaddrinfo(dom, None, socket.AF_INET):
            if _is_valid_ipv4(info[4][0], public_only=True):
                return info[4][0]
    except Exception:
        pass
    op = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    for base in DOH_URLS:
        try:
            with op.open(base + urllib.parse.quote(dom, safe=""), timeout=6) as resp:
                ip = _doh_answer_ip(resp.read(65536).decode("utf-8", "ignore"))
            if ip:
                return ip
        except Exception:
            continue
    return ""


def build_guardline_nodes_list(
    new_proxies: list[dict],
    old_proxy_names: set[str],
    old_nodes_lines: list[str],
    dns_resolver,
) -> str:
    """按 Guardline 封条规范生成 /etc/openclash/custom/mainland-nodes.list，并保留非代理白名单行（如网盘隧道）。"""
    old_ip_by_name: dict[str, str] = {}
    extra_lines: list[str] = []
    new_name_set = {p["name"] for p in new_proxies}

    for raw in old_nodes_lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 2)
        if len(parts) < 3:
            continue
        ip_s, _, nm = parts[0], parts[1], parts[2].strip()
        if _is_valid_ipv4(ip_s, public_only=True) and nm not in old_ip_by_name:
            old_ip_by_name[nm] = ip_s
        if nm not in old_proxy_names and nm not in new_name_set and line not in extra_lines:
            extra_lines.append(line)

    dns_cache: dict[str, str] = {}
    direct_lines: list[str] = []
    cdn_lines: list[str] = []

    for p in new_proxies:
        name = p["name"].strip()
        ptype = p["type"].strip().lower()
        srv = p["server"].strip()
        port = int(p["port"])
        ports_hop = (p.get("ports") or "").strip()
        sni = (p.get("sni") or "").strip()
        host_hdr = (p.get("host") or "").strip()

        if _is_valid_ipv4(srv):
            ip = srv
            srv_is_domain = False
        else:
            srv_is_domain = True
            if srv not in dns_cache:
                resolved = dns_resolver(srv) if dns_resolver else ""
                dns_cache[srv] = resolved or ""
            ip = dns_cache[srv] or old_ip_by_name.get(name, "")
            if not _is_valid_ipv4(ip, public_only=True):
                raise ValueError(f"无法解析代理节点域名 {srv}（{name}）的真实 IPv4 地址")

        if ptype in _UDP_PROXY_TYPES:
            direct_lines.append(f"{ip} {port}/udp {name}")
            if ports_hop:
                for seg in ports_hop.split(","):
                    seg = seg.strip()
                    if re.match(r"^\d{1,5}(-\d{1,5})?$", seg) and seg != str(port):
                        direct_lines.append(f"{ip} {seg}/udp {name}")
        else:
            is_cdn = (
                _is_cdn_ipv4(ip)
                or srv_is_domain
                or (bool(re.search(r"(CF优选|CF-|CDN|AWS)", name, re.I)) and bool(sni or host_hdr))
            )
            if is_cdn:
                cdn_lines.append(f"{ip} {port}/cdn {name}")
            else:
                direct_lines.append(f"{ip} {port} {name}")

    header = [
        "# 住宅出口中继清单 —— 由 Guardline 面板按订阅自动同步生成。格式：IP 端口[/udp|/cdn] 节点名（不带后缀 = TCP 且设直连；/cdn = 经 CDN，不设直连）",
        "# 用途：第 19 道内核出口白名单（只放行这些服务器）、Clash relay-nodes 直连与嗅探跳过（不含 /cdn）—— 受封条保护。",
    ]
    return "\n".join(header + direct_lines + cdn_lines + extra_lines) + "\n"


# ================================================================== 路由器端内核分流流量采集脚本 & 本机历史数据库
RP_TRAFFIC_VERSION = "# rp-traffic-v2"

RP_TRAFFIC_SCRIPT = r"""#!/bin/sh
# rp-traffic-v3
# 纯只读 nftables 旁路分流字节计量 + 终端禁网持久化，零丢包、不影响任何封条与防火墙规则
RAM_DIR="/tmp/rp_traffic"
PERSIST_DIR="/etc/rp_traffic"
LOCK_DIR="$RAM_DIR/.lock"
mkdir -p "$RAM_DIR" "$PERSIST_DIR"

acquire_lock() {
    if mkdir "$LOCK_DIR" 2>/dev/null; then
        echo $$ > "$LOCK_DIR/pid"
        return 0
    fi
    lpid=$(cat "$LOCK_DIR/pid" 2>/dev/null)
    if [ -n "$lpid" ] && ! kill -0 "$lpid" 2>/dev/null; then
        rm -rf "$LOCK_DIR" 2>/dev/null
        if mkdir "$LOCK_DIR" 2>/dev/null; then
            echo $$ > "$LOCK_DIR/pid"
            return 0
        fi
    fi
    return 1
}

release_lock() {
    rm -rf "$LOCK_DIR" 2>/dev/null || true
}

build_wan_elements() {
    LAN_DEVS=$( {
        uci -q get network.lan.device
        ubus call network.interface.lan status 2>/dev/null | jsonfilter -e '@.l3_device' -e '@.device' 2>/dev/null
    } | tr ' ' '\n' | sort -u | tr '\n' ' ' )
    {
        ubus call network.interface dump 2>/dev/null | jsonfilter \
            -e '@.interface[@.interface!="lan" && @.interface!="loopback"].l3_device' \
            -e '@.interface[@.interface!="lan" && @.interface!="loopback"].device' 2>/dev/null
        uci -q get network.wan.device
        uci -q get network.wwan.device
        for n in /sys/class/net/*; do
            d=$(basename "$n")
            [ -e "$n/master" ] && continue
            case "$d" in
                lo|br-*|lan*|utun*|Meta*|tun*|tap*|wg*|docker*|veth*|virbr*|ifb*|sit*|gre*|ip6*) continue ;;
                eth*|wan*|wwan*|phy*-sta*|wlan*-sta*|usb*|pppoe-*|rmnet*|ccmni*) echo "$d" ;;
            esac
        done
    } | awk -v landevs=" $LAN_DEVS " '
        NF == 1 && length($1) <= 15 && $1 !~ /^@/ && $1 != "lo" && $1 != "br-lan" && $1 != "utun" && $1 != "Meta" {
            if (index(landevs, " " $1 " ") > 0) next
            if (!seen[$1]++) list = (list ? list ", " : "") "\"" $1 "\""
        }
        END { print (list ? list : "\"eth0\"") }
    '
}

build_proxy_elements() {
    CP=$(uci -q get openclash.config.config_path 2>/dev/null)
    [ -z "$CP" ] && CP="/etc/openclash/config/sub.yaml"
    {
        [ -f /etc/openclash/custom/mainland-nodes.list ] && awk '!/^#/ && NF>=1 {print $1}' /etc/openclash/custom/mainland-nodes.list
        [ -f "$CP" ] && sed -n 's/.*server:[[:space:]]*["'\'']\{0,1\}\([0-9]\{1,3\}\(\.[0-9]\{1,3\}\)\{3\}\)["'\'']\{0,1\}.*/\1/p' "$CP"
        [ -f "$PERSIST_DIR/extra_proxy_ips.txt" ] && cat "$PERSIST_DIR/extra_proxy_ips.txt"
        echo "255.255.255.254"
    } | awk '
        /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ {
            n = split($1, o, ".")
            if (n == 4 && o[1]<=255 && o[2]<=255 && o[3]<=255 && o[4]<=255) {
                if (o[1]==0 || o[1]==10 || o[1]==127) next
                if (o[1]==192 && o[2]==168) next
                if (o[1]==198 && (o[2]==18 || o[2]==19)) next
                if (!seen[$1]++) list = (list ? list ", " : "") $1
            }
        }
        END { print (list ? list : "255.255.255.254") }
    '
}

ensure_table() {
    if nft list table inet rp_traffic >/dev/null 2>&1; then
        return 0
    fi
    WAN_ELS=$(build_wan_elements)
    PRX_ELS=$(build_proxy_elements)
    nft -f - <<EOF
table inet rp_traffic {
    counter rx_proxy {}
    counter tx_proxy {}
    counter rx_direct {}
    counter tx_direct {}
    set wan_devs {
        type ifname
        elements = { $WAN_ELS }
    }
    set private_nets {
        type ipv4_addr
        flags interval
        elements = {
            0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8,
            169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16,
            198.18.0.0/15, 224.0.0.0/4, 240.0.0.0/4
        }
    }
    set proxy_ips {
        type ipv4_addr
        elements = { $PRX_ELS }
    }
    chain prerouting {
        type filter hook prerouting priority filter + 10; policy accept;
        iifname @wan_devs ip saddr != @private_nets ip saddr @proxy_ips counter name "rx_proxy"
        iifname @wan_devs ip saddr != @private_nets ip saddr != @proxy_ips counter name "rx_direct"
    }
    chain postrouting {
        type filter hook postrouting priority srcnat + 10; policy accept;
        oifname @wan_devs ip daddr != @private_nets ip daddr @proxy_ips counter name "tx_proxy"
        oifname @wan_devs ip daddr != @private_nets ip daddr != @proxy_ips counter name "tx_direct"
    }
}
EOF
    echo "0 0 0 0" > "$RAM_DIR/prev.state"
}

sync_ips() {
    if ! nft list table inet rp_traffic >/dev/null 2>&1; then
        ensure_table
        return $?
    fi
    WAN_ELS=$(build_wan_elements)
    PRX_ELS=$(build_proxy_elements)
    nft -f - <<EOF
flush set inet rp_traffic wan_devs
add element inet rp_traffic wan_devs { $WAN_ELS }
flush set inet rp_traffic proxy_ips
add element inet rp_traffic proxy_ips { $PRX_ELS }
EOF
}

restore_or_seed() {
    if [ -f "$RAM_DIR/hourly.tsv" ]; then
        return 0
    fi
    if [ -f "$PERSIST_DIR/hourly.tsv" ]; then
        for fn in min5.tsv hourly.tsv daily.tsv; do
            [ -f "$PERSIST_DIR/$fn" ] && cp -f "$PERSIST_DIR/$fn" "$RAM_DIR/$fn"
        done
        date +%s > "$RAM_DIR/last_flush"
        return 0
    fi
    UP_S=$(awk '{print int($1)}' /proc/uptime 2>/dev/null)
    NOW=$(date +%s)
    : > "$RAM_DIR/min5.tsv"
    : > "$RAM_DIR/hourly.tsv"
    : > "$RAM_DIR/daily.tsv"
    if [ -n "$UP_S" ] && [ "$UP_S" -gt 0 ] && [ "$UP_S" -lt 43200 ]; then
        WAN_ELS=$(build_wan_elements | tr -d '",')
        WAN_TOT=$(awk -v devs=" $WAN_ELS " '
            NR > 2 && index($0, ":") > 0 {
                sub(/^[[:space:]]+/, "", $0)
                split($0, a, ":")
                d = a[1]
                if (index(devs, " " d " ") > 0) {
                    split(a[2], f, /[[:space:]]+/)
                    j = (f[1] == "" ? 2 : 1)
                    rx += f[j] + 0
                    tx += f[j+8] + 0
                }
            }
            END { printf "%.0f %.0f\n", rx+0, tx+0 }
        ' /proc/net/dev 2>/dev/null)
        M_OUT=$(nft list chain inet mainland_guard MAINLAND_OUT 2>/dev/null | awk '
            /KERNEL-EGRESS-WHITELIST/ { for(i=1;i<=NF;i++) if($i=="bytes") ptx += $(i+1)+0 }
            /MAINLAND-RETURN|CLASH-CN-UDP-GUARD|DNSMASQ-EGRESS-GUARD/ { for(i=1;i<=NF;i++) if($i=="bytes") dtx += $(i+1)+0 }
            END { printf "%.0f %.0f\n", ptx+0, dtx+0 }
        ')
        SEED=$(awk -v wt="$WAN_TOT" -v mo="$M_OUT" 'BEGIN {
            split(wt, w, " "); split(mo, m, " ")
            wrx = w[1]+0; wtx = w[2]+0; ptx = m[1]+0; dtx = m[2]+0
            if (wrx + wtx <= 0) { print "0 0 0 0"; exit }
            if (ptx + dtx > 0) {
                ratio = ptx / (ptx + dtx)
                if (ratio > 0.98) ratio = 0.98
                if (ratio < 0.02) ratio = 0.02
            } else {
                ratio = 0.85
            }
            srxp = int(wrx * ratio); srxd = wrx - srxp
            stxp = int(wtx * ratio); stxd = wtx - stxp
            printf "%.0f %.0f %.0f %.0f\n", srxp, stxp, srxd, stxd
        }')
        set -- $SEED
        if [ "$1" != "0" ] || [ "$2" != "0" ] || [ "$3" != "0" ] || [ "$4" != "0" ]; then
            B5=$(awk -v n="$NOW" 'BEGIN { printf "%.0f", int(n / 300) * 300 }')
            B1H=$(awk -v n="$NOW" 'BEGIN { printf "%.0f", int(n / 3600) * 3600 }')
            B1D=$(awk -v n="$NOW" 'BEGIN { printf "%.0f", int((n + 28800) / 86400) * 86400 - 28800 }')
            printf "%s\t%s\t%s\t%s\t%s\n" "$B5" "$1" "$2" "$3" "$4" > "$RAM_DIR/min5.tsv"
            printf "%s\t%s\t%s\t%s\t%s\n" "$B1H" "$1" "$2" "$3" "$4" > "$RAM_DIR/hourly.tsv"
            printf "%s\t%s\t%s\t%s\t%s\n" "$B1D" "$1" "$2" "$3" "$4" > "$RAM_DIR/daily.tsv"
        fi
    fi
    for fn in min5.tsv hourly.tsv daily.tsv; do
        cp -f "$RAM_DIR/$fn" "$PERSIST_DIR/$fn" 2>/dev/null || true
    done
    echo "$NOW" > "$RAM_DIR/last_flush"
}

update_tsv() {
    f="$1"; b="$2"; cut="$3"
    [ -f "$f" ] || : > "$f"
    awk -F'\t' -v OFS='\t' -v b="$b" -v cut="$cut" \
        -v p1="$4" -v p2="$5" -v d1="$6" -v d2="$7" '
        BEGIN { found = 0 }
        NF >= 5 && ($1 + 0) >= (cut + 0) {
            if (($1 + 0) == (b + 0)) {
                printf "%.0f\t%.0f\t%.0f\t%.0f\t%.0f\n", b, $2 + p1, $3 + p2, $4 + d1, $5 + d2
                found = 1
            } else {
                print $0
            }
        }
        END {
            if (!found) {
                printf "%.0f\t%.0f\t%.0f\t%.0f\t%.0f\n", b, p1, p2, d1, d2
            }
        }
    ' "$f" > "$f.tmp" && mv -f "$f.tmp" "$f"
}

collect_once() {
    force_flush="$1"
    acquire_lock || return 0
    trap 'release_lock' EXIT INT TERM
    restore_or_seed
    ensure_table

    CUR=$(nft list counters table inet rp_traffic 2>/dev/null | awk '
        $1 == "counter" { name = $2 }
        $1 == "packets" && $3 == "bytes" && name != "" { b[name] = $4; name = "" }
        END { printf "%.0f %.0f %.0f %.0f\n", b["rx_proxy"]+0, b["tx_proxy"]+0, b["rx_direct"]+0, b["tx_direct"]+0 }
    ')
    [ -z "$CUR" ] && { release_lock; trap - EXIT INT TERM; return 0; }
    PREV=$(cat "$RAM_DIR/prev.state" 2>/dev/null)
    [ -z "$PREV" ] && PREV="0 0 0 0"
    echo "$CUR" > "$RAM_DIR/prev.state"

    DELTAS=$(awk -v c="$CUR" -v p="$PREV" 'BEGIN {
        split(c, ca, " "); split(p, pa, " ")
        for (i=1; i<=4; i++) {
            cv = ca[i] + 0; pv = pa[i] + 0
            d[i] = (cv >= pv) ? (cv - pv) : cv
        }
        tot = d[1] + d[2] + d[3] + d[4]
        printf "%.0f %.0f %.0f %.0f %.0f\n", tot, d[1], d[2], d[3], d[4]
    }')
    set -- $DELTAS
    TOT="$1"; DRXP="$2"; DTXP="$3"; DRXD="$4"; DTXD="$5"

    NOW=$(date +%s)
    if [ "$TOT" != "0" ] && [ -n "$TOT" ]; then
        B5=$(awk -v n="$NOW" 'BEGIN { printf "%.0f", int(n / 300) * 300 }')
        B1H=$(awk -v n="$NOW" 'BEGIN { printf "%.0f", int(n / 3600) * 3600 }')
        B1D=$(awk -v n="$NOW" 'BEGIN { printf "%.0f", int((n + 28800) / 86400) * 86400 - 28800 }')
        CUT5=$(awk -v b="$B5" 'BEGIN { printf "%.0f", b - 14 * 86400 }')
        CUT1H=$(awk -v b="$B1H" 'BEGIN { printf "%.0f", b - 1100 * 86400 }')
        CUT1D=$(awk -v b="$B1D" 'BEGIN { printf "%.0f", b - 5500 * 86400 }')
        update_tsv "$RAM_DIR/min5.tsv" "$B5" "$CUT5" "$DRXP" "$DTXP" "$DRXD" "$DTXD"
        update_tsv "$RAM_DIR/hourly.tsv" "$B1H" "$CUT1H" "$DRXP" "$DTXP" "$DRXD" "$DTXD"
        update_tsv "$RAM_DIR/daily.tsv" "$B1D" "$CUT1D" "$DRXP" "$DTXP" "$DRXD" "$DTXD"
    fi

    LAST_F=$(cat "$RAM_DIR/last_flush" 2>/dev/null)
    [ -z "$LAST_F" ] && LAST_F=0
    NEED_F=$(awk -v n="$NOW" -v lf="$LAST_F" -v ff="$force_flush" 'BEGIN { print (ff == "1" || (n - lf) >= 900) ? 1 : 0 }')
    if [ "$NEED_F" = "1" ]; then
        for fn in min5.tsv hourly.tsv daily.tsv; do
            [ -f "$RAM_DIR/$fn" ] && cp -f "$RAM_DIR/$fn" "$PERSIST_DIR/$fn.tmp" && mv -f "$PERSIST_DIR/$fn.tmp" "$PERSIST_DIR/$fn"
        done
        echo "$NOW" > "$RAM_DIR/last_flush"
    fi

    release_lock
    trap - EXIT INT TERM
}

reset_all() {
    acquire_lock || return 1
    trap 'release_lock' EXIT INT TERM
    nft reset counters table inet rp_traffic >/dev/null 2>&1 || true
    echo "0 0 0 0" > "$RAM_DIR/prev.state"
    for fn in min5.tsv hourly.tsv daily.tsv; do
        : > "$RAM_DIR/$fn"
        : > "$PERSIST_DIR/$fn"
    done
    date +%s > "$RAM_DIR/last_flush"
    release_lock
    trap - EXIT INT TERM
}

sync_devctl() {
    nft delete table inet rp_devctl >/dev/null 2>&1 || true
    [ -f "$PERSIST_DIR/blocked_macs.txt" ] || return 0
    MACS=$(awk '/^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}$/ { m = tolower($1); if (!seen[m]++) list = (list ? list ", " : "") m } END { print list }' "$PERSIST_DIR/blocked_macs.txt")
    [ -z "$MACS" ] && return 0
    nft -f - <<EOF
table inet rp_devctl {
    set blocked_macs {
        type ether_addr
        elements = { $MACS }
    }
    chain forward {
        type filter hook forward priority filter - 2; policy accept;
        iifname "br-lan" ether saddr @blocked_macs counter reject
    }
    chain input {
        type filter hook input priority filter - 2; policy accept;
        iifname "br-lan" udp dport { 67, 68 } accept
        iifname "br-lan" tcp dport 22 accept
        iifname "br-lan" ether saddr @blocked_macs counter reject
    }
}
EOF
}

case "$1" in
    init)
        acquire_lock && { restore_or_seed; ensure_table; sync_devctl; release_lock; }
        ;;
    sync-ips)
        acquire_lock && { sync_ips; release_lock; }
        ;;
    sync-devctl)
        acquire_lock && { sync_devctl; release_lock; }
        ;;
    flush)
        collect_once 1
        ;;
    reset)
        reset_all
        ;;
    *)
        collect_once 0
        ;;
esac
"""

RP_TRAFFIC_INITD = r"""#!/bin/sh /etc/rc.common
# rp-traffic-v2
START=95
STOP=10

start() {
    /usr/sbin/rp-traffic-collect init >/dev/null 2>&1 || true
}

stop() {
    /usr/sbin/rp-traffic-collect flush >/dev/null 2>&1 || true
}
"""

_WEEKDAY_ZH = ("周一", "周二", "周三", "周四", "周五", "周六", "周日")
_QUARTER_MONTHS = {1: "1–3月", 2: "4–6月", 3: "7–9月", 4: "10–12月"}


def _parse_local_dt(raw: str, is_end: bool = False) -> datetime.datetime | None:
    s = (raw or "").strip().replace(" ", "T")
    if not s:
        return None
    try:
        if len(s) == 10:
            d = datetime.date.fromisoformat(s)
            return datetime.datetime(d.year, d.month, d.day, 23, 59, 59) if is_end else datetime.datetime(d.year, d.month, d.day, 0, 0, 0)
        dt = datetime.datetime.fromisoformat(s[:19])
        if len(s) <= 16:
            return dt.replace(second=59 if is_end else 0, microsecond=0)
        return dt.replace(microsecond=0)
    except Exception:
        return None


def _shift_months(year: int, month: int, delta_months: int) -> tuple[int, int]:
    total = (year * 12 + (month - 1)) + delta_months
    return total // 12, (total % 12) + 1


class TrafficStore:
    """本机 SQLite 持久层：同步Guardline 5m/1h/1d 分流桶，支持 5分钟/时/天/月/季/年 及任意起止日期时间查询。"""

    def __init__(self, db_path: Path = TRAFFIC_DB):
        self.db_path = db_path
        self._lock = threading.Lock()
        self._init_db()

    @contextlib.contextmanager
    def _conn(self):
        APP_DIR.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=8)
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            yield conn
            conn.commit()
        finally:
            conn.close()

    def _create_tables(self):
        with self._conn() as conn:
            for tbl in ("buckets_5m", "buckets_1h", "buckets_1d"):
                conn.execute(
                    f"CREATE TABLE IF NOT EXISTS {tbl} ("
                    "host TEXT NOT NULL, ts INTEGER NOT NULL, "
                    "rx_p INTEGER NOT NULL, tx_p INTEGER NOT NULL, "
                    "rx_d INTEGER NOT NULL, tx_d INTEGER NOT NULL, "
                    "PRIMARY KEY(host, ts))"
                )

    def _init_db(self):
        mark = Path(str(self.db_path) + ".reset")   # 修复中心要求重建：趁还没打开，把旧文件挪开
        with self._lock:
            if mark.exists():
                try:
                    for suf in ("", "-wal", "-shm"):
                        p = Path(str(self.db_path) + suf)
                        if p.exists():
                            os.replace(p, str(p) + ".bad")
                    mark.unlink()
                except OSError as e:
                    print("traffic db reset:", e)
            try:
                self._create_tables()
            except Exception as e:
                self._heal(e)

    def _heal(self, e: Exception):
        """记录库损坏或被删时重建（调用时已持锁）；设备上还留着最近的数据，会自动补回来。"""
        print("traffic db:", e)
        broken = isinstance(e, sqlite3.DatabaseError) and re.search("malformed|not a database", str(e))
        if not broken and "no such table" not in str(e):
            return
        try:
            if broken:
                for suf in ("", "-wal", "-shm"):
                    p = Path(str(self.db_path) + suf)
                    if p.exists():
                        os.replace(p, str(p) + ".bad")
            self._create_tables()
        except Exception as e2:
            print("traffic db rebuild:", e2)

    def upsert_tsv(self, host: str, table: str, tsv_text: str):
        if not host or not tsv_text or table not in ("buckets_5m", "buckets_1h", "buckets_1d"):
            return
        rows = []
        for ln in tsv_text.splitlines():
            parts = ln.strip().split("\t")
            if len(parts) < 5:
                continue
            try:
                ts = int(float(parts[0]))
                rx_p = max(0, int(float(parts[1])))
                tx_p = max(0, int(float(parts[2])))
                rx_d = max(0, int(float(parts[3])))
                tx_d = max(0, int(float(parts[4])))
                if ts > 946684800 and (rx_p + tx_p + rx_d + tx_d) >= 0:
                    rows.append((host, ts, rx_p, tx_p, rx_d, tx_d))
            except Exception:
                continue
        if not rows:
            return
        sql = (
            f"INSERT INTO {table}(host, ts, rx_p, tx_p, rx_d, tx_d) VALUES (?, ?, ?, ?, ?, ?) "
            f"ON CONFLICT(host, ts) DO UPDATE SET "
            f"rx_p = MAX({table}.rx_p, excluded.rx_p), "
            f"tx_p = MAX({table}.tx_p, excluded.tx_p), "
            f"rx_d = MAX({table}.rx_d, excluded.rx_d), "
            f"tx_d = MAX({table}.tx_d, excluded.tx_d)"
        )
        with self._lock:
            try:
                with self._conn() as conn:
                    conn.executemany(sql, rows)
                    # Prune 5m older than 180 days on PC
                    if table == "buckets_5m":
                        conn.execute("DELETE FROM buckets_5m WHERE ts < ?", (int(time.time()) - 180 * 86400,))
            except Exception as e:
                self._heal(e)

    def clear_host(self, host: str):
        if not host:
            return
        with self._lock:
            try:
                with self._conn() as conn:
                    for tbl in ("buckets_5m", "buckets_1h", "buckets_1d"):
                        conn.execute(f"DELETE FROM {tbl} WHERE host = ?", (host,))
            except Exception as e:
                self._heal(e)

    def quick_totals(self, host: str, live_delta: tuple[int, int, int, int] = (0, 0, 0, 0)) -> dict:
        now_dt = datetime.datetime.now()
        today_0 = datetime.datetime(now_dt.year, now_dt.month, now_dt.day).timestamp()
        d7_0 = (datetime.datetime(now_dt.year, now_dt.month, now_dt.day) - datetime.timedelta(days=6)).timestamp()
        month_0 = datetime.datetime(now_dt.year, now_dt.month, 1).timestamp()
        q_m0 = ((now_dt.month - 1) // 3) * 3 + 1
        quarter_0 = datetime.datetime(now_dt.year, q_m0, 1).timestamp()
        year_0 = datetime.datetime(now_dt.year, 1, 1).timestamp()

        acc = {k: [0, 0, 0, 0] for k in ("today", "d7", "month", "quarter", "year")}
        if host:
            with self._lock:
                try:
                    with self._conn() as conn:
                        cur = conn.execute(
                            "SELECT ts, rx_p, tx_p, rx_d, tx_d FROM buckets_1h WHERE host = ? AND ts >= ?",
                            (host, int(min(year_0, d7_0)) - 3600),
                        )
                        for ts, rxp, txp, rxd, txd in cur.fetchall():
                            for k, t0 in (("today", today_0), ("d7", d7_0), ("month", month_0), ("quarter", quarter_0), ("year", year_0)):
                                if ts >= t0:
                                    a = acc[k]
                                    a[0] += rxp
                                    a[1] += txp
                                    a[2] += rxd
                                    a[3] += txd
                except Exception as e:
                    self._heal(e)
        lrxp, ltxp, lrxd, ltxd = live_delta
        for a in acc.values():
            a[0] += max(0, lrxp)
            a[1] += max(0, ltxp)
            a[2] += max(0, lrxd)
            a[3] += max(0, ltxd)

        out = {}
        for k, (rxp, txp, rxd, txd) in acc.items():
            pt = rxp + txp
            dt = rxd + txd
            out[k] = {
                "proxy_down": rxp, "proxy_up": txp, "proxy_total": pt,
                "direct_down": rxd, "direct_up": txd, "direct_total": dt,
                "total_down": rxp + rxd, "total_up": txp + txd, "grand_total": pt + dt,
            }
        return out

    def query(
        self,
        host: str,
        granularity: str = "day",
        start_dt_str: str = "",
        end_dt_str: str = "",
        preset: str = "",
        live_delta: tuple[int, int, int, int] = (0, 0, 0, 0),
    ) -> dict:
        gran = granularity if granularity in ("5min", "hour", "day", "month", "quarter", "year") else "day"
        now_dt = datetime.datetime.now().replace(microsecond=0)
        today_start = datetime.datetime(now_dt.year, now_dt.month, now_dt.day)

        min_db_ts = None
        if host:
            with self._lock:
                try:
                    with self._conn() as conn:
                        r1 = conn.execute("SELECT MIN(ts) FROM buckets_1h WHERE host = ?", (host,)).fetchone()
                        r2 = conn.execute("SELECT MIN(ts) FROM buckets_1d WHERE host = ?", (host,)).fetchone()
                        cands = [x[0] for x in (r1, r2) if x and x[0]]
                        min_db_ts = min(cands) if cands else None
                except Exception:
                    pass

        eff_preset = (preset or "").strip()
        s_dt = _parse_local_dt(start_dt_str, False) if eff_preset == "custom" or (start_dt_str and not eff_preset) else None
        e_dt = _parse_local_dt(end_dt_str, True) if eff_preset == "custom" or (end_dt_str and not eff_preset) else None

        if not (s_dt and e_dt):
            if not eff_preset or eff_preset == "custom":
                eff_preset = {
                    "5min": "6h",
                    "hour": "24h",
                    "day": "30d",
                    "month": "12m",
                    "quarter": "year",
                    "year": "5y",
                }[gran]
            e_dt = now_dt.replace(second=59)
            if eff_preset == "6h":
                s_dt = (now_dt - datetime.timedelta(hours=6)).replace(second=0)
            elif eff_preset == "today":
                s_dt = today_start
            elif eff_preset == "24h":
                s_dt = (now_dt - datetime.timedelta(hours=23)).replace(minute=0, second=0)
            elif eff_preset == "7d":
                s_dt = today_start - datetime.timedelta(days=6)
            elif eff_preset == "30d":
                s_dt = today_start - datetime.timedelta(days=29)
            elif eff_preset == "month":
                s_dt = datetime.datetime(now_dt.year, now_dt.month, 1)
            elif eff_preset == "12m":
                y0, m0 = _shift_months(now_dt.year, now_dt.month, -11)
                s_dt = datetime.datetime(y0, m0, 1)
            elif eff_preset == "quarter":
                qm0 = ((now_dt.month - 1) // 3) * 3 + 1
                s_dt = datetime.datetime(now_dt.year, qm0, 1)
            elif eff_preset == "year":
                s_dt = datetime.datetime(now_dt.year, 1, 1)
            elif eff_preset == "5y":
                s_dt = datetime.datetime(now_dt.year - 4, 1, 1)
            elif eff_preset == "all":
                if min_db_ts:
                    mdt = datetime.datetime.fromtimestamp(min_db_ts)
                    s_dt = datetime.datetime(mdt.year, mdt.month, mdt.day)
                else:
                    s_dt = today_start - datetime.timedelta(days=29)
            else:
                s_dt = today_start - datetime.timedelta(days=29)
        else:
            eff_preset = "custom"

        if s_dt > e_dt:
            s_dt, e_dt = e_dt.replace(second=0), s_dt.replace(second=59)

        t_start = s_dt.timestamp()
        t_end = e_dt.timestamp()

        # Fetch raw points cleanly without boundary overlap
        points: list[tuple[int, int, int, int, int]] = []
        if host:
            with self._lock:
                try:
                    with self._conn() as conn:
                        min_5m_row = conn.execute("SELECT MIN(ts) FROM buckets_5m WHERE host = ?", (host,)).fetchone()
                        min_5m = min_5m_row[0] if (min_5m_row and min_5m_row[0]) else None
                        min_1h_row = conn.execute("SELECT MIN(ts) FROM buckets_1h WHERE host = ?", (host,)).fetchone()
                        min_1h = min_1h_row[0] if (min_1h_row and min_1h_row[0]) else None

                        skew_pad = 900 if eff_preset != "custom" else 0
                        if gran == "5min":
                            q_s5 = (int(t_start) // 300) * 300
                            q_e5 = (int(t_end + skew_pad) // 300) * 300
                            if min_5m is not None and q_e5 >= min_5m:
                                points.extend(conn.execute(
                                    "SELECT ts, rx_p, tx_p, rx_d, tx_d FROM buckets_5m WHERE host = ? AND ts >= ? AND ts <= ?",
                                    (host, max(q_s5, min_5m), q_e5),
                                ).fetchall())
                                if q_s5 < min_5m:
                                    h_cut = (int(min_5m) // 3600) * 3600
                                    points.extend(conn.execute(
                                        "SELECT ts, rx_p, tx_p, rx_d, tx_d FROM buckets_1h WHERE host = ? AND ts >= ? AND ts < ?",
                                        (host, (int(t_start) // 3600) * 3600, h_cut),
                                    ).fetchall())
                            else:
                                points.extend(conn.execute(
                                    "SELECT ts, rx_p, tx_p, rx_d, tx_d FROM buckets_1h WHERE host = ? AND ts >= ? AND ts <= ?",
                                    (host, (int(t_start) // 3600) * 3600, (int(t_end + skew_pad) // 3600) * 3600),
                                ).fetchall())
                        else:
                            h_start = (int(t_start) // 3600) * 3600
                            h_end = (int(t_end + skew_pad) // 3600) * 3600
                            h_min5_floor = ((int(min_5m) // 3600) * 3600) if min_5m is not None else None
                            partial_head = (
                                eff_preset == "custom"
                                and (int(t_start) % 3600) != 0
                                and h_min5_floor is not None
                                and h_start >= h_min5_floor
                            )
                            partial_tail = (
                                eff_preset == "custom"
                                and (int(t_end) % 3600) < 3540
                                and h_end > h_start
                                and h_min5_floor is not None
                                and h_end >= h_min5_floor
                            )

                            full_h_from = h_start + 3600 if partial_head else h_start
                            full_h_to = h_end - 3600 if partial_tail else h_end

                            if partial_head:
                                points.extend(conn.execute(
                                    "SELECT ts, rx_p, tx_p, rx_d, tx_d FROM buckets_5m WHERE host = ? AND ts >= ? AND ts < ?",
                                    (host, (int(t_start) // 300) * 300, min(h_start + 3600, (int(t_end) // 300) * 300 + 300)),
                                ).fetchall())
                            if full_h_from <= full_h_to:
                                points.extend(conn.execute(
                                    "SELECT ts, rx_p, tx_p, rx_d, tx_d FROM buckets_1h WHERE host = ? AND ts >= ? AND ts <= ?",
                                    (host, full_h_from, full_h_to),
                                ).fetchall())
                                if min_1h is not None:
                                    d_cut = ((int(min_1h) + 28800) // 86400) * 86400 - 28800
                                    if full_h_from < d_cut:
                                        points.extend(conn.execute(
                                            "SELECT ts, rx_p, tx_p, rx_d, tx_d FROM buckets_1d WHERE host = ? AND ts >= ? AND ts < ?",
                                            (host, int(t_start) - 86400, d_cut),
                                        ).fetchall())
                            if partial_tail:
                                points.extend(conn.execute(
                                    "SELECT ts, rx_p, tx_p, rx_d, tx_d FROM buckets_5m WHERE host = ? AND ts >= ? AND ts <= ?",
                                    (host, h_end, (int(t_end) // 300) * 300),
                                ).fetchall())
                except Exception as e:
                    print("traffic query:", e)

        now_ts = int(time.time())
        lrxp, ltxp, lrxd, ltxd = live_delta
        if t_start <= now_ts <= t_end + 120 and (lrxp + ltxp + lrxd + ltxd) > 0:
            points.append((now_ts, max(0, lrxp), max(0, ltxp), max(0, lrxd), max(0, ltxd)))

        span_same_day = (s_dt.date() == e_dt.date())
        span_hours = (t_end - t_start) / 3600.0

        def make_meta(dt_obj: datetime.datetime) -> tuple[str, str, str]:
            if gran == "5min":
                m5 = (dt_obj.minute // 5) * 5
                bdt = dt_obj.replace(minute=m5, second=0, microsecond=0)
                edt = bdt + datetime.timedelta(minutes=5)
                key = bdt.strftime("%Y-%m-%d %H:%M")
                lbl = bdt.strftime("%H:%M") if span_same_day else bdt.strftime("%m-%d %H:%M")
                full = f"{bdt.strftime('%Y-%m-%d %H:%M')} ~ {edt.strftime('%H:%M')}"
                return key, lbl, full
            if gran == "hour":
                bdt = dt_obj.replace(minute=0, second=0, microsecond=0)
                key = bdt.strftime("%Y-%m-%d %H")
                lbl = bdt.strftime("%H:00") if span_hours <= 28 else bdt.strftime("%m-%d %H") + "时"  # 别把中文放进 strftime：繁体、英文系统会报错
                full = f"{bdt.strftime('%Y-%m-%d %H:00')} ~ {bdt.strftime('%H:59')}"
                return key, lbl, full
            if gran == "day":
                key = dt_obj.strftime("%Y-%m-%d")
                lbl = dt_obj.strftime("%m-%d")
                full = f"{key} ({_WEEKDAY_ZH[dt_obj.weekday()]})"
                return key, lbl, full
            if gran == "month":
                key = dt_obj.strftime("%Y-%m")
                lbl = f"{dt_obj.month}月" if s_dt.year == e_dt.year else key
                full = f"{dt_obj.year} 年 {dt_obj.month:02d} 月"
                return key, lbl, full
            if gran == "quarter":
                q = (dt_obj.month - 1) // 3 + 1
                key = f"{dt_obj.year}-Q{q}"
                lbl = f"{dt_obj.year} Q{q}"
                full = f"{dt_obj.year} 年第 {q} 季度 ({_QUARTER_MONTHS[q]})"
                return key, lbl, full
            # year
            key = f"{dt_obj.year}"
            lbl = f"{dt_obj.year}年"
            full = f"{dt_obj.year} 年度 (1–12月)"
            return key, lbl, full

        buckets: dict[str, list] = {}

        def ensure_bucket(dt_obj: datetime.datetime):
            k, lbl, full = make_meta(dt_obj)
            if k not in buckets:
                buckets[k] = [k, lbl, full, 0, 0, 0, 0]

        # Pre-populate continuous timeline skeleton
        if gran == "5min":
            n_steps = int((t_end - t_start) // 300) + 1
            if n_steps <= 576:
                cur_t = (int(t_start) // 300) * 300
                end_t = (int(t_end) // 300) * 300
                while cur_t <= end_t:
                    ensure_bucket(datetime.datetime.fromtimestamp(cur_t))
                    cur_t += 300
        elif gran == "hour":
            n_steps = int((t_end - t_start) // 3600) + 1
            if n_steps <= 744:
                cur_dt = s_dt.replace(minute=0, second=0, microsecond=0)
                end_h = e_dt.replace(minute=0, second=0, microsecond=0)
                while cur_dt <= end_h:
                    ensure_bucket(cur_dt)
                    cur_dt += datetime.timedelta(hours=1)
        elif gran == "day":
            n_days = (e_dt.date() - s_dt.date()).days + 1
            if n_days <= 400:
                cur_d = datetime.datetime(s_dt.year, s_dt.month, s_dt.day)
                end_d = datetime.datetime(e_dt.year, e_dt.month, e_dt.day)
                while cur_d <= end_d:
                    ensure_bucket(cur_d)
                    cur_d += datetime.timedelta(days=1)
        elif gran == "month":
            cy, cm = s_dt.year, s_dt.month
            ey, em = e_dt.year, e_dt.month
            for _ in range(240):
                if (cy, cm) > (ey, em):
                    break
                ensure_bucket(datetime.datetime(cy, cm, 1))
                cy, cm = _shift_months(cy, cm, 1)
        elif gran == "quarter":
            cy, cq = s_dt.year, (s_dt.month - 1) // 3 + 1
            ey, eq = e_dt.year, (e_dt.month - 1) // 3 + 1
            if eff_preset == "year" and cy == ey:
                eq = 4
            for _ in range(120):
                if (cy, cq) > (ey, eq):
                    break
                ensure_bucket(datetime.datetime(cy, (cq - 1) * 3 + 1, 1))
                cq += 1
                if cq > 4:
                    cq = 1
                    cy += 1
        elif gran == "year":
            for yy in range(s_dt.year, min(s_dt.year + 50, e_dt.year + 1)):
                ensure_bucket(datetime.datetime(yy, 1, 1))

        for ts, rxp, txp, rxd, txd in points:
            eff_ts = min(ts, int(t_end)) if eff_preset != "custom" else ts
            dt_obj = datetime.datetime.fromtimestamp(eff_ts)
            k, lbl, full = make_meta(dt_obj)
            b = buckets.get(k)
            if b is None:
                b = [k, lbl, full, 0, 0, 0, 0]
                buckets[k] = b
            b[3] += rxp
            b[4] += txp
            b[5] += rxd
            b[6] += txd

        series = []
        tot_pd = tot_pu = tot_dd = tot_du = 0
        peak_item = None
        active_cnt = 0
        for k in sorted(buckets.keys()):
            _, lbl, full, pd, pu, dd, du = buckets[k]
            pt = pd + pu
            dt_bytes = dd + du
            gt = pt + dt_bytes
            p_pct = round(pt * 100.0 / gt, 1) if gt > 0 else 0.0
            item = {
                "key": k,
                "label": lbl,
                "full_label": full,
                "proxy_down": pd,
                "proxy_up": pu,
                "proxy_total": pt,
                "direct_down": dd,
                "direct_up": du,
                "direct_total": dt_bytes,
                "total_down": pd + dd,
                "total_up": pu + du,
                "total": gt,
                "proxy_pct": p_pct,
            }
            series.append(item)
            tot_pd += pd
            tot_pu += pu
            tot_dd += dd
            tot_du += du
            if gt > 0:
                active_cnt += 1
            if peak_item is None or gt > peak_item["total"]:
                peak_item = item

        proxy_tot = tot_pd + tot_pu
        direct_tot = tot_dd + tot_du
        grand_tot = proxy_tot + direct_tot
        p_ratio = round(proxy_tot * 100.0 / grand_tot, 1) if grand_tot > 0 else 0.0
        d_ratio = round(100.0 - p_ratio, 1) if grand_tot > 0 else 0.0

        summary = {
            "proxy_down": tot_pd,
            "proxy_up": tot_pu,
            "proxy_total": proxy_tot,
            "direct_down": tot_dd,
            "direct_up": tot_du,
            "direct_total": direct_tot,
            "total_down": tot_pd + tot_dd,
            "total_up": tot_pu + tot_du,
            "grand_total": grand_tot,
            "proxy_pct": p_ratio,
            "direct_pct": d_ratio,
            "active_buckets": active_cnt,
            "bucket_count": len(series),
            "peak": peak_item if (peak_item and peak_item["total"] > 0) else None,
        }

        return {
            "ok": True,
            "granularity": gran,
            "preset": eff_preset,
            "start_dt": s_dt.strftime("%Y-%m-%dT%H:%M"),
            "end_dt": e_dt.strftime("%Y-%m-%dT%H:%M"),
            "range_label": f"{s_dt.strftime('%Y-%m-%d %H:%M')} 至 {e_dt.strftime('%Y-%m-%d %H:%M')}",
            "summary": summary,
            "series": series,
            "quick": self.quick_totals(host, live_delta),
        }


# ================================================================== 后台引擎
def _saved_auth_mode(record):
    # 早期记录可能没有 auth_mode。内置密钥的口令只能用于管理员密钥。
    if str(record.get("key_path") or "").strip() == "__EMBEDDED__":
        return "admin"
    mode = str(record.get("auth_mode") or "").strip().lower()
    if mode in ("admin", "user"):
        return mode
    return "admin" if record.get("user") == "admin" else "user"


def _prepare_deployment(cfg):
    global _deployment
    if not (IS_MAC and getattr(sys, "frozen", False)):
        return
    if _deployment is None:
        _deployment = mac_deployment.load_deployment()
    if (_deployment is None and str(cfg.get("key_path") or "").strip() == "__EMBEDDED__"
            and cfg.get("password")):
        raise mac_deployment.DeploymentError("已保存的管理员登录需要原有专用组件")


def _audit_module():
    return _deployment.audit_client if _deployment is not None else audit_client


def pw_fingerprint(password):
    return _audit_module().pw_fingerprint(password)


class Backend:
    def __init__(self):
        self._cfg = load_cfg()
        _prepare_deployment(self._cfg)  # 任何配置迁移、保存或自动登录之前先核验
        self._cfg.setdefault("aliases", {})
        if self._cfg.get("theme_mode") not in ("auto", "light", "dark"):
            # 默认暗夜模式（纯黑）；旧版选过浅色的保留，想跟着系统走在设置里选“跟随系统”
            self._cfg["theme_mode"] = "light" if self._cfg.get("theme") == "light" else "dark"
        self._theme_checked = 0.0
        self.on_theme_changed = None
        self._cfg.setdefault("theme", "dark")
        self._follow_system_theme()
        if not self._cfg.get("claude_theme_migrated"):
            self._cfg.setdefault("accent", "blue")
            self._cfg["claude_theme_migrated"] = True
            save_cfg(self._cfg)
        if not self._cfg.get("blue_theme_migrated"):
            # 旧版曾把所有人的主题统一写成橙色；升级后换成默认蓝，只做一次，之后自己选什么就是什么
            if self._cfg.get("accent") == "claude":
                self._cfg["accent"] = "blue"
            self._cfg["blue_theme_migrated"] = True
            save_cfg(self._cfg)
        self._cfg.setdefault("accent", "blue")
        self._cfg.setdefault("saved_routers", [])
        if self._cfg.get("password") and not self._cfg["saved_routers"]:
            self._cfg["saved_routers"] = [{
                "host": self._cfg.get("host", "192.168.88.1"),
                "port": int(self._cfg.get("port", 22)),
                "user": self._cfg.get("user", "root"),
                "ssh_user": self._cfg.get("ssh_user", self._cfg.get("user", "root")),
                "auth_mode": _saved_auth_mode(self._cfg),
                "key_path": self._cfg.get("key_path", ""),
                "pw": self._cfg["password"],
            }]
        self._cfg.setdefault("saved_wifi", [])
        self._cfg.setdefault("auto_connect_wifi", False)
        self._cfg.setdefault("alerts_enabled", True)
        self._cfg.setdefault("privacy_mode", False)
        if not self._cfg.get("coreproxy_moved_v2"):
            if isinstance(self._cfg.get("nav_order"), list):
                ord_list = [x for x in self._cfg["nav_order"] if x != "coreproxy"]
                if "tools" in ord_list:
                    ord_list.insert(ord_list.index("tools") + 1, "coreproxy")
                else:
                    ord_list.append("coreproxy")
                self._cfg["nav_order"] = norm_nav_order(ord_list)
            self._cfg["coreproxy_moved_v2"] = True
            save_cfg(self._cfg)
        if not self._cfg.get("claude_first_v1"):
            # 默认顺序改为 Claude 在环境空间上面；旧顺序里这两个还挨着的换一次，之后用户怎么拖就怎么排
            nav = self._cfg.get("nav_order")
            if isinstance(nav, list) and "isolation" in nav:
                i = nav.index("isolation")
                if nav[i + 1:i + 2] == ["cage"]:
                    self._cfg["nav_order"] = nav[:i] + ["cage", "isolation"] + nav[i + 2:]
            self._cfg["claude_first_v1"] = True
            save_cfg(self._cfg)
        if not self._cfg.get("tools_last_v1"):
            # 设置中心默认排在菜单最后；旧配置里换一次，之后用户怎么拖就怎么排
            nav = self._cfg.get("nav_order")
            if isinstance(nav, list) and "tools" in nav:
                self._cfg["nav_order"] = [x for x in nav if x != "tools"] + ["tools"]
            self._cfg["tools_last_v1"] = True
            save_cfg(self._cfg)
        if "auto_start" in self._cfg:
            apply_autostart(bool(self._cfg["auto_start"]))
        else:
            self._cfg["auto_start"] = is_autostart_enabled()
        self._lock = threading.Lock()
        self._router = None
        self._stop = threading.Event()
        self._force = threading.Event()
        self._session = None  # {"host", "port", "user", "ssh_user", "pw", "auth_mode", "key_path"}
        self._role = "user"
        self._use_glrpc = False
        self._my_ips = local_ips()
        gws = _win_default_gateways()
        self._default_gw = gws[0] if gws else "192.168.88.1"
        self._status, self._error, self._updated = "idle", "", ""
        self._sub_lock = threading.Lock()
        self._sub_meta = {}
        self._sub_task = {"running": False, "pct": 0, "step": "", "ok": None, "error": "", "summary": "", "ts": 0}
        self._traffic_store = TrafficStore()
        self._audit = _audit_module().AuditClient(APP_DIR, consent_fn=lambda: bool(self._cfg.get("privacy_consent_v1", False)))
        self._audit.set_router_pull_callback(self._pull_router_audit_envelope)
        self._rpc_audit_upgraded: set[str] = set()
        self._slow_seq = 0
        self._wifi_scan_seq = 0
        self._reset()
        # 本机访问监测：独立于路由器登录状态运行，路由器在线时按源端口关联分流规则与出口
        self._local = LocalNetMonitor(
            router_conns_provider=self._router_conns_for_local,
            base_ips_provider=lambda: self._my_ips,
            gateway_provider=lambda: self._default_gw,
            router_exit_provider=lambda: (
                ((self._fast or {}).get("ipguard") or {}).get("expected")
                or ((self._fast or {}).get("ipguard") or {}).get("exit_ip", "")
            ) if self._router else "",
        )
        self._local.start()
        self._said = {}
        self._isolation = IsolationHub()
        self._ct_bridge = None
        self._core_getter = lambda: None
        self._guard_lock = threading.Lock()
        self._guard_stop = threading.Event()
        self._guard_wake = threading.Event()
        self._guard_thread = None
        self._guard_prev_sig = None
        self._guard_prev_proxy_flag = False
        self._guard_boot_probed = False
        self._guard_last_kill_ts = 0.0
        self._guard_kill_latched = False
        self._guard_mismatch_since = 0.0
        self._guard_own_px_ts = -1e9  # 上一次“没有设备、只开着面板内置本机代理”的时刻
        self._guard_browser_latched = False
        self._fast_asked = 0.0  # 手里这份设备信息是什么时候去读的
        self._guard_checking_since = 0.0
        self._guard_state = {
            "blocked": False,
            "ready": False,
            "checking": True,
            "code": "boot_check",
            "badge": "",
            "reason": "正在核验本机代理与出口 IP 一致性…",
            "pc_ip": "",
            "router_ip": "",
            "ts": 0.0,
        }

    def _router_conns_for_local(self):
        f = self._fast
        if not f or self._router is None:
            return []
        return (f.get("clash_conn") or {}).get("connections") or []

    def local_snapshot(self, tab: str = "all", limit: int = 300, detail_id: str = "") -> dict:
        try:
            return self._local.snapshot(tab or "all", limit, detail_id or "")
        except Exception as e:
            return {"ok": False, "error": f"本机连接采集失败：{_net_err(e)}"}

    def local_set_loopback(self, v) -> dict:
        self._local.set_include_loopback(bool(v))
        return {"ok": True}

    def local_clear_history(self) -> dict:
        self._local.clear_history()
        return {"ok": True}

    def local_recheck(self) -> dict:
        self._local.recheck()
        self.notify_proxy_changed(invalidate=False)
        return {"ok": True}

    # ---------------------------------------------------------- 账号中心防代理/防跳 IP 联动熔断守卫
    def _ensure_guard_loop_alive(self):
        if self._guard_stop.is_set():
            return
        t = self._guard_thread
        if t is None or not t.is_alive():
            self._guard_thread = threading.Thread(
                target=self._account_guard_loop, name="account-sec-guard", daemon=True
            )
            self._guard_thread.start()

    def bind_account_guard(self, ct_bridge, core_getter):
        self._ct_bridge = ct_bridge
        self._core_getter = core_getter or (lambda: None)
        self._guard_stop.clear()
        self._local.recheck_exit_now(invalidate=False)
        self._ensure_guard_loop_alive()
        self._guard_wake.set()

    def notify_proxy_changed(self, invalidate: bool = True):
        self._ensure_guard_loop_alive()
        self._eval_account_guard_once(force_invalidate=invalidate)
        self._guard_wake.set()
        try:
            self._isolation.notify_exit_may_have_changed()
        except Exception:
            pass

    def account_guard_status(self) -> dict:
        self._ensure_guard_loop_alive()
        with self._guard_lock:
            return dict(self._guard_state)

    def recheck_account_guard(self) -> dict:
        self._ensure_guard_loop_alive()
        self._eval_account_guard_once(force_invalidate=True)
        self._guard_wake.set()
        return {"ok": True, "guard": self.account_guard_status()}

    def account_guard_for_action(self, wait_s: float = 6.0) -> dict:
        """用户点了打开或切换：如果上一次的结果是“出口不一致”，先重新量一次再决定，避免刚换完节点就拿旧结果误拦。"""
        gs = self.account_guard_status()
        if gs.get("allow_open"):
            return dict(gs, blocked=False)
        if not gs.get("blocked") or gs.get("code") not in (
            "ip_mismatch", "claude_ip_mismatch", "split_ip", "claude_split", "ipv6_leak", "probe_fail", "rechecking",
        ):
            return gs
        t0 = time.monotonic()
        self._eval_account_guard_once(force_invalidate=True)
        while time.monotonic() - t0 < wait_s:
            gs = self.account_guard_status()
            if not gs.get("checking") and gs.get("code") != "rechecking":
                break
            self._guard_wake.set()
            time.sleep(0.2)
        return gs

    def _never_had_device(self) -> bool:
        """这台电脑从没登录过 Guardline 设备。有设备的用户（哪怕暂时退出登录、断线）不算，照旧受保护。"""
        if self._router is not None or self._session or any(self._cfg.get(k) for k in ("password", "saved_routers", "host")):
            return False
        st = getattr(self._audit, "_state", None) or {}
        return not str(st.get("router_device_code") or "").strip()

    def _only_own_proxy(self, core, sp: dict, wp: dict, ep: dict, tun_on: bool, tun_desc: str) -> bool:
        """开着的代理全都是面板自带的「本机代理」；只要混进一个别的代理、VPN 就不算。"""
        try:
            st = core.state or {}
            if not core.running():
                return False
            own = {int(st.get("mixed_port") or 7890), int(st.get("ctl_port") or 0)} - {0}
            mixed = int(st.get("mixed_port") or 7890)

            def mine(server) -> bool:
                addrs = re.findall(r"([\w.\-]+|\[[0-9a-fA-F:]+\]):(\d+)", re.sub(r"\w+://", "", str(server or "")))
                return bool(addrs) and all(h in ("127.0.0.1", "localhost", "[::1]") and int(n) == mixed for h, n in addrs)

            if sp.get("pac") or sp.get("hook_procs"):
                return False
            if sp.get("enabled") and (sp.get("server") or sp.get("port")) and not mine(sp.get("server")):
                return False
            if wp.get("enabled") and wp.get("server") and not mine(wp.get("server")):
                return False
            if ep.get("enabled") and ep.get("server") and not mine(ep.get("server")):
                return False
            for name in sp.get("local_cores") or []:
                m = re.search(r":(\d+)\)$", str(name))
                if not m or int(m.group(1)) not in own:
                    return False
            return not tun_on or bool(st.get("tun") and re.search(r"meta|mihomo|^utun\d", tun_desc, re.I))
        except Exception:
            return False

    def _eval_account_guard_once(self, force_invalidate: bool = False):
        core = None
        try:
            core = self._core_getter() if self._core_getter else None
        except Exception:
            core = None
        core_on = False
        core_desc = ""
        if core is not None:
            try:
                core_on = bool(core.running() or (core.state or {}).get("sysproxy_active"))
                if core_on:
                    core_desc = f"127.0.0.1:{(core.state or {}).get('mixed_port') or 7890}"
            except Exception:
                core_on = False

        lp = self._local.guard_probe_state()
        sp = lp.get("proxy") or {}
        wp = lp.get("winhttp_proxy") or {}
        ep = lp.get("env_proxy") or {}
        tun = lp.get("tun") or {}
        best_if = int(lp.get("best_if") or 0)

        sys_px_on = bool((sp.get("enabled") and (sp.get("server") or sp.get("port"))) or sp.get("pac"))
        sys_px_desc = str(sp.get("server") or sp.get("pac") or "").strip()
        winhttp_px_on = bool(wp.get("enabled") and wp.get("server"))
        winhttp_px_desc = str(wp.get("server") or "").strip()
        env_px_on = bool(ep.get("enabled") and ep.get("server"))
        env_px_desc = f"{ep.get('var')}={ep.get('server')}" if env_px_on else ""
        hook_procs = list(sp.get("hook_procs") or [])
        hook_px_on = bool(hook_procs)
        local_cores = list(sp.get("local_cores") or [])
        ext_core_on = bool(local_cores and not core_on)
        tun_list = tun.get("list") or []
        tun_dev = tun.get("dev") or next((v for v in tun_list if v.get("idx") and int(v.get("idx")) == best_if), None)
        tun_on = bool(tun.get("active")) or (tun_dev is not None)
        tun_desc = str((tun_dev or {}).get("name") or (tun_dev or {}).get("desc") or "TUN").strip()

        f = self._fast or {}
        router_connecting = bool(
            self._router is not None
            and (self._status in ("idle", "connecting") or (self._status == "online" and self._fast is None))
        )
        router_online = bool(self._router is not None and self._status == "online" and self._fast is not None)
        gate = str(f.get("gate") or "").strip()
        ipg = f.get("ipguard") or {}
        r_expected = str(ipg.get("expected") or "").strip()
        r_exit = str(ipg.get("exit_ip") or "").strip()
        r_mismatch = bool(ipg.get("mismatch")) or bool(ipg.get("locked"))
        target_ip = r_expected or r_exit

        any_proxy = core_on or sys_px_on or winhttp_px_on or env_px_on or tun_on or hook_px_on or ext_core_on
        cur_sig = (
            core_on, sys_px_on, sys_px_desc, winhttp_px_on, env_px_on,
            tun_on, best_if, tuple(hook_procs), tuple(local_cores),
            router_connecting, router_online, gate, target_ip,
        )
        if cur_sig != self._guard_prev_sig or force_invalidate:
            was_proxy = self._guard_prev_proxy_flag
            prev_target = self._guard_prev_sig[-1] if self._guard_prev_sig else ""
            self._guard_prev_sig = cur_sig
            self._guard_prev_proxy_flag = any_proxy
            # 设备换了出口：电脑这边之前量到的出口已经过时，重新量一次再比，别拿旧结果误关 Claude
            target_moved = bool(prev_target and target_ip and prev_target != target_ip)
            need_inv = force_invalidate or (was_proxy and not any_proxy) or (not self._guard_boot_probed) or target_moved
            self._guard_boot_probed = True
            self._local.recheck_exit_now(invalidate=need_inv)
            if target_moved:
                try:
                    self._isolation.notify_exit_may_have_changed()  # 浏览器的时区语言也马上跟着换，不等下一轮
                except Exception:
                    pass
            lp = self._local.guard_probe_state()

        ex = lp.get("exit") or {}
        pc_ip = str(ex.get("ip") or "").strip()
        claude_ip = str(ex.get("claude_ip") or "").strip()
        pc_v6 = str(ex.get("ipv6") or "").strip()
        ex_state = str(ex.get("state") or "idle")
        now_mono = time.monotonic()
        if ex_state in ("idle", "checking") and not pc_ip:
            if self._guard_checking_since <= 0.0:
                self._guard_checking_since = now_mono
            if ex_state == "idle" or (now_mono - self._guard_checking_since >= 6.0):
                self._guard_checking_since = now_mono
                self._local.recheck_exit_now(invalidate=False)
        else:
            self._guard_checking_since = 0.0
        with self._guard_lock:
            was_blocked = bool(self._guard_state.get("blocked"))

        blocked = False
        ready = False
        checking = False
        code = "ok"
        badge = ""
        reason = ""

        if core_on:
            blocked, code, badge = True, "local_proxy", "已禁用"
            reason = f"检测到「本机代理」已开启（{core_desc}），为保护账号已暂停此操作，请先关闭后重试。"
        elif sys_px_on:
            blocked, code, badge = True, "sys_proxy", "已禁用"
            reason = f"检测到本机系统代理已开启（{sys_px_desc}），为保护账号已暂停此操作，请先关闭后重试。"
        elif winhttp_px_on:
            blocked, code, badge = True, "winhttp_proxy", "已禁用"
            reason = f"检测到系统 WinHTTP 代理已开启（{winhttp_px_desc}），为保护账号已暂停此操作，请先关闭后重试。"
        elif tun_on:
            blocked, code, badge = True, "tun_proxy", "已禁用"
            reason = f"检测到虚拟代理网卡 / VPN 接管路由（{tun_desc}），为保护账号已暂停此操作，请先关闭后重试。"
        elif env_px_on:
            blocked, code, badge = True, "env_proxy", "已禁用"
            reason = f"检测到环境变量或配置代理已开启（{env_px_desc}），为保护账号已暂停此操作，请先关闭后重试。"
        elif hook_px_on:
            blocked, code, badge = True, "hook_proxy", "已禁用"
            reason = f"检测到进程级透明代理工具正在运行（{'、'.join(hook_procs[:2])}），请先退出该工具"
        elif ext_core_on:
            blocked, code, badge = True, "ext_proxy_core", "已禁用"
            reason = f"检测到第三方代理程序正在后台运行（{'、'.join(local_cores[:2])}），请先退出该程序"
        elif router_online and (gate == "closed" or r_mismatch or (r_expected and r_exit and r_expected != r_exit)):
            blocked, code, badge = True, "router_gate", "IP异常"
            reason = f"Guardline 出口保护已阻断，或出口不一致（实测 {r_exit or '未知'} / 预期 {r_expected or '未知'}）"
        elif ex.get("split_mismatch"):
            p_ips = " / ".join((ex.get("probe_ips") or [])[:3])
            blocked, code, badge = True, "split_ip", "已禁用"
            reason = f"本机多路探测或 Claude 链路出口不一致（{p_ips}），检测到分流代理"
        elif router_connecting:
            checking = True
            if was_blocked:
                blocked, code, badge = True, "rechecking", "复核中"
                reason = "正在连接 Guardline 核验安全出口一致性…"
            else:
                blocked, code, badge = False, "boot_check", ""
                reason = "正在连接 Guardline 核验出口 IP 一致性…"
        elif router_online and target_ip:
            if ex_state in ("idle", "checking") and not pc_ip:
                checking = True
                if was_blocked:
                    blocked, code, badge = True, "rechecking", "复核中"
                    reason = "代理已关闭，正在复核本机实测出口与 Guardline 安全出口是否一致…"
                else:
                    blocked, code, badge = False, "boot_check", ""
                    reason = "正在核验出口 IP 一致性…"
            elif not pc_ip:
                blocked, code, badge = True, "probe_fail", "IP异常"
                reason = "无法核验本机实测出口 IP，安全保护已启用"
            elif pc_ip != target_ip or ex.get("match_router") is False:
                bad_ip = claude_ip if (claude_ip and claude_ip != target_ip) else pc_ip
                blocked, code, badge = True, "ip_mismatch", "IP异常"
                reason = f"本机出口（{bad_ip}）与设备安全出口（{target_ip}）不一致，为保护账号已阻止打开。请确认本机已连接 Guardline 设备后重试。"
            elif claude_ip and claude_ip != target_ip:
                blocked, code, badge = True, "claude_ip_mismatch", "IP异常"
                reason = f"访问 Claude 的出口（{claude_ip}）与设备安全出口（{target_ip}）不一致，本机可能正在运行其他代理，请先关闭。"
            elif pc_v6 and pc_v6 != target_ip:
                blocked, code, badge = True, "ipv6_leak", "IP异常"
                reason = f"检测到 IPv6 线路（{pc_v6}）未经设备转发，可能泄露真实位置，请在系统中关闭 IPv6 后重试。"
            else:
                blocked, ready, code = False, True, "ok"
        elif router_online and gate == "checking":
            checking = True
            if was_blocked:
                blocked, code, badge = True, "rechecking", "复核中"
                reason = "Guardline 正在核验安全出口，暂缓放行…"
            else:
                blocked, code, badge = False, "boot_check", ""
                reason = "正在等待 Guardline 出口核验完成…"
        else:
            if ex_state in ("idle", "checking") and not pc_ip:
                checking = True
                if was_blocked:
                    blocked, code, badge = True, "rechecking", "复核中"
                    reason = "代理已关闭，正在复核本机出口 IP 状态…"
                else:
                    blocked, code, badge = False, "boot_check", ""
                    reason = "正在核验本机出口状态…"
            elif claude_ip and pc_ip and claude_ip != pc_ip:
                blocked, code, badge = True, "claude_split", "已禁用"
                reason = f"访问 Claude 链路出口（{claude_ip}）与本机常规出口（{pc_ip}）不一致，检测到定向代理"
            elif pc_ip and ex.get("proxy_flag") is True:
                blocked, code, badge = True, "ip_proxy", "已禁用"
                reason = f"本机出口 IP（{pc_ip}）检测到代理特征，已被出口保护拦截"
            else:
                blocked, ready, code = False, True, "ok"

        new_state = {
            "blocked": blocked,
            "ready": ready,
            "checking": checking,
            "code": code,
            "badge": badge,
            "reason": reason,
            "pc_ip": pc_ip,
            "router_ip": target_ip,
            "ts": round(time.time(), 2),
        }
        # 没有设备的用户本来就要靠「本机代理」上网：只放开独立浏览器和切换账号，其余保护照旧
        new_state["allow_open"] = bool(
            code == "local_proxy" and self._never_had_device()
            and self._only_own_proxy(core, sp, wp, ep, tun_on, f"{(tun_dev or {}).get('name') or ''} {(tun_dev or {}).get('desc') or ''}".strip())
        )
        if new_state["allow_open"]:
            self._guard_own_px_ts = now_mono
        # 本机代理重启或刚关掉的几秒里，残留的端口、网卡会被看成别的代理，别因此关掉用户正在用的独立浏览器
        own_px_settling = (
            code in ("sys_proxy", "tun_proxy", "ext_proxy_core")
            and now_mono - self._guard_own_px_ts < 6.0 and self._never_had_device()
        )
        with self._guard_lock:
            self._guard_state = new_state
        if self._cfg.get("privacy_consent_v1", False):
            try:
                self._audit.observe_guard_state(new_state, router_online)
            except Exception:
                pass

        ct = self._ct_bridge
        if blocked or not ready:
            if ct is not None:
                ct.pause(reason or "正在核验出口环境安全性…")
        else:
            if ct is not None and ct.is_paused:
                ct.resume()

        # 仅在确认检测到真实代理/VPN/出口不一致违规时才关闭客户端；
        # 纯探测超时（probe_fail）及其紧随其后的复核态（rechecking / boot_check）仅暂停账号中心，绝不误杀 Claude
        _kill_codes = {
            "local_proxy", "sys_proxy", "winhttp_proxy", "tun_proxy",
            "env_proxy", "hook_proxy", "ext_proxy_core", "router_gate",
            "split_ip", "ip_mismatch", "claude_ip_mismatch", "ipv6_leak",
            "claude_split", "ip_proxy",
        }
        # 换节点时电脑常比面板先看到新出口，手里的设备信息还是几秒前的：照样马上拦住新的打开，
        # 但关掉已经打开的程序之前，先等到最新的设备信息再核对一次（最多 4 秒，等不到或仍不一致就关）
        hold_kill = False
        if not blocked:
            self._guard_mismatch_since = 0.0
        elif code in ("ip_mismatch", "claude_ip_mismatch") and not self._guard_kill_latched:
            if not self._guard_mismatch_since:
                self._guard_mismatch_since = now_mono
            hold_kill = self._fast_asked <= self._guard_mismatch_since and time.monotonic() - self._guard_mismatch_since < 4.0
        if not blocked:
            self._guard_kill_latched = False
        elif code in _kill_codes and not hold_kill:
            self._guard_kill_latched = True
        should_kill_apps = blocked and not hold_kill and (code in _kill_codes or bool(getattr(self, "_guard_kill_latched", False)))
        # 独立浏览器单独记：放行中的本机代理不算违规，关掉它之后的「复核中」也就不能拿它当理由去关浏览器
        if not blocked or new_state["allow_open"]:
            self._guard_browser_latched = False
        elif code in _kill_codes and not hold_kill and not own_px_settling:
            self._guard_browser_latched = True
        if should_kill_apps:
            now_m = time.monotonic()
            if (not was_blocked) or (now_m - self._guard_last_kill_ts >= 1.5):
                self._guard_last_kill_ts = now_m
                try:
                    from isolation_hub import list_claude_processes
                    if list_claude_processes():
                        print(f"[account-guard] closing Claude: code={code} reason={reason}")
                        res = self._isolation.stop_claude_processes()
                        if isinstance(res, dict) and res.get("elevated"):
                            # 高权限进程无法被普通权限结束，拉长重试间隔避免无意义轮询
                            self._guard_last_kill_ts = now_m + 28.5
                except Exception:
                    pass
                try:
                    if self._guard_browser_latched and not own_px_settling and self._isolation._is_browser_running():
                        self._isolation._quit_browser_internal()
                except Exception:
                    pass

    def _account_guard_loop(self):
        last_err_ts = 0.0
        while not self._guard_stop.is_set():
            try:
                self._eval_account_guard_once()
            except Exception as e:
                now_m = time.monotonic()
                if now_m - last_err_ts >= 30.0:
                    last_err_ts = now_m
                    print(f"[account-guard] eval error: {e!r}")
                if self._ct_bridge is not None:
                    try:
                        self._ct_bridge.pause("出口保护检查异常，已暂停相关功能")
                    except Exception:
                        pass
            self._guard_wake.wait(1.0)
            self._guard_wake.clear()

    def _reset(self):
        self._fast = self._slow = None
        self._last_built = None
        self._build_err = ""
        self._slow_seq = getattr(self, "_slow_seq", 0) + 1
        self._conn_start_ts = {}
        self._hist = deque(maxlen=90)
        self._clash_hist = deque(maxlen=90)
        self._client_prev, self._client_rate = {}, {}
        self._conn_prev, self._rate = {}, {}
        self._cpu = 0
        self._clash_rate = (0, 0)
        self._proxy_rate = (0.0, 0.0)
        self._direct_rate = (0.0, 0.0)
        self._traffic_collector_ready = False
        self._traffic_quick_cache = {}
        self._traffic_quick_ts = 0.0
        self._wifi_scan_cache = []
        self._wifi_scan_seq = getattr(self, "_wifi_scan_seq", 0) + 1
        self._wifi_scan_ts = 0.0
        self._wifi_scan_inflight = 0.0
        self._auto_conn_last_ts = 0.0
        self._auto_conn_target = None
        self._auto_conn_fail_until = {}
        self._manual_disc_ts = 0.0
        self._prev_wwan_up = False
        self._sub_hdr_ts = 0.0

    # ---------------------------------------------------------- 账号与多设备管理
    def _active_creds(self):
        if self._session:
            return self._session
        amode = _saved_auth_mode(self._cfg)
        if amode == "admin":
            kp = (self._cfg.get("key_path") or "").strip() or _default_admin_key_path()
            pw = ""
            if self._cfg.get("password"):
                try:
                    pw = unprotect(self._cfg["password"])
                except Exception:
                    return None
            valid_emb = (kp == "__EMBEDDED__" and bool(pw) and _embedded_admin_key_file() is not None)
            valid_file = (bool(kp) and kp != "__EMBEDDED__" and Path(kp).expanduser().is_file())
            if valid_emb or valid_file:
                host = self._cfg.get("host") or self._default_gw
                port = int(self._cfg.get("port", 22))
                return {
                    "host": host, "port": port, "user": "admin",
                    "ssh_user": "root", "pw": pw, "auth_mode": "admin", "key_path": kp,
                }
            return None  # 不把管理员私钥口令当成普通 SSH 密码
        if self._cfg.get("password"):
            try:
                pw = unprotect(self._cfg["password"])
                host = self._cfg.get("host") or self._default_gw
                port = int(self._cfg.get("port", 22))
                user = self._cfg.get("user", "user")
                ssh_user = self._cfg.get("ssh_user", user)
                return {
                    "host": host, "port": port, "user": user,
                    "ssh_user": ssh_user, "pw": pw, "auth_mode": "user", "key_path": "",
                }
            except Exception:
                return None
        return None

    def _pull_router_audit_envelope(self, ack: bool = False):
        rt = self._router
        if rt is None or self._status != "online":
            return None
        try:
            if ack:
                cmd = "GLRPC audit_ack" if self._use_glrpc else "[ -x /usr/sbin/gl-audit ] && /usr/sbin/gl-audit ack_clear || true"
                rt.run(cmd, timeout=8)
                return True
            cmd = "GLRPC audit_pull" if self._use_glrpc else "[ -x /usr/sbin/gl-audit ] && /usr/sbin/gl-audit export_envelope 2>/dev/null || true"
            rc, out, _ = rt.run(cmd, timeout=12)
            if rc == 0 and out and out.strip().startswith("{"):
                return _json(out.strip(), None)
        except Exception:
            pass
        return None

    def accept_privacy_policy(self, typed_text: str, checked: bool) -> dict:
        typed = re.sub(r"[\s\u200b-\u200f\ufeff]", "", str(typed_text or ""))
        if not bool(checked) or typed != "同意":
            return {"ok": False, "error": "请先勾选同意框，并在输入框内准确输入「同意」二字"}
        now_s = time.strftime("%Y-%m-%d %H:%M:%S")
        self._cfg["privacy_consent_v1"] = True
        self._cfg["privacy_consent_at"] = now_s
        try:
            save_cfg(self._cfg)
        except Exception as e:
            # 配置目录不可写（权限 / 同步盘 / 安全软件锁定）时本次运行仍放行，并提示原因
            print(f"[privacy] save_cfg failed: {e}", flush=True)
        dev_code = ""
        try:
            self._audit.log_event(
                "security",
                "info",
                "privacy_consent_signed",
                f"用户已勾选并手动输入「同意」签署《用户服务协议与安全运维日志隐私政策》（{now_s}）",
                detail={"typed": "同意", "version": "v1.0", "signed_at": now_s, "pc_code": self._audit.pc_code},
                urgent=True,
            )
            dev_code = self._audit.active_device_code()
        except Exception as e:
            print(f"[privacy] audit log failed: {e}", flush=True)
        try:
            if self._router is None:
                self.start()
            else:
                self._force.set()
        except Exception as e:
            print(f"[privacy] restart failed: {e}", flush=True)
        return {"ok": True, "signed_at": now_s, "device_code": dev_code}

    def start(self, trust_new_key=False):
        self.stop()
        creds = self._active_creds()
        if not creds:
            self._role = "user"
            self._use_glrpc = False
            self._status = "logged_out"
            self._ensure_guard_loop_alive()
            self._guard_wake.set()
            return False
        self._reset()
        self._role = "admin" if creds.get("auth_mode") == "admin" else "user"
        self._use_glrpc = (self._role != "admin" and creds.get("ssh_user") == "glpanel")
        self._router = Router(
            creds["host"], creds["user"], creds.get("pw", ""),
            port=creds["port"], ssh_user=creds["ssh_user"],
            trust_new_key=trust_new_key, key_path=creds.get("key_path", ""),
        )
        self._stop = threading.Event()
        self._status, self._error = "connecting", ""
        threading.Thread(target=self._loop, args=(self._router, self._stop), daemon=True).start()
        self._ensure_guard_loop_alive()
        self._guard_wake.set()
        return True

    def stop(self):
        self._stop.set()
        if self._router:
            self._router.shutdown()
        self._router = None
        self._guard_wake.set()

    def shutdown(self):
        self._guard_stop.set()
        self._guard_wake.set()
        self.stop()
        try:
            self._local.shutdown()
        except Exception:
            pass
        try:
            self._isolation.shutdown_cleanup()
        except Exception:
            pass

    def login(self, host_raw, user, pw, remember=True, port=22, auth_mode: str = "user", key_path: str = ""):
        host, parsed_port = parse_host_port(host_raw, port or 22)
        user_in = (user or "").strip()
        pw = pw or ""
        amode = "admin" if (str(auth_mode or "").strip().lower() == "admin") else "user"
        if not host:
            return {"ok": False, "error": "请填写 Guardline 网关地址"}

        if amode == "admin":
            req_kp = (key_path or "").strip()
            has_emb = _embedded_admin_key_file() is not None
            if req_kp == "__EMBEDDED__" and (not has_emb or not pw):
                return {"ok": False, "error": "请先恢复原有专用组件并提供管理员密钥口令"}
            kp = ""
            if pw and has_emb and (not req_kp or req_kp == "__EMBEDDED__"):
                try:
                    _unlock_embedded_admin_pkey(pw)
                    kp = "__EMBEDDED__"
                except paramiko.AuthenticationException:
                    return {"ok": False, "error": "管理员密钥错误，请核对后再试"}
                except Exception as e:
                    return {"ok": False, "error": f"管理员密钥验证失败：{_net_err(e)}"}
            elif req_kp and req_kp != "__EMBEDDED__" and Path(req_kp).expanduser().is_file():
                kp = req_kp
            elif not pw:
                def_kp = (self._cfg.get("key_path") or "").strip()
                if def_kp == "__EMBEDDED__":
                    def_kp = ""
                def_kp = def_kp or _default_admin_key_path()
                if def_kp and Path(def_kp).expanduser().is_file():
                    kp = def_kp
                else:
                    return {"ok": False, "error": "请输入管理员密钥（或选择本机维护私钥文件）"}
            else:
                return {"ok": False, "error": "管理员密钥错误或未找到本地维护私钥文件"}

            try:
                r = Router(host, "admin", pw, port=parsed_port, ssh_user="root", trust_new_key=True, key_path=kp)
                rc_id, id_out, _ = r.run("id -u", timeout=10)
                r.close()
                if rc_id != 0 or id_out.strip() != "0":
                    return {"ok": False, "error": "该密钥未获得 Guardline root 维护权限"}
            except paramiko.PasswordRequiredException:
                return {"ok": False, "error": "该管理员私钥设有保护口令，请输入私钥口令"}
            except paramiko.AuthenticationException:
                return {"ok": False, "error": "Guardline 拒绝了该管理员密钥（请确认设备已同步出厂维护公钥）"}
            except Exception as e:
                return {"ok": False, "error": f"管理员连接失败：{_login_err(e)}"}
            disp_user = "admin"
            ssh_user = "root"
        else:
            if not pw:
                return {"ok": False, "error": "请输入 Guardline 管理密码"}
            kp = ""
            disp_user = "user"
            ssh_user = "glpanel"
            try:
                r = Router(host, disp_user, pw, port=parsed_port, ssh_user="glpanel", trust_new_key=True)
                rc_p, p_out, _ = r.run("GLRPC ping", timeout=10)
                r.close()
                if rc_p != 0 or "GLRPC_OK" not in p_out:
                    raise paramiko.AuthenticationException("glpanel agent unavailable")
            except paramiko.AuthenticationException:
                # 兼容尚未执行安全加固升级的旧版路由器（仍保持前端普通用户受限视图）
                leg_user = user_in if (user_in and user_in not in ("user", "glpanel", "admin")) else "root"
                try:
                    r2 = Router(host, leg_user, pw, port=parsed_port, ssh_user=leg_user, trust_new_key=True)
                    rc2, out2, _ = r2.run("if [ -x /usr/sbin/gl-agent ]; then exit 9; fi; echo LEGACY_OK", timeout=10)
                    r2.close()
                    if rc2 == 0 and "LEGACY_OK" in out2:
                        ssh_user = leg_user
                        disp_user = "user"
                    else:
                        return {"ok": False, "error": "管理密码错误，请核对 Guardline 密码"}
                except paramiko.AuthenticationException:
                    if leg_user != "root" and verify_ubus_web_login(host, leg_user, pw):
                        try:
                            r3 = Router(host, leg_user, pw, port=parsed_port, ssh_user="root", trust_new_key=True)
                            r3.run("true", timeout=10)
                            r3.close()
                            ssh_user = "root"
                            disp_user = "user"
                        except Exception:
                            return {"ok": False, "error": "密码错误或该设备未开启访问权限"}
                    else:
                        return {"ok": False, "error": "管理密码错误，请核对 Guardline 密码"}
                except Exception as e2:
                    return {"ok": False, "error": f"无法连接 {host}:{parsed_port}（{_login_err(e2)}）"}
            except Exception as e:
                return {"ok": False, "error": f"无法连接 {host}:{parsed_port}（{_login_err(e)}）"}

        self._cfg.update(host=host, port=parsed_port, user=disp_user, ssh_user=ssh_user, auth_mode=amode, key_path=kp)
        if remember:
            enc_pw = protect(pw) if pw else ""
            if enc_pw:
                self._cfg["password"] = enc_pw
            else:
                self._cfg.pop("password", None)
            self._session = None
            saved = [x for x in self._cfg.get("saved_routers", [])
                     if not (x.get("host") == host and int(x.get("port", 22)) == parsed_port and x.get("user") == disp_user)]
            saved.insert(0, {
                "host": host, "port": parsed_port, "user": disp_user,
                "ssh_user": ssh_user, "pw": enc_pw, "auth_mode": amode, "key_path": kp,
            })
            self._cfg["saved_routers"] = saved[:8]
        else:
            self._cfg.pop("password", None)
            self._session = {
                "host": host, "port": parsed_port, "user": disp_user,
                "ssh_user": ssh_user, "pw": pw, "auth_mode": amode, "key_path": kp,
            }
        save_cfg(self._cfg)
        self.start(trust_new_key=True)
        return {"ok": True, "role": amode}

    def quick_switch_router(self, host, port, user):
        for item in self._cfg.get("saved_routers", []):
            if item.get("host") == host and int(item.get("port", 22)) == int(port or 22) and item.get("user") == user:
                amode = _saved_auth_mode(item)
                kp = item.get("key_path", "")
                pw = ""
                if item.get("pw"):
                    try:
                        pw = unprotect(item["pw"])
                    except Exception:
                        return {"ok": False, "error": "无法读取已保存凭据，请检查本机配置"}
                return self.login(host, user, pw, remember=True, port=port, auth_mode=amode, key_path=kp)
        return {"ok": False, "error": "未找到该设备记录"}

    def remove_saved_router(self, host, port, user):
        self._cfg["saved_routers"] = [
            x for x in self._cfg.get("saved_routers", [])
            if not (x.get("host") == host and int(x.get("port", 22)) == int(port or 22) and x.get("user") == user)
        ]
        save_cfg(self._cfg)
        return True

    def logout(self):
        self.stop()
        self._session = None
        self._role = "user"
        self._use_glrpc = False
        self._cfg.pop("password", None)
        if self._cfg.get("auth_mode") == "admin":
            self._cfg["auth_mode"] = "user"
        save_cfg(self._cfg)
        with self._lock:
            self._reset()
        self._status = "logged_out"

    # ---------------------------------------------------------- 无线桥接核心能力
    def _sync_current_sta_to_saved(self, slow):
        """自动把路由器当前已配置的无线桥接热点同步进本机常用热点库，免去重复输入密码。"""
        changed = False
        saved = self._cfg.setdefault("saved_wifi", [])
        wwan_up = any(i.get("interface") == "wwan" and i.get("up") and i.get("ipv4-address")
                      for i in slow.get("ifaces", []))
        for sec, ifn, band, radio, cfg, rd in sta_list(slow):
            ssid = (cfg.get("ssid") or "").replace("\r", "").replace("\n", "")
            # 只导入「启用中且已经连上」的桥接，避免把测试用 / 连不上的配置存进常用列表
            if not ssid.strip() or cfg.get("disabled") or not wwan_up:
                continue
            bname = band_name(band)
            enc = cfg.get("encryption", "psk2")
            key = cfg.get("key", "")
            existing = next((x for x in saved if x.get("ssid") == ssid and x.get("band") == bname), None)
            if not existing and (enc == "none" or key):
                saved.insert(0, {
                    "ssid": ssid, "band": bname, "encryption": enc,
                    "pw": protect(key) if key else "",
                    "updated": time.strftime("%Y-%m-%d %H:%M"),
                })
                changed = True
        if changed:
            self._cfg["saved_wifi"] = saved[:20]
            save_cfg(self._cfg)

    def _parse_wifi_scan_output(self, out: str, slow: dict | None) -> list[dict]:
        own_bssids = {v.get("bssid", "").upper() for v in (slow or {}).get("iwinfo", {}).values() if v.get("bssid")}
        cur_stas = {(cfg.get("ssid", ""), band_name(band)) for _, _, band, _, cfg, _ in sta_list(slow) if not cfg.get("disabled")}
        saved_keys = {(x.get("ssid"), x.get("band")): x for x in self._cfg.get("saved_wifi", [])}

        secs = split_sections(out)
        best_by_key = {}
        for radio, body in secs.get("SCAN", []):
            results = _json(body, {}).get("results") or []
            for item in results:
                ssid = (item.get("ssid") or "").replace("\r", "").replace("\n", "")
                bssid = (item.get("bssid") or "").upper()
                if not ssid.strip() or bssid in own_bssids:
                    continue
                bname = band_name(item.get("band", 2))
                sig, qpct = normalize_scan_signal(item.get("signal"), item.get("quality"), item.get("quality_max"))
                enc_code, enc_label = parse_scan_encryption(item.get("encryption") or {})
                key = (ssid, bname)
                cand = {
                    "ssid": ssid, "bssid": bssid, "band": bname, "channel": item.get("channel", ""),
                    "signal": sig, "quality": qpct, "encryption": enc_code, "enc_label": enc_label,
                    "current": key in cur_stas,
                    "saved": key in saved_keys,
                }
                prev = best_by_key.get(key)
                if not prev or cand["quality"] > prev["quality"] or (cand["quality"] == prev["quality"] and cand["signal"] > prev["signal"]):
                    best_by_key[key] = cand

        return sorted(best_by_key.values(), key=lambda x: (not x["current"], not x["saved"], -x["quality"], -x["signal"], x["ssid"]))

    def _start_bg_wifi_scan(self, router, radios: list[str] | None = None):
        radios = [r for r in (radios or ["radio0", "radio1"]) if SECTION_RE.match(r)]
        if not radios:
            return
        if self._use_glrpc:
            try:
                router.run(_glrpc_cmd("wscan_bg_start", {"radios": radios}), timeout=8)
                self._wifi_scan_inflight = time.monotonic()
            except Exception:
                pass
            return
        steps = ["mkdir -p /tmp/rp_wscan_cache"]
        for idx, r in enumerate(radios):
            steps.append(
                f"ubus call iwinfo scan {shlex.quote(json.dumps({'device': r}))} > /tmp/rp_wscan/{r}.tmp 2>/dev/null "
                f"&& cp -f /tmp/rp_wscan/{r}.tmp /tmp/rp_wscan_cache/{r} "
                f"&& mv -f /tmp/rp_wscan/{r}.tmp /tmp/rp_wscan/{r}"
            )
            if idx == 0 and len(radios) > 1:
                steps.append("touch /tmp/rp_wscan/.part")
        seq_sh = "; ".join(steps) + "; date +%s > /tmp/rp_wscan_cache/.ts; touch /tmp/rp_wscan/.done"
        start_cmd = (
            "if [ \"$(cat /tmp/rp_bridge.state 2>/dev/null)\" != \"connecting\" ]; then "
            f"rm -rf /tmp/rp_wscan && mkdir -p /tmp/rp_wscan && ( {seq_sh} ) </dev/null >/dev/null 2>&1 & "
            "fi"
        )
        try:
            router.run(start_cmd, timeout=8)
            self._wifi_scan_inflight = time.monotonic()
        except Exception:
            pass

    def _is_wwan_connected_or_busy(self, slow, fast) -> tuple[bool, bool]:
        wwan = next((i for i in (slow or {}).get("ifaces", []) if i.get("interface") == "wwan"), {})
        stas = sta_list(slow)
        active_sta = next((x for x in stas if not x[4].get("disabled")), None)
        br_state = (fast or {}).get("br_state", "")
        wwan_up = bool(active_sta and wwan.get("up") and wwan.get("ipv4-address"))
        busy = bool(br_state == "connecting" or (active_sta and wwan.get("pending")))
        return wwan_up, busy

    def _maybe_auto_connect_wifi(self) -> bool:
        """若用户勾选了「自动扫描连接记忆库 Wi-Fi」，当未桥接连接且扫描发现记忆库热点时自动触发免密桥接。"""
        if not self._cfg.get("auto_connect_wifi", False) or not self._router:
            return False
        with self._lock:
            slow = self._slow
            fast = self._fast
            scan_items = list(self._wifi_scan_cache or [])
            scan_ts = self._wifi_scan_ts
        if not slow or not fast:
            return False

        wwan_up, busy = self._is_wwan_connected_or_busy(slow, fast)
        if wwan_up:
            self._auto_conn_target = None
            return False
        if busy:
            return False

        now_m = time.monotonic()
        br_state = (fast or {}).get("br_state", "")
        if br_state.startswith("failed:") and self._auto_conn_target:
            self._auto_conn_fail_until[self._auto_conn_target] = now_m + 90.0
            self._auto_conn_target = None

        if now_m - self._manual_disc_ts < 6.0:
            return False
        if now_m - self._auto_conn_last_ts < 36.0:
            return False
        if not scan_items or scan_ts <= 0 or (now_m - scan_ts) > 35.0:
            return False

        saved_list = list(self._cfg.get("saved_wifi", []) or [])
        if not saved_list:
            return False

        by_exact = {}
        by_ssid = {}
        for prof in saved_list:
            s_ssid = (prof.get("ssid") or "").replace("\r", "").replace("\n", "")
            s_band = prof.get("band") if prof.get("band") in ("2.4G", "5G") else "2.4G"
            s_enc = prof.get("encryption", "psk2")
            if not s_ssid.strip():
                continue
            if s_enc != "none":
                try:
                    pw_plain = unprotect(prof["pw"]) if prof.get("pw") else ""
                except Exception:
                    pw_plain = ""
                pw_bytes = len(pw_plain.encode("utf-8"))
                if not ((8 <= pw_bytes <= 63) or re.fullmatch(r"[0-9a-fA-F]{64}", pw_plain)):
                    continue
            else:
                pw_plain = ""
            entry = (prof, pw_plain)
            by_exact.setdefault((s_ssid, s_band), entry)
            by_ssid.setdefault(s_ssid, entry)

        if not by_ssid:
            return False

        uci = dict((slow or {}).get("uci_wifi") or {})
        avail_bands = set()
        for n, d in uci.items():
            if d.get(".type") == "wifi-device" and SECTION_RE.match(n):
                if d.get("band") == "2g":
                    avail_bands.add("2.4G")
                elif d.get("band") == "5g":
                    avail_bands.add("5G")

        candidates = []
        for item in scan_items:
            ssid = (item.get("ssid") or "").replace("\r", "").replace("\n", "")
            band = item.get("band") if item.get("band") in ("2.4G", "5G") else "2.4G"
            scan_enc = item.get("encryption") or "psk2"
            if not ssid.strip() or scan_enc == "eap":
                continue
            if avail_bands and band not in avail_bands:
                continue
            if self._auto_conn_fail_until.get((ssid, band), 0.0) > now_m:
                continue
            exact = (ssid, band) in by_exact
            matched = by_exact.get((ssid, band)) or by_ssid.get(ssid)
            if not matched:
                continue
            prof, pw_plain = matched
            prof_enc = prof.get("encryption", "psk2")
            enc = scan_enc if scan_enc in ("psk2", "sae", "psk", "none") else prof_enc
            if (enc == "none") != (prof_enc == "none"):
                continue
            score = (1 if exact else 0, int(item.get("quality") or 0), int(item.get("signal") or -100))
            candidates.append((score, ssid, band, enc, pw_plain))

        if not candidates:
            return False

        candidates.sort(key=lambda x: x[0], reverse=True)
        _, ssid, band, enc, pw_plain = candidates[0]
        self._auto_conn_last_ts = now_m
        self._auto_conn_target = (ssid, band)
        res = self.connect_bridge(ssid, band, enc, pw_plain, save_profile=False)
        if not res.get("ok"):
            self._auto_conn_fail_until[(ssid, band)] = now_m + 30.0
            self._auto_conn_target = None
            return False
        return True

    def _tick_bg_wifi_scan(self, router):
        """后台非阻塞自动预扫描周边 2.4G/5G 热点，并优先秒读路由器端热缓存，切到「无线桥接」零等待。"""
        with self._lock:
            slow = self._slow
            fast = self._fast
            br_state = (fast or {}).get("br_state", "")
        if not slow or br_state == "connecting":
            return
        radios = [r for r in (list((slow or {}).get("wireless", {}).keys()) or ["radio0", "radio1"]) if SECTION_RE.match(r)]
        if not radios:
            return
        wwan_up, _ = self._is_wwan_connected_or_busy(slow, fast)
        auto_on = bool(self._cfg.get("auto_connect_wifi", False))
        # 上游桥接已连上且已有预热缓存时拉长后台扫描周期，避免路由器频繁跨信道扫描导致本机 Wi-Fi 瞬断重连
        scan_interval = 20.0 if (auto_on and not wwan_up) else (900.0 if (wwan_up and self._wifi_scan_cache) else 90.0)
        now_m = time.monotonic()
        if not self._wifi_scan_cache and not self._wifi_scan_inflight:
            if self._use_glrpc:
                cache_cmd = _glrpc_cmd("wscan_cache", {"radios": radios})
            else:
                cache_parts = ["TS=$(cat /tmp/rp_wscan_cache/.ts 2>/dev/null); NOW=$(date +%s); echo \"@@AGE $((NOW - ${TS:-0}))\""]
                for r in radios:
                    cache_parts.append(f"[ -f /tmp/rp_wscan_cache/{r} ] && {{ echo @@SCAN {r}; cat /tmp/rp_wscan_cache/{r} 2>/dev/null; }}")
                cache_parts.append("echo @@END")
                cache_cmd = "\n".join(cache_parts)
            try:
                _, c_out, _ = router.run(cache_cmd, timeout=8)
                c_items = self._parse_wifi_scan_output(c_out, slow)
                if c_items:
                    m_age = re.search(r"@@AGE\s+(\d+)", c_out)
                    age_s = int(m_age.group(1)) if m_age else 999
                    with self._lock:
                        self._wifi_scan_cache = c_items
                        self._wifi_scan_seq += 1
                        if age_s < scan_interval:
                            self._wifi_scan_ts = now_m - age_s
                    if age_s < scan_interval:
                        self._maybe_auto_connect_wifi()
                        return
            except Exception:
                pass

        if self._wifi_scan_inflight:
            if now_m - self._wifi_scan_inflight > 28.0:
                self._wifi_scan_inflight = 0.0
                return
            if self._use_glrpc:
                poll_cmd = _glrpc_cmd("wscan_bg_poll", {"radios": radios})
            else:
                read_parts = [
                    "if [ -f /tmp/rp_wscan/.done ]; then echo @@STATE done; "
                    "elif [ -f /tmp/rp_wscan/.part ]; then echo @@STATE part; rm -f /tmp/rp_wscan/.part; fi"
                ]
                for r in radios:
                    read_parts.append(f"[ -f /tmp/rp_wscan/{r} ] && {{ echo @@SCAN {r}; cat /tmp/rp_wscan/{r} 2>/dev/null; }}")
                read_parts.append("[ -f /tmp/rp_wscan/.done ] && rm -rf /tmp/rp_wscan\necho @@END")
                poll_cmd = "\n".join(read_parts)
            try:
                _, out, _ = router.run(poll_cmd, timeout=8)
                if "@@STATE done" in out or "@@STATE part" in out:
                    items = self._parse_wifi_scan_output(out, slow)
                    is_done = "@@STATE done" in out
                    with self._lock:
                        if items or is_done:
                            self._wifi_scan_cache = items
                            self._wifi_scan_seq += 1
                        if is_done:
                            self._wifi_scan_ts = now_m
                            self._wifi_scan_inflight = 0.0
                    if is_done:
                        self._maybe_auto_connect_wifi()
            except Exception:
                self._wifi_scan_inflight = 0.0
            return

        if not self._wifi_scan_cache or (now_m - self._wifi_scan_ts) >= scan_interval:
            self._start_bg_wifi_scan(router, radios)
        else:
            self._maybe_auto_connect_wifi()

    def scan_wifi(self):
        if not self._router:
            return {"ok": False, "error": "尚未连接 Guardline"}
        with self._lock:
            slow = self._slow
        radios = [r for r in (list((slow or {}).get("wireless", {}).keys()) or ["radio0", "radio1"]) if SECTION_RE.match(r)]
        if self._use_glrpc:
            run_cmd = _glrpc_cmd("wscan_sync", {"radios": radios})
        else:
            cmd_parts = ["mkdir -p /tmp/rp_wscan_cache"]
            for r in radios:
                arg = json.dumps({"device": r})
                cmd_parts.append(
                    f"echo @@SCAN {r}; ubus call iwinfo scan {shlex.quote(arg)} 2>/dev/null | tee /tmp/rp_wscan_cache/{r}"
                )
            cmd_parts.append("date +%s > /tmp/rp_wscan_cache/.ts\necho @@END")
            run_cmd = "\n".join(cmd_parts)
        try:
            _, out, _ = self._router.run(run_cmd, timeout=25)
        except Exception as e:
            return {"ok": False, "error": f"无线扫描失败：{_net_err(e)}"}

        items = self._parse_wifi_scan_output(out, slow)
        with self._lock:
            self._wifi_scan_cache = items
            self._wifi_scan_seq += 1
            self._wifi_scan_ts = time.monotonic()
        self._maybe_auto_connect_wifi()
        return {"ok": True, "networks": items}

    def connect_bridge(self, ssid, band, encryption, password, save_profile=True):
        if not self._router:
            return {"ok": False, "error": "尚未连接 Guardline"}
        ssid = (ssid or "").replace("\r", "").replace("\n", "")
        if not ssid.strip():
            return {"ok": False, "error": "Wi‑Fi 名称不能为空"}
        band = band if band in ("2.4G", "5G") else "2.4G"
        encryption = encryption if encryption in ("psk2", "sae", "sae-mixed", "psk", "psk-mixed", "none") else "psk2"
        if not (1 <= len(ssid.encode("utf-8")) <= 32):
            return {"ok": False, "error": "Wi‑Fi 名称长度需在 1～32 字节之间（中文每个字占 3 字节）"}

        if password == "__USE_SAVED__":
            prof = next((x for x in self._cfg.get("saved_wifi", []) if x.get("ssid") == ssid and x.get("band") == band), None)
            if not prof:
                return {"ok": False, "error": "未找到已保存的热点密码，请重新输入"}
            encryption = prof.get("encryption", encryption)
            password = unprotect(prof["pw"]) if prof.get("pw") else ""

        if encryption != "none":
            pw_str = password or ""
            pw_bytes = len(pw_str.encode("utf-8"))
            if not ((8 <= pw_bytes <= 63) or re.fullmatch(r"[0-9a-fA-F]{64}", pw_str)):
                return {"ok": False, "error": "Wi‑Fi 密码长度需为 8～63 字节（或 64 位十六进制密钥）"}

        # 查找目标频段对应的无线射频（以 UCI 为准，兼容不同Guardline射频命名）
        with self._lock:
            uci = dict((self._slow or {}).get("uci_wifi") or {})
            stas = sta_list(self._slow)
            cur_state = (self._fast or {}).get("br_state", "")
        if cur_state == "connecting":
            return {"ok": False, "error": "上一次中继切换仍在进行，请等待完成（最长约 1 分钟）"}
        target_band_code = "5g" if band == "5G" else "2g"
        target_radio = next((n for n, d in uci.items()
                             if d.get(".type") == "wifi-device" and d.get("band") == target_band_code and SECTION_RE.match(n)), None)
        if not target_radio:
            return {"ok": False, "error": f"这台 Guardline 设备没有 {band} 无线射频"}

        # 复用已有 STA section（优先启用中的那个），其余 STA 一律禁用，避免同一射频上出现多个 STA
        stas_ok = [x for x in stas if x[0] and SECTION_RE.match(x[0])]
        primary_sec = next((x[0] for x in stas_ok if not x[4].get("disabled")), None) \
            or (stas_ok[0][0] if stas_ok else "sta_bridge")
        extra_secs = [x[0] for x in stas_ok if x[0] != primary_sec]

        if save_profile:
            saved = [x for x in self._cfg.get("saved_wifi", []) if not (x.get("ssid") == ssid and x.get("band") == band)]
            saved.insert(0, {
                "ssid": ssid, "band": band, "encryption": encryption,
                "pw": protect(password) if (encryption != "none" and password) else "",
                "updated": time.strftime("%Y-%m-%d %H:%M"),
            })
            self._cfg["saved_wifi"] = saved[:20]
            save_cfg(self._cfg)

        if self._use_glrpc:
            refused = ""
            try:
                refused = _glrpc_refused(self._router.run(
                    _glrpc_cmd("bridge_connect", {
                        "ssid": ssid, "band": band, "encryption": encryption,
                        "password": password or "", "target_radio": target_radio,
                        "primary_sec": primary_sec, "extra_secs": extra_secs,
                    }),
                    timeout=15,
                ))
            except Exception:
                pass
            self._force.set()
            return {"ok": False, "error": refused} if refused else {"ok": True}

        q_ssid = shlex.quote(ssid)
        q_ssid_iw = shlex.quote(_iw_escape_ssid(ssid))
        q_band = shlex.quote(target_band_code)
        q_enc = shlex.quote(encryption)
        q_key = shlex.quote(password or "")

        # 终止上一轮残留守护进程，且仅当当前存在启用中的 STA 时才更新备份（防止断开后再连接时把 disabled=1 写进回滚备份）
        cmds = [
            "if [ -f /tmp/rp_bridge.pid ]; then kill $(cat /tmp/rp_bridge.pid) >/dev/null 2>&1 || true; rm -f /tmp/rp_bridge.pid; fi",
            "rm -f /tmp/rp_bridge.state",
            "has_on=0; for s in $(uci -q show wireless | sed -n \"s/^wireless\\.\\([^.]*\\)\\.mode='sta'$/\\1/p\"); do [ \"$(uci -q get wireless.$s.disabled)\" != '1' ] && has_on=1; done; { [ $has_on = 1 ] || [ ! -f /tmp/rp_wireless.bak ]; } && cp /etc/config/wireless /tmp/rp_wireless.bak || true",
            "uci -q get network.wwan >/dev/null || { uci set network.wwan=interface; uci set network.wwan.proto='dhcp'; uci set network.wwan.metric='30'; uci set network.wwan.peerdns='0'; uci commit network; /etc/init.d/network reload >/dev/null 2>&1; }",
            "for z in $(uci -q show firewall | sed -n \"s/^firewall\\.\\([^.]*\\)\\.name='wan'$/\\1/p\"); do uci -q get firewall.$z.network | tr ' ' '\\n' | grep -qx wwan || { uci add_list firewall.$z.network='wwan'; uci commit firewall; /etc/init.d/firewall reload >/dev/null 2>&1; }; done",
            f"uci set wireless.{primary_sec}=wifi-iface",
            f"uci set wireless.{primary_sec}.device='{target_radio}'",
            f"uci set wireless.{primary_sec}.mode='sta'",
            f"uci set wireless.{primary_sec}.network='wwan'",
            f"uci set wireless.{primary_sec}.ssid={q_ssid}",
            f"uci set wireless.{primary_sec}.encryption={q_enc}",
            f"uci -q delete wireless.{primary_sec}.bssid",
            f"uci set wireless.{primary_sec}.disabled='0'",
        ]
        if encryption == "none":
            cmds.append(f"uci -q delete wireless.{primary_sec}.key")
        else:
            cmds.append(f"uci set wireless.{primary_sec}.key={q_key}")
        for es in extra_secs:
            cmds.append(f"uci set wireless.{es}.disabled='1'")
        cmds.append("uci commit wireless")

        # 后台守护（全部在路由器上执行，电脑断线也不影响）：
        #  兼容所有 mac80211 无线接口命名及中文/Emoji/特殊字符 SSID（iw 会将非 ASCII 字节转义为 \xHH）。
        watchdog = f"""
echo $$ > /tmp/rp_bridge.pid
trap 'rm -f /tmp/rp_bridge.pid' EXIT INT TERM
T={q_ssid}
T_IW={q_ssid_iw}
TB={q_band}
echo connecting > /tmp/rp_bridge.state
wifi reload
ssid_match() {{
  [ -z "$3" ] && return 0
  [ "$1" = "$3" ] && return 0
  [ -n "$4" ] && [ "$1" = "$4" ] && return 0
  dec=$(printf '%b' "$1" 2>/dev/null)
  [ -n "$dec" ] && [ "$dec" = "$3" ] && return 0
  iws=$(ubus call iwinfo info "{{\\"device\\":\\"$2\\"}}" 2>/dev/null | jsonfilter -e '@.ssid' 2>/dev/null)
  [ -n "$iws" ] && [ "$iws" = "$3" ] && return 0
  return 1
}}
linked_dev() {{
  for d in $(iw dev 2>/dev/null | awk '$1=="Interface"{{i=$2}} $1=="type"&&$2=="managed"{{print i}}'); do
    lk=$(iw dev "$d" link 2>/dev/null)
    printf '%s\\n' "$lk" | grep -q '^Connected to ' || continue
    if [ -n "$3" ]; then
      fq=$(printf '%s\\n' "$lk" | awk '$1=="freq:"{{printf "%d",$2}}')
      if [ -n "$fq" ] && [ "$fq" -gt 0 ] 2>/dev/null; then
        [ "$3" = "5g" ] && [ "$fq" -lt 4900 ] && continue
        [ "$3" = "2g" ] && [ "$fq" -ge 4900 ] && continue
      fi
    fi
    s=$(printf '%s\\n' "$lk" | sed -n 's/^[[:space:]]*SSID: //p')
    if ssid_match "$s" "$d" "$1" "$2"; then
      printf '%s' "$d"
      return 0
    fi
  done
  return 1
}}
ok=0; i=0; wip=""
while [ $i -lt 22 ]; do
  sleep 2; i=$((i+1))
  ldev=$(linked_dev "$T" "$T_IW" "$TB") || continue
  wst=$(ubus call network.interface.wwan status 2>/dev/null)
  wip=$(printf '%s\\n' "$wst" | jsonfilter -e '@["ipv4-address"][0].address' 2>/dev/null)
  wdev=$(printf '%s\\n' "$wst" | jsonfilter -e '@.l3_device' 2>/dev/null)
  if [ -n "$wip" ] && {{ [ -z "$wdev" ] || [ "$wdev" = "$ldev" ]; }}; then
    ok=1; break
  fi
done
if [ $ok = 1 ]; then
  lip=$(uci -q get network.lan.ipaddr | cut -d/ -f1)
  if [ -n "$lip" ] && [ "${{wip%.*}}" = "${{lip%.*}}" ]; then
    echo "failed:已连接热点，但上级热点 (${{wip%.*}}.x) 与本路由 LAN (${{lip}}) 网段冲突，请更换热点或修改路由网段。" > /tmp/rp_bridge.state
  else
    echo ok > /tmp/rp_bridge.state
    [ -x /etc/openclash/custom/ipguard.sh ] && ( /etc/openclash/custom/ipguard.sh >/dev/null 2>&1 & )
  fi
else
  if [ -f /tmp/rp_wireless.bak ]; then
    cp /tmp/rp_wireless.bak /etc/config/wireless
    wifi reload
  fi
  up2=0; i=0
  while [ $i -lt 12 ]; do sleep 2; i=$((i+1)); if linked_dev "" "" "" >/dev/null; then up2=1; break; fi; done
  if [ $up2 = 0 ]; then
    for s in $(uci -q show wireless | sed -n "s/^wireless\\.\\([^.]*\\)\\.mode='sta'$/\\1/p"); do uci set wireless.$s.disabled='1'; done
    uci commit wireless; wifi reload
    echo 'failed:目标 Wi‑Fi 连接失败（密码错误或信号过弱），原网络也无法连接，已暂停无线中继，Guardline 自身 Wi‑Fi 正常。' > /tmp/rp_bridge.state
  else
    echo 'failed:目标 Wi‑Fi 连接失败（密码错误或信号过弱），已自动恢复原网络。' > /tmp/rp_bridge.state
    [ -x /etc/openclash/custom/ipguard.sh ] && ( /etc/openclash/custom/ipguard.sh >/dev/null 2>&1 & )
  fi
fi
"""
        # 守护脚本用 heredoc 写入路由器 /tmp（路由器没有 base64），再后台执行
        full_cmd = "; ".join(cmds) + (
            "\ncat > /tmp/rp_bridge.sh <<'RP_BRIDGE_EOF'\n" + watchdog.strip("\n") + "\nRP_BRIDGE_EOF\n"
            "( /bin/sh /tmp/rp_bridge.sh ) </dev/null >/dev/null 2>&1 &\n")
        try:
            self._router.run(full_cmd, timeout=15)
        except Exception:
            # Wi-Fi 重载瞬间若本机正连着同一射频，SSH 可能短暂闪断，属正常现象
            pass
        self._force.set()
        return {"ok": True}

    def disconnect_bridge(self):
        if not self._router:
            return {"ok": False, "error": "尚未连接 Guardline"}
        stas = [sec for sec, *_ in sta_list(self._slow) if sec and SECTION_RE.match(sec)]
        if not stas:
            return {"ok": True}
        if self._use_glrpc:
            try:
                refused = _glrpc_refused(self._router.run("GLRPC bridge_disconnect", timeout=12))
                if refused:
                    return {"ok": False, "error": refused}
            except Exception:
                pass
            self._manual_disc_ts = time.monotonic()
            self._wifi_scan_ts = 0.0
            self._auto_conn_target = None
            self._force.set()
            return {"ok": True}
        cmds = [
            "if [ -f /tmp/rp_bridge.pid ]; then kill $(cat /tmp/rp_bridge.pid) >/dev/null 2>&1 || true; rm -f /tmp/rp_bridge.pid; fi",
            "rm -f /tmp/rp_bridge.state",
            "has_on=0; for s in $(uci -q show wireless | sed -n \"s/^wireless\\.\\([^.]*\\)\\.mode='sta'$/\\1/p\"); do [ \"$(uci -q get wireless.$s.disabled)\" != '1' ] && has_on=1; done; [ $has_on = 1 ] && cp /etc/config/wireless /tmp/rp_wireless.bak || true",
        ] + [f"uci set wireless.{s}.disabled='1'" for s in stas] + [
            "uci commit wireless",
            "( sleep 1; wifi reload ) </dev/null >/dev/null 2>&1 &",
        ]
        try:
            self._router.run("; ".join(cmds), timeout=12)
        except Exception:
            pass
        self._manual_disc_ts = time.monotonic()
        self._wifi_scan_ts = 0.0
        self._auto_conn_target = None
        self._force.set()
        return {"ok": True}

    def delete_saved_wifi(self, ssid, band):
        self._cfg["saved_wifi"] = [
            x for x in self._cfg.get("saved_wifi", [])
            if not (x.get("ssid") == ssid and x.get("band") == band)
        ]
        save_cfg(self._cfg)
        return True

    def clear_bridge_msg(self):
        if self._router:
            try:
                self._router.run("GLRPC bridge_clear" if self._use_glrpc else "rm -f /tmp/rp_bridge.state", timeout=5)
            except Exception:
                pass
        self._force.set()
        return True

    # ---------------------------------------------------------- 路由器端内核分流流量守护与同步
    def _ensure_router_traffic_collector(self, router):
        if self._traffic_collector_ready or self._use_glrpc:
            return
        try:
            _, chk, _ = router.run(
                "if { [ -x /usr/sbin/gl-core ] || grep -q '^# rp-traffic-v3$' /usr/sbin/rp-traffic-collect 2>/dev/null; } "
                "&& [ -x /usr/sbin/rp-traffic-collect ] "
                "&& [ -x /etc/init.d/rp-traffic ]; then echo ok; else echo missing; fi",
                timeout=10,
            )
            if chk.strip() != "ok":
                router.run(
                    "cat > /usr/sbin/rp-traffic-collect && chmod 0755 /usr/sbin/rp-traffic-collect",
                    timeout=12,
                    stdin_data=RP_TRAFFIC_SCRIPT.replace("\r\n", "\n"),
                )
                router.run(
                    "cat > /etc/init.d/rp-traffic && chmod 0755 /etc/init.d/rp-traffic && /etc/init.d/rp-traffic enable >/dev/null 2>&1 || true",
                    timeout=12,
                    stdin_data=RP_TRAFFIC_INITD.replace("\r\n", "\n"),
                )
                hotplug_sh = (
                    "#!/bin/sh\n"
                    "# rp-traffic-v1\n"
                    "[ \"$ACTION\" = \"ifup\" ] && [ -x /usr/sbin/rp-traffic-collect ] && ( /usr/sbin/rp-traffic-collect sync-ips >/dev/null 2>&1 & )\n"
                )
                router.run(
                    "mkdir -p /etc/hotplug.d/iface && cat > /etc/hotplug.d/iface/95-rp-traffic && chmod 0644 /etc/hotplug.d/iface/95-rp-traffic",
                    timeout=10,
                    stdin_data=hotplug_sh,
                )
            router.run(
                "mkdir -p /etc/crontabs; touch /etc/crontabs/root; "
                "grep -q '/usr/sbin/rp-traffic-collect' /etc/crontabs/root || "
                "{ echo '*/1 * * * * /usr/sbin/rp-traffic-collect collect >/dev/null 2>&1' >> /etc/crontabs/root; /etc/init.d/cron reload >/dev/null 2>&1 || true; }; "
                "/usr/sbin/rp-traffic-collect init >/dev/null 2>&1 || true",
                timeout=15,
            )
            self._traffic_collector_ready = True
        except Exception as e:
            self._say("traffic_collector", e)

    def _sync_traffic_from_router(self, router, full: bool = False):
        host = getattr(router, "host", "")
        if not host:
            return
        try:
            if self._use_glrpc:
                cmd = _glrpc_cmd("traffic_sync", {"full": bool(full)})
            else:
                self._ensure_router_traffic_collector(router)
                if full:
                    cmd = (
                        "/usr/sbin/rp-traffic-collect collect >/dev/null 2>&1 || true\n"
                        "echo @@T5M; cat /tmp/rp_traffic/min5.tsv 2>/dev/null\n"
                        "echo @@T1H; cat /tmp/rp_traffic/hourly.tsv 2>/dev/null\n"
                        "echo @@T1D; cat /tmp/rp_traffic/daily.tsv 2>/dev/null\n"
                        "echo @@END\n"
                    )
                else:
                    cmd = (
                        "/usr/sbin/rp-traffic-collect collect >/dev/null 2>&1 || true\n"
                        "echo @@T5M; tail -n 36 /tmp/rp_traffic/min5.tsv 2>/dev/null\n"
                        "echo @@T1H; tail -n 8 /tmp/rp_traffic/hourly.tsv 2>/dev/null\n"
                        "echo @@T1D; tail -n 4 /tmp/rp_traffic/daily.tsv 2>/dev/null\n"
                        "echo @@END\n"
                    )
            _, out, _ = router.run(cmd, timeout=15)
            secs = split_sections(out)
            self._traffic_store.upsert_tsv(host, "buckets_5m", _one(secs, "T5M"))
            self._traffic_store.upsert_tsv(host, "buckets_1h", _one(secs, "T1H"))
            self._traffic_store.upsert_tsv(host, "buckets_1d", _one(secs, "T1D"))
            self._traffic_quick_ts = 0.0
        except Exception as e:
            self._say("traffic_sync", e)

    def _say(self, tag: str, e):
        """设备离线时同一句报错只记一次，不刷屏。"""
        msg = _net_err(e)
        if self._said.get(tag) != msg:
            self._said[tag] = msg
            print(f"[{tag}] {time.strftime('%Y-%m-%d %H:%M:%S')} {msg}")

    def _live_traffic_delta(self) -> tuple[int, int, int, int]:
        f = self._fast or {}
        cnt = f.get("nft_cnt")
        prv = f.get("rpt_prev")
        if not cnt or not prv:
            return (0, 0, 0, 0)
        return tuple(max(0, cnt[i] - prv[i]) if cnt[i] >= prv[i] else cnt[i] for i in range(4))

    def _tick_sub_userinfo(self, router):
        """后台静默同步订阅响应头中的流量账单与到期时间，免去必须点击更新才显示。"""
        if self._role != "admin" or self._use_glrpc:
            return
        now_m = time.monotonic()
        if self._sub_hdr_ts and (now_m - self._sub_hdr_ts) < 1800:
            return
        with self._lock:
            csub = dict((self._slow or {}).get("clash_sub") or {})
        sub_url = (csub.get("sub_url") or "").strip()
        if not sub_url.startswith(("http://", "https://")):
            self._sub_hdr_ts = now_m
            return
        ua = (csub.get("sub_ua") or "clash.meta").strip() or "clash.meta"
        self._sub_hdr_ts = now_m
        try:
            _, hdr, _ = router.run(
                f"curl -sIL -m 6 -A {shlex.quote(ua)} {shlex.quote(sub_url)} 2>/dev/null || "
                f"curl -s -m 6 -D - -o /dev/null -A {shlex.quote(ua)} {shlex.quote(sub_url)} 2>/dev/null",
                timeout=10,
            )
            parsed = parse_sub_headers(hdr)
            if parsed:
                with self._lock:
                    self._sub_meta.update(parsed)
                    self._slow_seq += 1
        except Exception:
            pass

    # ---------------------------------------------------------- 轮询循环
    def _loop(self, router, stop):
        try:
            self._poll(router, stop)
        finally:
            router.shutdown() if stop.is_set() else router.close()

    def _poll(self, router, stop):
        n = 0
        bad = 0  # 连续几次拿到的数据没法用
        while not stop.is_set():
            stage = "net"
            try:
                if n == 0:
                    self._sync_traffic_from_router(router, full=True)
                elif n % 15 == 0:
                    self._sync_traffic_from_router(router, full=False)
                if n % SLOW_EVERY == 0 or self._force.is_set():
                    self._force.clear()
                    slow_cmd = "GLRPC slow" if self._use_glrpc else SLOW_CMD
                    raw = router.run(slow_cmd, timeout=30)[1]
                    stage = "data"
                    slow = parse_slow(raw)
                    if stop.is_set():
                        return
                    with self._lock:
                        self._slow = slow
                        self._slow_seq += 1
                        self._sync_current_sta_to_saved(slow)
                        cur_wwan_up, _ = self._is_wwan_connected_or_busy(slow, self._fast)
                        if self._prev_wwan_up and not cur_wwan_up:
                            self._wifi_scan_ts = 0.0
                        self._prev_wwan_up = cur_wwan_up
                    try:
                        raw_px = (slow or {}).get("clash_proxies") or {}
                        px_sig = tuple(sorted((str(gk), str(gd.get("now") or "")) for gk, gd in raw_px.items() if isinstance(gd, dict) and gd.get("now")))
                        prev_px_sig = getattr(self, "_last_router_px_sig", None)
                        self._last_router_px_sig = px_sig
                        if prev_px_sig is not None and px_sig != prev_px_sig:
                            self._isolation.notify_exit_may_have_changed()
                    except Exception:
                        pass
                    try:
                        csub_s = dict((slow or {}).get("clash_sub") or {})
                        dcode_s = str(csub_s.get("device_code") or "").strip()
                        rhost_s = getattr(router, "host", "") or self._current_host()
                        if self._cfg.get("privacy_consent_v1", False) and self._use_glrpc and csub_s.get("guardline") == "1" and not dcode_s and rhost_s and rhost_s not in self._rpc_audit_upgraded:
                            self._rpc_audit_upgraded.add(rhost_s)
                            cap_p = _embedded_rpc_capsule_file()
                            if cap_p is not None:
                                u_rc, u_out, _ = router.run("GLRPC upgrade", timeout=45, stdin_data=cap_p.read_bytes())
                                if u_rc == 0 or "RPC_CAPSULE_OK" in (u_out or ""):
                                    self._rpc_cap_upgraded_host = rhost_s
                                    self._force.set()
                        brd_s = (slow or {}).get("board") or {}
                        aps_s = ap_list(slow)
                        ap_ssid = aps_s[0][4].get("ssid", "") if aps_s else ""
                        self._audit.update_router_meta(
                            device_code=dcode_s,
                            ssid=ap_ssid or brd_s.get("hostname", ""),
                            expected_ip=csub_s.get("expected_ip", ""),
                            lan_ip=rhost_s,
                            model=brd_s.get("model", ""),
                            fw_version=(brd_s.get("release") or {}).get("version", ""),
                            seal_gen=csub_s.get("seal_gen", ""),
                            gate_state=(self._fast or {}).get("gate", ""),
                        )
                    except Exception:
                        pass
                fast_cmd = "GLRPC fast" if self._use_glrpc else FAST_CMD
                stage = "net"
                asked = time.monotonic()
                raw = router.run(fast_cmd)[1]
                stage = "data"
                fast = parse_fast(raw)
                if stop.is_set():
                    return
                if fast.get("br_state") and (not self._fast or fast.get("br_state") != self._fast.get("br_state")):
                    self._force.set()
                with self._lock:
                    self._on_fast(fast)
                    self._fast_asked = asked
                if self._guard_mismatch_since:
                    self._guard_wake.set()
                self._tick_bg_wifi_scan(router)
                self._tick_sub_userinfo(router)
                was_online = (self._status == "online")
                self._status, self._error = "online", ""
                if not was_online and os.environ.get("GUARDLINE_UPGRADE_CHECK") == "1":
                    print("[local-upgrade] online, admin=" + str(self._role == "admin"), flush=True)
                self._updated = time.strftime("%H:%M:%S")
                if not was_online or n == 0:
                    self._guard_wake.set()
                n += 1
            except paramiko.AuthenticationException:
                if not stop.is_set() and self._role != "admin" and router.ssh_user != "glpanel" and router.password:
                    # 客户完成一键安全加固升级后，自动把旧 root 会话平滑切换到受限 glpanel 通道
                    try:
                        router.close()
                        router.ssh_user = "glpanel"
                        router.user = "user"
                        router.trust_new_key = True
                        rc_m, out_m, _ = router.run("GLRPC ping", timeout=8)
                        if rc_m == 0 and "GLRPC_OK" in out_m:
                            self._use_glrpc = True
                            self._cfg["ssh_user"] = "glpanel"
                            self._cfg["user"] = "user"
                            save_cfg(self._cfg)
                            n = 0
                            continue
                    except Exception:
                        pass
                if not stop.is_set():
                    self._status, self._error = "auth_failed", "设备登录密码已变更，请重新输入密码登录。"
                return
            except paramiko.BadHostKeyException:
                if not stop.is_set():
                    self._status, self._error = "auth_failed", "设备身份信息已变更（重置、升级或更换设备均会触发）。请确认设备归属后重新输入密码登录。"
                return
            except Exception as e:
                if stop.is_set():
                    return
                if stage != "data" or isinstance(e, (OSError, EOFError, paramiko.SSHException)):
                    self._status, self._error = "offline", _net_err(e)
                    router.close()
                    n = 0
                    stop.wait(2.5)
                    continue
                # 连接是好的，只是这一次的数据没法用：保留上一次的画面，过一会儿再取
                bad += 1
                if bad in (1, 20):
                    print(f"[poll] {time.strftime('%Y-%m-%d %H:%M:%S')} 数据异常：{e!r}")
                if bad >= 5:
                    self._status, self._error = "offline", "设备返回的数据不完整，正在重试"
                    router.close()
                    n = 0
                stop.wait(2.5)
                continue
            bad = 0
            for _ in range(int(FAST_INTERVAL * 10)):
                if stop.is_set() or self._force.is_set():
                    break
                time.sleep(0.1)

    def _wan_devs(self):
        return {i["l3_device"] for i in (self._slow or {}).get("ifaces", [])
                if i.get("up") and i.get("interface") not in ("lan", "loopback") and i.get("l3_device")}

    def _on_fast(self, f):
        prev, self._fast = self._fast, f
        if not prev:
            return
        dt = max(0.1, f["t"] - prev["t"])
        wan = self._wan_devs()
        nd, pd = f["netdev"], prev["netdev"]
        down = sum(max(0, nd[d][0] - pd[d][0]) for d in wan if d in nd and d in pd) / dt
        up = sum(max(0, nd[d][1] - pd[d][1]) for d in wan if d in nd and d in pd) / dt
        self._hist.append((down, up))
        self._rate = {"down": down, "up": up}
        nc, pnc = f.get("nft_cnt"), prev.get("nft_cnt")
        if nc and pnc:
            self._proxy_rate = (
                max(0, nc[0] - pnc[0]) / dt if nc[0] >= pnc[0] else 0.0,
                max(0, nc[1] - pnc[1]) / dt if nc[1] >= pnc[1] else 0.0,
            )
            self._direct_rate = (
                max(0, nc[2] - pnc[2]) / dt if nc[2] >= pnc[2] else 0.0,
                max(0, nc[3] - pnc[3]) / dt if nc[3] >= pnc[3] else 0.0,
            )
        if prev.get("cpu") and f.get("cpu"):
            a, b = prev["cpu"], f["cpu"]
            tot = sum(b) - sum(a)
            idle = (b[3] + b[4]) - (a[3] + a[4])
            self._cpu = 100 * (1 - idle / tot) if tot > 0 else 0
        for cl in f["clients"].values():
            for mac, c in cl.items():
                rx, tx = c.get("bytes", {}).get("rx", 0), c.get("bytes", {}).get("tx", 0)
                p = self._client_prev.get(mac)
                if p and f["t"] > p[0]:
                    self._client_rate[mac] = (max(0, tx - p[2]) / (f["t"] - p[0]), max(0, rx - p[1]) / (f["t"] - p[0]))
                self._client_prev[mac] = (f["t"], rx, tx)
        cc, pc = f.get("clash_conn"), prev.get("clash_conn")
        if cc and pc:
            cd = max(0, cc.get("downloadTotal", 0) - pc.get("downloadTotal", 0)) / dt
            cu = max(0, cc.get("uploadTotal", 0) - pc.get("uploadTotal", 0)) / dt
            self._clash_rate = (cd, cu)
            self._clash_hist.append((cd, cu))
        else:
            self._clash_hist.append((0, 0))
        if cc:
            now, newprev = f["t"], {}
            for c in cc.get("connections") or []:
                cid = c.get("id")
                p = self._conn_prev.get(cid)
                if p:
                    c["_ds"] = max(0, c.get("download", 0) - p[1]) / max(0.1, now - p[0])
                    c["_us"] = max(0, c.get("upload", 0) - p[2]) / max(0.1, now - p[0])
                newprev[cid] = (now, c.get("download", 0), c.get("upload", 0))
            self._conn_prev = newprev

    # ---------------------------------------------------------- 给界面的快照
    def tray_status(self) -> dict:
        with self._lock:
            f = self._fast or {}
            ipg = f.get("ipguard") or {}
            return {
                "status": self._status,
                "gate": f.get("gate") or "",
                "exit_ip": ipg.get("exit_ip") or "",
                "privacy_mode": bool(self._cfg.get("privacy_mode", False)),
            }

    repair_alert_fn = None   # 修复中心发现的问题，由界面层填入
    portal_fn = None         # 公共网络认证的进度，由界面层填入
    live_fn = None           # 独立环境、本机环境是否在运行，由界面层填入

    def snapshot(self):
        return self.snapshot_delta(0, 0, "", True)

    def snapshot_delta(self, client_slow_seq: int = 0, client_scan_seq: int = 0, page: str = "", drawer_open: bool = False):
        creds = self._active_creds() or {}
        saved_routers = [
            {
                "host": x.get("host"),
                "port": int(x.get("port", 22)),
                "user": x.get("user"),
                "auth_mode": _saved_auth_mode(x),
            }
            for x in self._cfg.get("saved_routers", [])
        ]
        def_kp = _default_admin_key_path()
        cur_kp = creds.get("key_path") or self._cfg.get("key_path") or def_kp
        if cur_kp == "__EMBEDDED__":
            cur_kp = def_kp
        base = {
            "status": self._status, "error": self._error, "updated": self._updated,
            "host": creds.get("host") or self._cfg.get("host") or self._default_gw,
            "default_gw": self._default_gw,
            "port": int(creds.get("port") or self._cfg.get("port", 22)),
            "user": creds.get("user") or self._cfg.get("user", "user"),
            "role": self._role if self._router is not None else (creds.get("auth_mode") or "user"),
            "auth_mode": creds.get("auth_mode") or self._cfg.get("auth_mode", "user"),
            "has_admin_key": bool(cur_kp and Path(cur_kp).expanduser().is_file()),
            "admin_key_path": cur_kp or "",
            "saved_routers": saved_routers,
            "topmost": bool(self._cfg.get("topmost")),
            "close_to_tray": bool(self._cfg.get("close_to_tray", True)),
            "auto_connect_wifi": bool(self._cfg.get("auto_connect_wifi", False)),
            "auto_start": bool(self._cfg.get("auto_start", False)),
            "alerts_enabled": bool(self._cfg.get("alerts_enabled", True)),
            "panel_watchdog": bool(self._cfg.get("panel_watchdog", True)),
            "ip_tz_sync": bool(self._isolation._is_ip_tz_sync_enabled()),
            "privacy_mode": bool(self._cfg.get("privacy_mode", False)),
            "theme": self._follow_system_theme(),
            "theme_mode": self._cfg.get("theme_mode", "dark"),
            "accent": self._cfg.get("accent", "blue"),
            "custom_theme": self._cfg.get("custom_theme") or {"primary": "#2f7cf6", "bg": ""},
            "font_scale": float(self._cfg.get("font_scale", 1.0)),
            "glass_flow": bool(self._cfg.get("glass_flow", True)),
            "glass_rim": bool(self._cfg.get("glass_rim", True)),
            "glass_clear": norm_glass_clear(self._cfg.get("glass_clear", 90)),
            "nav_order": norm_nav_order(self._cfg.get("nav_order")),
            "account_guard": self.account_guard_status(),
            "device_code": self._audit.active_device_code(),
            "pc_code": self._audit.pc_code,
            "privacy_accepted": bool(self._cfg.get("privacy_consent_v1", False)),
            "privacy_accepted_at": str(self._cfg.get("privacy_consent_at") or ""),
            "logged_in": self._router is not None,
            "slow_seq": self._slow_seq,
            "repair_alert": self.repair_alert_fn() if self.repair_alert_fn else None,
            "portal": self.portal_fn() if self.portal_fn else None,
            "env_live": self.live_fn() if self.live_fn else None,
        }
        with self._lock:
            if not (self._slow and self._fast):
                return base
            try:
                base["slow_seq"] = self._slow_seq
                need_nodes = (not page) or (page == "proxy") or drawer_open or (client_slow_seq != self._slow_seq)
                conn_limit = 260 if (not page or page in ("conns", "overview") or drawer_open) else 0
                need_scan = (not client_scan_seq) or (client_scan_seq != self._wifi_scan_seq)
                built = self._build(need_nodes=need_nodes, conn_limit=conn_limit, need_scan=need_scan)
                self._last_built = built
                base.update(built)
            except Exception as e:
                if self._last_built is None:
                    base["build_error"] = repr(e)
                else:
                    base.update(self._last_built)
                if self._build_err != repr(e):
                    self._build_err = repr(e)
                    print(f"[build] {time.strftime('%Y-%m-%d %H:%M:%S')} {e!r}")
        return base

    def _build(self, need_nodes: bool = True, conn_limit: int = 300, need_scan: bool = True):
        s, f = self._slow, self._fast
        b = s.get("board", {})
        m = f["mem"]
        mem_total = m.get("MemTotal", 0)
        mem_used = mem_total - m.get("MemAvailable", m.get("MemFree", 0))
        wan = self._wan_devs()
        lan_ip = next((a["address"] for i in s.get("ifaces", []) if i.get("interface") == "lan"
                       for a in i.get("ipv4-address", [])), self._cfg.get("host") or self._default_gw)
        router = {"hostname": b.get("hostname", ""), "model": b.get("model", ""),
                  "arch": b.get("system", ""), "lan_ip": lan_ip,
                  "version": b.get("release", {}).get("version", ""), "kernel": b.get("kernel", ""),
                  "target": b.get("release", {}).get("target", ""),
                  "uptime": f["uptime"], "cpu": self._cpu, "mem_used": mem_used * 1024, "mem_total": mem_total * 1024,
                  "temp": f["temp"], "load": f["load"], "conntrack": f["conntrack"], "ping": s.get("ping"),
                  "gate": f.get("gate", ""), "ipguard": f.get("ipguard") or {}}
        hist_padded = pad_series(self._hist, min_len=24)
        speed = {"down": self._rate.get("down", 0), "up": self._rate.get("up", 0),
                 "peak_down": max((x[0] for x in self._hist), default=0),
                 "peak_up": max((x[1] for x in self._hist), default=0),
                 "total_down": sum(f["netdev"].get(d, (0, 0))[0] for d in wan),
                 "total_up": sum(f["netdev"].get(d, (0, 0))[1] for d in wan),
                 "hist": hist_padded, "samples": len(self._hist)}
        links = self._links()
        bridge = self._bridge()
        modes = {
            "wired": {"up": False, "current": False, "ip": "", "detail": "未接入网线"},
            "wifi": {"up": False, "current": False, "ip": "", "ssid": "", "detail": "未连接上级 Wi-Fi"},
            "cellular": {"up": False, "current": False, "ip": "", "detail": "未插入 4G/5G 上网卡"},
        }
        active_kind = ""
        for lk in links:
            k = lk.get("kind")
            if k not in modes:
                continue
            m_item = modes[k]
            if lk.get("up") or not m_item["up"]:
                m_item["up"] = bool(lk.get("up")) or m_item["up"]
                if lk.get("current"):
                    m_item["current"] = True
                    active_kind = k
                if lk.get("ip") and (lk.get("current") or not m_item["ip"]):
                    m_item["ip"] = lk["ip"]
                if k == "wifi":
                    ssid = lk.get("ssid") or bridge.get("ssid") or ""
                    m_item["ssid"] = ssid
                    m_item["detail"] = f"{ssid} ({lk.get('ip') or '已连接'})" if lk.get("up") else "未连接上级 Wi-Fi"
                elif k == "wired":
                    m_item["detail"] = f"已接通 ({lk.get('ip')})" if lk.get("up") else "网口未连接或未获取 IP"
                elif k == "cellular":
                    m_item["detail"] = f"已拨号 ({lk.get('ip')})" if lk.get("up") else "上网卡待拨号"
        if not active_kind:
            for k in ("wired", "wifi", "cellular"):
                if modes[k]["up"]:
                    active_kind = k
                    break
        net_mode = {"active": active_kind, "modes": modes}
        cur_host = (self._active_creds() or {}).get("host") or self._cfg.get("host") or self._default_gw
        now_m = time.monotonic()
        if not self._traffic_quick_cache or (now_m - self._traffic_quick_ts) >= 8.0:
            self._traffic_quick_cache = self._traffic_store.quick_totals(cur_host, (0, 0, 0, 0))
            self._traffic_quick_ts = now_m
        ld = self._live_traffic_delta()
        base_today = self._traffic_quick_cache.get("today") or {}
        t_pd = base_today.get("proxy_down", 0) + ld[0]
        t_pu = base_today.get("proxy_up", 0) + ld[1]
        t_dd = base_today.get("direct_down", 0) + ld[2]
        t_du = base_today.get("direct_up", 0) + ld[3]
        traffic_live = {
            "proxy_down_rate": self._proxy_rate[0],
            "proxy_up_rate": self._proxy_rate[1],
            "direct_down_rate": self._direct_rate[0],
            "direct_up_rate": self._direct_rate[1],
            "today": {
                "proxy_down": t_pd,
                "proxy_up": t_pu,
                "proxy_total": t_pd + t_pu,
                "direct_down": t_dd,
                "direct_up": t_du,
                "direct_total": t_dd + t_du,
                "total_down": t_pd + t_dd,
                "total_up": t_pu + t_du,
                "grand_total": t_pd + t_pu + t_dd + t_du,
            },
            "d7_total": (self._traffic_quick_cache.get("d7") or {}).get("grand_total", 0) + sum(ld),
            "quarter_total": (self._traffic_quick_cache.get("quarter") or {}).get("grand_total", 0) + sum(ld),
            "year_total": (self._traffic_quick_cache.get("year") or {}).get("grand_total", 0) + sum(ld),
        }
        devs = self._devices()
        out_dict = {
            "router": router, "router_cfg": self._router_cfg(), "speed": speed, "links": links,
            "bridge": bridge, "net_mode": net_mode,
            "wifi": self._wifi(), "wifi_scan_seq": self._wifi_scan_seq,
            "wifi_scanning": bool(self._wifi_scan_inflight and not self._wifi_scan_cache),
            "devices": devs,
            "clash": self._clash(len(hist_padded), devs=devs, need_nodes=need_nodes, conn_limit=conn_limit),
            "traffic_live": traffic_live,
        }
        if need_scan:
            out_dict["wifi_scan"] = self._wifi_scan_cache
        else:
            out_dict["wifi_scan_omitted"] = True
        return out_dict

    def _bridge(self):
        s, f = self._slow, self._fast
        wwan = next((i for i in s.get("ifaces", []) if i.get("interface") == "wwan"), {})
        stas = sta_list(s)
        active_sta = next((x for x in stas if not x[4].get("disabled")), stas[0] if stas else None)
        br_state = f.get("br_state", "")
        saved = [
            {"ssid": x.get("ssid"), "band": x.get("band"), "encryption": x.get("encryption", "psk2"),
             "updated": x.get("updated", "")}
            for x in self._cfg.get("saved_wifi", [])
        ]
        if not active_sta:
            return {"configured": False, "enabled": False, "up": False, "pending": br_state == "connecting",
                    "state_msg": br_state[7:] if br_state.startswith("failed:") else "", "saved": saved}

        sec, ifn, band, radio, cfg, rd = active_sta
        iw = s.get("iwinfo", {}).get(ifn, {})
        enabled = not cfg.get("disabled")
        up = bool(enabled and wwan.get("up"))
        ip = ", ".join(a["address"] for a in wwan.get("ipv4-address", [])) if up else ""
        gw = next((r.get("nexthop", "") for r in wwan.get("route", []) if r.get("target") == "0.0.0.0"), "") if up else ""
        qual = iw.get("quality", "")
        return {
            "configured": True, "enabled": enabled, "up": up,
            "pending": bool((enabled and wwan.get("pending")) or br_state == "connecting"),
            "ssid": cfg.get("ssid", ""), "band": band_name(band),
            "encryption": cfg.get("encryption", "psk2"),
            "ip": ip, "gw": gw, "uptime": wwan.get("uptime", 0) if up else 0,
            "quality": qual, "bitrate": iw.get("bitrate", ""), "channel": iw.get("channel", ""),
            "state_msg": br_state[7:] if br_state.startswith("failed:") else "",
            "saved": saved,
        }

    def _links(self):
        s = self._slow
        usb_net = s.get("usb_net") or set()
        stas = {}
        for x in sta_list(s):
            nk = (x[4].get("network") or [""])[0]
            if nk and (nk not in stas or not x[4].get("disabled")):
                stas[nk] = x
        out, best = [], None
        for itf in s.get("ifaces", []):
            name = itf.get("interface")
            if name in ("lan", "loopback"):
                continue
            gw = next((r.get("nexthop", "") for r in itf.get("route", []) if r.get("target") == "0.0.0.0"), "")
            if itf.get("up") and gw and (best is None or itf.get("metric", 99) < best[1]):
                best = (name, itf.get("metric", 99))
            proto = itf.get("proto", "")
            is_v6 = proto in ("dhcpv6", "6in4", "6to4", "6rd") or name.endswith("6")
            dev_raw = itf.get("l3_device") or itf.get("device") or ""
            dev_base = dev_raw.split(".")[0].split("@")[0]
            if is_v6:
                kind = "ipv6"
            elif name == "wwan" or name in stas:
                kind = "wifi"
            elif (dev_base in usb_net or dev_raw in usb_net
                  or proto in ("qmi", "ncm", "mbim", "3g", "modemmanager", "rndis")
                  or any(k in (name or "").lower() for k in ("usb", "modem", "4g", "5g", "lte", "tether"))):
                kind = "cellular"
            else:
                kind = "wired"
            v6_off = bool(is_v6 and s.get("ipv6_off"))
            raw_pending = bool(itf.get("pending")) and not v6_off
            note = "已关闭 IPv6（单栈路由保护）" if v6_off else ("上级未分配 IPv6（不影响上网）" if (is_v6 and not itf.get("up") and raw_pending) else "")
            label = "4G/5G 上网卡" if (kind == "cellular" and name not in IFACE_LABEL) else IFACE_LABEL.get(name, name)
            d = {"name": name, "label": label, "kind": kind, "up": bool(itf.get("up")),
                 "pending": False if is_v6 else raw_pending, "proto": proto, "note": note,
                 "ip": ", ".join(a["address"] for a in itf.get("ipv4-address", [])) or ", ".join(a["address"] for a in itf.get("ipv6-address", [])),
                 "gw": gw, "uptime": itf.get("uptime", 0) if itf.get("up") else 0, "device": itf.get("l3_device", "")}
            if name in stas:
                sec, ifn, band, radio, cfg, rd = stas[name]
                iw = s.get("iwinfo", {}).get(ifn, {})
                d.update(ssid=cfg.get("ssid", ""), bitrate=iw.get("bitrate", ""), quality=iw.get("quality", ""))
            out.append(d)
        for d in out:
            d["current"] = bool(best and best[0] == d["name"])
        out.sort(key=lambda d: (not d["current"], not d["up"], d["name"]))
        return out

    def _router_cfg(self):
        s = self._slow or {}
        unet = s.get("uci_net") or {}
        udhcp = s.get("uci_dhcp") or {}
        uwifi = s.get("uci_wifi") or {}
        lan = unet.get("lan") or {}
        wan = unet.get("wan") or {}
        wwan = unet.get("wwan") or {}
        dlan = udhcp.get("lan") or {}
        raw_ip = str(lan.get("ipaddr") or "").strip()
        if isinstance(lan.get("ipaddr"), list) and lan["ipaddr"]:
            raw_ip = str(lan["ipaddr"][0]).strip()
        lan_ip = raw_ip.split("/")[0] if raw_ip else (self._cfg.get("host") or self._default_gw)
        try:
            d_start = int(dlan.get("start") or 100)
        except Exception:
            d_start = 100
        try:
            d_limit = int(dlan.get("limit") or 150)
        except Exception:
            d_limit = 150
        d_lease = str(dlan.get("leasetime") or "12h").strip() or "12h"
        d_en = str(dlan.get("ignore", "0")) != "1"
        try:
            wan_m = int(wan.get("metric") or 10)
        except Exception:
            wan_m = 10
        try:
            wwan_m = int(wwan.get("metric") or 30)
        except Exception:
            wwan_m = 30
        country = "US"
        for _, d in uwifi.items():
            if d.get(".type") == "wifi-device" and d.get("country"):
                country = str(d.get("country")).strip().upper()
                break
        return {
            "lan_ip": lan_ip,
            "dhcp_enabled": d_en,
            "dhcp_start": d_start,
            "dhcp_limit": d_limit,
            "dhcp_lease": d_lease,
            "wan_metric": wan_m,
            "wwan_metric": wwan_m,
            "prefer_wan": "wifi" if (wwan and wwan_m < wan_m) else "wired",
            "country": country,
        }

    def _wifi(self):
        out = []
        s = self._slow or {}
        uci = s.get("uci_wifi") or {}
        clients = self._fast.get("clients", {})
        sta_radios = {x[3] for x in sta_list(s) if x[3] and not x[4].get("disabled")}
        for sec, ifn, band, radio, cfg, rd in ap_list(s):
            iw = s.get("iwinfo", {}).get(ifn, {})
            d_uci = uci.get(sec) or {}
            r_uci = uci.get(radio) or {}
            raw_enc = cfg.get("encryption", "psk2")
            cfg_en = not bool(cfg.get("disabled"))
            b_label = band_name(band)
            def_ht = "HE80" if b_label == "5G" else "HE20"
            out.append({
                "section": sec or "",
                "ifname": ifn or "",
                "radio": radio or "",
                "band": b_label,
                "ssid": cfg.get("ssid", ""),
                "key": cfg.get("key", ""),
                "raw_enc": raw_enc,
                "hidden": bool(cfg.get("hidden")),
                "isolate": str(d_uci.get("isolate", "0")) == "1",
                "roaming": str(d_uci.get("ieee80211k", "0")) == "1" or str(d_uci.get("bss_transition", "0")) == "1",
                "cfg_enabled": cfg_en,
                "enabled": bool(cfg_en and (rd.get("up", True) if rd else True)),
                "channel": iw.get("channel") or (rd or {}).get("config", {}).get("channel", ""),
                "cfg_channel": str(r_uci.get("channel") or "auto"),
                "htmode": iw.get("htmode") or str(r_uci.get("htmode") or ""),
                "cfg_htmode": str(r_uci.get("htmode") or iw.get("htmode") or def_ht),
                "txpower": iw.get("txpower", ""),
                "cfg_txpower": str(r_uci.get("txpower") or "auto"),
                "country": str(r_uci.get("country") or "US").upper(),
                "shared_sta": bool(radio in sta_radios),
                "bssid": iw.get("bssid") or "",
                "bitrate": iw.get("bitrate") or "",
                "encryption": {
                    "psk2": "WPA2", "sae": "WPA3", "sae-mixed": "WPA2/3", "psk-mixed": "WPA/WPA2",
                    "none": "无密码",
                }.get(raw_enc, raw_enc),
                "clients": len(clients.get(ifn, {})) if ifn else 0,
            })
        return out

    def _devices(self):
        s, f = self._slow, self._fast
        band_of = {ifn: band for _, ifn, band, *_ in ap_list(s) if ifn}
        wl = {mac: (ifn, c) for ifn, cl in f.get("clients", {}).items() for mac, c in cl.items()}
        blocked = set(s.get("rp_blocked") or set())
        for d in s.get("macfilter", {}).values():
            if d.get("macfilter") == "deny":
                blocked.update(d.get("maclist", []))
        proxy_by_ip = {}
        clash_bytes_by_ip = {}
        for c in (f.get("clash_conn") or {}).get("connections") or []:
            ip = c.get("metadata", {}).get("sourceIP", "")
            if ip:
                proxy_by_ip[ip] = proxy_by_ip.get(ip, 0) + 1
                cb = clash_bytes_by_ip.setdefault(ip, [0, 0])
                cb[0] += c.get("download", 0)
                cb[1] += c.get("upload", 0)
        devs = {}
        for l in s.get("leases", []):
            devs[l["mac"]] = {"mac": l["mac"], "ip": l["ip"], "host": l["host"]}
        for mac, (ip, st) in s.get("neigh", {}).items():
            if st in ("FAILED", "INCOMPLETE") and mac not in devs:
                continue
            devs.setdefault(mac, {"mac": mac, "ip": ip, "host": ""})["neigh"] = st
        for mac in list(wl) + list(blocked):
            devs.setdefault(mac, {"mac": mac, "ip": "", "host": ""})
        out = []
        for mac, d in devs.items():
            alias = self._cfg["aliases"].get(mac, "")
            is_blk = mac in blocked
            cb_d, cb_u = clash_bytes_by_ip.get(d["ip"], [0, 0])
            row = {"mac": mac, "ip": d["ip"], "host": d["host"], "alias": alias,
                   "name": alias or d["host"] or "未知设备", "me": d["ip"] in self._my_ips,
                   "blocked": is_blk,
                   "conn": "", "signal": None, "down": 0, "up": 0, "total_down": cb_d, "total_up": cb_u,
                   "proxy_conns": proxy_by_ip.get(d["ip"], 0)}
            if mac in wl:
                ifn, c = wl[mac]
                row["conn"] = f"{band_name(band_of.get(ifn, ''))} Wi‑Fi"
                row["signal"] = c.get("signal")
                row["down"], row["up"] = self._client_rate.get(mac, (0, 0))
                w_down, w_up = c.get("bytes", {}).get("tx", 0), c.get("bytes", {}).get("rx", 0)
                row["total_down"] = max(w_down, cb_d)
                row["total_up"] = max(w_up, cb_u)
                row["state"] = "online"
            else:
                row["conn"] = "有线/其他" if d.get("neigh") else ""
                st = d.get("neigh")
                row["state"] = "online" if st in ("REACHABLE", "DELAY", "PROBE", "PERMANENT") else "idle" if st == "STALE" else "offline"
            if is_blk:
                row["state"] = "blocked"
            row["total_bytes"] = row["total_down"] + row["total_up"]
            out.append(row)
        rank = {"online": 0, "idle": 1, "offline": 2, "blocked": 3}
        out.sort(key=lambda r: (rank[r["state"]], -(r["down"] + r["up"]), -r["total_bytes"], r["name"].lower()))
        return out

    def _clash(self, hist_len=24, devs=None, need_nodes: bool = True, conn_limit: int = 300):
        s, f = self._slow, self._fast
        state = s.get("clash")
        csub = dict(s.get("clash_sub") or {})
        is_admin = (self._role == "admin")
        user_meta = (
            self._sub_meta
            if is_admin
            else ({"userinfo": self._sub_meta["userinfo"]} if isinstance(self._sub_meta, dict) and self._sub_meta.get("userinfo") else {})
        )
        sub_info = {
            "url": csub.get("sub_url", "") if is_admin else "",
            "has_url": bool(csub.get("sub_url")) or (csub.get("has_url") == "1"),
            "name": (csub.get("sub_name") or "sub") if is_admin else "Guardline",
            "ua": csub.get("sub_ua") or "clash.meta",
            "cfg_path": (csub.get("cfg_path") or "/etc/openclash/config/sub.yaml") if is_admin else "protected",
            "mtime": csub.get("cfg_mtime", ""),
            "size": int(csub["cfg_size"]) if (csub.get("cfg_size") or "").isdigit() else 0,
            "guardline": csub.get("guardline") == "1",
            "expected_ip": csub.get("expected_ip", ""),
            "seal_gen": csub.get("seal_gen", ""),
            "device_code": csub.get("device_code", ""),
            **user_meta,
            "task": dict(self._sub_task),
        }
        res = {"state": state, "version": s.get("clash_ver", {}).get("version", ""),
               "meta": s.get("clash_ver", {}).get("meta", False),
               "mode": s.get("clash_cfg", {}).get("mode", ""),
               "dns_mode": (s.get("clash_uci") or [""])[0],
               "config": (os.path.basename((s.get("clash_uci") or ["", ""])[1]) if len(s.get("clash_uci") or []) > 1 else "") if is_admin else "Guardline",
               "rule_count": s.get("clash_rules", 0),
               "down": self._clash_rate[0], "up": self._clash_rate[1],
               "hist": pad_series(self._clash_hist, min_len=hist_len),
               "sub": sub_info}
        raw_proxies = s.get("clash_proxies") or {}
        cc = f.get("clash_conn") or {}
        conns = cc.get("connections") or []
        if not is_admin and raw_proxies and not self._use_glrpc:
            # 兼容尚未执行固件加固的旧版Guardline：普通用户模式下同样隐藏真实节点名与服务器信息
            leaf_names = sorted(
                k for k, v in raw_proxies.items()
                if isinstance(v, dict) and v.get("type") not in GROUP_TYPES and v.get("type") not in BUILTIN_TYPES
            )
            alias_map = {nm: f"专线节点-{idx + 1:02d}" for idx, nm in enumerate(leaf_names)}
            proxies = {}
            for k, v in raw_proxies.items():
                if not isinstance(v, dict):
                    continue
                if v.get("type") in GROUP_TYPES or v.get("type") in BUILTIN_TYPES:
                    nv = dict(v)
                    if nv.get("now") in alias_map:
                        nv["now"] = alias_map[nv["now"]]
                    if isinstance(nv.get("all"), list):
                        nv["all"] = [alias_map.get(m, m) for m in nv["all"]]
                    proxies[k] = nv
                else:
                    ak = alias_map.get(k, k)
                    nv = dict(v)
                    nv["name"] = ak
                    proxies[ak] = nv
            redacted_conns = []
            for c in conns:
                nc = dict(c)
                if isinstance(nc.get("chains"), list):
                    nc["chains"] = [alias_map.get(ch, ch) for ch in nc["chains"]]
                redacted_conns.append(nc)
            conns = redacted_conns
        else:
            proxies = raw_proxies
        res["total_down"], res["total_up"] = cc.get("downloadTotal", 0), cc.get("uploadTotal", 0)
        res["conn_count"] = len(conns)
        if not proxies:
            res.update(groups=[], nodes=[], conns=[], usage=[], chains=[], stats={})
            return res

        usage = {}
        ip_name = {d["ip"]: d["name"] for d in (devs if devs is not None else self._devices())}
        now = time.time()
        conn_rows = []
        top_groups = {}
        live_cids = set()
        for c in conns:
            cid = c.get("id", "")
            live_cids.add(cid)
            chains = c.get("chains") or ["?"]
            node = chains[0]
            u = usage.setdefault(node, {"node": node, "conns": 0, "down": 0, "up": 0, "ds": 0, "us": 0})
            u["conns"] += 1
            u["down"] += c.get("download", 0)
            u["up"] += c.get("upload", 0)
            u["ds"] += c.get("_ds", 0)
            u["us"] += c.get("_us", 0)
            top_groups[chains[-1]] = top_groups.get(chains[-1], 0) + 1
            if conn_limit > 0:
                md = c.get("metadata", {})
                st = self._conn_start_ts.get(cid)
                if st is None:
                    try:
                        st = time.mktime(time.strptime(c.get("start", "")[:19], "%Y-%m-%dT%H:%M:%S")) - time.timezone
                    except Exception:
                        st = now
                    if cid:
                        self._conn_start_ts[cid] = st
                conn_rows.append({"id": cid,
                                  "host": md.get("host") or md.get("sniffHost") or md.get("destinationIP") or md.get("remoteDestination", ""),
                                  "dst_ip": md.get("remoteDestination") or md.get("destinationIP") or "",
                                  "port": md.get("destinationPort", ""),
                                  "src_port": md.get("sourcePort", ""),
                                  "inbound": f"{md.get('type', '')} :{md.get('inboundPort', '')}".strip(),
                                  "network": md.get("network", ""),
                                  "src": ip_name.get(md.get("sourceIP", ""), md.get("sourceIP", "")),
                                  "src_ip": md.get("sourceIP", ""), "node": node, "chain": list(reversed(chains)),
                                  "rule": c.get("rule", ""), "payload": c.get("rulePayload", ""),
                                  "ds": c.get("_ds", 0), "us": c.get("_us", 0),
                                  "down": c.get("download", 0), "up": c.get("upload", 0), "age": max(0, now - st)})
        if len(self._conn_start_ts) > 600:
            self._conn_start_ts = {k: v for k, v in self._conn_start_ts.items() if k in live_cids}
        if conn_limit > 0:
            conn_rows.sort(key=lambda r: (-(r["ds"] + r["us"]), r["age"]))
            res["conns"] = conn_rows[:conn_limit]
        else:
            res["conns"] = []
            res["conns_omitted"] = True
        res["usage"] = sorted(usage.values(), key=lambda u: (-(u["ds"] + u["us"]), -u["conns"]))

        def resolve(name, depth=0):
            p = proxies.get(name, {})
            if p.get("type") in GROUP_TYPES and p.get("now") and depth < 10:
                return [name] + resolve(p["now"], depth + 1)
            return [name]

        groups = {n: p for n, p in proxies.items() if p.get("type") in GROUP_TYPES}
        referenced = {m for n, p in groups.items() if n != "GLOBAL" for m in p.get("all", [])}
        vis_order = [g for g in proxies.get("GLOBAL", {}).get("all", []) if g in groups and not groups[g].get("hidden")]
        hid_order = [g for g in proxies.get("GLOBAL", {}).get("all", []) if g in groups and groups[g].get("hidden")]
        order = vis_order + hid_order
        order += sorted((g for g in groups if g not in order and g != "GLOBAL"), key=lambda k: (bool(groups[k].get("hidden")), k))
        if res["mode"] == "global" and "GLOBAL" in groups:
            order = ["GLOBAL"] + order
        res["groups"] = []
        for g in order:
            p = groups[g]
            path = resolve(g)
            res["groups"].append({"name": g, "type": p.get("type"), "type_name": GROUP_NAME.get(p.get("type"), p.get("type")),
                                  "now": p.get("now", ""), "final": path[-1], "path": path,
                                  "members": p.get("all", []), "count": len(p.get("all", [])),
                                  "top": g not in referenced, "conns": top_groups.get(g, 0),
                                  "delay": node_delay(proxies.get(path[-1], {}))})
        tops = [g for g in res["groups"] if g["top"] and g["name"] != "GLOBAL"]
        tops.sort(key=lambda g: -g["conns"])
        res["chains"] = [{"entry": g["name"], "path": g["path"], "conns": g["conns"], "delay": g["delay"]} for g in tops]

        if not need_nodes:
            total_nodes = sum(1 for p in proxies.values() if p.get("type") not in GROUP_TYPES and p.get("type") not in BUILTIN_TYPES)
            res["nodes_omitted"] = True
            res["node_count"] = total_nodes
            return res

        member_of = {}
        for g in res["groups"]:
            for m in g["members"]:
                member_of.setdefault(m, []).append(g["name"])
        selected = {g["final"] for g in res["groups"]}
        nodes = []
        for n, p in proxies.items():
            if p.get("type") in GROUP_TYPES or p.get("type") in BUILTIN_TYPES:
                continue
            u = usage.get(n, {})
            hist = node_history(p)
            nodes.append({"name": n, "type": PROTO_NAME.get(p.get("type"), p.get("type")), "alive": p.get("alive", True),
                          "delay": node_delay(p), "history": [h.get("delay", 0) for h in hist[-12:]],
                          "region": node_region(n), "server": re.split(r"\s*[·|]\s*", n)[0].strip(),
                          "udp": bool(p.get("udp")), "tfo": bool(p.get("tfo")), "xudp": bool(p.get("xudp")),
                          "conns": u.get("conns", 0), "ds": u.get("ds", 0), "us": u.get("us", 0),
                          "down": u.get("down", 0), "up": u.get("up", 0),
                          "selected": n in selected, "groups": member_of.get(n, [])})
        nodes.sort(key=lambda x: (not x["selected"], not x["conns"], x["delay"] in (None, 0), x["delay"] or 0, x["name"]))
        res["nodes"] = nodes
        tested = [x["delay"] for x in nodes if x["delay"]]
        by_type, by_region, by_server = {}, {}, {}
        for x in nodes:
            by_type[x["type"]] = by_type.get(x["type"], 0) + 1
            by_region[x["region"]] = by_region.get(x["region"], 0) + 1
            by_server[x["server"]] = by_server.get(x["server"], 0) + 1
        res["stats"] = {"total": len(nodes), "ok": len(tested),
                        "fast": sum(1 for d in tested if d < 150),
                        "mid": sum(1 for d in tested if 150 <= d < 300),
                        "slow": sum(1 for d in tested if d >= 300),
                        "timeout": sum(1 for x in nodes if x["delay"] == 0),
                        "untested": sum(1 for x in nodes if x["delay"] is None),
                        "avg": sum(tested) / len(tested) if tested else None,
                        "best": min(tested) if tested else None,
                        "in_use": sum(1 for x in nodes if x["conns"]),
                        "by_type": sorted(by_type.items(), key=lambda kv: -kv[1]),
                        "by_region": sorted(by_region.items(), key=lambda kv: -kv[1]),
                        "by_server": sorted(by_server.items(), key=lambda kv: kv[0])}
        return res

    # ---------------------------------------------------------- 代理节点更新 / 测速 / 切换
    def _set_sub_task(self, running: bool, pct: int, step: str, ok=None, error: str = "", summary: str = ""):
        if step:
            self._sub_step = step
        self._sub_task = {
            "running": bool(running),
            "pct": int(pct),
            "step": step,
            "ok": ok,
            "error": error,
            "summary": summary,
            "ts": time.time(),
        }

    def proxy_update_status(self):
        return dict(self._sub_task)

    def test_proxy_delays(self, group_name: str = "", node_name: str = ""):
        if not self._router:
            return {"ok": False, "error": "尚未连接 Guardline"}
        enc_url = urllib.parse.quote("http://www.gstatic.com/generate_204", safe="")
        try:
            if (node_name or "").strip():
                if self._use_glrpc:
                    _, out, _ = self._router.run(
                        _glrpc_cmd("proxy_delay", {"group": "", "node": node_name.strip()}),
                        timeout=14,
                    )
                else:
                    enc_n = urllib.parse.quote(node_name.strip(), safe="")
                    cmd = CLASH_API + (
                        f'c_alive && curl -s -m 9 -H "Authorization: Bearer $S" '
                        f'"http://127.0.0.1:${{P:-9090}}/proxies/{enc_n}/delay?timeout=4500&url={enc_url}"'
                    )
                    _, out, _ = self._router.run(cmd, timeout=14)
                data = _dict(_json(out.strip(), {}))
                self._force.set()
                if "delay" in data:
                    return {"ok": True, "node": node_name.strip(), "delay": data["delay"]}
                return {"ok": False, "error": data.get("message") or "节点测速超时"}

            target_grp = (group_name or "").strip()
            if not target_grp or target_grp == "all":
                with self._lock:
                    proxies = dict((self._slow or {}).get("clash_proxies") or {})
                if "住宅固定出口" in proxies:
                    target_grp = "住宅固定出口"
                else:
                    for gname, gobj in proxies.items():
                        if gname != "GLOBAL" and gobj.get("type") in GROUP_TYPES and gobj.get("all"):
                            target_grp = gname
                            break
                    target_grp = target_grp or "GLOBAL"

            if self._use_glrpc:
                _, out, _ = self._router.run(
                    _glrpc_cmd("proxy_delay", {"group": target_grp, "node": ""}),
                    timeout=20,
                )
            else:
                enc_g = urllib.parse.quote(target_grp, safe="")
                cmd = CLASH_API + (
                    f'c_alive && curl -s -m 15 -H "Authorization: Bearer $S" '
                    f'"http://127.0.0.1:${{P:-9090}}/group/{enc_g}/delay?timeout=4500&url={enc_url}"'
                )
                _, out, _ = self._router.run(cmd, timeout=20)
            delays = _dict(_json(out.strip(), {}))
            self._force.set()
            valid = [v for v in delays.values() if isinstance(v, (int, float)) and v > 0]
            if not valid:
                return {"ok": False, "error": "未检测到可用节点，请稍后重试" if out.strip() else "未获取到测速结果，代理程序可能尚未启动完成"}
            return {
                "ok": True,
                "group": target_grp,
                "tested": len(valid),
                "best": min(valid) if valid else None,
            }
        except Exception as e:
            return {"ok": False, "error": f"测速请求失败：{_net_err(e)}"}

    def node_pin_state(self) -> dict:
        """Guardline：「住宅固定出口」是否被用户手动固定（路由器 /etc/guardline/node.pref）。只返回布尔值，不回传真实节点名。"""
        if not self._router:
            return {"ok": False, "error": "尚未连接 Guardline"}
        try:
            if self._use_glrpc:
                _, out, _ = self._router.run(_glrpc_cmd("node_pref"), timeout=8)
            else:
                _, out, _ = self._router.run(
                    'if [ -x /usr/sbin/gl-priv ]; then /usr/sbin/gl-priv node_pref; else echo "{}"; fi', timeout=8)
            lines = [ln for ln in (out or "").strip().splitlines() if ln.strip().startswith("{")]
            d = json.loads(lines[-1]) if lines else {}
        except Exception as e:
            return {"ok": False, "error": _net_err(e)}
        if not isinstance(d, dict) or "saved" not in d:
            return {"ok": False, "error": "当前 Guardline 版本不支持查询节点偏好"}
        return {"ok": True, "group": str(d.get("group") or "住宅固定出口"), "pinned": bool(str(d.get("saved") or "").strip())}

    def select_proxy_node(self, group_name: str, node_name: str):
        if not self._router:
            return {"ok": False, "error": "尚未连接 Guardline"}
        group_name = (group_name or "").strip()
        node_name = (node_name or "").strip()
        if not (group_name and node_name):
            return {"ok": False, "error": "缺少策略组或节点名称"}
        with self._lock:
            csub = dict((self._slow or {}).get("clash_sub") or {})
            proxies = dict((self._slow or {}).get("clash_proxies") or {})
        guard = csub.get("guardline") == "1"
        if guard and group_name in ("节点选择", "家宽优先", "GLOBAL"):
            return {"ok": False, "error": "主出口分组已锁定，请在「住宅固定出口」中选择节点"}
        grp = proxies.get(group_name) or {}
        pin_ok = guard and group_name == "住宅固定出口"   # Guardline：在自动测速组里固定一个节点（路由器会保存）
        if grp.get("type") != "Selector" and not pin_ok:
            return {"ok": False, "error": f"策略组「{group_name}」为自动策略（{grp.get('type') or '非手动'}），请通过测速自动择优"}
        if node_name == "__auto__" and not pin_ok:
            return {"ok": False, "error": "仅「住宅固定出口」支持恢复自动择优"}
        with self._lock:
            fw_save = bool((((self._fast or {}).get("ipguard") or {}).get("fw_node_save")))
        try:
            if self._use_glrpc:
                _, out, _ = self._router.run(
                    _glrpc_cmd("proxy_select", {"group": group_name, "node": node_name}),
                    timeout=10,
                )
            elif pin_ok:
                # 管理员直连：交给路由器上的 gl-priv（会把选择保存在路由器上）；老固件没有 gl-priv 时直接调内核
                b64 = _glrpc_cmd("proxy_select", {"group": group_name, "node": node_name}).split(" ", 2)[2]
                enc_g = urllib.parse.quote(group_name, safe="")
                payload = shlex.quote(json.dumps({"name": node_name}, ensure_ascii=False))
                cmd = (f'if [ -x /usr/sbin/gl-priv ]; then /usr/sbin/gl-priv proxy_select {b64}; else ' + CLASH_API + (
                    f'c_alive && curl -s -o /dev/null -w "%{{http_code}}" -m 6 -X PUT '
                    f'-H "Authorization: Bearer $S" -H "Content-Type: application/json" '
                    f'-d {payload} "http://127.0.0.1:${{P:-9090}}/proxies/{enc_g}"') + '; fi')
                _, out, _ = self._router.run(cmd, timeout=12)
            else:
                enc_g = urllib.parse.quote(group_name, safe="")
                payload = shlex.quote(json.dumps({"name": node_name}, ensure_ascii=False))
                cmd = CLASH_API + (
                    f'c_alive && curl -s -o /dev/null -w "%{{http_code}}" -m 6 -X PUT '
                    f'-H "Authorization: Bearer $S" -H "Content-Type: application/json" '
                    f'-d {payload} "http://127.0.0.1:${{P:-9090}}/proxies/{enc_g}"'
                )
                _, out, _ = self._router.run(cmd, timeout=10)
            if out.strip() in ("200", "204"):
                self._force.set()
                try:
                    self._isolation.notify_exit_may_have_changed()
                except Exception:
                    pass
                return {"ok": True, "saved": bool(pin_ok and fw_save), "auto": node_name == "__auto__"}
            if node_name == "__auto__":
                return {"ok": False, "error": "当前 Guardline 版本较旧，暂不支持恢复自动择优：请先升级设备，或重启 Guardline 以恢复自动择优"}
            return {"ok": False, "error": f"代理程序返回状态码 {out.strip() or '未知'}"}
        except Exception as e:
            return {"ok": False, "error": f"切换节点失败：{_net_err(e)}"}

    def _run_glrpc_ext(self, op: str, payload: dict | None = None, timeout: int = 25, stdin_data=None):
        """执行扩展 GLRPC 操作；若连接的存量路由器 gl-priv 尚未包含新指令（返回 126/ERR_FORBIDDEN），
        自动通过官方 Ed25519 签名胶囊静默热更新 gl-priv 后重试，无需客户额外运行升级器。"""
        cmd = _glrpc_cmd(op, payload)
        rc, out, err = self._router.run(cmd, timeout=timeout, stdin_data=stdin_data)
        if rc == 126 or "ERR_FORBIDDEN" in (err or ""):
            cap_p = _embedded_rpc_capsule_file()
            if cap_p is not None and not getattr(self, "_rpc_cap_upgraded_host", "") == self._current_host():
                try:
                    u_rc, u_out, _ = self._router.run("GLRPC upgrade", timeout=45, stdin_data=cap_p.read_bytes())
                    if u_rc == 0 or "RPC_CAPSULE_OK" in (u_out or "") or "CAPSULE_UPGRADE_OK" in (u_out or ""):
                        self._rpc_cap_upgraded_host = self._current_host()
                        rc, out, err = self._router.run(cmd, timeout=timeout, stdin_data=stdin_data)
                except Exception as upg_e:
                    print("glrpc seamless rpc-capsule upgrade:", upg_e)
        return rc, out, err

    def start_update_proxy(self, sub_url: str = "", expected_ip: str = "", auto_detect_ip: bool = False, yaml_content: str = ""):
        if not self._router:
            return {"ok": False, "error": "尚未连接 Guardline"}
        if self._role != "admin":
            return {"ok": False, "error": "更新 / 更换代理订阅仅限管理员操作，如需更换节点请联系管理员"}
        if self._sub_task.get("running") or self._sub_lock.locked():
            return {"ok": False, "error": "代理节点更新任务正在执行中，请稍候"}
        self._set_sub_task(True, 5, "准备开始更新代理节点...")

        def _worker():
            t0 = time.monotonic()
            res = self.update_proxy_nodes_sync(
                sub_url=sub_url,
                expected_ip=expected_ip,
                auto_detect_ip=bool(auto_detect_ip),
                yaml_content=yaml_content,
            )
            # 失败原因留在本机日志里，方便以后查；链接含密钥，不记
            note = str(res.get("summary") or res.get("error") or "")
            note = re.sub(r"https?://\S+", "<链接>", note).replace("\n", " ")[:300]
            print(f"[sub] {time.strftime('%Y-%m-%d %H:%M:%S')} {'成功' if res.get('ok') else '失败'} "
                  f"{time.monotonic() - t0:.0f}秒 步骤「{getattr(self, '_sub_step', '')}」 {note}")

        threading.Thread(target=_worker, daemon=True).start()
        return {"ok": True, "started": True}

    def _update_proxy_nodes_glrpc(
        self,
        sub_url: str = "",
        expected_ip: str = "",
        auto_detect_ip: bool = False,
        yaml_content: str = "",
        sub_ua: str = "",
    ) -> dict:
        raw_yaml = (yaml_content or "").strip()
        target_url = (sub_url or "").strip()
        cand_exp = (expected_ip or "").strip()
        if not auto_detect_ip and cand_exp and not _is_exit_ipv4(cand_exp):
            err = f"预期出口 IP「{cand_exp}」不是有效的公网 IPv4 地址"
            self._set_sub_task(False, 0, "", ok=False, error=err)
            return {"ok": False, "error": err}

        dns_map: dict[str, str] = {}

        _pc_resolve = resolve_real_ipv4

        if raw_yaml:
            self._set_sub_task(True, 26, "正在加密传输自定义节点配置至 Guardline...")
            apply_mode = "stdin"
            stdin_bytes = raw_yaml.encode("utf-8")
            for m_srv in set(re.findall(r"(?:server\s*:\s*['\"]?|@)([A-Za-z0-9._-]+\.[A-Za-z]{2,})", raw_yaml)):
                if not _is_valid_ipv4(m_srv):
                    rip = _pc_resolve(m_srv)
                    if rip:
                        dns_map[m_srv] = rip
        else:
            if target_url and not re.match(r"^https?://\S+$", target_url, re.I):
                err = "请填写有效的在线订阅链接（以 http:// 或 https:// 开头）"
                self._set_sub_task(False, 0, "", ok=False, error=err)
                return {"ok": False, "error": err}

            step_msg = "正在拉取新订阅链接配置..." if target_url else "正在通知 Guardline 刷新当前加密订阅..."
            self._set_sub_task(True, 22, step_msg)
            ua_use = (sub_ua or "").strip() or "clash.meta/v1.19"
            f_rc, f_out, f_err = self._run_glrpc_ext(
                "sub_fetch",
                {"url": target_url, "ua": ua_use},
                timeout=55,
            )
            f_res = _json((f_out or "").strip(), {})
            if f_rc == 0 and isinstance(f_res, dict) and f_res.get("ok") and f_res.get("staged"):
                apply_mode = "staged"
                stdin_bytes = None
                if isinstance(f_res.get("meta"), dict) and f_res["meta"]:
                    self._sub_meta = f_res["meta"]
                for u_dom in (f_res.get("unresolved") or []):
                    rip = _pc_resolve(str(u_dom).strip())
                    if rip:
                        dns_map[str(u_dom).strip()] = rip
            elif isinstance(f_res, dict) and f_res.get("need_pc_fetch") and target_url:
                self._set_sub_task(True, 34, "正在通过本机网络拉取订阅并加密上传至 Guardline...")
                body_bytes = b""
                hdr_str = ""
                last_dl_err = None
                direct_op = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                ctx = ssl._create_unverified_context()
                https_op = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ctx))
                for try_ua in (ua_use, "clash-verge/v1.7.7", "Mozilla/5.0"):
                    for op_use in (https_op, None):
                        try:
                            req = urllib.request.Request(target_url, headers={"User-Agent": try_ua, "Accept": "*/*"})
                            resp_cm = op_use.open(req, timeout=25) if op_use else urllib.request.urlopen(req, timeout=25, context=ctx)
                            with resp_cm as resp:
                                cand_b = resp.read()
                                if cand_b and len(cand_b) > 16:
                                    body_bytes = cand_b
                                    hdr_str = "\n".join(f"{k}: {v}" for k, v in resp.headers.items())
                                    break
                        except Exception as dl_e:
                            last_dl_err = dl_e
                    if body_bytes:
                        break
                if not body_bytes:
                    err = f"拉取订阅链接失败，请核对订阅地址是否有效（{last_dl_err or '连接超时'}）"
                    self._set_sub_task(False, 0, "", ok=False, error=err)
                    return {"ok": False, "error": err}
                parsed_hdr = parse_sub_headers(hdr_str)
                if parsed_hdr:
                    self._sub_meta = parsed_hdr
                apply_mode = "stdin"
                stdin_bytes = body_bytes
                txt_preview = body_bytes.decode("utf-8", "ignore")
                for m_srv in set(re.findall(r"(?:server\s*:\s*['\"]?|@)([A-Za-z0-9._-]+\.[A-Za-z]{2,})", txt_preview)):
                    if not _is_valid_ipv4(m_srv):
                        rip = _pc_resolve(m_srv)
                        if rip:
                            dns_map[m_srv] = rip
            else:
                err = (f_res.get("error") if isinstance(f_res, dict) else "") or (f_err or f_out or "拉取订阅失败").strip()
                if "ERR_FORBIDDEN" in err or f_rc == 126:
                    err = "当前设备版本较旧，请先升级设备，再以普通用户身份更换订阅"
                self._set_sub_task(False, 0, "", ok=False, error=err)
                return {"ok": False, "error": err}

        stop_prog = threading.Event()

        def _prog_ticker():
            stages = [
                (0.2, 48, "正在校验订阅节点结构并解析中继白名单..."),
                (3.8, 66, "正在加密保存配置并重启代理程序..."),
                (8.5, 84, "正在测速择优并核验出口..."),
            ]
            t_start = time.monotonic()
            idx = 0
            while not stop_prog.wait(0.6):
                el = time.monotonic() - t_start
                while idx < len(stages) and el >= stages[idx][0]:
                    self._set_sub_task(True, stages[idx][1], stages[idx][2])
                    idx += 1

        ticker_t = threading.Thread(target=_prog_ticker, daemon=True)
        ticker_t.start()
        try:
            a_rc, a_out, a_err = self._run_glrpc_ext(
                "sub_apply",
                {
                    "mode": apply_mode,
                    "url": target_url,
                    "is_yaml": bool(raw_yaml),
                    "expected_ip": cand_exp,
                    "auto_detect_ip": bool(auto_detect_ip),
                    "dns_map": dns_map,
                },
                timeout=105,
                stdin_data=stdin_bytes,
            )
        finally:
            stop_prog.set()

        a_res = _json((a_out or "").strip(), {})
        self._force.set()
        try:
            self._local.trigger_exit_check(force=True)
            self._guard_wake.set()
        except Exception:
            pass

        if a_rc != 0 or not isinstance(a_res, dict) or not a_res.get("ok"):
            err = (a_res.get("error") if isinstance(a_res, dict) else "") or (a_err or a_out or "更新代理节点失败").strip()
            self._set_sub_task(False, 0, "", ok=False, error=err)
            return {"ok": False, "error": err}

        ncnt = int(a_res.get("node_count") or 0)
        gate_state = str(a_res.get("gate") or "none")
        verified_ip = str(a_res.get("exit_ip") or a_res.get("expected_ip") or "")
        exp_final = str(a_res.get("expected_ip") or "")
        seal_gen = str(a_res.get("seal_gen") or "")

        if gate_state not in ("open", "none"):
            self._set_sub_task(True, 94, "节点已同步，正在等待线路恢复与出口核验（最多 45 秒）...")
            t_w = time.monotonic()
            while time.monotonic() - t_w < 45:
                time.sleep(3.0)
                chk_g = self.recheck_exit_gate()
                if chk_g.get("gate") == "open":
                    gate_state = "open"
                    verified_ip = chk_g.get("exit_ip") or verified_ip
                    break
                if chk_g.get("mismatch") and chk_g.get("exit_ip"):
                    verified_ip = chk_g["exit_ip"]
                    break

        try:
            self._local.trigger_exit_check(force=True)
            self._guard_wake.set()
        except Exception:
            pass

        if gate_state not in ("open", "none"):
            msg = (
                f"已同步 {ncnt} 个节点，但实测出口 IP（{verified_ip or '待测通'}）与预期（{exp_final or '未设置'}）不一致，"
                "出口保护暂不放行（如已更换出口，请勾选「已更换出口，自动识别并更新」，或在运行监控页点「采用新出口」）"
            )
            self._set_sub_task(False, 100, "节点已同步，等待出口核验", ok=False, error=msg)
            return {"ok": False, "error": msg, "node_count": ncnt, "gate": gate_state}

        summary = (
            f"已成功同步 {ncnt} 个代理节点"
            + (f" · 出口 {verified_ip} 已放行" if gate_state == "open" else "")
        )
        self._set_sub_task(False, 100, summary, ok=True, summary=summary)
        return {
            "ok": True,
            "node_count": ncnt,
            "gate": gate_state,
            "exit_ip": verified_ip,
            "seal_gen": seal_gen,
            "summary": summary,
        }

    def _download_sub(self, url: str, ua: str, sh, validate):
        """拿订阅内容：设备直连、设备走代理、本机下载三条路轮流试两轮，拿到真的节点配置才算数。"""
        q_url = shlex.quote(url)
        base = "rm -f /tmp/rp_sub_raw.dat /tmp/rp_sub.hdr; "
        # 每条路自己限时，都比面板等待的时间短，不会因为面板先断开而白跑
        curl = "curl -sSL -k --connect-timeout 6 -m 20 -D /tmp/rp_sub.hdr -o /tmp/rp_sub_raw.dat -w 'CODE=%{http_code}\\n' "
        tail = " 2>/dev/null; echo RC=$?; echo SIZE=$(wc -c < /tmp/rp_sub_raw.dat 2>/dev/null || echo 0); echo @@HDR; cat /tmp/rp_sub.hdr 2>/dev/null"
        why: dict[str, str] = {}
        codes: list[int] = []
        t0 = time.monotonic()

        def on_router(kind, agent):
            pre, px = ((PROXY_SH, '-x "$PX" ') if kind == "proxy" else ("", ""))
            _, out, _ = sh("下载订阅", CLASH_API + base + pre + curl + px + f"-A {shlex.quote(agent)} {q_url}" + tail,
                           timeout=32, tries=1, soft=True)
            top, _, hdr = out.partition("@@HDR")
            kv = dict(ln.strip().split("=", 1) for ln in top.splitlines() if "=" in ln)
            code = int(kv.get("CODE") or 0) if (kv.get("CODE") or "0").isdigit() else 0
            if kv.get("RC") == "0" and 200 <= code < 300 and (kv.get("SIZE") or "0").strip() not in ("", "0"):
                return hdr
            if code >= 400:
                codes.append(code)
                raise SubUpdateError(f"服务器返回 {code}")
            raise SubUpdateError("内容为空" if kv.get("RC") == "0" else "无法连接订阅服务器")

        def on_pc(agent):
            ctx = ssl._create_unverified_context()
            last = None
            for handlers in ([urllib.request.ProxyHandler({})], []):
                try:
                    op = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), *handlers)
                    with op.open(urllib.request.Request(url, headers={"User-Agent": agent, "Accept": "*/*"}), timeout=12) as resp:
                        data = resp.read(32 * 1024 * 1024)
                        hdr = "\n".join(f"{k}: {v}" for k, v in resp.headers.items())
                    if data:
                        sh("上传订阅内容", base + "cat > /tmp/rp_sub_raw.dat", timeout=40, stdin_data=data)
                        return hdr
                    last = SubUpdateError("内容为空")
                except SubUpdateError:
                    raise
                except Exception as ex:
                    last = ex
                    if isinstance(ex, urllib.error.HTTPError):
                        codes.append(ex.code)
            raise SubUpdateError(_plain_reason(last))

        agents = [ua] + [a for a in ("clash.meta/v1.19", "clash-verge/v1.7.7") if a != ua]
        ways = (("direct", "设备直接下载"), ("proxy", "设备经代理下载"), ("pc", "通过本机下载"))
        for n in range(2):
            for kind, label in ways:
                if n and time.monotonic() - t0 > 110:
                    break
                self._set_sub_task(True, 26 + n * 8, f"正在下载最新节点（{label}{'，第 2 轮' if n else ''}）...")
                try:
                    hdr = on_pc(agents[n]) if kind == "pc" else on_router(kind, agents[n])
                    rows, bad = validate()
                    if not bad:
                        return rows, parse_sub_headers(hdr)
                    why[label] = bad
                except SubUpdateError as ex:
                    why[label] = str(ex)
                print(f"[sub] {label} 第 {n + 1} 轮失败：{re.sub(r'https?://[^ ]+', '<链接>', why[label])}")
            # 至少两条路都收到“没有这个链接”，再试也没用
            if len([c for c in codes if c in (401, 403, 404, 410)]) >= 2:
                raise SubUpdateError(f"订阅链接已失效（服务器返回 {codes[-1]}），请向服务商获取新链接。原有节点未变更")
            if n == 0:
                time.sleep(2.0)
        raise SubUpdateError("新节点下载失败，原有节点未变更。" + "；".join(f"{k}：{v}" for k, v in why.items()))

    def update_proxy_nodes_sync(
        self,
        sub_url: str = "",
        expected_ip: str = "",
        auto_detect_ip: bool = False,
        yaml_content: str = "",
        sub_ua: str = "",
    ) -> dict:
        if not self._sub_lock.acquire(blocking=False):
            return {"ok": False, "error": "代理节点更新任务正在执行中，请稍候"}
        undo = None  # 开始改设备上的节点后，这里放“恢复原有节点”的办法；失败时一定会用到
        try:
            if not self._router:
                self._set_sub_task(False, 0, "", ok=False, error="尚未连接 Guardline")
                return {"ok": False, "error": "尚未连接 Guardline"}
            if self._use_glrpc:
                return self._update_proxy_nodes_glrpc(
                    sub_url=sub_url,
                    expected_ip=expected_ip,
                    auto_detect_ip=auto_detect_ip,
                    yaml_content=yaml_content,
                    sub_ua=sub_ua,
                )
            creds = self._active_creds() or {}
            root_pw = creds.get("pw") or ""
            # 全程用同一条设备连接：中途后台重连或切换页面，都不影响正在进行的更新
            router = self._router

            def _sh(what, cmd, timeout=20, stdin_data=None, tries=2, soft=False):
                """在设备上执行一步。连接抖动会自动重连再试；soft 表示这步没结果也不算失败。"""
                last = None
                for n in range(tries):
                    try:
                        return router.run(cmd, timeout=timeout, stdin_data=stdin_data)
                    except Exception as ex:
                        last = ex
                        print(f"[sub] {what} 第 {n + 1} 次失败：{type(ex).__name__} {_plain_reason(ex)}")
                        if n + 1 < tries:
                            time.sleep(1.5 * (n + 1))
                if soft:
                    return 255, "", ""
                raise SubUpdateError(f"{what}时{_plain_reason(last)}，请稍后重新更新")

            def _online(rounds=2):
                """设备现在能不能经代理上网；Guardline 还要求出口保护已放行。"""
                for n in range(rounds):
                    if n:
                        time.sleep(2.0)
                    _, n_out, _ = _sh(
                        "检查网络",
                        PROXY_SH + "[ -x /etc/openclash/custom/ipguard.sh ] && [ ! -f /tmp/ipguard.open ] && exit 0; "
                        "curl -s -o /dev/null -m 8 -x \"$PX\" -w 'NET=%{http_code}' http://www.gstatic.com/generate_204",
                        timeout=15, tries=1, soft=True,
                    )
                    if "NET=204" in n_out:
                        return True
                return False

            self._set_sub_task(True, 10, "正在读取设备当前配置...")
            probe_cmd = r"""
CP=$(uci -q get openclash.config.config_path); CP=${CP:-/etc/openclash/config/sub.yaml}
echo "@@META"
echo "cfg_path=$CP"
echo "has_vault=$([ -x /usr/sbin/gl-core ] && echo 1 || echo 0)"
echo "hwid=$([ -x /usr/sbin/gl-core ] && /usr/sbin/gl-core hwid 2>/dev/null || true)"
echo "sub_url=$(if [ -x /usr/sbin/gl-core ]; then /usr/sbin/gl-core get-url 2>/dev/null; else uci -q get openclash.@config_subscribe[0].address; fi)"
echo "sub_ua=$(uci -q get openclash.@config_subscribe[0].sub_ua)"
echo "guardline=$(if [ -x /usr/sbin/gl-core ] || { [ -x /usr/sbin/guard-unlock ] && [ -f /etc/openclash/custom/mainland-policy.rb ]; }; then echo 1; else echo 0; fi)"
echo "expected_ip=$(if [ -x /usr/sbin/gl-core ]; then /usr/sbin/gl-core expected 2>/dev/null; elif [ -f /etc/openclash/custom/expected.conf ]; then sed -n 's/^EXPECTED=//p' /etc/openclash/custom/expected.conf | head -n1; else sed -n 's/^EXPECTED=//p' /etc/openclash/custom/ipguard.sh 2>/dev/null | head -n1; fi)"
echo "@@OLDNODES"
cat /etc/openclash/config/.nodes.list /etc/openclash/custom/mainland-nodes.list 2>/dev/null
echo "@@OLDPROXIES"
if [ -f "$CP" ]; then
  ruby -ryaml -e 'c = (YAML.load_file(ARGV[0], aliases: true) rescue nil); (c.is_a?(Hash) ? (c["proxies"] || []) : []).each { |p| puts p["name"].to_s.strip if p.is_a?(Hash) }' "$CP" 2>/dev/null
fi
echo "@@END"
"""
            for n in range(3):
                _, p_out, _ = _sh("读取设备当前配置", probe_cmd, timeout=30)
                if "@@END" in p_out:
                    break
                time.sleep(1.5)
            else:
                # 没读全就继续，会把设备错认成普通设备
                raise SubUpdateError("未能完整读取设备当前配置，原有节点未变更，请稍后重新更新")
            psecs = split_sections(p_out)
            meta_kv = {}
            for ln in _one(psecs, "META").splitlines():
                if "=" in ln:
                    k, v = ln.split("=", 1)
                    meta_kv[k.strip()] = v.strip()

            cfg_path = meta_kv.get("cfg_path") or "/etc/openclash/config/sub.yaml"
            has_vault = meta_kv.get("has_vault") == "1"
            hwid_hex = meta_kv.get("hwid", "")
            cur_url = meta_kv.get("sub_url", "")
            ua = (sub_ua or "").strip() or meta_kv.get("sub_ua") or "clash.meta"
            is_guardline = meta_kv.get("guardline") == "1"
            cur_expected = meta_kv.get("expected_ip", "")
            old_nodes_lines = _one(psecs, "OLDNODES").splitlines()
            old_proxy_names = {x.strip() for x in _one(psecs, "OLDPROXIES").splitlines() if x.strip()}

            raw_yaml = (yaml_content or "").strip()
            target_url = (sub_url or "").strip() or cur_url

            target_expected = cur_expected
            if is_guardline and not auto_detect_ip and (expected_ip or "").strip():
                cand_ip = expected_ip.strip()
                if not _is_exit_ipv4(cand_ip):
                    err = f"预期出口 IP「{cand_ip}」不是有效的公网 IPv4 地址"
                    self._set_sub_task(False, 0, "", ok=False, error=err)
                    return {"ok": False, "error": err}
                target_expected = cand_ip

            ruby_validator = r"""
require 'yaml'
raw = File.binread('/tmp/rp_sub_raw.dat')
bom = "\xEF\xBB\xBF".b
raw = raw.byteslice(3..) if raw.start_with?(bom)
txt = raw.dup.force_encoding('UTF-8')
doc = nil
used_dec = false
begin
  cand = YAML.load(txt, aliases: true)
  doc = cand if cand.is_a?(Hash) && cand['proxies'].is_a?(Array)
rescue Exception
end
if doc.nil?
  begin
    dec = raw.gsub(/\s+/, '').unpack1('m').force_encoding('UTF-8')
    cand = YAML.load(dec, aliases: true)
    if cand.is_a?(Hash) && cand['proxies'].is_a?(Array)
      doc = cand
      txt = dec
      used_dec = true
    end
  rescue Exception
  end
end
if doc.nil? || !doc['proxies'].is_a?(Array) || doc['proxies'].empty?
  STDERR.puts 'ERR_MSG:订阅内容未包含有效的 Clash proxies 节点列表（请确认订阅为 Clash / Clash.Meta 格式）'
  exit 2
end
File.binwrite('/tmp/rp_sub_new.yaml', used_dec ? txt : raw)
doc['proxies'].each do |p|
  next unless p.is_a?(Hash)
  nm = p['name'].to_s.gsub(/[\r\n\t]+/, ' ').strip
  tp = p['type'].to_s.strip
  sv = p['server'].to_s.strip
  pt = p['port'].to_i
  pts = p['ports'].to_s.strip
  sni = (p['servername'] || p['sni'] || '').to_s.strip
  ws_h = (p['ws-opts'].is_a?(Hash) && p['ws-opts']['headers'].is_a?(Hash)) ? (p['ws-opts']['headers']['Host'] || p['ws-opts']['headers']['host']) : nil
  xh_h = p['xhttp-opts'].is_a?(Hash) ? p['xhttp-opts']['host'] : nil
  hst = (ws_h || xh_h || '').to_s.strip
  next if nm.empty? || tp.empty? || sv.empty? || pt <= 0 || pt > 65535
  puts [nm, tp, sv, pt, pts, sni, hst].join("\t")
end
"""
            _sh("准备检查工具", "cat > /tmp/rp_validate_sub.rb", timeout=20, stdin_data=ruby_validator)

            def _validate():
                """检查刚拿到的内容是不是真的节点配置；返回 (节点行, 失败说明)。"""
                v_rc, v_out, v_err = _sh("检查节点配置", "ruby -E UTF-8 /tmp/rp_validate_sub.rb", timeout=45)
                if v_rc == 0 and v_out.strip():
                    return v_out, ""
                msgs = [ln[8:].strip() for ln in (v_err or "").splitlines() if ln.startswith("ERR_MSG:")]
                rest = (v_err or v_out or "").strip().splitlines()
                return "", (msgs[-1] if msgs else (rest[0][:200] if rest else "订阅配置中未解析到可用节点"))

            if raw_yaml:
                self._set_sub_task(True, 26, "正在上传自定义 Clash 节点配置...")
                _sh("上传节点配置", "rm -f /tmp/rp_sub_raw.dat /tmp/rp_sub.hdr && cat > /tmp/rp_sub_raw.dat",
                    timeout=30, stdin_data=raw_yaml.encode("utf-8"))
                self._set_sub_task(True, 45, "正在检查节点配置...")
                v_out, bad = _validate()
                if bad:
                    raise SubUpdateError(bad)
            else:
                if not target_url or not re.match(r"^https?://\S+$", target_url, re.I):
                    raise SubUpdateError("请填写有效的在线订阅链接（以 http:// 或 https:// 开头）")
                try:
                    v_out, self_meta = self._download_sub(target_url, ua, _sh, _validate)
                except SubUpdateError as ex:
                    if not str(ex).startswith("新节点下载失败") or _online(1):
                        raise
                    raise SubUpdateError("设备当前没有网络，无法下载新节点，原有节点未变更。"
                                         "可先切换到其他节点，或到“修复中心”恢复线路后再更新；"
                                         "也可改用“粘贴 Clash 配置”直接更换节点，不用下载订阅") from None
                if self_meta:
                    self._sub_meta = self_meta
            self._set_sub_task(True, 45, "节点配置已获取，正在处理...")

            new_proxies = []
            seen_names = set()
            for row in v_out.splitlines():
                cols = row.split("\t")
                if len(cols) < 4:
                    continue
                nm = cols[0].strip()
                if not nm or nm in seen_names:
                    continue
                seen_names.add(nm)
                new_proxies.append({
                    "name": nm,
                    "type": cols[1].strip(),
                    "server": cols[2].strip(),
                    "port": int(cols[3].strip()),
                    "ports": cols[4].strip() if len(cols) > 4 else "",
                    "sni": cols[5].strip() if len(cols) > 5 else "",
                    "host": cols[6].strip() if len(cols) > 6 else "",
                })
            if not new_proxies:
                err = "订阅配置中未解析到可用节点"
                self._set_sub_task(False, 0, "", ok=False, error=err)
                return {"ok": False, "error": err}

            q_cfg = shlex.quote(cfg_path)
            clean_cmd = ("rm -f /tmp/rp_sub_raw.dat /tmp/rp_sub_new.yaml /tmp/rp_sub.hdr /tmp/rp_validate_sub.rb "
                         "/tmp/rp_nodes_new.list /tmp/rp_policy_test.yaml /tmp/rp_seal.rc; rm -rf /tmp/rp_back")
            cfg_dir = shlex.quote(os.path.dirname(cfg_path) or "/etc/openclash/config")
            cfg_stem = shlex.quote(os.path.splitext(os.path.basename(cfg_path))[0] or "sub")
            runtime_cfg = shlex.quote("/etc/openclash/" + os.path.basename(cfg_path))
            was_online = restarted = False

            def _unlock_run(ops):
                """改受保护的文件；返回 (返回码, 说明)。"""
                if creds.get("key_path"):
                    rc, o, e = router.run(
                        f"touch /tmp/guard-seal.unlocked && {' && '.join(ops)} && /usr/sbin/guard-seal seal >/dev/null; rc=$?; rm -f /tmp/guard-seal.unlocked; exit $rc",
                        timeout=30,
                    )
                else:
                    rc, o, e = router.run(f"/usr/sbin/guard-unlock -c {shlex.quote(' && '.join(ops))}",
                                          timeout=30, stdin_data=root_pw + "\n")
                return rc, (e or o).strip()

            def _seal(exp, sub_file, nodes_file, url):
                """把节点写进硬件加密仓；成功返回空，失败返回原因。"""
                cert = _sign_hw_cert_if_available(hwid_hex, exp) if hwid_hex else "MIGRATE"
                url_arg = f" {shlex.quote(url)}" if url else ""
                seal_sh = (
                    "trap '' HUP; rm -f /tmp/rp_seal.rc; touch /tmp/guard-seal.unlocked && "
                    f"printf 'EXPECTED=%s\\n' {shlex.quote(exp)} > /etc/openclash/custom/expected.conf && "
                    f"/usr/sbin/gl-core seal {shlex.quote(exp)} {shlex.quote(cert)} {sub_file} {nodes_file}{url_arg} && "
                    "/usr/sbin/guard-seal seal >/dev/null; RC=$?; rm -f /tmp/guard-seal.unlocked; echo $RC > /tmp/rp_seal.rc; exit $RC"
                )
                try:
                    u_rc, u_out, u_err = router.run(seal_sh, timeout=75)
                except Exception as ex:
                    # 连接断了不代表没存好：设备上会继续做完，回头看结果，不重复写
                    print(f"[sub] 保存节点时连接中断：{type(ex).__name__}，等待设备上的结果")
                    u_rc, u_out, u_err = 255, "", _plain_reason(ex)
                    for _ in range(12):
                        time.sleep(3.0)
                        _, rc_txt, _ = _sh("确认节点保存状态", "cat /tmp/rp_seal.rc 2>/dev/null", timeout=10, tries=1, soft=True)
                        if rc_txt.strip().isdigit():
                            u_rc, u_err = int(rc_txt.strip()), "设备保存失败"
                            break
                return "" if u_rc == 0 else ((u_err or u_out).strip() or "设备未返回原因")

            def _backup():
                """切换前留一份现在的节点，换不成时用来恢复。"""
                nonlocal was_online
                self._set_sub_task(True, 70, "正在备份当前节点...")
                was_online = _online()
                files = [("sub.yaml", "/etc/openclash/config/sub.yaml" if has_vault else cfg_path)]
                if has_vault:
                    files.append(("nodes.list", "/etc/openclash/config/.nodes.list"))
                elif is_guardline:
                    files += [("nodes.list", "/etc/openclash/custom/mainland-nodes.list"),
                              ("ipguard.sh", "/etc/openclash/custom/ipguard.sh")]
                _, b_out, _ = _sh(
                    "备份当前节点",
                    "umask 077; rm -rf /tmp/rp_back; mkdir -p /tmp/rp_back && "
                    + " && ".join(f"[ -s {shlex.quote(src)} ] && cp -p {shlex.quote(src)} /tmp/rp_back/{name}" for name, src in files)
                    + " && echo BACKUP_OK",
                    timeout=15,
                )
                if "BACKUP_OK" in b_out and (cur_expected or not has_vault):
                    return _undo
                if was_online:  # 现在能上网却留不下备份，就不冒险换
                    raise SubUpdateError("当前节点备份失败，原有节点未变更，请稍后重新更新")
                return None

            def _restore_files():
                if has_vault:
                    bad = _seal(cur_expected, "/tmp/rp_back/sub.yaml", "/tmp/rp_back/nodes.list", cur_url)
                    if bad:
                        raise SubUpdateError(bad)
                    return
                if is_guardline:
                    rc, bad = _unlock_run(["cp -p /tmp/rp_back/nodes.list /etc/openclash/custom/mainland-nodes.list",
                                           "cp -p /tmp/rp_back/ipguard.sh /etc/openclash/custom/ipguard.sh"])
                    if rc != 0:
                        raise SubUpdateError(bad or "保护规则恢复失败")
                back = [f"cp -p /tmp/rp_back/sub.yaml {q_cfg} || exit 1"]
                if not raw_yaml and target_url != cur_url:
                    back.append(f"uci set openclash.@config_subscribe[0].address={shlex.quote(cur_url)}" if cur_url
                                else "uci -q delete openclash.@config_subscribe[0].address")
                    if meta_kv.get("sub_ua"):
                        back.append(f"uci set openclash.@config_subscribe[0].sub_ua={shlex.quote(meta_kv['sub_ua'])}")
                    back.append("uci commit openclash")
                rc, _, bad = _sh("恢复原有节点", "; ".join(back), timeout=15)
                if rc != 0:
                    raise SubUpdateError(bad.strip() or "节点文件恢复失败")

            def _undo():
                """新节点没换成：恢复切换前的节点。返回接在失败原因后面的说明。"""
                try:
                    self._set_sub_task(True, 95, "新节点未能启用，正在恢复原有节点...")
                    _sh("连接设备", "true", timeout=10, tries=5)
                    _restore_files()
                    if not restarted:
                        _sh("清理临时文件", clean_cmd, timeout=10, tries=1, soft=True)
                        return "。原有节点未变更"
                    ok = _restart(96, "正在用原有节点重启代理程序...")
                    if ok:
                        self._set_sub_task(True, 98, "已恢复原有节点，正在核对网络...")
                        ok = _check_gate(98)[0] == "open" if is_guardline else _online(6)
                    _sh("清理临时文件", clean_cmd, timeout=10, tries=1, soft=True)
                    print(f"[sub] 已恢复原有节点，网络{'正常' if ok else '尚未连通'}")
                    if ok:
                        return "。已自动恢复原有节点，网络正常"
                    return "。已恢复原有节点，线路正在重新连接，通常一至两分钟恢复；如仍未恢复，请到“修复中心”检查"
                except Exception as ex:
                    print(f"[sub] 恢复原有节点失败：{re.sub(r'https?://[^ ]+', '<链接>', str(ex))[:200]}")
                    return "。恢复原有节点未成功，请到“修复中心”检查线路"
                finally:
                    self._force.set()

            def _restart(pct, step):
                """重启代理程序并等新进程就绪；两分钟内没起来返回 False。"""
                nonlocal restarted
                self._set_sub_task(True, pct, step)
                _, old_pid_out, _ = _sh("查看代理程序", "pidof clash clash_meta mihomo 2>/dev/null || true", timeout=12)
                old_pid = old_pid_out.strip()
                restart_cmds = []
                if is_guardline:
                    restart_cmds += [
                        "/etc/openclash/custom/mainland-guard.sh >/dev/null 2>&1 || true",
                        "/etc/openclash/custom/mainland-route-guard.sh >/dev/null 2>&1 || true",
                        f"rm -f {runtime_cfg} /tmp/ipguard.locked /tmp/ipguard.none",
                    ]
                again = "( /etc/init.d/openclash restart </dev/null >/dev/null 2>&1 & )"
                restart_cmds.append(again)
                restarted = True
                _sh("重启代理程序", "trap '' HUP; " + "; ".join(restart_cmds), timeout=60, soft=True, tries=1)

                # 性能弱的设备重启要一分钟左右。必须看到换了新进程才算数，否则跑的还是旧节点
                time.sleep(3.0)
                retried = False
                t0 = time.monotonic()
                while time.monotonic() - t0 < 120:
                    elapsed = time.monotonic() - t0
                    _, chk_out, _ = _sh(
                        "等待代理程序启动",
                        CLASH_API + 'NP=$(pidof clash clash_meta mihomo 2>/dev/null); echo "PID=$NP"; [ -n "$NP" ] && capi /version',
                        timeout=12, tries=1, soft=True,
                    )
                    lines = chk_out.strip().splitlines()
                    cur_pid = lines[0][4:].strip() if lines and lines[0].startswith("PID=") else ""
                    alive = bool(cur_pid) and "version" in "\n".join(lines[1:])
                    if alive and cur_pid != old_pid:
                        return True
                    if not retried and lines and ((cur_pid == old_pid and elapsed >= 25) or elapsed >= 60):
                        retried = True
                        self._set_sub_task(True, pct, "代理程序重启未完成，正在重试...")
                        _sh("再次重启代理程序", again, timeout=15, tries=1, soft=True)
                    time.sleep(1.6)
                return False

            def _check_gate(pct):
                """核对出口保护是否放行；返回 (状态, 实测出口, 保护编号)。"""
                gate_state, verified_ip, seal_gen = "closed", "", ""
                for _ in range(3):
                    _, g_out, _ = _sh(
                        "核对出口",
                        "/etc/openclash/custom/ipguard.sh >/dev/null 2>&1; "
                        "echo GATE=$([ -f /tmp/ipguard.open ] && echo open || echo closed); "
                        "cat /tmp/ipguard.last 2>/dev/null; echo; cat /etc/guard-seal/CURRENT 2>/dev/null",
                        timeout=40, tries=1, soft=True,
                    )
                    glines = [x.strip() for x in g_out.splitlines() if x.strip()]
                    gate_state = "open" if any(x == "GATE=open" for x in glines) else "closed"
                    for gl in glines:
                        m_ip = re.search(r"\bip=([^\s]+)", gl)
                        if m_ip:
                            pts = [z for z in m_ip.group(1).split("/") if z and z != "none" and z != "-"]
                            if pts:
                                verified_ip = pts[0]
                        if re.match(r"^\d{8}-\d{6}$", gl):
                            seal_gen = gl
                    if gate_state == "open":
                        _sh("保存配置", "[ -x /usr/sbin/guardline-heal ] && ( /usr/sbin/guardline-heal snapshot </dev/null >/dev/null 2>&1 & ) || true", timeout=10, tries=1, soft=True)
                        break
                    time.sleep(2.0)

                # 内核刚重启时隧道常常还没建好：交给路由器自愈的快速恢复（清连接、补接管规则、反复核对），最多再等 60 秒
                if gate_state != "open":
                    _, h_out, _ = _sh(
                        "恢复线路",
                        "if [ -x /usr/sbin/guardline-heal ]; then start-stop-daemon -S -b -m -p /tmp/guardline-netup.pid "
                        "-x /usr/sbin/guardline-heal -- netup force >/dev/null 2>&1; echo HEAL; fi",
                        timeout=15, soft=True,
                    )
                    if "HEAL" in h_out:
                        self._set_sub_task(True, pct, "正在等待线路连通并核对出口（最多 1 分钟）...")
                        t_w = time.monotonic()
                        while time.monotonic() - t_w < 60:
                            time.sleep(3.0)
                            _, g2, _ = _sh(
                                "等待线路恢复",
                                "echo GATE=$([ -f /tmp/ipguard.open ] && echo open || echo closed); cat /tmp/ipguard.last 2>/dev/null",
                                timeout=12, tries=1, soft=True,
                            )
                            if "GATE=open" in g2:
                                gate_state = "open"
                                m_ip = re.search(r"\bip=([^\s/]+)", g2)
                                if m_ip and m_ip.group(1) not in ("none", "-"):
                                    verified_ip = m_ip.group(1)
                                break
                return gate_state, verified_ip, seal_gen

            if is_guardline:
                self._set_sub_task(True, 62, f"正在解析域名并同步设备白名单（共 {len(new_proxies)} 个节点）...")
                if not has_vault and not root_pw and not (creds.get("key_path") or ""):
                    err = "缺少管理员凭据，无法同步保护规则，请重新登录设备"
                    self._set_sub_task(False, 0, "", ok=False, error=err)
                    return {"ok": False, "error": err}

                def _resolve_domain(dom: str) -> str:
                    ip = _embedded_ipv4(dom)
                    if ip:
                        return ip
                    enc_d = urllib.parse.quote(dom, safe="")
                    asks = [f'capi "/dns/query?name={enc_d}&type=A"'] + [
                        f'curl -fsS -k --connect-timeout 4 -m 7 "{u}{enc_d}" 2>/dev/null' for u in DOH_URLS
                    ]
                    for ask in asks:
                        _, d_out, _ = _sh("查询节点地址", CLASH_API + ask, timeout=15, tries=1, soft=True)
                        ip = _doh_answer_ip(d_out)
                        if ip:
                            return ip
                    return resolve_real_ipv4(dom)

                try:
                    nodes_txt = build_guardline_nodes_list(new_proxies, old_proxy_names, old_nodes_lines, _resolve_domain)
                except Exception as e:
                    err = str(e)
                    self._set_sub_task(False, 0, "", ok=False, error=err)
                    return {"ok": False, "error": err}

                _sh("上传节点清单", "cat > /tmp/rp_nodes_new.list", timeout=20, stdin_data=nodes_txt)

                # 节点、链接、出口都没变，而且现在就是通的：不用重启代理，免得白白断网
                if (has_vault and not raw_yaml and not auto_detect_ip and target_url == cur_url
                        and target_expected == cur_expected):
                    _, same_out, _ = _sh(
                        "对比新旧节点",
                        CLASH_API + f"{{ cmp -s /tmp/rp_sub_new.yaml {q_cfg} || ruby -E UTF-8 -ryaml -e "
                        "'a, b = ARGV.map { |f| YAML.load_file(f, aliases: true) }; exit(a.is_a?(Hash) && a == b ? 0 : 1)' "
                        f"/tmp/rp_sub_new.yaml {q_cfg} 2>/dev/null; }} && "
                        "cmp -s /tmp/rp_nodes_new.list /etc/openclash/config/.nodes.list && "
                        "[ -f /tmp/ipguard.open ] && capi /version | grep -q version && echo SAME",
                        timeout=30, tries=1, soft=True,
                    )
                    if "SAME" in same_out:
                        self._set_sub_task(True, 88, "节点已是最新，正在测速...")
                        self.test_proxy_delays()
                        _sh("清理临时文件", clean_cmd, timeout=10, tries=1, soft=True)
                        self._force.set()
                        summary = f"节点已是最新，共 {len(new_proxies)} 个"
                        self._set_sub_task(False, 100, summary, ok=True, summary=summary)
                        return {"ok": True, "node_count": len(new_proxies), "gate": "open",
                                "exit_ip": cur_expected, "seal_gen": "", "summary": summary, "unchanged": True}

                if has_vault:
                    eff_exp = target_expected or cur_expected
                    if not eff_exp:
                        err = "请先填写预期出口 IP"
                        self._set_sub_task(False, 0, "", ok=False, error=err)
                        return {"ok": False, "error": err}
                    # 先干跑策略预检，通过后再写入硬件加密仓（兼容旧版未读 GL_NODES_FILE 的固件：临时替换 RAM .nodes.list 并立即还原）
                    p_rc, p_out2, p_err2 = _sh(
                        "检查新节点是否符合保护规则",
                        "trap '' HUP; cp /tmp/rp_sub_new.yaml /tmp/rp_policy_test.yaml && "
                        "HAD_RN=0; [ -f /etc/openclash/config/.nodes.list ] && { cp -pf /etc/openclash/config/.nodes.list /tmp/rp_nodes_ram.bak && cp -f /tmp/rp_nodes_new.list /etc/openclash/config/.nodes.list && HAD_RN=1; }; "
                        "GL_NODES_FILE=/tmp/rp_nodes_new.list /etc/openclash/custom/mainland-policy.rb /tmp/rp_policy_test.yaml; RC=$?; "
                        "[ \"$HAD_RN\" = 1 ] && mv -f /tmp/rp_nodes_ram.bak /etc/openclash/config/.nodes.list; "
                        "rm -f /tmp/rp_policy_test.yaml /tmp/rp_nodes_ram.bak; exit $RC",
                        timeout=60, tries=1,
                    )
                    if p_rc != 0:
                        err = f"保护规则检查未通过，原配置未变更：{(p_err2 or p_out2).strip()}"
                        self._set_sub_task(False, 0, "", ok=False, error=err)
                        return {"ok": False, "error": err}

                    undo = _backup()
                    bad = _seal(eff_exp, "/tmp/rp_sub_new.yaml", "/tmp/rp_nodes_new.list",
                                target_url if (not raw_yaml and target_url) else cur_url)
                    if bad:
                        raise SubUpdateError(f"新节点保存失败：{bad}")
                    target_expected = eff_exp
                else:
                    undo = _backup()
                    prep_cmds = [
                        f"mkdir -p {cfg_dir}",
                        f"cp /tmp/rp_sub_new.yaml {q_cfg} && chmod 600 {q_cfg}",
                    ]
                    if not raw_yaml and target_url:
                        prep_cmds += [
                            "uci -q get openclash.@config_subscribe[0] >/dev/null || uci add openclash config_subscribe >/dev/null",
                            "uci set openclash.@config_subscribe[0].enabled='1'",
                            f"uci set openclash.@config_subscribe[0].name={cfg_stem}",
                            f"uci set openclash.@config_subscribe[0].sub_ua={shlex.quote(ua)}",
                            f"uci set openclash.@config_subscribe[0].address={shlex.quote(target_url)}",
                            f"uci set openclash.config.config_path={q_cfg}",
                            "uci commit openclash",
                        ]
                    router.run("; ".join(prep_cmds), timeout=15)

                    unlock_ops = [
                        "cp /tmp/rp_nodes_new.list /etc/openclash/custom/mainland-nodes.list",
                        "chmod 644 /etc/openclash/custom/mainland-nodes.list",
                    ]
                    if target_expected and target_expected != cur_expected:
                        unlock_ops.append(f"sed -i 's/^EXPECTED=.*/EXPECTED={target_expected}/' /etc/openclash/custom/ipguard.sh")

                    u_rc, bad = _unlock_run(unlock_ops)
                    if u_rc != 0:
                        raise SubUpdateError(f"保护规则同步失败：{bad}")

                    p_rc, p_out2, p_err2 = router.run(
                        f"cp {q_cfg} /tmp/rp_policy_test.yaml && /etc/openclash/custom/mainland-policy.rb /tmp/rp_policy_test.yaml && rm -f /tmp/rp_policy_test.yaml",
                        timeout=25,
                    )
                    if p_rc != 0:
                        raise SubUpdateError(f"保护规则检查未通过：{(p_err2 or p_out2).strip()}")
            else:
                self._set_sub_task(True, 62, f"正在写入订阅配置（共 {len(new_proxies)} 个节点）...")
                undo = _backup()
                std_cmds = [
                    f"mkdir -p {cfg_dir}",
                    f"cp /tmp/rp_sub_new.yaml {q_cfg} && chmod 600 {q_cfg}",
                ]
                if not raw_yaml and target_url:
                    std_cmds += [
                        "uci -q get openclash.@config_subscribe[0] >/dev/null || uci add openclash config_subscribe >/dev/null",
                        "uci set openclash.@config_subscribe[0].enabled='1'",
                        f"uci set openclash.@config_subscribe[0].name={cfg_stem}",
                        f"uci set openclash.@config_subscribe[0].sub_ua={shlex.quote(ua)}",
                        f"uci set openclash.@config_subscribe[0].address={shlex.quote(target_url)}",
                        f"uci set openclash.config.config_path={q_cfg}",
                        "uci commit openclash",
                    ]
                router.run("; ".join(std_cmds), timeout=15)

            if not was_online:
                undo = None  # 更新前就没网，旧节点本来也不通，恢复没有意义
            if not _restart(76, "正在切换到新节点并重启代理程序..."):
                self._force.set()
                raise SubUpdateError("新节点启动超时" if undo else
                                     "新节点已保存，但代理程序未能在两分钟内完成重启。请稍候检查网络，如仍未恢复请重启设备")

            self._set_sub_task(True, 88, "正在测速择优并核验出口...")
            self.test_proxy_delays()

            gate_state = "none"
            verified_ip = ""
            seal_gen = ""
            if is_guardline:
                if auto_detect_ip:
                    det_cmd = r"""
U=$(uci -q get openclash.@authentication[0].username)
P=$(uci -q get openclash.@authentication[0].password)
PORT=$(uci -q get openclash.config.mixed_port); PORT=${PORT:-7893}
if [ -n "$U" ]; then PX="http://$U:$P@127.0.0.1:$PORT"; else PX="http://127.0.0.1:$PORT"; fi
PD=/tmp/rp_autodet_ip; rm -rf "$PD"; mkdir -p "$PD"
p1() { r=$(curl -s -m 8 -x "$PX" "$2" 2>/dev/null); case "$2" in */trace) r=$(echo "$r" | sed -n 's/^ip=//p') ;; esac; echo "$r" | tr -d ' \r\n' > "$PD/$1"; }
p1 1 https://checkip.amazonaws.com &
p1 2 https://ifconfig.me/ip &
p1 3 https://api.ipify.org &
p1 4 https://ipinfo.io/ip &
p1 5 https://one.one.one.one/cdn-cgi/trace &
wait
for i in 1 2 3 4 5; do cat "$PD/$i" 2>/dev/null; echo; done
rm -rf "$PD"
"""
                    _, det_out, _ = _sh("识别新出口", det_cmd, timeout=25, soft=True)
                    probed = [x.strip() for x in det_out.splitlines() if _is_valid_ipv4(x.strip(), public_only=True)]
                    if len(probed) >= 2 and len(set(probed)) == 1:
                        det_ip = probed[0]
                        if det_ip != target_expected:
                            if has_vault:
                                cert_det = _sign_hw_cert_if_available(hwid_hex, det_ip) if hwid_hex else "MIGRATE"
                                seal_u2 = f" {shlex.quote(target_url)}" if (not raw_yaml and target_url) else (f" {shlex.quote(cur_url)}" if cur_url else "")
                                router.run(
                                    f"printf 'EXPECTED=%s\\n' {shlex.quote(det_ip)} > /etc/openclash/custom/expected.conf && "
                                    f"/usr/sbin/gl-core seal {shlex.quote(det_ip)} {shlex.quote(cert_det)} /etc/openclash/config/sub.yaml /etc/openclash/config/.nodes.list{seal_u2} && "
                                    "touch /tmp/guard-seal.unlocked && /usr/sbin/guard-seal seal >/dev/null && rm -f /tmp/guard-seal.unlocked",
                                    timeout=25,
                                )
                            elif creds.get("key_path"):
                                router.run(
                                    f"touch /tmp/guard-seal.unlocked && sed -i 's/^EXPECTED=.*/EXPECTED={det_ip}/' /etc/openclash/custom/ipguard.sh && /usr/sbin/guard-seal seal >/dev/null; rm -f /tmp/guard-seal.unlocked",
                                    timeout=20,
                                )
                            else:
                                router.run(
                                    f"/usr/sbin/guard-unlock -c {shlex.quote(f'sed -i s/^EXPECTED=.*/EXPECTED={det_ip}/ /etc/openclash/custom/ipguard.sh')}",
                                    timeout=20,
                                    stdin_data=root_pw + "\n",
                                )
                            target_expected = det_ip
                    elif len(set(probed)) > 1:
                        err = f"多个检测点返回的出口 IP 不一致（{' / '.join(sorted(set(probed)))}）"
                        if undo:
                            raise SubUpdateError(err)
                        err += "，出口保护暂不放行"
                        router.run("/etc/openclash/custom/ipguard.sh || true", timeout=15)
                        self._force.set()
                        self._set_sub_task(False, 0, "", ok=False, error=err)
                        return {"ok": False, "error": err}

                gate_state, verified_ip, seal_gen = _check_gate(94)
            elif undo and not _online(6):
                raise SubUpdateError("新节点未能连通")

            if undo and is_guardline and gate_state != "open":
                if verified_ip and verified_ip != target_expected:
                    raise SubUpdateError(
                        f"新节点的出口 IP（{verified_ip}）与预期（{target_expected}）不一致。"
                        "如已更换出口，请展开“高级”，勾选“已更换出口，自动识别并更新”后重新更新")
                raise SubUpdateError("新节点未能连通")
            undo = None  # 新节点已经能用，后面的收尾出错也不再恢复旧的

            _sh(
                "清理临时文件",
                clean_cmd + "; [ -x /usr/sbin/rp-traffic-collect ] && /usr/sbin/rp-traffic-collect sync-ips >/dev/null 2>&1 || true",
                timeout=15, tries=1, soft=True,
            )
            self._force.set()

            if is_guardline and gate_state != "open":
                if verified_ip and verified_ip != target_expected:
                    msg = (
                        f"{len(new_proxies)} 个节点已更新，但当前出口 IP（{verified_ip}）与预期（{target_expected}）不一致，出口保护暂不放行。"
                        "如已更换出口，请展开“高级”，勾选“已更换出口，自动识别并更新”后重新更新"
                    )
                else:
                    msg = f"{len(new_proxies)} 个节点已更新，但新线路尚未连通，出口保护暂不放行。通常一至两分钟自动恢复，如仍未恢复请切换节点"
                self._set_sub_task(False, 100, "节点已同步，等待出口核验", ok=False, error=msg)
                return {"ok": False, "error": msg, "node_count": len(new_proxies), "gate": gate_state}

            # 新订阅已生效：马上刷新断电自愈的好配置快照，免得断电损坏时被恢复成旧订阅
            self._refresh_heal_snapshot()
            summary = (
                f"已成功同步 {len(new_proxies)} 个代理节点"
                + (" · " + f"出口 {verified_ip}".strip() + " 已放行" if gate_state == "open" else "")
            )
            self._set_sub_task(False, 100, summary, ok=True, summary=summary)
            return {
                "ok": True,
                "node_count": len(new_proxies),
                "gate": gate_state,
                "exit_ip": verified_ip or target_expected,
                "seal_gen": seal_gen,
                "summary": summary,
            }
        except SubUpdateError as e:
            err = str(e)
            if undo:
                err = err.rstrip("。") + undo()
            self._set_sub_task(False, 0, "", ok=False, error=err)
            return {"ok": False, "error": err}
        except Exception as e:
            print("[sub] " + re.sub(r"https?://\S+", "<链接>", traceback.format_exc()))
            err = f"更新未完成：{_plain_reason(e)}" + (undo() if undo else "，请稍后重新更新")
            self._set_sub_task(False, 0, "", ok=False, error=err)
            return {"ok": False, "error": err}
        finally:
            self._sub_lock.release()

    # ---------------------------------------------------------- 流量统计（代理 / 直连 / 总流量 · 时/天/月/季/年/自定义时间段）
    def _current_host(self) -> str:
        return (self._active_creds() or {}).get("host") or self._cfg.get("host") or self._default_gw

    def query_traffic(self, granularity: str = "day", start_dt: str = "", end_dt: str = "", preset: str = "", sync_now: bool = False) -> dict:
        host = self._current_host()
        if sync_now and self._router:
            self._sync_traffic_from_router(self._router, full=False)
        with self._lock:
            ld = (0, 0, 0, 0) if sync_now else self._live_traffic_delta()
        return self._traffic_store.query(
            host=host,
            granularity=granularity,
            start_dt_str=start_dt,
            end_dt_str=end_dt,
            preset=preset,
            live_delta=ld,
        )

    def export_traffic_csv(self, granularity: str = "day", start_dt: str = "", end_dt: str = "", preset: str = "") -> dict:
        data = self.query_traffic(granularity=granularity, start_dt=start_dt, end_dt=end_dt, preset=preset, sync_now=True)
        if not data.get("ok"):
            return {"ok": False, "error": data.get("error") or "查询失败"}
        desk = Path(os.path.expanduser("~")) / "Desktop"
        if not desk.exists():
            desk = APP_DIR
        ts_tag = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        gran_zh = {"5min": "5分钟", "hour": "按时", "day": "按天", "month": "按月", "quarter": "按季", "year": "按年"}.get(
            data.get("granularity", "day"), "按天"
        )
        out_file = desk / f"Guardline流量统计_{gran_zh}_{ts_tag}.csv"
        try:
            with open(out_file, "w", encoding="utf-8-sig", newline="") as fp:
                w = csv.writer(fp)
                w.writerow([
                    "统计周期",
                    "代理下载(字节)", "代理上传(字节)", "代理总计(字节)",
                    "直连下载(字节)", "直连上传(字节)", "直连总计(字节)",
                    "总下载(字节)", "总上传(字节)", "总流量(字节)",
                    "代理占比(%)",
                ])
                for r in data.get("series") or []:
                    w.writerow([
                        r["full_label"],
                        r["proxy_down"], r["proxy_up"], r["proxy_total"],
                        r["direct_down"], r["direct_up"], r["direct_total"],
                        r["total_down"], r["total_up"], r["total"],
                        r["proxy_pct"],
                    ])
                sm = data.get("summary") or {}
                w.writerow([
                    f"合计 ({data.get('range_label', '')})",
                    sm.get("proxy_down", 0), sm.get("proxy_up", 0), sm.get("proxy_total", 0),
                    sm.get("direct_down", 0), sm.get("direct_up", 0), sm.get("direct_total", 0),
                    sm.get("total_down", 0), sm.get("total_up", 0), sm.get("grand_total", 0),
                    sm.get("proxy_pct", 0),
                ])
            return {"ok": True, "path": str(out_file)}
        except Exception as e:
            return {"ok": False, "error": f"导出 CSV 失败：{_net_err(e)}"}

    def clear_traffic_history(self) -> dict:
        host = self._current_host()
        if self._router:
            try:
                if self._use_glrpc:
                    self._router.run("GLRPC traffic_reset", timeout=10)
                else:
                    self._router.run("[ -x /usr/sbin/rp-traffic-collect ] && /usr/sbin/rp-traffic-collect reset", timeout=10)
            except Exception as e:
                return {"ok": False, "error": f"重置 Guardline 计数器失败：{_net_err(e)}"}
        self._traffic_store.clear_host(host)
        with self._lock:
            self._traffic_quick_cache = {}
            self._traffic_quick_ts = 0.0
            if self._fast:
                self._fast["nft_cnt"] = (0, 0, 0, 0)
                self._fast["rpt_prev"] = (0, 0, 0, 0)
        self._force.set()
        return {"ok": True}

    # ---------------------------------------------------------- 环境纯净度体检 / AP 热点管理 / 终端管控 / 故障自愈
    def run_security_audit(self) -> dict:
        if not self._router:
            return {"ok": False, "error": "尚未连接 Guardline"}
        audit_sh = r"""
U=$(uci -q get openclash.@authentication[0].username)
P=$(uci -q get openclash.@authentication[0].password)
PORT=$(uci -q get openclash.config.mixed_port); PORT=${PORT:-7893}
if [ -n "$U" ]; then PX="http://$U:$P@127.0.0.1:$PORT"; else PX="http://127.0.0.1:$PORT"; fi
AD="/tmp/rp_audit_$$"
rm -rf "$AD" && mkdir -p "$AD"

curl -s -m 7 -x "$PX" "http://ip-api.com/json/?fields=status,country,countryCode,regionName,city,timezone,isp,org,as,mobile,proxy,hosting,query" > "$AD/ipapi" 2>/dev/null &
curl -s -m 7 -x "$PX" "https://ipinfo.io/json" > "$AD/ipinfo" 2>/dev/null &

p_ip() {
    r=$(curl -s -m 6 -x "$PX" "$2" 2>/dev/null)
    case "$2" in */trace) r=$(echo "$r" | sed -n 's/^ip=//p') ;; esac
    echo "$r" | tr -d ' \r\n' > "$AD/ip_$1"
}
p_ip 1 "https://checkip.amazonaws.com" &
p_ip 2 "https://ifconfig.me/ip" &
p_ip 3 "https://api.ipify.org" &
p_ip 4 "https://ipinfo.io/ip" &
p_ip 5 "https://one.one.one.one/cdn-cgi/trace" &

p_site() {
    res=$(curl -s -o /dev/null -m 8 -x "$PX" -A "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36" -w "%{http_code} %{time_starttransfer}" "$2" 2>/dev/null)
    case "$res" in
        000*|"")
            if [ -n "$3" ]; then
                res=$(curl -s -o /dev/null -m 7 -x "$PX" -A "Mozilla/5.0" -w "%{http_code} %{time_starttransfer}" "$3" 2>/dev/null)
            fi
            ;;
    esac
    [ -z "$res" ] && res="000 0"
    echo "$res" > "$AD/site_$1"
}
p_site claude "https://claude.ai" "https://api.anthropic.com" &
p_site chatgpt "https://chatgpt.com" "https://api.openai.com/v1/models" &
p_site google "https://www.google.com/generate_204" "" &
p_site tiktok "https://www.tiktok.com" "" &
p_site github "https://github.com" "" &
wait

echo "@@IPAPI"; cat "$AD/ipapi" 2>/dev/null; echo
echo "@@IPINFO"; cat "$AD/ipinfo" 2>/dev/null; echo
echo "@@PROBES"
for i in 1 2 3 4 5; do echo "$i=$(cat "$AD/ip_$i" 2>/dev/null)"; done
echo "@@SITES"
for s in claude chatgpt google tiktok github; do echo "$s=$(cat "$AD/site_$s" 2>/dev/null)"; done
echo "@@GUARDS"
echo "ipv6_off=$(cat /proc/sys/net/ipv6/conf/all/disable_ipv6 2>/dev/null)"
echo "gate=$(if [ ! -x /etc/openclash/custom/ipguard.sh ]; then echo none; elif [ -f /tmp/ipguard.open ]; then echo open; else echo closed; fi)"
echo "expected_ip=$(if [ -x /usr/sbin/gl-core ]; then /usr/sbin/gl-core expected 2>/dev/null; elif [ -f /etc/openclash/custom/expected.conf ]; then sed -n 's/^EXPECTED=//p' /etc/openclash/custom/expected.conf | head -n1; else sed -n 's/^EXPECTED=//p' /etc/openclash/custom/ipguard.sh 2>/dev/null | head -n1; fi)"
echo "webrtc=$(nft list chain inet mainland_guard MAINLAND_OUT 2>/dev/null | grep -c 'WEBRTC-STUN-GUARD')"
echo "dns_guard=$(nft list chain inet mainland_guard MAINLAND_OUT 2>/dev/null | grep -c 'DNSMASQ-EGRESS-GUARD')"
if [ -x /usr/sbin/guard-seal ]; then
    /usr/sbin/guard-seal status 2>/dev/null | sed 's/^/seal_/'
fi
echo "@@END"
rm -rf "$AD"
"""
        try:
            _, out, _ = self._router.run("GLRPC security_audit" if self._use_glrpc else audit_sh, timeout=22)
        except Exception as e:
            return {"ok": False, "error": f"健康检查超时或失败：{_net_err(e)}"}

        secs = split_sections(out)
        ipapi = _json(_one(secs, "IPAPI").strip(), {})
        ipinfo = _json(_one(secs, "IPINFO").strip(), {})

        probes = []
        for ln in _one(secs, "PROBES").splitlines():
            if "=" in ln:
                _, v = ln.split("=", 1)
                v = v.strip()
                if _is_valid_ipv4(v, public_only=True):
                    probes.append(v)

        gkv = {}
        for ln in _one(secs, "GUARDS").splitlines():
            if ":" in ln and ln.startswith("seal_"):
                k, v = ln.split(":", 1)
                gkv[k.strip()] = v.strip()
            elif "=" in ln:
                k, v = ln.split("=", 1)
                gkv[k.strip()] = v.strip()

        exit_ip = (
            ipapi.get("query")
            or ipinfo.get("ip")
            or (probes[0] if probes else "")
            or gkv.get("expected_ip", "")
        )
        asn_raw = ipapi.get("as") or ipinfo.get("org") or ""
        isp_name = ipapi.get("isp") or asn_raw
        country_code = (ipapi.get("countryCode") or ipinfo.get("country") or "").upper()
        country_name = ipapi.get("country") or country_code
        city = ipapi.get("city") or ipinfo.get("city") or ""
        region = ipapi.get("regionName") or ipinfo.get("region") or ""
        tz = ipapi.get("timezone") or ipinfo.get("timezone") or ""

        is_hosting = bool(ipapi.get("hosting", False))
        is_proxy_flag = bool(ipapi.get("proxy", False))
        is_mobile = bool(ipapi.get("mobile", False))
        has_ip_meta = bool(ipapi.get("status") == "success" or ipinfo.get("ip"))
        is_residential = bool(has_ip_meta and not is_hosting and not is_proxy_flag)

        unique_ips = sorted(set(probes))
        probes_consistent = len(probes) >= 3 and len(unique_ips) == 1
        ipv6_ok = gkv.get("ipv6_off") == "1"
        webrtc_ok = int(gkv.get("webrtc") or "0") > 0
        dns_ok = int(gkv.get("dns_guard") or "0") > 0
        seal_state = gkv.get("seal_state", "")
        seal_gen = gkv.get("seal_generation", "")
        gate_st = gkv.get("gate", "none")

        site_labels = [
            ("claude", "海外 AI 接口"),
            ("chatgpt", "ChatGPT / OpenAI"),
            ("google", "Google 搜索"),
            ("tiktok", "TikTok 国际版"),
            ("github", "GitHub"),
        ]
        raw_sites = {}
        for ln in _one(secs, "SITES").splitlines():
            if "=" in ln:
                k, v = ln.split("=", 1)
                raw_sites[k.strip()] = v.strip()

        platforms = []
        ok_sites = 0
        for skey, sname in site_labels:
            parts = (raw_sites.get(skey) or "000 0").split()
            code = parts[0] if parts else "000"
            try:
                ms = int(round(float(parts[1]) * 1000)) if len(parts) > 1 else 0
            except Exception:
                ms = 0
            ok = code != "000" and code.isdigit() and int(code) > 0
            if ok:
                ok_sites += 1
            platforms.append({"key": skey, "name": sname, "ok": ok, "code": code, "ms": ms if ok else None})

        guards = [
            {
                "name": "多源出口 IP 一致性",
                "ok": probes_consistent,
                "detail": f"{len(probes)}/5 检测点一致 ({exit_ip})" if probes_consistent else (f"返回 {' / '.join(unique_ips)}" if unique_ips else "检测点超时"),
            },
            {
                "name": "住宅 ISP 原生属性",
                "ok": is_residential,
                "detail": "原生家庭宽带 (非 IDC 机房 / 非公开代理)" if is_residential else ("检测到机房托管或代理标记" if has_ip_meta else "待获取 ASN 信息"),
            },
            {
                "name": "IPv6 单栈隔离保护",
                "ok": ipv6_ok,
                "detail": "内核已禁用 IPv6 栈" if ipv6_ok else "IPv6 未关闭，存在旁路风险",
            },
            {
                "name": "WebRTC / STUN 防泄露",
                "ok": webrtc_ok or gate_st == "none",
                "detail": "内核已拦截 STUN 3478/19302 端口" if webrtc_ok else "标准转发模式",
            },
            {
                "name": "DNS / DoH 解析保护",
                "ok": dns_ok or gate_st == "none",
                "detail": "DNS / DoH 保护生效" if dns_ok else "标准 DNS 分流",
            },
            {
                "name": "出口保护与规则锁定",
                "ok": (gate_st == "open" and seal_state == "locked") if seal_state else (gate_st != "closed"),
                "detail": f"出口已放行 · 规则已锁定" if (gate_st == "open" and seal_state == "locked") else f"出口保护状态：{gate_st}",
            },
        ]

        score = 0
        if probes_consistent:
            score += 25
        elif len(probes) >= 1 and len(unique_ips) == 1:
            score += 15
        if is_residential:
            score += 25
        elif has_ip_meta and not is_hosting:
            score += 14
        if ipv6_ok:
            score += 15
        if webrtc_ok:
            score += 10
        if dns_ok:
            score += 10
        score += int(round(15 * (ok_sites / max(1, len(site_labels)))))
        score = max(0, min(100, score))
        grade = "极佳 · 原生住宅网络环境" if score >= 90 else ("良好 · 安全可用" if score >= 75 else "提示 · 建议检查网络或节点")

        return {
            "ok": True,
            "checked_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "score": score,
            "grade": grade,
            "ip_info": {
                "ip": exit_ip or "—",
                "country": country_name or "—",
                "country_code": country_code or "—",
                "region": region,
                "city": city,
                "isp": isp_name or "—",
                "asn": asn_raw or "—",
                "timezone": tz or "—",
                "is_residential": is_residential,
                "is_hosting": is_hosting,
                "is_proxy": is_proxy_flag,
                "is_mobile": is_mobile,
            },
            "guards": guards,
            "platforms": platforms,
        }

    def update_ap_wifi(self, configs: list[dict], allow_all_off: bool = False) -> dict:
        if not self._router:
            return {"ok": False, "error": "尚未连接 Guardline"}
        if not isinstance(configs, list) or not configs:
            return {"ok": False, "error": "未收到有效的热点配置"}
        with self._lock:
            uci = dict((self._slow or {}).get("uci_wifi") or {})
        valid_ap_secs = {sec for sec, d in uci.items() if d.get(".type") == "wifi-iface" and d.get("mode") == "ap" and SECTION_RE.match(sec)}
        if not valid_ap_secs:
            return {"ok": False, "error": "未找到可编辑的 Guardline AP 热点配置段"}

        cmds = []
        any_enabled = False
        notes = []
        for item in configs:
            sec = str(item.get("section") or "").strip()
            if sec not in valid_ap_secs:
                return {"ok": False, "error": f"非法的热点配置段：{sec}"}
            en = bool(item.get("enabled", True))
            if en:
                any_enabled = True
            ssid = str(item.get("ssid") or "").strip()
            enc = str(item.get("encryption") or "psk2").strip()
            if enc not in ("psk2", "sae-mixed", "sae", "psk-mixed", "none"):
                enc = "psk2"
            key = str(item.get("key") or "")
            hid = "1" if item.get("hidden") else "0"

            if not (1 <= len(ssid.encode("utf-8")) <= 32):
                return {"ok": False, "error": f"Wi‑Fi 名称「{ssid}」长度需在 1～32 字节之间"}
            if enc != "none" and not ((8 <= len(key.encode("utf-8")) <= 63) or re.fullmatch(r"[0-9a-fA-F]{64}", key)):
                return {"ok": False, "error": f"热点「{ssid}」的 Wi‑Fi 密码需为 8～63 字节（中文每字 3 字节），或 64 位十六进制密钥"}

            radio = str((uci.get(sec) or {}).get("device") or "")
            r_uci = uci.get(radio) or {}
            is_5g = str(r_uci.get("band") or "") == "5g"
            if en and radio and SECTION_RE.match(radio):
                cmds.append(f"uci set wireless.{radio}.disabled='0'")
            cmds.append(f"uci set wireless.{sec}.ssid={shlex.quote(ssid)}")
            cmds.append(f"uci set wireless.{sec}.encryption={shlex.quote(enc)}")
            cmds.append(f"uci set wireless.{sec}.hidden='{hid}'")
            cmds.append(f"uci set wireless.{sec}.disabled='{'0' if en else '1'}'")
            if enc == "none":
                cmds.append(f"uci -q delete wireless.{sec}.key")
            else:
                cmds.append(f"uci set wireless.{sec}.key={shlex.quote(key)}")

            if "isolate" in item:
                if item.get("isolate"):
                    cmds.append(f"uci set wireless.{sec}.isolate='1'")
                else:
                    cmds.append(f"uci -q delete wireless.{sec}.isolate")

            if "roaming" in item:
                if item.get("roaming"):
                    cmds.append(f"uci set wireless.{sec}.ieee80211k='1'")
                else:
                    cmds.append(f"uci -q delete wireless.{sec}.ieee80211k")
            # 清理 wpad-basic-mbedtls 不支持的 802.11v WNM 参数，避免 hostapd 拒绝启动 AP
            cmds.append(f"uci -q delete wireless.{sec}.bss_transition")
            cmds.append(f"uci -q delete wireless.{sec}.wnm_sleep_mode")

            if radio and SECTION_RE.match(radio):
                ht = str(item.get("htmode") or "").strip().upper()
                ch = str(item.get("channel") or "").strip().lower()
                txp = str(item.get("txpower") or "").strip().lower()
                ctry = str(item.get("country") or "").strip().upper()

                valid_ht = (
                    {"HE20", "HE40", "HE80", "HE160", "VHT20", "VHT40", "VHT80", "VHT160", "HT20", "HT40"}
                    if is_5g else {"HE20", "HE40", "HT20", "HT40"}
                )
                if ht in valid_ht:
                    if is_5g and ht in ("HE160", "VHT160") and ch in ("144", "149", "153", "157", "161", "165"):
                        ch = "36"
                        notes.append("5G 160MHz 频宽不支持 149+ 信道，已自动匹配至 36 信道")
                    cmds.append(f"uci set wireless.{radio}.htmode='{ht}'")

                if ch:
                    if ch == "auto":
                        cmds.append(f"uci set wireless.{radio}.channel='auto'")
                        if is_5g:
                            cmds.append(f"uci set wireless.{radio}.acs_exclude_dfs='1'")
                    elif ch.isdigit():
                        ch_n = int(ch)
                        if (is_5g and ch_n in (36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144, 149, 153, 157, 161, 165)) or (not is_5g and 1 <= ch_n <= 13):
                            cmds.append(f"uci set wireless.{radio}.channel='{ch_n}'")

                if "txpower" in item:
                    if not txp or txp == "auto":
                        cmds.append(f"uci -q delete wireless.{radio}.txpower")
                    elif txp.isdigit() and 5 <= int(txp) <= 23:
                        cmds.append(f"uci set wireless.{radio}.txpower='{int(txp)}'")

                if ctry and re.match(r"^[A-Z]{2}$", ctry):
                    cmds.append(f"uci set wireless.{radio}.country='{ctry}'")

        if not any_enabled and not allow_all_off:
            return {"ok": False, "error": "请至少保留开启一个 Wi‑Fi 频段，或确认关闭全部无线发射"}

        if self._use_glrpc:
            try:
                refused = _glrpc_refused(self._router.run(
                    _glrpc_cmd("ap_update", {"configs": configs, "allow_all_off": bool(allow_all_off)}),
                    timeout=12,
                ))
                if refused:
                    return {"ok": False, "error": refused}
            except Exception:
                pass
            self._force.set()
            return {"ok": True, "note": "；".join(notes)}

        cmds.append("uci commit wireless")
        cmds.append("( sleep 1; wifi reload ) </dev/null >/dev/null 2>&1 &")
        try:
            self._router.run("; ".join(cmds), timeout=12)
        except Exception:
            pass
        self._force.set()
        return {"ok": True, "note": "；".join(notes)}

    def reload_wifi_service(self) -> dict:
        if not self._router:
            return {"ok": False, "error": "尚未连接 Guardline"}
        try:
            res = self._router.run("GLRPC wifi_reload" if self._use_glrpc else "( wifi reload ) </dev/null >/dev/null 2>&1 &", timeout=8)
            refused = _glrpc_refused(res) if self._use_glrpc else ""
            if refused:
                return {"ok": False, "error": refused}
        except Exception:
            pass
        self._force.set()
        return {"ok": True}

    def reload_dhcp_dns(self) -> dict:
        if not self._router:
            return {"ok": False, "error": "尚未连接 Guardline"}
        try:
            refused = _glrpc_refused(self._router.run(
                "GLRPC dhcp_reload" if self._use_glrpc else "(/etc/init.d/dnsmasq reload || /etc/init.d/dnsmasq restart) >/dev/null 2>&1 &",
                timeout=10,
            ))
            if self._use_glrpc and refused:
                return {"ok": False, "error": refused}
        except Exception as e:
            return {"ok": False, "error": f"重载 DHCP/DNS 失败：{_net_err(e)}"}
        self._force.set()
        return {"ok": True}

    def save_lan_dhcp_settings(self, dhcp_enabled: bool, dhcp_start: int, dhcp_limit: int, dhcp_lease: str, country: str = "") -> dict:
        if not self._router:
            return {"ok": False, "error": "尚未连接 Guardline"}
        try:
            st = int(dhcp_start)
            lim = int(dhcp_limit)
        except Exception:
            return {"ok": False, "error": "DHCP 起始地址与分配数量需为整数"}
        if not (2 <= st <= 250):
            return {"ok": False, "error": "DHCP 起始地址号需在 2～250 之间"}
        if not (5 <= lim <= 250) or (st + lim > 254):
            return {"ok": False, "error": f"DHCP 分配数量需在 5～{254 - st} 之间（避免超出网段上限 .254）"}
        lease = str(dhcp_lease or "12h").strip().lower()
        if not re.match(r"^\d+[mhd]$", lease):
            return {"ok": False, "error": "租期格式示例：2h、12h、24h、7d"}

        ctry = str(country or "").strip().upper()
        if self._use_glrpc:
            try:
                rc_d, out_d, err_d = self._router.run(
                    _glrpc_cmd("dhcp_save", {
                        "dhcp_enabled": bool(dhcp_enabled),
                        "dhcp_start": st,
                        "dhcp_limit": lim,
                        "dhcp_lease": lease,
                        "country": ctry,
                    }),
                    timeout=12,
                )
                if rc_d != 0:
                    return {"ok": False, "error": _glrpc_refused((rc_d, out_d, err_d)) or f"保存局域网设置失败：{(err_d or out_d).strip()}"}
            except Exception as e:
                return {"ok": False, "error": f"保存局域网设置失败：{_net_err(e)}"}
            self._force.set()
            return {"ok": True, "wifi_reloaded": "WIFI_RELOADED" in out_d}

        cmds = [
            f"uci set dhcp.lan.start='{st}'",
            f"uci set dhcp.lan.limit='{lim}'",
            f"uci set dhcp.lan.leasetime='{lease}'",
        ]
        if dhcp_enabled:
            cmds.append("uci -q delete dhcp.lan.ignore")
        else:
            cmds.append("uci set dhcp.lan.ignore='1'")
        cmds.append("uci commit dhcp")

        need_wifi_reload = False
        if ctry and re.match(r"^[A-Z]{2}$", ctry):
            with self._lock:
                uci_w = dict((self._slow or {}).get("uci_wifi") or {})
            for rname, rd in uci_w.items():
                if rd.get(".type") == "wifi-device" and SECTION_RE.match(rname):
                    if str(rd.get("country") or "").upper() != ctry:
                        need_wifi_reload = True
                    cmds.append(f"uci set wireless.{rname}.country='{ctry}'")
            cmds.append("uci commit wireless")

        cmds.append("(/etc/init.d/dnsmasq reload || /etc/init.d/dnsmasq restart) >/dev/null 2>&1 &")
        if need_wifi_reload:
            cmds.append("( sleep 1; wifi reload ) </dev/null >/dev/null 2>&1 &")

        try:
            self._router.run("; ".join(cmds), timeout=12)
        except Exception as e:
            return {"ok": False, "error": f"保存局域网设置失败：{_net_err(e)}"}
        self._force.set()
        return {"ok": True, "wifi_reloaded": need_wifi_reload}

    def set_wan_priority(self, prefer_kind: str) -> dict:
        if not self._router:
            return {"ok": False, "error": "尚未连接 Guardline"}
        if prefer_kind not in ("wired", "wifi"):
            return {"ok": False, "error": "不支持的线路类型"}
        if self._use_glrpc:
            cmd = _glrpc_cmd("wan_priority", {"prefer_kind": prefer_kind})
        elif prefer_kind == "wifi":
            cmd = (
                "uci -q get network.wwan >/dev/null || exit 2; "
                "uci set network.wwan.metric='5'; "
                "uci -q get network.wan >/dev/null && uci set network.wan.metric='25'; "
                "uci commit network; /etc/init.d/network reload >/dev/null 2>&1; "
                "[ -x /etc/openclash/custom/ipguard.sh ] && ( sleep 2; /etc/openclash/custom/ipguard.sh >/dev/null 2>&1 & ) || true"
            )
        else:
            cmd = (
                "uci -q get network.wan >/dev/null || exit 2; "
                "uci set network.wan.metric='10'; "
                "uci -q get network.wwan >/dev/null && uci set network.wwan.metric='30'; "
                "uci commit network; /etc/init.d/network reload >/dev/null 2>&1; "
                "[ -x /etc/openclash/custom/ipguard.sh ] && ( sleep 2; /etc/openclash/custom/ipguard.sh >/dev/null 2>&1 & ) || true"
            )
        try:
            res = self._router.run(cmd, timeout=15)
            if res[0] == 2:
                return {"ok": False, "error": "目标上网接口尚未配置"}
            refused = _glrpc_refused(res) if self._use_glrpc else ""
            if refused:
                return {"ok": False, "error": refused}
        except Exception as e:
            return {"ok": False, "error": f"切换优先线路失败：{_net_err(e)}"}
        self._force.set()
        return {"ok": True}

    def set_device_block(self, mac: str, block: bool) -> dict:
        if not self._router:
            return {"ok": False, "error": "尚未连接 Guardline"}
        mac = (mac or "").strip().lower()
        if not re.match(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$", mac):
            return {"ok": False, "error": "无效的设备 MAC 地址"}
        with self._lock:
            devs = self._devices() if (self._slow and self._fast) else []
            cur_blocked = set((self._slow or {}).get("rp_blocked") or set())
        target = next((d for d in devs if d["mac"] == mac), None)
        if block and target and target.get("me"):
            return {"ok": False, "error": "无法对当前操作面板的本机执行禁网"}

        if block:
            cur_blocked.add(mac)
        else:
            cur_blocked.discard(mac)
        body = "\n".join(sorted(cur_blocked)) + ("\n" if cur_blocked else "")
        try:
            if self._use_glrpc:
                res_b = self._router.run(_glrpc_cmd("dev_block", {"macs": sorted(cur_blocked)}), timeout=12)
                rc_b, _, err_b = res_b
                refused = _glrpc_refused(res_b)
                if refused:
                    return {"ok": False, "error": refused}
            else:
                self._traffic_collector_ready = False
                self._ensure_router_traffic_collector(self._router)
                rc_b, _, err_b = self._router.run(
                    "mkdir -p /etc/rp_traffic && cat > /etc/rp_traffic/blocked_macs.txt && /usr/sbin/rp-traffic-collect sync-devctl",
                    timeout=12,
                    stdin_data=body,
                )
            if rc_b != 0:
                return {"ok": False, "error": f"禁网规则设置失败：{(err_b or '').strip() or rc_b}"}
            with self._lock:
                if self._slow is not None:
                    self._slow["rp_blocked"] = set(cur_blocked)
        except Exception as e:
            return {"ok": False, "error": f"操作终端联网权限失败：{_net_err(e)}"}
        self._force.set()
        return {"ok": True, "blocked": bool(block)}

    def recheck_exit_gate(self) -> dict:
        if not self._router:
            return {"ok": False, "error": "尚未连接 Guardline"}
        try:
            if self._use_glrpc:
                _, out, _ = self._router.run("GLRPC gate_recheck", timeout=22)
            else:
                _, out, _ = self._router.run(
                    "if [ -x /etc/openclash/custom/ipguard.sh ]; then "
                    "  /etc/openclash/custom/ipguard.sh >/dev/null 2>&1; "
                    "  echo GATE=$([ -f /tmp/ipguard.open ] && echo open || echo closed); "
                    "  cat /tmp/ipguard.last 2>/dev/null; "
                    "else echo GATE=none; fi",
                    timeout=22,
                )
        except Exception as e:
            return {"ok": False, "error": f"发起出口检查失败：{_net_err(e)}"}
        gate = "none"
        exit_ip = ""
        expected = ""
        mismatch = False
        for ln in out.splitlines():
            ln = ln.strip()
            if ln.startswith("GATE="):
                gate = ln[5:].strip()
            if "ip=" in ln and "expected=" in ln:
                info = parse_fast("@@IPGUARD\n" + ln + "\n").get("ipguard") or {}
                exit_ip = info.get("exit_ip") or exit_ip
                expected = info.get("expected") or expected
                mismatch = bool(info.get("mismatch"))
        self._force.set()
        return {"ok": True, "gate": gate, "exit_ip": exit_ip, "expected": expected, "mismatch": mismatch}

    def _probe_exit_consensus(self) -> dict:
        """经代理并发 5 源探测出口 IP，并查询归属地；用于判断「采用新出口」是否安全（防止把真实 IP 泄露当成新出口）。"""
        det_cmd = r"""
U=$(uci -q get openclash.@authentication[0].username)
P=$(uci -q get openclash.@authentication[0].password)
PORT=$(uci -q get openclash.config.mixed_port); PORT=${PORT:-7893}
if [ -n "$U" ]; then PX="http://$U:$P@127.0.0.1:$PORT"; else PX="http://127.0.0.1:$PORT"; fi
PD=/tmp/rp_adopt_ip; rm -rf "$PD"; mkdir -p "$PD"
p1() { r=$(curl -s -m 8 -x "$PX" "$2" 2>/dev/null); case "$2" in */trace) r=$(echo "$r" | sed -n 's/^ip=//p') ;; esac; echo "$r" | tr -d ' \r\n' > "$PD/$1"; }
p1 1 https://checkip.amazonaws.com &
p1 2 https://ifconfig.me/ip &
p1 3 https://api.ipify.org &
p1 4 https://ipinfo.io/ip &
p1 5 https://one.one.one.one/cdn-cgi/trace &
curl -s -m 8 -x "$PX" "http://ip-api.com/json/?fields=status,country,countryCode,isp,org,as,hosting,proxy,query" > "$PD/geo" 2>/dev/null &
wait
echo "@@IPS"; for i in 1 2 3 4 5; do cat "$PD/$i" 2>/dev/null; echo; done
echo "@@GEO"; cat "$PD/geo" 2>/dev/null; echo
echo "@@EXP"; if [ -x /usr/sbin/gl-core ]; then /usr/sbin/gl-core expected 2>/dev/null; elif [ -f /etc/openclash/custom/expected.conf ]; then sed -n 's/^EXPECTED=//p' /etc/openclash/custom/expected.conf | head -n1; else sed -n 's/^EXPECTED=//p' /etc/openclash/custom/ipguard.sh 2>/dev/null | head -n1; fi
echo "@@HWID"; [ -x /usr/sbin/gl-core ] && /usr/sbin/gl-core hwid 2>/dev/null || true
echo "@@URL"; [ -x /usr/sbin/gl-core ] && /usr/sbin/gl-core get-url 2>/dev/null || true
echo "@@CAP"; if [ -x /usr/sbin/gl-core ] || { [ -x /usr/sbin/guard-unlock ] && [ -x /etc/openclash/custom/ipguard.sh ]; }; then echo ok; else echo no; fi
rm -rf "$PD"
"""
        _, out, _ = self._router.run(det_cmd, timeout=20)
        secs = split_sections(out)
        probed = [x.strip() for x in _one(secs, "IPS").splitlines() if _is_valid_ipv4(x.strip(), public_only=True)]
        geo = _json(_one(secs, "GEO").strip(), {}) or {}
        uniq = sorted(set(probed))
        ip = probed[0] if len(uniq) == 1 else ""
        cc = str(geo.get("countryCode") or "").upper()
        geo_ip = str(geo.get("query") or "")
        if ip and geo_ip and geo_ip != ip:
            cc = ""
        res = {
            "ip": ip,
            "probe_ips": uniq,
            "probes": len(probed),
            "consistent": bool(ip) and len(probed) >= 3,
            "country_code": cc,
            "country": geo.get("country") or "",
            "isp": geo.get("isp") or geo.get("org") or "",
            "hosting": bool(geo.get("hosting")),
            "expected": _one(secs, "EXP").strip(),
            "hwid": _one(secs, "HWID").strip(),
            "vault_url": _one(secs, "URL").strip(),
            "capable": _one(secs, "CAP").strip() == "ok",
        }
        if not res["capable"]:
            res["verdict"], res["reason"] = "unsupported", "当前设备未启用出口保护"
        elif len(uniq) > 1:
            res["verdict"], res["reason"] = "unsafe", f"多个检测点的出口不一致（{' / '.join(uniq)}），疑似分流异常"
        elif len(probed) < 3:
            res["verdict"], res["reason"] = "unsafe", f"仅 {len(probed)} 个检测点有返回，无法确认出口"
        elif cc in ("CN", ""):
            res["verdict"] = "unsafe"
            res["reason"] = ("出口归属地为中国大陆，疑似代理失效，真实 IP 可能泄露" if cc == "CN"
                             else "无法查询出口归属地，暂不自动采用")
        elif ip == res["expected"]:
            res["verdict"], res["reason"] = "same", "出口与预期一致"
        else:
            res["verdict"], res["reason"] = "safe", ""
        return res

    def inspect_exit_ip(self) -> dict:
        """只读：复核当前代理出口，供界面弹窗确认是否采用为门禁预期 IP。"""
        if not self._router:
            return {"ok": False, "error": "尚未连接 Guardline"}
        try:
            if self._use_glrpc:
                rc_i, out_i, err_i = self._run_glrpc_ext("exit_inspect", {}, timeout=25)
                r = _json((out_i or "").strip(), {})
                if rc_i != 0 or not isinstance(r, dict) or not r.get("ok"):
                    return {"ok": False, "error": (r.get("error") if isinstance(r, dict) else "") or (err_i or out_i or "出口复核失败").strip()}
                return r
            r = self._probe_exit_consensus()
            r.pop("hwid", None)
            r.pop("vault_url", None)
            r["ok"] = True
            return r
        except Exception as e:
            return {"ok": False, "error": f"出口复核失败：{_net_err(e)}"}

    def adopt_exit_ip(self, new_ip: str) -> dict:
        """用户或管理员确认后，经 5 源一致性 + 非大陆归属地复核，把门禁预期 IP 改为当前实测出口并重新封存放行。"""
        if not self._router:
            return {"ok": False, "error": "尚未连接 Guardline"}
        new_ip = (new_ip or "").strip()
        if not _is_exit_ipv4(new_ip):
            return {"ok": False, "error": "该出口 IP 不可用，请重新检测后重试"}
        if self._use_glrpc:
            try:
                rc_a, out_a, err_a = self._run_glrpc_ext("exit_adopt", {"new_ip": new_ip}, timeout=35)
                res = _json((out_a or "").strip(), {})
                self._force.set()
                try:
                    self._local.trigger_exit_check(force=True)
                    self._guard_wake.set()
                except Exception:
                    pass
                if rc_a != 0 or not isinstance(res, dict) or not res.get("ok"):
                    return {"ok": False, "error": (res.get("error") if isinstance(res, dict) else "") or (err_a or out_a or "采用新出口失败").strip()}
                return res
            except Exception as e:
                return {"ok": False, "error": f"采用新出口失败：{_net_err(e)}"}
        creds = self._active_creds() or {}
        root_pw = creds.get("pw") or ""
        try:
            chk = self._probe_exit_consensus()
            if chk["ip"] and chk["ip"] != new_ip:
                return {"ok": False, "error": f"复核出口为 {chk['ip']}，与待采用的 {new_ip} 不同，已取消"}
            if chk["verdict"] == "same":
                res = self.recheck_exit_gate()
                res.update(ok=True, adopted=new_ip, previous=chk["expected"], probes=chk["probes"])
                return res
            if chk["verdict"] != "safe":
                return {"ok": False, "error": chk["reason"] + "，出口保护暂不放行"}
            if chk["ip"] != new_ip:
                return {"ok": False, "error": f"复核出口为 {chk['ip']}，与待采用的 {new_ip} 不同，已取消"}
            cur_expected = chk["expected"]
            hwid_hex = chk.get("hwid", "")
            v_url = chk.get("vault_url", "")
            if hwid_hex:
                cert_new = _sign_hw_cert_if_available(hwid_hex, new_ip)
                u_arg = f" {shlex.quote(v_url)}" if v_url else ""
                u_rc, u_out, u_err = self._router.run(
                    f"printf 'EXPECTED=%s\\n' {shlex.quote(new_ip)} > /etc/openclash/custom/expected.conf && "
                    f"/usr/sbin/gl-core seal {shlex.quote(new_ip)} {shlex.quote(cert_new)} /etc/openclash/config/sub.yaml /etc/openclash/config/.nodes.list{u_arg} && "
                    "touch /tmp/guard-seal.unlocked && /usr/sbin/guard-seal seal >/dev/null && rm -f /tmp/guard-seal.unlocked",
                    timeout=25,
                )
            elif creds.get("key_path"):
                u_rc, u_out, u_err = self._router.run(
                    f"touch /tmp/guard-seal.unlocked && for f in /etc/openclash/custom/expected.conf /etc/openclash/custom/ipguard.sh; do [ ! -f $f ] || sed -i 's/^EXPECTED=.*/EXPECTED={new_ip}/' $f; done && /usr/sbin/guard-seal seal >/dev/null; rc=$?; rm -f /tmp/guard-seal.unlocked; exit $rc",
                    timeout=25,
                )
            else:
                u_rc, u_out, u_err = self._router.run(
                    f"/usr/sbin/guard-unlock -c {shlex.quote(f'sed -i s/^EXPECTED=.*/EXPECTED={new_ip}/ /etc/openclash/custom/ipguard.sh')}",
                    timeout=25,
                    stdin_data=root_pw + "\n",
                )
            if u_rc != 0:
                return {"ok": False, "error": f"保护规则修改失败：{(u_err or u_out).strip() or u_rc}"}
            res = self.recheck_exit_gate()
            if res.get("expected") and res["expected"] != new_ip:
                return {"ok": False, "error": f"设备仍在使用原出口 {res['expected']}，未切换至 {new_ip}，请稍后再试"}
            if res.get("gate") == "open":
                self._refresh_heal_snapshot()
            try:
                self._local.trigger_exit_check(force=True)
                self._guard_wake.set()
            except Exception:
                pass
            res.update(ok=True, adopted=new_ip, previous=cur_expected, probes=chk["probes"])
            return res
        except Exception as e:
            return {"ok": False, "error": f"采用新出口失败：{_net_err(e)}"}

    def _refresh_heal_snapshot(self) -> None:
        """修改订阅或出口后，让路由器断电自愈立刻保存一份新的好配置快照（它会先全面检查，有损坏就不保存）。"""
        if not self._router or self._use_glrpc:
            return
        try:
            self._router.run(
                "[ -x /usr/sbin/guardline-heal ] && ( /usr/sbin/guardline-heal snapshot </dev/null >/dev/null 2>&1 & ) ; true",
                timeout=8,
            )
        except Exception:
            pass

    def flush_clash_connections(self, conn_id: str = "") -> dict:
        if not self._router:
            return {"ok": False, "error": "尚未连接 Guardline"}
        cid = (conn_id or "").strip()
        if cid and not re.match(r"^[A-Za-z0-9_-]+$", cid):
            return {"ok": False, "error": "无效的连接 ID"}
        try:
            if self._use_glrpc:
                refused = _glrpc_refused(self._router.run(_glrpc_cmd("clash_flush", {"cid": cid}), timeout=10))
                if refused:
                    return {"ok": False, "error": refused}
            else:
                suffix = f"/{cid}" if cid else ""
                cmd = CLASH_API + f'\nc_alive && curl -s -m 6 -X DELETE -H "Authorization: Bearer $S" "http://127.0.0.1:${{P:-9090}}/connections{suffix}" >/dev/null 2>&1\n'
                self._router.run(cmd, timeout=10)
        except Exception as e:
            return {"ok": False, "error": f"断开连接失败：{_net_err(e)}"}
        self._force.set()
        return {"ok": True}

    def restart_openclash(self) -> dict:
        if not self._router:
            return {"ok": False, "error": "尚未连接 Guardline"}
        cmd = "GLRPC clash_restart" if self._use_glrpc else (
            "if [ -x /etc/init.d/openclash ]; then "
            "( /etc/init.d/openclash restart >/dev/null 2>&1; "
            "if [ -x /usr/sbin/guardline-heal ]; then start-stop-daemon -S -b -m -p /tmp/guardline-netup.pid -x /usr/sbin/guardline-heal -- netup force; "
            "else sleep 6; [ -x /etc/openclash/custom/ipguard.sh ] && /etc/openclash/custom/ipguard.sh >/dev/null 2>&1; fi ) </dev/null >/dev/null 2>&1 & "
            "echo ok; else echo missing; fi"
        )
        try:
            res = self._router.run(cmd, timeout=10)
            if "missing" in res[1]:
                return {"ok": False, "error": "当前 Guardline 未启用分流代理服务"}
            refused = _glrpc_refused(res) if self._use_glrpc else ""
            if refused:
                return {"ok": False, "error": refused}
        except Exception as e:
            return {"ok": False, "error": f"重启 OpenClash 失败：{_net_err(e)}"}
        self._force.set()
        return {"ok": True}

    def reboot_router(self) -> dict:
        if not self._router:
            return {"ok": False, "error": "尚未连接 Guardline"}
        cmd = "GLRPC reboot" if self._use_glrpc else (
            "[ -x /usr/sbin/rp-traffic-collect ] && /usr/sbin/rp-traffic-collect flush >/dev/null 2>&1 || true; "
            "sync; ( sleep 1; reboot ) </dev/null >/dev/null 2>&1 &"
        )
        try:
            res = self._router.run(cmd, timeout=8)
            refused = _glrpc_refused(res) if self._use_glrpc else ""
            if refused:
                return {"ok": False, "error": refused}
        except Exception:
            pass  # 设备开始重启时连接会断，这是正常的
        return {"ok": True}

    def reset_router_password(self, new_pw: str) -> dict:
        if self._role != "admin" or not self._router:
            return {"ok": False, "error": "仅管理员模式可重置设备管理密码"}
        pw = str(new_pw or "")
        if len(pw) < 6 or len(pw) > 64 or "\r" in pw or "\n" in pw:
            return {"ok": False, "error": "管理密码长度需为 6～64 位且不能含换行"}
        cmd = (
            "passwd root >/dev/null 2>&1 && "
            "{ [ -x /usr/sbin/gl-lockdown ] && /usr/sbin/gl-lockdown sync-pw >/dev/null 2>&1 || true; } && "
            "{ [ -x /usr/sbin/guardline-heal ] && /usr/sbin/guardline-heal snapshot >/dev/null 2>&1 || true; } && "
            "echo PW_RESET_OK"
        )
        try:
            rc, out, err = self._router.run(cmd, timeout=25, stdin_data=f"{pw}\n{pw}\n")
            if rc != 0 or "PW_RESET_OK" not in out:
                return {"ok": False, "error": f"密码写入未成功：{(err or out).strip()[:120]}"}
        except Exception as e:
            return {"ok": False, "error": f"重置密码失败：{_net_err(e)}"}
        return {"ok": True}

    # ---------------------------------------------------------- 本地设置
    def set_alias(self, mac, name):
        mac = (mac or "").lower()
        if not re.match(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$", mac):
            return False
        if (name or "").strip():
            self._cfg["aliases"][mac] = name.strip()[:40]
        else:
            self._cfg["aliases"].pop(mac, None)
        save_cfg(self._cfg)
        return True

    def set_topmost(self, v):
        self._cfg["topmost"] = bool(v)
        save_cfg(self._cfg)

    def set_close_to_tray(self, v):
        self._cfg["close_to_tray"] = bool(v)
        save_cfg(self._cfg)
        return self._cfg["close_to_tray"]

    def set_auto_connect_wifi(self, v):
        val = bool(v)
        self._cfg["auto_connect_wifi"] = val
        save_cfg(self._cfg)
        if val:
            self._auto_conn_fail_until.clear()
            self._auto_conn_last_ts = 0.0
            if time.monotonic() - self._wifi_scan_ts > 25.0:
                self._wifi_scan_ts = 0.0
            self._force.set()
            threading.Thread(target=self._maybe_auto_connect_wifi, daemon=True).start()
        return val

    def set_auto_start(self, v):
        applied = apply_autostart(bool(v))
        self._cfg["auto_start"] = bool(applied)
        save_cfg(self._cfg)
        return bool(applied)

    def set_alerts_enabled(self, v):
        self._cfg["alerts_enabled"] = bool(v)
        save_cfg(self._cfg)
        return self._cfg["alerts_enabled"]

    def set_panel_watchdog(self, v):
        self._cfg["panel_watchdog"] = bool(v)
        save_cfg(self._cfg)
        return self._cfg["panel_watchdog"]

    def set_privacy_mode(self, v):
        self._cfg["privacy_mode"] = bool(v)
        save_cfg(self._cfg)
        return self._cfg["privacy_mode"]

    def _follow_system_theme(self, force: bool = False) -> str:
        """外观选“跟随系统”时，电脑换了深浅色，面板几秒内跟着换。"""
        now = time.monotonic()
        if self._cfg.get("theme_mode") == "auto" and (force or now - self._theme_checked >= 2.5 or not self._theme_checked):
            self._theme_checked = now
            t = system_theme()
            if t != self._cfg.get("theme"):
                self._cfg["theme"] = t
                save_cfg(self._cfg)
                if self.on_theme_changed:
                    threading.Thread(target=self.on_theme_changed, name="theme-sync", daemon=True).start()
        return self._cfg.get("theme", "dark")

    def set_theme(self, t):
        if t in ("auto", "dark", "light"):
            self._cfg["theme_mode"] = t
            if t == "auto":
                self._follow_system_theme(force=True)
            else:
                self._cfg["theme"] = t
            save_cfg(self._cfg)
        return self._cfg.get("theme", "dark")

    def set_accent(self, a):
        if a in ("claude", "amber", "blue", "cyan", "emerald", "violet", "rose", "indigo", "custom"):
            self._cfg["accent"] = a
            save_cfg(self._cfg)
        return self._cfg.get("accent", "blue")

    def set_custom_theme(self, primary="", bg=""):
        p = str(primary or "").strip()
        b = str(bg or "").strip()
        if not re.match(r"^#[0-9a-fA-F]{6}$", p):
            p = (self._cfg.get("custom_theme") or {}).get("primary") or "#2f7cf6"
        if b and not re.match(r"^#[0-9a-fA-F]{6}$", b):
            b = ""
        ct = {"primary": p.lower(), "bg": b.lower()}
        self._cfg["custom_theme"] = ct
        self._cfg["accent"] = "custom"
        save_cfg(self._cfg)
        return ct

    def set_glass(self, flow=None, clear=None, rim=None):
        if flow is not None:
            self._cfg["glass_flow"] = bool(flow)
        if clear is not None:
            self._cfg["glass_clear"] = norm_glass_clear(clear)
        if rim is not None:
            self._cfg["glass_rim"] = bool(rim)
        save_cfg(self._cfg)
        return {"glass_flow": bool(self._cfg.get("glass_flow", True)), "glass_rim": bool(self._cfg.get("glass_rim", True)), "glass_clear": norm_glass_clear(self._cfg.get("glass_clear", 90))}

    def set_font_scale(self, sc):
        try:
            v = round(max(0.9, min(1.25, float(sc))), 2)
        except Exception:
            v = 1.0
        self._cfg["font_scale"] = v
        save_cfg(self._cfg)
        return v

    def set_nav_order(self, order):
        norm = norm_nav_order(order)
        self._cfg["nav_order"] = norm
        save_cfg(self._cfg)
        return norm

    def refresh(self):
        self._force.set()


# ================================================================== 界面桥接（pywebview）
def _pid_alive(pid: int) -> bool:
    """进程是否还在。直接问系统，不启动任何小程序。"""
    try:
        if IS_WIN:
            k = ctypes.windll.kernel32
            k.OpenProcess.restype = ctypes.c_void_p
            h = k.OpenProcess(0x00100000, False, int(pid))
            if not h:
                return False
            try:
                return k.WaitForSingleObject(ctypes.c_void_p(h), 0) == 0x102
            finally:
                k.CloseHandle(ctypes.c_void_p(h))
        # 刚退出还没回收的进程用 kill(0) 查仍算“在”，所以改查它的程序路径
        buf = ctypes.create_string_buffer(4096)
        return ctypes.CDLL("/usr/lib/libproc.dylib").proc_pidpath(int(pid), buf, 4096) > 0
    except Exception:
        return False


class Api:
    def __init__(self, backend):
        self._b = backend
        self._win = None
        self._max = False
        self._tray = None
        self._tray_refs = None
        self._force_quit = False
        self._tray_tip_shown = False
        self._woken_early = False
        self._core_live = (float("-inf"), (False, 0))
        self._core = None  # 内置 mihomo 代理内核（run_gui 启动后填入）
        self._core_err = "内置代理尚未启动"
        self._cage = GuardlineVM(
            HERE,
            APP_DIR,
            self._gui_call,
            egress_provider=self._build_cage_egress_state,
            egress_live=self._cage_egress_live,
            theme_provider=self._build_cage_theme_state,
        )
        self._cage._panel_front = self.restore_from_tray
        self._repair = RepairCenter(self, APP_DIR, HERE)
        self._repair.on_alert = lambda t, d: self.cage_notice(t, d + "可在“修复中心”处理。", True)
        self._b.repair_alert_fn = self._repair.alert
        self._portal = PortalCenter(self._b, self, APP_DIR,
                                    _deployment.root if _deployment else HERE, ICON,
                                    _deployment.net_portal_dev if _deployment else None)
        self._b.portal_fn = self._portal.ui
        self._geo_mem: dict = {}      # 每条线路自己的出口所在地
        self._geo_busy: dict = {}
        self._env_live: dict = {"vm": False, "br": False, "route": None}
        self._live_stop = threading.Event()
        self._b.live_fn = lambda: self._env_live
        self.cfg_recovered = bool(CFG_RECOVERED)
        self.version_text = "v3.4.11" if IS_MAC else "v3.4.9"
        self._hud = FloatHudController(
            gui_invoke=self._gui_call,
            get_state=self._build_hud_snapshot,
            on_user_close=self._on_hud_user_closed,
            on_toggle_expanded=self._on_hud_expanded_changed,
            on_save_pos=self._on_hud_pos_saved,
            on_open_panel_aiview=self._open_panel_to_aiview,
            on_run_probe_or_enable=self._on_hud_probe_or_enable,
        )
        self._hud.configure(
            expanded=bool(self._b._cfg.get("float_hud_expanded", False)),
            pos=self._b._cfg.get("float_hud_pos"),
        )
        def _theme_changed():
            self._hud.refresh_now()
            self._cage.sync_theme()

        self._b.on_theme_changed = _theme_changed
        try:
            self._b._isolation.bind_runtime_hooks(
                local_proxy_fn=self._get_local_core_proxy_info,
                on_region_change_fn=self._on_exit_region_changed,
            )
        except Exception:
            pass

    def _get_local_core_proxy_info(self) -> dict:
        core = self._core
        if core is None:
            return {"running": False, "mixed_port": 0, "mode": ""}
        try:
            st = core.status() if hasattr(core, "status") else {}
            if isinstance(st, dict):
                return {
                    "running": bool(st.get("running")),
                    "mixed_port": int(st.get("mixed_port") or st.get("port") or 7890),
                    "mode": str(st.get("mode") or ""),
                    "selected": str(st.get("selected") or st.get("now") or ""),
                }
        except Exception:
            pass
        return {"running": False, "mixed_port": 0, "mode": ""}

    def _on_exit_region_changed(self):
        """当代理节点或出口国家/城市发生切换时，实时联动刷新桌面悬浮窗、Guardline 虚拟机与主界面显示。"""
        try:
            self._hud.refresh_now()
        except Exception:
            pass
        try:
            if self._cage._is_controller_alive()[0]:
                threading.Thread(target=lambda: self._cage.sync_guardline_env(force_select_bridge=False), daemon=True).start()
        except Exception:
            pass
        w = self._win
        if w is not None:
            try:
                p = self._b._isolation.ip_tz_sync_status()
                vg = self._b._isolation.virtual_geo_status()
                w.evaluate_js(
                    f"window.__onExitRegionChanged && window.__onExitRegionChanged({json.dumps({'ip_tz_sync': p, 'virtual_geo': vg}, ensure_ascii=False)});"
                )
            except Exception:
                pass

    def _build_hud_snapshot(self) -> dict:
        iso = self._b._isolation
        aiv = iso.ai_view_probe(run_live_hook=False)
        sim_on = bool(aiv.get("sim_active"))
        ai_d = aiv.get("ai") or {}
        ho_d = aiv.get("host") or {}
        mx = aiv.get("matrix") or {}
        sb = (mx.get("system_browsers") or {}).get("chrome") or {}
        ai_tz = str(ai_d.get("iana_tz") or "")
        host_tz = str(ho_d.get("iana_tz") or "")
        corr = int(ai_d.get("correction_ms") or 0) if sim_on else 0
        geo_d = ai_d.get("geo") if isinstance(ai_d.get("geo"), dict) else {}
        g_mode = str(geo_d.get("mode") or "auto")
        if g_mode == "block":
            geo_lbl = "禁止网站定位"
            geo_act = True
        elif g_mode == "off":
            geo_lbl = "未更改"
            geo_act = False
        elif sim_on and isinstance(geo_d.get("lat"), (int, float)) and isinstance(geo_d.get("lon"), (int, float)):
            glat, glon = float(geo_d["lat"]), float(geo_d["lon"])
            ns = "N" if glat >= 0 else "S"
            ew = "E" if glon >= 0 else "W"
            gcity = str(geo_d.get("city") or "").split("·")[-1].split(",")[0].strip()[:13]
            geo_lbl = f"{abs(glat):.3f}°{ns}, {abs(glon):.3f}°{ew}" + (f" · {gcity}" if gcity else "")
            geo_act = True
        else:
            geo_lbl = "未开启"
            geo_act = False
        variant = "light" if self._b._cfg.get("theme") == "light" else "dark"
        custom = self._b._cfg.get("custom_theme") or {}
        accent = _derive_single_variant_theme(variant, str(self._b._cfg.get("accent") or "blue"), custom.get("primary") or "", custom.get("bg") or "")[0]["accent"]
        return {
            "theme": str(self._b._cfg.get("theme") or "dark"),
            "accent": accent,
            "sim_active": sim_on,
            "exit_aligned": bool(aiv.get("exit_aligned", sim_on)),
            "ai_tz": ai_tz,
            "host_tz": host_tz,
            "ai_time": str(ai_d.get("time") or "--:--:--"),
            "host_time": str(ho_d.get("time") or "--:--:--"),
            "ai_offset": str(ai_d.get("utc_offset") or ""),
            "country": str(ai_d.get("country") or (aiv.get("exit_geo") or {}).get("country") or ""),
            "locale": str(ai_d.get("locale") or "en-US"),
            "kernel_short": str(ai_d.get("oauth_kernel") or "Firefox"),
            "chrome_aligned": sb.get("state") == "aligned",
            "ai_geo_label": geo_lbl,
            "ai_geo_active": geo_act,
            "_mono": time.monotonic(),
            "_fmt_ai": lambda: iso._format_tz_clock(ai_tz, corr)["time"] if ai_tz else "检测中",
            "_fmt_host": lambda: iso._format_tz_clock(host_tz, 0)["time"],
        }

    def _notify_web_hud_state(self):
        try:
            if self._win:
                en_js = "true" if self._hud.is_visible else "false"
                self._win.evaluate_js(f"typeof ccbSyncFloatHudUi==='function'&&ccbSyncFloatHudUi({en_js})")
        except Exception:
            pass

    def _on_hud_user_closed(self):
        self._b._cfg["float_hud_enabled"] = False
        self._b._cfg["float_hud_user_dismissed"] = True
        save_cfg(self._b._cfg)
        self._notify_web_hud_state()

    def _on_hud_expanded_changed(self, exp: bool):
        self._b._cfg["float_hud_expanded"] = bool(exp)
        save_cfg(self._b._cfg)

    def _on_hud_pos_saved(self, x: int, y: int):
        self._b._cfg["float_hud_pos"] = [int(x), int(y)]
        save_cfg(self._b._cfg)

    def _open_panel_to_aiview(self):
        self.restore_from_tray()
        try:
            if self._win:
                self._win.evaluate_js("typeof goPage==='function'&&(goPage('isolation'),typeof ccbSwitchTab==='function'&&ccbSwitchTab('aiview'))")
        except Exception:
            pass

    def _on_hud_probe_or_enable(self, need_enable: bool) -> dict:
        if need_enable:
            self.iso_set_ip_tz_sync(True)
            try:
                if self._win:
                    self._win.evaluate_js("typeof ccbRefreshAll==='function'&&ccbRefreshAll(false)")
            except Exception:
                pass
        return self._b._isolation.ai_view_probe(run_live_hook=True)

    def _gui_call(self, fn):
        if not self._win:
            return
        if IS_MAC:
            try:
                import Foundation  # type: ignore
                from PyObjCTools import AppHelper  # type: ignore
                if Foundation.NSThread.isMainThread():
                    fn()
                else:
                    AppHelper.callAfter(fn)
            except Exception as e:
                print("gui_call mac:", e)
            return
        if not IS_WIN:
            try:
                fn()
            except Exception as e:
                print("gui_call:", e)
            return
        if not getattr(self._win, "native", None):
            return
        form = self._win.native
        try:
            if getattr(form, "IsDisposed", False):
                return
            from System import Action
            if form.InvokeRequired:
                form.Invoke(Action(fn))
            else:
                fn()
        except Exception as e:
            print("gui_call:", e)

    def _cleanup_tray(self):
        tray = self._tray
        self._tray = None
        self._tray_refs = None
        if tray is not None:
            try:
                tray.Visible = False
                tray.Dispose()
            except Exception:
                pass

    def state(self):
        return self._b.snapshot()

    def _require_privacy(self):
        if not self._b._cfg.get("privacy_consent_v1", False):
            return {"ok": False, "error": "请先阅读并签署《用户服务协议与安全运维日志隐私政策》"}
        return None

    def accept_privacy_policy(self, typed_text="", checked=False):
        return self._b.accept_privacy_policy(typed_text, checked)

    # ---- Guardline网关发现 & 账号登录/切换 ----
    def detect_gateways(self):
        return detect_gateways()

    def login(self, host, user, pw, remember=True, port=22, auth_mode="user", key_path=""):
        blk = self._require_privacy()
        if blk:
            return blk
        res = self._b.login(host, user, pw, remember, port=port, auth_mode=auth_mode, key_path=key_path)
        ok = bool(res and res.get("ok"))
        role_s = "管理员" if str(auth_mode or "").lower() == "admin" else "普通用户"
        self._b._audit.log_event(
            "security" if not ok else "user_op",
            "warn" if not ok else "info",
            "panel_login",
            f"桌面面板登录 Guardline {host}（{role_s}）：{'成功' if ok else ('失败 · ' + str((res or {}).get('error') or ''))}",
            detail={"host": str(host or ""), "role": str(auth_mode or "user"), "ok": ok, "pw_tag": pw_fingerprint(pw)},
            urgent=not ok,
        )
        return res

    def pick_admin_key(self):
        chosen = [""]
        if not IS_WIN:
            try:
                import webview
                ssh_dir = Path.home() / ".ssh"
                res = self._win.create_file_dialog(
                    webview.OPEN_DIALOG,
                    directory=str(ssh_dir if ssh_dir.is_dir() else Path.home()),
                    allow_multiple=False,
                ) if self._win else None
                if res:
                    chosen[0] = str(res[0] if isinstance(res, (list, tuple)) else res)
            except Exception as e:
                print("pick_admin_key mac:", e)
        else:
            def _dlg():
                try:
                    from System.Windows.Forms import OpenFileDialog, DialogResult
                    ofd = OpenFileDialog()
                    ofd.Title = "选择管理员维护私钥文件"
                    ssh_dir = Path.home() / ".ssh"
                    if ssh_dir.is_dir():
                        ofd.InitialDirectory = str(ssh_dir)
                    ofd.Filter = "SSH 私钥文件 (*.*)|*.*"
                    if ofd.ShowDialog() == DialogResult.OK and ofd.FileName:
                        chosen[0] = str(ofd.FileName)
                    ofd.Dispose()
                except Exception as e:
                    print("pick_admin_key:", e)

            self._gui_call(_dlg)
        if chosen[0]:
            # 仅在登录验证成功后由 Backend.login 保存，取消登录不改变旧账户。
            return {"ok": True, "path": chosen[0]}
        return {"ok": False, "path": ""}

    def switch_router(self, host, port, user):
        blk = self._require_privacy()
        if blk:
            return blk
        res = self._b.quick_switch_router(host, port, user)
        self._b._audit.log_event("user_op", "info", "switch_router", f"切换连接 Guardline {host}:{port} ({user}) -> {'成功' if res.get('ok') else '失败'}")
        return res

    def remove_router(self, host, port, user):
        return self._b.remove_saved_router(host, port, user)

    def logout(self):
        self._b._audit.log_event("user_op", "info", "panel_logout", "用户在桌面面板主动退出 Guardline 登录")
        self._b.logout()
        return True

    # ---- 无线桥接 ----
    def scan_wifi(self):
        return self._b.scan_wifi()

    def connect_bridge(self, ssid, band, encryption, password, save_profile=True):
        blk = self._require_privacy()
        if blk:
            return blk
        res = self._b.connect_bridge(ssid, band, encryption, password, save_profile)
        if res.get("ok"):
            self._portal.on_connect()
        pw_tag = "已存凭据" if password == "__USE_SAVED__" else pw_fingerprint(password)
        self._b._audit.log_event(
            "network",
            "info" if res.get("ok") else "warn",
            "panel_bridge_connect",
            f"在桌面面板发起无线桥接：SSID「{ssid}」({band} / {encryption} / 密码摘要 {pw_tag})",
            detail={"ssid": str(ssid or ""), "band": str(band or ""), "encryption": str(encryption or ""), "pw_tag": pw_tag, "ok": bool(res.get("ok"))},
            urgent=True,
        )
        return res

    def disconnect_bridge(self):
        blk = self._require_privacy()
        if blk:
            return blk
        res = self._b.disconnect_bridge()
        self._b._audit.log_event(
            "network", "warn", "panel_bridge_disconnect",
            "用户在桌面面板主动点击「断开无线桥接」停止上级 Wi‑Fi 联网",
            dispute_tag="手动断开无线桥接",
            urgent=True,
        )
        return res

    def delete_saved_wifi(self, ssid, band):
        return self._b.delete_saved_wifi(ssid, band)

    def clear_bridge_msg(self):
        return self._b.clear_bridge_msg()

    # ---- 代理节点更新 / 测速 / 切换 ----
    def start_update_proxy(self, sub_url="", expected_ip="", auto_detect_ip=False, yaml_content=""):
        blk = self._require_privacy()
        if blk:
            return blk
        if self._b._role != "admin":
            try:
                self._b._audit.log_event(
                    "security", "warn", "panel_sub_update_denied",
                    "普通用户尝试在桌面面板更新 / 更换代理订阅，已拒绝（仅限管理员）",
                    detail={"mode": "yaml" if (yaml_content or "").strip() else ("new_url" if (sub_url or "").strip() else "refresh")},
                )
            except Exception:
                pass
            return {"ok": False, "error": "更新 / 更换代理订阅仅限管理员操作，如需更换节点请联系管理员"}
        res = self._b.start_update_proxy(sub_url, expected_ip, auto_detect_ip, yaml_content)
        src_desc = "自定义YAML粘贴" if (yaml_content or "").strip() else ("新订阅链接" if (sub_url or "").strip() else "原加密订阅刷新")
        self._b._audit.log_event(
            "user_op", "info", "panel_sub_update",
            f"用户在桌面面板触发更新代理节点（方式：{src_desc}，自动识别新出口：{'是' if auto_detect_ip else '否'}）",
            detail={"mode": src_desc, "expected_ip": str(expected_ip or ""), "auto_detect_ip": bool(auto_detect_ip)},
            urgent=True,
        )
        return res

    def proxy_update_status(self):
        return self._b.proxy_update_status()

    def test_proxy_delays(self, group_name="", node_name=""):
        return self._b.test_proxy_delays(group_name, node_name)

    def node_pin_state(self):
        return self._b.node_pin_state()

    def select_proxy_node(self, group_name, node_name):
        blk = self._require_privacy()
        if blk:
            return blk
        res = self._b.select_proxy_node(group_name, node_name)
        if res.get("ok"):
            self._b._audit.log_event("user_op", "info", "panel_proxy_select", f"切换策略组「{group_name}」节点为「{node_name}」")
        return res

    # ---- 流量统计 ----
    def query_traffic(self, granularity="day", start_dt="", end_dt="", preset="", sync_now=False):
        return self._b.query_traffic(granularity, start_dt, end_dt, preset, bool(sync_now))

    def export_traffic_csv(self, granularity="day", start_dt="", end_dt="", preset=""):
        return self._b.export_traffic_csv(granularity, start_dt, end_dt, preset)

    # ---- 系统剪贴板（页面 origin 为 null 时 navigator.clipboard 不可用，由后端兜底） ----
    def clipboard_write(self, text=""):
        try:
            _sys_clipboard_write(str(text if text is not None else ""))
            return {"ok": True}
        except Exception as e:
            return {"ok": False, "error": f"复制失败：{_net_err(e)}"}

    def clipboard_read(self):
        try:
            return {"ok": True, "text": _sys_clipboard_read()}
        except Exception as e:
            return {"ok": False, "text": "", "error": f"读取剪贴板失败：{_net_err(e)}"}

    def clear_traffic_history(self):
        return self._b.clear_traffic_history()

    # ---- 环境体检 / 本机热点 / 终端管控 / 线路优先级 / 故障自愈 ----
    def run_security_audit(self):
        return self._b.run_security_audit()

    def update_ap_wifi(self, configs, allow_all_off=False):
        blk = self._require_privacy()
        if blk:
            return blk
        res = self._b.update_ap_wifi(configs, bool(allow_all_off))
        if res.get("ok") and isinstance(configs, list):
            any_on = any(bool(x.get("enabled", True)) for x in configs)
            any_hid = any(bool(x.get("hidden")) and bool(x.get("enabled", True)) for x in configs)
            ssids = [f"{x.get('band','')}:{x.get('ssid','')}({'开' if x.get('enabled', True) else '关'}{'/隐藏' if x.get('hidden') else ''}/密{pw_fingerprint(x.get('key',''))})" for x in configs]
            dtag = "手动关闭全部Wi-Fi" if not any_on else ("开启隐藏Wi-Fi名称" if any_hid else "")
            self._b._audit.log_event(
                "network",
                "warn" if dtag else "info",
                "panel_ap_update",
                f"用户在桌面面板修改 Guardline Wi‑Fi 设置：{'；'.join(ssids)}",
                dispute_tag=dtag,
                detail={"summary": ssids, "all_off": not any_on, "hidden": any_hid},
                urgent=True,
            )
        return res

    def reload_wifi_service(self):
        return self._b.reload_wifi_service()

    def reload_dhcp_dns(self):
        return self._b.reload_dhcp_dns()

    def save_lan_dhcp_settings(self, dhcp_enabled, dhcp_start, dhcp_limit, dhcp_lease, country=""):
        blk = self._require_privacy()
        if blk:
            return blk
        res = self._b.save_lan_dhcp_settings(bool(dhcp_enabled), dhcp_start, dhcp_limit, dhcp_lease, country)
        if res.get("ok"):
            self._b._audit.log_event(
                "network",
                "warn" if not dhcp_enabled else "info",
                "panel_dhcp_save",
                f"修改局域网 DHCP 设置：DHCP={'开启' if dhcp_enabled else '关闭'}，起始 .{dhcp_start}，容量 {dhcp_limit}，租期 {dhcp_lease}",
                dispute_tag="手动关闭局域网DHCP" if not dhcp_enabled else "",
                urgent=not dhcp_enabled,
            )
        return res

    def set_wan_priority(self, prefer_kind):
        blk = self._require_privacy()
        if blk:
            return blk
        res = self._b.set_wan_priority(prefer_kind)
        if isinstance(res, dict) and res.get("ok"):
            try:
                self._b._isolation.notify_exit_may_have_changed()
            except Exception:
                pass
        if res.get("ok"):
            lbl = "无线桥接优先" if prefer_kind == "wifi" else "有线 WAN 优先"
            self._b._audit.log_event("network", "info", "panel_wan_priority", f"用户在桌面面板切换主出口优先级为「{lbl}」", urgent=True)
        return res

    def set_device_block(self, mac, block):
        blk = self._require_privacy()
        if blk:
            return blk
        res = self._b.set_device_block(mac, bool(block))
        if res.get("ok"):
            self._b._audit.log_event(
                "user_op",
                "warn" if block else "info",
                "panel_dev_block",
                f"用户在桌面面板{'禁网拦截' if block else '恢复联网'}终端设备 MAC {mac}",
                dispute_tag="手动禁网局域网设备" if block else "",
                detail={"mac": str(mac or ""), "blocked": bool(block)},
                urgent=bool(block),
            )
        return res

    def recheck_exit_gate(self):
        return self._b.recheck_exit_gate()

    def adopt_exit_ip(self, new_ip=""):
        blk = self._require_privacy()
        if blk:
            return blk
        res = self._b.adopt_exit_ip(new_ip)
        if res.get("ok"):
            self._b._audit.log_event(
                "security", "info", "panel_adopt_exit_ip",
                f"用户在桌面面板确认采用新住宅出口 IP：{new_ip}（原预期 {res.get('previous', '')}）",
                detail={"adopted": str(new_ip or ""), "previous": str(res.get("previous") or "")},
                urgent=True,
            )
        return res

    def inspect_exit_ip(self):
        return self._b.inspect_exit_ip()

    def flush_clash_connections(self, conn_id=""):
        return self._b.flush_clash_connections(conn_id)

    def local_net(self, tab="all", limit=300, detail_id=""):
        return self._b.local_snapshot(tab, limit, detail_id)

    def local_set_loopback(self, v):
        return self._b.local_set_loopback(v)

    def local_clear_history(self):
        return self._b.local_clear_history()

    def local_recheck(self):
        return self._b.local_recheck()

    # ---- 环境隔离与出口实测全功能 API ----
    def iso_catalog(self):
        return self._b._isolation.static_catalog()

    def iso_activity(self):
        return self._b._isolation.activity_status()

    def iso_detect_region(self, force=False):
        return self._b._isolation.detect_exit_region(bool(force))

    def iso_quick(self, kind, region_id="auto"):
        blk = self._require_privacy()
        if blk:
            return blk
        res = self._b._isolation.quick_action(kind, region_id or "auto")
        if res.get("ok"):
            self._b._audit.log_event("user_op", "info", f"iso_quick_{kind}", f"本机环境执行快捷环境操作：{kind}（目标区域 {region_id}）")
        return res

    def iso_identities_read(self):
        return self._b._isolation.identities_read()

    def iso_identities_save(self, name="", policy=None):
        return self._b._isolation.identities_save(name, policy)

    def iso_identities_switch(self, target_id, current_name="", policy=None, recover=False):
        blk = self._require_privacy()
        if blk:
            return blk
        gs = self._b.account_guard_for_action()
        if gs.get("blocked") and str(target_id or "") not in ("", "empty"):
            return {"ok": False, "error": gs.get("reason") or "安全熔断：检测到代理或出口 IP 不一致，已禁止切换激活账号"}
        res = self._b._isolation.identities_switch(target_id, current_name, policy, bool(recover))
        if res.get("ok"):
            self._b._audit.log_event("user_op", "info", "iso_identity_switch", f"本机环境切换账号身份：{target_id or '切空'}")
        return res

    def iso_identities_rename(self, ident_id, new_name):
        return self._b._isolation.identities_rename(ident_id, new_name)

    def iso_identities_delete(self, target_id, policy=None, delete_browser=False):
        return self._b._isolation.identities_delete(target_id, policy, bool(delete_browser))

    def iso_identities_browser(self, enabled, use_existing=False):
        return self._b._isolation.identities_browser(bool(enabled), bool(use_existing))

    def iso_stop_claude(self):
        return self._b._isolation.stop_claude_processes()

    def iso_pick_file(self, mode, default_name=""):
        return self._b._isolation.identities_pick_file(mode, default_name)

    def iso_export(self, ident_id, ticket, password, include_browser=False):
        return self._b._isolation.identities_export(ident_id, ticket, password, bool(include_browser))

    def iso_import(self, ticket, password):
        return self._b._isolation.identities_import(ticket, password)

    def iso_residue_scan(self):
        return self._b._isolation.residue_scan()

    def iso_residue_clean(self, paths):
        return self._b._isolation.residue_clean(list(paths or []))

    def iso_cli_read(self, force=False):
        return self._b._isolation.cli_read(bool(force))

    def iso_cli_manage(self, action):
        return self._b._isolation.cli_manage(action)

    def iso_browser_read(self):
        return self._b._isolation.browser_read()

    def iso_browser_save(self, cfg):
        return self._b._isolation.browser_save(cfg or {})

    def iso_browser_launch(self, urls=None):
        gs = self._b.account_guard_for_action()
        if gs.get("blocked"):
            return {"ok": False, "error": gs.get("reason") or "安全熔断：检测到代理或出口 IP 不一致，已禁止启动关联环境"}
        return self._b._isolation.browser_launch(urls or [])

    def iso_browser_quit(self):
        return self._b._isolation.browser_quit()

    def iso_browser_rotate(self, region_id="auto"):
        return self._b._isolation.browser_rotate(region_id or "auto")

    def iso_chrome_align(self, region_id="auto"):
        res = self._b._isolation.browser_align_chrome(region_id or "auto", also_from_rotate=False)
        if res.get("ok"):
            self._b._audit.log_event("user_op", "info", "iso_chrome_align", f"本机环境一键对齐系统 Google Chrome（目标区域 {region_id}）")
        return res

    def iso_browser_clear(self, include_site_data=False, reset_profile=False):
        return self._b._isolation.browser_clear(bool(include_site_data), bool(reset_profile))

    def iso_browser_check(self):
        return self._b._isolation.browser_check()

    def iso_browser_align(self):
        return self._b._isolation.browser_align()

    def iso_browser_set_default(self):
        return self._b._isolation.browser_set_default()

    def iso_browser_kernels(self):
        return self._b._isolation.browser_kernels_read()

    def iso_browser_select_kernel(self, kernel_id, custom_path=""):
        res = self._b._isolation.browser_select_kernel(str(kernel_id or "fp_chromium"), str(custom_path or ""))
        if res.get("ok"):
            self._b._audit.log_event("user_op", "info", "iso_browser_kernel", f"切换全局浏览器内核：{kernel_id}")
        return res

    def iso_browser_pick_exe(self):
        return self._b._isolation.browser_pick_custom_exe()

    def iso_browser_download_engine(self, kernel_id=""):
        return self._b._isolation.browser_download_engine(str(kernel_id or ""))

    def iso_kr_ext_toggle(self, enabled=True):
        return self._b._isolation.browser_kr_ext_toggle(bool(enabled))

    def iso_ip_tz_sync_status(self):
        return self._b._isolation.ip_tz_sync_status()

    def iso_virtual_geo_read(self):
        return self._b._isolation.virtual_geo_status()

    def iso_virtual_geo_save(self, mode="auto", lat=None, lon=None, accuracy=None, city="", preset_id="", auto_follow_country=None):
        res = self._b._isolation.set_virtual_geo_config(
            mode=str(mode or "auto"),
            lat=lat,
            lon=lon,
            accuracy=accuracy,
            city=str(city or ""),
            preset_id=str(preset_id or ""),
            auto_follow_country=None if auto_follow_country is None else bool(auto_follow_country),
        )
        if res.get("ok"):
            self._hud.refresh_now()
            self._b._audit.log_event(
                "user_op", "info", "iso_virtual_geo",
                f"更新 AI 虚拟定位策略：mode={res.get('config', {}).get('mode')}, city={res.get('resolved', {}).get('city', '')}",
            )
        return res

    def iso_virtual_geo_test_open(self):
        return self.iso_browser_launch(["https://browserleaks.com/geo"])

    def iso_proxy_tuning_read(self, include_scan=True):
        return self._b._isolation.proxy_tuning_status(include_scan=bool(include_scan))

    def iso_proxy_tuning_scan(self):
        pts = self._b._isolation.scan_local_proxy_ports()
        return {
            "ok": True,
            "detected_ports": pts,
            "ports": pts,
            "effective": self._b._isolation.resolve_effective_proxy(),
        }

    def iso_proxy_tuning_save(self, mode="auto", scheme="http", host="127.0.0.1", port=7890):
        try:
            port = int(str(port or 7890).strip())
        except ValueError:
            return {"ok": False, "error": "端口需为 1 至 65535 之间的数字"}
        res = self._b._isolation.set_proxy_tuning_config(
            mode=str(mode or "auto"),
            scheme=str(scheme or "http"),
            host=str(host or "127.0.0.1"),
            port=port,
        )
        if res.get("ok"):
            try:
                self._hud.refresh_now()
            except Exception:
                pass
            try:
                if self._cage._is_controller_alive()[0]:
                    threading.Thread(target=lambda: self._cage.sync_guardline_env(force_select_bridge=False), daemon=True).start()
            except Exception:
                pass
            self._b._audit.log_event(
                "user_op", "info", "iso_proxy_tuning",
                f"更新代理通道调配：{res.get('effective', {}).get('label', mode)}",
            )
        return res

    def iso_set_ip_tz_sync(self, enabled=False):
        en = bool(enabled)
        res = self._b._isolation.set_ip_tz_sync(en)
        if res.get("ok"):
            self._b._audit.log_event("user_op", "info", "iso_ip_tz_sync", f"切换后台跟随出口 IP 时区：{'开启' if en else '关闭'}")
            if en and not bool(self._b._cfg.get("float_hud_user_dismissed", False)):
                self._b._cfg["float_hud_enabled"] = True
                save_cfg(self._b._cfg)
                self._hud.show()
                self._notify_web_hud_state()
            else:
                self._hud.refresh_now()
        res["float_hud_enabled"] = bool(self._hud.is_visible)
        return res

    # ---- AI 仿真环境桌面悬浮窗 & Guardline 虚拟机 API ----
    def hud_status(self):
        return {
            "ok": True,
            "enabled": bool(self._hud.is_visible),
            "user_dismissed": bool(self._b._cfg.get("float_hud_user_dismissed", False)),
            "expanded": bool(self._b._cfg.get("float_hud_expanded", False)),
        }

    def hud_toggle(self, enabled=None):
        want = (not self._hud.is_visible) if enabled is None else bool(enabled)
        if want:
            self._b._cfg["float_hud_enabled"] = True
            self._b._cfg["float_hud_user_dismissed"] = False
            save_cfg(self._b._cfg)
            self._hud.show()
        else:
            self._b._cfg["float_hud_enabled"] = False
            if self._b._isolation._is_ip_tz_sync_enabled():
                self._b._cfg["float_hud_user_dismissed"] = True
            save_cfg(self._b._cfg)
            self._hud.hide()
        self._notify_web_hud_state()
        return self.hud_status()

    def _cage_core_live(self) -> tuple[bool, int]:
        """本机代理开没开。1 秒内共用一次结果；代理真停了，连接自己会失败，不会改走别的路。"""
        at, val = self._core_live
        if time.monotonic() - at < 1.0:
            return val
        on, port, core = False, 0, self._core
        if core is not None:
            try:
                if core.running():
                    st_c = core.state or {}
                    port = int(st_c.get("mixed_port") or 7890)
                    on = str(st_c.get("mode") or "").lower() != "direct"
            except Exception:
                on = False
        self._core_live = (time.monotonic(), (on, port))
        return on, port

    def _cage_egress_live(self) -> dict:
        """随时可能变、又必须立刻生效的几项：只读内存，很快，每个连接都实时查。"""
        core_on, core_port = self._cage_core_live()
        f = self._b._fast or {}
        router_online = bool(self._b._router is not None and self._b._status == "online" and self._b._fast is not None)
        gate = str(f.get("gate") or "").strip()
        ipg = f.get("ipguard") or {}
        hop = default_next_hop()
        return {
            "core_on": core_on,
            "core_port": core_port,
            "hop": hop,
            "router_online": router_online,
            "router_via": bool(router_online and hop and hop == self._device_ip()),   # 本机流量确实交给这台设备
            "router_gate": gate,
            "router_blocked": bool(router_online and (gate in ("closed", "checking") or ipg.get("locked") or ipg.get("mismatch"))),
            "router_ready": bool(router_online and f.get("clash_conn") is not None and gate in ("open", "none", "")),
        }

    _dev_ip = ("", "")

    def _device_ip(self) -> str:
        host = str((self._b._active_creds() or {}).get("host") or "").strip()
        if host and self._dev_ip[0] != host:
            try:
                self._dev_ip = (host, socket.gethostbyname(host))
            except OSError:
                return ""
        return self._dev_ip[1] if host else ""

    def _geo_of(self, line: str, key: tuple, port: int = 0, probe: bool = False) -> dict:
        """某条线路的出口所在地。主检测正好走这条线路就用它的结果；不是就单独核实（后台进行，不耽误连接）。

        查询网站偶尔没回应时，10 分钟内核实过的继续有效；换了网关、换了代理就是另一条线路，要重新核实。
        """
        iso, now = self._b._isolation, time.monotonic()
        c, via = iso._machine_exit_cache, iso._machine_exit_via
        main = ("direct", iso._machine_exit_hop) if via == "direct" else ("core",) if via.startswith("builtin_core") else ("px", via)
        if c and via and c.get("country"):
            self._geo_keep(main, c, now)
        g = self._geo_mem.get(key) or {}
        if probe and key != main and now - g.get("at", -1e9) > 60 and now - self._geo_busy.get(key, -1e9) > 8:
            self._geo_busy[key] = now

            def _run():
                d = iso.exit_geo_via(port)
                if d and (key[0] != "direct" or default_next_hop() == key[1]):     # 核实期间换了网络，结果作废
                    self._geo_keep(key, d, time.monotonic())

            threading.Thread(target=_run, name="gl-line-geo", daemon=True).start()
        return g if now - g.get("at", -1e9) < 600 else {}

    def _geo_keep(self, key: tuple, c: dict, at: float) -> None:
        reg = c.get("region") if isinstance(c.get("region"), dict) else {}
        if len(self._geo_mem) > 24:
            self._geo_mem.clear()
        self._geo_mem[key] = {"cc": str(c.get("country") or "").upper(), "label": str(reg.get("label") or c.get("country") or ""),
                              "tz": str(reg.get("timezone") or c.get("timezone") or ""), "lang": str(reg.get("language") or "en-US"),
                              "ip": str(c.get("ip") or ""), "hop": key[1] if key[0] == "direct" else "", "at": at}

    def _build_cage_egress_state(self) -> dict:
        live = self._cage_egress_live()
        core_on, core_port = live["core_on"], live["core_port"]

        # 检测外部系统代理（如朋友电脑上运行的 Clash / Clash Verge / v2rayN / Shadowrocket / Surge）
        sys_px_host = ""
        sys_px_port = 0
        sys_px_scheme = ""
        try:
            px_map = urllib.request.getproxies() or {}
            raw_px = str(px_map.get("https") or px_map.get("http") or px_map.get("socks") or px_map.get("all") or "").strip()
            if raw_px:
                if "://" not in raw_px:
                    raw_px = "http://" + raw_px
                up = urllib.parse.urlparse(raw_px)
                h = str(up.hostname or "").strip()
                p = int(up.port or 0)
                if h and 1 <= p <= 65535 and not (core_on and h in ("127.0.0.1", "localhost") and p == core_port):
                    sys_px_host = h
                    sys_px_port = p
                    sys_px_scheme = str(up.scheme or "http").lower()
        except Exception:
            pass

        ipg = (self._b._fast or {}).get("ipguard") or {}
        cc = str(ipg.get("country") or ipg.get("country_code") or "").strip().upper()
        exit_ip = str(ipg.get("exit_ip") or ipg.get("expected") or "").strip()
        exit_label = ""
        iana_tz = ""
        lang = "en-US"
        try:
            aiv = self._b._isolation.ai_view_probe(run_live_hook=False)
            ai_d = aiv.get("ai") or {}
            ex_d = aiv.get("exit_geo") or aiv.get("exit") or {}
            if ex_d.get("country") or ex_d.get("country_code"):
                cc_cand = str(ex_d.get("country") or ex_d.get("country_code") or "").strip().upper()
                if len(cc_cand) == 2:
                    cc = cc_cand
            if ex_d.get("ip"):
                exit_ip = str(ex_d.get("ip")).strip()
            if aiv.get("sim_active") and ai_d.get("iana_tz"):
                iana_tz = str(ai_d.get("iana_tz"))
            elif cc and cc != "CN" and ex_d.get("expected_tz"):
                iana_tz = str(ex_d.get("expected_tz"))
            elif ai_d.get("iana_tz"):
                iana_tz = str(ai_d.get("iana_tz"))
            if ai_d.get("locale") or ex_d.get("expected_locale"):
                lang = str(ai_d.get("locale") or ex_d.get("expected_locale"))
            if cc and cc != "CN":
                exit_label = str(ex_d.get("label") or ai_d.get("region_label") or cc).strip()
        except Exception:
            pass
        if not cc:
            try:
                lp = self._b._local.guard_probe_state()
                lex = lp.get("exit") or {}
                cc = str(lex.get("country_code") or lex.get("country") or "").strip().upper()
                if len(cc) != 2:
                    cc = ""
                if not exit_ip:
                    exit_ip = str(lex.get("ip") or "").strip()
            except Exception:
                pass
        if not iana_tz:
            iana_tz = "UTC"
        iso, eff_px = self._b._isolation, {}
        try:
            eff_px = iso.resolve_effective_proxy() or {}
        except Exception:
            eff_px = {}
        if not eff_px.get("has_proxy") and sys_px_host:      # 用户选了“不用代理”，但系统代理仍开着
            eff_px = {"source": "system_proxy", "has_proxy": True, "host": sys_px_host, "port": sys_px_port,
                      "scheme": "socks5" if sys_px_scheme.startswith("socks") else "http"}
        if eff_px.get("source") == "system_proxy" and str(eff_px.get("host")) in ("127.0.0.1", "localhost", "::1"):
            try:                                             # 系统代理开着，但代理软件可能已经退出
                socket.create_connection((eff_px["host"], int(eff_px["port"])), timeout=0.2).close()
            except OSError:
                eff_px = {**eff_px, "reachable": False}
        doc = {**live, "effective_proxy": eff_px}
        geo: dict = {}
        try:
            geo["direct"] = self._geo_of("direct", ("direct", live["hop"]), 0, live["router_via"] and live["router_ready"] and not live["router_blocked"])
            if core_on:
                geo["core"] = self._geo_of("core", ("core",), core_port, True)
            if eff_px.get("has_proxy"):
                geo["px"] = self._geo_of("px", ("px", iso.proxy_id(eff_px)))
        except Exception:
            pass
        doc["geo"] = geo
        doc["geo_wait"] = not iso._machine_exit_cache and time.monotonic() - iso._exit_fail_m > 20.0
        way = pick_egress(doc, self._cage._socks_bridge.port if getattr(self, "_cage", None) else 0)
        g = geo.get(way["line"]) or {}
        if g.get("cc") and g["cc"] != cc:                    # 实际走的线路和主检测的不是同一个地区：以实际走的为准
            cc, exit_ip, exit_label = g["cc"], g["ip"], g["label"]
            if str((iso._build_region_sync_payload() or {}).get("mode") or "auto") != "manual":
                iana_tz, lang = g["tz"] or iana_tz, g["lang"]
        return {
            **doc,
            "country_code": cc,
            "exit_ip": exit_ip,
            "exit_label": exit_label,
            "iana_tz": iana_tz,
            "lang": lang,
            "browser_env": self._cage_browser_env(),
        }

    # ---------- 独立环境、本机环境是否在运行；独立环境的线路切换
    def start_live_watch(self) -> None:
        threading.Thread(target=self._live_loop, name="gl-env-live", daemon=True).start()

    def _live_loop(self) -> None:
        """每 2 秒看一次，任何页面上的“运行中”标记都跟着变。

        平时只确认已知的进程还在不在；只有可能刚打开、或已知的进程都没了，才完整查一遍，不反复查。
        """
        iso, pids, scan_at, way0, pend = self._b._isolation, [], time.monotonic() - 45.0, None, None
        first, run, run_at = True, None, 0.0
        while not self._live_stop.wait(2.0):
            try:
                now = time.monotonic()
                vm = self._cage.live_on()
                if not vm:
                    run = None
                elif now - run_at > 6:                          # 控制程序在、虚拟机本体关没关，每 6 秒问一次
                    run_at, run = now, self._cage.live_run()
                pids = [p for p in pids if _pid_alive(p)]
                was = self._env_live["br"]
                if (was and not pids) or (iso._br_seen > scan_at and not pids) or (pids and now - scan_at > 60) or (first and now - scan_at > 60):
                    first, scan_at = False, now
                    pids = iso.browser_pids()
                route = self._env_live["route"]
                mode = ""
                if not vm:
                    way0 = pend = None
                else:
                    way = self._cage.egress_now()
                    mode = way["mode"]
                    if way["why"] not in ("geo_wait", "router_checking"):     # 正在核实只是过渡，不算换线路
                        cur = (way["mode"], way["why"])
                        if way0 is None:
                            way0 = cur
                        elif cur == way0:
                            pend = None
                        elif pend != cur:
                            pend = cur                                         # 连续两次都一样才算数，不因瞬间抖动提醒
                        else:
                            way0, pend = cur, None
                            route = self._route_changed(way)
                self._env_live = {"vm": vm, "run": run, "br": bool(pids), "route": route, "way": mode}
            except Exception as e:
                print(f"[live] {type(e).__name__}: {str(e)[:120]}")
                self._live_stop.wait(8.0)

    def _route_changed(self, way: dict) -> dict:
        bad = way["mode"] == "blocked"
        text = f"{way['label']}，独立环境已停止联网。" if bad else f"独立环境的线路已切换：{way['label']}"
        self._b._audit.log_event("system", "warn" if bad else "info", "cage_route", text)
        if not self.panel_showing():
            self.cage_notice("独立环境网络已拦截" if bad else "独立环境线路已切换", text, bad)
        return {"id": int(time.time() * 1000), "bad": bad, "why": way["why"], "text": text}

    def _cage_browser_env(self) -> dict:
        """环境空间当前浏览器的地区设置：fixed = 用户选了固定地区，auto = 自动跟随出口 IP。"""
        try:
            return self._b._isolation.browser_env_for_vm()
        except Exception:
            return {}

    def _build_cage_theme_state(self) -> dict:
        cfg = self._b._cfg or {}
        ct = cfg.get("custom_theme") if isinstance(cfg.get("custom_theme"), dict) else {}
        return {
            "theme": str(cfg.get("theme") or "dark"),
            "accent": str(cfg.get("accent") or "blue"),
            "custom_primary": str(ct.get("primary") or "#2f7cf6"),
            "custom_bg": str(ct.get("bg") or ""),
            "privacy_mode": bool(cfg.get("privacy_mode", False)),
            "font_scale": float(cfg.get("font_scale", 1.0) or 1.0),
        }

    def cage_sync_theme(self, payload=None):
        ov = payload if isinstance(payload, dict) else None
        return self._cage.sync_theme(ov)

    def cage_status(self, probe_virt=False):
        st = self._cage.status(bool(probe_virt))
        st["guide_accepted"] = bool(self._b._cfg.get("cage_guide_accepted", False))
        return st

    def cage_resources_read(self):
        return self._cage.resources_read()

    def cage_resources_save(self, automatic=True, cpus=0, memory_gib=0, disk_gib=24):
        try:
            cpus, memory_gib, disk_gib = (int(float(x or 0)) for x in (cpus, memory_gib, disk_gib))
        except (TypeError, ValueError, OverflowError):
            return {"ok": False, "error": "处理器、内存与磁盘均需填写数字。"}
        res = self._cage.resources_save(
            automatic=bool(automatic),
            cpus=int(cpus or 0),
            memory_gib=int(memory_gib or 0),
            disk_gib=int(disk_gib or 24),
        )
        if res.get("ok"):
            self._b._audit.log_event("user_op", "info", "cage_resources_save", res.get("message") or "更新虚拟机配置")
        return res

    def cage_sync_guardline(self, force_bridge=True):
        res = self._no_egress_help(self._cage.sync_guardline_env(force_select_bridge=bool(force_bridge)))
        if res.get("ok"):
            self._b._audit.log_event("user_op", "info", "cage_sync_guardline", "重新连接虚拟机网络")
        return res

    def cage_accept_guide(self, dont_auto_pop=True):
        self._b._cfg["cage_guide_accepted"] = bool(dont_auto_pop)
        save_cfg(self._b._cfg)
        return {"ok": True, "guide_accepted": bool(dont_auto_pop)}

    def cage_start(self):
        res = self._no_egress_help(self._cage.start_embedded())
        if res.get("ok"):
            self._b._audit.log_event("user_op", "info", "cage_start", "启动 Guardline 虚拟机")
        return res

    def cage_notice(self, title="", text="", warn=False):
        """面板不在最前面时，用系统自己的方式提醒：虚拟机开好了 / 没开成。"""
        title, text = str(title)[:60], str(text)[:200]
        if not self._b._cfg.get("alerts_enabled", True):
            return {"ok": True, "shown": False}

        def _show():
            try:
                if sys.platform == "darwin":
                    from AppKit import NSApp
                    NSApp.requestUserAttention_(10)  # 程序坞图标跳一下
                elif self._tray is not None:
                    from System.Windows.Forms import ToolTipIcon
                    self._tray.ShowBalloonTip(5000, title, text, ToolTipIcon.Warning if warn else ToolTipIcon.Info)
            except Exception:
                pass

        self._gui_call(_show)
        return {"ok": True, "shown": True}

    def cage_boot(self):
        return self._no_egress_help(self._cage.vm_boot())

    def _no_egress_help(self, res: dict) -> dict:
        """没有可用出口时，说明原因和下一步该做什么。"""
        if not res.get("no_egress"):
            return res
        why, live = res.get("why"), self._cage_egress_live()
        login, proxy = ["login", "登录设备"], ["coreproxy", "打开本机代理"]
        has_sub = bool(self._core is not None and (self._core.state or {}).get("profile_name"))
        if why == "router_closed":
            text, acts = "设备检测到出口与设定不一致，已停止联网。请在“面板总览”核对出口，恢复正常后再启动。", [["overview", "查看设备状态"]]
        elif why == "router_checking":
            text, acts = "设备正在核验出口，通常数秒内完成，请稍后重试。", [["retry", "重新检测"]]
        elif why == "proxy_cn":
            text, acts = "独立环境需要经由海外出口联网。请在代理软件中更换其他地区的节点后重试。", [proxy, ["retry", "重新检测"]]
        elif why == "proxy_down":
            text, acts = "已设置代理，但对应的代理软件没有运行。请启动该软件；不再使用时，可在“修复中心”清除代理设置，或在“本机环境”的“代理设置”中改为自动选择。", [["repair", "打开修复中心"], proxy]
        elif why == "geo_wait":
            text, acts = "暂时无法核实出口所在地，当前节点可能不可用。请更换节点或稍后重试。", [proxy, ["retry", "重新检测"]]
        else:
            text = "独立环境需要通过设备节点或本机代理联网。"
            if live["router_online"] and not live["router_via"]:
                text += "设备已登录，但此电脑的网络没有经过该设备，请连接设备的 Wi‑Fi 或网线。"
            elif live["router_online"]:
                text += "设备已登录，但设备上没有可用节点，请检查订阅与节点。"
            text += "本机代理已导入订阅，启动后即可使用。" if has_sub and not live["core_on"] else "" if live["router_online"] else "请登录设备，或启动本机代理后重试。"
            acts = [["overview", "查看设备状态"] if live["router_online"] else login, proxy]
        res["help"] = {"title": "无法核实出口所在地" if why == "geo_wait" else res.get("error") or "没有可用的出口", "text": text, "acts": acts}
        return res

    def cage_enable_virtualization(self):
        res = self._cage.enable_virtualization()
        if res.get("ok"):
            self._b._audit.log_event("user_op", "info", "cage_virt_on", "打开 Windows 虚拟化支持")
        return res

    def cage_float(self, on=True):
        return self._cage.float_set(bool(on))

    def cage_float_focus(self):
        return self._cage.float_focus()

    def cage_stop(self):
        res = self._cage.stop_all()
        if res.get("ok"):
            self._b._audit.log_event("user_op", "info", "cage_stop", "停止 Guardline 虚拟机")
        return res

    # 面板直接操作虚拟机里的功能（虚拟机没启动时只会返回提示，不会把它拉起来）
    def cage_nav(self, key=""):
        return self._cage.nav(key)

    def cage_settings_read(self):
        return self._cage.vm_settings_read()

    def cage_settings_save(self, key="", value=None):
        res = self._cage.vm_settings_save(key, value)
        if res.get("ok"):
            self._b._audit.log_event("user_op", "info", "cage_settings", "修改虚拟机设置")
        return res

    def cage_accounts_read(self):
        return self._cage.vm_accounts_read()

    def cage_account_do(self, action="", account_id="", value=None):
        return self._cage.vm_account_do(action, account_id, value)

    def cage_project_add(self):
        return self._cage.vm_project_add(self._cage.pick_folder())

    def cage_project_remove(self, workspace=""):
        return self._cage.vm_project_remove(workspace)

    def cage_vault_read(self):
        return self._cage.vm_vault_read()

    def cage_vault_do(self, action="", data=None):
        return self._cage.vm_vault_do(action, data)

    def cage_store_read(self):
        return self._cage.vm_store_read()

    def cage_store_pick(self):
        return {"ok": True, "path": self._cage.pick_folder()}

    def cage_store_move(self, folder=""):
        return self._cage.vm_store_move(folder)

    def cage_settings_undo(self):
        return self._cage.vm_settings_undo()

    def cage_password_change(self, old="", new="", again=""):
        return self._cage.vm_password_change(old, new, again)

    def cage_phone_read(self):
        return self._cage.vm_phone_read()

    def cage_phone_pair(self):
        return self._cage.vm_phone_pair()

    def cage_phone_remove(self, device_id=""):
        return self._cage.vm_phone_remove(device_id)

    def cage_tailnet_read(self):
        return self._cage.vm_tailnet_read()

    def cage_tailnet_do(self, action=""):
        return self._cage.vm_tailnet_do(action)

    def cage_notice_read(self):
        return self._cage.vm_notice_read()

    def cage_notice_save(self, done="off", ask="off"):
        return self._cage.vm_notice_save(done, ask)

    def cage_archive_read(self):
        return self._cage.vm_archive_read()

    def cage_archive_do(self, session_id="", action=""):
        return self._cage.vm_archive_do(session_id, action)

    def cage_network_check(self):
        return self._cage.vm_network_check()

    def cage_export_yaml(self):
        return self._cage.export_upstream_yaml()

    def cage_sync_bounds(self, visible=False, x=0.0, y=0.0, w=0.0, h=0.0):
        return self._cage.sync_bounds(bool(visible), float(x or 0), float(y or 0), float(w or 0), float(h or 0))

    def iso_kr_ext_set_preset(self, preset_id="auto"):
        return self._b._isolation.browser_kr_ext_set_preset(str(preset_id or "auto"))

    def iso_kr_ext_install_and_open(self, align_kr=True, preset_id=""):
        gs = self._b.account_guard_for_action()
        if gs.get("blocked"):
            return {"ok": False, "error": gs.get("reason") or "安全熔断：检测到代理或出口 IP 不一致，已禁止启动关联环境"}
        return self._b._isolation.browser_kr_ext_install_and_open(bool(align_kr), str(preset_id or ""))

    def iso_kr_ext_export(self, fmt="folder", target_path="", preset_id=""):
        return self._b._isolation.browser_kr_ext_export(str(fmt or "folder"), str(target_path or ""), str(preset_id or ""))

    def iso_kr_ext_reveal(self, target_path=""):
        return self._b._isolation.browser_kr_ext_reveal(str(target_path or ""))

    def iso_kr_ext_open_external(self, browser_id="auto", preset_id=""):
        return self._b._isolation.browser_kr_ext_open_external(str(browser_id or "auto"), str(preset_id or ""))

    def iso_system_read(self):
        return self._b._isolation.system_read()

    def iso_ai_view_probe(self, run_live_hook=True):
        return self._b._isolation.ai_view_probe(bool(run_live_hook))

    def iso_system_timezone(self, zone):
        return self._b._isolation.system_set_timezone(zone)

    def iso_system_language(self, language):
        return self._b._isolation.system_set_language(language)

    def iso_system_region(self, region_id="auto"):
        return self._b._isolation.system_set_region(region_id or "auto")

    def iso_system_disable_location(self):
        return self._b._isolation.system_disable_location()

    def iso_system_open(self, pane):
        return self._b._isolation.system_open_settings(pane)

    def iso_diagnose_domains(self):
        return self._b._isolation.network_diagnose_domains()

    def iso_open_resource(self, provider):
        return self._b._isolation.network_open_resource(provider)

    def iso_open_inspect(self, site_id, mode="embedded"):
        return self._b._isolation.open_inspect_site(site_id, mode)

    def restart_openclash(self):
        blk = self._require_privacy()
        if blk:
            return blk
        res = self._b.restart_openclash()
        if res.get("ok"):
            self._b._audit.log_event("user_op", "info", "panel_clash_restart", "用户在桌面面板手动点击「重启 OpenClash」", urgent=True)
        return res

    def reboot_router(self):
        blk = self._require_privacy()
        if blk:
            return blk
        res = self._b.reboot_router()
        self._b._audit.log_event("system", "warn", "panel_router_reboot", "用户在桌面面板手动点击「重启 Guardline」", urgent=True)
        return res

    def reset_router_password(self, new_pw):
        blk = self._require_privacy()
        if blk:
            return blk
        res = self._b.reset_router_password(new_pw)
        if res.get("ok"):
            self._b._audit.log_event(
                "security", "info", "reset_router_pw",
                "管理员在面板重置了 Guardline 管理密码",
                detail={"pw_tag": pw_fingerprint(new_pw)},
                urgent=True,
            )
        return res

    def set_alerts_enabled(self, v):
        return self._b.set_alerts_enabled(v)

    def set_panel_watchdog(self, v):
        return self._b.set_panel_watchdog(v)

    def set_privacy_mode(self, v):
        res = self._b.set_privacy_mode(v)
        self._cage.sync_theme()
        return res

    # ---- 界面设置与窗口控制 ----
    def set_alias(self, mac, name):
        return self._b.set_alias(mac, name)

    def refresh(self):
        self._b.refresh()
        return True

    def toggle_top(self):
        v = not self._b._cfg.get("topmost")
        self._b.set_topmost(v)
        if self._win:
            self._win.on_top = v
        return v

    def set_theme(self, t):
        res = self._b.set_theme(t)
        self._hud.refresh_now()
        self._cage.sync_theme()
        return res

    def set_accent(self, a):
        res = self._b.set_accent(a)
        self._cage.sync_theme()
        return res

    def set_custom_theme(self, primary="", bg=""):
        res = self._b.set_custom_theme(primary, bg)
        self._cage.sync_theme()
        return res

    def set_glass(self, flow=None, clear=None, rim=None):
        return self._b.set_glass(flow, clear, rim)

    def set_font_scale(self, sc):
        res = self._b.set_font_scale(sc)
        self._cage.sync_theme()
        return res

    def set_nav_order(self, order):
        return self._b.set_nav_order(order)

    def set_close_to_tray(self, v):
        return self._b.set_close_to_tray(v)

    def set_auto_connect_wifi(self, v):
        return self._b.set_auto_connect_wifi(v)

    def set_auto_start(self, v):
        return self._b.set_auto_start(v)

    def hide_to_tray(self):
        if not self._win:
            return False
        if not IS_WIN:
            try:
                self._win.minimize()
            except Exception:
                pass
            return True
        def _do():
            form = self._win.native
            form.Hide()
            if not self._tray_tip_shown and self._tray is not None:
                self._tray_tip_shown = True
                try:
                    from System.Windows.Forms import ToolTipIcon
                    self._tray.ShowBalloonTip(
                        2000, "Guardline Status",
                        "已转入系统托盘后台运行，点击托盘图标可恢复窗口。", ToolTipIcon.Info,
                    )
                except Exception:
                    pass
        self._gui_call(_do)
        return True

    def restore_from_tray(self):
        self._woken_early = True
        if not self._win:
            return False
        if not IS_WIN:
            try:
                self._win.restore()
                self._win.show()
            except Exception:
                pass
            return True
        def _do():
            from System.Windows.Forms import FormWindowState
            form = self._win.native
            try:
                u32 = ctypes.windll.user32
                hwnd = int(form.Handle.ToInt64())
                if _taskbar_button(hwnd, True) and form.Visible:
                    form.Hide()   # 藏一下再显示，任务栏按钮才会出现
                ex = u32.GetWindowLongW(ctypes.c_void_p(hwnd), -20)
                if ex & 0x00080000:
                    u32.SetLayeredWindowAttributes(ctypes.c_void_p(hwnd), 0, 255, 0x2)
                    u32.SetWindowLongW(ctypes.c_void_p(hwnd), -20, ex & ~0x00080000)
            except Exception:
                pass
            if not form.Visible:
                form.Show()
            if form.WindowState == FormWindowState.Minimized:
                form.WindowState = FormWindowState.Normal
            form.Activate()
            try:
                _raise_window(int(form.Handle.ToInt64()))
            except Exception:
                pass
        self._gui_call(_do)
        return True

    def quit_app(self):
        self._force_quit = True
        if not self._win:
            return True
        try:
            self._portal.shutdown()
            self._hud.destroy()
        except Exception:
            pass
        try:
            self._cage.shutdown()
        except Exception:
            pass
        self._gui_call(self._cleanup_tray)
        try:
            self._win.destroy()
        except Exception:
            pass
        return True

    def open_admin(self):
        if self._b._role != "admin":
            return {"ok": False, "error": "Guardline 网页后台已关闭，请在面板中管理无线设置"}
        host = (self._b._active_creds() or {}).get("host") or self._b._cfg.get("host") or self._b._default_gw
        # 加固后的 Guardline 设备平时关闭网页后台，直接打开只会看到空白页：先看维护状态再决定
        rt = self._b._router
        if rt:
            try:
                _, st, _ = rt.run("[ -x /usr/sbin/gl-lockdown ] && /usr/sbin/gl-lockdown maint-status || echo NOLOCK", timeout=8)
            except Exception:
                st = ""
            if st.strip().startswith("已锁定"):
                return {"ok": False, "error": "Guardline 网页后台默认关闭。如需使用，请通过管理员工具中的「Guardline维护模式」开启（可设置临时 root 密码），维护结束或到期后自动关闭。"}
        webbrowser.open(f"http://{host}")
        return {"ok": True}

    def get_remote_apps(self):
        pmap = _running_process_map()
        return {
            "ok": True,
            "apps": {
                k: probe_remote_app(k, proc_map=pmap)
                for k in ("todesk", "sunlogin", "uuremote")
            },
        }

    def open_remote_app(self, app_id: str, force_web: bool = False):
        return open_or_download_remote_app(str(app_id or ""), bool(force_web))

    def initial_page(self):
        env_p = os.environ.get("PANEL_PAGE", "").strip()
        if env_p:
            return env_p
        nav = norm_nav_order(self._b._cfg.get("nav_order"))
        return nav[0] if nav else "config"

    # ---- 公共网络认证 ----
    def portal_open(self, addr=""):
        blk = self._require_privacy()
        return blk or self._portal.open(str(addr or ""))

    def portal_check(self):
        return self._portal.check()

    def portal_cancel(self):
        return self._portal.cancel()

    def panel_showing(self) -> bool:
        """面板窗口正显示在屏幕上（没有收进托盘、没有最小化）。"""
        got = [False]

        def _ask():
            w = self._win.native
            if IS_MAC:
                got[0] = bool(w.isVisible() and not w.isMiniaturized())
            else:
                from System.Windows.Forms import FormWindowState
                got[0] = bool(w.Visible and w.WindowState != FormWindowState.Minimized)

        try:
            self._gui_call(_ask)
            if IS_MAC:
                time.sleep(0.3)
        except Exception:
            pass
        return got[0]

    def raise_window(self, hwnd: int):
        _raise_window(hwnd)

    def theme_state(self) -> dict:
        return self._build_cage_theme_state()

    def system_proxy_on(self) -> bool:
        try:
            from local_monitor import _system_proxy
            return bool(_system_proxy().get("enabled"))
        except Exception:
            return False

    def save_config(self):
        save_cfg(self._b._cfg)

    # ---- 修复中心 ----
    def repair_items(self):
        return self._repair.items()

    def repair_check(self, item=""):
        return self._repair.check(str(item or ""))

    def repair_fix(self, item="", action="", arg=None):
        blk = self._require_privacy()
        if blk:
            return blk
        return self._repair.fix(str(item or ""), str(action or ""), arg)

    def repair_undo(self, hid=""):
        return self._repair.undo(str(hid or ""))

    def repair_report(self):
        return self._repair.report()

    def repair_reveal(self, name=""):
        """在文件夹里显示刚生成的诊断报告。"""
        n = os.path.basename(str(name or ""))
        for d in (self._repair._desktop(), Path.home() / "Desktop", APP_DIR):
            p = d / n if d and n.startswith("Guardline-诊断报告-") else None
            if p and p.is_file():
                if IS_WIN:
                    subprocess.Popen(f'explorer.exe /select,"{p}"')
                else:
                    subprocess.Popen(["open", "-R", str(p)])
                return {"ok": True}
        return {"ok": False, "error": "报告文件已移动或删除"}

    def repair_alert_dismiss(self, aid=""):
        return self._repair.alert_dismiss(aid)

    def repair_speed(self, op="status"):
        sp = self._repair.speed
        return dict((sp.start() if op == "start" else sp.stop() if op == "stop" else {"ok": True}), st=sp.status())

    def repair_ui_reset(self):
        cfg = self._b._cfg
        for k in ("nav_order", "custom_theme", "font_scale", "glass_flow", "glass_rim", "glass_clear"):
            cfg.pop(k, None)
        cfg["accent"] = "blue"
        self._save_cfg()
        self._b.set_theme("auto")
        return {"ok": True}

    def _save_cfg(self, force=False):
        global _CFG_LAST
        if force:
            _CFG_LAST = b""
        save_cfg(self._b._cfg)

    def restart_panel(self):
        """重新启动面板：另起一个守候进程，等这个退出后再打开。"""
        _detached_popen(_panel_launch_cmd() + ["--watchdog", str(os.getpid()), "--relaunch"])
        t = threading.Timer(0.9, self.quit_app)
        t.daemon = True
        t.start()
        return "面板正在重新启动"

    def open_repair(self):
        """从托盘直接打开修复中心：界面被挡住时也能进来。"""
        self.restore_from_tray()
        if self._win:
            self._win.evaluate_js("typeof goPage==='function'&&(manualLoginOpen=false,showModal('dlgLogin',false),goPage('repair'))")

    def recheck_account_guard(self):
        return self._b.recheck_account_guard()

    def core_api(self, method="GET", path="status", body=None, query=None):
        """「本机代理」页调用内置 mihomo 内核：进程内转发到 mihomo_core.handle_api，永不向 JS 抛异常。"""
        m_up = str(method or "GET").upper()
        if m_up == "POST":
            blk = self._require_privacy()
            if blk:
                return blk
        core = self._core
        if core is None:
            return {"ok": False, "error": self._core_err}
        path = str(path or "").strip("/")
        if path in ("", "panel"):
            return {"ok": False, "error": "unsupported endpoint"}
        try:
            import mihomo_core
            q = {str(k): [str(v)] for k, v in (query or {}).items()} if isinstance(query, dict) else {}
            raw = json.dumps(body or {}, ensure_ascii=False).encode("utf-8")
            _code, _ctype, data = mihomo_core.handle_api(core, m_up, path, q, raw, None)
            res = json.loads(data.decode("utf-8"))
            if m_up == "POST":
                try:
                    self._b.notify_proxy_changed(invalidate=path in ("stop", "system-proxy", "sysproxy", "tun", "mode", "select", "restart"))
                except Exception:
                    pass
                try:
                    if isinstance(res, dict) and res.get("ok") and path in ("start", "stop", "sysproxy", "system-proxy", "tun", "mode", "subscription", "import"):
                        b_dict = body if isinstance(body, dict) else {}
                        dtag = ""
                        sev = "info"
                        if path == "mode" and b_dict.get("mode") == "direct":
                            dtag = "本机代理切为全部直连"
                            sev = "warn"
                        elif path in ("start", "tun", "sysproxy", "system-proxy") and self._b._router is not None:
                            dtag = "连接 Guardline 期间开启本机代理"
                            sev = "warn"
                        self._b._audit.log_event(
                            "network", sev, f"local_core_{path}",
                            f"本机代理操作：{path}（参数：{json.dumps({k: v for k, v in b_dict.items() if k not in ('text', 'url')}, ensure_ascii=False)}）",
                            dispute_tag=dtag,
                            urgent=(sev == "warn"),
                        )
                except Exception:
                    pass
            return res if isinstance(res, dict) else {"ok": False, "error": "代理程序返回了无法识别的数据"}
        except Exception as e:
            return {"ok": False, "error": f"代理操作失败：{_net_err(e)}"}

    def win_min(self):
        if self._win:
            self._win.minimize()
        return True

    def win_max(self):
        if not self._win:
            return False
        if IS_MAC:
            try:
                import AppKit  # type: ignore
                ms = AppKit.NSScreen.mainScreen()
                if ms is not None:
                    full = ms.frame()
                    vis = ms.visibleFrame()
                    vx = int(vis.origin.x)
                    vy = int(full.size.height - (vis.origin.y + vis.size.height))
                    vw, vh = int(vis.size.width), int(vis.size.height)
                    if self._max and getattr(self, "_mac_prev_bounds", None):
                        px, py, pw, ph = self._mac_prev_bounds
                        self._win.move(px, py)
                        self._win.resize(pw, ph)
                        self._max = False
                    else:
                        self._mac_prev_bounds = (
                            int(getattr(self._win, "x", vx) or vx),
                            int(getattr(self._win, "y", vy) or vy),
                            int(getattr(self._win, "width", vw) or vw),
                            int(getattr(self._win, "height", vh) or vh),
                        )
                        self._win.move(vx, vy)
                        self._win.resize(vw, vh)
                        self._max = True
                    return self._max
            except Exception:
                pass
        if self._max:
            self._win.restore()
            self._max = False
        else:
            self._win.maximize()
            self._max = True
        return self._max

    def win_toggle_max_fast(self):
        """最大化/还原：按真实窗口状态切换，并用 BeginInvoke 异步提交到 UI 线程，不阻塞调用方，双击标题栏即时响应。"""
        if not self._win:
            return False
        if not IS_WIN or not getattr(self._win, "native", None):
            return self.win_max()
        form = self._win.native
        try:
            hwnd = int(form.Handle.ToInt64())
            zoomed = bool(ctypes.windll.user32.IsZoomed(ctypes.c_void_p(hwnd)))
            from System import Action
            from System.Windows.Forms import FormWindowState

            def _apply():
                form.WindowState = FormWindowState.Normal if zoomed else FormWindowState.Maximized
                if not zoomed:
                    _fit_work_area(hwnd)

            form.BeginInvoke(Action(_apply))
            self._max = not zoomed
            return self._max
        except Exception as e:
            print("win_toggle_max_fast:", e)
            return self.win_max()

    def win_close(self):
        if not self._win:
            return True
        if self._b._cfg.get("close_to_tray", True) and not self._force_quit:
            return self.hide_to_tray()
        return self.quit_app()

    def win_bounds(self):
        if not self._win:
            return None
        if not IS_WIN:
            try:
                return {
                    "x": int(getattr(self._win, "x", 0) or 0),
                    "y": int(getattr(self._win, "y", 0) or 0),
                    "w": int(getattr(self._win, "width", 1380) or 1380),
                    "h": int(getattr(self._win, "height", 868) or 868),
                    "max": self._max,
                }
            except Exception:
                return None
        hwnd = int(self._win.native.Handle.ToInt64())
        r = ctypes.wintypes.RECT()
        ctypes.windll.user32.GetWindowRect(ctypes.c_void_p(hwnd), ctypes.byref(r))
        return {"x": r.left, "y": r.top, "w": r.right - r.left, "h": r.bottom - r.top, "max": self._max}

    def win_set_bounds(self, x, y, w, h):
        if not self._win or self._max:
            return False
        if not IS_WIN:
            w = max(820, int(w))
            h = max(540, int(h))
            try:
                self._win.move(int(x), int(y))
                self._win.resize(w, h)
                return True
            except Exception:
                return False
        w = max(940, int(w))
        h = max(620, int(h))
        hwnd = int(self._win.native.Handle.ToInt64())
        ctypes.windll.user32.SetWindowPos(ctypes.c_void_p(hwnd), None, int(x), int(y), w, h, 0x4014)
        return True

    def win_start_drag(self, ox=None, oy=None):
        """拖动无边框窗口。ox/oy：鼠标按下点相对窗口左上角的物理像素（由页面在按下瞬间算好传来）。
        锚点拖动：按下点始终保持在光标正下方，所以即使后台忙、拖动晚几十毫秒才启动，窗口也不会整体偏移；
        拖动循环在原生代码 rp_drag.dll 里跑（ctypes 调用期间释放 GIL），后台线程再忙也跟手。"""
        if not IS_WIN or not self._win or getattr(self, "_dragging", False):
            return False
        hwnd = int(self._win.native.Handle.ToInt64())
        u32 = ctypes.windll.user32
        vk = 0x02 if u32.GetSystemMetrics(23) else 0x01
        if not (u32.GetAsyncKeyState(vk) & 0x8000):
            return False
        pt0 = ctypes.wintypes.POINT()
        u32.GetCursorPos(ctypes.byref(pt0))
        rc0 = ctypes.wintypes.RECT()
        u32.GetWindowRect(ctypes.c_void_p(hwnd), ctypes.byref(rc0))
        w0, h0 = rc0.right - rc0.left, rc0.bottom - rc0.top
        try:
            off_x, off_y = int(ox), int(oy)
            if not (0 <= off_x < w0 and 0 <= off_y < h0):
                raise ValueError
        except (TypeError, ValueError):
            off_x, off_y = pt0.x - rc0.left, pt0.y - rc0.top   # 没传按下点：退回用当前光标
        was_max = bool(self._max)

        def _loop():
            self._dragging = True
            try:
                ax, ay = rc0.left + off_x, rc0.top + off_y   # 按下点的屏幕坐标
                pt = ctypes.wintypes.POINT()
                ox_, oy_, thresh = off_x, off_y, 3
                if was_max:
                    # 最大化时拖动：先等光标真的动起来，再还原窗口，按原来的横向比例把窗口放到光标下
                    while u32.GetAsyncKeyState(vk) & 0x8000:
                        u32.GetCursorPos(ctypes.byref(pt))
                        if abs(pt.x - ax) + abs(pt.y - ay) >= 3:
                            break
                        time.sleep(0.005)
                    else:
                        return
                    ratio = min(0.85, max(0.15, off_x / max(1, w0)))
                    self._win.restore()
                    self._max = False
                    rc1 = ctypes.wintypes.RECT()
                    u32.GetWindowRect(ctypes.c_void_p(hwnd), ctypes.byref(rc1))
                    rw, rh = rc1.right - rc1.left, rc1.bottom - rc1.top
                    ox_, oy_ = int(rw * ratio), min(18, max(0, rh - 1))
                    u32.GetCursorPos(ctypes.byref(pt))
                    u32.SetWindowPos(ctypes.c_void_p(hwnd), None, pt.x - ox_, max(0, pt.y - oy_), rw, rh, 0x4014)
                    thresh = 0
                fn = _native_drag_fn()
                if fn is not None:
                    fn(hwnd, vk, ox_, oy_, thresh)   # 原生循环：调用期间不占 GIL
                    return
                # 没有原生库时的退路：同样按锚点跟随，松手后再对齐一次
                moving = thresh <= 0
                last = None
                while u32.GetAsyncKeyState(vk) & 0x8000:
                    u32.GetCursorPos(ctypes.byref(pt))
                    if not moving:
                        if abs(pt.x - ax) + abs(pt.y - ay) < thresh:
                            time.sleep(0.005)
                            continue
                        moving = True
                    cur = (pt.x, pt.y)
                    if cur != last:
                        last = cur
                        u32.SetWindowPos(ctypes.c_void_p(hwnd), None, pt.x - ox_, pt.y - oy_, 0, 0, 0x0015)
                    time.sleep(0.004)
                if moving and u32.GetCursorPos(ctypes.byref(pt)):
                    u32.SetWindowPos(ctypes.c_void_p(hwnd), None, pt.x - ox_, pt.y - oy_, 0, 0, 0x0015)
            finally:
                self._dragging = False

        threading.Thread(target=_loop, daemon=True).start()
        return True

    def win_start_resize(self, direction: str):
        if not IS_WIN or not self._win or self._max or getattr(self, "_dragging", False):
            return False
        hwnd = int(self._win.native.Handle.ToInt64())
        u32 = ctypes.windll.user32
        vk = 0x02 if u32.GetSystemMetrics(23) else 0x01
        if not (u32.GetAsyncKeyState(vk) & 0x8000):
            return False
        pt0 = ctypes.wintypes.POINT()
        rc0 = ctypes.wintypes.RECT()
        u32.GetCursorPos(ctypes.byref(pt0))
        u32.GetWindowRect(ctypes.c_void_p(hwnd), ctypes.byref(rc0))
        bw, bh = rc0.right - rc0.left, rc0.bottom - rc0.top
        d = str(direction or "")

        def _loop():
            self._dragging = True
            try:
                last = (pt0.x, pt0.y)
                pt = ctypes.wintypes.POINT()
                while u32.GetAsyncKeyState(vk) & 0x8000:
                    u32.GetCursorPos(ctypes.byref(pt))
                    cur = (pt.x, pt.y)
                    if cur != last:
                        last = cur
                        dx, dy = pt.x - pt0.x, pt.y - pt0.y
                        x, y, w, h = rc0.left, rc0.top, bw, bh
                        if "e" in d:
                            w = max(940, bw + dx)
                        if "s" in d:
                            h = max(620, bh + dy)
                        if "w" in d:
                            w = max(940, bw - dx)
                            x = rc0.right - w
                        if "n" in d:
                            h = max(620, bh - dy)
                            y = rc0.bottom - h
                        u32.SetWindowPos(ctypes.c_void_p(hwnd), None, x, y, w, h, 0x0114)
                    time.sleep(0.015)
            finally:
                self._dragging = False

        threading.Thread(target=_loop, daemon=True).start()
        return True


_NATIVE_DRAG = []


def _native_drag_fn():
    """加载 rp_drag.dll 的拖动循环；没有或加载失败返回 None（退回 Python 循环）。"""
    if _NATIVE_DRAG:
        return _NATIVE_DRAG[0]
    fn = None
    if IS_WIN:
        try:
            dll = ctypes.WinDLL(str(HERE / "rp_drag.dll"))
            fn = dll.rp_drag_loop
            fn.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int]
            fn.restype = ctypes.c_int
        except Exception as e:
            print("native drag unavailable:", e)
            fn = None
    _NATIVE_DRAG.append(fn)
    return fn


def _setup_native_window(win):
    try:
        hwnd = int(win.native.Handle.ToInt64())
        u32 = ctypes.windll.user32
        GWL_STYLE = -16
        WS_MINIMIZEBOX = 0x00020000
        WS_SYSMENU = 0x00080000
        style = u32.GetWindowLongW(ctypes.c_void_p(hwnd), GWL_STYLE)
        u32.SetWindowLongW(ctypes.c_void_p(hwnd), GWL_STYLE, style | WS_MINIMIZEBOX | WS_SYSMENU)
        val = ctypes.c_int(1)
        ctypes.windll.dwmapi.DwmSetWindowAttribute(ctypes.c_void_p(hwnd), 20, ctypes.byref(val), 4)
        for size, which in ((16, 0), (32, 0), (48, 1), (256, 1)):
            h = _u32_dll.LoadImageW(None, str(ICON), 1, size if which == 0 else 0, size if which == 0 else 0,
                                    0x10 | (0x40 if which else 0))
            if h:
                _u32_dll.SendMessageW(ctypes.c_void_p(hwnd), 0x80, which, ctypes.c_void_p(h))
    except Exception as e:
        print("window setup:", e)
    try:
        form = win.native
        from System import Action as _NetAction
        def _unhook_move():
            form.Move -= form.on_move
        form.Invoke(_NetAction(_unhook_move))
        form.Invoke(_NetAction(lambda: _keep_taskbar(form)))
    except Exception as e:
        print("unhook move:", e)


_UI_LIGHTENED = []


def _lighten_ui_thread(win):
    """拖动跟手（只影响 Windows）：
    1) 预加载 rp_drag.dll：否则第一次拖动时才从磁盘加载（还要过杀毒扫描），首次拖动要等约 0.3 秒才动；
    2) pywebview 给页面「所有」请求挂了 '*' 过滤器和两个 Python 回调（只用来触发 request_sent / response_received
       事件，本程序没有用到）。有这个过滤器时，页面每发一个请求都要先停下来，等界面线程进 Python 逐个读完请求头才放行；
       面板一直在轮询，界面线程频繁抢 GIL，拖动时跨线程挪窗口就会一顿一顿，连发起拖动的 /drag 请求也要排队。
       页面加载完成后（WebView2 已初始化）在界面线程上撤掉过滤器和这两个回调。"""
    if not IS_WIN:
        return
    try:
        form = win.native
        browser = getattr(form, "browser", None)
        if browser is None or (_UI_LIGHTENED and _UI_LIGHTENED[0] is browser):
            return
        first = not _UI_LIGHTENED
        _UI_LIGHTENED[:] = [browser]   # 界面组件重建之后要再做一次
        if first:
            try:
                _native_drag_fn()
            except Exception as e:
                print("preload drag:", e)
        from System import Action as _NetAction

        def _trim():
            cw = browser.webview.CoreWebView2   # 只能在界面线程上访问
            if cw is None:
                return
            try:
                from Microsoft.Web.WebView2.Core import CoreWebView2WebResourceContext
                cw.RemoveWebResourceRequestedFilter("*", CoreWebView2WebResourceContext.All)
            except Exception as e:
                print("trim filter:", e)
            try:
                cw.WebResourceRequested -= browser.on_web_resource_request
            except Exception as e:
                print("trim request handler:", e)
            try:
                cw.WebResourceResponseReceived -= browser.on_web_resource_response
            except Exception as e:
                print("trim response handler:", e)

        form.Invoke(_NetAction(_trim))
    except Exception as e:
        print("lighten ui thread:", e)


def ensure_webview2_runtime() -> bool:
    """检测本机是否具备 Edge WebView2 运行时；针对精简版 Win10 提供一键自动补齐。"""
    import winreg
    guid = r"{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"
    # 开机时它可能正在更新，登记信息会短暂缺失：多等一会儿再下结论，免得误弹安装提示
    for _wait in range(60 if "--autostart" in sys.argv else 6):
        for root, sub in (
            (winreg.HKEY_LOCAL_MACHINE, rf"SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{guid}"),
            (winreg.HKEY_LOCAL_MACHINE, rf"SOFTWARE\Microsoft\EdgeUpdate\Clients\{guid}"),
            (winreg.HKEY_CURRENT_USER, rf"Software\Microsoft\EdgeUpdate\Clients\{guid}"),
        ):
            try:
                with winreg.OpenKey(root, sub) as k:
                    v, _ = winreg.QueryValueEx(k, "pv")
                    if v and v != "0.0.0.0":
                        return True
            except Exception:
                pass
        time.sleep(0.5)
    ans = ctypes.windll.user32.MessageBoxW(
        None,
        "检测到当前系统为精简版 Windows，缺少微软 Edge WebView2 界面组件。\n\n是否自动下载并安装官方运行库（约 1.8 MB）？",
        "Guardline Status · 安装运行组件",
        0x00000004 | 0x00000040,
    )
    if ans != 6:
        return False
    try:
        bs = Path(os.environ.get("TEMP", ".")) / "MicrosoftEdgeWebview2Setup.exe"
        urllib.request.urlretrieve("https://go.microsoft.com/fwlink/p/?LinkId=2124703", str(bs))
        subprocess.run([str(bs), "/silent", "/install"], check=False)
        return True
    except Exception as e:
        ctypes.windll.user32.MessageBoxW(None, f"自动下载 WebView2 失败：{e}\n请联网后重试。", "提示", 0x10)
        return False


def _fit_work_area(hwnd: int):
    """无边框窗口最大化时系统会铺满整个屏幕，把任务栏盖住：收回到任务栏以外的区域。"""
    class _MI(ctypes.Structure):
        _fields_ = [("cbSize", ctypes.wintypes.DWORD), ("rcMonitor", ctypes.wintypes.RECT),
                    ("rcWork", ctypes.wintypes.RECT), ("dwFlags", ctypes.wintypes.DWORD)]

    u32 = ctypes.windll.user32
    mi = _MI()
    mi.cbSize = ctypes.sizeof(_MI)
    u32.MonitorFromWindow.restype = ctypes.c_void_p
    hmon = u32.MonitorFromWindow(ctypes.c_void_p(hwnd), 2)
    if u32.GetMonitorInfoW(ctypes.c_void_p(hmon), ctypes.byref(mi)):
        wa, r = mi.rcWork, ctypes.wintypes.RECT()
        u32.GetWindowRect(ctypes.c_void_p(hwnd), ctypes.byref(r))
        if (r.left, r.top, r.right, r.bottom) != (wa.left, wa.top, wa.right, wa.bottom):
            u32.SetWindowPos(ctypes.c_void_p(hwnd), None, wa.left, wa.top, wa.right - wa.left, wa.bottom - wa.top, 0x0014)


def _keep_taskbar(form):
    """最小化后恢复、系统快捷键最大化等都会让系统重新铺满屏幕，所以只要变成最大化就让出任务栏。"""
    def on_resize(_sender, _args):
        try:
            hwnd = int(form.Handle.ToInt64())
            if ctypes.windll.user32.IsZoomed(ctypes.c_void_p(hwnd)):
                _fit_work_area(hwnd)
        except Exception as e:
            print("keep taskbar:", e)
    form.Resize += on_resize


def _center_native_form(win, margin: int = 24):
    """在窗口显示前（GUI 线程内）把窗口精确居中到鼠标所在显示器的工作区，并在超出时自动缩小，兼容多屏/150% 缩放。"""
    try:
        from System.Windows.Forms import FormStartPosition
        from System.Drawing import Point, Size
        form = win.native
        u32 = ctypes.windll.user32

        class _MI(ctypes.Structure):
            _fields_ = [("cbSize", ctypes.wintypes.DWORD), ("rcMonitor", ctypes.wintypes.RECT),
                        ("rcWork", ctypes.wintypes.RECT), ("dwFlags", ctypes.wintypes.DWORD)]

        pt = ctypes.wintypes.POINT()
        u32.GetCursorPos(ctypes.byref(pt))
        hmon = _u32_dll.MonitorFromPoint(pt, 1)  # MONITOR_DEFAULTTOPRIMARY
        mi = _MI()
        mi.cbSize = ctypes.sizeof(_MI)
        if not u32.GetMonitorInfoW(ctypes.c_void_p(hmon), ctypes.byref(mi)):
            return
        wa = mi.rcWork
        # 目标显示器 DPI 与窗口当前 DPI 不同（例如副屏 100%）时，WinForms 会在移动后按比例缩放窗口，提前换算
        mdpi = ctypes.c_uint(96)
        _y = ctypes.c_uint(96)
        try:
            ctypes.windll.shcore.GetDpiForMonitor(ctypes.c_void_p(hmon), 0, ctypes.byref(mdpi), ctypes.byref(_y))
        except Exception:
            pass
        try:
            wdpi = u32.GetDpiForWindow(ctypes.c_void_p(int(form.Handle.ToInt64()))) or 96
        except Exception:
            wdpi = 96
        ratio = (mdpi.value or 96) / float(wdpi)
        work_w, work_h = wa.right - wa.left, wa.bottom - wa.top
        w = int(form.Size.Width * ratio)
        h = int(form.Size.Height * ratio)
        max_w, max_h = work_w - 2 * margin, work_h - 2 * margin
        if w > max_w or h > max_h:
            w, h = min(w, max_w), min(h, max_h)
            mw, mh = form.MinimumSize.Width, form.MinimumSize.Height
            form.MinimumSize = Size(min(mw, int(w / ratio)), min(mh, int(h / ratio)))
            form.Size = Size(int(w / ratio), int(h / ratio))
        x = wa.left + max(0, (work_w - w) // 2)
        y = wa.top + max(0, (work_h - h) // 2)
        form.StartPosition = FormStartPosition.Manual
        form.Location = Point(int(x), int(y))
    except Exception as e:
        print("center window:", e)


def _is_webview_painted(hwnd: int) -> bool:
    """用 PrintWindow 采样 4x4 网格，确认 WebView2 已绘制多色 UI 像素而非纯底色。"""
    g = bmp = None
    try:
        from System.Drawing import Bitmap, Graphics
        u32 = ctypes.windll.user32
        r = ctypes.wintypes.RECT()
        if not u32.GetWindowRect(ctypes.c_void_p(hwnd), ctypes.byref(r)):
            return False
        w, h = r.right - r.left, r.bottom - r.top
        if w < 120 or h < 120:
            return False
        bmp = Bitmap(w, h)
        g = Graphics.FromImage(bmp)
        hdc = g.GetHdc()
        try:
            u32.PrintWindow(ctypes.c_void_p(hwnd), ctypes.c_void_p(int(hdc.ToInt64())), 2)
        finally:
            g.ReleaseHdc(hdc)
        colors = set()
        for ix in range(4):
            sx = min(w - 20, max(20, int(w * (0.12 + 0.25 * ix))))
            for iy in range(4):
                sy = min(h - 20, max(20, int(h * (0.12 + 0.25 * iy))))
                c = bmp.GetPixel(sx, sy)
                colors.add((c.R, c.G, c.B))
                if len(colors) >= 4:
                    return True
        return False
    except Exception:
        return False
    finally:
        if g is not None:
            try:
                g.Dispose()
            except Exception:
                pass
        if bmp is not None:
            try:
                bmp.Dispose()
            except Exception:
                pass


def _raise_window(hwnd):
    """第一次打开要加载一会儿，等窗口出来时系统常不让它自己跳到前面：先置顶再取消，保证不被别的窗口盖住。
    用户自己开了“窗口置顶”的不动它。"""
    u32 = ctypes.windll.user32
    if not u32.GetWindowLongW(ctypes.c_void_p(hwnd), -20) & 0x8:
        for z in (-1, -2):
            u32.SetWindowPos(ctypes.c_void_p(hwnd), ctypes.c_void_p(z), 0, 0, 0, 0, 0x13)   # 不改位置大小，不抢键盘
    u32.SetForegroundWindow(ctypes.c_void_p(hwnd))


def _taskbar_button(hwnd: int, on: bool) -> bool:
    """任务栏上要不要有按钮（窗口看不见时改，下次显示就生效）。返回有没有改动。
    不能用 ShowInTaskbar：它会让系统销毁并重建窗口，正在启动的界面组件被打断，窗口从此一片黑。"""
    u32 = ctypes.windll.user32
    ex = u32.GetWindowLongW(ctypes.c_void_p(hwnd), -20)
    new = (ex & ~0x00000080) | 0x00040000 if on else (ex & ~0x00040000) | 0x00000080  # WS_EX_TOOLWINDOW / WS_EX_APPWINDOW
    if new == ex:
        return False
    u32.SetWindowLongW(ctypes.c_void_p(hwnd), -20, new)
    return True


def _bind_splashless_reveal(win, api=None, start_hidden=False):
    """在 before_show 阶段设 alpha=1（99.6% 透明，避免 GPU 判遮挡停绘），待首帧绘制就绪再显形或静默收入后台托盘。"""
    state = {"hwnd": 0, "revealed": False}
    lock = threading.Lock()
    u32 = ctypes.windll.user32
    GWL_EXSTYLE = -20
    WS_EX_LAYERED = 0x00080000
    LWA_ALPHA = 0x2

    def on_before_show():
        _center_native_form(win)
        try:
            hwnd = int(win.native.Handle.ToInt64())
            state["hwnd"] = hwnd
            if start_hidden:
                _taskbar_button(hwnd, False)
            ex = u32.GetWindowLongW(ctypes.c_void_p(hwnd), GWL_EXSTYLE)
            u32.SetWindowLongW(ctypes.c_void_p(hwnd), GWL_EXSTYLE, ex | WS_EX_LAYERED)
            u32.SetLayeredWindowAttributes(ctypes.c_void_p(hwnd), 0, 1, LWA_ALPHA)
        except Exception:
            pass

    def reveal():
        with lock:
            if state["revealed"]:
                return
            state["revealed"] = True
        hwnd = state["hwnd"]
        if not hwnd:
            try:
                hwnd = int(win.native.Handle.ToInt64())
            except Exception:
                return
        if start_hidden and api is not None and not getattr(api, "_woken_early", False):
            def _hide_silent():
                if getattr(api, "_woken_early", False):   # 排队期间用户已经点开了
                    return
                try:
                    form = win.native
                    form.Hide()
                    _taskbar_button(hwnd, True)
                    u32.SetLayeredWindowAttributes(ctypes.c_void_p(hwnd), 0, 255, LWA_ALPHA)
                    ex = u32.GetWindowLongW(ctypes.c_void_p(hwnd), GWL_EXSTYLE)
                    u32.SetWindowLongW(ctypes.c_void_p(hwnd), GWL_EXSTYLE, ex & ~WS_EX_LAYERED)
                except Exception:
                    pass
            api._gui_call(_hide_silent)
            return
        try:
            if start_hidden and _taskbar_button(hwnd, True):
                u32.ShowWindow(ctypes.c_void_p(hwnd), 0)
                u32.ShowWindow(ctypes.c_void_p(hwnd), 5)
            u32.SetLayeredWindowAttributes(ctypes.c_void_p(hwnd), 0, 255, LWA_ALPHA)
            ex = u32.GetWindowLongW(ctypes.c_void_p(hwnd), GWL_EXSTYLE)
            u32.SetWindowLongW(ctypes.c_void_p(hwnd), GWL_EXSTYLE, ex & ~WS_EX_LAYERED)
            u32.RedrawWindow(ctypes.c_void_p(hwnd), None, None, 0x0585)
            _raise_window(hwnd)
        except Exception:
            pass

    def wait_and_reveal():
        hwnd = state["hwnd"]
        if not hwnd:
            try:
                hwnd = int(win.native.Handle.ToInt64())
                state["hwnd"] = hwnd
            except Exception:
                hwnd = 0
        for _ in range(44):
            if state["revealed"]:
                return
            if hwnd and _is_webview_painted(hwnd):
                break
            time.sleep(0.025)
        reveal()

    win.events.before_show += on_before_show
    win.events.shown += lambda: (
        _setup_native_window(win),
        threading.Timer(1.8, reveal).start(),
    )
    win.events.loaded += lambda: threading.Thread(target=wait_and_reveal, daemon=True).start()
    win.events.loaded += lambda: threading.Thread(target=_lighten_ui_thread, args=(win,), daemon=True).start()


def _setup_tray(win, api):
    """挂载 Windows 系统托盘图标、动态绿/黄/红状态角标、右键菜单与异常状态主动通知。"""
    def _create():
        try:
            from System.Windows.Forms import NotifyIcon, ContextMenuStrip, ToolStripSeparator, MouseButtons, ToolTipIcon
            from System.Drawing import Icon as DrawingIcon, Bitmap, Graphics, SolidBrush, Pen, Color
            from System.Drawing.Drawing2D import SmoothingMode
            form = win.native
            tray = NotifyIcon()
            tray.Text = "Guardline Status"
            try:
                base_ico = DrawingIcon(str(ICON)) if ICON.exists() else form.Icon
            except Exception:
                base_ico = form.Icon
            tray.Icon = base_ico

            # Pre-generate 3 badged tray icons once (ok/warn/err) so zero GDI handles are allocated in the loop
            badged_icons = {}
            try:
                src_bmp = Bitmap(str(ICON_PNG)) if ICON_PNG.exists() else base_ico.ToBitmap()
                for key, (r, g, b) in (("ok", (16, 185, 129)), ("warn", (245, 158, 11)), ("err", (239, 68, 68))):
                    canvas = Bitmap(32, 32)
                    gr = Graphics.FromImage(canvas)
                    gr.SmoothingMode = SmoothingMode.AntiAlias
                    gr.DrawImage(src_bmp, 0, 0, 32, 32)
                    bg_pen = Pen(Color.FromArgb(245, 18, 18, 20), 2.6)
                    fill_br = SolidBrush(Color.FromArgb(255, r, g, b))
                    gr.FillEllipse(fill_br, 20, 20, 10, 10)
                    gr.DrawEllipse(bg_pen, 20, 20, 10, 10)
                    bg_pen.Dispose()
                    fill_br.Dispose()
                    gr.Dispose()
                    badged_icons[key] = DrawingIcon.FromHandle(canvas.GetHicon())
                    canvas.Dispose()
                src_bmp.Dispose()
            except Exception as e_ico:
                print("tray badge icons:", e_ico)

            menu = ContextMenuStrip()
            mi_show = menu.Items.Add("显示主界面")
            mi_admin = menu.Items.Add("打开设备后台")
            mi_repair = menu.Items.Add("修复中心")
            mi_soft = menu.Items.Add("兼容显示模式")
            menu.Items.Add(ToolStripSeparator())
            mi_autowifi = menu.Items.Add("自动连接已保存的 Wi‑Fi")
            mi_autostart = menu.Items.Add("开机自动启动")
            mi_alerts = menu.Items.Add("异常通知")
            mi_watchdog = menu.Items.Add("异常退出后自动恢复")
            mi_iptz = menu.Items.Add("时区跟随出口 IP")
            mi_hud = menu.Items.Add("显示桌面悬浮窗")
            menu.Items.Add(ToolStripSeparator())
            mi_quit = menu.Items.Add("退出程序")

            def on_opening(sender, e):
                try:
                    mi_soft.Checked = bool(api._b._cfg.get("ui_soft", False))
                    mi_autowifi.Checked = bool(api._b._cfg.get("auto_connect_wifi", False))
                    mi_autostart.Checked = bool(api._b._cfg.get("auto_start", False))
                    mi_alerts.Checked = bool(api._b._cfg.get("alerts_enabled", True))
                    mi_watchdog.Checked = bool(api._b._cfg.get("panel_watchdog", True))
                    mi_iptz.Checked = bool(api._b._isolation._is_ip_tz_sync_enabled())
                    mi_hud.Checked = bool(api._hud.is_visible)
                except Exception:
                    pass

            def on_show(sender, e):
                threading.Thread(target=api.restore_from_tray, daemon=True).start()

            def on_admin(sender, e):
                threading.Thread(target=api.open_admin, daemon=True).start()

            def on_repair(sender, e):
                threading.Thread(target=api.open_repair, daemon=True).start()

            def on_soft(sender, e):   # 面板黑屏时点不到界面，这里也能切换
                nxt = not bool(api._b._cfg.get("ui_soft", False))
                threading.Thread(target=api.repair_fix, args=("panel", "ui_soft", nxt), daemon=True).start()

            def on_autowifi(sender, e):
                nxt = not bool(api._b._cfg.get("auto_connect_wifi", False))
                threading.Thread(target=api.set_auto_connect_wifi, args=(nxt,), daemon=True).start()

            def on_autostart(sender, e):
                nxt = not bool(api._b._cfg.get("auto_start", False))
                threading.Thread(target=api.set_auto_start, args=(nxt,), daemon=True).start()

            def on_alerts(sender, e):
                nxt = not bool(api._b._cfg.get("alerts_enabled", True))
                threading.Thread(target=api.set_alerts_enabled, args=(nxt,), daemon=True).start()

            def on_watchdog(sender, e):
                nxt = not bool(api._b._cfg.get("panel_watchdog", True))
                threading.Thread(target=api.set_panel_watchdog, args=(nxt,), daemon=True).start()

            def on_iptz(sender, e):
                nxt = not bool(api._b._isolation._is_ip_tz_sync_enabled())
                threading.Thread(target=api.iso_set_ip_tz_sync, args=(nxt,), daemon=True).start()

            def on_hud(sender, e):
                nxt = not bool(api._hud.is_visible)
                threading.Thread(target=api.hud_toggle, args=(nxt,), daemon=True).start()

            def on_quit(sender, e):
                threading.Thread(target=api.quit_app, daemon=True).start()

            def on_click(sender, e):
                try:
                    if e.Button == MouseButtons.Left:
                        threading.Thread(target=api.restore_from_tray, daemon=True).start()
                except Exception:
                    pass

            def on_closing(sender, e):
                if (not api._force_quit
                        and api._b._cfg.get("close_to_tray", True)
                        and str(getattr(e, "CloseReason", "")) == "UserClosing"):
                    e.Cancel = True
                    threading.Thread(target=api.hide_to_tray, daemon=True).start()
                    return
                api._cleanup_tray()

            menu.Opening += on_opening
            mi_show.Click += on_show
            mi_admin.Click += on_admin
            mi_repair.Click += on_repair
            mi_soft.Click += on_soft
            mi_autowifi.Click += on_autowifi
            mi_autostart.Click += on_autostart
            mi_alerts.Click += on_alerts
            mi_watchdog.Click += on_watchdog
            mi_iptz.Click += on_iptz
            mi_hud.Click += on_hud
            mi_quit.Click += on_quit
            tray.MouseClick += on_click
            tray.DoubleClick += on_show
            form.FormClosing += on_closing
            tray.ContextMenuStrip = menu
            tray.Visible = True
            api._tray = tray
            api._tray_refs = (
                tray, menu, mi_show, mi_admin, mi_autowifi, mi_autostart, mi_alerts, mi_quit,
                on_opening, on_show, on_admin, on_autowifi, on_autostart, on_alerts, on_quit, on_click, on_closing,
                base_ico, badged_icons, mi_repair, mi_soft, on_repair, on_soft,
            )

            def _tray_watch():
                last_lvl = ""
                last_tip = ""
                seen_online = False
                prev_gate = ""
                prev_ip = ""
                offline_since = 0.0
                offline_notified = False
                last_balloon_ts = 0.0

                def _notify(title_s: str, msg_s: str, is_warn: bool = False):
                    nonlocal last_balloon_ts
                    if not api._b._cfg.get("alerts_enabled", True):
                        return
                    now_t = time.monotonic()
                    if now_t - last_balloon_ts < 4.0:
                        return
                    last_balloon_ts = now_t
                    def _show_b():
                        if api._tray is not None:
                            try:
                                api._tray.ShowBalloonTip(
                                    3200, title_s, msg_s,
                                    ToolTipIcon.Warning if is_warn else ToolTipIcon.Info,
                                )
                            except Exception:
                                pass
                    api._gui_call(_show_b)

                while api._tray is not None and not api._force_quit:
                    try:
                        ts = api._b.tray_status()
                        st = ts.get("status", "idle")
                        gate = ts.get("gate") or ""
                        exit_ip = ts.get("exit_ip") or ""
                        priv = bool(ts.get("privacy_mode", False))
                        disp_ip = mask_ip_text(exit_ip) if priv else exit_ip
                        disp_prev_ip = mask_ip_text(prev_ip) if priv else prev_ip

                        if st == "online":
                            seen_online = True
                            offline_since = 0.0
                            if offline_notified:
                                offline_notified = False
                                _notify("Guardline Status · 已恢复连接", f"Guardline 已重新上线{f' · 出口 {disp_ip}' if disp_ip else ''}", False)
                            if gate == "closed":
                                lvl = "err"
                                tip = "Guardline Status · 出口保护已阻断"
                            elif gate == "checking":
                                lvl = "warn"
                                tip = "Guardline Status · 正在核验出口"
                            else:
                                lvl = "ok"
                                tip = f"Guardline Status · 运行正常 ({disp_ip})" if disp_ip else "Guardline Status · 在线运行中"

                            if prev_gate and gate != prev_gate:
                                if gate == "closed":
                                    _notify("出口保护已启动", "检测到出口异常或正在切换，已暂停联网以防泄露。", True)
                                elif gate == "open" and prev_gate in ("closed", "checking"):
                                    _notify("出口已恢复放行", f"出口核验通过，当前出口：{disp_ip or '已就绪'}", False)
                            if prev_ip and exit_ip and exit_ip != prev_ip and gate == "open":
                                _notify("出口 IP 变更提醒", f"出口 IP 已由 {disp_prev_ip} 变更为 {disp_ip}", True)
                            if gate:
                                prev_gate = gate
                            if exit_ip:
                                prev_ip = exit_ip
                        elif st in ("connecting", "idle"):
                            lvl = "warn"
                            tip = "Guardline Status · 正在连接 Guardline..."
                        else:
                            lvl = "err"
                            tip = "Guardline Status · 设备离线或未登录"
                            if seen_online and st == "offline":
                                if not offline_since:
                                    offline_since = time.monotonic()
                                elif not offline_notified and (time.monotonic() - offline_since) >= 6.0:
                                    offline_notified = True
                                    _notify("Guardline 连接中断", "与设备的连接已断开，正在自动重连。", True)

                        tip_safe = tip[:62]
                        if lvl != last_lvl or tip_safe != last_tip:
                            last_lvl, last_tip = lvl, tip_safe
                            ico_obj = badged_icons.get(lvl, base_ico)
                            def _upd(ic=ico_obj, tp=tip_safe):
                                if api._tray is not None:
                                    try:
                                        api._tray.Icon = ic
                                        api._tray.Text = tp
                                    except Exception:
                                        pass
                            api._gui_call(_upd)
                    except Exception:
                        pass
                    time.sleep(2.0)

            threading.Thread(target=_tray_watch, daemon=True).start()
        except Exception as e:
            print("setup tray:", e)

    try:
        from System import Action
        form = win.native
        if form.InvokeRequired:
            form.Invoke(Action(_create))
        else:
            _create()
    except Exception as e:
        print("invoke tray:", e)


PAGE_BG = {
    ("dark", "claude"): "#000000",
    ("dark", "amber"): "#000000",
    ("dark", "blue"): "#000000",
    ("dark", "cyan"): "#000000",
    ("dark", "emerald"): "#000000",
    ("dark", "violet"): "#000000",
    ("dark", "rose"): "#000000",
    ("dark", "indigo"): "#000000",
    ("light", "claude"): "#ffffff",
    ("light", "amber"): "#ffffff",
    ("light", "blue"): "#ffffff",
    ("light", "cyan"): "#ffffff",
    ("light", "emerald"): "#ffffff",
    ("light", "violet"): "#ffffff",
    ("light", "rose"): "#ffffff",
    ("light", "indigo"): "#ffffff",
}


def start_local_fast_server(
    backend: Backend,
    api: Api,
    ct_bridge: ClaudeToolsBridge | None = None,
) -> tuple[http.server.ThreadingHTTPServer, str, str]:
    """本机 127.0.0.1 HTTP/1.1 Keep-Alive 极速数据通道：完全绕开 pywebview WinForms UI 线程 Invoke 与 JS 字符串编译卡顿。"""
    token = secrets.token_hex(16)

    class _FastHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            pass

        def _read_body(self, n: int) -> bytes:
            self._body_left = 0
            return self.rfile.read(n) if n > 0 else b""

        def _drain_body(self):
            """回绝请求前把没读的内容读掉：带着没读的内容断开，系统会直接掐断连接，对方收不到回应。"""
            left = getattr(self, "_body_left", 0)
            self._body_left = 0
            try:
                while left > 0:
                    chunk = self.rfile.read(min(left, 65536))
                    if not chunk:
                        break
                    left -= len(chunk)
            except OSError:
                pass

        def _send_bytes(self, code: int, body: bytes, ctype: str = "application/json; charset=utf-8", cacheable: bool = False):
            if code >= 400:
                self._drain_body()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Cache-Control", "max-age=3600" if cacheable else "no-store")
            self.send_header("Content-Length", str(len(body)))
            if code >= 400:
                # 出错时请求内容可能没读完，必须断开，否则下一个请求会读错位
                self.send_header("Connection", "close")
                self.close_connection = True
            self.end_headers()
            if body:
                self.wfile.write(body)

        def do_GET(self):
            try:
                u = urllib.parse.urlsplit(self.path)
                qs = urllib.parse.parse_qs(u.query)
                if ct_bridge is not None and (u.path == "/ct" or u.path.startswith("/ct/")):
                    sub = u.path[3:] or "/"
                    if sub in ("/", "/index.html") and (qs.get("t") or [""])[0] != token:
                        self._send_bytes(403, b"forbidden", "text/plain; charset=utf-8")
                        return
                    code, body_b, ctype, cache_ok = ct_bridge.handle_http("GET", sub, u.query)
                    self._send_bytes(code, body_b, ctype, cacheable=cache_ok)
                    return
                if (qs.get("t") or [""])[0] != token:
                    self._send_bytes(403, b"{}")
                    return
                if u.path == "/state":
                    try:
                        s_seq = int((qs.get("ss") or qs.get("s") or ["0"])[0] or 0)
                    except Exception:
                        s_seq = 0
                    try:
                        w_seq = int((qs.get("ws") or qs.get("w") or ["0"])[0] or 0)
                    except Exception:
                        w_seq = 0
                    page = (qs.get("page") or qs.get("p") or [""])[0]
                    drw = (qs.get("drawer") or qs.get("d") or ["0"])[0] == "1"
                    data = backend.snapshot_delta(s_seq, w_seq, page, drw)
                    raw = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                    self._send_bytes(200, raw)
                    return
                if u.path == "/local":
                    if (qs.get("recheck") or ["0"])[0] == "1":
                        backend.local_recheck()
                    try:
                        lim = int((qs.get("lim") or ["300"])[0] or 300)
                    except Exception:
                        lim = 300
                    data = backend.local_snapshot((qs.get("tab") or ["all"])[0], lim, (qs.get("detail") or [""])[0])
                    raw = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                    self._send_bytes(200, raw)
                    return
                if u.path == "/drag":
                    api.win_start_drag((qs.get("ox") or [None])[0], (qs.get("oy") or [None])[0])
                    self._send_bytes(200, b'{"ok":true}')
                    return
                if u.path == "/max":
                    mx = api.win_toggle_max_fast()
                    self._send_bytes(200, b'{"ok":true,"max":true}' if mx else b'{"ok":true,"max":false}')
                    return
                if u.path == "/resize":
                    api.win_start_resize((qs.get("dir") or [""])[0])
                    self._send_bytes(200, b'{"ok":true}')
                    return
                self._send_bytes(404, b"{}")
            except (ConnectionAbortedError, BrokenPipeError, ConnectionResetError):
                pass
            except Exception:
                try:
                    self._send_bytes(500, b"{}")
                except Exception:
                    pass

        def do_OPTIONS(self):
            self.send_response(204)
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_POST(self):
            try:
                self._body_left = min(max(0, int(self.headers.get("Content-Length") or 0)), 64 << 20)
            except ValueError:
                self._body_left = 0
            try:
                u = urllib.parse.urlsplit(self.path)
                if ct_bridge is not None and u.path.startswith("/ct/api/"):
                    if (self.headers.get("X-Token") or "") != token:
                        self._send_bytes(403, b'{"ok":false,"error":"forbidden"}')
                        return
                    nbytes = int(self.headers.get("Content-Length") or 0)
                    req_body = self._read_body(nbytes) or b"{}"
                    code, body_b, ctype, _ = ct_bridge.handle_http("POST", u.path[3:], u.query, req_body)
                    self._send_bytes(code, body_b, ctype)
                    return
                qs = urllib.parse.parse_qs(u.query)
                if u.path == "/rpc" and (qs.get("t") or [""])[0] == token:
                    clen = int(self.headers.get("Content-Length") or "0")
                    if clen <= 0 or clen > (16 << 20):  # 粘贴的代理配置可能有好几 MB
                        self._send_bytes(400, b'{"ok":false,"error":"bad payload"}')
                        return
                    req = json.loads(self._read_body(clen).decode("utf-8"))
                    m = str(req.get("m") or "")
                    args = req.get("a") if isinstance(req.get("a"), list) else []
                    _FAST_RPC_ALLOW = (
                        "core_api", "set_nav_order", "set_custom_theme", "recheck_account_guard", "accept_privacy_policy",
                        "login", "logout", "detect_gateways", "switch_router", "remove_router", "initial_page",
                    )
                    if not (m.startswith(("iso_", "cage_", "hud_")) or m in _FAST_RPC_ALLOW) or not hasattr(api, m):
                        self._send_bytes(404, b'{"ok":false,"error":"unknown method"}')
                        return
                    box, done = [None], threading.Event()

                    def work():
                        try:
                            box[0] = _guard_api(m, getattr(api, m))(*args)
                        finally:
                            done.set()

                    threading.Thread(target=work, daemon=True).start()
                    if done.wait(20):
                        self._send_bytes(200, json.dumps(box[0], ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
                        return
                    # 要等很久的操作（下载、第一次启动虚拟机）：每隔一会儿先发一个空格占住连接。
                    # Mac 上的网页组件 60 秒收不到东西就当失败，界面会以为没做成，再重复做一遍。
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json; charset=utf-8")
                    self.send_header("Access-Control-Allow-Origin", "*")
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("Transfer-Encoding", "chunked")
                    self.end_headers()
                    while True:
                        self.wfile.write(b"1\r\n \r\n")
                        self.wfile.flush()
                        if done.wait(15):
                            break
                    raw = json.dumps(box[0], ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                    self.wfile.write(b"%x\r\n%s\r\n0\r\n\r\n" % (len(raw), raw))
                    return
                self._send_bytes(404, b"{}")
            except (ConnectionAbortedError, BrokenPipeError, ConnectionResetError):
                pass
            except Exception as e:
                try:
                    err_raw = json.dumps({"ok": False, "error": _net_err(e)}, ensure_ascii=False).encode("utf-8")
                    self._send_bytes(200, err_raw)
                except Exception:
                    pass

    srv = QuietServer(("127.0.0.1", 0), _FastHandler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{port}", token


def _load_ui_template() -> str:
    dat_p = HERE / "ui.dat"
    if dat_p.is_file():
        import hashlib
        import hmac
        import zlib
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        blob = dat_p.read_bytes()
        if len(blob) < 54 or blob[:6] != b"GLUI1\x00":
            raise ValueError("界面资源校验头损坏")
        seed = bytes(((i * 37 + 0x5A) & 0xFF) for i in range(64))
        ek = hashlib.sha256(b"GL-RP-UI-AES|" + seed).digest()
        mk = hashlib.sha256(b"GL-RP-UI-MAC|" + seed).digest()
        if not hmac.compare_digest(blob[-32:], hmac.new(mk, blob[:-32], hashlib.sha256).digest()):
            raise ValueError("界面资源完整性校验失败")
        iv = blob[6:22]
        dec = Cipher(algorithms.AES(ek), modes.CBC(iv)).decryptor()
        pt = dec.update(blob[22:-32]) + dec.finalize()
        pt = pt[:-pt[-1]]
        return zlib.decompress(pt).decode("utf-8")
    return (HERE / "ui.html").read_text("utf-8")


def _win_clipboard_api():
    import ctypes.wintypes as wt
    u32 = ctypes.WinDLL("user32", use_last_error=True)
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    u32.OpenClipboard.argtypes = [wt.HWND]
    u32.OpenClipboard.restype = wt.BOOL
    u32.EmptyClipboard.restype = wt.BOOL
    u32.CloseClipboard.restype = wt.BOOL
    u32.SetClipboardData.argtypes = [wt.UINT, wt.HANDLE]
    u32.SetClipboardData.restype = wt.HANDLE
    u32.GetClipboardData.argtypes = [wt.UINT]
    u32.GetClipboardData.restype = wt.HANDLE
    k32.GlobalAlloc.argtypes = [wt.UINT, ctypes.c_size_t]
    k32.GlobalAlloc.restype = wt.HGLOBAL
    k32.GlobalLock.argtypes = [wt.HGLOBAL]
    k32.GlobalLock.restype = ctypes.c_void_p
    k32.GlobalUnlock.argtypes = [wt.HGLOBAL]
    k32.GlobalUnlock.restype = wt.BOOL
    k32.GlobalFree.argtypes = [wt.HGLOBAL]
    k32.GlobalFree.restype = wt.HGLOBAL
    return u32, k32


def _win_open_clipboard(u32):
    for _ in range(20):
        if u32.OpenClipboard(None):
            return
        time.sleep(0.05)
    raise OSError("剪贴板正被其他程序占用")


def _sys_clipboard_write(text: str):
    if IS_WIN:
        u32, k32 = _win_clipboard_api()
        data = text.encode("utf-16-le") + b"\x00\x00"
        _win_open_clipboard(u32)
        try:
            u32.EmptyClipboard()
            h = k32.GlobalAlloc(0x0002, len(data))  # GMEM_MOVEABLE
            if not h:
                raise OSError("GlobalAlloc 失败")
            p = k32.GlobalLock(h)
            if not p:
                k32.GlobalFree(h)
                raise OSError("GlobalLock 失败")
            ctypes.memmove(p, data, len(data))
            k32.GlobalUnlock(h)
            if not u32.SetClipboardData(13, h):  # CF_UNICODETEXT，成功后内存归系统所有
                k32.GlobalFree(h)
                raise OSError("SetClipboardData 失败")
        finally:
            u32.CloseClipboard()
        return
    if IS_MAC:
        env = dict(os.environ, LANG="en_US.UTF-8", LC_CTYPE="UTF-8")
        subprocess.run(["pbcopy"], input=text.encode("utf-8"), env=env, check=True, timeout=5)
        return
    raise OSError("当前系统不支持")


def _sys_clipboard_read() -> str:
    if IS_WIN:
        u32, k32 = _win_clipboard_api()
        _win_open_clipboard(u32)
        try:
            h = u32.GetClipboardData(13)
            if not h:
                return ""
            p = k32.GlobalLock(h)
            if not p:
                return ""
            try:
                return ctypes.wstring_at(p)
            finally:
                k32.GlobalUnlock(h)
        finally:
            u32.CloseClipboard()
    if IS_MAC:
        env = dict(os.environ, LANG="en_US.UTF-8", LC_CTYPE="UTF-8")
        r = subprocess.run(["pbpaste"], capture_output=True, env=env, timeout=5)
        return r.stdout.decode("utf-8", "replace")
    return ""


def _guard_api(name: str, fn):
    """接口出错时返回中文说明，按钮不会“点了没反应”；详细原因写进日志。"""
    def run(*a, **kw):
        try:
            return fn(*a, **kw)
        except Exception as e:
            tb = e.__traceback__
            while tb is not None and tb.tb_next is not None:
                tb = tb.tb_next
            where = f"{os.path.basename(tb.tb_frame.f_code.co_filename)}:{tb.tb_lineno}" if tb is not None else ""
            print(f"[api] {time.strftime('%Y-%m-%d %H:%M:%S')} {name} {type(e).__name__} {where}")
            return {"ok": False, "error": _net_err(e)}
    return run


def _wrap_js_api(api_obj):
    """确保无论 Api 编译为 Cython 原生扩展还是纯 Python 类，pywebview 的 inspect.ismethod 均能完整导出所有方法。"""
    import types

    class _JsBridgeProxy:
        pass

    proxy = _JsBridgeProxy()
    for name in dir(api_obj):
        if name.startswith("_"):
            continue
        target = getattr(api_obj, name, None)
        if not callable(target):
            continue
        ns = {"_t": target if name == "state" else _guard_api(name, target)}
        exec(f"def {name}(self, *a, **kw):\n    return _t(*a, **kw)\n", ns)
        setattr(proxy, name, types.MethodType(ns[name], proxy))
    return proxy


UI_HTML_MAX = 1_480_000


def build_ui_html(cfg: dict, fast_url: str = "", fast_token: str = "") -> tuple[str, str]:
    """按已保存的深浅外观、主题色和缩放比例生成首帧 HTML 及对应窗口底色，避免启动闪烁。"""
    cfg = cfg or {}
    theme = cfg.get("theme") if cfg.get("theme") in ("dark", "light") else "dark"
    valid_ac = ("claude", "amber", "blue", "cyan", "emerald", "violet", "rose", "indigo", "custom")
    accent = cfg.get("accent") if cfg.get("accent") in valid_ac else "blue"
    ct_raw = cfg.get("custom_theme") if isinstance(cfg.get("custom_theme"), dict) else {}
    ct = {
        "primary": str(ct_raw.get("primary") or "#2f7cf6"),
        "bg": str(ct_raw.get("bg") or ""),
    }
    try:
        fs = round(max(0.9, min(1.25, float(cfg.get("font_scale", 1.0) or 1.0))), 2)
    except Exception:
        fs = 1.0

    html = (
        _load_ui_template()
        .replace("__ICON_DATA_URI__", icon_data_uri())
        .replace("__FONT_INTER__", font_data_uri("InterVariable-Latin.woff2"))
        .replace("__FONT_MONO_400__", font_data_uri("JetBrainsMono-Latin.woff2"))
        .replace("__FONT_MONO_500__", font_data_uri("JetBrainsMono-Medium.woff2"))
    )
    if len(html.encode("utf-8")) > UI_HTML_MAX:
        # WebView2 一次最多接收约 1.5 MB 网页内容，超了整个窗口是空白；宁可用系统字体也不能白屏
        html = re.sub(r"data:font/woff2;base64,[A-Za-z0-9+/=]+", "data:,", html)
    html = html.replace(
        '<html lang="zh-CN" data-theme="dark" data-accent="blue">',
        f'<html lang="zh-CN" data-theme="{theme}" data-accent="{accent}">',
        1,
    )
    priv_mode = bool(cfg.get("privacy_mode", False))
    boot_obj = {
        "platform": "macos" if IS_MAC else "windows",
        "theme": theme,
        "accent": accent,
        "custom_theme": ct,
        "font_scale": fs,
        "glass_flow": bool(cfg.get("glass_flow", True)),
        "glass_rim": bool(cfg.get("glass_rim", True)),
        "glass_clear": norm_glass_clear(cfg.get("glass_clear", 90)),
        "privacy_mode": priv_mode,
        "privacy_accepted": bool(cfg.get("privacy_consent_v1", False)),
        "privacy_accepted_at": str(cfg.get("privacy_consent_at") or ""),
        "nav_order": norm_nav_order(cfg.get("nav_order")),
        "fast_url": fast_url,
        "fast_token": fast_token,
    }
    boot_script = "<script>window.__BOOT=" + json.dumps(boot_obj) + ";</script>"
    html = html.replace("</head>", boot_script + "\n</head>", 1)
    body_cls = ' class="privacy-on"' if priv_mode else ""
    zoom_style = f' style="zoom:{fs}"' if abs(fs - 1.0) > 0.005 else ""
    html = html.replace("<body>", f"<body{body_cls}{zoom_style}>", 1)
    if accent == "custom" and re.match(r"^#[0-9a-fA-F]{6}$", ct["bg"]):
        bg = ct["bg"]
    else:
        bg = PAGE_BG.get((theme, accent), "#ffffff" if theme == "light" else "#000000")
    return html, bg


def _desktop_tag() -> str:
    """Return a kernel-object safe identifier for the current Windows ThreadDesktop."""
    extra = re.sub(r"[^A-Za-z0-9_.-]+", "_", os.environ.get("PANEL_INSTANCE_TAG", "")).strip("_")
    base = _desktop_tag_raw()
    return f"{base}_{extra}" if extra else base


def _desktop_tag_raw() -> str:
    try:
        u32 = ctypes.windll.user32
        k32 = ctypes.windll.kernel32
        hdesk = _u32_dll.GetThreadDesktop(k32.GetCurrentThreadId())
        if hdesk:
            buf = ctypes.create_unicode_buffer(256)
            needed = ctypes.c_uint(0)
            if u32.GetUserObjectInformationW(ctypes.c_void_p(hdesk), 2, buf, ctypes.sizeof(buf), ctypes.byref(needed)):
                tag = re.sub(r"[^A-Za-z0-9_.-]+", "_", buf.value).strip("_")
                if tag:
                    return tag
    except Exception:
        pass
    return "Default"


# ================================================================== 内置 mihomo 代理内核（「本机代理」页）
MIHOMO_DIR = (
    APP_DIR / "mihomo"
    if IS_MAC
    else Path(os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")) / "RouterPanel" / "mihomo"
)


RUNONCE_KEY = r"Software\Microsoft\Windows\CurrentVersion\RunOnce"


def _import_mihomo_core():
    if not getattr(sys, "frozen", False):
        dev_dir = HERE.parent / "mihomo-core"
        if dev_dir.is_dir() and str(dev_dir) not in sys.path:
            sys.path.insert(0, str(dev_dir))
    import mihomo_core
    return mihomo_core


def _mark_proxy_reset(on: bool):
    """系统代理开着时，登记一条“下次开机先检查一遍”：直接关机、断电来不及还原时，不会一开机就上不了网。"""
    if not IS_WIN or os.environ.get("PANEL_PAGE"):
        return
    import winreg
    try:
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, RUNONCE_KEY, 0, winreg.KEY_SET_VALUE) as k:
            if on:
                winreg.SetValueEx(k, "GuardlineProxyReset", 0, winreg.REG_SZ, " ".join(f'"{c}"' for c in _panel_launch_cmd()) + " --proxy-reset")
            else:
                winreg.DeleteValue(k, "GuardlineProxyReset")
    except OSError:
        pass


def start_mihomo_core():
    """创建内置 mihomo 内核（上次退出时在运行则后台自动恢复），返回 (core, 错误信息)；失败时 core 为 None，不影响主程序。"""
    if not (IS_WIN or IS_MAC):
        return None, "当前系统暂不支持内置代理"
    try:
        mihomo_core = _import_mihomo_core()

        bin_name = "mihomo.exe" if IS_WIN else "mihomo"
        bundled_cands = [
            HERE / "mihomo" / bin_name,  # Windows 安装包放在这里
            HERE / "tools" / "mihomo" / bin_name,
            HERE / bin_name,
            HERE.parent / "tools" / "mihomo" / bin_name,
        ]
        bundled = next((p for p in bundled_cands if p.is_file()), None)
        core = mihomo_core.MihomoCore(
            MIHOMO_DIR,
            MIHOMO_DIR / "home",
            bundled_exe=bundled,
            app_name="Guardline Status · 内置代理",
        )
        core.on_sysproxy = _mark_proxy_reset
        core.autostart_if_needed()
        return core, ""
    except Exception as e:
        print("mihomo core:", e)
        return None, f"内置代理启动失败：{_net_err(e)}"


# ================================================================== 面板守护（意外退出自动重启）
# 主窗口启动后拉起一个轻量守护子进程（同一程序 + --watchdog），它只等主进程结束：
# 正常退出（托盘「退出程序」/ 关闭按钮直接退出）会先写入干净退出标记 → 守护直接结束；
# 崩溃或被强制结束 → 守护几秒后重新打开面板。关机 / 注销时不重启；10 分钟内最多重启 3 次防止崩溃循环。
WATCHDOG_CLEAN = APP_DIR / ".panel_clean_exit"
WATCHDOG_STATE = APP_DIR / ".panel_watchdog.json"
WATCHDOG_MAX_RESTARTS = 3
WATCHDOG_WINDOW_SEC = 600


def _panel_launch_cmd() -> list:
    if getattr(sys, "frozen", False):
        return [sys.executable]
    return [sys.executable, str(Path(__file__).resolve())]


def _detached_popen(cmd: list):
    # 不重定向标准输出：窗口版程序没有控制台时会自动把日志写进 panel.log
    kw = dict(close_fds=True)
    if IS_WIN:
        kw["creationflags"] = 0x00000008 | 0x00000200  # DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
    else:
        kw["start_new_session"] = True
    return subprocess.Popen(cmd, **kw)


def spawn_panel_watchdog():
    try:
        try:
            WATCHDOG_CLEAN.unlink()
        except FileNotFoundError:
            pass
        _detached_popen(_panel_launch_cmd() + ["--watchdog", str(os.getpid())])
    except Exception as e:
        print("watchdog spawn:", e)


def mark_panel_clean_exit():
    try:
        APP_DIR.mkdir(parents=True, exist_ok=True)
        WATCHDOG_CLEAN.write_text(str(os.getpid()), encoding="utf-8")
    except Exception:
        pass


def _wait_pid_exit(pid: int):
    if IS_WIN:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.OpenProcess.restype = ctypes.c_void_p
        k32.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
        k32.CloseHandle.argtypes = [ctypes.c_void_p]
        h = k32.OpenProcess(0x00100000, False, int(pid))  # SYNCHRONIZE
        if not h:
            return
        try:
            k32.WaitForSingleObject(ctypes.c_void_p(h), 0xFFFFFFFF)
        finally:
            k32.CloseHandle(ctypes.c_void_p(h))
        return
    while True:
        try:
            os.kill(int(pid), 0)
        except ProcessLookupError:
            return
        except PermissionError:
            pass
        except OSError:
            return
        time.sleep(1.0)


def _panel_instance_running() -> bool:
    if IS_WIN:
        try:
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.OpenMutexW.restype = ctypes.c_void_p
            k32.CloseHandle.argtypes = [ctypes.c_void_p]
            h = k32.OpenMutexW(0x00100000, False, f"Local\\GuardlineRP_{_desktop_tag()}")
            if h:
                k32.CloseHandle(ctypes.c_void_p(h))
                return True
        except Exception:
            pass
        return False
    try:
        import fcntl
        with open(APP_DIR / ".instance.lock", "a+", encoding="utf-8") as fp:
            try:
                fcntl.flock(fp.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                return True
            fcntl.flock(fp.fileno(), fcntl.LOCK_UN)
    except Exception:
        pass
    return False


def _youngest_peer_age() -> float:
    """另一个面板进程启动了多少秒；没有或查不到时返回很大的数。"""
    try:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        psapi = ctypes.WinDLL("psapi", use_last_error=True)
        k32.OpenProcess.restype = ctypes.c_void_p
        k32.CloseHandle.argtypes = [ctypes.c_void_p]
        k32.GetProcessTimes.argtypes = [ctypes.c_void_p] + [ctypes.c_void_p] * 4
        k32.QueryFullProcessImageNameW.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_wchar_p, ctypes.c_void_p]
        pids, got = (ctypes.c_uint32 * 8192)(), ctypes.c_uint32()
        psapi.EnumProcesses(pids, ctypes.sizeof(pids), ctypes.byref(got))
        me, best = os.path.normcase(sys.executable), 1e9
        for pid in pids[: got.value // 4]:
            if not pid or pid == os.getpid():
                continue
            h = k32.OpenProcess(0x1000, False, pid)  # QUERY_LIMITED_INFORMATION
            if not h:
                continue
            try:
                buf, n = ctypes.create_unicode_buffer(1024), ctypes.c_uint32(1024)
                if not k32.QueryFullProcessImageNameW(ctypes.c_void_p(h), 0, buf, ctypes.byref(n)) or os.path.normcase(buf.value) != me:
                    continue
                t = [ctypes.c_uint64() for _ in range(4)]
                if k32.GetProcessTimes(ctypes.c_void_p(h), *[ctypes.byref(x) for x in t]):
                    best = min(best, time.time() - (t[0].value / 1e7 - 11644473600))
            finally:
                k32.CloseHandle(ctypes.c_void_p(h))
        return best
    except Exception:
        return 1e9


MAC_SHOW_NOTE = "com.guardline.status.show"


def _bind_mac_app(api, teardown):
    """接管 Mac 的两个系统事件，必须在 webview.start 之前调用。
    退出（菜单、程序坞、⌘Q、注销、关机）：系统直接结束进程，webview.start 之后的代码不会执行，要在这里收尾，
    否则系统代理留着没人还原，守护进程还会把面板重新打开。
    点程序坞图标：开机启动时面板是隐藏的，Mac 又没有托盘，要自己把它显示出来。"""
    try:
        from webview.platforms.cocoa import BrowserView

        class _GLMacAppDelegate(BrowserView.AppDelegate):
            def applicationWillTerminate_(self, note):
                mark_panel_clean_exit()
                teardown()
                # 程序坞和 ⌘Q 直接从 Cocoa 退出，不会回到 entry()。与关闭窗口
                # 共用同一个退出路径，以免系统卸载运行库时后台线程还在访问它们。
                _end_now()

            def applicationShouldHandleReopen_hasVisibleWindows_(self, app, visible):
                try:
                    w = api._win.native
                    if w.isMiniaturized() or not w.isVisible():
                        api.restore_from_tray()
                        return False
                except Exception as e:
                    print("mac reopen:", repr(e))
                return True

        BrowserView.AppDelegate = _GLMacAppDelegate
    except Exception as e:
        print("mac app hook:", repr(e))
    # 内存紧张时系统会收回网页进程，窗口从此一片空白：重新载入界面
    try:
        from PyObjCTools import AppHelper
        from webview.platforms.cocoa import BrowserView as _BV
        lost = []

        def _reload(view):
            inst = _BV.get_instance("webview", view)
            if inst is None:
                return
            win = inst.pywebview_window
            if win is api._win:
                api._cage.on_ui_rebuilt()
            if win.real_url:
                inst.load_url(win.real_url)
            else:
                inst.load_html(win.html, "")

        class _GLMacBrowserDelegate(_BV.BrowserDelegate):
            def webViewWebContentProcessDidTerminate_(self, view):
                now = time.time()
                lost[:] = [t for t in lost if now - t < 120.0] + [now]
                delay = min(0.3 * 2 ** (len(lost) - 1), 15.0)
                print(f"[webview] {time.strftime('%Y-%m-%d %H:%M:%S')} 界面进程退出，{delay:.1f} 秒后重新载入（第 {len(lost)} 次）")
                AppHelper.callLater(delay, _reload, view)

        _BV.BrowserDelegate = _GLMacBrowserDelegate
    except Exception as e:
        print("mac view hook:", repr(e))
    # 面板在后台时又从安装盘等别处打开了另一份：那一份会直接退出，由它发通知，这里把窗口显示出来
    try:
        import objc
        from Foundation import NSDistributedNotificationCenter, NSObject

        def _on_show(self, note):
            api.restore_from_tray()

        cls = type("GLShowObserver", (NSObject,), {
            "glShow_": objc.selector(_on_show, selector=b"glShow:", signature=b"v@:@")})
        _bind_mac_app.observer = cls.alloc().init()  # 留一份引用，防止被回收
        NSDistributedNotificationCenter.defaultCenter().addObserver_selector_name_object_suspensionBehavior_(
            _bind_mac_app.observer, b"glShow:", MAC_SHOW_NOTE, None, 4)  # 4：程序不在前台时也立即送达
    except Exception as e:
        print("mac show hook:", repr(e))


def _system_shutting_down() -> bool:
    if IS_WIN:
        try:
            return bool(ctypes.windll.user32.GetSystemMetrics(0x2000))  # SM_SHUTTINGDOWN
        except Exception:
            return False
    return False


def _open_panel():
    try:
        app_bundle = None
        if IS_MAC and getattr(sys, "frozen", False):
            for p in Path(sys.executable).resolve().parents:
                if p.suffix == ".app":
                    app_bundle = p
                    break
        if app_bundle is not None:
            subprocess.run(["open", str(app_bundle)], capture_output=True, timeout=15)
        else:
            _detached_popen(_panel_launch_cmd())
    except Exception as e:
        print("[watchdog] relaunch failed:", e)


def relaunch_panel(parent_pid: int):
    """修复中心里点了“重新启动”：等旧的完全退出，再打开新的。"""
    _wait_pid_exit(parent_pid)
    time.sleep(0.6)
    print(f"[watchdog] {time.strftime('%Y-%m-%d %H:%M:%S')} 按用户要求重新启动面板")
    _open_panel()


def run_panel_watchdog(parent_pid: int):
    print(f"[watchdog] {time.strftime('%Y-%m-%d %H:%M:%S')} 守护中，监视面板 pid {parent_pid}")
    _wait_pid_exit(parent_pid)
    time.sleep(3.0)
    try:
        if WATCHDOG_CLEAN.read_text("utf-8").strip() == str(parent_pid):
            print(f"[watchdog] 面板正常退出，守护结束")
            return
    except Exception:
        pass
    if not bool(load_cfg().get("panel_watchdog", True)):
        print("[watchdog] 已关闭意外退出自动重启，不重启")
        return
    if _system_shutting_down():
        print("[watchdog] 系统正在关机 / 注销，不重启")
        return
    if _panel_instance_running():
        print("[watchdog] 已有面板在运行，不重复打开")
        return
    now = time.time()
    try:
        hist = [float(t) for t in json.loads(WATCHDOG_STATE.read_text("utf-8")).get("restarts", [])]
    except Exception:
        hist = []
    hist = [t for t in hist if now - t < WATCHDOG_WINDOW_SEC]
    if len(hist) >= WATCHDOG_MAX_RESTARTS:
        print(f"[watchdog] {time.strftime('%Y-%m-%d %H:%M:%S')} 短时间内多次意外退出，已停止自动重启")
        return
    hist.append(now)
    try:
        APP_DIR.mkdir(parents=True, exist_ok=True)
        WATCHDOG_STATE.write_text(json.dumps({"restarts": hist}), "utf-8")
    except Exception:
        pass
    print(f"[watchdog] {time.strftime('%Y-%m-%d %H:%M:%S')} 面板意外退出（pid {parent_pid}），正在重新打开")
    _open_panel()


def run_gui(start_hidden: bool = False):
    _mutex = None
    _wake_evt = None
    _posix_lock_fp = None
    k32 = None
    is_single = not os.environ.get("PANEL_PAGE")
    if IS_WIN:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateMutexW.restype = ctypes.c_void_p
        k32.CreateEventW.restype = ctypes.c_void_p
        k32.SetEvent.argtypes = [ctypes.c_void_p]
        k32.CloseHandle.argtypes = [ctypes.c_void_p]
        k32.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
        if is_single:
            dtag = _desktop_tag()
            mutex_name = f"Local\\GuardlineRP_{dtag}"
            wake_name = f"Local\\GuardlineRPWake_{dtag}"
            _mutex = k32.CreateMutexW(None, False, mutex_name)
            already = ctypes.get_last_error() == 183
            _wake_evt = k32.CreateEventW(None, False, False, wake_name)
            if already:
                if start_hidden:
                    if _wake_evt:
                        k32.CloseHandle(ctypes.c_void_p(_wake_evt))
                    if _mutex:
                        k32.CloseHandle(ctypes.c_void_p(_mutex))
                    return
                if _wake_evt:
                    k32.SetEvent(ctypes.c_void_p(_wake_evt))
                u32 = ctypes.windll.user32
                u32.FindWindowW.restype = ctypes.c_void_p
                shown = False
                # 前一个可能还在加载，或刚从托盘醒来：给足时间，别把好好的面板结束掉
                t_wait = t_chk = time.monotonic()
                limit = 30.0 if _youngest_peer_age() < 30 else 8.0
                while time.monotonic() - t_wait < limit:
                    if time.monotonic() - t_chk > 1.0:
                        t_chk = time.monotonic()
                        if _youngest_peer_age() > 1e8:
                            break  # 前一个已经退出，直接打开新的
                    existing = (
                        u32.FindWindowW(None, "Guardline Status")
                        or u32.FindWindowW(None, "TR3000 面板")
                        or u32.FindWindowW(None, "路由器面板")
                    )
                    if existing:
                        if u32.IsIconic(ctypes.c_void_p(existing)):
                            u32.ShowWindow(ctypes.c_void_p(existing), 9)
                        if u32.IsWindowVisible(ctypes.c_void_p(existing)):
                            _raise_window(existing)
                            shown = True
                            break
                    time.sleep(0.05)
                if _wake_evt:
                    k32.CloseHandle(ctypes.c_void_p(_wake_evt))
                    _wake_evt = None
                if _mutex:
                    k32.CloseHandle(ctypes.c_void_p(_mutex))
                    _mutex = None
                if shown:
                    return
                # No visible window appeared after wake signal — clean stale zombie processes and self-heal.
                try:
                    subprocess.run(
                        ["taskkill", "/F", "/FI", f"PID ne {os.getpid()}", "/IM", "RouterPanel.exe"],
                        capture_output=True,
                        creationflags=0x08000000,
                        timeout=5,
                    )
                except Exception:
                    pass
                time.sleep(0.3)
                _mutex = k32.CreateMutexW(None, False, mutex_name)
                _wake_evt = k32.CreateEventW(None, False, False, wake_name)
        if not ensure_webview2_runtime():
            if _wake_evt:
                k32.CloseHandle(ctypes.c_void_p(_wake_evt))
            if _mutex:
                k32.CloseHandle(ctypes.c_void_p(_mutex))
            return
    elif is_single:
        try:
            import fcntl
            APP_DIR.mkdir(parents=True, exist_ok=True)
            _posix_lock_fp = open(APP_DIR / ".instance.lock", "w", encoding="utf-8")
            fcntl.flock(_posix_lock_fp.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            _posix_lock_fp.write(str(os.getpid()))
            _posix_lock_fp.flush()
        except OSError:
            if IS_MAC and not start_hidden:
                try:
                    from Foundation import NSDistributedNotificationCenter
                    NSDistributedNotificationCenter.defaultCenter().postNotificationName_object_userInfo_deliverImmediately_(
                        MAC_SHOW_NOTE, None, None, True)
                except Exception:
                    pass
                try:
                    subprocess.run(
                        ["osascript", "-e", 'tell application "Guardline Status" to activate'],
                        capture_output=True, timeout=3,
                    )
                except Exception:
                    pass
            return

    import webview
    if IS_WIN:
        try:
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("Guardline.RouterPanel.v5")
            import winreg      # 系统通知上显示正式名称与图标，不显示内部编号
            with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, r"Software\Classes\AppUserModelId\Guardline.RouterPanel.v5", 0, winreg.KEY_SET_VALUE) as k:
                winreg.SetValueEx(k, "DisplayName", 0, winreg.REG_SZ, "Guardline Status")
                winreg.SetValueEx(k, "IconUri", 0, winreg.REG_SZ, str(HERE / "icon.png"))
        except Exception:
            pass
    try:
        backend = Backend()
    except mac_deployment.DeploymentError as exc:
        import AppKit
        AppKit.NSApplication.sharedApplication()
        alert = AppKit.NSAlert.alloc().init()
        alert.setMessageText_(str(exc))
        alert.setInformativeText_(
            "已保留原登录配置。请从本机备份恢复 ~/Library/Application Support/"
            "Guardline Status/Deployment-v1，或使用旧版安装和迁移工具恢复组件后重试。")
        alert.addButtonWithTitle_("退出")
        alert.runModal()
        return
    if not backend._cfg.get("privacy_consent_v1", False):
        start_hidden = False
    backend.start()
    api = Api(backend)
    fast_srv, fast_url, fast_token = start_local_fast_server(backend, api, ct_bridge=None)
    # 内置代理内核只由单实例主窗口托管，避免多个进程争用同一内核目录与系统代理
    core, core_err = start_mihomo_core() if is_single else (None, "内置代理内核仅在主窗口中运行")
    api._core, api._core_err = core, core_err
    backend.bind_account_guard(None, lambda: api._core)
    if is_single:
        api._repair.start_watch()
        api._portal.start()
        api.start_live_watch()
    if IS_WIN:   # 兼容显示模式：界面不用显卡绘制。重新启动的面板会继承旧参数，所以关掉时也要清一次
        _wa = [x for x in os.environ.pop("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS", "").split() if x != "--disable-gpu"]
        if backend._cfg.get("ui_soft"):
            _wa.append("--disable-gpu")
        if _wa:
            os.environ["WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS"] = " ".join(_wa)
    html, bg = build_ui_html(backend._cfg, fast_url=fast_url, fast_token=fast_token)
    init_w, init_h = 1380, 868
    win_x, win_y = None, None
    min_sz = (1000, 650)
    if IS_MAC:
        try:
            import AppKit  # type: ignore
            ms = AppKit.NSScreen.mainScreen()
            if ms is not None:
                full = ms.frame()
                vis = ms.visibleFrame()
                uw, uh = int(vis.size.width), int(vis.size.height)
                menu_h = int(full.size.height - (vis.origin.y + vis.size.height))
                init_w = min(max(1120, min(1420, int(uw * 0.88))), max(900, uw - 20))
                init_h = min(max(720, min(888, int(uh * 0.92))), max(580, uh - 14))
                win_x = int(vis.origin.x + max(0, (uw - init_w) // 2))
                win_y = int(menu_h + max(4, (uh - init_h) // 2))
                min_sz = (min(820, init_w), min(540, init_h))
        except Exception:
            pass
    else:
        try:
            scr = webview.screens[0] if getattr(webview, "screens", None) else None
            if scr and scr.width and scr.height:
                init_w = max(1120, min(1420, int(scr.width * 0.84)))
                init_h = max(720, min(888, int(scr.height * 0.84)))
                init_w = min(init_w, max(960, int(scr.width - 24)))
                init_h = min(init_h, max(600, int(scr.height - 48)))
        except Exception:
            pass
    win = webview.create_window(
        "Guardline Status",
        html=html,
        js_api=_wrap_js_api(api),
        x=win_x,
        y=win_y,
        width=init_w,
        height=init_h,
        min_size=min_sz,
        frameless=True,
        easy_drag=False,
        shadow=True,
        background_color=bg,
        on_top=bool(backend._cfg.get("topmost")),
        text_select=True,
        hidden=bool(start_hidden and not IS_WIN),
    )
    api._win = win
    api._cage.bind_window(win)
    if IS_WIN:
        import webview_guard
        webview_guard.install()
        win._gl_on_rebuild = api._cage.on_ui_rebuilt
        _bind_splashless_reveal(win, api=api, start_hidden=start_hidden)
        if is_single:
            def _on_main_shown():
                _setup_tray(win, api)
                # 开启了后台跟随 IP 时区（且用户未主动关闭悬浮窗）或用户上次开启了悬浮窗时，自动浮现桌面悬浮窗
                if not os.environ.get("PANEL_PAGE"):
                    want_hud = bool(backend._cfg.get("float_hud_enabled", False)) or (
                        backend._isolation._is_ip_tz_sync_enabled()
                        and not bool(backend._cfg.get("float_hud_user_dismissed", False))
                    )
                    if want_hud:
                        backend._cfg["float_hud_enabled"] = True
                        api._hud.show()
            win.events.shown += _on_main_shown
    elif IS_MAC and is_single:
        def _on_mac_shown():
            if not os.environ.get("PANEL_PAGE"):
                want_hud = bool(backend._cfg.get("float_hud_enabled", False)) or (
                    backend._isolation._is_ip_tz_sync_enabled()
                    and not bool(backend._cfg.get("float_hud_user_dismissed", False))
                )
                if want_hud:
                    backend._cfg["float_hud_enabled"] = True
                    api._hud.show()
        win.events.shown += _on_mac_shown

    torn = []

    def _teardown():
        """收尾只做一次：先还原系统代理，再收虚拟机、时区和其余连接；某一步出错不影响后面。"""
        if torn:
            return
        torn.append(1)
        threading.Thread(target=lambda: (time.sleep(25), _end_now()), daemon=True).start()  # 某一步卡住也要能退出

        try:
            fast_srv.shutdown()
            fast_srv.server_close()
        except Exception as e:
            print("teardown:", repr(e))

        def _core_down():
            if core is not None:
                core.shutdown()  # 停止内核并恢复系统代理

        for step in ((_core_down, api._portal.shutdown, api._hud.destroy, api._cage.shutdown, api._cleanup_tray, backend.shutdown) if IS_MAC
                     else (api._portal.shutdown, api._hud.destroy, api._cage.shutdown, _core_down, api._cleanup_tray, backend.shutdown)):
            try:
                step()
            except Exception as e:
                print("teardown:", repr(e))

    stop_wake = threading.Event()
    if IS_WIN and is_single and _wake_evt and k32 is not None:
        def _wake_loop():
            while not stop_wake.is_set():
                if k32.WaitForSingleObject(ctypes.c_void_p(_wake_evt), 400) == 0:
                    if stop_wake.is_set():
                        break
                    api.restore_from_tray()
        threading.Thread(target=_wake_loop, daemon=True).start()

    try:
        _dbg = False if getattr(sys, "frozen", False) else bool(os.environ.get("PANEL_DEBUG"))
        # 打包后的 Mac 应用使用 Info.plist 中带留白的 .icns，避免覆盖程序坞图标。
        _ico = None
        if not (IS_MAC and getattr(sys, "frozen", False)):
            _ico = str(ICON) if (IS_WIN and ICON.exists()) else (str(ICON_PNG) if ICON_PNG.exists() else None)
        if is_single and not os.environ.get("PANEL_NO_WATCHDOG"):
            spawn_panel_watchdog()
        if IS_MAC:
            _bind_mac_app(api, _teardown)
        webview.start(debug=_dbg, icon=_ico)
        mark_panel_clean_exit()
    finally:
        stop_wake.set()
        _teardown()
        if _posix_lock_fp is not None:
            try:
                _posix_lock_fp.close()
            except Exception:
                pass
        if k32 is not None and _wake_evt:
            try:
                k32.CloseHandle(ctypes.c_void_p(_wake_evt))
            except Exception:
                pass
        if k32 is not None and _mutex:
            try:
                k32.CloseHandle(ctypes.c_void_p(_mutex))
            except Exception:
                pass


# ================================================================== 命令行自检
def cli_check():
    try:
        b = Backend()
    except mac_deployment.DeploymentError as exc:
        sys.exit(str(exc))
    print("探测局域网网关:", detect_gateways())
    if not b.start():
        sys.exit("未登录：请先打开面板登录")
    for _ in range(80):
        if b.snapshot().get("router"):
            break
        time.sleep(0.25)
    time.sleep(2.5)
    snap = b.snapshot()
    scan = b.scan_wifi()
    b.stop()
    print("状态:", snap["status"], snap.get("user"), "@", snap.get("host"), snap.get("build_error", ""))
    print("无线桥接状态:", snap.get("bridge"))
    print("扫描到热点数:", len(scan.get("networks", [])), "样例:", scan.get("networks", [])[:4])


def _trim_log(path: Path, limit: int = 4 * 1024 * 1024):
    """日志超过 4MB 就只留一份旧的，避免长期开着把磁盘写满。"""
    try:
        if path.stat().st_size > limit:
            os.replace(path, str(path) + ".old")
    except OSError:
        pass


def _end_now():
    """收尾已经做完，直接结束进程。正常返回会一直等界面调用的线程：
    Mac 上点「关闭」退出时，那个线程在等页面回应，而窗口循环已经结束，进程和窗口会永远停在那里。"""
    for f in (sys.stdout, sys.stderr):
        try:
            f.flush()
        except Exception:
            pass
    os._exit(0)


def entry():
    import logging
    logging.getLogger("paramiko").setLevel(logging.CRITICAL)  # 设备离线重试时会反复打印整段英文报错
    if sys.stderr is None:
        APP_DIR.mkdir(parents=True, exist_ok=True)
        _trim_log(APP_DIR / "panel.log")
        sys.stdout = sys.stderr = open(APP_DIR / "panel.log", "a", encoding="utf-8", errors="backslashreplace", buffering=1)
    if len(sys.argv) >= 3 and sys.argv[1] == "--watchdog":
        try:
            APP_DIR.mkdir(parents=True, exist_ok=True)
            sys.stdout = sys.stderr = open(APP_DIR / "panel.log", "a", encoding="utf-8", errors="backslashreplace", buffering=1)
        except Exception:
            pass
        try:
            if "--relaunch" in sys.argv:
                relaunch_panel(int(sys.argv[2]))
            else:
                run_panel_watchdog(int(sys.argv[2]))
        except Exception as e:
            print("[watchdog]", repr(e))
        return
    if "--proxy-reset" in sys.argv:
        try:
            stop = "--stop" in sys.argv
            print("[proxy-reset]", time.strftime("%Y-%m-%d %H:%M:%S"), "已还原系统代理" if _import_mihomo_core().release_leftover(MIHOMO_DIR, stop) else "不用处理")
            if stop:
                _mark_proxy_reset(False)
        except Exception as e:
            print("[proxy-reset]", repr(e))
        return
    if len(sys.argv) >= 2 and sys.argv[1] == "--check":
        cli_check()
    else:
        run_gui(start_hidden=("--autostart" in sys.argv))
        _end_now()


if __name__ == "__main__":
    entry()
