# -*- coding: utf-8 -*-
"""Guardline 环境隔离核心引擎（集成于 Guardline Status）。

包含六大模块的全部原生能力：
  1. 傻瓜设置（自动检测出口国家 + 全球 243 个国家/地区预设 · 一键清缓存 / 换指纹 / 改时区语言 / 暂存身份）
  2. Claude 身份保险库（空身份 / 当前身份 / 暂存身份、AES-256-GCM + DPAPI 加密归档、7 项工作区保留策略、
     联动独立指纹浏览器、PBKDF2-SHA256 密码加密导出导入、Claude 文件残留扫描清理、Claude Code CLI 卸载重装）
  3. 独立指纹浏览器（自动复用本机引擎或一键下载校验、指纹种子/代理/语言/时区/WebRTC 防泄露、
     本地回环实测页回报核验、仅清缓存与全量重置、设为默认浏览器）
  4. 出口与防泄露实测（Claude 4 域名严格探针 + 6 大权威 IP/DNS/WebRTC 检测站内嵌窗口 / 指纹浏览器打开）
  5. 电脑环境设置（CLDR 447 项时区核验修改、当前用户首选语言/区域格式、Windows 定位权限检查与关闭）
  6. 网络资源与 AI 双语部署提示词
"""
from __future__ import annotations

import base64
import contextlib
import ctypes
import errno
from concurrent.futures import ThreadPoolExecutor
import hashlib
import hmac
import http.client
import http.server
import io
import json
import os
from pathlib import Path, PurePosixPath
import platform
import random
import re
import secrets
import shutil
import socket
import sqlite3
import ssl
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
import zipfile
import zlib

from local_monitor import default_next_hop

IS_WIN = sys.platform == "win32"
IS_MAC = sys.platform == "darwin"


def _mac_product_version() -> str:
    if not IS_MAC:
        return ""
    try:
        r = subprocess.run(["sw_vers", "-productVersion"], capture_output=True, text=True, timeout=5)
        v = (r.stdout or "").strip()
        if v:
            return v
    except Exception:
        pass
    try:
        return platform.mac_ver()[0] or ""
    except Exception:
        return ""


def _ver_tuple(v: str) -> tuple:
    out = []
    for x in str(v or "").split(".")[:3]:
        try:
            out.append(int(x))
        except Exception:
            break
    return tuple(out)

if IS_WIN:
    import ctypes.wintypes as wt
    import msvcrt
    import winreg
else:
    wt = None  # type: ignore
    msvcrt = None  # type: ignore
    winreg = None  # type: ignore

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from isolation_data import (
    QuietServer,
    plain_err,
    ACCOUNT_KEYS,
    AI_ICONS,
    BROWSER_CACHE_PATHS,
    BROWSER_ENGINE_SHA256,
    BROWSER_ENGINE_URL,
    BROWSER_ENGINE_VERSION,
    BROWSER_SITE_DATA_PATHS,
    CLAUDE_CLI_PS1,
    CREDENTIAL_KEYS,
    DESKTOP_STORAGE_NAMES,
    GEO_CITY_PRESETS,
    IANA_GEO_COORDS,
    INSPECT_SITES,
    PROVIDERS,
    REGIONS,
    SETTINGS_IDENTITY_KEYS,
    TZ_MAP,
    WINDOWS_REGION_PS1,
)

HERE = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
if IS_MAC:
    APPDATA = Path.home() / "Library" / "Application Support"
    LOCALAPPDATA = Path.home() / "Library" / "Caches"
    USER_HOME = Path.home().resolve()
else:
    APPDATA = Path(os.environ.get("APPDATA", str(Path.home() / "AppData/Roaming")))
    LOCALAPPDATA = Path(os.environ.get("LOCALAPPDATA", str(Path.home() / "AppData/Local")))
    USER_HOME = Path(os.environ.get("USERPROFILE", str(Path.home()))).resolve()

ISOLATION_DIR = APPDATA / "RouterPanel" / "isolation"
_LEGACY_ISOLATION_DIR = APPDATA / "RouterPanel" / ("\x63\x63\x62\x61\x67\x61")
if not ISOLATION_DIR.exists() and _LEGACY_ISOLATION_DIR.is_dir():
    try:
        _LEGACY_ISOLATION_DIR.rename(ISOLATION_DIR)
    except OSError:
        shutil.copytree(_LEGACY_ISOLATION_DIR, ISOLATION_DIR, dirs_exist_ok=True)

VAULT_DIR = ISOLATION_DIR / "identity-vault"
ARCHIVES_DIR = VAULT_DIR / "archives"
BROWSER_ROOT = ISOLATION_DIR / "browser"
ENGINES_ROOT = ISOLATION_DIR / "engines"
LOCAL_ENGINE_DIR = LOCALAPPDATA / "RouterPanel" / ("MacBrowser" if IS_MAC else "WindowsBrowser")
SHARED_BROWSER_ENGINE_JSON = ISOLATION_DIR / "browser_engine.json"
KR_EXT_ID = "pglcnhkjbhlfggfmppamnkobbjegjahl"
KR_EXT_FOLDER_NAME = "Claude-区域环境插件"
KR_EXT_BUNDLED_DIR = HERE / "claude_env_extension"
KR_EXT_STAGE_DIR = ISOLATION_DIR / "extensions" / KR_EXT_FOLDER_NAME
KR_EXT_GECKO_STAGE_DIR = ISOLATION_DIR / "extensions" / f"{KR_EXT_FOLDER_NAME}-Gecko"
GECKO_ENV_JSON = ISOLATION_DIR / "extensions" / "gecko_env.json"
GECKO_OPEN_JSON = ISOLATION_DIR / "extensions" / "gecko_open.json"
GECKO_CACHE_PATHS = (
    "cache2",
    "startupCache",
    "thumbnails",
    "shader-cache",
    "jumpListCache",
    "OfflineCache",
    "safebrowsing",
)
GECKO_SITE_DATA_PATHS = (
    "cookies.sqlite",
    "cookies.sqlite-wal",
    "cookies.sqlite-shm",
    "webappsstore.sqlite",
    "storage/default",
    "sessionstore.jsonlz4",
    "sessionstore-backups",
)
CLAUDE_UNSUPPORTED_CC = frozenset({"CN", "HK", "MO", "RU", "BY", "IR", "SY", "CU", "KP", "AF", "VE"})

VAULT_MAGIC = b"GLIDPY01"
LEGACY_VAULT_MAGICS = (b"GLIDPY01", b"\x42\x41\x47\x41PY01")
PORTABLE_MAGIC = b"GLIDPRT1"
LEGACY_PORTABLE_MAGICS = (b"GLIDPRT1", b"\x42\x41\x47\x41PRT1")
PBKDF2_ITERS = 600_000
CREATE_NO_WINDOW = 0x08000000 if IS_WIN else 0

DEFAULT_POLICY = {
    "skills": True,
    "plugins": True,
    "mcp": True,
    "settings": True,
    "projects": True,
    "history": False,
    "cache": False,
}

LOCK_REL_PATHS = (
    ".claude/.oauth_refresh.lock",
    ".claude/.oauth_refresh.lock.owner",
    ".claude/daemon.lock",
    ".claude.lock",
    ".claude.json.lock",
)

CLAUDE_TARGETS = (
    ("Web 主站入口", "claude.ai", "https://claude.ai/"),
    ("API 核心网关", "api.anthropic.com", "https://api.anthropic.com/"),
    ("开发者控制台", "platform.claude.com", "https://platform.claude.com/"),
    ("CLI 组件更新源", "downloads.claude.ai", "https://downloads.claude.ai/claude-code-releases/latest"),
)

VALID_BROWSER_LANGS = (
    "en-US", "en-CA", "en-GB", "en-SG", "en-AU", "en-NZ", "en-IE", "en-IN", "en-PH", "en-ZA", "en",
    "zh-Hans", "zh-Hant", "ja", "ko", "ms", "th", "vi", "id", "fil", "bn", "hi",
    "fr", "de", "es", "it", "pt-BR", "pt-PT", "nl", "sv", "nb", "da", "fi",
    "pl", "cs", "sk", "hu", "ro", "bg", "el", "hr", "sl", "sr", "et", "lv", "lt",
    "tr", "uk", "ru", "ar", "he",
)


# ================================================================== 底层加密与文件辅助（Windows DPAPI / macOS 硬件绑定）
_MAC_DPAPI_KEY: bytes | None = None


def _mac_vault_hw_key() -> bytes:
    global _MAC_DPAPI_KEY
    if _MAC_DPAPI_KEY is None:
        hw_uuid = ""
        if IS_MAC:
            try:
                r = subprocess.run(["ioreg", "-rd1", "-c", "IOPlatformExpertDevice"], capture_output=True, text=True, timeout=3)
                m = re.search(r'"IOPlatformUUID"\s*=\s*"([^"]+)"', r.stdout or "")
                if m:
                    hw_uuid = m.group(1).strip()
            except Exception:
                pass
        if not hw_uuid:
            hw_uuid = f"{socket.gethostname()}|{USER_HOME}"
        uid_s = str(os.getuid()) if hasattr(os, "getuid") else "0"
        _MAC_DPAPI_KEY = hashlib.pbkdf2_hmac(
            "sha256",
            f"GL-ISO-MAC-VAULT|{hw_uuid}|{uid_s}".encode("utf-8"),
            b"GuardlineIsoMacVaultV1",
            60000,
            dklen=32,
        )
    return _MAC_DPAPI_KEY


if IS_WIN:
    class _DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wt.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    _crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    _k32_dpapi = ctypes.WinDLL("kernel32", use_last_error=True)
    for _dp_fn in (_crypt32.CryptProtectData, _crypt32.CryptUnprotectData):
        _dp_fn.argtypes = [
            ctypes.POINTER(_DATA_BLOB), ctypes.c_wchar_p, ctypes.POINTER(_DATA_BLOB),
            ctypes.c_void_p, ctypes.c_void_p, wt.DWORD, ctypes.POINTER(_DATA_BLOB),
        ]
        _dp_fn.restype = wt.BOOL
    _k32_dpapi.LocalFree.argtypes = [ctypes.c_void_p]
    _k32_dpapi.LocalFree.restype = ctypes.c_void_p


def _dpapi_crypt(data: bytes, encrypt: bool) -> bytes:
    if not IS_WIN:
        k = _mac_vault_hw_key()
        if encrypt:
            nonce = secrets.token_bytes(12)
            return b"GLMV1" + nonce + AESGCM(k).encrypt(nonce, data, b"GLMV1")
        if len(data) < 5 + 12 + 16 or data[:5] != b"GLMV1":
            raise RuntimeError("该备份并非由本机创建，无法打开。")
        return AESGCM(k).decrypt(data[5:17], data[17:], b"GLMV1")
    buf = ctypes.create_string_buffer(data, max(1, len(data)))
    inp = _DATA_BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    out = _DATA_BLOB()
    fn = _crypt32.CryptProtectData if encrypt else _crypt32.CryptUnprotectData
    ok = fn(ctypes.byref(inp), None, None, None, None, 0, ctypes.byref(out))
    if not ok:
        raise RuntimeError("Windows 加密服务无响应，请重启系统后重试。")
    try:
        return ctypes.string_at(out.pbData, out.cbData) if out.cbData else b""
    finally:
        _ = buf
        if out.pbData:
            _k32_dpapi.LocalFree(ctypes.cast(out.pbData, ctypes.c_void_p))


def _win_long(path: str | os.PathLike) -> str:
    """转换为 Windows \\\\?\\ 扩展长度路径；macOS/POSIX 直接返回绝对路径。"""
    s = os.path.abspath(os.fspath(path))
    if not IS_WIN:
        return s
    if s.startswith("\\\\?\\"):
        return s
    if s.startswith("\\\\"):
        return "\\\\?\\UNC\\" + s[2:]
    return "\\\\?\\" + s


def _is_reparse_point(path: str | os.PathLike) -> bool:
    try:
        lp = _win_long(path)
        st = os.lstat(lp)
        return bool(getattr(st, "st_file_attributes", 0) & 0x400) or os.path.islink(lp)
    except OSError:
        return False


def _strip_win_long(s: str) -> str:
    if s.startswith("\\\\?\\UNC\\"):
        return "\\\\" + s[8:]
    if s.startswith("\\\\?\\"):
        return s[4:]
    return s


def _is_safe_user_target(real_p: Path, allow_user_home: bool = False) -> bool:
    """允许指向其他磁盘分区的用户数据目录/文件，
    仅拒绝磁盘根目录、（当 allow_user_home=False 时）用户主目录根路径本身以及操作系统受保护系统目录。"""
    try:
        s = _strip_win_long(os.path.abspath(os.fspath(real_p)))
    except Exception:
        return False
    p = Path(s)
    if len(p.parts) <= 1 or p == Path(p.anchor):
        return False
    if not allow_user_home:
        for home_cand in (USER_HOME, Path(_strip_win_long(os.path.realpath(os.fspath(USER_HOME))))):
            try:
                uh = _strip_win_long(os.path.abspath(os.fspath(home_cand)))
                if os.path.normcase(s.rstrip("\\/")) == os.path.normcase(uh.rstrip("\\/")):
                    return False
            except Exception:
                pass
    if IS_WIN:
        norm = os.path.normcase(s.rstrip("\\/"))
        for env_k, fb in (
            ("SystemRoot", r"C:\Windows"),
            ("ProgramFiles", r"C:\Program Files"),
            ("ProgramFiles(x86)", r"C:\Program Files (x86)"),
        ):
            v = os.environ.get(env_k) or fb
            if v:
                pr = os.path.normcase(os.path.abspath(v).rstrip("\\/"))
                if norm == pr or norm.startswith(pr + "\\"):
                    return False
    else:
        norm = s.rstrip("/")
        for pr in ("/System", "/usr", "/bin", "/sbin", "/etc", "/private/etc", "/var/root", "/Applications"):
            if norm == pr or norm.startswith(pr + "/"):
                return False
    return True


def _resolve_safe_dir(path: str | os.PathLike, allow_user_home: bool = False) -> Path | None:
    try:
        lp = _win_long(path)
        if not os.path.exists(lp) or not os.path.isdir(lp):
            return None
        real_s = _strip_win_long(os.path.realpath(os.path.abspath(os.fspath(path))))
        real_p = Path(real_s)
        if not os.path.isdir(_win_long(real_p)) or not _is_safe_user_target(real_p, allow_user_home=allow_user_home):
            return None
        return real_p
    except OSError:
        return None


def _resolve_safe_file(path: str | os.PathLike) -> Path | None:
    try:
        lp = _win_long(path)
        if not os.path.exists(lp) or not os.path.isfile(lp):
            return None
        real_s = _strip_win_long(os.path.realpath(os.path.abspath(os.fspath(path))))
        real_p = Path(real_s)
        if (
            not os.path.isfile(_win_long(real_p))
            or not _is_safe_user_target(real_p, allow_user_home=False)
            or not _is_safe_user_target(real_p.parent, allow_user_home=True)
        ):
            return None
        return real_p
    except OSError:
        return None


def _clear_dir_contents_long(real_dir: Path):
    """清空目标目录内部子项，但保留该目录本身（用于保留磁盘迁移联接点/目录软链外壳）。"""
    lp_dir = _win_long(real_dir)
    if not os.path.isdir(lp_dir):
        return
    try:
        names = os.listdir(lp_dir)
    except OSError:
        return
    for name in names:
        child = os.path.join(lp_dir, name)
        if _is_reparse_point(child):
            try:
                if IS_WIN and os.path.isdir(child) and not os.path.islink(child):
                    os.rmdir(child)
                else:
                    os.unlink(child)
            except OSError:
                pass
        elif os.path.isdir(child):
            _rmtree_long(child)
        else:
            _unlink_long(child)


def _clear_or_remove_dir_long(path: str | os.PathLike):
    """普通目录直接递归删除；合法目录联接点/符号链接保留链接外壳，仅清空其目标目录内容。"""
    lp = _win_long(path)
    if not os.path.lexists(lp):
        return
    if _is_reparse_point(lp):
        real_d = _resolve_safe_dir(path)
        if real_d is not None:
            _clear_dir_contents_long(real_d)
        return
    _rmtree_long(lp)


def _rmtree_long(path: str | os.PathLike):
    lp = _win_long(path)
    if not os.path.lexists(lp) or _is_reparse_point(lp):
        return

    def _on_err(func, p, _exc):
        try:
            os.chmod(p, 0o666)
            func(p)
        except OSError:
            pass

    shutil.rmtree(lp, onerror=_on_err)


def _unlink_long(path: str | os.PathLike):
    lp = _win_long(path)
    if not os.path.lexists(lp) or _is_reparse_point(lp):
        return
    try:
        os.chmod(lp, 0o666)
    except OSError:
        pass
    try:
        os.unlink(lp)
    except OSError:
        pass


def _copytree_long(src: str | os.PathLike, dst: str | os.PathLike):
    lp_src = _win_long(src)
    lp_dst = _win_long(dst)
    if not os.path.isdir(lp_src) or _is_reparse_point(lp_src):
        return
    shutil.copytree(lp_src, lp_dst, symlinks=False, dirs_exist_ok=True)


def _dir_size_safe(path: Path) -> int:
    try:
        lp = _win_long(path)
        if not os.path.lexists(lp):
            return 0
        if os.path.isfile(lp):
            rf = _resolve_safe_file(path) if _is_reparse_point(lp) else path
            return os.stat(_win_long(rf)).st_size if rf else 0
        real_root = _resolve_safe_dir(path)
        if real_root is None:
            return 0
        total = 0
        visited = {os.path.normcase(str(real_root))}
        stack = [real_root]
        while stack:
            cur_dir = stack.pop()
            lp_cur = _win_long(cur_dir)
            try:
                with os.scandir(lp_cur) as it:
                    entries = list(it)
            except OSError:
                continue
            for entry in entries:
                ep = entry.path
                if _is_reparse_point(ep):
                    sd = _resolve_safe_dir(ep)
                    if sd is not None:
                        k = os.path.normcase(str(sd))
                        if k not in visited:
                            visited.add(k)
                            stack.append(sd)
                        continue
                    sf = _resolve_safe_file(ep)
                    if sf is not None:
                        try:
                            total += os.stat(_win_long(sf)).st_size
                        except OSError:
                            pass
                    continue
                try:
                    if entry.is_dir(follow_symlinks=False):
                        sd = Path(_strip_win_long(os.path.abspath(ep)))
                        k = os.path.normcase(str(sd))
                        if k not in visited:
                            visited.add(k)
                            stack.append(sd)
                    elif entry.is_file(follow_symlinks=False):
                        total += entry.stat(follow_symlinks=False).st_size
                except OSError:
                    pass
        return total
    except OSError:
        return 0


if IS_WIN:
    class _UNICODE_STRING(ctypes.Structure):
        _fields_ = [("Length", wt.USHORT), ("MaximumLength", wt.USHORT), ("Buffer", ctypes.c_void_p)]

    class _PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", wt.DWORD), ("cntUsage", wt.DWORD), ("th32ProcessID", wt.DWORD),
            ("th32DefaultHeapID", ctypes.c_size_t), ("th32ModuleID", wt.DWORD), ("cntThreads", wt.DWORD),
            ("th32ParentProcessID", wt.DWORD), ("pcPriClassBase", ctypes.c_long), ("dwFlags", wt.DWORD),
            ("szExeFile", ctypes.c_wchar * 260),
        ]

    class _TOKEN_USER(ctypes.Structure):
        _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wt.DWORD)]

    _k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _ntdll = ctypes.WinDLL("ntdll")
    _adv32 = ctypes.WinDLL("advapi32", use_last_error=True)
    _u32 = ctypes.WinDLL("user32", use_last_error=True)

    _k32.GetCurrentProcess.argtypes = []
    _k32.GetCurrentProcess.restype = ctypes.c_void_p
    _k32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
    _k32.OpenProcess.restype = ctypes.c_void_p
    _k32.CloseHandle.argtypes = [ctypes.c_void_p]
    _k32.CloseHandle.restype = wt.BOOL
    _k32.TerminateProcess.argtypes = [ctypes.c_void_p, wt.UINT]
    _k32.TerminateProcess.restype = wt.BOOL
    _k32.CreateToolhelp32Snapshot.argtypes = [wt.DWORD, wt.DWORD]
    _k32.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
    _k32.Process32FirstW.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    _k32.Process32FirstW.restype = wt.BOOL
    _k32.Process32NextW.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    _k32.Process32NextW.restype = wt.BOOL
    _k32.QueryFullProcessImageNameW.argtypes = [ctypes.c_void_p, wt.DWORD, ctypes.c_wchar_p, ctypes.POINTER(wt.DWORD)]
    _k32.QueryFullProcessImageNameW.restype = ctypes.BOOL if hasattr(ctypes, "BOOL") else wt.BOOL
    _k32.CreateFileW.argtypes = [
        ctypes.c_wchar_p, wt.DWORD, wt.DWORD, ctypes.c_void_p, wt.DWORD, wt.DWORD, ctypes.c_void_p,
    ]
    _k32.CreateFileW.restype = ctypes.c_void_p
    _k32.CreateMutexW.argtypes = [ctypes.c_void_p, wt.BOOL, ctypes.c_wchar_p]
    _k32.CreateMutexW.restype = ctypes.c_void_p

    _adv32.OpenProcessToken.argtypes = [ctypes.c_void_p, wt.DWORD, ctypes.POINTER(ctypes.c_void_p)]
    _adv32.OpenProcessToken.restype = wt.BOOL
    _adv32.GetTokenInformation.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD)]
    _adv32.GetTokenInformation.restype = wt.BOOL
    _adv32.IsValidSid.argtypes = [ctypes.c_void_p]
    _adv32.IsValidSid.restype = wt.BOOL
    _adv32.GetLengthSid.argtypes = [ctypes.c_void_p]
    _adv32.GetLengthSid.restype = wt.DWORD

    _ntdll.NtQueryInformationProcess.argtypes = [
        ctypes.c_void_p, ctypes.c_ulong, ctypes.c_void_p, wt.ULONG, ctypes.POINTER(wt.ULONG),
    ]
    _ntdll.NtQueryInformationProcess.restype = ctypes.c_long

    def _process_sid_bytes(hproc) -> bytes | None:
        tok = ctypes.c_void_p()
        if not _adv32.OpenProcessToken(hproc, 0x0008, ctypes.byref(tok)):
            return None
        try:
            sz = wt.DWORD(0)
            _adv32.GetTokenInformation(tok, 1, None, 0, ctypes.byref(sz))
            if not sz.value:
                return None
            buf = ctypes.create_string_buffer(sz.value)
            if not _adv32.GetTokenInformation(tok, 1, buf, sz.value, ctypes.byref(sz)):
                return None
            tu = ctypes.cast(buf, ctypes.POINTER(_TOKEN_USER)).contents
            if not tu.Sid or not _adv32.IsValidSid(tu.Sid):
                return None
            slen = _adv32.GetLengthSid(tu.Sid)
            return ctypes.string_at(tu.Sid, slen)
        finally:
            if tok.value:
                _k32.CloseHandle(tok.value)

    _MY_SID = _process_sid_bytes(_k32.GetCurrentProcess())

    class _OPENFILENAMEW(ctypes.Structure):
        _fields_ = [
            ("lStructSize", wt.DWORD), ("hwndOwner", wt.HWND), ("hInstance", wt.HINSTANCE),
            ("lpstrFilter", wt.LPCWSTR), ("lpstrCustomFilter", wt.LPWSTR), ("nMaxCustFilter", wt.DWORD),
            ("nFilterIndex", wt.DWORD), ("lpstrFile", wt.LPWSTR), ("nMaxFile", wt.DWORD),
            ("lpstrFileTitle", wt.LPWSTR), ("nMaxFileTitle", wt.DWORD), ("lpstrInitialDir", wt.LPCWSTR),
            ("lpstrTitle", wt.LPCWSTR), ("Flags", wt.DWORD), ("nFileOffset", wt.WORD),
            ("nFileExtension", wt.WORD), ("lpstrDefExt", wt.LPCWSTR), ("lCustData", wt.LPARAM),
            ("lpfnHook", ctypes.c_void_p), ("lpTemplateName", wt.LPCWSTR),
            ("pvReserved", ctypes.c_void_p), ("dwReserved", wt.DWORD), ("FlagsEx", wt.DWORD),
        ]

    class _SYSTEMTIME(ctypes.Structure):
        _fields_ = [(n, wt.WORD) for n in ("wYear", "wMonth", "wDayOfWeek", "wDay", "wHour", "wMinute", "wSecond", "wMilliseconds")]

    class _DYNAMIC_TIME_ZONE_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("Bias", wt.LONG), ("StandardName", wt.WCHAR * 32), ("StandardDate", _SYSTEMTIME),
            ("StandardBias", wt.LONG), ("DaylightName", wt.WCHAR * 32), ("DaylightDate", _SYSTEMTIME),
            ("DaylightBias", wt.LONG), ("TimeZoneKeyName", wt.WCHAR * 128),
            ("DynamicDaylightTimeDisabled", wt.BOOLEAN),
        ]
else:
    _k32 = _ntdll = _adv32 = _u32 = None
    _MY_SID = None


def _process_cmdline(pid: int) -> tuple[str, str] | None:
    """返回属于当前用户的进程 (image_path, command_line)；非本人或不可读返回 None。"""
    if not IS_WIN or pid in (0, 4, os.getpid()):
        return None
    h = _k32.OpenProcess(0x1000, False, pid)
    if not h:
        return None
    try:
        if _MY_SID:
            psid = _process_sid_bytes(h)
            if psid != _MY_SID:
                return None
        ibuf = ctypes.create_unicode_buffer(1024)
        isz = wt.DWORD(1024)
        img = ibuf.value if _k32.QueryFullProcessImageNameW(h, 0, ibuf, ctypes.byref(isz)) else ""
        needed = wt.ULONG(0)
        _ntdll.NtQueryInformationProcess(h, 60, None, 0, ctypes.byref(needed))
        cmd = ""
        if ctypes.sizeof(_UNICODE_STRING) <= needed.value <= 1048576:
            cbuf = ctypes.create_string_buffer(needed.value)
            st = _ntdll.NtQueryInformationProcess(h, 60, cbuf, needed.value, ctypes.byref(needed))
            if st == 0:
                us = ctypes.cast(cbuf, ctypes.POINTER(_UNICODE_STRING)).contents
                if us.Length and us.Buffer:
                    cmd = ctypes.wstring_at(us.Buffer, us.Length // 2)
        return img, cmd
    except Exception:
        return None
    finally:
        _k32.CloseHandle(h)


def _iter_user_processes():
    if not IS_WIN:
        my_uid = os.getuid() if hasattr(os, "getuid") else 0
        try:
            # macOS 的 ps 只有最后一列完整，comm 放在中间会被截成 16 个字，程序名就全认错了；所以分两次取
            def _ps(cols):
                return subprocess.run(["ps", "-axww", "-o", cols], capture_output=True, encoding="utf-8", errors="replace", timeout=3).stdout or ""

            args_of = {}
            for ln in _ps("pid=,args=").splitlines():
                parts = ln.strip().split(None, 1)
                if len(parts) == 2 and parts[0].isdigit():
                    args_of[int(parts[0])] = parts[1]
            for ln in _ps("pid=,uid=,comm=").splitlines():
                parts = ln.strip().split(None, 2)
                if len(parts) < 3 or not parts[0].isdigit() or not parts[1].isdigit():
                    continue
                pid, uid = int(parts[0]), int(parts[1])
                if uid != my_uid or pid == os.getpid():
                    continue
                comm = parts[2]
                yield pid, Path(comm).name, comm, args_of.get(pid, comm)
        except Exception:
            pass
        return
    snap = _k32.CreateToolhelp32Snapshot(0x2, 0)
    if not snap or snap == ctypes.c_void_p(-1).value:
        return
    try:
        pe = _PROCESSENTRY32W()
        pe.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
        ok = _k32.Process32FirstW(snap, ctypes.byref(pe))
        while ok:
            pid = int(pe.th32ProcessID)
            exe = pe.szExeFile
            info = _process_cmdline(pid)
            if info is not None:
                yield pid, exe, info[0], info[1]
            ok = _k32.Process32NextW(snap, ctypes.byref(pe))
    finally:
        _k32.CloseHandle(snap)


def _can_terminate_pid(pid: int) -> bool:
    if not IS_WIN:
        return True
    h = _k32.OpenProcess(0x0001 | 0x1000, False, int(pid))
    if not h:
        return False
    _k32.CloseHandle(h)
    return True


def list_claude_processes() -> list[dict]:
    out = []
    for pid, exe, img, cmd in _iter_user_processes():
        low_exe = exe.lower()
        low_img = img.lower()
        low_cmd = cmd.lower()
        is_claude = False
        label = ""
        is_sub = "--type=" in low_cmd
        if low_exe in ("claude.exe", "claude"):
            if not IS_WIN and "guardline" in low_cmd:
                continue
            is_claude = True
            label = img or exe
        elif low_exe in ("node.exe", "bun.exe", "node", "bun") and (
            "@anthropic-ai\\claude-code" in low_cmd
            or "@anthropic-ai/claude-code" in low_cmd
            or "\\claude-code\\cli.js" in low_cmd
            or "/claude-code/cli.js" in low_cmd
        ):
            is_claude = True
            label = f"{exe} · 命令行工具"
        elif (
            "\\anthropicclaude\\" in low_img
            or "\\programs\\claude\\" in low_img
            or "\\claude_pzs8sxrjxfjjc\\" in low_img
            or "/claude.app/contents/macos/" in low_cmd
        ):
            is_claude = True
            label = f"{exe} · 桌面版"
        if is_claude:
            out.append({"pid": pid, "entrypoint": label, "is_sub": is_sub, "exe": low_exe})
    return out


def terminate_pids(pids: list[int], wait_sec: float = 4.0):
    if not IS_WIN:
        for pid in pids:
            try:
                os.kill(int(pid), 15)
            except OSError:
                pass
        deadline = time.monotonic() + wait_sec
        while time.monotonic() < deadline:
            alive = [p for p in pids if _posix_pid_alive(p)]
            if not alive:
                return
            time.sleep(0.15)
        for pid in pids:
            try:
                os.kill(int(pid), 9)
            except OSError:
                pass
        return
    for pid in pids:
        h = _k32.OpenProcess(0x0001 | 0x1000, False, pid)  # PROCESS_TERMINATE | QUERY_LIMITED
        if h:
            try:
                if not _MY_SID or _process_sid_bytes(h) == _MY_SID:
                    _k32.TerminateProcess(h, 0)
            finally:
                _k32.CloseHandle(h)
    deadline = time.monotonic() + wait_sec
    while time.monotonic() < deadline:
        alive = {p["pid"] for p in list_claude_processes() if p["pid"] in pids}
        if not alive:
            return
        time.sleep(0.15)


def _posix_pid_alive(pid: int) -> bool:
    try:
        os.kill(int(pid), 0)
        return True
    except OSError:
        return False


def win32_file_dialog(save: bool, title: str, default_name: str = "") -> Path | None:
    if not IS_WIN:
        safe_title = (title or "选择账号备份文件").replace("\\", "\\\\").replace('"', '\\"')
        safe_name = (default_name or "identity.glid").replace("\\", "\\\\").replace('"', '\\"')
        if save:
            osa = f'POSIX path of (choose file name with prompt "{safe_title}" default name "{safe_name}")'
        else:
            osa = f'POSIX path of (choose file with prompt "{safe_title}")'
        try:
            r = subprocess.run(["osascript", "-e", osa], capture_output=True, text=True, timeout=90)
            if r.returncode == 0 and (r.stdout or "").strip():
                p = Path(r.stdout.strip())
                if save and p.suffix.lower() != ".glid":
                    p = p.with_suffix(".glid")
                return p
        except Exception:
            pass
        return None
    dlg = ctypes.windll.comdlg32
    buf = ctypes.create_unicode_buffer(default_name if save else "", 4096)
    ofn = _OPENFILENAMEW()
    ofn.lStructSize = ctypes.sizeof(_OPENFILENAMEW)
    ofn.hwndOwner = _u32.GetForegroundWindow()
    ofn.lpstrFilter = "账号备份文件 (*.glid)\0*.glid\0所有文件 (*.*)\0*.*\0\0"
    ofn.nFilterIndex = 1
    ofn.lpstrFile = ctypes.cast(buf, wt.LPWSTR)
    ofn.nMaxFile = 4096
    ofn.lpstrTitle = title
    ofn.lpstrDefExt = "glid"
    # OFN_EXPLORER | OFN_NOCHANGEDIR | (OFN_OVERWRITEPROMPT or OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST)
    ofn.Flags = 0x00080000 | 0x00000008 | (0x00000002 if save else (0x00001000 | 0x00000800))
    fn = dlg.GetSaveFileNameW if save else dlg.GetOpenFileNameW
    if not fn(ctypes.byref(ofn)):
        return None
    val = buf.value.strip()
    return Path(val) if val else None


def native_browser_exe_dialog() -> Path | None:
    """弹出原生文件选择框选择任意第三方/便携版浏览器内核（Windows .exe / macOS .app 或可执行文件）。"""
    if not IS_WIN:
        osa = (
            'tell application "System Events" to activate\n'
            'POSIX path of (choose file with prompt "选择浏览器应用程序 (.app) 或可执行文件")'
        )
        try:
            r = subprocess.run(["osascript", "-e", osa], capture_output=True, text=True, timeout=120)
            if r.returncode == 0 and (r.stdout or "").strip():
                p = Path(r.stdout.strip().rstrip("/"))
                return p
        except Exception:
            pass
        return None
    dlg = ctypes.windll.comdlg32
    buf = ctypes.create_unicode_buffer("", 4096)
    ofn = _OPENFILENAMEW()
    ofn.lStructSize = ctypes.sizeof(_OPENFILENAMEW)
    ofn.hwndOwner = _u32.GetForegroundWindow()
    ofn.lpstrFilter = "浏览器程序 (*.exe)\0*.exe\0所有文件 (*.*)\0*.*\0\0"
    ofn.nFilterIndex = 1
    ofn.lpstrFile = ctypes.cast(buf, wt.LPWSTR)
    ofn.nMaxFile = 4096
    ofn.lpstrTitle = "选择浏览器程序 (.exe)"
    ofn.Flags = 0x00080000 | 0x00000008 | 0x00001000 | 0x00000800
    if not dlg.GetOpenFileNameW(ctypes.byref(ofn)):
        return None
    val = buf.value.strip()
    return Path(val) if val else None


def native_plugin_save_dialog(fmt: str) -> Path | None:
    """弹出系统原生保存对话框（支持 Windows / macOS 选择电脑任意目录）。
    fmt == 'zip' 返回目标 .zip 路径；fmt == 'folder' 返回目标插件文件夹路径。
    """
    is_zip = (fmt == "zip")
    if not IS_WIN:
        try:
            if is_zip:
                osa = (
                    'tell application "System Events" to activate\n'
                    f'POSIX path of (choose file name with prompt "选择保存 {KR_EXT_FOLDER_NAME}.zip 的位置" '
                    f'default name "{KR_EXT_FOLDER_NAME}.zip")'
                )
                r = subprocess.run(["osascript", "-e", osa], capture_output=True, text=True, timeout=120)
                if r.returncode == 0 and (r.stdout or "").strip():
                    p = Path(r.stdout.strip().rstrip("/"))
                    return p if p.suffix.lower() == ".zip" else p.with_suffix(".zip")
            else:
                osa = (
                    'tell application "System Events" to activate\n'
                    f'POSIX path of (choose folder with prompt "选择保存【{KR_EXT_FOLDER_NAME}】文件夹的目录")'
                )
                r = subprocess.run(["osascript", "-e", osa], capture_output=True, text=True, timeout=120)
                if r.returncode == 0 and (r.stdout or "").strip():
                    parent = Path(r.stdout.strip().rstrip("/"))
                    return parent if parent.name == KR_EXT_FOLDER_NAME else (parent / KR_EXT_FOLDER_NAME)
        except Exception:
            pass
        return None

    dlg = ctypes.windll.comdlg32
    def_name = f"{KR_EXT_FOLDER_NAME}.zip" if is_zip else KR_EXT_FOLDER_NAME
    buf = ctypes.create_unicode_buffer(def_name, 4096)
    ofn = _OPENFILENAMEW()
    ofn.lStructSize = ctypes.sizeof(_OPENFILENAMEW)
    ofn.hwndOwner = _u32.GetForegroundWindow()
    if is_zip:
        ofn.lpstrFilter = "ZIP 压缩包 (*.zip)\0*.zip\0所有文件 (*.*)\0*.*\0\0"
        ofn.lpstrTitle = f"保存 {KR_EXT_FOLDER_NAME}.zip 到任意目录"
        ofn.lpstrDefExt = "zip"
        ofn.Flags = 0x00080000 | 0x00000008 | 0x00000002
    else:
        ofn.lpstrFilter = "解压版浏览器插件目录\0*.*\0\0"
        ofn.lpstrTitle = f"选择保存目录（将在所选目录生成 {KR_EXT_FOLDER_NAME} 文件夹）"
        ofn.Flags = 0x00080000 | 0x00000008
    ofn.nFilterIndex = 1
    ofn.lpstrFile = ctypes.cast(buf, wt.LPWSTR)
    ofn.nMaxFile = 4096
    desk = USER_HOME / "Desktop"
    if desk.is_dir():
        ofn.lpstrInitialDir = str(desk)
    if not dlg.GetSaveFileNameW(ctypes.byref(ofn)):
        return None
    val = buf.value.strip()
    if not val:
        return None
    p = Path(val)
    if is_zip and p.suffix.lower() != ".zip":
        p = p.with_suffix(".zip")
    return p


def reveal_in_file_manager(target: Path) -> bool:
    """在系统文件管理器（Explorer / Finder）中打开并高亮目标文件或目录。"""
    try:
        tp = target.resolve()
        if not tp.exists():
            return False
        if IS_MAC:
            subprocess.Popen(["open", "-R", str(tp)], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return True
        if IS_WIN:
            subprocess.Popen(["explorer.exe", f"/select,{tp}"], creationflags=CREATE_NO_WINDOW)
            return True
        subprocess.Popen(["xdg-open", str(tp.parent if tp.is_file() else tp)])
        return True
    except Exception:
        return False


_IANA_TO_WIN = {}
_WIN_TO_IANA = {}
for _iana, _win in TZ_MAP:
    _IANA_TO_WIN.setdefault(_iana, _win)
    _WIN_TO_IANA.setdefault(_win.lower(), _iana)
ALL_TIMEZONES = sorted({i for i, _ in TZ_MAP})
_ALL_TZ_SET = set(ALL_TIMEZONES)
_ALL_TZ_LOWER = {z.lower(): z for z in ALL_TIMEZONES}

_TZ_ALIASES = {
    "Asia/Ho_Chi_Minh": "Asia/Saigon",
    "Asia/Kathmandu": "Asia/Katmandu",
    "Asia/Yangon": "Asia/Rangoon",
    "Europe/Kyiv": "Europe/Kiev",
    "Europe/Uzhgorod": "Europe/Kiev",
    "Europe/Zaporozhye": "Europe/Kiev",
    "America/Nuuk": "America/Godthab",
    "America/Argentina/Buenos_Aires": "America/Buenos_Aires",
    "America/Indiana/Indianapolis": "America/Indianapolis",
    "America/Kentucky/Louisville": "America/Louisville",
    "Pacific/Chuuk": "Pacific/Truk",
    "Pacific/Pohnpei": "Pacific/Ponape",
    "Atlantic/Faroe": "Atlantic/Faeroe",
}

# ISO-2 国家/地区 -> (中文名, 浏览器语言, Windows 区域格式, 兜底 IANA 时区)
_COUNTRY_META: dict[str, tuple[str, str, str, str]] = {
    'US': ('美国', 'en-US', 'en_US', 'America/Los_Angeles'),
    'CA': ('加拿大', 'en-CA', 'en_CA', 'America/Toronto'),
    'MX': ('墨西哥', 'es', 'es_MX', 'America/Mexico_City'),
    'GL': ('格陵兰', 'da', 'kl_GL', 'America/Godthab'),
    'BM': ('百慕大', 'en-GB', 'en_GB', 'Atlantic/Bermuda'),
    'GT': ('危地马拉', 'es', 'es_GT', 'America/Guatemala'),
    'BZ': ('伯利兹', 'en-GB', 'en_BZ', 'America/Belize'),
    'SV': ('萨尔瓦多', 'es', 'es_SV', 'America/El_Salvador'),
    'HN': ('洪都拉斯', 'es', 'es_HN', 'America/Tegucigalpa'),
    'NI': ('尼加拉瓜', 'es', 'es_NI', 'America/Managua'),
    'CR': ('哥斯达黎加', 'es', 'es_CR', 'America/Costa_Rica'),
    'PA': ('巴拿马', 'es', 'es_PA', 'America/Panama'),
    'CU': ('古巴', 'es', 'es_CU', 'America/Havana'),
    'BS': ('巴哈马', 'en-US', 'en_US', 'America/Nassau'),
    'JM': ('牙买加', 'en-GB', 'en_JM', 'America/Jamaica'),
    'HT': ('海地', 'fr', 'fr_HT', 'America/Port-au-Prince'),
    'DO': ('多米尼加', 'es', 'es_DO', 'America/Santo_Domingo'),
    'PR': ('波多黎各', 'es', 'es_PR', 'America/Puerto_Rico'),
    'KY': ('开曼群岛', 'en-GB', 'en_GB', 'America/Cayman'),
    'TC': ('特克斯和凯科斯群岛', 'en-GB', 'en_GB', 'America/Grand_Turk'),
    'VI': ('美属维尔京群岛', 'en-US', 'en_US', 'America/St_Thomas'),
    'VG': ('英属维尔京群岛', 'en-GB', 'en_GB', 'America/Tortola'),
    'BB': ('巴巴多斯', 'en-GB', 'en_GB', 'America/Barbados'),
    'TT': ('特立尼达和多巴哥', 'en-GB', 'en_TT', 'America/Port_of_Spain'),
    'AG': ('安提瓜和巴布达', 'en-GB', 'en_GB', 'America/Antigua'),
    'LC': ('圣卢西亚', 'en-GB', 'en_GB', 'America/St_Lucia'),
    'VC': ('圣文森特和格林纳丁斯', 'en-GB', 'en_GB', 'America/St_Vincent'),
    'GD': ('格林纳达', 'en-GB', 'en_GB', 'America/Grenada'),
    'KN': ('圣基茨和尼维斯', 'en-GB', 'en_GB', 'America/St_Kitts'),
    'DM': ('多米尼克', 'en-GB', 'en_GB', 'America/Dominica'),
    'AW': ('阿鲁巴', 'nl', 'nl_NL', 'America/Aruba'),
    'CW': ('库拉索', 'nl', 'nl_NL', 'America/Curacao'),
    'JP': ('日本', 'ja', 'ja_JP', 'Asia/Tokyo'),
    'KR': ('韩国', 'ko', 'ko_KR', 'Asia/Seoul'),
    'SG': ('新加坡', 'en-SG', 'en_SG', 'Asia/Singapore'),
    'TW': ('台湾', 'zh-Hant', 'zh_TW', 'Asia/Taipei'),
    'HK': ('香港', 'zh-Hant', 'zh_HK', 'Asia/Hong_Kong'),
    'MO': ('澳门', 'zh-Hant', 'zh_MO', 'Asia/Macau'),
    'CN': ('中国', 'zh-Hans', 'zh_CN', 'Asia/Shanghai'),
    'MN': ('蒙古', 'en-US', 'mn_MN', 'Asia/Ulaanbaatar'),
    'KP': ('朝鲜', 'ko', 'ko_KR', 'Asia/Pyongyang'),
    'MY': ('马来西亚', 'ms', 'ms_MY', 'Asia/Kuala_Lumpur'),
    'TH': ('泰国', 'th', 'th_TH', 'Asia/Bangkok'),
    'VN': ('越南', 'vi', 'vi_VN', 'Asia/Saigon'),
    'ID': ('印度尼西亚', 'id', 'id_ID', 'Asia/Jakarta'),
    'PH': ('菲律宾', 'en-PH', 'en_PH', 'Asia/Manila'),
    'KH': ('柬埔寨', 'en-US', 'km_KH', 'Asia/Phnom_Penh'),
    'LA': ('老挝', 'en-US', 'lo_LA', 'Asia/Vientiane'),
    'MM': ('缅甸', 'en-US', 'my_MM', 'Asia/Rangoon'),
    'BN': ('文莱', 'ms', 'ms_BN', 'Asia/Brunei'),
    'TL': ('东帝汶', 'pt-PT', 'pt_PT', 'Asia/Dili'),
    'IN': ('印度', 'en-IN', 'en_IN', 'Asia/Kolkata'),
    'PK': ('巴基斯坦', 'en-GB', 'en_GB', 'Asia/Karachi'),
    'BD': ('孟加拉国', 'bn', 'bn_BD', 'Asia/Dhaka'),
    'LK': ('斯里兰卡', 'en-GB', 'si_LK', 'Asia/Colombo'),
    'NP': ('尼泊尔', 'en-GB', 'ne_NP', 'Asia/Katmandu'),
    'BT': ('不丹', 'en-GB', 'dz_BT', 'Asia/Thimphu'),
    'MV': ('马尔代夫', 'en-GB', 'dv_MV', 'Indian/Maldives'),
    'AF': ('阿富汗', 'ar', 'ps_AF', 'Asia/Kabul'),
    'KZ': ('哈萨克斯坦', 'ru', 'ru_RU', 'Asia/Almaty'),
    'UZ': ('乌兹别克斯坦', 'ru', 'uz_Latn_UZ', 'Asia/Tashkent'),
    'KG': ('吉尔吉斯斯坦', 'ru', 'ky_KG', 'Asia/Bishkek'),
    'TJ': ('塔吉克斯坦', 'ru', 'tg_Cyrl_TJ', 'Asia/Dushanbe'),
    'TM': ('土库曼斯坦', 'ru', 'tk_TM', 'Asia/Ashgabat'),
    'GB': ('英国', 'en-GB', 'en_GB', 'Europe/London'),
    'DE': ('德国', 'de', 'de_DE', 'Europe/Berlin'),
    'FR': ('法国', 'fr', 'fr_FR', 'Europe/Paris'),
    'NL': ('荷兰', 'nl', 'nl_NL', 'Europe/Amsterdam'),
    'CH': ('瑞士', 'de', 'de_CH', 'Europe/Zurich'),
    'IE': ('爱尔兰', 'en-IE', 'en_IE', 'Europe/Dublin'),
    'ES': ('西班牙', 'es', 'es_ES', 'Europe/Madrid'),
    'IT': ('意大利', 'it', 'it_IT', 'Europe/Rome'),
    'PT': ('葡萄牙', 'pt-PT', 'pt_PT', 'Europe/Lisbon'),
    'AT': ('奥地利', 'de', 'de_AT', 'Europe/Vienna'),
    'BE': ('比利时', 'fr', 'fr_BE', 'Europe/Brussels'),
    'LU': ('卢森堡', 'fr', 'fr_LU', 'Europe/Luxembourg'),
    'MC': ('摩纳哥', 'fr', 'fr_MC', 'Europe/Monaco'),
    'LI': ('列支敦士登', 'de', 'de_LI', 'Europe/Vaduz'),
    'AD': ('安道尔', 'es', 'es_ES', 'Europe/Andorra'),
    'GI': ('直布罗陀', 'en-GB', 'en_GB', 'Europe/Gibraltar'),
    'SM': ('圣马力诺', 'it', 'it_IT', 'Europe/San_Marino'),
    'VA': ('梵蒂冈', 'it', 'it_IT', 'Europe/Vatican'),
    'MT': ('马耳他', 'en-GB', 'en_GB', 'Europe/Malta'),
    'SE': ('瑞典', 'sv', 'sv_SE', 'Europe/Stockholm'),
    'NO': ('挪威', 'nb', 'nb_NO', 'Europe/Oslo'),
    'DK': ('丹麦', 'da', 'da_DK', 'Europe/Copenhagen'),
    'FI': ('芬兰', 'fi', 'fi_FI', 'Europe/Helsinki'),
    'IS': ('冰岛', 'en-GB', 'is_IS', 'Atlantic/Reykjavik'),
    'FO': ('法罗群岛', 'da', 'fo_FO', 'Atlantic/Faeroe'),
    'PL': ('波兰', 'pl', 'pl_PL', 'Europe/Warsaw'),
    'CZ': ('捷克', 'cs', 'cs_CZ', 'Europe/Prague'),
    'SK': ('斯洛伐克', 'sk', 'sk_SK', 'Europe/Bratislava'),
    'HU': ('匈牙利', 'hu', 'hu_HU', 'Europe/Budapest'),
    'RO': ('罗马尼亚', 'ro', 'ro_RO', 'Europe/Bucharest'),
    'BG': ('保加利亚', 'bg', 'bg_BG', 'Europe/Sofia'),
    'GR': ('希腊', 'el', 'el_GR', 'Europe/Athens'),
    'CY': ('塞浦路斯', 'el', 'el_GR', 'Asia/Nicosia'),
    'HR': ('克罗地亚', 'hr', 'hr_HR', 'Europe/Zagreb'),
    'SI': ('斯洛文尼亚', 'sl', 'sl_SI', 'Europe/Ljubljana'),
    'RS': ('塞尔维亚', 'sr', 'sr_Latn_RS', 'Europe/Belgrade'),
    'BA': ('波黑', 'hr', 'bs_Latn_BA', 'Europe/Sarajevo'),
    'ME': ('黑山', 'sr', 'sr_Latn_ME', 'Europe/Podgorica'),
    'MK': ('北马其顿', 'bg', 'mk_MK', 'Europe/Skopje'),
    'AL': ('阿尔巴尼亚', 'en-GB', 'sq_AL', 'Europe/Tirane'),
    'MD': ('摩尔多瓦', 'ro', 'ro_MD', 'Europe/Chisinau'),
    'EE': ('爱沙尼亚', 'et', 'et_EE', 'Europe/Tallinn'),
    'LV': ('拉脱维亚', 'lv', 'lv_LV', 'Europe/Riga'),
    'LT': ('立陶宛', 'lt', 'lt_LT', 'Europe/Vilnius'),
    'UA': ('乌克兰', 'uk', 'uk_UA', 'Europe/Kiev'),
    'BY': ('白俄罗斯', 'ru', 'ru_RU', 'Europe/Minsk'),
    'RU': ('俄罗斯', 'ru', 'ru_RU', 'Europe/Moscow'),
    'TR': ('土耳其', 'tr', 'tr_TR', 'Europe/Istanbul'),
    'AE': ('阿联酋', 'ar', 'ar_AE', 'Asia/Dubai'),
    'SA': ('沙特阿拉伯', 'ar', 'ar_SA', 'Asia/Riyadh'),
    'QA': ('卡塔尔', 'ar', 'ar_QA', 'Asia/Qatar'),
    'KW': ('科威特', 'ar', 'ar_KW', 'Asia/Kuwait'),
    'BH': ('巴林', 'ar', 'ar_BH', 'Asia/Bahrain'),
    'OM': ('阿曼', 'ar', 'ar_OM', 'Asia/Muscat'),
    'IL': ('以色列', 'he', 'he_IL', 'Asia/Jerusalem'),
    'PS': ('巴勒斯坦', 'ar', 'ar_SA', 'Asia/Hebron'),
    'JO': ('约旦', 'ar', 'ar_JO', 'Asia/Amman'),
    'LB': ('黎巴嫩', 'ar', 'ar_LB', 'Asia/Beirut'),
    'IQ': ('伊拉克', 'ar', 'ar_IQ', 'Asia/Baghdad'),
    'IR': ('伊朗', 'ar', 'fa_IR', 'Asia/Tehran'),
    'SY': ('叙利亚', 'ar', 'ar_SY', 'Asia/Damascus'),
    'YE': ('也门', 'ar', 'ar_YE', 'Asia/Aden'),
    'GE': ('格鲁吉亚', 'en-US', 'ka_GE', 'Asia/Tbilisi'),
    'AM': ('亚美尼亚', 'en-US', 'hy_AM', 'Asia/Yerevan'),
    'AZ': ('阿塞拜疆', 'tr', 'az_Latn_AZ', 'Asia/Baku'),
    'BR': ('巴西', 'pt-BR', 'pt_BR', 'America/Sao_Paulo'),
    'AR': ('阿根廷', 'es', 'es_AR', 'America/Buenos_Aires'),
    'CL': ('智利', 'es', 'es_CL', 'America/Santiago'),
    'CO': ('哥伦比亚', 'es', 'es_CO', 'America/Bogota'),
    'PE': ('秘鲁', 'es', 'es_PE', 'America/Lima'),
    'VE': ('委内瑞拉', 'es', 'es_VE', 'America/Caracas'),
    'EC': ('厄瓜多尔', 'es', 'es_EC', 'America/Guayaquil'),
    'BO': ('玻利维亚', 'es', 'es_BO', 'America/La_Paz'),
    'PY': ('巴拉圭', 'es', 'es_PY', 'America/Asuncion'),
    'UY': ('乌拉圭', 'es', 'es_UY', 'America/Montevideo'),
    'GY': ('圭亚那', 'en-GB', 'en_GB', 'America/Guyana'),
    'SR': ('苏里南', 'nl', 'nl_NL', 'America/Paramaribo'),
    'GF': ('法属圭亚那', 'fr', 'fr_FR', 'America/Cayenne'),
    'FK': ('福克兰群岛', 'en-GB', 'en_GB', 'Atlantic/Stanley'),
    'ZA': ('南非', 'en-ZA', 'en_ZA', 'Africa/Johannesburg'),
    'EG': ('埃及', 'ar', 'ar_EG', 'Africa/Cairo'),
    'MA': ('摩洛哥', 'fr', 'fr_MA', 'Africa/Casablanca'),
    'DZ': ('阿尔及利亚', 'fr', 'fr_FR', 'Africa/Algiers'),
    'TN': ('突尼斯', 'fr', 'fr_FR', 'Africa/Tunis'),
    'LY': ('利比亚', 'ar', 'ar_LY', 'Africa/Tripoli'),
    'NG': ('尼日利亚', 'en-GB', 'en_GB', 'Africa/Lagos'),
    'KE': ('肯尼亚', 'en-GB', 'en_GB', 'Africa/Nairobi'),
    'GH': ('加纳', 'en-GB', 'en_GB', 'Africa/Accra'),
    'CI': ('科特迪瓦', 'fr', 'fr_CI', 'Africa/Abidjan'),
    'SN': ('塞内加尔', 'fr', 'fr_SN', 'Africa/Dakar'),
    'CM': ('喀麦隆', 'fr', 'fr_CM', 'Africa/Douala'),
    'ET': ('埃塞俄比亚', 'en-US', 'am_ET', 'Africa/Addis_Ababa'),
    'TZ': ('坦桑尼亚', 'en-GB', 'en_GB', 'Africa/Dar_es_Salaam'),
    'UG': ('乌干达', 'en-GB', 'en_GB', 'Africa/Kampala'),
    'RW': ('卢旺达', 'en-GB', 'rw_RW', 'Africa/Kigali'),
    'CD': ('刚果（金）', 'fr', 'fr_CD', 'Africa/Kinshasa'),
    'CG': ('刚果（布）', 'fr', 'fr_FR', 'Africa/Brazzaville'),
    'AO': ('安哥拉', 'pt-PT', 'pt_PT', 'Africa/Luanda'),
    'MZ': ('莫桑比克', 'pt-PT', 'pt_PT', 'Africa/Maputo'),
    'ZM': ('赞比亚', 'en-GB', 'en_GB', 'Africa/Lusaka'),
    'ZW': ('津巴布韦', 'en-GB', 'en_ZW', 'Africa/Harare'),
    'BW': ('博茨瓦纳', 'en-GB', 'en_GB', 'Africa/Gaborone'),
    'NA': ('纳米比亚', 'en-GB', 'en_GB', 'Africa/Windhoek'),
    'MU': ('毛里求斯', 'en-GB', 'en_GB', 'Indian/Mauritius'),
    'SC': ('塞舌尔', 'en-GB', 'en_GB', 'Indian/Mahe'),
    'MG': ('马达加斯加', 'fr', 'fr_FR', 'Indian/Antananarivo'),
    'RE': ('留尼汪', 'fr', 'fr_RE', 'Indian/Reunion'),
    'SD': ('苏丹', 'ar', 'ar_SA', 'Africa/Khartoum'),
    'SS': ('南苏丹', 'en-GB', 'en_GB', 'Africa/Juba'),
    'SO': ('索马里', 'ar', 'so_SO', 'Africa/Mogadishu'),
    'DJ': ('吉布提', 'fr', 'fr_FR', 'Africa/Djibouti'),
    'ER': ('厄立特里亚', 'en-GB', 'ti_ER', 'Africa/Asmera'),
    'ML': ('马里', 'fr', 'fr_ML', 'Africa/Bamako'),
    'BF': ('布基纳法索', 'fr', 'fr_FR', 'Africa/Ouagadougou'),
    'NE': ('尼日尔', 'fr', 'fr_FR', 'Africa/Niamey'),
    'TD': ('乍得', 'fr', 'fr_FR', 'Africa/Ndjamena'),
    'GN': ('几内亚', 'fr', 'fr_FR', 'Africa/Conakry'),
    'SL': ('塞拉利昂', 'en-GB', 'en_GB', 'Africa/Freetown'),
    'LR': ('利比里亚', 'en-US', 'en_US', 'Africa/Monrovia'),
    'TG': ('多哥', 'fr', 'fr_FR', 'Africa/Lome'),
    'BJ': ('贝宁', 'fr', 'fr_FR', 'Africa/Porto-Novo'),
    'GA': ('加蓬', 'fr', 'fr_FR', 'Africa/Libreville'),
    'GQ': ('赤道几内亚', 'es', 'es_ES', 'Africa/Malabo'),
    'CF': ('中非', 'fr', 'fr_FR', 'Africa/Bangui'),
    'GM': ('冈比亚', 'en-GB', 'en_GB', 'Africa/Banjul'),
    'GW': ('几内亚比绍', 'pt-PT', 'pt_PT', 'Africa/Bissau'),
    'CV': ('佛得角', 'pt-PT', 'pt_PT', 'Atlantic/Cape_Verde'),
    'ST': ('圣多美和普林西比', 'pt-PT', 'pt_PT', 'Africa/Sao_Tome'),
    'MR': ('毛里塔尼亚', 'ar', 'ar_SA', 'Africa/Nouakchott'),
    'BI': ('布隆迪', 'fr', 'fr_FR', 'Africa/Bujumbura'),
    'MW': ('马拉维', 'en-GB', 'en_GB', 'Africa/Blantyre'),
    'LS': ('莱索托', 'en-GB', 'en_GB', 'Africa/Maseru'),
    'SZ': ('斯威士兰', 'en-GB', 'en_GB', 'Africa/Mbabane'),
    'AU': ('澳大利亚', 'en-AU', 'en_AU', 'Australia/Sydney'),
    'NZ': ('新西兰', 'en-NZ', 'en_NZ', 'Pacific/Auckland'),
    'FJ': ('斐济', 'en-GB', 'en_GB', 'Pacific/Fiji'),
    'PG': ('巴布亚新几内亚', 'en-GB', 'en_GB', 'Pacific/Port_Moresby'),
    'GU': ('关岛', 'en-US', 'en_US', 'Pacific/Guam'),
    'MP': ('北马里亚纳群岛', 'en-US', 'en_US', 'Pacific/Saipan'),
    'AS': ('美属萨摩亚', 'en-US', 'en_US', 'Pacific/Pago_Pago'),
    'NC': ('新喀里多尼亚', 'fr', 'fr_FR', 'Pacific/Noumea'),
    'PF': ('法属波利尼西亚', 'fr', 'fr_FR', 'Pacific/Tahiti'),
    'WS': ('萨摩亚', 'en-NZ', 'en_NZ', 'Pacific/Apia'),
    'TO': ('汤加', 'en-NZ', 'en_NZ', 'Pacific/Tongatapu'),
    'VU': ('瓦努阿图', 'en-GB', 'en_GB', 'Pacific/Efate'),
    'SB': ('所罗门群岛', 'en-GB', 'en_GB', 'Pacific/Guadalcanal'),
    'KI': ('基里巴斯', 'en-GB', 'en_GB', 'Pacific/Tarawa'),
    'PW': ('帕劳', 'en-US', 'en_US', 'Pacific/Palau'),
    'FM': ('密克罗尼西亚', 'en-US', 'en_US', 'Pacific/Ponape'),
    'MH': ('马绍尔群岛', 'en-US', 'en_US', 'Pacific/Majuro'),
    'NR': ('瑙鲁', 'en-AU', 'en_AU', 'Pacific/Nauru'),
    'TV': ('图瓦卢', 'en-GB', 'en_GB', 'Pacific/Funafuti'),
}

_TZ_SUBLABEL_ZH = {
    "America/Los_Angeles": "洛杉矶",
    "America/New_York": "纽约",
    "America/Chicago": "芝加哥",
    "America/Denver": "丹佛",
    "America/Phoenix": "凤凰城",
    "America/Anchorage": "安克雷奇",
    "Pacific/Honolulu": "檀香山",
    "America/Vancouver": "温哥华",
    "America/Toronto": "多伦多",
    "Australia/Sydney": "悉尼",
    "Australia/Melbourne": "墨尔本",
    "Australia/Perth": "珀斯",
    "Australia/Brisbane": "布里斯班",
    "Europe/London": "伦敦",
    "Europe/Paris": "巴黎",
    "Europe/Berlin": "柏林",
    "Europe/Amsterdam": "阿姆斯特丹",
    "Europe/Frankfurt": "法兰克福",
    "Europe/Zurich": "苏黎世",
    "Europe/Madrid": "马德里",
    "Europe/Rome": "罗马",
    "Europe/Stockholm": "斯德哥尔摩",
    "Europe/Warsaw": "华沙",
    "Europe/Istanbul": "伊斯坦布尔",
    "Europe/Moscow": "莫斯科",
    "Asia/Tokyo": "东京",
    "Asia/Seoul": "首尔",
    "Asia/Taipei": "台北",
    "Asia/Shanghai": "上海",
    "Asia/Bangkok": "曼谷",
    "Asia/Saigon": "胡志明市",
    "Asia/Kuala_Lumpur": "吉隆坡",
    "Asia/Jakarta": "雅加达",
    "Asia/Manila": "马尼拉",
    "Asia/Dubai": "迪拜",
    "Asia/Kolkata": "孟买",
    "America/Sao_Paulo": "圣保罗",
}


def normalize_iana_tz(tz: str) -> str:
    raw = (tz or "").strip()
    if not raw:
        return ""
    if raw in _ALL_TZ_SET:
        return raw
    aliased = _TZ_ALIASES.get(raw)
    if aliased and aliased in _ALL_TZ_SET:
        return aliased
    return _ALL_TZ_LOWER.get(raw.lower(), "")


def resolve_exit_region(exit_info: dict) -> dict:
    """根据探测到的出口 IP 国家代码、城市与时区，解析出匹配的语言、区域格式与精确 IANA 时区。"""
    cc = str(exit_info.get("country") or "").strip().upper()
    norm_tz = normalize_iana_tz(str(exit_info.get("timezone") or ""))
    city = str(exit_info.get("city") or "").strip()
    ip = str(exit_info.get("ip") or "").strip()

    # 1. 优先匹配同国家 + 同时区的内置预设（例如 KR+Asia/Seoul、US+America/Los_Angeles、US+America/New_York）
    if cc and norm_tz:
        exact = next((r for r in REGIONS if r["country"] == cc and r["timezone"] == norm_tz), None)
        if exact:
            return {**exact, "auto": True, "ip": ip, "city": city}

    # 2. 若未提供时区，检查单时区国家预设
    if cc and not norm_tz:
        same_cc = [r for r in REGIONS if r["country"] == cc]
        if len(same_cc) == 1:
            return {**same_cc[0], "auto": True, "ip": ip, "city": city}

    # 3. 全球通用国家映射（兼容美国中部/山地等非预设时区，以及荷兰/马来西亚/土耳其/越南等 13 预设之外的国家）
    meta = _COUNTRY_META.get(cc)
    if meta:
        zh_name, lang, loc, fb_tz = meta
        tz = norm_tz if norm_tz in _ALL_TZ_SET else (fb_tz if fb_tz in _ALL_TZ_SET else "UTC")
        if cc in ("SG", "HK", "MO"):
            label = zh_name
        else:
            sub = _TZ_SUBLABEL_ZH.get(tz) or city
            label = f"{zh_name} · {sub}" if sub and sub.lower() != zh_name.lower() else zh_name
        return {
            "id": f"auto-{cc.lower()}",
            "country": cc,
            "label": label,
            "language": lang if lang in VALID_BROWSER_LANGS else "en-US",
            "locale": loc,
            "timezone": tz,
            "auto": True,
            "ip": ip,
            "city": city,
        }

    # 4. 极端未知国家代码兜底
    tz = norm_tz if norm_tz in _ALL_TZ_SET else "UTC"
    country_name = str(exit_info.get("country_name") or cc or "未知地区").strip()
    label = f"{country_name} · {city}" if city else country_name
    return {
        "id": f"auto-{(cc or 'xx').lower()}",
        "country": cc,
        "label": label,
        "language": "en-US",
        "locale": "en_US",
        "timezone": tz,
        "auto": True,
        "ip": ip,
        "city": city,
    }


# macOS 常把系统时区写成这些旧名字（例如选“太平洋时间”得到 US/Pacific）
_OLD_TZ_NAMES = {
    "US/Pacific": "America/Los_Angeles", "US/Mountain": "America/Denver", "US/Central": "America/Chicago",
    "US/Eastern": "America/New_York", "US/Arizona": "America/Phoenix", "US/Alaska": "America/Anchorage",
    "US/Hawaii": "Pacific/Honolulu", "US/Michigan": "America/Detroit", "US/Aleutian": "America/Adak",
    "Canada/Pacific": "America/Vancouver", "Canada/Mountain": "America/Edmonton", "Canada/Central": "America/Winnipeg",
    "Canada/Eastern": "America/Toronto", "Canada/Atlantic": "America/Halifax", "Canada/Newfoundland": "America/St_Johns",
    "PRC": "Asia/Shanghai", "Asia/Chongqing": "Asia/Shanghai", "Asia/Harbin": "Asia/Shanghai",
    "Hongkong": "Asia/Hong_Kong", "ROC": "Asia/Taipei", "Asia/Macao": "Asia/Macau", "Japan": "Asia/Tokyo",
    "ROK": "Asia/Seoul", "Singapore": "Asia/Singapore", "GB": "Europe/London", "Eire": "Europe/Dublin",
    "Turkey": "Europe/Istanbul", "Israel": "Asia/Jerusalem", "Iran": "Asia/Tehran", "Egypt": "Africa/Cairo",
    "NZ": "Pacific/Auckland", "Australia/ACT": "Australia/Sydney", "Australia/NSW": "Australia/Sydney",
    "Australia/Victoria": "Australia/Melbourne", "Australia/Queensland": "Australia/Brisbane",
    "Brazil/East": "America/Sao_Paulo", "Mexico/General": "America/Mexico_City", "GMT": "UTC", "Etc/UCT": "UTC",
}


def _follow_panel_theme(page: bytes) -> bytes:
    """独立浏览器的检查页、插件安装页：深浅和主题色跟面板一致。读不到设置就保持页面自带的默认蓝。"""
    try:
        from guardline_vm_theme import build_guardline_cage_appearance
        cfg = _read_json_safe(ISOLATION_DIR.parent / "config.json") or {}
        ct = cfg.get("custom_theme") if isinstance(cfg.get("custom_theme"), dict) else {}
        light = cfg.get("theme") == "light"
        v = build_guardline_cage_appearance({
            "theme": "light" if light else "dark", "accent": cfg.get("accent") or "blue",
            "custom_primary": ct.get("primary") or "", "custom_bg": ct.get("bg") or "",
        })[1]
        acc = v["--accent"]
        rgb = ",".join(str(int(acc[i:i + 2], 16)) for i in (1, 3, 5))
        css = (
            f"<style>:root{{color-scheme:{'light' if light else 'dark'};--bg:{v['--toolbar']};--card:{v['--gl-card']};--block:{v['--chrome-dark']};"
            f"--border:{'rgba(15,23,42,0.11)' if light else 'rgba(255,255,255,0.08)'};--text:{v['--ink']};--text-2:{v['--muted']};--text2:{v['--muted']};"
            f"--text-3:{v['--muted']};--text3:{v['--muted']};--accent:{acc};--pri:{acc};--acc-rgb:{rgb};--on-acc:{v['--accent-ink']};"
            f"--field:{v['--input']};--ok:{v['--success']};--green:{v['--success']};--warn:{v['--warning']};--amber:{v['--warning']};--err:{v['--danger']}}}</style></head>"
        )
        return page.replace(b"</head>", css.encode("utf-8"), 1)
    except Exception:
        return page


def _mac_iana_tz() -> str:
    try:
        rp = os.path.realpath("/etc/localtime")
        for marker in ("/zoneinfo/", "/zoneinfo.default/"):
            if marker in rp:
                name = rp.split(marker, 1)[1]
                # 认不出的写法就用系统原值，不能换成别的地区
                return normalize_iana_tz(name) or normalize_iana_tz(_OLD_TZ_NAMES.get(name, "")) or name
    except Exception:
        pass
    return ""


def raw_windows_timezone() -> str:
    if not IS_WIN:
        return _mac_iana_tz()
    info = _DYNAMIC_TIME_ZONE_INFORMATION()
    if _k32.GetDynamicTimeZoneInformation(ctypes.byref(info)) == 0xFFFFFFFF:
        return ""
    return info.TimeZoneKeyName.strip()


def win_locale() -> str:
    if not IS_WIN:
        try:
            r = subprocess.run(["defaults", "read", "-g", "AppleLocale"], capture_output=True, text=True, timeout=2)
            v = (r.stdout or "").strip().split("@", 1)[0]
            if v:
                return v.replace("-", "_")
        except Exception:
            pass
        return "zh_CN"
    buf = ctypes.create_unicode_buffer(85)
    n = _k32.GetUserDefaultLocaleName(buf, 85)
    return buf.value.replace("-", "_") if n > 1 else ""


def normalize_lang_tag(tag: str) -> str:
    t = (tag or "").strip()
    if t in ("zh-CN", "zh-SG", "zh-Hans") or t.startswith("zh-Hans-"):
        return "zh-Hans"
    if t in ("zh-TW", "zh-HK", "zh-MO", "zh-Hant") or t.startswith("zh-Hant-"):
        return "zh-Hant"
    for pfx in (
        "fr", "de", "ja", "ko", "es", "it", "nl", "sv", "nb", "da", "fi",
        "pl", "cs", "sk", "hu", "ro", "bg", "el", "hr", "sl", "sr", "et",
        "lv", "lt", "tr", "uk", "ru", "ar", "he", "th", "vi", "id", "ms", "bn", "hi",
    ):
        if t.startswith(pfx + "-"):
            return pfx
    return t


def ui_display_language() -> str:
    if not IS_WIN:
        try:
            r = subprocess.run(["defaults", "read", "-g", "AppleLanguages"], capture_output=True, text=True, timeout=2)
            m = re.search(r'"?([A-Za-z]{2,3}(?:-[A-Za-z0-9]+)*)"?', (r.stdout or "").splitlines()[1] if len((r.stdout or "").splitlines()) > 1 else "")
            if m:
                return normalize_lang_tag(m.group(1))
        except Exception:
            pass
        return "zh-Hans"
    lang_id = _k32.GetUserDefaultUILanguage() & 0xFFFF
    buf = ctypes.create_unicode_buffer(85)
    n = _k32.LCIDToLocaleName(wt.DWORD(lang_id), buf, 85, 0)
    return normalize_lang_tag(buf.value) if n > 1 else "en-US"


def current_iana_timezone() -> str:
    if not IS_WIN:
        return _mac_iana_tz()
    raw = raw_windows_timezone()
    loc = win_locale()
    for r in REGIONS:
        if r["locale"] == loc and _IANA_TO_WIN.get(r["timezone"], "").lower() == raw.lower():
            return r["timezone"]
    return _WIN_TO_IANA.get(raw.lower(), raw)


def locale_country(loc: str) -> str:
    base = (loc or "").split("@", 1)[0].split(".", 1)[0]
    parts = [p for p in re.split(r"[-_]", base) if p]
    if len(parts) < 2:
        return ""
    idx = 1
    if idx < len(parts) and len(parts[idx]) == 4 and parts[idx].isalpha():
        idx += 1
    if idx < len(parts) and len(parts[idx]) == 2 and parts[idx].isalpha():
        return parts[idx].upper()
    return ""


def _reg_str(root, subkey: str, name: str) -> str | None:
    if not IS_WIN or winreg is None:
        return None
    try:
        with winreg.OpenKey(root, subkey) as k:
            val, _ = winreg.QueryValueEx(k, name)
            return str(val) if val is not None else None
    except OSError:
        return None


def _reg_dword(root, subkey: str, name: str) -> int | None:
    if not IS_WIN or winreg is None:
        return None
    try:
        with winreg.OpenKey(root, subkey) as k:
            val, _ = winreg.QueryValueEx(k, name)
            return int(val)
    except (OSError, ValueError, TypeError):
        return None


def location_enabled() -> bool | None:
    if not IS_WIN:
        return False
    hklm = _reg_str(
        winreg.HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location",
        "Value",
    )
    if hklm == "Deny":
        return False
    for sk in (
        r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location",
        r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location\NonPackaged",
    ):
        if _reg_str(winreg.HKEY_CURRENT_USER, sk, "Value") == "Deny":
            return False
    if hklm == "Allow":
        return True
    return None


def auto_timezone_enabled() -> bool | None:
    if not IS_WIN:
        return False
    st = _reg_dword(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services\tzautoupdate", "Start")
    if st is None:
        return None
    return st in (2, 3)


def open_external_url(url: str):
    if not IS_WIN:
        try:
            subprocess.run(["open" if IS_MAC else "xdg-open", url], capture_output=True, timeout=5)
            return
        except Exception:
            webbrowser.open(url)
            return
    r = ctypes.windll.shell32.ShellExecuteW(None, "open", url, None, None, 1)
    if r <= 32:
        webbrowser.open(url)


# ================================================================== Claude 身份解析与 JSON 手术
def _format_plan(sub: str | None, tier: str | None, billing: str | None) -> str | None:
    tl = (tier or "").lower()
    if "20x" in tl:
        return "Max 20x"
    if "5x" in tl:
        return "Max 5x"
    sl = (sub or "").strip().lower()
    if sl in ("max", "pro", "team", "enterprise", "free"):
        return sl.capitalize()
    if sl:
        return sl.upper()[:24]
    if (billing or "").strip().lower() == "stripe_subscription":
        return "Pro / Max"
    return None


def _auth_status_from(access: bool, refresh: bool, api_key: bool, expires_at: int | None) -> str:
    now_ms = int(time.time() * 1000)
    if access:
        if expires_at and expires_at > 0:
            if expires_at > now_ms:
                return "local_unexpired"
            return "refresh_available" if refresh else "expired"
        return "unknown"
    if api_key:
        return "api_key"
    return "unknown"


def _open_shared_read(lp_file: str):
    """兼容防病毒实时扫描与 Electron/SQLite 句柄占用的只读打开。"""
    for attempt in range(3):
        try:
            return open(lp_file, "rb")
        except FileNotFoundError:
            return None
        except PermissionError as exc:
            # macOS 隐私保护拒绝读取时，重试不会解除限制。
            if IS_MAC and exc.errno == errno.EPERM:
                return None
            if attempt < 2:
                time.sleep(0.08)
        except OSError:
            return None
    if not IS_WIN:
        return None
    h = _k32.CreateFileW(
        lp_file,
        0x80000000,
        0x00000001 | 0x00000002 | 0x00000004,
        None,
        3,
        0x00000080,
        None,
    )
    if not h or h == ctypes.c_void_p(-1).value:
        return None
    try:
        fd = msvcrt.open_osfhandle(int(h), os.O_RDONLY | os.O_BINARY)
        return os.fdopen(fd, "rb")
    except Exception:
        _k32.CloseHandle(h)
        return None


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


def _read_json_safe(path: Path, max_bytes: int = 8 * 1024 * 1024) -> dict | None:
    try:
        real_f = _resolve_safe_file(path)
        if real_f is None:
            return None
        lp = _win_long(real_f)
        if os.stat(lp).st_size > max_bytes:
            return None
        fobj = _open_shared_read(lp)
        if fobj is None:
            return None
        with fobj:
            raw = fobj.read(max_bytes + 1)
        if len(raw) > max_bytes:
            return None
        data = json.loads(raw.decode("utf-8-sig"))
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def _desktop_roots() -> list[Path]:
    if IS_MAC:
        return [
            APPDATA / "Claude",
            APPDATA / "Claude-3p",
        ]
    return [
        APPDATA / "Claude",
        APPDATA / "Claude-3p",
        LOCALAPPDATA / "Claude",
        LOCALAPPDATA / "Claude-3p",
        LOCALAPPDATA / "Packages/Claude_pzs8sxrjxfjjc/LocalCache/Roaming/Claude",
        LOCALAPPDATA / "Packages/Claude_pzs8sxrjxfjjc/LocalCache/Roaming/Claude-3p",
        LOCALAPPDATA / "Packages/Claude_pzs8sxrjxfjjc/LocalCache/Local/Claude",
        LOCALAPPDATA / "Packages/Claude_pzs8sxrjxfjjc/LocalCache/Local/Claude-3p",
    ]


def _desktop_present() -> bool:
    for r in _desktop_roots():
        for name in ("Cookies", "Local Storage", "Session Storage", "IndexedDB"):
            if (r / name).exists():
                return True
    return False


def read_current_claude_identity() -> tuple[dict, str]:
    """读取本机当前 Claude 账号脱敏展示信息与用于槽位去重的稳定指纹原料（绝不向 UI 返回令牌）。"""
    cfg_path = USER_HOME / ".claude.json"
    present = False
    unavailable = False
    display_name = None
    email = None
    org = None
    billing = None
    acct_uuid = ""
    org_uuid = ""
    has_primary_api = False

    if cfg_path.exists():
        cfg = _read_json_safe(cfg_path)
        if cfg is None:
            present = True
            unavailable = True
        else:
            acct = cfg.get("oauthAccount")
            if isinstance(acct, dict):
                present = True
                display_name = (str(acct.get("displayName") or "").strip() or None)
                email = (str(acct.get("emailAddress") or "").strip() or None)
                org = (str(acct.get("organizationName") or "").strip() or None)
                billing = str(acct.get("billingType") or "").strip() or None
                acct_uuid = str(acct.get("accountUuid") or "").strip()
                org_uuid = str(acct.get("organizationUuid") or "").strip()
            has_primary_api = bool(cfg.get("primaryApiKey"))
            present = present or has_primary_api

    sub = tier = None
    has_access = has_refresh = False
    expires_at = None
    cred = _read_json_safe(USER_HOME / ".claude/.credentials.json", 1024 * 1024)
    if cred:
        oauth = cred.get("claudeAiOauth") if isinstance(cred.get("claudeAiOauth"), dict) else cred
        sub = oauth.get("subscriptionType")
        tier = oauth.get("rateLimitTier")
        has_access = bool(str(oauth.get("accessToken") or "").strip())
        has_refresh = bool(str(oauth.get("refreshToken") or "").strip())
        if isinstance(oauth.get("expiresAt"), (int, float)):
            expires_at = int(oauth["expiresAt"])
        present = present or has_access or has_refresh

    has_settings_api = False
    for sname in ("settings.json", "settings.local.json"):
        sval = _read_json_safe(USER_HOME / ".claude" / sname, 2 * 1024 * 1024)
        if sval:
            env_obj = sval.get("env") if isinstance(sval.get("env"), dict) else {}
            for k in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN"):
                if str(env_obj.get(k) or sval.get(f"env.{k}") or "").strip():
                    has_settings_api = True
            if str(sval.get("apiKeyHelper") or "").strip():
                has_settings_api = True

    has_api = has_primary_api or has_settings_api
    present = present or has_api or _desktop_present()
    plan = _format_plan(sub, tier, billing)
    auth_status = _auth_status_from(has_access, has_refresh, has_api, expires_at) if not unavailable else "unknown"

    dedup_raw = ""
    if acct_uuid:
        dedup_raw = f"uuid:{acct_uuid}|{org_uuid}"
    elif email:
        dedup_raw = f"email:{email.lower()}|{(org or '').lower()}"

    cur = {
        "present": present,
        "display_name": display_name,
        "email": email,
        "organization": org,
        "unavailable": unavailable,
        "plan": plan,
        "auth_status": auth_status,
        "expires_at": expires_at if (has_access and expires_at and expires_at > 0) else None,
    }
    return cur, dedup_raw


def _norm_policy(p: dict | None) -> dict:
    out = dict(DEFAULT_POLICY)
    if isinstance(p, dict):
        for k in out:
            if k in p:
                out[k] = bool(p[k])
    return out


def _to_portable_rel(path: Path) -> str:
    abs_p = Path(_strip_win_long(os.path.abspath(os.fspath(path))))
    for tag, root in (("$LOCALAPPDATA", LOCALAPPDATA), ("$APPDATA", APPDATA), ("$HOME", USER_HOME)):
        abs_r = Path(_strip_win_long(os.path.abspath(os.fspath(root))))
        for cand_p, cand_r in ((abs_p, abs_r), (path.resolve(), root.resolve())):
            try:
                rel = cand_p.relative_to(cand_r)
                return f"{tag}/{rel.as_posix()}"
            except ValueError:
                continue
    raise ValueError(f"不支持的位置：{path}")


def _from_portable_rel(rel: str) -> Path:
    for tag, root in (("$LOCALAPPDATA/", LOCALAPPDATA.resolve()), ("$APPDATA/", APPDATA.resolve()), ("$HOME/", USER_HOME)):
        if rel.startswith(tag):
            sub = rel[len(tag):]
            parts = Path(sub).parts
            if ".." in parts or any(":" in x for x in parts):
                raise ValueError("备份内容异常，操作已停止。")
            return root.joinpath(*parts)
    raise ValueError(f"备份包含未知路径：{rel}")


def _identity_source_specs(policy: dict) -> list[dict]:
    """按用户保留策略生成需随身份归档/清理的目标列表（keys 非空表示仅提取/清理指定 JSON 键）。"""
    pol = _norm_policy(policy)
    specs: list[dict] = []

    # 1. .claude.json 键级拆分
    if pol["settings"]:
        keys = list(ACCOUNT_KEYS)
        if not pol["mcp"]:
            keys.append("mcpServers")
        if not pol["projects"]:
            keys.extend(["projects", "githubRepoPaths"])
        specs.append({"path": USER_HOME / ".claude.json", "category": "account", "keys": keys})
    else:
        cfg = _read_json_safe(USER_HOME / ".claude.json") or {}
        keys = [
            k for k in cfg.keys()
            if not (pol["mcp"] and k == "mcpServers")
            and not (pol["projects"] and k in ("projects", "githubRepoPaths"))
        ]
        if keys:
            specs.append({"path": USER_HOME / ".claude.json", "category": "account", "keys": keys})

    # 2. .claude/.credentials.json 键级拆分
    ckeys = list(CREDENTIAL_KEYS)
    if not pol["mcp"]:
        ckeys.extend(["mcpOAuth", "mcpOAuthClientConfig", "mcpXaaIdp", "mcpXaaIdpConfig"])
    if not pol["plugins"]:
        ckeys.append("pluginSecrets")
    specs.append({"path": USER_HOME / ".claude/.credentials.json", "category": "account", "keys": ckeys})

    # 3. 本地用户/设备标识文件
    for name in (".user-id", ".machine-id"):
        specs.append({"path": USER_HOME / ".claude" / name, "category": "account", "keys": []})

    # 4. settings.json / settings.local.json
    for sname in ("settings.json", "settings.local.json"):
        specs.append({
            "path": USER_HOME / ".claude" / sname,
            "category": "settings",
            "keys": list(SETTINGS_IDENTITY_KEYS) if pol["settings"] else [],
        })

    # 5. Skills / 插件 / MCP
    if not pol["skills"]:
        for d in ("skills", "commands", "agents", "hooks"):
            specs.append({"path": USER_HOME / ".claude" / d, "category": "skills", "keys": []})
    if not pol["plugins"]:
        specs.append({"path": USER_HOME / ".claude/plugins", "category": "plugins", "keys": []})
    if not pol["mcp"]:
        specs.append({"path": USER_HOME / ".claude/.mcp.json", "category": "mcp", "keys": []})

    # 6. 会话历史
    if not pol["history"]:
        for h in (
            "projects", "sessions", "history.jsonl", "file-history", "debug", "plans",
            "image-cache", "uploads", "session-env", "tasks", "shell-snapshots",
            "feedback-bundles", "feedback/drafts", "dev-mods", "jobs",
        ):
            specs.append({"path": USER_HOME / ".claude" / h, "category": "history", "keys": []})

    # 7. 缓存
    if not pol["cache"]:
        for c in (
            "cache", "stats-cache.json", "telemetry", "usage-data", "usage.jsonl",
            "usage.with-fix.jsonl", "paste-cache", "statsig", "todos", "ide",
            "daemon", "daemon.log", "daemon.status.json", "downloads",
            ".last-cleanup", ".last-update-result.json",
        ):
            specs.append({"path": USER_HOME / ".claude" / c, "category": "cache", "keys": []})

    # 8. 根目录 .claude.json.backup*
    try:
        for item in USER_HOME.iterdir():
            if item.name == ".claude.json.backup" or item.name.startswith(".claude.json.backup."):
                specs.append({"path": item, "category": "backups", "keys": []})
    except OSError:
        pass

    # 9. Claude Desktop 登录存储与可选 MCP
    for droot in _desktop_roots():
        if not droot.exists():
            continue
        for sname in DESKTOP_STORAGE_NAMES:
            specs.append({"path": droot / sname, "category": "desktop", "keys": []})
        if not pol["mcp"]:
            specs.append({"path": droot / "claude_desktop_config.json", "category": "mcp", "keys": ["mcpServers"]})

    return specs


def _json_extract_keys(obj: dict, keys: list[str]) -> dict:
    out = {}
    for k in keys:
        if "." in k:
            p1, p2 = k.split(".", 1)
            sub = obj.get(p1)
            if isinstance(sub, dict) and p2 in sub:
                out[k] = sub[p2]
        elif k in obj:
            out[k] = obj[k]
    return out


def _json_remove_keys(path: Path, keys: list[str]):
    real_f = _resolve_safe_file(path)
    if real_f is None:
        return
    lp = _win_long(real_f)
    try:
        with open(lp, "r", encoding="utf-8-sig") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return
    if not isinstance(data, dict):
        return
    changed = False
    for k in keys:
        if "." in k:
            p1, p2 = k.split(".", 1)
            sub = data.get(p1)
            if isinstance(sub, dict) and p2 in sub:
                del sub[p2]
                changed = True
        elif k in data:
            del data[k]
            changed = True
    if changed:
        lp_tmp = _win_long(real_f.with_suffix(real_f.suffix + ".gltmp"))
        with open(lp_tmp, "w", encoding="utf-8") as f:
            f.write(json.dumps(data, ensure_ascii=False, indent=2) + "\n")
        os.replace(lp_tmp, lp)


def _json_apply_keys(path: Path, keys: list[str], saved: dict):
    parent_p = path.parent
    if os.path.lexists(_win_long(parent_p)) and _is_reparse_point(parent_p):
        safe_par = _resolve_safe_dir(parent_p, allow_user_home=True)
        if safe_par is None:
            raise RuntimeError(f"文件夹路径被重定向，出于安全考虑未写入：{parent_p}")
        parent_p = safe_par
    os.makedirs(_win_long(parent_p), exist_ok=True)
    target_f = parent_p / path.name
    lp = _win_long(target_f)
    if os.path.lexists(lp):
        if _is_reparse_point(lp):
            safe_f = _resolve_safe_file(target_f)
            if safe_f is None:
                if os.path.exists(lp):
                    raise RuntimeError(f"文件指向系统目录，出于安全考虑未写入：{path}")
                try:
                    os.unlink(lp)
                except OSError:
                    pass
                cur = {}
            else:
                target_f = safe_f
                lp = _win_long(target_f)
                try:
                    with open(lp, "r", encoding="utf-8-sig") as f:
                        cur = json.load(f)
                except ValueError:
                    cur = {}
                if not isinstance(cur, dict):
                    cur = {}
        else:
            try:
                with open(lp, "r", encoding="utf-8-sig") as f:
                    cur = json.load(f)
            except ValueError:
                cur = {}
            if not isinstance(cur, dict):
                cur = {}
    else:
        cur = {}
    for k in keys:
        if "." in k:
            p1, p2 = k.split(".", 1)
            sub = cur.setdefault(p1, {})
            if not isinstance(sub, dict):
                sub = {}
                cur[p1] = sub
            if k in saved:
                sub[p2] = saved[k]
            else:
                sub.pop(p2, None)
        else:
            if k in saved:
                cur[k] = saved[k]
            else:
                cur.pop(k, None)
    lp_tmp = _win_long(target_f.with_suffix(target_f.suffix + ".gltmp"))
    with open(lp_tmp, "w", encoding="utf-8") as f:
        f.write(json.dumps(cur, ensure_ascii=False, indent=2) + "\n")
    os.replace(lp_tmp, lp)


# ================================================================== 主控中心 IsolationHub
def _browser_lang_ok(lang: str) -> bool:
    """跟随出口时写进去的是带国家的写法（比如 ja-JP），列表里只有 ja；两种都要认，不然跟随之后就保存不了。"""
    if lang in VALID_BROWSER_LANGS:
        return True
    m = re.fullmatch(r"([a-z]{2,3})(-[A-Z][a-z]{3})?(-(?:[A-Z]{2}|[0-9]{3}))?", lang)
    return bool(m) and (m.group(1) == "no" or m.group(1) in {x.split("-")[0] for x in VALID_BROWSER_LANGS})


# 火狐启动脚本：@@EXT@@ 插件目录，@@ENV@@ 面板写好的时区和语言，@@OPEN@@ 这次要打开的网页（都已按 JS 字符串转义）
_GECKO_CFG = r"""// Guardline Gecko AutoConfig
try {
  lockPref("browser.startup.windowsLaunchOnLogin.enabled", false);
  lockPref("browser.startup.windowsLaunchOnLogin.disableLaunchOnLoginPrompt", true);
} catch (e) {}
try {
  // no first-run promos (they raise OS prompts: pin to taskbar, set as default)
  for (const [id, type] of [["onboarding", "local"], ["cfr", "remote-settings"], ["message-groups", "remote-settings"], ["messaging-experiments", "remote-experiments"]]) {
    lockPref("browser.newtabpage.activity-stream.asrouter.providers." + id, JSON.stringify({ id, type, enabled: false }));
  }
  lockPref("browser.promo.pin.enabled", false);
} catch (e) {}
try {
  var { AddonManager } = ChromeUtils.importESModule("resource://gre/modules/AddonManager.sys.mjs");
  var { FileUtils } = ChromeUtils.importESModule("resource://gre/modules/FileUtils.sys.mjs");
  var { setTimeout: _glLater, setInterval: _glEvery } = ChromeUtils.importESModule("resource://gre/modules/Timer.sys.mjs");
  var _glSvc = typeof Services !== 'undefined' ? Services : ChromeUtils.importESModule("resource://gre/modules/Services.sys.mjs").Services;
  var _glEnv = { tz: "", langs: "" }, _glEnvTs = -1, _glUrls = [];
  var _glRead = function () {
    try {
      var f = new FileUtils.File("@@ENV@@");
      if (!f.exists()) return false;
      var ts = f.lastModifiedTime;
      if (ts === _glEnvTs) return false;
      var d = JSON.parse(Components.utils.readUTF8File(f));
      _glEnvTs = ts;
      if (!d || !d.tz || (d.tz === _glEnv.tz && d.langs === _glEnv.langs)) return false;
      _glEnv = d;
      return true;
    } catch (_) { return false; }
  };
  var _glApply = function (bc) {
    try { if (bc && !bc.parent && bc.isContent && _glEnv.tz) bc.timezoneOverride = _glEnv.tz; } catch (_) {}
  };
  _glRead();
  _glSvc.obs.addObserver(_glApply, "browsing-context-attached");
  try {
    var _glF = new FileUtils.File("@@OPEN@@");
    if (_glF.exists()) {
      var _glO = JSON.parse(Components.utils.readUTF8File(_glF));
      _glF.remove(false);
      if (Math.abs(Date.now() - _glO.ts) < 120000) _glUrls = _glO.urls;
    }
  } catch (_) {}
  var _glOpen = function (win) {
    _glUrls.splice(0).forEach(function (u) {
      try {
        var b = Array.from(win.gBrowser.tabs).find(function (t) { return t.linkedBrowser.currentURI.spec === "about:blank" && !t._glUsed; });
        if (b) { b._glUsed = true; win.gBrowser.selectedTab = b; }
        win.openTrustedLinkIn(u, b ? "current" : "tab");
      } catch (_) {
        try { win.gBrowser.addTab(u, { triggeringPrincipal: _glSvc.scriptSecurityManager.getSystemPrincipal() }); } catch (_) {}
      }
    });
  };
  _glSvc.obs.addObserver(function _glObs() {
    _glSvc.obs.removeObserver(_glObs, "final-ui-startup");
    var ext, win;
    try { ext = AddonManager.installTemporaryAddon(new FileUtils.File("@@EXT@@")); } catch (_) {}
    if (_glUrls.length) {
      win = new Promise(function (r) {
        _glSvc.obs.addObserver(function _glWin(w) {
          _glSvc.obs.removeObserver(_glWin, "browser-delayed-startup-finished");
          r(w);
        }, "browser-delayed-startup-finished");
      });
      var up = Promise.race([Promise.resolve(ext).catch(function () {}), new Promise(function (r) { _glLater(r, 6000); })]);
      Promise.all([win, up]).then(function (a) { _glOpen(a[0]); });
    }
    _glEvery(function () {
      if (!_glRead()) return;
      try { if (_glEnv.langs) _glSvc.prefs.setStringPref("intl.accept_languages", _glEnv.langs); } catch (_) {}
      try { for (var w of _glSvc.wm.getEnumerator("navigator:browser")) for (var t of w.gBrowser.tabs) _glApply(t.linkedBrowser.browsingContext); } catch (_) {}
    }, 3000);
  }, "final-ui-startup");
} catch (_) {}
"""


class IsolationHub:
    def __init__(self):
        self._lock = threading.Lock()
        self._op_lock = threading.Lock()
        self._activity = {
            "busy": False, "kind": "", "title": "", "step": "",
            "current": 0, "total": 0, "done": False, "ok": True,
            "message": "", "logs": [], "ts": 0,
        }
        self._tickets: dict[str, tuple[Path, float, str]] = {}
        self._browser_srv: http.server.ThreadingHTTPServer | None = None
        self._browser_port: int = 0
        self._browser_token: str = ""
        self._kr_guide_token: str = secrets.token_hex(16)
        self._browser_report: dict | None = None
        self._browser_report_ts: int | None = None
        self._machine_exit_cache: dict | None = None
        self._machine_exit_ts: float = 0.0
        self._exit_full: dict = {}   # 最近一次查全了的出口：断网不清除，只在出口 IP 相同时使用
        self._exit_fail_m: float = -1e9
        self._clock_skew_ms: int = 0
        self._clock_skew_ts: float = 0.0
        self._exit_tcp_os: str = ""
        self._exit_tcp_os_ip: str = ""
        self._exit_tcp_os_ts: float = 0.0
        self._region_sync_srv: http.server.ThreadingHTTPServer | None = None
        self._region_sync_port: int = 0
        self._region_sync_seq: int = 1
        self._sync_mutex_handle = None
        self._sync_mutex_lock = threading.Lock()
        self._closing = threading.Event()
        self._ip_tz_wake_evt = threading.Event()
        self._region_check_lock = threading.Lock()
        self._region_checked_m: float = -1e9
        self._held_region: dict | None = None
        self._exit_probe_started: float = -1e9
        self._ai_cdp_wake_evt = threading.Event()
        self._ai_cdp_applied: dict[str, str] = {}
        self._ai_cdp_conns: dict[str, object] = {}
        self._ai_cdp_need_clear: bool = False
        self._last_watched_sig: str = ""
        self._cli_cache: dict | None = None
        self._inspect_win = None
        self._engine_unpack_lock = threading.Lock()
        self._browser_slot_mutex_handle = None
        self._panel_alive_mutex_handle = None
        self._local_proxy_fn = None
        self._on_region_change_fn = None
        self._last_net_fp: str = ""
        if IS_WIN and (not os.environ.get("PANEL_PAGE") or os.environ.get("GL_PANEL_ALIVE_MUTEX")):
            try:
                pm_name = os.environ.get("GL_PANEL_ALIVE_MUTEX", "").strip() or r"Local\GuardlinePanelRunning"
                self._panel_alive_mutex_handle = _k32.CreateMutexW(None, False, pm_name)
            except Exception:
                pass
        self._init_vault()
        self._start_region_sync_server()
        threading.Thread(target=self._bg_warm, daemon=True, name="iso-prewarm").start()
        threading.Thread(target=self._ip_tz_watch_loop, daemon=True, name="iso-iptz-watch").start()
        threading.Thread(target=self._ai_apps_cdp_loop, daemon=True, name="iso-aicdp-watch").start()

    def bind_runtime_hooks(self, local_proxy_fn=None, on_region_change_fn=None):
        """绑定本机代理内核状态查询与出口地区变更实时推送回调。"""
        if local_proxy_fn is not None:
            self._local_proxy_fn = local_proxy_fn
        if on_region_change_fn is not None:
            self._on_region_change_fn = on_region_change_fn

    @staticmethod
    def _drop_gecko_autostart(run_key: str = r"Software\Microsoft\Windows\CurrentVersion\Run",
                              ok_key: str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run") -> list[str]:
        """清掉内置火狐自己登记的开机启动项。只认面板自带浏览器目录里的，用户自己装的火狐不动。"""
        if not IS_WIN or winreg is None:
            return []
        mine = [os.path.normcase(str(d)) + os.sep for d in (ENGINES_ROOT, HERE / "engines", Path(sys.executable).resolve().parent / "engines")]
        gone = []
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, run_key, 0, winreg.KEY_READ | winreg.KEY_SET_VALUE) as k:
                vals = [winreg.EnumValue(k, i)[:2] for i in range(winreg.QueryInfoKey(k)[1])]
                for name, val in vals:
                    v = os.path.normcase(str(val)).lstrip('"')
                    if v.endswith("-os-autostart") and any(v.startswith(d) for d in mine):
                        winreg.DeleteValue(k, name)
                        gone.append(name)
        except OSError:
            pass
        for name in gone:
            with contextlib.suppress(OSError):
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, ok_key, 0, winreg.KEY_SET_VALUE) as k:
                    winreg.DeleteValue(k, name)
        return gone

    def _bg_warm(self):
        try:
            self._drop_gecko_autostart()
        except Exception:
            pass
        try:
            self._ensure_ai_launcher_staged()
        except Exception:
            pass
        try:
            self._probe_exit_geo(False)
        except Exception:
            pass
        if self._closing.is_set():
            return
        try:
            self._ensure_bundled_engines_unpacked()
        except Exception:
            pass
        if self._closing.is_set():
            return
        try:
            self._ensure_kr_ext_staged()
            self._ensure_gecko_kr_ext_staged()
            self._sync_shared_browser_engine_json()
            self._sync_exit_region_env_file()
        except Exception:
            pass
        try:
            self.cli_read(False)
        except Exception:
            pass
        if self._is_ip_tz_sync_enabled():
            try:
                self._probe_clock_skew_ms(False)
                self._probe_exit_tcp_os(False)
                self._sanitize_chrome_policies(allow_elevate=False)
                self._sync_ai_desktop_shortcuts(True)
                self._on_exit_region_updated()
            except Exception:
                pass

    # -------------------------------------------------- 活动进度记录
    def _act_start(self, kind: str, title: str):
        with self._lock:
            self._activity = {
                "busy": True, "kind": kind, "title": title, "step": title,
                "current": 0, "total": 0, "done": False, "ok": True,
                "message": "", "logs": [{"status": "running", "text": title, "ts": int(time.time() * 1000)}],
                "ts": int(time.time() * 1000),
            }

    def _act_step(self, text: str, cur: int = 0, tot: int = 0, status: str = "running"):
        with self._lock:
            self._activity["step"] = text
            self._activity["current"] = cur
            self._activity["total"] = tot
            self._activity["logs"].append({"status": status, "text": text, "ts": int(time.time() * 1000)})
            if len(self._activity["logs"]) > 60:
                self._activity["logs"] = self._activity["logs"][-60:]
            self._activity["ts"] = int(time.time() * 1000)

    def _act_finish(self, ok: bool, message: str):
        with self._lock:
            self._activity["busy"] = False
            self._activity["done"] = True
            self._activity["ok"] = bool(ok)
            self._activity["message"] = message
            self._activity["logs"].append({
                "status": "ok" if ok else "error",
                "text": message,
                "ts": int(time.time() * 1000),
            })
            self._activity["ts"] = int(time.time() * 1000)
            kind = self._activity["kind"]
        if ok and kind in ("identity", "transfer"):
            self._backup_vault()

    def activity_status(self) -> dict:
        with self._lock:
            return dict(self._activity, logs=list(self._activity["logs"]))

    # -------------------------------------------------- 保险库初始化与加解密
    def _init_vault(self):
        """账号备份库：坏了先用上次的副本恢复，再不行就重建；打不开也不能让整个面板起不来。"""
        db, bak = VAULT_DIR / "identities.db", VAULT_DIR / "identities.bak.db"
        try:
            ARCHIVES_DIR.mkdir(parents=True, exist_ok=True)
            (BROWSER_ROOT / "default").mkdir(parents=True, exist_ok=True)
        except OSError as e:
            print("[vault]", e)
        for step in ("open", "restore", "new"):
            try:
                if step == "restore":
                    if not bak.is_file():
                        continue
                    shutil.copy2(bak, db)
                self._open_vault()
                break
            except sqlite3.DatabaseError as e:
                print(f"[vault] {time.strftime('%Y-%m-%d %H:%M:%S')} {step}: {e}")
                if not re.search("malformed|not a database", str(e)):
                    return  # 只是被占用或磁盘满，库本身没坏，不能动它
                for suf in ("", "-journal", "-wal", "-shm"):
                    f = Path(str(db) + suf)
                    for _ in range(25):  # 杀毒软件正在扫描时会暂时占用，稍等再改名
                        try:
                            if f.exists():
                                os.replace(f, f"{f}.bad-{int(time.time())}{'-2' if step == 'restore' else ''}")
                            break
                        except OSError:
                            time.sleep(0.04)
                if step == "restore":
                    with contextlib.suppress(OSError):
                        bak.unlink(missing_ok=True)  # 副本也坏了（上面已另存一份），下面重新留
            except Exception as e:
                print("[vault]", e)
                return
        self._backup_vault()

    def _backup_vault(self):
        """账号库每次变动后留一份副本，库坏了就用它恢复。"""
        bak = VAULT_DIR / "identities.bak.db"
        try:
            with contextlib.closing(self._db()) as src:
                if src.execute("SELECT COUNT(*) FROM identities").fetchone()[0] or not bak.exists():
                    tmp = bak.with_suffix(".tmp")
                    tmp.unlink(missing_ok=True)
                    with contextlib.closing(sqlite3.connect(str(tmp))) as dst:
                        src.backup(dst)
                    os.replace(tmp, bak)
        except Exception as e:
            print("[vault] backup:", e)

    def _open_vault(self):
        with contextlib.closing(self._db()) as con, con:
            bad = con.execute("PRAGMA quick_check(1)").fetchone()[0]
            if bad != "ok":
                raise sqlite3.DatabaseError(f"malformed: {bad}")
            con.execute("CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL)")
            con.execute(
                """CREATE TABLE IF NOT EXISTS identities (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    acct_hmac TEXT NOT NULL DEFAULT '',
                    archive_file TEXT NOT NULL,
                    bytes INTEGER NOT NULL DEFAULT 0,
                    saved_at INTEGER NOT NULL,
                    policy_json TEXT NOT NULL,
                    summary_json TEXT NOT NULL,
                    browser_seed INTEGER NOT NULL DEFAULT 0,
                    browser_bound INTEGER NOT NULL DEFAULT 0
                )"""
            )
            cur = con.execute("SELECT v FROM meta WHERE k='browser_enabled'").fetchone()
            if not cur:
                con.execute("INSERT INTO meta(k,v) VALUES('browser_enabled','1')")
            cur_h = con.execute("SELECT v FROM meta WHERE k='hmac_secret'").fetchone()
            if not cur_h:
                con.execute("INSERT INTO meta(k,v) VALUES('hmac_secret',?)", (secrets.token_hex(32),))

    def _db(self) -> sqlite3.Connection:
        con = sqlite3.connect(str(VAULT_DIR / "identities.db"), timeout=15)
        con.row_factory = sqlite3.Row
        return con

    def _master_key(self) -> bytes:
        kpath = VAULT_DIR / "key.bin"
        if kpath.is_file():
            raw = _dpapi_crypt(kpath.read_bytes(), encrypt=False)
            if len(raw) == 32:
                return raw
            raise RuntimeError("备份密钥文件已损坏，请重启面板后重试。")
        key = secrets.token_bytes(32)
        enc = _dpapi_crypt(key, encrypt=True)
        _write_file_safe(kpath, enc)
        return key

    def _seal_archive(self, tar_gz_bytes: bytes) -> bytes:
        mkey = self._master_key()
        akey = secrets.token_bytes(32)
        n1 = secrets.token_bytes(12)
        wrapped_key = AESGCM(mkey).encrypt(n1, akey, VAULT_MAGIC)
        n2 = secrets.token_bytes(12)
        ct = AESGCM(akey).encrypt(n2, tar_gz_bytes, VAULT_MAGIC)
        # Layout: MAGIC(8) + n1(12) + wrapped_key(48) + n2(12) + ct
        return VAULT_MAGIC + n1 + wrapped_key + n2 + ct

    def _open_archive(self, blob: bytes) -> bytes:
        magic = blob[:8]
        if len(blob) < 80 or magic not in LEGACY_VAULT_MAGICS:
            raise RuntimeError("无法打开该备份，文件可能已损坏。")
        mkey = self._master_key()
        n1 = blob[8:20]
        wrapped_key = blob[20:68]
        n2 = blob[68:80]
        ct = blob[80:]
        akey = AESGCM(mkey).decrypt(n1, wrapped_key, magic)
        return AESGCM(akey).decrypt(n2, ct, magic)

    def _acct_hmac(self, con: sqlite3.Connection, dedup_raw: str) -> str:
        if not dedup_raw:
            return ""
        row = con.execute("SELECT v FROM meta WHERE k='hmac_secret'").fetchone()
        sec = bytes.fromhex(row["v"]) if row else b"guardline"
        return hmac.new(sec, dedup_raw.encode("utf-8"), hashlib.sha256).hexdigest()

    @staticmethod
    def _derive_seed(ident_id: str, taken: set[int]) -> int:
        n = 0
        while True:
            h = hashlib.sha256(f"{ident_id}:{n}".encode("utf-8")).digest()
            seed = struct.unpack("<I", h[:4])[0]
            if seed != 0 and seed not in taken:
                return seed
            n += 1

    # -------------------------------------------------- 快照打包与恢复
    @staticmethod
    def _tar_add_file_long(tf: tarfile.TarFile, lp_file: str, arcname: str):
        fobj = _open_shared_read(lp_file)
        if fobj is None:
            return
        try:
            with fobj:
                st = os.fstat(fobj.fileno())
                ti = tarfile.TarInfo(name=arcname)
                ti.type = tarfile.REGTYPE
                ti.size = st.st_size
                ti.mtime = int(st.st_mtime)
                ti.mode = 0o644
                tf.addfile(ti, fobj)
        except OSError:
            pass

    @classmethod
    def _tar_add_dir_long(cls, tf: tarfile.TarFile, src_dir: Path, arc_root: str, progress_cb=None):
        real_root = _resolve_safe_dir(src_dir)
        if real_root is None:
            return
        lp_root = _win_long(real_root)
        root_ti = tarfile.TarInfo(name=arc_root)
        root_ti.type = tarfile.DIRTYPE
        root_ti.mode = 0o755
        try:
            root_ti.mtime = int(os.stat(lp_root).st_mtime)
        except OSError:
            root_ti.mtime = int(time.time())
        tf.addfile(root_ti)

        visited = {os.path.normcase(str(real_root))}
        queue = [(real_root, arc_root)]
        fcnt = 0
        lock_names = {".oauth_refresh.lock", ".oauth_refresh.lock.owner", "daemon.lock", ".claude.lock", ".claude.json.lock"}
        while queue:
            cur_dir, arc_base = queue.pop(0)
            lp_cur = _win_long(cur_dir)
            try:
                with os.scandir(lp_cur) as it:
                    entries = sorted(list(it), key=lambda e: e.name)
            except OSError:
                continue
            for entry in entries:
                ename = entry.name
                if ename in lock_names:
                    continue
                ep = entry.path
                arc_child = f"{arc_base}/{ename}"
                if _is_reparse_point(ep):
                    sd = _resolve_safe_dir(ep)
                    if sd is not None:
                        k = os.path.normcase(str(sd))
                        if k in visited:
                            continue
                        visited.add(k)
                        d_ti = tarfile.TarInfo(name=arc_child)
                        d_ti.type = tarfile.DIRTYPE
                        d_ti.mode = 0o755
                        try:
                            d_ti.mtime = int(os.stat(_win_long(sd)).st_mtime)
                        except OSError:
                            d_ti.mtime = int(time.time())
                        tf.addfile(d_ti)
                        queue.append((sd, arc_child))
                        continue
                    sf = _resolve_safe_file(ep)
                    if sf is not None:
                        cls._tar_add_file_long(tf, _win_long(sf), arc_child)
                        fcnt += 1
                        if progress_cb and fcnt % 120 == 0:
                            progress_cb(fcnt)
                    continue
                try:
                    if entry.is_dir(follow_symlinks=False):
                        sd = Path(_strip_win_long(os.path.abspath(ep)))
                        k = os.path.normcase(str(sd))
                        if k in visited:
                            continue
                        visited.add(k)
                        d_ti = tarfile.TarInfo(name=arc_child)
                        d_ti.type = tarfile.DIRTYPE
                        d_ti.mode = 0o755
                        try:
                            d_ti.mtime = int(entry.stat(follow_symlinks=False).st_mtime)
                        except OSError:
                            d_ti.mtime = int(time.time())
                        tf.addfile(d_ti)
                        queue.append((sd, arc_child))
                    elif entry.is_file(follow_symlinks=False):
                        cls._tar_add_file_long(tf, ep, arc_child)
                        fcnt += 1
                        if progress_cb and fcnt % 120 == 0:
                            progress_cb(fcnt)
                except OSError:
                    pass

    def _pack_current_workspace(self, policy: dict) -> tuple[bytes, dict, str]:
        pol = _norm_policy(policy)
        cur_summary, dedup_raw = read_current_claude_identity()
        specs = _identity_source_specs(pol)
        manifest_items = []
        os.makedirs(_win_long(VAULT_DIR), exist_ok=True)
        tmp_tar = _win_long(VAULT_DIR / f".pack_{secrets.token_hex(6)}.tar.gz")
        try:
            with tarfile.open(name=tmp_tar, mode="w:gz", compresslevel=1, format=tarfile.PAX_FORMAT) as tf:
                idx = 0
                for sp in specs:
                    path: Path = sp["path"]
                    lp = _win_long(path)
                    if not os.path.lexists(lp):
                        continue
                    rel = _to_portable_rel(path)
                    keys = sp["keys"]
                    if keys:
                        obj = _read_json_safe(path)
                        if not obj:
                            continue
                        extracted = _json_extract_keys(obj, keys)
                        if not extracted:
                            continue
                        raw_b = json.dumps(extracted, ensure_ascii=False, indent=2).encode("utf-8")
                        ti = tarfile.TarInfo(name=f"data/{idx}.json")
                        ti.size = len(raw_b)
                        tf.addfile(ti, io.BytesIO(raw_b))
                        manifest_items.append({"idx": idx, "rel": rel, "kind": "json_keys", "keys": keys, "category": sp["category"]})
                        idx += 1
                    elif os.path.isdir(lp):
                        real_d = _resolve_safe_dir(path)
                        if real_d is None:
                            if os.path.exists(lp):
                                raise RuntimeError(f"文件夹指向系统目录，出于安全考虑未备份：{path}")
                            continue
                        self._act_step(f"正在备份：{path.name}…")
                        self._tar_add_dir_long(
                            tf, real_d, f"data/{idx}",
                            progress_cb=lambda n, dname=path.name: self._act_step(f"正在备份：{dname}（已打包 {n} 个文件）…"),
                        )
                        manifest_items.append({"idx": idx, "rel": rel, "kind": "dir", "keys": [], "category": sp["category"]})
                        idx += 1
                    elif os.path.isfile(lp):
                        real_f = _resolve_safe_file(path)
                        if real_f is None:
                            if os.path.exists(lp):
                                raise RuntimeError(f"文件指向系统文件，出于安全考虑未备份：{path}")
                            continue
                        self._tar_add_file_long(tf, _win_long(real_f), f"data/{idx}")
                        manifest_items.append({"idx": idx, "rel": rel, "kind": "file", "keys": [], "category": sp["category"]})
                        idx += 1
                mf = {
                    "version": 1,
                    "os": "windows",
                    "created_at": int(time.time() * 1000),
                    "policy": pol,
                    "summary": cur_summary,
                    "items": manifest_items,
                }
                mf_b = json.dumps(mf, ensure_ascii=False, indent=2).encode("utf-8")
                ti = tarfile.TarInfo(name="manifest.json")
                ti.size = len(mf_b)
                tf.addfile(ti, io.BytesIO(mf_b))
            with open(tmp_tar, "rb") as rf:
                tar_bytes = rf.read()
        finally:
            _unlink_long(tmp_tar)
        return tar_bytes, cur_summary, dedup_raw

    def _clear_workspace_for_switch(self, policy: dict):
        pol = _norm_policy(policy)
        specs = _identity_source_specs(pol)
        for sp in specs:
            path: Path = sp["path"]
            lp = _win_long(path)
            if not os.path.lexists(lp):
                continue
            if sp["keys"]:
                _json_remove_keys(path, sp["keys"])
            elif os.path.isdir(lp):
                _clear_or_remove_dir_long(path)
            elif _is_reparse_point(lp):
                try:
                    os.unlink(lp)
                except OSError:
                    pass
            elif os.path.isfile(lp):
                _unlink_long(lp)
        for lk in LOCK_REL_PATHS:
            lp = _win_long(USER_HOME / lk)
            if os.path.isfile(lp) and not _is_reparse_point(lp):
                _unlink_long(lp)

    def _restore_tar_to_workspace(self, tar_gz_bytes: bytes, keep_policy: dict):
        pol = _norm_policy(keep_policy)
        with tarfile.open(fileobj=io.BytesIO(tar_gz_bytes), mode="r:*") as tf:
            members = tf.getmembers()
            for m in members:
                pp = PurePosixPath(m.name)
                if pp.is_absolute() or ".." in pp.parts or any(":" in seg for seg in pp.parts) or m.issym() or m.islnk():
                    raise RuntimeError("备份包含不安全内容，已停止恢复。")
            mf_member = tf.getmember("manifest.json")
            mf_stream = tf.extractfile(mf_member)
            if mf_stream is None:
                raise RuntimeError("备份不完整，无法恢复。")
            mf = json.loads(mf_stream.read().decode("utf-8"))

            dir_targets: dict[str, Path] = {}
            by_name = {m.name: m for m in members}

            for item in mf.get("items", []):
                cat = item.get("category", "")
                if cat in pol and pol[cat] and cat not in ("account", "desktop", "backups"):
                    # 用户勾选保留在工作区的类别（除 settings 身份键外）不覆盖工作区现有内容
                    if not (cat == "settings" and item.get("kind") == "json_keys"):
                        continue
                dst = _from_portable_rel(item["rel"])
                if dst.name in (".oauth_refresh.lock", ".oauth_refresh.lock.owner", "daemon.lock", ".claude.lock", ".claude.json.lock"):
                    continue
                kind = item["kind"]
                if kind == "json_keys":
                    jm = by_name.get(f"data/{item['idx']}.json")
                    if not jm:
                        continue
                    js = tf.extractfile(jm)
                    if js is None:
                        continue
                    saved_kv = json.loads(js.read().decode("utf-8"))
                    keys = list(item.get("keys") or [])
                    if dst == USER_HOME / ".claude.json":
                        if pol["mcp"] and "mcpServers" in keys:
                            keys.remove("mcpServers")
                        if pol["projects"]:
                            for pk in ("projects", "githubRepoPaths"):
                                if pk in keys:
                                    keys.remove(pk)
                    _json_apply_keys(dst, keys, saved_kv)
                elif kind == "file":
                    fm = by_name.get(f"data/{item['idx']}")
                    if not fm or not fm.isfile():
                        continue
                    parent_p = dst.parent
                    if os.path.lexists(_win_long(parent_p)) and _is_reparse_point(parent_p):
                        safe_par = _resolve_safe_dir(parent_p, allow_user_home=True)
                        if safe_par is None:
                            raise RuntimeError(f"文件夹路径被重定向，出于安全考虑未写入：{parent_p}")
                        parent_p = safe_par
                    os.makedirs(_win_long(parent_p), exist_ok=True)
                    out_dst = parent_p / dst.name
                    lp_dst = _win_long(out_dst)
                    if os.path.lexists(lp_dst) and _is_reparse_point(lp_dst):
                        safe_f = _resolve_safe_file(out_dst)
                        if safe_f is None:
                            if os.path.exists(lp_dst):
                                raise RuntimeError(f"路径指向系统目录，出于安全考虑未写入：{dst}")
                            try:
                                os.unlink(lp_dst)
                            except OSError:
                                pass
                        else:
                            lp_dst = _win_long(safe_f)
                    fs = tf.extractfile(fm)
                    if fs is not None:
                        with open(lp_dst, "wb") as out_f:
                            shutil.copyfileobj(fs, out_f, 262144)
                elif kind == "dir":
                    if _is_reparse_point(dst):
                        safe_d = _resolve_safe_dir(dst)
                        if safe_d is None:
                            if os.path.exists(_win_long(dst)):
                                raise RuntimeError(f"路径指向系统目录，出于安全考虑未覆盖：{dst}")
                            raise RuntimeError(f"未找到文件夹，请检查磁盘是否已连接：{dst}")
                        _clear_dir_contents_long(safe_d)
                        dir_targets[f"data/{item['idx']}/"] = safe_d
                    else:
                        _rmtree_long(dst)
                        os.makedirs(_win_long(dst), exist_ok=True)
                        dir_targets[f"data/{item['idx']}/"] = dst

            if dir_targets:
                prefixes = tuple(dir_targets.keys())
                for m in members:
                    matched_pfx = next((pfx for pfx in prefixes if m.name.startswith(pfx)), None)
                    if not matched_pfx:
                        continue
                    sub_rel = m.name[len(matched_pfx):]
                    if not sub_rel:
                        continue
                    sub_parts = PurePosixPath(sub_rel).parts
                    if not sub_parts or sub_parts[-1] in (".oauth_refresh.lock", ".oauth_refresh.lock.owner", "daemon.lock", ".claude.lock", ".claude.json.lock"):
                        continue
                    target_p = dir_targets[matched_pfx].joinpath(*sub_parts)
                    lp_target = _win_long(target_p)
                    if m.isdir():
                        os.makedirs(lp_target, exist_ok=True)
                    elif m.isfile():
                        os.makedirs(_win_long(target_p.parent), exist_ok=True)
                        fs = tf.extractfile(m)
                        if fs is not None:
                            with open(lp_target, "wb") as out_f:
                                shutil.copyfileobj(fs, out_f, 262144)

    # -------------------------------------------------- 身份读取与操作 API
    def static_catalog(self) -> dict:
        return {
            "ok": True,
            "regions": REGIONS,
            "geo_city_presets": GEO_CITY_PRESETS,
            "inspect_sites": INSPECT_SITES,
            "ai_icons": AI_ICONS,
            "timezones": ALL_TIMEZONES,
            "browser_langs": list(VALID_BROWSER_LANGS),
            "engine_version": BROWSER_ENGINE_VERSION,
        }

    def identities_read(self) -> dict:
        cur, dedup_raw = read_current_claude_identity()
        procs = list_claude_processes()
        with self._db() as con:
            meta = {r["k"]: r["v"] for r in con.execute("SELECT k, v FROM meta").fetchall()}
            rows = con.execute("SELECT * FROM identities ORDER BY saved_at DESC").fetchall()
            acct_h = self._acct_hmac(con, dedup_raw) if dedup_raw else ""
        active_id = meta.get("active", "")
        if not active_id and acct_h:
            for r in rows:
                if r["acct_hmac"] == acct_h:
                    active_id = r["id"]
                    break
        records = []
        summaries = {}
        bound_ids = []
        now_ms = int(time.time() * 1000)
        for r in rows:
            iid = r["id"]
            pol = _norm_policy(json.loads(r["policy_json"] or "{}"))
            summ = json.loads(r["summary_json"] or "{}")
            exp = summ.get("expires_at")
            if summ.get("auth_status") == "local_unexpired" and isinstance(exp, int) and exp <= now_ms:
                summ["auth_status"] = "expired"
            records.append({
                "id": iid,
                "name": r["name"],
                "saved_at": r["saved_at"],
                "bytes": r["bytes"],
                "policy": pol,
                "seed": r["browser_seed"],
            })
            summaries[iid] = summ
            if r["browser_bound"]:
                bound_ids.append(iid)
        return {
            "ok": True,
            "current": cur,
            "records": records,
            "summaries": summaries,
            "active": active_id,
            "recovery": meta.get("recovery") or None,
            "running": len(procs) > 0,
            "processes": procs[:32],
            "processes_truncated": len(procs) > 32,
            "browser": {
                "enabled": meta.get("browser_enabled", "1") == "1",
                "bound_ids": bound_ids,
            },
        }

    def stop_claude_processes(self) -> dict:
        procs = list_claude_processes()
        if not procs:
            return {"ok": True, "stopped": 0}
        if IS_WIN:
            root_desktop = [p["pid"] for p in procs if p.get("exe") == "claude.exe" and not p.get("is_sub")]
            blocked_roots = [pid for pid in root_desktop if not _can_terminate_pid(pid)]
            if blocked_roots:
                # 主进程处于管理员高完整性级别而面板为普通权限：绝不能只单杀降权沙盒子进程（否则会导致主窗口黑屏假死）
                return {
                    "ok": False,
                    "elevated": True,
                    "error": "Claude 以管理员身份运行，面板无法将其关闭。请手动退出 Claude 后重试。",
                }
            if root_desktop:
                terminate_pids(root_desktop, wait_sec=1.5)
                procs = list_claude_processes()
        if procs:
            terminate_pids([p["pid"] for p in procs])
        still = list_claude_processes()
        if still:
            return {"ok": False, "error": f"仍有 {len(still)} 个 Claude 进程未关闭，请手动关闭后重试。"}
        return {"ok": True, "stopped": len(procs)}

    def identities_save(self, current_name: str, policy: dict | None = None) -> dict:
        """原地加密备份当前身份到保险库（不退出当前工作区、不改变浏览器绑定）。"""
        name = (current_name or "").strip()[:64] or "当前账号"
        if not self._op_lock.acquire(blocking=False):
            return {"ok": False, "error": "上一项操作仍在进行，请稍候。"}
        try:
            self._act_start("identity", f"正在备份账号：{name}")
            self._act_step("正在关闭 Claude…", 1, 4)
            st = self.stop_claude_processes()
            if not st["ok"]:
                self._act_finish(False, st["error"])
                return st
            self._act_step("正在收集账号资料…", 2, 4)
            tar_b, summ, dedup_raw = self._pack_current_workspace(_norm_policy(policy))
            if not summ.get("present"):
                msg = "本机未登录 Claude，没有可备份的账号。"
                self._act_finish(False, msg)
                return {"ok": False, "error": msg}
            self._act_step("正在加密并校验…", 3, 4)
            src_sha = hashlib.sha256(tar_b).digest()
            sealed = self._seal_archive(tar_b)
            del tar_b
            # 往返解包验证（先释放原明文缓冲，降低低内存笔记本峰值占用）
            if hashlib.sha256(self._open_archive(sealed)).digest() != src_sha:
                raise RuntimeError("备份校验未通过，请重试。")
            now_ms = int(time.time() * 1000)
            with self._db() as con:
                acct_h = self._acct_hmac(con, dedup_raw)
                meta = {r["k"]: r["v"] for r in con.execute("SELECT k, v FROM meta").fetchall()}
                existing = None
                if acct_h:
                    existing = con.execute("SELECT * FROM identities WHERE acct_hmac=?", (acct_h,)).fetchone()
                if not existing and meta.get("active"):
                    existing = con.execute("SELECT * FROM identities WHERE id=?", (meta["active"],)).fetchone()
                taken_seeds = {int(r["browser_seed"]) for r in con.execute("SELECT browser_seed FROM identities").fetchall() if r["browser_seed"]}
                iid = existing["id"] if existing else f"id-{secrets.token_hex(6)}"
                seed = int(existing["browser_seed"]) if (existing and existing["browser_seed"]) else self._derive_seed(iid, taken_seeds)
                b_bound = int(existing["browser_bound"]) if existing else (1 if meta.get("browser_enabled", "1") == "1" else 0)
                old_file = existing["archive_file"] if existing else ""
                arc_name = f"{iid}-{secrets.token_hex(4)}.glv"
                _write_file_safe(ARCHIVES_DIR / arc_name, sealed)
                con.execute(
                    """INSERT INTO identities(id,name,acct_hmac,archive_file,bytes,saved_at,policy_json,summary_json,browser_seed,browser_bound)
                       VALUES(?,?,?,?,?,?,?,?,?,?)
                       ON CONFLICT(id) DO UPDATE SET
                         name=excluded.name, acct_hmac=excluded.acct_hmac, archive_file=excluded.archive_file,
                         bytes=excluded.bytes, saved_at=excluded.saved_at, policy_json=excluded.policy_json,
                         summary_json=excluded.summary_json""",
                    (iid, name, acct_h, arc_name, len(sealed), now_ms,
                     json.dumps(_norm_policy(policy)), json.dumps(summ, ensure_ascii=False), seed, b_bound),
                )
                con.execute("INSERT OR REPLACE INTO meta(k,v) VALUES('active',?)", (iid,))
                if old_file and old_file != arc_name:
                    try:
                        (ARCHIVES_DIR / old_file).unlink(missing_ok=True)
                    except OSError:
                        pass
            if b_bound:
                self._ensure_identity_browser_profile(iid, seed)
            msg = f"账号「{name}」备份完成，当前登录状态不变。"
            self._act_finish(True, msg)
            res = self.identities_read()
            res["message"] = msg
            return res
        except Exception as e:
            msg = plain_err(e)
            self._act_finish(False, msg)
            return {"ok": False, "error": msg}
        finally:
            self._op_lock.release()

    def identities_switch(self, target_id: str, current_name: str = "", policy: dict | None = None, recover: bool = False) -> dict:
        """暂存当前身份并切换至目标身份（target_id='empty' 表示切换到空身份）。"""
        pol = _norm_policy(policy)
        if not self._op_lock.acquire(blocking=False):
            return {"ok": False, "error": "上一项操作仍在进行，请稍候。"}
        try:
            title = "恢复上次账号" if recover else ("切换至空白环境" if target_id == "empty" else "切换账号")
            self._act_start("identity", title)
            self._act_step("正在关闭 Claude 和独立浏览器…", 1, 5)
            st = self.stop_claude_processes()
            if not st["ok"]:
                self._act_finish(False, st["error"])
                return st
            was_browser_running = self._is_browser_running()
            if was_browser_running:
                self._quit_browser_internal()

            with self._db() as con:
                meta = {r["k"]: r["v"] for r in con.execute("SELECT k, v FROM meta").fetchall()}
                if recover:
                    rec_id = meta.get("recovery") or ""
                    if not rec_id:
                        raise RuntimeError("没有可恢复的账号。")
                    target_id = rec_id
                target_row = None
                target_tar = None
                if target_id != "empty":
                    target_row = con.execute("SELECT * FROM identities WHERE id=?", (target_id,)).fetchone()
                    if not target_row:
                        raise RuntimeError("未找到该账号备份。")
                    arc_p = ARCHIVES_DIR / target_row["archive_file"]
                    if not arc_p.is_file():
                        raise RuntimeError("该账号的备份文件缺失。")
                    target_tar = self._open_archive(arc_p.read_bytes())

            # 若当前工作区存在身份且非恢复操作，先加密归档保存当前身份
            cur_info, dedup_raw = read_current_claude_identity()
            saved_prev_id = ""
            if not recover and cur_info.get("present"):
                self._act_step("正在备份当前账号…", 2, 5)
                tar_b, summ, dedup_raw = self._pack_current_workspace(pol)
                src_sha = hashlib.sha256(tar_b).digest()
                sealed = self._seal_archive(tar_b)
                del tar_b
                if hashlib.sha256(self._open_archive(sealed)).digest() != src_sha:
                    raise RuntimeError("当前账号备份失败，未做任何更改。")
                cname = (current_name or summ.get("display_name") or (summ.get("email") or "").split("@")[0] or "备份账号").strip()[:64]
                now_ms = int(time.time() * 1000)
                with self._db() as con:
                    acct_h = self._acct_hmac(con, dedup_raw)
                    existing = None
                    if acct_h:
                        existing = con.execute("SELECT * FROM identities WHERE acct_hmac=?", (acct_h,)).fetchone()
                    if not existing and meta.get("active"):
                        existing = con.execute("SELECT * FROM identities WHERE id=?", (meta["active"],)).fetchone()
                    taken_seeds = {int(r["browser_seed"]) for r in con.execute("SELECT browser_seed FROM identities").fetchall() if r["browser_seed"]}
                    iid = existing["id"] if existing else f"id-{secrets.token_hex(6)}"
                    # 若正要切往同一个槽位，避免覆盖目标归档
                    if iid == target_id:
                        iid = f"id-{secrets.token_hex(6)}"
                        acct_h = ""
                    seed = int(existing["browser_seed"]) if (existing and existing["browser_seed"]) else self._derive_seed(iid, taken_seeds)
                    b_bound = int(existing["browser_bound"]) if existing else (1 if meta.get("browser_enabled", "1") == "1" else 0)
                    old_file = existing["archive_file"] if (existing and existing["id"] == iid) else ""
                    arc_name = f"{iid}-{secrets.token_hex(4)}.glv"
                    _write_file_safe(ARCHIVES_DIR / arc_name, sealed)
                    con.execute(
                        """INSERT INTO identities(id,name,acct_hmac,archive_file,bytes,saved_at,policy_json,summary_json,browser_seed,browser_bound)
                           VALUES(?,?,?,?,?,?,?,?,?,?)
                           ON CONFLICT(id) DO UPDATE SET
                             name=excluded.name, acct_hmac=excluded.acct_hmac, archive_file=excluded.archive_file,
                             bytes=excluded.bytes, saved_at=excluded.saved_at, policy_json=excluded.policy_json,
                             summary_json=excluded.summary_json""",
                        (iid, cname, acct_h, arc_name, len(sealed), now_ms,
                         json.dumps(pol), json.dumps(summ, ensure_ascii=False), seed, b_bound),
                    )
                    saved_prev_id = iid
                    con.execute("INSERT OR REPLACE INTO meta(k,v) VALUES('recovery',?)", (iid,))
                    if old_file and old_file != arc_name:
                        try:
                            (ARCHIVES_DIR / old_file).unlink(missing_ok=True)
                        except OSError:
                            pass

            self._act_step("正在清空当前登录…", 3, 5)
            try:
                self._clear_workspace_for_switch(pol)
                if target_id != "empty" and target_tar is not None:
                    self._act_step(f"正在切换至「{target_row['name']}」…", 4, 5)
                    self._restore_tar_to_workspace(target_tar, pol)
                else:
                    self._act_step("空白环境已准备好…", 4, 5)
            except Exception as restore_err:
                # 自动尝试回滚刚才暂存的身份
                if saved_prev_id:
                    try:
                        with self._db() as con:
                            prow = con.execute("SELECT archive_file FROM identities WHERE id=?", (saved_prev_id,)).fetchone()
                        if prow:
                            ptar = self._open_archive((ARCHIVES_DIR / prow["archive_file"]).read_bytes())
                            self._clear_workspace_for_switch(pol)
                            self._restore_tar_to_workspace(ptar, pol)
                            with self._db() as con:
                                con.execute("DELETE FROM meta WHERE k='recovery'")
                    except Exception:
                        pass
                raise RuntimeError(f"切换失败：{restore_err}")

            with self._db() as con:
                con.execute("DELETE FROM meta WHERE k='recovery'")
                con.execute("INSERT OR REPLACE INTO meta(k,v) VALUES('active',?)", ("" if target_id == "empty" else target_id,))
                if target_id == "empty":
                    # 空身份每次分配全新空资料目录与随机种子
                    empty_dir = BROWSER_ROOT / "empty"
                    _rmtree_long(empty_dir)
                    empty_dir.mkdir(parents=True, exist_ok=True)
                    cfg = self._default_browser_cfg(random.randint(1, 0xFFFFFFFF))
                    _write_file_safe(empty_dir / "config.json", json.dumps(cfg, indent=2))
                elif target_row and meta.get("browser_enabled", "1") == "1":
                    seed = int(target_row["browser_seed"]) or self._derive_seed(target_id, set())
                    con.execute("UPDATE identities SET browser_bound=1, browser_seed=? WHERE id=?", (seed, target_id))
                    self._ensure_identity_browser_profile(target_id, seed)

            self._invalidate_browser_session()
            # 非用户手动点击运行，切换身份时绝不自动拉起浏览器

            msg = "已切换至空白环境，原账号已完成备份。" if target_id == "empty" else f"已切换至账号「{target_row['name']}」。"
            self._act_finish(True, msg)
            res = self.identities_read()
            res["message"] = msg
            return res
        except Exception as e:
            msg = plain_err(e)
            self._act_finish(False, msg)
            return {"ok": False, "error": msg}
        finally:
            self._op_lock.release()

    def identities_rename(self, ident_id: str, new_name: str) -> dict:
        val = (new_name or "").strip()[:64]
        if not val:
            return {"ok": False, "error": "请填写名称。"}
        with self._db() as con:
            cur = con.execute("UPDATE identities SET name=? WHERE id=?", (val, ident_id))
            if cur.rowcount == 0:
                return {"ok": False, "error": "未找到该账号备份。"}
        return self.identities_read()

    def identities_delete(self, target_id: str, policy: dict | None = None, delete_browser: bool = False) -> dict:
        if not self._op_lock.acquire(blocking=False):
            return {"ok": False, "error": "上一项操作仍在进行，请稍候。"}
        try:
            if target_id == "current":
                self._act_start("identity", "正在删除当前账号")
                st = self.stop_claude_processes()
                if not st["ok"]:
                    self._act_finish(False, st["error"])
                    return st
                self._clear_workspace_for_switch(_norm_policy(policy))
                with self._db() as con:
                    con.execute("INSERT OR REPLACE INTO meta(k,v) VALUES('active','')")
                msg = "当前账号已从本机移除，其他备份不受影响。"
                self._act_finish(True, msg)
                res = self.identities_read()
                res["message"] = msg
                return res

            self._act_start("identity", "正在删除账号备份")
            with self._db() as con:
                row = con.execute("SELECT * FROM identities WHERE id=?", (target_id,)).fetchone()
                if not row:
                    raise RuntimeError("未找到要删除的账号备份。")
                meta = {r["k"]: r["v"] for r in con.execute("SELECT k, v FROM meta").fetchall()}
                if delete_browser:
                    pdir = BROWSER_ROOT / "profiles" / target_id / "profile"
                    if self._is_profile_running(pdir):
                        raise RuntimeError("该账号的独立浏览器正在运行，请关闭后再删除。")
                con.execute("DELETE FROM identities WHERE id=?", (target_id,))
                if meta.get("active") == target_id:
                    con.execute("INSERT OR REPLACE INTO meta(k,v) VALUES('active','')")
            try:
                (ARCHIVES_DIR / row["archive_file"]).unlink(missing_ok=True)
            except OSError:
                pass
            if delete_browser:
                _rmtree_long(BROWSER_ROOT / "profiles" / target_id)
            msg = f"账号备份「{row['name']}」已永久删除。"
            self._act_finish(True, msg)
            res = self.identities_read()
            res["message"] = msg
            return res
        except Exception as e:
            msg = plain_err(e)
            self._act_finish(False, msg)
            return {"ok": False, "error": msg}
        finally:
            self._op_lock.release()

    def identities_browser(self, enabled: bool, use_existing: bool = False) -> dict:
        was_running = self._is_browser_running()
        if was_running:
            self._quit_browser_internal()
        self._invalidate_browser_session()
        with self._db() as con:
            con.execute("INSERT OR REPLACE INTO meta(k,v) VALUES('browser_enabled',?)", ("1" if enabled else "0",))
            meta = {r["k"]: r["v"] for r in con.execute("SELECT k, v FROM meta").fetchall()}
            active_id = meta.get("active", "")
            if enabled and active_id:
                row = con.execute("SELECT * FROM identities WHERE id=?", (active_id,)).fetchone()
                if row:
                    taken = {int(r["browser_seed"]) for r in con.execute("SELECT browser_seed FROM identities").fetchall() if r["browser_seed"]}
                    seed = int(row["browser_seed"]) or self._derive_seed(active_id, taken)
                    con.execute("UPDATE identities SET browser_bound=1, browser_seed=? WHERE id=?", (seed, active_id))
                    target_dir = BROWSER_ROOT / "profiles" / active_id
                    def_dir = BROWSER_ROOT / "default"
                    if use_existing and def_dir.is_dir() and not (target_dir / "profile").exists():
                        target_dir.parent.mkdir(parents=True, exist_ok=True)
                        _copytree_long(def_dir, target_dir)
                    self._ensure_identity_browser_profile(active_id, seed)
        # 非用户手动点击运行，开关联动浏览器时绝不自动拉起浏览器
        return self.identities_read()

    # -------------------------------------------------- 密码加密导出 / 导入迁移
    def identities_pick_file(self, mode: str, default_name: str = "") -> dict:
        now = time.monotonic()
        self._tickets = {k: v for k, v in self._tickets.items() if v[1] > now}
        save = mode == "export"
        safe_def = re.sub(r'[<>:"/\\|?*]+', "_", default_name or "guardline-identity").strip("_") + ".glid"
        chosen = win32_file_dialog(
            save=save,
            title="导出账号备份文件" if save else "选择要导入的账号备份文件 (.glid)",
            default_name=safe_def if save else "",
        )
        if not chosen:
            return {"ok": False, "cancelled": True}
        tk = secrets.token_hex(16)
        self._tickets[tk] = (chosen, now + 300.0, mode)
        return {"ok": True, "ticket": tk, "file_name": chosen.name}

    def _consume_ticket(self, ticket: str, expected_mode: str) -> Path:
        entry = self._tickets.pop(ticket or "", None)
        if not entry:
            raise RuntimeError("选择已超时，请重新选择文件。")
        path, exp, mode = entry
        if mode != expected_mode or time.monotonic() > exp:
            raise RuntimeError("选择已超时，请重新选择文件。")
        return path

    def identities_export(self, ident_id: str, ticket: str, password: str, include_browser: bool = False) -> dict:
        pw = password or ""
        if len(pw) < 12:
            return {"ok": False, "error": "密码至少需要 12 位。"}
        try:
            out_path = self._consume_ticket(ticket, "export")
            self._act_start("transfer", "正在导出账号备份…")
            with self._db() as con:
                row = con.execute("SELECT * FROM identities WHERE id=?", (ident_id,)).fetchone()
            if not row:
                raise RuntimeError("未找到要导出的账号备份。")
            self._act_step("正在读取备份…", 1, 3)
            inner_tar = self._open_archive((ARCHIVES_DIR / row["archive_file"]).read_bytes())
            b_cfg = None
            if include_browser and row["browser_bound"]:
                cfg_p = BROWSER_ROOT / "profiles" / ident_id / "config.json"
                raw_cfg = _read_json_safe(cfg_p) or self._default_browser_cfg(int(row["browser_seed"]) or 495574189)
                # 严禁随迁移包导出本地代理地址或网页登录 Cookie
                b_cfg = {
                    "seed": int(raw_cfg.get("seed") or row["browser_seed"] or 495574189),
                    "follow_machine": bool(raw_cfg.get("follow_machine", True)),
                    "language": str(raw_cfg.get("language") or "en-US"),
                    "timezone": str(raw_cfg.get("timezone") or current_iana_timezone() or "UTC"),
                    "native_graphics": bool(raw_cfg.get("native_graphics", True)),
                }
            payload = json.dumps({
                "os": "macos" if IS_MAC else "windows",
                "name": row["name"],
                "saved_at": row["saved_at"],
                "policy": json.loads(row["policy_json"] or "{}"),
                "summary": json.loads(row["summary_json"] or "{}"),
                "browser_config": b_cfg,
                "tar_b64": base64.b64encode(inner_tar).decode("ascii"),
            }, ensure_ascii=False).encode("utf-8")

            self._act_step("正在加密…", 2, 3)
            salt = secrets.token_bytes(16)
            nonce = secrets.token_bytes(12)
            kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=PBKDF2_ITERS)
            dkey = kdf.derive(pw.encode("utf-8"))
            ct = AESGCM(dkey).encrypt(nonce, payload, PORTABLE_MAGIC)
            blob = PORTABLE_MAGIC + salt + nonce + ct

            self._act_step("正在保存文件…", 3, 3)
            tmp = out_path.with_suffix(out_path.suffix + ".tmp")
            tmp.write_bytes(blob)
            os.replace(tmp, out_path)
            msg = f"账号「{row['name']}」已导出到 {out_path.name}。"
            self._act_finish(True, msg)
            return {"ok": True, "message": msg}
        except Exception as e:
            msg = plain_err(e)
            self._act_finish(False, msg)
            return {"ok": False, "error": msg}

    def identities_import(self, ticket: str, password: str) -> dict:
        pw = password or ""
        if len(pw) < 12:
            return {"ok": False, "error": "密码至少需要 12 位。"}
        try:
            in_path = self._consume_ticket(ticket, "import")
            self._act_start("transfer", f"正在导入：{in_path.name}")
            if not in_path.is_file() or in_path.stat().st_size > 2 * 1024 * 1024 * 1024:
                raise RuntimeError("无法打开该文件，或文件过大。")
            blob = in_path.read_bytes()
            magic = blob[:8]
            if len(blob) < 40 or magic not in LEGACY_PORTABLE_MAGICS:
                raise RuntimeError("该文件不是面板导出的账号备份。")
            salt = blob[8:24]
            nonce = blob[24:36]
            ct = blob[36:]
            self._act_step("正在验证密码…", 1, 3)
            kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=PBKDF2_ITERS)
            dkey = kdf.derive(pw.encode("utf-8"))
            try:
                plain = AESGCM(dkey).decrypt(nonce, ct, magic)
            except Exception:
                raise RuntimeError("密码错误或文件已损坏。")
            pkg = json.loads(plain.decode("utf-8"))
            if pkg.get("os") not in ("windows", "macos"):
                raise RuntimeError("该备份来自不受支持的系统。")
            inner_tar = base64.b64decode(pkg["tar_b64"]) if "tar_b64" in pkg else bytes.fromhex(pkg["tar_hex"])
            # 校验内部 tar 结构合法性
            with tarfile.open(fileobj=io.BytesIO(inner_tar), mode="r:*") as tf:
                names = tf.getnames()
                if "manifest.json" not in names:
                    raise RuntimeError("备份不完整，无法导入。")
            self._act_step("正在保存至本机…", 2, 3)
            sealed = self._seal_archive(inner_tar)
            summ = pkg.get("summary") or {}
            email = (summ.get("email") or "").strip().lower()
            org = (summ.get("organization") or "").strip().lower()
            dedup_raw = f"email:{email}|{org}" if email else ""
            b_cfg = pkg.get("browser_config")
            now_ms = int(time.time() * 1000)
            with self._db() as con:
                acct_h = self._acct_hmac(con, dedup_raw) if dedup_raw else ""
                if acct_h and con.execute("SELECT 1 FROM identities WHERE acct_hmac=?", (acct_h,)).fetchone():
                    raise RuntimeError("该账号已存在备份，未覆盖。")
                taken = {int(r["browser_seed"]) for r in con.execute("SELECT browser_seed FROM identities").fetchall() if r["browser_seed"]}
                iid = f"id-{secrets.token_hex(6)}"
                req_seed = int((b_cfg or {}).get("seed") or 0)
                if req_seed and req_seed in taken:
                    raise RuntimeError("备份中的浏览器标识与现有账号重复，未导入。")
                seed = req_seed if req_seed > 0 else self._derive_seed(iid, taken)
                b_bound = 1 if b_cfg else 0
                arc_name = f"{iid}-{secrets.token_hex(4)}.glv"
                _write_file_safe(ARCHIVES_DIR / arc_name, sealed)
                name = str(pkg.get("name") or "导入的账号").strip()[:64]
                con.execute(
                    """INSERT INTO identities(id,name,acct_hmac,archive_file,bytes,saved_at,policy_json,summary_json,browser_seed,browser_bound)
                       VALUES(?,?,?,?,?,?,?,?,?,?)""",
                    (iid, name, acct_h, arc_name, len(sealed), now_ms,
                     json.dumps(_norm_policy(pkg.get("policy"))), json.dumps(summ, ensure_ascii=False), seed, b_bound),
                )
            if b_cfg:
                pdir = BROWSER_ROOT / "profiles" / iid
                pdir.mkdir(parents=True, exist_ok=True)
                cfg_full = {**self._default_browser_cfg(seed), **b_cfg, "proxy": ""}
                _write_file_safe(pdir / "config.json", json.dumps(cfg_full, indent=2))
            msg = f"账号「{name}」已导入，点“切换”即可使用。"
            self._act_finish(True, msg)
            res = self.identities_read()
            res["message"] = msg
            return res
        except Exception as e:
            msg = plain_err(e)
            self._act_finish(False, msg)
            return {"ok": False, "error": msg}

    # -------------------------------------------------- Claude 文件残留扫描与清理
    def residue_scan(self) -> dict:
        items = []
        warnings = []
        specs = []
        for c, title in (
            ("cache", "Code 缓存"), ("stats-cache.json", "使用统计缓存"), ("telemetry", "使用数据缓存"),
            ("usage-data", "用量缓存"), ("usage.jsonl", "用量记录"), ("usage.with-fix.jsonl", "用量修正记录"),
            ("paste-cache", "粘贴缓存"), ("statsig", "实验特性缓存"), ("todos", "待办缓存"),
            ("ide", "IDE 连接缓存"), ("daemon", "后台程序状态"), ("daemon.log", "后台程序日志"),
            ("daemon.status.json", "后台程序记录"), ("downloads", "下载缓存"),
            (".last-cleanup", "清理时间戳"), (".last-update-result.json", "更新结果记录"),
        ):
            specs.append((USER_HOME / ".claude" / c, title, "cache", "safe", "delete", [], "删除后自动重建，不影响登录与设置。"))

        for h, title in (
            ("projects", "Code 项目会话记录"), ("sessions", "Code 会话索引"), ("history.jsonl", "Code 输入历史"),
            ("file-history", "Code 文件历史"), ("debug", "Code 调试日志"), ("plans", "Code 会话计划"),
            ("image-cache", "Code 会话图片"), ("uploads", "Code 会话附件"), ("session-env", "Code 会话环境"),
            ("tasks", "Code 会话任务"), ("shell-snapshots", "Code 终端快照"), ("feedback-bundles", "Code 反馈归档"),
            ("jobs", "Code 后台作业记录"),
        ):
            specs.append((USER_HOME / ".claude" / h, title, "history", "history", "delete", [], "仅删除会话记录，不影响项目文件。"))

        specs.append((USER_HOME / ".claude/.credentials.json", "Claude Code 登录信息", "account", "login", "json_keys", list(CREDENTIAL_KEYS), "清除后需重新登录，插件设置保留。"))
        specs.append((USER_HOME / ".claude/.user-id", "Code 本地用户标识", "account", "login", "delete", [], "清除本机用户标识。"))
        specs.append((USER_HOME / ".claude/.machine-id", "Code 本地设备标识", "account", "login", "delete", [], "清除本机设备标识。"))
        specs.append((USER_HOME / ".claude.json", "Code 账号与缓存字段", "account", "login", "json_keys", list(ACCOUNT_KEYS), "仅清除账号与缓存，保留项目与设置。"))

        try:
            for p in USER_HOME.iterdir():
                if p.name == ".claude.json.backup" or p.name.startswith(".claude.json.backup."):
                    specs.append((p, "Code 配置历史备份", "backups", "history", "delete", [], "清除自动生成的历史配置备份。"))
        except OSError:
            pass

        for droot in _desktop_roots():
            if not droot.exists():
                continue
            for cname in ("Cache", "Code Cache", "GPUCache", "DawnCache", "logs"):
                specs.append((droot / cname, "Claude 桌面版缓存和日志", "cache", "safe", "delete", [], "仅清除缓存与日志，保留登录状态。"))
            for sname in ("Cookies", "Local Storage", "Session Storage", "IndexedDB"):
                specs.append((droot / sname, f"Claude 桌面版登录信息 ({sname})", "desktop", "login", "delete", [], "清除后桌面版需重新登录。"))

        for idx, (path, title, group, risk, op, keys, impact) in enumerate(specs):
            lp = _win_long(path)
            if not os.path.lexists(lp):
                continue
            if _is_reparse_point(lp):
                if op == "json_keys" or os.path.isfile(lp):
                    if _resolve_safe_file(path) is None:
                        warnings.append(f"无法访问，已跳过：{path}")
                        continue
                elif os.path.isdir(lp):
                    if _resolve_safe_dir(path) is None:
                        warnings.append(f"无法访问，已跳过：{path}")
                        continue
                else:
                    warnings.append(f"未找到，已跳过：{path}")
                    continue
            matched_keys = []
            if op == "json_keys":
                obj = _read_json_safe(path)
                if not obj:
                    continue
                matched_keys = [k for k in keys if k in obj]
                if not matched_keys:
                    continue
                rf = _resolve_safe_file(path)
                sz = os.stat(_win_long(rf)).st_size if rf else 0
            else:
                sz = _dir_size_safe(path)
            items.append({
                "id": f"res-{idx}",
                "path": str(path),
                "title": title,
                "group": group,
                "risk": risk,
                "op": op,
                "keys": matched_keys,
                "bytes": sz,
                "impact": impact,
                "default_checked": group == "cache",
            })

        return {
            "ok": True,
            "items": items,
            "warnings": warnings,
            "total_bytes": sum(x["bytes"] for x in items),
            "safe_bytes": sum(x["bytes"] for x in items if x["group"] == "cache"),
        }

    def residue_clean(self, selected_paths: list[str]) -> dict:
        if not selected_paths:
            return {"ok": False, "error": "请先勾选要清理的内容。"}
        if not self._op_lock.acquire(blocking=False):
            return {"ok": False, "error": "上一项操作仍在进行，请稍候。"}
        try:
            self._act_start("residue", "正在清理选中的内容")
            st = self.stop_claude_processes()
            if not st["ok"]:
                self._act_finish(False, st["error"])
                return st
            scan = self.residue_scan()
            by_path = {x["path"]: x for x in scan["items"]}
            targets = [by_path[p] for p in selected_paths if p in by_path]
            cleaned = 0
            for i, t in enumerate(targets, 1):
                p = Path(t["path"])
                lp = _win_long(p)
                self._act_step(f"正在清理：{t['title']} ({p.name})", i, len(targets))
                if not os.path.lexists(lp):
                    continue
                if t["op"] == "json_keys":
                    _json_remove_keys(p, t["keys"])
                    cleaned += 1
                elif os.path.isdir(lp):
                    _clear_or_remove_dir_long(p)
                    cleaned += 1
                elif _is_reparse_point(lp):
                    if _resolve_safe_file(p) is not None or not os.path.exists(lp):
                        try:
                            os.unlink(lp)
                            cleaned += 1
                        except OSError:
                            pass
                elif os.path.isfile(lp):
                    _unlink_long(lp)
                    cleaned += 1
            msg = f"清理完成，共 {cleaned} 项。" if cleaned else "未清理任何内容。"
            self._act_finish(True, msg)
            fresh = self.residue_scan()
            fresh["message"] = msg
            return fresh
        except Exception as e:
            msg = plain_err(e)
            self._act_finish(False, msg)
            return {"ok": False, "error": msg}
        finally:
            self._op_lock.release()

    # -------------------------------------------------- Claude Code CLI 管理
    def _run_cli_posix(self, action: str, timeout_sec: int = 90) -> dict:
        cands = [
            USER_HOME / ".local" / "bin" / "claude",
            Path("/opt/homebrew/bin/claude"),
            Path("/usr/local/bin/claude"),
            USER_HOME / ".npm-global" / "bin" / "claude",
        ]
        which_p = shutil.which("claude")
        if which_p:
            cands.append(Path(which_p))

        def _detect() -> dict:
            hit = next((c for c in cands if c.is_file() and os.access(c, os.X_OK)), None)
            if not hit:
                return {"method": "", "path": "", "version": ""}
            ver = ""
            try:
                r = subprocess.run([str(hit), "--version"], capture_output=True, text=True, timeout=6)
                ver = (r.stdout or r.stderr or "").strip().splitlines()[0] if (r.stdout or r.stderr) else ""
            except Exception:
                pass
            hs = str(hit)
            method = "homebrew" if "/homebrew/" in hs else ("npm" if "npm" in hs else "native")
            return {"method": method, "path": hs, "version": ver}

        if action == "read":
            return _detect()
        if action == "uninstall":
            self._act_step("正在卸载命令行工具…")
            for p in (USER_HOME / ".local" / "bin" / "claude", USER_HOME / ".local" / "share" / "claude"):
                if p.is_symlink() or p.is_file():
                    p.unlink(missing_ok=True)
                elif p.is_dir():
                    shutil.rmtree(p, ignore_errors=True)
            return _detect()
        if action == "reinstall":
            self._act_step("正在从官网下载安装命令行工具…")
            r = subprocess.run(
                ["bash", "-lc", "curl -fsSL https://claude.ai/install.sh | bash"],
                capture_output=True, text=True, timeout=timeout_sec,
            )
            if r.returncode != 0:
                err_ln = ((r.stderr or r.stdout or "").strip().splitlines() or ["安装程序异常退出"])[-1]
                raise RuntimeError(f"命令行工具安装失败：{err_ln}")
            return _detect()
        raise RuntimeError(f"未知操作：{action}")

    def _run_cli_ps1(self, action: str, timeout_sec: int = 90) -> dict:
        if not IS_WIN:
            return self._run_cli_posix(action, timeout_sec)
        ps = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32/WindowsPowerShell/v1.0/powershell.exe"
        env = dict(os.environ)
        env["CC_CLI_USER_DIR"] = str(USER_HOME)
        env.pop("PSModulePath", None)
        cmd = [
            str(ps), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
            f"[Console]::InputEncoding = New-Object System.Text.UTF8Encoding; [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding; & ([scriptblock]::Create([Console]::In.ReadToEnd())) '{action}'",
        ]
        proc = subprocess.Popen(
            cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env=env, creationflags=CREATE_NO_WINDOW,
        )
        try:
            out_b, err_b = proc.communicate(input=CLAUDE_CLI_PS1.encode("utf-8"), timeout=timeout_sec)
        except subprocess.TimeoutExpired:
            proc.kill()
            raise RuntimeError("操作超时，请检查网络后重试。")
        out_txt = out_b.decode("utf-8", "replace")
        err_txt = err_b.decode("utf-8", "replace").strip()
        res = {"method": "", "path": "", "version": ""}
        done = False
        for line in out_txt.splitlines():
            line = line.strip()
            if line.startswith("CC_CLI_STEP="):
                self._act_step(line[len("CC_CLI_STEP="):])
            elif line.startswith("CC_CLI_METHOD="):
                res["method"] = line[len("CC_CLI_METHOD="):]
            elif line.startswith("CC_CLI_PATH="):
                res["path"] = line[len("CC_CLI_PATH="):]
            elif line.startswith("CC_CLI_VERSION="):
                res["version"] = line[len("CC_CLI_VERSION="):]
            elif line == "CC_CLI_DONE=1":
                done = True
        if proc.returncode != 0 or not done:
            last_err = err_txt.splitlines()[-1] if err_txt else "命令行工具操作失败，请稍后重试。"
            raise RuntimeError(last_err)
        return res

    def cli_read(self, force: bool = False) -> dict:
        if not force and self._cli_cache is not None:
            return dict(self._cli_cache)
        try:
            r = self._run_cli_ps1("read", timeout_sec=35)
            out = {"ok": True, **r}
            self._cli_cache = out
            return dict(out)
        except Exception as e:
            return {"ok": False, "error": plain_err(e), "method": "", "path": "", "version": ""}

    def cli_manage(self, action: str) -> dict:
        if action not in ("uninstall", "reinstall"):
            return {"ok": False, "error": "不支持该操作。"}
        if not self._op_lock.acquire(blocking=False):
            return {"ok": False, "error": "上一项操作仍在进行，请稍候。"}
        try:
            self._act_start("cli", "正在重装命令行工具" if action == "reinstall" else "正在卸载命令行工具")
            st = self.stop_claude_processes()
            if not st["ok"]:
                self._act_finish(False, st["error"])
                return st
            r = self._run_cli_ps1(action, timeout_sec=480)
            self._cli_cache = {"ok": True, **r}
            msg = f"命令行工具{'安装完成：' + r['version'] if action == 'reinstall' else '已卸载，设置已保留'}。"
            self._act_finish(True, msg)
            return {"ok": True, **r, "message": msg}
        except Exception as e:
            msg = plain_err(e)
            self._act_finish(False, msg)
            return {"ok": False, "error": msg}
        finally:
            self._op_lock.release()

    # -------------------------------------------------- 独立指纹浏览器
    @staticmethod
    def _default_browser_cfg(seed: int = 495574189) -> dict:
        tz = current_iana_timezone()
        if tz not in _ALL_TZ_SET:
            tz = "UTC"
        return {
            "seed": int(seed),
            "proxy": "",
            "follow_machine": True,
            "language": next((x for x in (lambda u: (u, u.split("-")[0]))(ui_display_language()) if x in VALID_BROWSER_LANGS), "en-US"),
            "timezone": tz,
            "country": "",
            "region_label": "",
            "native_graphics": True,
        }

    def _ensure_bundled_engines_unpacked(self, only_id: str = "") -> None:
        """确保安装包内置的双浏览器隔离内核（火狐 Gecko + 指纹 Chromium）已解压就绪（幂等 · 秒级跳过已解压版本）。"""
        with self._engine_unpack_lock:
            if IS_WIN:
                cand_dirs = [HERE / "bundled_engines", HERE / "vendor" / "engines"]
                bdir = next((d for d in cand_dirs if (d / "manifest.json").is_file()), None)
                if not bdir:
                    return
                mf = _read_json_safe(bdir / "manifest.json") or {}
                specs = (
                    ("fp_chromium", "fp_chromium_win64.zip", "chrome.exe"),
                    ("firefox", "firefox_win64.zip", "firefox.exe"),
                )
                for eid, zname, exe_leaf in specs:
                    if only_id and only_id != eid:
                        continue
                    # 若安装向导已在安装目录 engines/<eid> 解压就绪，直接复用无需再解压
                    if (HERE.parent / "engines" / eid / exe_leaf).is_file() or (HERE / "engines" / eid / exe_leaf).is_file():
                        continue
                    zp = bdir / zname
                    if not zp.is_file():
                        continue
                    want_v = str((mf.get(eid) or {}).get("version") or "").strip()
                    dst = ENGINES_ROOT / eid
                    cur_v = ""
                    if (dst / exe_leaf).is_file() and (dst / "version.txt").is_file():
                        try:
                            cur_v = (dst / "version.txt").read_text("utf-8", "replace").strip()
                        except Exception:
                            cur_v = ""
                    if (dst / exe_leaf).is_file() and (not want_v or cur_v == want_v):
                        continue
                    ENGINES_ROOT.mkdir(parents=True, exist_ok=True)
                    stage = ENGINES_ROOT / f".stage-{eid}-{secrets.token_hex(4)}"
                    stage.mkdir(parents=True, exist_ok=True)
                    try:
                        with zipfile.ZipFile(zp, "r") as zf:
                            zf.extractall(stage)
                        if dst.exists():
                            _rmtree_long(dst)
                        os.replace(_win_long(stage), _win_long(dst))
                    except Exception:
                        _rmtree_long(stage)
                return

            if IS_MAC:
                cand_mac = [
                    HERE / "bundled_engines",
                    HERE.parent / "Resources" / "bundled_engines",
                    Path(sys.executable).resolve().parent.parent / "Resources" / "bundled_engines",
                ]
                bdir = next((d for d in cand_mac if (d / "manifest.json").is_file()), None)
                if not bdir:
                    return
                mf = _read_json_safe(bdir / "manifest.json") or {}
                is_arm = platform.machine() == "arm64"
                cft_zname = str((mf.get("fp_chromium") or {}).get("arm64_zip" if is_arm else "x64_zip") or ("cft-mac-arm64.zip" if is_arm else "cft-mac-x64.zip"))
                specs_mac = (
                    ("firefox", "firefox-mac-u2.zip", "Firefox.app", "Contents/MacOS/firefox"),
                    ("fp_chromium", cft_zname, "Google Chrome for Testing.app", "Contents/MacOS/Google Chrome for Testing"),
                )
                for eid, zname, app_name, rel_bin in specs_mac:
                    if only_id and only_id != eid:
                        continue
                    if eid == "fp_chromium" and self._mac_fp_unsupported_reason():
                        continue
                    zp = bdir / zname
                    if not zp.is_file():
                        continue
                    want_v = str((mf.get(eid) or {}).get("version") or "").strip()
                    dst_dir = ENGINES_ROOT / eid
                    dst_app = dst_dir / app_name
                    ver_p = dst_app / "Contents" / "MacOS" / "version.txt"
                    cur_v = ver_p.read_text("utf-8", "replace").strip() if ver_p.is_file() else ""
                    if (dst_app / rel_bin).is_file() and (not want_v or cur_v == want_v):
                        continue
                    dst_dir.mkdir(parents=True, exist_ok=True)
                    with tempfile.TemporaryDirectory(prefix=f"gl_mac_{eid}_") as tmpd:
                        subprocess.run(["ditto", "-x", "-k", str(zp), str(tmpd)], check=True, timeout=120)
                        found_apps = list(Path(tmpd).glob(f"**/{app_name}"))
                        if not found_apps:
                            continue
                        if dst_app.exists():
                            shutil.rmtree(dst_app, ignore_errors=True)
                        shutil.move(str(found_apps[0]), str(dst_app))
                        subprocess.run(["xattr", "-cr", str(dst_app)], capture_output=True)
                        if want_v:
                            ver_p.write_text(want_v + "\n", encoding="utf-8")

    def _mac_fp_unsupported_reason(self) -> str:
        """macOS 上内置 Chrome for Testing 要求的最低系统版本高于当前系统时，返回原因（并自动改用内置火狐）。"""
        if not IS_MAC:
            return ""
        cached = getattr(self, "_mac_fp_block_cache", None)
        if cached is not None:
            return cached
        reason = ""
        try:
            import plistlib
            os_v = _mac_product_version()
            need = ""
            app_plist = ENGINES_ROOT / "fp_chromium" / "Google Chrome for Testing.app" / "Contents" / "Info.plist"
            if app_plist.is_file():
                need = str(plistlib.loads(app_plist.read_bytes()).get("LSMinimumSystemVersion") or "")
            else:
                cand_mac = [
                    HERE / "bundled_engines",
                    HERE.parent / "Resources" / "bundled_engines",
                    Path(sys.executable).resolve().parent.parent / "Resources" / "bundled_engines",
                ]
                bdir = next((d for d in cand_mac if (d / "manifest.json").is_file()), None)
                if bdir:
                    mf = _read_json_safe(bdir / "manifest.json") or {}
                    is_arm = platform.machine() == "arm64"
                    zname = str((mf.get("fp_chromium") or {}).get("arm64_zip" if is_arm else "x64_zip") or ("cft-mac-arm64.zip" if is_arm else "cft-mac-x64.zip"))
                    zp = bdir / zname
                    if zp.is_file():
                        with zipfile.ZipFile(zp) as zf:
                            mem = next((n for n in zf.namelist() if n.endswith("Google Chrome for Testing.app/Contents/Info.plist")), None)
                            if mem:
                                need = str(plistlib.loads(zf.read(mem)).get("LSMinimumSystemVersion") or "")
            if need and os_v and not os_v.startswith("10.16") and _ver_tuple(os_v) < _ver_tuple(need):
                reason = f"该浏览器需要 macOS {need} 或更新版本（当前 macOS {os_v}），已自动切换至内置 Firefox"
        except Exception:
            reason = ""
        self._mac_fp_block_cache = reason
        return reason

    @staticmethod
    def _resolve_mac_app_binary(p: Path) -> Path | None:
        if p.is_file() and os.access(p, os.X_OK):
            return p
        if p.is_dir() and p.suffix.lower() == ".app":
            macos_d = p / "Contents" / "MacOS"
            plist_p = p / "Contents" / "Info.plist"
            if plist_p.is_file():
                try:
                    import plistlib
                    pl = plistlib.loads(plist_p.read_bytes())
                    eb = str(pl.get("CFBundleExecutable") or "").strip()
                    if eb and (macos_d / eb).is_file():
                        return macos_d / eb
                except Exception:
                    pass
            if macos_d.is_dir():
                for sub in sorted(macos_d.iterdir()):
                    if sub.is_file() and not sub.name.endswith(".txt") and os.access(sub, os.X_OK):
                        return sub
        return None

    @classmethod
    def _detect_custom_browser_family(cls, exe_p: Path) -> str:
        low_name = exe_p.name.lower()
        low_full = str(exe_p).lower()
        if any(k in low_name or k in low_full for k in ("firefox", "librewolf", "waterfox", "floorp", "zen", "mullvad", "palemoon", "basilisk", "icecat", "torbrowser")):
            return "gecko"
        if any(k in low_name or k in low_full for k in ("safari", "orion")):
            return "webkit"
        par = exe_p.parent
        res_mac = par.parent / "Resources" if par.name == "MacOS" else par
        if any((d / fn).is_file() for d in (par, res_mac) for fn in ("omni.ja", "xul.dll", "libxul.dylib", "XUL")):
            return "gecko"
        return "chromium"

    def _get_selected_kernel_meta(self) -> tuple[str, str]:
        try:
            with self._db() as con:
                rows = {r["k"]: r["v"] for r in con.execute("SELECT k, v FROM meta WHERE k IN ('browser_kernel_id', 'browser_custom_path')").fetchall()}
            kid = (rows.get("browser_kernel_id") or "fp_chromium").strip().lower() or "fp_chromium"
            cpath = (rows.get("browser_custom_path") or "").strip()
            return kid, cpath
        except Exception:
            return "fp_chromium", ""

    def _set_selected_kernel_meta(self, kernel_id: str, custom_path: str | None = None) -> None:
        kid = (kernel_id or "fp_chromium").strip().lower() or "fp_chromium"
        with self._db() as con:
            con.execute("INSERT OR REPLACE INTO meta(k,v) VALUES('browser_kernel_id',?)", (kid,))
            if custom_path is not None:
                con.execute("INSERT OR REPLACE INTO meta(k,v) VALUES('browser_custom_path',?)", (custom_path.strip(),))

    @staticmethod
    def _read_engine_version_near(exe_p: Path | None, fallback: str = "") -> str:
        if not exe_p:
            return fallback
        for cand in (exe_p.parent / "version.txt", exe_p.parent.parent / "Resources" / "version.txt"):
            if cand.is_file():
                try:
                    v = cand.read_text("utf-8", "replace").strip()
                    if v:
                        return v
                except Exception:
                    pass
        if IS_WIN and (exe_p.parent / "application.ini").is_file():
            try:
                ini = (exe_p.parent / "application.ini").read_text("utf-8", "replace")
                m = re.search(r"^Version=([^\r\n]+)", ini, re.M)
                if m:
                    return m.group(1).strip()
            except Exception:
                pass
        return fallback

    def _catalog_browser_kernels(self) -> list[dict]:
        """扫描全模块可选的三大内核系（Gecko 系 / Chromium 系 / WebKit 系 + 自定义路径），含内置双内核与便携下载版。"""
        _, custom_raw = self._get_selected_kernel_meta()
        pf = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) if IS_WIN else Path("/")
        pf86 = Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) if IS_WIN else Path("/")
        lad = LOCALAPPDATA

        def _win_find(reg_exe: str, builtin_cands: list[Path], portable_cands: list[Path], sys_cands: list[Path]) -> tuple[Path | None, str]:
            for p in builtin_cands:
                if p.is_file():
                    return p, "builtin"
            for p in portable_cands:
                if p.is_file():
                    return p, "portable"
            if reg_exe and winreg is not None:
                for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
                    rp = _reg_str(hive, rf"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\{reg_exe}", "")
                    if rp and Path(rp).is_file():
                        return Path(rp), "system"
            for p in sys_cands:
                if p.is_file():
                    return p, "system"
            return None, ""

        def _mac_find(builtin_cands: list[Path], portable_cands: list[Path], sys_cands: list[Path]) -> tuple[Path | None, str]:
            for p in builtin_cands:
                b = self._resolve_mac_app_binary(p)
                if b:
                    return b, "builtin"
            for p in portable_cands:
                b = self._resolve_mac_app_binary(p)
                if b:
                    return b, "portable"
            for p in sys_cands:
                b = self._resolve_mac_app_binary(p)
                if b:
                    return b, "system"
            return None, ""

        has_win_fx_bundle = any((d / "firefox_win64.zip").is_file() for d in (HERE / "bundled_engines", HERE / "vendor" / "engines"))
        has_win_fp_bundle = any((d / "fp_chromium_win64.zip").is_file() for d in (HERE / "bundled_engines", HERE / "vendor" / "engines"))
        has_mac_fx_bundle = (HERE / "bundled_engines" / "firefox-mac-u2.zip").is_file()
        has_mac_fp_bundle = any((HERE / "bundled_engines" / fn).is_file() for fn in ("cft-mac-arm64.zip", "cft-mac-x64.zip"))

        out: list[dict] = []

        # 1. Gecko 火狐内核系
        if IS_WIN:
            fx_p, fx_src = _win_find(
                "firefox.exe",
                [HERE.parent / "engines/firefox/firefox.exe", HERE / "engines/firefox/firefox.exe", ENGINES_ROOT / "firefox/firefox.exe"],
                [lad / "RouterPanel/engines/firefox/firefox.exe"],
                [pf / "Mozilla Firefox/firefox.exe", pf86 / "Mozilla Firefox/firefox.exe", lad / "Mozilla Firefox/firefox.exe"],
            )
            lw_p, lw_src = _win_find(
                "librewolf.exe",
                [],
                [ENGINES_ROOT / "librewolf/librewolf.exe", ENGINES_ROOT / "librewolf/LibreWolf-Portable.exe"],
                [pf / "LibreWolf/librewolf.exe", pf86 / "LibreWolf/librewolf.exe", lad / "Programs/LibreWolf/librewolf.exe"],
            )
            mv_p, mv_src = _win_find(
                "mullvadbrowser.exe",
                [],
                [ENGINES_ROOT / "mullvad/mullvadbrowser.exe"],
                [
                    lad / "Mullvad/MullvadBrowser/Release/mullvadbrowser.exe",
                    pf / "Mullvad/MullvadBrowser/Release/mullvadbrowser.exe",
                    USER_HOME / "Desktop/Mullvad Browser/Browser/mullvadbrowser.exe",
                ],
            )
            fl_p, fl_src = _win_find(
                "floorp.exe",
                [],
                [ENGINES_ROOT / "floorp/floorp.exe"],
                [pf / "Ablaze Floorp/floorp.exe", pf86 / "Ablaze Floorp/floorp.exe", lad / "Ablaze Floorp/floorp.exe"],
            )
            wf_p, wf_src = _win_find(
                "waterfox.exe",
                [],
                [ENGINES_ROOT / "waterfox/waterfox.exe"],
                [pf / "Waterfox/waterfox.exe", pf86 / "Waterfox/waterfox.exe", lad / "Waterfox/waterfox.exe"],
            )
            zn_p, zn_src = _win_find(
                "zen.exe",
                [],
                [ENGINES_ROOT / "zen/zen.exe"],
                [pf / "Zen Browser/zen.exe", lad / "Zen Browser/zen.exe", lad / "Programs/Zen Browser/zen.exe"],
            )
        else:
            fx_p, fx_src = _mac_find(
                [ENGINES_ROOT / "firefox/Firefox.app"],
                [lad / "RouterPanel/engines/firefox/Firefox.app"],
                [Path("/Applications/Firefox.app"), USER_HOME / "Applications/Firefox.app"],
            )
            lw_p, lw_src = _mac_find(
                [],
                [ENGINES_ROOT / "librewolf/LibreWolf.app"],
                [Path("/Applications/LibreWolf.app"), USER_HOME / "Applications/LibreWolf.app"],
            )
            mv_p, mv_src = _mac_find(
                [],
                [ENGINES_ROOT / "mullvad/Mullvad Browser.app"],
                [Path("/Applications/Mullvad Browser.app"), USER_HOME / "Applications/Mullvad Browser.app"],
            )
            fl_p, fl_src = _mac_find(
                [],
                [ENGINES_ROOT / "floorp/Floorp.app"],
                [Path("/Applications/Floorp.app"), USER_HOME / "Applications/Floorp.app"],
            )
            wf_p, wf_src = _mac_find(
                [],
                [ENGINES_ROOT / "waterfox/Waterfox.app"],
                [Path("/Applications/Waterfox.app"), USER_HOME / "Applications/Waterfox.app"],
            )
            zn_p, zn_src = _mac_find(
                [],
                [ENGINES_ROOT / "zen/Zen.app", ENGINES_ROOT / "zen/Zen Browser.app"],
                [Path("/Applications/Zen.app"), Path("/Applications/Zen Browser.app"), USER_HOME / "Applications/Zen.app", USER_HOME / "Applications/Zen Browser.app"],
            )

        gecko_rows = [
            ("firefox", "Mozilla Firefox", "Firefox", fx_p, fx_src or ("builtin_packed" if (has_win_fx_bundle or has_mac_fx_bundle) else ""), True, True, "面板内置，无需安装"),
            ("librewolf", "LibreWolf（隐私增强）", "LibreWolf", lw_p, lw_src, False, True, "隐私增强 · 支持一键下载"),
            ("mullvad", "Mullvad Browser（隐私增强）", "Mullvad", mv_p, mv_src, False, False, "隐私增强 · 安装后自动识别"),
            ("floorp", "Floorp（功能增强）", "Floorp", fl_p, fl_src, False, True, "支持一键下载"),
            ("waterfox", "Waterfox", "Waterfox", wf_p, wf_src, False, False, "轻量简洁 · 安装后自动识别"),
            ("zen", "Zen Browser", "Zen Browser", zn_p, zn_src, False, False, "界面简洁 · 安装后自动识别"),
        ]
        for kid, name, sname, ep, src, is_bi, can_dl, desc in gecko_rows:
            ready = (ep is not None) or (src == "builtin_packed")
            out.append({
                "id": kid,
                "name": name,
                "short_name": sname,
                "family": "gecko",
                "group": "Gecko 内核浏览器",
                "installed": ready,
                "source": "builtin" if src == "builtin_packed" else src,
                "builtin": is_bi,
                "downloadable": can_dl,
                "is_fp_chromium": False,
                "exe_path": str(ep) if ep else "",
                "version": self._read_engine_version_near(ep),
                "desc": desc,
            })

        # 2. Chromium / Blink 内核系
        if IS_WIN:
            fp_p, fp_src = _win_find(
                "",
                [
                    HERE.parent / "engines/fp_chromium/chrome.exe",
                    HERE / "engines/fp_chromium/chrome.exe",
                    ENGINES_ROOT / "fp_chromium/chrome.exe",
                    LOCAL_ENGINE_DIR / "chrome.exe",
                    HERE / "WindowsBrowser/chrome.exe",
                    HERE / "browser-runtime/WindowsBrowser/chrome.exe",
                ],
                [],
                [],
            )
            ch_p, ch_src = _win_find(
                "chrome.exe", [], [],
                [pf / "Google/Chrome/Application/chrome.exe", pf86 / "Google/Chrome/Application/chrome.exe", lad / "Google/Chrome/Application/chrome.exe"],
            )
            br_p, br_src = _win_find(
                "brave.exe", [], [],
                [pf / "BraveSoftware/Brave-Browser/Application/brave.exe", pf86 / "BraveSoftware/Brave-Browser/Application/brave.exe", lad / "BraveSoftware/Brave-Browser/Application/brave.exe"],
            )
            ed_p, ed_src = _win_find(
                "msedge.exe", [], [],
                [pf86 / "Microsoft/Edge/Application/msedge.exe", pf / "Microsoft/Edge/Application/msedge.exe", lad / "Microsoft/Edge/Application/msedge.exe"],
            )
            vv_p, vv_src = _win_find(
                "vivaldi.exe", [], [],
                [lad / "Vivaldi/Application/vivaldi.exe", pf / "Vivaldi/Application/vivaldi.exe", pf86 / "Vivaldi/Application/vivaldi.exe"],
            )
            op_p, op_src = _win_find(
                "opera.exe", [], [],
                [lad / "Programs/Opera/opera.exe", lad / "Programs/Opera GX/opera.exe", pf / "Opera/opera.exe"],
            )
            arc_p, arc_src = _win_find(
                "Arc.exe", [], [],
                [lad / "Programs/Arc/Arc.exe", pf / "Arc/Arc.exe"],
            )
        else:
            fp_p, fp_src = _mac_find(
                [
                    ENGINES_ROOT / "fp_chromium/Google Chrome for Testing.app",
                    LOCAL_ENGINE_DIR / "Google Chrome for Testing.app",
                    LOCAL_ENGINE_DIR / "Chromium.app",
                ],
                [],
                [Path("/Applications/Chromium.app"), USER_HOME / "Applications/Chromium.app"],
            )
            ch_p, ch_src = _mac_find([], [], [Path("/Applications/Google Chrome.app"), USER_HOME / "Applications/Google Chrome.app"])
            br_p, br_src = _mac_find([], [], [Path("/Applications/Brave Browser.app"), USER_HOME / "Applications/Brave Browser.app"])
            ed_p, ed_src = _mac_find([], [], [Path("/Applications/Microsoft Edge.app"), USER_HOME / "Applications/Microsoft Edge.app"])
            vv_p, vv_src = _mac_find([], [], [Path("/Applications/Vivaldi.app"), USER_HOME / "Applications/Vivaldi.app"])
            op_p, op_src = _mac_find([], [], [Path("/Applications/Opera.app"), Path("/Applications/Opera GX.app"), USER_HOME / "Applications/Opera.app"])
            arc_p, arc_src = _mac_find([], [], [Path("/Applications/Arc.app"), USER_HOME / "Applications/Arc.app"])

        chromium_rows = [
            ("fp_chromium", "Guardline 独立浏览器", "独立浏览器", fp_p, fp_src or ("builtin_packed" if (has_win_fp_bundle or has_mac_fp_bundle) else ""), True, True, True, "面板内置，推荐使用"),
            ("chrome", "Google Chrome", "Google Chrome", ch_p, ch_src, False, False, False, "使用本机已安装的 Chrome，资料独立存放"),
            ("brave", "Brave Browser（内置广告拦截）", "Brave", br_p, br_src, False, False, False, "内置广告拦截，资料独立存放"),
            ("edge", "Microsoft Edge", "Edge", ed_p, ed_src, False, False, False, "系统内置，资料独立存放"),
            ("vivaldi", "Vivaldi", "Vivaldi", vv_p, vv_src, False, False, False, "资料独立存放"),
            ("opera", "Opera / Opera GX", "Opera", op_p, op_src, False, False, False, "资料独立存放"),
            ("arc", "Arc Browser", "Arc", arc_p, arc_src, False, False, False, "安装后自动识别"),
        ]
        for kid, name, sname, ep, src, is_bi, can_dl, is_fp, desc in chromium_rows:
            unsupported = self._mac_fp_unsupported_reason() if (IS_MAC and kid == "fp_chromium") else ""
            if unsupported:
                ep, src, can_dl, desc = None, "", False, unsupported
            ready = (ep is not None) or (src == "builtin_packed")
            out.append({
                "id": kid,
                "name": name,
                "short_name": sname,
                "family": "chromium",
                "group": "Chromium 内核浏览器",
                "installed": ready,
                "unsupported": bool(unsupported),
                "source": "builtin" if src == "builtin_packed" else src,
                "builtin": is_bi,
                "downloadable": can_dl,
                "is_fp_chromium": is_fp,
                "exe_path": str(ep) if ep else "",
                "version": self._read_engine_version_near(ep, BROWSER_ENGINE_VERSION if is_fp else ""),
                "desc": desc,
            })

        # 3. WebKit 原生内核系（macOS 专属）
        if IS_MAC:
            or_p, or_src = _mac_find([], [], [Path("/Applications/Orion.app"), USER_HOME / "Applications/Orion.app"])
            sf_p, sf_src = _mac_find([], [], [Path("/Applications/Safari.app")])
            for kid, name, sname, ep, src, desc in (
                ("orion", "Orion Browser", "Orion", or_p, or_src, "安装后自动识别"),
                ("safari", "Safari", "Safari", sf_p, sf_src, "macOS 内置"),
            ):
                out.append({
                    "id": kid,
                    "name": name,
                    "short_name": sname,
                    "family": "webkit",
                    "group": "macOS 内置浏览器",
                    "installed": ep is not None,
                    "source": src,
                    "builtin": False,
                    "downloadable": False,
                    "is_fp_chromium": False,
                    "exe_path": str(ep) if ep else "",
                    "version": "",
                    "desc": desc,
                })

        # 4. 自定义任意浏览器路径
        cust_bin: Path | None = None
        cust_fam = "chromium"
        if custom_raw:
            cp = Path(custom_raw)
            cust_bin = cp if (IS_WIN and cp.is_file()) else (self._resolve_mac_app_binary(cp) if not IS_WIN else None)
            if cust_bin:
                cust_fam = self._detect_custom_browser_family(cust_bin)
        cust_lbl = f"自定义浏览器（{cust_bin.name} · {'Gecko' if cust_fam == 'gecko' else ('WebKit' if cust_fam == 'webkit' else 'Chromium')}）" if cust_bin else "自定义浏览器…"
        out.append({
            "id": "custom",
            "name": cust_lbl,
            "short_name": cust_bin.stem if cust_bin else "自定义浏览器",
            "family": cust_fam,
            "group": "其他浏览器",
            "installed": cust_bin is not None,
            "source": "custom" if cust_bin else "",
            "builtin": False,
            "downloadable": False,
            "is_fp_chromium": False,
            "exe_path": str(cust_bin) if cust_bin else "",
            "custom_raw": custom_raw,
            "version": self._read_engine_version_near(cust_bin),
            "desc": f"当前位置：{custom_raw}" if custom_raw else "选择本机浏览器程序",
        })
        return out

    def _active_kernel_info(self, ensure_unpacked: bool = False) -> tuple[dict, list[dict]]:
        sel_id, _ = self._get_selected_kernel_meta()
        if ensure_unpacked and sel_id in ("fp_chromium", "firefox"):
            self._ensure_bundled_engines_unpacked(only_id=sel_id)
        kernels = self._catalog_browser_kernels()
        cur = next((k for k in kernels if k["id"] == sel_id), None)
        if not cur:
            cur = next((k for k in kernels if k["id"] == "fp_chromium"), kernels[0])
        if cur.get("unsupported"):
            # 旧版 macOS 无法运行内置 Chrome for Testing：自动回落内置火狐，保证独立浏览器始终可用
            cur = next((k for k in kernels if k["id"] == "firefox"), cur)
        if ensure_unpacked and not cur.get("exe_path") and cur["id"] in ("fp_chromium", "firefox"):
            self._ensure_bundled_engines_unpacked(only_id=cur["id"])
            kernels = self._catalog_browser_kernels()
            cur = next((k for k in kernels if k["id"] == cur["id"]), cur)
        return cur, kernels

    @staticmethod
    def _slot_profile_dir_for(slot_dir: Path, kernel: dict) -> Path:
        kid = str(kernel.get("id") or "fp_chromium")
        fam = str(kernel.get("family") or "chromium")
        if kid == "fp_chromium":
            return slot_dir / "profile"
        if fam == "gecko":
            return slot_dir / f"gecko_{kid}"
        if fam == "webkit":
            return slot_dir / f"webkit_{kid}"
        return slot_dir / f"chromium_{kid}"

    def _active_slot_profile_dir(self, slot_dir: Path | None = None) -> tuple[Path, dict]:
        if slot_dir is None:
            slot_dir, _, _ = self._active_browser_slot()
        kern, _ = self._active_kernel_info(ensure_unpacked=False)
        return self._slot_profile_dir_for(slot_dir, kern), kern

    def browser_env_for_vm(self) -> dict:
        """给 Guardline 虚拟机用：环境空间当前浏览器的地区、时区和语言。没识别出来就留空，不猜。"""
        slot, _linked, _row = self._active_browser_slot()
        cfg = self._load_slot_cfg(slot)
        kern, _ = self._active_kernel_info(ensure_unpacked=False)
        name = str((kern or {}).get("name") or (kern or {}).get("label") or "")
        if not cfg.get("follow_machine"):
            return {
                "mode": "fixed", "browser": name,
                "tz": str(cfg.get("timezone") or ""), "lang": str(cfg.get("language") or ""),
                "country": str(cfg.get("country") or "").upper(), "label": str(cfg.get("region_label") or ""),
            }
        p = self._build_region_sync_payload() if self._is_ip_tz_sync_enabled() else {}
        known = bool(p.get("tz") and (p.get("mode") == "manual" or p.get("detected")))
        return {
            "mode": "fixed" if known and p.get("mode") == "manual" else "auto", "browser": name,
            "tz": str(p.get("tz") or "") if known else "",
            "lang": str(p.get("locale") or "").replace("_", "-") if known else "",
            "country": str(p.get("country") or "").upper() if known else "",
            "label": str(p.get("label") or "") if known else "",
        }

    def _resolve_slot_browser_env(self, cfg: dict, mach: dict) -> tuple[str, str, str, str]:
        """计算独立浏览器 / 出口检测卡片实际应使用的 (timezone, language, country, label)。
        “时区和语言自动跟随出口”生效时一律用出口的值：插件本来就按它改网页读到的内容，浏览器自身再用手动保存的值，
        同一个浏览器里会出现两套语言和时区。关闭跟随后才用手动保存的值。
        """
        follow = bool(cfg.get("follow_machine"))
        if self._is_ip_tz_sync_enabled():
            payload = self._region_payload_for_apps()
            is_cn = payload.get("exitCountry") == "CN" and payload.get("mode") == "auto"
            if payload.get("tz") and not is_cn and (follow or payload.get("effEnabled")):
                p_lang = str(payload.get("locale") or "en-US").replace("_", "-")
                if p_lang == "en":
                    p_lang = "en-US"
                return (
                    str(payload["tz"]),
                    p_lang,
                    str(payload.get("country") or "US").upper(),
                    str(payload.get("label") or ""),
                )
        if follow:
            eff_lang = mach["languages"][0] if mach.get("languages") else "en-US"
            if eff_lang == "en":
                eff_lang = "en-US"
            eff_tz = mach.get("timezone") or "UTC"
            reg = self._match_region(cfg, mach)
            return (
                eff_tz,
                eff_lang,
                reg["country"] if reg else str(mach.get("locale_country") or ""),
                reg["label"] if reg else "",
            )
        eff_lang = str(cfg.get("language") or "en-US")
        if eff_lang == "en":
            eff_lang = "en-US"
        eff_tz = str(cfg.get("timezone") or mach.get("timezone") or "UTC")
        reg = self._match_region(cfg, mach)
        return (
            eff_tz,
            eff_lang,
            reg["country"] if reg else str(cfg.get("country") or ""),
            reg["label"] if reg else str(cfg.get("region_label") or ""),
        )

    def _sync_shared_browser_engine_json(self) -> dict:
        """同步全局所选浏览器内核配置到共享文件，供跨进程启动器与环境空间读取使用同一个内核。"""
        kern, _ = self._active_kernel_info(ensure_unpacked=False)
        slot, _, _ = self._active_browser_slot()
        cfg = self._load_slot_cfg(slot)
        mach = self._machine_snapshot()
        eff_tz, eff_lang, _eff_cc, _eff_lbl = self._resolve_slot_browser_env(cfg, mach)
        payload = {
            "kernel_id": kern["id"],
            "name": kern["name"],
            "short_name": kern["short_name"],
            "family": kern["family"],
            "is_fp_chromium": bool(kern.get("is_fp_chromium")),
            "installed": bool(kern.get("installed")),
            "exe_path": kern.get("exe_path") or "",
            "source": kern.get("source") or "",
            "chromium_ext_dir": str(KR_EXT_STAGE_DIR),
            "gecko_ext_dir": str(KR_EXT_GECKO_STAGE_DIR),
            "language": eff_lang,
            "timezone": eff_tz,
            "proxy": (cfg.get("proxy") or "").strip(),
            "updated_at": int(time.time()),
        }
        try:
            SHARED_BROWSER_ENGINE_JSON.parent.mkdir(parents=True, exist_ok=True)
            tmp = SHARED_BROWSER_ENGINE_JSON.with_suffix(".gltmp")
            tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
            os.replace(tmp, SHARED_BROWSER_ENGINE_JSON)
        except Exception:
            pass
        return payload

    def browser_kernels_read(self) -> dict:
        cur, kernels = self._active_kernel_info(ensure_unpacked=False)
        self._sync_shared_browser_engine_json()
        return {
            "ok": True,
            "selected_id": cur["id"],
            "active_kernel": cur,
            "kernels": kernels,
        }

    def browser_select_kernel(self, kernel_id: str, custom_path: str = "") -> dict:
        kid = (kernel_id or "fp_chromium").strip().lower() or "fp_chromium"
        if kid == "custom" and custom_path.strip():
            cp = Path(custom_path.strip().strip('"'))
            resolved = cp if (IS_WIN and cp.is_file()) else (self._resolve_mac_app_binary(cp) if not IS_WIN else None)
            if not resolved:
                return {"ok": False, "error": f"该文件不是可用的浏览器：{custom_path}"}
            self._set_selected_kernel_meta("custom", str(cp))
        elif kid != "custom" and not any(k.get("id") == kid for k in self._catalog_browser_kernels()):
            return {"ok": False, "error": "未找到该浏览器，请重新选择。"}
        else:
            self._set_selected_kernel_meta(kid, None)
        if kid in ("fp_chromium", "firefox"):
            try:
                self._ensure_bundled_engines_unpacked(only_id=kid)
            except Exception:
                pass
        self._invalidate_browser_session()
        cur, _ = self._active_kernel_info(ensure_unpacked=False)
        self._sync_shared_browser_engine_json()
        res = self.browser_read()
        _fp_blk = self._mac_fp_unsupported_reason() if (IS_MAC and kid == "fp_chromium") else ""
        if _fp_blk:
            res["message"] = _fp_blk + "。"
        elif cur.get("installed"):
            res["message"] = f"已切换至「{cur['name']}」。"
        elif cur.get("downloadable"):
            res["message"] = f"已选「{cur['name']}」，点“一键下载”后即可使用。"
        elif kid == "custom":
            res["message"] = "请点“选择位置…”指定浏览器。"
        else:
            res["message"] = f"本机未找到「{cur['name']}」，请先安装，或改用内置浏览器。"
        return res

    def browser_pick_custom_exe(self) -> dict:
        picked = native_browser_exe_dialog()
        if not picked:
            return {"ok": False, "cancelled": True}
        resolved = picked if (IS_WIN and picked.is_file()) else (self._resolve_mac_app_binary(picked) if not IS_WIN else None)
        if not resolved:
            return {"ok": False, "error": f"该文件不是浏览器：{picked}"}
        self._set_selected_kernel_meta("custom", str(picked))
        self._invalidate_browser_session()
        self._sync_shared_browser_engine_json()
        res = self.browser_read()
        fam_lbl = "Gecko 系" if res.get("active_kernel", {}).get("family") == "gecko" else ("WebKit 系" if res.get("active_kernel", {}).get("family") == "webkit" else "Chromium 系")
        res["message"] = f"已选择浏览器：{picked.name}。"
        return res

    def _find_browser_engine(self, require_ext: bool = False) -> Path | None:
        cur, _ = self._active_kernel_info(ensure_unpacked=True)
        ep = (cur.get("exe_path") or "").strip()
        if ep and Path(ep).is_file():
            if require_ext and IS_MAC and cur["id"] == "chrome":
                # macOS 零售版 Google Chrome 137+ 禁用 --load-extension，若要求强挂插件则优先返回内置 fp_chromium 或 firefox
                self._ensure_bundled_engines_unpacked(only_id="fp_chromium")
                _, all_k = self._active_kernel_info(ensure_unpacked=False)
                fp_k = next((x for x in all_k if x["id"] == "fp_chromium" and x.get("exe_path")), None)
                if fp_k:
                    return Path(fp_k["exe_path"])
            return Path(ep)
        return None

    def _active_browser_slot(self) -> tuple[Path, bool, dict | None]:
        """返回 (slot_dir, is_identity_linked, active_identity_row_or_None)。"""
        with self._db() as con:
            meta = {r["k"]: r["v"] for r in con.execute("SELECT k, v FROM meta").fetchall()}
            enabled = meta.get("browser_enabled", "1") == "1"
            active_id = meta.get("active", "")
            if enabled and active_id:
                row = con.execute("SELECT * FROM identities WHERE id=?", (active_id,)).fetchone()
                if row:
                    seed = int(row["browser_seed"]) or 495574189
                    pdir = self._ensure_identity_browser_profile(active_id, seed)
                    return pdir, True, dict(row)
            if enabled and not active_id:
                cur, _ = read_current_claude_identity()
                if not cur.get("present") and (BROWSER_ROOT / "empty").is_dir():
                    return BROWSER_ROOT / "empty", True, None
        d = BROWSER_ROOT / "default"
        d.mkdir(parents=True, exist_ok=True)
        if not (d / "config.json").exists():
            _write_file_safe(d / "config.json", json.dumps(self._default_browser_cfg(), indent=2))
        return d, False, None

    def _ensure_identity_browser_profile(self, ident_id: str, seed: int) -> Path:
        pdir = BROWSER_ROOT / "profiles" / ident_id
        pdir.mkdir(parents=True, exist_ok=True)
        cfg_p = pdir / "config.json"
        if not cfg_p.is_file():
            _write_file_safe(cfg_p, json.dumps(self._default_browser_cfg(seed), indent=2))
        return pdir

    def _load_slot_cfg(self, slot_dir: Path) -> dict:
        raw = None
        for _ in range(4):
            raw = _read_json_safe(slot_dir / "config.json")
            if raw is not None:
                break
            time.sleep(0.03)  # 正好在保存，稍等再读，别误当成没有设置
        base = self._default_browser_cfg()
        if raw:
            # 类型不对的项沿用默认值，一处坏数据不能让浏览器打不开
            base.update({k: raw[k] for k in base if k in raw and (k == "seed" or isinstance(raw[k], type(base[k])))})
        try:
            seed = int(base.get("seed") or 495574189)
        except (TypeError, ValueError):
            seed = 495574189
        base["seed"] = max(1, min(0xFFFFFFFF, seed))
        return base

    def _machine_snapshot(self) -> dict:
        tz = current_iana_timezone()
        loc = win_locale()
        lang = ui_display_language()
        ver = platform.mac_ver()[0] if IS_MAC else platform.version()
        return {
            "platform": "macos" if IS_MAC else "windows",
            "version": ver or platform.release(),
            "cores": os.cpu_count() or 4,
            "timezone": tz,
            "languages": [lang],
            "locale": loc,
            "locale_country": locale_country(loc),
            "location_enabled": location_enabled(),
            "timezones": ALL_TIMEZONES,
        }

    @staticmethod
    def _is_chromium_exe(exe_name: str) -> bool:
        el = (exe_name or "").lower()
        return el in (
            "chrome.exe", "msedge.exe", "brave.exe", "vivaldi.exe", "opera.exe", "arc.exe", "chromium.exe",
            "google chrome", "google chrome for testing", "microsoft edge", "brave browser", "vivaldi", "opera", "arc", "chromium",
        )

    @staticmethod
    def _is_gecko_exe(exe_name: str) -> bool:
        el = (exe_name or "").lower()
        return el in (
            "firefox.exe", "librewolf.exe", "librewolf-portable.exe", "mullvadbrowser.exe",
            "waterfox.exe", "floorp.exe", "zen.exe",
            "firefox", "librewolf", "mullvadbrowser", "mullvad browser", "waterfox", "floorp", "zen",
        )

    def _is_managed_browser_exe(self, exe_name: str) -> bool:
        if self._is_chromium_exe(exe_name) or self._is_gecko_exe(exe_name):
            return True
        _, custom_raw = self._get_selected_kernel_meta()
        if custom_raw:
            try:
                cp = Path(custom_raw)
                if (exe_name or "").lower() == cp.name.lower():
                    return True
            except Exception:
                pass
        return False

    def _is_profile_running(self, profile_dir: Path, procs: list | None = None) -> bool:
        norm = str(profile_dir.resolve()).lower()
        procs = list(_iter_user_processes()) if procs is None else procs
        for _pid, exe, _img, cmd in procs:
            cl = (cmd or "").lower()
            if norm in cl and (self._is_managed_browser_exe(exe) or "--user-data-dir=" in cl or "-profile " in cl):
                self._br_seen = time.monotonic()
                return True
        on = bool(self._restarted_gecko_pids(profile_dir, procs))
        if on:
            self._br_seen = time.monotonic()
        return on

    _br_seen = 0.0      # 最近一次看到独立浏览器在运行的时间（菜单标记据此决定要不要细查）

    def _restarted_gecko_pids(self, profile_dir: Path, procs) -> list[int]:
        """火狐自己重启后（比如换了界面语言），命令行里不再带资料目录，按目录就找不到它了。
        资料目录仍被占用时，把面板自带的火狐里没带目录的那个算作它；用户自己装的火狐不算，绝不能误关。"""
        roots = {str(d.resolve()).lower() + os.sep for d in (ENGINES_ROOT, HERE / "engines", HERE.parent / "engines")}
        out = []
        for pid, exe, img, cmd in procs:
            cl = (cmd or "").lower()
            if (self._is_gecko_exe(exe) and "-profile" not in cl and "-contentproc" not in cl
                    and any((img or "").lower().startswith(r) for r in roots)):
                out.append(pid)
        if not out:
            return out
        lock = profile_dir / ("parent.lock" if IS_WIN else ".parentlock")
        try:
            with open(lock, "r+b") as fp:
                if not IS_WIN:
                    import fcntl
                    fcntl.lockf(fp, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return []
        except FileNotFoundError:
            return []
        except OSError:
            return out

    def _wait_browser_window(self, timeout_s: float = 60.0) -> bool:
        """等浏览器窗口真正出现再说“已启用”；第一次启动会被系统杀毒扫描，可能要半分钟。"""
        if not IS_WIN:
            time.sleep(0.4)
            return True
        slot, _, _ = self._active_browser_slot()
        norm = str(self._active_slot_profile_dir(slot)[0].resolve()).lower()
        t0, told = time.time(), False
        while time.time() - t0 < timeout_s:
            pids = {pid for pid, exe, _i, cmd in _iter_user_processes()
                    if norm in (cmd or "").lower() and self._is_managed_browser_exe(exe)}
            found = []

            @ctypes.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)
            def _cb(hwnd, _lp):
                pid = wt.DWORD(0)
                _u32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
                if pid.value in pids and _u32.IsWindowVisible(hwnd) and _u32.GetWindowTextLengthW(hwnd) > 0:
                    found.append(hwnd)
                    return False
                return True

            if pids:
                _u32.EnumWindows(_cb, 0)
            if found:
                return True
            if not told and time.time() - t0 > 4:
                told = True
                self._act_step("首次启动需通过 Windows 安全检查，约半分钟，请稍候…")
            time.sleep(0.6)
        return False

    def _is_browser_running(self) -> bool:
        slot, _, _ = self._active_browser_slot()
        pdir, _ = self._active_slot_profile_dir(slot)
        return self._is_profile_running(pdir)

    def _quit_profile(self, profile_dir: Path):
        norm = str(profile_dir.resolve()).lower()
        procs = list(_iter_user_processes())
        if not IS_WIN:
            pids = [
                pid for pid, exe, _img, cmd in procs
                if norm in (cmd or "").lower() and (self._is_managed_browser_exe(exe) or "--user-data-dir=" in (cmd or "").lower() or "-profile " in (cmd or "").lower())
            ]
            pids += [x for x in self._restarted_gecko_pids(profile_dir, procs) if x not in pids]
            if pids:
                terminate_pids(pids, wait_sec=3.0)
            return
        pids = self._restarted_gecko_pids(profile_dir, procs)
        for pid, exe, _img, cmd in procs:
            cl = (cmd or "").lower()
            if norm in cl and "--type=" not in cl and "-contentproc" not in cl and self._is_managed_browser_exe(exe):
                pids.append(pid)
        if not pids:
            return
        # 先向主窗口发送 WM_CLOSE 优雅退出以保存浏览器状态
        pid_set = set(pids)

        @ctypes.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)
        def _enum_cb(hwnd, _lp):
            wpid = wt.DWORD(0)
            _u32.GetWindowThreadProcessId(hwnd, ctypes.byref(wpid))
            if wpid.value in pid_set and _u32.IsWindowVisible(hwnd):
                _u32.PostMessageW(hwnd, 0x0010, 0, 0)  # WM_CLOSE
            return True

        _u32.EnumWindows(_enum_cb, 0)
        deadline = time.monotonic() + 3.5
        while time.monotonic() < deadline:
            if not self._is_profile_running(profile_dir):
                return
            time.sleep(0.12)
        # 超时仍未退出则精确结束该 profile 的进程
        procs = list(_iter_user_processes())
        all_pids = [
            pid for pid, exe, _img, cmd in procs
            if norm in (cmd or "").lower() and self._is_managed_browser_exe(exe)
        ] + self._restarted_gecko_pids(profile_dir, procs)
        terminate_pids(all_pids, wait_sec=2.0)

    def _quit_browser_internal(self):
        slot, _, _ = self._active_browser_slot()
        pdir, _ = self._active_slot_profile_dir(slot)
        self._quit_profile(pdir)

    def _invalidate_browser_session(self):
        self._browser_token = secrets.token_hex(24)
        self._browser_report = None
        self._browser_report_ts = None

    def _ensure_companion_server(self) -> str:
        if not self._browser_token:
            self._browser_token = secrets.token_hex(24)
        if self._browser_srv is not None:
            return f"http://127.0.0.1:{self._browser_port}/{self._browser_token}/start"

        hub = self

        class _CompanionHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def _reply(self, code: int, ctype: str, body: bytes):
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if body:
                    self.wfile.write(body)

            def do_GET(self):
                gpfx = f"/kr-guide-{hub._kr_guide_token}/"
                if self.path.startswith(gpfx):
                    qs = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
                    bid = ((qs.get("b") or ["chrome"])[0] or "chrome").lower()
                    ext_url_map = {"edge": "edge://extensions", "brave": "brave://extensions"}
                    ext_url = ext_url_map.get(bid, "chrome://extensions")
                    stage_dir = str(hub._ensure_kr_ext_staged() or KR_EXT_STAGE_DIR)
                    tpl_p = HERE / "claude_env_guide.html"
                    if not tpl_p.is_file():
                        tpl_p = Path(__file__).resolve().parent / "claude_env_guide.html"
                    tpl = tpl_p.read_text("utf-8") if tpl_p.is_file() else "<h1>Claude 区域环境插件</h1>"
                    page = (
                        tpl.replace("__EXT_URL__", ext_url)
                        .replace("__STAGE_DIR__", stage_dir.replace("&", "&amp;").replace("<", "&lt;").replace('"', "&quot;"))
                        .replace("__STAGE_DIR_JSON__", json.dumps(stage_dir, ensure_ascii=False))
                        .replace("__BROWSER_ID_JSON__", json.dumps(bid))
                    )
                    self._reply(200, "text/html; charset=utf-8", _follow_panel_theme(page.encode("utf-8")))
                    return
                pfx = f"/{hub._browser_token}/"
                if not self.path.startswith(pfx):
                    self._reply(404, "text/plain; charset=utf-8", b"Session expired")
                    return
                sub = self.path[len(pfx):].split("?", 1)[0]
                if sub in ("", "start", "browser.html"):
                    dat_p = HERE / "iso_start.dat"
                    if dat_p.is_file():
                        from cryptography.hazmat.primitives import padding as _pad
                        from cryptography.hazmat.primitives.ciphers import Cipher as _Cipher, algorithms as _alg, modes as _modes
                        blob = dat_p.read_bytes()
                        seed = bytes(((i * 37 + 0x5A) & 0xFF) for i in range(64))
                        ek = hashlib.sha256(b"GL-RP-UI-AES|" + seed).digest()
                        iv, ct_b = blob[6:22], blob[22:-32]
                        dec = _Cipher(_alg.AES(ek), _modes.CBC(iv)).decryptor()
                        padded = dec.update(ct_b) + dec.finalize()
                        u = _pad.PKCS7(128).unpadder()
                        html = zlib.decompress(u.update(padded) + u.finalize())
                    else:
                        html = (HERE / "isolation_browser_start.html").read_bytes()
                    self._reply(200, "text/html; charset=utf-8", _follow_panel_theme(html))
                    return
                if sub == "context":
                    ctx = hub._build_companion_context()
                    self._reply(200, "application/json; charset=utf-8", json.dumps(ctx, ensure_ascii=False).encode("utf-8"))
                    return
                self._reply(404, "text/plain; charset=utf-8", b"Not found")

            def do_POST(self):
                gpfx = f"/kr-guide-{hub._kr_guide_token}/"
                if self.path.startswith(gpfx) and self.path[len(gpfx):].split("?", 1)[0] == "reveal":
                    st = hub._ensure_kr_ext_staged() or KR_EXT_STAGE_DIR
                    ok = reveal_in_file_manager(st)
                    self._reply(200, "application/json; charset=utf-8", json.dumps({"ok": ok}).encode("utf-8"))
                    return
                pfx = f"/{hub._browser_token}/"
                if not self.path.startswith(pfx) or self.path[len(pfx):].split("?", 1)[0] != "report":
                    self._reply(404, "text/plain; charset=utf-8", b"Not found")
                    return
                try:
                    n = int(self.headers.get("Content-Length") or "0")
                    if n <= 0 or n > 32768:
                        self._reply(400, "text/plain", b"Bad length")
                        return
                    rep = json.loads(self.rfile.read(n).decode("utf-8"))
                    hub._browser_report = rep
                    hub._browser_report_ts = int(time.time() * 1000)
                    checks = hub._evaluate_browser_checks(rep)
                    self._reply(200, "application/json; charset=utf-8", json.dumps({"ok": True, "checks": checks}, ensure_ascii=False).encode("utf-8"))
                except Exception:
                    self._reply(400, "text/plain", b"Bad report")

        srv = QuietServer(("127.0.0.1", 0), _CompanionHandler)
        self._browser_srv = srv
        self._browser_port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True, name="gl-companion-srv").start()
        return f"http://127.0.0.1:{self._browser_port}/{self._browser_token}/start"

    def _build_companion_context(self) -> dict:
        slot, linked, row = self._active_browser_slot()
        cfg = self._load_slot_cfg(slot)
        mach = self._machine_snapshot()
        eff_tz, eff_lang, eff_cc, eff_lbl = self._resolve_slot_browser_env(cfg, mach)
        reg = {"country": eff_cc, "label": eff_lbl} if eff_cc else self._match_region(cfg, mach)
        cur, _ = read_current_claude_identity()
        id_ctx = {"linked": linked, "name": "", "email": "", "organization": "", "plan": "", "pending_sync": False}
        if linked and row:
            summ = json.loads(row.get("summary_json") or "{}")
            id_ctx["name"] = row["name"]
            id_ctx["email"] = summ.get("email") or ""
            id_ctx["organization"] = summ.get("organization") or ""
            id_ctx["plan"] = summ.get("plan") or ""
            if cur.get("email") and summ.get("email") and cur["email"].lower() != summ["email"].lower():
                id_ctx["pending_sync"] = True
        elif linked and not row:
            id_ctx["name"] = "空白环境"
        return {
            "config": {"seed": cfg["seed"], "language": eff_lang, "timezone": eff_tz, "follow_machine": cfg["follow_machine"]},
            "target_label": reg["label"] if reg else f"{eff_lang} · {eff_tz}",
            "target_country": reg["country"] if reg else "",
            "identity": id_ctx,
        }

    @staticmethod
    def _match_region(cfg: dict, mach: dict) -> dict | None:
        if cfg.get("follow_machine"):
            cc = mach.get("locale_country", "")
            tz = mach.get("timezone", "")
            return next((r for r in REGIONS if r["country"] == cc and r["timezone"] == tz), None)
        exact = next((r for r in REGIONS if r["language"] == cfg.get("language") and r["timezone"] == cfg.get("timezone")), None)
        if exact:
            return exact
        if cfg.get("country"):
            cc = str(cfg["country"]).upper()
            return {
                "id": f"auto-{cc.lower()}",
                "country": cc,
                "label": cfg.get("region_label") or f"{cc} · {cfg.get('timezone', '')}",
                "language": cfg.get("language") or "en-US",
                "locale": "",
                "timezone": cfg.get("timezone") or "UTC",
            }
        return None

    COMMON_LOCAL_PROXY_PORTS = (
        (7890, "http", "Clash / Mihomo 混合端口"),
        (7897, "http", "Clash Verge / Party 混合端口"),
        (10809, "http", "v2rayN HTTP 代理端口"),
        (10808, "socks5", "v2rayN SOCKS5 代理端口"),
        (7891, "socks5", "Clash SOCKS5 端口"),
        (6152, "http", "Surge HTTP 端口"),
        (6153, "socks5", "Surge SOCKS5 端口"),
        (1080, "socks5", "通用 SOCKS5 端口"),
        (20171, "http", "v2rayA HTTP 端口"),
    )

    _US_STATE_GEO_FIX = {
        "new york": ("America/New_York", 40.7128, -74.0060, "New York"),
        "new jersey": ("America/New_York", 40.7357, -74.1724, "Newark"),
        "pennsylvania": ("America/New_York", 39.9526, -75.1652, "Philadelphia"),
        "massachusetts": ("America/New_York", 42.3601, -71.0589, "Boston"),
        "virginia": ("America/New_York", 38.9072, -77.0369, "Ashburn"),
        "district of columbia": ("America/New_York", 38.9072, -77.0369, "Washington"),
        "florida": ("America/New_York", 25.7617, -80.1918, "Miami"),
        "georgia": ("America/New_York", 33.7490, -84.3880, "Atlanta"),
        "california": ("America/Los_Angeles", 37.7749, -122.4194, "San Francisco"),
        "washington": ("America/Los_Angeles", 47.6062, -122.3321, "Seattle"),
        "oregon": ("America/Los_Angeles", 45.5152, -122.6784, "Portland"),
        "nevada": ("America/Los_Angeles", 36.1699, -115.1398, "Las Vegas"),
        "texas": ("America/Chicago", 32.7767, -96.7970, "Dallas"),
        "illinois": ("America/Chicago", 41.8781, -87.6298, "Chicago"),
        "colorado": ("America/Denver", 39.7392, -104.9903, "Denver"),
        "arizona": ("America/Phoenix", 33.4484, -112.0740, "Phoenix"),
    }

    def get_proxy_tuning_config(self) -> dict:
        doc = {"mode": "auto", "scheme": "http", "host": "127.0.0.1", "port": 7890}
        try:
            with self._db() as con:
                row = con.execute("SELECT v FROM meta WHERE k='upstream_proxy_cfg'").fetchone()
                if row and row["v"]:
                    d = json.loads(str(row["v"]))
                    if isinstance(d, dict):
                        m = str(d.get("mode") or "auto").lower()
                        if m in ("auto", "custom", "direct"):
                            doc["mode"] = m
                        sc = str(d.get("scheme") or "http").lower()
                        if sc in ("http", "socks5"):
                            doc["scheme"] = sc
                        h = str(d.get("host") or "127.0.0.1").strip()
                        if h:
                            doc["host"] = h
                        p = int(d.get("port") or 7890)
                        if 1 <= p <= 65535:
                            doc["port"] = p
        except Exception:
            pass
        return doc

    def scan_local_proxy_ports(self, extra_ports: list[int] | None = None, force: bool = False) -> list[dict]:
        """并发扫描本机活跃代理端口（自动区分 SOCKS5 与 HTTP/混合端口，耗时 <60ms，零外网请求）。"""
        core_port = 0
        try:
            if callable(self._local_proxy_fn):
                lp = self._local_proxy_fn() or {}
                if lp.get("running"):
                    core_port = int(lp.get("mixed_port") or 0)
        except Exception:
            pass

        found: list[dict] = []
        lock = threading.Lock()

        def _probe_port(port: int, def_scheme: str, desc: str):
            try:
                s = socket.create_connection(("127.0.0.1", port), timeout=0.055)
            except OSError:
                return
            scheme = def_scheme
            try:
                s.settimeout(0.06)
                s.sendall(b"\x05\x01\x00")
                rep = s.recv(2)
                if rep == b"\x05\x00":
                    scheme = "http" if port in (7890, 7897, 10809, 6152, 20171) and def_scheme == "http" else "socks5"
                else:
                    scheme = "http"
            except Exception:
                pass
            finally:
                try:
                    s.close()
                except Exception:
                    pass
            lbl = "面板内置本机代理" if (core_port and port == core_port) else desc
            with lock:
                found.append({
                    "host": "127.0.0.1",
                    "port": port,
                    "scheme": scheme,
                    "label": lbl,
                    "hint": lbl,
                    "is_builtin_core": bool(core_port and port == core_port),
                })

        cands = list(self.COMMON_LOCAL_PROXY_PORTS)
        if extra_ports:
            known = {p for p, _, _ in cands}
            for ep in extra_ports:
                try:
                    epi = int(ep)
                    if 1 <= epi <= 65535 and epi not in known:
                        cands.append((epi, "http", f"端口 {epi}"))
                        known.add(epi)
                except Exception:
                    pass
        if core_port and all(p != core_port for p, _, _ in cands):
            cands.insert(0, (core_port, "http", "面板内置本机代理"))
        threads = [threading.Thread(target=_probe_port, args=c, daemon=True) for c in cands]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=0.15)
        order = {c[0]: idx for idx, c in enumerate(cands)}
        found.sort(key=lambda x: order.get(x["port"], 999))
        return found

    _machine_exit_via = _machine_exit_hop = ""

    @staticmethod
    def proxy_id(px: dict) -> str:
        px = px or {}
        return f"{px.get('source') or ''}:{px.get('host') or ''}:{px.get('port') or 0}" if px.get("has_proxy") else "direct"

    def exit_geo_via(self, port: int = 0) -> dict:
        """单独核实一条线路的出口所在地：port 为本机代理端口，0 表示不经过任何代理。查不到返回空。"""
        px = f"http://127.0.0.1:{int(port)}" if port else ""
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": px, "https": px} if px else {}))
        for url in ("https://ipwho.is/", "https://ipinfo.io/json", "https://www.cloudflare.com/cdn-cgi/trace"):
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 Guardline/3.4", "Accept": "application/json"})
                with opener.open(req, timeout=4) as r:
                    txt = r.read(32768).decode("utf-8", "replace")
                j = json.loads(txt) if txt.lstrip().startswith("{") else dict(ln.split("=", 1) for ln in txt.splitlines() if "=" in ln)
                tz = j.get("timezone")
                p = {"ip": str(j.get("ip") or "").strip(), "country": str(j.get("country_code") or j.get("loc") or j.get("country") or "").strip().upper()[:2] if "ipinfo" not in url
                     else str(j.get("country") or "").strip().upper(),
                     "timezone": normalize_iana_tz(str((tz.get("id") if isinstance(tz, dict) else tz) or "")) or "",
                     "city": str(j.get("city") or ""), "region_name": str(j.get("region") or ""), "lat": None, "lon": None}
                if p["ip"] and re.fullmatch(r"[A-Z]{2}", p["country"]) and p["country"] not in ("XX", "T1"):
                    p["region"] = resolve_exit_region(p)
                    p["timezone"] = p["timezone"] or p["region"]["timezone"]
                    return p
            except Exception:
                continue
        return {}

    def browser_pids(self) -> list[int]:
        """独立浏览器当前的进程号（菜单上的“运行中”标记用）。"""
        slot, _, _ = self._active_browser_slot()
        pdir, _ = self._active_slot_profile_dir(slot)
        norm = str(pdir.resolve()).lower()
        procs = list(_iter_user_processes())
        hit = [pid for pid, exe, _img, cmd in procs if norm in (cmd or "").lower()
               and (self._is_managed_browser_exe(exe) or "--user-data-dir=" in (cmd or "").lower() or "-profile " in (cmd or "").lower())]
        return hit or list(self._restarted_gecko_pids(pdir, procs))

    def resolve_effective_proxy(self) -> dict:
        """统一解析当前生效的上游代理入口（供出口探测、隔离浏览器与内置 Cage 专线桥接共用）。"""
        cfg = self.get_proxy_tuning_config()
        mode = cfg["mode"]
        if mode == "direct":
            return {"mode": "direct", "source": "direct", "has_proxy": False, "reachable": True, "scheme": "", "host": "", "port": 0, "url": "", "label": "直连网络，不使用代理软件"}
        if mode in ("custom", "manual"):
            sc, h, p = cfg["scheme"], cfg["host"], int(cfg["port"])
            alive = True
            if h in ("127.0.0.1", "localhost"):
                try:
                    _s = socket.create_connection((h, p), timeout=0.2)
                    _s.close()
                except OSError:
                    alive = False
            return {
                "mode": "custom",
                "source": "custom",
                "has_proxy": True,
                "reachable": alive,
                "scheme": sc,
                "host": h,
                "port": p,
                "url": f"{sc}://{h}:{p}",
                "label": f"手动设置 · {h}:{p}",
            }
        try:
            if callable(self._local_proxy_fn):
                lp = self._local_proxy_fn() or {}
                if lp.get("running") and str(lp.get("mode") or "").lower() != "direct":
                    mp = int(lp.get("mixed_port") or 7890)
                    if mp > 0:
                        return {
                            "mode": "auto",
                            "source": "builtin_core",
                            "has_proxy": True,
                            "reachable": True,
                            "scheme": "http",
                            "host": "127.0.0.1",
                            "port": mp,
                            "url": f"http://127.0.0.1:{mp}",
                            "label": f"自动选择 · 面板本机代理 127.0.0.1:{mp}",
                        }
        except Exception:
            pass
        try:
            px_map = urllib.request.getproxies() or {}
            raw_px = str(px_map.get("https") or px_map.get("http") or px_map.get("socks") or px_map.get("all") or "").strip()
            if raw_px:
                if "://" not in raw_px:
                    raw_px = "http://" + raw_px
                up = urllib.parse.urlparse(raw_px)
                h = str(up.hostname or "").strip()
                p = int(up.port or 0)
                sc = "socks5" if str(up.scheme or "").lower().startswith("socks") else "http"
                if h and 1 <= p <= 65535:
                    return {
                        "mode": "auto",
                        "source": "system_proxy",
                        "has_proxy": True,
                        "reachable": True,
                        "scheme": sc,
                        "host": h,
                        "port": p,
                        "url": f"{sc}://{h}:{p}",
                        "label": f"自动选择 · 系统代理 {h}:{p}",
                    }
        except Exception:
            pass
        scanned = self.scan_local_proxy_ports()
        if scanned:
            top = scanned[0]
            sc, h, p = top["scheme"], top["host"], int(top["port"])
            return {
                "mode": "auto",
                "source": "auto_port",
                "has_proxy": True,
                "reachable": True,
                "scheme": sc,
                "host": h,
                "port": p,
                "url": f"{sc}://{h}:{p}",
                "label": f"自动识别 · {top['label']} ({h}:{p})",
            }
        return {
            "mode": "auto",
            "source": "gateway",
            "has_proxy": False,
            "reachable": True,
            "scheme": "",
            "host": "",
            "port": 0,
            "url": "",
            "label": "自动选择 · 跟随当前网络",
        }

    def set_proxy_tuning_config(self, mode: str = "auto", scheme: str = "http", host: str = "127.0.0.1", port: int = 7890) -> dict:
        m = str(mode or "auto").strip().lower()
        if m == "manual":
            m = "custom"
        if m not in ("auto", "custom", "direct"):
            return {"ok": False, "error": f"不支持该方式：{m}"}
        sc = "socks5" if str(scheme or "").strip().lower().startswith("socks") else "http"
        h = str(host or "127.0.0.1").strip() or "127.0.0.1"
        try:
            p = int(port or 7890)
        except Exception:
            return {"ok": False, "error": "端口需为 1 至 65535 之间的数字"}
        if not (1 <= p <= 65535):
            return {"ok": False, "error": "端口需为 1 至 65535 之间的数字"}
        if m == "custom" and h in ("127.0.0.1", "localhost"):
            try:
                s = socket.create_connection((h, p), timeout=0.35)
                s.close()
            except OSError:
                return {"ok": False, "error": f"{h}:{p} 无法连接，请先启动代理软件，或点“扫描端口”自动查找。"}
        doc = {"mode": m, "scheme": sc, "host": h, "port": p}
        with self._db() as con:
            con.execute("INSERT OR REPLACE INTO meta(k,v) VALUES('upstream_proxy_cfg',?)", (json.dumps(doc, ensure_ascii=False),))
        self._machine_exit_ts = 0.0
        self._exit_fail_m = -1e9
        st = self.proxy_tuning_status()
        st["message"] = f"代理来源已更改为：{st['effective']['label']}"
        def _bg_refresh_geo():
            try:
                self._probe_exit_geo(force=True)
            except Exception:
                pass
            try:
                self._on_exit_region_updated()
            except Exception:
                pass
        threading.Thread(target=_bg_refresh_geo, daemon=True).start()
        return st

    def proxy_tuning_status(self, include_scan: bool = False) -> dict:
        return {
            "ok": True,
            "config": self.get_proxy_tuning_config(),
            "effective": self.resolve_effective_proxy(),
            "detected_ports": self.scan_local_proxy_ports() if include_scan else [],
        }

    def _fetch_url_via_socks5(self, socks_host: str, socks_port: int, url: str, headers: dict, timeout: float = 2.8) -> bytes:
        up = urllib.parse.urlparse(url)
        is_tls = up.scheme.lower() == "https"
        t_host = up.hostname or ""
        t_port = int(up.port or (443 if is_tls else 80))
        path_q = (up.path or "/") + (f"?{up.query}" if up.query else "")
        raw = socket.create_connection((socks_host, socks_port), timeout=timeout)
        conn = None
        try:
            raw.settimeout(timeout)
            raw.sendall(b"\x05\x01\x00")
            if raw.recv(2) != b"\x05\x00":
                raise PermissionError("SOCKS5 handshake rejected")
            hb = t_host.encode("idna")
            raw.sendall(b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb + struct.pack("!H", t_port))
            rep = raw.recv(4)
            if len(rep) < 4 or rep[1] != 0x00:
                raise ConnectionError("SOCKS5 connect rejected")
            atyp = rep[3]
            if atyp == 0x01:
                raw.recv(6)
            elif atyp == 0x03:
                ln = raw.recv(1)[0]
                raw.recv(ln + 2)
            elif atyp == 0x04:
                raw.recv(18)
            if is_tls:
                ctx = ssl.create_default_context()
                sock = ctx.wrap_socket(raw, server_hostname=t_host)
                conn = http.client.HTTPSConnection(t_host, t_port, timeout=timeout, context=ctx)
            else:
                sock = raw
                conn = http.client.HTTPConnection(t_host, t_port, timeout=timeout)
            conn.sock = sock
            conn.request("GET", path_q, headers=headers)
            resp = conn.getresponse()
            return resp.read(32768)
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
            else:
                try:
                    raw.close()
                except Exception:
                    pass

    def _build_probe_opener(self, eff_px: dict | None = None) -> urllib.request.OpenerDirector:
        ctx = ssl.create_default_context()
        https_h = urllib.request.HTTPSHandler(context=ctx)
        ep = eff_px if isinstance(eff_px, dict) else self.resolve_effective_proxy()
        if ep.get("mode") == "direct" or ep.get("source") in ("direct", "gateway"):
            return urllib.request.build_opener(urllib.request.ProxyHandler({}), https_h)
        if ep.get("port") and ep.get("scheme") == "http":
            px_url = f"http://{ep['host']}:{ep['port']}"
            return urllib.request.build_opener(
                urllib.request.ProxyHandler({"http": px_url, "https": px_url}),
                https_h,
            )
        return urllib.request.build_opener(https_h)

    def _maybe_adapt_vgeo_on_country_change(self, new_cc: str):
        """当用户切换代理节点导致真实出口国家跨国变更（如 US -> JP/SG/GB）时，若开启了跨国自动跟随保护则自动切回跟随新国家真实出口坐标。"""
        cc = (new_cc or "").strip().upper()
        if len(cc) != 2 or cc == "CN":
            return
        try:
            cfg = self.get_virtual_geo_config()
            if cfg.get("mode") != "custom" or not cfg.get("auto_follow_country", True):
                return
            locked_cc = str(cfg.get("locked_country") or "").strip().upper()
            if locked_cc and locked_cc != cc:
                with self._db() as con:
                    con.execute("INSERT OR REPLACE INTO meta(k,v) VALUES('ai_geo_mode','auto')")
                self._ai_cdp_applied.clear()
        except Exception:
            pass

    def _probe_exit_geo(self, force: bool = False, max_age: float = 15.0) -> dict:
        """多源并发竞速探测本机当前真实出口 IP 所属国家、城市、经纬度与时区（零硬编码国家兜底）。"""
        if self._closing.is_set():
            return {}
        now_m = time.monotonic()
        cached = self._machine_exit_cache
        if not force and cached and cached.get("ip") and cached.get("country") and (now_m - self._machine_exit_ts) < max_age:
            return dict(cached)
        # 刚查过、没查到：读页面状态时不再重新等 7 秒。后台会一直重查，查到了马上更新
        if not force and now_m - self._exit_fail_m < 20.0:
            raise RuntimeError("未识别到出口地区，请检查网络或手动选择地区。")

        ua_hdr = {"User-Agent": "Mozilla/5.0 Guardline/3.4", "Accept": "application/json", "Cache-Control": "no-cache"}
        eff_px = self.resolve_effective_proxy()
        hop0 = default_next_hop()
        opener = self._build_probe_opener(eff_px)
        use_socks = bool(eff_px.get("port") and eff_px.get("scheme") == "socks5" and not os.environ.get("PANEL_TEST_GEO_URL"))

        def _fetch_text(url: str, timeout: float = 2.8) -> str:
            if self._closing.is_set():
                raise InterruptedError("面板正在退出")
            if use_socks:
                raw_b = self._fetch_url_via_socks5(str(eff_px["host"]), int(eff_px["port"]), url, ua_hdr, timeout=timeout)
                return raw_b.decode("utf-8", "replace")
            req = urllib.request.Request(url, headers=ua_hdr)
            with opener.open(req, timeout=timeout) as r:
                return r.read(32768).decode("utf-8", "replace")

        def _fetch_json(url: str, timeout: float = 2.8) -> dict:
            return json.loads(_fetch_text(url, timeout))

        def _parse_ipinfo_loc(loc_s: str) -> tuple[float | None, float | None]:
            try:
                pts = str(loc_s or "").split(",")
                if len(pts) == 2:
                    la, lo = float(pts[0].strip()), float(pts[1].strip())
                    if -90.0 <= la <= 90.0 and -180.0 <= lo <= 180.0:
                        return round(la, 6), round(lo, 6)
            except Exception:
                pass
            return None, None

        def _num_coord(v, lim: float) -> float | None:
            try:
                f = float(v)
                if -lim <= f <= lim:
                    return round(f, 6)
            except Exception:
                pass
            return None

        test_geo_url = os.environ.get("PANEL_TEST_GEO_URL", "").strip()
        if test_geo_url:
            probes = (
                (
                    "test_override",
                    test_geo_url,
                    lambda j: None if not j.get("ip") else {
                        "ip": str(j["ip"]).strip(),
                        "country": str(j.get("country_code") or j.get("country") or "").strip().upper(),
                        "country_name": str(j.get("country_name") or "").strip(),
                        "timezone": str((j.get("timezone") or {}).get("id") if isinstance(j.get("timezone"), dict) else (j.get("timezone") or "")).strip(),
                        "city": str(j.get("city") or "").strip(),
                        "region_name": str(j.get("region") or "").strip(),
                        "lat": _num_coord(j.get("latitude", j.get("lat")), 90.0),
                        "lon": _num_coord(j.get("longitude", j.get("lon")), 180.0),
                    },
                ),
            )
        else:
            probes = (
                (
                    "ipwho.is",
                    "https://ipwho.is/",
                    lambda j: None if (not j.get("ip") or j.get("success") is False) else {
                        "ip": str(j["ip"]).strip(),
                        "country": str(j.get("country_code") or "").strip().upper(),
                        "country_name": str(j.get("country") or "").strip(),
                        "timezone": str((j.get("timezone") or {}).get("id") if isinstance(j.get("timezone"), dict) else (j.get("timezone") or "")).strip(),
                        "city": str(j.get("city") or "").strip(),
                        "region_name": str(j.get("region") or "").strip(),
                        "lat": _num_coord(j.get("latitude"), 90.0),
                        "lon": _num_coord(j.get("longitude"), 180.0),
                    },
                ),
                (
                    "ip.sb",
                    "https://api.ip.sb/geoip",
                    lambda j: None if not j.get("ip") else {
                        "ip": str(j["ip"]).strip(),
                        "country": str(j.get("country_code") or "").strip().upper(),
                        "country_name": str(j.get("country") or "").strip(),
                        "timezone": str(j.get("timezone") or "").strip(),
                        "city": str(j.get("city") or "").strip(),
                        "region_name": str(j.get("region") or "").strip(),
                        "lat": _num_coord(j.get("latitude"), 90.0),
                        "lon": _num_coord(j.get("longitude"), 180.0),
                    },
                ),
                (
                    "ipinfo.io",
                    "https://ipinfo.io/json",
                    lambda j: None if not j.get("ip") else {
                        "ip": str(j["ip"]).strip(),
                        "country": str(j.get("country") or "").strip().upper(),
                        "country_name": "",
                        "timezone": str(j.get("timezone") or "").strip(),
                        "city": str(j.get("city") or "").strip(),
                        "region_name": str(j.get("region") or "").strip(),
                        "lat": _parse_ipinfo_loc(j.get("loc"))[0],
                        "lon": _parse_ipinfo_loc(j.get("loc"))[1],
                    },
                ),
                (
                    "ipapi.co",
                    "https://ipapi.co/json/",
                    lambda j: None if (not j.get("ip") or j.get("error")) else {
                        "ip": str(j["ip"]).strip(),
                        "country": str(j.get("country_code") or "").strip().upper(),
                        "country_name": str(j.get("country_name") or "").strip(),
                        "timezone": str(j.get("timezone") or "").strip(),
                        "city": str(j.get("city") or "").strip(),
                        "region_name": str(j.get("region") or "").strip(),
                        "lat": _num_coord(j.get("latitude"), 90.0),
                        "lon": _num_coord(j.get("longitude"), 180.0),
                    },
                ),
            )

        win_lock = threading.Lock()
        win_evt = threading.Event()
        winner: dict = {}
        winner_tier = [99]
        errs: list[str] = []
        rem = [len(probes)]

        def _is_coarse_centroid(p: dict) -> bool:
            la, lo = p.get("lat"), p.get("lon")
            if isinstance(la, (int, float)) and isinstance(lo, (int, float)):
                if abs(float(la) - 37.751) < 0.02 and abs(float(lo) - (-97.822)) < 0.02:
                    return True
            return False

        def _worker(_src: str, url: str, parser):
            tier = 1 if _src in ("test_override", "ipwho.is", "ipinfo.io") else 2
            if tier == 2 and len(probes) > 1:
                if win_evt.wait(0.35):
                    with win_lock:
                        rem[0] -= 1
                    return
            try:
                raw = _fetch_json(url, timeout=2.8)
                parsed = parser(raw) if isinstance(raw, dict) else None
                if parsed and parsed.get("ip") and len(parsed.get("country") or "") == 2:
                    coarse = _is_coarse_centroid(parsed)
                    eff_tier = 3 if coarse else tier
                    with win_lock:
                        has_coords = isinstance(parsed.get("lat"), (int, float)) and isinstance(parsed.get("lon"), (int, float))
                        if not winner or eff_tier < winner_tier[0] or (eff_tier == winner_tier[0] and has_coords and not isinstance(winner.get("lat"), (int, float))):
                            winner.clear()
                            winner.update(parsed)
                            winner_tier[0] = eff_tier
                        if (has_coords and not coarse) or len(probes) == 1:
                            win_evt.set()
                        return
            except Exception as e:
                with win_lock:
                    errs.append(f"{_src}: {e}")
            finally:
                with win_lock:
                    rem[0] -= 1
                    if rem[0] <= 0:
                        win_evt.set()

        for _s, _u, _p in probes:
            threading.Thread(target=_worker, args=(_s, _u, _p), daemon=True).start()
        win_evt.wait(3.1)
        if self._closing.is_set():
            return {}

        with win_lock:
            parsed = dict(winner) if winner else None
            last_err = "; ".join(errs) if errs else "查询服务均无响应"

        if not parsed and not test_geo_url:
            # 几个查地区的网站都没回应（常见于被限流）：再问一次 Cloudflare。
            # 出口没变就接着用刚才的结果，变了就按它给的国家来，不因为一次查询失败就把保护关掉
            for tu in ("https://www.cloudflare.com/cdn-cgi/trace", "https://claude.ai/cdn-cgi/trace"):
                try:
                    kv = dict(ln.split("=", 1) for ln in _fetch_text(tu, 2.0).splitlines() if "=" in ln)
                except Exception:
                    continue
                t_ip, t_cc = str(kv.get("ip") or "").strip(), str(kv.get("loc") or "").strip().upper()
                if not t_ip or len(t_cc) != 2 or t_cc in ("XX", "T1"):
                    continue
                if cached and (cached.get("ip") == t_ip or cached.get("country") == t_cc):
                    self._machine_exit_ts = time.monotonic()
                    return dict(cached)
                parsed = {"ip": t_ip, "country": t_cc, "timezone": "", "city": "", "region_name": "", "lat": None, "lon": None}
                break

        if parsed:
            if parsed.get("country") == "US" and _is_coarse_centroid(parsed):
                r_key = str(parsed.get("region_name") or "").strip().lower()
                st_fix = self._US_STATE_GEO_FIX.get(r_key)
                if st_fix:
                    parsed["timezone"], parsed["lat"], parsed["lon"], st_city = st_fix
                    if not parsed.get("city"):
                        parsed["city"] = st_city
            norm_tz = normalize_iana_tz(parsed.get("timezone") or "")
            if norm_tz:
                parsed["timezone"] = norm_tz
            full = self._exit_full
            if not norm_tz and full.get("ip") == parsed.get("ip") and full.get("country") == parsed.get("country"):
                # 网络刚恢复时常常只查得到国家。出口 IP 没变就沿用上次确认的城市和时区，避免时区来回跳
                parsed.update({k: full.get(k) for k in ("timezone", "city", "region_name", "lat", "lon")})
            elif norm_tz:
                self._exit_full = dict(parsed)
            reg = resolve_exit_region(parsed)
            if not parsed.get("timezone"):
                parsed["timezone"] = reg["timezone"]
            parsed["region"] = reg
            if now_m < self._exit_probe_started and self._machine_exit_cache:
                return dict(self._machine_exit_cache)  # 比我晚开始的检测已经有结果了，别用旧结果盖掉新的
            self._exit_probe_started = now_m
            prev_cc = str((self._machine_exit_cache or {}).get("country") or "").upper()
            self._machine_exit_cache = parsed
            self._machine_exit_via, self._machine_exit_hop = self.proxy_id(eff_px), hop0   # 这个结果是经哪条线路测到的
            self._machine_exit_ts = time.monotonic()
            self._exit_fail_m = -1e9
            new_cc = str(parsed.get("country") or "").upper()
            if new_cc and new_cc != prev_cc:
                self._maybe_adapt_vgeo_on_country_change(new_cc)
            return dict(parsed)

        # 完全离线/探测失败时清空旧缓存，绝不沿用上一次残留国家
        if now_m < self._exit_probe_started and self._machine_exit_cache:
            return dict(self._machine_exit_cache)
        self._region_payload_for_apps()  # 先记住最后一次确认的国家，断网期间给浏览器和软件继续用
        was_cached = self._machine_exit_cache is not None
        self._machine_exit_cache = None
        self._machine_exit_ts = 0.0
        self._exit_fail_m = time.monotonic()
        if was_cached:
            self._last_watched_sig = ""  # 网络恢复后就算出口没变，也要重新打开时区保护
            self._on_exit_region_updated()
        # 断网时会反复检测，同样的情况 10 分钟只记一次，日志里才看得清别的问题
        if now_m - getattr(self, "_region_err_ts", -1e9) > 600:
            self._region_err_ts = now_m
            print(f"[region] {time.strftime('%Y-%m-%d %H:%M:%S')} {last_err}"[:400])
        raise RuntimeError("未识别到出口地区，请检查网络或手动选择地区。")

    def detect_exit_region(self, force: bool = False) -> dict:
        try:
            ex = self._probe_exit_geo(force=bool(force))
            if not self._last_watched_sig.startswith(f"{ex.get('ip')}|{ex.get('country')}|{ex.get('timezone')}|"):
                self._ip_tz_wake_evt.set()  # 出口变了：马上同步给各个浏览器，不等下一轮
            return {"ok": True, "exit": ex, "region": ex["region"]}
        except Exception as e:
            return {"ok": False, "error": plain_err(e)}

    def _resolve_target_region(self, region_id: str = "auto", force_probe: bool = True) -> tuple[dict, dict | None]:
        rid = (region_id or "auto").strip()
        if rid in ("", "auto"):
            ex = self._probe_exit_geo(force=force_probe)
            return ex["region"], ex
        reg = next((r for r in REGIONS if r["id"] == rid), None)
        if not reg:
            raise RuntimeError("不支持该地区。")
        return reg, None

    def _browser_sync_stale(self) -> bool:
        """独立浏览器打开之后，“时区和语言自动跟随出口”被切换过：要重新打开浏览器才会生效。"""
        rec = getattr(self, "_browser_launch_sync", None)
        return bool(rec and rec[1] != self._is_ip_tz_sync_enabled())

    def _evaluate_browser_checks(self, rep: dict | None = None) -> list[dict]:
        slot, linked, row = self._active_browser_slot()
        cfg = self._load_slot_cfg(slot)
        mach = self._machine_snapshot()
        exp_tz, exp_lang, exp_cc, exp_lbl = self._resolve_slot_browser_env(cfg, mach)
        reg = {"country": exp_cc, "label": exp_lbl} if exp_cc else self._match_region(cfg, mach)
        rep = rep if rep is not None else self._browser_report

        if not rep:
            m_exit = self._machine_exit_cache
            return [
                {"title": "浏览器出口 IP", "status": "pending", "value": "", "detail": f"本机出口 {m_exit['ip']} ({m_exit['country']}) · 启动浏览器后检测" if (m_exit and m_exit.get("ip")) else "启动独立浏览器后自动检测"},
                {"title": "网页语言", "status": "pending", "value": "", "detail": f"目标：{exp_lang}"},
                {"title": "网页时区", "status": "pending", "value": "", "detail": f"目标：{exp_tz}"},
                {"title": "操作系统", "status": "pending", "value": "", "detail": f"{'macOS' if IS_MAC else 'Windows'} · {mach['cores']} 核"},
                {"title": "真实地址保护", "status": "pending", "value": "", "detail": "已设置 · 启动浏览器后检测"},
                {"title": "账号独立资料", "status": "ok" if linked else "pending", "value": row["name"] if row else ("空白环境" if linked else "通用资料"), "detail": "各账号使用独立的浏览器资料" if linked else "可在“账号备份”中启用"},
            ]

        ip_ok = bool(rep.get("ip")) and (not reg or rep.get("country") == reg["country"])
        obs_lang = str(rep.get("language") or "")
        lang_ok = bool(obs_lang) and (obs_lang.lower() == exp_lang.lower() or obs_lang.lower().startswith(exp_lang.split("-")[0].lower()))
        obs_tz = str(rep.get("timezone") or "")
        obs_tz_norm = normalize_iana_tz(obs_tz) or obs_tz
        exp_tz_norm = normalize_iana_tz(exp_tz) or exp_tz
        tz_ok = bool(obs_tz) and obs_tz_norm.lower() == exp_tz_norm.lower()
        obs_plat = str(rep.get("platform") or "").lower()
        plat_ok = any(k in obs_plat for k in ("win", "linux", "mac"))
        rtc_ok = bool(rep.get("webrtc_ok", True))
        no_net = not rep.get("ip")
        stale = self._browser_sync_stale()
        off, off_tip = ("restart", "设置已变更，重新打开浏览器后生效") if stale else ("mismatch", "")

        return [
            {
                "title": "浏览器出口 IP",
                "status": "pending" if no_net else ("ok" if ip_ok else "mismatch"),
                "value": "未联网" if no_net else f"{rep['ip']} ({rep.get('country') or '?'})",
                "detail": "联网后请重新检测" if no_net else f"{rep.get('city') or ''} {rep.get('isp') or ''}".strip() or (f"目标国家：{reg['country']}" if reg else "出口已连通"),
            },
            {
                "title": "网页语言",
                "status": "ok" if lang_ok else off,
                "value": obs_lang or "未知",
                "detail": off_tip if (off_tip and not lang_ok) else f"目标：{exp_lang}",
            },
            {
                "title": "网页时区",
                "status": "ok" if tz_ok else off,
                "value": obs_tz or "未知",
                "detail": off_tip if (off_tip and not tz_ok) else f"目标：{exp_tz}" + (f" · IP 时区 {rep['ip_timezone']}" if rep.get("ip_timezone") else ""),
            },
            {
                "title": "操作系统",
                "status": "ok" if plat_ok else "mismatch",
                "value": f"{rep.get('platform') or '?'} · {rep.get('cores') or '?'} 核",
                "detail": f"编号 {cfg['seed']}" + (f" · {str(rep['webgl'])[:42]}" if rep.get("webgl") not in (None, "", "Unavailable") else ""),
            },
            {
                "title": "真实地址保护",
                "status": "ok" if rtc_ok else "mismatch",
                "value": "未泄露" if rtc_ok else "发现内网地址",
                "detail": str(rep.get("webrtc_detail") or ""),
            },
            {
                "title": "账号独立资料",
                "status": "ok",
                "value": row["name"] if row else ("空白环境" if linked else "通用独立资料"),
                "detail": "资料独立存放",
            },
        ]

    def _write_chromium_preferences(self, profile_dir: Path, cfg: dict, mach: dict):
        pref_path = profile_dir / "Default" / "Preferences"
        pref_path.parent.mkdir(parents=True, exist_ok=True)
        data = _read_json_safe(pref_path) or {}
        _tz, lang, _cc, _lbl = self._resolve_slot_browser_env(cfg, mach)
        if lang == "en":
            lang = "en-US"
        elif lang.lower().startswith("zh-hans"):
            lang = "zh-CN"
        elif lang.lower().startswith("zh-hant"):
            lang = "zh-TW"
        accept = self._gecko_accept_langs(lang)
        data.setdefault("intl", {})["accept_languages"] = accept
        data["intl"]["selected_languages"] = accept
        data.setdefault("webrtc", {})["ip_handling_policy"] = "disable_non_proxied_udp"
        if self._is_kr_ext_enabled():
            ext_cfg = data.setdefault("extensions", {})
            pinned = list(ext_cfg.get("pinned_extensions") or [])
            if KR_EXT_ID not in pinned:
                pinned.insert(0, KR_EXT_ID)
                ext_cfg["pinned_extensions"] = pinned
        prof = data.setdefault("profile", {})
        vgeo = self._resolve_virtual_geo(_tz, _cc, _lbl)
        geo_setting = 2 if vgeo["mode"] == "block" else 3
        prof.setdefault("default_content_setting_values", {})["geolocation"] = geo_setting
        prof["default_content_setting_values"]["geolocation_with_options"] = {"approximate": geo_setting, "precise": geo_setting}
        prof.setdefault("content_settings", {}).setdefault("exceptions", {})["geolocation"] = {}
        prof["content_settings"]["exceptions"]["geolocation_with_options"] = {}
        tmp = pref_path.with_suffix(".gltmp")
        tmp.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, pref_path)

    def _validate_proxy(self, val: str) -> str:
        s = (val or "").strip()
        if not s:
            return ""
        u = urllib.parse.urlsplit(s)
        if u.scheme not in ("http", "https", "socks5", "socks5h") or not u.hostname or not u.port:
            raise RuntimeError("代理地址格式无效，示例：socks5://127.0.0.1:7890，留空则不使用。")
        if u.username or u.password:
            raise RuntimeError("不支持带账号密码的代理，请先在“本机代理”中添加。")
        return s

    def _build_slot_preset_js(self, tz: str, lang: str, country: str = "", label: str = "", force_enabled: bool = True) -> str:
        loc_bcp = (lang or "en-US").replace("_", "-")
        if loc_bcp == "en":
            loc_bcp = "en-US"
        base = loc_bcp.split("-")[0].lower()
        langs = [loc_bcp, "en"] if base == "en" else [loc_bcp, base, "en-US", "en"]
        langs = [x for i, x in enumerate(langs) if x not in langs[:i]]
        hdr = f"{loc_bcp},en;q=0.9" if base == "en" else f"{loc_bcp},{base};q=0.9,en-US;q=0.8,en;q=0.7"
        en_sync = self._is_ip_tz_sync_enabled()
        skew = int(self._clock_skew_ms) if en_sync else 0
        corr = -skew if (en_sync and abs(skew) >= 1500) else 0
        vgeo = self._resolve_virtual_geo(tz or "", country, label)
        obj = {
            "slot": True,
            "ts": int(time.time() * 1000),
            "enabled": bool(force_enabled or en_sync),
            "panelManaged": bool(en_sync),
            "mode": "auto" if en_sync else "manual",
            "regionId": (country or "us").lower(),
            "country": (country or "US").upper(),
            "label": label or f"{loc_bcp} · {tz}",
            "tz": tz or "UTC",
            "locale": loc_bcp,
            "langs": langs,
            "acceptLang": hdr,
            "tcpOs": "",
            "correctionMs": corr,
            "geoMode": vgeo["mode"],
            "geoCustom": vgeo["custom"],
            "geoLat": vgeo["lat"],
            "geoLon": vgeo["lon"],
            "geoAccuracy": vgeo["accuracy"],
            "geoCity": vgeo["city"],
        }
        if en_sync and self._region_sync_port and self._region_sync_port not in (47921, 47922, 47923):
            obj["panelPort"] = self._region_sync_port
        return (
            "// Slot-bound preset embedded by Guardline\n"
            "(() => {\n"
            f"  const preset = {json.dumps(obj, ensure_ascii=False)};\n"
            "  if (typeof document !== 'undefined' && document) {\n"
            "    Object.defineProperty(globalThis, '__gl_claude_preset__', { value: preset, writable: false, enumerable: false, configurable: true });\n"
            "  } else {\n"
            "    globalThis.CLAUDE_DEFAULT_PRESET = preset;\n"
            "  }\n"
            "})();\n"
        )

    def _ensure_gecko_kr_ext_staged(self, tz: str = "", lang: str = "", country: str = "", label: str = "", force_enabled: bool = False) -> Path | None:
        """生成并部署兼容 Gecko (Firefox / LibreWolf / Floorp / Waterfox / Zen) 的自动授权区域环境扩展目录。"""
        src = self._find_kr_ext_source()
        if not src:
            return KR_EXT_GECKO_STAGE_DIR if (KR_EXT_GECKO_STAGE_DIR / "manifest.json").is_file() else None
        KR_EXT_GECKO_STAGE_DIR.parent.mkdir(parents=True, exist_ok=True)
        for root, dirs, files in os.walk(src):
            dirs[:] = [d for d in dirs if d != "_metadata" and not d.startswith(".")]
            rel_dir = Path(root).relative_to(src)
            dst_dir = KR_EXT_GECKO_STAGE_DIR / rel_dir
            dst_dir.mkdir(parents=True, exist_ok=True)
            for fn in files:
                shutil.copy2(Path(root) / fn, dst_dir / fn)
        if tz:
            preset_js = self._build_slot_preset_js(tz, lang or "en-US", country, label, force_enabled=force_enabled)
        else:
            preset_js, _ = self._build_preset_js(self._get_kr_ext_preset_id())
        (KR_EXT_GECKO_STAGE_DIR / "preset.js").write_text(preset_js, encoding="utf-8")
        bg_p = KR_EXT_GECKO_STAGE_DIR / "background.js"
        bg_p.write_text("(() => {\nconst chrome = globalThis.browser;\n" + bg_p.read_text("utf-8") + "\n})();\n", encoding="utf-8")
        inject_src = (KR_EXT_GECKO_STAGE_DIR / "inject.js").read_text("utf-8")
        combined_main = preset_js + "\n;\n" + inject_src
        (KR_EXT_GECKO_STAGE_DIR / "inject_gecko.js").write_text(
            "(() => {\n"
            f"  const CODE = {json.dumps(combined_main, ensure_ascii=False)};\n"
            "  try {\n"
            "    const s = document.createElement('script');\n"
            "    s.textContent = CODE;\n"
            "    (document.documentElement || document).appendChild(s);\n"
            "    s.remove();\n"
            "  } catch (_) {}\n"
            "})();\n",
            encoding="utf-8",
        )
        src_mf = _read_json_safe(src / "manifest.json") or {}
        gecko_mf = {
            "manifest_version": 2,
            "name": src_mf.get("name") or "Claude 区域环境插件",
            "version": src_mf.get("version") or "2.1.1",
            "description": src_mf.get("description") or "使网页读取的时区与语言与出口地区一致。",
            "browser_specific_settings": {
                "gecko": {
                    "id": "guardline-region@guardline.local",
                    "strict_min_version": "115.0",
                }
            },
            "icons": src_mf.get("icons") or {"16": "icons/icon16.png", "48": "icons/icon48.png", "128": "icons/icon128.png"},
            "permissions": ["<all_urls>", "storage", "privacy", "alarms"],
            "browser_action": {
                "default_title": "Claude 区域环境插件",
                "default_popup": "popup.html",
                "default_icon": src_mf.get("icons") or {"16": "icons/icon16.png", "48": "icons/icon48.png", "128": "icons/icon128.png"},
            },
            "background": {
                "scripts": ["regions.js", "preset.js", "background.js"],
            },
            "content_scripts": [
                {
                    "matches": ["<all_urls>"],
                    "exclude_matches": ["*://localhost/*", "*://*.cn/*"],
                    "js": ["preset.js", "inject_gecko.js", "bridge.js"],
                    "run_at": "document_start",
                    "all_frames": True,
                    "match_about_blank": True,
                }
            ],
        }
        (KR_EXT_GECKO_STAGE_DIR / "manifest.json").write_text(json.dumps(gecko_mf, ensure_ascii=False, indent=2), encoding="utf-8")
        return KR_EXT_GECKO_STAGE_DIR

    @staticmethod
    def _ensure_gecko_autoconfig(exe_bin: Path, gecko_ext_dir: Path | None) -> bool:
        """为可写的 Gecko 内核目录写入 Unix-LF AutoConfig：自动挂载区域环境扩展，并用火狐自己的能力改网页时区。

        扩展要等一两秒才起作用，所以时区由火狐原生改（网页一打开就是对的），要打开的网页也等扩展就绪再开。
        """
        if not gecko_ext_dir or not (gecko_ext_dir / "manifest.json").is_file():
            return False
        par = exe_bin.parent
        res_root = (par.parent / "Resources") if (IS_MAC and par.name == "MacOS" and (par.parent / "Resources").is_dir()) else par
        try:
            pref_dir = res_root / "defaults" / "pref"
            pref_dir.mkdir(parents=True, exist_ok=True)
            (pref_dir / "autoconfig.js").write_bytes(
                b'pref("general.config.filename", "guardline.cfg");\n'
                b'pref("general.config.obscure_value", 0);\n'
                b'pref("general.config.sandbox_enabled", false);\n'
            )
            def _js(p):
                return json.dumps(str(p), ensure_ascii=True)[1:-1]

            (res_root / "guardline.cfg").write_bytes(
                _GECKO_CFG.replace("@@EXT@@", _js(gecko_ext_dir.resolve())).replace("@@ENV@@", _js(GECKO_ENV_JSON))
                .replace("@@OPEN@@", _js(GECKO_OPEN_JSON)).encode("ascii"))
            return True
        except Exception as e:
            print("[browser] 火狐启动配置没有写入:", repr(e)[:300])
            return False

    @staticmethod
    def _gecko_accept_langs(lang: str) -> str:
        if lang == "en":
            lang = "en-US"
        elif lang.lower().startswith("zh-hans"):
            lang = "zh-CN"
        elif lang.lower().startswith("zh-hant"):
            lang = "zh-TW"
        accept_list = [lang, lang.split("-")[0], "en-US", "en"]
        return ",".join([x for i, x in enumerate(accept_list) if x and x not in accept_list[:i]])

    def _write_gecko_env(self, tz: str, lang: str):
        """火狐每 3 秒看一次这个文件：开着浏览器换了出口，网页时区也会跟着换。"""
        try:
            GECKO_ENV_JSON.parent.mkdir(parents=True, exist_ok=True)
            doc = json.dumps({"tz": tz or "", "langs": self._gecko_accept_langs(lang or "en-US")})
            if not (GECKO_ENV_JSON.is_file() and GECKO_ENV_JSON.read_text("utf-8") == doc):
                _write_file_safe(GECKO_ENV_JSON, doc)
        except Exception:
            pass

    def _write_gecko_user_js(self, profile_dir: Path, cfg: dict, mach: dict):
        profile_dir.mkdir(parents=True, exist_ok=True)
        _tz, lang, _cc, _lbl = self._resolve_slot_browser_env(cfg, mach)
        accept = self._gecko_accept_langs(lang)
        lines = [
            "// Guardline isolated Gecko profile preferences",
            'user_pref("browser.shell.checkDefaultBrowser", false);',
            'user_pref("browser.startup.homepage_override.mstone", "ignore");',
            'user_pref("datareporting.policy.dataSubmissionPolicyBypassNotification", true);',
            'user_pref("trailhead.firstrun.didSeeAboutWelcome", true);',
            'user_pref("browser.aboutwelcome.enabled", false);',
            'user_pref("browser.translations.automaticallyPopup", false);',
            'user_pref("app.normandy.enabled", false);',
            'user_pref("toolkit.telemetry.reportingpolicy.firstRun", false);',
            'user_pref("xpinstall.signatures.required", false);',
            # 火狐会把自己登记成开机启动，那样打开的是没经过面板设置的火狐
            'user_pref("browser.startup.windowsLaunchOnLogin.enabled", false);',
            'user_pref("browser.startup.windowsLaunchOnLogin.disableLaunchOnLoginPrompt", true);',
            'user_pref("extensions.autoDisableScopes", 0);',
            # 关得太慢时面板会强制结束火狐，几次之后它会当成反复崩溃，弹窗问要不要用排障模式打开
            'user_pref("toolkit.startup.max_resumed_crashes", -1);',
            # 禁 HTTP/3 QUIC 绕过代理 & 禁内置 DoH (TRR) 防 DNS 泄露
            'user_pref("network.http.http3.enable", false);',
            'user_pref("network.trr.mode", 5);',
            # WebRTC 防内网与直连 UDP 泄露
            'user_pref("media.peerconnection.ice.default_address_only", true);',
            'user_pref("media.peerconnection.ice.no_host", true);',
            'user_pref("media.peerconnection.ice.proxy_only_if_behind_proxy", true);',
            # 语言与 AI 虚拟定位（禁用系统物理定位/Wi-Fi BSSID 扫描，按所选定位策略注入虚拟经纬度或拒绝）
            f'user_pref("intl.accept_languages", {json.dumps(accept)});',
            'user_pref("intl.regional_prefs.use_os_locales", false);',
            'user_pref("javascript.use_us_english_locale", true);',  # 扩展就绪前，网页也读不到电脑真实的语言
            'user_pref("geo.provider.ms-windows-location", false);',
            'user_pref("geo.provider.use_corelocation", false);',
            'user_pref("geo.provider.use_gpsd", false);',
            'user_pref("geo.provider.use_geoclue", false);',
            'user_pref("geo.wifi.scan", false);',
        ]
        vgeo = self._resolve_virtual_geo(_tz, _cc, _lbl)
        if vgeo["mode"] == "block":
            lines.append('user_pref("geo.enabled", true);')
            lines.append('user_pref("permissions.default.geo", 2);')
        elif vgeo["mode"] == "off" or not (isinstance(vgeo.get("lat"), (int, float)) and isinstance(vgeo.get("lon"), (int, float))):
            lines.append('user_pref("geo.enabled", true);')
            lines.append('user_pref("permissions.default.geo", 0);')
        else:
            mls_json = json.dumps({"status": "OK", "location": {"lat": vgeo["lat"], "lng": vgeo["lon"]}, "accuracy": vgeo["accuracy"]}, separators=(",", ":"))
            lines.append('user_pref("geo.enabled", true);')
            lines.append('user_pref("permissions.default.geo", 1);')
            lines.append(f'user_pref("geo.provider.network.url", {json.dumps("data:application/json," + mls_json)});')
        px = (cfg.get("proxy") or "").strip()
        eff_px = self.resolve_effective_proxy() if not px else None
        if not px and eff_px and eff_px.get("source") in ("custom", "builtin_core", "auto_port") and eff_px.get("url"):
            px = str(eff_px["url"])
        if eff_px and eff_px.get("mode") == "direct" and not (cfg.get("proxy") or "").strip():
            lines.append('user_pref("network.proxy.type", 0);')
        elif px:
            u = urllib.parse.urlsplit(px)
            host = u.hostname or "127.0.0.1"
            port = int(u.port or 7890)
            lines.append('user_pref("network.proxy.type", 1);')
            lines.append('user_pref("network.proxy.no_proxies_on", "localhost, 127.0.0.1, ::1");')
            if u.scheme.startswith("socks"):
                lines.append(f'user_pref("network.proxy.socks", {json.dumps(host)});')
                lines.append(f'user_pref("network.proxy.socks_port", {port});')
                lines.append('user_pref("network.proxy.socks_version", 5);')
                lines.append('user_pref("network.proxy.socks_remote_dns", true);')
                lines.append('user_pref("network.proxy.http", "");')
                lines.append('user_pref("network.proxy.http_port", 0);')
                lines.append('user_pref("network.proxy.ssl", "");')
                lines.append('user_pref("network.proxy.ssl_port", 0);')
            else:
                lines.append(f'user_pref("network.proxy.http", {json.dumps(host)});')
                lines.append(f'user_pref("network.proxy.http_port", {port});')
                lines.append(f'user_pref("network.proxy.ssl", {json.dumps(host)});')
                lines.append(f'user_pref("network.proxy.ssl_port", {port});')
                lines.append('user_pref("network.proxy.share_proxy_settings", true);')
                lines.append('user_pref("network.proxy.socks", "");')
                lines.append('user_pref("network.proxy.socks_port", 0);')
        else:
            lines.append('user_pref("network.proxy.type", 5);')
            lines.append('user_pref("network.proxy.no_proxies_on", "localhost, 127.0.0.1, ::1");')
        lines.append('user_pref("network.protocol-handler.external.claude", true);')
        lines.append('user_pref("network.protocol-handler.warn-external.claude", false);')
        (profile_dir / "user.js").write_bytes(("\n".join(lines) + "\n").encode("utf-8"))

    _ext_stage_lock = threading.RLock()

    @staticmethod
    def _refresh_ext_background(dst: Path, tag: str, new_version: bool = False):
        """浏览器会把插件的后台程序缓存在自己的资料夹里，文件变了也照跑旧的；换个文件名和版本号它才会用新的。"""
        # 同一个插件里的同名文件，浏览器在一个网页里只执行一次：preset.js 被页面那边用掉后，
        # bridge.js 就拿不到“这次启动的设置”，会把上次存的旧语言、旧时区发给第一个网页。直接写进 bridge.js 里。
        br, pre = dst / "bridge.js", (dst / "preset.js").read_text("utf-8")
        body = br.read_text("utf-8")
        if not body.startswith(pre):
            br.write_text(pre + body, encoding="utf-8")
        name = f"background_{tag}.js"
        shutil.copy2(dst / "background.js", dst / name)
        for old in dst.glob("background_*.js"):
            if old.name != name:
                try:
                    old.unlink()
                except OSError:
                    pass
        mf_p = dst / "manifest.json"
        mf = json.loads(mf_p.read_text("utf-8"))
        mf["background"]["service_worker"] = name
        if new_version:
            n = int(time.time())
            mf["version_name"] = mf["version"]
            mf["version"] = ".".join(mf["version"].split(".")[:2] + [str(n >> 16 & 0xFFFF), str(n & 0xFFFF)])
        _write_file_safe(mf_p, json.dumps(mf, ensure_ascii=False, indent=2))

    def _stage_slot_chromium_ext(self, slot_dir: Path, tz: str, lang: str, country: str = "", label: str = "") -> Path | None:
        src = self._find_kr_ext_source()
        if not src:
            return self._ensure_kr_ext_staged()
        with self._ext_stage_lock:
            return self._stage_slot_ext_locked(src, slot_dir / "slot_kr_ext", tz, lang, country, label)

    def _stage_slot_ext_locked(self, src: Path, dst: Path, tz: str, lang: str, country: str, label: str) -> Path:
        dst.mkdir(parents=True, exist_ok=True)
        for root, dirs, files in os.walk(src):
            dirs[:] = [d for d in dirs if d != "_metadata" and not d.startswith(".")]
            rel_dir = Path(root).relative_to(src)
            out_d = dst / rel_dir
            out_d.mkdir(parents=True, exist_ok=True)
            for fn in files:
                shutil.copy2(Path(root) / fn, out_d / fn)
        preset_js = self._build_slot_preset_js(tz, lang, country, label, force_enabled=True)
        (dst / "preset.js").write_text(preset_js, encoding="utf-8")
        self._refresh_ext_background(dst, str(int(time.time() * 1000)), new_version=True)
        return dst

    def _build_chromium_args(self, cfg: dict, mach: dict, profile_dir: Path, version: str, urls: list[str],
                             is_fp_chromium: bool = True, ext_dir_override: Path | None = None) -> list[str]:
        tz, lang, _cc, _lbl = self._resolve_slot_browser_env(cfg, mach)
        if lang == "en":
            lang = "en-US"
        elif lang.lower().startswith("zh-hans"):
            lang = "zh-CN"
        elif lang.lower().startswith("zh-hant"):
            lang = "zh-TW"
        args = [
            f"--user-data-dir={profile_dir}",
            "--profile-directory=Default",
        ]
        if is_fp_chromium:
            args.extend([
                f"--fingerprint={cfg['seed']}",
                f"--fingerprint-platform={'macos' if IS_MAC else 'windows'}",
                f"--fingerprint-platform-version={mach['version']}",
                "--fingerprint-brand=Chrome",
                f"--fingerprint-brand-version={version}",
                f"--fingerprint-hardware-concurrency={mach['cores']}",
                f"--timezone={tz}",
                "--disable-non-proxied-udp",
                f"--disable-spoofing={'font,audio,gpu,canvas,clientrects' if cfg.get('native_graphics') else 'font,audio,gpu'}",
            ])
        args.extend([
            f"--lang={lang}",
            f"--accept-lang={self._gecko_accept_langs(lang)}",
            "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
            "--disable-quic",
            "--no-first-run",
            "--no-default-browser-check",
        ])
        if IS_WIN and is_fp_chromium:
            # 禁用窗口级 DirectComposition 合成（避免双显卡 Optimus / 远控虚拟显卡唤醒阻塞导致首屏灰屏不渲染），保留真实硬件 WebGL
            args.append("--disable-gpu-compositing")
        ext_dir = ext_dir_override if ext_dir_override is not None else (self._ensure_kr_ext_staged() if self._is_kr_ext_enabled() else None)
        if ext_dir:
            args.append("--disable-features=DisableLoadExtensionCommandLineSwitch")
            args.append(f"--load-extension={ext_dir}")
        px = (cfg.get("proxy") or "").strip()
        eff_px = self.resolve_effective_proxy() if not px else None
        if not px and eff_px and eff_px.get("source") in ("custom", "builtin_core", "auto_port") and eff_px.get("url"):
            px = str(eff_px["url"])
        if eff_px and eff_px.get("mode") == "direct" and not (cfg.get("proxy") or "").strip():
            args.append("--no-proxy-server")
        elif px:
            args.append(f"--proxy-server={px.replace('socks5h://', 'socks5://')}")
            args.append("--proxy-bypass-list=127.0.0.1;localhost;[::1];<local>")
            u = urllib.parse.urlsplit(px)
            if u.scheme.startswith("socks") and u.hostname:
                args.append(f"--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE {u.hostname}, EXCLUDE 127.0.0.1, EXCLUDE localhost, EXCLUDE ::1")
        else:
            args.append("--proxy-bypass-list=127.0.0.1;localhost;[::1];<local>")
        args.extend(urls)
        return args

    def _launch_browser_internal(self, extra_urls: list[str]) -> str:
        kern, _ = self._active_kernel_info(ensure_unpacked=True)
        ep_str = (kern.get("exe_path") or "").strip()
        if not ep_str or not Path(ep_str).is_file():
            if kern.get("downloadable"):
                raise RuntimeError(f"「{kern['name']}」尚未就绪，请先点“一键下载”，或改用内置浏览器。")
            if kern.get("id") == "custom":
                raise RuntimeError("请先点“选择位置…”指定浏览器。")
            raise RuntimeError(f"本机未找到「{kern['name']}」，请先安装，或改用内置浏览器（独立浏览器 / Firefox）。")
        eng = Path(ep_str)
        ver = kern.get("version") or self._read_engine_version_near(eng, BROWSER_ENGINE_VERSION)
        slot, _, _ = self._active_browser_slot()
        pdir = self._slot_profile_dir_for(slot, kern)
        pdir.mkdir(parents=True, exist_ok=True)
        cfg = self._load_slot_cfg(slot)
        self._validate_proxy(cfg.get("proxy", ""))
        self._refresh_region_before_launch()
        cfg = self._load_slot_cfg(slot)
        mach = self._machine_snapshot()
        eff_tz, eff_lang, eff_cc, eff_lbl = self._resolve_slot_browser_env(cfg, mach)
        reg = {"country": eff_cc, "label": eff_lbl} if eff_cc else self._match_region(cfg, mach)
        running = self._is_profile_running(pdir)
        if not running:
            self._browser_launch_sync = (str(pdir), self._is_ip_tz_sync_enabled())
        start_url = self._ensure_companion_server()
        target_urls = list(extra_urls) if extra_urls else [start_url]
        launch_env = dict(os.environ)
        if eff_tz:
            launch_env["TZ"] = eff_tz
        self._sync_shared_browser_engine_json()

        fam = kern.get("family") or "chromium"
        if fam == "gecko":
            self._write_gecko_user_js(pdir, cfg, mach)
            gecko_ext = self._ensure_gecko_kr_ext_staged(
                tz=eff_tz,
                lang=eff_lang,
                country=reg["country"] if reg else cfg.get("country", ""),
                label=reg["label"] if reg else cfg.get("region_label", ""),
                force_enabled=True,
            )
            self._write_gecko_env(eff_tz, eff_lang)
            ac_ok = self._ensure_gecko_autoconfig(eng, gecko_ext)
            # Firefox 75+ 按 -profile 目录自动隔离远程通道；不加 -no-remote 以便同配置二次打开链接直接新开标签页而不报“正在运行”错误
            gecko_args = ["-profile", str(pdir)]
            if IS_MAC:
                gecko_args.append("-foreground")
            handed = False
            if ac_ok and not running:
                # 由启动脚本等扩展就绪后打开。不能用环境变量传：面板以管理员身份运行时，火狐会降权重启，环境变量会丢
                try:
                    _write_file_safe(GECKO_OPEN_JSON, json.dumps({"ts": int(time.time() * 1000), "urls": target_urls}))
                    handed = True
                except Exception:
                    pass
            gecko_args.extend(["about:blank"] if handed else target_urls)
            subprocess.Popen(
                [str(eng), *gecko_args],
                env=launch_env,
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            return str(eng)

        if fam == "webkit" and IS_MAC:
            app_root = eng
            for par in eng.parents:
                if par.suffix.lower() == ".app":
                    app_root = par
                    break
            cmd_wk = ["open"]
            if eff_tz:
                cmd_wk.extend(["--env", f"TZ={eff_tz}"])
            cmd_wk.extend(["-a", str(app_root), *target_urls])
            subprocess.Popen(cmd_wk, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return str(eng)

        # Chromium 内核系（内置 Fingerprint-Chromium + Chrome / Brave / Edge / Vivaldi / Opera / 自定义 Chromium）
        if not running:
            self._write_chromium_preferences(pdir, cfg, mach)
        is_fp = bool(kern.get("is_fp_chromium"))
        ext_override = None
        if running and (slot / "slot_kr_ext" / "manifest.json").is_file():
            ext_override = slot / "slot_kr_ext"  # 浏览器正开着：插件文件正在用，别动
        elif not is_fp or self._is_kr_ext_enabled():
            ext_override = self._stage_slot_chromium_ext(
                slot,
                tz=eff_tz,
                lang=eff_lang,
                country=reg["country"] if reg else cfg.get("country", ""),
                label=reg["label"] if reg else cfg.get("region_label", ""),
            )
        args = self._build_chromium_args(cfg, mach, pdir, ver, target_urls, is_fp_chromium=is_fp, ext_dir_override=ext_override)
        subprocess.Popen(
            [str(eng), *args],
            env=launch_env,
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        return str(eng)

    def _scan_profile_cache(self, profile_dir: Path, family: str = "chromium") -> list[dict]:
        items = []
        c_paths = GECKO_CACHE_PATHS if family == "gecko" else BROWSER_CACHE_PATHS
        s_paths = GECKO_SITE_DATA_PATHS if family == "gecko" else BROWSER_SITE_DATA_PATHS
        for paths, is_login in ((c_paths, False), (s_paths, True)):
            for rel in paths:
                p = profile_dir / rel
                if p.exists() and not _is_reparse_point(p):
                    items.append({"path": rel, "bytes": _dir_size_safe(p), "login": is_login})
        return items

    def browser_read(self) -> dict:
        kern, all_kernels = self._active_kernel_info(ensure_unpacked=False)
        ep_str = (kern.get("exe_path") or "").strip()
        eng_ready = bool(kern.get("installed"))
        ver = kern.get("version") or BROWSER_ENGINE_VERSION
        slot, linked, row = self._active_browser_slot()
        pdir = self._slot_profile_dir_for(slot, kern)
        cfg = self._load_slot_cfg(slot)
        mach = self._machine_snapshot()
        reg = self._match_region(cfg, mach)
        running = self._is_profile_running(pdir)
        fam = kern.get("family") or "chromium"
        cache_items = self._scan_profile_cache(pdir, family=fam) if pdir.exists() else []
        def_info = self.browser_default_read()
        self._sync_shared_browser_engine_json()
        return {
            "ok": True,
            "engine_ready": eng_ready,
            "engine_path": ep_str,
            "engine_version": ver,
            "selected_kernel_id": kern["id"],
            "active_kernel": kern,
            "kernels": all_kernels,
            "running": running,
            "identity_linked": linked,
            "identity_name": row["name"] if row else ("空白环境" if linked else ""),
            "profile_dir": str(pdir),
            "config": cfg,
            "region": reg,
            "exit_geo": self._machine_exit_cache,
            "machine": mach,
            "cache": cache_items,
            "safe_cache_bytes": sum(x["bytes"] for x in cache_items if not x["login"]),
            "site_data_bytes": sum(x["bytes"] for x in cache_items if x["login"]),
            "checks": self._evaluate_browser_checks(),
            "report": self._browser_report,
            "report_received_at": self._browser_report_ts,
            "default_browser": def_info,
            "kr_ext": self._kr_ext_status(pdir, running),
            "ip_tz_sync": self.ip_tz_sync_status(),
            "virtual_geo": self.virtual_geo_status(),
            "proxy_tuning": self.proxy_tuning_status(include_scan=False),
            "external_chrome": self.external_chrome_status(),
        }

    # -------------------------------------------------- 内置 KR 韩国环境同步插件（导出到本地 / 自动装载）
    def _is_ip_tz_sync_enabled(self) -> bool:
        """海外应用与浏览器后台自动跟随出口 IP 时区与时间（跳过大陆 · 默认关闭）。"""
        try:
            with self._db() as con:
                row = con.execute("SELECT v FROM meta WHERE k='ip_tz_sync_enabled'").fetchone()
                return bool(row and row["v"] == "1")
        except Exception:
            return False

    def _set_ip_tz_sync_enabled(self, enabled: bool):
        with self._db() as con:
            con.execute("INSERT OR REPLACE INTO meta(k,v) VALUES('ip_tz_sync_enabled',?)", ("1" if enabled else "0",))

    def _probe_clock_skew_ms(self, force: bool = False) -> int:
        now_m = time.monotonic()
        if not force and self._clock_skew_ts > 0 and (now_m - self._clock_skew_ts) < 300.0:
            return self._clock_skew_ms
        ctx = ssl.create_default_context()
        for url in ("https://www.cloudflare.com/cdn-cgi/trace", "https://1.1.1.1/cdn-cgi/trace"):
            try:
                t0 = time.time() * 1000.0
                req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 Guardline/3.4", "Cache-Control": "no-cache"})
                with urllib.request.urlopen(req, timeout=3.5, context=ctx) as r:
                    body = r.read(4096).decode("utf-8", "replace")
                t1 = time.time() * 1000.0
                m = re.search(r"^ts=([\d.]+)", body, re.M)
                if m:
                    srv_ms = float(m.group(1)) * 1000.0
                    self._clock_skew_ms = int(round((t0 + t1) / 2.0 - srv_ms))
                    self._clock_skew_ts = now_m
                    return self._clock_skew_ms
            except Exception:
                pass
        return self._clock_skew_ms

    def _probe_exit_tcp_os(self, force: bool = False) -> str:
        ex = self._machine_exit_cache or {}
        cur_ip = str(ex.get("ip") or "") if isinstance(ex, dict) else ""
        cur_cc = str(ex.get("country") or "").upper() if isinstance(ex, dict) else ""
        if cur_cc == "CN":
            self._exit_tcp_os = ""
            return ""
        now_m = time.monotonic()
        if (
            not force
            and self._exit_tcp_os_ts > 0
            and ((cur_ip and self._exit_tcp_os_ip == cur_ip) or (now_m - self._exit_tcp_os_ts < 300.0))
        ):
            return self._exit_tcp_os
        try:
            ctx = ssl.create_default_context()
            req = urllib.request.Request(
                "https://tcp.chaip.app/api/tcpip",
                headers={"User-Agent": "Mozilla/5.0 Guardline/3.4", "Cache-Control": "no-cache"},
            )
            with urllib.request.urlopen(req, timeout=4.0, context=ctx) as r:
                data = json.loads(r.read(16384).decode("utf-8", "replace"))
            raw_os = str(data.get("tcpip_os") or "").strip()
            low = raw_os.lower()
            norm = ""
            if any(k in low for k in ("linux", "chromium", "chrome", "android", "unix", "bsd")):
                norm = "Linux"
            elif "win" in low:
                norm = "Windows"
            elif "mac" in low or "ios" in low:
                norm = "Mac OS"
            self._exit_tcp_os = norm
            self._exit_tcp_os_ip = cur_ip or str(data.get("ip") or "")
            self._exit_tcp_os_ts = now_m
        except Exception:
            pass
        return self._exit_tcp_os

    def _effective_tcp_os(self, enabled: bool, exit_cc: str) -> str:
        if not enabled or exit_cc == "CN" or not self._exit_tcp_os:
            return ""
        host_os = "Mac OS" if IS_MAC else ("Windows" if IS_WIN else "Linux")
        return self._exit_tcp_os if self._exit_tcp_os != host_os else ""

    # -------------------------------------------------- AI 虚拟定位（跟随出口 IP 城市坐标 / 热门城市 / 自定义经纬度 / 阻断物理定位）
    def get_virtual_geo_config(self) -> dict:
        mode = "auto"
        custom_doc: dict = {}
        try:
            with self._db() as con:
                r_m = con.execute("SELECT v FROM meta WHERE k='ai_geo_mode'").fetchone()
                if r_m and str(r_m["v"]).strip() in ("auto", "custom", "block", "off"):
                    mode = str(r_m["v"]).strip()
                r_c = con.execute("SELECT v FROM meta WHERE k='ai_geo_custom'").fetchone()
                if r_c and r_c["v"]:
                    d = json.loads(str(r_c["v"]))
                    if isinstance(d, dict):
                        custom_doc = d
        except Exception:
            pass
        return {
            "mode": mode,
            "preset_id": str(custom_doc.get("preset_id") or ""),
            "lat": float(custom_doc["lat"]) if custom_doc.get("lat") is not None else None,
            "lon": float(custom_doc["lon"]) if custom_doc.get("lon") is not None else None,
            "accuracy": float(custom_doc.get("accuracy") if custom_doc.get("accuracy") is not None else 21.5),
            "city": str(custom_doc.get("city") or ""),
            "locked_country": str(custom_doc.get("locked_country") or "").upper(),
            "auto_follow_country": bool(custom_doc.get("auto_follow_country", True)),
            "presets": GEO_CITY_PRESETS,
        }

    def _resolve_virtual_geo(self, tz_hint: str = "", country_hint: str = "", label_hint: str = "") -> dict:
        cfg = self.get_virtual_geo_config()
        mode = cfg["mode"]
        ex = self._machine_exit_cache if isinstance(self._machine_exit_cache, dict) else {}
        ex_cc = str(ex.get("country") or "").strip().upper()
        hint_cc = (country_hint or "").strip().upper()
        cc = hint_cc if (len(hint_cc) == 2 and hint_cc != "CN") else (ex_cc if (len(ex_cc) == 2 and ex_cc != "CN") else "")
        tz = normalize_iana_tz(tz_hint) or tz_hint or str(ex.get("timezone") or "")

        if mode == "custom" and (cfg.get("lat") is None or cfg.get("lon") is None):
            mode = "auto"
        if mode == "custom":
            locked_cc = cfg.get("locked_country") or cc
            country_mismatch = bool(ex_cc and ex_cc != "CN" and locked_cc and ex_cc != locked_cc)
            return {
                "mode": "custom",
                "custom": True,
                "preset_id": cfg["preset_id"],
                "lat": round(max(-90.0, min(90.0, float(cfg["lat"]))), 6),
                "lon": round(max(-180.0, min(180.0, float(cfg["lon"]))), 6),
                "accuracy": round(max(3.0, min(500.0, float(cfg["accuracy"]))), 1),
                "city": cfg["city"] or "自定义位置",
                "country": locked_cc,
                "exit_country": ex_cc,
                "country_mismatch": country_mismatch,
                "source": "custom",
            }

        # Auto / block / off: when no overseas exit IP is active (CN direct or unprobed/offline) and no manual overseas region was chosen,
        # never fabricate a hardcoded foreign country coordinate!
        if not cc:
            status_lbl = "国内网络 · 保持不变" if ex_cc == "CN" else "正在识别出口地区…"
            return {
                "mode": mode,
                "custom": False,
                "preset_id": "",
                "lat": None,
                "lon": None,
                "accuracy": 21.8,
                "city": status_lbl,
                "country": ex_cc,
                "source": "passthrough",
            }

        # Prefer real exit IP lat/lon when overseas exit matches target country
        ex_lat = ex.get("lat")
        ex_lon = ex.get("lon")
        if (
            isinstance(ex_lat, (int, float))
            and isinstance(ex_lon, (int, float))
            and ex_cc
            and ex_cc != "CN"
            and (not hint_cc or hint_cc == ex_cc)
        ):
            city_parts = [str(ex.get("city") or "").strip(), str(ex.get("region_name") or "").strip(), ex_cc]
            city_lbl = ", ".join([p for i, p in enumerate(city_parts) if p and p not in city_parts[:i]]) or label_hint or ex_cc
            return {
                "mode": mode,
                "custom": False,
                "preset_id": "",
                "lat": round(float(ex_lat), 6),
                "lon": round(float(ex_lon), 6),
                "accuracy": 21.8,
                "city": city_lbl,
                "country": ex_cc,
                "source": "exit_ip" if mode == "auto" else mode,
            }

        tup = IANA_GEO_COORDS.get(tz) or IANA_GEO_COORDS.get(tz_hint)
        if tup:
            base_lat, base_lon, city_en = tup
            city_lbl = label_hint or f"{city_en}, {cc}"
        else:
            # Match any preset in that country, or fallback to capital/timezone coordinate
            by_cc = next((p for p in GEO_CITY_PRESETS if str(p.get("country") or "").upper() == cc), None)
            if by_cc:
                base_lat, base_lon = float(by_cc["lat"]), float(by_cc["lon"])
                city_lbl = label_hint or str(by_cc["label"])
            else:
                base_lat, base_lon = 0.0, 0.0
                city_lbl = label_hint or cc
        return {
            "mode": mode,
            "custom": False,
            "preset_id": "",
            "lat": round(float(base_lat), 6),
            "lon": round(float(base_lon), 6),
            "accuracy": 22.4,
            "city": city_lbl,
            "country": cc,
            "source": "region_city" if mode == "auto" else mode,
        }

    def set_virtual_geo_config(
        self,
        mode: str = "auto",
        lat: float | None = None,
        lon: float | None = None,
        accuracy: float | None = None,
        city: str = "",
        preset_id: str = "",
        auto_follow_country: bool | None = None,
    ) -> dict:
        m = str(mode or "auto").strip().lower()
        if m not in ("auto", "custom", "block", "off"):
            return {"ok": False, "error": f"不支持该方式：{m}"}
        cur = self.get_virtual_geo_config()
        pid = str(preset_id or "").strip()
        ex_cc = str((self._machine_exit_cache or {}).get("country") or "").strip().upper()
        locked_cc = str(cur.get("locked_country") or "").strip().upper()
        if pid:
            norm_pid = pid.replace("_", "-").lower()
            _alias_map = {"us-sf": "us-sfo", "us-sj": "us-sjc", "us-la": "us-lax"}
            norm_pid = _alias_map.get(norm_pid, norm_pid)
            matched = next((p for p in GEO_CITY_PRESETS if str(p["id"]).replace("_", "-").lower() == norm_pid), None)
            if matched:
                m = "custom"
                pid = str(matched["id"])
                lat = float(matched["lat"])
                lon = float(matched["lon"])
                accuracy = float(matched.get("accuracy") or 21.5)
                city = str(matched["label"])
                locked_cc = str(matched.get("country") or "").strip().upper()
            elif m == "custom" and ex_cc and ex_cc != "CN":
                locked_cc = ex_cc
        elif m == "custom":
            if ex_cc and ex_cc != "CN":
                locked_cc = ex_cc
        def _num(v, dflt):
            if v is None or (isinstance(v, str) and not v.strip()):
                return dflt
            f = float(v)
            if f != f or f in (float("inf"), float("-inf")):
                raise ValueError(v)
            return f
        try:
            eff_lat = _num(lat, cur["lat"])
            eff_lon = _num(lon, cur["lon"])
            eff_acc = _num(accuracy, cur["accuracy"])
        except (TypeError, ValueError):
            return {"ok": False, "error": "经纬度需为数字，例如 35.68 与 139.69。"}
        if m != "custom" and (eff_lat is None or eff_lon is None):
            # 还没选过城市：只记模式，不编造坐标
            with self._db() as con:
                con.execute("INSERT OR REPLACE INTO meta(k,v) VALUES('ai_geo_mode',?)", (m,))
            return self._after_virtual_geo_saved(m)
        if eff_lat is None or eff_lon is None:
            return {"ok": False, "error": "请选择城市或填写经纬度。"}
        if not (-90.0 <= eff_lat <= 90.0) or not (-180.0 <= eff_lon <= 180.0):
            return {"ok": False, "error": "经纬度无效：纬度 -90 至 90，经度 -180 至 180。"}
        eff_acc = max(3.0, min(500.0, eff_acc))
        same_spot = cur["lat"] == round(eff_lat, 6) and cur["lon"] == round(eff_lon, 6)
        eff_city = (city or "").strip() or (cur["city"] if same_spot else "") or f"{eff_lat:.4f}, {eff_lon:.4f}"
        eff_afc = bool(cur.get("auto_follow_country", True)) if auto_follow_country is None else bool(auto_follow_country)
        custom_doc = {
            "preset_id": pid,
            "lat": round(eff_lat, 6),
            "lon": round(eff_lon, 6),
            "accuracy": round(eff_acc, 1),
            "city": eff_city,
            "locked_country": locked_cc,
            "auto_follow_country": eff_afc,
        }
        with self._db() as con:
            con.execute("INSERT OR REPLACE INTO meta(k,v) VALUES('ai_geo_mode',?)", (m,))
            con.execute("INSERT OR REPLACE INTO meta(k,v) VALUES('ai_geo_custom',?)", (json.dumps(custom_doc, ensure_ascii=False),))
        return self._after_virtual_geo_saved(m)

    def _after_virtual_geo_saved(self, m: str) -> dict:
        self._ai_cdp_applied.clear()
        self._on_exit_region_updated()
        try:
            payload = self._build_region_sync_payload()
            self._sync_external_chrome_prefs(bool(payload.get("effEnabled")), str(payload.get("locale") or "en-US"), only_when_closed=True)
        except Exception:
            pass
        p_now = self._build_region_sync_payload()
        resolved = self._resolve_virtual_geo(
            str(p_now.get("tz") or "") if p_now.get("detected") else "",
            str(p_now.get("country") or "") if p_now.get("detected") else "",
            str(p_now.get("label") or "") if p_now.get("detected") else "",
        )
        auto_coord_txt = f" ({resolved['lat']:.4f}, {resolved['lon']:.4f})" if isinstance(resolved.get("lat"), (int, float)) else ""
        msg_map = {
            "auto": f"位置会自动跟随出口：{resolved['city']}{auto_coord_txt}",
            "custom": f"位置已固定为：{resolved['city']}",
            "block": "已设为拒绝所有网站的位置请求。",
            "off": "位置保护已关闭。",
        }
        return {
            "ok": True,
            "config": self.get_virtual_geo_config(),
            "resolved": resolved,
            "message": msg_map.get(m, "位置保护已更新"),
        }

    def virtual_geo_status(self) -> dict:
        if self._machine_exit_ts <= 0.0 and not os.environ.get("PANEL_PAGE"):
            try:
                self._probe_exit_geo(force=False)
                self._on_exit_region_updated()
            except Exception:
                pass
        p = self._build_region_sync_payload()
        det = bool(p.get("detected"))
        return {
            "ok": True,
            "config": self.get_virtual_geo_config(),
            "resolved": self._resolve_virtual_geo(
                str(p.get("tz") or "") if det else "",
                str(p.get("country") or "") if det else "",
                str(p.get("label") or "") if det else "",
            ),
        }

    def shutdown_cleanup(self) -> None:
        """面板退出时清理进程级会话状态（macOS launchctl 环境变量与互斥状态），确保『面板在即生效·退出自动恢复』。"""
        self._closing.set()
        self._ip_tz_wake_evt.set()
        self._ai_cdp_wake_evt.set()
        try:
            self._update_region_sync_mutex(False)
        except Exception:
            pass
        if IS_MAC and not os.environ.get("PANEL_PAGE"):
            try:
                for ev_k in ("TZ", "GL_VIRTUAL_LAT", "GL_VIRTUAL_LON", "GL_VIRTUAL_CITY"):
                    subprocess.run(["launchctl", "unsetenv", ev_k], capture_output=True, timeout=2)
            except Exception:
                pass

    def _build_region_sync_payload(self) -> dict:
        enabled = self._is_ip_tz_sync_enabled()
        eff_preset = self._get_kr_ext_preset_id()
        mode, reg = self._resolve_ext_preset(eff_preset)
        detected = bool(reg.get("detected", True))
        ex = self._machine_exit_cache or {}
        exit_cc = str(ex.get("country") or "").upper() if isinstance(ex, dict) else ""
        is_cn = (exit_cc == "CN" and mode == "auto")
        eff_enabled = bool(enabled and (mode == "manual" or (detected and not is_cn)))
        skew = int(self._clock_skew_ms) if eff_enabled else 0
        corr = -skew if (eff_enabled and abs(skew) >= 1500) else 0
        vgeo = self._resolve_virtual_geo(
            reg["tz"] if detected else "",
            reg["country"] if detected else "",
            reg["label"] if detected else "",
        )
        return {
            "ok": True,
            "enabled": enabled,
            "effEnabled": eff_enabled,
            "detected": detected,
            "seq": self._region_sync_seq,
            "mode": mode,
            "regionId": reg["id"],
            "country": reg["country"],
            "label": reg["label"],
            "tz": reg["tz"],
            "locale": reg["locale"],
            "langs": reg["langs"],
            "acceptLang": reg["acceptLang"],
            "tcpOs": "",
            "rawTcpOs": self._exit_tcp_os,
            "exitCountry": exit_cc,
            "skewMs": skew,
            "correctionMs": corr,
            "geoMode": vgeo["mode"],
            "geoCustom": vgeo["custom"],
            "geoLat": vgeo["lat"],
            "geoLon": vgeo["lon"],
            "geoAccuracy": vgeo["accuracy"],
            "geoCity": vgeo["city"],
            "geoSource": vgeo["source"],
            "geoCountryMismatch": bool(vgeo.get("country_mismatch", False)),
            "checkedAt": int(time.time() * 1000),
        }

    def _region_payload_for_apps(self) -> dict:
        """给浏览器插件和桌面软件用：断网查不到出口时先接着用上一次的，别把电脑真实的时区露出去（界面照样显示“检测中”）。"""
        p = self._build_region_sync_payload()
        if p["effEnabled"] and p["mode"] == "auto":
            self._held_region = dict(p)
        elif p["enabled"] and p["mode"] == "auto" and not p["detected"] and not p["exitCountry"] and self._held_region:
            return dict(self._held_region, seq=p["seq"], checkedAt=p["checkedAt"])
        return p

    def _update_region_sync_mutex(self, active: bool):
        if not IS_WIN:
            return
        mtx_name = os.environ.get("GL_REGION_SYNC_MUTEX", "").strip() or r"Local\GuardlineRegionSyncActive"
        if os.environ.get("PANEL_PAGE") and not os.environ.get("GL_REGION_SYNC_MUTEX"):
            return
        with self._sync_mutex_lock:
            if active:
                if not self._sync_mutex_handle:
                    h = _k32.CreateMutexW(None, False, mtx_name)
                    if h:
                        self._sync_mutex_handle = h
            else:
                if self._sync_mutex_handle:
                    try:
                        _k32.CloseHandle(self._sync_mutex_handle)
                    except Exception:
                        pass
                    self._sync_mutex_handle = None

    def _sync_exit_region_env_file(self):
        try:
            payload = self._region_payload_for_apps()
            app_root = ISOLATION_DIR.parent
            env_path = app_root / "exit_region_env.json"
            app_root.mkdir(parents=True, exist_ok=True)
            vgeo_custom = bool(payload.get("geoCustom")) and payload.get("geoMode") == "custom"
            eff_enabled = bool(payload.get("effEnabled"))
            host_tz = current_iana_timezone() or "UTC"
            tz_iana = str(payload.get("tz") or host_tz) if eff_enabled else host_tz
            win_tz = _IANA_TO_WIN.get(tz_iana) or _IANA_TO_WIN.get(normalize_iana_tz(tz_iana)) or raw_windows_timezone() or tz_iana
            doc = {
                "enabled": eff_enabled,
                "detected": bool(payload.get("detected", False)),
                "tz": tz_iana,
                "win_tz": win_tz,
                "locale": payload["locale"] if eff_enabled else (win_locale() or "zh-CN").replace("_", "-"),
                "country": payload["country"] if eff_enabled else str(payload.get("exitCountry") or ""),
                "label": payload["label"],
                "geo": {
                    "mode": payload.get("geoMode", "auto"),
                    "custom": vgeo_custom,
                    "lat": payload.get("geoLat") if (eff_enabled or vgeo_custom) else None,
                    "lon": payload.get("geoLon") if (eff_enabled or vgeo_custom) else None,
                    "accuracy": payload.get("geoAccuracy"),
                    "city": payload.get("geoCity", ""),
                },
                "updated_at": int(time.time()),
            }
            tmp_p = env_path.with_suffix(".json.gltmp")
            tmp_p.write_text(json.dumps(doc, ensure_ascii=False, indent=2), encoding="utf-8")
            os.replace(tmp_p, env_path)
            self._update_region_sync_mutex(eff_enabled)
            if IS_MAC and not os.environ.get("PANEL_PAGE"):
                try:
                    if eff_enabled:
                        subprocess.run(["launchctl", "setenv", "TZ", tz_iana], capture_output=True, timeout=2)
                    else:
                        subprocess.run(["launchctl", "unsetenv", "TZ"], capture_output=True, timeout=2)
                    if (eff_enabled or vgeo_custom) and payload.get("geoMode") in ("auto", "custom") and payload.get("geoLat") is not None:
                        subprocess.run(["launchctl", "setenv", "GL_VIRTUAL_LAT", str(payload["geoLat"])], capture_output=True, timeout=2)
                        subprocess.run(["launchctl", "setenv", "GL_VIRTUAL_LON", str(payload["geoLon"])], capture_output=True, timeout=2)
                        subprocess.run(["launchctl", "setenv", "GL_VIRTUAL_CITY", str(payload.get("geoCity") or "")], capture_output=True, timeout=2)
                    else:
                        for ev_k in ("GL_VIRTUAL_LAT", "GL_VIRTUAL_LON", "GL_VIRTUAL_CITY"):
                            subprocess.run(["launchctl", "unsetenv", ev_k], capture_output=True, timeout=2)
                except Exception:
                    pass
        except Exception:
            pass

    def _local_net_fingerprint(self) -> str:
        """零网络开销读取本机系统代理与默认出口网卡地址，2 秒内感知任何代理软件开关或网卡切换。"""
        px = ""
        try:
            px = "|".join(f"{k}={v}" for k, v in sorted((urllib.request.getproxies() or {}).items()))
        except Exception:
            pass
        core_sig = ""
        try:
            if callable(self._local_proxy_fn):
                lp = self._local_proxy_fn() or {}
                core_sig = f"{lp.get('running')}:{lp.get('mode')}:{lp.get('mixed_port')}:{lp.get('selected')}"
        except Exception:
            pass
        route_ip = ""
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                s.connect(("1.1.1.1", 53))
                route_ip = s.getsockname()[0]
            finally:
                s.close()
        except Exception:
            pass
        return f"{px}||{core_sig}||{route_ip}"

    def _on_exit_region_updated(self):
        self._region_sync_seq += 1
        self._sync_exit_region_env_file()
        try:
            self._ensure_kr_ext_staged()
        except Exception:
            pass
        try:
            self._ensure_gecko_kr_ext_staged()
            self._sync_shared_browser_engine_json()
        except Exception:
            pass
        try:
            payload = self._region_payload_for_apps()
            if payload.get("detected") and payload.get("country") and payload.get("country") != "CN":
                slot_dir, _, _ = self._active_browser_slot()
                scfg_p = slot_dir / "config.json"
                scfg = _read_json_safe(scfg_p) or self._default_browser_cfg()
                if self._get_kr_ext_preset_id() == "auto":
                    scfg["timezone"] = payload["tz"]
                    scfg["language"] = payload["locale"]
                    scfg["country"] = payload["country"]
                    scfg["region_label"] = payload["label"]
                    scfg["follow_machine"] = False
                    slot_dir.mkdir(parents=True, exist_ok=True)
                    _write_file_safe(scfg_p, json.dumps(scfg, ensure_ascii=False, indent=2))
                    if payload.get("effEnabled"):
                        self._write_gecko_env(payload["tz"], payload["locale"])
            self._sync_external_chrome_prefs(bool(payload.get("effEnabled")), str(payload.get("locale") or "en-US"), only_when_closed=True)
        except Exception:
            pass
        self._ai_cdp_wake_evt.set()
        if callable(self._on_region_change_fn):
            try:
                threading.Thread(target=self._on_region_change_fn, daemon=True).start()
            except Exception:
                pass

    def notify_exit_may_have_changed(self):
        self._exit_fail_m = -1e9
        self._ip_tz_wake_evt.set()

    def _ip_tz_watch_loop(self):
        last_probe_m = 0.0
        while not self._closing.is_set():
            woke = self._ip_tz_wake_evt.wait(2.0)
            self._ip_tz_wake_evt.clear()
            if self._closing.is_set():
                return
            now_m = time.monotonic()
            net_fp = self._local_net_fingerprint()
            fp_changed = bool(self._last_net_fp and net_fp != self._last_net_fp)
            self._last_net_fp = net_fp
            if not woke and not fp_changed:
                interval = 12.0 if self._is_ip_tz_sync_enabled() else 25.0
                if self._machine_exit_cache is None and now_m - self._region_checked_m < 600.0:
                    interval = 4.0  # 刚断网时多看几次，网一恢复就马上接着保护
                if (now_m - last_probe_m) < interval:
                    continue
            if (woke or fp_changed) and self._closing.wait(0.55):
                return
            last_probe_m = time.monotonic()
            self._check_exit_region_now()

    def _apply_exit_if_changed(self, ex: dict):
        reg = (ex.get("region") or {}) if isinstance(ex, dict) else {}
        vgeo_m = self.get_virtual_geo_config().get("mode", "auto")
        sig = (
            f"{ex.get('ip')}|{ex.get('country')}|{ex.get('timezone')}|"
            f"{ex.get('city')}|{ex.get('lat')}|{ex.get('lon')}|"
            f"{reg.get('id')}|{vgeo_m}|{self._exit_tcp_os}|{self._clock_skew_ms // 60000}"
        )
        if sig != self._last_watched_sig:
            self._last_watched_sig = sig
            self._on_exit_region_updated()

    def _check_exit_region_now(self):
        """查一次真实出口；和上次不一样就马上更新所有浏览器要用的时区和语言。"""
        with self._region_check_lock:
            try:
                ex = self._probe_exit_geo(force=True)
                if not self._last_watched_sig.startswith(f"{ex.get('ip')}|{ex.get('country')}|{ex.get('timezone')}|"):
                    self._apply_exit_if_changed(ex)
                self._region_checked_m = time.monotonic()
                if self._is_ip_tz_sync_enabled():
                    self._probe_clock_skew_ms(force=False)
                    self._probe_exit_tcp_os(force=False)
                self._apply_exit_if_changed(ex)
            except Exception:
                pass

    def _refresh_region_before_launch(self, wait_s: float = 2.0):
        """刚换过节点就打开浏览器时，先确认一次出口，别沿用上一个国家的时区和语言。"""
        if os.environ.get("PANEL_PAGE") or not self._is_ip_tz_sync_enabled() or self._get_kr_ext_preset_id() != "auto":
            return
        t0 = time.monotonic()
        if t0 - self._region_checked_m < 1.5:
            return
        threading.Thread(target=self._check_exit_region_now, daemon=True).start()
        while self._region_checked_m < t0 and time.monotonic() - t0 < wait_s:
            time.sleep(0.03)

    def _start_region_sync_server(self):
        forced_port = int(os.environ.get("PANEL_REGION_SYNC_PORT", "0") or "0")
        if os.environ.get("PANEL_PAGE") and forced_port <= 0:
            return
        hub = self

        class _RegionSyncHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def _reply_json(self, code: int, obj: dict):
                body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                u = self.path.split("?", 1)[0]
                if u == "/gl-region-sync":
                    self._reply_json(200, hub._region_payload_for_apps())
                    return
                self._reply_json(404, {"ok": False})

            def do_POST(self):
                u = self.path.split("?", 1)[0]
                if u == "/gl-region-toggle":
                    origin = (self.headers.get("Origin") or "").strip()
                    allow_test = forced_port > 0 and self.headers.get("X-GL-Test") == "1"
                    if origin != f"chrome-extension://{KR_EXT_ID}" and not allow_test:
                        self._reply_json(403, {"ok": False, "error": "forbidden"})
                        return
                    try:
                        n = int(self.headers.get("Content-Length") or "0")
                        raw = self.rfile.read(min(max(n, 0), 4096)).decode("utf-8", "replace")
                        req = json.loads(raw) if raw else {}
                        hub.set_ip_tz_sync(bool(req.get("enabled", False)))
                        self._reply_json(200, hub._region_payload_for_apps())
                    except Exception as e:
                        self._reply_json(400, {"ok": False, "error": plain_err(e)})
                    return
                self._reply_json(404, {"ok": False})

        cand_ports = [forced_port] if forced_port > 0 else [47921, 47922, 47923]
        for port in cand_ports:
            try:
                srv = QuietServer(("127.0.0.1", port), _RegionSyncHandler)
                self._region_sync_srv = srv
                self._region_sync_port = srv.server_address[1]
                threading.Thread(target=srv.serve_forever, daemon=True, name="gl-region-sync-srv").start()
                break
            except OSError:
                continue

    def ip_tz_sync_status(self) -> dict:
        p = self._build_region_sync_payload()
        p["port"] = self._region_sync_port
        return p

    _AI_DESKTOP_PORTS = (
        ("claude.exe", 0),
        ("cursor.exe", 47932),
        ("devin.exe", 47933),
        ("opencode.exe", 47934),
        ("grok bot.exe", 47935),
        ("windsurf.exe", 47936),
        ("chatgpt.exe", 47937),
        ("perplexity.exe", 47938),
        ("poe.exe", 47938),
        ("chrome.exe", 0),
        ("msedge.exe", 0),
        ("brave.exe", 0),
    )

    _ai_stage_ok: dict = {}  # 已放好并授权过的文件（大小、修改时间）

    def _ensure_ai_launcher_staged(self) -> Path | None:
        if not IS_WIN:
            return None
        ISOLATION_DIR.mkdir(parents=True, exist_ok=True)
        for fname in ("GuardlineTzHook.dll", "GuardlineAiLauncher.exe"):
            cands = [
                HERE / fname,
                HERE.parent / fname,
                Path(sys.executable).resolve().parent / fname,
                Path(sys.executable).resolve().parent / "_internal" / fname,
            ]
            src_f = next((p for p in cands if p.is_file()), None)
            dst_f = ISOLATION_DIR / fname
            if src_f:
                try:
                    # 每几秒就会来检查一次：文件没变过就不再读整个文件、不再开 icacls
                    st_s, st_d = src_f.stat(), dst_f.stat() if dst_f.is_file() else None
                    if st_d and self._ai_stage_ok.get(fname) == (st_s.st_size, st_s.st_mtime_ns, st_d.st_size, st_d.st_mtime_ns):
                        continue
                    if not dst_f.is_file() or dst_f.stat().st_size != src_f.stat().st_size or dst_f.read_bytes() != src_f.read_bytes():
                        tmp = dst_f.with_suffix(dst_f.suffix + ".gltmp")
                        shutil.copy2(src_f, tmp)
                        os.replace(tmp, dst_f)
                    if fname == "GuardlineTzHook.dll" and dst_f.is_file():
                        subprocess.run(
                            ["icacls", str(dst_f), "/grant", "*S-1-15-2-1:(RX)"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            creationflags=0x08000000, timeout=4, check=False,
                        )
                    st_d = dst_f.stat()
                    self._ai_stage_ok[fname] = (st_s.st_size, st_s.st_mtime_ns, st_d.st_size, st_d.st_mtime_ns)
                except Exception:
                    pass
        dst = ISOLATION_DIR / "GuardlineAiLauncher.exe"
        if dst.is_file():
            return dst
        cands_exe = [
            HERE / "GuardlineAiLauncher.exe",
            HERE.parent / "GuardlineAiLauncher.exe",
            Path(sys.executable).resolve().parent / "GuardlineAiLauncher.exe",
            Path(sys.executable).resolve().parent / "_internal" / "GuardlineAiLauncher.exe",
        ]
        return next((p for p in cands_exe if p.is_file()), None)

    def _sync_ai_desktop_shortcuts(self, enabled: bool) -> list[str]:
        """开启时通过零弹窗原生启动器为海外 AI 桌面客户端注入出口 IP 时区 (TZ) 与回环同步端口；关闭时 100% 还原原始快捷方式。"""
        test_dir = os.environ.get("PANEL_TEST_SHORTCUT_DIR", "").strip()
        if not IS_WIN or ((os.environ.get("PANEL_PAGE") or os.environ.get("PANEL_REGION_SYNC_PORT")) and not test_dir):
            return []
        launcher = self._ensure_ai_launcher_staged()
        if enabled and not launcher:
            return []
        bkp_file = (Path(test_dir) / "ai_shortcut_backups.json") if test_dir else (ISOLATION_DIR / "ai_shortcut_backups.json")
        bkp_file.parent.mkdir(parents=True, exist_ok=True)
        port_map = dict(self._AI_DESKTOP_PORTS)
        roots_expr = (
            f"@({json.dumps(test_dir)})"
            if test_dir
            else "@([Environment]::GetFolderPath('Desktop'), [Environment]::GetFolderPath('CommonDesktopDirectory'), [Environment]::GetFolderPath('Programs'), [Environment]::GetFolderPath('CommonPrograms'), \"$env:APPDATA\\Microsoft\\Internet Explorer\\Quick Launch\\User Pinned\\TaskBar\")"
        )
        ps_script = (
            "$ErrorActionPreference='SilentlyContinue'\n"
            f"$bkpPath='{str(bkp_file).replace(chr(39), chr(39)*2)}'\n"
            f"$launcherPath='{str(launcher or '').replace(chr(39), chr(39)*2)}'\n"
            f"$en={'$true' if enabled else '$false'}\n"
            f"$pm = ConvertFrom-Json '{json.dumps(port_map)}'\n"
            "$bkp = @{}\n"
            "if (Test-Path $bkpPath) {\n"
            "  try {\n"
            "    $rawObj = ConvertFrom-Json (Get-Content -Raw -Encoding UTF8 $bkpPath)\n"
            "    foreach ($pr in $rawObj.PSObject.Properties) { $bkp[$pr.Name] = $pr.Value }\n"
            "  } catch {}\n"
            "}\n"
            "$sh = New-Object -ComObject WScript.Shell\n"
            f"$roots = {roots_expr}\n"
            "$lnks = @()\n"
            "foreach ($r in $roots) { if ($r -and (Test-Path $r)) { $lnks += Get-ChildItem -Path $r -Filter *.lnk -Recurse -ErrorAction SilentlyContinue } }\n"
            "$touched = @()\n"
            "if ($en) {\n"
            "  foreach ($f in $lnks) {\n"
            "    try {\n"
            "      $s = $sh.CreateShortcut($f.FullName)\n"
            "      $tp = [string]$s.TargetPath\n"
            "      if (-not $tp) { continue }\n"
            "      $leaf = ([IO.Path]::GetFileName($tp)).ToLower()\n"
            "      $curArgs = [string]$s.Arguments\n"
            "      if ($leaf -eq 'guardlineailauncher.exe') {\n"
            "        $changed = $false\n"
            "        if ($curArgs -match '^--gl-target=\"([^\"]+)\"\\s+--gl-port=(\\d+)(.*)$') {\n"
            "          $innerTp = $Matches[1]\n"
            "          $innerLeaf = ([IO.Path]::GetFileName($innerTp)).ToLower()\n"
            "          $innerProp = $pm.PSObject.Properties[$innerLeaf]\n"
            "          if (-not $innerProp) {\n"
            "            $ent = $bkp[$f.FullName]\n"
            "            if ($ent -and $ent.target) {\n"
            "              $s.TargetPath = [string]$ent.target\n"
            "              $s.Arguments = ([string]$ent.args -replace '\\s*--remote-debugging-port=(?:0|4793\\d)\\b','').Trim()\n"
            "              if ($null -ne $ent.dir -and $ent.dir) { $s.WorkingDirectory = [string]$ent.dir }\n"
            "              if ($null -ne $ent.icon) { $s.IconLocation = [string]$ent.icon }\n"
            "            } else {\n"
            "              $s.TargetPath = $innerTp\n"
            "              $s.Arguments = ($Matches[3] -replace '\\s*--remote-debugging-port=(?:0|4793\\d)\\b','').Trim()\n"
            "              $s.WorkingDirectory = (Split-Path -Parent $innerTp)\n"
            "            }\n"
            "            $s.Save()\n"
            "            [void]$bkp.Remove($f.FullName)\n"
            "            continue\n"
            "          }\n"
            "          if ($s.TargetPath -ne $launcherPath -and $launcherPath) { $s.TargetPath = $launcherPath; $changed = $true }\n"
            "          $wantPort = [int]$innerProp.Value\n"
            "          if ([int]$Matches[2] -ne $wantPort) {\n"
            "            $s.Arguments = ('--gl-target=\"' + $innerTp + '\" --gl-port=' + $wantPort + $Matches[3])\n"
            "            $changed = $true\n"
            "          }\n"
            "          if (-not $s.WorkingDirectory -or ([string]$s.WorkingDirectory).ToLower().EndsWith('\\routerpanel\\isolation')) {\n"
            "            $s.WorkingDirectory = (Split-Path -Parent $innerTp)\n"
            "            $changed = $true\n"
            "          }\n"
            "        }\n"
            "        if ($changed) { $s.Save() }\n"
            "        $touched += [IO.Path]::GetFileNameWithoutExtension($f.Name)\n"
            "        continue\n"
            "      }\n"
            "      if ($leaf -eq 'claude.exe' -and $tp.ToLower().Contains('\\.local\\bin\\')) { continue }\n"
            "      if ($leaf -eq 'chrome.exe' -and $tp.ToLower().Contains('\\windowsbrowser\\')) { continue }\n"
            "      $prop = $pm.PSObject.Properties[$leaf]\n"
            "      if (-not $prop) { continue }\n"
            "      $port = [int]$prop.Value\n"
            "      $cleanOrig = ($curArgs -replace '\\s*--remote-debugging-port=(?:0|4793\\d)\\b','').Trim()\n"
            "      $origIcon = [string]$s.IconLocation\n"
            "      $origDir = [string]$s.WorkingDirectory\n"
            "      if (-not $bkp.ContainsKey($f.FullName)) {\n"
            "        $bkp[$f.FullName] = [PSCustomObject]@{ target=$tp; args=$cleanOrig; dir=$origDir; icon=$origIcon }\n"
            "      }\n"
            "      if (-not $origIcon -or $origIcon -eq ',0') { $s.IconLocation = ($tp + ',0') }\n"
            "      $s.TargetPath = $launcherPath\n"
            "      $s.WorkingDirectory = $(if ($origDir) { $origDir } else { Split-Path -Parent $tp })\n"
            "      $s.Arguments = ('--gl-target=\"' + $tp + '\" --gl-port=' + $port + ($(if ($cleanOrig) { ' ' + $cleanOrig } else { '' }))).Trim()\n"
            "      $s.Save()\n"
            "      $touched += [IO.Path]::GetFileNameWithoutExtension($f.Name)\n"
            "    } catch {}\n"
            "  }\n"
            "} else {\n"
            "  foreach ($k in @($bkp.Keys)) {\n"
            "    try {\n"
            "      if (Test-Path $k) {\n"
            "        $s = $sh.CreateShortcut($k)\n"
            "        $ent = $bkp[$k]\n"
            "        if ($ent -is [string]) {\n"
            "          $s.Arguments = [string]$ent\n"
            "        } elseif ($ent.target) {\n"
            "          $s.TargetPath = [string]$ent.target\n"
            "          $s.Arguments = [string]$ent.args\n"
            "          if ($null -ne $ent.dir) { $s.WorkingDirectory = [string]$ent.dir }\n"
            "          if ($null -ne $ent.icon) { $s.IconLocation = [string]$ent.icon }\n"
            "        }\n"
            "        $s.Save()\n"
            "      }\n"
            "      [void]$bkp.Remove($k)\n"
            "    } catch {}\n"
            "  }\n"
            "  foreach ($f in $lnks) {\n"
            "    try {\n"
            "      $s = $sh.CreateShortcut($f.FullName)\n"
            "      $tp = [string]$s.TargetPath\n"
            "      $curArgs = [string]$s.Arguments\n"
            "      if ($tp -and ([IO.Path]::GetFileName($tp)).ToLower() -eq 'guardlineailauncher.exe' -and $curArgs -match '^--gl-target=\"([^\"]+)\"(?:\\s+--gl-port=\\d+)?\\s*(.*)$') {\n"
            "        $s.TargetPath = $Matches[1]\n"
            "        $s.Arguments = ($Matches[2] -replace '\\s*--remote-debugging-port=(?:0|4793\\d)\\b','').Trim()\n"
            "        $s.Save()\n"
            "      } elseif ($curArgs -match '--remote-debugging-port=(?:0|4793\\d)\\b') {\n"
            "        $s.Arguments = ($curArgs -replace '\\s*--remote-debugging-port=(?:0|4793\\d)\\b','').Trim()\n"
            "        $s.Save()\n"
            "      }\n"
            "    } catch {}\n"
            "  }\n"
            "}\n"
            "($bkp | ConvertTo-Json -Depth 4 -Compress) | Set-Content -Path $bkpPath -Encoding UTF8\n"
            "($touched | Select-Object -Unique) -join '|'\n"
        )
        try:
            enc = base64.b64encode(ps_script.encode("utf-16-le")).decode("ascii")
            r = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-EncodedCommand", enc],
                capture_output=True, creationflags=CREATE_NO_WINDOW, timeout=10,
            )
            out = (r.stdout or b"").decode("utf-8", "replace").strip()
            return [x for x in out.split("|") if x] if out else []
        except Exception:
            return []

    @staticmethod
    def _cdp_open_conn(ws_url: str, timeout: float = 2.0):
        u = urllib.parse.urlsplit(ws_url)
        host = u.hostname or "127.0.0.1"
        if host not in ("127.0.0.1", "localhost"):
            return None
        port = u.port or 80
        path = (u.path or "/") + (f"?{u.query}" if u.query else "")
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        sock = socket.create_connection((host, port), timeout=timeout)
        try:
            sock.settimeout(timeout)
            req = (
                f"GET {path} HTTP/1.1\r\n"
                f"Host: {host}:{port}\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                f"Sec-WebSocket-Key: {key}\r\n"
                "Sec-WebSocket-Version: 13\r\n\r\n"
            )
            sock.sendall(req.encode("ascii"))
            hdr = b""
            while b"\r\n\r\n" not in hdr:
                c = sock.recv(4096)
                if not c:
                    sock.close()
                    return None
                hdr += c
            head_part, rem = hdr.split(b"\r\n\r\n", 1)
            if b" 101 " not in head_part.splitlines()[0]:
                sock.close()
                return None
            return {"sock": sock, "buf": rem, "next_id": 1, "ua": ""}
        except Exception:
            try:
                sock.close()
            except Exception:
                pass
            return None

    @staticmethod
    def _cdp_conn_call(conn: dict, method: str, params: dict | None = None, timeout: float = 2.0) -> dict:
        sock = conn["sock"]
        sock.settimeout(timeout)
        cid = int(conn["next_id"])
        conn["next_id"] = cid + 1
        data = json.dumps({"id": cid, "method": method, "params": params or {}}, ensure_ascii=False).encode("utf-8")
        mask = os.urandom(4)
        n = len(data)
        if n < 126:
            frame = bytearray([0x81, 0x80 | n])
        elif n < 65536:
            frame = bytearray([0x81, 0x80 | 126]) + struct.pack("!H", n)
        else:
            frame = bytearray([0x81, 0x80 | 127]) + struct.pack("!Q", n)
        frame.extend(mask)
        frame.extend(bytes(b ^ mask[i & 3] for i, b in enumerate(data)))
        sock.sendall(frame)

        def recv_exact(cnt: int) -> bytes:
            while len(conn["buf"]) < cnt:
                chunk = sock.recv(8192)
                if not chunk:
                    raise RuntimeError("eof")
                conn["buf"] += chunk
            res_b = conn["buf"][:cnt]
            conn["buf"] = conn["buf"][cnt:]
            return res_b

        while True:
            b0, b1 = recv_exact(2)
            op = b0 & 0x0F
            masked = bool(b1 & 0x80)
            ln = b1 & 0x7F
            if ln == 126:
                ln = struct.unpack("!H", recv_exact(2))[0]
            elif ln == 127:
                ln = struct.unpack("!Q", recv_exact(8))[0]
            mk = recv_exact(4) if masked else b""
            pl = recv_exact(ln)
            if masked:
                pl = bytes(b ^ mk[i & 3] for i, b in enumerate(pl))
            if op == 0x8:
                raise RuntimeError("closed")
            if op == 0x9:
                sock.sendall(bytes([0x8A, 0x80, 0, 0, 0, 0]))
                continue
            if op == 0x1:
                msg = json.loads(pl.decode("utf-8", "replace"))
                if msg.get("id") == cid:
                    return msg.get("result") or {}

    def _close_all_ai_cdp_conns(self):
        conns = list(self._ai_cdp_conns.values())
        self._ai_cdp_conns.clear()
        self._ai_cdp_applied.clear()
        for c in conns:
            if isinstance(c, dict) and c.get("sock"):
                try:
                    c["sock"].close()
                except Exception:
                    pass

    def _attach_tz_hook_to_running_ai_procs(self):
        """对正在运行的 MSIX / 商店版及直接启动的 AI 桌面进程（如 WindowsApps\\OpenAI.Codex\\app\\ChatGPT.exe）动态挂载 GuardlineTzHook.dll。"""
        if not IS_WIN or os.environ.get("PANEL_PAGE"):
            return
        launcher = self._ensure_ai_launcher_staged()
        if not launcher or not launcher.is_file():
            return
        attached: set[int] = getattr(self, "_hook_attached_pids", None)
        if attached is None:
            attached = set()
            self._hook_attached_pids = attached
        target_exes = {
            "chatgpt.exe", "codex.exe", "claude.exe", "cursor.exe", "windsurf.exe",
            "grok bot.exe", "grok.exe", "opencode.exe", "devin.exe", "perplexity.exe", "poe.exe",
        }
        live_pids: set[int] = set()
        to_inject: list[int] = []
        for pid, exe, _img, cmd in _iter_user_processes():
            el = (exe or "").lower()
            if el not in target_exes:
                continue
            live_pids.add(pid)
            cl = (cmd or "").lower()
            if "--type=" in cl:
                continue
            if pid not in attached:
                to_inject.append(pid)
        attached.intersection_update(live_pids)
        for pid in to_inject[:8]:
            try:
                subprocess.run(
                    [str(launcher), f"--gl-inject-pid={pid}"],
                    capture_output=True, creationflags=CREATE_NO_WINDOW, timeout=2.5, check=False,
                )
            except Exception:
                pass
            attached.add(pid)

    def _sync_running_ai_desktop_apps(self, enabled: bool):
        if not enabled:
            self._close_all_ai_cdp_conns()
            return
        try:
            self._attach_tz_hook_to_running_ai_procs()
        except Exception:
            pass
        ports = sorted({p for _, p in self._AI_DESKTOP_PORTS if p > 0})
        extra_p = int(os.environ.get("PANEL_AI_CDP_TEST_PORT", "0") or "0")
        if extra_p > 0 and extra_p not in ports:
            ports.append(extra_p)
        payload = self._region_payload_for_apps()
        tz = str(payload.get("tz") or current_iana_timezone() or "UTC")
        loc = str(payload.get("locale") or "en-US")
        hdr_lang = str(payload.get("acceptLang") or "en-US,en;q=0.9")
        al_clean = ",".join(part.split(";")[0].strip() for part in hdr_lang.split(",") if part.strip()) or loc
        corr_ms = int(payload.get("correctionMs") or 0)
        g_mode = str(payload.get("geoMode") or "auto")
        g_lat = payload.get("geoLat")
        g_lon = payload.get("geoLon")
        g_acc = float(payload.get("geoAccuracy") or 21.8)
        sig = f"ON|{tz}|{loc}|{al_clean}|{corr_ms}|{g_mode}|{g_lat}|{g_lon}"
        seen_ids = set()
        for port in ports:
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.08):
                    pass
            except OSError:
                continue
            try:
                raw = urllib.request.urlopen(f"http://127.0.0.1:{port}/json/list", timeout=0.6).read(65536).decode("utf-8", "replace")
                targets = json.loads(raw)
            except Exception:
                continue
            if not isinstance(targets, list):
                continue
            ver_ua = ""
            try:
                vraw = json.loads(urllib.request.urlopen(f"http://127.0.0.1:{port}/json/version", timeout=0.5).read(16384).decode("utf-8", "replace"))
                ver_ua = str(vraw.get("User-Agent") or "")
            except Exception:
                pass
            for t in targets:
                if not isinstance(t, dict) or t.get("type") not in ("page", "webview"):
                    continue
                tid = f"{port}:{t.get('id') or ''}"
                ws_url = str(t.get("webSocketDebuggerUrl") or "")
                if not ws_url:
                    continue
                seen_ids.add(tid)
                conn = self._ai_cdp_conns.get(tid)
                if isinstance(conn, dict) and self._ai_cdp_applied.get(tid) == sig:
                    # Drain any unsolicited event frames or detect dead socket
                    try:
                        s_obj = conn["sock"]
                        s_obj.setblocking(False)
                        try:
                            d = s_obj.recv(4096)
                            if d == b"":
                                raise RuntimeError("dead")
                        except BlockingIOError:
                            pass
                        finally:
                            s_obj.settimeout(2.0)
                        continue
                    except Exception:
                        try:
                            conn["sock"].close()
                        except Exception:
                            pass
                        self._ai_cdp_conns.pop(tid, None)
                        self._ai_cdp_applied.pop(tid, None)
                        conn = None
                if not isinstance(conn, dict):
                    conn = self._cdp_open_conn(ws_url)
                    if not conn:
                        continue
                    self._ai_cdp_conns[tid] = conn
                try:
                    self._cdp_conn_call(conn, "Emulation.setTimezoneOverride", {"timezoneId": tz})
                    self._cdp_conn_call(conn, "Emulation.setLocaleOverride", {"locale": loc})
                    if g_mode in ("auto", "custom") and isinstance(g_lat, (int, float)) and isinstance(g_lon, (int, float)):
                        self._cdp_conn_call(conn, "Emulation.setGeolocationOverride", {"latitude": float(g_lat), "longitude": float(g_lon), "accuracy": g_acc})
                        try:
                            self._cdp_conn_call(conn, "Browser.grantPermissions", {"permissions": ["geolocation"]})
                        except Exception:
                            pass
                    else:
                        try:
                            self._cdp_conn_call(conn, "Emulation.clearGeolocationOverride", {})
                        except Exception:
                            pass
                    if ver_ua:
                        self._cdp_conn_call(conn, "Emulation.setUserAgentOverride", {"userAgent": ver_ua, "acceptLanguage": al_clean})
                    self._cdp_conn_call(conn, "Network.enable", {})
                    self._cdp_conn_call(conn, "Network.setExtraHTTPHeaders", {"headers": {"Accept-Language": hdr_lang}})
                    self._ai_cdp_applied[tid] = sig
                except Exception:
                    try:
                        conn["sock"].close()
                    except Exception:
                        pass
                    self._ai_cdp_conns.pop(tid, None)
                    self._ai_cdp_applied.pop(tid, None)
        for dead_id in [k for k in list(self._ai_cdp_conns.keys()) if k not in seen_ids]:
            c = self._ai_cdp_conns.pop(dead_id, None)
            self._ai_cdp_applied.pop(dead_id, None)
            if isinstance(c, dict) and c.get("sock"):
                try:
                    c["sock"].close()
                except Exception:
                    pass

    def _ai_apps_cdp_loop(self):
        while not self._closing.is_set():
            self._ai_cdp_wake_evt.wait(3.0)
            self._ai_cdp_wake_evt.clear()
            if self._closing.is_set():
                return
            en = self._is_ip_tz_sync_enabled()
            if en:
                try:
                    self._sync_running_ai_desktop_apps(True)
                except Exception:
                    pass
            elif self._ai_cdp_need_clear:
                self._ai_cdp_need_clear = False
                try:
                    self._sync_running_ai_desktop_apps(False)
                except Exception:
                    pass
                self._ai_cdp_applied.clear()

    def set_ip_tz_sync(self, enabled: bool) -> dict:
        en = bool(enabled)
        self._set_ip_tz_sync_enabled(en)
        if en:
            self._set_kr_ext_enabled(True)
            try:
                self._probe_exit_geo(force=False, max_age=20.0)
                self._probe_clock_skew_ms(force=False)
                self._probe_exit_tcp_os(force=False)
                self._sanitize_chrome_policies(allow_elevate=False)
            except Exception:
                pass
            self._ip_tz_wake_evt.set()
        else:
            self._ai_cdp_need_clear = True
        self._ai_cdp_applied.clear()
        apps = self._sync_ai_desktop_shortcuts(en)
        self._on_exit_region_updated()
        try:
            payload = self._build_region_sync_payload()
            self._sync_external_chrome_prefs(en, str(payload.get("locale") or "en-US"), only_when_closed=True)
        except Exception:
            pass
        st = self.ip_tz_sync_status()
        st["managed_ai_apps"] = apps
        st["external_chrome"] = self.external_chrome_status()
        ec = st["external_chrome"]
        chrome_note = ""
        if en and ec.get("installed"):
            if ec.get("state") == "policy_conflict":
                chrome_note = "（Chrome 语言被旧设置锁定，点“一键同步 Chrome”修复）"
            elif ec.get("state") == "need_restart":
                chrome_note = "（Chrome 正在运行，点“一键同步 Chrome”将其关闭并同步，重新打开后生效）"
            elif ec.get("state") == "need_ext":
                chrome_note = "（Chrome 首次使用需点“一键同步 Chrome”安装插件）"
        apps_note = f"（{', '.join(apps[:4])} 将同步跟随）" if (en and apps) else ""
        st["message"] = (
            f"已开启，浏览器与 AI 应用的时区、语言将跟随出口（当前 {st['country']} · {st['tz']}），退出面板后自动恢复{apps_note}{chrome_note}。"
            if en
            else "已关闭，已恢复原始设置。"
        )
        try:
            if self._browser_sync_stale() and self._is_profile_running(Path(self._browser_launch_sync[0])):
                st["message"] += "已打开的独立浏览器需重新打开后生效。"
        except Exception:
            pass
        return st

    def _is_kr_ext_enabled(self) -> bool:
        try:
            with self._db() as con:
                row = con.execute("SELECT v FROM meta WHERE k='kr_ext_enabled'").fetchone()
                return bool(row and row["v"] == "1")
        except Exception:
            return False

    def _set_kr_ext_enabled(self, enabled: bool):
        with self._db() as con:
            con.execute("INSERT OR REPLACE INTO meta(k,v) VALUES('kr_ext_enabled',?)", ("1" if enabled else "0",))

    def _find_kr_ext_source(self) -> Path | None:
        for cand in (KR_EXT_BUNDLED_DIR, Path(__file__).resolve().parent / "claude_env_extension"):
            if (cand / "manifest.json").is_file():
                return cand
        return None

    def _get_kr_ext_preset_id(self) -> str:
        try:
            with self._db() as con:
                row = con.execute("SELECT v FROM meta WHERE k='kr_ext_preset'").fetchone()
                return str(row["v"]) if (row and row["v"]) else "auto"
        except Exception:
            return "auto"

    def _set_kr_ext_preset_id(self, preset_id: str):
        val = (preset_id or "auto").strip() or "auto"
        with self._db() as con:
            con.execute("INSERT OR REPLACE INTO meta(k,v) VALUES('kr_ext_preset',?)", (val,))

    @staticmethod
    def _claude_supported_regions() -> list[dict]:
        extra = [{"id": "km", "group": "非洲地区", "country": "KM", "label": "科摩罗 · 莫罗尼", "language": "fr", "locale": "fr_KM", "timezone": "Indian/Comoro"}]
        out = []
        seen = set()
        for r in [*REGIONS, *extra]:
            cc = str(r.get("country") or "").upper()
            if cc in CLAUDE_UNSUPPORTED_CC or r["id"] in seen:
                continue
            seen.add(r["id"])
            loc_bcp = str(r.get("locale") or r.get("language") or "en-US").replace("_", "-")
            pts = loc_bcp.split("-")
            if len(pts) == 3 and len(pts[1]) == 4:
                loc_bcp = f"{pts[0]}-{pts[2]}"
            base = loc_bcp.split("-")[0].lower()
            if base == "en":
                langs = [loc_bcp, "en"] if loc_bcp != "en" else ["en-US", "en"]
                hdr = f"{loc_bcp},en;q=0.9" if loc_bcp != "en-US" else "en-US,en;q=0.9"
            else:
                langs = [loc_bcp, base, "en-US", "en"]
                hdr = f"{loc_bcp},{base};q=0.9,en-US;q=0.8,en;q=0.7"
            langs = [x for i, x in enumerate(langs) if x not in langs[:i] and x.lower() not in ("zh-cn", "zh-hans")]
            out.append({
                "id": r["id"],
                "country": cc,
                "group": r["group"],
                "label": r["label"],
                "language": r["language"],
                "tz": r["timezone"],
                "locale": loc_bcp,
                "langs": langs,
                "acceptLang": hdr,
                "hot": bool(r.get("hot", False)),
            })
        return out

    def _resolve_ext_preset(self, preset_id: str) -> tuple[str, dict]:
        pid = (preset_id or "auto").strip()
        regs = self._claude_supported_regions()
        by_id = {r["id"]: r for r in regs}
        if pid != "auto" and pid in by_id:
            r_man = dict(by_id[pid])
            r_man["detected"] = True
            return "manual", r_man
        # auto 模式：100% 跟随当前真实探测到的海外出口地区；若尚未探测到海外出口或处于大陆直连，则原样透传本机环境（绝不硬编码任何假国家！）
        ex = self._machine_exit_cache or {}
        ex_reg = (ex.get("region") or {}) if isinstance(ex, dict) else {}
        ex_cc = str(ex_reg.get("country") or ex.get("country") or "").upper()
        ex_tz = str(ex_reg.get("timezone") or ex.get("timezone") or "")
        ex_id = str(ex_reg.get("id") or "")
        if ex_cc and ex_cc != "CN":
            if ex_id in by_id:
                r_hit = dict(by_id[ex_id])
                if ex_tz and r_hit["country"] == ex_cc:
                    r_hit["tz"] = ex_tz
                r_hit["detected"] = True
                return "auto", r_hit
            if ex_tz:
                loc_bcp = str(ex_reg.get("locale") or ex_reg.get("language") or "en-US").replace("_", "-")
                base = loc_bcp.split("-")[0].lower()
                langs = [loc_bcp, "en"] if base == "en" else [loc_bcp, base, "en-US", "en"]
                langs = [x for i, x in enumerate(langs) if x not in langs[:i] and x.lower() not in ("zh-cn", "zh-hans")]
                hdr = f"{loc_bcp},en;q=0.9" if base == "en" else f"{loc_bcp},{base};q=0.9,en-US;q=0.8,en;q=0.7"
                return "auto", {
                    "id": ex_id or ex_cc.lower(),
                    "country": ex_cc,
                    "group": ex_reg.get("group") or "自动识别",
                    "label": ex_reg.get("label") or f"{ex_cc} ({ex_tz})",
                    "language": ex_reg.get("language") or "en-US",
                    "tz": ex_tz,
                    "locale": loc_bcp,
                    "langs": langs,
                    "acceptLang": hdr,
                    "hot": False,
                    "detected": True,
                }
        host_tz = current_iana_timezone() or "UTC"
        host_loc = (win_locale() or "zh-CN").replace("_", "-")
        host_base = host_loc.split("-")[0].lower()
        host_langs = [host_loc, host_base] if host_base != host_loc.lower() else [host_loc]
        return "auto", {
            "id": "native",
            "country": ex_cc,
            "group": "本机直连",
            "label": "国内网络 · 保持不变" if ex_cc == "CN" else "正在识别出口 · 保持不变",
            "language": host_loc,
            "tz": host_tz,
            "locale": host_loc,
            "langs": host_langs,
            "acceptLang": f"{host_loc},{host_base};q=0.9",
            "hot": False,
            "detected": False,
        }

    def _build_preset_js(self, preset_id: str) -> tuple[str, dict]:
        mode, reg = self._resolve_ext_preset(preset_id)
        detected = bool(reg.get("detected", True))
        en = self._is_ip_tz_sync_enabled()
        ex = self._machine_exit_cache or {}
        exit_cc = str(ex.get("country") or "").upper() if isinstance(ex, dict) else ""
        is_cn = (exit_cc == "CN" and mode == "auto")
        eff_en = bool(en and (mode == "manual" or (detected and not is_cn)))
        vgeo = self._resolve_virtual_geo(
            reg["tz"] if detected else "",
            reg["country"] if detected else "",
            reg["label"] if detected else "",
        )
        vgeo_only = bool(vgeo["mode"] in ("custom", "block") and not eff_en)
        skew = int(self._clock_skew_ms) if eff_en else 0
        corr = -skew if (eff_en and abs(skew) >= 1500) else 0
        obj = {
            "ts": int(time.time() * 1000),
            "enabled": bool(eff_en or vgeo_only),
            "tzSpoofEnabled": eff_en,
            "detected": detected,
            "panelManaged": True,
            "mode": mode,
            "regionId": reg["id"],
            "country": reg["country"],
            "label": reg["label"],
            "tz": reg["tz"],
            "locale": reg["locale"],
            "langs": reg["langs"],
            "acceptLang": reg["acceptLang"],
            "tcpOs": "",
            "correctionMs": corr,
            "geoMode": vgeo["mode"],
            "geoCustom": vgeo["custom"],
            "geoLat": vgeo["lat"],
            "geoLon": vgeo["lon"],
            "geoAccuracy": vgeo["accuracy"],
            "geoCity": vgeo["city"],
        }
        if self._region_sync_port and self._region_sync_port not in (47921, 47922, 47923):
            obj["panelPort"] = self._region_sync_port
        js = (
            "// Default preset embedded by Guardline\n"
            "(() => {\n"
            f"  const preset = {json.dumps(obj, ensure_ascii=False)};\n"
            "  if (typeof document !== 'undefined' && document) {\n"
            "    Object.defineProperty(globalThis, '__gl_claude_preset__', { value: preset, writable: false, enumerable: false, configurable: true });\n"
            "  } else {\n"
            "    globalThis.CLAUDE_DEFAULT_PRESET = preset;\n"
            "  }\n"
            "})();\n"
        )
        return js, reg

    def _ensure_kr_ext_staged(self, preset_id: str | None = None) -> Path | None:
        src = self._find_kr_ext_source()
        if not src:
            return KR_EXT_STAGE_DIR if (KR_EXT_STAGE_DIR / "manifest.json").is_file() else None
        with self._ext_stage_lock:
            return self._stage_shared_ext_locked(src, preset_id)

    def _stage_shared_ext_locked(self, src: Path, preset_id: str | None) -> Path:
        KR_EXT_STAGE_DIR.parent.mkdir(parents=True, exist_ok=True)
        for root, dirs, files in os.walk(src):
            dirs[:] = [d for d in dirs if d != "_metadata" and not d.startswith(".")]
            rel_dir = Path(root).relative_to(src)
            dst_dir = KR_EXT_STAGE_DIR / rel_dir
            dst_dir.mkdir(parents=True, exist_ok=True)
            for fn in files:
                sf = Path(root) / fn
                df = dst_dir / fn
                shutil.copy2(sf, df)
        eff_preset = preset_id if preset_id is not None else self._get_kr_ext_preset_id()
        preset_js, _ = self._build_preset_js(eff_preset)
        (KR_EXT_STAGE_DIR / "preset.js").write_text(preset_js, encoding="utf-8")
        sig = hashlib.sha256(b"".join((KR_EXT_STAGE_DIR / f).read_bytes() for f in ("background.js", "regions.js"))).hexdigest()[:10]
        self._refresh_ext_background(KR_EXT_STAGE_DIR, sig)
        return KR_EXT_STAGE_DIR

    def _is_profile_running_with_kr_ext(self, profile_dir: Path) -> bool:
        norm = str(profile_dir.resolve()).lower()
        procs = list(_iter_user_processes())
        if self._restarted_gecko_pids(profile_dir, procs):
            return True
        for _pid, exe, _img, cmd in procs:
            cl = (cmd or "").lower()
            if self._is_gecko_exe(exe) and norm in cl and "-contentproc" not in cl:
                return True
            if self._is_chromium_exe(exe) and norm in cl and "--type=" not in cl:
                if "--load-extension=" in cl and (KR_EXT_FOLDER_NAME.lower() in cl or "slot_kr_ext" in cl):
                    return True
        return False

    def _kr_ext_status(self, profile_dir: Path, running: bool) -> dict:
        src = self._find_kr_ext_source() or (KR_EXT_STAGE_DIR if (KR_EXT_STAGE_DIR / "manifest.json").is_file() else None)
        ver = "2.0.0"
        if src and (src / "manifest.json").is_file():
            mf = _read_json_safe(src / "manifest.json") or {}
            ver = str(mf.get("version") or ver)
        enabled = self._is_kr_ext_enabled()
        loaded_now = self._is_profile_running_with_kr_ext(profile_dir) if running else False
        return {
            "bundled": src is not None,
            "version": ver,
            "ext_id": KR_EXT_ID,
            "enabled": enabled,
            "loaded_now": loaded_now,
            "preset_id": self._get_kr_ext_preset_id(),
            "stage_dir": str(KR_EXT_STAGE_DIR),
            "external_browsers": self._detect_external_browsers(),
            "claude_regions": [
                {"id": r["id"], "country": r["country"], "group": r["group"], "label": r["label"], "tz": r["tz"], "hot": r["hot"]}
                for r in self._claude_supported_regions()
            ],
        }

    def _detect_external_browsers(self) -> list[dict]:
        """自动检测本机已安装的外部 Chromium 系浏览器（Windows / macOS 通用）。"""
        found: list[dict] = []
        if IS_MAC:
            specs = [
                ("chrome", "Google Chrome", "chrome://extensions", [
                    Path("/Applications/Google Chrome.app"),
                    Path.home() / "Applications/Google Chrome.app",
                ]),
                ("edge", "Microsoft Edge", "edge://extensions", [
                    Path("/Applications/Microsoft Edge.app"),
                    Path.home() / "Applications/Microsoft Edge.app",
                ]),
                ("brave", "Brave 浏览器", "brave://extensions", [
                    Path("/Applications/Brave Browser.app"),
                    Path.home() / "Applications/Brave Browser.app",
                ]),
            ]
            for bid, label, ext_url, cands in specs:
                hit = next((p for p in cands if p.is_dir()), None)
                if hit:
                    found.append({"id": bid, "name": label, "ext_url": ext_url, "path": str(hit)})
            return found

        pf = Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
        pf86 = Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"))
        lad = LOCALAPPDATA
        win_specs = [
            ("chrome", "Google Chrome", "chrome://extensions", "chrome.exe", [
                pf / "Google/Chrome/Application/chrome.exe",
                pf86 / "Google/Chrome/Application/chrome.exe",
                lad / "Google/Chrome/Application/chrome.exe",
            ]),
            ("edge", "Microsoft Edge", "edge://extensions", "msedge.exe", [
                pf86 / "Microsoft/Edge/Application/msedge.exe",
                pf / "Microsoft/Edge/Application/msedge.exe",
                lad / "Microsoft/Edge/Application/msedge.exe",
            ]),
            ("brave", "Brave 浏览器", "brave://extensions", "brave.exe", [
                pf / "BraveSoftware/Brave-Browser/Application/brave.exe",
                pf86 / "BraveSoftware/Brave-Browser/Application/brave.exe",
                lad / "BraveSoftware/Brave-Browser/Application/brave.exe",
            ]),
        ]
        for bid, label, ext_url, reg_exe, cands in win_specs:
            hit: Path | None = None
            for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
                rp = _reg_str(hive, rf"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\{reg_exe}", "")
                if rp and Path(rp).is_file():
                    hit = Path(rp)
                    break
            if not hit:
                hit = next((p for p in cands if p.is_file()), None)
            if hit:
                found.append({"id": bid, "name": label, "ext_url": ext_url, "path": str(hit)})
        return found

    @staticmethod
    def _copy_text_to_clipboard(text: str):
        try:
            if IS_MAC:
                subprocess.run(["pbcopy"], input=text.encode("utf-8"), timeout=3, check=False)
            elif IS_WIN:
                ps = "Set-Clipboard -Value ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" + base64.b64encode(text.encode("utf-8")).decode("ascii") + "')))"
                enc = base64.b64encode(ps.encode("utf-16-le")).decode("ascii")
                subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-EncodedCommand", enc],
                               capture_output=True, timeout=4, creationflags=CREATE_NO_WINDOW)
        except Exception:
            pass

    def browser_kr_ext_set_preset(self, preset_id: str = "auto") -> dict:
        pid = (preset_id or "auto").strip() or "auto"
        self._set_kr_ext_preset_id(pid)
        self._on_exit_region_updated()
        res = self.browser_read()
        res["message"] = "默认地区已更新。"
        return res

    def browser_kr_ext_open_external(self, browser_id: str = "auto", preset_id: str = "") -> dict:
        """一键唤起电脑外部浏览器（Chrome / Edge / Brave）打开安装向导，同时复制扩展页地址并弹出插件文件夹。"""
        if preset_id:
            self._set_kr_ext_preset_id(preset_id)
        ext_dir = self._ensure_kr_ext_staged()
        if not ext_dir:
            return {"ok": False, "error": "插件文件缺失，请重新安装面板。"}
        self._ensure_companion_server()
        ext_list = self._detect_external_browsers()
        req_id = (browser_id or "auto").strip().lower()
        target = None
        if req_id and req_id != "auto":
            target = next((b for b in ext_list if b["id"] == req_id), None)
        if not target and ext_list:
            target = ext_list[0]

        bid = target["id"] if target else "chrome"
        bname = target["name"] if target else "系统默认浏览器"
        ext_url = target["ext_url"] if target else "chrome://extensions"
        guide_url = f"http://127.0.0.1:{self._browser_port}/kr-guide-{self._kr_guide_token}/?b={bid}"

        self._copy_text_to_clipboard(ext_url)
        try:
            if target:
                if IS_MAC:
                    subprocess.Popen(["open", "-a", target["path"], guide_url],
                                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                else:
                    subprocess.Popen([target["path"], guide_url],
                                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            else:
                open_external_url(guide_url)
        except Exception as e:
            return {"ok": False, "error": f"浏览器启动失败：{plain_err(e)}"}

        def _delayed_reveal():
            time.sleep(0.55)
            reveal_in_file_manager(ext_dir)

        threading.Thread(target=_delayed_reveal, daemon=True).start()
        return {
            "ok": True,
            "browser_name": bname,
            "ext_url": ext_url,
            "stage_dir": str(ext_dir),
            "guide_url": guide_url,
            "message": f"已打开 {bname} 与插件文件夹，请按页面步骤完成安装。",
        }

    def browser_kr_ext_toggle(self, enabled: bool) -> dict:
        en = bool(enabled)
        if en and not self._ensure_kr_ext_staged():
            return {"ok": False, "error": "插件文件缺失，请重新安装面板。"}
        self._set_kr_ext_enabled(en)
        res = self.browser_read()
        res["message"] = "已开启，启动独立浏览器时将自动加载插件。" if en else "已关闭，下次启动独立浏览器时生效。"
        return res

    def browser_kr_ext_install_and_open(self, align_region: bool = True, preset_id: str = "") -> dict:
        """一键将 Claude 区域环境插件装入独立浏览器并立即打开生效。"""
        try:
            if preset_id:
                self._set_kr_ext_preset_id(preset_id)
            eff_pid = self._get_kr_ext_preset_id()
            ext_dir = self._ensure_kr_ext_staged(eff_pid)
            if not ext_dir:
                return {"ok": False, "error": "插件文件缺失，请重新安装面板。"}
            eng = self._find_browser_engine(require_ext=IS_MAC)
            if not eng:
                if IS_MAC:
                    self._set_kr_ext_enabled(True)
                    dl = self.browser_download_engine(force_ext_capable=True, auto_open_after=True)
                    if dl.get("ok"):
                        res = self.browser_read()
                        res["message"] = "macOS 正在自动下载支持自动安装插件的独立浏览器组件（Chrome for Testing），下载完成后将自动安装插件并启动。"
                        return res
                    return dl
                return {"ok": False, "error": "独立浏览器尚未安装，请先点“一键下载”。"}
            self._act_start("browser", "正在安装插件并启动浏览器…")
            self._set_kr_ext_enabled(True)
            slot, _, _ = self._active_browser_slot()
            pdir, _ = self._active_slot_profile_dir(slot)
            _mode, target_reg = self._resolve_ext_preset(eff_pid)
            if align_region and target_reg:
                cfg = self._load_slot_cfg(slot)
                cfg["follow_machine"] = False
                cfg["language"] = target_reg["language"]
                cfg["timezone"] = target_reg["tz"]
                cfg["country"] = target_reg["country"]
                cfg["region_label"] = target_reg["label"]
                _write_file_safe(slot / "config.json", json.dumps(cfg, indent=2))
            # 若浏览器已在运行，先优雅退出再重新拉起，确保新区域配置与 --load-extension 立即生效
            if self._is_profile_running(pdir):
                self._quit_profile(pdir)
                time.sleep(0.35)
            self._invalidate_browser_session()
            self._launch_browser_internal([])
            time.sleep(0.45)
            msg = f"已安装 Claude 区域环境插件（{target_reg['country']} · {target_reg['tz']}）并打开独立浏览器。"
            self._act_finish(True, msg)
            res = self.browser_read()
            res["message"] = msg
            return res
        except Exception as e:
            msg = plain_err(e)
            self._act_finish(False, msg)
            return {"ok": False, "error": msg}

    def browser_kr_ext_export(self, fmt: str = "folder", target_path: str = "", preset_id: str = "") -> dict:
        """导出插件到用户任意本地目录（支持 'folder' 解压目录 或 'zip' 压缩包）。"""
        fmt_norm = "zip" if str(fmt or "").lower() == "zip" else "folder"
        if preset_id:
            self._set_kr_ext_preset_id(preset_id)
        src = self._ensure_kr_ext_staged()
        if not src:
            return {"ok": False, "error": "插件文件缺失，请重新安装面板。"}
        if (target_path or "").strip():
            dest = Path(target_path.strip())
            if fmt_norm == "zip" and dest.suffix.lower() != ".zip":
                dest = dest / f"{KR_EXT_FOLDER_NAME}.zip" if dest.is_dir() else dest.with_suffix(".zip")
            elif fmt_norm == "folder" and dest.name != KR_EXT_FOLDER_NAME and dest.exists() and dest.is_dir():
                dest = dest / KR_EXT_FOLDER_NAME
        else:
            dest = native_plugin_save_dialog(fmt_norm)
            if not dest:
                return {"ok": False, "cancelled": True}
        try:
            if fmt_norm == "zip":
                dest.parent.mkdir(parents=True, exist_ok=True)
                tmp_zip = dest.with_suffix(".zip.gltmp")
                with zipfile.ZipFile(tmp_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                    for root, dirs, files in os.walk(src):
                        dirs[:] = [d for d in dirs if d != "_metadata" and not d.startswith(".")]
                        for fn in sorted(files):
                            fp = Path(root) / fn
                            rel = fp.relative_to(src).as_posix()
                            zf.write(fp, f"{KR_EXT_FOLDER_NAME}/{rel}")
                os.replace(tmp_zip, dest)
                msg = f"插件压缩包已保存至：{dest}"
            else:
                dest.mkdir(parents=True, exist_ok=True)
                for root, dirs, files in os.walk(src):
                    dirs[:] = [d for d in dirs if d != "_metadata" and not d.startswith(".")]
                    rel_dir = Path(root).relative_to(src)
                    out_dir = dest / rel_dir
                    out_dir.mkdir(parents=True, exist_ok=True)
                    for fn in files:
                        shutil.copy2(Path(root) / fn, out_dir / fn)
                msg = f"解压版插件文件夹已保存至：{dest}"
            return {"ok": True, "format": fmt_norm, "saved_path": str(dest), "message": msg}
        except Exception as e:
            return {"ok": False, "error": f"保存插件失败：{plain_err(e)}"}

    def browser_kr_ext_reveal(self, target_path: str = "") -> dict:
        p = Path(target_path) if (target_path or "").strip() else (self._ensure_kr_ext_staged() or KR_EXT_STAGE_DIR)
        ok = reveal_in_file_manager(p)
        return {"ok": ok, "error": "" if ok else "无法打开文件夹，可能已被删除。"}

    def browser_save(self, cfg: dict) -> dict:
        slot, _, row = self._active_browser_slot()
        pdir, _ = self._active_slot_profile_dir(slot)
        if self._is_profile_running(pdir):
            return {"ok": False, "error": "请先关闭独立浏览器，再修改设置。"}
        try:
            seed = int(str(cfg.get("seed") or "0").strip())
        except (TypeError, ValueError):
            seed = 0
        if not (1 <= seed <= 0xFFFFFFFF):
            return {"ok": False, "error": "浏览器标识需为 1 至 4294967295 之间的数字，也可点“随机”生成。"}
        try:
            px = self._validate_proxy(str(cfg.get("proxy") or ""))
        except Exception as e:
            return {"ok": False, "error": plain_err(e)}
        lang = str(cfg.get("language") or "en-US")
        tz = str(cfg.get("timezone") or current_iana_timezone() or "UTC")
        if not _browser_lang_ok(lang) or tz not in ALL_TIMEZONES:
            return {"ok": False, "error": "不支持该语言或时区。"}
        matched_reg = next((r for r in REGIONS if r["language"] == lang and r["timezone"] == tz), None)
        new_cfg = {
            "seed": seed,
            "proxy": px,
            "follow_machine": bool(cfg.get("follow_machine", False)),
            "language": lang,
            "timezone": tz,
            "country": matched_reg["country"] if matched_reg else "",
            "region_label": matched_reg["label"] if matched_reg else "",
            "native_graphics": bool(cfg.get("native_graphics", True)),
        }
        _write_file_safe(slot / "config.json", json.dumps(new_cfg, indent=2))
        if row:
            with self._db() as con:
                con.execute("UPDATE identities SET browser_seed=? WHERE id=?", (seed, row["id"]))
        self._invalidate_browser_session()
        res = self.browser_read()
        held = not new_cfg["follow_machine"] and self._is_ip_tz_sync_enabled() and self._region_payload_for_apps().get("effEnabled")
        res["message"] = "浏览器设置已保存。" + ("语言与时区当前跟随出口，关闭“时区和语言自动跟随出口”后改用手动设置。" if held else "")
        return res

    def browser_launch(self, urls: list[str] | None = None) -> dict:
        try:
            self._act_start("browser", "正在打开独立浏览器…")
            self._launch_browser_internal([u for u in (urls or []) if u.startswith(("https://", "http://"))])
            msg = "独立浏览器已打开。" if self._wait_browser_window() else "正在启动，耗时较长，请稍候。"
            self._act_finish(True, msg)
            res = self.browser_read()
            res["message"] = msg
            return res
        except Exception as e:
            msg = plain_err(e)
            self._act_finish(False, msg)
            return {"ok": False, "error": msg}

    def browser_quit(self) -> dict:
        self._act_start("browser", "正在关闭独立浏览器…")
        self._quit_browser_internal()
        msg = "独立浏览器已关闭。"
        self._act_finish(True, msg)
        res = self.browser_read()
        res["message"] = msg
        return res

    def _chrome_user_data_dir(self) -> Path:
        ov = os.environ.get("PANEL_TEST_CHROME_UD", "").strip()
        if ov:
            return Path(ov)
        if IS_MAC:
            return USER_HOME / "Library/Application Support/Google/Chrome"
        return LOCALAPPDATA / "Google/Chrome/User Data"

    def _iter_external_chrome_procs(self, main_only: bool = False, procs: list | None = None):
        for pid, exe, img, cmd in (_iter_user_processes() if procs is None else procs):
            el = (exe or "").lower()
            il = (img or "").lower()
            cl = (cmd or "").lower()
            if IS_MAC:
                # 只认主进程：子进程的命令行不一定带资料目录，会把独立浏览器的当成用户自己的
                if not il.endswith("/contents/macos/google chrome") or "routerpanel/isolation/browser" in cl:
                    continue
            else:
                if el != "chrome.exe" or "windowsbrowser" in il or "routerpanel\\isolation\\browser" in cl:
                    continue
            if main_only and "--type=" in cl:
                continue
            yield pid, img, cmd

    def _detect_chrome_policy_conflicts(self) -> list[str]:
        if os.environ.get("PANEL_TEST_CHROME_UD"):
            return []
        conflicts: list[str] = []
        if IS_WIN:
            for hname, hive in (("HKCU", winreg.HKEY_CURRENT_USER), ("HKLM", winreg.HKEY_LOCAL_MACHINE)):
                for bname, sub in (("Chrome", r"Software\Policies\Google\Chrome"), ("Edge", r"Software\Policies\Microsoft\Edge")):
                    alv = _reg_str(hive, sub, "ApplicationLocaleValue")
                    if alv:
                        conflicts.append(f"{hname}:{bname}:ApplicationLocaleValue={alv}")
                    try:
                        with winreg.OpenKey(hive, sub + r"\ForcedLanguages") as k:
                            vals = []
                            idx = 0
                            while idx < 8:
                                try:
                                    _n, v, _t = winreg.EnumValue(k, idx)
                                    if v:
                                        vals.append(str(v))
                                    idx += 1
                                except OSError:
                                    break
                            if vals:
                                conflicts.append(f"{hname}:{bname}:ForcedLanguages={','.join(vals[:3])}")
                    except OSError:
                        pass
        elif IS_MAC:
            for dom in ("com.google.Chrome", "/Library/Managed Preferences/com.google.Chrome"):
                try:
                    r = subprocess.run(["defaults", "read", dom, "ForcedLanguages"], capture_output=True, text=True, timeout=2)
                    if r.returncode == 0 and (r.stdout or "").strip():
                        conflicts.append(f"macOS:ForcedLanguages")
                except Exception:
                    pass
        return conflicts

    def _sanitize_chrome_policies(self, allow_elevate: bool = False) -> bool:
        conflicts = self._detect_chrome_policy_conflicts()
        if not conflicts:
            return True
        try:
            bkp_p = ISOLATION_DIR / "chrome_policy_backup.json"
            if not bkp_p.is_file():
                ISOLATION_DIR.mkdir(parents=True, exist_ok=True)
                bkp_p.write_text(json.dumps({"detected": conflicts, "ts": int(time.time())}, ensure_ascii=False, indent=2), encoding="utf-8")
        except Exception:
            pass
        if IS_MAC:
            for key in ("ForcedLanguages", "ApplicationLocaleValue"):
                try:
                    subprocess.run(["defaults", "delete", "com.google.Chrome", key], capture_output=True, timeout=2)
                except Exception:
                    pass
            return not self._detect_chrome_policy_conflicts()
        if not IS_WIN:
            return True
        need_hklm = False
        for hname, hive in (("HKCU", winreg.HKEY_CURRENT_USER), ("HKLM", winreg.HKEY_LOCAL_MACHINE)):
            for sub in (r"Software\Policies\Google\Chrome", r"Software\Policies\Microsoft\Edge"):
                try:
                    with winreg.OpenKey(hive, sub, 0, winreg.KEY_SET_VALUE) as k:
                        try:
                            winreg.DeleteValue(k, "ApplicationLocaleValue")
                        except FileNotFoundError:
                            pass
                except PermissionError:
                    if hname == "HKLM" and _reg_str(hive, sub, "ApplicationLocaleValue"):
                        need_hklm = True
                except OSError:
                    pass
                try:
                    winreg.DeleteKey(hive, sub + r"\ForcedLanguages")
                except FileNotFoundError:
                    pass
                except PermissionError:
                    if hname == "HKLM":
                        need_hklm = True
                except OSError:
                    pass
        if need_hklm and allow_elevate:
            cmd_line = (
                r'reg delete "HKLM\Software\Policies\Google\Chrome\ForcedLanguages" /f >nul 2>&1 & '
                r'reg delete "HKLM\Software\Policies\Google\Chrome" /v ApplicationLocaleValue /f >nul 2>&1 & '
                r'reg delete "HKLM\Software\Policies\Microsoft\Edge\ForcedLanguages" /f >nul 2>&1 & '
                r'reg delete "HKLM\Software\Policies\Microsoft\Edge" /v ApplicationLocaleValue /f >nul 2>&1'
            )
            ps = f"Start-Process -FilePath 'cmd.exe' -ArgumentList '/c {cmd_line}' -Verb RunAs -WindowStyle Hidden -Wait"
            enc = base64.b64encode(ps.encode("utf-16-le")).decode("ascii")
            try:
                subprocess.run(
                    ["powershell", "-NoProfile", "-NonInteractive", "-EncodedCommand", enc],
                    capture_output=True, creationflags=CREATE_NO_WINDOW, timeout=15,
                )
            except Exception:
                pass
        return not self._detect_chrome_policy_conflicts()

    @staticmethod
    def _mac_chrome_extension_in_use(profile: Path) -> bool:
        """只查询本账号 Chrome 是否打开了目标插件的存储锁，不读取存储内容。"""
        lock = profile / "Local Extension Settings" / KR_EXT_ID / "LOCK"
        try:
            if not lock.is_file() or lock.is_symlink():
                return False
            check = subprocess.run(
                ["/usr/sbin/lsof", "-nP", "-a", "-u", str(os.getuid()),
                 "-c", "/^Google Chrome$/", "-Fp", "--", str(lock)],
                capture_output=True, text=True, timeout=1,
            )
            return check.returncode == 0 and any(
                row.startswith("p") and row[1:].isdigit() for row in check.stdout.splitlines()
            )
        except (OSError, subprocess.SubprocessError):
            return False

    def _chrome_profile_extension_state(self, profile: Path) -> str:
        unreadable = False
        for name in ("Secure Preferences", "Preferences"):
            path = profile / name
            data = _read_json_safe(path)
            if not isinstance(data, dict):
                try:
                    unreadable |= path.is_file()
                except OSError:
                    unreadable = True
                continue
            ext = data.get("extensions")
            settings = ext.get("settings") if isinstance(ext, dict) else None
            entry = settings.get(KR_EXT_ID) if isinstance(settings, dict) else None
            if not isinstance(entry, dict):
                continue
            if entry.get("state") == 0 or entry.get("disable_reasons"):
                return "disabled"
            path_str = str(entry.get("path") or "").strip()
            if entry.get("location") == 4 or (path_str and (":" in path_str or path_str.startswith("/"))):
                if not path_str or not (Path(path_str) / "manifest.json").is_file():
                    return "missing"
            return "enabled"
        # macOS 可能限制浏览器资料的读取。仅当配置不可读时才采用运行中的插件信号。
        if IS_MAC and unreadable:
            return "in_use" if self._mac_chrome_extension_in_use(profile) else "unknown"
        return "missing"

    def _inspect_chrome_profiles_ext(self) -> tuple[str, str, list[Path]]:
        ud = self._chrome_user_data_dir()
        try:
            return self._read_chrome_profiles_ext(ud)
        except (OSError, ValueError):
            # Chrome 更新资料或 macOS 拒绝访问目录时，不能断言插件未安装。
            return "Default", "unknown", []

    def _read_chrome_profiles_ext(self, ud: Path) -> tuple[str, str, list[Path]]:
        if not ud.is_dir():
            return "Default", "missing", []
        active_prof = "Default"
        active_list: list[str] = []
        ls = _read_json_safe(ud / "Local State")
        pobj = ls.get("profile") if isinstance(ls, dict) else None
        if isinstance(pobj, dict):
            lu = str(pobj.get("last_used") or "").strip()
            if lu and Path(lu).name == lu and lu not in (".", ".."):
                active_prof = lu
            lap = pobj.get("last_active_profiles")
            if isinstance(lap, list):
                active_list = [x for x in lap if isinstance(x, str) and x and Path(x).name == x and x not in (".", "..")]
        prof_dirs: list[Path] = []
        if (ud / "Default").is_dir():
            prof_dirs.append(ud / "Default")
        for sub in sorted(ud.glob("Profile *")):
            if sub.is_dir():
                prof_dirs.append(sub)
        if IS_MAC and ls is None and (ud / "Local State").is_file() and len(prof_dirs) > 1:
            # 多用户且无法读取当前资料名时，不能假设正在用 Default。
            # 只采用运行中 Chrome 的信号，其他资料里的历史设置不能证明当前已安装。
            for profile in prof_dirs:
                if self._mac_chrome_extension_in_use(profile):
                    state = self._chrome_profile_extension_state(profile)
                    if state != "missing":
                        return profile.name, state, prof_dirs
            return active_prof, "unknown", prof_dirs
        check_names = []
        for nm in [active_prof, *active_list, "Default"]:
            if nm and nm not in check_names and (ud / nm).is_dir():
                check_names.append(nm)
        if not check_names and prof_dirs:
            check_names.append(prof_dirs[0].name)

        if (ud / active_prof).is_dir():
            return active_prof, self._chrome_profile_extension_state(ud / active_prof), prof_dirs
        results = [(n, self._chrome_profile_extension_state(ud / n)) for n in check_names]
        for name, state in results:
            if state in ("enabled", "in_use"):
                return name, state, prof_dirs
        name, state = results[0] if results else (active_prof, "missing")
        return name, state, prof_dirs

    def external_chrome_status(self, procs: list | None = None) -> dict:
        ext_list = self._detect_external_browsers()
        chrome_item = next((b for b in ext_list if b["id"] == "chrome"), None)
        if not chrome_item and not os.environ.get("PANEL_TEST_CHROME_UD"):
            return {
                "installed": False,
                "path": "",
                "running": False,
                "flags_aligned": False,
                "ext_installed": False,
                "policy_conflicts": [],
                "active_profile": "Default",
                "state": "not_installed",
                "badge": "未安装 Chrome",
                "summary": "未安装 Chrome，可使用面板内置的独立浏览器",
            }
        active_prof, ext_state, _pdirs = self._inspect_chrome_profiles_ext()
        conflicts = self._detect_chrome_policy_conflicts()
        main_procs = list(self._iter_external_chrome_procs(main_only=True, procs=procs))
        running = len(main_procs) > 0
        flags_aligned = False
        if running:
            cl = " ".join((c or "") for _, _, c in main_procs).lower()
            flags_aligned = ("--disable-quic" in cl and "--force-webrtc-ip-handling-policy=disable_non_proxied_udp" in cl)
        sync_on = self._is_ip_tz_sync_enabled()
        payload = self._build_region_sync_payload()
        cc_tz = f"{payload.get('country') or ''} · {payload.get('tz') or ''}".strip(" ·")
        if conflicts:
            state = "policy_conflict"
            badge = "语言被锁定 · 点此修复"
            summary = "语言被旧设置锁定，点下方按钮修复"
        elif ext_state == "unknown":
            state = "ext_unknown"
            badge = "插件状态待确认"
            summary = "无法读取 Chrome 配置。请打开 Chrome，在扩展程序中确认插件已启用后刷新"
        elif ext_state == "disabled":
            state = "ext_disabled"
            badge = "插件已停用"
            summary = "请在 Chrome 的扩展程序中启用插件，然后刷新"
        elif ext_state == "missing":
            state = "need_ext"
            badge = "未安装插件"
            summary = "点下方按钮，按提示安装插件"
        elif not sync_on:
            state = "off"
            badge = "待开启同步"
            summary = "插件已安装，点下方按钮开始同步"
        elif ext_state == "in_use":
            state = "ext_detected"
            badge = "Chrome 插件已安装"
            summary = "已检测到 Chrome 正在使用插件，尚未验证同步结果"
        elif running and not flags_aligned and not IS_MAC:  # Mac 没有可改的快捷方式；防泄露由插件实时设置，不用重启
            state = "need_restart"
            badge = "重启后生效"
            summary = f"点下方按钮关闭并同步 Chrome，重新打开后生效"
        else:
            state = "aligned"
            badge = f"Chrome 已同步 · {payload.get('country') or 'OK'}"
            summary = f"面板运行期间生效（防泄漏 · {cc_tz}" + (f" · 系统栈 {payload['tcpOs']}）" if payload.get("tcpOs") else "）")
        return {
            "installed": True,
            "path": chrome_item["path"] if chrome_item else "",
            "running": running,
            "flags_aligned": flags_aligned,
            "ext_installed": None if ext_state == "unknown" else ext_state != "missing",
            "ext_state": ext_state,
            "policy_conflicts": conflicts,
            "active_profile": active_prof,
            "state": state,
            "badge": badge,
            "summary": summary,
        }

    def _quit_external_chrome(self):
        if os.environ.get("PANEL_TEST_CHROME_UD"):
            return
        procs = list(self._iter_external_chrome_procs(main_only=False))
        if not procs:
            return
        if IS_MAC:
            # 按进程号通知退出（Chrome 会照常保存标签页）；按名字退出会弹授权窗口，还可能关错成独立浏览器
            for pid, _img, _cmd in procs:
                try:
                    os.kill(pid, 15)
                except OSError:
                    pass
        elif IS_WIN:
            ps = (
                "Get-Process chrome -ErrorAction SilentlyContinue | "
                "Where-Object { $_.Path -and $_.Path -notlike '*WindowsBrowser*' -and $_.MainWindowHandle -ne 0 } | "
                "ForEach-Object { [void]$_.CloseMainWindow() }"
            )
            enc = base64.b64encode(ps.encode("utf-16-le")).decode("ascii")
            try:
                subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-EncodedCommand", enc],
                               capture_output=True, creationflags=CREATE_NO_WINDOW, timeout=4)
            except Exception:
                pass
        deadline = time.monotonic() + 3.8
        while time.monotonic() < deadline:
            if not list(self._iter_external_chrome_procs(main_only=False)):
                return
            time.sleep(0.22)
        for pid, _img, _cmd in list(self._iter_external_chrome_procs(main_only=False)):
            try:
                if IS_WIN:
                    subprocess.run(["taskkill", "/F", "/PID", str(pid)], capture_output=True, creationflags=CREATE_NO_WINDOW, timeout=3)
                else:
                    os.kill(pid, 15)
            except Exception:
                pass
        time.sleep(0.25)

    def _sync_external_chrome_prefs(self, enabled: bool, target_locale: str = "en-US", only_when_closed: bool = False):
        if only_when_closed and not os.environ.get("PANEL_TEST_CHROME_UD") and list(self._iter_external_chrome_procs(main_only=False)):
            return
        _active_prof, _ext_state, prof_dirs = self._inspect_chrome_profiles_ext()
        if not prof_dirs:
            return
        bkp_path = (self._chrome_user_data_dir() / ".gl_chrome_prefs_backup.json") if os.environ.get("PANEL_TEST_CHROME_UD") else (ISOLATION_DIR / "chrome_prefs_backup.json")
        bkp = _read_json_safe(bkp_path) if bkp_path.is_file() else {}
        if not isinstance(bkp, dict):
            bkp = {}
        loc = (target_locale or "en-US").replace("_", "-").strip() or "en-US"
        if loc == "en":
            loc = "en-US"
        base = loc.split("-")[0]
        accept = f"{loc},{base}" if base and base.lower() != loc.lower() else loc

        if enabled:
            # 仅在中文 Windows 系统上将误设为 ko/ja 的 Chrome 界面语言修正回 zh-CN；海外友人非中文系统保持其原生界面语言
            if IS_WIN and ui_display_language().lower().startswith("zh"):
                ls_p = self._chrome_user_data_dir() / "Local State"
                ls_d = _read_json_safe(ls_p)
                if isinstance(ls_d, dict):
                    ls_intl = ls_d.setdefault("intl", {})
                    if ls_intl.get("app_locale") in ("ko", "ko-KR", "ja", "ja-JP"):
                        if "_local_state_app_locale" not in bkp:
                            bkp["_local_state_app_locale"] = ls_intl.get("app_locale")
                        ls_intl["app_locale"] = "zh-CN"
                        tmp_ls = ls_p.with_suffix(".gltmp")
                        tmp_ls.write_text(json.dumps(ls_d, ensure_ascii=False), encoding="utf-8")
                        os.replace(tmp_ls, ls_p)
            for pdir in prof_dirs:
                pp = pdir / "Preferences"
                data = _read_json_safe(pp)
                if not isinstance(data, dict):
                    continue
                pkey = pdir.name
                if pkey not in bkp:
                    intl_old = data.get("intl") if isinstance(data.get("intl"), dict) else {}
                    wrtc_old = data.get("webrtc") if isinstance(data.get("webrtc"), dict) else {}
                    dcsv_old = ((data.get("profile") or {}).get("default_content_setting_values") or {}) if isinstance(data.get("profile"), dict) else {}
                    bkp[pkey] = {
                        "path": str(pp),
                        "accept_languages": intl_old.get("accept_languages"),
                        "selected_languages": intl_old.get("selected_languages"),
                        "webrtc_policy": wrtc_old.get("ip_handling_policy"),
                        "geolocation": dcsv_old.get("geolocation"),
                    }
                data.setdefault("intl", {})["accept_languages"] = accept
                data["intl"]["selected_languages"] = accept
                data.setdefault("webrtc", {})["ip_handling_policy"] = "disable_non_proxied_udp"
                prof = data.setdefault("profile", {})
                prof["exit_type"] = "Normal"
                vgeo_ext = self._resolve_virtual_geo()
                geo_val = 2 if vgeo_ext["mode"] == "block" else 3
                prof.setdefault("default_content_setting_values", {})["geolocation"] = geo_val
                prof["default_content_setting_values"]["geolocation_with_options"] = {"approximate": geo_val, "precise": geo_val}
                tmp = pp.with_suffix(".gltmp")
                tmp.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
                os.replace(tmp, pp)
            bkp_path.parent.mkdir(parents=True, exist_ok=True)
            bkp_path.write_text(json.dumps(bkp, ensure_ascii=False, indent=2), encoding="utf-8")
        else:
            for pdir in prof_dirs:
                pkey = pdir.name
                ent = bkp.get(pkey)
                if not isinstance(ent, dict):
                    continue
                pp = pdir / "Preferences"
                data = _read_json_safe(pp)
                if not isinstance(data, dict):
                    continue
                intl_d = data.setdefault("intl", {})
                if ent.get("accept_languages") is not None:
                    intl_d["accept_languages"] = ent["accept_languages"]
                if ent.get("selected_languages") is not None:
                    intl_d["selected_languages"] = ent["selected_languages"]
                wrtc_d = data.setdefault("webrtc", {})
                if ent.get("webrtc_policy") is not None:
                    wrtc_d["ip_handling_policy"] = ent["webrtc_policy"]
                else:
                    wrtc_d.pop("ip_handling_policy", None)
                dcsv_d = data.setdefault("profile", {}).setdefault("default_content_setting_values", {})
                if ent.get("geolocation") is not None:
                    dcsv_d["geolocation"] = ent["geolocation"]
                else:
                    dcsv_d.pop("geolocation", None)
                    dcsv_d.pop("geolocation_with_options", None)
                tmp = pp.with_suffix(".gltmp")
                tmp.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
                os.replace(tmp, pp)
            try:
                if bkp_path.is_file():
                    bkp_path.unlink()
            except Exception:
                pass

    def _try_sync_system_utc_clock(self):
        """当 UDP 123 NTP 被运营商阻断导致本机 CMOS 时钟漂移 >= 1.5s 时，按 HTTPS 实测误差校准系统秒级时间（不改系统时区）。"""
        if not IS_WIN or os.environ.get("PANEL_TEST_CHROME_UD"):
            return
        skew = self._probe_clock_skew_ms(force=True)
        if abs(skew) < 1500 or abs(skew) > 86400000:
            return
        delta_sec = round(-skew / 1000.0, 2)
        ps = f"Set-Date -Adjust ([TimeSpan]::FromSeconds({delta_sec})) | Out-Null"
        enc = base64.b64encode(ps.encode("utf-16-le")).decode("ascii")
        try:
            r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-EncodedCommand", enc],
                               capture_output=True, creationflags=CREATE_NO_WINDOW, timeout=6)
            if r.returncode != 0:
                ps_el = f"Start-Process powershell.exe -Verb RunAs -WindowStyle Hidden -Wait -ArgumentList '-NoProfile','-NonInteractive','-EncodedCommand','{enc}'"
                enc_el = base64.b64encode(ps_el.encode("utf-16-le")).decode("ascii")
                subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-EncodedCommand", enc_el],
                               capture_output=True, creationflags=CREATE_NO_WINDOW, timeout=10)
            self._probe_clock_skew_ms(force=True)
        except Exception:
            pass

    def browser_align_chrome(self, region_id: str = "auto", also_from_rotate: bool = False) -> dict:
        """一键将系统 Google Chrome 与当前出口 IP（或指定区域）完整对齐：清理冲突组策略、同步配置、接管快捷方式并保留会话重启生效。"""
        try:
            rid = (region_id or "auto").strip() or "auto"
            is_auto = rid in ("", "auto")
            if not also_from_rotate:
                self._act_start("browser", "正在同步 Chrome…")
            self._set_ip_tz_sync_enabled(True)
            self._set_kr_ext_enabled(True)
            self._set_kr_ext_preset_id("auto" if is_auto else rid)
            if is_auto:
                self._probe_exit_geo(force=True)
            else:
                try:
                    self._probe_exit_geo(force=False, max_age=30.0)
                except Exception:
                    pass
            self._probe_clock_skew_ms(force=False)
            if not also_from_rotate and abs(self._clock_skew_ms) >= 1500:
                self._try_sync_system_utc_clock()
            self._probe_exit_tcp_os(force=True)
            ext_dir = self._ensure_kr_ext_staged()
            self._sanitize_chrome_policies(allow_elevate=True)
            self._sync_ai_desktop_shortcuts(True)
            self._on_exit_region_updated()

            payload = self._build_region_sync_payload()
            loc = str(payload.get("locale") or "en-US")
            base = loc.split("-")[0]
            accept = f"{loc},{base}" if base and base.lower() != loc.lower() else loc

            ext_list = self._detect_external_browsers()
            chrome_item = next((b for b in ext_list if b["id"] == "chrome"), None)
            if not chrome_item and not os.environ.get("PANEL_TEST_CHROME_UD"):
                msg = "未安装 Chrome。独立浏览器与桌面 AI 应用已完成同步。"
                if not also_from_rotate:
                    self._act_finish(True, msg)
                res = self.browser_read()
                res["message"] = msg
                return res

            was_running = len(list(self._iter_external_chrome_procs(main_only=False))) > 0
            if was_running:
                self._quit_external_chrome()
            self._sync_external_chrome_prefs(True, loc, only_when_closed=False)
            active_prof, ext_state, _pdirs = self._inspect_chrome_profiles_ext()

            # 非用户手动点击运行，对齐 Chrome 配置与快捷方式时绝不自动拉起 Google Chrome
            should_launch = False
            guide_opened = False
            if should_launch and chrome_item:
                chrome_args = [
                    *([f"--profile-directory={active_prof}"] if active_prof else []),
                    "--restore-last-session",
                    "--disable-quic",
                    "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
                    "--proxy-bypass-list=127.0.0.1;localhost;[::1];<local>",
                    f"--accept-lang={accept}",
                ]
                if ext_state == "missing" and ext_dir:
                    self._ensure_companion_server()
                    guide_url = f"http://127.0.0.1:{self._browser_port}/kr-guide-{self._kr_guide_token}/?b=chrome"
                    chrome_args.append(guide_url)
                    self._copy_text_to_clipboard("chrome://extensions")
                    guide_opened = True
                if IS_MAC:
                    subprocess.Popen(
                        ["open", "-n", "-a", chrome_item["path"], "--args", *chrome_args],
                        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    )
                else:
                    subprocess.Popen(
                        [chrome_item["path"], *chrome_args],
                        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    )
                if guide_opened and ext_dir:
                    threading.Thread(target=lambda: (time.sleep(0.6), reveal_in_file_manager(ext_dir)), daemon=True).start()
                time.sleep(0.45)

            os_tip = "" if payload.get("tcpOs") else ""
            if guide_opened:
                msg = (
                    f"Chrome 已完成设置（{payload['country']} · {payload['tz']}）。"
                    "首次使用需安装插件：已打开插件文件夹，请按提示完成安装。"
                )
            elif ext_state == "unknown":
                msg = "无法确认插件状态。请打开 Chrome，在扩展程序中确认已启用插件后刷新。"
            elif ext_state == "disabled":
                msg = "插件已安装，请在 Chrome 的扩展程序中启用它。"
            elif ext_state == "missing":
                msg = f"Chrome 设置已同步，还需安装插件：点“打开 {(chrome_item or {}).get('name') or 'Google Chrome'} 安装”，按提示完成。"
            elif was_running:
                msg = f"Chrome 已关闭并同步至「{payload['label']}」，重新打开后生效。退出面板后自动恢复。"
            else:
                msg = (
                    f"Chrome 已同步至「{payload['label']}」。"
                    "关闭面板后自动恢复。"
                )
            if not also_from_rotate:
                self._act_finish(True, msg)
            res = self.browser_read()
            res["message"] = msg
            return res
        except Exception as e:
            if not also_from_rotate:
                msg = plain_err(e)
            self._act_finish(False, msg)
            return {"ok": False, "error": msg}

    def browser_rotate(self, region_id: str = "auto") -> dict:
        """一键换指纹：先自动识别当前真实出口国家/时区（或按手动指定预设），同步配置系统 Google Chrome，并更新独立浏览器随机种子、语言与时区后重启实测。"""
        try:
            rid = (region_id or "auto").strip()
            is_auto = rid in ("", "auto")
            self._act_start("browser", "正在识别出口并更新浏览器设置…" if is_auto else "正在更新浏览器设置…")
            reg, ex = self._resolve_target_region(rid, force_probe=True)
            # 同步将系统上的 Google Chrome 一起配置对齐（清理冲突策略、接管快捷方式、对齐配置，若已打开则保留标签页重开生效）
            chrome_res = self.browser_align_chrome(rid, also_from_rotate=True)
            chrome_status = chrome_res.get("external_chrome") or {}
            self._quit_browser_internal()
            slot, _, row = self._active_browser_slot()
            cfg = self._load_slot_cfg(slot)
            new_seed = random.randint(1, 0xFFFFFFFF)
            cfg["seed"] = new_seed
            cfg["proxy"] = ""
            if reg:
                cfg["follow_machine"] = False
                cfg["language"] = reg["language"]
                cfg["timezone"] = reg["timezone"]
                cfg["country"] = reg["country"]
                cfg["region_label"] = reg["label"]
            _write_file_safe(slot / "config.json", json.dumps(cfg, indent=2, ensure_ascii=False))
            if row:
                with self._db() as con:
                    con.execute("UPDATE identities SET browser_seed=? WHERE id=?", (new_seed, row["id"]))
            self._invalidate_browser_session()
            # 非用户手动点击启动浏览器，刷新指纹种子时仅更新配置，绝不自动弹窗启动浏览器
            gc_tip = chrome_status.get("badge") or "Chrome 状态待确认"
            if ex:
                cn_tip = "当前为国内网络，访问海外网站前请先连接代理。" if reg.get("country") == "CN" else ""
                msg = f"独立浏览器已按「{reg['label']}」更新，{gc_tip}。{cn_tip}"
            else:
                msg = f"独立浏览器已更新" + (f"（{reg['label']}）" if reg else "") + f"，{gc_tip}。"
            self._act_finish(True, msg)
            res = self.browser_read()
            res["message"] = msg
            return res
        except Exception as e:
            msg = plain_err(e)
            self._act_finish(False, msg)
            return {"ok": False, "error": msg}

    def browser_clear(self, include_site_data: bool = False, reset_profile: bool = False) -> dict:
        slot, _, _ = self._active_browser_slot()
        pdir, kern = self._active_slot_profile_dir(slot)
        fam = kern.get("family") or "chromium"
        was_running = self._is_profile_running(pdir)
        self._act_start("browser", "正在清空浏览器资料…" if reset_profile else "正在清理浏览器缓存…")
        if was_running:
            self._quit_profile(pdir)
        if self._is_profile_running(pdir):
            msg = "浏览器正在运行，请关闭后再清理。"
            self._act_finish(False, msg)
            return {"ok": False, "error": msg}
        if reset_profile:
            _rmtree_long(pdir)
            self._invalidate_browser_session()
            msg = f"「{kern['short_name']}」的资料已全部清空，其他账号不受影响。"
        else:
            c_paths = GECKO_CACHE_PATHS if fam == "gecko" else BROWSER_CACHE_PATHS
            s_paths = GECKO_SITE_DATA_PATHS if fam == "gecko" else BROWSER_SITE_DATA_PATHS
            targets = list(c_paths) + (list(s_paths) if include_site_data else [])
            cnt = 0
            for rel in targets:
                p = pdir / rel
                lp = _win_long(p)
                if os.path.lexists(lp) and not _is_reparse_point(lp):
                    if os.path.isdir(lp):
                        _rmtree_long(lp)
                    else:
                        _unlink_long(lp)
                    cnt += 1
            msg = (f"已清理 {cnt} 处缓存，登录状态与书签已保留。" if cnt else "没有可清理的缓存。")
        self._act_finish(True, msg)
        res = self.browser_read()
        res["message"] = msg
        return res

    def browser_check(self) -> dict:
        self._act_start("browser", "正在识别出口地区…")
        try:
            ex = self._probe_exit_geo(force=True)
            reg = ex["region"]
            msg = f"当前出口：{ex['ip']} → {reg['label']} ({ex['country']} · {reg['timezone']})。启动独立浏览器后将自动检测其余项目。"
            self._act_finish(True, msg)
            res = self.browser_read()
            res["message"] = msg
            return res
        except Exception as e:
            msg = plain_err(e)
            self._act_finish(False, msg)
            return {"ok": False, "error": msg}

    def browser_align(self) -> dict:
        """自动探测本机当前真实出口国家与时区，将系统时区与首选语言/区域格式一键对齐到该出口地区。"""
        sys_res = self.system_set_region("auto")
        if not sys_res.get("ok"):
            return sys_res
        res = self.browser_read()
        res["message"] = sys_res.get("message") or "系统时区与语言已同步至出口地区。"
        return res

    def browser_default_read(self) -> dict:
        eng = self._find_browser_engine()
        if not IS_WIN:
            return {"installed": eng is not None, "is_default": False, "http": "macOS", "https": "macOS"}
        http_prog = _reg_str(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\Shell\Associations\UrlAssociations\http\UserChoice", "ProgId") or ""
        https_prog = _reg_str(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\Shell\Associations\UrlAssociations\https\UserChoice", "ProgId") or ""
        is_def = http_prog.lower() == "guardline-fp.url" and https_prog.lower() == "guardline-fp.url"
        return {"installed": eng is not None, "is_default": is_def, "http": http_prog, "https": https_prog}

    def browser_set_default(self) -> dict:
        eng = self._find_browser_engine()
        if not eng:
            return {"ok": False, "error": "请先选择可用的浏览器。"}
        if not IS_WIN:
            open_external_url("x-apple.systempreferences:com.apple.preference.general")
            return {"ok": True, **self.browser_default_read(), "message": "已打开 macOS 系统设置，可在「桌面与程序坞 / 通用」中选择默认网页浏览器。"}
        chrome_exe = str(eng) if eng.is_file() else str(eng / "chrome.exe")
        ps_script = r"""
$ErrorActionPreference='Stop'
$base='HKCU:\Software\Clients\StartMenuInternet\Guardline-FP'
$cap=$base+'\Capabilities'
$class='HKCU:\Software\Classes\Guardline-FP.URL'
$html='HKCU:\Software\Classes\Guardline-FP.HTML'
$icon='"'+$env:GL_FP_EXE+'",0'
$command='"'+$env:GL_FP_EXE+'" "%1"'
foreach($k in @($base,$cap,($cap+'\URLAssociations'),$class,($class+'\shell\open\command'),($class+'\DefaultIcon'),($base+'\shell\open\command'),($cap+'\FileAssociations'),($html+'\shell\open\command'),($html+'\DefaultIcon'),($base+'\DefaultIcon'))) { New-Item -Path $k -Force | Out-Null }
Set-Item -LiteralPath $base -Value 'Guardline-FP'
Set-ItemProperty -LiteralPath $cap -Name ApplicationName -Value 'Guardline 独立浏览器'
Set-ItemProperty -LiteralPath $cap -Name ApplicationDescription -Value 'Guardline isolated workspace browser'
Set-ItemProperty -LiteralPath $cap -Name ApplicationIcon -Value $icon
foreach($ext in @('.htm','.html')) { Set-ItemProperty -LiteralPath ($cap+'\FileAssociations') -Name $ext -Value 'Guardline-FP.HTML' }
Set-Item -LiteralPath ($html+'\shell\open\command') -Value $command
Set-Item -LiteralPath ($html+'\DefaultIcon') -Value $icon
Set-Item -LiteralPath ($base+'\DefaultIcon') -Value $icon
foreach($proto in @('http','https')) { Set-ItemProperty -LiteralPath ($cap+'\URLAssociations') -Name $proto -Value 'Guardline-FP.URL' }
Set-Item -LiteralPath $class -Value 'Guardline-FP URL'
Set-ItemProperty -LiteralPath $class -Name 'URL Protocol' -Value ''
Set-Item -LiteralPath ($class+'\shell\open\command') -Value $command
Set-Item -LiteralPath ($base+'\shell\open\command') -Value $command
Set-Item -LiteralPath ($class+'\DefaultIcon') -Value $icon
New-Item -Path 'HKCU:\Software\RegisteredApplications' -Force | Out-Null
Set-ItemProperty -LiteralPath 'HKCU:\Software\RegisteredApplications' -Name 'Guardline-FP' -Value 'Software\Clients\StartMenuInternet\Guardline-FP\Capabilities'
"""
        env = dict(os.environ, GL_FP_EXE=chrome_exe)
        enc_ps = base64.b64encode(ps_script.encode("utf-16-le")).decode("ascii")
        r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-EncodedCommand", enc_ps],
                           env=env, capture_output=True, creationflags=CREATE_NO_WINDOW)
        if r.returncode != 0:
            return {"ok": False, "error": "设置默认浏览器失败，请重试。"}
        open_external_url("ms-settings:defaultapps?registeredAppUser=Guardline-FP")
        return {"ok": True, **self.browser_default_read(), "message": "已打开 Windows 设置，请选择“Guardline 独立浏览器”。"}

    def browser_download_engine(self, kernel_id: str = "", force_ext_capable: bool = False, auto_open_after: bool = False) -> dict:
        sel_id, _ = self._get_selected_kernel_meta()
        target_id = (kernel_id or sel_id or "fp_chromium").strip().lower()
        if IS_MAC and target_id == "fp_chromium":
            _fp_blk = self._mac_fp_unsupported_reason()
            if _fp_blk:
                return {"ok": False, "error": _fp_blk + "。"}
        if target_id not in ("fp_chromium", "firefox", "librewolf", "floorp"):
            return {"ok": False, "error": "该浏览器需自行安装，面板不提供下载。"}

        # 若为内置双内核且安装包自带离线包尚未解压，直接秒级本地解压即可，无需走公网下载
        if target_id in ("fp_chromium", "firefox"):
            try:
                self._ensure_bundled_engines_unpacked(only_id=target_id)
            except Exception:
                pass
        _, kernels = self._active_kernel_info(ensure_unpacked=False)
        k_item = next((x for x in kernels if x["id"] == target_id), None)
        if k_item and k_item.get("exe_path") and Path(k_item["exe_path"]).is_file():
            self._set_selected_kernel_meta(target_id, None)
            self._sync_shared_browser_engine_json()
            return {"ok": True, "message": f"「{k_item['name']}」已可使用，无需下载。"}

        if not self._op_lock.acquire(blocking=False):
            return {"ok": False, "error": "上一项操作仍在进行，请稍候。"}

        def _stream_dl(url: str, dest: Path, label: str, ctx_ssl) -> str:
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 Guardline/3.4.9"})
            h = hashlib.sha256()
            with urllib.request.urlopen(req, timeout=60, context=ctx_ssl) as resp:
                tot = int(resp.headers.get("Content-Length") or 0)
                got = 0
                last_t = 0.0
                with dest.open("wb") as fp:
                    while True:
                        chunk = resp.read(262144)
                        if not chunk:
                            break
                        fp.write(chunk)
                        h.update(chunk)
                        got += len(chunk)
                        now = time.monotonic()
                        if now - last_t >= 0.35:
                            last_t = now
                            mb = got / 1048576
                            tmb = tot / 1048576 if tot else 0
                            self._act_step(f"正在下载 {label}：{mb:.1f} / {tmb:.1f} MB" if tot else f"正在下载 {label}：{mb:.1f} MB", got, tot)
            return h.hexdigest().lower()

        def _deploy_mac_dmg(dmg_path: Path, app_glob: str, dst_dir: Path, ver_str: str) -> Path:
            dst_dir.mkdir(parents=True, exist_ok=True)
            mnt = dmg_path.parent / f"mnt_{secrets.token_hex(4)}"
            mnt.mkdir(parents=True, exist_ok=True)
            subprocess.run(["hdiutil", "attach", "-nobrowse", "-readonly", "-mountpoint", str(mnt), str(dmg_path)], check=True, timeout=90)
            try:
                apps = list(mnt.glob(app_glob))
                if not apps:
                    raise RuntimeError(f"安装包缺少 {app_glob}")
                dst_app = dst_dir / apps[0].name
                if dst_app.exists():
                    shutil.rmtree(dst_app, ignore_errors=True)
                subprocess.run(["ditto", str(apps[0]), str(dst_app)], check=True, timeout=120)
            finally:
                subprocess.run(["hdiutil", "detach", str(mnt), "-force"], capture_output=True)
            subprocess.run(["xattr", "-cr", str(dst_app)], capture_output=True)
            if ver_str:
                try:
                    (dst_app / "Contents" / "MacOS" / "version.txt").write_text(ver_str + "\n", encoding="utf-8")
                except Exception:
                    pass
            return dst_app

        def _worker():
            ctx_ssl = ssl.create_default_context()
            try:
                ENGINES_ROOT.mkdir(parents=True, exist_ok=True)
                if target_id == "firefox":
                    self._act_start("engine", "正在查找 Firefox 最新版…")
                    vreq = urllib.request.Request("https://product-details.mozilla.org/1.0/firefox_versions.json", headers={"User-Agent": "Mozilla/5.0 Guardline"})
                    fx_ver = str(json.loads(urllib.request.urlopen(vreq, timeout=20, context=ctx_ssl).read().decode("utf-8")).get("LATEST_FIREFOX_VERSION") or "136.0").strip()
                    dst_dir = ENGINES_ROOT / "firefox"
                    with tempfile.TemporaryDirectory(prefix="gl_fx_dl_") as tmpd:
                        tp = Path(tmpd)
                        if IS_MAC:
                            dmg_p = tp / "firefox.dmg"
                            _stream_dl("https://download.mozilla.org/?product=firefox-latest-ssl&os=osx&lang=zh-CN", dmg_p, f"Mozilla Firefox {fx_ver}", ctx_ssl)
                            self._act_step("正在安装 Firefox…", 1, 1)
                            dst_app = _deploy_mac_dmg(dmg_p, "*.app", dst_dir, fx_ver)
                            dist_d = dst_app / "Contents" / "Resources" / "distribution"
                        else:
                            exe_p = tp / "fx_setup.exe"
                            _stream_dl("https://download.mozilla.org/?product=firefox-latest-ssl&os=win64&lang=zh-CN", exe_p, f"Mozilla Firefox {fx_ver}", ctx_ssl)
                            self._act_step("正在安装 Firefox…", 1, 1)
                            ext = tp / "ext"
                            rc = subprocess.run([str(exe_p), f"/ExtractDir={ext}"], capture_output=True, creationflags=CREATE_NO_WINDOW, timeout=120)
                            exes = list(ext.glob("**/firefox.exe"))
                            if rc.returncode != 0 or not exes:
                                raise RuntimeError("Firefox 安装包无法打开")
                            src_d = exes[0].parent
                            (src_d / "version.txt").write_text(fx_ver + "\n", encoding="utf-8")
                            stage = ENGINES_ROOT / f".fx-stage-{secrets.token_hex(4)}"
                            _copytree_long(src_d, stage)
                            if dst_dir.exists():
                                _rmtree_long(dst_dir)
                            os.replace(_win_long(stage), _win_long(dst_dir))
                            dist_d = dst_dir / "distribution"
                        dist_d.mkdir(parents=True, exist_ok=True)
                        (dist_d / "policies.json").write_text(json.dumps({
                            "policies": {
                                "DisableAppUpdate": True, "DontCheckDefaultBrowser": True,
                                "DisableTelemetry": True, "DisableFirefoxStudies": True, "DisablePocket": True,
                            }
                        }, indent=2), encoding="utf-8")
                    self._set_selected_kernel_meta("firefox", None)
                    self._sync_shared_browser_engine_json()
                    if auto_open_after:
                        try:
                            self._launch_browser_internal([])
                        except Exception:
                            pass
                    self._act_finish(True, f"Firefox {fx_ver} 安装完成。")
                    return

                if target_id == "librewolf":
                    self._act_start("engine", "正在查找 LibreWolf 最新版…")
                    lreq = urllib.request.Request("https://gitlab.com/api/v4/projects/44042130/releases/permalink/latest", headers={"User-Agent": "Mozilla/5.0 Guardline"})
                    lw_meta = json.loads(urllib.request.urlopen(lreq, timeout=20, context=ctx_ssl).read().decode("utf-8"))
                    lw_ver = str(lw_meta.get("tag_name") or "").lstrip("v") or "latest"
                    links = ((lw_meta.get("assets") or {}).get("links") or [])
                    dst_dir = ENGINES_ROOT / "librewolf"
                    with tempfile.TemporaryDirectory(prefix="gl_lw_dl_") as tmpd:
                        tp = Path(tmpd)
                        if IS_MAC:
                            arch_kw = "macos-arm64-package.dmg" if platform.machine() == "arm64" else "macos-x86_64-package.dmg"
                            hit = next((x for x in links if arch_kw in str(x.get("name") or "").lower() or arch_kw in str(x.get("direct_asset_url") or x.get("url") or "").lower()), None)
                            if not hit:
                                raise RuntimeError(f"未找到 LibreWolf macOS ({arch_kw}) 发行包")
                            dl_u = str(hit.get("direct_asset_url") or hit.get("url"))
                            dmg_p = tp / "librewolf.dmg"
                            _stream_dl(dl_u, dmg_p, f"LibreWolf {lw_ver}", ctx_ssl)
                            self._act_step("正在安装 LibreWolf…", 1, 1)
                            _deploy_mac_dmg(dmg_p, "*.app", dst_dir, lw_ver)
                        else:
                            hit = next((x for x in links if "windows-x86_64-portable.zip" in str(x.get("name") or "").lower() and not str(x.get("name") or "").lower().endswith(".sha256sum")), None)
                            if not hit:
                                raise RuntimeError("未找到 LibreWolf 下载文件")
                            dl_u = str(hit.get("direct_asset_url") or hit.get("url"))
                            zp = tp / "librewolf.zip"
                            _stream_dl(dl_u, zp, f"LibreWolf {lw_ver} Portable", ctx_ssl)
                            self._act_step("正在安装 LibreWolf…", 1, 1)
                            ext = tp / "ext"
                            with zipfile.ZipFile(zp) as zf:
                                zf.extractall(ext)
                            exes = list(ext.glob("**/librewolf.exe"))
                            if not exes:
                                raise RuntimeError("LibreWolf 安装包不完整")
                            src_d = exes[0].parent
                            (src_d / "version.txt").write_text(lw_ver + "\n", encoding="utf-8")
                            stage = ENGINES_ROOT / f".lw-stage-{secrets.token_hex(4)}"
                            _copytree_long(src_d, stage)
                            if dst_dir.exists():
                                _rmtree_long(dst_dir)
                            os.replace(_win_long(stage), _win_long(dst_dir))
                    self._set_selected_kernel_meta("librewolf", None)
                    self._sync_shared_browser_engine_json()
                    if auto_open_after:
                        try:
                            self._launch_browser_internal([])
                        except Exception:
                            pass
                    self._act_finish(True, f"LibreWolf {lw_ver} 安装完成。")
                    return

                if target_id == "floorp":
                    self._act_start("engine", "正在查找 Floorp 最新版…")
                    freq = urllib.request.Request("https://api.github.com/repos/Floorp-Projects/Floorp/releases/latest", headers={"User-Agent": "Mozilla/5.0 Guardline"})
                    fl_meta = json.loads(urllib.request.urlopen(freq, timeout=20, context=ctx_ssl).read().decode("utf-8"))
                    fl_ver = str(fl_meta.get("tag_name") or "").lstrip("v") or "latest"
                    assets = fl_meta.get("assets") or []
                    dst_dir = ENGINES_ROOT / "floorp"
                    with tempfile.TemporaryDirectory(prefix="gl_fl_dl_") as tmpd:
                        tp = Path(tmpd)
                        if IS_MAC:
                            hit = next((a for a in assets if str(a.get("name") or "").lower().endswith(".dmg") and "mac" in str(a.get("name") or "").lower()), None)
                            if not hit:
                                raise RuntimeError("未找到 Floorp 下载文件")
                            dmg_p = tp / "floorp.dmg"
                            _stream_dl(str(hit["browser_download_url"]), dmg_p, f"Floorp {fl_ver}", ctx_ssl)
                            self._act_step("正在安装 Floorp…", 1, 1)
                            _deploy_mac_dmg(dmg_p, "*.app", dst_dir, fl_ver)
                        else:
                            hit = next((a for a in assets if "windows-x86_64.installer.exe" in str(a.get("name") or "").lower()), None)
                            if not hit:
                                raise RuntimeError("未找到 Floorp 下载文件")
                            exe_p = tp / "floorp_setup.exe"
                            _stream_dl(str(hit["browser_download_url"]), exe_p, f"Floorp {fl_ver}", ctx_ssl)
                            self._act_step("正在安装 Floorp…", 1, 1)
                            ext = tp / "ext"
                            rc = subprocess.run([str(exe_p), f"/ExtractDir={ext}"], capture_output=True, creationflags=CREATE_NO_WINDOW, timeout=120)
                            exes = list(ext.glob("**/floorp.exe"))
                            if rc.returncode != 0 or not exes:
                                raise RuntimeError("Floorp 安装包无法打开")
                            src_d = exes[0].parent
                            (src_d / "version.txt").write_text(fl_ver + "\n", encoding="utf-8")
                            stage = ENGINES_ROOT / f".fl-stage-{secrets.token_hex(4)}"
                            _copytree_long(src_d, stage)
                            if dst_dir.exists():
                                _rmtree_long(dst_dir)
                            os.replace(_win_long(stage), _win_long(dst_dir))
                    self._set_selected_kernel_meta("floorp", None)
                    self._sync_shared_browser_engine_json()
                    if auto_open_after:
                        try:
                            self._launch_browser_internal([])
                        except Exception:
                            pass
                    self._act_finish(True, f"Floorp {fl_ver} 安装完成。")
                    return

                # 默认：fp_chromium（Windows Fingerprint-Chromium / macOS Chrome for Testing）
                if IS_MAC:
                    plat_key = "mac-arm64" if platform.machine() == "arm64" else "mac-x64"
                    self._act_start("engine", "正在查找独立浏览器最新版…")
                    meta_req = urllib.request.Request(
                        "https://googlechromelabs.github.io/chrome-for-testing/last-known-good-versions-with-downloads.json",
                        headers={"User-Agent": "Mozilla/5.0 Guardline"},
                    )
                    with urllib.request.urlopen(meta_req, timeout=20, context=ctx_ssl) as mr:
                        meta = json.loads(mr.read().decode("utf-8"))
                    stable = meta["channels"]["Stable"]
                    cft_ver = stable["version"]
                    dl_url = next(x["url"] for x in stable["downloads"]["chrome"] if x["platform"] == plat_key)
                    LOCAL_ENGINE_DIR.mkdir(parents=True, exist_ok=True)
                    with tempfile.TemporaryDirectory(prefix="gl_mac_br_") as tmpd:
                        zpath = Path(tmpd) / "chrome-mac.zip"
                        _stream_dl(dl_url, zpath, f"Chrome for Testing {cft_ver}", ctx_ssl)
                        self._act_step("正在安装独立浏览器…", 1, 1)
                        subprocess.run(["ditto", "-x", "-k", str(zpath), str(tmpd)], check=True, timeout=120)
                        apps = list(Path(tmpd).glob("**/Google Chrome for Testing.app"))
                        if not apps:
                            raise RuntimeError("安装包不完整")
                        dst_app = LOCAL_ENGINE_DIR / "Google Chrome for Testing.app"
                        if dst_app.exists():
                            shutil.rmtree(dst_app, ignore_errors=True)
                        shutil.move(str(apps[0]), str(dst_app))
                        subprocess.run(["xattr", "-cr", str(dst_app)], capture_output=True)
                        (dst_app / "Contents" / "MacOS" / "version.txt").write_text(cft_ver + "\n", encoding="utf-8")
                    self._set_selected_kernel_meta("fp_chromium", None)
                    self._sync_shared_browser_engine_json()
                    if auto_open_after:
                        try:
                            self._launch_browser_internal([])
                        except Exception:
                            pass
                    self._act_finish(True, "独立浏览器安装完成" + ("，插件已安装，正在启动。" if auto_open_after else "，可以使用。"))
                    return

                self._act_start("engine", "正在下载独立浏览器…")
                LOCAL_ENGINE_DIR.parent.mkdir(parents=True, exist_ok=True)
                with tempfile.TemporaryDirectory(prefix="gl_fp_dl_") as tmpd:
                    zpath = Path(tmpd) / "browser.zip"
                    digest = _stream_dl(BROWSER_ENGINE_URL, zpath, f"Fingerprint-Chromium {BROWSER_ENGINE_VERSION}", ctx_ssl)
                    if digest != BROWSER_ENGINE_SHA256.lower():
                        raise RuntimeError("下载文件不完整，请重试。")
                    self._act_step("正在安装独立浏览器…", 1, 1)
                    ext = Path(tmpd) / "ext"
                    with zipfile.ZipFile(zpath) as zf:
                        for info in zf.infolist():
                            p = Path(info.filename)
                            if p.is_absolute() or ".." in p.parts:
                                raise RuntimeError("压缩包路径异常")
                        zf.extractall(ext)
                    exes = list(ext.glob("**/chrome.exe"))
                    if len(exes) != 1:
                        raise RuntimeError("安装包不完整")
                    src_dir = exes[0].parent
                    (src_dir / "version.txt").write_text(BROWSER_ENGINE_VERSION + "\n", encoding="utf-8")
                    stage = LOCAL_ENGINE_DIR.parent / f".WindowsBrowser-stage-{secrets.token_hex(4)}"
                    _copytree_long(src_dir, stage)
                    if LOCAL_ENGINE_DIR.exists():
                        _rmtree_long(LOCAL_ENGINE_DIR)
                    os.replace(_win_long(stage), _win_long(LOCAL_ENGINE_DIR))
                self._set_selected_kernel_meta("fp_chromium", None)
                self._sync_shared_browser_engine_json()
                self._act_finish(True, f"独立浏览器安装完成。")
            except Exception as e:
                self._act_finish(False, f"下载失败：{plain_err(e)}")
            finally:
                self._op_lock.release()

        threading.Thread(target=_worker, daemon=True, name="fp-engine-dl").start()
        return {"ok": True, "started": True}

    # -------------------------------------------------- 傻瓜设置一键动作
    def quick_action(self, kind: str, region_id: str) -> dict:
        if kind == "chrome":
            return self.browser_align_chrome(region_id, also_from_rotate=False)
        if kind == "cache":
            r = self.browser_clear(include_site_data=False, reset_profile=False)
            if r.get("ok"):
                r["message"] = "缓存已清理，登录状态与书签已保留。"
            return r
        if kind == "fingerprint":
            return self.browser_rotate(region_id)
        if kind == "system":
            return self.system_set_region(region_id)
        return {"ok": False, "error": "不支持该操作。"}

    # -------------------------------------------------- 电脑环境设置 & AI 视角与仿真时区实时透视
    _AI_APP_CATALOG = (
        ("claude", "Claude 桌面端", ("claude.exe",), 0, [
            r"%LOCALAPPDATA%\AnthropicClaude\claude.exe",
            r"%LOCALAPPDATA%\Programs\Claude\Claude.exe",
        ]),
        ("cursor", "Cursor", ("cursor.exe",), 47932, [
            r"%LOCALAPPDATA%\Programs\cursor\Cursor.exe",
            r"%PROGRAMFILES%\Cursor\Cursor.exe",
        ]),
        ("windsurf", "Windsurf", ("windsurf.exe",), 47936, [
            r"%LOCALAPPDATA%\Programs\Windsurf\Windsurf.exe",
        ]),
        ("chatgpt", "ChatGPT 桌面端", ("chatgpt.exe",), 47937, [
            r"%LOCALAPPDATA%\Programs\ChatGPT\ChatGPT.exe",
        ]),
        ("grok", "Grok 桌面端", ("grok bot.exe", "grok.exe"), 47935, [
            r"%LOCALAPPDATA%\Programs\Grok\Grok.exe",
        ]),
        ("opencode", "OpenCode", ("opencode.exe",), 47934, [
            r"%LOCALAPPDATA%\Programs\opencode\opencode.exe",
        ]),
        ("devin", "Devin", ("devin.exe",), 47933, [
            r"%LOCALAPPDATA%\Programs\Devin\Devin.exe",
        ]),
        ("poe", "Perplexity / Poe", ("perplexity.exe", "poe.exe"), 47938, []),
    )

    @staticmethod
    def _detect_msix_and_shortcut_ai_apps() -> tuple[set[str], bool]:
        """毫秒级识别 Windows 商店 MSIX 版 AI 应用（如 OpenAI.Codex / ChatGPT、Anthropic Claude）及桌面/开始菜单快捷方式。"""
        found_ids: set[str] = set()
        has_codex_cli = False
        if IS_WIN:
            try:
                kpath = r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages"
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, kpath) as hk:
                    idx = 0
                    while True:
                        try:
                            nm = winreg.EnumKey(hk, idx).lower()
                            idx += 1
                        except OSError:
                            break
                        if nm.startswith(("openai.codex", "openai.chatgpt")):
                            found_ids.add("chatgpt")
                            has_codex_cli = True
                        elif nm.startswith(("claude_", "anthropic.")):
                            found_ids.add("claude")
                        elif "perplexity" in nm:
                            found_ids.add("poe")
            except Exception:
                pass
            lnk_dirs = [
                USER_HOME / "Desktop",
                Path(os.environ.get("PUBLIC", r"C:\Users\Public")) / "Desktop",
                APPDATA / "Microsoft" / "Windows" / "Start Menu" / "Programs",
                Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData")) / "Microsoft" / "Windows" / "Start Menu" / "Programs",
            ]
            kw_map = (
                ("chatgpt", "chatgpt"),
                ("claude", "claude"),
                ("cursor", "cursor"),
                ("windsurf", "windsurf"),
                ("grok", "grok"),
                ("opencode", "opencode"),
                ("devin", "devin"),
                ("perplexity", "poe"),
                ("poe", "poe"),
            )
            for d in lnk_dirs:
                if not d.is_dir():
                    continue
                try:
                    for root, _dirs, files in os.walk(d):
                        for fn in files:
                            low = fn.lower()
                            if not low.endswith((".lnk", ".appref-ms")):
                                continue
                            stem = low.rsplit(".", 1)[0]
                            for kw, aid in kw_map:
                                if stem == kw or stem.startswith(kw + " ") or (" " + kw) in stem:
                                    found_ids.add(aid)
                        # Limit depth to 2 levels for instant scan
                        if Path(root) != d:
                            _dirs[:] = []
                except Exception:
                    pass
        elif IS_MAC:
            mac_map = (
                ("chatgpt", "/Applications/ChatGPT.app"),
                ("claude", "/Applications/Claude.app"),
                ("cursor", "/Applications/Cursor.app"),
                ("windsurf", "/Applications/Windsurf.app"),
                ("grok", "/Applications/Grok.app"),
                ("opencode", "/Applications/OpenCode.app"),
                ("devin", "/Applications/Devin.app"),
                ("poe", "/Applications/Perplexity.app"),
            )
            for aid, ap in mac_map:
                if Path(ap).exists() or (USER_HOME / ap.lstrip("/")).exists():
                    found_ids.add(aid)
        return found_ids, has_codex_cli

    @staticmethod
    def _win32_tz_convert(win_tz_name: str, now_utc) -> tuple | None:
        if not IS_WIN or not win_tz_name:
            return None
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, rf"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Time Zones\{win_tz_name}") as hk:
                tzi_raw, _ = winreg.QueryValueEx(hk, "TZI")
            if not isinstance(tzi_raw, (bytes, bytearray)) or len(tzi_raw) < 44:
                return None

            class _SYSTEMTIME(ctypes.Structure):
                _fields_ = [
                    ("wYear", ctypes.c_uint16), ("wMonth", ctypes.c_uint16),
                    ("wDayOfWeek", ctypes.c_uint16), ("wDay", ctypes.c_uint16),
                    ("wHour", ctypes.c_uint16), ("wMinute", ctypes.c_uint16),
                    ("wSecond", ctypes.c_uint16), ("wMilliseconds", ctypes.c_uint16),
                ]

            class _TZI(ctypes.Structure):
                _fields_ = [
                    ("Bias", ctypes.c_int32),
                    ("StandardName", ctypes.c_wchar * 32),
                    ("StandardDate", _SYSTEMTIME),
                    ("StandardBias", ctypes.c_int32),
                    ("DaylightName", ctypes.c_wchar * 32),
                    ("DaylightDate", _SYSTEMTIME),
                    ("DaylightBias", ctypes.c_int32),
                ]

            bias, std_bias, dlt_bias = struct.unpack_from("<3l", tzi_raw, 0)
            sd = struct.unpack_from("<8H", tzi_raw, 12)
            dd = struct.unpack_from("<8H", tzi_raw, 28)
            tzi = _TZI()
            tzi.Bias = bias
            tzi.StandardBias = std_bias
            tzi.DaylightBias = dlt_bias
            tzi.StandardDate = _SYSTEMTIME(*sd)
            tzi.DaylightDate = _SYSTEMTIME(*dd)
            ust = _SYSTEMTIME(now_utc.year, now_utc.month, 0, now_utc.day, now_utc.hour, now_utc.minute, now_utc.second, now_utc.microsecond // 1000)
            lst = _SYSTEMTIME()
            if ctypes.windll.kernel32.SystemTimeToTzSpecificLocalTime(ctypes.byref(tzi), ctypes.byref(ust), ctypes.byref(lst)):
                from datetime import datetime
                loc_naive = datetime(lst.wYear, lst.wMonth, lst.wDay, lst.wHour, lst.wMinute, lst.wSecond)
                utc_naive = datetime(now_utc.year, now_utc.month, now_utc.day, now_utc.hour, now_utc.minute, now_utc.second)
                tot_min = int(round((loc_naive - utc_naive).total_seconds() / 60.0))
                return loc_naive, tot_min
        except Exception:
            pass
        return None

    @classmethod
    def _format_tz_clock(cls, iana_tz: str, corr_ms: int = 0) -> dict:
        from datetime import datetime, timezone, timedelta
        now_utc = datetime.now(timezone.utc) + timedelta(milliseconds=int(corr_ms or 0))
        zi = None
        try:
            from zoneinfo import ZoneInfo
            zi = ZoneInfo(iana_tz)
        except Exception:
            zi = None
        if zi is not None:
            dt = now_utc.astimezone(zi)
            off = dt.utcoffset() or timedelta(0)
            tot_min = int(round(off.total_seconds() / 60.0))
        else:
            win_tz = _IANA_TO_WIN.get(iana_tz) or _IANA_TO_WIN.get(normalize_iana_tz(iana_tz)) or ""
            conv = cls._win32_tz_convert(win_tz, now_utc)
            if conv is not None:
                dt, tot_min = conv
            else:
                dt = now_utc.astimezone()
                off = dt.utcoffset() or timedelta(0)
                tot_min = int(round(off.total_seconds() / 60.0))
        abs_m = abs(tot_min)
        sign = "+" if tot_min >= 0 else "-"
        return {
            "iana_tz": iana_tz,
            "date": dt.strftime("%Y-%m-%d"),
            "time": dt.strftime("%H:%M:%S"),
            "short_time": dt.strftime("%H:%M"),
            "utc_offset": f"UTC{sign}{abs_m // 60:02d}:{abs_m % 60:02d}",
            "offset_min": tot_min,
        }

    def _run_native_tz_hook_probe(self, target_iana_tz: str) -> dict:
        t0 = time.monotonic()
        if IS_WIN:
            self._sync_exit_region_env_file()
            launcher = self._ensure_ai_launcher_staged()
            if launcher and launcher.is_file():
                try:
                    r = subprocess.run(
                        [str(launcher), "--gl-wait", "--gl-cli", f"--gl-target={launcher}", "--gl-probe-child"],
                        capture_output=True, creationflags=CREATE_NO_WINDOW, timeout=3.5,
                    )
                    raw = (r.stdout or b"").decode("utf-8", "replace").strip()
                    if raw:
                        line = raw.splitlines()[-1].strip()
                        doc = json.loads(line)
                        if isinstance(doc, dict) and doc.get("ok"):
                            doc["elapsed_ms"] = int(round((time.monotonic() - t0) * 1000.0))
                            doc["engine"] = "Win32 GuardlineTzHook.dll"
                            return doc
                except Exception as e:
                    return {"ok": False, "error": plain_err(e), "elapsed_ms": int(round((time.monotonic() - t0) * 1000.0))}
        else:
            try:
                env = os.environ.copy()
                if target_iana_tz:
                    env["TZ"] = target_iana_tz
                r = subprocess.run(["/bin/date", "+%Y-%m-%d %H:%M:%S|%z|%Z"], capture_output=True, text=True, env=env, timeout=2.5)
                parts = (r.stdout or "").strip().split("|")
                if len(parts) >= 2:
                    z = parts[1].strip()
                    off_lbl = f"UTC{z[:3]}:{z[3:5]}" if len(z) >= 5 else "UTC"
                    return {
                        "ok": True,
                        "hook_loaded": True,
                        "win_tz_key": target_iana_tz,
                        "std_name": parts[2].strip() if len(parts) > 2 else target_iana_tz,
                        "local_time": parts[0].strip(),
                        "utc_offset": off_lbl,
                        "env_tz": target_iana_tz,
                        "browser_routed": True,
                        "elapsed_ms": int(round((time.monotonic() - t0) * 1000.0)),
                        "engine": "POSIX TZ Runtime",
                    }
            except Exception as e:
                return {"ok": False, "error": plain_err(e)}
        return {"ok": False, "error": "测试程序未就绪"}

    def ai_view_probe(self, run_live_hook: bool = True) -> dict:
        """汇总『本机右下角保留环境』与『各个 AI 客户端 / 终端 CLI / 浏览器内核眼里读到的仿真时区与环境』，并支持实时底层钩子进程级核验。"""
        sys_info = self.system_read()
        host_iana = str(sys_info.get("timezone") or "")
        host_raw = str(sys_info.get("raw_windows_tz") or host_iana)
        host_lang = str((sys_info.get("languages") or ["zh-CN"])[0] or "zh-CN")
        host_loc = str(sys_info.get("locale") or host_lang)
        host_clk = self._format_tz_clock(host_iana, 0)

        # 若尚未探测过出口且请求实时核验，轻量探测一次
        if not self._machine_exit_cache and run_live_hook and not os.environ.get("PANEL_PAGE"):
            try:
                self._probe_exit_geo(force=False)
            except Exception:
                pass
        ex = self._machine_exit_cache if isinstance(self._machine_exit_cache, dict) else {}
        ex_reg = (ex.get("region") or {}) if isinstance(ex, dict) else {}

        payload = self._build_region_sync_payload()
        sync_enabled = bool(payload.get("enabled"))
        detected = bool(payload.get("detected", False))
        exit_cc = str(payload.get("exitCountry") or ex.get("country") or "").upper()
        mode = str(payload.get("mode") or "auto")
        is_cn_auto = (exit_cc == "CN" and mode == "auto")
        sim_active = bool(payload.get("effEnabled", sync_enabled and detected and not is_cn_auto))

        target_iana = str(payload.get("tz") or host_iana)
        eff_iana = target_iana if sim_active else host_iana
        eff_win_tz = (_IANA_TO_WIN.get(eff_iana) or _IANA_TO_WIN.get(normalize_iana_tz(eff_iana)) or eff_iana) if sim_active else host_raw
        corr_ms = int(payload.get("correctionMs") or 0) if sim_active else 0
        skew_ms = int(payload.get("skewMs") or 0)
        ai_clk = self._format_tz_clock(eff_iana, corr_ms)
        eff_locale = str(payload.get("locale") or "en-US") if sim_active else host_loc.replace("_", "-")
        eff_accept_lang = str(payload.get("acceptLang") or "en-US,en;q=0.9") if sim_active else f"{eff_locale},en;q=0.8"

        ex_tz = str(ex_reg.get("timezone") or ex.get("timezone") or "")
        ex_cc = str(ex_reg.get("country") or exit_cc or "")
        if ex_cc and ex_cc != "CN":
            exit_aligned = bool(eff_iana == ex_tz or (sim_active and str(payload.get("country") or "").upper() == ex_cc))
        elif ex_cc == "CN":
            exit_aligned = True
        else:
            exit_aligned = sim_active

        hook_probe = self._run_native_tz_hook_probe(eff_iana) if run_live_hook else {"ok": False, "skipped": True}

        # 扫描本机已安装 / 正在运行的桌面 AI 应用
        running_exes: set[str] = set()
        procs = list(_iter_user_processes())
        for _pid, exe, img, cmd in procs:
            el = (exe or "").lower()
            il = (img or "").lower()
            if el == "claude.exe" and "\\.local\\bin\\" in il:
                continue
            if IS_MAC and ".app/contents/macos/" not in il:
                continue  # 命令行工具与桌面软件同名，不能算桌面版在运行
            if el:
                running_exes.add(el)
        cdp_ports_active = {int(k.split(":", 1)[0]) for k in list(self._ai_cdp_conns.keys()) if ":" in k}
        bkp_exes: set[str] = set()
        try:
            bkp_doc = _read_json_safe(ISOLATION_DIR / "ai_shortcut_backups.json") or {}
            if isinstance(bkp_doc, dict):
                for v in bkp_doc.values():
                    tp = str((v.get("target") if isinstance(v, dict) else "") or "")
                    if tp and Path(tp).is_file():
                        bkp_exes.add(Path(tp).name.lower())
        except Exception:
            pass

        msix_or_lnk_ids, has_codex_cli = self._detect_msix_and_shortcut_ai_apps()

        desktop_apps = []
        for aid, aname, exe_names, cdp_p, cand_paths in self._AI_APP_CATALOG:
            mac_stems = {e[:-4] if e.endswith(".exe") else e for e in exe_names}
            is_run = any(e in running_exes for e in exe_names) or (IS_MAC and any(ms in running_exes for ms in mac_stems))
            is_inst = is_run or (aid in msix_or_lnk_ids) or any(e in bkp_exes for e in exe_names)
            if not is_inst and IS_WIN:
                for cp in cand_paths:
                    exp = Path(os.path.expandvars(cp))
                    if exp.is_file():
                        is_inst = True
                        break
            desktop_apps.append({
                "id": aid,
                "name": aname,
                "installed": is_inst,
                "running": is_run,
                "cdp_live": bool(cdp_p and cdp_p in cdp_ports_active),
                "hook_ready": sim_active,
            })

        act_kern, _all_kerns = self._active_kernel_info(ensure_unpacked=False)
        slot_dir, _ident_linked, _ident_row = self._active_browser_slot()
        bcfg = self._load_slot_cfg(slot_dir)
        prof_dir = self._slot_profile_dir_for(slot_dir, act_kern)
        br_running = self._is_profile_running(prof_dir, procs)
        if sim_active:
            br_tz = eff_iana
            br_lang = eff_locale
        elif not bcfg.get("follow_machine", True):
            br_tz = str(bcfg.get("timezone") or host_iana)
            br_lang = str(bcfg.get("language") or eff_locale)
        else:
            br_tz = host_iana
            br_lang = eff_locale

        cli_info = self._cli_cache if isinstance(getattr(self, "_cli_cache", None), dict) else {}
        cli_path = str(cli_info.get("path") or "")
        if not cli_path:
            if IS_WIN:
                cand_cli = USER_HOME / ".local" / "bin" / "claude.exe"
                if cand_cli.is_file():
                    cli_path = str(cand_cli)
            elif IS_MAC:
                for mc_cand in (
                    USER_HOME / ".local" / "bin" / "claude",
                    Path("/opt/homebrew/bin/claude"),
                    Path("/usr/local/bin/claude"),
                    USER_HOME / ".npm-global" / "bin" / "claude",
                ):
                    if mc_cand.is_file():
                        cli_path = str(mc_cand)
                        break
        if IS_MAC and not has_codex_cli:
            for cx_cand in (
                USER_HOME / ".local" / "bin" / "codex",
                Path("/opt/homebrew/bin/codex"),
                Path("/usr/local/bin/codex"),
            ):
                if cx_cand.is_file():
                    has_codex_cli = True
                    break

        vgeo_cfg = self.get_virtual_geo_config()
        vgeo_live = self._resolve_virtual_geo(
            eff_iana if (sim_active and detected) else "",
            str(payload.get("country") or "") if (sim_active and detected) else "",
            str(payload.get("label") or "") if (sim_active and detected) else "",
        )
        vgeo_active = bool(
            (sim_active and vgeo_live["mode"] == "auto" and isinstance(vgeo_live.get("lat"), (int, float)))
            or vgeo_live["mode"] in ("custom", "block")
        )
        vgeo_summary = {
            "active": vgeo_active,
            "mode": vgeo_live["mode"],
            "custom": vgeo_live["custom"],
            "preset_id": vgeo_cfg["preset_id"],
            "lat": vgeo_live["lat"],
            "lon": vgeo_live["lon"],
            "accuracy": vgeo_live["accuracy"],
            "city": vgeo_live["city"],
            "country": vgeo_live["country"],
            "source": vgeo_live["source"],
            "wifi_bssid_blocked": True,
        }

        ext_chrome = self.external_chrome_status(procs)
        ext_browsers = self._detect_external_browsers()

        return {
            "ok": True,
            "checked_at": int(time.time() * 1000),
            "sim_active": sim_active,
            "sync_enabled": sync_enabled,
            "is_cn_auto": is_cn_auto,
            "mode": mode,
            "exit_aligned": exit_aligned,
            "host": {
                "iana_tz": host_iana,
                "win_tz": host_raw,
                "date": host_clk["date"],
                "time": host_clk["time"],
                "short_time": host_clk["short_time"],
                "utc_offset": host_clk["utc_offset"],
                "offset_min": host_clk["offset_min"],
                "language": host_lang,
                "locale": host_loc,
                "location_disabled": not bool(sys_info.get("location_enabled")),
            },
            "ai": {
                "iana_tz": eff_iana,
                "win_tz": eff_win_tz,
                "target_iana_tz": target_iana,
                "country": str(payload.get("country") or "") if sim_active else "",
                "region_label": str(payload.get("label") or ""),
                "date": ai_clk["date"],
                "time": ai_clk["time"],
                "short_time": ai_clk["short_time"],
                "utc_offset": ai_clk["utc_offset"],
                "offset_min": ai_clk["offset_min"],
                "locale": eff_locale,
                "accept_lang": eff_accept_lang,
                "skew_ms": skew_ms,
                "correction_ms": corr_ms,
                "oauth_kernel": str(act_kern.get("short_name") or "独立浏览器"),
                "oauth_kernel_family": str(act_kern.get("family") or "gecko"),
                "geo": vgeo_summary,
            },
            "virtual_geo": vgeo_summary,
            "geo_config": vgeo_cfg,
            "exit_geo": {
                "present": bool(ex.get("ip") or ex_cc),
                "ip": str(ex.get("ip") or ""),
                "country": ex_cc,
                "city": str(ex.get("city") or ""),
                "region_name": str(ex.get("region_name") or ""),
                "lat": ex.get("lat"),
                "lon": ex.get("lon"),
                "isp": str(ex.get("isp") or ""),
                "label": str(ex_reg.get("label") or ex.get("country") or "待检测出口"),
                "expected_tz": ex_tz or target_iana,
                "expected_locale": str(ex_reg.get("language") or payload.get("locale") or "en-US"),
                "tcp_os": str(self._exit_tcp_os or ""),
            },
            "hook_probe": hook_probe,
            "matrix": {
                "desktop_apps": desktop_apps,
                "cli": {
                    "claude_installed": bool(cli_path),
                    "codex_installed": bool(has_codex_cli),
                    "claude_version": str(cli_info.get("version") or ""),
                    "claude_path": cli_path,
                    "env_tz": eff_iana,
                    "env_lang": f"{eff_locale.replace('-', '_')}.UTF-8",
                    "oauth_kernel": str(act_kern.get("short_name") or "独立浏览器"),
                },
                "isolated_browser": {
                    "kernel_name": str(act_kern.get("name") or "独立浏览器"),
                    "kernel_short": str(act_kern.get("short_name") or "独立浏览器"),
                    "family": str(act_kern.get("family") or "gecko"),
                    "ready": bool(act_kern.get("installed")),
                    "running": br_running,
                    "tz": br_tz,
                    "locale": br_lang,
                    "seed": str(bcfg.get("seed") or ""),
                    "kr_ext_enabled": self._is_kr_ext_enabled(),
                },
                "system_browsers": {
                    "installed_list": [b["name"] for b in ext_browsers],
                    "chrome": ext_chrome,
                },
            },
        }

    def system_read(self) -> dict:
        return {
            "ok": True,
            "platform": "macos" if IS_MAC else "windows",
            "timezone": current_iana_timezone(),
            "raw_windows_tz": raw_windows_timezone(),
            "timezones": ALL_TIMEZONES,
            "automatic_timezone": auto_timezone_enabled(),
            "languages": [ui_display_language()],
            "locale": win_locale(),
            "location_enabled": location_enabled(),
        }

    def system_set_timezone(self, zone: str) -> dict:
        req = (zone or "").strip()
        if not IS_WIN:
            if req not in _ALL_TZ_SET:
                return {"ok": False, "error": f"不支持该时区：{req}"}
            self._act_start("system", f"正在同步 macOS 时区：{req}…")
            if current_iana_timezone() == req:
                msg = f"当前 macOS 系统时区为 {req}（独立浏览器已同步）。"
                self._act_finish(True, msg)
                return {"ok": True, "message": msg, "state": self.system_read()}
            r = subprocess.run(["systemsetup", "-settimezone", req], capture_output=True, text=True, timeout=5)
            if r.returncode == 0 and current_iana_timezone() == req:
                msg = f"macOS 系统时区已成功设为 {req}。"
                self._act_finish(True, msg)
                return {"ok": True, "message": msg, "state": self.system_read()}
            # 将目标时区同步写入当前独立浏览器槽位，确保浏览器环境即刻生效，同时引导系统偏好设置
            slot, _, _ = self._active_browser_slot()
            bcfg = self._load_slot_cfg(slot)
            bcfg["follow_machine"] = False
            bcfg["timezone"] = req
            _write_file_safe(slot / "config.json", json.dumps(bcfg, indent=2))
            open_external_url("x-apple.systempreferences:com.apple.preference.datetime")
            msg = f"独立浏览器时区已设为 {req}，并打开 macOS 日期与时间设置供管理员确认。"
            self._act_finish(True, msg)
            return {"ok": True, "message": msg, "state": self.system_read()}
        win_tz = _IANA_TO_WIN.get(req)
        if not win_tz:
            return {"ok": False, "error": f"不支持该时区：{req}"}
        self._act_start("system", f"正在修改系统时区：{req}…")
        r = subprocess.run(["tzutil", "/s", win_tz], capture_output=True, creationflags=CREATE_NO_WINDOW)
        if r.returncode != 0:
            open_external_url("ms-settings:dateandtime")
            msg = "Windows 拒绝修改时区，已打开系统设置，请手动更改。"
            self._act_finish(False, msg)
            return {"ok": False, "error": msg, "state": self.system_read()}
        actual = raw_windows_timezone()
        if actual.lower() != win_tz.lower():
            msg = "时区修改失败，请先关闭系统的“自动设置时区”。"
            self._act_finish(False, msg)
            return {"ok": False, "error": msg, "state": self.system_read()}
        msg = f"系统时区已更改为 {req}。"
        self._act_finish(True, msg)
        return {"ok": True, "message": msg, "state": self.system_read()}

    def _apply_win_language(self, language: str, locale_str: str | None) -> dict:
        lang_map = {
            "en": "en-US", "en-US": "en-US", "en-CA": "en-CA", "en-GB": "en-GB",
            "en-SG": "en-SG", "en-AU": "en-AU", "en-NZ": "en-NZ", "en-IE": "en-IE",
            "en-IN": "en-IN", "en-PH": "en-PH", "en-ZA": "en-ZA",
            "zh-Hans": "zh-CN", "zh-Hant": "zh-TW",
            "fr": "fr-FR", "de": "de-DE", "es": "es-ES", "it": "it-IT",
            "pt-BR": "pt-BR", "pt-PT": "pt-PT", "nl": "nl-NL", "sv": "sv-SE",
            "nb": "nb-NO", "da": "da-DK", "fi": "fi-FI",
            "pl": "pl-PL", "cs": "cs-CZ", "sk": "sk-SK", "hu": "hu-HU",
            "ro": "ro-RO", "bg": "bg-BG", "el": "el-GR", "hr": "hr-HR",
            "sl": "sl-SI", "sr": "sr-Latn-RS", "et": "et-EE", "lv": "lv-LV", "lt": "lt-LT",
            "tr": "tr-TR", "uk": "uk-UA", "ru": "ru-RU",
            "th": "th-TH", "vi": "vi-VN", "id": "id-ID", "ms": "ms-MY", "fil": "fil-PH",
            "bn": "bn-BD", "hi": "hi-IN", "ar": "ar-SA", "he": "he-IL",
            "ja": "ja-JP", "ko": "ko-KR",
        }
        tag = locale_str.replace("_", "-") if locale_str else lang_map.get(language, "")
        if not tag:
            return {"ok": False, "error": "不支持该语言。"}
        if not IS_WIN:
            loc_u = (locale_str or tag).replace("-", "_")
            subprocess.run(["defaults", "write", "-g", "AppleLanguages", "-array", tag, "en-US"], capture_output=True, timeout=4)
            subprocess.run(["defaults", "write", "-g", "AppleLocale", "-string", loc_u], capture_output=True, timeout=4)
            msg = f"macOS 用户首选语言与区域 ({tag}) 已保存（独立浏览器立即生效）。"
            return {"ok": True, "message": msg, "state": self.system_read()}
        env = dict(os.environ, CC_REGION_LANGUAGE=tag, CC_REGION_LOCALE=(locale_str or "").replace("_", "-"))
        enc_ps = base64.b64encode(WINDOWS_REGION_PS1.encode("utf-16-le")).decode("ascii")
        r = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-EncodedCommand", enc_ps],
            env=env, capture_output=True, creationflags=CREATE_NO_WINDOW,
        )
        out = r.stdout.decode("utf-8", "replace")
        if r.returncode != 0 or "CC_REGION_DONE=1" not in out:
            open_external_url("ms-settings:regionlanguage")
            return {"ok": False, "error": "语言修改失败，已打开系统设置，请手动更改。"}
        cur_disp = ui_display_language()
        matched = cur_disp == language or cur_disp.startswith(language.split("-")[0])
        msg = (
            f"系统语言已更改为 {tag}。"
            if matched
            else f"语言 {tag} 已保存，注销并重新登录后生效；如未生效，请先在系统中安装对应语言包。"
        )
        return {"ok": True, "message": msg, "state": self.system_read()}

    def system_set_language(self, language: str) -> dict:
        self._act_start("system", f"正在修改系统语言：{language}…")
        res = self._apply_win_language(language, None)
        self._act_finish(bool(res.get("ok")), res.get("message") or res.get("error") or "")
        return res

    def system_set_region(self, region_id: str = "auto") -> dict:
        rid = (region_id or "auto").strip()
        is_auto = rid in ("", "auto")
        try:
            if is_auto:
                self._act_start("system", "正在识别出口并同步时区与语言…")
            reg, ex = self._resolve_target_region(rid, force_probe=True)
        except Exception as e:
            msg = plain_err(e)
            self._act_finish(False, msg)
            return {"ok": False, "error": msg, "state": self.system_read()}
        self._act_start("system", f"正在按{'自动检测出口' if ex else '所选预设'}「{reg['label']}」同步时区与语言…")
        r_tz = self.system_set_timezone(reg["timezone"])
        r_lg = self._apply_win_language(reg["language"], reg["locale"])
        ok = bool(r_tz.get("ok")) and bool(r_lg.get("ok"))
        prefix = f"出口是「{reg['label']}」" if ex else f"按「{reg['label']}」设置"
        msg = " · ".join(filter(None, [prefix, r_tz.get("message") or r_tz.get("error"), r_lg.get("message") or r_lg.get("error")]))
        self._act_finish(ok, msg)
        return {"ok": ok, "message": msg, "error": "" if ok else msg, "state": self.system_read(), "exit_geo": self._machine_exit_cache}

    def system_disable_location(self) -> dict:
        if not IS_WIN:
            open_external_url("x-apple.systempreferences:com.apple.preference.security?Privacy_LocationServices")
            return {"ok": True, "message": "已打开 macOS 定位服务设置。", "state": self.system_read()}
        if location_enabled() is False:
            return {"ok": True, "message": "系统定位已处于关闭状态。", "state": self.system_read()}
        open_external_url("ms-settings:privacy-location")
        return {"ok": False, "error": "已打开系统设置，请关闭“位置服务”。", "state": self.system_read()}

    def system_open_settings(self, pane: str) -> dict:
        if not IS_WIN:
            mac_map = {
                "timezone": "x-apple.systempreferences:com.apple.preference.datetime",
                "language": "x-apple.systempreferences:com.apple.Localization-Settings.extension",
                "location": "x-apple.systempreferences:com.apple.preference.security?Privacy_LocationServices",
                "permissions": "x-apple.systempreferences:com.apple.preference.security",
            }
            open_external_url(mac_map.get(pane, "x-apple.systempreferences:com.apple.preference.security"))
            return {"ok": True}
        uri_map = {
            "timezone": "ms-settings:dateandtime",
            "language": "ms-settings:regionlanguage",
            "location": "ms-settings:privacy-location",
            "permissions": "ms-settings:privacy",
        }
        uri = uri_map.get(pane, "ms-settings:privacy")
        open_external_url(uri)
        return {"ok": True}

    # -------------------------------------------------- Claude 4 域名诊断 & 6 检测站 & 网络资源
    @staticmethod
    def _valid_semver(raw: bytes) -> bool:
        try:
            txt = raw.decode("ascii").strip()
            parts = txt.split(".")
            if len(parts) != 3:
                return False
            return all(p.isdigit() and (p == "0" or not p.startswith("0")) for p in parts)
        except Exception:
            return False

    @staticmethod
    def _valid_claude_redirect(req_url: str, location: str | None) -> bool:
        if not location or not location.strip():
            return False
        full = urllib.parse.urljoin(req_url, location.strip())
        u = urllib.parse.urlsplit(full)
        if u.scheme != "https" or u.username or u.password or (u.port not in (None, 443)):
            return False
        host = (u.hostname or "").lower()
        return any(host == d or host.endswith("." + d) for d in ("claude.ai", "claude.com", "anthropic.com"))

    def _probe_one_claude_domain(self, label: str, domain: str, url: str) -> dict:
        u = urllib.parse.urlsplit(url)
        host = u.hostname or domain
        path = (u.path or "/") + (f"?{u.query}" if u.query else "")
        t0 = time.perf_counter()
        conn = None
        try:
            ctx = ssl.create_default_context()
            raw_sock = socket.create_connection((host, 443), timeout=5.0)
            peer_ip = raw_sock.getpeername()[0]
            tls_sock = ctx.wrap_socket(raw_sock, server_hostname=host)
            tls_sock.settimeout(7.0)
            conn = http.client.HTTPSConnection(host, 443, timeout=7.0, context=ctx)
            conn.sock = tls_sock
            conn.request("GET", path, headers={"User-Agent": "Guardline-Probe/1.0", "Accept": "*/*", "Connection": "close"})
            resp = conn.getresponse()
            st = resp.status
            ms = int((time.perf_counter() - t0) * 1000)
            if domain == "downloads.claude.ai":
                body = resp.read(65)
                if st != 200:
                    return {"domain": label, "ok": False, "status_code": st, "latency_ms": ms, "ip": peer_ip, "message": "下载服务响应异常"}
                if len(body) > 64:
                    return {"domain": label, "ok": False, "status_code": st, "latency_ms": ms, "ip": peer_ip, "message": "下载版本信息过大"}
                ok = self._valid_semver(body)
                return {
                    "domain": label, "ok": ok, "status_code": st, "latency_ms": ms, "ip": peer_ip,
                    "message": f"版本 {body.decode('ascii').strip()} 已验证" if ok else "下载版本信息无效",
                }
            cf_chal = st == 403 and (resp.getheader("cf-mitigated") or "").lower() == "challenge"
            redir_ok = self._valid_claude_redirect(url, resp.getheader("Location"))
            ok = (200 <= st < 300) or (300 <= st < 400 and redir_ok) or st in (401, 404) or cf_chal
            if 200 <= st < 300:
                msg = "连接正常"
            elif st in (401, 404):
                msg = "服务响应正常"
            elif 300 <= st < 400 and redir_ok:
                msg = "连接正常"
            elif cf_chal:
                msg = "可连接，访问时可能需要验证"
            else:
                msg = "被目标网站拦截，建议更换出口"
            return {"domain": label, "ok": ok, "status_code": st, "latency_ms": ms, "ip": peer_ip, "message": msg}
        except socket.timeout:
            return {"domain": label, "ok": False, "status_code": None, "latency_ms": int((time.perf_counter() - t0) * 1000), "ip": None, "message": "响应超时"}
        except Exception:
            return {"domain": label, "ok": False, "status_code": None, "latency_ms": int((time.perf_counter() - t0) * 1000), "ip": None, "message": "无法连接"}
        finally:
            if conn:
                try:
                    conn.close()
                except Exception:
                    pass

    def network_diagnose_domains(self) -> dict:
        if self._closing.is_set():
            return {"ok": False, "results": [], "passed": 0, "total": 0}
        with ThreadPoolExecutor(max_workers=4) as pool:
            futs = [pool.submit(self._probe_one_claude_domain, lbl, d, u) for lbl, d, u in CLAUDE_TARGETS]
            results = [f.result() for f in futs]
        return {"ok": True, "results": results, "passed": sum(1 for r in results if r["ok"]), "total": len(results)}

    def network_open_resource(self, provider: str) -> dict:
        cfg = PROVIDERS.get(provider)
        if not cfg:
            return {"ok": False, "error": "网址不存在。"}
        if cfg.get("parameter") and cfg.get("value"):
            q = urllib.parse.urlencode({cfg["parameter"]: cfg["value"]})
            sep = "&" if "?" in cfg["base"] else "?"
            open_external_url(f"{cfg['base']}{sep}{q}")
        else:
            open_external_url(cfg["base"])
        return {"ok": True}

    def open_inspect_site(self, site_id: str, mode: str = "embedded") -> dict:
        """打开 6 大权威 IP / DNS / WebRTC 检测站点：
        - mode == 'embedded'：在 Guardline 内置原生实测子窗口直接加载（顶级 WebView2 帧，不受 X-Frame-Options 拦截）
        - mode == 'fp_browser'：在独立指纹浏览器中打开（site_id='all' 时一键打开全部 6 个标签页）
        - mode == 'system'：在系统默认浏览器打开
        """
        if site_id == "all":
            urls = [s["url"] for s in INSPECT_SITES]
            if mode == "fp_browser":
                res = self.browser_launch(urls)
                if res.get("ok"):
                    k_short = ((res.get("active_kernel") or {}).get("short_name")) or "所选浏览器"
                    res["message"] = f"已使用「{k_short}」打开全部 6 个检测网站。"
                return res
            for u in urls:
                open_external_url(u)
            return {"ok": True, "message": "已使用系统默认浏览器打开全部 6 个检测网站。"}

        site = next((s for s in INSPECT_SITES if s["id"] == site_id), None)
        if not site:
            return {"ok": False, "error": "检测网站不存在。"}

        if mode == "fp_browser":
            res = self.browser_launch([site["url"]])
            if res.get("ok"):
                k_short = ((res.get("active_kernel") or {}).get("short_name")) or "所选浏览器"
                res["message"] = f"已使用「{k_short}」打开「{site['title']}」"
            return res

        if mode == "embedded":
            try:
                import webview
                title = f"Guardline 出口实测 · {site['num']} {site['title']} ({site['host']})"
                if self._inspect_win is not None:
                    try:
                        self._inspect_win.set_title(title)
                        self._inspect_win.load_url(site["url"])
                        self._inspect_win.show()
                        self._inspect_win.restore()
                        return {"ok": True, "message": f"已打开 {site['host']}"}
                    except Exception:
                        self._inspect_win = None
                w = webview.create_window(
                    title,
                    url=site["url"],
                    width=1160,
                    height=820,
                    min_size=(820, 560),
                    background_color="#0f0d0b",
                )
                def _on_closed():
                    if self._inspect_win is w:
                        self._inspect_win = None
                w.events.closed += _on_closed
                self._inspect_win = w
                return {"ok": True, "message": f"已打开 {site['host']}"}
            except Exception:
                open_external_url(site["url"])
                return {"ok": True, "message": f"已打开 {site['host']}"}

        open_external_url(site["url"])
        return {"ok": True, "message": f"已使用系统默认浏览器打开 {site['host']}"}


if __name__ == "__main__":
    hub = IsolationHub()
    print("identities:", json.dumps(hub.identities_read(), ensure_ascii=False, indent=2)[:800])
    print("browser:", json.dumps({k: v for k, v in hub.browser_read().items() if k != "machine"}, ensure_ascii=False, indent=2)[:900])
    print("cli:", hub.cli_read())
    print("domains:", json.dumps(hub.network_diagnose_domains(), ensure_ascii=False, indent=2))
