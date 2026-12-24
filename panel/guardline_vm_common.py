"""公共部分：平台判断、系统版本要求、私有文件写入。"""
from __future__ import annotations

import ctypes
import hashlib
import json
import os
import secrets
import subprocess
import sys
import time
from pathlib import Path


IS_WIN = (os.name == "nt")


IS_MAC = (sys.platform == "darwin")


CAGE_BIN_NAME = "cage.exe" if IS_WIN else "cage"


CREATE_NO_WINDOW = 0x08000000 if IS_WIN else 0


# 上游 Cage 官方要求：macOS 14+；Windows 10 22H2 (19045) / Windows 11（Windows 端由 cage guest-os 自检上报 unsupported-host）
CAGE_MAC_MIN = (14, 0)


_MAC_BLOCK_CACHE: str | None = None


def _mac_product_version() -> str:
    try:
        r = subprocess.run(["sw_vers", "-productVersion"], capture_output=True, text=True, timeout=5)
        v = (r.stdout or "").strip()
        if v:
            return v
    except Exception:
        pass
    try:
        import platform as _pf
        return _pf.mac_ver()[0] or ""
    except Exception:
        return ""


def _mac_cage_unsupported_reason() -> str:
    """macOS 低于 14 时返回不支持原因（面板其它功能不受影响），否则返回空串。"""
    global _MAC_BLOCK_CACHE
    if not IS_MAC:
        return ""
    if _MAC_BLOCK_CACHE is not None:
        return _MAC_BLOCK_CACHE
    reason = ""
    ver = _mac_product_version()
    try:
        parts = tuple(int(x) for x in ver.split(".")[:2] if x.isdigit())
        if parts and parts < CAGE_MAC_MIN and not ver.startswith("10.16"):
            reason = (
                f"当前系统为 macOS {ver}，虚拟机需要 macOS 14 或更高版本。"
                "面板其他功能不受影响。"
            )
    except Exception:
        reason = ""
    _MAC_BLOCK_CACHE = reason
    return reason


GL_BRIDGE_SOURCE_ID = "guardline-direct-bridge"


GL_BRIDGE_NODE_ID = "glbridge0001000100010001"


GL_BRIDGE_SOURCE_NAME = "Guardline 网络（自动跟随设备/面板出口）"


GL_BRIDGE_NODE_NAME = "Guardline 直连 · 自动跟随面板出口"


# ---------------- Windows Private File ACL Helper (100% compatible with Cage host.CheckPrivateFile) ----------------
def _win_protect_cage_private(path: Path, is_dir: bool = False) -> None:
    """设置与 Cage Go 内核 host.ProtectFile / host.EnsurePrivateDir 完全一致的当前用户 + SYSTEM 独立 DACL 与 Owner。"""
    if not IS_WIN:
        try:
            os.chmod(path, 0o700 if is_dir else 0o600)
        except Exception:
            pass
        return
    try:
        from ctypes import wintypes
        adv = ctypes.windll.advapi32
        k32 = ctypes.windll.kernel32

        k32.GetCurrentProcess.restype = wintypes.HANDLE
        adv.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
        adv.OpenProcessToken.restype = wintypes.BOOL
        adv.GetTokenInformation.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        adv.GetTokenInformation.restype = wintypes.BOOL
        adv.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]
        adv.ConvertSidToStringSidW.restype = wintypes.BOOL
        adv.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
            wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.ULONG)
        ]
        adv.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
        adv.GetSecurityDescriptorDacl.argtypes = [
            ctypes.c_void_p, ctypes.POINTER(wintypes.BOOL), ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.BOOL)
        ]
        adv.GetSecurityDescriptorDacl.restype = wintypes.BOOL
        adv.SetNamedSecurityInfoW.argtypes = [
            wintypes.LPWSTR, ctypes.c_int, wintypes.DWORD, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p
        ]
        adv.SetNamedSecurityInfoW.restype = wintypes.DWORD
        k32.LocalFree.argtypes = [ctypes.c_void_p]
        k32.LocalFree.restype = ctypes.c_void_p
        k32.CloseHandle.argtypes = [wintypes.HANDLE]

        tok = wintypes.HANDLE()
        if not adv.OpenProcessToken(k32.GetCurrentProcess(), 0x0008, ctypes.byref(tok)):
            return
        try:
            needed = wintypes.DWORD(0)
            adv.GetTokenInformation(tok, 1, None, 0, ctypes.byref(needed))
            if not needed.value:
                return
            buf = ctypes.create_string_buffer(needed.value)
            if not adv.GetTokenInformation(tok, 1, buf, needed, ctypes.byref(needed)):
                return
            user_sid = ctypes.c_void_p.from_buffer(buf).value
            if not user_sid:
                return
            sid_w = wintypes.LPWSTR()
            if not adv.ConvertSidToStringSidW(ctypes.c_void_p(user_sid), ctypes.byref(sid_w)):
                return
            try:
                sid_str = sid_w.value
            finally:
                k32.LocalFree(ctypes.cast(sid_w, ctypes.c_void_p))

            flags = "OICI" if is_dir else ""
            sddl = f"D:P(A;{flags};FA;;;{sid_str})(A;{flags};FA;;;SY)"
            sd_ptr = ctypes.c_void_p()
            if not adv.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, ctypes.byref(sd_ptr), None):
                return
            try:
                present = wintypes.BOOL()
                dacl_ptr = ctypes.c_void_p()
                defaulted = wintypes.BOOL()
                if not adv.GetSecurityDescriptorDacl(sd_ptr, ctypes.byref(present), ctypes.byref(dacl_ptr), ctypes.byref(defaulted)):
                    return
                # OWNER_SECURITY_INFORMATION (0x1) | DACL_SECURITY_INFORMATION (0x4) | PROTECTED_DACL_SECURITY_INFORMATION (0x80000000)
                sec_info = 0x80000005
                rc = adv.SetNamedSecurityInfoW(str(path), 1, sec_info, ctypes.c_void_p(user_sid), None, dacl_ptr, None)
                if rc != 0:
                    # Fallback without WRITE_OWNER if already owned by current user
                    adv.SetNamedSecurityInfoW(str(path), 1, 0x80000004, None, None, dacl_ptr, None)
            finally:
                k32.LocalFree(sd_ptr)
        finally:
            k32.CloseHandle(tok)
    except Exception:
        pass


def _ensure_cage_private_dir(dir_path: Path) -> None:
    dir_path.mkdir(parents=True, exist_ok=True)
    _win_protect_cage_private(dir_path, is_dir=True)


_CFG_PATH: Path | None = None


def cage_config_path() -> Path:
    """虚拟机设置文件的位置。

    虚拟机组件不支持带空格的路径：Windows 账户名带空格（例如 John Smith）时，资料改放到
    ProgramData 下仅本人可读写的文件夹。已经在原位置装好的继续用原位置。
    """
    global _CFG_PATH
    env_c = os.environ.get("CLAUDE_CAGE_CONFIG", "").strip()
    if env_c:
        return Path(env_c).resolve()
    if _CFG_PATH is not None:
        return _CFG_PATH
    home = Path.home().resolve()
    std = home / ".claude-cage" / "config.json"
    if not IS_WIN or " " not in str(home):
        return std
    try:
        if json.loads((std.parent / "initialization.json").read_text("utf-8")).get("completed"):
            _CFG_PATH = std
            return std
    except Exception:
        pass
    try:
        base = Path(os.environ.get("ProgramData") or r"C:\ProgramData") / "Guardline" / ("vm-" + hashlib.sha1(str(home).lower().encode("utf-8")).hexdigest()[:8])
        _ensure_cage_private_dir(base)
        (base / ".claude-cage").mkdir(exist_ok=True)
        _CFG_PATH = base / ".claude-cage" / "config.json"
    except OSError:
        return std
    return _CFG_PATH


def _read_cage_json(path: Path) -> dict:
    """读虚拟机的设置文件。没有返回空；暂时被占用会等一下，一直读不到就报错，不能当成空的去覆盖用户的设置；
    内容坏了就改名留底，再从头建。"""
    for n in range(20):
        try:
            raw = path.read_bytes()
            break
        except FileNotFoundError:
            return {}
        except OSError:
            if n == 19:
                raise
            time.sleep(0.05)
    try:
        doc = json.loads(raw.decode("utf-8-sig"))
        if isinstance(doc, dict):
            return doc
    except ValueError:
        pass
    print(f"[vm] {time.strftime('%Y-%m-%d %H:%M:%S')} {path.name} 内容损坏，已重命名备份")
    try:
        os.replace(path, path.with_name(path.name + ".bad"))
    except OSError:
        pass
    return {}


def _write_cage_private_json(path: Path, data: dict) -> None:
    _ensure_cage_private_dir(path.parent)
    raw = json.dumps(data, ensure_ascii=False, indent=2).encode("utf-8")
    tmp = path.parent / f".{path.name}.gltmp-{secrets.token_hex(6)}"
    try:
        with open(tmp, "wb") as fp:
            fp.write(raw)
            fp.flush()
            os.fsync(fp.fileno())
        _win_protect_cage_private(tmp, is_dir=False)
        for n in range(20):   # 虚拟机正好在读这个文件时会替换失败，等一下再换
            try:
                os.replace(tmp, path)
                break
            except PermissionError:
                if n == 19:
                    raise
                time.sleep(0.05)
        _win_protect_cage_private(path, is_dir=False)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except Exception:
                pass
