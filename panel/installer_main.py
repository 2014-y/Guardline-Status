# -*- coding: utf-8 -*-
"""Guardline Status Windows 现代化无边框安装向导（支持图形向导与 --silent 静默安装）。"""
import base64
import ctypes
import ctypes.wintypes
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import threading
import time
import winreg
import zipfile
from pathlib import Path

RES = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
WIZARD_TITLE = "Guardline Status 安装向导"
_DRAG = []


def _own_lock(name: str, wait_ms: int = 0):
    """拿一把这台电脑上唯一的锁，拿不到返回 0。程序退出（哪怕被强行关掉）时系统会自动放开。"""
    k32 = ctypes.WinDLL("kernel32")
    k32.CreateMutexW.restype = ctypes.c_void_p
    k32.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    h = k32.CreateMutexW(None, False, "Local\\" + name)
    if not h:
        return -1   # 系统不给建锁：照常运行，不因此装不了
    if k32.WaitForSingleObject(h, wait_ms) in (0, 0x80):
        return h
    k32.CloseHandle(ctypes.c_void_p(h))
    return 0


def _free_lock(h):
    if h and h != -1:
        k32 = ctypes.WinDLL("kernel32")
        k32.ReleaseMutex(ctypes.c_void_p(h))
        k32.CloseHandle(ctypes.c_void_p(h))


def _raise_window(hwnd):
    """双击安装包后系统要先检查一会儿，等窗口出来时常常不让它自己跳到前面：先置顶再取消，保证不被别的窗口盖住。"""
    u32 = ctypes.windll.user32
    for z in (-1, -2):
        u32.SetWindowPos(ctypes.c_void_p(hwnd), ctypes.c_void_p(z), 0, 0, 0, 0, 0x13)   # 不改位置大小，不抢键盘
    u32.SetForegroundWindow(ctypes.c_void_p(hwnd))


def _first_wizard() -> bool:
    """等窗口出来的时候很多人会多点几下：只留一个窗口，把已经开着的那个提到最前面。"""
    u32 = ctypes.windll.user32
    u32.FindWindowW.restype = ctypes.c_void_p
    end = time.monotonic() + 60
    while time.monotonic() < end:
        if _own_lock("GuardlineStatusWizard", 200):
            return True
        w = u32.FindWindowW(None, WIZARD_TITLE)
        if w and u32.IsWindowVisible(ctypes.c_void_p(w)):
            if u32.IsIconic(ctypes.c_void_p(w)):
                u32.ShowWindow(ctypes.c_void_p(w), 9)
            _raise_window(w)
            return False
    return False


def _drag_fn():
    """加载 rp_drag.dll 的原生拖动循环（与面板主窗口同一份）；没有或加载失败返回 None，退回 Python 循环。"""
    if _DRAG:
        return _DRAG[0]
    fn = None
    try:
        dll = ctypes.WinDLL(str(RES / "rp_drag.dll"))
        fn = dll.rp_drag_loop
        fn.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int]
        fn.restype = ctypes.c_int
    except Exception:
        fn = None
    _DRAG.append(fn)
    return fn


class _Slice(io.RawIOBase):
    """只读窗口：把安装包 exe 里的一段当成独立文件读取，不落盘、不占内存。"""

    def __init__(self, path, start: int, size: int):
        super().__init__()
        self._f = open(path, "rb", buffering=0)
        self._start, self._size, self._pos = start, size, 0

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self._pos

    def seek(self, off, whence=0):
        base = {0: 0, 1: self._pos, 2: self._size}[whence]
        self._pos = max(0, base + off)
        return self._pos

    def readinto(self, buf):
        n = min(len(buf), max(0, self._size - self._pos))
        if n <= 0:
            return 0
        self._f.seek(self._start + self._pos)
        got = self._f.readinto(memoryview(buf)[:n]) or 0
        self._pos += got
        return got

    def close(self):
        try:
            self._f.close()
        finally:
            super().close()


_BIG_INDEX: dict[str, tuple[int, int]] = {}


def _big_index() -> dict[str, tuple[int, int]]:
    """大文件（程序本体、浏览器、虚拟机、WebView2）直接放在 exe 内部，按需读取；
    不经过 PyInstaller 的临时目录，双击后不用先解压几百 MB 才出窗口。"""
    if _BIG_INDEX or not getattr(sys, "frozen", False):
        return _BIG_INDEX
    exe = sys.executable
    end = os.path.getsize(exe)
    with open(exe, "rb") as f:
        f.seek(max(0, end - 65536))
        tail = f.read()
        pos = tail.rfind(b"MEI\014\013\012\013\016")
        if pos < 0:
            return _BIG_INDEX
        pkg_len = int.from_bytes(tail[pos + 8:pos + 12], "big")
        pkg_start = max(0, end - 65536) + pos + 88 - pkg_len
        with zipfile.ZipFile(io.BufferedReader(_Slice(exe, 0, pkg_start))) as zf:
            for m in zf.infolist():
                f.seek(m.header_offset + 26)
                h = f.read(4)
                skip = int.from_bytes(h[:2], "little") + int.from_bytes(h[2:], "little")
                _BIG_INDEX[m.filename] = (m.header_offset + 30 + skip, m.file_size)
    return _BIG_INDEX


def _has_big(p: Path) -> bool:
    if p.is_file():
        return True
    try:
        return p.name in _big_index()
    except Exception:
        return False


def _open_big(p: Path):
    if p.is_file():
        return open(p, "rb")
    start, size = _big_index()[p.name]
    return io.BufferedReader(_Slice(sys.executable, start, size), 1024 * 1024)


PAYLOAD = RES / "payload.zip"
BUNDLED_ENGINES_DIR = RES / "bundled_engines"
ICON_ICO = RES / "icon.ico"
ICON_PNG = RES / "icon.png"
UI_HTML = RES / "installer_ui.html"

APP_NAME = "Guardline Status"
LEGACY_APP_NAMES = ("TR3000 面板", "路由器面板", "Guardline Panel")
APP_VERSION = "3.4.8"
UNINSTALL_KEY = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\RouterPanel"
APP_DIR_NAME = "RouterPanel"


def _default_dir() -> Path:
    """以前装过就装回原来的位置，免得电脑上留下两份。"""
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, UNINSTALL_KEY) as k:
            p = Path(str(winreg.QueryValueEx(k, "InstallLocation")[0] or "").strip())
            if p.is_absolute() and (p / "RouterPanel.exe").is_file():
                return p
    except Exception:
        pass
    return Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "Programs" / APP_DIR_NAME


DEFAULT_DIR = _default_dir()


def _target_dir(text: str = "") -> Path:
    """用户填的位置。只装进专用的 RouterPanel 文件夹，不和别的文件混在一起。"""
    p = Path((text or "").strip().strip('"').strip() or str(DEFAULT_DIR))
    if not p.is_absolute():
        return DEFAULT_DIR
    if p.name.lower() != APP_DIR_NAME.lower() and not (p / "RouterPanel.exe").is_file():
        p = p / APP_DIR_NAME
    return p


def _plain_error(e: Exception) -> str:
    """安装出错时给用户看的话；原文写进日志。"""
    s = str(e)
    if any("\u4e00" <= c <= "\u9fff" for c in s) and not isinstance(e, OSError):
        return s
    print(f"[install] {time.strftime('%Y-%m-%d %H:%M:%S')} {e!r}"[:500])
    if isinstance(e, OSError) and e.errno == 28:
        return "磁盘空间不足，请清理后点“重试”。"
    if isinstance(e, PermissionError):
        return "文件被其他程序占用，或当前位置无写入权限。请退出面板与安全软件后点“重试”，或更换安装位置。"
    if isinstance(e, (FileNotFoundError, NotADirectoryError)) or getattr(e, "winerror", 0) in (19, 21, 123):
        return "该位置不可用，请返回上一步更换。"
    if isinstance(e, zipfile.BadZipFile):
        return "安装包不完整，请重新下载。"
    return "操作失败，请点“重试”；如仍失败，请重启电脑后重新安装。"


def _installed_version() -> str:
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, UNINSTALL_KEY) as k:
            v, _ = winreg.QueryValueEx(k, "DisplayVersion")
            return str(v or "").strip()
    except Exception:
        return ""


def _zip_bytes(zp: Path) -> int:
    try:
        if _has_big(zp):
            with _open_big(zp) as fp, zipfile.ZipFile(fp, "r") as zf:
                return sum(int(m.file_size or 0) for m in zf.infolist())
    except Exception:
        pass
    return 0


def _dir_bytes(d: Path) -> int:
    total = 0
    for root, _dirs, files in os.walk(d):
        for f in files:
            try:
                total += os.path.getsize(os.path.join(root, f))
            except OSError:
                pass
    return total


def _engine_versions() -> dict:
    try:
        doc = json.loads((BUNDLED_ENGINES_DIR / "manifest.json").read_text("utf-8"))
        return {k: str(v.get("version") or "").strip() for k, v in doc.items() if isinstance(v, dict)}
    except Exception:
        return {}


def _engine_ready(dst: Path, exe_leaf: str, want: str) -> bool:
    """版本号文件是最后才写的：没有它，说明上次没装完，要重新装。"""
    try:
        return bool(want) and (dst / exe_leaf).is_file() and (dst / "version.txt").read_text("utf-8", "replace").strip() == want
    except OSError:
        return False


ENGINES = (
    ("fp_chromium", "fp_chromium_win64.zip", "chrome.exe", "正在安装独立浏览器", 52, 13),
    ("firefox", "firefox_win64.zip", "firefox.exe", "正在安装备用浏览器", 65, 13),
    ("claude_cage", "claude_cage_win64.zip", "Cage.exe", "正在安装 Guardline 虚拟机", 78, 15),
)


def _need_bytes(install_dir: Path) -> int:
    """这次还要多占多少空间：旧文件会先删掉，版本没变的组件不用重装。"""
    want = _engine_versions()
    total = _zip_bytes(PAYLOAD) - _dir_bytes(install_dir / "_internal")
    for eid, zname, leaf, *_ in ENGINES:
        dst = install_dir / "engines" / eid
        if _has_big(BUNDLED_ENGINES_DIR / zname) and not _engine_ready(dst, leaf, want.get(eid, "")):
            total += _zip_bytes(BUNDLED_ENGINES_DIR / zname) - _dir_bytes(dst)
    return max(0, total) + 200 * 1024 * 1024


def _free_bytes(path_str: str) -> int:
    try:
        p = _target_dir(path_str)
        try:
            p = p.resolve(strict=False)
        except Exception:
            pass
        for cand in (p, *p.parents):
            if cand.exists():
                return int(shutil.disk_usage(cand).free)
        if p.drive:
            root = Path(p.drive + "\\")
            if root.exists():
                return int(shutil.disk_usage(root).free)
    except Exception:
        pass
    return -1


def _data_uri(path: Path, mime: str) -> str:
    if not path.exists():
        return ""
    return f"data:{mime};base64," + base64.b64encode(path.read_bytes()).decode("ascii")


def _shell_link(lnk_path: Path, target: Path, workdir: Path, icon: Path, desc: str):
    """用系统的 Unicode 接口写快捷方式。
    脚本方式（WScript.Shell）不认系统语言以外的字：繁体或英文系统上的简体用户名会让图标做不出来，装完找不到软件。"""
    import ctypes
    from ctypes import wintypes

    ole = ctypes.OleDLL("ole32")
    pp = ctypes.POINTER(ctypes.c_void_p)

    def guid(text):
        g = (ctypes.c_ubyte * 16)()
        ole.CLSIDFromString(ctypes.c_wchar_p(text), g)
        return g

    def call(obj, index, types, *args):
        table = ctypes.cast(ctypes.cast(obj, pp)[0], pp)
        return ctypes.WINFUNCTYPE(ctypes.HRESULT, ctypes.c_void_p, *types)(table[index])(obj, *args)

    try:
        ole.CoInitialize(None)
    except OSError:
        pass  # 这个线程已经用别的方式初始化过了
    link, saver = ctypes.c_void_p(), ctypes.c_void_p()
    text = [ctypes.c_wchar_p]
    try:
        ole.CoCreateInstance(guid("{00021401-0000-0000-C000-000000000046}"), None, 1,
                             guid("{000214F9-0000-0000-C000-000000000046}"), ctypes.byref(link))
        call(link, 20, text, str(target))                                   # SetPath
        call(link, 9, text, str(workdir))                                   # SetWorkingDirectory
        call(link, 17, [ctypes.c_wchar_p, ctypes.c_int], str(icon), 0)      # SetIconLocation
        call(link, 7, text, desc)                                           # SetDescription
        call(link, 0, [ctypes.c_void_p, pp], ctypes.cast(guid("{0000010B-0000-0000-C000-000000000046}"), ctypes.c_void_p),
             ctypes.byref(saver))                                           # 换成能存文件的接口
        call(saver, 6, [ctypes.c_wchar_p, wintypes.BOOL], str(lnk_path), True)
    finally:
        for obj in (saver, link):
            if obj:
                ctypes.WINFUNCTYPE(ctypes.c_ulong, ctypes.c_void_p)(ctypes.cast(ctypes.cast(obj, pp)[0], pp)[2])(obj)


def create_shortcut(lnk_path: Path, target: Path, workdir: Path, icon: Path, desc: str):
    """创建桌面/开始菜单快捷方式；系统接口不行时依次改用 PowerShell、VBScript。"""
    try:
        _shell_link(lnk_path, target, workdir, icon, desc)
        if lnk_path.is_file():
            return
    except Exception as e:
        print("shortcut com fallback:", e)
    try:
        ps = f"""
$s = (New-Object -ComObject WScript.Shell).CreateShortcut('{lnk_path}')
$s.TargetPath = '{target}'
$s.WorkingDirectory = '{workdir}'
$s.IconLocation = '{icon},0'
$s.Description = '{desc}'
$s.Save()
"""
        enc = base64.b64encode(ps.encode("utf-16-le")).decode("ascii")
        subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-EncodedCommand", enc],
                       capture_output=True, check=True, creationflags=0x08000000)
        return
    except Exception as e:
        print("shortcut ps fallback:", e)
    vbs_path = None
    try:
        import tempfile
        esc = lambda v: str(v).replace('"', '""')
        vbs = (
            'Set s = CreateObject("WScript.Shell").CreateShortcut("' + esc(lnk_path) + '")\n'
            's.TargetPath = "' + esc(target) + '"\n'
            's.WorkingDirectory = "' + esc(workdir) + '"\n'
            's.IconLocation = "' + esc(icon) + ',0"\n'
            's.Description = "' + esc(desc) + '"\n'
            's.Save\n'
        )
        with tempfile.NamedTemporaryFile("w", suffix=".vbs", encoding="utf-16", delete=False) as tf:
            tf.write(vbs)
            vbs_path = tf.name
        subprocess.run(["cscript", "//Nologo", vbs_path], capture_output=True, check=True, creationflags=0x08000000)
    except Exception as e:
        print("shortcut vbs fallback failed:", e)
    finally:
        if vbs_path:
            try:
                os.unlink(vbs_path)
            except Exception:
                pass


def register_uninstall(install_dir: Path, exe_path: Path):
    try:
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, UNINSTALL_KEY) as k:
            winreg.SetValueEx(k, "DisplayName", 0, winreg.REG_SZ, "Guardline Status")
            winreg.SetValueEx(k, "DisplayIcon", 0, winreg.REG_SZ, f"{exe_path},0")
            winreg.SetValueEx(k, "DisplayVersion", 0, winreg.REG_SZ, APP_VERSION)
            winreg.SetValueEx(k, "Publisher", 0, winreg.REG_SZ, "Guardline")
            winreg.SetValueEx(k, "InstallLocation", 0, winreg.REG_SZ, str(install_dir))
            loc = str(install_dir).replace("'", "''")
            uninst = (
                f'powershell -NoProfile -WindowStyle Hidden -Command "'
                f"Stop-Process -Name RouterPanel,WorkspaceHost,ClaudeToolsHost -Force -ErrorAction SilentlyContinue; "
                f"$g='{loc}\\engines\\claude_cage\\resources\\cage.exe'; if(Test-Path $g){{$env:CLAUDE_CAGE_CONFIG='{str(_vm_config()).replace(chr(39), chr(39) * 2)}'; & $g stop *>$null}}; Start-Sleep 1; "
                f"$x='{str(exe_path).replace(chr(39), chr(39) * 2)}'; if(Test-Path $x){{$q=Start-Process $x -ArgumentList '--proxy-reset','--stop' -PassThru -WindowStyle Hidden; [void]$q.WaitForExit(20000)}}; "
                f"$bp=\\\"$env:APPDATA\\RouterPanel\\isolation\\ai_shortcut_backups.json\\\"; if(Test-Path $bp){{try{{$sh=New-Object -ComObject WScript.Shell; $o=ConvertFrom-Json (Get-Content -Raw -Encoding UTF8 $bp); foreach($p in $o.PSObject.Properties){{if(Test-Path $p.Name){{$s=$sh.CreateShortcut($p.Name); if($p.Value.target){{$s.TargetPath=$p.Value.target; $s.Arguments=[string]$p.Value.args; if($null -ne $p.Value.dir -and $p.Value.dir){{$s.WorkingDirectory=[string]$p.Value.dir}}; if($null -ne $p.Value.icon){{$s.IconLocation=[string]$p.Value.icon}}; $s.Save()}}}}}}}}catch{{}}}}; "
                f"$cp=\\\"$env:APPDATA\\RouterPanel\\isolation\\chrome_prefs_backup.json\\\"; if(Test-Path $cp){{try{{$co=ConvertFrom-Json (Get-Content -Raw -Encoding UTF8 $cp); foreach($pr in $co.PSObject.Properties){{$pp=[string]$pr.Value.path; if($pp -and (Test-Path $pp)){{$d=ConvertFrom-Json (Get-Content -Raw -Encoding UTF8 $pp); if($d.intl){{if($null -ne $pr.Value.accept_languages){{$d.intl.accept_languages=$pr.Value.accept_languages}}; if($null -ne $pr.Value.selected_languages){{$d.intl.selected_languages=$pr.Value.selected_languages}}}}; ($d|ConvertTo-Json -Depth 32 -Compress)|Set-Content -Path $pp -Encoding UTF8}}}}}}catch{{}}}}; "
                f"Remove-Item \\\"$env:APPDATA\\RouterPanel\\exit_region_env.json\\\" -Force -ErrorAction SilentlyContinue; "
                f"$d='{loc}'; Get-Process|Where-Object{{$_.Path -and $_.Path.StartsWith($d+'\\',5)}}|Stop-Process -Force -ErrorAction SilentlyContinue; Start-Sleep 1; foreach($n in '_internal','engines','RouterPanel.exe','*.ico'){{Remove-Item (Join-Path $d $n) -Recurse -Force -ErrorAction SilentlyContinue}}; "
                f"if((Test-Path $d) -and -not (Get-ChildItem $d -Force)){{Remove-Item $d -Force}}; "
                f"Remove-Item \\\"$([Environment]::GetFolderPath('Desktop'))\\{APP_NAME}.lnk\\\" -Force -ErrorAction SilentlyContinue; "
                f"Remove-Item \\\"$env:APPDATA\\Microsoft\\Windows\\Start Menu\\Programs\\{APP_NAME}.lnk\\\" -Force -ErrorAction SilentlyContinue; "
                f"Remove-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run' -Name 'GuardlineStatus' -ErrorAction SilentlyContinue; "
                f"$rk='HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run'; foreach($v in (Get-ItemProperty $rk).PSObject.Properties){{if($v.Name -like 'Mozilla-*' -and ([string]$v.Value).Contains($d+'\\engines\\')){{Remove-ItemProperty $rk -Name $v.Name -ErrorAction SilentlyContinue}}}}; "
                f"Remove-Item 'HKCU:\\Software\\Classes\\AppUserModelId\\Guardline.RouterPanel.v5' -Force -ErrorAction SilentlyContinue; "
                f"Remove-Item 'HKCU:\\{UNINSTALL_KEY}' -Force -ErrorAction SilentlyContinue\""
            )
            winreg.SetValueEx(k, "UninstallString", 0, winreg.REG_SZ, uninst)
            winreg.SetValueEx(k, "NoModify", 0, winreg.REG_DWORD, 1)
            winreg.SetValueEx(k, "NoRepair", 0, winreg.REG_DWORD, 1)
    except Exception:
        pass


_OLD_PROCS = ("RouterPanel.exe", "WorkspaceHost.exe", "ClaudeToolsHost.exe")
_asked_admin = False


def _old_alive() -> list[str]:
    r = subprocess.run(["tasklist", "/NH", "/FO", "CSV"], capture_output=True, creationflags=0x08000000)
    out = (r.stdout or b"").lower()
    return [nm for nm in _OLD_PROCS if b'"' + nm.lower().encode("ascii") + b'"' in out]


def _wait_old_gone(seconds: float, kill: bool) -> bool:
    end = time.monotonic() + seconds
    while True:
        alive = _old_alive()
        if not alive:
            return True
        if time.monotonic() >= end:
            return False
        if kill:
            args = ["taskkill", "/F", "/T"]
            for nm in alive:
                args += ["/IM", nm]
            subprocess.run(args, capture_output=True, creationflags=0x08000000)
        time.sleep(0.4)


def _kill_running():
    """关闭正在运行的旧版面板；它若是用管理员身份打开的，就请用户授权一次。"""
    global _asked_admin
    if _wait_old_gone(6, True):
        return
    if not _asked_admin and "--silent" not in sys.argv:
        _asked_admin = True
        exe = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "taskkill.exe")
        params = "/F /T " + " ".join(f"/IM {nm}" for nm in _OLD_PROCS)
        sh = ctypes.windll.shell32.ShellExecuteW
        sh.restype = ctypes.c_void_p
        if int(sh(None, "runas", exe, params, None, 0) or 0) > 32 and _wait_old_gone(12, False):
            return
    _asked_admin = False
    raise RuntimeError("无法关闭正在运行的面板，可能以管理员身份启动。请右键点击系统托盘中的面板图标，选择“退出程序”后点“重试”。")


def _release_proxy():
    """旧面板关掉后，它的代理也停了：系统代理还指着它的话先还原，免得装的时候、装完没打开面板时上不了网。"""
    try:
        st = json.loads((Path(os.environ["LOCALAPPDATA"]) / "RouterPanel" / "mihomo" / "home" / "state.json").read_text("utf-8-sig"))
        ours, old = st.get("sysproxy_active"), st.get("sysproxy_backup") or {}
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Internet Settings", 0,
                            winreg.KEY_QUERY_VALUE | winreg.KEY_SET_VALUE) as k:
            if not ours or winreg.QueryValueEx(k, "ProxyServer")[0] != ours or not winreg.QueryValueEx(k, "ProxyEnable")[0]:
                return
            prev = old.get("ProxyServer") if old.get("ProxyEnable") and old.get("ProxyServer") != ours else ""
            if prev:
                winreg.SetValueEx(k, "ProxyServer", 0, winreg.REG_SZ, str(prev))
            else:
                winreg.SetValueEx(k, "ProxyEnable", 0, winreg.REG_DWORD, 0)
        for opt in (39, 37):  # 通知正在运行的浏览器：设置变了
            ctypes.windll.wininet.InternetSetOptionW(None, opt, None, 0)
    except Exception:
        pass


def _extract_with_retry(zf, member, dest, busy=None):
    for _ in range(10):
        try:
            zf.extract(member, dest)
            return
        except PermissionError:
            (busy or _kill_running)()
            time.sleep(0.55)
    zf.extract(member, dest)


def _desktop_dir() -> Path:
    buf = ctypes.create_unicode_buffer(1024)
    if ctypes.windll.shell32.SHGetFolderPathW(None, 0x10, None, 0, buf) == 0 and buf.value:
        return Path(buf.value)
    return Path.home() / "Desktop"


def _vm_config() -> Path:
    """虚拟机设置文件的位置，规则与面板的 guardline_vm_common.cage_config_path 相同。"""
    home = Path.home().resolve()
    std = home / ".claude-cage" / "config.json"
    if " " not in str(home):
        return std
    try:
        if json.loads((std.parent / "initialization.json").read_text("utf-8")).get("completed"):
            return std
    except Exception:
        pass
    alt = Path(os.environ.get("ProgramData") or r"C:\ProgramData") / "Guardline" / ("vm-" + hashlib.sha1(str(home).lower().encode("utf-8")).hexdigest()[:8])
    return alt / ".claude-cage" / "config.json"


def _stop_vm_gently(install_dir: Path, progress_cb=None) -> None:
    """要换虚拟机组件、而虚拟机还开着：先正常关机。直接结束进程等于拔电源，可能弄坏里面的数据。"""
    eng = install_dir / "engines" / "claude_cage"
    exe = eng / "resources" / "cage.exe"
    try:
        old = (eng / "version.txt").read_text("utf-8", "replace").strip() if (eng / "version.txt").is_file() else ""
        want = str(json.loads((BUNDLED_ENGINES_DIR / "manifest.json").read_text("utf-8")).get("claude_cage", {}).get("version") or "")
        if not exe.is_file() or old == want:
            return
        base = _vm_config().parent
        if not any(base.glob("state/lima/*/qemu.pid")):
            return
        if progress_cb:
            progress_cb(4, "正在关闭虚拟机", "数据完整保留，约需十余秒")
        subprocess.run([str(exe), "stop"], cwd=str(eng), env={**os.environ, "CLAUDE_CAGE_CONFIG": str(_vm_config())}, stdin=subprocess.DEVNULL, capture_output=True,
                       creationflags=0x08000000, timeout=75)
    except Exception:
        pass


def do_install(install_dir: Path, make_desktop: bool = True, progress_cb=None, make_start_menu: bool = True) -> Path:
    lock = _own_lock("GuardlineStatusInstalling")
    if not lock:
        raise RuntimeError("另一个安装程序正在运行，请等待其完成后重试。")
    try:
        return _do_install(install_dir, make_desktop, progress_cb, make_start_menu)
    finally:
        _free_lock(lock)


def _do_install(install_dir: Path, make_desktop: bool, progress_cb, make_start_menu: bool) -> Path:
    if not _has_big(PAYLOAD):
        raise RuntimeError("安装包不完整，请重新下载。")
    # 先看空间够不够，再动旧版本：装到一半才发现不够，旧的也用不了了
    free, need = _free_bytes(str(install_dir)), _need_bytes(install_dir)
    if 0 <= free < need:
        raise RuntimeError(f"磁盘空间不足，还需 {(need - free) / 1073741824:.1f} GB。请清理磁盘或更换安装位置。")
    _stop_vm_gently(install_dir, progress_cb)
    if progress_cb:
        progress_cb(6, "正在关闭正在运行的旧版本", "如出现系统授权提示，请点“是”")
    _kill_running()
    _release_proxy()
    install_dir.mkdir(parents=True, exist_ok=True)

    old_internal = install_dir / "_internal"
    if old_internal.exists():
        for _ in range(8):
            try:
                shutil.rmtree(old_internal)
                break
            except PermissionError:
                _kill_running()
                time.sleep(0.5)
        else:
            shutil.rmtree(old_internal, ignore_errors=True)

    with _open_big(PAYLOAD) as fp, zipfile.ZipFile(fp, "r") as zf:
        members = zf.infolist()
        total = max(1, len(members))
        last_cb = 0.0
        for i, m in enumerate(members, 1):
            _extract_with_retry(zf, m, install_dir)
            if progress_cb:
                now = time.monotonic()
                if i == total or (now - last_cb) >= 0.05:
                    last_cb = now
                    pct = 8 + int(i * 44 / total)
                    progress_cb(pct, "正在复制程序文件", m.filename)

    # 部署内置双浏览器隔离内核（指纹 Chromium + 火狐 Gecko）：若同版本已就绪则秒级跳过，不触碰用户个人浏览器
    want_all = _engine_versions()
    for eid, zname, exe_leaf, step_title, base_pct, span_pct in ENGINES:
        zp = BUNDLED_ENGINES_DIR / zname
        if not _has_big(zp):
            continue
        dst_eng = install_dir / "engines" / eid
        want_ver = want_all.get(eid, "")
        if _engine_ready(dst_eng, exe_leaf, want_ver):
            if progress_cb:
                progress_cb(base_pct + span_pct, step_title, f"已就绪 ({want_ver})")
            continue
        if dst_eng.exists():
            # 仅精确关闭从该内置目录启动的隔离内核进程，绝不误关用户个人 Chrome / Firefox
            try:
                ps_kill = (
                    "$p = [IO.Path]::GetFullPath('" + str(dst_eng).replace("'", "''") + "').ToLowerInvariant(); "
                    "Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | "
                    "Where-Object { $_.ExecutablePath -and $_.ExecutablePath.ToLowerInvariant().StartsWith($p) } | "
                    "ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }"
                )
                enc_k = base64.b64encode(ps_kill.encode("utf-16-le")).decode("ascii")
                subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-EncodedCommand", enc_k],
                               capture_output=True, creationflags=0x08000000, timeout=8)
            except Exception:
                pass
            shutil.rmtree(dst_eng, ignore_errors=True)
        dst_eng.mkdir(parents=True, exist_ok=True)
        with _open_big(zp) as fp, zipfile.ZipFile(fp, "r") as zf:
            emembers = sorted(zf.infolist(), key=lambda m: m.filename == "version.txt")   # 版本号最后写，中途断了下次会重装
            etotal = max(1, len(emembers))
            elast = 0.0
            for idx, em in enumerate(emembers, 1):
                _extract_with_retry(zf, em, dst_eng, busy=lambda: None)
                if progress_cb:
                    now = time.monotonic()
                    if idx == etotal or (now - elast) >= 0.06:
                        elast = now
                        pct = base_pct + int(idx * span_pct / etotal)
                        progress_cb(pct, step_title, em.filename)

    exe_path = install_dir / "RouterPanel.exe"
    for old_ico in install_dir.glob("guardline_router_v*.ico"):
        try:
            old_ico.unlink()
        except Exception:
            pass
    ico_v = install_dir / "guardline_router_v8.ico"
    if ICON_ICO.exists():
        shutil.copy2(ICON_ICO, ico_v)
    else:
        ico_v = exe_path

    if progress_cb:
        progress_cb(93, "正在创建快捷方式", "")

    if make_desktop:
        desk = _desktop_dir()
        for nm in (*LEGACY_APP_NAMES, APP_NAME):
            old_lnk = desk / f"{nm}.lnk"
            if old_lnk.exists():
                try:
                    old_lnk.unlink()
                except Exception:
                    pass
        lnk = desk / f"{APP_NAME}.lnk"
        create_shortcut(lnk, exe_path, install_dir, ico_v, "Guardline Status — Guardline 全景状态与安全工作台")

    if make_start_menu:
        start_menu = Path(os.environ.get("APPDATA", "")) / r"Microsoft\Windows\Start Menu\Programs"
        if start_menu.exists():
            for nm in (*LEGACY_APP_NAMES, APP_NAME):
                old_sm = start_menu / f"{nm}.lnk"
                if old_sm.exists():
                    try:
                        old_sm.unlink()
                    except Exception:
                        pass
            create_shortcut(start_menu / f"{APP_NAME}.lnk", exe_path, install_dir, ico_v,
                            "Guardline Status — Guardline 全景状态与安全工作台")

    if progress_cb:
        progress_cb(97, "正在完成配置", "")
    register_uninstall(install_dir, exe_path)
    ctypes.windll.shell32.SHChangeNotify(0x08000000, 0x0000, None, None)
    ctypes.windll.shell32.SHChangeNotify(0x00008000, 0x0003, ctypes.byref(ctypes.c_int(-1)), None)
    if progress_cb:
        progress_cb(100, "安装完成", "")
    return exe_path


class InstallerApi:
    def __init__(self):
        self._win = None
        self._dragging = False
        self._busy = False   # 正在装：这时关窗口会装到一半，不让关
        self._installed_exe: Path | None = None
        self._installed_dir: Path | None = None

    def init_info(self):
        threading.Thread(target=_drag_fn, daemon=True).start()   # 预加载拖动库，第一次拖动不用等加载
        return {
            "default_dir": str(DEFAULT_DIR),
            "exists": (DEFAULT_DIR / "RouterPanel.exe").exists(),
            "installed_version": _installed_version(),
            "version": APP_VERSION,
            "required_bytes": _need_bytes(DEFAULT_DIR),
            "free_bytes": _free_bytes(str(DEFAULT_DIR)),
            "debug_page": os.environ.get("RP_INSTALLER_PAGE", ""),
        }

    def disk_info(self, dir_str: str):
        p = _target_dir(dir_str)
        try:
            ex = (p / "RouterPanel.exe").exists()
        except Exception:
            ex = False
        return {"dir": str(p), "free_bytes": _free_bytes(str(p)), "required_bytes": _need_bytes(p), "exists": ex}

    def check_existing(self, dir_str: str):
        try:
            return (_target_dir(dir_str) / "RouterPanel.exe").exists()
        except Exception:
            return False

    def pick_folder(self, current: str = ""):
        if not self._win:
            return None
        import webview
        start_dir = (current or "").strip() or str(DEFAULT_DIR.parent)
        if not os.path.isdir(start_dir):
            start_dir = str(Path.home())
        res = self._win.create_file_dialog(webview.FOLDER_DIALOG, directory=start_dir)
        if res and len(res) > 0:
            return str(_target_dir(res[0]))
        return None

    def start_install(self, dir_str: str, make_desk: bool = True, make_start: bool = True, launch_after: bool = True):
        target_dir = _target_dir(dir_str)

        def push(pct: int, msg: str, state: str = "running", detail: str = ""):
            if not self._win:
                return
            try:
                js = (
                    f"window.__onInstallProgress("
                    f"{json.dumps(int(pct))}, {json.dumps(msg)}, {json.dumps(state)}, {json.dumps(detail)})"
                )
                self._win.evaluate_js(js)
            except Exception:
                pass

        def worker():
            try:
                exe = do_install(
                    target_dir,
                    make_desktop=bool(make_desk),
                    progress_cb=lambda p, m, d="": push(p, m, "running", d),
                    make_start_menu=bool(make_start),
                )
                self._installed_exe = exe
                self._installed_dir = target_dir
                self._busy = False
                push(100, "安装完成", "done", "")
            except Exception as e:
                self._busy = False
                push(0, _plain_error(e), "error", "")
            finally:
                self._busy = False

        self._busy = True
        threading.Thread(target=worker, daemon=True).start()
        return True

    def finish_and_exit(self, launch: bool = True):
        if launch and self._installed_exe and self._installed_exe.exists():
            try:
                subprocess.Popen([str(self._installed_exe)], cwd=str(self._installed_dir))
            except Exception:
                pass
        if self._win:
            self._win.destroy()
        return True

    def win_min(self):
        if self._win:
            self._win.minimize()
        return True

    def win_close(self):
        if self._win:
            self._win.destroy()
        return True

    def win_start_drag(self, ox=None, oy=None):
        """锚点拖动（与面板主窗口相同）：ox/oy 是页面在按下瞬间算好的按下点（窗口内物理像素），
        拖动时这个点始终保持在光标正下方——即使调用晚到几十毫秒，窗口也不会一直落后光标一截。
        有 rp_drag.dll 时拖动循环在原生代码里跑（不占 GIL）。"""
        if not self._win or self._dragging:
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
        try:
            off_x, off_y = int(ox), int(oy)
            if not (0 <= off_x < rc0.right - rc0.left and 0 <= off_y < rc0.bottom - rc0.top):
                raise ValueError
        except (TypeError, ValueError):
            off_x, off_y = pt0.x - rc0.left, pt0.y - rc0.top   # 页面没传按下点：退回用当前光标

        def _loop():
            self._dragging = True
            try:
                fn = _drag_fn()
                if fn is not None:
                    fn(hwnd, vk, off_x, off_y, 3)
                    return
                ax, ay = rc0.left + off_x, rc0.top + off_y
                moving = False
                last = None
                pt = ctypes.wintypes.POINT()
                while u32.GetAsyncKeyState(vk) & 0x8000:
                    u32.GetCursorPos(ctypes.byref(pt))
                    if not moving:
                        if abs(pt.x - ax) + abs(pt.y - ay) < 3:
                            time.sleep(0.004)
                            continue
                        moving = True
                    cur = (pt.x, pt.y)
                    if cur != last:
                        last = cur
                        u32.SetWindowPos(ctypes.c_void_p(hwnd), None, pt.x - off_x, pt.y - off_y, 0, 0, 0x0015)
                    time.sleep(0.004)
                if moving and u32.GetCursorPos(ctypes.byref(pt)):
                    u32.SetWindowPos(ctypes.c_void_p(hwnd), None, pt.x - off_x, pt.y - off_y, 0, 0, 0x0015)
            finally:
                self._dragging = False

        threading.Thread(target=_loop, daemon=True).start()
        return True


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
        u32.MonitorFromPoint.restype = ctypes.c_void_p
        hmon = u32.MonitorFromPoint(pt, 1)  # MONITOR_DEFAULTTOPRIMARY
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


def _bind_splashless_reveal(win):
    """在 before_show 阶段设 alpha=1（99.6% 透明，避免 GPU 判遮挡停绘），待首帧绘制就绪再显形。"""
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
        try:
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
        # Windows 11 原生圆角窗口属性 (DWMWA_WINDOW_CORNER_PREFERENCE = 33, DWMWCP_ROUND = 2)
        corner = ctypes.c_int(2)
        ctypes.windll.dwmapi.DwmSetWindowAttribute(ctypes.c_void_p(hwnd), 33, ctypes.byref(corner), 4)
        if ICON_ICO.exists():
            u32.LoadImageW.restype = ctypes.c_void_p
            for size, which in ((16, 0), (32, 0), (48, 1), (256, 1)):
                h = u32.LoadImageW(None, str(ICON_ICO), 1,
                                   size if which == 0 else 0,
                                   size if which == 0 else 0,
                                   0x10 | (0x40 if which else 0))
                if h:
                    u32.SendMessageW(ctypes.c_void_p(hwnd), 0x80, which, ctypes.c_void_p(h))
    except Exception:
        pass


def _has_webview2_runtime() -> bool:
    guid = r"{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"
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
    return False


WV2_OFFLINE = RES / "MicrosoftEdgeWebView2RuntimeInstallerX64.exe"


def install_bundled_webview2(notify: bool = True) -> bool:
    """安装包自带微软 WebView2 离线安装包：电脑上没有 WebView2 时直接静默安装，不用联网。
    普通用户权限运行时，微软安装器会装到当前用户名下，不需要管理员。"""
    if _has_webview2_runtime():
        return True
    if not _has_big(WV2_OFFLINE):
        return False
    if notify:
        ctypes.windll.user32.MessageBoxW(
            None,
            "本机缺少 Microsoft WebView2 组件（Guardline Status 界面依赖此组件）。\n\n"
            "点「确定」将使用安装包内置的官方组件自动安装，无需联网，约需 1 分钟。\n"
            "安装期间不显示窗口，完成后将自动打开安装向导。",
            "Guardline Status 安装向导",
            0x00000040,
        )
    try:
        import tempfile
        with tempfile.TemporaryDirectory(prefix="gl_wv2_", ignore_cleanup_errors=True) as td:
            setup = Path(td) / WV2_OFFLINE.name
            with _open_big(WV2_OFFLINE) as src, open(setup, "wb") as dst:
                shutil.copyfileobj(src, dst, 1024 * 1024)
            subprocess.run([str(setup), "/silent", "/install"], check=False, timeout=900,
                           creationflags=0x08000000)
    except Exception as e:
        print("bundled webview2 install failed:", e)
    for _ in range(20):   # 安装器退出后注册表可能稍晚写入
        if _has_webview2_runtime():
            return True
        time.sleep(0.5)
    return False


def ensure_webview2_runtime() -> bool:
    """若目标电脑缺少 WebView2：先用安装包自带的离线组件静默安装；仍不行再联网下载；最后直接无界面安装程序。"""
    if _has_webview2_runtime():
        return True
    if install_bundled_webview2(notify=True):
        return True
    import urllib.request
    ans = ctypes.windll.user32.MessageBoxW(
        None,
        "本机未安装 Microsoft Edge WebView2 组件。\n\n点击「是」自动下载官方组件并继续安装；\n点击「否」直接安装 Guardline Status（不显示安装界面）。",
        "Guardline Status 安装向导",
        0x00000004 | 0x00000040,
    )
    if ans == 6:
        try:
            bs = Path(os.environ.get("TEMP", ".")) / "MicrosoftEdgeWebview2Setup.exe"
            urllib.request.urlretrieve("https://go.microsoft.com/fwlink/p/?LinkId=2124703", str(bs))
            subprocess.run([str(bs), "/silent", "/install"], check=False)
            if _has_webview2_runtime():
                return True
        except Exception as e:
            print("webview2 install failed:", e)
    # 兜底保底：即使断网或取消 UAC 无法拉取 WebView2，也能直接完成程序安装！
    try:
        exe = do_install(DEFAULT_DIR, make_desktop=True)
        ctypes.windll.user32.MessageBoxW(None, f"Guardline Status 已安装至：\n{exe.parent}", "安装完成", 0x40)
    except Exception as e:
        ctypes.windll.user32.MessageBoxW(None, f"安装失败：{_plain_error(e)}", "Guardline Status 安装向导", 0x10)
    return False


def run_wizard():
    if not _first_wizard():
        return
    if not ensure_webview2_runtime():
        return
    try:
        import webview
        try:
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("Guardline.RouterPanel.Installer.v3")
        except Exception:
            pass
        api = InstallerApi()
        html = (
            UI_HTML.read_text("utf-8")
            .replace("__ICON_DATA_URI__", _data_uri(ICON_PNG, "image/png"))
            .replace("__FONT_INTER__", _data_uri(RES / "InterVariable-Latin.woff2", "font/woff2"))
            .replace("__FONT_MONO_400__", _data_uri(RES / "JetBrainsMono-Latin.woff2", "font/woff2"))
        )
        win = webview.create_window(
            WIZARD_TITLE,
            html=html,
            js_api=api,
            width=840,
            height=546,
            resizable=False,
            frameless=True,
            easy_drag=False,
            shadow=True,
            background_color="#0b0b0c",
            text_select=False,
        )
        api._win = win
        win.events.closing += lambda: False if api._busy else None   # 任务栏右键“关闭窗口”、Alt+F4 也一样
        _bind_splashless_reveal(win)
        import webview_guard
        webview_guard.install()
        webview.start(icon=str(ICON_ICO) if ICON_ICO.exists() else None)
    except Exception:
        import traceback
        traceback.print_exc()
        ans = ctypes.windll.user32.MessageBoxW(
            None,
            "当前系统缺少图形界面组件，是否直接完成安装？",
            "Guardline Status 安装向导",
            0x00000004 | 0x00000030,
        )
        if ans == 6:
            try:
                exe = do_install(DEFAULT_DIR, make_desktop=True)
                ctypes.windll.user32.MessageBoxW(None, f"Guardline Status 已安装至：\n{exe.parent}", "安装完成", 0x40)
            except Exception as e2:
                ctypes.windll.user32.MessageBoxW(None, f"安装失败：{_plain_error(e2)}", "Guardline Status 安装向导", 0x10)


if __name__ == "__main__":
    if sys.stderr is None or sys.stdout is None:
        try:
            _log = open(Path(os.environ.get("TEMP", ".")) / "RouterPanel-installer.log", "a", encoding="utf-8", buffering=1)
            if sys.stdout is None:
                sys.stdout = _log
            if sys.stderr is None:
                sys.stderr = _log
        except Exception:
            pass
    if "--silent" in sys.argv:
        try:
            install_bundled_webview2(notify=False)   # 静默安装也补齐界面组件，装完即可打开
            exe = do_install(DEFAULT_DIR, make_desktop=True)
            print("Installed:", exe)
        except Exception as e:
            log = Path(os.environ.get("TEMP", ".")) / "RouterPanel-install.log"
            log.write_text(f"install failed: {e!r}\n", "utf-8")
            sys.exit(1)
    else:
        run_wizard()
