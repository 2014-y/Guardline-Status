# -*- coding: utf-8 -*-
"""内置 mihomo（Clash.Meta）代理内核 —— 让用户无需单独下载安装 FlClash。

FlClash 本身只是 mihomo 内核的图形外壳；本模块直接托管同一个内核：
  - 自动下载 / 校验 / 解压 mihomo.exe（或从安装包内置副本复制）
  - 订阅拉取（Clash YAML / Base64 / 分享链接列表）、流量信息解析
  - 启停内核、系统代理（WinINet 注册表）、TUN 全局模式（UAC 提权 + 看门狗）
  - 节点组 / 切换 / 测速 / 出站模式 / 实时速率 / 出口 IP
  - 与框架无关的 JSON API 分发器 handle_api() + 独立面板 panel.html

所有对外 HTTP 请求均显式直连（不读系统代理），避免开启系统代理后自己绕回自己。
"""
from __future__ import annotations

import atexit
import base64
import ctypes
import gzip
import hashlib
import io
import json
import os
import platform
import re
import errno
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path
from typing import Any, Callable

try:
    import yaml  # PyYAML
except ImportError:  # pragma: no cover
    yaml = None

IS_WIN = os.name == "nt"
IS_MAC = sys.platform == "darwin"
CREATE_NO_WINDOW = 0x08000000 if IS_WIN else 0

GITHUB_RELEASE_API = "https://api.github.com/repos/MetaCubeX/mihomo/releases/latest"
ASSET_RE = re.compile(r"^mihomo-windows-amd64-compatible-v[\d.]+\.zip$")
GEO_BASE = "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/"
GEO_FILES = {"geoip.metadb": GEO_BASE + "geoip.metadb", "GeoSite.dat": GEO_BASE + "geosite.dat"}
# GitHub 直连失败时依次尝试的加速前缀（可用环境变量 MIHOMO_GH_MIRRORS 覆盖，逗号分隔）
DEFAULT_GH_MIRRORS = ["", "https://ghfast.top/", "https://gh-proxy.com/"]

TEST_URL = "https://www.gstatic.com/generate_204"
SUB_UA = "clash.meta mihomo/1.19 clash-verge/v2 (embedded)"
PANEL_FILE = Path(__file__).resolve().with_name("panel.html")

BYPASS = (
    "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;"
    "172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;<local>"
)
INET_KEY = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"

WATCHDOG_PS1 = r"""param([string]$Exe,[string]$HomeDir,[string]$Config,[string]$StopFile,[int]$ParentPid,[string]$LogFile,[string]$PidFile)
$ErrorActionPreference = 'SilentlyContinue'
$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = $env:ComSpec
$psi.Arguments = '/d /c ""' + $Exe + '" -d "' + $HomeDir + '" -f "' + $Config + '" > "' + $LogFile + '" 2>&1"'
$psi.UseShellExecute = $false
$psi.CreateNoWindow = $true
$p = [System.Diagnostics.Process]::Start($psi)
[System.IO.File]::WriteAllText($PidFile, [string]$p.Id)
while (-not $p.HasExited) {
  if (Test-Path -LiteralPath $StopFile) { break }
  if (-not (Get-Process -Id $ParentPid -ErrorAction SilentlyContinue)) { break }
  Start-Sleep -Milliseconds 400
}
if (-not $p.HasExited) { & taskkill.exe /T /F /PID $p.Id | Out-Null }
Remove-Item -LiteralPath $StopFile -Force -ErrorAction SilentlyContinue
Remove-Item -LiteralPath $PidFile -Force -ErrorAction SilentlyContinue
"""


class CoreError(Exception):
    """面向用户展示的可读错误。"""


LOG_LIMIT = 20 * 1024 * 1024
_YAML_LOADER = (getattr(yaml, "CSafeLoader", None) or yaml.SafeLoader) if yaml is not None else None


def _write_safe(path: Path, data: str | bytes) -> None:
    """先写临时文件再整体替换：写到一半断电或被强制结束，原来的文件都还是好的。"""
    raw = data if isinstance(data, bytes) else data.encode("utf-8")
    tmp = path.with_name(f".{path.name}.{threading.get_ident()}.tmp")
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
        tmp.unlink(missing_ok=True)


# ---------------------------------------------------------------- 工具函数
_DIRECT = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _http(url: str, *, method: str = "GET", data: bytes | None = None, headers: dict | None = None,
          timeout: float = 20, opener=None) -> tuple[int, dict, bytes]:
    req = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    try:
        with (opener or _DIRECT).open(req, timeout=timeout) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in (exc.headers or {}).items()}, exc.read() or b""


def is_admin() -> bool:
    if not IS_WIN:
        return os.geteuid() == 0 if hasattr(os, "geteuid") else False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _port_free(port: int) -> bool:
    if not port:
        return False
    # Windows 上别的软件监听“所有网卡”时，单独绑定 127.0.0.1 仍会成功：先查有没有人在监听，不能抢别人的端口
    if IS_WIN and _listeners(int(port)):
        return False
    for family, host in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET, "0.0.0.0"), (socket.AF_INET6, "::")):
        try:
            s = socket.socket(family, socket.SOCK_STREAM)
        except OSError:
            continue  # 这台电脑没有启用 IPv6
        with s:
            try:
                s.bind((host, int(port)))
            except OverflowError:
                return False
            except OSError as exc:
                if family == socket.AF_INET6 and exc.errno not in (errno.EADDRINUSE, errno.EACCES, 10048, 10013):
                    continue
                return False
    return True


def _pick_port(*preferred: int) -> int:
    for p in preferred:
        if p and _port_free(p):
            return int(p)
    # 避开 49152 以上：系统会随时把那一段分给普通的上网连接，选好了也可能马上被占走
    for _ in range(200):
        p = 20000 + secrets.randbelow(25000)
        if _port_free(p):
            return p
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _listeners(port: int) -> list[tuple[bytes, int]] | None:
    """Windows：正在监听这个端口的（地址, 进程号），IPv4 和 IPv6 都查；查不了返回 None。"""
    out = []
    try:
        fn = ctypes.windll.iphlpapi.GetExtendedTcpTable
        # (地址族, 每行字节数, 地址长度, 端口位置, 进程号位置)；3 = TCP_TABLE_OWNER_PID_LISTENER
        for af, row_len, addr_at, addr_len, port_at, pid_at in ((2, 24, 4, 4, 8, 20), (23, 56, 0, 16, 20, 52)):
            size = ctypes.c_ulong(0)
            fn(None, ctypes.byref(size), False, af, 3, 0)
            for _ in range(5):
                size.value += 4096
                buf = (ctypes.c_ubyte * size.value)()
                if fn(buf, ctypes.byref(size), False, af, 3, 0) == 0:
                    break
            else:
                return None
            raw = bytes(buf)
            for i in range(int.from_bytes(raw[:4], "little")):
                row = raw[4 + i * row_len:4 + (i + 1) * row_len]
                if int.from_bytes(row[port_at:port_at + 2], "big") == port:
                    out.append((row[addr_at:addr_at + addr_len], int.from_bytes(row[pid_at:pid_at + 4], "little")))
        return out
    except Exception:
        return None


def _port_owner(port: int) -> int:
    """正在监听 127.0.0.1:port 的进程号；没人监听返回 0，查不了返回 -1。"""
    if IS_WIN:
        rows = _listeners(port)
        if rows is None:
            return -1
        # 专门监听 127.0.0.1 的优先，其次才是监听所有网卡的
        return next((pid for want in (b"\x7f\0\0\x01", b"\0" * 4, b"\0" * 16)
                     for addr, pid in rows if addr == want), 0)
    try:
        out = subprocess.run(["lsof", "-nP", f"-iTCP:{int(port)}", "-sTCP:LISTEN", "-Fp"],
                             capture_output=True, text=True, timeout=5).stdout
        m = re.search(r"^p(\d+)", out, re.M)
        return int(m.group(1)) if m else -1  # 别的用户（管理员）的进程查不到
    except Exception:
        return -1


def _gh_mirrors() -> list[str]:
    env = os.environ.get("MIHOMO_GH_MIRRORS")
    if env is not None:
        return [""] + [m.strip() for m in env.split(",") if m.strip()]
    return list(DEFAULT_GH_MIRRORS)


def _pid_alive_image(pid: int) -> str:
    """返回 PID 对应的映像名（小写），不存在返回空串。"""
    if not pid:
        return ""
    if not IS_WIN:
        try:
            out = subprocess.run(["ps", "-p", str(int(pid)), "-o", "comm="],
                                 capture_output=True, text=True, timeout=4).stdout.strip()
            return Path(out).name.lower() if out else ""
        except Exception:
            return ""
    try:
        out = subprocess.run(["tasklist", "/FI", f"PID eq {int(pid)}", "/FO", "CSV", "/NH"],
                             capture_output=True, text=True, encoding="mbcs", errors="ignore",
                             timeout=8, creationflags=CREATE_NO_WINDOW).stdout
        m = re.match(r'"([^"]+)"', out.strip())
        return m.group(1).lower() if m else ""
    except Exception:
        return ""


def _pid_path(pid: int) -> str:
    """进程对应的程序完整路径，查不到返回空串。"""
    if not IS_WIN:
        try:
            return subprocess.run(["ps", "-p", str(int(pid)), "-o", "comm="],
                                  capture_output=True, text=True, timeout=4).stdout.strip()
        except Exception:
            return ""
    try:
        k32 = ctypes.WinDLL("kernel32")
        k32.OpenProcess.restype = ctypes.c_void_p
        k32.QueryFullProcessImageNameW.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_wchar_p, ctypes.c_void_p]
        k32.CloseHandle.argtypes = [ctypes.c_void_p]
        h = k32.OpenProcess(0x1000, False, int(pid))  # PROCESS_QUERY_LIMITED_INFORMATION
        if not h:
            return ""
        try:
            size, buf = ctypes.c_uint32(32768), ctypes.create_unicode_buffer(32768)
            return buf.value if k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)) else ""
        finally:
            k32.CloseHandle(h)
    except Exception:
        return ""


def _fmt_err(exc: BaseException) -> str:
    s = str(exc) or exc.__class__.__name__
    if isinstance(exc, CoreError):
        return s
    why = getattr(exc, "reason", None) if isinstance(exc, urllib.error.URLError) else exc
    if isinstance(why, (socket.timeout, TimeoutError)) or "timed out" in s:
        return "网络无响应，请检查网络后重试"
    if isinstance(why, socket.gaierror):
        return "无法解析该网址，请检查链接是否正确或网络是否正常"
    if isinstance(why, ConnectionRefusedError):
        return "目标服务器拒绝连接，请稍后重试"
    if isinstance(exc, (urllib.error.URLError, ConnectionError)):
        return "网络连接失败，请检查网络后重试"
    if isinstance(exc, PermissionError):
        return "文件被其他程序占用，或被安全软件拦截"
    if isinstance(exc, OSError) and exc.errno == 28:
        return "磁盘空间不足，请清理后重试"
    if re.search(r"[\u4e00-\u9fff]", s):
        return s
    print(f"[core] {time.strftime('%Y-%m-%d %H:%M:%S')} {exc!r}"[:400])
    return "操作失败，请重试"


def _plain_ctl_err(code: int, msg: str) -> str:
    """把内核返回的英文报错换成看得懂的话；认不出的保留原文，方便排查。"""
    low = msg.lower()
    if code in (408, 504) or "timeout" in low:
        return "节点无响应，请切换节点或稍后重试"
    if "not exist" in low or "not found" in low or code == 404:
        return "该节点已不存在，请刷新列表后重新选择"
    m = re.search(r"unsupport(?:ed)? proxy type: *(\S+)", msg)
    if m:
        return f"包含不支持的节点类型（{m.group(1)}）"
    if "proxy group" in low or "proxygroup" in low or "loop is detected" in low:
        return f"节点分组配置无效（{msg[:120]}）"
    if re.search(r"proxy \d+:", msg):
        return f"部分节点配置不完整（{msg[:120]}）"
    if "rules" in low:
        return f"分流规则配置无效（{msg[:120]}）"
    return f"代理程序拒绝了该配置（{msg[:160]}）"


def _parse_userinfo(raw: str) -> dict:
    info = {}
    for part in (raw or "").split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            try:
                info[k.strip()] = int(float(v.strip() or 0))
            except ValueError:
                pass
    return info


def _profile_title(headers: dict, url: str) -> str:
    title = headers.get("profile-title", "")
    if title.startswith("base64:"):
        try:
            title = base64.b64decode(title[7:] + "==").decode("utf-8", "ignore")
        except Exception:
            title = ""
    if not title:
        cd = headers.get("content-disposition", "")
        m = re.search(r"filename\*=UTF-8''([^;]+)", cd, re.I) or re.search(r'filename="?([^";]+)"?', cd, re.I)
        if m:
            title = urllib.parse.unquote(m.group(1))
    if not title:
        title = urllib.parse.urlparse(url).hostname or "订阅"
    return re.sub(r"\.(ya?ml|txt)$", "", title.strip(), flags=re.I)[:60]


def _looks_like_links(text: str) -> bool:
    return bool(re.search(r"^(ss|ssr|vmess|vless|trojan|hysteria2?|hy2|tuic|anytls|socks5?|https?|wireguard)://",
                          text.strip(), re.M | re.I))


def classify_profile(raw: str) -> tuple[str, Any]:
    """识别订阅内容：返回 ('clash', dict) 或 ('links', 文本)。"""
    if yaml is None:
        raise CoreError("缺少 PyYAML 依赖：pip install pyyaml")
    text = raw.lstrip("\ufeff")
    try:
        data = yaml.load(text, Loader=_YAML_LOADER)
    except Exception:
        data = None
    if isinstance(data, dict) and (data.get("proxies") or data.get("proxy-providers")):
        return "clash", data
    if _looks_like_links(text):
        return "links", text
    try:
        compact = re.sub(r"\s+", "", text)
        decoded = base64.b64decode(compact + "=" * (-len(compact) % 4)).decode("utf-8", "ignore")
        if _looks_like_links(decoded):
            return "links", decoded
    except Exception:
        pass
    if isinstance(data, dict):
        raise CoreError("订阅中没有可用节点（缺少 proxies / proxy-providers）")
    raise CoreError("无法识别的订阅格式：需要 Clash YAML、Base64 或分享链接列表")


# ---------------------------------------------------------------- 系统代理
class SystemProxy:
    @staticmethod
    def _mac_services() -> list[str]:
        try:
            out = subprocess.run(["networksetup", "-listallnetworkservices"],
                                 capture_output=True, text=True, timeout=4).stdout or ""
            svcs = []
            for ln in out.splitlines()[1:]:
                s = ln.strip()
                if s and not s.startswith("*"):
                    svcs.append(s)
            return svcs
        except Exception:
            return []

    @staticmethod
    def _mac_get(svc: str, kind: str) -> tuple:
        """某个网卡上某类代理（webproxy / securewebproxy / socksfirewallproxy）开没开、指向哪里。"""
        out = subprocess.run(["networksetup", "-get" + kind, svc], capture_output=True, text=True, timeout=4).stdout or ""
        kv = {k.strip(): v.strip() for k, v in (ln.split(":", 1) for ln in out.splitlines() if ":" in ln)}
        return kv.get("Enabled") == "Yes" and bool(kv.get("Server")), f"{kv.get('Server')}:{kv.get('Port')}"

    @staticmethod
    def _refresh() -> None:
        if not IS_WIN:
            return
        try:
            wininet = ctypes.windll.wininet
            wininet.InternetSetOptionW(None, 39, None, 0)  # SETTINGS_CHANGED
            wininet.InternetSetOptionW(None, 37, None, 0)  # REFRESH
        except Exception:
            pass

    @staticmethod
    def read() -> dict:
        if IS_MAC:
            try:
                out = subprocess.run(["scutil", "--proxy"], capture_output=True, text=True, timeout=3).stdout or ""
                kv = {}
                for ln in out.splitlines():
                    if ":" in ln:
                        k, v = ln.split(":", 1)
                        kv[k.strip()] = v.strip()
                en = kv.get("HTTPEnable") == "1" and bool(kv.get("HTTPProxy"))
                srv = f"{kv.get('HTTPProxy')}:{kv.get('HTTPPort')}" if en else ""
                for svc in ([] if en else SystemProxy._mac_services()):  # scutil 只反映已联网的网卡，断网时逐个网卡看
                    en, srv = SystemProxy._mac_get(svc, "webproxy")
                    if en:
                        break
                    srv = ""
                return {"ProxyEnable": 1 if en else 0, "ProxyServer": srv, "ProxyOverride": "", "AutoConfigURL": kv.get("ProxyAutoConfigURLString")}
            except Exception:
                return {"ProxyEnable": 0, "ProxyServer": "", "ProxyOverride": "", "AutoConfigURL": None}
        import winreg
        cur = {}
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, INET_KEY) as k:
            for name in ("ProxyEnable", "ProxyServer", "ProxyOverride", "AutoConfigURL"):
                try:
                    cur[name] = winreg.QueryValueEx(k, name)[0]
                except FileNotFoundError:
                    cur[name] = None
        return cur

    @classmethod
    def enable(cls, server: str) -> dict:
        backup = cls.read()
        if IS_MAC:
            host, port = (server.rsplit(":", 1) + ["7890"])[:2]
            bypass_domains = ["127.0.0.1", "localhost", "192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12", "*.local"]
            for svc in cls._mac_services():
                subprocess.run(["networksetup", "-setwebproxy", svc, host, port], capture_output=True, timeout=4)
                subprocess.run(["networksetup", "-setsecurewebproxy", svc, host, port], capture_output=True, timeout=4)
                subprocess.run(["networksetup", "-setsocksfirewallproxy", svc, host, port], capture_output=True, timeout=4)
                subprocess.run(["networksetup", "-setproxybypassdomains", svc, *bypass_domains], capture_output=True, timeout=4)
            return backup
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, INET_KEY, 0, winreg.KEY_SET_VALUE) as k:
            winreg.SetValueEx(k, "ProxyEnable", 0, winreg.REG_DWORD, 1)
            winreg.SetValueEx(k, "ProxyServer", 0, winreg.REG_SZ, server)
            winreg.SetValueEx(k, "ProxyOverride", 0, winreg.REG_SZ, BYPASS)
        cls._refresh()
        return backup

    @classmethod
    def restore(cls, ours: str, backup: dict | None) -> None:
        """仅当系统代理仍指向我们时才恢复，避免覆盖用户之后手动改过的设置。"""
        backup = backup or {}
        if IS_MAC:
            # 逐个网卡、逐类核对：断网时也能还原，别的软件改过的网卡不动
            prev_server = backup.get("ProxyServer") or ""
            back = prev_server.rsplit(":", 1) if backup.get("ProxyEnable") and ":" in prev_server and prev_server != ours else None
            for svc in cls._mac_services():
                for kind in ("webproxy", "securewebproxy", "socksfirewallproxy"):
                    try:
                        if cls._mac_get(svc, kind) != (True, ours):
                            continue
                        cmd = ["-set" + kind, svc, *back] if back else ["-set" + kind + "state", svc, "off"]
                        subprocess.run(["networksetup", *cmd], capture_output=True, timeout=4)
                    except (OSError, subprocess.SubprocessError):
                        pass
            return
        cur = cls.read()
        if cur.get("ProxyServer") != ours or not cur.get("ProxyEnable"):
            return
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, INET_KEY, 0, winreg.KEY_SET_VALUE) as k:
            prev_server = backup.get("ProxyServer")
            if backup.get("ProxyEnable") and prev_server and prev_server != ours:
                winreg.SetValueEx(k, "ProxyEnable", 0, winreg.REG_DWORD, 1)
                winreg.SetValueEx(k, "ProxyServer", 0, winreg.REG_SZ, prev_server)
            else:
                winreg.SetValueEx(k, "ProxyEnable", 0, winreg.REG_DWORD, 0)
                if prev_server and prev_server != ours:
                    winreg.SetValueEx(k, "ProxyServer", 0, winreg.REG_SZ, prev_server)
            if backup.get("ProxyOverride") is not None:
                winreg.SetValueEx(k, "ProxyOverride", 0, winreg.REG_SZ, backup["ProxyOverride"])
        cls._refresh()


def release_leftover(bin_dir, stop: bool = False) -> bool:
    """面板没在运行时的善后：系统代理还指着我们、而代理已经不在了，就还原，免得整台电脑上不了网。
    stop=True（卸载）时先结束我们自己的代理程序。返回有没有还原。"""
    home = Path(bin_dir) / "home"
    try:
        st = json.loads((home / "state.json").read_text("utf-8-sig"))
    except Exception:
        st = {}
    st = st if isinstance(st, dict) else {}
    ours = st.get("sysproxy_active") if isinstance(st.get("sysproxy_active"), str) else ""
    ports = [int(st[k]) for k in ("mixed_port", "ctl_port") if isinstance(st.get(k), int) and st[k] > 0]
    if stop:
        try:
            (home / "tun.stop").write_text("1", "ascii")
        except OSError:
            pass
        exe = os.path.normcase(os.path.realpath(Path(bin_dir) / ("mihomo.exe" if IS_WIN else "mihomo")))
        for pid in {p for p in [st.get("last_pid"), *map(_port_owner, ports)] if isinstance(p, int) and p > 0}:
            if os.path.normcase(os.path.realpath(_pid_path(pid) or ".")) == exe:
                try:
                    if IS_WIN:
                        subprocess.run(["taskkill", "/F", "/PID", str(pid)], capture_output=True, timeout=10, creationflags=CREATE_NO_WINDOW)
                    else:
                        os.kill(pid, 15)
                except (OSError, subprocess.SubprocessError):
                    pass
    if not ours:
        return False
    if not stop:
        try:
            socket.create_connection(("127.0.0.1", int(ours.rsplit(":", 1)[1])), timeout=1.5).close()
            return False  # 代理还活着，正在用
        except (OSError, ValueError, IndexError):
            pass
    SystemProxy.restore(ours, st.get("sysproxy_backup") if isinstance(st.get("sysproxy_backup"), dict) else None)
    st["sysproxy_active"] = ""
    try:
        _write_safe(home / "state.json", json.dumps(st, ensure_ascii=False, indent=2))
    except OSError:
        pass
    return True


# ---------------------------------------------------------------- UAC 提权
def _shell_execute_runas(file: str, params: str) -> int:
    """以管理员身份启动进程，返回进程句柄；用户拒绝 UAC 时抛 CoreError。"""
    from ctypes import wintypes

    class SHELLEXECUTEINFOW(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.DWORD), ("fMask", ctypes.c_ulong), ("hwnd", wintypes.HWND),
            ("lpVerb", wintypes.LPCWSTR), ("lpFile", wintypes.LPCWSTR), ("lpParameters", wintypes.LPCWSTR),
            ("lpDirectory", wintypes.LPCWSTR), ("nShow", ctypes.c_int), ("hInstApp", wintypes.HINSTANCE),
            ("lpIDList", ctypes.c_void_p), ("lpClass", wintypes.LPCWSTR), ("hkeyClass", wintypes.HKEY),
            ("dwHotKey", wintypes.DWORD), ("hIconOrMonitor", wintypes.HANDLE), ("hProcess", wintypes.HANDLE),
        ]

    sei = SHELLEXECUTEINFOW()
    sei.cbSize = ctypes.sizeof(sei)
    sei.fMask = 0x00000040 | 0x00008000  # NOCLOSEPROCESS | NO_CONSOLE
    sei.lpVerb, sei.lpFile, sei.lpParameters, sei.nShow = "runas", file, params, 0
    fn = ctypes.windll.shell32.ShellExecuteExW
    fn.argtypes = [ctypes.POINTER(SHELLEXECUTEINFOW)]
    if not fn(ctypes.byref(sei)):
        err = ctypes.GetLastError()
        if err == 1223:
            raise CoreError("已取消管理员授权，全局接管需要管理员权限")
        raise CoreError(f"以管理员身份启动失败（错误码 {err}）")
    return int(sei.hProcess or 0)


# ---------------------------------------------------------------- 内核管理
class MihomoCore:
    def __init__(self, bin_dir: str | os.PathLike, home_dir: str | os.PathLike | None = None, *,
                 bundled_exe: str | os.PathLike | None = None, app_name: str = "内置代理",
                 default_mixed_port: int = 7890, presets: list[dict] | None = None) -> None:
        self.bin_dir = Path(bin_dir)
        self.exe = self.bin_dir / ("mihomo.exe" if IS_WIN else "mihomo")
        self.home = Path(home_dir) if home_dir else self.bin_dir / "home"
        self.bundled_exe = Path(bundled_exe) if bundled_exe else None
        self.app_name = app_name
        self.default_mixed_port = default_mixed_port
        self.presets = presets or []
        self.profiles_dir = self.home / "profiles"
        self.runtime_cfg = self.home / "config.yaml"
        self.log_file = self.home / "logs" / "mihomo.log"
        self.state_file = self.home / "state.json"
        for d in (self.bin_dir, self.home, self.profiles_dir, self.log_file.parent):
            d.mkdir(parents=True, exist_ok=True)

        self._lock = threading.RLock()
        self._proc: subprocess.Popen | None = None
        self._elev_handle = 0
        self._elevated = False
        self._started_at = 0.0
        self._group_order: list[str] = []
        self._version_cache: tuple[float, str] = (0.0, "")
        self._traffic_last: tuple[float, int, int] | None = None
        self._ip_cache: tuple[float, dict] = (0.0, {})
        self._delay_probing = False
        self._delay_seq = 0
        self._last_delay_ts = 0.0
        self._delay_wake = threading.Event()
        self._stop_bg = threading.Event()
        self.task = {"running": False, "kind": "", "pct": 0, "step": "", "error": "", "ok": None}
        self.last_error = ""
        self._save_lock = threading.Lock()
        self.on_sysproxy = None        # 系统代理开/关后通知面板（用来登记“开机善后”）
        self._expect_run = False       # 用户开着代理：进程意外退出时要自动拉起来
        self._ctl_miss = 0
        self._stop_seq = 0
        self.state = self._load_state()
        self._recover_after_crash()
        threading.Thread(target=self._auto_delay_loop, name="mihomo-auto-delay", daemon=True).start()
        threading.Thread(target=self._watch_loop, name="mihomo-watch", daemon=True).start()
        atexit.register(self.shutdown)

    # ------------------------------------------------ 状态持久化
    def _load_state(self) -> dict:
        base = {"sub_url": "", "profile_name": "", "profile_kind": "", "updated_at": 0, "userinfo": {},
                "system_proxy": False, "tun": False, "mode": "rule", "mixed_port": 0, "ctl_port": 0,
                "secret": "", "autostart": False, "sysproxy_active": "", "sysproxy_backup": None, "last_pid": 0}
        try:
            saved = json.loads(self.state_file.read_text("utf-8-sig"))
        except Exception:
            saved = None
        for k, v in (saved.items() if isinstance(saved, dict) else ()):
            # 类型不对的项用默认值，一处坏数据不能让代理打不开
            if k not in base or isinstance(v, dict if k == "sysproxy_backup" else type(base[k])):
                base[k] = v
        return base

    def _save_state(self) -> None:
        with self._save_lock:
            try:
                _write_safe(self.state_file, json.dumps(dict(self.state), ensure_ascii=False, indent=2))
            except OSError as exc:
                self.last_error = f"设置保存失败：{_fmt_err(exc)}"

    def _recover_after_crash(self) -> None:
        """上次异常退出遗留：系统代理仍指向已死端口会导致断网，启动时先恢复。"""
        if (IS_WIN or IS_MAC) and self.state.get("sysproxy_active") and not self._ctl_alive():
            try:
                SystemProxy.restore(self.state["sysproxy_active"], self.state.get("sysproxy_backup"))
            except Exception:
                pass
            self.state["sysproxy_active"] = ""
            self._save_state()

    # ------------------------------------------------ 安装
    @property
    def installed(self) -> bool:
        b = self.bundled_exe
        if b and b.is_file() and b.resolve() != self.exe.resolve():
            # 安装包内置副本：缺失或版本不同（大小不同）且内核未运行时同步到可写目录
            stale = not self.exe.is_file() or (self.exe.stat().st_size != b.stat().st_size
                                               and self._proc is None and not self._elevated)
            if stale:
                try:
                    tmp = self.exe.with_name(self.exe.name + ".copy")
                    shutil.copy2(b, tmp)
                    if not IS_WIN:
                        os.chmod(tmp, 0o755)
                    os.replace(tmp, self.exe)
                except OSError:
                    pass
            for gname in GEO_FILES:
                bg = b.parent / gname
                tg = self.home / gname
                if bg.is_file() and not tg.is_file():
                    try:
                        tmp = tg.with_name(tg.name + ".copy")
                        shutil.copy2(bg, tmp)
                        os.replace(tmp, tg)
                    except OSError:
                        pass
        return self.exe.is_file()

    def version(self) -> str:
        if not self.installed:
            return ""
        ts, ver = self._version_cache
        if ver and ts == self.exe.stat().st_mtime:
            return ver
        try:
            out = subprocess.run([str(self.exe), "-v"], capture_output=True, text=True, timeout=10,
                                 creationflags=CREATE_NO_WINDOW if IS_WIN else 0).stdout
            m = re.search(r"v\d+\.\d+\.\d+", out)
            ver = m.group(0) if m else out.strip()[:40]
        except Exception:
            ver = "未知"
        self._version_cache = (self.exe.stat().st_mtime, ver)
        return ver

    def _set_task(self, **kw) -> None:
        self.task.update(kw)

    def _download(self, url: str, *, label: str, pct_from: int, pct_to: int, digest: str = "") -> bytes:
        last_err = ""
        for mirror in _gh_mirrors():
            full = mirror + url if mirror else url
            try:
                self._set_task(step=f"{label}（{'直连 GitHub' if not mirror else '加速镜像'}）…")
                req = urllib.request.Request(full, headers={"User-Agent": "mihomo-embedded-setup"})
                with _DIRECT.open(req, timeout=60) as resp:
                    total = int(resp.headers.get("Content-Length") or 0)
                    buf, got = io.BytesIO(), 0
                    while True:
                        chunk = resp.read(256 * 1024)
                        if not chunk:
                            break
                        buf.write(chunk)
                        got += len(chunk)
                        if total:
                            pct = pct_from + int((pct_to - pct_from) * got / total)
                            self._set_task(pct=pct, step=f"{label} {got / 1048576:.1f}/{total / 1048576:.1f} MB")
                data = buf.getvalue()
                if total and len(data) != total:
                    raise CoreError("下载不完整")
                if digest.startswith("sha256:") and hashlib.sha256(data).hexdigest() != digest[7:].lower():
                    raise CoreError("SHA256 校验失败")
                return data
            except Exception as exc:  # 换下一个镜像
                last_err = _fmt_err(exc)
        raise CoreError(f"{label}失败：{last_err}")

    def install(self, force: bool = False) -> dict:
        """同步安装内核（耗时，建议用 install_async）。"""
        if self.installed and not force:
            return {"ok": True, "version": self.version()}
        self._set_task(running=True, kind="install", pct=2, step="正在查询最新版本…", error="", ok=None)
        try:
            release = None
            try:
                st, _, body = _http(GITHUB_RELEASE_API, headers={"User-Agent": "mihomo-embedded-setup",
                                                                 "Accept": "application/vnd.github+json"}, timeout=20)
                if st == 200:
                    release = json.loads(body.decode("utf-8"))
            except Exception:
                release = None
            if IS_MAC:
                mac_arch = "arm64" if platform.machine() == "arm64" else "amd64-compatible"
                mac_re = re.compile(rf"^mihomo-darwin-{mac_arch}-v[\d.]+\.gz$")
                mac_fb_re = re.compile(r"^mihomo-darwin-amd64-v[\d.]+\.gz$")
                if release:
                    assets = release.get("assets", [])
                    asset = next((a for a in assets if mac_re.match(a.get("name", ""))), None) or next(
                        (a for a in assets if mac_fb_re.match(a.get("name", ""))), None
                    )
                    if not asset:
                        raise CoreError("最新版本未提供 macOS 安装包")
                    url, digest, tag = asset["browser_download_url"], asset.get("digest") or "", release.get("tag_name")
                else:
                    tag = "v1.19.10"
                    url = f"https://github.com/MetaCubeX/mihomo/releases/download/{tag}/mihomo-darwin-{mac_arch}-{tag}.gz"
                    digest = ""
                data = self._download(url, label=f"正在下载代理程序 {tag}", pct_from=5, pct_to=85, digest=digest)
                self._set_task(pct=88, step="正在解压…")
                raw_bin = gzip.decompress(data)
                tmp = self.exe.with_name("mihomo.new")
                tmp.write_bytes(raw_bin)
                os.chmod(tmp, 0o755)
                if self.running():
                    raise CoreError("代理程序正在运行，请先停止再更新")
                os.replace(tmp, self.exe)
            else:
                if release:
                    asset = next((a for a in release.get("assets", []) if ASSET_RE.match(a.get("name", ""))), None)
                    if not asset:
                        raise CoreError("最新版本未提供 Windows 安装包")
                    url, digest, tag = asset["browser_download_url"], asset.get("digest") or "", release.get("tag_name")
                else:  # API 不可达时回退到固定版本
                    tag = "v1.19.10"
                    url = f"https://github.com/MetaCubeX/mihomo/releases/download/{tag}/mihomo-windows-amd64-compatible-{tag}.zip"
                    digest = ""
                data = self._download(url, label=f"正在下载代理程序 {tag}", pct_from=5, pct_to=85, digest=digest)
                self._set_task(pct=88, step="正在解压…")
                zf = zipfile.ZipFile(io.BytesIO(data))
                member = next((m for m in zf.namelist() if m.lower().endswith(".exe")), None)
                if not member:
                    raise CoreError("压缩包内未找到可执行文件")
                tmp = self.exe.with_suffix(".exe.new")
                tmp.write_bytes(zf.read(member))
                if self.running():
                    raise CoreError("代理程序正在运行，请先停止再更新")
                os.replace(tmp, self.exe)
            self._set_task(pct=92, step="正在下载规则库…")
            self.ensure_geodata()
            self._set_task(running=False, pct=100, step=f"内核 {tag} 已就绪", ok=True)
            return {"ok": True, "version": self.version()}
        except Exception as exc:
            self._set_task(running=False, error=_fmt_err(exc), ok=False, step="安装失败")
            raise CoreError(_fmt_err(exc)) from exc

    def install_async(self, force: bool = False) -> dict:
        if self.task.get("running"):
            return {"ok": True, "busy": True}
        threading.Thread(target=lambda: self._safe(self.install, force), daemon=True).start()
        return {"ok": True}

    def ensure_geodata(self) -> None:
        """尽力预下载规则库；失败不致命（使用 GEOIP/GEOSITE 规则的订阅首次启动时内核会自行下载）。"""
        for name, url in GEO_FILES.items():
            target = self.home / name
            if target.is_file() and target.stat().st_size > 1024:
                continue
            try:
                _write_safe(target, self._download(url, label=f"下载 {name}", pct_from=92, pct_to=99))
            except Exception:
                pass

    @staticmethod
    def _safe(fn: Callable, *a) -> None:
        try:
            fn(*a)
        except Exception:
            pass

    # ------------------------------------------------ 订阅
    @property
    def profile_raw(self) -> Path:
        return self.profiles_dir / "current.raw"

    def has_profile(self) -> bool:
        return self.profile_raw.is_file() and self.profile_raw.stat().st_size > 0

    def _store_profile(self, raw: str, *, name: str, url: str = "", userinfo: dict | None = None) -> dict:
        kind, data = classify_profile(raw)
        with self._lock:
            keys = ("sub_url", "profile_name", "profile_kind", "updated_at", "userinfo")
            old = {k: self.state.get(k) for k in keys}
            old_raw = self.profile_raw.read_bytes() if self.has_profile() else None
            _write_safe(self.profile_raw, raw)
            self.state.update(sub_url=url, profile_name=name, profile_kind=kind,
                              updated_at=int(time.time()), userinfo=userinfo or {})
            try:
                if self.running():
                    self.reload()
                elif self.installed:
                    self.build_runtime()
                    self._test_config()
            except Exception as exc:
                # 新订阅用不了：换回原来那份，不能让正在用的代理跟着断掉
                self.state.update(old)
                if old_raw is None:
                    self.profile_raw.unlink(missing_ok=True)
                else:
                    _write_safe(self.profile_raw, old_raw)
                    if self.running():
                        self._safe(self.reload)
                self._save_state()
                keep = "，将继续使用原有订阅" if old_raw is not None else ""
                raise CoreError(f"该订阅不可用{keep}。原因：{_fmt_err(exc)}") from exc
            self._save_state()
        nodes = len(data.get("proxies") or []) if kind == "clash" else len(re.findall(r"^\w+://", data, re.M))
        return {"ok": True, "name": name, "kind": kind, "nodes": nodes}

    def update_subscription(self, url: str | None = None) -> dict:
        url = (url if url is not None else self.state.get("sub_url") or "").strip()
        if not re.match(r"^https?://", url, re.I):
            raise CoreError("请填写 http(s):// 开头的订阅链接")
        headers = {"User-Agent": SUB_UA, "Accept": "*/*"}
        try:
            st, hdrs, body = _http(url, headers=headers, timeout=30)
        except Exception as exc:
            st, hdrs, body = 0, {}, b""
            err = _fmt_err(exc)
        else:
            err = f"HTTP {st}" if st != 200 else ""
        host = (urllib.parse.urlparse(url).hostname or "").lower()
        if st != 200 and self.running() and host not in ("127.0.0.1", "localhost"):
            # 直连失败时经由已运行的内核再试一次（订阅地址被墙的常见情况）
            via = urllib.request.build_opener(urllib.request.ProxyHandler(
                {"http": f"http://127.0.0.1:{self.state['mixed_port']}",
                 "https": f"http://127.0.0.1:{self.state['mixed_port']}"}))
            try:
                st, hdrs, body = _http(url, headers=headers, timeout=30, opener=via)
                err = f"HTTP {st}" if st != 200 else ""
            except Exception as exc:
                err = _fmt_err(exc)
        if st != 200:
            raise CoreError(f"订阅拉取失败：{err}")
        raw = body.decode("utf-8", "ignore")
        return self._store_profile(raw, name=_profile_title(hdrs, url), url=url,
                                   userinfo=_parse_userinfo(hdrs.get("subscription-userinfo", "")))

    def import_text(self, text: str, name: str = "") -> dict:
        if not (text or "").strip():
            raise CoreError("内容为空")
        return self._store_profile(text, name=(name or "手动导入").strip()[:60])

    # ------------------------------------------------ 运行时配置
    def _tun_block(self, enable: bool) -> dict:
        return {"enable": bool(enable), "stack": "mixed", "auto-route": True, "auto-redirect": False,
                "auto-detect-interface": True, "dns-hijack": ["any:53"], "strict-route": False}

    def build_runtime(self) -> dict:
        if not self.has_profile():
            raise CoreError("暂无订阅，请先填写订阅链接或导入配置")
        kind, data = classify_profile(self.profile_raw.read_text("utf-8"))
        if kind == "links":
            _write_safe(self.profiles_dir / "provider.txt", data)
            sel, auto = "🚀 节点选择", "♻️ 自动选择"
            cfg: dict = {
                "proxy-providers": {"sub": {"type": "file", "path": "./profiles/provider.txt",
                                            "health-check": {"enable": True, "url": TEST_URL, "interval": 600}}},
                "proxy-groups": [
                    {"name": sel, "type": "select", "proxies": [auto, "DIRECT"], "use": ["sub"]},
                    {"name": auto, "type": "url-test", "use": ["sub"], "url": TEST_URL, "interval": 300},
                ],
                "rules": [f"MATCH,{sel}"],
            }
        else:
            cfg = dict(data)
        for k in ("port", "socks-port", "redir-port", "tproxy-port", "external-controller-tls",
                  "external-controller-unix", "external-controller-pipe", "secret", "interface-name"):
            cfg.pop(k, None)
        cfg["mixed-port"] = self.state["mixed_port"]
        cfg["allow-lan"] = False
        cfg["external-controller"] = f"127.0.0.1:{self.state['ctl_port']}"
        cfg["secret"] = self.state["secret"]
        cfg["mode"] = self.state.get("mode") or "rule"
        cfg.setdefault("log-level", "info")
        cfg["profile"] = {**(cfg.get("profile") or {}), "store-selected": True, "store-fake-ip": True}
        cfg["tun"] = self._tun_block(self.state.get("tun"))
        if self.state.get("tun"):
            dns = dict(cfg.get("dns") or {})
            if not dns.get("enable"):
                dns.setdefault("enhanced-mode", "fake-ip")
                dns.setdefault("fake-ip-range", "198.18.0.1/16")
                dns.setdefault("default-nameserver", ["223.5.5.5", "119.29.29.29"])
                dns.setdefault("nameserver", ["https://dns.alidns.com/dns-query", "https://doh.pub/dns-query"])
                dns["enable"] = True
            dns.setdefault("ipv6", False)
            cfg["dns"] = dns
        for pv in (cfg.get("proxy-providers") or {}).values():
            if isinstance(pv, dict) and isinstance(pv.get("health-check"), dict):
                pv["health-check"]["lazy"] = False
        for g in cfg.get("proxy-groups") or []:
            if isinstance(g, dict) and str(g.get("type") or "").lower() in ("url-test", "fallback", "load-balance"):
                g["lazy"] = False
                g.setdefault("url", TEST_URL)
                g.setdefault("interval", 180)
        self._group_order = [g.get("name") for g in cfg.get("proxy-groups") or []
                             if isinstance(g, dict) and not g.get("hidden")]
        _write_safe(self.runtime_cfg, yaml.safe_dump(cfg, allow_unicode=True, sort_keys=False))
        return cfg

    # ------------------------------------------------ 控制器 API
    def _ctl(self, method: str, path: str, body: Any = None, timeout: float = 8) -> Any:
        port = self.state.get("ctl_port")
        if not port:
            raise CoreError("代理未启动")
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {"Authorization": f"Bearer {self.state.get('secret', '')}"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        try:
            st, _, raw = _http(f"http://127.0.0.1:{port}{path}", method=method, data=data,
                               headers=headers, timeout=timeout)
        except Exception as exc:
            raise CoreError("代理程序无响应，请稍后重试。") from exc
        if st >= 400:
            msg = raw.decode("utf-8", "ignore")
            try:
                msg = json.loads(msg).get("message", msg)
            except Exception:
                pass
            raise CoreError(_plain_ctl_err(st, str(msg)))
        if not raw:
            return None
        try:
            return json.loads(raw.decode("utf-8"))
        except ValueError:
            return raw.decode("utf-8", "ignore")

    def _ctl_alive(self) -> bool:
        try:
            return isinstance(self._ctl("GET", "/version", timeout=1.5), dict)
        except Exception:
            return False

    # ------------------------------------------------ 启停
    def running(self) -> bool:
        if self._proc is not None:
            if self._proc.poll() is None:
                return True
            self._proc = None
        if self._elevated:
            if self._ctl_alive():
                self._ctl_miss = 0
                return True
            self._ctl_miss += 1
            if self._ctl_miss < 3:
                return True  # 偶尔一次没回应不算停止，连续三次才算
            self._elevated = False
        return False

    def _kill_orphan(self) -> None:
        """上次面板意外退出可能留下内核进程：只结束我们自己目录里的那个，别的软件（包括虚拟机用的）不能碰。"""
        pids = [self.state.get("last_pid"), *(_port_owner(int(self.state.get(k) or 0)) for k in ("mixed_port", "ctl_port"))]
        for pid in {int(p) for p in pids if p and int(p) > 0}:
            path = _pid_path(pid)
            if not path or os.path.normcase(os.path.realpath(path)) != os.path.normcase(os.path.realpath(self.exe)):
                continue
            try:
                if IS_WIN:
                    subprocess.run(["taskkill", "/F", "/PID", str(pid)], capture_output=True,
                                   timeout=10, creationflags=CREATE_NO_WINDOW)
                else:
                    os.kill(pid, 15)
                time.sleep(0.4)
            except (OSError, subprocess.SubprocessError):
                pass

    def _log_tail(self, n: int = 12) -> str:
        try:
            with open(self.log_file, "rb") as fp:
                fp.seek(0, 2)
                fp.seek(max(0, fp.tell() - 262144))  # 只读末尾，日志再大也不卡
                lines = fp.read().decode("utf-8", "ignore").splitlines()
            return "\n".join(lines[-n:])
        except Exception:
            return ""

    def _test_config(self) -> None:
        try:
            res = subprocess.run([str(self.exe), "-t", "-d", str(self.home), "-f", str(self.runtime_cfg)],
                                 capture_output=True, text=True, encoding="utf-8", errors="ignore",
                                 timeout=90, creationflags=CREATE_NO_WINDOW if IS_WIN else 0)
        except subprocess.TimeoutExpired:
            return  # 可能在下载 geo 数据，交给正式启动处理
        if res.returncode != 0:
            out = (res.stdout + res.stderr).strip().splitlines()
            msg = next((l for l in reversed(out) if "error" in l.lower() or "failed" in l.lower()), out[-1] if out else "")
            print(f"[core] {time.strftime('%Y-%m-%d %H:%M:%S')} test: {msg[-300:]}")
            m = re.search(r'msg="(.*)"', msg)
            raise CoreError(_plain_ctl_err(0, m.group(1) if m else msg[-200:]))

    def start(self) -> dict:
        with self._lock:
            if self.running():
                return {"ok": True, "already": True}
            if not self.installed:
                raise CoreError("代理程序尚未安装，请先点「下载代理程序」")
            self._kill_orphan()
            st = self.state
            st["secret"] = st.get("secret") or secrets.token_hex(16)
            need_elev = bool(st.get("tun")) and (IS_WIN or IS_MAC) and not is_admin()
            for attempt in range(3):
                if attempt == 0:
                    for _ in range(12):  # 刚退出时旧端口要过一会儿才放开；尽量沿用，别的软件可能填的就是它
                        if not st.get("mixed_port") or _port_free(st["mixed_port"]):
                            break
                        time.sleep(0.15)
                    st["mixed_port"] = _pick_port(st.get("mixed_port"), self.default_mixed_port, 7897, 7899)
                    st["ctl_port"] = _pick_port(st.get("ctl_port"), 19097)
                else:  # 刚选好的端口又被别的软件抢走了（开机时几个代理软件一起启动很常见）：换一组再来
                    st["mixed_port"], st["ctl_port"] = _pick_port(0), _pick_port(0)
                while st["ctl_port"] == st["mixed_port"]:
                    st["ctl_port"] = _pick_port(0)
                self.build_runtime()
                self._save_state()
                if attempt == 0:
                    self._test_config()
                if need_elev:
                    self._start_elevated()
                else:
                    self._start_direct()
                why = self._wait_ready(25)
                if not why:
                    break
                tail = self._log_tail()
                print(f"[core] {time.strftime('%Y-%m-%d %H:%M:%S')} start {why}: {tail[-600:]}")
                self._end_process()
                if why != "port" or attempt == 2:
                    raise CoreError({"port": "端口被其他软件占用，请关闭其他代理软件后重试",
                                     "exit": "代理程序启动后异常退出，可能被安全软件拦截，请重试",
                                     }.get(why, "代理程序启动超时，请重试"))
            self._started_at = time.time()
            self._expect_run = self._proc is not None
            self._ctl_miss = 0
            self._traffic_last = None
            self._ip_cache = (0.0, {})
            st["autostart"] = True
            self._save_state()
            if st.get("system_proxy"):
                self._apply_sysproxy(True)
            self.last_error = ""
            self.trigger_auto_delay()
            return {"ok": True}

    def _wait_ready(self, seconds: float) -> str:
        """等内核能用。返回空串表示好了；port=端口被抢，exit=退出了，slow=超时。"""
        deadline = time.time() + seconds
        while time.time() < deadline:
            alive = self._ctl_alive()
            tail = self._log_tail(60)
            if self._proc is not None and self._proc.poll() is not None:
                return "port" if "bind:" in tail else "exit"
            if re.search(r"(listen|server) error.*bind:", tail):
                return "port"
            if alive:
                # 端口被抢时内核不会退出，还会照样回答问题：要确认代理端口真的是我们的进程在用
                pid = _port_owner(self.state["mixed_port"])
                if pid == -1 or (self._proc is not None and pid == self._proc.pid):
                    return ""
                if pid and self._proc is None and _pid_alive_image(pid) in ("mihomo.exe", "mihomo"):
                    return ""
                if pid:
                    return "port"
            time.sleep(0.15)
        return "slow"

    def _end_process(self) -> None:
        """只结束内核进程，不动系统代理和用户的开关。"""
        if self._proc is not None:
            try:
                self._proc.terminate()
                self._proc.wait(5)
            except Exception:
                try:
                    self._proc.kill()
                except Exception:
                    pass
            self._proc = None
        if self._elevated:
            try:
                (self.home / "tun.stop").write_text("1", "ascii")
            except OSError:
                pass
            for _ in range(30):
                if not self._ctl_alive():
                    break
                time.sleep(0.25)
            self._elevated = False
            if self._elev_handle:
                try:
                    ctypes.windll.kernel32.CloseHandle(self._elev_handle)
                except Exception:
                    pass
                self._elev_handle = 0

    def _open_log(self):
        """以“只追加”方式打开日志：运行中也能随时截短，不会越写越大。"""
        if not IS_WIN:
            self.log_file.write_bytes(b"")
            return open(self.log_file, "ab")
        import msvcrt
        fn = ctypes.WinDLL("kernel32", use_last_error=True).CreateFileW
        fn.restype = ctypes.c_void_p
        fn.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p,
                       ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p]
        h = fn(str(self.log_file), 0x0004 | 0x00100000, 7, None, 2, 0x80, None)  # FILE_APPEND_DATA, CREATE_ALWAYS
        if h in (None, ctypes.c_void_p(-1).value):
            return open(self.log_file, "wb")
        return os.fdopen(msvcrt.open_osfhandle(h, os.O_APPEND), "ab", buffering=0)

    def _start_direct(self) -> None:
        log = self._open_log()
        try:
            self._proc = subprocess.Popen(
                [str(self.exe), "-d", str(self.home), "-f", str(self.runtime_cfg)],
                stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, cwd=str(self.home),
                creationflags=CREATE_NO_WINDOW if IS_WIN else 0)
        finally:
            log.close()
        self._elevated = False
        self.state["last_pid"] = self._proc.pid

    def _start_elevated(self) -> None:
        stop_file = self.home / "tun.stop"
        pid_file = self.home / "tun.pid"
        stop_file.unlink(missing_ok=True)
        if IS_MAC:
            sh_script = self.home / "tun_watchdog.sh"
            sh_script.write_text(
                "#!/bin/sh\n"
                f'"{self.exe}" -d "{self.home}" -f "{self.runtime_cfg}" > "{self.log_file}" 2>&1 &\n'
                "MPID=$!\n"
                f'echo "$MPID" > "{pid_file}"\n'
                "while kill -0 $MPID 2>/dev/null; do\n"
                f'  [ -f "{stop_file}" ] && break\n'
                f"  kill -0 {os.getpid()} 2>/dev/null || break\n"
                "  sleep 1\n"
                "done\n"
                "kill -TERM $MPID 2>/dev/null || true\n"
                f'rm -f "{stop_file}" "{pid_file}"\n',
                encoding="utf-8",
            )
            os.chmod(sh_script, 0o755)
            osa = f'do shell script "\\"{sh_script}\\" >/dev/null 2>&1 &" with administrator privileges'
            r = subprocess.run(["osascript", "-e", osa], capture_output=True, text=True, timeout=60)
            if r.returncode != 0:
                raise CoreError("已取消管理员授权，全局接管需要管理员权限")
            self._elevated = True
            self.state["last_pid"] = 0
            return
        script = self.home / "tun_watchdog.ps1"
        script.write_text(WATCHDOG_PS1, "ascii")
        args = {"Exe": self.exe, "HomeDir": self.home, "Config": self.runtime_cfg, "StopFile": stop_file,
                "ParentPid": os.getpid(), "LogFile": self.log_file, "PidFile": pid_file}
        params = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File " + f'"{script}" ' + " ".join(
            f'-{k} "{v}"' for k, v in args.items())
        self._elev_handle = _shell_execute_runas("powershell.exe", params)
        self._elevated = True
        self.state["last_pid"] = 0

    def stop(self, *, keep_autostart: bool = False) -> dict:
        self._expect_run = False
        with self._lock:
            self._expect_run = False
            self._stop_seq += 1
            self._apply_sysproxy(False)
            self._end_process()
            self._started_at = 0.0
            if not keep_autostart:
                self.state["autostart"] = False
            self._save_state()
            return {"ok": True}

    def restart(self) -> dict:
        self.stop(keep_autostart=True)
        return self.start()

    def reload(self) -> dict:
        """不重启进程热重载配置（订阅更新 / TUN 关闭时使用）。"""
        self.build_runtime()
        self._ctl("PUT", "/configs?force=true", {"path": str(self.runtime_cfg)}, timeout=30)
        self.trigger_auto_delay()
        return {"ok": True}

    def shutdown(self) -> None:
        self._stop_bg.set()
        self._delay_wake.set()
        try:
            if self.running():
                self.stop(keep_autostart=True)
            else:
                self._apply_sysproxy(False)
        except Exception:
            pass

    def trigger_auto_delay(self) -> None:
        """唤醒后台测速线程：内核启动、重载配置或定时周期到达时自动并发检测全部节点延迟。"""
        self._delay_wake.set()

    def _probe_all_delays_once(self) -> None:
        if self._delay_probing or not self.running() or self.state.get("mode") == "direct":
            return
        self._delay_probing = True
        try:
            data = (self._ctl("GET", "/proxies", timeout=4) or {}).get("proxies") or {}
            if not data:
                return
            q = urllib.parse.urlencode({"url": TEST_URL, "timeout": 4500})
            skip_names = {"DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE", "GLOBAL"}
            auto_types = {"URLTest", "Fallback", "LoadBalance"}
            order = list(self._group_order)
            if "GLOBAL" in data and "GLOBAL" not in order:
                order.append("GLOBAL")

            covered_leaves: set[str] = set()
            # 1) 优先测自动选路组（URLTest / Fallback / LoadBalance），让内核立即切到最优节点
            for gname in order:
                g = data.get(gname) or {}
                if g.get("type") not in auto_types or not isinstance(g.get("all"), list):
                    continue
                if not self.running():
                    return
                try:
                    self._ctl("GET", f"/group/{urllib.parse.quote(gname, safe='')}/delay?{q}", timeout=12)
                    for m in g["all"]:
                        if m not in skip_names and not isinstance((data.get(m) or {}).get("all"), list):
                            covered_leaves.add(m)
                except Exception:
                    pass

            # 2) 再测含未覆盖直属节点的策略组（如「节点选择」里直接挂载的协议节点）
            for gname in order:
                g = data.get(gname) or {}
                members = g.get("all")
                if not isinstance(members, list) or g.get("type") in auto_types:
                    continue
                untested = [
                    m for m in members
                    if m not in skip_names
                    and m not in covered_leaves
                    and not isinstance((data.get(m) or {}).get("all"), list)
                ]
                if not untested:
                    continue
                if not self.running():
                    return
                try:
                    self._ctl("GET", f"/group/{urllib.parse.quote(gname, safe='')}/delay?{q}", timeout=14)
                    covered_leaves.update(untested)
                except Exception:
                    pass

            self._delay_seq += 1
            self._last_delay_ts = time.time()
            # 若刚启动首次测速后自动选择组切换了节点，刷新出口 IP 缓存
            if self._started_at and (time.time() - self._started_at) < 25:
                self._ip_cache = (0.0, {})
        except Exception:
            pass
        finally:
            self._delay_probing = False

    def _auto_delay_loop(self) -> None:
        while not self._stop_bg.is_set():
            woke = self._delay_wake.wait(120.0)
            self._delay_wake.clear()
            if self._stop_bg.is_set():
                break
            if woke:
                time.sleep(0.25)  # 给内核刚启动后的监听与路由留 250ms 稳定窗口
            if self.running():
                self._probe_all_delays_once()

    def _watch_loop(self) -> None:
        """代理程序自己崩溃或被杀毒软件结束时自动拉起来：系统代理还指着它，不拉起来就会一直断网。"""
        fails, ok_since, tick = 0, 0.0, 0
        while not self._stop_bg.wait(3.0):
            tick += 1
            if tick % 40 == 0 and self._proc is not None:
                try:
                    if self.log_file.stat().st_size > LOG_LIMIT:
                        os.truncate(self.log_file, 0)
                except OSError:
                    pass
            if not self._expect_run:
                fails = 0
                continue
            if self.running():
                ok_since = ok_since or time.monotonic()
                if time.monotonic() - ok_since > 60:
                    fails = 0
                continue
            ok_since = 0.0
            fails += 1
            seq = self._stop_seq
            try:
                self.start()
                print(f"[core] {time.strftime('%Y-%m-%d %H:%M:%S')} 代理程序意外退出，已自动重新启动")
            except Exception as exc:
                with self._lock:
                    if self._stop_seq == seq:
                        self._expect_run = True  # 期间用户没有点停止，继续重试
                self.last_error = f"代理程序异常退出，自动重启失败：{_fmt_err(exc)}"
                self._stop_bg.wait(min(60, 3 * fails))  # 一直重试，只是越来越慢

    def autostart_if_needed(self) -> None:
        """宿主程序启动时调用：上次退出时内核在运行则自动恢复（后台线程，不阻塞）。"""
        if self.state.get("autostart") and self.installed and self.has_profile():
            def _run():
                try:
                    self.start()
                except Exception as exc:
                    self.last_error = _fmt_err(exc)
            threading.Thread(target=_run, daemon=True).start()

    # ------------------------------------------------ 开关
    def _apply_sysproxy(self, on: bool) -> None:
        if not (IS_WIN or IS_MAC):
            return
        ours = f"127.0.0.1:{self.state.get('mixed_port')}"
        if on:
            cur = SystemProxy.read()
            if self.state.get("sysproxy_active") == ours and cur.get("ProxyServer") == ours and cur.get("ProxyEnable"):
                self._tell_sysproxy(True)
                return  # 已经是我们的；被别的软件改掉时要重新设置
            backup = SystemProxy.enable(ours)
            if not self.state.get("sysproxy_active"):
                self.state["sysproxy_backup"] = backup
            self.state["sysproxy_active"] = ours
        elif self.state.get("sysproxy_active"):
            SystemProxy.restore(self.state["sysproxy_active"], self.state.get("sysproxy_backup"))
            self.state["sysproxy_active"] = ""
        elif self.running():
            SystemProxy.restore(ours, None)  # 记录丢了但系统代理还指着我们正在用的端口，也要能关掉
        self._save_state()
        self._tell_sysproxy(on)

    def _tell_sysproxy(self, on: bool) -> None:
        try:
            if self.on_sysproxy:
                self.on_sysproxy(bool(on))
        except Exception:
            pass

    def set_system_proxy(self, on: bool) -> dict:
        with self._lock:
            self.state["system_proxy"] = bool(on)
            self._save_state()
            if self.running():
                self._apply_sysproxy(bool(on))
            return {"ok": True}

    def set_tun(self, on: bool) -> dict:
        with self._lock:
            prev = self.state.get("tun")
            self.state["tun"] = bool(on)
            self._save_state()
            if not self.running():
                return {"ok": True}
            try:
                if on and (IS_WIN or IS_MAC) and not is_admin() and not self._elevated:
                    self.restart()  # 需要管理员内核：弹一次提权授权
                else:
                    self.reload()
            except Exception:
                self.state["tun"] = prev
                self._save_state()
                if not self.running():
                    try:
                        self.start()
                    except Exception:
                        pass
                raise
            return {"ok": True}

    def set_mode(self, mode: str) -> dict:
        mode = (mode or "").lower()
        if mode not in ("rule", "global", "direct"):
            raise CoreError("模式只能是 rule / global / direct")
        self.state["mode"] = mode
        self._save_state()
        if self.running():
            self._ctl("PATCH", "/configs", {"mode": mode})
        return {"ok": True}

    # ------------------------------------------------ 节点
    def groups(self) -> list[dict]:
        data = (self._ctl("GET", "/proxies") or {}).get("proxies", {})

        def info_of(name: str, depth: int = 0) -> tuple[int, bool]:
            if depth > 4:
                return 0, False
            p = data.get(name) or {}
            hist = p.get("history") or []
            if hist:
                d = int(hist[-1].get("delay") or 0)
                if d > 0:
                    return d, True
                now_m = p.get("now")
                if now_m and now_m != name:
                    nd, nt = info_of(now_m, depth + 1)
                    if nt:
                        return nd, True
                return 0, True
            now_m = p.get("now")
            if now_m and now_m != name:
                return info_of(now_m, depth + 1)
            return 0, False

        order = list(self._group_order)
        if self.state.get("mode") == "global":
            order = ["GLOBAL"] + order
        out = []
        for name in order:
            g = data.get(name)
            if not g or not isinstance(g.get("all"), list):
                continue
            members = []
            for m in g["all"]:
                p = data.get(m, {})
                d_val, d_tested = info_of(m)
                members.append({"name": m, "type": p.get("type", ""), "delay": d_val, "tested": d_tested,
                                "udp": bool(p.get("udp")), "group": isinstance(p.get("all"), list)})
            out.append({"name": name, "type": g.get("type", ""), "now": g.get("now", ""),
                        "selectable": g.get("type") == "Selector", "members": members})
        return out

    def select(self, group: str, name: str) -> dict:
        self._ctl("PUT", f"/proxies/{urllib.parse.quote(group, safe='')}", {"name": name})
        try:  # 断开旧连接，切换立即生效
            self._ctl("DELETE", "/connections")
        except Exception:
            pass
        self._ip_cache = (0.0, {})
        return {"ok": True}

    def delay(self, *, group: str = "", name: str = "", url: str = TEST_URL, timeout: int = 5000) -> dict:
        q = urllib.parse.urlencode({"url": url, "timeout": timeout})
        if name:
            try:
                res = self._ctl("GET", f"/proxies/{urllib.parse.quote(name, safe='')}/delay?{q}", timeout=timeout / 1000 + 3)
                return {"ok": True, "delays": {name: int(res.get("delay") or 0)}}
            except CoreError:
                return {"ok": True, "delays": {name: 0}}
        if group:
            res = self._ctl("GET", f"/group/{urllib.parse.quote(group, safe='')}/delay?{q}", timeout=timeout / 1000 + 15)
            return {"ok": True, "delays": res or {}}
        raise CoreError("缺少 group 或 name")

    # ------------------------------------------------ 统计
    def traffic(self) -> dict:
        snap = self._ctl("GET", "/connections") or {}
        now = time.time()
        up, down = int(snap.get("uploadTotal") or 0), int(snap.get("downloadTotal") or 0)
        up_s = down_s = 0
        if self._traffic_last:
            t0, u0, d0 = self._traffic_last
            dt = max(now - t0, 0.2)
            up_s, down_s = max(0, int((up - u0) / dt)), max(0, int((down - d0) / dt))
        self._traffic_last = (now, up, down)
        return {"up": up, "down": down, "up_speed": up_s, "down_speed": down_s,
                "connections": len(snap.get("connections") or [])}

    def exit_ip(self, force: bool = False) -> dict:
        is_run = self.running()
        port = self.state.get("mixed_port") if is_run else 0
        cache_mode = f"core:{port}" if (is_run and port) else "machine"
        ts, cached = self._ip_cache
        if cached and cached.get("_mode") == cache_mode and not force and time.time() - ts < 60:
            return {k: v for k, v in cached.items() if k != "_mode"}
        if is_run and port:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler(
                {"http": f"http://127.0.0.1:{port}", "https": f"http://127.0.0.1:{port}"}))
        else:
            opener = urllib.request.build_opener()
        info = {}
        for url, pick in (
            (
                "https://ipwho.is/?lang=zh-CN",
                lambda d: (
                    d.get("ip") if d.get("success", True) else None,
                    d.get("country"),
                    d.get("country_code"),
                    d.get("city"),
                    (d.get("connection") or {}).get("isp") or (d.get("connection") or {}).get("org") or "",
                ),
            ),
            (
                "http://ip-api.com/json/?lang=zh-CN&fields=status,query,country,countryCode,city,isp,org",
                lambda d: (
                    d.get("query") if d.get("status") == "success" else None,
                    d.get("country"),
                    d.get("countryCode"),
                    d.get("city"),
                    d.get("isp") or d.get("org") or "",
                ),
            ),
            (
                "https://api.ip.sb/geoip",
                lambda d: (d.get("ip"), d.get("country"), d.get("country_code"), d.get("city"), d.get("isp") or d.get("organization") or ""),
            ),
        ):
            try:
                st, _, body = _http(url, headers={"User-Agent": "Mozilla/5.0"}, timeout=7, opener=opener)
                if st == 200:
                    ip, country, cc, city, isp = pick(json.loads(body.decode("utf-8")))
                    if ip:
                        info = {
                            "ip": ip,
                            "country": country or "",
                            "cc": (cc or "").upper(),
                            "city": city or "",
                            "isp": isp or "",
                            "via": "core" if (is_run and port) else "machine",
                        }
                        break
            except Exception:
                continue
        if not info:
            info = {"error": "出口 IP 检测失败（节点不可用或网络超时）" if is_run else "本机未联网或网络响应过慢"}
        self._ip_cache = (time.time(), {**info, "_mode": cache_mode})
        return info

    def status(self) -> dict:
        running = self.running()
        st = self.state
        return {
            "app": self.app_name,
            "installed": self.installed,
            "version": self.version() if self.installed else "",
            "running": running,
            "elevated": running and (self._elevated or is_admin()),
            "is_admin": is_admin(),
            "uptime": int(time.time() - self._started_at) if running and self._started_at else 0,
            "mixed_port": st.get("mixed_port") if running else 0,
            "mode": st.get("mode", "rule"),
            "tun": bool(st.get("tun")),
            "system_proxy": bool(st.get("system_proxy")),
            "system_proxy_active": bool(st.get("sysproxy_active")),
            "profile": {
                "exists": self.has_profile(), "url": st.get("sub_url", ""), "name": st.get("profile_name", ""),
                "kind": st.get("profile_kind", ""), "updated_at": st.get("updated_at", 0),
                "userinfo": st.get("userinfo") or {},
            },
            "presets": self.presets,
            "task": dict(self.task),
            "delay_probing": bool(self._delay_probing),
            "delay_seq": int(self._delay_seq),
            "last_error": self.last_error,
        }

    def logs(self, n: int = 200) -> str:
        return self._log_tail(n)


# ---------------------------------------------------------------- 通用 JSON API
def _origin_ok(headers: dict) -> bool:
    """防 CSRF / DNS rebinding：只接受本机来源。"""
    h = {k.lower(): v for k, v in (headers or {}).items()}
    host = (h.get("host") or "").rsplit(":", 1)[0].strip("[]").lower()
    if host and host not in ("127.0.0.1", "localhost", "::1"):
        return False
    origin = h.get("origin")
    if origin:
        oh = (urllib.parse.urlparse(origin).hostname or "").lower()
        if oh not in ("127.0.0.1", "localhost", "::1"):
            return False
    return True


def handle_api(core: MihomoCore, method: str, path: str, query: dict | None = None, body: bytes = b"",
               headers: dict | None = None) -> tuple[int, str, bytes]:
    """框架无关的分发器。path 为去掉挂载前缀后的部分，如 'status'、'panel'。

    返回 (HTTP 状态码, Content-Type, 响应体)。
    """
    method = method.upper()
    path = path.strip("/")
    query = query or {}

    def j(obj: Any, code: int = 200) -> tuple[int, str, bytes]:
        return code, "application/json; charset=utf-8", json.dumps(obj, ensure_ascii=False).encode("utf-8")

    if path in ("", "panel"):
        try:
            return 200, "text/html; charset=utf-8", PANEL_FILE.read_bytes()
        except OSError:
            return 404, "text/plain; charset=utf-8", b"panel.html missing"
    if not _origin_ok(headers or {}):
        return j({"ok": False, "error": "forbidden origin"}, 403)
    if method == "POST":
        ctype = {k.lower(): v for k, v in (headers or {}).items()}.get("content-type", "")
        if headers is not None and "application/json" not in ctype.lower():
            return j({"ok": False, "error": "content-type must be application/json"}, 415)
    try:
        payload = json.loads(body.decode("utf-8")) if body else {}
    except ValueError:
        return j({"ok": False, "error": "invalid json"}, 400)

    def q(name: str, default: str = "") -> str:
        v = query.get(name, default)
        return v[0] if isinstance(v, list) else v

    try:
        if method == "GET":
            if path == "status":
                return j(core.status())
            if path == "groups":
                return j({"ok": True, "groups": core.groups() if core.running() else []})
            if path == "traffic":
                return j({"ok": True, **core.traffic()} if core.running() else {"ok": False})
            if path == "ip":
                return j({"ok": True, **core.exit_ip(force=q("force") == "1")})
            if path == "logs":
                return j({"ok": True, "text": core.logs(int(q("n", "200") or 200))})
        elif method == "POST":
            routes: dict[str, Callable[[], Any]] = {
                "install": lambda: core.install_async(force=bool(payload.get("force"))),
                "subscription": lambda: core.update_subscription(payload.get("url")),
                "import": lambda: core.import_text(payload.get("text", ""), payload.get("name", "")),
                "start": core.start,
                "stop": core.stop,
                "restart": core.restart,
                "sysproxy": lambda: core.set_system_proxy(bool(payload.get("on"))),
                "tun": lambda: core.set_tun(bool(payload.get("on"))),
                "mode": lambda: core.set_mode(payload.get("mode", "")),
                "select": lambda: core.select(payload.get("group", ""), payload.get("name", "")),
                "delay": lambda: core.delay(group=payload.get("group", ""), name=payload.get("name", "")),
            }
            if path in routes:
                return j(routes[path]())
        return j({"ok": False, "error": f"unknown endpoint {method} {path}"}, 404)
    except CoreError as exc:
        core.last_error = str(exc)
        return j({"ok": False, "error": str(exc)}, 400)
    except Exception as exc:  # noqa: BLE001
        core.last_error = _fmt_err(exc)
        return j({"ok": False, "error": _fmt_err(exc)}, 500)


# ---------------------------------------------------------------- 独立面板服务器（桌面程序用）
def serve_panel(core: MihomoCore, host: str = "127.0.0.1", port: int = 0, prefix: str = "/core"):
    """在后台线程启动一个只监听本机的面板 + API 服务。返回 (server, 面板URL)。"""
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    pre = "/" + prefix.strip("/")

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a) -> None:  # 静默
            pass

        def _go(self, method: str) -> None:
            u = urllib.parse.urlparse(self.path)
            if not (u.path == pre or u.path.startswith(pre + "/")):
                self.send_error(404)
                return
            n = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(n) if n else b""
            code, ctype, data = handle_api(core, method, u.path[len(pre):], urllib.parse.parse_qs(u.query),
                                           body, dict(self.headers.items()))
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:  # noqa: N802
            self._go("GET")

        def do_POST(self) -> None:  # noqa: N802
            self._go("POST")

    class Srv(ThreadingHTTPServer):
        daemon_threads = True

        def handle_error(self, request, client_address):  # 网页中途关掉连接很平常，不写整段英文报错
            if not isinstance(sys.exc_info()[1], (ConnectionError, TimeoutError)):
                super().handle_error(request, client_address)

    srv = Srv((host, port), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://{host}:{srv.server_address[1]}{pre}/panel"
