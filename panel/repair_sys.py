"""修复中心 · 系统接口层。

读取类函数一律走系统接口（注册表、iphlpapi、服务管理器），不开小程序、不改任何设置。
需要改系统的动作统一收进 Batch：先记下原值，再一次性执行；要管理员权限的部分合并成一次系统授权。
"""
from __future__ import annotations

import base64
import ctypes
import json
import os
import plistlib
import re
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import local_monitor as LM

IS_WIN = sys.platform == "win32"
IS_MAC = sys.platform == "darwin"
NO_WINDOW = 0x08000000 if IS_WIN else 0
HOME = Path.home()

if IS_WIN:
    import winreg
    from ctypes import wintypes as wt

INET_KEY = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
ENV_NAMES = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "SOCKS_PROXY", "SOCKS5_PROXY")
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
RUN_KEY32 = r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"
APPROVED = r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved"


# ================================================================ 软件清单
# (编号, 名称, 类别, 程序名, 安装目录 / 服务名)
# 类别：proxy 代理 · vpn 个人 VPN · corp 办公 VPN · mesh 组网 · accel 加速器 · debug 抓包
SOFT = [
    ("flclash", "FlClash", "proxy", r"flclash\w*", r"flclash"),
    ("verge", "Clash Verge", "proxy", r"clash[- ]?verge.*|verge-mihomo.*", r"clash[- _]?verge"),
    ("party", "Clash Party", "proxy", r"(?:mihomo|clash)[- ]?party.*", r"(?:mihomo|clash)[- _]?party"),
    ("sparkle", "Sparkle", "proxy", r"sparkle(?:-service)?", r"[\\/]sparkle[\\/]|sparkle-service"),
    ("nyanpasu", "Clash Nyanpasu", "proxy", r"(?:clash[- ]?)?nyanpasu.*", r"nyanpasu"),
    ("cfw", "Clash for Windows", "proxy", r"clash for windows|clash-win64|clash-core-service|cfw", r"clash for windows|clash_for_windows"),
    ("clashx", "ClashX", "proxy", r"clashx.*", r"clashx"),
    ("guifor", "GUI.for.Cores", "proxy", r"gui\.for\..*", r"gui\.for\."),
    ("clashn", "ClashN", "proxy", r"clashn", r"[\\/]clashn"),
    ("clashmi", "Clash Mi", "proxy", r"clash ?mi(?:service)?", r"clash ?mi[\\/]"),
    ("v2rayn", "v2rayN", "proxy", r"v2rayn.*", r"v2rayn"),
    ("v2rayu", "V2RayU / V2rayX", "proxy", r"v2ray[ux].*", r"v2ray[ux]"),
    ("nekobox", "NekoBox / NekoRay", "proxy", r"neko(?:box|ray).*", r"neko(?:box|ray)"),
    ("hiddify", "Hiddify", "proxy", r"hiddify.*", r"hiddify"),
    ("karing", "Karing", "proxy", r"karing.*", r"[\\/]karing"),
    ("ss", "Shadowsocks", "proxy", r"shadowsocks.*|ss-local|sslocal|ss_privoxy", r"shadowsocks"),
    ("ssr", "ShadowsocksR", "proxy", r"ssr|shadowsocksr.*", r"shadowsocksr"),
    ("qv2ray", "Qv2ray", "proxy", r"qv2ray", r"qv2ray"),
    ("trojan", "Trojan", "proxy", r"trojan.*", r"trojan"),
    ("surge", "Surge", "proxy", r"surge.*|com\.nssurge.*", r"surge\.app|nssurge"),
    ("stash", "Stash", "proxy", r"stash", r"stash\.app"),
    ("quantumult", "Quantumult X", "proxy", r"quantumult.*", r"quantumult"),
    ("shadowrocket", "Shadowrocket", "proxy", r"shadowrocket.*", r"shadowrocket"),
    ("netch", "Netch", "proxy", r"netch", r"[\\/]netch"),
    ("sstap", "SSTap", "proxy", r"sstap.*", r"sstap"),
    ("proxifier", "Proxifier", "proxy", r"proxifier.*", r"proxifier"),
    ("proxycap", "ProxyCap", "proxy", r"proxycap.*|pcapui|pcapsvc", r"proxycap"),
    ("sockscap", "SocksCap64", "proxy", r"sockscap.*", r"sockscap"),
    ("lantern", "Lantern", "proxy", r"lantern.*", r"[\\/]lantern"),
    ("psiphon", "Psiphon", "proxy", r"psiphon.*", r"psiphon"),
    ("nthlink", "nthLink", "proxy", r"nthlink.*", r"nthlink"),
    ("privoxy", "Privoxy", "proxy", r"privoxy", r"privoxy"),
    ("tor", "Tor", "proxy", r"tor", r"tor browser|[\\/]tor[\\/]"),
    ("letsvpn", "快连 VPN", "vpn", r"letspro.*|letsvpn.*|kuailian.*", r"letsvpn|letspro|kuailian"),
    ("astrill", "Astrill", "vpn", r"astrill.*|asovpnc|asproxy.*", r"astrill"),
    ("express", "ExpressVPN", "vpn", r"expressvpn.*", r"expressvpn"),
    ("nord", "NordVPN", "vpn", r"nordvpn.*|nordsec.*", r"nordvpn|nordsec"),
    ("surfshark", "Surfshark", "vpn", r"surfshark.*", r"surfshark"),
    ("proton", "Proton VPN", "vpn", r"protonvpn.*", r"proton ?vpn"),
    ("mullvad", "Mullvad VPN", "vpn", r"mullvad.*", r"mullvad"),
    ("windscribe", "Windscribe", "vpn", r"windscribe.*", r"windscribe"),
    ("warp", "Cloudflare WARP", "vpn", r"warp-svc|cloudflare warp|cloudflarewarp", r"cloudflare[\\/ ]*warp|cloudflarewarp"),
    ("openvpn", "OpenVPN", "vpn", r"openvpn.*|ovpn.*", r"openvpn"),
    ("wireguard", "WireGuard", "vpn", r"wireguard.*", r"wireguard"),
    ("sangfor", "深信服 EasyConnect / aTrust", "corp", r"easyconnect.*|sangfor.*|atrust.*|ecagent.*|svpnservice", r"sangfor|easyconnect|atrust"),
    ("cisco", "Cisco Secure Client", "corp", r"vpnagent.*|vpnui|csc_ui|aciseagent.*", r"cisco"),
    ("paloalto", "GlobalProtect", "corp", r"pangp[sa]|globalprotect.*", r"globalprotect"),
    ("forti", "FortiClient", "corp", r"forti(?:client|tray|sslvpn|vpn).*", r"forticlient"),
    ("pulse", "Pulse Secure / Ivanti", "corp", r"pulse(?:launcher|secureservice)?|dsaccessservice", r"pulse secure|ivanti secure"),
    ("tailscale", "Tailscale", "mesh", r"tailscale.*", r"tailscale"),
    ("zerotier", "ZeroTier", "mesh", r"zerotier.*", r"zerotier"),
    ("pgy", "蒲公英组网", "mesh", r"oraypgy.*|pgyvpn.*|pgyvisitor.*", r"oray[\\/]+pgy|pgyvpn"),
    ("uu", "网易 UU 加速器", "accel", r"uu(?:booster.*|_.*)?", r"netease[\\/]+uu|uubooster"),
    ("leigod", "雷神加速器", "accel", r"leigod.*", r"leigod"),
    ("xunyou", "迅游加速器", "accel", r"xunyou.*", r"xunyou"),
    ("qiyou", "奇游加速器", "accel", r"qiyou.*", r"qiyou"),
    ("watt", "Watt Toolkit", "accel", r"steam\+\+.*|watttoolkit.*", r"watttoolkit|steam\+\+"),
    ("fiddler", "Fiddler", "debug", r"fiddler.*", r"fiddler"),
    ("charles", "Charles", "debug", r"charles", r"charles"),
    ("mitm", "mitmproxy", "debug", r"mitm(?:proxy|web|dump)", r"mitmproxy"),
    ("whistle", "Whistle", "debug", r"whistle.*", r"whistle"),
]
KIND_NAME = {"proxy": "代理软件", "vpn": "VPN 软件", "corp": "办公 VPN", "mesh": "组网软件",
             "accel": "加速器", "debug": "抓包软件", "core": "代理内核", "port": "占用端口的程序"}
_SOFT = [(i, n, k, re.compile(rf"^(?:{p})$", re.I), re.compile(d, re.I)) for i, n, k, p, d in SOFT]
_CORE_RE = re.compile(r"^(?:mihomo|clash|clash-meta|clash\.meta|xray|v2ray|sing-?box|hysteria2?|tuic|naive|gost|brook|tun2socks)"
                      r"(?:[-_.].*)?$", re.I)
# 代理软件惯用的本机端口：没登记过的程序只有占着这些端口、或系统代理正指着它，才会被列出来
PROXY_PORTS = (7890, 7891, 7892, 7893, 7895, 7897, 7898, 7899, 1080, 10808, 10809, 2080)
_KEEP_RE = re.compile(r"^(?:system|svchost|services|lsass|csrss|wininit|winlogon|smss|explorer|dwm|spoolsv|launchd|kernel_task|"
                      r"com\.docker\..*|docker.*|vpnkit.*|wslrelay|wslhost|wslservice|vmware.*|vmms|vmcompute|"
                      r"python.*|node|java|electron|chrome|msedge|firefox|claude|chatgpt|antigravity)$", re.I)


# ================================================================ 进程、服务、开机启动
def _run(args, timeout=8.0) -> str:
    try:
        r = subprocess.run(args, capture_output=True, timeout=timeout, creationflags=NO_WINDOW)
        raw = r.stdout or b""
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            return raw.decode("mbcs" if IS_WIN else "utf-8", "replace")
    except Exception:
        return ""


def processes() -> list[dict]:
    """[{pid, ppid, name}]，名字不带 .exe。"""
    out = []
    if IS_MAC:
        for ln in _run(["ps", "-axo", "pid=,ppid=,comm="], 4).splitlines():
            p = ln.strip().split(None, 2)
            if len(p) == 3 and p[0].isdigit():
                out.append({"pid": int(p[0]), "ppid": int(p[1]), "name": os.path.basename(p[2]), "path": p[2]})
        return out
    k = LM._k32
    if k is None:
        return out
    h = k.CreateToolhelp32Snapshot(0x2, 0)
    if not h or h == ctypes.c_void_p(-1).value:
        return out
    try:
        pe = LM._PROCESSENTRY32W()
        pe.dwSize = ctypes.sizeof(pe)
        ok = k.Process32FirstW(ctypes.c_void_p(h), ctypes.byref(pe))
        while ok:
            n = pe.szExeFile
            out.append({"pid": int(pe.th32ProcessID), "ppid": int(pe.th32ParentProcessID),
                        "name": n[:-4] if n.lower().endswith(".exe") else n})
            ok = k.Process32NextW(ctypes.c_void_p(h), ctypes.byref(pe))
    finally:
        k.CloseHandle(ctypes.c_void_p(h))
    return out


def _exe_of(cmd: str) -> str:
    """命令行里的程序路径。"""
    s = os.path.expandvars((cmd or "").strip())
    if s.startswith('"'):
        return s[1:].split('"', 1)[0]
    m = re.match(r"^(.+?\.exe)\b", s, re.I)
    s = m.group(1) if m else s.split(" ", 1)[0]
    return re.sub(r"^\\\?\?\\", "", s)


def services() -> list[dict]:
    """[{name, title, pid, running, start, exe}]；start：2 自动 / 3 手动 / 4 禁用。"""
    out = []
    if IS_MAC:
        for d in ("/Library/LaunchDaemons", "/Library/LaunchAgents", str(HOME / "Library/LaunchAgents")):
            try:
                files = [f for f in os.listdir(d) if f.endswith(".plist")]
            except OSError:
                continue
            for f in files:
                p = os.path.join(d, f)
                try:
                    with open(p, "rb") as fp:
                        doc = plistlib.load(fp)
                    exe = doc.get("Program") or (doc.get("ProgramArguments") or [""])[0]
                    out.append({"name": str(doc.get("Label") or f[:-6]), "title": f[:-6], "pid": 0, "running": False,
                                "start": 2 if (doc.get("RunAtLoad") or doc.get("KeepAlive")) else 3,
                                "exe": str(exe), "plist": p, "root": not p.startswith(str(HOME))})
                except Exception:
                    continue
        return out
    if not IS_WIN:
        return out
    adv = ctypes.WinDLL("advapi32", use_last_error=True)

    class SSP(ctypes.Structure):
        _fields_ = [(x, wt.DWORD) for x in ("type", "state", "acc", "e1", "e2", "chk", "hint", "pid", "flags")]

    class ESSP(ctypes.Structure):
        _fields_ = [("name", wt.LPWSTR), ("title", wt.LPWSTR), ("st", SSP)]

    adv.OpenSCManagerW.restype = ctypes.c_void_p
    adv.OpenSCManagerW.argtypes = [wt.LPCWSTR, wt.LPCWSTR, wt.DWORD]
    adv.CloseServiceHandle.argtypes = [ctypes.c_void_p]
    adv.EnumServicesStatusExW.argtypes = [ctypes.c_void_p, ctypes.c_int, wt.DWORD, wt.DWORD, ctypes.c_void_p, wt.DWORD,
                                          ctypes.POINTER(wt.DWORD), ctypes.POINTER(wt.DWORD), ctypes.POINTER(wt.DWORD), wt.LPCWSTR]
    h = adv.OpenSCManagerW(None, None, 0x0004)
    if not h:
        return out
    try:
        need, cnt, res = wt.DWORD(0), wt.DWORD(0), wt.DWORD(0)
        size = 262144
        while True:
            buf = ctypes.create_string_buffer(size)
            res.value = 0
            if adv.EnumServicesStatusExW(h, 0, 0x30, 3, buf, size, ctypes.byref(need), ctypes.byref(cnt), ctypes.byref(res), None):
                break
            if ctypes.get_last_error() != 234 or size > 4 << 20:
                return out
            size += need.value + 65536
        for e in ctypes.cast(buf, ctypes.POINTER(ESSP * cnt.value)).contents:
            img, start = "", 3
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, rf"SYSTEM\CurrentControlSet\Services\{e.name}") as k:
                    img = str(winreg.QueryValueEx(k, "ImagePath")[0])
                    start = int(winreg.QueryValueEx(k, "Start")[0])
            except (OSError, ValueError):
                pass
            out.append({"name": e.name, "title": e.title or e.name, "pid": int(e.st.pid), "running": e.st.state != 1,
                        "start": start, "exe": _exe_of(img)})
    finally:
        adv.CloseServiceHandle(h)
    return out


def _reg_vals(root, path) -> list[tuple]:
    out = []
    try:
        with winreg.OpenKey(root, path) as k:
            for i in range(winreg.QueryInfoKey(k)[1]):
                out.append(winreg.EnumValue(k, i))
    except OSError:
        pass
    return out


def autostarts() -> list[dict]:
    """开机启动项：[{kind, scope, name, cmd, on}]。只读注册表和启动文件夹。"""
    if not IS_WIN:
        return []
    out = []
    H = winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE
    for scope, root, path, sub in (("HKCU", H[0], RUN_KEY, "Run"), ("HKLM", H[1], RUN_KEY, "Run"), ("HKLM", H[1], RUN_KEY32, "Run32")):
        flags = {n: v for n, v, _t in _reg_vals(root, rf"{APPROVED}\{sub}")}
        for n, v, _t in _reg_vals(root, path):
            f = flags.get(n)
            out.append({"kind": "run", "scope": scope, "sub": sub, "name": n, "cmd": str(v),
                        "on": not (isinstance(f, bytes) and f[:1] and f[0] & 1)})
    for scope, root, d in (("HKCU", H[0], os.path.expandvars(r"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup")),
                           ("HKLM", H[1], os.path.expandvars(r"%ProgramData%\Microsoft\Windows\Start Menu\Programs\StartUp"))):
        flags = {n: v for n, v, _t in _reg_vals(root, rf"{APPROVED}\StartupFolder")}
        try:
            names = os.listdir(d)
        except OSError:
            continue
        for n in names:
            if n.lower() == "desktop.ini":
                continue
            cmd = os.path.join(d, n)
            if n.lower().endswith(".lnk"):
                try:   # 快捷方式里的目标路径，两种编码都可能出现
                    raw = Path(cmd).read_bytes()[:16384]
                    m = re.search(rb"[A-Za-z]:\\[\x20-\xff]{3,240}?\.exe", raw, re.I)
                    cmd = m.group(0).decode("mbcs", "replace") if m else cmd
                except (OSError, LookupError):
                    pass
            f = flags.get(n)
            out.append({"kind": "run", "scope": scope, "sub": "StartupFolder", "name": n, "cmd": cmd,
                        "on": not (isinstance(f, bytes) and f[:1] and f[0] & 1)})
    return out


def tasks_for(patterns: list[str]) -> list[dict]:
    """指向这些程序的计划任务（很多代理软件用它实现“管理员身份开机启动”）。要开一次系统脚本，只在关闭软件时用。"""
    if not IS_WIN or not patterns:
        return []
    ps = (
        "$ErrorActionPreference='SilentlyContinue';$s=New-Object -ComObject Schedule.Service;$s.Connect();$o=@();"
        "function W($f){foreach($t in $f.GetTasks(1)){foreach($a in $t.Definition.Actions){if($a.Type -eq 0){"
        "$script:o+=[pscustomobject]@{p=$t.Path;e=[Environment]::ExpandEnvironmentVariables($a.Path);on=[bool]$t.Enabled}}}};"
        "foreach($g in $f.GetFolders(0)){if($g.Path -notlike '\\Microsoft*'){W $g}}};W $s.GetFolder('\\');"
        "[Console]::OutputEncoding=[Text.Encoding]::UTF8;ConvertTo-Json @($o) -Compress"
    )
    raw = _run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps], 15)
    try:
        rows = json.loads(raw or "[]")
    except ValueError:
        return []
    rows = rows if isinstance(rows, list) else [rows]
    rx = [re.compile(p, re.I) for p in patterns]
    return [{"path": r["p"], "exe": r.get("e") or "", "on": bool(r.get("on"))} for r in rows
            if isinstance(r, dict) and r.get("p") and any(x.search(str(r.get("e") or "")) or x.search(str(r["p"])) for x in rx)]


def file_desc(path: str) -> str:
    """程序文件里登记的产品名，用来给不认识的程序显示一个看得懂的名字。"""
    if not IS_WIN or not path:
        return ""
    try:
        v = ctypes.WinDLL("version")
        v.GetFileVersionInfoSizeW.argtypes = [wt.LPCWSTR, ctypes.c_void_p]
        n = v.GetFileVersionInfoSizeW(path, None)
        if not n:
            return ""
        buf = ctypes.create_string_buffer(n)
        v.GetFileVersionInfoW.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, ctypes.c_void_p]
        v.VerQueryValueW.argtypes = [ctypes.c_void_p, wt.LPCWSTR, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wt.UINT)]
        if not v.GetFileVersionInfoW(path, 0, n, buf):
            return ""
        p, ln = ctypes.c_void_p(), wt.UINT()
        if not v.VerQueryValueW(buf, r"\VarFileInfo\Translation", ctypes.byref(p), ctypes.byref(ln)) or ln.value < 4:
            return ""
        a, b = struct.unpack("<HH", ctypes.string_at(p.value, 4))
        for key in ("FileDescription", "ProductName"):
            if v.VerQueryValueW(buf, rf"\StringFileInfo\{a:04x}{b:04x}\{key}", ctypes.byref(p), ctypes.byref(ln)) and ln.value > 1:
                s = ctypes.wstring_at(p.value, ln.value).split("\0")[0].strip()
                if s:
                    return s[:60]
    except Exception:
        pass
    return ""


def is_admin() -> bool:
    if IS_WIN:
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return hasattr(os, "geteuid") and os.geteuid() == 0


# ================================================================ 本机端口与代理软件
def listeners() -> dict[int, set]:
    """{端口: {进程号}}，只算能从本机连上的监听。"""
    out: dict[int, set] = {}
    for st, la, lp, _ra, _rp, pid in LM.tcp_rows():
        if st == 2 and lp:
            out.setdefault(int(lp), set()).add(int(pid))
    return out


def port_open(port: int, host: str = "127.0.0.1", timeout: float = 0.6) -> bool:
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except OSError:
        return False


def port_reserved(port: int) -> bool:
    """没有程序在监听、但系统不让用：被 Hyper‑V / WinNAT 划走的端口段。"""
    if not IS_WIN:
        return False
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind(("127.0.0.1", int(port)))
        return False
    except OSError as e:
        return getattr(e, "winerror", 0) == 10013
    finally:
        s.close()


def port_forwards() -> list[dict]:
    """系统端口转发规则（netsh portproxy）：占着端口，却查不到对应的软件。"""
    if not IS_WIN:
        return []
    out = []
    for fam in ("v4tov4", "v4tov6", "v6tov4", "v6tov6"):
        for n, v, _t in _reg_vals(winreg.HKEY_LOCAL_MACHINE, rf"SYSTEM\CurrentControlSet\Services\PortProxy\{fam}\tcp"):
            a, _, p = str(n).rpartition("/")
            if p.isdigit():
                out.append({"fam": fam, "addr": a, "port": int(p), "to": str(v).replace("/", ":")})
    return out


def _inside(path: str, roots) -> bool:
    p = os.path.normcase(path or "")
    return bool(p) and any(p.startswith(os.path.normcase(str(r)).rstrip("\\/") + os.sep) for r in roots if r)


def descendants(pids, procs=None) -> list[dict]:
    """这些程序（包括已经退出的）启动过、现在还在的子孙进程；系统组件和浏览器等不算。"""
    procs = processes() if procs is None else procs
    kids: dict[int, list] = {}
    for p in procs:
        kids.setdefault(p["ppid"], []).append(p)
    out, todo, seen = [], list(pids), set(pids)
    while todo:
        for p in kids.get(todo.pop(), ()):
            if p["pid"] > 4 and p["pid"] not in seen:
                seen.add(p["pid"])
                if not _KEEP_RE.match(p["name"]):
                    out.append(p)
                    todo.append(p["pid"])
    return out


def scan_soft(own_roots=(), own_pids=(), sys_port: int = 0) -> list[dict]:
    """正在运行的代理 / VPN / 加速器，按软件归类；每项含进程、服务、占用端口、开机启动项。"""
    procs = processes()
    by_pid = {p["pid"]: p for p in procs}
    svcs = services()
    svc_of = {}
    for s in svcs:
        if s["pid"]:
            svc_of.setdefault(s["pid"], []).append(s)
    kids: dict[int, list] = {}
    for p in procs:
        kids.setdefault(p["ppid"], []).append(p["pid"])
    mine, todo = set(own_pids) | {os.getpid()}, list(own_pids) + [os.getpid()]
    while todo:   # 面板自己开的程序（内置代理、虚拟机、独立浏览器）不算别的软件
        for c in kids.get(todo.pop(), []):
            if c not in mine:
                mine.add(c)
                todo.append(c)
    ports = listeners()
    pid_ports: dict[int, list] = {}
    for port, pids in ports.items():
        for pid in pids:
            pid_ports.setdefault(pid, []).append(port)

    def path_of(pid):
        p = by_pid.get(pid)
        if p is None:
            return ""
        if "path" not in p:
            p["path"] = LM.process_path(pid) or next((s["exe"] for s in svc_of.get(pid, []) if s["exe"]), "")
        return p["path"]

    def match(name, path):
        for i, n, kind, rp, rd in _SOFT:
            if rp.match(name):
                return i, n, kind
        d = os.path.dirname(path or "")
        if d:
            for i, n, kind, rp, rd in _SOFT:
                if rd.search(d + os.sep) and kind != "corp":
                    return i, n, kind
        return None

    groups: dict[str, dict] = {}

    def add(key, name, kind, pid):
        g = groups.setdefault(key, {"id": key, "name": name, "kind": kind, "pids": [], "exes": [], "ports": [],
                                    "services": [], "autos": [], "sys": False})
        if pid and pid not in g["pids"]:
            g["pids"].append(pid)
            ex = path_of(pid)
            if ex and ex not in g["exes"]:
                g["exes"].append(ex)
            for pt in pid_ports.get(pid, []):
                if pt < 49152 and pt not in g["ports"]:
                    g["ports"].append(pt)
            for s in svc_of.get(pid, []):
                if s not in g["services"]:
                    g["services"].append(s)
        return g

    cores = []
    for p in procs:
        pid, name = p["pid"], p["name"]
        if pid <= 4 or pid in mine or (own_roots and _inside(path_of(pid) if _CORE_RE.match(name) else p.get("path", ""), own_roots)):
            continue
        hit = None
        for i, n, kind, rp, _rd in _SOFT:
            if rp.match(name):
                hit = (i, n, kind)
                break
        if hit is None and _CORE_RE.match(name):
            cores.append(pid)
            continue
        if hit:
            if hit[0] in ("tor", "ssr", "stash", "sparkle", "charles", "uu", "pulse", "surge", "karing", "netch", "trojan"):
                # 名字太短或太常见：还要目录对得上，免得把无关的软件当成代理
                rd = next(x[4] for x in _SOFT if x[0] == hit[0])
                ex = path_of(pid)
                if ex and not rd.search(ex) and not any(pt in PROXY_PORTS for pt in pid_ports.get(pid, [])):
                    continue
            add(*hit, pid)

    def owner_of(pid):
        """代理内核归到哪个软件：先看安装目录，再看是谁把它启动的。"""
        hit = match("", path_of(pid))
        cur, seen = pid, set()
        while hit is None and cur in by_pid and cur not in seen and len(seen) < 6:
            seen.add(cur)
            cur = by_pid[cur]["ppid"]
            if cur in by_pid and cur > 4:
                hit = match(by_pid[cur]["name"], path_of(cur))
        return hit

    for pid in cores:
        hit = owner_of(pid)
        add(*(hit or (f"core:{by_pid[pid]['name'].lower()}", f"{by_pid[pid]['name']}（代理内核）", "core")), pid)

    # 名字对不上、但确实占着代理端口的程序
    for port in dict.fromkeys(list(PROXY_PORTS) + ([sys_port] if sys_port else [])):
        for pid in ports.get(port, ()):
            if pid in mine or any(pid in g["pids"] for g in groups.values()):
                continue
            if pid > 4 and pid not in by_pid:
                # 程序已经退出，但它留下的子进程还占着端口：系统里只剩一个不存在的进程号
                kid = descendants([pid], procs)
                g = add(f"port:{pid}", "已退出程序的残留进程" + (f"（{kid[0]['name']}）" if kid else ""), "port", 0)
                g["pids"], g["orphan"], g["keep"] = [p["pid"] for p in kid], True, not kid
                g["ports"].append(port)
                continue
            name = by_pid.get(pid, {}).get("name", "")
            ex = path_of(pid)
            if own_roots and _inside(ex, own_roots):
                continue
            hit = match("", ex)
            if hit:
                add(*hit, pid)
                continue
            keep = pid <= 4 or bool(_KEEP_RE.match(name or "system"))
            g = add(f"port:{pid}", file_desc(ex) or name or f"进程 {pid}", "port", pid)
            g["keep"] = keep
            g["proc"] = name

    rds = {i: (rp, rd) for i, _n, _k, rp, rd in _SOFT}
    autos = autostarts()
    for g in groups.values():
        dirs = {os.path.normcase(os.path.dirname(x)) for x in g["exes"]}
        rx = rds.get(g["id"])

        def belongs(exe, *names):
            d = os.path.normcase(os.path.dirname(exe or ""))
            if d and d in dirs and not re.search(r"[\\/]windows[\\/]system32$", d, re.I):
                return True
            return bool(rx) and (bool(rx[1].search(exe or "")) or any(rx[0].match(re.sub(r"\.(exe|lnk)$", "", n or "", flags=re.I)) for n in names))

        # 由服务拉起来的程序：只结束程序会被服务马上重新打开，所以把这个服务一起算进来
        for pid in list(g["pids"]):
            cur, seen = by_pid.get(pid, {}).get("ppid", 0), 0
            while cur in by_pid and cur > 4 and seen < 5:
                nm = by_pid[cur]["name"].lower()
                if nm in ("services", "svchost", "explorer", "wininit", "launchd", "cmd", "powershell", "taskeng", "taskhostw"):
                    break
                if cur in svc_of and cur not in mine and not _KEEP_RE.match(nm):
                    for s in svc_of[cur]:
                        if s not in g["services"]:
                            g["services"].append(s)
                    if cur not in g["pids"]:
                        g["pids"].insert(0, cur)
                cur, seen = by_pid[cur]["ppid"], seen + 1
        for s in svcs:
            if s not in g["services"] and s["start"] == 2 and belongs(s["exe"], s["name"], s["title"]) and not _inside(s["exe"], own_roots):
                g["services"].append(s)
        g["autos"] = [a for a in autos if belongs(_exe_of(a["cmd"]), a["name"]) and not _inside(_exe_of(a["cmd"]), own_roots)]
        g["ports"].sort(key=lambda x: (x not in PROXY_PORTS, x))
        g["sys"] = bool(sys_port and sys_port in g["ports"])
    order = {"port": 0, "core": 1, "proxy": 1, "vpn": 2, "debug": 3, "corp": 4, "mesh": 5, "accel": 6}
    return sorted(groups.values(), key=lambda g: (not g["sys"], order.get(g["kind"], 9), g["name"].lower()))


# ================================================================ 代理残留
def _dead(server: str) -> tuple[bool, str]:
    """这个代理地址是不是已经失效。返回 (失效, 主机:端口)。"""
    h, p = LM._parse_proxy_host_port(server)
    if not h or not p:
        return False, ""
    host = "127.0.0.1" if h.lower() in ("localhost", "0.0.0.0") else h
    lo = host.startswith("127.") or host == "::1"
    return not port_open(p, host, 0.6 if lo else 2.0), f"{h}:{p}"


def _git_npm() -> list[dict]:
    out = []
    try:
        sec = ""
        for ln in (HOME / ".gitconfig").read_text("utf-8", "replace").splitlines():
            m = re.match(r"\s*\[(.+?)\]", ln)
            if m:
                sec = m.group(1).lower()
            m = re.match(r"\s*(proxy|httpproxy|httpsproxy)\s*=\s*(\S+)", ln, re.I)
            if m and sec.split(" ")[0] in ("http", "https", "core"):
                out.append({"where": "git", "name": f"{sec}.{m.group(1)}", "value": m.group(2).strip('"'), "file": str(HOME / ".gitconfig")})
    except OSError:
        pass
    try:
        for ln in (HOME / ".npmrc").read_text("utf-8", "replace").splitlines():
            m = re.match(r"\s*((?:https?-)?proxy)\s*=\s*(\S+)", ln, re.I)
            if m:
                out.append({"where": "npm", "name": m.group(1), "value": m.group(2).strip('"'), "file": str(HOME / ".npmrc")})
    except OSError:
        pass
    return out


def _editors() -> list[dict]:
    """编辑器自己的代理设置（Antigravity、VS Code 等同一套格式）。"""
    out = []
    base = Path(os.environ.get("APPDATA") or HOME) if IS_WIN else HOME / "Library/Application Support"
    for n in ("Antigravity", "Antigravity IDE", "Code", "Cursor", "Windsurf"):
        f = base / n / "User" / "settings.json"
        try:
            m = re.search(r'^\s*"http\.proxy"\s*:\s*"([^"]+)"', f.read_text("utf-8-sig", "replace"), re.M)
        except OSError:
            continue
        if m:
            out.append({"where": "editor", "name": "VS Code" if n == "Code" else n, "value": m.group(1), "file": str(f)})
    return out


def proxy_settings() -> list[dict]:
    """电脑里所有写着代理地址的地方。[{where, name, value, admin, policy}]"""
    out = []
    if IS_WIN:
        for scope, root in (("HKCU", winreg.HKEY_CURRENT_USER), ("HKLM", winreg.HKEY_LOCAL_MACHINE)):
            pol = {n: v for n, v, _t in _reg_vals(root, r"Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings")}
            if pol.get("ProxyServer") and pol.get("ProxyEnable"):
                out.append({"where": "policy", "name": "系统策略代理", "value": str(pol["ProxyServer"]), "policy": True})
        cur = {n: v for n, v, _t in _reg_vals(winreg.HKEY_CURRENT_USER, INET_KEY)}
        if cur.get("ProxyEnable") and cur.get("ProxyServer"):
            out.append({"where": "inet", "name": "系统代理", "value": str(cur["ProxyServer"])})
        if str(cur.get("AutoConfigURL") or "").strip():
            out.append({"where": "pac", "name": "自动代理脚本", "value": str(cur["AutoConfigURL"]).strip()})
        for scope, root, path in (("HKCU", winreg.HKEY_CURRENT_USER, "Environment"),
                                  ("HKLM", winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment")):
            for n, v, _t in _reg_vals(root, path):
                if n.upper() in ENV_NAMES and str(v).strip():
                    out.append({"where": "env", "scope": scope, "name": n, "value": str(v).strip(), "admin": scope == "HKLM"})
        w = LM._winhttp_proxy()
        if w.get("enabled"):
            out.append({"where": "winhttp", "name": "WinHTTP 代理", "value": w["server"], "admin": True})
    elif IS_MAC:
        for svc in mac_services():
            for kind, nm in (("webproxy", "HTTP 代理"), ("securewebproxy", "HTTPS 代理"), ("socksfirewallproxy", "SOCKS 代理")):
                kv = _mac_kv(["networksetup", "-get" + kind, svc])
                if kv.get("Enabled") == "Yes" and kv.get("Server"):
                    out.append({"where": "macpx", "svc": svc, "kind": kind, "name": f"{nm}（{svc}）", "value": f"{kv['Server']}:{kv.get('Port') or 0}"})
            kv = _mac_kv(["networksetup", "-getautoproxyurl", svc])
            if kv.get("Enabled") == "Yes" and kv.get("URL", "(null)") != "(null)":
                out.append({"where": "macpac", "svc": svc, "name": f"自动代理脚本（{svc}）", "value": kv["URL"]})
        for n in ENV_NAMES:
            for nm in (n, n.lower()):
                v = _run(["launchctl", "getenv", nm], 2).strip()
                if v:
                    out.append({"where": "macenv", "name": nm, "value": v})
    try:
        d = json.loads((HOME / ".claude/settings.json").read_text("utf-8-sig"))
        for n, v in ((d.get("env") or {}) if isinstance(d, dict) else {}).items():
            if str(n).upper() in ENV_NAMES and str(v).strip():
                out.append({"where": "claude", "name": n, "value": str(v).strip(), "file": str(HOME / ".claude/settings.json")})
    except (OSError, ValueError, AttributeError):
        pass
    return out + _git_npm() + _editors()


WHERE_NAME = {"inet": "系统代理", "pac": "自动代理脚本", "env": "环境变量", "winhttp": "WinHTTP 代理", "macpx": "系统代理",
              "macpac": "自动代理脚本", "macenv": "环境变量", "claude": "Claude Code 配置", "git": "Git 配置", "npm": "npm 配置",
              "policy": "系统策略", "editor": "编辑器设置"}


def leftovers() -> list[dict]:
    """指向已失效地址的代理设置。"""
    seen, out = {}, []
    for s in proxy_settings():
        v = s["value"]
        if s["where"] in ("pac", "macpac"):
            m = re.match(r"^https?://([^/:]+)(?::(\d+))?", v, re.I)
            if not m or not (m.group(1).startswith("127.") or m.group(1).lower() == "localhost"):
                continue
            v = f"{m.group(1)}:{m.group(2) or 80}"
        if v not in seen:
            seen[v] = _dead(v)
        dead, addr = seen[v]
        if dead:
            out.append(dict(s, addr=addr))
    return out


# ================================================================ macOS 网络工具
def _mac_kv(args) -> dict:
    return {k.strip(): v.strip() for k, v in (ln.split(":", 1) for ln in _run(args, 4).splitlines() if ":" in ln)}


def mac_services() -> list[str]:
    return [s.strip() for s in _run(["networksetup", "-listallnetworkservices"], 4).splitlines()[1:]
            if s.strip() and not s.startswith("*")]


# ================================================================ 网卡与连通性
def adapters() -> list[dict]:
    """[{idx, guid, name, desc, type, up, ip4, gw, dns, virt, dhcp}]；type：wifi / wired / other。"""
    if IS_MAC:
        out = []
        ports, cur = {}, ""
        for ln in _run(["networksetup", "-listallhardwareports"], 5).splitlines():
            if ln.startswith("Hardware Port:"):
                cur = ln.split(":", 1)[1].strip()
            elif ln.startswith("Device:"):
                ports[ln.split(":", 1)[1].strip()] = cur
        gwt = _mac_kv(["route", "-n", "get", "default"])
        dns = list(dict.fromkeys(re.findall(r"nameserver\[\d+\]\s*:\s*(\S+)", _run(["scutil", "--dns"], 4))))
        for i, (dev, nm) in enumerate(ports.items()):
            txt = _run(["ifconfig", dev], 3)
            ip = re.findall(r"^\s*inet (\d[\d.]+)", txt, re.M)
            on = gwt.get("interface") == dev
            if txt:
                out.append({"idx": i + 1, "guid": nm, "name": nm, "desc": dev, "type": "wifi" if "wi-fi" in nm.lower() else "wired",
                            "up": "status: active" in txt, "ip4": ip, "gw": [gwt["gateway"]] if on and gwt.get("gateway") else [],
                            "dns": dns if on else [], "virt": bool(re.search(r"bridge|vpn|tun", nm, re.I)),
                            "dhcp": not (on or ip) or not static_ip(nm)})
        return out
    if not IS_WIN:
        return []
    try:
        api = ctypes.WinDLL("iphlpapi")
        size = ctypes.c_ulong(32768)
        for _ in range(4):
            buf = ctypes.create_string_buffer(size.value)
            rc = api.GetAdaptersAddresses(0, 0x80 | 0x2 | 0x4, None, buf, ctypes.byref(size))
            if rc != 111:
                break
        if rc != 0:
            return []
    except Exception:
        return []
    def ptr(a):
        return ctypes.c_void_p.from_address(a).value or 0

    def addr(node, off):
        """SOCKET_ADDRESS 链表 → IPv4 / IPv6 文本。"""
        res = []
        while node:
            sa = ptr(node + off)
            if sa:
                fam = ctypes.c_ushort.from_address(sa).value
                if fam == 2:
                    res.append(socket.inet_ntoa(ctypes.string_at(sa + 4, 4)))
                elif fam == 23:
                    res.append(LM._ip6(ctypes.string_at(sa + 8, 16)))
            node = ptr(node + 8)
        return res

    out, a = [], ctypes.addressof(buf)
    while a:   # IP_ADAPTER_ADDRESSES_LH（64 位布局）
        idx = ctypes.c_ulong.from_address(a + 4).value
        nxt = ptr(a + 8)
        guid = ctypes.string_at(ptr(a + 16)).decode("ascii", "replace")
        uni, dnsp = ptr(a + 24), ptr(a + 48)
        desc = ctypes.wstring_at(ptr(a + 64))
        name = ctypes.wstring_at(ptr(a + 72))
        out.append((a, idx, guid, uni, dnsp, desc, name))
        a = nxt
    res = []
    for a, idx, guid, uni, dnsp, desc, name in out:
        # 80: PhysicalAddress[8]  88: 长度  92: Flags  96: Mtu  100: IfType  104: OperStatus
        flags = ctypes.c_ulong.from_address(a + 92).value
        iftype = ctypes.c_ulong.from_address(a + 100).value
        oper = ctypes.c_ulong.from_address(a + 104).value
        if iftype == 24:
            continue
        gw = addr(ptr(a + 208), 16)
        virt = bool(LM._VIRT_HINT_RE.search(desc) or LM._VIRT_HINT_RE.search(name)
                    or re.search(r"hyper-v|vethernet|vmware|virtualbox|loopback|bluetooth|pseudo|isatap|teredo", desc + " " + name, re.I)
                    or iftype not in (6, 71, 243, 244))
        res.append({"idx": idx, "guid": guid, "name": name, "desc": desc, "type": "wifi" if iftype == 71 else ("wired" if iftype == 6 else "other"),
                    "up": oper == 1, "ip4": [x for x in addr(uni, 16) if "." in x], "gw": [x for x in gw if "." in x],
                    "dns": [x for x in addr(dnsp, 16) if not x.startswith("fec0")], "virt": virt, "dhcp": bool(flags & 0x4)})
    return res


def ping(host: str, n: int = 4, timeout_ms: int = 800, gap: float = 0.0) -> list:
    """每次的往返毫秒数，超时为 None。"""
    if IS_WIN:
        try:
            api = ctypes.WinDLL("iphlpapi")
            api.IcmpCreateFile.restype = ctypes.c_void_p
            api.IcmpSendEcho.argtypes = [ctypes.c_void_p, wt.DWORD, ctypes.c_void_p, wt.WORD, ctypes.c_void_p, ctypes.c_void_p, wt.DWORD, wt.DWORD]
            api.IcmpCloseHandle.argtypes = [ctypes.c_void_p]
            h = api.IcmpCreateFile()
            if not h or h == ctypes.c_void_p(-1).value:
                return [None] * n
            out = []
            try:
                dst = struct.unpack("<I", socket.inet_aton(host))[0]
                data = b"guardline-repair-center-probe-01"
                rep = ctypes.create_string_buffer(256)
                for i in range(n):
                    t0 = time.perf_counter()
                    ok = api.IcmpSendEcho(h, dst, data, len(data), None, rep, 256, timeout_ms)
                    dt = (time.perf_counter() - t0) * 1000
                    out.append(round(dt, 1) if ok and struct.unpack_from("<I", rep, 4)[0] == 0 else None)
                    if gap and i < n - 1:
                        time.sleep(gap)
            finally:
                api.IcmpCloseHandle(h)
            return out
        except Exception:
            return [None] * n
    txt = _run(["ping", "-n", "-c", str(n), "-i", str(max(0.2, gap)), "-W", str(timeout_ms), host], n * (timeout_ms / 1000 + 0.3) + 3)
    got = [round(float(x), 1) for x in re.findall(r"time[=<]([\d.]+)", txt)]
    return got + [None] * (n - len(got))


def arp_alive(ip: str) -> bool:
    """网关在不在：很多路由器不回应 ping，用二层地址解析更准。"""
    if IS_WIN:
        try:
            mac, ln = ctypes.create_string_buffer(8), ctypes.c_ulong(8)
            return ctypes.WinDLL("iphlpapi").SendARP(struct.unpack("<I", socket.inet_aton(ip))[0], 0, mac, ctypes.byref(ln)) == 0 and any(mac.raw[:6])
        except Exception:
            return False
    ping(ip, 1, 800)
    return bool(re.search(r" at ([0-9a-f]{1,2}:){5}", _run(["arp", "-n", ip], 3)))


def with_timeout(fn, sec, default=None):
    """在限定时间内拿结果，超时返回默认值（系统解析没有自带的超时）。"""
    box = [default]

    def run():
        try:
            box[0] = fn()
        except Exception:
            pass

    t = threading.Thread(target=run, daemon=True)
    t.start()
    t.join(sec)
    return box[0]


def resolve(host: str, sec: float = 4.0) -> list[str]:
    """按系统设置解析域名。"""
    return with_timeout(lambda: sorted({x[4][0] for x in socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)}), sec, [])


def dns_ask(server: str, host: str, sec: float = 2.0) -> list[str]:
    """绕过系统设置，直接问某个 DNS 服务器。"""
    try:
        q = struct.pack(">HHHHHH", 0x4721, 0x0100, 1, 0, 0, 0) + b"".join(bytes([len(x)]) + x.encode() for x in host.split(".")) + b"\0\0\1\0\1"
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(sec)
            s.sendto(q, (server, 53))
            r = s.recv(2048)
        if r[:2] != q[:2] or r[3] & 15:
            return []
        n, o, out = struct.unpack(">H", r[6:8])[0], len(q), []
        for _ in range(n):
            while r[o] and r[o] < 192:
                o += r[o] + 1
            o += 2 if r[o] >= 192 else 1
            t, _c, _ttl, ln = struct.unpack(">HHIH", r[o:o + 10])
            o += 10
            if t == 1 and ln == 4:
                out.append(socket.inet_ntoa(r[o:o + 4]))
            o += ln
        return out
    except Exception:
        return []


_UA = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/140 Safari/537.36", "Cache-Control": "no-cache"}


class _NoJump(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def http_get(url: str, direct: bool = True, sec: float = 6.0, limit: int = 65536, jump: bool = False) -> dict:
    """{ok, code, body, date, err, cert, ms}；网站有回应就算通，哪怕是 4xx。域名解析卡住时（macOS 上可达 30 秒）也按时返回。"""
    return with_timeout(lambda: _http_get(url, direct, sec, limit, jump), sec + 1,
                        {"ok": False, "code": 0, "body": b"", "date": "", "ms": 0, "err": "timeout", "cert": False})


def _http_get(url: str, direct: bool, sec: float, limit: int, jump: bool) -> dict:
    hs = [urllib.request.ProxyHandler({})] if direct else []
    if not jump:
        hs.append(_NoJump())
    op = urllib.request.build_opener(*hs)
    t0 = time.perf_counter()
    try:
        with op.open(urllib.request.Request(url, headers=_UA), timeout=sec) as r:
            b = r.read(limit)
            return {"ok": True, "code": r.status, "body": b, "date": r.headers.get("Date", ""), "ms": int((time.perf_counter() - t0) * 1000), "err": "", "cert": False}
    except urllib.error.HTTPError as e:
        try:
            b = e.read(limit)
        except Exception:
            b = b""
        return {"ok": e.code < 500 and e.code != 407, "code": e.code, "body": b, "date": e.headers.get("Date", "") if e.headers else "",
                "ms": int((time.perf_counter() - t0) * 1000), "err": "", "cert": False, "loc": e.headers.get("Location", "") if e.headers else ""}
    except Exception as e:
        s = str(e)
        return {"ok": False, "code": 0, "body": b"", "date": "", "ms": 0, "err": s[:160], "cert": "CERTIFICATE" in s.upper()}


def tcp_ms(host: str, port: int = 443, sec: float = 2.5):
    t0 = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=sec):
            return round((time.perf_counter() - t0) * 1000, 1)
    except OSError:
        return None


def clock_skew() -> float | None:
    """本机时间比标准时间快多少秒（负数为慢）；问不到返回 None。先问时间服务器，再看普通网页的时间。"""
    return with_timeout(_clock_skew, 9, None)


def _clock_skew() -> float | None:
    for host in ("ntp.aliyun.com", "time.windows.com", "time.apple.com", "203.107.6.88"):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(1.5)
                t0 = time.time()
                s.sendto(b"\x1b" + 47 * b"\0", (host, 123))
                r = s.recv(256)
                t1 = time.time()
            sec, frac = struct.unpack(">II", r[40:48])
            if sec:
                return (t0 + t1) / 2 - (sec - 2208988800 + frac / 2 ** 32)
        except OSError:
            continue
    from email.utils import parsedate_to_datetime
    for u in ("http://www.baidu.com/", "http://www.msftconnecttest.com/connecttest.txt"):
        d = http_get(u, sec=4).get("date")
        if d:
            try:
                return time.time() - parsedate_to_datetime(d).timestamp()
            except (TypeError, ValueError):
                pass
    return None


def hosts_path() -> Path:
    return Path(os.path.expandvars(r"%SystemRoot%\System32\drivers\etc\hosts")) if IS_WIN else Path("/etc/hosts")


def hosts_entries() -> list[tuple]:
    """[(行号, 地址, [域名])]，不含本机名。"""
    out = []
    try:
        for i, ln in enumerate(hosts_path().read_bytes().decode("utf-8", "replace").splitlines()):
            p = ln.split("#", 1)[0].split()
            if len(p) >= 2:
                names = [x.lower() for x in p[1:] if x.lower() not in ("localhost", "broadcasthost", "host.docker.internal", "gateway.docker.internal", "kubernetes.docker.internal")]
                if names:
                    out.append((i, p[0], names))
    except OSError:
        pass
    return out


def mac_net(args: list[str]) -> bool:
    """macOS 的网络设置：管理员账户通常可以直接改，不必弹授权窗口。改没改成由调用方再读一次确认。"""
    try:
        return subprocess.run(["networksetup", *args], capture_output=True, timeout=10).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def static_dns(guid: str) -> list[str]:
    """这块网卡手动填写的 DNS；自动获取时为空。"""
    if IS_WIN:
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, rf"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{guid}") as k:
                return [x for x in re.split(r"[ ,]+", str(winreg.QueryValueEx(k, "NameServer")[0])) if x]
        except OSError:
            return []
    if IS_MAC:
        return re.findall(r"^\s*(\d+\.\d+\.\d+\.\d+|[0-9a-f:]{3,})\s*$", _run(["networksetup", "-getdnsservers", guid], 4), re.M | re.I)
    return []


def static_ip(guid: str) -> dict | None:
    """这块网卡手动填写的地址；自动获取时为 None。"""
    if IS_MAC:
        t = _run(["networksetup", "-getinfo", guid], 4)
        g = lambda k: (re.search(rf"^{k}: ([\d.]+)$", t, re.M) or [None, ""])[1]
        return {"ip": g("IP address"), "mask": g("Subnet mask"), "gw": g("Router")} if t.startswith("Manual") and g("IP address") and g("Subnet mask") else None
    if not IS_WIN:
        return None
    v = {n: x for n, x, _t in _reg_vals(winreg.HKEY_LOCAL_MACHINE, rf"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{guid}")}
    ip, mk = [x for x in v.get("IPAddress") or [] if x], [x for x in v.get("SubnetMask") or [] if x]
    if v.get("EnableDHCP") or not ip or not mk:
        return None
    return {"ip": ip[0], "mask": mk[0], "gw": next((x for x in v.get("DefaultGateway") or [] if x), "")}


def service_states(names) -> dict[str, dict]:
    want = {n.lower() for n in names}
    return {s["name"].lower(): s for s in services() if s["name"].lower() in want}


def airplane_on() -> bool:
    if not IS_WIN:
        return False
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\RadioManagement\SystemRadioState") as k:
            return int(winreg.QueryValueEx(k, "")[0]) == 1
    except (OSError, ValueError, TypeError):
        return False


def wifi_link() -> dict:
    """{ssid, signal, rx, tx}；没连 Wi‑Fi 或读不到时为空。"""
    if IS_WIN:
        try:
            w = ctypes.WinDLL("wlanapi")
            for fn in ("WlanOpenHandle", "WlanEnumInterfaces", "WlanQueryInterface", "WlanCloseHandle"):
                getattr(w, fn)
            w.WlanFreeMemory.argtypes = [ctypes.c_void_p]
            h, ver = ctypes.c_void_p(), wt.DWORD()
            if w.WlanOpenHandle(2, None, ctypes.byref(ver), ctypes.byref(h)):
                return {}
            try:
                lst = ctypes.c_void_p()
                if w.WlanEnumInterfaces(h, None, ctypes.byref(lst)):
                    return {}
                n = ctypes.c_ulong.from_address(lst.value).value
                for i in range(min(n, 8)):   # WLAN_INTERFACE_INFO：GUID 16 + 名称 512 + 状态 4
                    a = lst.value + 8 + i * 532
                    if ctypes.c_ulong.from_address(a + 528).value != 1:
                        continue
                    g = ctypes.create_string_buffer(ctypes.string_at(a, 16), 16)
                    sz, d = wt.DWORD(), ctypes.c_void_p()
                    if w.WlanQueryInterface(h, g, 7, None, ctypes.byref(sz), ctypes.byref(d), None):
                        continue
                    b = d.value + 8 + 512   # 状态 4 + 模式 4 + 配置名 512
                    ln = min(32, ctypes.c_ulong.from_address(b).value)
                    ssid = ctypes.string_at(b + 4, ln).decode("utf-8", "replace")
                    q, rx, tx = struct.unpack("<III", ctypes.string_at(b + 4 + 32 + 4 + 8 + 4 + 4, 12))
                    w.WlanFreeMemory(d)
                    w.WlanFreeMemory(lst)
                    return {"ssid": ssid, "signal": int(q), "rx": rx // 1000, "tx": tx // 1000} if q <= 100 else {}
                w.WlanFreeMemory(lst)
            finally:
                w.WlanCloseHandle(h, None)
        except Exception:
            pass
    return {}


# ================================================================ 执行改动
def _q(s) -> str:
    return "'" + str(s).replace("'", "''") + "'"


def _shq(s) -> str:
    return "'" + str(s).replace("'", "'\\''") + "'"


class Denied(Exception):
    pass


def run_admin(lines: list[str], timeout_s: int = 90) -> int:
    """以管理员身份执行一段脚本；用户拒绝授权时抛 Denied。返回失败的步数。"""
    if not lines:
        return 0
    if IS_MAC:
        sh = "\n".join(lines) + "\nexit 0"
        if is_admin():
            return subprocess.run(["/bin/sh", "-c", sh], capture_output=True, timeout=timeout_s).returncode
        osa = 'do shell script "' + sh.replace("\\", "\\\\").replace('"', '\\"') + '" with administrator privileges'
        r = subprocess.run(["osascript", "-e", osa], capture_output=True, text=True, timeout=timeout_s)
        if r.returncode and ("-128" in (r.stderr or "") or "cancel" in (r.stderr or "").lower()):
            raise Denied()
        return r.returncode
    if sum(map(len, lines)) > 9000 and len(lines) > 1:   # 命令行有长度上限，太长就分两次
        n = len(lines) // 2
        return run_admin(lines[:n], timeout_s) + run_admin(lines[n:], timeout_s)
    body = "$ErrorActionPreference='Stop';$e=0;" + "".join("try{" + x + "}catch{$e++};" for x in lines) + "exit $e"
    enc = base64.b64encode(body.encode("utf-16-le")).decode("ascii")
    exe = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), r"System32\WindowsPowerShell\v1.0\powershell.exe")
    args = "-NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand " + enc
    if is_admin():
        return subprocess.run(f'"{exe}" {args}', capture_output=True, timeout=timeout_s, creationflags=NO_WINDOW).returncode
    from guardline_vm import GuardlineVM
    try:
        return GuardlineVM._run_elevated(exe, args, timeout_s)
    except PermissionError:
        raise Denied() from None


def notify_changed() -> None:
    """告诉正在运行的软件：代理和环境变量变了，不用重启。"""
    if not IS_WIN:
        return
    try:
        n = ctypes.WinDLL("wininet")
        n.InternetSetOptionW(None, 39, None, 0)
        n.InternetSetOptionW(None, 37, None, 0)
        r = ctypes.c_size_t()
        ctypes.windll.user32.SendMessageTimeoutW(0xFFFF, 0x1A, 0, "Environment", 2, 1000, ctypes.byref(r))
    except Exception:
        pass


def flush_dns() -> None:
    if IS_WIN:
        try:
            ctypes.WinDLL("dnsapi").DnsFlushResolverCache()
        except Exception:
            pass
    elif IS_MAC:
        _run(["dscacheutil", "-flushcache"], 4)


class Batch:
    """一组改动：用户级的立即执行，管理员级的攒起来一次授权；同时记下怎么还原。"""

    def __init__(self, bak_dir: Path):
        self.dir = Path(bak_dir)
        self.admin: list[str] = []
        self.undo: list[dict] = []
        self.errors: list[str] = []
        self.done: list[str] = []

    # ---- 备份
    def keep_file(self, path) -> bool:
        """先备份再改；备份写不进去就不改。"""
        p = Path(path)
        try:
            self.dir.mkdir(parents=True, exist_ok=True)
            b = self.dir / f"{time.strftime('%Y%m%d-%H%M%S')}-{len(self.undo)}-{p.name.lstrip('.')}"
            shutil.copy2(p, b)
            self.undo.append({"k": "file", "path": str(p), "bak": str(b)})
            return True
        except OSError as e:
            self.errors.append(f"备份失败：{e.strerror or e}")
            return False

    # ---- 注册表
    def reg_set(self, scope: str, path: str, name: str, value, typ=None):
        """value 为 None 时删除。HKLM 走管理员脚本。"""
        root = winreg.HKEY_CURRENT_USER if scope == "HKCU" else winreg.HKEY_LOCAL_MACHINE
        old, ot = None, None
        try:
            with winreg.OpenKey(root, path) as k:
                old, ot = winreg.QueryValueEx(k, name)
        except OSError:
            pass
        rec = {"k": "reg", "scope": scope, "path": path, "name": name,
               "old": base64.b64encode(old).decode() if isinstance(old, bytes) else old, "type": ot}
        if scope == "HKLM":
            self.undo.append(rec)
            self.admin.append(self._reg_ps(path, name, value, typ if typ is not None else ot))
            return
        try:
            with winreg.CreateKeyEx(root, path, 0, winreg.KEY_SET_VALUE) as k:
                if value is None:
                    try:
                        winreg.DeleteValue(k, name)
                    except FileNotFoundError:
                        pass
                else:
                    winreg.SetValueEx(k, name, 0, typ if typ is not None else (ot or winreg.REG_SZ), value)
            self.undo.append(rec)
        except OSError as e:
            self.errors.append(e.strerror or str(e))

    @staticmethod
    def _reg_ps(path, name, value, typ) -> str:
        p = _q("HKLM:\\" + path)
        if value is None:
            return f"Remove-ItemProperty -LiteralPath {p} -Name {_q(name)} -Force"
        kind = {1: "String", 2: "ExpandString", 3: "Binary", 4: "DWord", 7: "MultiString"}.get(typ, "String")
        val = "([byte[]](" + ",".join(map(str, value)) + "))" if isinstance(value, bytes) else (str(value) if kind == "DWord" else _q(value))
        return f"if(!(Test-Path -LiteralPath {p})){{[void](New-Item -Path {p} -Force)}};[void](New-ItemProperty -LiteralPath {p} -Name {_q(name)} -Value {val} -PropertyType {kind} -Force)"

    # ---- 代理设置
    def clear_proxy(self, s: dict):
        w = s["where"]
        if w == "inet":
            self.reg_set("HKCU", INET_KEY, "ProxyEnable", 0, winreg.REG_DWORD)
        elif w == "pac":
            self.reg_set("HKCU", INET_KEY, "AutoConfigURL", None)
        elif w == "env":
            path = "Environment" if s["scope"] == "HKCU" else r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment"
            self.reg_set(s["scope"], path, s["name"], None)
            os.environ.pop(s["name"], None)
        elif w == "winhttp":
            self.undo.append({"k": "winhttp", "server": s["value"]})
            self.admin.append("& netsh.exe winhttp reset proxy|Out-Null;if($LASTEXITCODE){throw 1}")
        elif w == "macpx":
            h, _, p = s["value"].rpartition(":")
            _run(["networksetup", "-set" + s["kind"] + "state", s["svc"], "off"], 6)
            self.undo.append({"k": "macpx", "svc": s["svc"], "kind": s["kind"], "host": h, "port": p})
        elif w == "macpac":
            _run(["networksetup", "-setautoproxystate", s["svc"], "off"], 6)
            self.undo.append({"k": "macpac", "svc": s["svc"]})
        elif w == "macenv":
            _run(["launchctl", "unsetenv", s["name"]], 3)
            self.undo.append({"k": "macenv", "name": s["name"], "value": s["value"]})
        elif w == "claude":
            if self.keep_file(s["file"]):
                try:
                    p = Path(s["file"])
                    d = json.loads(p.read_text("utf-8-sig"))
                    (d.get("env") or {}).pop(s["name"], None)
                    if not d.get("env"):
                        d.pop("env", None)
                    write_text(p, json.dumps(d, ensure_ascii=False, indent=2) + "\n")
                except (OSError, ValueError) as e:
                    self.errors.append(f"Claude Code 配置写入失败：{e}")
        elif w == "editor":
            if self.keep_file(s["file"]):
                p = Path(s["file"])
                try:
                    raw = p.read_bytes().decode("utf-8", "surrogateescape")
                    p.write_bytes(re.sub(r'(?m)^[ \t]*"http\.proxy"\s*:\s*"[^"]*"\s*,?[ \t]*(?:\r?\n)?', "", raw).encode("utf-8", "surrogateescape"))
                except OSError as e:
                    self.errors.append(f"{s['name']} 设置写入失败：{e.strerror or e}")
        elif w in ("git", "npm"):
            if self.keep_file(s["file"]):
                p, key = Path(s["file"]), s["name"].rsplit(".", 1)[-1]
                try:
                    raw = p.read_bytes().decode("utf-8", "surrogateescape")
                    rx = re.compile(rf"^\s*{re.escape(key)}\s*=\s*\"?{re.escape(s['value'])}\"?\s*(?:\r?\n|$)", re.I | re.M)
                    p.write_bytes(rx.sub("", raw).encode("utf-8", "surrogateescape"))
                except OSError as e:
                    self.errors.append(f"{WHERE_NAME[w]}写入失败：{e.strerror or e}")

    # ---- 开机启动与服务
    def disable_auto(self, a: dict):
        if a["on"]:
            self.reg_set(a["scope"], rf"{APPROVED}\{a['sub']}", a["name"], b"\x03" + b"\0" * 11, winreg.REG_BINARY)

    def stop_service(self, s: dict, disable: bool):
        if IS_MAC:
            dom = "system" if "/LaunchDaemons/" in s["plist"] else f"gui/{os.getuid()}"
            if s.get("root"):
                self.admin.append(f"launchctl bootout system {_shq(s['plist'])} 2>/dev/null; true")
                if dom != "system":
                    _run(["launchctl", "bootout", dom, s["plist"]], 5)
                if disable:
                    self.admin.append(f"launchctl disable {_shq('system/' + s['name'])}")
            else:
                _run(["launchctl", "bootout", dom, s["plist"]], 5)
                if disable:
                    _run(["launchctl", "disable", f"{dom}/{s['name']}"], 5)
            self.undo.append({"k": "launchd", "dom": dom, "plist": s["plist"], "name": s["name"], "root": bool(s.get("root")), "off": disable})
            return
        n = _q(s["name"])
        if disable and s["start"] == 2:
            self.undo.append({"k": "svc", "name": s["name"], "start": s["start"], "run": bool(s["running"])})
            self.admin.append(f"& sc.exe config {n} start= disabled|Out-Null")
        self.admin.append(f"Stop-Service -Name {n} -Force -NoWait -ErrorAction SilentlyContinue;"
                          f"$x=Get-CimInstance Win32_Service -Filter {_q('Name=' + chr(39) + s['name'].replace(chr(39), '') + chr(39))};"
                          f"$n=0;while($n -lt 12 -and (Get-Service -Name {n}).Status -ne 'Stopped'){{Start-Sleep -Milliseconds 250;$n++}};"
                          "if((Get-Service -Name " + n + ").Status -ne 'Stopped' -and $x.ProcessId -gt 4){Stop-Process -Id $x.ProcessId -Force}")

    def disable_task(self, t: dict):
        if t["on"]:
            self.undo.append({"k": "task", "path": t["path"]})
            self.admin.append(f"& schtasks.exe /change /tn {_q(t['path'])} /disable|Out-Null;if($LASTEXITCODE){{throw 1}}")

    # ---- 网络
    def set_dns(self, ad: dict, servers: list[str]):
        """servers 为空表示改回自动获取。"""
        old = static_dns(ad["guid"])
        if IS_MAC and mac_net(["-setdnsservers", ad["guid"], *(servers or ["Empty"])]) and static_dns(ad["guid"]) == list(servers):
            self.undo.append({"k": "dns", "idx": ad["idx"], "guid": ad["guid"], "old": old, "direct": True})
            return
        self.undo.append({"k": "dns", "idx": ad["idx"], "guid": ad["guid"], "old": old})
        self.admin.append(self._dns_cmd(ad["idx"], ad["guid"], servers))

    @staticmethod
    def _dns_cmd(idx, guid, servers) -> str:
        if IS_MAC:
            return f"networksetup -setdnsservers {_shq(guid)} " + (" ".join(map(_shq, servers)) if servers else "Empty")
        if servers:
            return f"Set-DnsClientServerAddress -InterfaceIndex {int(idx)} -ServerAddresses @({','.join(map(_q, servers))})"
        return f"Set-DnsClientServerAddress -InterfaceIndex {int(idx)} -ResetServerAddresses"

    def write_hosts(self, text: str):
        """hosts 只能由管理员写：先写到备份目录，再由授权脚本复制过去。"""
        if not self.keep_file(hosts_path()):
            return
        tmp = self.dir / "hosts.new"
        tmp.write_bytes(text.encode("utf-8"))
        self.admin.append(self._copy_cmd(tmp, hosts_path()))

    @staticmethod
    def _copy_cmd(src, dst) -> str:
        if IS_MAC:
            return f"cp {_shq(src)} {_shq(dst)}"
        return (f"$t={_q(dst)};if(Test-Path -LiteralPath $t){{(Get-Item -LiteralPath $t -Force).IsReadOnly=$false}};"
                f"[IO.File]::WriteAllBytes($t,[IO.File]::ReadAllBytes({_q(src)}))")

    # ---- 收尾
    def commit(self, timeout_s: int = 90) -> None:
        if self.admin:
            n = run_admin(self.admin, timeout_s)
            if n:
                self.errors.append(f"{n} 项系统设置未能更改")
        notify_changed()


def restore(changes: list[dict]) -> list[str]:
    """按记录还原一次改动，返回没能还原的说明。"""
    errs, adm, late = [], [], []
    for c in reversed(changes):
        k = c.get("k")
        try:
            if k == "reg":
                if c["path"] == INET_KEY and c["name"] == "ProxyEnable" and c["old"]:
                    late.append(c)      # 等代理程序的服务恢复后再决定要不要打开
                    continue
                old = base64.b64decode(c["old"]) if c["type"] == 3 and isinstance(c["old"], str) else c["old"]
                if c["scope"] == "HKLM":
                    adm.append(Batch._reg_ps(c["path"], c["name"], old if c["type"] is not None else None, c["type"]))
                    continue
                with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, c["path"], 0, winreg.KEY_SET_VALUE) as h:
                    if c["type"] is None:
                        try:
                            winreg.DeleteValue(h, c["name"])
                        except FileNotFoundError:
                            pass
                    else:
                        winreg.SetValueEx(h, c["name"], 0, c["type"], old)
            elif k == "file":
                if os.path.normcase(c["path"]) == os.path.normcase(str(hosts_path())):
                    adm.append(Batch._copy_cmd(c["bak"], c["path"]))
                else:
                    shutil.copy2(c["bak"], c["path"])
            elif k == "winhttp":
                adm.append(f"& netsh.exe winhttp set proxy proxy-server={_q(c['server'])}|Out-Null")
            elif k == "svc":
                adm.append(f"& sc.exe config {_q(c['name'])} start= {'auto' if c['start'] == 2 else 'demand'}|Out-Null" + (f";Start-Service -Name {_q(c['name'])}" if c.get("run") else ""))
            elif k == "task":
                adm.append(f"& schtasks.exe /change /tn {_q(c['path'])} /enable|Out-Null")
            elif k == "dns":
                if IS_MAC and mac_net(["-setdnsservers", c["guid"], *(c["old"] or ["Empty"])]) and static_dns(c["guid"]) == list(c["old"]):
                    continue
                adm.append(Batch._dns_cmd(c["idx"], c["guid"], c["old"]))
            elif k == "ip" and IS_MAC:
                a = ["-setmanual", c["guid"], c["ip"], c["mask"], c["gw"]]
                if not mac_net(a) or not static_ip(c["guid"]):
                    adm.append("networksetup " + " ".join(map(_shq, a)))
            elif k == "ip":
                adm.append(f"& netsh.exe interface ipv4 set address name={int(c['idx'])} source=static address={_q(c['ip'])} mask={_q(c['mask'])}" + (f" gateway={_q(c['gw'])}" if c["gw"] else "") + "|Out-Null")
            elif k == "fwd":
                th, _, tp = str(c["to"]).rpartition(":")
                adm.append(f"& netsh.exe interface portproxy add {c['fam']} listenport={int(c['port'])} listenaddress={_q(c['addr'])} connectport={int(tp)} connectaddress={_q(th)}|Out-Null")
            elif k == "macpx":
                _run(["networksetup", "-set" + c["kind"], c["svc"], c["host"], str(c["port"])], 6)
            elif k == "macpac":
                _run(["networksetup", "-setautoproxystate", c["svc"], "on"], 6)
            elif k == "macenv":
                _run(["launchctl", "setenv", c["name"], c["value"]], 3)
            elif k == "launchd":
                tgt = "system" if c["root"] else c["dom"]
                cmds = ([["launchctl", "enable", f"{tgt}/{c['name']}"]] if c["off"] else []) + [["launchctl", "bootstrap", tgt, c["plist"]]]
                for x in cmds:
                    if c["root"]:
                        adm.append(" ".join(map(_shq, x)) + " 2>/dev/null; true")
                    else:
                        _run(x, 5)
            elif k == "move":
                if os.path.exists(c["bak"]) and not os.path.exists(c["path"]):
                    shutil.move(c["bak"], c["path"])
        except Exception as e:
            errs.append(getattr(e, "strerror", None) or str(e))
    if adm and run_admin(adm):
        errs.append("部分系统设置未能还原")
    for c in late:
        srv = str({n: v for n, v, _t in _reg_vals(winreg.HKEY_CURRENT_USER, INET_KEY)}.get("ProxyServer") or "")
        for _ in range(8):
            if not _dead(srv)[0]:
                with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, INET_KEY, 0, winreg.KEY_SET_VALUE) as h:
                    winreg.SetValueEx(h, "ProxyEnable", 0, winreg.REG_DWORD, 1)
                break
            time.sleep(0.3)             # 一直没有程序在监听：不打开，否则会断网，由该软件启动后自行设置
    notify_changed()
    return errs


def write_text(p: Path, s: str) -> None:
    tmp = p.with_name(p.name + ".gltmp")
    tmp.write_text(s, "utf-8", newline="\n")
    os.replace(tmp, p)


# ================================================================ 结束程序
def alive(pid: int, path: str = "") -> bool:
    if IS_WIN:
        k = LM._k32
        h = k.OpenProcess(0x1000, False, pid) if k else 0
        if not h:
            return any(p["pid"] == pid for p in processes())
        try:
            c = wt.DWORD()
            k.GetExitCodeProcess(ctypes.c_void_p(h), ctypes.byref(c))
            return c.value == 259
        finally:
            k.CloseHandle(ctypes.c_void_p(h))
    try:
        os.kill(pid, 0)
        return True
    except PermissionError:
        return True
    except OSError:
        return False


def ask_quit(pids) -> None:
    """请程序自己退出（相当于点关闭按钮），让它有机会保存和还原代理设置。"""
    if IS_WIN:
        want, u = set(pids), ctypes.windll.user32

        @ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)
        def cb(h, _l):
            p = wt.DWORD()
            u.GetWindowThreadProcessId(ctypes.c_void_p(h), ctypes.byref(p))
            if p.value in want and u.IsWindowVisible(ctypes.c_void_p(h)):
                u.PostMessageW(ctypes.c_void_p(h), 0x10, 0, 0)
            return True
        u.EnumWindows(cb, None)
        return
    for p in pids:
        try:
            os.kill(p, 15)
        except OSError:
            pass


def kill(pids) -> list[int]:
    """强制结束；返回权限不够、需要管理员来结束的。"""
    left = []
    for pid in pids:
        if IS_WIN:
            k = LM._k32
            h = k.OpenProcess(0x0001, False, pid)
            if not h:
                if alive(pid):
                    left.append(pid)
                continue
            try:
                if not k.TerminateProcess(ctypes.c_void_p(h), 1) and alive(pid):
                    left.append(pid)
            finally:
                k.CloseHandle(ctypes.c_void_p(h))
        else:
            try:
                os.kill(pid, 9)
            except PermissionError:
                left.append(pid)
            except OSError:
                pass
    return left


def kill_cmd(pid: int, name: str) -> str:
    """管理员脚本里结束程序：核对名字，防止进程号已经换了人。"""
    if IS_MAC:
        return f"[ \"$(ps -p {int(pid)} -o comm= | xargs basename 2>/dev/null)\" = {_shq(name)} ] && kill -9 {int(pid)}; true"
    return f"$p=Get-Process -Id {int(pid)} -ErrorAction SilentlyContinue;if($p -and $p.ProcessName -eq {_q(name)}){{Stop-Process -Id {int(pid)} -Force}}"
