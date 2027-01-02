# -*- coding: utf-8 -*-
"""本机访问监测（只看这台电脑自己，不看路由器）。

数据源全部来自 Windows 原生接口，无需管理员权限、无第三方依赖：
  - IP Helper  GetExtendedTcpTable / GetExtendedUdpTable：本机每条 TCP 连接及 UDP 端口归属进程
  - Toolhelp32 进程快照：PID → 进程名
  - DNS Client DnsGetCacheDataTable + DnsQuery(NO_WIRE_QUERY)：本机 DNS 解析缓存（域名 → IP）
可选地与路由器 OpenClash /connections 按「本机 IP + 源端口」精确关联，补齐命中规则、出口节点与流量。
"""
import ctypes
import ipaddress
import json
import os
import platform
import re
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

IS_WIN = sys.platform == "win32"
IS_MAC = sys.platform == "darwin"
_MAC_BOOT_TS = None


def _mac_uptime() -> int:
    """macOS 开机时长（秒）：开机时间只读一次 sysctl kern.boottime，之后用当前时间相减。"""
    global _MAC_BOOT_TS
    if _MAC_BOOT_TS is None:
        try:
            out = subprocess.run(["sysctl", "-n", "kern.boottime"], capture_output=True, text=True, timeout=3).stdout
            m = re.search(r"sec\s*=\s*(\d+)", out)
            _MAC_BOOT_TS = int(m.group(1)) if m else 0
        except Exception:
            _MAC_BOOT_TS = 0
    return max(0, int(time.time()) - _MAC_BOOT_TS) if _MAC_BOOT_TS else 0


if IS_WIN:
    import ctypes.wintypes as wt
else:
    class _DummyWT:
        DWORD = ctypes.c_uint32
        WORD = ctypes.c_uint16
        ULONG = ctypes.c_ulong
        BOOL = ctypes.c_int
        LPWSTR = ctypes.c_wchar_p  # _WINHTTP_PROXY_INFO 结构体在模块加载时就会引用（macOS 上缺它会直接崩溃）
    wt = _DummyWT()

AF_INET, AF_INET6 = 2, 23
TCP_TABLE_OWNER_PID_ALL = 5
UDP_TABLE_OWNER_PID = 1
ERROR_INSUFFICIENT_BUFFER = 122
DNS_QUERY_NO_WIRE_QUERY = 0x10
DNS_TYPE_A, DNS_TYPE_CNAME, DNS_TYPE_AAAA = 1, 5, 28
DNS_FREE_FLAT, DNS_FREE_RECORD_LIST = 0, 1

TCP_STATE = {1: "CLOSED", 2: "LISTEN", 3: "SYN_SENT", 4: "SYN_RCVD", 5: "ESTABLISHED", 6: "FIN_WAIT1",
             7: "FIN_WAIT2", 8: "CLOSE_WAIT", 9: "CLOSING", 10: "LAST_ACK", 11: "TIME_WAIT", 12: "DELETE_TCB"}
_SKIP_STATES = {1, 2, 11, 12}
_CLOSING_STATES = {"CLOSE_WAIT", "FIN_WAIT1", "FIN_WAIT2", "CLOSING", "LAST_ACK"}

try:
    if not IS_WIN:
        raise OSError("non-win32")
    _iphlp = ctypes.WinDLL("iphlpapi")
    _k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    for _fn in (_iphlp.GetExtendedTcpTable, _iphlp.GetExtendedUdpTable):
        _fn.argtypes = [ctypes.c_void_p, ctypes.POINTER(wt.DWORD), wt.BOOL, wt.ULONG, ctypes.c_int, wt.ULONG]
        _fn.restype = wt.DWORD
    _k32.CreateToolhelp32Snapshot.argtypes = [wt.DWORD, wt.DWORD]
    _k32.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
    _k32.Process32FirstW.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    _k32.Process32FirstW.restype = wt.BOOL
    _k32.Process32NextW.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    _k32.Process32NextW.restype = wt.BOOL
    _k32.CloseHandle.argtypes = [ctypes.c_void_p]
    _k32.CloseHandle.restype = wt.BOOL
    _k32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
    _k32.OpenProcess.restype = ctypes.c_void_p
    _k32.QueryFullProcessImageNameW.argtypes = [ctypes.c_void_p, wt.DWORD, ctypes.c_wchar_p, ctypes.POINTER(wt.DWORD)]
    _k32.QueryFullProcessImageNameW.restype = wt.BOOL
    _k32.GlobalFree.argtypes = [ctypes.c_void_p]
    _k32.GlobalFree.restype = ctypes.c_void_p
    _k32.GlobalMemoryStatusEx.argtypes = [ctypes.c_void_p]
    _k32.GlobalMemoryStatusEx.restype = wt.BOOL
    _k32.GetSystemTimes.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
    _k32.GetSystemTimes.restype = wt.BOOL
    _iphlp.GetIfEntry2.argtypes = [ctypes.c_void_p]
    _iphlp.GetIfEntry2.restype = wt.DWORD
    _iphlp.GetBestInterface.argtypes = [wt.DWORD, ctypes.POINTER(wt.DWORD)]
    _iphlp.GetBestInterface.restype = wt.DWORD
    _iphlp.GetIfTable2.argtypes = [ctypes.POINTER(ctypes.c_void_p)]
    _iphlp.GetIfTable2.restype = wt.DWORD
    _iphlp.FreeMibTable.argtypes = [ctypes.c_void_p]
    _iphlp.FreeMibTable.restype = None
    for _fn in (_iphlp.GetIpAddrTable, _iphlp.GetIpForwardTable):
        _fn.argtypes = [ctypes.c_void_p, ctypes.POINTER(wt.DWORD), wt.BOOL]
        _fn.restype = wt.DWORD
    AVAILABLE = True
except Exception:  # 非 Windows
    _iphlp = _k32 = None
    AVAILABLE = IS_MAC

try:
    _dnsapi = ctypes.WinDLL("dnsapi")
except Exception:
    _dnsapi = None


class _PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [("dwSize", wt.DWORD), ("cntUsage", wt.DWORD), ("th32ProcessID", wt.DWORD),
                ("th32DefaultHeapID", ctypes.c_size_t), ("th32ModuleID", wt.DWORD), ("cntThreads", wt.DWORD),
                ("th32ParentProcessID", wt.DWORD), ("pcPriClassBase", ctypes.c_long), ("dwFlags", wt.DWORD),
                ("szExeFile", ctypes.c_wchar * 260)]


class _DNS_CACHE_ENTRY(ctypes.Structure):
    pass


_DNS_CACHE_ENTRY._fields_ = [("pNext", ctypes.POINTER(_DNS_CACHE_ENTRY)), ("pszName", ctypes.c_void_p),
                             ("wType", wt.WORD), ("wDataLength", wt.WORD), ("dwFlags", wt.DWORD)]


class _DNS_RECORDW(ctypes.Structure):
    pass


_DNS_RECORDW._fields_ = [("pNext", ctypes.POINTER(_DNS_RECORDW)), ("pName", ctypes.c_void_p),
                         ("wType", wt.WORD), ("wDataLength", wt.WORD), ("Flags", wt.DWORD),
                         ("dwTtl", wt.DWORD), ("dwReserved", wt.DWORD), ("Data", ctypes.c_void_p * 5)]

if _dnsapi is not None:
    try:
        _dnsapi.DnsGetCacheDataTable.argtypes = [ctypes.POINTER(ctypes.POINTER(_DNS_CACHE_ENTRY))]
        _dnsapi.DnsGetCacheDataTable.restype = wt.BOOL
        _dnsapi.DnsQuery_W.argtypes = [ctypes.c_wchar_p, wt.WORD, wt.DWORD, ctypes.c_void_p,
                                       ctypes.POINTER(ctypes.POINTER(_DNS_RECORDW)), ctypes.c_void_p]
        _dnsapi.DnsQuery_W.restype = ctypes.c_long
        _dnsapi.DnsFree.argtypes = [ctypes.c_void_p, ctypes.c_int]
        _dnsapi.DnsFree.restype = None
    except Exception:
        _dnsapi = None


# ------------------------------------------------------------------ 原始采集
def _ntohs(v: int) -> int:
    return ((v & 0xFF) << 8) | ((v >> 8) & 0xFF)


def _ip6(raw: bytes) -> str:
    try:
        a = ipaddress.IPv6Address(raw)
        return str(a.ipv4_mapped) if a.ipv4_mapped else str(a)
    except Exception:
        return ""


def _get_table(fn, af: int, cls: int) -> bytes:
    size = wt.DWORD(0)
    fn(None, ctypes.byref(size), False, af, cls, 0)
    for _ in range(5):
        buf = ctypes.create_string_buffer(size.value + 8192)
        size = wt.DWORD(len(buf))
        r = fn(buf, ctypes.byref(size), False, af, cls, 0)
        if r == 0:
            return buf.raw
        if r != ERROR_INSUFFICIENT_BUFFER:
            return b""
    return b""


def _parse_lsof_addr(ep: str) -> tuple[str, int]:
    s = ep.strip()
    if s.startswith("[") and "]:" in s:
        h, p = s[1:].rsplit("]:", 1)
        return h, int(p) if p.isdigit() else 0
    if ":" in s:
        h, p = s.rsplit(":", 1)
        if h == "*":
            h = "0.0.0.0"
        return h, int(p) if p.isdigit() else 0
    return s, 0


_MAC_TCP_STATES = {
    "CLOSED": 1, "LISTEN": 2, "SYN_SENT": 3, "SYN_RCVD": 4, "ESTABLISHED": 5,
    "FIN_WAIT_1": 6, "FIN_WAIT1": 6, "FIN_WAIT_2": 7, "FIN_WAIT2": 7,
    "CLOSE_WAIT": 8, "CLOSING": 9, "LAST_ACK": 10, "TIME_WAIT": 11,
}


def tcp_rows() -> list[tuple]:
    """返回 [(state, laddr, lport, raddr, rport, pid), ...]，含 IPv4 与 IPv6。"""
    out = []
    if IS_MAC:
        try:
            r = subprocess.run(["lsof", "-nP", "-iTCP", "-F", "pnT"], capture_output=True, text=True, timeout=2.5)
            cur_pid = 0
            cur_ep = ""
            cur_st = 5
            for ln in (r.stdout or "").splitlines():
                if not ln:
                    continue
                tag, val = ln[0], ln[1:]
                if tag == "p" and val.isdigit():
                    cur_pid = int(val)
                elif tag == "n":
                    cur_ep = val
                    cur_st = 5
                elif tag == "T" and val.startswith("ST="):
                    cur_st = _MAC_TCP_STATES.get(val[3:].upper(), 5)
                    if "->" in cur_ep:
                        lep, rep = cur_ep.split("->", 1)
                        la, lp = _parse_lsof_addr(lep)
                        ra, rp = _parse_lsof_addr(rep)
                        if lp and rp:
                            out.append((cur_st, la, lp, ra, rp, cur_pid))
                    elif cur_st == 2:
                        la, lp = _parse_lsof_addr(cur_ep)
                        if lp:
                            out.append((2, la, lp, "0.0.0.0", 0, cur_pid))
        except Exception:
            pass
        return out
    if _iphlp is None:
        return out
    raw = _get_table(_iphlp.GetExtendedTcpTable, AF_INET, TCP_TABLE_OWNER_PID_ALL)
    if len(raw) >= 4:
        n = struct.unpack_from("<I", raw, 0)[0]
        for i in range(n):
            off = 4 + i * 24
            if off + 24 > len(raw):
                break
            st, la, lp, ra, rp, pid = struct.unpack_from("<IIIIII", raw, off)
            out.append((st, socket.inet_ntoa(struct.pack("<I", la)), _ntohs(lp),
                        socket.inet_ntoa(struct.pack("<I", ra)), _ntohs(rp), pid))
    raw = _get_table(_iphlp.GetExtendedTcpTable, AF_INET6, TCP_TABLE_OWNER_PID_ALL)
    if len(raw) >= 4:
        n = struct.unpack_from("<I", raw, 0)[0]
        for i in range(n):
            off = 4 + i * 56
            if off + 56 > len(raw):
                break
            la = raw[off:off + 16]
            lp = struct.unpack_from("<I", raw, off + 20)[0]
            ra = raw[off + 24:off + 40]
            rp, st, pid = struct.unpack_from("<III", raw, off + 44)
            out.append((st, _ip6(la), _ntohs(lp), _ip6(ra), _ntohs(rp), pid))
    return out


def udp_ports() -> dict[int, int]:
    """本机 UDP 本地端口 → PID。"""
    out = {}
    if IS_MAC:
        try:
            r = subprocess.run(["lsof", "-nP", "-iUDP", "-F", "pn"], capture_output=True, text=True, timeout=2.0)
            cur_pid = 0
            for ln in (r.stdout or "").splitlines():
                if ln.startswith("p") and ln[1:].isdigit():
                    cur_pid = int(ln[1:])
                elif ln.startswith("n"):
                    ep = ln[1:].split("->", 1)[0]
                    _la, lp = _parse_lsof_addr(ep)
                    if lp and cur_pid:
                        out.setdefault(lp, cur_pid)
        except Exception:
            pass
        return out
    if _iphlp is None:
        return out
    raw = _get_table(_iphlp.GetExtendedUdpTable, AF_INET, UDP_TABLE_OWNER_PID)
    if len(raw) >= 4:
        n = struct.unpack_from("<I", raw, 0)[0]
        for i in range(n):
            off = 4 + i * 12
            if off + 12 > len(raw):
                break
            _la, lp, pid = struct.unpack_from("<III", raw, off)
            out.setdefault(_ntohs(lp), pid)
    raw = _get_table(_iphlp.GetExtendedUdpTable, AF_INET6, UDP_TABLE_OWNER_PID)
    if len(raw) >= 4:
        n = struct.unpack_from("<I", raw, 0)[0]
        for i in range(n):
            off = 4 + i * 28
            if off + 28 > len(raw):
                break
            lp, pid = struct.unpack_from("<II", raw, off + 20)
            out.setdefault(_ntohs(lp), pid)
    return out


def process_names() -> dict[int, str]:
    out = {0: "System Idle", 4: "System"}
    if IS_MAC:
        try:
            r = subprocess.run(["ps", "-axo", "pid=,comm="], capture_output=True, text=True, timeout=2.0)
            for ln in (r.stdout or "").splitlines():
                parts = ln.strip().split(None, 1)
                if len(parts) == 2 and parts[0].isdigit():
                    out[int(parts[0])] = Path(parts[1].strip()).name
        except Exception:
            pass
        return out
    if _k32 is None:
        return out
    h = _k32.CreateToolhelp32Snapshot(0x2, 0)
    if not h or h == ctypes.c_void_p(-1).value:
        return out
    try:
        pe = _PROCESSENTRY32W()
        pe.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
        ok = _k32.Process32FirstW(ctypes.c_void_p(h), ctypes.byref(pe))
        while ok:
            out[int(pe.th32ProcessID)] = pe.szExeFile
            ok = _k32.Process32NextW(ctypes.c_void_p(h), ctypes.byref(pe))
    finally:
        _k32.CloseHandle(h)
    return out


def process_path(pid: int) -> str:
    if pid in (0, 4):
        return ""
    if IS_MAC:
        try:
            r = subprocess.run(["ps", "-p", str(int(pid)), "-o", "comm="], capture_output=True, text=True, timeout=1.5)
            return (r.stdout or "").strip()
        except Exception:
            return ""
    if _k32 is None:
        return ""
    h = _k32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not h:
        return ""
    try:
        buf = ctypes.create_unicode_buffer(1024)
        n = wt.DWORD(len(buf))
        if _k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(n)):
            return buf.value
        return ""
    finally:
        _k32.CloseHandle(h)


def dns_cache_names() -> list[tuple[str, int]]:
    """读取本机 DNS 解析缓存条目列表 [(域名, 记录类型), ...]（等价于 ipconfig /displaydns 的条目索引）。"""
    if _dnsapi is None:
        return []
    head = ctypes.POINTER(_DNS_CACHE_ENTRY)()
    try:
        if not _dnsapi.DnsGetCacheDataTable(ctypes.byref(head)):
            return []
    except Exception:
        return []
    out = []
    # 结构体里的指针字段（e.pNext）返回的是与条目共用内存的视图，条目释放后再读就是野指针，
    # 会破坏进程堆（0xc0000374）。所以释放前必须先把地址取成普通整数。
    addr = ctypes.cast(head, ctypes.c_void_p).value
    while addr:
        e = _DNS_CACHE_ENTRY.from_address(addr)
        nxt = ctypes.cast(e.pNext, ctypes.c_void_p).value
        name_ptr = e.pszName
        try:
            if name_ptr:
                out.append((ctypes.wstring_at(name_ptr), int(e.wType)))
        except Exception:
            pass
        try:
            if name_ptr:
                _dnsapi.DnsFree(name_ptr, DNS_FREE_FLAT)
            _dnsapi.DnsFree(addr, DNS_FREE_FLAT)
        except Exception:
            pass
        addr = nxt
    return out


def dns_cache_lookup(name: str, rtype: int) -> tuple[list[str], list[str], int]:
    """仅查本机缓存（不发包）：返回 (IP 列表, CNAME 链, 最小 TTL)。"""
    if _dnsapi is None:
        return [], [], 0
    res = ctypes.POINTER(_DNS_RECORDW)()
    try:
        st = _dnsapi.DnsQuery_W(name, rtype, DNS_QUERY_NO_WIRE_QUERY, None, ctypes.byref(res), None)
    except Exception:
        return [], [], 0
    if st != 0 or not res:
        return [], [], 0
    ips, cnames, ttl = [], [], 0
    try:
        p = res
        while p:
            r = p.contents
            data_addr = ctypes.addressof(r) + _DNS_RECORDW.Data.offset
            if r.wType == DNS_TYPE_A and r.wDataLength >= 4:
                ips.append(socket.inet_ntoa(ctypes.string_at(data_addr, 4)))
                ttl = r.dwTtl if not ttl else min(ttl, r.dwTtl)
            elif r.wType == DNS_TYPE_AAAA and r.wDataLength >= 16:
                ips.append(_ip6(ctypes.string_at(data_addr, 16)))
                ttl = r.dwTtl if not ttl else min(ttl, r.dwTtl)
            elif r.wType == DNS_TYPE_CNAME:
                ptr = ctypes.c_void_p.from_address(data_addr).value
                if ptr:
                    cnames.append(ctypes.wstring_at(ptr))
            p = r.pNext
    finally:
        try:
            _dnsapi.DnsFree(ctypes.cast(res, ctypes.c_void_p), DNS_FREE_RECORD_LIST)
        except Exception:
            pass
    return ips, cnames, ttl


def _is_loopback(ip: str) -> bool:
    return ip.startswith("127.") or ip == "::1" or ip in ("0.0.0.0", "::", "")


def _is_private(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
        return a.is_private or a.is_link_local or a.is_multicast
    except Exception:
        return False


def _is_fake_ip(ip: str) -> bool:
    return ip.startswith("198.18.") or ip.startswith("198.19.")


# ------------------------------------------------------------------ 本机系统 / 网卡 / 出口探测
class _MEMORYSTATUSEX(ctypes.Structure):
    _fields_ = [("dwLength", wt.DWORD), ("dwMemoryLoad", wt.DWORD), ("ullTotalPhys", ctypes.c_ulonglong),
                ("ullAvailPhys", ctypes.c_ulonglong), ("ullTotalPageFile", ctypes.c_ulonglong),
                ("ullAvailPageFile", ctypes.c_ulonglong), ("ullTotalVirtual", ctypes.c_ulonglong),
                ("ullAvailVirtual", ctypes.c_ulonglong), ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]


_IF_ROW2_SIZE = 2048
_IF_ROW2_LEN = 1352  # GetIfTable2 返回的表里每一行的真实长度（上面那个只是单行读取用的缓冲区大小）
_PROXY_CORE_RE = re.compile(
    r"(?:flclash|mihomo|clash|sing-?box|xray|v2ray|nekoray|nekobox|hiddify|shadowsocks|"
    r"ss-local|sslocal|ssrust|trojan|naiveproxy|tuic|hysteria|surge|qv2ray|karing|privoxy|3proxy|psiphon|lantern)"
    r"|^(?:ssr|tor|gost|brook|glider|naive)(?:[-_.\d]|$)",
    re.I,
)
_HOOK_PROXY_RE = re.compile(
    r"^(?:proxifier|proxycap|sockscap(?:64)?|sstap|netch|tun2socks|badvpn-tun2socks|hev-socks5-tunnel|"
    r"psiphon\d*|lantern|nthlink)(?:\.exe)?$",
    re.I,
)
_VIRT_HINT_RE = re.compile(
    r"wintun|tap-|tun|meta|clash|mihomo|flclash|wireguard|openvpn|sangfor|svpn|anyconnect|cisco|"
    r"fortinet|globalprotect|pangp|pulse|juniper|astrill|nordlynx|expressvpn|surfshark|proton|"
    r"mullvad|windscribe|cloudflare\s*warp|letsvpn|kuailian|sstap|netch|zerotier|tailscale|"
    r"sing-?box|v2ray|hiddify|nekobox|karing|vpn",
    re.I,
)
_PHYS_NIC_HINT_RE = re.compile(
    r"intel|realtek|mediatek|qualcomm|atheros|broadcom|killer|marvell|aquantia|asix|"
    r"rtl8\d+|r815\d*|i21\d|i225|i226|wi-?fi|wireless|wlan|802\.11|gigabit|\bgbe\b|pci-?e",
    re.I,
)
_ROUTE_CHECK_TARGETS = ("8.8.8.8", "1.1.1.1", "160.79.104.10", "104.18.32.7")
SERVICE_TARGETS = [
    ("Google", "G", "https://www.google.com/generate_204"),
    ("GitHub", "GH", "https://github.com/"),
    ("YouTube", "YT", "https://www.youtube.com/generate_204"),
    ("Cloudflare", "CF", "https://www.cloudflare.com/cdn-cgi/trace"),
]


def _if_counters(if_index: int) -> tuple[int, int, int] | None:
    """读取网卡 64 位累计收发字节：(InOctets, OutOctets, ReceiveLinkSpeed)。"""
    if IS_MAC:
        try:
            r = subprocess.run(["netstat", "-ibn"], capture_output=True, text=True, timeout=2.0)
            for ln in (r.stdout or "").splitlines()[1:]:
                cols = ln.split()
                if len(cols) >= 10 and cols[0].startswith("en") and "<Link#" in cols[2]:
                    rx, tx = int(cols[6]), int(cols[9])
                    if rx > 0 or tx > 0:
                        return rx, tx, 1000_000_000
        except Exception:
            pass
        return None
    if not AVAILABLE or not if_index or _iphlp is None:
        return None
    buf = ctypes.create_string_buffer(_IF_ROW2_SIZE)
    struct.pack_into("<I", buf, 8, if_index)
    try:
        if _iphlp.GetIfEntry2(buf) != 0:
            return None
    except Exception:
        return None
    rx_speed = struct.unpack_from("<Q", buf, 1200)[0]
    rx = struct.unpack_from("<Q", buf, 1208)[0]
    tx = struct.unpack_from("<Q", buf, 1280)[0]
    return rx, tx, rx_speed


def _if_name_desc(if_index: int) -> tuple[str, str]:
    """零进程开销（0.02ms）通过 GetIfEntry2 直接读取指定路由接口的实时名称与驱动描述。"""
    if IS_MAC:
        return ("en0", "macOS Network Adapter") if if_index else ("", "")
    if not AVAILABLE or not if_index or _iphlp is None:
        return "", ""
    buf = ctypes.create_string_buffer(_IF_ROW2_SIZE)
    struct.pack_into("<I", buf, 8, int(if_index))
    try:
        if _iphlp.GetIfEntry2(buf) != 0:
            return "", ""
        base = ctypes.addressof(buf)
        alias = ctypes.wstring_at(base + 28)
        desc = ctypes.wstring_at(base + 542)
        return alias.strip(), desc.strip()
    except Exception:
        return "", ""


def _net_signature():
    """电脑网络现状的指纹：在用的网卡、本机地址、默认路由、DNS。全部读系统接口，不开任何进程；读不到返回 None。"""
    if not IS_WIN or not AVAILABLE or _iphlp is None:
        return None
    try:
        out = [_best_if_index()]
        ptr = ctypes.c_void_p()
        if _iphlp.GetIfTable2(ctypes.byref(ptr)) != 0 or not ptr.value:
            return None
        try:
            cnt = struct.unpack("<I", ctypes.string_at(ptr.value, 4))[0]
            if cnt > 4096:
                return None
            raw = ctypes.string_at(ptr.value + 8, cnt * _IF_ROW2_LEN)  # 先整块复制，后面只在副本里解析
        finally:
            _iphlp.FreeMibTable(ptr)
        for o in range(0, len(raw), _IF_ROW2_LEN):
            if struct.unpack_from("<I", raw, o + 1156)[0] == 1:  # 只看已连通的网卡
                out.append((struct.unpack_from("<I", raw, o + 8)[0], raw[o + 28:o + 542].split(b"\0\0\0")[0], raw[o + 1060:o + 1068], raw[o + 1168:o + 1184]))
        for fn, row, pick in ((_iphlp.GetIpAddrTable, 24, (0, 1, 2)), (_iphlp.GetIpForwardTable, 56, (0, 3, 4, 9))):
            size = wt.DWORD(0)
            fn(None, ctypes.byref(size), 0)
            for _ in range(3):
                size.value += 4096
                buf = ctypes.create_string_buffer(size.value)
                rc = fn(buf, ctypes.byref(size), 0)
                if rc != 122:
                    break
            if rc == 232:
                continue
            if rc != 0:
                return None
            rows = []
            for i in range(struct.unpack_from("<I", buf, 0)[0]):
                v = struct.unpack_from("<%dI" % (row // 4), buf, 4 + i * row)
                if row == 24 or v[0] == 0:
                    rows.append(tuple(v[j] for j in pick))
            out.append(tuple(sorted(rows)))
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces") as k:
            for i in range(winreg.QueryInfoKey(k)[0]):
                with winreg.OpenKey(k, winreg.EnumKey(k, i)) as s:
                    for n in ("NameServer", "DhcpNameServer"):
                        try:
                            v = winreg.QueryValueEx(s, n)[0]
                        except OSError:
                            continue
                        if v:
                            out.append((i, n, str(v)))
        return tuple(out)
    except Exception:
        return None


def _best_if_index(dest: str = "8.8.8.8") -> int:
    if IS_MAC:
        return 1
    if not AVAILABLE or _iphlp is None:
        return 0
    idx = wt.DWORD(0)
    try:
        d = struct.unpack("<I", socket.inet_aton(dest))[0]
        if _iphlp.GetBestInterface(wt.DWORD(d), ctypes.byref(idx)) == 0:
            return int(idx.value)
    except Exception:
        pass
    return 0


def bundle_ca(path) -> None:
    """补齐 Windows 缺少的根证书。

    Windows 的根证书是用到时才下载的，新装的电脑只有二十多个；Python 不会触发下载，于是 GitHub 等网站报“证书无法验证”。
    平时完全使用系统的证书；只有因为缺根证书而失败时，才用随包附带的 Mozilla 根证书重新验证一次，并记住缺的那个。
    验证本身没有放宽：证书过期、域名不符、被抓包软件替换时仍然报错。
    """
    import http.client
    https, ctx_t, bad = http.client.HTTPSConnection, ssl.SSLContext, ssl.SSLCertVerificationError
    load0, wrap0, conn0 = ctx_t.load_default_certs, ctx_t.wrap_socket, https.connect
    roots: dict = {}
    st = {"full": 0.0, "stop": 0.0}

    def lacks(e) -> bool:
        return getattr(e, "verify_code", 0) in (2, 19, 20, 21)

    def full(ctx) -> None:
        ctx.load_verify_locations(cafile=str(path))
        ctx._gl_full = True

    def load(self, purpose=ssl.Purpose.SERVER_AUTH):
        load0(self, purpose)
        if purpose == ssl.Purpose.SERVER_AUTH:
            for der in list(roots.values()):
                self.load_verify_locations(cadata=der)
            if time.monotonic() < st["full"]:
                full(self)

    def wrap(self, *a, **k):
        try:
            s = wrap0(self, *a, **k)
        except bad as e:
            now = time.monotonic()
            if lacks(e) and getattr(self, "_gl_full", False):
                st["full"], st["stop"] = 0.0, now + 600          # 补齐后仍然不认，说明证书真的有问题
            elif lacks(e) and now > st["stop"]:
                st["full"] = now + 30                            # 直接用套接字的地方没法就地重连，下一次连接时补齐
            raise
        if getattr(self, "_gl_full", False):
            try:
                der = s._sslobj.get_verified_chain()[-1].public_bytes(2)
                roots[hash(der)] = der
                st["full"] = 0.0
            except Exception:
                pass
        return s

    def connect(self):
        try:
            return conn0(self)
        except bad as e:
            if not lacks(e) or getattr(self._context, "_gl_full", False):
                raise
        self.close()
        full(self._context)
        return conn0(self)

    ctx_t.load_default_certs, ctx_t.wrap_socket, https.connect = load, wrap, connect


def default_next_hop(dest: str = "8.8.8.8") -> str:
    """本机访问外网时实际交给哪个网关。直接问系统的路由表，不启动任何小程序；没有默认路由返回空。"""
    try:
        if IS_MAC:
            return _mac_next_hop()
        if not AVAILABLE or _iphlp is None:
            return ""
        row = (wt.DWORD * 14)()
        d = struct.unpack("<I", socket.inet_aton(dest))[0]
        if _iphlp.GetBestRoute(wt.DWORD(d), wt.DWORD(0), ctypes.byref(row)) != 0:
            return ""
        return socket.inet_ntoa(struct.pack("<I", row[3]))
    except Exception:
        return ""


def _mac_next_hop() -> str:
    """读 macOS 路由表里正在使用的 IPv4 默认网关；虚拟网卡接管时网关不是地址，返回它的网卡序号。"""
    libc = ctypes.CDLL(None, use_errno=True)
    mib = (ctypes.c_int * 6)(4, 17, 0, 2, 1, 0)      # CTL_NET, PF_ROUTE, 0, AF_INET, NET_RT_DUMP, 0
    n = ctypes.c_size_t(0)
    if libc.sysctl(mib, 6, None, ctypes.byref(n), None, ctypes.c_size_t(0)) != 0 or not n.value:
        return ""
    n.value += 8192
    buf = ctypes.create_string_buffer(n.value)
    if libc.sysctl(mib, 6, buf, ctypes.byref(n), None, ctypes.c_size_t(0)) != 0:
        return ""
    raw, o, half = buf.raw[: n.value], 0, {}
    while o + 92 <= len(raw):
        ln = struct.unpack_from("<H", raw, o)[0]
        if ln < 92:
            break
        idx, flags, addrs = struct.unpack_from("<H2xii", raw, o + 4)
        p, sa = o + 92, []
        for bit in range(8):
            if not addrs & (1 << bit):
                sa.append(b"")
                continue
            sl = raw[p] if p < o + ln else 0
            sa.append(raw[p: p + sl])
            p += ((sl + 3) & ~3) if sl else 4
        o += ln
        if not flags & 0x1 or flags & 0x1000000:     # 没启用；只对某一块网卡有效的次要路由
            continue
        dst, gw, mask = sa[0], sa[1], sa[2]
        net = (dst[4:8] + b"\0\0\0\0")[:4] if len(dst) > 4 else b"\0\0\0\0"
        bits = mask[4:8].rstrip(b"\0") if len(mask) > 4 else b""
        hop = socket.inet_ntoa(gw[4:8]) if len(gw) >= 8 and gw[1] == 2 else f"if{idx}"
        if net == b"\0\0\0\0" and not bits and not flags & 0x4:
            half.setdefault(0, hop)
        elif net == b"\0\0\0\0" and bits == b"\x80":
            half[1] = hop                             # 虚拟网卡常用 0/1 与 128/1 两条接管全部流量
    return half.get(1) or half.get(0) or ""


def _route_if_indices() -> list[int]:
    if not AVAILABLE:
        return []
    seen = []
    for dst in _ROUTE_CHECK_TARGETS:
        idx = _best_if_index(dst)
        if idx and idx not in seen:
            seen.append(idx)
    return seen


class _WINHTTP_PROXY_INFO(ctypes.Structure):
    _fields_ = [("dwAccessType", wt.DWORD), ("lpszProxy", ctypes.c_void_p), ("lpszProxyBypass", ctypes.c_void_p)]


try:
    _winhttp = ctypes.WinDLL("winhttp") if IS_WIN else None
except Exception:
    _winhttp = None


def _winhttp_proxy() -> dict:
    """零进程开销（0.01ms）读取 Windows WinHTTP 系统级代理（netsh winhttp set proxy）。"""
    if not IS_WIN or _winhttp is None:
        return {"enabled": False, "server": ""}
    pi = _WINHTTP_PROXY_INFO()
    try:
        if _winhttp.WinHttpGetDefaultProxyConfiguration(ctypes.byref(pi)):
            # 字段用 c_void_p：若声明成 LPWSTR，读出来是 Python 字符串，GlobalFree 会释放错内存
            srv = ctypes.wstring_at(pi.lpszProxy).strip() if pi.dwAccessType == 3 and pi.lpszProxy else ""
            if pi.lpszProxy:
                _k32.GlobalFree(pi.lpszProxy)
            if pi.lpszProxyBypass:
                _k32.GlobalFree(pi.lpszProxyBypass)
            if srv:
                return {"enabled": True, "server": srv}
    except Exception:
        pass
    return {"enabled": False, "server": ""}


_claude_cfg_cache = (0.0, {"enabled": False, "var": "", "server": ""})


def _claude_settings_proxy() -> dict:
    """检测 ~/.claude/settings.json 中残留的应用层代理配置（按 mtime 缓存，0 开销）。"""
    global _claude_cfg_cache
    try:
        p = os.path.join(os.path.expanduser("~"), ".claude", "settings.json")
        if not os.path.isfile(p):
            return {"enabled": False, "var": "", "server": ""}
        mt = os.stat(p).st_mtime
        if mt == _claude_cfg_cache[0]:
            return _claude_cfg_cache[1]
        with open(p, "r", encoding="utf-8", errors="replace") as fp:
            data = json.load(fp)
        env_d = data.get("env") if isinstance(data, dict) else None
        out = {"enabled": False, "var": "", "server": ""}
        if isinstance(env_d, dict):
            for k in ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "SOCKS_PROXY", "https_proxy", "http_proxy", "all_proxy", "socks_proxy"):
                v = str(env_d.get(k) or "").strip()
                if v:
                    out = {"enabled": True, "var": f"~/.claude/settings.json:{k}", "server": v}
                    break
        _claude_cfg_cache = (mt, out)
        return out
    except Exception:
        return {"enabled": False, "var": "", "server": ""}


def _mem_cpu_times():
    if IS_MAC:
        mem = (0, 0)
        try:
            tot = int(subprocess.run(["sysctl", "-n", "hw.memsize"], capture_output=True, text=True, timeout=1.5).stdout.strip() or "0")
            vs = subprocess.run(["vm_stat"], capture_output=True, text=True, timeout=1.5).stdout or ""
            ps_m = re.search(r"page size of (\d+) bytes", vs)
            ps = int(ps_m.group(1)) if ps_m else 4096
            free_p = 0
            for k in ("Pages free", "Pages speculative", "Pages inactive"):
                m = re.search(rf"{k}:\s+(\d+)", vs)
                if m:
                    free_p += int(m.group(1))
            if tot > 0:
                mem = (tot, max(0, tot - free_p * ps))
        except Exception:
            pass
        return mem, None
    ms = _MEMORYSTATUSEX()
    ms.dwLength = ctypes.sizeof(_MEMORYSTATUSEX)
    mem = (0, 0)
    try:
        if _k32.GlobalMemoryStatusEx(ctypes.byref(ms)):
            mem = (int(ms.ullTotalPhys), int(ms.ullTotalPhys - ms.ullAvailPhys))
    except Exception:
        pass
    idle, kern, user = wt.FILETIME(), wt.FILETIME(), wt.FILETIME()
    times = None
    try:
        if _k32.GetSystemTimes(ctypes.byref(idle), ctypes.byref(kern), ctypes.byref(user)):
            f = lambda t: (t.dwHighDateTime << 32) | t.dwLowDateTime  # noqa: E731
            times = (f(idle), f(kern), f(user))
    except Exception:
        pass
    return mem, times


def _parse_proxy_host_port(srv: str) -> tuple[str, int]:
    if not srv:
        return "", 0
    s = srv.strip()
    if "=" in s:  # http=127.0.0.1:7890;https=...;socks=127.0.0.1:1080
        parts = dict(p.split("=", 1) for p in s.split(";") if "=" in p)
        s = parts.get("https") or parts.get("http") or parts.get("socks") or next(iter(parts.values()), "")
    m = re.match(r"^(?:[\w+-]+://)?\[?([^\]/]+?)\]?:(\d+)", s.strip())
    if m:
        return m.group(1), int(m.group(2))
    return "", 0


def _system_proxy() -> dict:
    if IS_MAC:
        try:
            out = subprocess.run(["scutil", "--proxy"], capture_output=True, text=True, timeout=2.5).stdout or ""
            kv = {}
            for ln in out.splitlines():
                if ":" in ln:
                    k, v = ln.split(":", 1)
                    kv[k.strip()] = v.strip()
            pac = kv.get("ProxyAutoConfigURLString", "") if kv.get("ProxyAutoConfigEnable") == "1" else ""
            for ek, hk, pk in (("HTTPEnable", "HTTPProxy", "HTTPPort"), ("HTTPSEnable", "HTTPSProxy", "HTTPSPort"), ("SOCKSEnable", "SOCKSProxy", "SOCKSPort")):
                if kv.get(ek) == "1" and kv.get(hk):
                    h = kv[hk]
                    p = int(kv.get(pk) or 0)
                    return {"enabled": True, "server": f"{h}:{p}", "pac": pac, "port": p, "host": h, "scope": "macOS"}
            if pac:
                return {"enabled": False, "server": "", "pac": pac, "port": 0, "host": "", "scope": "macOS-PAC"}
        except Exception:
            pass
        return {"enabled": False, "server": "", "pac": "", "port": 0, "host": "", "scope": ""}
    if not IS_WIN:
        return {"enabled": False, "server": "", "pac": "", "port": 0, "host": "", "scope": ""}
    try:
        import winreg
        reg_candidates = (
            ("HKCU-Policy", winreg.HKEY_CURRENT_USER, r"Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings"),
            ("HKLM-Policy", winreg.HKEY_LOCAL_MACHINE, r"Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings"),
            ("HKCU", winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"),
            ("HKLM", winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"),
        )
        fallback_srv = ""
        for scope, root, sub in reg_candidates:
            try:
                with winreg.OpenKey(root, sub) as k:
                    def _q(n, d=None):
                        try:
                            return winreg.QueryValueEx(k, n)[0]
                        except OSError:
                            return d
                    en = bool(_q("ProxyEnable", 0))
                    srv = str(_q("ProxyServer", "") or "").strip()
                    pac = str(_q("AutoConfigURL", "") or "").strip()
                    if srv and not fallback_srv:
                        fallback_srv = srv
                    if (en and srv) or pac:
                        host, port = _parse_proxy_host_port(srv)
                        return {"enabled": en, "server": srv, "pac": pac, "port": port, "host": host, "scope": scope}
            except OSError:
                continue
        host, port = _parse_proxy_host_port(fallback_srv)
        return {"enabled": False, "server": fallback_srv, "pac": "", "port": port, "host": host, "scope": ""}
    except Exception:
        return {"enabled": False, "server": "", "pac": "", "port": 0, "host": "", "scope": ""}


def _env_proxy() -> dict:
    keys = ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "SOCKS_PROXY", "SOCKS5_PROXY",
            "https_proxy", "http_proxy", "all_proxy", "socks_proxy", "socks5_proxy")
    for k in keys:
        v = (os.environ.get(k) or "").strip()
        if v:
            return {"enabled": True, "var": k, "server": v}
    if IS_WIN:
        try:
            import winreg
            for root, sub in (
                (winreg.HKEY_CURRENT_USER, r"Environment"),
                (winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment"),
            ):
                try:
                    with winreg.OpenKey(root, sub) as rk:
                        for k in keys:
                            try:
                                v = str(winreg.QueryValueEx(rk, k)[0] or "").strip()
                                if v:
                                    return {"enabled": True, "var": k, "server": v}
                            except OSError:
                                pass
                except OSError:
                    pass
        except Exception:
            pass
    c_px = _claude_settings_proxy()
    if c_px.get("enabled"):
        return c_px
    return {"enabled": False, "var": "", "server": ""}


def _valid_pub_ipv4(s: str) -> str:
    try:
        ip = ipaddress.ip_address((s or "").strip())
        if ip.version == 4 and ip.is_global and not _is_fake_ip(str(ip)):
            return str(ip)
    except Exception:
        pass
    return ""


def _valid_pub_ipv6(s: str) -> str:
    try:
        ip = ipaddress.ip_address((s or "").strip())
        if ip.version == 6 and ip.is_global:
            return str(ip)
    except Exception:
        pass
    return ""


_PS_NET = r"""
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$rs = Get-NetRoute -DestinationPrefix 0.0.0.0/0 -EA SilentlyContinue | Where-Object { $_.NextHop -ne '0.0.0.0' } | Sort-Object { $_.RouteMetric + $_.InterfaceMetric }
$phys = @(Get-NetAdapter -Physical -EA SilentlyContinue | Where-Object Status -eq 'Up' | ForEach-Object { $_.ifIndex })
$r = $rs | Where-Object { $phys -contains $_.ifIndex } | Select-Object -First 1
if (-not $r) { $r = $rs | Select-Object -First 1 }
$i = $r.ifIndex
$a = Get-NetAdapter -InterfaceIndex $i -EA SilentlyContinue
[pscustomobject]@{ifIndex=$i; gw=$r.NextHop; name=$a.Name; desc=$a.InterfaceDescription; mac=$a.MacAddress; speed=$a.LinkSpeed; media=$a.PhysicalMediaType;
 ip=(Get-NetIPAddress -InterfaceIndex $i -AddressFamily IPv4 -EA SilentlyContinue | Select-Object -First 1).IPAddress;
 dns=@((Get-DnsClientServerAddress -InterfaceIndex $i -AddressFamily IPv4 -EA SilentlyContinue).ServerAddresses);
 profile=(Get-NetConnectionProfile -InterfaceIndex $i -EA SilentlyContinue).Name;
 phys=$phys;
 virt=@(Get-NetAdapter -EA SilentlyContinue | Where-Object { $_.Status -eq 'Up' -and $phys -notcontains $_.ifIndex } | ForEach-Object { [pscustomobject]@{n=$_.Name; d=$_.InterfaceDescription; i=$_.ifIndex} })
} | ConvertTo-Json -Compress -Depth 4
"""


class LocalSysProbe:
    """本机仪表盘数据：出口 IP（按系统代理设置实测）、网卡实时速率、服务延迟、内存 / CPU、代理与虚拟网卡状态。"""

    EXIT_INTERVAL = 25.0
    SVC_INTERVAL = 60.0
    NET_INTERVAL = 15.0

    def __init__(self, router_exit_provider=None):
        self._router_exit_provider = router_exit_provider
        self._lock = threading.Lock()
        self._closing = threading.Event()
        self._pool = ThreadPoolExecutor(max_workers=12, thread_name_prefix="local-http")
        self._hist = deque(maxlen=60)
        self._prev = None  # (t, rx, tx, ifidx)
        self._rate = (0.0, 0.0)
        self._totals = (0, 0)
        self._net = {}
        self._net_ts = 0.0
        self._net_busy = False
        self._net_sig = None      # 上次完整读取时的网络指纹
        self._net_full_ts = -1e9  # 上次完整读取的时刻
        self._net_settle = 0      # 网络刚变过：再完整读几次，等网络名称等信息稳定
        self._exit = {"state": "idle"}
        self._exit_ts = 0.0
        self._exit_busy = False
        self._exit_gen = 0
        self._src_hold = {}   # 探针源 -> 暂停到期时间（被限流冷却 / 节流）
        self._src_cache = {}  # 节流源的最近一次结果（用于归属地兜底）
        self._svc = [{"name": n, "abbr": a, "ms": None} for n, a, _ in SERVICE_TARGETS]
        self._svc_ts = 0.0
        self._svc_busy = False
        self._mem = (0, 0)
        self._cpu = 0.0
        self._cpu_prev = None
        self._best_if = 0
        self._started = time.time()

    def shutdown(self):
        """应用退出时取消排队的探测，等正在使用系统网络库的工作线程退出。"""
        self._closing.set()
        self._pool.shutdown(wait=True, cancel_futures=True)

    # ---------------------------------------------------- 周期任务（由监测线程驱动）
    def tick(self, active: bool):
        if self._closing.is_set():
            return
        now = time.time()
        mem, times = _mem_cpu_times()
        self._mem = mem
        if times and self._cpu_prev:
            di = times[0] - self._cpu_prev[0]
            dt = (times[1] - self._cpu_prev[1]) + (times[2] - self._cpu_prev[2])
            if dt > 0:
                self._cpu = max(0.0, min(100.0, 100.0 * (1 - di / dt)))
        if times:
            self._cpu_prev = times
        self._best_if = _best_if_index()
        ifidx = int(self._net.get("ifIndex") or 0) or self._best_if
        c = _if_counters(ifidx)
        if c:
            rx, tx, _sp = c
            p = self._prev
            if p and p[3] == ifidx and now > p[0]:
                d = max(0.1, now - p[0])
                self._rate = (max(0, rx - p[1]) / d, max(0, tx - p[2]) / d)
                self._hist.append(self._rate)
            self._prev = (now, rx, tx, ifidx)
            self._totals = (rx, tx)
        if not self._net_busy and now - self._net_ts >= (10.0 if active else self.NET_INTERVAL):
            self._net_busy = True
            threading.Thread(target=self._refresh_net, name="local-net-refresh", daemon=True).start()
        if not self._exit_busy and now - self._exit_ts >= (18.0 if active else self.EXIT_INTERVAL):
            self.recheck(svc=False)
        if active and not self._svc_busy and now - self._svc_ts >= self.SVC_INTERVAL:
            self._svc_busy = True
            threading.Thread(target=self._probe_services, name="local-svc-probe", daemon=True).start()

    def recheck(self, svc: bool = True, invalidate: bool = False):
        if self._closing.is_set():
            return
        should_start = False
        gen = 0
        with self._lock:
            if invalidate:
                self._exit_gen += 1
                self._exit = {"state": "checking", "ip": "", "probe_ips": [], "split_mismatch": False, "ts": time.time()}
                self._exit_ts = 0.0
            if not self._exit_busy:
                self._exit_busy = True
                self._exit = dict(self._exit, state="checking")
                gen = self._exit_gen
                should_start = True
        if should_start:
            threading.Thread(target=self._probe_exit, args=(gen,), name="local-exit-probe", daemon=True).start()
        if svc and not self._svc_busy:
            self._svc_busy = True
            threading.Thread(target=self._probe_services, name="local-svc-probe", daemon=True).start()

    def _refresh_net(self):
        try:
            if IS_MAC:
                rt = subprocess.run(["route", "-n", "get", "default"], capture_output=True, text=True, timeout=3).stdout or ""
                gw_m = re.search(r"gateway:\s*(\S+)", rt)
                if_m = re.search(r"interface:\s*(\S+)", rt)
                gw = gw_m.group(1) if gw_m else ""
                ifname = if_m.group(1) if if_m else "en0"
                ifc = subprocess.run(["ifconfig"], capture_output=True, text=True, timeout=3).stdout or ""
                ip_addr, mac_addr = "", ""
                virt_list = []
                cur_if = ""
                cur_v4 = ""
                for ln in ifc.splitlines():
                    if ln and not ln[0].isspace() and ":" in ln:
                        if cur_if.startswith(("utun", "tun", "ppp", "tap")) and cur_v4:
                            virt_list.append({"n": cur_if, "d": f"macOS Tunnel ({cur_if})", "i": 99})
                        cur_if = ln.split(":", 1)[0].strip()
                        cur_v4 = ""
                    else:
                        m4 = re.search(r"\binet\s+(\d+\.\d+\.\d+\.\d+)\b", ln)
                        if m4:
                            cur_v4 = m4.group(1)
                            if cur_if == ifname and not ip_addr:
                                ip_addr = cur_v4
                        mm = re.search(r"\bether\s+([0-9a-f:]{17})\b", ln, re.I)
                        if mm and cur_if == ifname:
                            mac_addr = mm.group(1)
                if cur_if.startswith(("utun", "tun", "ppp", "tap")) and cur_v4:
                    virt_list.append({"n": cur_if, "d": f"macOS Tunnel ({cur_if})", "i": 99})
                dns_out = subprocess.run(["scutil", "--dns"], capture_output=True, text=True, timeout=3).stdout or ""
                dns_ips = []
                for dm in re.finditer(r"nameserver\[\d+\]\s*:\s*(\S+)", dns_out):
                    dip = dm.group(1)
                    if dip not in dns_ips:
                        dns_ips.append(dip)
                data = {
                    "ifIndex": 1, "gw": gw, "name": ifname, "desc": f"macOS {ifname}",
                    "mac": mac_addr, "speed": "1 Gbps", "media": "Ethernet/Wi-Fi",
                    "ip": ip_addr, "dns": dns_ips[:4], "profile": ifname,
                    "phys": [1], "virt": virt_list,
                }
                with self._lock:
                    self._net = data
                return
            # 网络没变就沿用上次结果：不反复开 PowerShell，省电，也不给系统堆积进程
            sig = _net_signature()
            if sig is not None and sig != self._net_sig:
                self._net_sig, self._net_settle = sig, 3
            if sig is not None and self._net_settle <= 0 and time.monotonic() - self._net_full_ts < 900.0:
                return
            r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", _PS_NET],
                               capture_output=True, timeout=25, creationflags=0x08000000)
            txt = r.stdout.decode("utf-8", "replace").strip()
            data = json.loads(txt[txt.find("{"):]) if "{" in txt else {}
            if isinstance(data.get("dns"), str):
                data["dns"] = [data["dns"]]
            if isinstance(data.get("virt"), dict):
                data["virt"] = [data["virt"]]
            if isinstance(data.get("phys"), int):
                data["phys"] = [data["phys"]]
            with self._lock:
                self._net = data or self._net
            self._net_full_ts = time.monotonic()
            self._net_settle = max(0, self._net_settle - 1)
        except Exception:
            pass
        finally:
            self._net_ts = time.time()
            self._net_busy = False

    @staticmethod
    def _fetch(url: str, timeout: float = 6.5, want_body: bool = True):
        sp = _system_proxy()
        wp = _winhttp_proxy()
        ep = _env_proxy()
        proxies = {}
        if sp.get("enabled") and sp.get("host") and sp.get("port"):
            px_url = f"http://{sp['host']}:{sp['port']}"
            proxies = {"http": px_url, "https": px_url}
        elif wp.get("enabled") and wp.get("server"):
            wh, wport = _parse_proxy_host_port(wp["server"])
            if wh and wport:
                px_url = f"http://{wh}:{wport}"
                proxies = {"http": px_url, "https": px_url}
        elif ep.get("enabled") and ep.get("server"):
            sv = ep["server"] if "://" in ep["server"] else f"http://{ep['server']}"
            proxies = {"http": sv, "https": sv}
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler(proxies),
            urllib.request.HTTPSHandler(context=ssl.create_default_context()),
        )
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 GuardlineStatus", "Accept": "*/*"})
        t0 = time.perf_counter()
        with opener.open(req, timeout=timeout) as resp:
            first = time.perf_counter()
            body = resp.read(65536) if want_body else b""
            return resp.status, body, int((first - t0) * 1000)

    def _probe_exit(self, gen: int = -1):
        try:
            self._probe_exit_impl(gen)
        except Exception:
            with self._lock:
                self._exit_busy = False

    def _probe_exit_impl(self, gen: int = -1):
        srcs = {
            "ipapi": "http://ip-api.com/json/?fields=status,query,country,countryCode,regionName,city,isp,org,as,mobile,proxy,hosting&lang=zh-CN",
            "ipinfo": "https://ipinfo.io/json",
            "ipify": "https://api.ipify.org?format=json",
            "aws": "https://checkip.amazonaws.com",
            "cf": "https://www.cloudflare.com/cdn-cgi/trace",
            "claude": "https://claude.ai/cdn-cgi/trace",
            "ifconfig": "https://ifconfig.me/ip",
        }

        # 免费额度较紧的源：限制调用频率（ipinfo 免费约 1000 次/天，18s 一轮会被 429）
        throttle = {"ipinfo": 300.0}
        now_w = time.time()
        with self._lock:
            held = {n: until for n, until in self._src_hold.items() if until > now_w}
            self._src_hold = dict(held)
        skipped = {n: ("cooldown" if n not in throttle or held[n] - now_w > throttle[n] else "throttle")
                   for n in srcs if n in held}
        srcs = {n: u for n, u in srcs.items() if n not in held}

        def one(name, url, to_sec=4.2):
            try:
                st, body, ms = self._fetch(url, timeout=to_sec)
                txt = body.decode("utf-8", "replace")
                if name in ("cf", "claude"):
                    m = re.search(r"^ip=(\S+)", txt, re.M)
                    cand = _valid_pub_ipv4(m.group(1)) if m else ""
                    return name, {"ip": cand, "ms": ms}
                if name in ("ifconfig", "aws"):
                    return name, {"ip": _valid_pub_ipv4(txt.strip()), "ms": ms}
                d = json.loads(txt)
                d["ms"] = ms
                d["ip"] = _valid_pub_ipv4(str(d.get("query") or d.get("ip") or ""))
                return name, d
            except urllib.error.HTTPError as e:
                return name, {"ip": "", "err": f"HTTP {e.code}", "code": e.code}
            except Exception as e:
                return name, {"ip": "", "err": type(e).__name__}

        def v6():
            try:
                _st, body, ms = self._fetch("https://api6.ipify.org", timeout=2.2)
                return _valid_pub_ipv6(body.decode("utf-8", "replace").strip())
            except Exception:
                return ""

        def run_batch(max_wait: float, per_req_to: float):
            fut_map = {n: self._pool.submit(one, n, u, per_req_to) for n, u in srcs.items()}
            t0 = time.monotonic()
            quorum_at = 0.0
            while True:
                now_m = time.monotonic()
                elapsed = now_m - t0
                if all(f.done() for f in fut_map.values()) or elapsed >= max_wait:
                    break
                got_ips = 0
                for fn, ff in fut_map.items():
                    if ff.done():
                        try:
                            _, fd = ff.result(timeout=0)
                            if fd.get("ip"):
                                got_ips += 1
                        except Exception:
                            pass
                fc, fcf = fut_map.get("claude"), fut_map.get("cf")
                claude_ready = (fc is None or fc.done()) or (elapsed >= 2.2 and (fcf is None or fcf.done()))
                geo_ready = any(fut_map[g].done() for g in ("ipapi", "ipinfo") if g in fut_map) or not any(g in fut_map for g in ("ipapi", "ipinfo"))
                if claude_ready and got_ips >= 3:
                    if quorum_at <= 0.0:
                        quorum_at = now_m
                    if geo_ready and (now_m - quorum_at) >= 0.25:
                        break
                    if (now_m - quorum_at) >= 0.85:
                        break
                if self._closing.wait(0.08):
                    break
            batch_res = {}
            for fn, ff in fut_map.items():
                if ff.done():
                    try:
                        _, fd = ff.result(timeout=0)
                        batch_res[fn] = fd
                    except Exception:
                        pass
            return batch_res, fut_map

        f6 = self._pool.submit(v6)
        res, futs = run_batch(max_wait=4.6, per_req_to=4.2)
        ips = [d.get("ip") for d in res.values() if d.get("ip")]
        if not ips:
            # Wi-Fi 瞬时重连/漫游（约 1s）可能导致首批探测全超时：短暂等待后快速重试一次再判定 fail
            if self._closing.wait(0.8):
                return
            res, futs = run_batch(max_wait=3.2, per_req_to=2.8)
            ips = [d.get("ip") for d in res.values() if d.get("ip")]
        # 限流（429/403）的源进入冷却；节流源成功后按间隔暂停，并缓存结果
        now_w = time.time()
        with self._lock:
            for n, d in res.items():
                if d.get("code") in (429, 403):
                    self._src_hold[n] = now_w + 900.0
                elif n in throttle and d.get("ip"):
                    self._src_hold[n] = now_w + throttle[n]
                    self._src_cache[n] = d
        ii_cached = self._src_cache.get("ipinfo") or {} if "ipinfo" in skipped else {}
        ipv6 = ""
        if f6.done():
            try:
                ipv6 = f6.result(timeout=0)
            except Exception:
                ipv6 = ""
        else:
            try:
                ipv6 = f6.result(timeout=0.5)
            except Exception:
                ipv6 = ""
        uniq_ips = sorted(set(ips))
        best = max(uniq_ips, key=ips.count) if uniq_ips else ""
        probes = {}
        for n in list(srcs) + list(skipped):
            if n in skipped:
                probes[n] = {"st": skipped[n]}
            elif n in res:
                d = res[n]
                if d.get("ip"):
                    probes[n] = {"st": "ok" if d["ip"] == best else "diff", "ip": d["ip"], "ms": d.get("ms", 0)}
                else:
                    probes[n] = {"st": "fail", "err": d.get("err") or "无效响应"}
            else:
                probes[n] = {"st": "pending"}
        claude_ip = str((res.get("claude") or {}).get("ip") or "")
        ia, ii = res.get("ipapi") or {}, res.get("ipinfo") or ii_cached or {}
        geo_ok = ia.get("status") == "success" and ia.get("ip") == best
        router_exit = ""
        if self._router_exit_provider:
            try:
                router_exit = self._router_exit_provider() or ""
            except Exception:
                router_exit = ""
        out = {
            "state": "ok" if best else "fail",
            "ip": best,
            "claude_ip": claude_ip,
            "probe_ips": uniq_ips,
            "split_mismatch": len(uniq_ips) > 1,
            "agree": ips.count(best) if best else 0,
            "total": len(ips),  # 只统计真正返回了 IP 的源；失败/未返回/跳过的单独列出
            "probes": probes,
            "failed": [n for n, p in probes.items() if p["st"] == "fail"],
            "pending": [n for n, p in probes.items() if p["st"] == "pending"],
            "skipped": [n for n, p in probes.items() if p["st"] in ("cooldown", "throttle")],
            "diff": [n for n, p in probes.items() if p["st"] == "diff"],
            "cc": ((ia.get("countryCode") if geo_ok else "") or (ii.get("country") if ii.get("ip") == best else "") or "").upper(),
            "country": ia.get("country", "") if geo_ok else "",
            "region": (ia.get("regionName") if geo_ok else "") or (ii.get("region", "") if ii.get("ip") == best else ""),
            "city": (ia.get("city") if geo_ok else "") or (ii.get("city", "") if ii.get("ip") == best else ""),
            "isp": (ia.get("isp") if geo_ok else "") or "",
            "org": (ia.get("org") if geo_ok else "") or (ii.get("org", "") if ii.get("ip") == best else ""),
            "asn": (ia.get("as") if geo_ok else "") or "",
            "hosting": bool(ia.get("hosting")) if geo_ok else None,
            "mobile": bool(ia.get("mobile")) if geo_ok else None,
            "proxy_flag": bool(ia.get("proxy")) if geo_ok else None,
            "ms": min((d.get("ms") for d in res.values() if d.get("ms")), default=0),
            "ipv6": ipv6,
            "router_exit": router_exit,
            "match_router": (best == router_exit and (not claude_ip or claude_ip == router_exit)) if (best and router_exit) else None,
            "proxy": _system_proxy(),
            "winhttp_proxy": _winhttp_proxy(),
            "env_proxy": _env_proxy(),
            "ts": time.time(),
        }
        rerun_gen = None
        with self._lock:
            if gen >= 0 and gen != self._exit_gen:
                self._exit = {"state": "checking", "ip": "", "probe_ips": [], "split_mismatch": False, "ts": time.time()}
                rerun_gen = self._exit_gen
            else:
                self._exit = out
                self._exit_ts = time.time()
                self._exit_busy = False
        if self._closing.is_set():
            return
        if rerun_gen is not None:
            threading.Thread(target=self._probe_exit, args=(rerun_gen,), name="local-exit-probe", daemon=True).start()
            return
        # 凑够法定数提前出结果后，慢源的结果晚到时再补进当前结果（不再被算成不一致）
        for n, ff in futs.items():
            if out["probes"].get(n, {}).get("st") == "pending":
                ff.add_done_callback(lambda f, n=n: self._merge_late(out, n, f))

    def _merge_late(self, out: dict, name: str, fut):
        try:
            _, d = fut.result(timeout=0)
        except Exception as e:
            d = {"ip": "", "err": type(e).__name__}
        with self._lock:
            if self._exit.get("ts") != out.get("ts"):
                return  # 已经有更新一轮的结果
            cur = self._exit
            new = dict(cur)
            probes = dict(new.get("probes") or {})
            ip = d.get("ip") or ""
            if d.get("code") in (429, 403):
                self._src_hold[name] = time.time() + 900.0
            if ip:
                probes[name] = {"st": "ok" if ip == new.get("ip") else "diff", "ip": ip, "ms": d.get("ms", 0), "late": True}
                new["total"] = int(new.get("total") or 0) + 1
                if ip == new.get("ip"):
                    new["agree"] = int(new.get("agree") or 0) + 1
                else:
                    new["probe_ips"] = sorted(set(list(new.get("probe_ips") or []) + [ip]))
                    new["split_mismatch"] = len(new["probe_ips"]) > 1
            else:
                probes[name] = {"st": "fail", "err": d.get("err") or "无效响应"}
            new["probes"] = probes
            for k, sts in (("failed", ("fail",)), ("pending", ("pending",)), ("skipped", ("cooldown", "throttle")), ("diff", ("diff",))):
                new[k] = [n for n, p in probes.items() if p["st"] in sts]
            self._exit = new

    def _probe_services(self):
        def one(item):
            name, abbr, url = item
            best = None
            for _ in range(2):
                if self._closing.is_set():
                    break
                try:
                    _st, _b, ms = self._fetch(url, timeout=6.0, want_body=False)
                    best = ms if best is None else min(best, ms)
                except urllib.error.HTTPError as e:  # 4xx 也说明链路是通的
                    best = best if e.code >= 500 else (best or 1)
                except Exception:
                    pass
            return {"name": name, "abbr": abbr, "ms": best if best is not None else 0}

        try:
            out = list(self._pool.map(one, SERVICE_TARGETS, timeout=20))
        except Exception:
            out = self._svc
        with self._lock:
            self._svc = out
        self._svc_ts = time.time()
        self._svc_busy = False

    # ---------------------------------------------------- 输出
    def snapshot(self, listen_procs: dict[int, str], all_procs: list[str] | None = None,
                 ignore_core_ports: set[int] | None = None) -> dict:
        with self._lock:
            net = dict(self._net)
            ex = dict(self._exit)
            svc = list(self._svc)
        proxy = _system_proxy()
        winhttp_px = _winhttp_proxy()
        core = listen_procs.get(proxy["port"], "") if proxy["port"] else ""
        _ign_ports = ignore_core_ports or set()
        local_cores = sorted({
            f"{n} (:{lp})" if lp else n
            for lp, n in listen_procs.items()
            if lp not in _ign_ports
            and _PROXY_CORE_RE.search(n or "")
            and not re.search(r"helper|service|updater|install", n or "", re.I)
        })
        hook_procs = sorted({
            n for n in (all_procs or [])
            if _HOOK_PROXY_RE.search(n or "")
        })
        virt = []
        virt_all_ids = set()
        for v in net.get("virt") or []:
            if v.get("i"):
                try:
                    virt_all_ids.add(int(v.get("i")))
                except Exception:
                    pass
            d = f'{v.get("n", "")} {v.get("d", "")}'
            if _VIRT_HINT_RE.search(d) and "hyper-v" not in d.lower() and "vethernet" not in d.lower():
                virt.append({"name": v.get("n", ""), "desc": v.get("d", ""), "idx": v.get("i", 0)})
        phys = net.get("phys") or []
        route_ifs = _route_if_indices()
        if self._best_if and self._best_if not in route_ifs:
            route_ifs.insert(0, self._best_if)
        hijack_if = 0
        hijack_alias, hijack_desc = "", ""
        for rif in route_ifs:
            ralias, rdesc = _if_name_desc(rif)
            rhint = f"{ralias} {rdesc}".strip()
            rhint_low = rhint.lower()
            if (
                "hyper-v" in rhint_low
                or "vethernet" in rhint_low
                or "vmware virtual ethernet" in rhint_low
                or "virtualbox host-only" in rhint_low
            ):
                continue
            is_virt = bool(rif and rhint and _VIRT_HINT_RE.search(rhint))
            is_unlisted_virt = bool(
                rif
                and phys
                and rif not in phys
                and rif in virt_all_ids
                and not (rhint and _PHYS_NIC_HINT_RE.search(rhint))
            )
            if is_virt or is_unlisted_virt:
                hijack_if = rif
                hijack_alias, hijack_desc = ralias, rdesc
                break
        tun_default = bool(hijack_if)
        tun_dev = next((v for v in virt if v["idx"] == hijack_if), None) if tun_default else None
        if tun_default and not tun_dev:
            tun_dev = {"name": hijack_alias or f"接口 {hijack_if}", "desc": hijack_desc, "idx": hijack_if}
            if hijack_desc and _VIRT_HINT_RE.search(f"{hijack_alias} {hijack_desc}"):
                virt.append(tun_dev)
        proxy_active = bool(proxy["enabled"] and proxy["port"] and (proxy["host"] in ("127.0.0.1", "localhost", "::1", "") and core))
        path = "tun" if tun_default else ("proxy" if proxy_active else "router")
        mem_total, mem_used = self._mem
        hist = list(self._hist)
        if IS_MAC:
            uptime = _mac_uptime()
        else:
            try:
                uptime = int(_k32.GetTickCount64() / 1000)
            except Exception:
                uptime = 0
        return {
            "net": net, "exit": ex, "svc": svc,
            "speed": {"down": self._rate[0], "up": self._rate[1],
                      "peak_down": max((h[0] for h in hist), default=0), "peak_up": max((h[1] for h in hist), default=0),
                      "total_down": self._totals[0], "total_up": self._totals[1],
                      "hist": [[round(a), round(b)] for a, b in hist]},
            "proxy": {**proxy, "core": core, "active": proxy_active, "local_cores": local_cores, "hook_procs": hook_procs},
            "winhttp_proxy": winhttp_px,
            "tun": {"active": tun_default, "dev": tun_dev, "list": virt},
            "path": path,
            "mem": {"total": mem_total, "used": mem_used}, "cpu": round(self._cpu, 1),
            "uptime": uptime, "os": (f"macOS {platform.mac_ver()[0] or platform.release()}" if IS_MAC else f"Windows {platform.release()}"), "best_if": hijack_if or self._best_if,
        }


# ------------------------------------------------------------------ 监测引擎
class LocalNetMonitor:
    """后台线程周期采样本机连接表与 DNS 缓存，维护「实时连接 / 最近请求 / DNS 查询」三张表。"""

    MAX_RECENT = 800
    MAX_DNS = 800

    def __init__(self, router_conns_provider=None, base_ips_provider=None, gateway_provider=None,
                 router_exit_provider=None):
        self._router_conns_provider = router_conns_provider
        self._base_ips_provider = base_ips_provider
        self._gateway_provider = gateway_provider
        self._sys = LocalSysProbe(router_exit_provider)
        self._listen_procs: dict[int, str] = {}
        self._internal_core_ports: set[int] = set()
        self._internal_cage_pids: dict[int, bool] = {}
        self._lock = threading.Lock()
        self._live: dict[str, dict] = {}
        self._recent: deque = deque(maxlen=self.MAX_RECENT)
        self._dns: dict[str, dict] = {}
        self._ip2host: dict[str, str] = {}
        self._pnames: dict[int, str] = {}
        self._ppaths: dict[int, tuple[str, str]] = {}
        self._my_ips: set[str] = set()
        self._include_loopback = False
        self._active_until = 0.0
        self._last_dns = 0.0
        self._router_linked = False
        self._ticks = 0
        self._err = ""
        self._seq = 0
        self._thread = None
        self._stop = threading.Event()

    # ---------------------------------------------------- 生命周期
    def start(self):
        if not AVAILABLE or self._sys._closing.is_set() or (self._thread and self._thread.is_alive()):
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="local-net-monitor", daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()

    def shutdown(self):
        # stop 仅暂停采样，可再次 start。最终退出还必须等 HTTP 线程停止，
        # 否则 macOS 可能在这些线程仍在加载证书时卸载网络库。
        self.stop()
        self._sys.shutdown()

    def touch(self):
        """界面正在查看本机数据：切换到高频采样。"""
        self._active_until = time.monotonic() + 20.0

    @property
    def live_count(self) -> int:
        return len(self._live)

    def _loop(self):
        while not self._stop.is_set():
            active = time.monotonic() < self._active_until
            try:
                self._tick(dns_interval=4.0 if active else 15.0)
                self._err = ""
            except Exception as e:  # 采集异常不影响主程序
                self._err = repr(e)
            try:
                self._sys.tick(active)
            except Exception:
                pass
            self._stop.wait(1.0 if active else 5.0)

    def recheck(self):
        self.touch()
        self._sys.recheck(svc=True)

    def recheck_exit_now(self, invalidate: bool = False):
        if self._sys._closing.is_set():
            return
        self._sys.recheck(svc=False, invalidate=invalidate)
        if not self._sys._net_busy:
            self._sys._net_busy = True
            threading.Thread(target=self._sys._refresh_net, name="local-net-refresh", daemon=True).start()

    def guard_probe_state(self) -> dict:
        sys_snap = self._sys.snapshot(
            dict(self._listen_procs),
            list(self._pnames.values()),
            ignore_core_ports=set(self._internal_core_ports),
        )
        return {
            "proxy": sys_snap.get("proxy") or _system_proxy(),
            "winhttp_proxy": sys_snap.get("winhttp_proxy") or _winhttp_proxy(),
            "env_proxy": _env_proxy(),
            "tun": sys_snap.get("tun") or {"active": False, "dev": None, "list": []},
            "exit": sys_snap.get("exit") or {"state": "idle"},
            "best_if": sys_snap.get("best_if") or 0,
        }

    # ---------------------------------------------------- 选项
    def set_include_loopback(self, v: bool):
        with self._lock:
            self._include_loopback = bool(v)
            if not v:
                self._live = {k: e for k, e in self._live.items() if not e["lo"]}
                self._recent = deque((e for e in self._recent if not e["lo"]), maxlen=self.MAX_RECENT)

    def clear_history(self):
        with self._lock:
            self._recent = deque((e for e in self._recent if e["alive"]), maxlen=self.MAX_RECENT)
            self._dns = {k: d for k, d in self._dns.items() if d.get("in_cache")}

    # ---------------------------------------------------- 采样
    def _proc_name(self, pid: int) -> str:
        n = self._pnames.get(pid)
        if n is None:
            self._pnames = process_names()
            n = self._pnames.get(pid) or f"PID {pid}"
            self._pnames.setdefault(pid, n)
        return n

    def _router_index(self, my_ips: set[str]):
        tcp, udp = {}, {}
        conns = []
        if self._router_conns_provider:
            try:
                conns = list(self._router_conns_provider() or [])
            except Exception:
                conns = []
        self._router_linked = self._router_conns_provider is not None and conns is not None and bool(conns)
        for c in conns:
            md = c.get("metadata") or {}
            if md.get("sourceIP") not in my_ips:
                continue
            try:
                sp = int(md.get("sourcePort") or 0)
            except Exception:
                continue
            if not sp:
                continue
            (udp if str(md.get("network", "")).lower() == "udp" else tcp)[sp] = c
        return tcp, udp, bool(conns)

    def _apply_router(self, e: dict, c: dict | None):
        if not c:
            if e.get("cid"):
                e["matched"] = False  # 路由器侧会话已结束，保留最后一次的规则/出口信息
            return
        md = c.get("metadata") or {}
        chains = c.get("chains") or []
        e["cid"] = c.get("id", "")
        e["matched"] = True
        e["rule"] = c.get("rule", "")
        e["payload"] = c.get("rulePayload", "")
        e["node"] = chains[0] if chains else ""
        e["chain"] = list(reversed(chains))
        e["down"] = int(c.get("download", 0) or 0)
        e["up"] = int(c.get("upload", 0) or 0)
        e["ds"] = float(c.get("_ds", 0) or 0)
        e["us"] = float(c.get("_us", 0) or 0)
        rh = md.get("host") or md.get("sniffHost") or ""
        if rh:
            e["host"] = rh
            e["host_src"] = "router"
            if _is_fake_ip(e["raddr"]):
                # Fake-IP 模式下本机 DNS 缓存 TTL 极短，借路由器会话学习「假 IP → 域名」映射
                self._ip2host[e["raddr"]] = rh
        if not e.get("dst_ip"):
            e["dst_ip"] = md.get("remoteDestination") or md.get("destinationIP") or ""

    def _new_entry(self, key, proto, laddr, lport, raddr, rport, pid, now, lo, inbound=False):
        e = {"id": key, "proto": proto, "laddr": laddr, "lport": lport, "raddr": raddr, "rport": rport,
             "pid": pid, "proc": self._proc_name(pid), "state": "", "first": now, "last": now, "end": 0.0,
             "alive": True, "lo": lo, "inbound": inbound, "host": "", "host_src": "", "dst_ip": raddr,
             "cid": "", "matched": False, "rule": "", "payload": "", "node": "", "chain": [],
             "down": 0, "up": 0, "ds": 0.0, "us": 0.0}
        self._recent.append(e)
        return e

    def _is_internal_sandbox_core(self, pid: int, pname: str) -> bool:
        if pid <= 0 or not _PROXY_CORE_RE.search(pname or ""):
            return False
        cached = self._internal_cage_pids.get(pid)
        if cached is not None:
            return cached
        img = (process_path(pid) or "").replace("/", "\\").lower()
        is_internal = bool(
            img and (
                "\\engines\\claude_cage\\" in img
                or "\\claude-cage\\resources\\mihomo" in img
                or "\\programs\\cage\\resources\\mihomo" in img
            )
        )
        self._internal_cage_pids[pid] = is_internal
        return is_internal

    def _tick(self, dns_interval: float = 5.0):
        now = time.time()
        self._pnames = process_names()
        if len(self._internal_cage_pids) > 64:
            self._internal_cage_pids = {k: v for k, v in self._internal_cage_pids.items() if k in self._pnames}
        if now - self._last_dns >= dns_interval:
            self._last_dns = now
            self._refresh_dns(now)

        rows = tcp_rows()
        uports = udp_ports()
        my_ips = set()
        listen = set()
        listen_procs: dict[int, str] = {}
        internal_ports: set[int] = set()
        non_lo_ports: set[int] = set()
        for st, la, lp, _ra, _rp, pid in rows:
            if st == 2:
                listen.add(lp)
                pname = self._proc_name(pid)
                listen_procs[lp] = pname
                if la.startswith("127.") or la == "::1":
                    if self._is_internal_sandbox_core(pid, pname):
                        internal_ports.add(lp)
                else:
                    non_lo_ports.add(lp)
            if not _is_loopback(la):
                my_ips.add(la)
        self._listen_procs = listen_procs
        self._internal_core_ports = internal_ports - non_lo_ports
        if self._base_ips_provider:
            try:
                my_ips |= set(self._base_ips_provider() or [])
            except Exception:
                pass
        r_tcp, r_udp, has_router = self._router_index(my_ips)

        with self._lock:
            self._my_ips = my_ips
            inc_lo = self._include_loopback
            seen = set()
            used_cids = set()
            for st, la, lp, ra, rp, pid in rows:
                if st in _SKIP_STATES or ra in ("0.0.0.0", "::", ""):
                    continue
                lo = _is_loopback(ra)
                if lo and not inc_lo:
                    continue
                key = f"t|{la}|{lp}|{ra}|{rp}"
                e = self._live.get(key)
                if e is None:
                    e = self._new_entry(key, "tcp", la, lp, ra, rp, pid, now, lo, inbound=lp in listen)
                    self._live[key] = e
                elif e["pid"] != pid:
                    e["pid"], e["proc"] = pid, self._proc_name(pid)
                e["state"] = TCP_STATE.get(st, str(st))
                e["last"] = now
                if not lo:
                    rc = r_tcp.get(lp)
                    self._apply_router(e, rc)
                    if rc:
                        used_cids.add(rc.get("id"))
                if not e["host"] or e["host_src"] == "dns":
                    h = self._ip2host.get(ra)
                    if h:
                        e["host"], e["host_src"] = h, "dns"
                seen.add(key)

            # 路由器侧看得到、本机 TCP 表里没有的会话（主要是 UDP / QUIC / DNS），按源端口回查本机进程；
            # 本机套接字已关闭（路由器内核还在等超时）的残留会话不算本机实时连接，直接忽略
            tcp_port_pid = {}
            for _st, _la, lp, _ra, _rp, pid in rows:
                if pid > 0:
                    tcp_port_pid.setdefault(lp, pid)
            for table, proto in ((r_udp, "udp"), (r_tcp, "tcp")):
                for sp, c in table.items():
                    cid = c.get("id", "")
                    if cid in used_cids:
                        continue
                    md = c.get("metadata") or {}
                    key = f"r|{cid}"
                    e = self._live.get(key)
                    if e is None:
                        pid = (uports if proto == "udp" else tcp_port_pid).get(sp, -1)
                        if pid < 0:
                            continue
                        dip = md.get("destinationIP") or md.get("remoteDestination") or ""
                        try:
                            dport = int(md.get("destinationPort") or 0)
                        except Exception:
                            dport = 0
                        e = self._new_entry(key, proto, md.get("sourceIP", ""), sp, dip, dport,
                                            pid, now, False)
                        self._live[key] = e
                    elif (uports if proto == "udp" else tcp_port_pid).get(sp, -1) < 0:
                        continue
                    e["state"] = "ROUTER"
                    e["last"] = now
                    self._apply_router(e, c)
                    if not e["host"]:
                        h = self._ip2host.get(e["raddr"])
                        if h:
                            e["host"], e["host_src"] = h, "dns"
                    seen.add(key)

            for key in [k for k in self._live if k not in seen]:
                e = self._live.pop(key)
                e["alive"] = False
                e["end"] = now
                e["ds"] = e["us"] = 0.0
            self._ticks += 1
            self._seq += 1
        self._router_linked = has_router

    def _refresh_dns(self, now: float):
        names = dns_cache_names()
        cur = {}
        for name, rtype in names:
            if rtype not in (DNS_TYPE_A, DNS_TYPE_AAAA):
                continue
            k = name.lower().rstrip(".")
            cur.setdefault(k, (name, set()))[1].add(rtype)
        with self._lock:
            known = dict(self._dns)
        updates = {}
        for k, (name, types) in cur.items():
            old = known.get(k)
            if old and old.get("in_cache") and now - old.get("refreshed", 0) < 30:
                continue
            ips, cnames, ttl = [], [], 0
            for t in sorted(types):
                a, c, tt = dns_cache_lookup(name, t)
                ips += [x for x in a if x not in ips]
                cnames += [x for x in c if x not in cnames]
                if tt:
                    ttl = tt if not ttl else min(ttl, tt)
            updates[k] = (name, types, ips, cnames, ttl)
        with self._lock:
            for k, (name, types, ips, cnames, ttl) in updates.items():
                d = self._dns.get(k)
                if d is None:
                    d = {"name": name, "first": now, "types": [], "ips": [], "cname": [], "ttl": 0}
                    self._dns[k] = d
                d["types"] = sorted({"A" if t == DNS_TYPE_A else "AAAA" for t in types})
                if ips:
                    d["ips"] = ips
                if cnames:
                    d["cname"] = cnames
                d["ttl"] = ttl
                d["refreshed"] = now
                for ip in ips:
                    self._ip2host[ip] = name
            for k, d in self._dns.items():
                was = d.get("in_cache", False)
                d["in_cache"] = k in cur
                if d["in_cache"]:
                    d["last"] = now
                elif was:
                    d["gone"] = now
            if len(self._dns) > self.MAX_DNS:
                drop = sorted(self._dns.items(), key=lambda kv: (kv[1].get("in_cache", False), kv[1].get("last", 0)))
                for k, _ in drop[:len(self._dns) - self.MAX_DNS]:
                    self._dns.pop(k, None)
            if len(self._ip2host) > 6000:
                self._ip2host = {ip: d["name"] for d in self._dns.values() for ip in d.get("ips", [])}

    # ---------------------------------------------------- 输出
    def _kind(self, e: dict, now: float) -> str:
        if e["lo"]:
            return "loopback"
        if e["matched"] or e["cid"]:
            n = (e.get("node") or "").upper()
            return "direct" if n in ("DIRECT", "") else ("reject" if n.startswith("REJECT") else "proxy")
        fake = _is_fake_ip(e["raddr"])
        if _is_private(e["raddr"]) and not fake:
            return "lan"
        if e["alive"] and e["state"] in _CLOSING_STATES:
            # 对端已断开、本机程序还没释放套接字（如 CLOSE_WAIT），路由器内核早已回收，不再有流量
            return "closing"
        if self._router_linked and (fake or (e["alive"] and now - e["first"] < 4.5)):
            # 刚建立、路由器还没上报（2 秒采样间隔），或 Fake-IP 必经内核但会话太短没被采到
            return "pending"
        return "bypass"

    def _row(self, e: dict, now: float) -> dict:
        end = e["end"] if not e["alive"] else now
        return {"id": e["id"], "proto": e["proto"], "proc": e["proc"], "pid": e["pid"],
                "laddr": e["laddr"], "lport": e["lport"], "raddr": e["raddr"], "rport": e["rport"],
                "host": e["host"], "host_src": e["host_src"], "state": e["state"], "inbound": e["inbound"],
                "first": e["first"], "age": max(0.0, end - e["first"]), "alive": e["alive"],
                "kind": self._kind(e, now), "cid": e["cid"] if e["matched"] else "", "rule": e["rule"],
                "payload": e["payload"], "node": e["node"], "chain": e["chain"],
                "down": e["down"], "up": e["up"], "ds": e["ds"], "us": e["us"]}

    def proc_path(self, pid: int, name: str) -> str:
        c = self._ppaths.get(pid)
        if c and c[0] == name:
            return c[1]
        p = process_path(pid) if pid and pid > 0 else ""
        self._ppaths[pid] = (name, p)
        if len(self._ppaths) > 400:
            self._ppaths = {pid: (name, p)}
        return p

    def snapshot(self, tab: str = "all", limit: int = 300, detail_id: str = "") -> dict:
        self.touch()
        if not AVAILABLE:
            return {"ok": False, "error": "当前系统不支持本机连接监测（仅支持 Windows）"}
        if self._thread is None or not self._thread.is_alive():
            self.start()
        now = time.time()
        limit = max(1, min(int(limit or 300), 800))
        with self._lock:
            live = [self._row(e, now) for e in self._live.values()]
            recent_src = list(self._recent)
            dns_src = list(self._dns.values())
            inc_lo = self._include_loopback
            my_ips = sorted(self._my_ips)
            detail = None
            if detail_id:
                e = self._live.get(detail_id) or next((x for x in reversed(recent_src) if x["id"] == detail_id), None)
                if e:
                    detail = self._row(e, now)
        procs = {}
        pstat = {}
        kinds = {"proxy": 0, "direct": 0, "bypass": 0, "lan": 0, "reject": 0, "loopback": 0, "pending": 0, "closing": 0}
        ds = us = 0.0
        for r in live:
            procs[r["proc"]] = procs.get(r["proc"], 0) + 1
            kinds[r["kind"]] = kinds.get(r["kind"], 0) + 1
            ds += r["ds"]
            us += r["us"]
            if r["kind"] != "closing":
                p = pstat.setdefault(r["proc"], {"name": r["proc"], "n": 0, "down": 0, "up": 0, "ds": 0.0, "us": 0.0,
                                                  "proxy": 0, "nodes": {}})
                p["n"] += 1
                p["down"] += r["down"]
                p["up"] += r["up"]
                p["ds"] += r["ds"]
                p["us"] += r["us"]
                if r["kind"] == "proxy":
                    p["proxy"] += 1
                    p["nodes"][r["node"]] = p["nodes"].get(r["node"], 0) + 1
        top = sorted(pstat.values(), key=lambda p: (-(p["ds"] + p["us"]), -(p["down"] + p["up"]), -p["n"]))[:12]
        for p in top:
            p["node"] = max(p["nodes"], key=p["nodes"].get) if p["nodes"] else ""
            del p["nodes"]
        live.sort(key=lambda r: (r["kind"] == "closing", -(r["ds"] + r["us"]), -(r["down"] + r["up"]), r["age"]))
        res = {
            "ok": True, "ts": now, "seq": self._seq, "error": self._err,
            "include_loopback": inc_lo,
            "router_linked": self._router_linked,
            "hostname": socket.gethostname(),
            "ips": [ip for ip in my_ips if ":" not in ip][:6],
            "ips6": [ip for ip in my_ips if ":" in ip and not ip.lower().startswith("fe80")][:4],
            "gateway": (self._gateway_provider() if self._gateway_provider else "") or "",
            "counts": {"live": len(live), "recent": len(recent_src), "dns": len(dns_src),
                       "dns_cached": sum(1 for d in dns_src if d.get("in_cache")),
                       "procs": len(procs), **kinds},
            "speed": {"down": ds, "up": us},
            "procs": sorted(({"name": k, "n": v} for k, v in procs.items()), key=lambda x: -x["n"]),
            "top_procs": top,
        }
        try:
            res["sys"] = self._sys.snapshot(
                dict(self._listen_procs),
                list(self._pnames.values()),
                ignore_core_ports=set(self._internal_core_ports),
            )
        except Exception as e:
            res["sys"] = {"error": repr(e)}
        if tab in ("all", "live"):
            res["live"] = live[:limit]
        if tab in ("all", "recent"):
            res["recent"] = [self._row(e, now) for e in reversed(recent_src[-limit:])]
        if tab in ("all", "dns"):
            seen_ips, seen_cnt = {}, {}
            for e in recent_src:
                h = (e.get("host") or "").lower().rstrip(".")
                if not h:
                    continue
                seen_cnt[h] = seen_cnt.get(h, 0) + 1
                if e["raddr"] and len(seen_ips.setdefault(h, [])) < 8 and e["raddr"] not in seen_ips[h]:
                    seen_ips[h].append(e["raddr"])
            dl = sorted(dns_src, key=lambda d: -max(d.get("first", 0), d.get("refreshed", 0) if d.get("in_cache") else 0))
            out_dns = []
            for d in dl[:limit]:
                key = d["name"].lower().rstrip(".")
                ips = d.get("ips", [])[:8]
                conn_ips = seen_ips.get(key, [])
                out_dns.append({"name": d["name"], "first": d.get("first", 0), "last": d.get("last", 0),
                                "types": d.get("types", []), "ips": ips or conn_ips, "ips_from_conn": not ips and bool(conn_ips),
                                "cname": d.get("cname", [])[:4], "ttl": d.get("ttl", 0),
                                "in_cache": bool(d.get("in_cache")), "conns": seen_cnt.get(key, 0)})
            res["dns"] = out_dns
        if detail:
            detail["path"] = self.proc_path(detail["pid"], detail["proc"])
            res["detail"] = detail
        return res


if __name__ == "__main__":
    import sys as _sys
    if "--sys" in _sys.argv:
        p = LocalSysProbe()
        p._refresh_net()
        print("net", json.dumps(p._net, ensure_ascii=False))
        print("counters", _if_counters(int(p._net.get("ifIndex") or 0)), "best_if", _best_if_index())
        p.tick(False)
        time.sleep(1.0)
        p.tick(False)
        p._probe_exit()
        p._probe_services()
        print(json.dumps(p.snapshot({}), ensure_ascii=False, indent=1)[:3000])
        raise SystemExit
    m = LocalNetMonitor()
    m._tick(dns_interval=0)
    time.sleep(1.0)
    m._tick(dns_interval=999)
    snap = m.snapshot("all", 15)
    print(json.dumps({k: v for k, v in snap.items() if k not in ("live", "recent", "dns")}, ensure_ascii=False, indent=1))
    for r in snap["live"][:15]:
        print(f'{r["proto"]:4} {r["proc"][:22]:22} {r["host"] or r["raddr"]}:{r["rport"]}  {r["state"]}  {r["kind"]}')
    print("--- dns")
    for d in snap["dns"][:15]:
        print(d["name"], d["types"], d["ips"][:3], d["ttl"])
