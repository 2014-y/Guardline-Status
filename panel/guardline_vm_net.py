"""联网：本机网络通道、加密 DNS 备用线路、断线自动恢复。"""
from __future__ import annotations

import hmac
import ipaddress
import json
import os
import re
import secrets
import select
import socket
import struct
import subprocess
import threading
import time
import http.client
import http.cookiejar
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Callable

from isolation_data import plain_err
from guardline_vm_common import (
    GL_BRIDGE_NODE_ID,
    GL_BRIDGE_NODE_NAME,
    GL_BRIDGE_SOURCE_ID,
    GL_BRIDGE_SOURCE_NAME,
    IS_MAC,
    IS_WIN,
    _ensure_cage_private_dir,
    _read_cage_json,
    _write_cage_private_json,
)
from guardline_vm_host import _normalize_cage_locale_and_lang


def _is_allowed_outbound_ipv4(ip_str: str, allow_router_fake_ip: bool = False) -> bool:
    """严格拒绝任何回环、局域网 RFC1918、链路本地、CGNAT 与组播目标，仅允许公网 IPv4（及路由器 Fake-IP 198.18.0.0/15）。"""
    try:
        ip = ipaddress.ip_address((ip_str or "").strip())
        if ip.version != 4:
            return False
        packed = int(ip)
        # 198.18.0.0/15 (0xC6120000 .. 0xC613FFFF) used by OpenClash / Mihomo Fake-IP on Guardline Router
        if allow_router_fake_ip and (0xC6120000 <= packed <= 0xC613FFFF):
            return True
        if (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_unspecified
            or ip.is_reserved
        ):
            return False
        # CGNAT 100.64.0.0/10
        if 0x64400000 <= packed <= 0x647FFFFF:
            return False
        return bool(ip.is_global)
    except Exception:
        return False


# 加密 DNS 的等价入口：同一家服务商、同一张证书（TLS 由虚拟机端到端校验，这里只换一条到达它的路）。
# 有的节点或路由规则会拦掉按 IP 访问的 DNS，换成域名入口就能通。
_DNS_ALT_ROUTES: dict[str, tuple[str, ...]] = {
    "1.1.1.1": ("cloudflare-dns.com", "one.one.one.one", "162.159.36.1"),
    "1.0.0.1": ("cloudflare-dns.com", "one.one.one.one", "162.159.36.1"),
    "8.8.8.8": ("dns.google", "8.8.4.4"),
    "8.8.4.4": ("dns.google", "8.8.8.8"),
    "9.9.9.9": ("dns.quad9.net",),
}


_FIRST_REPLY_WAIT = 2.5


def _host_atyp(host: str) -> int:
    try:
        socket.inet_aton(host)
        return 0x01 if host.count(".") == 3 else 0x03
    except OSError:
        return 0x03


class _LoopConn(http.client.HTTPConnection):
    """虚拟机只在 127.0.0.1 上等连接。用 localhost 这个名字去连，Windows 会先试 IPv6，每次白等 2 秒。"""

    def connect(self):
        self.sock = socket.create_connection(("127.0.0.1", self.port), self.timeout)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)


class _LoopHandler(urllib.request.HTTPHandler):
    def http_open(self, req):
        return self.do_open(_LoopConn, req)


class SharedEgress:
    """联网状态大家共用一份。完整算一次要零点几秒，网页一开就是几十个连接，各算各的会排队到超时，虚拟机就误以为断网了。

    FRESH 秒内直接用；再旧一点先用着、后台更新；超过 STALE 秒就必须等新的，算不出来就按“没有可用出口”处理。
    设备在不在线、防泄露闸门关没关，由 live 每次实时查，不用旧数据。
    """

    FRESH, STALE, WAIT = 2.0, 8.0, 4.0

    def __init__(self, provider: Callable[[], dict], live: Callable[[], dict] | None = None):
        self._provider, self._live = provider, live
        self._cond = threading.Condition()
        self._doc: dict = {}
        self._at = float("-inf")
        self._busy = False

    def _refresh(self) -> None:
        doc = None
        try:
            doc = self._provider()
        except Exception:
            pass
        with self._cond:
            if isinstance(doc, dict) and doc:
                self._doc, self._at = doc, time.monotonic()
            self._busy = False
            self._cond.notify_all()

    def __call__(self) -> dict:
        with self._cond:
            if time.monotonic() - self._at > self.FRESH and not self._busy:
                self._busy = True
                try:
                    threading.Thread(target=self._refresh, name="gl-egress", daemon=True).start()
                except RuntimeError:
                    self._busy = False
            self._cond.wait_for(lambda: time.monotonic() - self._at <= self.STALE or not self._busy, self.WAIT)
            if time.monotonic() - self._at > self.STALE:
                return {}
            doc = dict(self._doc)
        if self._live is not None:
            doc.update(self._live())  # 出错就向上抛，由调用方按“没有可用出口”处理
        return doc


def pick_egress(eg: dict, own_port: int = 0) -> dict:
    """独立环境此刻走哪条线路。拨号和界面文字都只看这里，保证显示的就是实际走的。

    顺序：设备节点 → 面板本机代理 → 电脑上其他已运行的代理软件 → 已核实为海外的本机网络 → 拦截。
    · 设备要排第一，必须同时满足：本机流量确实经过它、代理在运行、出口已核验放行；
    · 本机流量经过设备而设备的出口保护正在拦截时，直接拦截，不改走其他线路；
    · 每条线路都看它自己的出口所在地（eg["geo"][线路]）：没有核实过、或位于中国大陆时，不用。
    """
    geo = eg.get("geo") if isinstance(eg.get("geo"), dict) else {}
    hop = str(eg.get("hop") or "")

    def where(line: str) -> dict:
        g = geo.get(line) if isinstance(geo.get(line), dict) else {}
        if line == "direct" and str(g.get("hop") or "") != hop:
            return {}                                  # 换了网络，之前核实的不算数
        return g

    def use(mode: str, line: str, name: str, g: dict, **kw) -> dict:
        reg, tz = str(g.get("label") or g.get("cc") or ""), str(g.get("tz") or "")
        label = name + (f" · {reg}" if reg else "") + (f" ({tz})" if reg and tz and tz != "UTC" else "")
        return {"mode": mode, "line": line, "label": label, "why": "", **kw}

    def stop(why: str, text: str) -> dict:
        return {"mode": "blocked", "line": "", "label": text, "why": why}

    if eg.get("router_via"):
        if eg.get("router_blocked"):
            return stop("router_checking", "设备正在核验出口") if eg.get("router_gate") == "checking" else stop("router_closed", "设备的出口保护正在拦截")
        g = where("direct")
        if eg.get("router_ready") and g.get("cc") != "CN" and (g.get("cc") or eg.get("router_gate") == "open"):
            return use("router", "direct", "Guardline 设备", g)

    lines = []
    core_port = int(eg.get("core_port") or 0)
    if eg.get("core_on"):
        lines.append(("local_proxy", "core", "面板本机代理", "127.0.0.1", core_port, "socks5"))
    px = eg.get("effective_proxy") if isinstance(eg.get("effective_proxy"), dict) else {}
    if px.get("source") != "builtin_core":
        name = {"custom": "手动设置的代理", "auto_port": "其他代理软件"}.get(str(px.get("source") or ""), "系统代理")
        lines.append(("system_proxy", "px", name, str(px.get("host") or "").strip(), int(px.get("port") or 0), str(px.get("scheme") or "http").lower()))
    down = lines.pop()[2] if lines and lines[-1][1] == "px" and px.get("reachable") is False else ""
    wait = cn = False
    for mode, line, name, host, port, scheme in lines:
        if not host or not 1 <= port <= 65535 or (host in ("127.0.0.1", "localhost") and port == own_port):
            continue
        cc = where(line).get("cc")
        if cc and cc != "CN":
            return use(mode, line, f"{name} :{port}", where(line), host=host, port=port, scheme=scheme)
        cn, wait = cn or cc == "CN", wait or not cc
    if wait:
        return stop("geo_wait", "正在核实代理出口所在地")
    if cn:
        return stop("proxy_cn", "代理的出口位于中国大陆")
    if down:                                           # 用户设了代理但它没在运行：不擅自改走本机网络
        return stop("proxy_down", f"{down}没有运行")

    g = where("direct")
    if g.get("cc") and g["cc"] != "CN":
        return use("overseas", "direct", "本机网络（海外）", g)
    if not g.get("cc") and hop and eg.get("geo_wait"):
        return stop("geo_wait", "正在核实出口所在地")
    return stop("none", "没有可用的出口")


class GuardlineSocksBridge:
    """本机鉴权 SOCKS5 专线桥接网关（127.0.0.1:<port>）：自动串联本机代理或 Guardline 硬件路由器，严格执行断链/大陆出口 Fail-Closed。"""

    def __init__(self, state_file: Path, egress_provider: Callable[[], dict]):
        self._state_file = state_file
        self._egress_provider = egress_provider
        self._lock = threading.Lock()
        self._srv: socket.socket | None = None
        self.port: int = 0
        self.username: str = "glcage"
        self.password: str = ""
        self._route_ok: dict[str, tuple[str, float]] = {}
        self._load_or_init_creds()

    def _load_or_init_creds(self) -> None:
        preferred_port = 0
        pw = ""
        if self._state_file.is_file():
            try:
                doc = json.loads(self._state_file.read_text("utf-8", "replace"))
                p = int(doc.get("port") or 0)
                if 10240 <= p <= 65535:
                    preferred_port = p
                s_pw = str(doc.get("password") or "").strip()
                if len(s_pw) >= 32:
                    pw = s_pw
            except Exception:
                pass
        if not pw:
            pw = secrets.token_hex(24)
        self.port = preferred_port
        self.password = pw

    def _save_creds(self) -> None:
        try:
            self._state_file.parent.mkdir(parents=True, exist_ok=True)
            # 整体替换：写到一半被强关也不会丢口令（丢了就会换新口令，正在运行的虚拟机就连不上网了）
            tmp = self._state_file.with_name(self._state_file.name + ".tmp")
            with open(tmp, "w", encoding="utf-8") as fp:
                json.dump({"port": self.port, "username": self.username, "password": self.password}, fp, indent=2)
                fp.flush()
                os.fsync(fp.fileno())
            for _ in range(25):
                try:
                    os.replace(tmp, self._state_file)
                    break
                except PermissionError:
                    time.sleep(0.04)
            else:
                self._state_file.write_bytes(tmp.read_bytes())
        except Exception:
            pass

    def ensure_started(self) -> int:
        with self._lock:
            if self._srv is not None and self.port > 0:
                return self.port
            srv = None
            if self.port >= 10240:
                try:
                    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    if IS_WIN and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                        s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                    s.bind(("127.0.0.1", self.port))
                    s.listen(128)
                    srv = s
                except OSError:
                    try:
                        s.close()
                    except Exception:
                        pass
                    srv = None
            if srv is None:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                if IS_WIN and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                s.bind(("127.0.0.1", 0))
                s.listen(128)
                self.port = int(s.getsockname()[1])
                srv = s
            self._srv = srv
            self._save_creds()
            threading.Thread(target=self._accept_loop, args=(srv,), name="gl-cage-socks-bridge", daemon=True).start()
            return self.port

    def stop(self) -> None:
        with self._lock:
            srv = self._srv
            self._srv = None
        if srv is not None:
            try:
                srv.close()
            except Exception:
                pass

    def _accept_loop(self, srv: socket.socket) -> None:
        while self._srv is srv:
            try:
                cli, _addr = srv.accept()
            except OSError:
                # Windows 上对端提前重置也会在这里抛错（10054），不能因此停止接收
                if self._srv is not srv or srv.fileno() < 0:
                    break
                time.sleep(0.05)
                continue
            except Exception:
                time.sleep(0.05)
                continue
            try:
                threading.Thread(target=self._handle_client, args=(cli,), daemon=True).start()
            except Exception:
                try:
                    cli.close()
                except Exception:
                    pass
                time.sleep(0.05)

    def is_listening(self) -> bool:
        srv = self._srv
        return srv is not None and srv.fileno() >= 0

    def _routes_for(self, host: str, port: int) -> list[str]:
        """按顺序尝试的入口；最近 10 分钟内成功过的排在最前。"""
        if port != 443 or host not in _DNS_ALT_ROUTES:
            return [host]
        routes = [host, *_DNS_ALT_ROUTES[host]]
        good, ts = self._route_ok.get(host, ("", 0.0))
        if good in routes and time.monotonic() - ts < 600:
            routes.remove(good)
            routes.insert(0, good)
        return routes

    def _dial_any(self, host: str, port: int, atyp: int, routes: list[str]) -> tuple[socket.socket, list[str]]:
        """返回 (连接, 还没试过的入口)。被安全策略拒绝时立即停止，不换路绕过。"""
        last: Exception = ConnectionError("no route")
        left = list(routes)
        while left:
            r = left.pop(0)
            try:
                return self._dial_outbound(r, port, atyp if r == host else _host_atyp(r)), [r, *left]
            except PermissionError:
                raise
            except Exception as e:
                last = e
        raise last

    @staticmethod
    def _shut(sock: socket.socket | None) -> None:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass

    def _tls_first_reply(self, cli: socket.socket, remote: socket.socket, host: str, port: int, atyp: int, routes: list[str]) -> socket.socket:
        """转发 TLS 首包并等到第一段回应。服务器还没回应就断开时，换入口（或原地重连一次）重发首包。

        没有收到过服务器数据之前重发 ClientHello 是安全的；一旦有回应就不再干预。
        """
        is_dns = host in _DNS_ALT_ROUTES
        cur, left = routes[0], list(routes[1:])
        if not is_dns:
            left = [host]
        sent = bytearray()
        cli_open = True
        r, _w, _x = select.select([cli, remote], [], [], 20.0)
        if cli not in r:
            return remote
        first = cli.recv(65536)
        if not first:
            return remote
        sent.extend(first)
        remote.sendall(first)
        if first[0] != 0x16:
            return remote
        deadline = time.monotonic() + (_FIRST_REPLY_WAIT if is_dns and left else 20.0)
        while True:
            broken = False
            wait = deadline - time.monotonic()
            socks = [remote, cli] if cli_open else [remote]
            r = select.select(socks, [], [], max(0.0, wait))[0] if wait > 0 else []
            try:
                if cli in r:
                    more = cli.recv(65536)
                    if not more:
                        raise ConnectionAbortedError("client closed")
                    sent.extend(more)
                    remote.sendall(more)
                if remote in r:
                    data = remote.recv(65536)
                    if data:
                        if is_dns:
                            self._route_ok[host] = (cur, time.monotonic())
                        cli.sendall(data)
                        return remote
                    broken = True
            except ConnectionAbortedError:
                raise
            except OSError:
                broken = True
            if r and not broken:
                continue
            if not broken and not (is_dns and left):
                return remote  # 只是慢：交给正常转发继续等
            if len(sent) > 262144 or not left:
                raise ConnectionError("upstream closed before first reply")
            self._shut(remote)
            self._route_ok.pop(host, None)
            remote, tried = self._dial_any(host, port, atyp, left)
            cur, left = tried[0], tried[1:]
            try:
                remote.sendall(bytes(sent))
            except OSError:
                pass
            deadline = time.monotonic() + (_FIRST_REPLY_WAIT if is_dns and left else 20.0)

    @staticmethod
    def _recv_exact(sock: socket.socket, n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            chunk = sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("unexpected EOF")
            buf.extend(chunk)
        return bytes(buf)

    def _dial_via_local_socks5(self, proxy_port: int, target_host: str, target_port: int, atyp: int, proxy_host: str = "127.0.0.1") -> socket.socket:
        remote = socket.create_connection((proxy_host or "127.0.0.1", proxy_port), timeout=15.0)
        try:
            remote.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            remote.settimeout(15.0)
            remote.sendall(b"\x05\x01\x00")
            greet = self._recv_exact(remote, 2)
            if greet != b"\x05\x00":
                raise PermissionError("upstream local proxy rejected no-auth greeting")
            if atyp == 0x01:
                addr_bytes = b"\x01" + socket.inet_aton(target_host)
            else:
                hb = target_host.encode("idna")
                addr_bytes = b"\x03" + bytes([len(hb)]) + hb
            remote.sendall(b"\x05\x01\x00" + addr_bytes + struct.pack("!H", target_port))
            hdr = self._recv_exact(remote, 4)
            if hdr[0] != 0x05 or hdr[1] != 0x00:
                raise ConnectionError(f"upstream local proxy connect failed (rep={hdr[1]})")
            bnd_atyp = hdr[3]
            if bnd_atyp == 0x01:
                self._recv_exact(remote, 4 + 2)
            elif bnd_atyp == 0x03:
                dlen = self._recv_exact(remote, 1)[0]
                self._recv_exact(remote, dlen + 2)
            elif bnd_atyp == 0x04:
                self._recv_exact(remote, 16 + 2)
            remote.settimeout(None)
            return remote
        except Exception:
            try:
                remote.close()
            except Exception:
                pass
            raise

    def _dial_via_http_connect(self, proxy_host: str, proxy_port: int, target_host: str, target_port: int) -> socket.socket:
        remote = socket.create_connection((proxy_host or "127.0.0.1", proxy_port), timeout=15.0)
        try:
            remote.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            remote.settimeout(15.0)
            req = f"CONNECT {target_host}:{target_port} HTTP/1.1\r\nHost: {target_host}:{target_port}\r\nProxy-Connection: Keep-Alive\r\n\r\n"
            remote.sendall(req.encode("ascii", "ignore"))
            buf = bytearray()
            while b"\r\n\r\n" not in buf:
                chunk = remote.recv(1024)
                if not chunk:
                    raise ConnectionError("upstream HTTP proxy closed during CONNECT")
                buf.extend(chunk)
                if len(buf) > 16384:
                    raise ConnectionError("upstream HTTP proxy header too large")
            status_line = bytes(buf).split(b"\r\n", 1)[0].decode("latin1", "replace")
            parts = status_line.split()
            if len(parts) < 2 or parts[1] != "200":
                raise ConnectionError(f"upstream HTTP proxy CONNECT rejected: {status_line}")
            remote.settimeout(None)
            return remote
        except Exception:
            try:
                remote.close()
            except Exception:
                pass
            raise

    def _dial_outbound(self, target_host: str, target_port: int, atyp: int) -> socket.socket:
        eg = {}
        try:
            eg = self._egress_provider() or {}
        except Exception:
            eg = {}

        # Always reject literal private/local IPv4 before touching any transport
        if atyp == 0x01 and not _is_allowed_outbound_ipv4(target_host, allow_router_fake_ip=False):
            raise PermissionError("blocked non-public IPv4 destination")

        way = pick_egress(eg, self.port)
        if way["mode"] == "blocked":
            raise PermissionError(f"Fail-Closed: {way['why']}")
        if way["mode"] == "local_proxy":
            return self._dial_via_local_socks5(way["port"], target_host, target_port, atyp)
        if way["mode"] == "system_proxy":
            host, port = way["host"], way["port"]
            socks = lambda: self._dial_via_local_socks5(port, target_host, target_port, atyp, proxy_host=host)
            tunnel = lambda: self._dial_via_http_connect(host, port, target_host, target_port)
            first, second = (socks, tunnel) if way["scheme"].startswith("socks") else (tunnel, socks)
            try:
                return first()
            except Exception:
                return second()
        allow_fake = True      # 经设备或本机网络直连；设备的虚拟解析地址段允许通过

        if atyp == 0x01:
            dst_ip = target_host
        else:
            infos = socket.getaddrinfo(target_host, target_port, socket.AF_INET, socket.SOCK_STREAM)
            dst_ip = ""
            for _fam, _typ, _proto, _canon, sockaddr in infos:
                cand = str(sockaddr[0])
                if _is_allowed_outbound_ipv4(cand, allow_router_fake_ip=allow_fake):
                    dst_ip = cand
                    break
            if not dst_ip:
                raise PermissionError("resolved destination IPv4 is not an allowed public address")

        remote = socket.create_connection((dst_ip, target_port), timeout=18.0)
        remote.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        remote.settimeout(None)
        return remote

    def _handle_client(self, cli: socket.socket) -> None:
        remote: socket.socket | None = None
        try:
            cli.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            cli.settimeout(12.0)
            hdr = self._recv_exact(cli, 2)
            if hdr[0] != 0x05 or hdr[1] == 0:
                return
            methods = self._recv_exact(cli, hdr[1])
            if 0x02 not in methods:
                cli.sendall(b"\x05\xff")
                return
            cli.sendall(b"\x05\x02")

            # RFC 1929 Username/Password subnegotiation
            ver_ulen = self._recv_exact(cli, 2)
            if ver_ulen[0] != 0x01:
                return
            uname = self._recv_exact(cli, ver_ulen[1]).decode("utf-8", "replace")
            plen = self._recv_exact(cli, 1)[0]
            pw = self._recv_exact(cli, plen).decode("utf-8", "replace")
            if uname != self.username or not hmac.compare_digest(pw, self.password):
                cli.sendall(b"\x01\x01")
                return
            cli.sendall(b"\x01\x00")

            # SOCKS5 CONNECT request
            req = self._recv_exact(cli, 4)
            if req[0] != 0x05:
                return
            cmd, atyp = req[1], req[3]
            if cmd != 0x01:
                cli.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
                return
            if atyp == 0x01:
                target_host = socket.inet_ntoa(self._recv_exact(cli, 4))
            elif atyp == 0x03:
                dlen = self._recv_exact(cli, 1)[0]
                if dlen == 0:
                    cli.sendall(b"\x05\x04\x00\x01\x00\x00\x00\x00\x00\x00")
                    return
                target_host = self._recv_exact(cli, dlen).decode("utf-8", "replace").strip()
            else:
                # Reject IPv6 (0x04) & unknown address types cleanly
                cli.sendall(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
                return
            target_port = struct.unpack("!H", self._recv_exact(cli, 2))[0]
            if target_port <= 0:
                cli.sendall(b"\x05\x02\x00\x01\x00\x00\x00\x00\x00\x00")
                return

            try:
                remote, routes = self._dial_any(target_host, target_port, atyp, self._routes_for(target_host, target_port))
            except PermissionError:
                cli.sendall(b"\x05\x02\x00\x01\x00\x00\x00\x00\x00\x00")
                return
            except Exception:
                cli.sendall(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
                return

            cli.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
            cli.settimeout(None)
            if target_port == 443:
                held = [remote]
                try:
                    remote = self._tls_first_reply(cli, remote, target_host, target_port, atyp, routes)
                finally:
                    if held[0] is not remote:
                        self._shut(held[0])

            done_evt = threading.Event()

            def _pump(src: socket.socket, dst: socket.socket) -> None:
                try:
                    while True:
                        data = src.recv(65536)
                        if not data:
                            try:
                                dst.shutdown(socket.SHUT_WR)
                            except Exception:
                                pass
                            break
                        dst.sendall(data)
                except Exception:
                    try:
                        dst.shutdown(socket.SHUT_RDWR)
                    except Exception:
                        pass
                finally:
                    done_evt.set()

            t_up = threading.Thread(target=_pump, args=(cli, remote), daemon=True)
            t_dn = threading.Thread(target=_pump, args=(remote, cli), daemon=True)
            t_up.start()
            t_dn.start()
            t_up.join()
            t_dn.join()
        except Exception:
            pass
        finally:
            for s in (remote, cli):
                if s is not None:
                    try:
                        s.close()
                    except Exception:
                        pass


class VMNetworkMixin:
    """联网与线路同步。"""

    def _get_egress_state(self) -> dict:
        try:
            return self._egress_provider() or {}
        except Exception:
            return {}

    def _bridge_watchdog(self) -> None:
        """面板重启或意外退出后，如果虚拟机还在运行，就把网络自动接回去。只恢复网络，绝不启动虚拟机。"""
        time.sleep(3.0)
        while not self._closing:
            try:
                if not self._socks_bridge.is_listening() and self._is_controller_alive()[0] and self._is_bridge_selected():
                    self._socks_bridge.stop()
                    self._socks_bridge.ensure_started()
            except Exception:
                pass
            time.sleep(10.0)

    def egress_now(self) -> dict:
        """此刻走哪条线路：mode / label / why。"""
        return pick_egress(self._get_egress_state(), self._socks_bridge.port)

    def _describe_bridge_egress(self) -> tuple[str, str]:
        way = self.egress_now()
        return way["mode"], way["label"]

    def egress_ready(self, limit: float = 10.0) -> dict:
        """启动前确认有没有可用出口。出口还在核实时最多等 limit 秒，不因为慢几秒就说没有。"""
        end = time.monotonic() + limit
        way = self.egress_now()
        while way["why"] in ("geo_wait", "router_checking") and time.monotonic() < end:
            time.sleep(0.6)
            way = self.egress_now()
        return way

    def _is_bridge_selected(self) -> bool:
        src_p = self._config_path().parent / "proxy" / "sources.json"
        if not src_p.is_file():
            return False
        try:
            doc = json.loads(src_p.read_text("utf-8", "replace"))
            return str(doc.get("selected") or "") == GL_BRIDGE_NODE_ID
        except Exception:
            return False

    def _call_live_controller_api(self, api_path: str, payload: dict | None = None, timeout: float = 45.0) -> tuple[bool, dict | str]:
        """通过 cage desktop --json 获取鉴权会话，直接调用运行中控制器的 /api/... 接口（实现免重启虚拟机热切专线并自动触发安全自检）。"""
        if payload is None:
            return self._ctl_get(api_path, timeout)
        try:
            ses = self._open_ctl_session()
            return ses if ses[0] is False else self._ctl_request(ses, api_path, payload, timeout)
        except urllib.error.HTTPError as he:
            return False, f"http_{he.code}"
        except Exception as e:
            return False, str(e)

    def _ctl_get(self, api_path: str, timeout: float = 8.0, gap: float = 0.0) -> tuple:
        """只读查询。同一个控制程序只建立一次会话，之后只发请求，不再运行任何程序。

        gap：会话失效后隔多少秒才允许重建；定时检查要传，避免反复运行 cage.exe。
        """
        pid = self._is_controller_alive()[1]
        if not pid:
            return False, "controller_unavailable"
        old_pid, ses, _at = self._live_ses
        if ses is not None and old_pid == pid:
            ok, d = self._ctl_request(ses, api_path, None, timeout)
            # 查询本身不成功（例如该功能暂不可用）与会话无关，不重建；同一查询重建后仍失败，1 分钟内也不再重建
            if ok or re.match(r"http_(?!401|403|409)", str(d)) or time.monotonic() - self._ses_bad.get(api_path, -99.0) < 60:
                return ok, d
        with self._ses_lock:
            cur_pid, cur, at = self._live_ses
            if cur is ses or cur is None or cur_pid != pid:
                now = time.monotonic()
                if cur_pid == pid and now - at < gap:
                    return False, "session_wait"
                got = self._open_ctl_session()
                cur = None if got[0] is False else got
                self._live_ses = (pid, cur, now)
                if cur is None:
                    return got
        ok, d = self._ctl_request(cur, api_path, None, timeout)
        if ok:
            self._ses_bad.pop(api_path, None)
        else:
            self._ses_bad[api_path] = time.monotonic()
        return ok, d

    def _open_ctl_session(self) -> tuple:
        """取得控制程序的会话 (opener, base, conn_id)；失败返回 (False, 原因)。会运行一次 cage.exe，不可定时反复调用。"""
        rc, doc, _ = self._run_cage_json(["desktop", "--json"], timeout=25.0)
        url = str(doc.get("url") or "").strip()
        if rc != 0 or not url:
            return False, "controller_unavailable"
        u = urllib.parse.urlsplit(url)
        if u.scheme != "http" or u.hostname != "localhost" or not u.port or not u.fragment:
            return False, "invalid_controller_url"
        base = f"http://localhost:{u.port}"
        cj = http.cookiejar.CookieJar()
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            _LoopHandler(),
            urllib.request.HTTPCookieProcessor(cj),
        )
        try:
            s_req = urllib.request.Request(
                f"{base}/api/session",
                data=json.dumps({"token": u.fragment}).encode("utf-8"),
                headers={"Content-Type": "application/json", "Origin": base},
                method="POST",
            )
            with opener.open(s_req, timeout=10.0) as s_resp:
                if s_resp.status >= 400:
                    return False, f"session_http_{s_resp.status}"

            # Negotiate X-Cage-Connection generation from /api/client/context (activating local candidate/commit if idle)
            conn_id = ""
            c_req = urllib.request.Request(f"{base}/api/client/context", headers={"Origin": base}, method="GET")
            with opener.open(c_req, timeout=10.0) as c_resp:
                c_doc = json.loads(c_resp.read().decode("utf-8", "replace"))
                if isinstance(c_doc, dict):
                    if c_doc.get("mode") == "local" and c_doc.get("connection_id"):
                        conn_id = str(c_doc["connection_id"])
                    elif c_doc.get("mode") in ("none", "", None) and c_doc.get("connection_id"):
                        gen_id = str(c_doc["connection_id"])
                        cand_obj = c_doc.get("candidate") if isinstance(c_doc.get("candidate"), dict) else None
                        cand_id = str(cand_obj.get("id") or "") if (cand_obj and cand_obj.get("mode") == "local") else ""
                        if not cand_id:
                            cand_req = urllib.request.Request(
                                f"{base}/api/client/candidate",
                                data=json.dumps({"connection_id": gen_id, "mode": "local"}).encode("utf-8"),
                                headers={"Content-Type": "application/json", "Origin": base},
                                method="POST",
                            )
                            with opener.open(cand_req, timeout=15.0) as cand_resp:
                                cand_doc = json.loads(cand_resp.read().decode("utf-8", "replace"))
                                if isinstance(cand_doc, dict):
                                    cand_id = str(cand_doc.get("id") or "")
                        if cand_id:
                            wait_end = time.monotonic() + 20.0
                            while time.monotonic() < wait_end:
                                with opener.open(
                                    urllib.request.Request(f"{base}/api/client/context", headers={"Origin": base}, method="GET"),
                                    timeout=10.0,
                                ) as w_resp:
                                    w_doc = json.loads(w_resp.read().decode("utf-8", "replace"))
                                if isinstance(w_doc, dict):
                                    if w_doc.get("mode") == "local" and w_doc.get("connection_id"):
                                        conn_id = str(w_doc["connection_id"])
                                        break
                                    w_cand = w_doc.get("candidate") if isinstance(w_doc.get("candidate"), dict) else {}
                                    w_state = str((w_cand.get("connection") or {}).get("state") or "")
                                    if w_state == "connected":
                                        cm_req = urllib.request.Request(
                                            f"{base}/api/client/commit",
                                            data=json.dumps({"connection_id": str(w_doc.get("connection_id") or gen_id), "candidate_id": cand_id}).encode("utf-8"),
                                            headers={"Content-Type": "application/json", "Origin": base},
                                            method="POST",
                                        )
                                        with opener.open(cm_req, timeout=15.0) as cm_resp:
                                            cm_doc = json.loads(cm_resp.read().decode("utf-8", "replace"))
                                            if isinstance(cm_doc, dict):
                                                conn_id = str(cm_doc.get("connection_id") or "")
                                        break
                                    if w_state == "failed":
                                        break
                                time.sleep(0.25)
            return opener, base, conn_id
        except urllib.error.HTTPError as he:
            return False, f"http_{he.code}"
        except Exception as e:
            return False, str(e)

    @staticmethod
    def _ctl_request(ses: tuple, api_path: str, payload: dict | None = None, timeout: float = 45.0) -> tuple:
        opener, base, conn_id = ses
        try:
            method = "GET" if payload is None else "POST"
            body = None if payload is None else json.dumps(payload, ensure_ascii=False).encode("utf-8")
            hdrs = {"Origin": base}
            if conn_id and not api_path.startswith("/api/client/"):
                hdrs["X-Cage-Connection"] = conn_id
            if body is not None:
                hdrs["Content-Type"] = "application/json"
            req = urllib.request.Request(f"{base}{api_path}", data=body, headers=hdrs, method=method)
            with opener.open(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8", "replace")
                try:
                    return True, json.loads(raw)
                except Exception:
                    return True, raw
        except urllib.error.HTTPError as he:
            err_body = ""
            try:
                err_body = he.read().decode("utf-8", "replace").strip()
            except Exception:
                pass
            return False, f"http_{he.code}:{err_body}"
        except Exception as e:
            return False, str(e)

    def sync_guardline_env(self, force_select_bridge: bool = False) -> dict:
        """启动本机鉴权 SOCKS5 专线桥接，向 Cage 注入/同步 Guardline 专线节点与仿真时区/出口策略。"""
        if not (IS_WIN or IS_MAC):
            return {"ok": False, "error": "当前操作系统暂不支持 Guardline 虚拟机。"}
        if force_select_bridge and self._running:
            way = self.egress_ready()
            if way["mode"] == "blocked":     # 没有可用线路时重连必然失败，还可能白白重启虚拟机
                return {"ok": False, "no_egress": True, "why": way["why"], "error": way["label"]}
        bport = self._socks_bridge.ensure_started()
        cfg_path = self._config_path()
        prof_dir = cfg_path.parent
        proxy_dir = prof_dir / "proxy"

        _ensure_cage_private_dir(prof_dir)
        _ensure_cage_private_dir(proxy_dir)

        # 1. Write authorized bridge descriptor read by our adapted cage.exe Go kernel
        _write_cage_private_json(
            proxy_dir / "guardline-bridge.json",
            {
                "host": "127.0.0.1",
                "port": bport,
                "username": self._socks_bridge.username,
            },
        )

        # 2. Load or initialize proxy/sources.json
        src_file = proxy_dir / "sources.json"
        store = _read_cage_json(src_file)
        if store.get("version") != 1 or len(str(store.get("auth") or "")) != 48:
            store = {
                "version": 1,
                "port": 17896,
                "auto_port": True,
                "auth": secrets.token_hex(24),
                "revision": "",
                "selected": "",
                "sources": [],
            }
        try:
            cur_port = int(store.get("port") or 17896)
        except (TypeError, ValueError):
            cur_port = 0
        if cur_port < 1024 or cur_port > 65535 or cur_port == bport:
            s_tmp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s_tmp.bind(("127.0.0.1", 0))
            cur_port = int(s_tmp.getsockname()[1])
            s_tmp.close()
            store["port"] = cur_port

        now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        gl_node = {
            "id": GL_BRIDGE_NODE_ID,
            "name": GL_BRIDGE_NODE_NAME,
            "type": "socks5",
            "config": {
                "name": GL_BRIDGE_NODE_ID,
                "type": "socks5",
                "server": "127.0.0.1",
                "port": bport,
                "username": self._socks_bridge.username,
                "password": self._socks_bridge.password,
                "udp": False,
            },
        }
        gl_source = {
            "id": GL_BRIDGE_SOURCE_ID,
            "name": GL_BRIDGE_SOURCE_NAME,
            "interval_hours": 0,
            "updated_at": now_iso,
            "attempted_at": now_iso,
            "nodes": [gl_node],
        }

        old_sources = [s for s in (store.get("sources") or []) if isinstance(s, dict)]
        other_sources = [s for s in old_sources if str(s.get("id") or "") != GL_BRIDGE_SOURCE_ID]
        store["sources"] = [gl_source, *other_sources]

        exit_policies = store.get("exit_policies")
        if not isinstance(exit_policies, dict):
            exit_policies = {}
        exit_policies[GL_BRIDGE_NODE_ID] = {"mode": "dynamic", "scope": "any"}
        store["exit_policies"] = exit_policies

        # Check if user already has a valid selected node
        selected_id = str(store.get("selected") or "").strip()
        all_node_ids = {
            str(n.get("id") or "")
            for s in store["sources"]
            for n in (s.get("nodes") or [])
            if isinstance(n, dict)
        }
        has_valid_selected = bool(selected_id and selected_id in all_node_ids)

        eg = self._get_egress_state()
        tz, loc, bl = _normalize_cage_locale_and_lang(
            str(eg.get("country_code") or ""),
            str(eg.get("lang") or ""),
            str(eg.get("iana_tz") or ""),
        )

        # Load existing config.json if present
        old_cfg = _read_cage_json(cfg_path)

        apply_bridge_now = bool(force_select_bridge or not has_valid_selected or selected_id == GL_BRIDGE_NODE_ID)
        switched_route = False

        # If user explicitly clicked "一键接入 Guardline 专线" while controller is live, hot-apply via /api/proxy/select first!
        hot_applied = False
        if force_select_bridge:
            alive, _cpid = self._is_controller_alive()
            if alive:
                # Save sources.json with existing selected/revision first so controller's /api/proxy/select sees no drift and hot-applies + runs safety check!
                _write_cage_private_json(src_file, store)
                ok_api, _api_res = self._call_live_controller_api(
                    "/api/proxy/select",
                    {"node_id": GL_BRIDGE_NODE_ID},
                    timeout=30.0,
                )
                if not ok_api:
                    # If another short job was finishing on the live controller, wait briefly and retry once before cold-stopping VM
                    wait_busy_end = time.monotonic() + 12.0
                    while time.monotonic() < wait_busy_end:
                        ok_st, st_busy = self._call_live_controller_api("/api/status", None, timeout=6.0)
                        if ok_st and isinstance(st_busy, dict) and not (st_busy.get("job") or {}).get("running"):
                            break
                        time.sleep(0.5)
                    ok_api, _api_res = self._call_live_controller_api(
                        "/api/proxy/select",
                        {"node_id": GL_BRIDGE_NODE_ID},
                        timeout=30.0,
                    )
                if ok_api:
                    # /api/proxy/select queues an async job: wait until settings are committed (or job completes)
                    commit_deadline = time.monotonic() + 25.0
                    while time.monotonic() < commit_deadline:
                        time.sleep(0.45)
                        ok_st, st_doc = self._call_live_controller_api("/api/status", None, timeout=8.0)
                        if not (ok_st and isinstance(st_doc, dict)):
                            continue
                        job = st_doc.get("job") or {}
                        j_running = bool(job.get("running"))
                        j_err = str(job.get("error") or "").strip()
                        j_msg = f"{job.get('message') or ''} {st_doc.get('message') or ''}"
                        j_saved = bool(
                            job.get("settings_saved")
                            or job.get("settingsSaved")
                            or ("节点已应用" in j_msg)
                        )
                        if not j_running:
                            if not j_err and self._is_bridge_selected():
                                hot_applied = True
                                switched_route = True
                            break
                        if j_saved and self._is_bridge_selected():
                            hot_applied = True
                            switched_route = True
                            break

        if apply_bridge_now and not hot_applied:
            need_new_rev = bool(
                force_select_bridge
                or selected_id != GL_BRIDGE_NODE_ID
                or not store.get("revision")
                or str(old_cfg.get("proxy_revision") or "") != str(store.get("revision") or "")
            )
            store["selected"] = GL_BRIDGE_NODE_ID
            store.pop("chain", None)
            store.pop("route_hops", None)
            if need_new_rev:
                store["revision"] = secrets.token_hex(24)
                switched_route = True

            vm_installed = self._is_vm_storage_initialized(prof_dir)
            keep_guest_locale = bool(
                vm_installed
                and old_cfg.get("timezone")
                and re.match(r"^[A-Za-z]{2,3}_[A-Za-z]{2,3}\.UTF-8$", str(old_cfg.get("locale") or ""))
                and re.match(r"^[A-Za-z]{2,3}(-[A-Za-z0-9]{2,8})*$", str(old_cfg.get("browser_language") or ""))
            )
            new_cfg = {
                **{k: v for k, v in old_cfg.items() if k not in ("proxy_url", "proxy_revision")},
                "proxy_url": f"socks5://cage:{store['auth']}@127.0.0.1:{store['port']}",
                "proxy_revision": str(store["revision"]),
                "dns_url": str(old_cfg.get("dns_url") or "https://1.1.1.1/dns-query"),
                "timezone": str(old_cfg["timezone"]) if keep_guest_locale else tz,
                "locale": str(old_cfg["locale"]) if keep_guest_locale else loc,
                "browser_language": str(old_cfg["browser_language"]) if keep_guest_locale else bl,
                "exit_policy": {"mode": "dynamic", "scope": "any"},
            }
            _write_cage_private_json(src_file, store)
            _write_cage_private_json(cfg_path, new_cfg)
        elif not hot_applied:
            # Keep user's selected YAML node intact, only persist the added Guardline source
            _write_cage_private_json(src_file, store)
            if not old_cfg.get("proxy_url"):
                new_cfg = {
                    **old_cfg,
                    "proxy_url": f"socks5://cage:{store['auth']}@127.0.0.1:{store['port']}",
                    "dns_url": "https://1.1.1.1/dns-query",
                    "timezone": tz,
                    "locale": loc,
                    "browser_language": bl,
                    "exit_policy": {"mode": "dynamic", "scope": "any"},
                }
                if store.get("revision"):
                    new_cfg["proxy_revision"] = str(store["revision"])
                _write_cage_private_json(cfg_path, new_cfg)

        # Fallback cold apply if controller was not alive or hot-apply returned an error
        if force_select_bridge and not hot_applied:
            was_embedded = bool(self._running)
            alive, _cpid = self._is_controller_alive()
            vm_was_on = alive and self._vm_is_on()
            root = self._find_or_unpack_engine(allow_unpack=True)
            if root:
                if alive or was_embedded:
                    self._run_cage_json(["stop"], timeout=45.0)
                    self._running = False
                    self._workbench_url = ""
                else:
                    self._run_cage_json(["proxy-stop"], timeout=20.0)
                self._run_cage_json(["proxy-start"], timeout=30.0)
                if was_embedded:
                    return self.start_embedded(_skip_auto_sync=True, boot=vm_was_on)

        if self._running:
            self._follow_env_browser_bg()
        mode, desc = self._describe_bridge_egress()
        st = self.status(probe_virt=False)
        st["switched"] = switched_route or force_select_bridge
        st["message"] = (
            f"虚拟机网络已恢复（{desc}）。"
            if (force_select_bridge or apply_bridge_now)
            else f"虚拟机网络已更新（{desc}）。"
        )
        return st

    def export_upstream_yaml(self, target_dir: Path | None = None) -> dict:
        """导出可供 Cage 直接导入的节点 YAML（优先导出本机代理上游节点，若使用硬件路由器则一并附带 Guardline 网络节点）。"""
        import yaml
        bport = self._socks_bridge.ensure_started()
        try:
            self.sync_guardline_env(force_select_bridge=False)
            self.sync_theme()
        except Exception:
            pass

        gl_proxy = {
            "name": GL_BRIDGE_NODE_NAME,
            "type": "socks5",
            "server": "127.0.0.1",
            "port": bport,
            "username": self._socks_bridge.username,
            "password": self._socks_bridge.password,
            "udp": False,
        }
        clean_proxies = [gl_proxy]

        src_yaml = self._app_dir / "mihomo" / "config.yaml"
        if src_yaml.is_file():
            try:
                doc = yaml.safe_load(src_yaml.read_text("utf-8", "replace")) or {}
                proxies = doc.get("proxies") or []
                if isinstance(proxies, list):
                    for p in proxies:
                        if isinstance(p, dict) and str(p.get("server") or "").strip() not in ("", "127.0.0.1", "localhost", "::1"):
                            clean_proxies.append(p)
            except Exception:
                pass

        try:
            out_dir = target_dir or (self._app_dir / "cage_exports")
            out_dir.mkdir(parents=True, exist_ok=True)
            out_file = out_dir / "guardline-upstream-for-cage.yaml"
            export_doc = {
                "proxies": clean_proxies,
                "proxy-groups": [
                    {
                        "name": "Proxy",
                        "type": "select",
                        "proxies": [str(p.get("name")) for p in clean_proxies if p.get("name")],
                    }
                ],
            }
            out_file.write_text(yaml.safe_dump(export_doc, allow_unicode=True, sort_keys=False), encoding="utf-8")
            if IS_WIN:
                subprocess.Popen(["explorer.exe", f"/select,{out_file}"])
            elif IS_MAC:
                subprocess.Popen(["open", "-R", str(out_file)])
            return {
                "ok": True,
                "path": str(out_file),
                "count": len(clean_proxies),
                "message": f"已导出 {len(clean_proxies)} 个可用节点（含 Guardline 网络）至 {out_file.name}",
            }
        except Exception as e:
            return {"ok": False, "error": f"导出节点失败：{plain_err(e)}"}
