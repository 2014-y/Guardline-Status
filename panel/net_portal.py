"""公共网络网页认证。

酒店、校园、公共热点要先在网页上登录才能上网，而出口保护要等代理确认后才放行，两边互相等待，认证页一直打不开。

两种情况，用同一个认证窗口处理：
  · 通过 Guardline 设备上网：设备上的认证通道（gl-portal）另开一个只供认证窗口使用的本地代理，窗口经它直连上级网络；
    电脑上的其他软件仍被设备的放行闸挡住。登录完成后通道立即关闭，设备重新核验出口再放行。
  · 电脑直接连接公共 Wi‑Fi：认证窗口不走系统代理，直接访问认证页；系统代理设置不变。
"""
from __future__ import annotations

import http.client
import json
import re
import socket
import sys
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit

import net_portal_dev

IS_WIN = sys.platform == "win32"
IS_MAC = sys.platform == "darwin"

PROXY_PORT = 17890
STATUS_PORT = 17891
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"
PROBES = (   # 网址、正常时的状态码、正常时正文开头
    ("http://connect.rom.miui.com/generate_204", 204, b""),
    ("http://www.msftconnecttest.com/connecttest.txt", 200, b"Microsoft Connect Test"),
    ("http://captive.apple.com/hotspot-detect.html", 200, b"<HTML><HEAD><TITLE>Success"),
)
LANDING = "http://captive.apple.com/hotspot-detect.html"   # 认证系统没给出地址时打开它，由认证系统自行跳转
NEED = ("portal", "blocked")


def clean_url(text: str) -> str:
    """用户手动输入的认证地址：补上 http://，只接受网页地址。"""
    s = re.sub(r"[\s\u3000]+", "", str(text or "")).replace("。", ".").replace("：", ":").replace("／", "/")
    if not s:
        return ""
    if "://" not in s:
        s = "http://" + s
    try:
        u = urlsplit(s)
        ok = u.scheme.lower() in ("http", "https") and u.hostname and re.fullmatch(r"[A-Za-z0-9.\-]+", u.hostname) and (u.port or 1)
    except ValueError:
        ok = False
    return s[:1500] if ok and not re.search(r"[\"'<>\\]", s) else ""


def _one(url: str, want: int, head: bytes, proxy, dial, timeout: float):
    """→ ('online'|'portal'|'', 跳转地址)"""
    u = urlsplit(url)
    host, port = proxy or (u.hostname, 80)
    c = _Http(host, port, timeout=timeout)
    try:
        if dial is not None:
            c.sock = dial(port)
            c.sock.settimeout(timeout)
        c.request("GET", url if proxy else (u.path or "/"), headers={"Host": u.netloc, "User-Agent": UA, "Accept": "*/*", "Connection": "close"})
        r = c.getresponse()
        body = r.read(4096)
        if r.status == want and body.lstrip()[:len(head)].lower() == head.lower() and (head or not body):
            return "online", ""
        if r.status in (301, 302, 303, 307, 308):
            return "portal", clean_url(r.getheader("Location") or "")
        if r.status in (200, 401, 403, 511) and body.strip():
            return "portal", ""
    except Exception:          # 含 SSH 通道打不开
        pass
    finally:
        c.end()
    return "", ""


class _Http(http.client.HTTPConnection):
    """SSH 通道一关闭，还没读到的内容就没了（普通连接不会），所以读完响应再真正关闭。"""
    hold = None

    def close(self):
        self.hold, self.sock = self.sock or self.hold, None
        super().close()

    def end(self):
        self.close()
        if self.hold is not None:
            self.hold.close()


def probe(proxy=None, dial=None, timeout: float = 5.0) -> tuple[str, str]:
    """探测是否需要网页认证。返回 (online|portal|blocked, 认证地址)。不经过系统代理。"""
    out: list = [None] * len(PROBES)

    def work(i, p):
        out[i] = _one(*p, proxy, dial, timeout)

    ts = [threading.Thread(target=work, args=(i, p), daemon=True) for i, p in enumerate(PROBES)]
    for t in ts:
        t.start()
    end = time.monotonic() + timeout + 1.5
    for t in ts:
        t.join(max(0.05, end - time.monotonic()))
    res = [x for x in out if x]
    hits = [u for k, u in res if k == "portal"]
    # 有的认证系统专门放行某一家的检测网址，所以不能只看一个：被引导的不少于正常的，就按需要认证处理
    if sum(k == "online" for k, _ in res) > len(hits):
        return "online", ""
    return ("portal", next((u for u in hits if u), "")) if hits else ("blocked", "")


def win_portal_hint() -> bool:
    """系统判断“已连上网络但不能上网”（可能需要网页登录）。只调一次系统接口，不产生流量；系统版本较旧时返回 False。"""
    if not IS_WIN:
        return False
    import ctypes

    class Hint(ctypes.Structure):
        _fields_ = [("level", ctypes.c_int), ("cost", ctypes.c_int), ("a", ctypes.c_ubyte), ("b", ctypes.c_ubyte), ("c", ctypes.c_ubyte)]

    try:
        h = Hint()
        return ctypes.windll.iphlpapi.GetNetworkConnectivityHint(ctypes.byref(h)) == 0 and h.level in (2, 4)   # 系统代理开着时，需要登录的网络会被系统判成“仅本地网络”
    except (AttributeError, OSError):
        return False


class PortalCenter:
    def __init__(self, bridge, api, app_dir: Path, here: Path, icon: Path, portal_dev=None):
        self._portal_dev = portal_dev if portal_dev is not None else net_portal_dev
        self.b, self.api = bridge, api
        self.here = here
        self.lock = threading.RLock()
        self.wake = threading.Event()
        self.stopped = False
        self.route = ""            # device=经设备认证；local=本机直连认证
        self.state = ""            # ''/checking/portal/blocked/done/expired/failed
        self.url = ""
        self.left = 0
        self.note = ""             # 失败原因
        self.busy = False          # 正在处理用户点击
        self.want = 0.0            # 用户在这个时间前主动要求打开
        self._seq = None           # 已自动打开过的那一次（设备重新开始认证时会变）
        self._via = "lan"          # 认证通道走局域网直连，或经 SSH 转发
        self._fwd = None
        self._host = ""
        self._installed: dict[str, float] = {}   # 设备 → 上次安装的时间（失败后隔一段时间再试）
        self._closed_since = 0.0
        self._done_at = 0.0
        self._auto_local = 0.0
        self._off_since = 0.0
        self._asked = True         # 这次切换 Wi‑Fi 后是否已主动检测过
        self._ask_at = 0.0
        self._follow = 0.0         # 主动检测后，跟踪设备状态到这个时间
        self._mute = 0.0           # 用户刚取消，等设备端也停下来之前不更新
        self._net = ("", "")       # 正在处理的是哪个网络：(经设备|本机, 上级网络地址)
        self._skip = (("", ""), 0.0)   # 用户选了“暂不登录”的网络与到期时间：期间不再自动打开或提示
        self.win = _make_window(self, app_dir, icon)

    # ---------------------------------------------------------------- 给界面
    def ui(self) -> dict:
        with self.lock:
            return {"state": self.state, "route": self.route, "left": self.left, "note": self.note, "busy": self.busy,
                    "win": self.win.opened, "host": (urlsplit(self.url).hostname or "") if self.url else "",
                    "last": self._last_addr(), "gw": self._net[1] if self.route == "local" and re.fullmatch(r"[\d.]{7,15}", self._net[1]) else ""}

    def _last_addr(self) -> str:
        return str(self.b._cfg.get("portal_addr") or "")

    # ---------------------------------------------------------------- 设备端
    def _device_online(self) -> bool:
        return bool(self.b._router is not None and self.b._status == "online" and self.b._fast)

    def _gate(self) -> str:
        return str((self.b._fast or {}).get("gate") or "").strip()

    def _uplink(self) -> bool:
        return bool(self.b._wan_devs())

    def _dial(self, port: int):
        """连到设备上的端口。局域网直连不通时改经已登录的 SSH 转发。"""
        if self._via == "lan":
            return socket.create_connection((self._host, port), 3)
        t = self.b._router.cli.get_transport()
        return t.open_channel("direct-tcpip", (self._host, port), ("127.0.0.1", 0), timeout=5)

    def _get(self, path: str) -> dict | None:
        """读状态 / 发指令。组件不存在或打不开时返回 None。"""
        for via in ("lan", "ssh") if self._via == "lan" else ("ssh", "lan"):
            old, self._via = self._via, via
            c = _Http(self._host, STATUS_PORT, timeout=4)
            try:
                c.sock = self._dial(STATUS_PORT)
                c.sock.settimeout(4)
                c.request("GET", path, headers={"Connection": "close"})
                r = c.getresponse()
                d = json.loads(r.read(4096).decode("utf-8", "ignore"))
                if r.status == 200 and isinstance(d, dict):
                    return d
            except Exception:
                pass
            finally:
                c.end()
            self._via = old
            if self._installed.get(self._host, 0) <= 0:
                break     # 还没装过组件，不必再试第二条路
        return None

    def _status(self) -> dict | None:
        d = self._get("/status.json")
        if d and d.get("app") == "gl-portal":
            return d
        if self._installed.get(self._host, 0) > 0:      # 状态页打不开但通道是通的：自己探测
            try:
                self._dial(PROXY_PORT).close()
            except Exception:
                return None
            k, u = probe((self._host, PROXY_PORT), self._dial)
            return {"app": "gl-portal", "v": self._portal_dev.VER, "state": "done" if k == "online" else k, "url": u, "left": 0,
                    "seq": -1 if self._seq is None else self._seq}
        return None

    def _install(self) -> bool:
        """把认证通道组件装到设备上：管理员模式直接执行；普通模式用签名组件包，由设备校验后执行。"""
        rt, host = self.b._router, self._host
        self._installed[host] = -time.monotonic()
        if not self._portal_dev.INSTALL and not self.b._use_glrpc:
            self.note = "源码版未附带设备端认证组件"
            return False
        try:
            if self.b._use_glrpc:
                cap = next((p for p in (self.here / "portal_capsule.dat", self.here / ".portal_capsule.dat") if p.is_file()), None)
                if cap is None:
                    self.note = "未附带设备端认证组件"
                    return False
                rc, out, err = rt.run("GLRPC upgrade", timeout=45, stdin_data=cap.read_bytes())
            else:
                rc, out, err = rt.run("cat > /tmp/gl-portal-setup.sh && sh /tmp/gl-portal-setup.sh; r=$?; rm -f /tmp/gl-portal-setup.sh; exit $r",
                                      timeout=45, stdin_data=self._portal_dev.INSTALL.encode("utf-8"))
        except Exception as e:
            print("[portal] 组件安装中断：", repr(e)[:200])
            return False
        ok = "GL_PORTAL_OK" in (out or "") or (rc == 0 and "CAPSULE" in (out or "") and "_OK" in (out or ""))
        print(f"[portal] {time.strftime('%Y-%m-%d %H:%M:%S')} 设备组件安装{'完成' if ok else '失败'} rc={rc} {(err or '').strip()[:160]}")
        if not ok:
            self.note = "当前设备版本不支持自动认证，请先升级设备或联系管理员"
            return False
        self._installed[host] = time.monotonic()
        self.b._audit.log_event("user_op", "info", "portal_setup", "安装公共网络认证组件")
        for _ in range(20):
            if self._get("/status.json"):
                return True
            time.sleep(0.5)
        return True

    def _ready(self, force=False) -> dict | None:
        """拿到设备端状态；没有组件或版本较旧时先安装。自动安装失败后 10 分钟内不再重试，用户点击时立即重试。"""
        d = self._status()
        if d and int(d.get("v") or 0) >= self._portal_dev.VER:
            return d
        at = self._installed.get(self._host, 0)
        if not force and at and time.monotonic() - abs(at) < 600:
            return d
        return self._status() if self._install() else d

    # ---------------------------------------------------------------- 后台循环
    def start(self):
        threading.Thread(target=self._loop, daemon=True, name="net-portal").start()

    def shutdown(self):
        self.stopped = True
        self.wake.set()
        self.win.close()
        self._stop_fwd()

    def on_connect(self):
        """用户刚切换上级 Wi‑Fi：三分钟内识别到需要认证就直接打开认证页。"""
        self.want = time.monotonic() + 180
        self._asked = False
        self._seq = None
        self._skip = (("", ""), 0.0)
        self._set("", "")
        self.wake.set()

    def _loop(self):
        time.sleep(4)
        while not self.stopped:
            pause = 3.0
            try:
                if not self.busy:
                    pause = self._tick()
            except Exception as e:
                print("[portal] ", repr(e)[:200])
            self.wake.wait(pause)
            self.wake.clear()

    def _set(self, state: str, route: str | None = None, **kw):
        with self.lock:
            self.state = state
            if route is not None:
                self.route = route
            for k, v in kw.items():
                setattr(self, k, v)
            if state not in NEED:
                self.left = 0

    def _tick(self) -> float:
        now = time.monotonic()
        if now < self._mute:
            return 1.0
        if self.route == "local" and (self.win.opened or self.state in NEED):
            return self._tick_local()
        if not self._device_online():
            self._closed_since = 0.0
            if self.route == "device" and self.state:
                if self.win.opened:
                    return 2.0           # 连接短暂中断，窗口先留着
                self._set("", "")
            # 没登录设备，或记住的设备不在这个网络里（连不上已超过 10 秒）
            self._off_since = self._off_since or now
            if (self.b._router is None or now - self._off_since > 10) and now - self._auto_local > 15:
                self._auto_local = now
                self._auto_check_local()
            return 3.0
        self._off_since = 0.0
        host = self.b._current_host()
        if host != self._host:
            self._host, self._via, self._seq, self._closed_since = host, "lan", None, 0.0
            self._set("", "")
            self._stop_fwd()
        if self.state == "done":
            if self.win.opened and now - self._done_at > 2.5:
                self.win.close()
            if self._gate() in ("open", "none") or now - self._done_at > 90:
                self._set("", "")
            return 1.0
        gate = self._gate()
        if gate not in ("closed", "checking") and self.state not in NEED and now > self._follow:
            self._closed_since = 0.0
            if self.state:
                self._set("", "")
            if self._suspect(now) and self._uplink() and probe(timeout=4)[0] != "online" and self._ready() is not None:
                self._get("/cgi-bin/ctl?start")          # 让设备立即检测，不等它连续几分钟失败后才关闭放行
                self._follow = time.monotonic() + 25
                return 1.0
            return 3.0
        if not self._uplink():
            self._closed_since = 0.0
            if self.state in NEED:
                self._set("", "")
                self.win.close()
            return 2.0
        self._closed_since = self._closed_since or now
        # 放行闸刚关上时多半只是代理在启动，稍等再介入；刚切换过 Wi‑Fi 或用户正在等，就不等
        if now - self._closed_since < 8 and now > self.want and self.state not in NEED:
            return 1.0
        d = self._ready()
        if d is None:
            if now < self.want and self.note:
                self._set("failed", "device")
            return 4.0
        self._apply(d)
        return 1.5 if self.state in NEED else 3.0

    def _skipped(self, net: tuple) -> bool:
        now = time.monotonic()
        return net == self._skip[0] and now < self._skip[1] and now > self.want

    def _suspect(self, now: float) -> bool:
        """放行闸还开着，但可能需要认证：刚切换上级 Wi‑Fi，或设备已报告出口没有响应。"""
        if now < self.want and not self._asked and now - (self.want - 180) > 3:
            self._asked = True
            self._ask_at = now
            return True
        ipg = (self.b._fast or {}).get("ipguard") or {}
        if ipg.get("reason") == "no_data" and now - self._ask_at > 90 and now > self._skip[1]:
            self._ask_at = now
            return True
        return False

    def _apply(self, d: dict):
        """把设备端状态反映到面板；识别到新的一次认证时打开窗口。"""
        st, seq = str(d.get("state") or ""), d.get("seq")
        if d.get("dev"):
            self._net = ("device", f"{d.get('dev')}/{d.get('ip')}")
        if self._seq == -1 and self.state == "portal":
            self._seq = seq                              # 之前是自己探测出来的，现在读到了设备端的编号：还是同一次
        if self._skipped(self._net):
            return
        if st in NEED:
            self._set(st, "device", url=clean_url(d.get("url") or ""), left=int(d.get("left") or 0), note="")
            if st == "portal" and seq != self._seq:      # 先报“不通”再报“需要认证”也算新的一次
                self._seq = seq
                self._announce()
            return
        if self.state in NEED and self.route == "device":
            if st in ("done", "online", "open"):
                self._finish()
            elif st in ("expired", "stopped"):
                self.win.close()
                self._set("expired" if st == "expired" else "", "device" if st == "expired" else "")
            return
        if st == "expired" and self.state != "expired":
            self._set("expired", "device")
        elif st in ("online", "open", "idle", "stopped") and self.state in ("expired", "failed", "checking"):
            self._set("", "")

    def _finish(self):
        self._done_at = time.monotonic()
        self._set("done", url="", note="")
        self.win.done("登录成功，正在恢复网络" if self.route == "device" else "登录成功，网络已恢复")
        self.b._force.set()
        self.b._audit.log_event("user_op", "info", "portal_done", "公共网络认证完成")

    def _announce(self):
        """识别到需要认证：面板正在使用就直接打开认证页；收在托盘里时只发系统提醒，不弹窗口。"""
        if time.monotonic() < self.want or self.api.panel_showing():
            self._show()
        else:
            self.api.cage_notice("当前网络需要网页认证", "打开面板即可登录当前公共网络。")

    # ---------------------------------------------------------------- 本机直连
    def _auto_check_local(self):
        """没有连接设备、系统代理又开着时，系统自带的登录提示会被代理挡住，由面板代为打开。"""
        if self.state or not win_portal_hint() or not self.api.system_proxy_on():
            return
        self._net = self._local_net()
        if self._skipped(self._net):
            return
        k, u = probe()
        if k == "portal":
            self._set("portal", "local", url=u, note="")
            self._announce()

    @staticmethod
    def _local_net() -> tuple:
        from local_monitor import default_next_hop
        return "local", default_next_hop()

    def _tick_local(self) -> float:
        if self.state == "done":
            if time.monotonic() - self._done_at > 2.5:
                self.win.close()
                self._set("", "")
            return 1.0
        if self._device_online() and not self.win.opened:
            self._set("", "")
            return 1.0
        k, u = probe()
        if k == "online":
            if self.state in NEED:
                self._finish()
            return 1.0
        self._set(k if self.state != "portal" else "portal", "local", url=u or self.url)
        return 3.0

    # ---------------------------------------------------------------- 用户操作
    def open(self, addr: str = "") -> dict:
        """打开认证页面。addr 为手动输入的认证地址。"""
        url = clean_url(addr)
        if addr and not url:
            return {"ok": False, "error": "请输入正确的认证地址，例如 10.1.1.1 或 http://login.example.com"}
        if self.busy:
            return {"ok": False, "error": "正在检测当前网络，请稍候"}
        self.busy, self.note, self._mute, self._skip = True, "", 0.0, (("", ""), 0.0)
        try:
            if url:
                self.b._cfg["portal_addr"] = addr.strip()[:300]
                self.api.save_config()
            r = self._open_device(url) if self._device_online() and self._gate() != "none" else self._open_local(url)
            if not r.get("ok"):
                self.note = r.get("error") or ""
            return r
        finally:
            self.busy = False
            self.wake.set()

    def _open_device(self, url: str) -> dict:
        self._host = self._host or self.b._current_host()
        if not self._uplink():
            return {"ok": False, "error": "设备尚未连接上级网络，请先连接 Wi‑Fi 或接入网线"}
        d = self._ready(force=True)
        if d is None:
            return {"ok": False, "error": self.note or "设备认证组件未响应，请稍后重试"}
        if d.get("state") not in NEED:
            if self._gate() == "open" and not url and probe()[0] == "online":
                return {"ok": True, "online": True}
            self._get("/cgi-bin/ctl?start")
            end = time.monotonic() + 22
            while time.monotonic() < end:
                time.sleep(0.8)
                d = self._status() or d
                if d.get("state") in ("portal", "blocked", "online", "done", "nocore"):
                    break
        st = d.get("state")
        if st in ("online", "done", "open"):
            self._set("", "")
            self.b._force.set()
            return {"ok": True, "online": True}
        if st == "nocore":
            return {"ok": False, "error": "设备上的代理程序不可用，无法打开认证通道，请重启设备后重试"}
        if st not in NEED:
            return {"ok": False, "error": "设备未能完成检测，请稍后重试"}
        self._seq, self._net = d.get("seq"), ("device", f"{d.get('dev')}/{d.get('ip')}")
        self._set(st, "device", url=url or clean_url(d.get("url") or ""), left=int(d.get("left") or 0), note="")
        if st == "blocked" and not url:
            return {"ok": True, "manual": True}
        self._show(url)
        return {"ok": True, "opened": True}

    def _open_local(self, url: str) -> dict:
        k, u = probe()
        if k == "online":
            if self.route == "local":
                self._set("", "")
            return {"ok": True, "online": True}
        self._net = self._local_net()
        self._set(k, "local", url=url or u, note="")
        if k == "blocked" and not url:
            return {"ok": True, "manual": True}
        self._show(url)
        return {"ok": True, "opened": True}

    def check(self) -> dict:
        """“已完成登录”：立即再探测一次。"""
        if self.route == "device" and self._host:
            self._get("/cgi-bin/ctl?check")
        self.wake.set()
        return {"ok": True}

    def cancel(self) -> dict:
        """不再认证：关闭窗口和认证通道。30 分钟内不再为同一个网络自动打开；换网络或用户手动打开时照常。"""
        self._mute = time.monotonic() + 6
        self._skip = (self._net, time.monotonic() + 1800)
        self.want = self._follow = 0.0
        if self.route == "device" and self._host and self.state in NEED:
            threading.Thread(target=self._get, args=("/cgi-bin/ctl?stop",), daemon=True).start()
        self.win.close()
        self._set("", "")
        return {"ok": True}

    # ---------------------------------------------------------------- 认证窗口
    def _show(self, url: str = ""):
        proxy = ""
        if self.route == "device":
            proxy = f"{self._host}:{PROXY_PORT}"
            try:
                self._dial(PROXY_PORT).close()
            except Exception:
                self._via = "ssh"
            if self._via == "ssh":
                proxy = self._start_fwd() or proxy
        self.win.open(url or self.url or LANDING, proxy)

    def _start_fwd(self) -> str:
        """局域网直连不到通道端口时，在本机开一个只供认证窗口使用的转发口。"""
        if self._fwd is None:
            s = socket.create_server(("127.0.0.1", 0))
            self._fwd = s

            def pump(a, b):
                try:
                    while True:
                        x = a.recv(32768)
                        if not x:
                            break
                        b.sendall(x)
                except Exception:
                    pass
                for z in (a, b):
                    try:
                        z.close()
                    except Exception:
                        pass

            def serve():
                while True:
                    try:
                        c, _ = s.accept()
                    except OSError:
                        return
                    try:
                        r = self._dial(PROXY_PORT)
                    except Exception:
                        c.close()
                        continue
                    threading.Thread(target=pump, args=(c, r), daemon=True).start()
                    threading.Thread(target=pump, args=(r, c), daemon=True).start()

            threading.Thread(target=serve, daemon=True, name="portal-fwd").start()
        return "127.0.0.1:%d" % self._fwd.getsockname()[1]

    def _stop_fwd(self):
        s, self._fwd = self._fwd, None
        if s is not None:
            try:
                s.close()
            except OSError:
                pass


# ==================================================================== 窗口
TIP = "请在下方页面完成登录，成功后窗口会自动关闭"
TIP_CERT = "认证页的证书无法验证，公共网络较常见。确认所连 Wi‑Fi 无误后，点“高级”，再点“继续访问”"
TIP_FAIL = "网页打不开，请点“刷新页面”；仍打不开时，请在面板中手动输入认证地址"
TITLE = "公共网络认证"


class _Window:
    """两个系统共用的部分。界面操作都排到界面线程上执行。"""

    def __init__(self, center: PortalCenter, app_dir: Path, icon: Path):
        self.c, self.app_dir, self.icon = center, app_dir, icon
        self.opened = False
        self.form = None
        self.proxy = None

    def ui(self, fn):
        def safe():
            try:
                fn()
            except Exception as e:
                print("[portal] 窗口：", repr(e)[:300])
        self.c.api._gui_call(safe)

    def look(self) -> dict:
        """面板当前的深浅色与主题色。"""
        try:
            from guardline_vm_theme import build_guardline_cage_appearance
            doc, _, bg = build_guardline_cage_appearance(self.c.api.theme_state())
            t = doc["lightTheme" if doc["mode"] == "light" else "darkTheme"]
            k = t["colors"]
            return {"dark": doc["mode"] != "light", "bg": bg, "ink": k["toolbarInk"], "muted": k["muted"], "accent": k["button"],
                    "accent_ink": k["buttonInk"], "btn": k["selected"], "line": k["line"], "ok": k["success"]}
        except Exception:
            return {"dark": True, "bg": "#000000", "ink": "#f3f3f5", "muted": "#9a9aa3", "accent": "#2f7cf6",
                    "accent_ink": "#ffffff", "btn": "#28282a", "line": "#252527", "ok": "#34d399"}

    def open(self, url: str, proxy: str):
        self.opened = True
        self.ui(lambda: self._open(url, proxy))

    def close(self):
        if self.opened or self.form is not None:
            self.opened = False
            self.ui(self._close)

    def done(self, text: str):
        if self.opened:
            self.ui(lambda: self._done(text))

    def _gone(self):
        """用户自己关掉了窗口。"""
        self.opened = False
        self.c.wake.set()

    def _open(self, url, proxy): ...
    def _close(self): ...
    def _done(self, text): ...


class _WinWindow(_Window):
    wv = None
    ready = False
    pending = ""

    def _open(self, url, proxy):
        if self.form is not None and self.proxy == proxy:
            self._go(url)
        else:
            self._close()
            self._build(proxy)
            self.pending = url
            self.form.Show()
        f = self.form
        from System.Windows.Forms import FormWindowState
        if f.WindowState == FormWindowState.Minimized:
            f.WindowState = FormWindowState.Normal
        f.Activate()
        self.c.api.raise_window(int(f.Handle.ToInt64()))

    def _go(self, url):
        if self.ready:
            self.wv.CoreWebView2.Navigate(url)
        else:
            self.pending = url

    def _build(self, proxy):
        import ctypes
        import System.Drawing as D
        import System.Windows.Forms as F
        from System.Drawing.Drawing2D import GraphicsPath, SmoothingMode
        from Microsoft.Web.WebView2.WinForms import WebView2, CoreWebView2CreationProperties
        k = self.look()
        col = lambda h: D.ColorTranslator.FromHtml(h)
        f = F.Form()
        f.Text = TITLE
        f.BackColor = col(k["bg"])
        f.AutoScaleMode = getattr(F.AutoScaleMode, "None")
        if self.icon.is_file():
            f.Icon = D.Icon(str(self.icon))
        try:
            z = max(1.0, ctypes.windll.user32.GetDpiForWindow(ctypes.c_void_p(int(f.Handle.ToInt64()))) / 96.0)
        except Exception:
            z = 1.0
        px = lambda n: int(round(n * z))
        area = F.Screen.FromPoint(F.Cursor.Position).WorkingArea
        f.StartPosition = F.FormStartPosition.Manual
        w, h = min(px(960), area.Width - px(40)), min(px(720), area.Height - px(40))
        f.SetBounds(area.X + (area.Width - w) // 2, area.Y + (area.Height - h) // 2, w, h)
        f.MinimumSize = D.Size(min(px(620), w), min(px(420), h))
        r, g, b = (int(k["bg"][i:i + 2], 16) for i in (1, 3, 5))
        for attr, val in ((20, int(k["dark"])), (35, r | g << 8 | b << 16)):
            v = ctypes.c_int(val)
            ctypes.windll.dwmapi.DwmSetWindowAttribute(ctypes.c_void_p(int(f.Handle.ToInt64())), attr, ctypes.byref(v), 4)

        font = lambda size, bold=False: D.Font("Microsoft YaHei UI", float(size * z), D.FontStyle.Bold if bold else D.FontStyle.Regular, D.GraphicsUnit.Pixel)
        bar = F.Panel()
        bar.Height, bar.Dock, bar.BackColor = px(60), F.DockStyle.Top, col(k["bg"])
        btns = [("已完成登录", True, self._on_check), ("刷新页面", False, self._on_reload), ("返回", False, self._on_back)]
        fb = font(13)
        self._keep = [fb]

        def rounded(rc, rad):
            p = GraphicsPath()
            d = rad * 2
            for x, y, a in ((rc.X, rc.Y, 180), (rc.Right - d, rc.Y, 270), (rc.Right - d, rc.Bottom - d, 0), (rc.X, rc.Bottom - d, 90)):
                p.AddArc(x, y, d, d, a, 90)
            p.CloseFigure()
            return p

        class Btn:
            def __init__(b_, text, main, fn):
                b_.main, b_.hot = main, False
                c = b_.ctl = F.Label()
                c.Text, c.Font, c.AutoSize, c.Cursor = text, fb, False, F.Cursors.Hand
                c.BackColor = col(k["bg"])
                c.Size = D.Size(F.TextRenderer.MeasureText(text, fb).Width + px(24), px(32))
                c.AccessibleName = text
                b_.h = (F.PaintEventHandler(b_.paint), F.MouseEventHandler(lambda s, e: fn()))
                c.Paint += b_.h[0]
                c.MouseClick += b_.h[1]
                c.MouseEnter += lambda s, e: b_.over(True)
                c.MouseLeave += lambda s, e: b_.over(False)

            def over(b_, on):
                b_.hot = on
                b_.ctl.Invalidate()

            def paint(b_, s, e):
                gr = e.Graphics
                gr.SmoothingMode = SmoothingMode.AntiAlias
                gr.Clear(col(k["bg"]))
                base = col(k["accent"] if b_.main else k["btn"])
                if b_.hot:
                    base = F.ControlPaint.Light(base, 0.15)
                rc = D.Rectangle(0, 0, b_.ctl.Width - 1, b_.ctl.Height - 1)
                path, brush = rounded(rc, px(8)), D.SolidBrush(base)
                gr.FillPath(brush, path)
                path.Dispose()
                brush.Dispose()
                F.TextRenderer.DrawText(gr, b_.ctl.Text, fb, D.Rectangle(0, 0, b_.ctl.Width, b_.ctl.Height), col(k["accent_ink"] if b_.main else k["ink"]),
                                        F.TextFormatFlags.HorizontalCenter | F.TextFormatFlags.VerticalCenter | F.TextFormatFlags.SingleLine | F.TextFormatFlags.NoPrefix)

        head, tip = F.Label(), F.Label()
        for lab, text, size, bold, color, y in ((head, "登录当前公共网络", 14, True, k["ink"], 10), (tip, TIP, 12, False, k["muted"], 32)):
            lab.Text, lab.Font, lab.ForeColor, lab.AutoSize = text, font(size, bold), col(color), False
            lab.AutoEllipsis, lab.UseMnemonic = True, False
            lab.Location, lab.Height = D.Point(px(18), px(y)), px(19)
            bar.Controls.Add(lab)
        self.head, self.tip, self.k, self.col = head, tip, k, col
        objs = [Btn(*x) for x in btns]
        for o in objs:
            bar.Controls.Add(o.ctl)
            o.ctl.BringToFront()

        def place(*_):
            x = bar.ClientSize.Width - px(16)
            for o in objs:
                x -= o.ctl.Width
                o.ctl.Location = D.Point(x, (bar.Height - o.ctl.Height) // 2)
                x -= px(8)
            head.Width = tip.Width = max(px(60), x - px(24))

        wv = WebView2()
        wv.Dock = F.DockStyle.Fill
        props = CoreWebView2CreationProperties()
        udf = self.app_dir / ("portal_web" if proxy else "portal_web_direct")
        udf.mkdir(parents=True, exist_ok=True)
        props.UserDataFolder = str(udf)
        props.AdditionalBrowserArguments = (
            (f"--proxy-server=http://{proxy} --proxy-bypass-list=<-loopback>" if proxy else "--no-proxy-server")
            + " --disable-background-networking --disable-component-update --disable-sync --no-first-run --disable-quic"
              " --force-webrtc-ip-handling-policy=disable_non_proxied_udp --disable-features=DnsOverHttps")
        wv.CreationProperties = props
        wv.CoreWebView2InitializationCompleted += self._on_init
        wv.DefaultBackgroundColor = D.Color.White
        f.Controls.Add(wv)
        f.Controls.Add(bar)
        bar.SizeChanged += place
        f.FormClosed += self._on_closed
        self._keep += [objs, place, bar]
        self.form, self.wv, self.ready, self.proxy = f, wv, False, proxy
        place()
        wv.EnsureCoreWebView2Async(None)

    def _on_init(self, s, e):
        try:
            if self.wv is None or not self.wv.Equals(s):
                return
            if not e.IsSuccess or self.wv.CoreWebView2 is None:
                self.tip.Text = "页面组件启动失败，请关闭窗口后重试；仍无法打开时，请在修复中心处理“界面显示”"
                print("[portal] 页面组件启动失败：", str(e.InitializationException)[:200])
                return
            core = self.wv.CoreWebView2
            st = core.Settings
            st.AreDevToolsEnabled = False
            st.IsStatusBarEnabled = False
            st.IsPasswordAutosaveEnabled = False

            def new_win(_s, ev):       # 认证页里“在新窗口打开”的链接，仍在本窗口打开
                ev.Handled = True
                if str(ev.Uri).startswith(("http://", "https://")):
                    core.Navigate(ev.Uri)

            def no_download(_s, ev):
                ev.Cancel = True

            def source(_s, ev):
                host = urlsplit(str(core.Source)).hostname or ""
                self.form.Text = f"{TITLE} - {host}" if host else TITLE

            def loaded(_s, ev):        # 打不开时说明原因和下一步；证书问题由用户自己决定是否继续，不代为跳过
                if self.form is None:
                    return
                code = 0 if ev.IsSuccess else int(ev.WebErrorStatus)
                if code != 14:         # 14：页面自己换了地址，不算失败
                    self.tip.Text = TIP if ev.IsSuccess else TIP_CERT if 1 <= code <= 5 else TIP_FAIL

            self._hk = (new_win, no_download, source, loaded)
            core.NavigationCompleted += loaded
            core.NewWindowRequested += new_win
            core.DownloadStarting += no_download
            core.SourceChanged += source
            self.ready = True
            if self.pending:
                core.Navigate(self.pending)
                self.pending = ""
        except Exception as ex:
            print("[portal] 页面组件：", repr(ex)[:300])

    def _on_check(self):
        self.tip.Text = "正在确认网络状态…"
        self.c.check()

    def _on_reload(self):
        if self.ready:
            self.tip.Text = TIP
            self.wv.CoreWebView2.Reload()

    def _on_back(self):
        if self.ready and self.wv.CoreWebView2.CanGoBack:
            self.wv.CoreWebView2.GoBack()

    def _done(self, text):
        self.head.Text = text
        self.head.ForeColor = self.col(self.k["ok"])
        self.tip.Text = "窗口即将自动关闭"

    def _on_closed(self, s, e):
        wv, self.wv, self.form, self.ready = self.wv, None, None, False
        if wv is not None:
            try:
                wv.Dispose()
            except Exception:
                pass
        if self.opened:
            self._gone()

    def _close(self):
        if self.form is not None:
            self.form.Close()


class _MacWindow(_Window):
    """macOS：独立窗口里的 WKWebView，用单独的数据存储，并只给它指定代理。"""
    wv = None
    _dele = None
    trust: set = set()
    asking = False

    def __init__(self, *a):
        super().__init__(*a)
        self.asks: list = []       # 正贴在窗口上的询问框

    def _delegate(self):
        import objc
        from Foundation import NSObject
        me = self
        if _MacWindow._dele is None:
            class GLPortalDelegate(NSObject):
                def windowWillClose_(self, n):
                    self.owner._mac_closed()

                def webView_createWebViewWithConfiguration_forNavigationAction_windowFeatures_(self, wv, cfg, act, feat):
                    wv.loadRequest_(act.request())
                    return None

                def webView_didCommitNavigation_(self, wv, nav):
                    u = wv.URL()
                    h = str(u.host() or "") if u is not None else ""
                    if self.owner.form is not None:
                        self.owner.form.setTitle_(f"{TITLE} - {h}" if h else TITLE)

                def webView_didFinishNavigation_(self, wv, nav):
                    if self.owner.form is not None:
                        self.owner.tip.setStringValue_(TIP)

                def webView_didFailProvisionalNavigation_withError_(self, wv, nav, err):
                    self.owner._mac_failed(int(err.code()), err.userInfo())

                # 证书：默认按系统规则验证；只有用户确认过“继续访问”的那个地址才放行，关掉窗口就失效
                def webView_didReceiveAuthenticationChallenge_completionHandler_(self, wv, ch, done):
                    from Foundation import NSURLCredential
                    sp = ch.protectionSpace()
                    if str(sp.authenticationMethod()) == "NSURLAuthenticationMethodServerTrust" and str(sp.host()) in self.owner.trust:
                        done(0, NSURLCredential.credentialForTrust_(sp.serverTrust()))
                    else:
                        done(1, None)

                # 有的认证页用网页弹框让用户同意须知，不处理的话点“登录”没有反应
                def webView_runJavaScriptAlertPanelWithMessage_initiatedByFrame_completionHandler_(self, wv, msg, frame, done):
                    self.owner._mac_ask(str(msg or ""), "", ("好",), lambda i: done())

                def webView_runJavaScriptConfirmPanelWithMessage_initiatedByFrame_completionHandler_(self, wv, msg, frame, done):
                    self.owner._mac_ask(str(msg or ""), "", ("好", "取消"), lambda i: done(i == 0))

                def goCheck_(self, s):
                    self.owner.tip.setStringValue_("正在确认网络状态…")
                    self.owner.c.check()

                def goReload_(self, s):
                    self.owner.tip.setStringValue_(TIP)
                    self.owner.wv.reload_(None)

                def goBack_(self, s):
                    self.owner.wv.goBack_(None)
            _MacWindow._dele = GLPortalDelegate
        d = _MacWindow._dele.alloc().init()
        d.owner = me
        return d

    @staticmethod
    def _store(proxy: str):
        """只给认证窗口指定代理的数据存储。系统的公开接口要 macOS 14，较早的系统用 WebKit 自带的配置项。"""
        import objc
        import WebKit
        from Foundation import NSURL
        try:
            cls = objc.lookUpClass("_WKWebsiteDataStoreConfiguration")
            cfg = cls.alloc()
            cfg = cfg.initNonPersistentConfiguration() if cfg.respondsToSelector_("initNonPersistentConfiguration") else cfg.init()
            if proxy:
                u = NSURL.URLWithString_("http://" + proxy)
                cfg.setHTTPProxy_(u)
                cfg.setHTTPSProxy_(u)
            return WebKit.WKWebsiteDataStore.alloc()._initWithConfiguration_(cfg)
        except Exception as e:
            print("[portal] 数据存储：", repr(e)[:200])
        return None

    def _open(self, url, proxy):
        import AppKit
        import WebKit
        from Foundation import NSURL, NSURLRequest
        if self.form is None or self.proxy != proxy:
            self._close()
            k = self.look()
            w = AppKit.NSWindow.alloc().initWithContentRect_styleMask_backing_defer_(
                AppKit.NSMakeRect(0, 0, 960, 720), 1 | 2 | 4 | 8, AppKit.NSBackingStoreBuffered, False)
            w.setReleasedWhenClosed_(False)
            w.setTitle_(TITLE)
            w.setMinSize_(AppKit.NSSize(620, 420))
            w.setAppearance_(AppKit.NSAppearance.appearanceNamed_("NSAppearanceNameDarkAqua" if k["dark"] else "NSAppearanceNameAqua"))
            rgb = lambda h: AppKit.NSColor.colorWithSRGBRed_green_blue_alpha_(*(int(h[i:i + 2], 16) / 255.0 for i in (1, 3, 5)), 1.0)
            w.setBackgroundColor_(rgb(k["bg"]))
            box = w.contentView()
            W, H, B = box.bounds().size.width, box.bounds().size.height, 60.0
            dele = self._delegate()
            cfg = WebKit.WKWebViewConfiguration.alloc().init()
            store = self._store(proxy)
            if store is None and proxy:
                self.c.note = "当前系统版本不支持在面板内打开认证页"
                self.opened = False
                return
            if store is not None:
                cfg.setWebsiteDataStore_(store)
            wv = WebKit.WKWebView.alloc().initWithFrame_configuration_(AppKit.NSMakeRect(0, 0, W, H - B), cfg)
            wv.setAutoresizingMask_(AppKit.NSViewWidthSizable | AppKit.NSViewHeightSizable)
            wv.setUIDelegate_(dele)
            wv.setNavigationDelegate_(dele)
            box.addSubview_(wv)
            x = W - 16.0
            for text, main, act in (("已完成登录", True, b"goCheck:"), ("刷新页面", False, b"goReload:"), ("返回", False, b"goBack:")):
                b = AppKit.NSButton.buttonWithTitle_target_action_(text, dele, act)
                b.setBezelStyle_(1)
                b.setFont_(AppKit.NSFont.systemFontOfSize_(13))
                if main:
                    b.setKeyEquivalent_("\r")
                    if b.respondsToSelector_("setBezelColor:"):
                        b.setBezelColor_(rgb(k["accent"]))
                b.sizeToFit()
                bw = b.frame().size.width + 10
                x -= bw
                b.setFrame_(AppKit.NSMakeRect(x, H - B + (B - 30) / 2, bw, 30))
                b.setAutoresizingMask_(1 | 8)      # 贴右、贴上
                box.addSubview_(b)
                x -= 6
            labs = []
            for text, size, bold, color, y in (("登录当前公共网络", 14, True, k["ink"], H - 31), (TIP, 12, False, k["muted"], H - 51)):
                t = AppKit.NSTextField.labelWithString_(text)
                t.setFont_(AppKit.NSFont.boldSystemFontOfSize_(size) if bold else AppKit.NSFont.systemFontOfSize_(size))
                t.setTextColor_(rgb(color))
                t.setLineBreakMode_(4)
                t.setFrame_(AppKit.NSMakeRect(18, y, max(80, x - 24), 19))
                t.setAutoresizingMask_(2 | 8)
                box.addSubview_(t)
                labs.append(t)
            w.setDelegate_(dele)
            w.center()
            self.head, self.tip = labs
            self.form, self.wv, self.proxy, self.k, self._rgb, self._d = w, wv, proxy, k, rgb, dele
        self.wv.loadRequest_(NSURLRequest.requestWithURL_(NSURL.URLWithString_(url)))
        self.form.makeKeyAndOrderFront_(None)
        AppKit.NSApplication.sharedApplication().activateIgnoringOtherApps_(True)

    def _done(self, text):
        if self.form is not None:
            self.head.setStringValue_(text)
            self.head.setTextColor_(self._rgb(self.k["ok"]))
            self.tip.setStringValue_("窗口即将自动关闭")

    trust: set = set()

    def _mac_ask(self, title: str, text: str, btns: tuple, then):
        """贴在认证窗口上的询问框，选完后以“第几个按钮”调用 then。不阻塞主线程；窗口先关掉时按最后一个按钮处理。"""
        import AppKit
        if self.form is None:
            return then(len(btns) - 1)
        a = AppKit.NSAlert.alloc().init()
        a.setMessageText_(title[:300] or TITLE)
        a.setInformativeText_(text)
        for b in btns:
            a.addButtonWithTitle_(b)
        img = AppKit.NSImage.alloc().initWithContentsOfFile_(str(self.icon))
        if img is not None:
            a.setIcon_(img)
        a.window().setAppearance_(self.form.appearance())

        def end(code):
            if a in self.asks:
                self.asks.remove(a)
                then(min(max(int(code) - 1000, 0), len(btns) - 1))
        self.asks.append(a)
        a.beginSheetModalForWindow_completionHandler_(self.form, end)

    def _mac_drop_asks(self):
        for a in list(self.asks):
            try:
                self.form.endSheet_returnCode_(a.window(), 1000 + len(a.buttons()) - 1)
            except Exception:
                pass

    def _mac_failed(self, code: int, info):
        if self.form is None or code in (-999, 102):       # 页面自己换了地址，不算失败
            return
        u = info.get("NSErrorFailingURLKey") if info else None
        host = str(u.host() or "") if u is not None else ""
        self.tip.setStringValue_(TIP_FAIL)
        if not (-1204 <= code <= -1200 and host and host not in self.trust) or self.asking:
            return
        self.asking = True

        def chosen(i):
            self.asking = False
            if i == 0 and self.form is not None:
                from Foundation import NSURLRequest
                self.trust = self.trust | {host}
                self.tip.setStringValue_(TIP)
                self.wv.loadRequest_(NSURLRequest.requestWithURL_(u))
        self._mac_ask("认证页的证书无法验证", f"公共网络的认证页较常见。请确认所连 Wi‑Fi 无误，再继续访问 {host}。", ("继续访问", "取消"), chosen)

    def _mac_closed(self):
        self.trust, self.asking = set(), False
        wv, self.wv, self.form = self.wv, None, None
        if wv is not None:
            wv.stopLoading_(None)
            wv.setUIDelegate_(None)
            wv.setNavigationDelegate_(None)
        if self.opened:
            self._gone()

    def _close(self):
        if self.form is not None:
            self._mac_drop_asks()
            self.form.close()


def _make_window(center, app_dir: Path, icon: Path) -> _Window:
    return (_WinWindow if IS_WIN else _MacWindow if IS_MAC else _Window)(center, app_dir, icon)
