"""修复中心：按问题检测，逐条说明原因，经用户确认后修复；改动前备份，可以还原。

检测只读取信息，不改任何设置。会关闭其他软件或改动系统的操作，都由界面先说明影响、用户确认后才会执行。
任何情况下都不会打开 Claude 等客户端，只结束或清理。
"""
from __future__ import annotations

import http.client
import json
import os
import re
import shutil
import sqlite3
import sys
import tempfile
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import repair_sys as R
from repair_sys import IS_MAC, IS_WIN

ITEMS = [
    # 编号, 名称, 分组, 说明
    ("proxy", "代理占用", "网络连接", "其他代理软件占用端口、接管网络，或退出后残留代理设置"),
    ("offline", "网络中断", "网络连接", "逐段检查网卡、地址、网关、域名解析与互联网，定位断开的位置"),
    ("web", "网页访问", "网络连接", "已联网但网页打不开：域名解析、hosts、系统时间与证书"),
    ("speed", "网络测速", "网络连接", "测量下载、上传、延迟与丢包，判断慢在哪一段"),
    ("device", "设备连接", "设备与节点", "Guardline 设备无法连接、登录失败或频繁断开"),
    ("sub", "订阅与节点", "设备与节点", "订阅更新失败、节点超时或代理未启动"),
    ("claude", "Claude 客户端", "客户端与环境", "无法打开、白屏、无响应，或被账号保护拦截"),
    ("gpt", "ChatGPT 客户端", "客户端与环境", "无法打开、白屏、无响应或无法连接服务"),
    ("agy", "Antigravity", "客户端与环境", "无法打开、白屏、无响应或无法登录"),
    ("region", "时区与语言", "客户端与环境", "系统时区、语言与当前网络出口不一致"),
    ("browser", "独立浏览器", "客户端与环境", "浏览器无法启动、卡在后台或页面异常"),
    ("vm", "虚拟机", "客户端与环境", "Guardline 虚拟机无法启动、运行缓慢或异常退出"),
    ("panel", "面板显示", "面板与系统", "面板黑屏、白屏、闪烁或界面组件异常"),
    ("storage", "设置与存储", "面板与系统", "设置文件损坏、数据无法写入或磁盘空间不足"),
]
TITLE = {i: t for i, t, _g, _d in ITEMS}
NO_SERVICE = {"CN", "HK", "MO", "RU", "BY", "KP", "IR", "SY", "CU"}
CACHE_DIRS = ("Cache", "Code Cache", "GPUCache", "DawnCache", "DawnGraphiteCache", "DawnWebGPUCache", "GrShaderCache",
              "GraphiteDawnCache", "ShaderCache", "GPUPersistentCache", "CachedData")
PUBLIC_DNS = ["223.5.5.5", "119.29.29.29"]
NET_SERVICES = {"dhcp": "DHCP 客户端", "dnscache": "DNS 客户端", "nlasvc": "网络位置感知", "nsi": "网络存储接口", "bfe": "基本筛选引擎", "wlansvc": "WLAN 自动配置"}


class Fail(Exception):
    """可以直接显示给用户的失败原因。"""


def act(aid, label, arg=None, confirm="", main=False) -> dict:
    return {"id": aid, "label": label, "arg": arg, "confirm": confirm, "main": bool(main)}


def go(page, label, main=False) -> dict:
    return {"id": "goto", "label": label, "arg": page, "confirm": "", "main": bool(main)}


def row(s, t, d="", *acts) -> dict:
    return {"s": s, "t": t, "d": d, "a": [a for a in acts if a]}


def _clock(fmt: str, ts: float | None = None) -> str:
    """本机时间。面板会让时区跟随出口，macOS 上直接取的时间可能是出口时区，所以按系统时区换算。"""
    t = time.time() if ts is None else float(ts)
    if IS_MAC:
        try:
            from datetime import datetime
            from zoneinfo import ZoneInfo
            with open("/etc/localtime", "rb") as f:
                return datetime.fromtimestamp(t, ZoneInfo.from_file(f)).strftime(fmt)
        except Exception:
            pass
    return time.strftime(fmt, time.localtime(t))


def _mb(n) -> str:
    return f"{n / 1073741824:.1f} GB" if n >= 1 << 30 else f"{max(n, 0) / 1048576:.0f} MB"


def _dir_size(p, limit_s=1.5) -> int:
    n, t0 = 0, time.monotonic()
    for d, _s, fs in os.walk(p):
        for f in fs:
            try:
                n += os.path.getsize(os.path.join(d, f))
            except OSError:
                pass
        if time.monotonic() - t0 > limit_s:
            break
    return n


def _rm(p) -> int:
    """删除目录或文件，返回释放的字节数；正在使用的跳过。"""
    p = Path(p)
    try:
        n = _dir_size(p) if p.is_dir() else p.stat().st_size
        shutil.rmtree(p, ignore_errors=True) if p.is_dir() else p.unlink()
        return n - (_dir_size(p) if p.exists() else 0)
    except OSError:
        return 0


def _med(xs):
    v = sorted(x for x in xs if x is not None)
    return v[len(v) // 2] if v else None


# ================================================================ 测速
class SpeedTest:
    CN = ("https://mirrors.cloud.tencent.com/ubuntu/ls-lR.gz", "https://mirrors.huaweicloud.com/ubuntu/ls-lR.gz",
          "https://mirrors.aliyun.com/ubuntu/ls-lR.gz", "https://mirrors.163.com/debian/ls-lR.gz")   # 约 40 MB，长期存在
    OUT = ("https://speed.cloudflare.com/__down?bytes=50000000",)
    UP = "https://speed.cloudflare.com/__up"

    def __init__(self):
        self.lock = threading.Lock()
        self.stop_evt = threading.Event()
        self.st = {"running": False, "step": "", "pct": 0, "live": 0.0, "res": None, "error": ""}

    def status(self) -> dict:
        return dict(self.st)

    def start(self) -> dict:
        with self.lock:
            if self.st["running"]:
                return {"ok": True}
            self.stop_evt.clear()
            self.st = {"running": True, "step": "正在准备", "pct": 0, "live": 0.0, "res": None, "error": ""}
            threading.Thread(target=self._run, name="repair-speed", daemon=True).start()
        return {"ok": True}

    def stop(self) -> dict:
        self.stop_evt.set()
        return {"ok": True}

    def _step(self, name, pct):
        if self.stop_evt.is_set():
            raise Fail("测速已停止")
        self.st.update(step=name, pct=pct, live=0.0)

    def _opener(self, direct):
        return urllib.request.build_opener(*([urllib.request.ProxyHandler({})] if direct else []))

    def _measure(self, work, secs, p0, p1, cap):
        """几条线并行传输，每 0.25 秒取一次数；去掉起步阶段后取平均，单位 Mbps。"""
        box, end = [0], time.monotonic() + secs
        lk = threading.Lock()

        def add(n):
            with lk:
                box[0] += n
            return not (self.stop_evt.is_set() or time.monotonic() > end or box[0] > cap)

        ts = [threading.Thread(target=work, args=(add,), daemon=True) for _ in range(4)]
        for t in ts:
            t.start()
        t0 = time.monotonic()
        pts = [(t0, 0)]
        while any(t.is_alive() for t in ts):
            time.sleep(0.25)
            now = time.monotonic()
            pts.append((now, box[0]))
            back = pts[max(0, len(pts) - 5)]
            self.st["live"] = round((box[0] - back[1]) * 8 / 1e6 / max(now - back[0], 0.1), 1)
            self.st["pct"] = int(p0 + (p1 - p0) * min(1, (now - t0) / secs))
            if now > end + 2 or self.stop_evt.is_set():
                break
        moving = [p for p in pts if p[1] > 0]
        if len(moving) < 2 or box[0] < 65536:
            return None
        a = next((p for p in moving if p[0] - moving[0][0] >= 1.2), moving[0])
        b = pts[-1]
        if b[0] - a[0] < 0.5:
            a = moving[0]
        return round((b[1] - a[1]) * 8 / 1e6 / max(b[0] - a[0], 0.2), 1)

    def _down(self, urls, direct, secs, p0, p1, cap):
        best, tried = None, 0
        for u in urls:
            op = self._opener(direct)

            def work(add, u=u):
                go_on = True
                while go_on:
                    try:
                        with op.open(urllib.request.Request(u, headers=R._UA), timeout=6) as r:
                            while go_on:
                                b = r.read(65536)
                                if not b:
                                    break
                                go_on = add(len(b))
                    except Exception:
                        return
            v = self._measure(work, secs, p0, p1, cap)
            best = max(best or 0, v or 0) or None
            tried += v is not None
            if self.stop_evt.is_set() or tried >= 2 or (best or 0) >= 60 or (best and len(urls) == 1):
                break        # 某个镜像站限速时换一个再测，取较快的结果
            p0, secs = (p0 + p1) // 2, min(secs, 4)
        return best

    def _up(self, secs, p0, p1):
        op = self._opener(False)

        class Body:
            def __init__(s, add):
                s.left, s.add = 6 << 20, add

            def read(s, n=-1):
                n = min(s.left, 65536 if n is None or n < 0 else n)
                if n <= 0 or not s.add(0):
                    return b""
                s.left -= n
                s.add(n)
                return b"\0" * n

        def work(add):
            while add(0):
                try:
                    rq = urllib.request.Request(self.UP, data=Body(add), method="POST",
                                                headers=dict(R._UA, **{"Content-Length": str(6 << 20), "Content-Type": "application/octet-stream"}))
                    op.open(rq, timeout=8).read()
                except Exception:
                    return
        return self._measure(work, secs, p0, p1, 40 << 20)

    @staticmethod
    def _cn_lat() -> list:
        """国内延迟：先找一个能连上的站点再连续测，单个站点不通不算丢包。"""
        for h in ("www.baidu.com", "www.qq.com", "www.taobao.com"):
            ip = next((x for x in R.resolve(h, 3) if ":" not in x), "")
            if ip and R.tcp_ms(ip, 443, 1.5) is not None:
                out = []
                for _ in range(8):
                    out.append(R.tcp_ms(ip, 443, 1.0))
                    time.sleep(0.05)
                return out
        return []

    @staticmethod
    def _out_lat() -> list:
        """国际延迟：同一条连接上往返取值，第一次含建立连接的时间，不计入。"""
        host, px = "www.gstatic.com", urllib.request.getproxies().get("http", "")
        h, p = R.LM._parse_proxy_host_port(px) if px else ("", 0)
        out, c = [], None
        for i in range(8):
            t = time.monotonic()
            try:
                if c is None:
                    c = http.client.HTTPConnection(h or host, p or 80, timeout=4)
                c.request("GET", f"http://{host}/generate_204" if h else "/generate_204", headers=dict(R._UA, Host=host))
                r = c.getresponse()
                r.read()
                v = round((time.monotonic() - t) * 1000) if r.status in (200, 204) else None
            except Exception:
                v, c = None, None
            if i or v is None:
                out.append(v)
            if len(out) >= 2 and not any(x is not None for x in out):
                break
        return out

    def _run(self):
        try:
            self._step("正在检测本机到网关", 3)
            gw = next((a["gw"][0] for a in R.adapters() if a["up"] and a["gw"] and not a["virt"]), "")
            g = R.ping(gw, 12, 700, 0.05) if gw else []
            wifi = R.wifi_link()
            self._step("正在检测国内延迟", 10)
            cn = self._cn_lat()
            self._step("正在检测国际延迟", 18)
            out = self._out_lat()
            self.st["part"] = part = {"out_ms": _med(out)}
            self._step("正在测量国内下载", 25)
            cn_d = self._down(self.CN, True, 6, 25, 50, 120 << 20)
            part["cn_down"] = cn_d
            self._step("正在测量国际下载", 50)
            out_d = self._down(self.OUT, False, 7, 50, 78, 80 << 20)
            part["out_down"] = out_d
            self._step("正在测量上传", 78)
            up = self._up(6, 78, 98)
            self._step("正在分析结果", 99)
            loss = lambda xs: round(sum(x is None for x in xs) * 100 / len(xs)) if xs else None
            self.st["res"] = {"ts": time.time(), "gw_ms": _med(g), "gw_loss": loss(g), "cn_ms": _med(cn), "cn_loss": loss(cn),
                              "out_ms": _med(out), "out_loss": loss(out), "cn_down": cn_d, "out_down": out_d, "up": up,
                              "wifi": {k: wifi[k] for k in ("signal", "rx", "tx")} if wifi else None}
        except Fail as e:
            self.st["error"] = str(e)
        except Exception as e:
            self.st["error"] = f"测速未完成：{e}"
        finally:
            self.st.update(running=False, pct=100, live=0.0, step="")


# ================================================================ 修复中心
class RepairCenter:
    def __init__(self, api, app_dir, here):
        self.api, self.b = api, api._b
        self.app_dir, self.here = Path(app_dir), Path(here)
        self.bak = self.app_dir / "repair_backup"
        self.log_path = self.app_dir / "repair_history.json"
        self.speed = SpeedTest()
        self.last: dict[str, dict] = {}
        self._fix_lock = threading.Lock()
        self._log_lock = threading.Lock()
        self._alert: dict | None = None
        self._muted: set[str] = set()
        self._told: set[str] = set()
        self._streak: dict[str, int] = {}
        self.on_alert = None        # 发现问题时通知托盘
        self._watch = None

    # ---------------------------------------------------------- 对外接口
    def items(self) -> dict:
        return {"ok": True, "platform": "mac" if IS_MAC else "win",
                "items": [{"id": i, "title": t, "group": g, "desc": d} for i, t, g, d in ITEMS],
                "last": {k: v for k, v in self.last.items()}, "history": self.history(), "alert": self._alert}

    def check(self, item: str) -> dict:
        fn = getattr(self, "_c_" + str(item), None)
        if fn is None or item not in TITLE:
            return {"ok": False, "error": "没有这个检测项目"}
        t0 = time.monotonic()
        try:
            res = fn()
        except Exception as e:
            print(f"[repair] {time.strftime('%Y-%m-%d %H:%M:%S')} check {item}: {e!r}")
            res = {"rows": [row("warn", "检测未完成", "读取系统信息时出错，请重新检测；仍然出现时，可生成诊断报告并联系客服。")]}
        rows = res["rows"]
        st = res.get("state") or ("bad" if any(r["s"] == "bad" for r in rows) else "warn" if any(r["s"] == "warn" for r in rows) else "ok")
        n = sum(r["s"] in ("bad", "warn") for r in rows)
        out = {"ok": True, "item": item, "state": st, "rows": rows, "ts": time.time(), "ms": int((time.monotonic() - t0) * 1000),
               "summary": res.get("summary") or ("未发现问题" if st == "ok" else f"发现 {n} 个问题" if n else "")}
        fx = res.get("fix")
        if fx and fx.get("acts"):
            out["fix"] = fx
        self.last[item] = out
        return out

    def fix(self, item: str, action: str, arg=None) -> dict:
        """执行一项修复；action 为 auto 时执行检测结果里列出的整组修复。"""
        if not self._fix_lock.acquire(blocking=False):
            return {"ok": False, "error": "上一项修复仍在进行，请稍候"}
        try:
            if action == "auto":
                plan = ((self.last.get(item) or {}).get("fix") or {}).get("acts") or []
                if not plan:
                    return {"ok": False, "error": "请先检测，再执行修复"}
            else:
                plan = [[action, arg]]
            bt = R.Batch(self.bak)
            bt.post, bt.msgs = [], []
            denied = False
            for aid, a in plan:
                fn = getattr(self, "_f_" + str(aid), None)
                if fn is None:
                    return {"ok": False, "error": "没有这个修复操作"}
                try:
                    m = fn(bt, a)
                    if m:
                        bt.msgs.append(m)
                except Fail as e:
                    bt.errors.append(str(e))
            try:
                bt.commit()
            except R.Denied:
                denied = True
                bt.undo = [u for u in bt.undo if not self._admin_change(u)]
                bt.errors.append("系统授权未通过，需要管理员权限的部分未执行")
            except Exception as e:
                bt.errors.append(f"执行未完成：{getattr(e, 'strerror', None) or e}")
            for fn in bt.post:
                try:
                    m = fn(denied)
                    if m:
                        bt.msgs.append(m)
                except Fail as e:
                    bt.errors.append(str(e))
                except Exception as e:
                    bt.errors.append(str(e))
            R.notify_changed()
            hid = self._log(item, bt)
            self._audit(item, action, bt)
            try:
                self.b.notify_proxy_changed()
            except Exception:
                pass
            ok = not bt.errors
            if ok and (self._alert or {}).get("item") == item:   # 修好了就收起提醒，不等下一轮检查
                self._alert, self._streak = None, {}
            msg = "；".join(dict.fromkeys(bt.msgs)) or ("已完成" if ok else "")
            return {"ok": ok, "message": msg, "error": "；".join(dict.fromkeys(bt.errors)), "undo": hid, "history": self.history()}
        except Exception as e:
            print(f"[repair] {time.strftime('%Y-%m-%d %H:%M:%S')} fix {item}/{action}: {e!r}")
            return {"ok": False, "error": f"修复未完成：{e}"}
        finally:
            self._fix_lock.release()

    @staticmethod
    def _admin_change(u) -> bool:
        if u.get("direct"):
            return False
        return u["k"] in ("winhttp", "svc", "task", "dns", "ip", "fwd") or u.get("scope") == "HKLM" or (u["k"] == "launchd" and u["root"]) or \
            (u["k"] == "file" and os.path.normcase(u["path"]) == os.path.normcase(str(R.hosts_path())))

    # ---------------------------------------------------------- 修复记录
    def _read_log(self) -> list:
        try:
            d = json.loads(self.log_path.read_text("utf-8"))
            return d if isinstance(d, list) else []
        except (OSError, ValueError):
            return []

    def _log(self, item, bt) -> str:
        if not (bt.undo or bt.msgs):
            return ""
        with self._log_lock:
            d = self._read_log()
            hid = f"{int(time.time() * 1000):x}"
            d.append({"id": hid, "ts": time.time(), "item": item, "msg": "；".join(dict.fromkeys(bt.msgs + (["未全部完成：" + "；".join(dict.fromkeys(bt.errors))] if bt.errors else []))) or "已修复", "changes": bt.undo, "undone": False})
            try:
                R.write_text(self.log_path, json.dumps(d[-40:], ensure_ascii=False))
            except OSError:
                pass
        return hid if bt.undo else ""

    def history(self) -> list:
        return [{"id": x["id"], "ts": x["ts"], "at": _clock("%m-%d %H:%M", x["ts"]), "title": TITLE.get(x["item"], ""), "msg": x["msg"], "can": bool(x.get("changes")) and not x.get("undone"),
                 "undone": bool(x.get("undone"))} for x in reversed(self._read_log()[-12:])]

    def undo(self, hid: str) -> dict:
        with self._log_lock:
            d = self._read_log()
            rec = next((x for x in d if x["id"] == hid), None)
            if not rec or rec.get("undone") or not rec.get("changes"):
                return {"ok": False, "error": "这条记录无法还原"}
            try:
                errs = R.restore([c for c in rec["changes"] if c["k"] != "tz"])
                for c in rec["changes"]:
                    if c["k"] == "tz":
                        r = self.b._isolation.system_set_timezone(c["old"])
                        if not r.get("ok"):
                            errs.append(r.get("error") or "系统时区未能还原")
            except R.Denied:
                return {"ok": False, "error": "系统授权未通过，未做任何更改"}
            except Exception as e:
                return {"ok": False, "error": f"还原未完成：{e}"}
            rec["undone"] = True
            try:
                R.write_text(self.log_path, json.dumps(d, ensure_ascii=False))
            except OSError:
                pass
        try:
            self.b.notify_proxy_changed()
        except Exception:
            pass
        return {"ok": not errs, "message": "已还原为修复前的设置" + ("，被关闭的软件请自行打开" if "已关闭" in rec["msg"] else ""), "error": "；".join(errs), "history": self.history()}

    def _audit(self, item, action, bt):
        try:
            self.b._audit.log_event("user_op", "info", f"repair_{item}", f"修复中心：{TITLE.get(item, item)} · {'一键修复' if action == 'auto' else action}（{'完成' if not bt.errors else '部分未完成'}）")
        except Exception:
            pass

    # ---------------------------------------------------------- 公共信息
    def _core(self):
        return getattr(self.api, "_core", None)

    def _core_on(self) -> bool:
        c = self._core()
        try:
            return bool(c and c.running())
        except Exception:
            return False

    def _core_port(self) -> int:
        try:
            return int((self._core().state or {}).get("mixed_port") or 0)
        except Exception:
            return 0

    def _never_device(self) -> bool:
        try:
            return bool(self.b._never_had_device())
        except Exception:
            return False

    def _online(self) -> bool:
        return getattr(self.b, "_router", None) is not None and getattr(self.b, "_status", "") == "online"

    def _own_pids(self) -> list[int]:
        out = []
        c = self._core()
        try:
            if c is not None and c.running():
                p = getattr(c, "_proc", None)
                out += [p.pid] if p is not None else []
                f = Path(c.home) / "tun.pid"
                out += [int(f.read_text().strip())] if f.is_file() else []
        except Exception:
            pass
        return out

    def _soft(self) -> list[dict]:
        sp = R.LM._system_proxy()
        lo = str(sp.get("host") or "").startswith("127.") or sp.get("host") in ("localhost", "::1")
        port = int(sp.get("port") or 0) if sp.get("enabled") and lo else 0
        roots = {self.app_dir, self.here, Path(sys.executable).resolve().parent if getattr(sys, "frozen", False) else self.here}
        core = self._core()
        if core is not None:
            roots.add(Path(core.home).parent)
        own = port and self._core_on() and port == self._core_port()
        return R.scan_soft(own_roots=roots, own_pids=self._own_pids(), sys_port=0 if own else port)

    def _tunnel(self) -> str:
        """流量是不是被虚拟网卡接管了；返回网卡名。"""
        if not IS_WIN:
            m = R._mac_kv(["route", "-n", "get", "8.8.8.8"]).get("interface", "")
            return m if m.startswith(("utun", "ppp", "ipsec")) else ""
        for i in R.LM._route_if_indices():
            n, d = R.LM._if_name_desc(i)
            if R.LM._VIRT_HINT_RE.search(f"{n} {d}"):
                return n or d
        return ""

    def _left(self) -> list[dict]:
        """失效的代理设置；面板自带代理刚启动时自己写的那一份不算。"""
        core, ours = self._core(), ""
        try:
            ours = str((core.state or {}).get("sysproxy_active") or "") if core is not None and self._core_on() else ""
        except Exception:
            pass
        return [x for x in R.leftovers() if x["value"] != ours]

    @staticmethod
    def _left_row(ls):
        names = "、".join(dict.fromkeys(f"{R.WHERE_NAME.get(x['where'], x['where'])}" for x in ls))
        return row("bad", "残留的代理设置", f"{names}仍指向 {ls[0]['addr']}，但该地址已没有程序在工作，会导致无法上网。",
                   act("clean", "清除残留", main=True, confirm="将关闭这些失效的代理设置。改动前会自动备份，可在“修复记录”中还原。"))

    # ================================================================ 1 代理占用
    def _c_proxy(self):
        rows, acts, plan = [], [], []
        soft, left, tun = self._soft(), self._left(), self._tunnel()
        core_on, cport = self._core_on(), self._core_port()
        serious = core_on or not self._never_device()
        for g in soft:
            d = []
            pp = [p for p in g["ports"] if p in R.PROXY_PORTS or g["sys"]][:3] or (g["ports"][:2] if g["kind"] in ("proxy", "core") else [])
            if pp:
                d.append("占用 " + "、".join(f"127.0.0.1:{p}" for p in pp))
            if g["sys"]:
                d.append("正在接管系统代理")
            run = [s for s in g["services"] if s["running"] or s["start"] == 2]
            if run:
                d.append("含后台服务")
            if any(a["on"] for a in g["autos"]) or any(s["start"] == 2 for s in g["services"]):
                d.append("开机自动启动")
            kind = g["kind"]
            hot = kind in ("proxy", "core", "port", "debug") or g["sys"] or (kind == "vpn" and bool(tun or pp))
            if g.get("orphan") and g.get("keep"):
                rows.append(row("warn", f"端口 {'、'.join(map(str, g['ports'][:3]))} 未释放", "占用它的程序已经退出，但系统尚未释放该端口。请重启系统后重新检测。"))
                continue
            if g.get("keep"):
                nm = (g.get("proc") or "").lower()
                where = "由 Docker 或 WSL 中的程序占用，请在对应容器或子系统内停止该服务。" if re.search(r"docker|wsl|vpnkit", nm) else "由系统进程或其他正在使用的软件占用，为避免影响使用，不提供关闭操作。"
                fw = [x for x in R.port_forwards() if x["port"] in g["ports"]]
                if fw:
                    continue   # 下面单独列出转发规则
                rows.append(row("warn" if g["sys"] else "info", g["name"], "；".join(d) + "。" + where))
                continue
            st = ("bad" if g["sys"] and serious else "warn") if hot else "info"
            tip = {"corp": "用于连接公司内网，关闭后将断开公司网络。", "mesh": "组网软件通常不影响上网，无需处理。",
                   "accel": "加速器运行时会改变网络线路，如网络异常可先关闭。"}.get(kind, "")
            who = R.KIND_NAME.get(kind, "")
            c = f"将关闭 {g['name']}" + ("（包括后台服务）" if run else "") + "，经由它的网络连接会断开。"
            c += "该软件用于连接公司内网，关闭后将无法访问公司网络。" if kind == "corp" else ""
            full = c + "同时取消开机自动启动，避免重启后再次占用；软件本身不会被卸载，可在“修复记录”中还原。"
            rows.append(row(st, g["name"], who + (" " if who[-1:].isascii() else "") + "正在运行" + ("，" + "，".join(d) if d else "") + "。" + tip,
                            act("close", "彻底关闭", {"id": g["id"], "auto": True}, full, main=hot),
                            act("close", "仅本次关闭", {"id": g["id"], "auto": False}, c)))
            if hot and kind != "corp":
                acts.append(["close", {"id": g["id"], "auto": True}])
                plan.append(f"关闭 {g['name']}，并取消其开机自动启动")
        for x in R.port_forwards():
            if x["port"] in R.PROXY_PORTS or x["port"] == cport:
                rows.append(row("warn", f"系统端口转发占用 {x['port']}", f"系统将 {x['addr']}:{x['port']} 转发至 {x['to']}，因此查不到占用的软件。",
                                act("fwd_del", "删除转发规则", x, f"将删除 {x['port']} 端口的系统转发规则，依赖该规则的软件将无法使用。", main=True)))
        ls = R.listeners()
        for p in dict.fromkeys([7890] + ([cport] if cport and not core_on else [])):
            if p not in ls and R.port_reserved(p):
                rows.append(row("warn", f"端口 {p} 被系统保留", "该端口被 Hyper‑V 或 WinNAT 预留，没有软件在使用，但其他软件也无法使用。",
                                act("winnat", "释放端口", p, "将短暂停止并重启 Windows 网络地址转换服务，Docker、WSL 与虚拟机的网络会中断数秒。", main=True)))
        if left:
            rows.append(self._left_row(left))
            acts.append(["clean", None])
            plan.append("清除失效的代理设置")
        for x in R.proxy_settings():
            if x.get("policy"):
                rows.append(row("warn", "系统策略强制代理", f"代理地址 {x['value']} 由系统策略或管理软件设定，需在对应的管理软件中取消。"))
        if tun and not any(g["kind"] in ("proxy", "vpn", "corp") for g in soft):
            rows.append(row("warn", "虚拟网卡接管网络", f"上网流量经由“{tun}”，请退出对应的代理或 VPN 软件。"))
        if core_on:
            rows.append(row("info", "面板自带的本机代理", f"正在运行，地址 127.0.0.1:{cport}。", go("coreproxy", "查看")))
        if not any(r["s"] in ("bad", "warn") for r in rows):
            rows.insert(0, row("ok", "代理端口与系统代理", "没有被其他软件占用，也没有残留的代理设置。"))
        return {"rows": rows, "fix": {"acts": acts, "plan": plan}}

    def _f_close(self, bt, arg):
        arg = arg or {}
        g = next((x for x in self._soft() if x["id"] == arg.get("id")), None)
        if g is None:
            return "该软件已退出"
        if g.get("keep"):
            raise Fail("该程序属于系统或正在使用的软件，不能在这里关闭")
        auto, ports, name = bool(arg.get("auto")), set(g["ports"]), g["name"]
        svc_pids = {s["pid"] for s in g["services"] if s["pid"]}
        for s in g["services"]:
            if s["running"] or (auto and s["start"] == 2) or IS_MAC:
                bt.stop_service(s, auto)
        if auto:
            for a in g["autos"]:
                bt.disable_auto(a)
            pats = [re.escape(os.path.basename(x)) + "$" for x in g["exes"] if not re.search(r"[\\/]system32[\\/]", x, re.I)]
            for t in R.tasks_for(pats):
                bt.disable_task(t)
        # 指向它的代理设置：管理员级的并入同一次授权，用户级的等它退出后再清，免得又被写回去
        mine = []
        for s in R.proxy_settings():
            h, p = R.LM._parse_proxy_host_port(s["value"])
            if (h.startswith("127.") or h in ("localhost", "::1")) and p in ports and not s.get("policy"):
                bt.clear_proxy(s) if s.get("admin") else mine.append(s)
        pids = [p for p in g["pids"] if p not in svc_pids]
        procs = R.processes()
        names = {p["pid"]: p["name"] for p in procs}
        kids = [] if g["kind"] == "corp" else [p for p in R.descendants(g["pids"], procs) if p["pid"] not in g["pids"]]
        R.ask_quit(pids)
        t0 = time.monotonic()
        while time.monotonic() - t0 < 2.5 and any(R.alive(p) for p in pids):
            time.sleep(0.2)
        rest = R.kill([p for p in pids if R.alive(p)])
        for p in rest:
            if p in names:
                bt.admin.append(R.kill_cmd(p, names[p]))
        gid = g["id"]
        if kids and bt.admin and IS_WIN and ports:   # 子进程可能继承了端口：主程序关掉后端口仍未释放时，一并结束
            bt.admin.append(f"Start-Sleep -Milliseconds 500;if(Get-NetTCPConnection -State Listen -LocalPort {','.join(map(str, sorted(ports)))} -ErrorAction SilentlyContinue){{"
                            + ";".join(R.kill_cmd(p["pid"], p["name"]) for p in kids[:12]) + "}")

        def after(denied):
            left = None
            if kids:
                live, ls = {p["pid"] for p in R.processes()}, R.listeners()
                if any(p not in live for x in ports for p in ls.get(x, ())):
                    R.kill([p["pid"] for p in kids if p["pid"] in live])
            for _ in range(6):   # 有的软件有守护进程，等一会儿确认没有再冒出来
                time.sleep(0.6)
                left = next((x for x in self._soft() if x["id"] == gid), None)
                if left is None:
                    break
                R.kill(left["pids"])
            else:
                time.sleep(0.4)
                left = next((x for x in self._soft() if x["id"] == gid), None)
            sub = R.Batch(self.bak)
            sub.undo = bt.undo
            for s in mine:
                sub.clear_proxy(s)
            bt.errors += sub.errors
            if left is not None:
                raise Fail(f"{name} 仍在运行" + ("，关闭它需要管理员授权" if denied else "，请在该软件内退出后重新检测"))
            busy = [p for p in sorted(ports) if p in R.PROXY_PORTS and p in R.listeners()]
            free = [p for p in sorted(ports) if p in R.PROXY_PORTS and p not in busy]
            return f"{name} 已关闭" + (f"，127.0.0.1:{free[0]} 已释放" if free else "") + ("，并已取消开机自动启动" if auto and not denied and (g["autos"] or g["services"]) else "")

        bt.post.append(after)

    def _f_clean(self, bt, _a):
        ls = self._left()
        if not ls:
            return "没有残留的代理设置"
        for s in ls:
            if not s.get("policy"):
                bt.clear_proxy(s)
        core = self._core()
        try:   # 面板自己留下的那一份：状态也一起改掉，免得下次启动又当成在用
            if core is not None and not core.running() and core.state.get("sysproxy_active"):
                core.state["sysproxy_active"] = ""
                core._save_state()
        except Exception:
            pass

        def after(denied):
            n = [x for x in self._left() if not x.get("policy")]
            if n and not denied:
                raise Fail(f"{n[0]['name']} 未能清除，可能被其他软件重新写入")
            return "" if denied else "失效的代理设置已清除"
        bt.post.append(after)

    def _f_fwd_del(self, bt, x):
        cur = next((y for y in R.port_forwards() if y["port"] == int((x or {}).get("port") or 0) and y["addr"] == x.get("addr")), None)
        if not cur:
            return "该转发规则已不存在"
        bt.admin.append(f"& netsh.exe interface portproxy delete {cur['fam']} listenport={cur['port']} listenaddress={R._q(cur['addr'])}|Out-Null;if($LASTEXITCODE){{throw 1}}")
        bt.undo.append({"k": "fwd", **cur})
        bt.post.append(lambda denied: "" if denied else f"端口 {cur['port']} 的转发规则已删除")

    def _f_winnat(self, bt, port):
        p = int(port)
        bt.admin.append(f"& net.exe stop winnat /y|Out-Null;& netsh.exe int ipv4 add excludedportrange protocol=tcp startport={p} numberofports=1 store=persistent|Out-Null;& net.exe start winnat|Out-Null")

        def after(denied):
            if denied:
                return ""
            if R.port_reserved(p):
                raise Fail(f"端口 {p} 仍被系统保留，请重启系统后重新检测")
            return f"端口 {p} 已释放"
        bt.post.append(after)

    # ================================================================ 2 网络中断
    def _phys(self):
        al = [a for a in R.adapters() if a["type"] in ("wifi", "wired")]
        p = [a for a in al if not a["virt"]]
        if any(a["up"] and a["gw"] for a in p):
            return p
        # 云电脑、虚拟机，或网卡被虚拟交换机接管时，真正上网的是虚拟交换机网卡
        v = [a for a in al if a["virt"] and a["up"] and a["gw"] and re.search(r"hyper-v|vethernet|virtio|vmxnet|bridge|桥|xen|pro/1000|82574", f"{a['name']} {a['desc']}", re.I)]
        if v:
            return v + [a for a in p if not a["up"]]
        return p or [a for a in al if a["virt"] and re.search(r"hyper-v network|virtio|vmxnet|xen|pro/1000|82574", a["desc"], re.I)]

    def _c_offline(self):
        rows, acts, plan = [], [], []
        ads = self._phys()
        up = [a for a in ads if a["up"]]
        main = next((a for a in up if a["gw"]), None) or next(iter(up), None)
        air = R.airplane_on()
        if air:
            rows.append(row("bad", "飞行模式已开启", "飞行模式会关闭全部无线连接。", act("open", "打开设置", "ms-settings:network-airplanemode", main=True)))
        bad_svc, off_svc = [], []
        if IS_WIN:
            st = R.service_states(NET_SERVICES)
            has_wifi = any(a["type"] == "wifi" for a in ads)
            for k, nm in NET_SERVICES.items():
                s = st.get(k)
                # Windows 11 的“网络位置感知”按需启动，平时停着是正常的，只有被禁用才算故障
                if s and not s["running"] and (k != "wlansvc" or has_wifi) and (k != "nlasvc" or s["start"] in (2, 4)):
                    bad_svc.append((s["name"], nm))
                elif s and s["running"] and s["start"] == 4 and (k != "wlansvc" or has_wifi):
                    off_svc.append((s["name"], nm))
        if bad_svc or off_svc:
            d = "、".join(n for _k, n in bad_svc) + "已停止" if bad_svc else ""
            d += ("；" if d else "") + "、".join(n for _k, n in off_svc) + "已被禁用，重启系统后将无法上网" if off_svc else ""
            names = [k for k, _n in bad_svc + off_svc]
            rows.append(row("bad" if bad_svc else "warn", "网络服务未运行" if bad_svc else "网络服务被禁用", d + "。常见于系统优化软件误关闭。",
                            act("net_svc", "恢复服务", names, main=True)))
            acts.append(["net_svc", names])
            plan.append("恢复被停止的网络服务")
        stop = False
        if main is None:
            stop = True
            wf = any(a["type"] == "wifi" for a in ads)
            rows.append(row("bad", "本机网卡", "没有已连接的网络。" + ("请连接 Wi‑Fi 或插入网线。" if ads else "未找到可用网卡，可能已被禁用或缺少驱动。"),
                            act("open", "打开 Wi‑Fi 列表", "ms-availablenetworks:" if IS_WIN else "x-apple.systempreferences:com.apple.preference.network", main=True) if wf else None,
                            act("nic_on", "启用网卡", None, "将启用被禁用的物理网卡，需要系统授权。", main=not wf) if IS_WIN else None))
        else:
            sig = R.wifi_link().get("signal") if main["type"] == "wifi" else None
            weak = sig is not None and sig < 40
            rows.append(row("warn" if weak else "ok", "本机网卡", ("已连接 Wi‑Fi" if main["type"] == "wifi" else "已连接有线网络") + (f"，信号强度 {sig}%" if sig is not None else "") + ("，信号较弱，请靠近无线设备。" if weak else "。")))
            ip = next((x for x in main["ip4"] if not x.startswith("169.254.")), "")
            if not ip:
                stop = True
                rows.append(row("bad", "网络地址", "未获取到有效的 IP 地址，上级网络设备可能没有响应。" if main["dhcp"] else "网卡使用手动地址，但设置不完整。",
                                act("ip_renew", "重新获取地址", main["idx"], "将重新获取网络地址，网络会中断数秒。", main=main["dhcp"]) if IS_WIN else None,
                                act("dhcp", "改为自动获取", {"idx": main["idx"], "guid": main["guid"]}, "将把该网卡的地址与 DNS 改为自动获取，原有手动设置会被替换，可在“修复记录”中还原。", main=not main["dhcp"])))
                if IS_WIN and main["dhcp"]:
                    acts.append(["ip_renew", main["idx"]])
                    plan.append("重新获取网络地址（网络会中断数秒）")
            else:
                rows.append(row("ok", "网络地址", f"{ip}（{'自动获取' if main['dhcp'] else '手动设置'}）"))
        gw = main["gw"][0] if main and main["gw"] else ""
        if not stop:
            if not gw:
                stop = True
                rows.append(row("bad", "网关设备", "没有默认网关，无法连接外部网络。",
                                act("dhcp", "改为自动获取", {"idx": main["idx"], "guid": main["guid"]}, "将把该网卡的地址与 DNS 改为自动获取，原有手动设置会被替换，可在“修复记录”中还原。", main=True)))
            elif R.arp_alive(gw) or any(x is not None for x in R.ping(gw, 2)):
                rows.append(row("ok", "网关设备", f"{gw} 响应正常。"))
            else:
                stop = True
                rows.append(row("bad", "网关设备", f"{gw} 没有响应，请检查该设备的电源与网线，或重新连接 Wi‑Fi。",
                                act("nic_restart", "重启网卡", main["idx"], "将重启网卡，网络会中断数秒。", main=bool(main["dhcp"])) if IS_WIN else None,
                                None if main["dhcp"] else act("dhcp", "改为自动获取", {"idx": main["idx"], "guid": main["guid"]}, "将把该网卡的地址与 DNS 改为自动获取，原有手动设置会被替换，可在“修复记录”中还原。", main=True)))
        left = self._left()
        net = dns = False
        if stop:
            rows += [row("skip", "互联网", "待前面的项目恢复后再检测。"), row("skip", "域名解析", "待前面的项目恢复后再检测。")]
        else:
            with ThreadPoolExecutor(6) as ex:
                f_ip = [ex.submit(R.tcp_ms, h, p, 3) for h, p in (("223.5.5.5", 53), ("119.29.29.29", 53), ("1.1.1.1", 443), ("114.114.114.114", 53))]
                f_sys = ex.submit(R.resolve, "www.baidu.com", 4.5)
                f_dir = ex.submit(R.dns_ask, "223.5.5.5", "www.baidu.com", 2.5)
                f_por = ex.submit(R.http_get, "http://www.msftconnecttest.com/connecttest.txt", True, 6)
                net = any(f.result() for f in f_ip)
                sysd, dird, por = f_sys.result(), f_dir.result(), f_por.result()
            net = net or bool(dird) or por["ok"]
            dns = bool(sysd) and not all(x.startswith("198.18.") for x in sysd) or bool(sysd) and bool(self._tunnel() or self._core_on())
            portal = por["ok"] and por["code"] in (200, 302, 301, 307) and b"Microsoft Connect Test" not in por["body"] and (por["code"] != 200 or b"<" in por["body"][:400])
            if portal and not R.http_get("https://www.baidu.com/", True, 5)["ok"]:
                rows.append(row("bad", "互联网", "当前网络需要网页登录认证，常见于酒店、校园与公共 Wi‑Fi。", act("open", "打开认证页面", "http://www.msftconnecttest.com/redirect", main=True)))
            elif net:
                rows.append(row("ok", "互联网", "连接正常。"))
            else:
                rows.append(row("bad", "互联网", "网关设备正常，但无法连接互联网。请检查光猫指示灯，或确认宽带是否欠费、停机；仍无法恢复时，请联系宽带运营商。",
                                act("winsock", "重置网络组件", None, "将重置系统网络组件，需重启系统后生效。VPN、虚拟网卡与手动网络设置可能需要重新配置。") if IS_WIN else None))
            if net and not dns:
                ad = {"idx": main["idx"], "guid": main["guid"]}
                rows.append(row("bad", "域名解析", "网络已连通，但无法解析域名。", act("dns_fix", "修复域名解析", ad, "将把该网卡的 DNS 改为自动获取；仍无法解析时，改用公共 DNS（223.5.5.5）。可在“修复记录”中还原。", main=True)))
                acts.append(["dns_fix", ad])
                plan.append("修复域名解析")
            elif net:
                rows.append(row("ok", "域名解析", "解析正常。"))
        if left:
            rows.append(self._left_row(left))
            acts.append(["clean", None])
            plan.append("清除失效的代理设置")
        else:
            rows.append(row("ok", "代理设置", "没有残留的失效代理。"))
        bad = next((r["t"] for r in rows if r["s"] == "bad"), "")
        return {"rows": rows, "summary": f"问题出在“{bad}”" if bad else "网络连接正常" if net else "", "fix": {"acts": acts, "plan": plan}}

    def _net_back(self, denied, msg, fail):
        if denied:
            return ""
        for _ in range(12):
            if any(a["up"] and a["gw"] for a in self._phys()):
                return msg
            time.sleep(1)
        raise Fail(fail)

    def _f_net_svc(self, bt, names):
        for n in names or []:
            if str(n).lower() in NET_SERVICES:
                bt.admin.append(f"& sc.exe config {R._q(n)} start= {'demand' if str(n).lower() == 'nlasvc' and sys.getwindowsversion().build >= 22000 else 'auto'}|Out-Null;Start-Service -Name {R._q(n)}")
        bt.post.append(lambda denied: "" if denied else "网络服务已恢复")

    def _f_nic_on(self, bt, _a):
        bt.admin.append("Get-NetAdapter -Physical|Where-Object {$_.Status -eq 'Disabled'}|Enable-NetAdapter -Confirm:$false")

        def after(denied):
            try:
                return self._net_back(denied, "网卡已启用，网络已恢复", "")
            except Fail:
                if any(a["up"] for a in self._phys()):
                    return "网卡已启用，但网络尚未连通，请重新检测以查看下一步"
                raise Fail("已执行启用，但仍未连接网络，请连接 Wi‑Fi 或检查网线与驱动")
        bt.post.append(after)

    def _f_nic_restart(self, bt, idx):
        bt.admin.append(f"Get-NetAdapter -InterfaceIndex {int(idx)}|Restart-NetAdapter -Confirm:$false")
        bt.post.append(lambda d: self._net_back(d, "网卡已重启", "网卡已重启，但网关设备仍无响应"))

    def _f_ip_renew(self, bt, _idx):
        bt.admin.append("& ipconfig.exe /release|Out-Null;& ipconfig.exe /renew|Out-Null")
        bt.post.append(lambda d: self._net_back(d, "网络地址已重新获取", "仍未获取到地址，请重启网络设备后重试"))

    def _f_dhcp(self, bt, ad):
        if IS_MAC:
            g, was, dns = ad["guid"], R.static_ip(ad["guid"]), R.static_dns(ad["guid"])
            ok = R.mac_net(["-setdhcp", g]) and R.mac_net(["-setdnsservers", g, "Empty"]) and not R.static_ip(g)
            if dns:
                bt.undo.append({"k": "dns", "idx": ad["idx"], "guid": g, "old": dns, "direct": ok})
            if was:
                bt.undo.append({"k": "ip", "idx": ad["idx"], "guid": g, "direct": ok, **was})
            if not ok:
                bt.admin.append(f"networksetup -setdhcp {R._shq(g)}; networksetup -setdnsservers {R._shq(g)} Empty")
        else:
            i, was = int(ad["idx"]), R.static_ip(ad["guid"])
            dns = R.static_dns(ad["guid"])
            if dns:
                bt.undo.append({"k": "dns", "idx": i, "guid": ad["guid"], "old": dns})
            if was:
                bt.undo.append({"k": "ip", "idx": i, **was})
            bt.admin.append(f"Set-NetIPInterface -InterfaceIndex {i} -Dhcp Enabled;Get-NetRoute -InterfaceIndex {i} -DestinationPrefix 0.0.0.0/0 -ErrorAction SilentlyContinue|Remove-NetRoute -Confirm:$false;"
                            f"Set-DnsClientServerAddress -InterfaceIndex {i} -ResetServerAddresses;Get-NetAdapter -InterfaceIndex {i}|Restart-NetAdapter -Confirm:$false")
        bt.post.append(lambda d: self._net_back(d, "已改为自动获取地址", "已改为自动获取，但网关设备未分配地址"))

    def _f_dns_fix(self, bt, ad):
        cur = R.static_dns(ad["guid"])
        bt.set_dns(ad, [] if cur else PUBLIC_DNS)

        def after(denied):
            if denied:
                return ""
            R.flush_dns()
            for _ in range(5):
                if R.resolve("www.baidu.com", 3):
                    return "域名解析已恢复"
                time.sleep(0.8)
            if cur:
                if not (IS_MAC and R.mac_net(["-setdnsservers", ad["guid"], *PUBLIC_DNS])):
                    R.run_admin([R.Batch._dns_cmd(ad["idx"], ad["guid"], PUBLIC_DNS)])
                for _ in range(5):   # 新设置要过一两秒才生效
                    R.flush_dns()
                    if R.resolve("www.baidu.com", 3):
                        return "域名解析已恢复，当前使用公共 DNS"
                    time.sleep(0.8)
            raise Fail("仍无法解析域名，请重启网络设备后重试")
        bt.post.append(after)

    def _f_winsock(self, bt, _a):
        bt.admin.append("& netsh.exe winsock reset|Out-Null;& netsh.exe int ip reset|Out-Null;& ipconfig.exe /flushdns|Out-Null;exit $e")
        bt.post.append(lambda denied: "" if denied else "网络组件已重置，请重启系统后重新检测")

    def _f_open(self, bt, uri):
        u = str(uri or "")
        if not re.match(r"^(https?://|ms-settings:|ms-availablenetworks:|x-apple\.systempreferences:)", u):
            raise Fail("无法打开该页面")
        from isolation_hub import open_external_url
        open_external_url(u)
        return "已打开"

    # ================================================================ 3 网页访问
    HOT = re.compile(r"(?:^|\.)(?:claude\.(?:ai|com)|anthropic\.com|openai\.com|chatgpt\.com|oaistatic\.com|oaiusercontent\.com|google\.com|googleapis\.com|gstatic\.com|antigravity\.google)$")

    def _c_web(self):
        rows, acts, plan = [], [], []
        ads = [a for a in self._phys() if a["up"] and a["gw"]]
        with ThreadPoolExecutor(6) as ex:
            f_t = ex.submit(R.clock_skew)
            f_sys = ex.submit(R.resolve, "www.baidu.com", 4.5)
            f_sys2 = ex.submit(R.resolve, "www.cloudflare.com", 4.5)
            f_w = {n: ex.submit(R.http_get, u, False, 8, 2048) for n, u in (("国内网站", "https://www.baidu.com/"), ("国际网站", "https://www.cloudflare.com/cdn-cgi/trace"), ("GitHub", "https://github.com/robots.txt"))}
            skew, sysd, web = f_t.result(), f_sys.result() + f_sys2.result(), {n: f.result() for n, f in f_w.items()}
        # DNS
        for a in ads[:2]:
            st = R.static_dns(a["guid"])
            lo = [x for x in st if x.startswith("127.") or x == "::1"]
            ad = {"idx": a["idx"], "guid": a["guid"]}
            if st and (lo and not self._core_on() and not R.dns_ask(lo[0], "www.baidu.com", 1) or not sysd):
                rows.append(row("bad", "DNS 服务器", f"手动设置的 DNS（{'、'.join(st[:2])}）没有响应，可能是代理软件退出后的残留。",
                                act("dns_fix", "恢复默认", ad, "将把 DNS 改为自动获取；仍无法解析时，改用公共 DNS（223.5.5.5）。可在“修复记录”中还原。", main=True)))
                acts.append(["dns_fix", ad])
                plan.append("把 DNS 恢复为自动获取")
            elif not sysd:
                rows.append(row("bad", "DNS 服务器", "当前 DNS 无法解析域名。", act("dns_fix", "改用公共 DNS", ad, "将把 DNS 改为公共 DNS（223.5.5.5），可在“修复记录”中还原。", main=True)))
                acts.append(["dns_fix", ad])
                plan.append("改用公共 DNS")
            else:
                rows.append(row("ok", "DNS 服务器", f"{'手动设置' if st else '自动获取'}，解析正常。"))
        if sysd and all(x.startswith("198.18.") for x in sysd) and not self._tunnel() and not self._core_on():
            rows.append(row("bad", "解析缓存异常", "域名仍解析到代理软件使用的虚拟地址，网页无法打开。", act("flush", "清除缓存", main=True)))
            acts.append(["flush", None])
            plan.append("清除域名解析缓存")
        # hosts
        ent = R.hosts_entries()
        hot = [e for e in ent if any(self.HOT.search(n) for n in e[2])]
        if hot:
            nm = list(dict.fromkeys(n for e in hot for n in e[2] if self.HOT.search(n)))
            nm = "、".join(nm[:3]) + (f" 等 {len(nm)} 个网站" if len(nm) > 3 else " ")
            rows.append(row("bad", "hosts 文件", f"指定了 {nm}的地址，会导致对应服务无法访问。", act("hosts_fix", "停用这些条目", None, f"将停用 hosts 文件中的 {len(hot)} 条记录（保留原文，仅注释），可在“修复记录”中还原。", main=True)))
            acts.append(["hosts_fix", None])
            plan.append(f"停用 hosts 文件中的 {len(hot)} 条异常记录")
        else:
            rows.append(row("ok", "hosts 文件", f"有 {len(ent)} 条自定义记录，不影响常用服务。" if ent else "没有自定义记录。"))
        # 时间
        if skew is None:
            rows.append(row("info", "系统时间", "未能连接时间服务器，暂时无法核对。"))
        elif abs(skew) > 90:
            t = f"{abs(skew) / 86400:.0f} 天" if abs(skew) >= 172800 else f"{abs(skew) / 3600:.1f} 小时" if abs(skew) >= 5400 else f"{abs(skew) / 60:.0f} 分钟"
            rows.append(row("bad", "系统时间", f"比标准时间{'快' if skew > 0 else '慢'} {t}，会导致网站提示证书错误、软件无法登录。", act("time_sync", "校准时间", None, "将把系统时间校准为标准时间，时区保持不变。", main=True)))
            acts.append(["time_sync", None])
            plan.append("校准系统时间")
        else:
            rows.append(row("ok", "系统时间", f"误差 {abs(skew):.1f} 秒，正常。"))
        left = self._left()
        if left:
            rows.append(self._left_row(left))
            acts.append(["clean", None])
            plan.append("清除失效的代理设置")
        cert = [n for n, r in web.items() if r["cert"]]
        if cert and not (skew and abs(skew) > 90):
            rows.append(row("bad", "网站证书", "网站证书无法验证，连接可能被抓包软件、安全软件或公共网络拦截。请退出相关软件后重试。", go("item:proxy", "检查代理软件", main=True)))
        for n, r in web.items():
            if not r["cert"]:
                rows.append(row("ok", n, f"访问正常，{r['ms']} 毫秒。") if r["ok"] else row("warn", n, "无法访问。" + ("" if n == "国内网站" else "请检查节点或设备是否正常。"), None if n == "国内网站" else go("item:sub", "检查节点")))
        if not web["国内网站"]["ok"] and not acts and not cert:
            rows.append(row("warn", "仍无法打开网页", "以上设置均正常，请继续检查网络连接。", go("item:offline", "检查网络", main=True), act("winsock", "重置网络组件", None, "将重置系统网络组件，需重启系统后生效。VPN、虚拟网卡与手动网络设置可能需要重新配置。") if IS_WIN else None))
        rows.append(row("info", "域名解析缓存", "网站地址变更后仍打不开时，可清除缓存。", act("flush", "清除缓存")))
        return {"rows": rows, "fix": {"acts": acts, "plan": plan}}

    def _f_flush(self, bt, _a):
        R.flush_dns()
        return "域名解析缓存已清除"

    def _f_hosts_fix(self, bt, _a):
        hot = {e[0] for e in R.hosts_entries() if any(self.HOT.search(n) for n in e[2])}
        if not hot:
            return "hosts 文件没有需要处理的记录"
        raw = R.hosts_path().read_bytes().decode("utf-8", "surrogateescape").splitlines(keepends=True)
        txt = "".join("# [Guardline 已停用] " + ln if i in hot else ln for i, ln in enumerate(raw))
        bt.write_hosts(txt.encode("utf-8", "surrogateescape").decode("utf-8", "replace"))

        def after(denied):
            if denied:
                return ""
            R.flush_dns()
            if any(self.HOT.search(n) for e in R.hosts_entries() for n in e[2]):
                raise Fail("hosts 文件未能修改，可能被安全软件保护")
            return "hosts 文件中的异常记录已停用"
        bt.post.append(after)

    def _f_time_sync(self, bt, _a):
        s = R.clock_skew()
        if s is None:
            raise Fail("无法连接时间服务器，请检查网络后重试")
        if IS_MAC:
            bt.admin.append("sntp -sS time.apple.com >/dev/null 2>&1; systemsetup -setusingnetworktime on >/dev/null 2>&1; true")
        else:
            bt.admin.append(f"Set-Date (Get-Date).AddSeconds({-s:.3f})|Out-Null;& sc.exe config w32time start= auto|Out-Null;Start-Service w32time -ErrorAction SilentlyContinue;"
                            "& w32tm.exe /config /manualpeerlist:'ntp.aliyun.com time.windows.com' /syncfromflags:manual /update|Out-Null")

        def after(denied):
            if denied:
                return ""
            n = R.clock_skew()
            if n is not None and abs(n) > 90:
                raise Fail("系统时间未能校准，请在系统设置中开启“自动设置时间”")
            return "系统时间已校准"
        bt.post.append(after)

    # ================================================================ 4 网络测速
    def _c_speed(self):
        r = self.speed.st.get("res")
        if not r:
            return {"state": "na", "summary": "尚未测速", "rows": []}
        rows = []
        wf, gl, gm = r.get("wifi"), r["gw_loss"], r["gw_ms"]
        dev = go("proxy" if self._online() else "coreproxy", "切换节点", main=True)
        slow_lan = gl is not None and gl >= 10 or (gm or 0) > 30
        if slow_lan and not (gm is None and r["cn_ms"] is not None):
            rows.append(row("bad", "本机到网关", f"延迟 {gm if gm is not None else '—'} 毫秒，丢包 {gl}%，连接不稳定。" + (f"当前 Wi‑Fi 信号 {wf['signal']}%，请靠近无线设备，或改用 5 GHz 与网线。" if wf else "请检查网线与网口。")))
        else:
            rows.append(row("ok", "本机到网关", (f"延迟 {gm} 毫秒，无丢包。" if gm is not None else "网关设备不响应延迟检测，已跳过。") + (f"Wi‑Fi 信号 {wf['signal']}%。" if wf else "")))
        cn, out = r["cn_down"], r["out_down"]
        if cn is None:
            rows.append(row("warn", "宽带线路", "未能完成国内下载测试，请稍后重试。"))
        elif cn < 10 or (r["cn_loss"] or 0) >= 25:
            rows.append(row("warn" if slow_lan else "bad", "宽带线路", f"国内下载 {cn} Mbps，偏低。请先暂停其他设备的下载，仍然偏低时，请联系宽带运营商。"))
        else:
            rows.append(row("ok", "宽带线路", f"国内下载 {cn} Mbps，延迟 {r['cn_ms'] or '—'} 毫秒。"))
        best = act("best_node", "切换到最快节点", None, "将测试全部节点并切换到延迟最低的节点，网络出口 IP 会随之改变。", main=True) if self._core_on() else None
        if out is None:
            rows.append(row("bad", "国际线路", "无法访问国际网络。" + ("请检查节点。" if self._online() or self._core_on() else "当前没有使用设备或本机代理。"), best or dev))
        elif out < 5 or (cn and cn > 50 and out < cn * 0.08) or (r["out_loss"] or 0) >= 34:
            rows.append(row("warn", "国际线路", f"国际下载 {out} Mbps，明显低于宽带速度，建议更换节点。", best or dev))
        else:
            rows.append(row("ok", "国际线路", f"国际下载 {out} Mbps，延迟 {r['out_ms'] or '—'} 毫秒。"))
        why = next((x["t"] for x in rows if x["s"] == "bad"), "") or next((x["t"] for x in rows if x["s"] == "warn"), "")
        return {"rows": rows, "summary": f"主要瓶颈在“{why}”" if why else "网络速度正常"}

    def _f_best_node(self, bt, _a):
        c = self._core()
        if not self._core_on():
            raise Fail("本机代理未运行")
        gs = [g for g in c.groups() if g["selectable"] and g["name"] != "GLOBAL"]
        if not gs:
            raise Fail("当前订阅没有可手动切换的节点组")
        g = max(gs, key=lambda x: sum(not m["group"] for m in x["members"]))
        ds = {k: v for k, v in (c.delay(group=g["name"]).get("delays") or {}).items() if isinstance(v, (int, float)) and v > 0}
        leaf = {m["name"] for m in g["members"] if not m["group"] and m["name"] not in ("DIRECT", "REJECT", "REJECT-DROP", "PASS")}
        ds = {k: v for k, v in ds.items() if k in leaf}
        if not ds:
            raise Fail("没有可用节点，请更新订阅")
        n = min(ds, key=ds.get)
        c.select(g["name"], n)
        return f"已切换到“{n}”，延迟 {int(ds[n])} 毫秒"

    # ================================================================ 5 设备连接
    def _c_device(self):
        if self._never_device():
            return {"state": "na", "summary": "未使用设备", "rows": [row("info", "Guardline 设备", "本机没有登录过 Guardline 设备，无需检测。", go("login", "登录设备"))]}
        rows, b = [], self.b
        cr = b._active_creds() or {}
        host = cr.get("host") or b._cfg.get("host") or getattr(b, "_default_gw", "") or ""
        port = int(cr.get("port") or b._cfg.get("port") or 22)
        ads = [a for a in self._phys() if a["up"] and a["gw"]]
        gws = [g for a in ads for g in a["gw"]]
        if not ads:
            rows.append(row("bad", "本机网络", "本机未连接网络，请先连接设备的 Wi‑Fi 或网线。", go("item:offline", "检查网络", main=True)))
        else:
            rows.append(row("ok", "本机网络", f"已连接，网关 {gws[0]}。"))
        ms = R.tcp_ms(host, port, 3) if host else None
        near = host in gws
        if not host:
            rows.append(row("bad", "设备地址", "尚未保存设备地址。", go("login", "登录设备", main=True)))
        elif ms is not None:
            rows.append(row("ok", "设备地址", f"{host} 可以连接，{ms:.0f} 毫秒。"))
        elif near:
            rows.append(row("bad", "设备地址", f"{host} 在线，但管理服务没有响应，设备可能正在启动或负载过高。请等待 2 分钟后重试，或重新接通设备电源。", act("reconnect", "重新连接", main=True)))
        else:
            rows.append(row("bad", "设备地址", f"无法连接 {host}。{'本机当前网关为 ' + gws[0] if gws else '本机当前没有网关'}，可能没有接入设备的网络，或设备地址已变更。",
                            act("open", "切换 Wi‑Fi", "ms-availablenetworks:", main=True) if IS_WIN else None, go("login", "更换设备地址")))
        st, err = getattr(b, "_status", ""), str(getattr(b, "_error", "") or "")
        if st == "online":
            rows.append(row("ok", "登录状态", "已登录，数据更新正常。"))
        elif st == "auth_failed":
            rows.append(row("bad", "登录状态", err or "登录已失效。", go("login", "重新登录", main=True)))
        elif st == "logged_out" or b._router is None:
            rows.append(row("warn", "登录状态", "当前未登录设备。", go("login", "登录设备", main=ms is not None)))
        else:
            rows.append(row("warn", "登录状态", err or "正在连接设备。", act("reconnect", "重新连接", main=ms is not None)))
        tun = self._tunnel()
        hot = [g["name"] for g in self._soft() if g["kind"] in ("proxy", "vpn", "core") and (g["sys"] or tun)]
        if tun or hot:
            rows.append(row("warn", "其他代理软件", f"{'、'.join(hot[:3]) or tun} 正在接管网络，本机流量不经过设备。", go("item:proxy", "处理", main=True)))
        if self._online():
            s = b.snapshot() or {}
            lk = [x for x in s.get("links") or [] if x.get("up") and x.get("kind") != "lan"]
            rows.append(row("ok", "设备上级网络", "已连接。") if lk else row("bad", "设备上级网络", "设备未连接上级网络，请检查网线或无线中继。", go("bridge", "网络设置", main=True)))
            cl = s.get("clash") or {}
            if cl.get("state") and cl["state"] != "running":
                rows.append(row("bad", "设备代理服务", "代理服务未运行。", act("clash_restart", "重启服务", None, "将重启设备上的代理服务，联网会中断约 20 秒。", main=True)))
            elif cl.get("state"):
                rows.append(row("ok", "设备代理服务", "运行正常。"))
            rt = s.get("router") or {}
            if rt.get("gate") == "closed":
                g = rt.get("ipguard") or {}
                rows.append(row("bad", "出口保护", f"出口 IP 与预期不一致，设备已暂停联网。预期 {g.get('expected') or '未知'}，实际 {g.get('exit_ip') or '未知'}。",
                                act("gate_recheck", "重新核验", main=True), go("proxy", "查看节点")))
            elif rt.get("gate") == "open":
                rows.append(row("ok", "出口保护", "核验通过。"))
        return {"rows": rows}

    def _f_reconnect(self, bt, _a):
        self.b.refresh()
        for _ in range(16):
            time.sleep(0.5)
            if getattr(self.b, "_status", "") == "online":
                return "设备已重新连接"
        raise Fail(str(getattr(self.b, "_error", "") or "设备仍无响应"))

    def _api_res(self, r, msg):
        if not (r or {}).get("ok"):
            raise Fail((r or {}).get("error") or "操作未完成")
        return msg

    def _f_clash_restart(self, bt, _a):
        return self._api_res(self.api.restart_openclash(), "代理服务正在重启，约 20 秒后恢复")

    def _f_gate_recheck(self, bt, _a):
        r = self.api.recheck_exit_gate()
        self._api_res(r, "")
        if r.get("gate") == "closed":
            raise Fail("核验未通过，出口 IP 仍与预期不一致，请更换节点或更新订阅")
        return "出口核验已通过"

    # ================================================================ 6 订阅与节点
    def _c_sub(self):
        rows, c = [], self._core()
        dev = self._online()
        if dev:
            s = self.b.snapshot() or {}
            cl = s.get("clash") or {}
            st = cl.get("stats") or {}
            t = self.b.proxy_update_status() or {}
            if t.get("running"):
                rows.append(row("info", "设备订阅", f"正在更新：{t.get('step') or ''}"))
            elif t.get("ok") is False:
                rows.append(row("bad", "设备订阅", t.get("error") or "上次更新失败。", act("sub_dev", "重新更新", None, "将重新获取订阅并核验出口，更新期间联网会短暂中断。", main=True)))
            else:
                rows.append(row("ok", "设备订阅", "没有更新失败的记录。", act("sub_dev", "更新订阅", None, "将重新获取订阅并核验出口，更新期间联网会短暂中断。")))
            if cl.get("state") and cl["state"] != "running":
                rows.append(row("bad", "设备代理服务", "代理服务未运行。", act("clash_restart", "重启服务", None, "将重启设备上的代理服务，联网会中断约 20 秒。", main=True)))
            elif st.get("total"):
                ok, tot = st.get("ok") or 0, st["total"]
                rows.append(row("bad" if not ok and not st.get("untested") else "warn" if st.get("timeout", 0) > tot / 2 else "ok", "设备节点", f"共 {tot} 个，可用 {ok} 个。", go("proxy", "查看节点")))
        prof = False
        if c is not None:
            s = c.status()
            p = s.get("profile") or {}
            prof = bool(p.get("exists"))
            if not s.get("installed"):
                rows.append(row("warn", "本机代理程序", "代理程序缺失，可能被安全软件删除。", go("coreproxy", "重新下载", main=True)))
            elif not prof:
                rows.append(row("info", "本机代理", "尚未导入订阅。" + ("已连接设备时无需使用。" if dev else ""), go("coreproxy", "导入订阅")))
            else:
                age = (time.time() - float(p.get("updated_at") or 0)) / 86400
                ui = p.get("userinfo") or {}
                exp, tot, used = int(ui.get("expire") or 0), int(ui.get("total") or 0), int(ui.get("upload") or 0) + int(ui.get("download") or 0)
                up = act("sub_core", "更新订阅", None, "", main=True) if p.get("url") else None
                if exp and exp < time.time():
                    rows.append(row("bad", "本机订阅", f"订阅已于 {time.strftime('%Y-%m-%d', time.localtime(exp))} 到期，请联系服务商续期后更新。", up))
                elif tot and used >= tot:
                    rows.append(row("bad", "本机订阅", f"流量已用完（{_mb(used)} / {_mb(tot)}），请联系服务商。", up))
                else:
                    rows.append(row("warn" if age > 14 else "ok", "本机订阅", f"{'今天已更新' if age < 1 else f'{age:.0f} 天前更新'}。" + ("长时间未更新，节点可能已失效。" if age > 14 else ""), dict(up, main=age > 14) if up else None))
                if s.get("running"):
                    gs = c.groups()
                    leaf = {m["name"]: m for g in gs for m in g["members"] if not m["group"] and m["name"] not in ("DIRECT", "REJECT", "REJECT-DROP", "PASS")}
                    ok = sum(1 for m in leaf.values() if m["tested"] and m["delay"])
                    un = sum(1 for m in leaf.values() if not m["tested"])
                    dead = bool(leaf) and not ok and not un
                    rows.append(row("bad" if dead else "ok", "本机节点", f"共 {len(leaf)} 个，可用 {ok} 个" + (f"，{un} 个未测试" if un else "") + "。",
                                    act("best_node", "切换到最快节点", None, "将测试全部节点并切换到延迟最低的节点，网络出口 IP 会随之改变。", main=False)))
                    if s.get("mode") == "direct":
                        rows.append(row("warn", "代理模式", "当前为“全部直连”，流量不经过节点。", go("coreproxy", "更改模式", main=True)))
                    elif not s.get("system_proxy_active") and not s.get("tun"):
                        rows.append(row("warn", "系统代理", "代理已运行，但未接管系统网络，其他软件不会使用节点。", go("coreproxy", "开启系统代理", main=True)))
                elif s.get("last_error"):
                    rows.append(row("bad", "本机代理", str(s["last_error"]), act("core_start", "重新启动", main=True), go("item:proxy", "检查端口占用")))
                elif not dev:
                    rows.append(row("warn", "本机代理", "未启动。", act("core_start", "启动", None, "将启动本机代理。使用设备上网时无需启动。", main=True)))
                else:
                    rows.append(row("ok", "本机代理", "未启动。已连接设备时无需使用。"))
        elif not dev:
            rows.append(row("warn", "本机代理", str(getattr(self.api, "_core_err", "") or "未能加载代理组件。")))
        if not dev and not self._never_device():
            rows.insert(0, row("info", "设备订阅", "设备未连接，无法读取。", go("item:device", "检查设备")))
        if not dev and not prof and not any(r["s"] in ("bad", "warn") for r in rows):
            return {"state": "na", "summary": "尚未导入订阅", "rows": rows}
        return {"rows": rows}

    def _f_sub_dev(self, bt, _a):
        self._api_res(self.api.start_update_proxy(), "")
        for _ in range(240):
            time.sleep(0.5)
            t = self.b.proxy_update_status() or {}
            if not t.get("running"):
                if t.get("ok"):
                    return t.get("summary") or "设备订阅已更新"
                raise Fail(t.get("error") or "订阅更新失败")
        return "仍在更新，请稍后在“节点管理”页查看结果"

    def _f_sub_core(self, bt, _a):
        c = self._core()
        try:
            c.update_subscription()
        except Exception as e:
            raise Fail(str(e))
        return "本机订阅已更新"

    def _f_core_start(self, bt, _a):
        r = self.api.core_api("POST", "start", {})
        return self._api_res(r, "本机代理已启动")

    # ================================================================ 7～9 AI 客户端
    def _ai(self, key) -> dict:
        ad, la, home = (os.environ.get(k, "") for k in ("APPDATA", "LOCALAPPDATA", "USERPROFILE"))
        sup = R.HOME / "Library/Application Support"
        s = {
            "claude": dict(name="Claude", rx=r"claude", un=r"^Claude$", pkg=r"^Claude_", sites=(("claude.ai", "登录与对话"), ("api.anthropic.com", "接口服务")),
                           exe=[f"{la}/AnthropicClaude/claude.exe", f"{la}/Programs/Claude/Claude.exe"], data=[f"{ad}/Claude"], roam="Claude",
                           app="Claude.app", mdata=[sup / "Claude"], cfg=[(f"{ad}/Claude/claude_desktop_config.json", sup / "Claude/claude_desktop_config.json"), (f"{home}/.claude/settings.json", R.HOME / ".claude/settings.json")]),
            "gpt": dict(name="ChatGPT", rx=r"chatgpt", un=r"^ChatGPT", pkg=r"^OpenAI\.ChatGPT", sites=(("chatgpt.com", "登录与对话"), ("api.openai.com", "接口服务"), ("auth.openai.com", "账号登录")),
                        exe=[f"{la}/Programs/ChatGPT/ChatGPT.exe"], data=[f"{ad}/ChatGPT"], roam="ChatGPT",
                        app="ChatGPT.app", mdata=[R.HOME / "Library/Caches/com.openai.chat"], cfg=[]),
            "agy": dict(name="Antigravity", rx=r"antigravity(?: ide)?", un=r"^Antigravity", pkg=r"Antigravity", sites=(("accounts.google.com", "账号登录"), ("cloudcode-pa.googleapis.com", "模型服务"), ("antigravity.google", "官方网站")),
                        exe=[f"{la}/Programs/Antigravity/Antigravity.exe", f"{la}/Programs/Antigravity IDE/Antigravity IDE.exe"], data=[f"{ad}/Antigravity", f"{ad}/Antigravity IDE"], roam="Antigravity",
                        app="Antigravity.app", mdata=[sup / "Antigravity", sup / "Antigravity IDE"], cfg=[]),
        }[key]
        s["ver"], s["dirs"], s["found"] = "", [], False
        if IS_WIN:
            W = R.winreg
            for root, path in ((W.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Uninstall"), (W.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall")):
                try:
                    with W.OpenKey(root, path) as k:
                        subs = [W.EnumKey(k, i) for i in range(W.QueryInfoKey(k)[0])]
                except OSError:
                    continue
                for n in subs:
                    v = {a: b for a, b, _t in R._reg_vals(root, rf"{path}\{n}")}
                    if re.search(s["un"], str(v.get("DisplayName") or ""), re.I):
                        s["found"], s["ver"] = True, s["ver"] or str(v.get("DisplayVersion") or "")
            try:
                with W.OpenKey(W.HKEY_CURRENT_USER, r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages") as k:
                    for i in range(W.QueryInfoKey(k)[0]):
                        n = W.EnumKey(k, i)
                        if re.search(s["pkg"], n):
                            s["found"], s["ver"] = True, s["ver"] or (n.split("_") + ["", ""])[1]
            except OSError:
                pass
            for p in s["exe"]:
                if os.path.isfile(p):
                    s["found"] = True
                    s["dirs"].append(os.path.dirname(os.path.realpath(p)))
            data = [Path(p) for p in s["data"]]
            try:
                data += [Path(la) / "Packages" / n / "LocalCache/Roaming" / s["roam"] for n in os.listdir(Path(la) / "Packages") if re.search(s["pkg"], n)]
            except OSError:
                pass
            s["cfg"] = [Path(a) for a, _b in s["cfg"]]
        else:
            for base in (Path("/Applications"), R.HOME / "Applications"):
                for n in {s["app"], s["app"].replace(".app", " IDE.app")}:
                    p = base / n
                    if p.is_dir():
                        s["found"] = True
                        s["dirs"].append(str(p))
                        s["ver"] = s["ver"] or R._run(["defaults", "read", str(p / "Contents/Info"), "CFBundleShortVersionString"], 3).strip()
            data = list(s["mdata"])
            s["cfg"] = [Path(b) for _a, b in s["cfg"]]
        s["data"] = [p for p in data if p.is_dir()]
        s["cache"] = [p / n for p in s["data"] for n in CACHE_DIRS if (p / n).is_dir()] if key != "gpt" or IS_WIN else s["data"]
        return s

    def _ai_procs(self, key, s) -> list[dict]:
        if key == "claude":
            from isolation_hub import list_claude_processes
            return [{"pid": p["pid"], "name": p["exe"]} for p in list_claude_processes() if "命令行" not in str(p.get("entrypoint"))]
        rx = re.compile(rf"^(?:{s['rx']})(?: helper.*)?$", re.I)
        out = [p for p in R.processes() if rx.match(p["name"])]
        if key == "agy":
            out += [p for p in R.processes() if p["name"].lower().startswith("language_server") and R._inside(R.LM.process_path(p["pid"]), s["dirs"])]
        return out

    @staticmethod
    def _hung(pids) -> tuple[int, int]:
        """(可见窗口数, 无响应窗口数)"""
        if not IS_WIN:
            return (1, 0) if pids else (0, 0)
        import ctypes
        u, want, n = ctypes.windll.user32, set(pids), [0, 0]

        @ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)
        def cb(h, _l):
            p = ctypes.c_ulong()
            u.GetWindowThreadProcessId(ctypes.c_void_p(h), ctypes.byref(p))
            if p.value in want and u.IsWindowVisible(ctypes.c_void_p(h)) and u.GetWindowTextLengthW(ctypes.c_void_p(h)):
                n[0] += 1
                n[1] += bool(u.IsHungAppWindow(ctypes.c_void_p(h)))
            return True
        u.EnumWindows(cb, None)
        return n[0], n[1]

    def _c_ai(self, key):
        s = self._ai(key)
        nm, rows, acts, plan = s["name"], [], [], []
        procs = self._ai_procs(key, s)
        if not s["found"] and not procs:
            return {"state": "na", "summary": "未安装", "rows": [row("info", "安装状态", f"本机未安装 {nm} 客户端，无需检测。")]}
        rows.append(row("ok", "安装状态", "已安装" + (f"，版本 {s['ver']}" if s["ver"] else "") + "。"))
        stop_t = f"将结束 {nm} 的全部进程，未发送的内容可能丢失。登录状态不受影响，完成后请自行打开。"
        if procs:
            win, hung = self._hung([p["pid"] for p in procs])
            if hung:
                rows.append(row("bad", "运行状态", "窗口没有响应。", act("ai_stop", "结束进程", key, stop_t, main=True)))
                acts.append(["ai_stop", key])
                plan.append(f"结束无响应的 {nm} 进程（未发送的内容可能丢失）")
            elif not win and IS_WIN:
                rows.append(row("warn", "运行状态", f"有 {len(procs)} 个后台进程，但没有打开窗口。如果点击图标没有反应，请结束进程后重新打开。", act("ai_stop", "结束进程", key, stop_t, main=True)))
            else:
                rows.append(row("ok", "运行状态", "正在运行。", act("ai_stop", "结束进程", key, stop_t)))
        else:
            rows.append(row("ok", "运行状态", "未运行。"))
        blocked = wait = False
        if key == "claude":
            g = self.b.account_guard_status() or {}
            blocked, wait = bool(g.get("blocked")), bool(g.get("checking"))
            if blocked:
                code = g.get("code") or ""
                own = code == "local_proxy"
                where = (go("coreproxy", "查看本机代理", main=True) if own else go("item:device", "检查设备", main=True) if code in ("router_gate", "ip_mismatch", "probe_fail", "claude_ip_mismatch")
                         else go("item:proxy", "处理代理软件", main=True))
                rows.append(row("bad", "账号保护", str(g.get("reason") or "账号保护已生效。"), where, act("guard_recheck", "重新核验")))
            else:
                rows.append(row("ok", "账号保护", "正在核验网络出口。" if g.get("checking") else "核验通过，可以正常使用。"))
        for p in s["cfg"]:
            try:
                if p.is_file() and p.stat().st_size:
                    json.loads(p.read_text("utf-8-sig"))
            except (ValueError, UnicodeError):
                rows.append(row("bad", "配置文件", f"{p.name} 格式错误，可能导致客户端无法启动或扩展失效。", act("json_reset", "重置配置", str(p), "将备份并移除该配置文件，客户端下次打开时会重新创建。其中的自定义设置需要重新配置，可在“修复记录”中还原。", main=True)))
            except OSError:
                pass
        left = self._left()
        if left:
            rows.append(self._left_row(left))
            acts.append(["clean", None])
            plan.append("清除失效的代理设置")
        hot = [e for e in R.hosts_entries() if any(self.HOT.search(n) for n in e[2])]
        if hot:
            rows.append(row("bad", "hosts 文件", "指定了相关服务的地址，会导致无法连接。", go("item:web", "处理", main=True)))
        if blocked:
            rows.append(row("skip", "服务连接", "账号保护生效期间不访问 Claude 服务，待恢复后再检测。"))
        elif wait:
            rows.append(row("skip", "服务连接", "网络出口核验完成后再检测。"))
        else:
            with ThreadPoolExecutor(4) as ex:
                fs = [(d, t, ex.submit(R.http_get, f"https://{d}/", False, 8, 1024)) for d, t in s["sites"]]
                fl = ex.submit(R.http_get, f"https://{s['sites'][0][0]}/cdn-cgi/trace", False, 6, 2048) if key != "agy" else None
                res = [(d, t, f.result()) for d, t, f in fs]
                m = re.search(rb"^loc=(\w\w)", fl.result()["body"], re.M) if fl else None
            lost = [f"{t}（{d}）" for d, t, r in res if not r["ok"]]
            if len(lost) == len(res):
                rows.append(row("bad", "服务连接", f"无法连接 {nm} 服务，请检查网络与节点。", go("item:sub", "检查节点", main=True), go("item:web", "检查网页访问")))
            elif lost:
                rows.append(row("warn", "服务连接", f"{'、'.join(lost)} 无法连接，建议更换节点。", go("item:sub", "检查节点", main=True)))
            elif m and m.group(1).decode() in NO_SERVICE:
                rows.append(row("bad", "服务连接", "当前网络出口所在地区不在服务范围内，请更换节点。", go("item:sub", "检查节点", main=True)))
            else:
                rows.append(row("ok", "服务连接", "连接正常。"))
        n = sum(_dir_size(p, 0.3) for p in s["cache"])
        if s["cache"]:
            rows.append(row("info", "界面缓存", f"约 {_mb(n)}。出现白屏、黑屏或界面错乱时，可清理缓存。",
                            act("ai_cache", "清理缓存", key, f"将先关闭 {nm}，再清理界面缓存。登录状态、对话与设置不受影响，完成后请自行打开。")))
        return {"rows": rows, "fix": {"acts": acts, "plan": plan}}

    def _c_claude(self):
        return self._c_ai("claude")

    def _c_gpt(self):
        return self._c_ai("gpt")

    def _c_agy(self):
        return self._c_ai("agy")

    def _f_ai_stop(self, bt, key):
        s = self._ai(key)
        if key == "claude":
            r = self.b._isolation.stop_claude_processes()
            if not r.get("ok"):
                raise Fail(r.get("error") or "未能结束进程")
            return "Claude 已关闭，请自行重新打开"
        pids = [p["pid"] for p in self._ai_procs(key, s)]
        if pids:
            R.ask_quit(pids)
            t0 = time.monotonic()
            while time.monotonic() - t0 < 4 and any(R.alive(p) for p in pids):
                time.sleep(0.2)
            for _ in range(4):
                pids = [p["pid"] for p in self._ai_procs(key, s)]
                if not pids:
                    break
                R.kill(pids)
                time.sleep(0.4)
            if self._ai_procs(key, s):
                raise Fail(f"{s['name']} 仍在运行，可能以管理员身份打开，请手动退出")
        return f"{s['name']} 已关闭，请自行重新打开"

    def _f_ai_cache(self, bt, key):
        s = self._ai(key)
        if self._ai_procs(key, s):
            self._f_ai_stop(bt, key)
            time.sleep(0.6)
        n = sum(_rm(p) for p in s["cache"])
        return f"{s['name']} 界面缓存已清理，释放 {_mb(n)}"

    def _f_json_reset(self, bt, path):
        p = Path(str(path))
        if p not in [Path(x) for k in ("claude", "gpt", "agy") for x in self._ai(k)["cfg"]] or not p.is_file():
            raise Fail("配置文件已变更，请重新检测")
        self.bak.mkdir(parents=True, exist_ok=True)
        b = self.bak / f"{time.strftime('%Y%m%d-%H%M%S')}-{p.name}"
        shutil.move(str(p), str(b))
        bt.undo.append({"k": "move", "path": str(p), "bak": str(b)})
        return f"{p.name} 已备份并重置"

    def _f_guard_recheck(self, bt, _a):
        self.b.recheck_account_guard()
        for _ in range(16):
            time.sleep(0.5)
            g = self.b.account_guard_status() or {}
            if not g.get("checking"):
                break
        if g.get("blocked"):
            raise Fail(str(g.get("reason") or "核验未通过"))
        return "核验通过"

    # ================================================================ 10 时区与语言
    def _c_region(self):
        iso, rows = self.b._isolation, []
        ex = iso.detect_exit_region(False)
        cur = iso.system_read()
        tz, lang = cur.get("timezone") or "", str((cur.get("languages") or [""])[0] or "")
        if not ex.get("ok"):
            return {"state": "warn", "summary": "未能识别网络出口", "rows": [row("warn", "网络出口", "暂时无法识别，请检查网络后重新检测。", go("item:offline", "检查网络", main=True)), row("info", "系统时区", tz)]}
        e, reg = ex["exit"], ex.get("region") or {}
        want, lb = e.get("timezone") or reg.get("timezone") or "", reg.get("label") or e.get("country") or ""
        rows.append(row("ok", "网络出口", f"{lb}（{e.get('city') or e.get('country') or ''}），时区 {want}。"))
        same = tz == want or self._offset(tz) == self._offset(want) is not None
        rows.append(row("ok", "系统时区", f"{tz}，与出口一致。") if same else
                    row("warn", "系统时区", f"当前为 {tz}，与出口时区 {want} 不一致，网站与软件可据此判断真实位置。",
                        act("tz_sync", "同步时区", want, f"将把系统时区改为 {want}，任务栏时间会随之变化。可在“修复记录”中还原。", main=True)))
        rl = str(reg.get("language") or "").split("-")[0].lower()
        okl = bool(rl) and lang.split("-")[0].lower() == rl
        rows.append(row("ok" if okl else "info", "系统语言", f"当前为 {lang}" + ("，与出口一致。" if okl else f"，出口地区常用语言为 {reg.get('language') or '未知'}。独立浏览器会自动匹配，通常无需更改系统语言。"),
                        None if okl else act("lang_sync", "同步语言与区域", None, "将把系统时区、显示语言与区域格式改为与出口一致，注销后完全生效。系统界面可能变为外语，请谨慎操作。")))
        follow = bool(iso._is_ip_tz_sync_enabled())
        rows.append(row("ok", "自动跟随出口", "已开启，独立浏览器与已支持的软件会自动使用出口时区。") if follow else
                    row("info", "自动跟随出口", "未开启。开启后，独立浏览器与已支持的软件会自动使用出口时区，无需更改系统设置。", act("follow_on", "开启", main=not same)))
        return {"rows": rows}

    @staticmethod
    def _offset(z):
        try:
            from datetime import datetime
            from zoneinfo import ZoneInfo
            return datetime.now(ZoneInfo(z)).utcoffset()
        except Exception:
            return None

    def _f_tz_sync(self, bt, zone):
        old = self.b._isolation.system_read().get("timezone") or ""
        r = self.b._isolation.system_set_timezone(str(zone or ""))
        if not r.get("ok"):
            raise Fail(r.get("error") or "系统时区未能更改")
        if old:
            bt.undo.append({"k": "tz", "old": old})
        return f"系统时区已改为 {zone}（原为 {old}）"

    def _f_lang_sync(self, bt, _a):
        r = self.b._isolation.quick_action("system", "auto")
        return self._api_res(r, r.get("message") or "已同步")

    def _f_follow_on(self, bt, _a):
        return self._api_res(self.api.iso_set_ip_tz_sync(True), "已开启自动跟随出口")

    # ================================================================ 11 独立浏览器
    def _c_browser(self):
        r = self.b._isolation.browser_read()
        k, rows = r.get("active_kernel") or {}, []
        nm = k.get("name") or "独立浏览器"
        if r.get("engine_ready"):
            rows.append(row("ok", "浏览器程序", f"{nm} {r.get('engine_version') or ''}，文件完整。"))
        else:
            rows.append(row("bad", "浏览器程序", f"{nm}{'' if nm[-1:] == '）' else ' '}的文件缺失，可能被安全软件删除。", act("br_engine", "修复浏览器", k.get("id") or "", "将重新安装独立浏览器，书签与登录状态不受影响。", main=True)))
        pdir = Path(r.get("profile_dir") or ".")
        stop_t = "将关闭独立浏览器，未保存的网页内容可能丢失，登录状态不受影响。"
        if r.get("running"):
            pids = [p for p, _e, _i, c in self._iter_procs() if str(pdir).lower() in (c or "").lower()]
            win, hung = self._hung(pids)
            if hung or (IS_WIN and not win):
                rows.append(row("bad", "运行状态", "浏览器没有响应。" if hung else "浏览器残留在后台，没有打开窗口，会导致再次启动失败。", act("br_quit", "结束进程", None, stop_t, main=True)))
            else:
                rows.append(row("ok", "运行状态", "正在运行。", act("br_quit", "关闭", None, stop_t)))
        else:
            rows.append(row("ok", "运行状态", "未运行。"))
            if IS_WIN and (pdir / "SingletonLock").exists():
                rows.append(row("warn", "资料锁定", "上次异常退出后资料仍处于锁定状态。", act("br_quit", "解除锁定", None, "", main=True)))
        free = shutil.disk_usage(pdir if pdir.exists() else self.app_dir).free
        if free < 1 << 30:
            rows.append(row("bad", "磁盘空间", f"仅剩 {_mb(free)}，浏览器可能无法保存数据。", go("item:storage", "清理空间", main=True)))
        rows.append(row("info", "浏览器缓存", f"约 {_mb(r.get('safe_cache_bytes') or 0)}。页面显示异常时可清理。", act("br_clear", "清理缓存", None, "将关闭独立浏览器并清理缓存，书签与登录状态不受影响。")))
        left = self._left()
        if left:
            rows.append(self._left_row(left))
        return {"rows": rows}

    @staticmethod
    def _iter_procs():
        from isolation_hub import _iter_user_processes
        return list(_iter_user_processes())

    def _f_br_quit(self, bt, _a):
        self._api_res(self.b._isolation.browser_quit(), "")
        p = Path(self.b._isolation.browser_read().get("profile_dir") or ".") / "SingletonLock"
        try:
            p.unlink()
        except OSError:
            pass
        return "独立浏览器已关闭，可以重新打开"

    def _f_br_clear(self, bt, _a):
        return self._api_res(self.b._isolation.browser_clear(False, False), "独立浏览器缓存已清理")

    def _f_br_engine(self, bt, kid):
        r = self.b._isolation.browser_download_engine(str(kid or ""))
        return self._api_res(r, r.get("message") or "正在修复浏览器，进度可在“本机环境”页查看")

    # ================================================================ 12 虚拟机
    def _c_vm(self):
        v = self.api._cage
        s = v.status(True)
        rows, fit = [], s.get("fitness") or {}
        if not s.get("bundled") and not s.get("unpacked"):
            rows.append(row("bad", "虚拟机组件", "组件文件缺失，可能被安全软件删除。请重新运行安装包，数据不会丢失。"))
        else:
            rows.append(row("ok", "虚拟机组件", "文件完整。"))
        fx = s.get("virt_fix")
        for i in fit.get("items") or []:
            st = {"good": "ok", "fair": "warn", "block": "bad", "wait": "info"}.get(i["state"], "info")
            a = None
            if i["key"] == "virt" and st == "bad":
                a = act("virt_on", "启用虚拟化", None, "将启用 Windows 虚拟化功能，完成后需重启系统。", main=True) if fx == "system" else None
            elif i["key"] == "disk" and st == "bad":
                a = go("item:storage", "清理空间", main=True)
            rows.append(row(st, i["name"], "".join(x for x in (f"{i.get('have')}。" if i.get("have") else "", i.get("tip") or (s.get("virt_detail") if i["key"] == "virt" and st == "bad" else "")) if x), a))
        stop_t = "将关闭 Guardline 虚拟机，正在进行的任务会中断，虚拟机内的文件会保留。"
        if s.get("last_error"):
            rows.append(row("bad", "上次启动", str(s["last_error"]), act("vm_stop", "结束残留进程", None, stop_t, main=True)))
        if s.get("running"):
            rows.append(row("ok", "运行状态", "正在运行。", act("vm_stop", "关闭虚拟机", None, stop_t)))
        elif s.get("controller_alive") and not s.get("starting"):
            rows.append(row("warn", "运行状态", "后台程序仍在运行，但虚拟机未启动。", act("vm_stop", "结束残留进程", None, stop_t, main=True)))
        else:
            rows.append(row("ok", "运行状态", "正在启动。" if s.get("starting") else "未运行。"))
        rs = s.get("resources") or {}
        al = rs.get("allocation") or {}
        if al and not al.get("automatic", True):
            rows.append(row("info", "资源分配", f"手动设置：{rs.get('summary') or ''}。无法启动或电脑卡顿时，可恢复自动分配。", act("vm_auto", "恢复自动分配")))
        if (IS_MAC or not s.get("unpacked")) and not s.get("running") and not s.get("last_error") and not s.get("controller_alive") and any(i.get("state") == "block" for i in fit.get("items") or []):
            return {"state": "na", "summary": "本机暂不满足运行条件，未使用独立环境时可忽略", "rows": rows}   # 从没用过虚拟机：不算故障
        return {"rows": rows}

    def _f_virt_on(self, bt, _a):
        r = self.api.cage_enable_virtualization()
        return self._api_res(r, r.get("message") or "虚拟化已启用，重启系统后生效")

    def _f_vm_stop(self, bt, _a):
        return self._api_res(self.api._cage.stop_all(), "虚拟机已关闭，可以重新启动")

    def _f_vm_auto(self, bt, _a):
        return self._api_res(self.api._cage.resources_save(True), "已恢复自动分配")

    # ================================================================ 13 面板显示
    @staticmethod
    def webview2_version() -> str:
        if not IS_WIN:
            return ""
        g = r"Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"
        W = R.winreg
        for root, p in ((W.HKEY_LOCAL_MACHINE, "SOFTWARE\\WOW6432Node\\" + g), (W.HKEY_LOCAL_MACHINE, "SOFTWARE\\" + g), (W.HKEY_CURRENT_USER, "Software\\" + g)):
            v = {a: b for a, b, _t in R._reg_vals(root, p)}.get("pv")
            if v and v != "0.0.0.0":
                return str(v)
        return ""

    def _c_panel(self):
        rows, cfg = [], self.b._cfg
        if IS_WIN:
            v = self.webview2_version()
            if v:
                old = int(v.split(".")[0] or 0) < 100
                rows.append(row("warn" if old else "ok", "界面组件", f"Microsoft Edge WebView2 {v}" + ("，版本过旧，建议更新。" if old else "，版本正常。"), act("open", "下载更新", "https://developer.microsoft.com/microsoft-edge/webview2/", main=True) if old else None))
            else:
                rows.append(row("bad", "界面组件", "未检测到 Microsoft Edge WebView2 运行时。", act("open", "前往下载", "https://developer.microsoft.com/microsoft-edge/webview2/", main=True)))
            try:
                import webview_guard
                n, why = webview_guard.STATS["fails"], webview_guard.STATS["last"]
            except Exception:
                n, why = 0, ""
            rows.append(row("warn", "界面自动恢复", f"本次运行期间，界面组件异常 {n} 次，已自动恢复。频繁出现时，建议开启兼容显示模式。") if n else row("ok", "界面自动恢复", "本次运行期间没有异常。"))
            soft = bool(cfg.get("ui_soft"))
            rows.append(row("info", "兼容显示模式", "已开启，界面不使用显卡加速。动画可能不够流畅。" if soft else "未开启。出现黑屏、花屏或闪烁时，可开启此模式，由处理器绘制界面。",
                            act("ui_soft", "关闭" if soft else "开启", not soft, "将重新启动面板后生效，正在进行的操作会中断。", main=bool(n) and not soft)))
        if cfg.get("auto_start") and IS_WIN:
            hit = [a for a in R.autostarts() if a["kind"] == "run" and os.path.basename(sys.executable).lower() in a["cmd"].lower()]
            if getattr(sys, "frozen", False) and not any(a["on"] for a in hit):
                rows.append(row("warn", "开机自动启动", "已在面板中开启，但被系统或安全软件禁用。", act("auto_on", "重新启用", main=True)))
        rows.append(row("info", "重新启动面板", "界面显示不完整或操作没有反应时，可重新启动面板。设置与登录状态不受影响。", act("restart", "重新启动", None, "将关闭并重新打开面板。本机代理会短暂中断，独立环境中的虚拟机会关闭。")))
        return {"rows": rows}

    def _f_ui_soft(self, bt, on):
        self.b._cfg["ui_soft"] = bool(on)
        self.api._save_cfg()
        self._f_restart(bt, None)
        return "兼容显示模式已" + ("开启" if on else "关闭")

    def _f_auto_on(self, bt, _a):
        self.api.set_auto_start(True)
        for a in R.autostarts():
            if not a["on"] and a["scope"] == "HKCU" and os.path.basename(sys.executable).lower() in a["cmd"].lower():
                bt.reg_set("HKCU", rf"{R.APPROVED}\{a['sub']}", a["name"], None)
        return "开机自动启动已恢复"

    def _f_restart(self, bt, _a):
        bt.post.append(lambda _d: self.api.restart_panel())
        return ""

    # ================================================================ 14 设置与存储
    def _junk(self) -> list[Path]:
        """面板自己留下、现在没在用的临时文件；一天以内的不动。"""
        out, now = [], time.time()
        bases = [(Path(tempfile.gettempdir()), r"^gl-ui-[0-9a-f]+$"), (self.app_dir, r"^claude_host_\d+\.url$")]
        if IS_WIN:
            bases.append((Path(os.environ.get("LOCALAPPDATA", "")) / "RouterPanel/ui-temp", r"^gl-ui-[0-9a-f]+$"))
        for d, rx in bases:
            try:
                for n in os.listdir(d):
                    p = d / n
                    if re.match(rx, n) and now - p.stat().st_mtime > 86400:
                        out.append(p)
            except OSError:
                continue
        return out

    def _c_storage(self):
        rows, acts, plan = [], [], []
        cfg, bak = self.app_dir / "config.json", self.app_dir / "config.bak.json"

        def good(p):
            try:
                return isinstance(json.loads(p.read_text("utf-8-sig")), dict)
            except (OSError, ValueError):
                return False
        if good(cfg):
            rows.append(row("ok", "设置文件", "完整可用" + ("，并有备份。" if good(bak) else "。")))
        elif cfg.exists():
            rows.append(row("bad", "设置文件", "文件已损坏，下次启动时设置可能丢失。", act("cfg_save", "重新写入", None, "将用面板当前正在使用的设置重新写入文件。", main=True)))
            acts.append(["cfg_save", None])
            plan.append("用当前设置重新写入设置文件")
        try:
            t = self.app_dir / f".repair-{os.getpid()}"
            t.write_text("1")
            t.unlink()
            rows.append(row("ok", "数据目录", "可以正常写入。"))
        except OSError as e:
            rows.append(row("bad", "数据目录", f"无法写入（{e.strerror or e}），设置与记录不能保存。请检查安全软件或文件夹权限。"))
        bad = []
        for n in ("traffic.db",):
            p = self.app_dir / n
            if p.is_file():
                try:
                    con = sqlite3.connect(f"file:{p.as_posix()}?mode=ro", uri=True, timeout=2)
                    try:
                        if con.execute("PRAGMA quick_check(1)").fetchone()[0] != "ok":
                            bad.append(n)
                    finally:
                        con.close()
                except sqlite3.DatabaseError as e:
                    if "locked" not in str(e) and "unable" not in str(e):
                        bad.append(n)
        rows.append(row("bad", "本机记录", "流量或运行记录已损坏。", act("db_reset", "重建记录", bad, "将备份并重建损坏的记录文件，历史流量统计会清空，设置与登录状态不受影响。面板会重新启动。", main=True)) if bad else row("ok", "本机记录", "数据完整。"))
        sysd = Path(os.environ.get("SystemDrive", "C:") + "\\") if IS_WIN else Path("/")
        seen = set()
        for nm, p in (("系统磁盘", sysd), ("面板数据所在磁盘", self.app_dir)):
            try:
                u = shutil.disk_usage(p)
            except OSError:
                continue
            key = (u.total, u.free >> 24)
            if key in seen:
                continue
            seen.add(key)
            lv = "bad" if u.free < 1 << 30 else "warn" if u.free < 5 << 30 else "ok"
            rows.append(row(lv, nm, f"可用 {_mb(u.free)}，共 {_mb(u.total)}。" + ("空间不足会导致软件无法启动或数据丢失。" if lv != "ok" else ""),
                            act("open", "打开存储设置", "ms-settings:storagesense" if IS_WIN else "x-apple.systempreferences:com.apple.settings.Storage", main=lv == "bad") if lv != "ok" else None))
        n = sum(_dir_size(p, 0.2) if p.is_dir() else 1024 for p in self._junk())
        rows.append(row("info", "面板临时文件", f"约 {_mb(n)}，可安全清理。", act("junk", "清理")) if n > 1 << 20 else row("ok", "面板临时文件", "无需清理。"))
        rows.append(row("info", "界面设置", "主题、字号与菜单顺序显示异常时，可恢复默认。", act("ui_reset", "恢复默认", None, "将把主题、字号、菜单顺序与界面效果恢复为默认设置，设备登录信息、订阅与账号不受影响。")))
        return {"rows": rows, "fix": {"acts": acts, "plan": plan}}

    def _f_cfg_save(self, bt, _a):
        self.api._save_cfg(force=True)
        try:
            json.loads((self.app_dir / "config.json").read_text("utf-8-sig"))
        except (OSError, ValueError):
            raise Fail("设置文件仍无法写入，请检查安全软件或文件夹权限")
        return "设置文件已重新写入"

    def _f_db_reset(self, bt, names):
        for n in names or []:
            p = self.app_dir / str(n)
            if n == "traffic.db" and p.exists():
                self.bak.mkdir(parents=True, exist_ok=True)
                shutil.copy2(p, self.bak / f"{time.strftime('%Y%m%d-%H%M%S')}-{n}")
                (self.app_dir / (n + ".reset")).write_text("1")   # 正在使用，等重新启动时再换掉
        self._f_restart(bt, None)
        return "记录将在重新启动后重建"

    def _f_junk(self, bt, _a):
        return f"面板临时文件已清理，释放 {_mb(sum(_rm(p) for p in self._junk()))}"

    def _f_ui_reset(self, bt, _a):
        return self._api_res(self.api.repair_ui_reset(), "界面设置已恢复默认")

    # ================================================================ 诊断报告
    def report(self) -> dict:
        """汇总检测结果，存到桌面。不含密码、密钥、订阅链接，公网地址与账号名打码。"""
        try:
            import platform
            L = ["Guardline Status 诊断报告", f"生成时间：{_clock('%Y-%m-%d %H:%M:%S')}", f"面板版本：{getattr(self.api, 'version_text', '')}",
                 f"操作系统：{platform.platform()} · {platform.machine()}", f"管理员身份：{'是' if R.is_admin() else '否'}", ""]
            with ThreadPoolExecutor(4) as ex:
                miss = [i for i in TITLE if i != "speed" and (i not in self.last or time.time() - self.last[i]["ts"] > 600)]
                list(ex.map(self.check, miss))
            nm = {"ok": "正常", "warn": "注意", "bad": "异常", "info": "说明", "skip": "未检测", "na": "不适用"}
            for i, t, _g, _d in ITEMS:
                r = self.last.get(i)
                if r:
                    L.append(f"【{t}】{r['summary']}")
                    L += [f"  [{nm.get(x['s'], x['s'])}] {x['t']}：{x['d']}" for x in r["rows"]]
                    L.append("")
            L.append("【网卡】")
            for a in R.adapters():
                L.append(f"  {a['name']}（{a['desc']}）{'已连接' if a['up'] else '未连接'}，网关 {a['gw'] or '无'}，DNS {a['dns'] or '无'}{'，虚拟' if a['virt'] else ''}")
            L += ["", "【代理设置】"] + ([f"  {R.WHERE_NAME.get(x['where'], x['where'])} {x['name']} → {x['value']}" for x in R.proxy_settings()] or ["  无"])
            L += ["", "【网络相关软件】"] + ([f"  {g['name']}（{R.KIND_NAME.get(g['kind'], '')}）端口 {g['ports'][:6]}，服务 {[s['name'] for s in g['services']]}" for g in self._soft()] or ["  无"])
            c = self._core()
            if c is not None:
                try:
                    # 不带访问记录：去掉逐条连接，出错的那几条只留节点和原因，不留网址
                    lg = [re.sub(r"(-->\s*)\S+?(:\d+)?(?=\s|$)", r"\1***\2", x) for x in (c.logs(300) or "").splitlines() if not re.search(r"level=(?:info|debug).*\[(?:TCP|UDP|DNS)\]", x)]
                    L += ["", "【本机代理日志】"] + (["  " + re.sub(r"(?i)\b(?:lookup|dial tcp|connect to) [\w.-]+\.[a-z]{2,}\b", lambda m: m.group(0).rsplit(" ", 1)[0] + " ***", x) for x in lg[-40:]] or ["  无"])
                except Exception:
                    pass
            L += ["", "【修复记录】"] + ([f"  {_clock('%m-%d %H:%M', x['ts'])} {x['title']}：{x['msg']}" for x in self.history()] or ["  无"])
            txt = self._mask("\n".join(L)) + "\n"
            d = next((p for p in (self._desktop(), R.HOME / "Desktop", self.app_dir) if p and p.is_dir()), self.app_dir)
            f = d / f"Guardline-诊断报告-{_clock('%Y%m%d-%H%M%S')}.txt"
            f.write_text(txt, "utf-8-sig")
            return {"ok": True, "path": str(f), "name": f.name, "text": txt}
        except Exception as e:
            return {"ok": False, "error": f"报告生成失败：{e}"}

    @staticmethod
    def _desktop():
        if IS_WIN:
            v = {a: b for a, b, _t in R._reg_vals(R.winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders")}.get("Desktop")
            return Path(os.path.expandvars(str(v))) if v else None
        return R.HOME / "Desktop"

    @staticmethod
    def _mask(t: str) -> str:
        import ipaddress
        t = re.sub(r"(?i)\b(?:https?|ss|ssr|vmess|vless|trojan|tuic|hysteria2?|hy2|socks5?)://[^\s\"'，。；）]+", lambda m: m.group(0).split("://")[0] + "://" + (re.sub(r"^.*@", "", m.group(0).split("://", 1)[1]).split("/")[0] if m.group(0).lower().startswith(("http", "socks")) else "***"), t)
        t = re.sub(r"[\w.+-]+@[\w-]+\.[\w.]+", "***@***", t)
        t = re.sub(r"(?i)\b((?:password|passwd|secret|token|uuid|key|密码|密钥)\s*[=:：]\s*)[^\s，。；]+", r"\1***", t)
        t = re.sub(r"(?i)(?:sk|sess|ghp|gho)[-_][\w-]{12,}", "***", t)
        t = re.sub(r"\b[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\b", "***", t, flags=re.I)
        for h in {str(R.HOME), str(R.HOME).replace("\\", "/")}:
            t = re.sub(re.escape(h), "~", t, flags=re.I)

        def ip(m):
            try:
                a = ipaddress.ip_address(m.group(0))
            except ValueError:
                return m.group(0)
            keep = a.is_private or a.is_loopback or m.group(0) in PUBLIC_DNS or m.group(0) in ("8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "114.114.114.114") or m.group(0).startswith("198.18.")
            return m.group(0) if keep else ".".join(m.group(0).split(".")[:2]) + ".*.*"
        t = re.sub(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", ip, t)
        return re.sub(r"(?i)\b(?:[0-9a-f]{1,4}:){4,7}[0-9a-f]{1,4}\b", lambda m: ":".join(m.group(0).split(":")[:2]) + ":***", t)

    # ================================================================ 主动预防
    def start_watch(self):
        if self._watch is None:
            self._watch = threading.Thread(target=self._watch_loop, name="repair-watch", daemon=True)
            self._watch.start()

    def alert(self) -> dict | None:
        a = self._alert
        return None if not a or a["id"] in self._muted else dict(a)

    def alert_dismiss(self, aid: str) -> dict:
        self._muted.add(str(aid))
        return {"ok": True}

    def _watch_loop(self):
        time.sleep(25)
        while True:
            try:
                if not self._fix_lock.locked():
                    self._watch_tick()
            except Exception as e:
                print("[repair] watch:", repr(e)[:200])
            time.sleep(20)

    def _watch_tick(self):
        """只读几处系统设置，不开小程序；同一问题连续出现两次以上才提醒，避免误报。"""
        hits = []
        core = self._core()
        ours = ""
        try:
            ours = str((core.state or {}).get("sysproxy_active") or "") if core is not None else ""
        except Exception:
            pass
        if IS_WIN:
            sp = R.LM._system_proxy()
        else:
            sp = (self.b._local.guard_probe_state() or {}).get("proxy") or {}
        h, p = str(sp.get("host") or ""), int(sp.get("port") or 0)
        if sp.get("enabled") and p and (h.startswith("127.") or h in ("localhost", "::1")) and not R.port_open(p) and not (ours == sp.get("server") and self._core_on()):
            hits.append((f"left:{p}", "proxy", 2, "bad", "检测到失效的代理设置", f"系统代理仍指向 127.0.0.1:{p}，但代理软件已退出，电脑可能无法上网。"))
        if core is not None and not self._core_on() and "端口" in str(getattr(core, "last_error", "") or ""):
            hits.append(("port", "proxy", 1, "bad", "代理端口被占用", "本机代理未能启动，端口被其他软件占用。"))
        try:
            g = self.b.account_guard_status() or {}
            if not hits and g.get("blocked") and not g.get("checking") and g.get("code") in ("sys_proxy", "winhttp_proxy", "tun_proxy", "local_proxy", "env_proxy", "hook_proxy", "ext_proxy_core") and not self._core_on():
                hits.append((f"guard:{g['code']}", "proxy", 2, "warn", "检测到其他代理软件", "其他代理软件正在接管网络，账号保护已暂停 Claude。可在修复中心查看并关闭。"))
        except Exception:
            pass
        if IS_WIN and not R.LM._best_if_index():
            hits.append(("offline", "offline", 3, "warn", "网络已中断", "本机没有可用的网络连接，可逐段检测断开的位置。"))
        try:
            free = min(shutil.disk_usage(x).free for x in {str(self.app_dir), tempfile.gettempdir()})
            if free < 700 << 20:
                hits.append(("disk", "storage", 1, "warn", "磁盘空间不足", f"仅剩 {_mb(free)}，软件可能无法启动或保存数据。"))
        except OSError:
            pass
        if getattr(self.api, "cfg_recovered", False):
            hits.append(("cfg", "storage", 1, "warn", "设置文件曾损坏", "已自动恢复，请确认设置是否完整。"))
        keys = {x[0] for x in hits}
        self._streak = {k: self._streak.get(k, 0) + 1 for k in keys}
        self._muted &= keys   # 问题消失后再次出现，重新提醒
        self._told &= keys
        best = next((x for x in hits if self._streak[x[0]] >= x[2]), None)
        if best is None:
            self._alert = None
            return
        k, item, _n, lv, t, d = best
        self._alert = {"id": k, "item": item, "level": lv, "title": t, "text": d}
        if k not in self._told and k not in self._muted:
            self._told.add(k)
            if self.on_alert:
                self.on_alert(t, d)
