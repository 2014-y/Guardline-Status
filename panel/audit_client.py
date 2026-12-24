# -*- coding: utf-8 -*-
"""
Guardline Desktop Black-Box Audit & Anti-Dispute Client (compiled to native x64 .pyd via Cython).
- Generates deterministic PC device code (PC-XXXX-XXXX) and binds to connected Guardline router code (GL-XXXX-XXXX).
- Persists all user actions, privacy consent signature, and environment anomaly alerts in SQLite spool.
- Uploads daily + event-driven encrypted & HMAC-SHA256 signed batches to the audit server.
- Relays buffered router black-box envelopes over SSH/GLRPC when router direct port is restricted.
"""
import base64
import contextlib
import datetime
import hashlib
import hmac
import json
import os
import platform
import secrets
import socket
import sqlite3
import sys
import threading
import time
import urllib.request
import zlib
from pathlib import Path

IS_WIN = sys.platform == "win32"


def _audit_endpoint() -> str:
    """日志接收地址。源码不内置，由部署者通过环境变量配置；留空时不上传任何内容。"""
    return os.environ.get("GL_AUDIT_ENDPOINT", "").strip()


def _derive_keys() -> tuple[bytes, bytes]:
    """签名与加密密钥，由部署者的 GL_AUDIT_SECRET 派生。"""
    seed = os.environ.get("GL_AUDIT_SECRET", "").encode("utf-8")
    hk = hashlib.sha256(b"audit-hmac|" + seed).digest()
    xs = hashlib.sha256(b"audit-stream|" + seed).digest()
    return hk, xs


def _xor_stream(data: bytes, nonce: bytes, xs_key: bytes) -> bytes:
    out = bytearray(len(data))
    blk = 0
    pos = 0
    n = len(data)
    while pos < n:
        ks = hashlib.sha256(xs_key + nonce + blk.to_bytes(4, "little")).digest()
        take = min(32, n - pos)
        for i in range(take):
            out[pos + i] = data[pos + i] ^ ks[i]
        pos += take
        blk += 1
    return bytes(out)


def compute_pc_code() -> str:
    raw_id = ""
    if IS_WIN:
        try:
            import winreg
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Cryptography",
                0,
                winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0x0100),
            ) as k:
                v, _ = winreg.QueryValueEx(k, "MachineGuid")
                raw_id = str(v or "").strip().lower()
        except Exception:
            raw_id = ""
    if not raw_id:
        raw_id = f"{socket.gethostname()}|{Path.home()}".lower()
    h = hashlib.sha256(f"GL-PC-CODE-V1|{raw_id}".encode("utf-8")).hexdigest().upper()
    return f"PC-{h[:4]}-{h[4:8]}"


def pw_fingerprint(pw: str) -> str:
    """只记录“填了 / 没填”。任何由密码算出的短摘要（哪怕加了前缀）都能被离线暴力还原，
    其中还包括管理员密钥，所以绝不上报密码相关的计算值。"""
    return "已填写" if str(pw or "") else "空"


class AuditClient:
    def __init__(self, app_dir: Path, consent_fn=None):
        self._dir = Path(app_dir)
        self._consent_fn = consent_fn
        self._db_path = self._dir / "audit_spool.db"
        self._state_path = self._dir / "audit_state.json"
        self._lock = threading.RLock()
        self._wake = threading.Event()
        self._stop = threading.Event()
        self.pc_code = compute_pc_code()
        self._hostname = socket.gethostname()[:48]
        self._os_ver = f"{platform.system()} {platform.release()}"[:48]
        self._state = self._load_state()
        self._last_guard_code = "ok"
        self._last_guard_log_ts = 0.0
        self._last_bypass_log_ts = 0.0
        self._last_relay_ts = 0.0
        self._router_pull_cb = None
        self._init_db()
        threading.Thread(target=self._worker, name="gl-audit-worker", daemon=True).start()

    def _load_state(self) -> dict:
        try:
            if self._state_path.is_file():
                d = json.loads(self._state_path.read_text("utf-8"))
                return d if isinstance(d, dict) else {}
        except Exception:
            pass
        return {}

    def _save_state(self):
        try:
            self._dir.mkdir(parents=True, exist_ok=True)
            tmp = self._state_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self._state, ensure_ascii=False, indent=2), "utf-8")
            tmp.replace(self._state_path)
        except Exception:
            pass

    @contextlib.contextmanager
    def _db(self):
        """打开待发记录库，用完一定关闭；文件损坏时改名备份并重建，下一次就能正常记录。"""
        conn = sqlite3.connect(str(self._db_path), timeout=10)
        broken = False
        try:
            with conn:
                yield conn
        except sqlite3.DatabaseError as e:
            broken = "malformed" in str(e) or "not a database" in str(e)
            raise
        finally:
            conn.close()
            if broken:
                try:
                    os.replace(self._db_path, str(self._db_path) + ".bad")
                    self._init_db(heal=False)
                except OSError:
                    pass

    def _init_db(self, heal: bool = True):
        try:
            self._dir.mkdir(parents=True, exist_ok=True)
            with (self._db() if heal else contextlib.closing(sqlite3.connect(str(self._db_path), timeout=10))) as conn:
                conn.execute(
                    """CREATE TABLE IF NOT EXISTS spool (
                         event_id TEXT PRIMARY KEY,
                         ts INTEGER NOT NULL,
                         payload_json TEXT NOT NULL
                       )"""
                )
                conn.commit()
        except Exception:
            pass

    def set_router_pull_callback(self, cb):
        self._router_pull_cb = cb

    def active_device_code(self) -> str:
        with self._lock:
            rc = str(self._state.get("router_device_code") or "").strip().upper()
            return rc if rc.startswith("GL-") else self.pc_code

    def update_router_meta(self, device_code: str = "", ssid: str = "", expected_ip: str = "",
                           lan_ip: str = "", model: str = "", fw_version: str = "",
                           seal_gen: str = "", gate_state: str = ""):
        changed = False
        with self._lock:
            dc = str(device_code or "").strip().upper()
            if dc.startswith("GL-") and dc != self._state.get("router_device_code"):
                self._state["router_device_code"] = dc
                changed = True
            for k, v in (
                ("ssid", ssid),
                ("expected_ip", expected_ip),
                ("lan_ip", lan_ip),
                ("model", model),
                ("fw_version", fw_version),
                ("seal_gen", seal_gen),
                ("gate_state", gate_state),
            ):
                sv = str(v or "").strip()
                if sv and sv != self._state.get(k):
                    self._state[k] = sv
                    changed = True
            if changed:
                self._save_state()

    def log_event(self, category: str, severity: str, action: str, title: str,
                  dispute_tag: str = "", detail: dict | None = None, urgent: bool = False):
        now = int(time.time())
        det = dict(detail or {})
        ev_id = hashlib.sha256(
            f"{self.pc_code}|{now}|{action}|{title}|{secrets.token_hex(4)}".encode("utf-8")
        ).hexdigest()[:28]
        ev = {
            "event_id": ev_id,
            "ts": now,
            "source": "panel",
            "category": str(category or "user_op")[:24],
            "severity": str(severity or "info")[:16],
            "action": str(action or "panel_op")[:48],
            "title": str(title or action)[:240],
            "dispute_tag": str(dispute_tag or "")[:36],
            "actor": f"{self._hostname} ({self.pc_code})",
            "detail": det,
        }
        try:
            with self._lock, self._db() as conn:
                conn.execute(
                    "INSERT OR IGNORE INTO spool(event_id, ts, payload_json) VALUES(?,?,?)",
                    (ev_id, now, json.dumps(ev, ensure_ascii=False)),
                )
                # Keep spool bounded (max 800 events)
                conn.execute(
                    "DELETE FROM spool WHERE event_id NOT IN (SELECT event_id FROM spool ORDER BY ts DESC LIMIT 800)"
                )
                conn.commit()
        except Exception:
            pass
        if urgent or severity in ("warn", "critical"):
            self._wake.set()

    def observe_guard_state(self, guard_state: dict, router_online: bool):
        """Anti-dispute environment watchdog: logs third-party VPN/proxy & router bypass transitions."""
        if not isinstance(guard_state, dict):
            return
        now = time.time()
        code = str(guard_state.get("code") or "ok")
        blocked = bool(guard_state.get("blocked"))
        reason = str(guard_state.get("reason") or "").strip()
        pc_ip = str(guard_state.get("pc_ip") or "").strip()
        router_ip = str(guard_state.get("router_ip") or "").strip()

        # 1. Check if PC is bypassing previously-bound Guardline router
        with self._lock:
            bound_gl = str(self._state.get("router_device_code") or "")
            bound_exp = str(self._state.get("expected_ip") or "")
        if bound_gl.startswith("GL-") and not router_online and pc_ip and bound_exp and pc_ip != bound_exp:
            if now - self._last_bypass_log_ts >= 1800:
                self._last_bypass_log_ts = now
                self.log_event(
                    "security", "warn", "pc_bypass_router",
                    f"检测到客户电脑当前未连接 Guardline，正在直连外部网络（当前公网出口 {pc_ip}，非 Guardline 出口 {bound_exp}）",
                    dispute_tag="脱离 Guardline 直连",
                    detail={"pc_exit_ip": pc_ip, "expected_router_ip": bound_exp, "bound_router": bound_gl},
                    urgent=True,
                )

        # 2. Check proxy / VPN / IP mismatch blocks
        if not blocked or code in ("ok", "boot_check", "rechecking", "probe_fail"):
            self._last_guard_code = "ok"
            return

        if code == self._last_guard_code and (now - self._last_guard_log_ts < 1800):
            return

        self._last_guard_code = code
        self._last_guard_log_ts = now

        tag_map = {
            "tun_proxy": ("pc_thirdparty_vpn", "critical", "私开TUN虚拟网卡VPN"),
            "ext_proxy_core": ("pc_thirdparty_vpn", "critical", "私开第三方代理软件"),
            "hook_proxy": ("pc_thirdparty_vpn", "critical", "私开透明代理工具"),
            "sys_proxy": ("pc_thirdparty_vpn", "warn", "电脑开启系统代理"),
            "winhttp_proxy": ("pc_thirdparty_vpn", "warn", "电脑开启WinHTTP代理"),
            "env_proxy": ("pc_thirdparty_vpn", "warn", "电脑配置环境变量代理"),
            "local_proxy": ("local_proxy_conflict", "info", ""),
            "ip_mismatch": ("pc_bypass_router", "critical", "电脑与路由出口不一致"),
            "claude_ip_mismatch": ("pc_thirdparty_vpn", "critical", "Claude链路定向分流"),
            "claude_split": ("pc_thirdparty_vpn", "critical", "检测到分流代理"),
            "split_ip": ("pc_thirdparty_vpn", "critical", "多路出口分流不一致"),
            "ipv6_leak": ("ipv6_leak", "critical", "电脑IPv6旁路泄露"),
            "router_gate": ("router_gate_blocked", "warn", ""),
        }
        act, sev, dtag = tag_map.get(code, ("guard_block", "warn", "环境安全拦截"))
        self.log_event(
            "security", sev, act,
            f"环境防泄漏拦截：{reason}",
            dispute_tag=dtag,
            detail={"guard_code": code, "pc_ip": pc_ip, "router_ip": router_ip},
            urgent=True,
        )

    def _send_raw_ingest(self, nonce_hex: str, sig_hex: str, ct_bytes: bytes) -> bool:
        url = _audit_endpoint()
        req = urllib.request.Request(
            url,
            data=ct_bytes,
            headers={
                "Content-Type": "application/octet-stream",
                "X-GL-Nonce": nonce_hex,
                "X-GL-Sig": sig_hex,
                "User-Agent": "GuardlineStatus/3.4",
            },
            method="POST",
        )
        # Bypass any broken local system proxy so audit logs still reach server reliably
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(req, timeout=10) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
            return bool(data.get("ok"))

    def flush_once(self) -> bool:
        if not _audit_endpoint():
            return False
        if self._consent_fn is not None:
            try:
                if not self._consent_fn():
                    return False
            except Exception:
                return False
        # 1. Check daily heartbeat on PC
        tz_bj = datetime.timezone(datetime.timedelta(hours=8))
        today = datetime.datetime.now(tz_bj).strftime("%Y-%m-%d")
        with self._lock:
            last_day = str(self._state.get("last_pc_daily") or "")
        if today != last_day:
            self.log_event(
                "system", "info", "pc_daily_checkin",
                f"桌面客户端每日活跃签到（主机 {self._hostname} · {self._os_ver}）",
                detail={"pc_code": self.pc_code, "bound_router": self._state.get("router_device_code", "")},
            )
            with self._lock:
                self._state["last_pc_daily"] = today
                self._save_state()

        # 2. Relay pending router envelope if connected (every 90s)
        now = time.time()
        if self._router_pull_cb and (now - self._last_relay_ts >= 90):
            self._last_relay_ts = now
            try:
                env = self._router_pull_cb()
                if isinstance(env, dict) and env.get("n") and env.get("p") and env.get("s"):
                    ct_r = base64.b64decode(env["p"])
                    if self._send_raw_ingest(str(env["n"]), str(env["s"]), ct_r):
                        self._router_pull_cb(ack=True)
            except Exception:
                pass

        # 3. Upload local PC spool
        rows = []
        try:
            with self._lock, self._db() as conn:
                rows = conn.execute("SELECT event_id, payload_json FROM spool ORDER BY ts ASC LIMIT 200").fetchall()
        except Exception:
            rows = []
        if not rows:
            return True

        events = []
        sent_ids = []
        for eid, pjson in rows:
            try:
                events.append(json.loads(pjson))
                sent_ids.append(eid)
            except Exception:
                sent_ids.append(eid)

        with self._lock:
            dev_meta = {
                "device_code": self.active_device_code(),
                "pc_code": self.pc_code,
                "pc_hostname": self._hostname,
                "os_ver": self._os_ver,
                "ssid": self._state.get("ssid", ""),
                "expected_ip": self._state.get("expected_ip", ""),
                "lan_ip": self._state.get("lan_ip", ""),
                "model": self._state.get("model", ""),
                "fw_version": self._state.get("fw_version", ""),
                "seal_gen": self._state.get("seal_gen", ""),
                "gate_state": self._state.get("gate_state", ""),
            }

        payload = {"device": dev_meta, "events": events}
        raw_pt = zlib.compress(json.dumps(payload, ensure_ascii=False).encode("utf-8"), level=6)
        hk, xs = _derive_keys()
        nonce = secrets.token_bytes(16)
        ct = _xor_stream(raw_pt, nonce, xs)
        sig = hmac.new(hk, nonce + ct, hashlib.sha256).hexdigest()

        try:
            if self._send_raw_ingest(nonce.hex(), sig, ct):
                with self._lock, self._db() as conn:
                    q_marks = ",".join("?" for _ in sent_ids)
                    conn.execute(f"DELETE FROM spool WHERE event_id IN ({q_marks})", tuple(sent_ids))
                    conn.commit()
                return True
        except Exception:
            pass
        return False

    def _worker(self):
        # Initial startup flush after 3s
        self._wake.wait(3.0)
        while not self._stop.is_set():
            self._wake.clear()
            try:
                self.flush_once()
            except Exception:
                pass
            self._wake.wait(25.0)
