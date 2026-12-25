"""面板直接操作虚拟机：设置、账号、项目、切换画面。

全部走虚拟机自带的正式接口；虚拟机没启动时一律不调用，绝不会顺带把它拉起来。
"""
from __future__ import annotations

import json
import os
import re
import threading
import time
import uuid

_NAV_PUSH = threading.Lock()
NAV_KEYS = {"sound", "home", "browser", "desktop", "terminal", "accounts", "plugins", "ssh", "tailscale"}
NAV_SECTIONS: set = set()

# 设置项：名字 -> 类型检查。只开放这些，其余交给原来的联网同步流程
_BOOL_KEYS = {"clock_12_hour", "balanced_display", "project_file_cache", "auto_dismiss_host_terminals"}
_SETTING_KEYS = _BOOL_KEYS | {"keyboard", "claude_terminal_command", "browser_home_url"}

_ACCOUNT_ACTIONS = {
    "enable": lambda i, v: {"action": "update", "id": i, "enabled": bool(v)},
    "default": lambda i, v: {"action": "default", "id": i},
    "refresh": lambda i, v: {"action": "refresh", "id": i},
    "rename": lambda i, v: {"action": "update", "id": i, "label": str(v or "").strip()[:40]},
}


class VMControlMixin:
    _nav_state: dict = {}
    _page_calls: dict = {}

    # ---- 底层调用 ----
    def _vm_op(self, op: str, data: dict | None = None, *, wait: str = "", timeout: float = 25.0) -> dict:
        if not self._running:
            return {"ok": False, "error": "虚拟机未启动，请先点“启动”。"}
        args = ["agent", "call", op]
        payload = None
        if data is not None:
            args += ["--input", "-"]
            payload = json.dumps(data, ensure_ascii=False)
        if wait:
            args += ["--wait", wait]
        rc, doc, err = self._run_cage_json(args, timeout=timeout, stdin=payload)
        if rc == 0 and doc.get("status") in ("completed", "accepted", None):
            body = doc.get("data")
            if isinstance(body, dict) and body.get("error"):
                return {"ok": False, "error": self._vm_error(str(body["error"]))}
            return {"ok": True, "data": body}
        e = doc.get("error")
        msg = e.get("message") if isinstance(e, dict) else e
        return {"ok": False, "error": self._vm_error(str(msg or doc.get("message") or err or ""))}

    @staticmethod
    def _vm_error(msg: str) -> str:
        low = msg.lower()
        if re.search(r"\bunlock\b|\blocked\b|_locked\b|(?<!\d)423(?!\d)|解锁|已锁定", low):
            return "虚拟机已锁定，请在画面中输入密码解锁。"
        if re.search(r"(?<!\d)409(?!\d)|\bbusy\b|_busy\b|正在处理|仍在进行", low):
            return "虚拟机正忙，请稍后重试。"
        if not msg or re.search(r"refused|time(d )?out|超时|controller_unavailable|10061|10054", low):
            return "虚拟机无响应，请稍后重试。"
        if not re.search(r"[\u4e00-\u9fff]", msg):   # 英文的技术报错写进日志，界面上说人话
            print(f"[vm] {time.strftime('%Y-%m-%d %H:%M:%S')} {msg[:300]}")
            return "操作失败，请重试。"
        return re.sub(r"(?i)\s*\bcage\b\s*", "虚拟机", msg)[:160]

    # ---- 设置 ----
    def vm_settings_read(self) -> dict:
        r = self._vm_op("settings.get")
        if not r["ok"]:
            return r
        cur = r["data"] if isinstance(r["data"], dict) else {}
        out = {k: cur.get(k) for k in _SETTING_KEYS}
        for k in _BOOL_KEYS:
            out[k] = bool(out[k])
        s = self._vm_op("storage.get")
        store = s.get("data") if s["ok"] and isinstance(s.get("data"), dict) else {}
        return {"ok": True, "settings": out, "storage": str(store.get("directory") or "")}

    def vm_settings_save(self, key: str, value) -> dict:
        key = str(key or "")
        if key not in _SETTING_KEYS:
            return {"ok": False, "error": "此设置无法在此修改。"}
        if key in _BOOL_KEYS:
            value = bool(value)
        elif key == "keyboard":
            if value not in ("native", "mac"):
                return {"ok": False, "error": "选项不存在。"}
        else:
            value = str(value or "").strip()
        if key == "browser_home_url":
            if value and not value.lower().startswith(("http://", "https://")):
                value = "https://" + value
            r = self._vm_op("browser.preferences.set", {key: value})
        else:
            if key == "claude_terminal_command" and not value:
                value = "claude"
            r = self._vm_op("settings.patch", {"patch": {key: value}}, wait="60s", timeout=75.0)
        if not r["ok"]:
            return r
        return {"ok": True, "value": value, "message": "已保存，下次启动虚拟机时生效" if key in ("balanced_display", "project_file_cache") else "已保存"}

    # ---- 账号 ----
    def vm_accounts_read(self) -> dict:
        r = self._vm_op("claude-accounts.get")
        if not r["ok"]:
            return r
        d = r["data"] if isinstance(r["data"], dict) else {}

        def pct(q, k):
            w = (q or {}).get(k) or {}
            v = w.get("used_percentage")
            return {"used": max(0, min(100, round(float(v)))), "reset": int(w.get("resets_at") or 0)} if isinstance(v, (int, float)) else None

        items = [
            {
                "id": str(a.get("id") or ""),
                "name": str(a.get("label") or a.get("email") or a.get("name") or "未命名账号"),
                "email": str(a.get("email") or ""),
                "plan": str(a.get("plan") or ""),
                "enabled": bool(a.get("enabled")),
                "status": str(a.get("status") or ""),
                "h5": pct(a.get("quota"), "five_hour"),
                "d7": pct(a.get("quota"), "seven_day"),
            }
            for a in (d.get("accounts") or [])
            if isinstance(a, dict)
        ]
        return {"ok": True, "accounts": items, "default": str(d.get("default_account") or "")}

    def vm_account_do(self, action: str, account_id: str, value=None) -> dict:
        make = _ACCOUNT_ACTIONS.get(str(action or ""))
        if make is None or not account_id:
            return {"ok": False, "error": "不支持该操作。"}
        r = self._vm_op("claude-accounts.change", make(str(account_id), value), timeout=40.0)
        return {"ok": True} if r["ok"] else r

    # ---- 项目 ----
    def vm_project_add(self, folder: str) -> dict:
        folder = str(folder or "").strip()
        if not folder:
            return {"ok": False, "cancelled": True}
        r = self._vm_op("project.open", {"workspace": folder, "add": True, "activate": True}, wait="60s", timeout=75.0)
        return {"ok": True, "message": "已添加项目"} if r["ok"] else r

    def vm_project_remove(self, workspace: str) -> dict:
        r = self._vm_op("project.remove", {"workspace": str(workspace or "")}, wait="60s", timeout=75.0)
        return {"ok": True, "message": "已移除，本机文件已保留"} if r["ok"] else r

    def vm_network_check(self) -> dict:
        r = self._vm_op("network.check", {}, wait="90s", timeout=105.0)
        return {"ok": True, "message": "检查完成"} if r["ok"] else r

    # ---- 密码保险箱（列表里从不带密码，看密码要再输一次虚拟机密码） ----
    def vm_vault_read(self) -> dict:
        r = self._vm_op("vault.get")
        if not r["ok"]:
            return r
        d = r["data"] if isinstance(r["data"], dict) else {}
        items = [
            {"id": str(e.get("id") or ""), "site": str(e.get("origin") or ""), "user": str(e.get("username") or "")}
            for e in (d.get("entries") or [])
            if isinstance(e, dict)
        ]
        return {"ok": True, "items": items, "blocked": [str(x) for x in (d.get("blocked") or [])]}

    def vm_vault_do(self, action: str, data: dict | None = None) -> dict:
        d = data if isinstance(data, dict) else {}
        if action == "save":
            site = str(d.get("site") or "").strip()
            if site and "://" not in site:
                site = "https://" + site
            m = re.match(r"(?i)^(https://[^/?#\s]+)", site)
            if not m or not d.get("password"):
                return {"ok": False, "error": "请填写网址与密码，网址需以 https 开头。"}
            req = {"action": "save", "entry": {"origin": m.group(1), "username": str(d.get("user") or "").strip(), "password": str(d["password"])}}
        elif action == "delete":
            req = {"action": "delete", "id": str(d.get("id") or "")}
        elif action == "unblock":
            req = {"action": "unblock", "origin": str(d.get("site") or "")}
        elif action == "reveal":
            req = {"action": "reveal", "id": str(d.get("id") or ""), "account_password": str(d.get("password") or "")}
        else:
            return {"ok": False, "error": "不支持该操作。"}
        r = self._vm_op("vault.change", req)
        if not r["ok"]:
            return r
        body = r["data"] if isinstance(r["data"], dict) else {}
        return {"ok": True, "password": str(body.get("password") or "")} if action == "reveal" else {"ok": True}

    # ---- 数据位置和恢复 ----
    def vm_store_read(self) -> dict:
        r = self._vm_op("storage.get")
        if not r["ok"]:
            return r
        d = r["data"] if isinstance(r["data"], dict) else {}
        return {"ok": True, "dir": str(d.get("directory") or ""), "has": bool(d.get("has_environment")), "missing": bool(d.get("missing")), "backup": str(d.get("backup") or "")}

    def vm_store_move(self, folder: str) -> dict:
        folder = str(folder or "").strip()
        cur = self.vm_store_read()
        if not cur["ok"]:
            return cur
        if not folder:
            return {"ok": False, "error": "未选择文件夹。"}
        try:
            with os.scandir(folder) as it:
                if any(True for _ in it):
                    return {"ok": False, "error": "该文件夹不为空，请选择空文件夹。"}
        except OSError:
            return {"ok": False, "error": "无法访问该文件夹，请重新选择。"}
        r = self._vm_op("storage.set", {"directory": folder, "previous": cur["dir"], "migrate": cur["has"], "missing": cur["missing"]})
        return {"ok": True, "message": "正在迁移数据，完成前请勿关机"} if r["ok"] else r

    def vm_settings_undo(self) -> dict:
        r = self._vm_op("settings.restore", {}, timeout=60.0)
        return {"ok": True, "message": "已恢复上次设置，虚拟机正在重启"} if r["ok"] else r

    def vm_password_change(self, old: str, new: str, again: str) -> dict:
        if len(str(new or "")) < 8:
            return {"ok": False, "error": "新密码至少需要 8 个字符。"}
        if new != again:
            return {"ok": False, "error": "两次输入的新密码不一致。"}
        r = self._vm_op("account.password", {"old_password": str(old or ""), "password": str(new), "confirm_password": str(again)})
        return {"ok": True, "message": "密码已修改"} if r["ok"] else r

    # ---- 手机连接 ----
    def vm_phone_read(self) -> dict:
        r = self._vm_op("mobile.get")
        if not r["ok"]:
            return r
        d = r["data"] if isinstance(r["data"], dict) else {}
        items = []
        for x in d.get("devices") or []:
            dev = x.get("device") or {}
            items.append({"id": str(x.get("id") or ""), "name": str(dev.get("model") or "手机"), "sys": str(dev.get("platform") or ""), "at": str(x.get("paired_at") or "")})
        return {"ok": True, "items": items, "status": str(d.get("status") or ""), "max": int(d.get("max_devices") or 0)}

    def vm_phone_pair(self) -> dict:
        r = self._vm_op("mobile.pair", {}, timeout=40.0)
        if not r["ok"]:
            return r
        d = r["data"] if isinstance(r["data"], dict) else {}
        img = str(d.get("image") or "")
        return {"ok": True, "image": img if img.startswith("data:image/png;base64,") else "", "code": str(d.get("manual") or ""), "expires": d.get("expires")}

    def vm_phone_remove(self, device_id: str) -> dict:
        if not device_id:
            return {"ok": False, "error": "未找到该手机。"}
        r = self._vm_op("mobile.remove", {"id": str(device_id)})
        return {"ok": True} if r["ok"] else r

    # ---- 异地组网 ----
    def _net_view(self, r: dict) -> dict:
        if not r["ok"]:
            return r
        d = r["data"] if isinstance(r["data"], dict) else {}
        peers = [
            {"name": str(p.get("name") or p.get("hostname") or "设备"), "ip": str(p.get("ip") or ""), "sys": str(p.get("os") or ""), "on": bool(p.get("online"))}
            for p in (d.get("peers") or [])
            if isinstance(p, dict)
        ]
        return {
            "ok": True, "installed": bool(d.get("installed")), "enabled": bool(d.get("enabled")), "state": str(d.get("backend") or ""),
            "ips": [str(x) for x in (d.get("ips") or [])], "name": str(d.get("name") or d.get("hostname") or ""),
            "account": str(d.get("account") or ""), "peers": peers, "url": str(d.get("auth_url") or ""), "server": str(d.get("control_url") or ""),
        }

    def vm_tailnet_read(self) -> dict:
        return self._net_view(self._vm_op("tailscale.get"))

    def vm_tailnet_do(self, action: str) -> dict:
        if action not in ("install", "connect", "login", "disconnect", "logout"):
            return {"ok": False, "error": "不支持该操作。"}
        slow = action == "install"
        out = self._net_view(self._vm_op("tailscale." + action, {}, wait="240s" if slow else "40s", timeout=260.0 if slow else 55.0))
        if out["ok"] and action in ("login", "connect") and out.get("url", "").startswith("https://"):
            opened = self._vm_op("browser.new", {"url": out["url"]})
            out["opened"] = bool(opened["ok"])
        return out

    # ---- 只在网页会话里提供的功能：通知、归档对话 ----
    def _page_api(self, path: str, body: dict | None = None, timeout: float = 15.0) -> dict:
        if not self._running:
            return {"ok": False, "error": "虚拟机未启动，请先点“启动”。"}
        key = uuid.uuid4().hex
        box = {"evt": threading.Event(), "res": None}
        self._page_calls[key] = box
        try:
            self._run_workbench_js(f"window.__glApi && window.__glApi({json.dumps(key)}, {json.dumps(path)}, {json.dumps(body, ensure_ascii=False)})")
            if not box["evt"].wait(timeout):
                return {"ok": False, "error": self._vm_error("")}
            res = box["res"] if isinstance(box["res"], dict) else {}
            return {"ok": True, "data": res.get("data")} if res.get("ok") else {"ok": False, "error": self._vm_error(str(res.get("error") or ""))}
        finally:
            self._page_calls.pop(key, None)

    def _on_page_reply(self, req: dict) -> None:
        box = self._page_calls.get(str(req.get("key") or ""))
        if box:
            box["res"] = req
            box["evt"].set()

    def vm_notice_read(self) -> dict:
        r = self._page_api("/client/notifications")
        if not r["ok"]:
            return r
        d = r["data"] if isinstance(r["data"], dict) else {}
        return {"ok": True, "done": str(d.get("turn_completion") or "off"), "ask": str(d.get("approval") or "off")}

    def vm_notice_save(self, done: str, ask: str) -> dict:
        modes = ("unfocused", "always", "off")
        if done not in modes or ask not in modes:
            return {"ok": False, "error": "选项不存在。"}
        r = self._page_api("/client/notifications", {"turn_completion": done, "approval": ask, "sound": False})
        return {"ok": True, "message": "已保存"} if r["ok"] else r

    def vm_archive_read(self) -> dict:
        r = self._page_api("/sessions?archived=true")
        if not r["ok"]:
            return r
        d = r["data"]
        rows = d.get("sessions") if isinstance(d, dict) else d
        items = [
            {"id": str(x.get("id") or ""), "title": str(x.get("title") or "未命名对话"), "at": str(x.get("updated_at") or ""), "dir": str(x.get("workspace") or "")}
            for x in (rows or [])
            if isinstance(x, dict)
        ]
        return {"ok": True, "items": items}

    def vm_archive_do(self, session_id: str, action: str) -> dict:
        if action not in ("restore", "purge") or not re.fullmatch(r"[\w.:-]{1,200}", str(session_id or "")):
            return {"ok": False, "error": "不支持该操作。"}
        r = self._page_api(f"/sessions/{session_id}/{action}", {"confirm": True} if action == "purge" else {})
        return {"ok": True} if r["ok"] else r

    # ---- 画面切换 ----
    def nav(self, key: str) -> dict:
        key = str(key or "")
        kind, _, rest = key.partition(":")
        if key not in NAV_KEYS and not (kind == "sec" and rest in NAV_SECTIONS) and kind != "project":
            return {"ok": False, "error": "页面不存在。"}
        self._run_workbench_js(f"window.__glNav && window.__glNav({json.dumps(key, ensure_ascii=False)})")
        return {"ok": True}

    def _on_frame_rate(self, req: dict) -> None:
        """画面每秒真正显示了多少帧，转给面板显示。"""
        win = self._main_win
        try:
            doc = {"fps": max(0, min(999, int(req.get("fps") or 0))), "hz": max(0, min(999, int(req.get("hz") or 0))), "bat": bool(req.get("bat")), "lim": max(0, min(999, int(req.get("lim") or 0)))}
        except (TypeError, ValueError):
            return
        if win is None:
            return
        js = f"window.cageOnFps && window.cageOnFps({json.dumps(doc)})"

        def push():
            try:
                win.evaluate_js(js)
            except Exception:
                pass

        threading.Thread(target=push, daemon=True).start()

    def _on_boot_result(self, err: str) -> None:
        win = self._main_win
        if win is None:
            return
        try:
            win.evaluate_js(f"window.cageOnBoot && window.cageOnBoot({json.dumps(err, ensure_ascii=False)})")
        except Exception:
            pass

    def _on_nav_state(self, state) -> None:
        self._nav_state = state if isinstance(state, dict) else {}
        win = self._main_win
        if win is None:
            return

        def push():
            # 切换时会连着来好几条，各自的线程先后不定：排队送，并且总是送最新的，免得旧状态盖掉新状态
            with _NAV_PUSH:
                try:
                    win.evaluate_js(f"window.cageOnNavState && window.cageOnNavState({json.dumps(self._nav_state, ensure_ascii=False)})")
                except Exception:
                    pass

        threading.Thread(target=push, daemon=True).start()
