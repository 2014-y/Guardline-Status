"""电脑配置检测、资源分配、地区和语言跟随环境空间。"""
from __future__ import annotations

import base64
import ctypes
import json
import os
import re
import shutil
import socket
import subprocess
import threading
import time
from pathlib import Path

from isolation_data import plain_err
from guardline_vm_common import (
    IS_MAC,
    IS_WIN,
    _ensure_cage_private_dir,
    _mac_cage_unsupported_reason,
    _write_cage_private_json,
)


def _normalize_cage_locale_and_lang(cc: str, lang_hint: str, tz_hint: str) -> tuple[str, str, str]:
    """将 Guardline 区域信息标准化为 Cage Config.Validate() 严格要求的 (timezone, locale, browser_language)。"""
    tz = (tz_hint or "").strip()
    if not tz or tz.lower() == "local" or "/" not in tz:
        tz = "Etc/UTC"  # 还没识别到出口地区：先用中性时区，识别到以后由 _follow_env_browser 换成真实的

    cc_up = (cc or "").strip().upper()
    if not re.match(r"^[A-Z]{2}$", cc_up) or cc_up == "CN":
        cc_up = "US"

    # Common country -> (locale, browser_language) map
    preset_map = {
        "US": ("en_US.UTF-8", "en-US"),
        "GB": ("en_GB.UTF-8", "en-GB"),
        "UK": ("en_GB.UTF-8", "en-GB"),
        "CA": ("en_CA.UTF-8", "en-CA"),
        "AU": ("en_AU.UTF-8", "en-AU"),
        "SG": ("en_SG.UTF-8", "en-SG"),
        "JP": ("ja_JP.UTF-8", "ja-JP"),
        "KR": ("ko_KR.UTF-8", "ko-KR"),
        "TW": ("zh_TW.UTF-8", "zh-TW"),
        "HK": ("zh_HK.UTF-8", "zh-HK"),
        "DE": ("de_DE.UTF-8", "de-DE"),
        "FR": ("fr_FR.UTF-8", "fr-FR"),
        "NL": ("nl_NL.UTF-8", "nl-NL"),
    }
    if cc_up in preset_map:
        loc, bl = preset_map[cc_up]
    else:
        primary = (lang_hint or "").split(",")[0].split(";")[0].strip()
        m = re.match(r"^([a-zA-Z]{2})[-_]([a-zA-Z]{2})$", primary)
        if m and m.group(2).upper() != "CN":
            ll, rr = m.group(1).lower(), m.group(2).upper()
            loc, bl = f"{ll}_{rr}.UTF-8", f"{ll}-{rr}"
        else:
            loc, bl = "en_US.UTF-8", "en-US"
    return tz, loc, bl


class VMHostMixin:
    _virt_lock = threading.Lock()

    """配置检测、资源分配、跟随环境空间。"""

    @staticmethod
    def _detect_host_hardware() -> dict:
        cpus = max(2, int(os.cpu_count() or 4))
        total_gib = 8
        avail_gib = 4.0
        if IS_WIN:
            try:
                class _MEMSTAT(ctypes.Structure):
                    _fields_ = [
                        ("dwLength", ctypes.c_uint32),
                        ("dwMemoryLoad", ctypes.c_uint32),
                        ("ullTotalPhys", ctypes.c_uint64),
                        ("ullAvailPhys", ctypes.c_uint64),
                        ("ullTotalPageFile", ctypes.c_uint64),
                        ("ullAvailPageFile", ctypes.c_uint64),
                        ("ullTotalVirtual", ctypes.c_uint64),
                        ("ullAvailVirtual", ctypes.c_uint64),
                        ("ullAvailExtendedVirtual", ctypes.c_uint64),
                    ]
                ms = _MEMSTAT()
                ms.dwLength = ctypes.sizeof(_MEMSTAT)
                if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(ms)):
                    total_gib = max(2, int(round(ms.ullTotalPhys / float(1 << 30))))
                    avail_gib = round(ms.ullAvailPhys / float(1 << 30), 1)
            except Exception:
                pass
        elif IS_MAC:
            try:
                out = subprocess.check_output(["sysctl", "-n", "hw.memsize"], text=True, timeout=2).strip()
                total_gib = max(2, int(round(int(out) / float(1 << 30))))
                avail_gib = round(total_gib * 0.65, 1)
            except Exception:
                pass
        auto_ram = min(8, max(2, total_gib // 2))
        auto_cpus = min(16 if IS_WIN else cpus, max(1, cpus // 2))
        max_man_ram = max(auto_ram, min((total_gib * 3) // 4, max(2, total_gib - 4)))
        max_man_cpus = min(16 if IS_WIN else cpus, max(auto_cpus, min((cpus * 3) // 4, max(1, cpus - 2))))
        return {
            "host_cpus": cpus,
            "host_ram_gib": total_gib,
            "avail_ram_gib": avail_gib,
            "auto_cpus": auto_cpus,
            "auto_ram_gib": auto_ram,
            "max_manual_cpus": max(1, max_man_cpus),
            "max_manual_ram_gib": max(2, max_man_ram),
        }

    def _storage_dir(self) -> Path | None:
        """虚拟机磁盘实际存放的文件夹；还没安装过时返回 None。"""
        try:
            doc = json.loads((self._config_path().parent / "environment-storage.json").read_text("utf-8", "replace"))
            d = str(doc.get("directory") or "").strip()
            if d and Path(d).is_dir():
                return Path(d)
        except Exception:
            pass
        # 用默认位置时组件不写上面这个文件：看默认文件夹里有没有装好的虚拟机
        try:
            state = self._config_path().parent / "state"
            return state if any(p.is_dir() for p in (state / "lima").glob("claude-cage-*")) else None
        except OSError:
            return None

    @staticmethod
    def _disk_is_hdd(root: str) -> bool:
        """机械硬盘返回 True；读不出来按固态处理（不误拦）。"""
        if not IS_WIN:
            return False
        try:
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.CreateFileW.restype = ctypes.c_void_p
            k32.CreateFileW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p]
            k32.DeviceIoControl.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_void_p]
            k32.CloseHandle.argtypes = [ctypes.c_void_p]
            h = k32.CreateFileW("\\\\.\\" + root.rstrip("\\"), 0, 3, None, 3, 0, None)
            if not h or h == ctypes.c_void_p(-1).value:
                return False
            try:
                query = (ctypes.c_uint32 * 3)(7, 0, 0)  # StorageDeviceSeekPenaltyProperty
                out = (ctypes.c_uint8 * 12)()
                got = ctypes.c_uint32(0)
                ok = k32.DeviceIoControl(h, 0x2D1400, query, 12, out, 12, ctypes.byref(got), None)
                return bool(ok and got.value >= 9 and out[8])
            finally:
                k32.CloseHandle(h)
        except Exception:
            return False

    def _disk_candidates(self) -> list[tuple[str, float]]:
        """(盘符或目录, 剩余 GB)，只看本机固定硬盘。"""
        roots: list[str] = []
        if IS_WIN:
            try:
                mask = ctypes.windll.kernel32.GetLogicalDrives()
                for i in range(26):
                    r = f"{chr(65 + i)}:\\"
                    if mask >> i & 1 and ctypes.windll.kernel32.GetDriveTypeW(r) == 3:
                        roots.append(r)
            except Exception:
                roots = ["C:\\"]
        else:
            roots = [str(Path.home())]
        out = []
        for r in roots:
            try:
                out.append((r, round(shutil.disk_usage(r).free / float(1 << 30), 1)))
            except Exception:
                continue
        return out

    @staticmethod
    def _grade_host(cpus: int, ram: int, avail: float, installed: bool, disk_name: str, disk_free: float,
                    hdd: bool, virt: str, virt_msg: str, planned_ram: int = 0) -> dict:
        """首次启动才会解压组件并检测虚拟化。pending 可启动，wait 表示正在检测。"""
        items = []

        def add(key, name, have, state, tip=""):
            items.append({"key": key, "name": name, "have": have, "state": state, "tip": tip})

        if virt == "error":
            add("virt", "虚拟化支持", "检测未完成", "block", virt_msg)
        elif virt == "bad":
            add("virt", "虚拟化支持", "未启用", "block", virt_msg or "需启用虚拟化功能，请参照“更多”中的“使用说明”操作，完成后重启系统。")
        elif virt == "unknown":
            add("virt", "虚拟化支持", "正在检测", "wait")
        elif virt == "pending":
            add("virt", "虚拟化支持", "启动时检测" if virt_msg else "首次启动时检测", "pending", virt_msg)
        else:
            add("virt", "虚拟化支持", "已启用", "good")
        if ram < 8:
            add("ram", "内存", f"{ram} GB", "block", "内存不足，至少需要 8 GB。请扩展内存或更换设备。")
        elif ram < 12:
            add("ram", "内存", f"{ram} GB", "fair", "可以运行，性能受限。建议关闭游戏等大型软件。")
        else:
            add("ram", "内存", f"{ram} GB", "good")
        if ram < 8:
            add("free", "可用内存", f"{avail:g} GB", "fair")   # 总内存不够上面已经说了，这里只如实显示数字
        elif avail < 2.0:
            add("free", "可用内存", f"{avail:g} GB", "block", "可用内存不足，无法启动。请关闭部分软件后点“重新检测”。")
        elif avail < planned_ram:
            add("free", "可用内存", f"{avail:g} GB", "fair",
                f"计划分配 {planned_ram} GB 内存，当前仅有 {avail:g} GB 可用。建议关闭大型软件或调低虚拟机内存。")
        elif avail < 3.5:
            add("free", "可用内存", f"{avail:g} GB", "fair", "可用内存偏低，关闭部分软件可提升流畅度。")
        else:
            add("free", "可用内存", f"{avail:g} GB", "good")
        if cpus < 4:
            add("cpu", "处理器", f"{cpus} 线程", "block", "处理器性能不足，至少需要 4 线程。")
        elif cpus < 8:
            add("cpu", "处理器", f"{cpus} 线程", "fair", "可以运行，处理大型项目时性能受限。")
        else:
            add("cpu", "处理器", f"{cpus} 线程", "good")
        need = 5 if installed else 20
        have = f"{disk_name} 剩 {disk_free:g} GB"
        if disk_free < need:
            tip = (f"虚拟机所在磁盘空间不足，请至少释放 {need} GB。" if installed else f"需要至少 {need} GB 可用磁盘空间，请先清理。")
            add("disk", "硬盘空间", have, "block", tip)
        elif hdd:
            add("disk", "硬盘", have + "（机械硬盘）", "fair", "机械硬盘启动较慢，建议将虚拟机存放至固态硬盘。")
        else:
            add("disk", "硬盘空间", have, "good")
        states = {i["state"] for i in items}
        level = next((s for s in ("block", "wait", "fair", "pending") if s in states), "good")
        bad = [i for i in items if i["state"] == "block"]
        title = {
            "good": "配置检查通过",
            "fair": "本机可以运行，性能受限",
            "wait": "正在检测本机配置…",
            "pending": "首次启动时将检测虚拟化支持",
            "block": "检测未完成，请重新检测" if virt == "error" else "本机当前不满足运行条件",
        }[level]
        return {"level": level, "title": title, "items": items, "reason": "".join(i["tip"] if i["tip"].endswith("。") else i["tip"] + "。" for i in bad if i["tip"])}

    def host_fitness(self) -> dict:
        hw = self._detect_host_hardware()
        store = self._storage_dir()
        disks = self._disk_candidates()
        if store is not None:
            name = (store.drive + " 盘").replace(": 盘", " 盘") if IS_WIN else "硬盘"
            root = store.drive + "\\" if IS_WIN else str(store)
            free = next((f for r, f in disks if r.upper() == root.upper()), None)
            if free is None:
                try:
                    free = round(shutil.disk_usage(store).free / float(1 << 30), 1)
                except Exception:
                    free = 0.0
        else:
            root, free = max(disks, key=lambda x: x[1]) if disks else ("", 0.0)
            name = f"{root[:1]} 盘" if IS_WIN else "硬盘"
        gos = self._guest_os_cache
        blk = self._host_unsupported_reason()
        if blk:
            virt, msg = "bad", blk
        elif not gos:
            virt, msg = ("unknown" if self._cage_root is not None else "pending"), ""
        elif gos.get("probe_error") or self._missing_vm_runtime(gos):
            virt, msg = "error", self._virt_text(gos)
        elif "hostCheckPassed" not in gos:
            virt, msg = "pending", self._virt_text(gos)
        elif gos.get("hostCheckPassed"):
            virt, msg = "ok", ""
        else:
            virt, msg = "bad", self._virt_text(gos)
        key = root.upper()
        if key not in self._hdd_cache:
            self._hdd_cache[key] = self._disk_is_hdd(root[:2]) if root else False
        # 已运行的虚拟机已经占用了内存，不能再要求宿主机腾出同样的空间。
        planned_ram = 0 if getattr(self, "_running", False) else self._resource_plan(hw)[2]
        return self._grade_host(int(os.cpu_count() or 1), hw["host_ram_gib"], hw["avail_ram_gib"],
                                store is not None, name, free, self._hdd_cache[key], virt, msg, planned_ram)

    def _fitness_block(self) -> str:
        """不适合启动时返回原因；已经在运行就不拦。"""
        if self._is_controller_alive()[0]:
            return ""
        if self._guest_os_cache is None:
            self.status(probe_virt=True)
        fit = self.host_fitness()
        return f"{fit['title']}。{fit['reason']}" if fit["level"] == "block" else ""

    # ---------- 浏览器跟随“环境空间”
    def _env_browser(self) -> dict:
        eb = (self._get_egress_state() or {}).get("browser_env")
        return eb if isinstance(eb, dict) else {}

    @staticmethod
    def _want_guest_region(eb: dict) -> dict:
        """环境空间选了固定地区 → 虚拟机用同一组；环境空间自动跟随 → 虚拟机也自动跟随出口。"""
        tz = str(eb.get("tz") or "")
        lang = str(eb.get("lang") or "").replace("_", "-")
        m = re.match(r"^([A-Za-z]{2,3})(?:-[A-Za-z]{4})?-([A-Za-z]{2})$", lang)
        if eb.get("mode") != "fixed" or "/" not in tz or not m or str(eb.get("country") or "").upper() == "CN":
            return {"auto_timezone": True, "auto_language": True}
        ll, rr = m.group(1).lower(), m.group(2).upper()
        return {"auto_timezone": False, "auto_language": False, "timezone": tz, "locale": f"{ll}_{rr}.UTF-8", "browser_language": f"{ll}-{rr}"}

    def _follow_env_browser(self) -> str:
        """返回 same / applied / pending / unavailable。虚拟机正在运行时不打断，只标记“下次启动生效”。"""
        if not self._is_controller_alive()[0]:
            return ""  # 控制器没在运行：不能为了同步设置把虚拟机拉起来
        if self._vm_first_run() and not self._core_up():
            return "unavailable"  # 安装引导期间核心还没就绪：改设置会联网核验，必然失败
        want = self._want_guest_region(self._env_browser())
        ok, cur = self._call_live_controller_api("/api/settings", None, timeout=10.0)
        if not ok or not isinstance(cur, dict):
            return "unavailable"
        cur = cur.get("settings") if isinstance(cur.get("settings"), dict) else cur
        if "auto_timezone" not in cur or "timezone" not in cur:
            return "unavailable"
        if all(cur.get(k) == v for k, v in want.items()):
            return "same"
        ok, st = self._call_live_controller_api("/api/status", None, timeout=8.0)
        if not ok or not isinstance(st, dict):
            return "unavailable"
        if st.get("vm_running") or (st.get("job") or {}).get("running"):
            return "pending"
        body = {k: v for k, v in cur.items() if k != "browser_home_url"}
        body.update(want)
        ok, _res = self._call_live_controller_api("/api/settings", body, timeout=20.0)
        return "applied" if ok else "unavailable"

    # ---------- 开机
    def _vm_first_run(self) -> bool:
        """第一次使用要先走安装引导，引导里会自己开机。"""
        prof = self._config_path().parent
        try:
            done = bool(json.loads((prof / "initialization.json").read_text("utf-8")).get("completed"))
        except Exception:
            done = False
        return not (done and self._is_vm_storage_initialized(prof))

    def _core_up(self) -> bool:
        """虚拟机的代理核心是否在监听。只连一次本机端口。"""
        try:
            port = int(json.loads((self._config_path().parent / "proxy" / "sources.json").read_text("utf-8")).get("port") or 0)
            socket.create_connection(("127.0.0.1", port), timeout=1.0).close()
            return True
        except Exception:
            return False

    def _keep_core_bg(self) -> None:
        """第一次使用时，控制程序初始化后会自己重启一次，刚启动的代理核心会一起停止；核实并补启动。

        装好以后不用管：开机任务自己会启动核心，两边同时操作会互相占用文件，导致开机失败。
        """
        if not self._vm_first_run():
            return

        def _run():
            for wait in (1.0, 2.0, 4.0, 8.0, 15.0):
                time.sleep(wait)
                if not (self._running and self._is_controller_alive()[0] and self._vm_first_run()):
                    return
                if self._is_bridge_selected() and not self._core_up():
                    ok, st = self._ctl_get("/api/status?view=runtime", 4.0)
                    if ok and isinstance(st, dict) and (st.get("job") or {}).get("running"):
                        continue
                    self._run_cage_json(["proxy-start"], timeout=25.0)

        threading.Thread(target=_run, name="gl-cage-core", daemon=True).start()

    def _boot_vm_bg(self) -> bool:
        """用户点了“启动”或“开机”：控制程序起来后接着把虚拟机开起来。返回是否需要等开机。"""
        if self._vm_first_run():
            self._follow_env_browser_bg()
            return False

        def _run():
            try:
                err = self._boot_vm()
            except Exception:
                err = "启动失败，请重试。"
            self._on_boot_result(err)

        threading.Thread(target=_run, name="gl-cage-boot", daemon=True).start()
        return True

    def _vm_is_on(self) -> bool:
        ok, d = self._call_live_controller_api("/api/status?view=runtime", None, timeout=8.0)
        return bool(ok and isinstance(d, dict) and d.get("vm_running"))

    def _boot_wait_idle(self, limit: float) -> dict | None:
        """等手头的任务做完，返回最新状态；一直没回应返回 None。"""
        end, st = time.monotonic() + limit, None
        while self._running and self._is_controller_alive()[0]:
            ok, d = self._call_live_controller_api("/api/status?view=runtime", None, timeout=8.0)
            if ok and isinstance(d, dict):
                st = d
                job = d.get("job") or {}
                if not job.get("running") or job.get("kind") in ("start", "guest-install"):
                    return d
            if time.monotonic() > end:
                break
            time.sleep(0.6)
        return st

    def _boot_core_busy(self) -> bool:
        """开机任务刚开始就因为代理核心的文件被占用而失败：返回 True，由调用方再开一次。"""
        end = time.monotonic() + 12.0
        while self._running and time.monotonic() < end:
            time.sleep(1.0)
            ok, d = self._ctl_get("/api/status?view=runtime", 4.0)
            job = (d.get("job") or {}) if ok and isinstance(d, dict) else {}
            if not job or job.get("kind") != "start":
                continue
            if not job.get("running"):
                return not job.get("canceled") and not d.get("vm_running") and "代理核心" in str(job.get("error") or "")
        return False

    def _boot_vm(self) -> str:
        """成功交给虚拟机去开机返回空字符串，否则返回原因。"""
        try:
            self._follow_state = self._follow_env_browser()
        except Exception:
            self._follow_state = "unavailable"
        msg, again = "", True
        for _ in range(4):
            st = self._boot_wait_idle(45.0)
            if not self._running:
                return ""  # 用户已经点了“停止”
            if st is None:
                return "虚拟机无响应，请停止后重新启动。"
            job = st.get("job") or {}
            if (st.get("vm_running") and st.get("ready")) or (job.get("running") and job.get("kind") in ("start", "guest-install")):
                return ""
            if not self._running or not self._is_controller_alive()[0]:
                return ""
            ok, res = self._call_live_controller_api("/api/start", {}, timeout=30.0)
            if ok:
                if not again or not self._boot_core_busy():
                    return ""
                again = False
                continue
            msg = str(res or "")
            if not msg.startswith("http_409"):
                break
            time.sleep(1.5)
        return self._vm_error(msg.split(":", 1)[-1] if msg.startswith("http_") and not msg.startswith("http_409") else msg)

    def vm_boot(self) -> dict:
        """虚拟机没开起来时，用户点“开机”或“再试一次”。"""
        if not self._running:
            return {"ok": False, "error": "请先点“启动”。"}
        way = self.egress_ready()
        if way["mode"] == "blocked":
            return {"ok": False, "no_egress": True, "why": way["why"], "error": way["label"]}
        return {"ok": True, "booting": self._boot_vm_bg()}

    def _follow_env_browser_bg(self) -> None:
        def _run():
            try:
                self._follow_state = self._follow_env_browser()
            except Exception:
                self._follow_state = "unavailable"

        threading.Thread(target=_run, name="gl-cage-follow", daemon=True).start()

    def _resource_limits_path(self) -> Path:
        return self._config_path().parent / "resource-limits.json"

    def _resource_plan(self, hw: dict) -> tuple[dict, int, int]:
        """预检与设置页共用同一份配置和上限计算，无需请求运行中的控制器。"""
        rp = self._resource_limits_path()
        alloc = {"automatic": True, "cpus": hw["auto_cpus"], "memory_gib": hw["auto_ram_gib"], "disk_gib": 24}
        if rp.is_file():
            try:
                d = json.loads(rp.read_text("utf-8", "replace"))
                if isinstance(d, dict):
                    alloc["automatic"] = bool(d.get("automatic", True))
                    if int(d.get("cpus") or 0) > 0:
                        alloc["cpus"] = int(d["cpus"])
                    if int(d.get("memory_gib") or 0) > 0:
                        alloc["memory_gib"] = int(d["memory_gib"])
                    if int(d.get("disk_gib") or 0) >= 16:
                        alloc["disk_gib"] = int(d["disk_gib"])
            except Exception:
                pass
        if alloc["automatic"]:
            eff_cpus = hw["auto_cpus"]
            eff_ram = hw["auto_ram_gib"]
        else:
            eff_cpus = max(1, min(hw["max_manual_cpus"], int(alloc["cpus"])))
            eff_ram = max(2, min(hw["max_manual_ram_gib"], int(alloc["memory_gib"])))
        return alloc, eff_cpus, eff_ram

    def resources_read(self) -> dict:
        hw = self._detect_host_hardware()
        alloc, eff_cpus, eff_ram = self._resource_plan(hw)
        restart_req = False
        if self._is_controller_alive()[0]:
            ok_live, live_doc = self._call_live_controller_api("/api/resources", payload=None, timeout=4.0)
            if ok_live and isinstance(live_doc, dict):
                restart_req = bool(live_doc.get("restart_required", False))
        summary = f"{'自适应' if alloc['automatic'] else '手动调配'} · {eff_cpus} 线程 / {eff_ram} GB"
        return {
            "ok": True,
            "hardware": hw,
            "allocation": alloc,
            "effective_cpus": eff_cpus,
            "effective_memory_gib": eff_ram,
            "effective_disk_gib": int(alloc.get("disk_gib") or 24),
            "summary": summary,
            "restart_required": restart_req,
        }

    def resources_save(self, automatic: bool = True, cpus: int = 0, memory_gib: int = 0, disk_gib: int = 24) -> dict:
        hw = self._detect_host_hardware()
        is_auto = bool(automatic)
        cur, _, _ = self._resource_plan(hw)
        cur_disk = max(16, int(cur.get("disk_gib") or 24))
        req_disk = max(cur_disk, min(512, int(disk_gib or cur_disk)))
        if is_auto:
            # 自动模式仅调整 CPU 和内存，保留现有磁盘配额，忽略未确认的手动草稿。
            alloc = {"automatic": True, "memory_gib": 0, "cpus": 0, "disk_gib": cur_disk}
        else:
            c_val = max(1, min(hw["max_manual_cpus"], int(cpus or hw["auto_cpus"])))
            m_val = max(2, min(hw["max_manual_ram_gib"], int(memory_gib or hw["auto_ram_gib"])))
            alloc = {"automatic": False, "memory_gib": m_val, "cpus": c_val, "disk_gib": req_disk}

        alive, _ = self._is_controller_alive()
        if alive:
            ok_api, api_res = self._call_live_controller_api("/api/resources", payload={"allocation": alloc}, timeout=10.0)
            if not ok_api or (isinstance(api_res, dict) and api_res.get("ok") is False):
                # 运行中的控制器可能仍在写入配置，不能绕过它覆盖配置并报告成功。
                return {"ok": False, "error": "虚拟机未确认配置变更，请稍后重试或停止虚拟机后再保存。"}
        else:
            rp = self._resource_limits_path()
            _ensure_cage_private_dir(rp.parent)
            _write_cage_private_json(rp, alloc)

        res = self.resources_read()
        res["message"] = (
            f"已设为自动分配：{res['effective_cpus']} 线程 / {res['effective_memory_gib']} GB 内存"
            if is_auto
            else f"已保存：{res['effective_cpus']} 线程 / {res['effective_memory_gib']} GB 内存 / {res['effective_disk_gib']} GB 硬盘"
        ) + ("（重启虚拟机后生效）" if res.get("restart_required") else "")
        return res

    def _is_vm_storage_initialized(self, profile_dir: Path) -> bool:
        """检查用户是否已完成 Debian 虚拟磁盘安装，已安装时保留其客户机内既有 timezone/locale 以免 guest_settings 校验失配。"""
        if self._storage_dir() is not None:
            return True
        for marker in (
            profile_dir / "storage.json",
            profile_dir / "lima",
            profile_dir / "vms",
            profile_dir / "instance",
        ):
            if marker.exists():
                return True
        return False

    def _host_unsupported_reason(self) -> str:
        """宿主系统版本不满足 Cage 要求时返回原因（macOS < 14；Windows < 10 22H2 由 cage guest-os 报告）。"""
        mb = _mac_cage_unsupported_reason()
        if mb:
            return mb
        gos = self._guest_os_cache or {}
        if str(gos.get("workbenchSupport") or "") == "unsupported-host":
            return "当前系统版本过低，无法运行 Guardline 虚拟机。请升级至 Windows 10（22H2）或 Windows 11。"
        return ""

    # ---------- 虚拟化支持：给普通人看的说明 + 一键打开

    @staticmethod
    def _missing_vm_runtime(gos: dict) -> bool:
        """引擎缺少运行文件时也会返回 hostCheckPassed=false。"""
        detail = str(gos.get("detail") or "").lower()
        return (gos.get("hostCheckPassed") is False and
                bool(re.search(r"qemu-system-[\w-]+[^\n]{0,120}(?:not found|no such file)", detail)))

    @staticmethod
    def _virt_firmware_on() -> bool:
        """主板里的虚拟化开关是否打开；读不出来按打开处理。"""
        if not IS_WIN:
            return True
        try:
            if ctypes.windll.kernel32.IsProcessorFeaturePresent(21):
                return True
            # Windows 自己的虚拟化层已在运行时，上面会报告“没开”，再问一次系统
            buf = (ctypes.c_uint8 * 16)()
            rc = ctypes.windll.ntdll.NtQuerySystemInformation(0x5B, buf, 16, None)
            return bool(rc == 0 and buf[2])
        except Exception:
            return True

    def _virt_fix_kind(self, gos: dict) -> str:
        """'' 不用处理 / system 可以一键打开 / bios 要进主板设置 / none 这台电脑没办法。"""
        if not gos or gos.get("hostCheckPassed", True):
            return ""
        if self._missing_vm_runtime(gos):
            return "none"
        if self._host_unsupported_reason() or not IS_WIN:
            return "none"
        return "system" if self._virt_firmware_on() else "bios"

    def _virt_text(self, gos: dict) -> str:
        if gos.get("probe_error"):
            return "虚拟化检测未完成，请点“重新检测”。"
        if self._missing_vm_runtime(gos):
            return "未找到虚拟机所需的 QEMU 组件。请用完整安装包修复后重新检测。"
        if "hostCheckPassed" not in gos:
            return "启动时将检测虚拟化支持。"
        kind = self._virt_fix_kind(gos)
        if not kind:
            return "虚拟化功能已启用。"
        if kind == "none":
            return self._host_unsupported_reason() or "检测未完成，请点“重新检测”。"
        if kind == "bios":
            return "主板虚拟化功能未启用，请重启系统并在 BIOS 设置中启用。如需协助，请联系设备厂商或客服。"
        return "Windows 虚拟化功能未启用。点“启用虚拟化”即可启用，完成后需重启系统。"

    def enable_virtualization(self) -> dict:
        """用户点了“一键打开”才会执行：打开 Windows 自带的虚拟化功能，重启后生效。"""
        if not IS_WIN:
            return {"ok": False, "error": "仅 Windows 系统需要此操作。"}
        if not self._virt_firmware_on():
            return {"ok": False, "error": "请先在 BIOS 设置中启用虚拟化。"}
        if not self._virt_lock.acquire(blocking=False):
            return {"ok": False, "error": "正在启用，请稍候。"}
        try:
            sysdir = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")
            script = (
                "$d='" + sysdir + "\\dism.exe';"
                "& $d /Online /Enable-Feature /FeatureName:HypervisorPlatform /All /NoRestart /Quiet;$r=$LASTEXITCODE;"
                "if($r -ne 0 -and $r -ne 3010){exit $r};"
                "& '" + sysdir + "\\bcdedit.exe' /set hypervisorlaunchtype auto|Out-Null;exit 0"
            )
            enc = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
            code = self._run_elevated(
                os.path.join(sysdir, "WindowsPowerShell", "v1.0", "powershell.exe"),
                "-NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand " + enc,
            )
        except PermissionError:
            return {"ok": False, "error": "系统授权未通过，未做任何更改。"}
        except TimeoutError:
            return {"ok": False, "error": "处理耗时较长，仍在后台进行。请数分钟后重启系统，再点“重新检测”。"}
        except Exception as e:
            return {"ok": False, "error": f"启用失败：{plain_err(e)}。"}
        finally:
            self._virt_lock.release()
        if code != 0:
            return {"ok": False, "error": f"Windows 启用该功能失败（代码 {code & 0xFFFFFFFF:X}）。请更新 Windows 后重试。"}
        return {"ok": True, "message": "已启用，重启系统后生效。"}

    @staticmethod
    def _run_elevated(exe: str, params: str, timeout_s: int = 600) -> int:
        from ctypes import wintypes

        class INFO(ctypes.Structure):
            _fields_ = [
                ("cbSize", wintypes.DWORD), ("fMask", ctypes.c_ulong), ("hwnd", wintypes.HWND),
                ("lpVerb", wintypes.LPCWSTR), ("lpFile", wintypes.LPCWSTR), ("lpParameters", wintypes.LPCWSTR),
                ("lpDirectory", wintypes.LPCWSTR), ("nShow", ctypes.c_int), ("hInstApp", wintypes.HINSTANCE),
                ("lpIDList", ctypes.c_void_p), ("lpClass", wintypes.LPCWSTR), ("hkeyClass", wintypes.HKEY),
                ("dwHotKey", wintypes.DWORD), ("hIconOrMonitor", wintypes.HANDLE), ("hProcess", wintypes.HANDLE),
            ]

        sh = ctypes.WinDLL("shell32", use_last_error=True)
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        k32.WaitForSingleObject.restype = wintypes.DWORD
        k32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        sh.ShellExecuteExW.argtypes = [ctypes.POINTER(INFO)]
        sei = INFO()
        sei.cbSize = ctypes.sizeof(sei)
        sei.fMask = 0x00000040 | 0x00008000 | 0x00000400
        sei.lpVerb, sei.lpFile, sei.lpParameters, sei.nShow = "runas", exe, params, 0
        if not sh.ShellExecuteExW(ctypes.byref(sei)):
            err = ctypes.get_last_error()
            if err in (1223, 1260, 5):
                raise PermissionError("cancelled")
            raise OSError(f"错误码 {err}")
        try:
            if k32.WaitForSingleObject(sei.hProcess, timeout_s * 1000) == 0x102:
                raise TimeoutError()
            code = wintypes.DWORD(1)
            k32.GetExitCodeProcess(sei.hProcess, ctypes.byref(code))
            return int(code.value)
        finally:
            k32.CloseHandle(sei.hProcess)
