"""剪贴板互通：在电脑上复制，到虚拟机里粘贴；反过来也行。支持文字、图片、文件。"""
from __future__ import annotations

import base64
import ctypes
import hashlib
import json
import os
import struct
import threading
import time
import uuid

from guardline_vm_common import IS_MAC, IS_WIN

MAX_TEXT = 2 * 1024 * 1024
MAX_IMAGE = 20 * 1024 * 1024
MAX_PIXELS = 40_000_000
_PNG_HEAD = b"\x89PNG\r\n\x1a\n"
CLIP_ACTIONS = ("clipboardRevision", "clipboardSyncRead", "clipboardSyncWrite", "clipboardSyncRelease",
                "clipboardSyncCancel", "clipboardReadContent")


class ClipboardBusy(Exception):
    """别的程序正占着剪贴板，稍后再读。"""


def _png_size(data: bytes) -> tuple[int, int]:
    if len(data) < 24 or not data.startswith(_PNG_HEAD):
        raise ValueError("图片格式无效")
    return struct.unpack(">II", data[16:24])


def _check_image(data: bytes) -> bytes:
    w, h = _png_size(data)
    if len(data) > MAX_IMAGE:
        raise ValueError("图片不能超过 20 MB")
    if not w or not h or w * h > MAX_PIXELS:
        raise ValueError("图片不能超过 4000 万像素")
    return data


# ---------------------------------------------------------------- Windows
class _WinBoard:
    TEXT, DIB, HDROP = 13, 8, 15

    def __init__(self):
        import ctypes.wintypes as wt
        u, k, s = (ctypes.WinDLL(n, use_last_error=True) for n in ("user32", "kernel32", "shell32"))
        P = ctypes.c_void_p
        for f, res, args in (
            (u.OpenClipboard, wt.BOOL, [wt.HWND]), (u.CloseClipboard, wt.BOOL, []), (u.EmptyClipboard, wt.BOOL, []),
            (u.GetClipboardData, P, [wt.UINT]), (u.SetClipboardData, P, [wt.UINT, P]),
            (u.IsClipboardFormatAvailable, wt.BOOL, [wt.UINT]), (u.RegisterClipboardFormatW, wt.UINT, [wt.LPCWSTR]),
            (u.GetClipboardSequenceNumber, wt.DWORD, []),
            (k.GlobalAlloc, P, [wt.UINT, ctypes.c_size_t]), (k.GlobalLock, P, [P]), (k.GlobalUnlock, wt.BOOL, [P]),
            (k.GlobalSize, ctypes.c_size_t, [P]), (k.GlobalFree, P, [P]),
            (s.DragQueryFileW, wt.UINT, [P, wt.UINT, wt.LPWSTR, wt.UINT]),
        ):
            f.restype, f.argtypes = res, args
        self.u, self.k, self.s, self.busy = u, k, s, threading.Lock()
        reg = u.RegisterClipboardFormatW
        self.PNG, self.HTML, self.EFFECT = reg("PNG"), reg("HTML Format"), reg("Preferred DropEffect")
        self.RTF = reg("Rich Text Format")
        self.CELLS = [reg(n) for n in ("Biff12", "Biff8", "Biff5", "XML Spreadsheet", "Csv")]

    def revision(self) -> int:
        return int(self.u.GetClipboardSequenceNumber())

    def __enter__(self):
        self.busy.acquire()  # 同一程序的两个线程，系统不会互相挡住，得自己排队
        for i in range(12):
            if self.u.OpenClipboard(None):
                return self
            time.sleep(0.015 + i * 0.005)
        self.busy.release()
        raise ClipboardBusy("剪贴板被其他程序占用，请重试")

    def __exit__(self, *_):
        self.u.CloseClipboard()
        self.busy.release()

    def has(self, *fmts) -> bool:
        return any(self.u.IsClipboardFormatAvailable(f) for f in fmts)

    def _bytes(self, fmt) -> bytes:
        h = self.u.GetClipboardData(fmt)
        p = self.k.GlobalLock(h) if h else None
        if not p:
            return b""
        try:
            return ctypes.string_at(p, self.k.GlobalSize(h))
        finally:
            self.k.GlobalUnlock(h)

    def _put(self, fmt, data: bytes):
        h = self.k.GlobalAlloc(0x0002, max(1, len(data)))
        p = self.k.GlobalLock(h) if h else None
        if not p:
            raise OSError("内存不足，写入剪贴板失败")
        ctypes.memmove(p, data, len(data))
        self.k.GlobalUnlock(h)
        if not self.u.SetClipboardData(fmt, h):
            self.k.GlobalFree(h)
            raise OSError("写入剪贴板失败")

    def text(self) -> str:
        raw = self._bytes(self.TEXT)
        return raw[:len(raw) // 2 * 2].decode("utf-16-le", "replace").split("\0", 1)[0]

    def files(self) -> list[str]:
        if not self.has(self.HDROP):
            return []
        h, out = self.u.GetClipboardData(self.HDROP), []
        for i in range(self.s.DragQueryFileW(h, 0xFFFFFFFF, None, 0) if h else 0):
            n = self.s.DragQueryFileW(h, i, None, 0)
            buf = ctypes.create_unicode_buffer(n + 1)
            self.s.DragQueryFileW(h, i, buf, n + 1)
            out.append(buf.value)
        return out

    def rich(self) -> bool:
        return self.has(self.RTF, *self.CELLS)

    def image(self) -> tuple[str, bytes] | None:
        """只在打开剪贴板期间取原始数据，转换放到外面做，免得长时间占着剪贴板。"""
        if self.has(self.PNG):
            raw = self._bytes(self.PNG)
            if raw.startswith(_PNG_HEAD):
                return "png", raw
        raw = self._bytes(self.DIB) if self.has(self.DIB) else b""
        return ("dib", raw) if len(raw) >= 40 else None

    def capture(self) -> dict:
        with self:
            got = self.files()
            if got:
                return {"files": got}
            text = self.text()
            if self.rich() and (text or self.has(*self.CELLS)):
                return {"text": text}
            img = self.image()
        if img:
            return {"png": _check_image(img[1] if img[0] == "png" else _dib_to_png(img[1]))}
        return {"text": text}

    def preserved(self) -> str | None:
        with self:
            return self.text() if self.rich() or self.has(self.HTML) else None

    def set_text(self, text: str):
        with self:
            self.u.EmptyClipboard()
            if text:
                self._put(self.TEXT, text.encode("utf-16-le", "surrogatepass") + b"\0\0")

    def set_png(self, data: bytes):
        dib = _png_to_dib(data)
        with self:
            self.u.EmptyClipboard()
            self._put(self.PNG, data)
            self._put(self.DIB, dib)

    def set_files(self, paths: list[str]):
        body = ("\0".join(paths) + "\0\0").encode("utf-16-le")
        with self:
            self.u.EmptyClipboard()
            self._put(self.HDROP, struct.pack("<IiiII", 20, 0, 0, 0, 1) + body)
            self._put(self.EFFECT, struct.pack("<I", 1))  # 复制，不是移动


def _drawing():
    import clr  # type: ignore
    clr.AddReference("System.Drawing")
    from System.Drawing import Bitmap, Graphics, Image  # type: ignore
    from System.Drawing.Imaging import ImageFormat, PixelFormat  # type: ignore
    from System.IO import MemoryStream  # type: ignore
    return Bitmap, Graphics, Image, ImageFormat, PixelFormat, MemoryStream


def _stream(data: bytes):
    """大图也要快：整块搬进去，不逐字节转换。"""
    from System import Array, Byte, IntPtr  # type: ignore
    from System.IO import MemoryStream  # type: ignore
    from System.Runtime.InteropServices import Marshal  # type: ignore
    arr = Array.CreateInstance(Byte, len(data))
    buf = ctypes.create_string_buffer(data, len(data))
    Marshal.Copy(IntPtr(ctypes.addressof(buf)), arr, 0, len(data))
    return MemoryStream(arr)


def _stream_bytes(out) -> bytes:
    from System import IntPtr  # type: ignore
    from System.Runtime.InteropServices import Marshal  # type: ignore
    arr = out.ToArray()
    buf = ctypes.create_string_buffer(arr.Length)
    Marshal.Copy(arr, 0, IntPtr(ctypes.addressof(buf)), arr.Length)
    return buf.raw


def _dib_to_png(dib: bytes) -> bytes:
    size, w, h, _, bits, comp, _, _, _, used, _ = struct.unpack("<IiiHHIIiiII", dib[:40])
    if abs(w * h) > MAX_PIXELS:
        raise ValueError("图片不能超过 4000 万像素")
    colors = used or (1 << bits if bits <= 8 else 0)
    masks = 12 if size == 40 and comp == 3 else 16 if size == 40 and comp == 6 else 0
    bmp = b"BM" + struct.pack("<IHHI", 14 + len(dib), 0, 0, 14 + size + masks + colors * 4) + dib
    _, _, Image, ImageFormat, _, MemoryStream = _drawing()
    src, out = _stream(bmp), MemoryStream()
    img = Image.FromStream(src)
    try:
        img.Save(out, ImageFormat.Png)
        return _stream_bytes(out)
    finally:
        img.Dispose()


def _png_to_dib(data: bytes) -> bytes:
    """老程序只认位图；透明的地方铺白底。"""
    Bitmap, Graphics, Image, ImageFormat, PixelFormat, MemoryStream = _drawing()
    from System.Drawing import Color  # type: ignore
    img = Image.FromStream(_stream(data))
    flat = Bitmap(img.Width, img.Height, PixelFormat.Format24bppRgb)
    try:
        g = Graphics.FromImage(flat)
        g.Clear(Color.White)
        g.DrawImage(img, 0, 0, img.Width, img.Height)
        g.Dispose()
        out = MemoryStream()
        flat.Save(out, ImageFormat.Bmp)
        return _stream_bytes(out)[14:]
    finally:
        flat.Dispose()
        img.Dispose()


# ---------------------------------------------------------------- macOS
class _MacBoard:
    def __init__(self):
        import AppKit  # type: ignore
        self.A = AppKit

    @property
    def pb(self):
        return self.A.NSPasteboard.generalPasteboard()

    def revision(self) -> int:
        return int(self.pb.changeCount())

    def _text(self) -> str:
        s = self.pb.stringForType_(self.A.NSPasteboardTypeString)
        return str(s) if s is not None else ""

    def _types(self) -> set:
        return {str(t) for t in (self.pb.types() or [])}

    def capture(self) -> dict:
        A, pb = self.A, self.pb
        urls = pb.readObjectsForClasses_options_([A.NSURL], {A.NSPasteboardURLReadingFileURLsOnlyKey: True}) or []
        if urls:
            return {"files": [str(u.path()) for u in urls]}
        types, text = self._types(), self._text()
        if text and types & {"public.rtf", "com.microsoft.excel.xls", "org.openxmlformats.spreadsheetml.sheet"}:
            return {"text": text}
        raw = pb.dataForType_(A.NSPasteboardTypePNG)
        if raw is None:
            tiff = pb.dataForType_(A.NSPasteboardTypeTIFF)
            rep = A.NSBitmapImageRep.imageRepWithData_(tiff) if tiff is not None else None
            raw = rep.representationUsingType_properties_(4, {}) if rep is not None else None  # 4 = PNG
        return {"png": _check_image(bytes(raw))} if raw is not None else {"text": text}

    def preserved(self) -> str | None:
        return self._text() if self._types() & {"public.rtf", "public.html"} else None

    def set_text(self, text: str):
        self.pb.clearContents()
        if text:
            self.pb.setString_forType_(text, self.A.NSPasteboardTypeString)

    def set_png(self, data: bytes):
        self.pb.clearContents()
        self.pb.setData_forType_(self.A.NSData.dataWithBytes_length_(data, len(data)), self.A.NSPasteboardTypePNG)

    def set_files(self, paths: list[str]):
        self.pb.clearContents()
        self.pb.writeObjects_([self.A.NSURL.fileURLWithPath_(p) for p in paths])


def _uuid(value) -> str:
    try:
        return str(uuid.UUID(str(value)))
    except ValueError:
        raise ValueError("剪贴板文件标识无效") from None


# ---------------------------------------------------------------- 对接虚拟机页面
class VMClipMixin:
    _clip_board = None
    _clip_gen = 0
    _clip_image = ""
    _clip_own = None  # {缓存编号: [文件]}；None = 还没读过
    _clip_checked = 0.0
    _clip_lock = threading.Lock()

    def _clip(self):
        if self._clip_board is None:
            self._clip_board = _WinBoard() if IS_WIN else _MacBoard()
        return self._clip_board

    def _clip_call(self, fn):
        """苹果电脑的剪贴板只能在主线程里用。"""
        if not IS_MAC:
            return fn()
        box, done = {}, threading.Event()

        def run():
            try:
                box["r"] = fn()
            except Exception as ex:
                box["e"] = ex
            finally:
                done.set()
        self._gui_invoke(run)
        if not done.wait(15):
            raise ClipboardBusy("剪贴板无响应，请重试")
        if "e" in box:
            raise box["e"]
        return box.get("r")

    def _clip_cli(self, *args, timeout=1800.0) -> dict:
        rc, doc, err = self._run_cage_json(["clipboard-files", "--json", *args], timeout=timeout)
        if rc != 0:
            raise RuntimeError(str(doc.get("message") or err or "文件传输失败，请重试"))
        return doc

    def _clip_action(self, act: str, req: dict):
        b = self._clip()
        conn = str(req.get("connection_id") or "local") or "local"
        if act == "clipboardRevision":
            self._clip_collect_soon()
            return self._clip_call(b.revision)
        if act == "clipboardSyncCancel":
            self._clip_gen += 1
            return True
        if act == "clipboardSyncRelease":
            self._clip_cli("--connection", conn, "release", _uuid(req.get("files")), timeout=20.0)
            return {"ok": True}
        if act == "clipboardReadContent":
            got = self._clip_call(b.capture)
            if got.get("files"):
                return self._remember_files(got["files"])
            return {"png": base64.b64encode(got["png"]).decode()} if "png" in got else got
        if act == "clipboardSyncRead":
            return self._clip_read(b, req, conn)
        return self._clip_write(b, req, conn)

    def _clip_read(self, b, req: dict, conn: str) -> dict:
        gen, rev = self._clip_gen, self._clip_call(b.revision)
        try:
            got = self._clip_call(b.capture)
        except ClipboardBusy:
            return {"revision": rev, "busy": True}
        if gen != self._clip_gen or rev != self._clip_call(b.revision):
            return {"revision": rev, "busy": True}
        if got.get("files"):
            self._clip_image = ""
            if req.get("defer_files") is True:  # 文件只在真的按下粘贴时才传
                return {"revision": rev, "files_pending": True, "count": len(got["files"])}
            fid = str(self._clip_cli("--connection", conn, "send", *got["files"]).get("files") or "")
            if gen != self._clip_gen or rev != self._clip_call(b.revision):
                try:
                    self._clip_cli("--connection", conn, "release", fid, timeout=20.0)
                except Exception:
                    pass
            return {"revision": rev, "files": fid}
        if "png" in got:
            mark = hashlib.sha256(got["png"]).hexdigest()
            if req.get("initial") is not True and mark == self._clip_image:
                return {"revision": rev, "unchanged": True}
            self._clip_image = mark
            return {"revision": rev, "png": base64.b64encode(got["png"]).decode()}
        self._clip_image = ""
        return {"revision": rev, "text": got["text"]}

    def _clip_write(self, b, req: dict, conn: str) -> dict:
        if not req.get("files"):
            return self._clip_put(b, req, conn)
        with self._clip_lock:  # 正在接收的文件不能被清理掉
            return self._clip_put(b, req, conn)

    def _clip_put(self, b, req: dict, conn: str) -> dict:
        gen, paths, cache = self._clip_gen, None, ""
        if req.get("files"):
            doc = self._clip_cli("--connection", conn, "receive", _uuid(req["files"]))
            paths, cache = [str(p) for p in doc.get("paths") or []], str(doc.get("cache_id") or "")
            if not paths:
                raise ValueError("未收到文件，请重新复制")
        png = _check_image(base64.b64decode(req["png"])) if paths is None and req.get("png") else None
        text = req.get("text")
        if paths is None and png is None and not isinstance(text, str):
            raise ValueError("剪贴板格式无效")
        if isinstance(text, str) and len(text.encode("utf-8", "replace")) > MAX_TEXT:
            raise ValueError("文字不能超过 2 MB")

        def put():
            want = req.get("revision")
            if gen != self._clip_gen or (isinstance(want, int) and want != b.revision()):
                return {"revision": b.revision(), "superseded": True}
            self._clip_image = ""
            if paths is not None:
                b.set_files(paths)
            elif png is not None:
                self._clip_image = hashlib.sha256(png).hexdigest()
                b.set_png(png)
            else:
                same = lambda t: t.replace("\r\n", "\n")
                keep = b.preserved()  # 虚拟机把同样的文字传回来时，保住原来的格式（表格、网页等）
                if not keep or same(keep) != same(text):
                    b.set_text(text)
            return {"revision": b.revision()}
        out = self._clip_call(put)
        if cache:
            try:
                self._clip_cache("release" if out.get("superseded") else "publish", cache)
                if self._clip_own is not None and not out.get("superseded"):
                    self._clip_own[cache] = paths
            except Exception:
                pass
        return out

    # 从虚拟机复制出来的文件先放在缓存里；剪贴板换了别的内容后再清掉
    def _clip_cache(self, action: str, cid: str = "") -> dict:
        return self._clip_cli("cache", json.dumps({"action": action, "cache_id": cid}), timeout=20.0)

    def _clip_collect_soon(self):
        now = time.monotonic()
        if now - self._clip_checked < 15 or self._clip_own == {} or not self._clip_lock.acquire(blocking=False):
            return
        self._clip_checked = now
        threading.Thread(target=self._clip_collect, daemon=True).start()

    def _clip_collect(self):
        norm = lambda p: os.path.normcase(os.path.abspath(p))
        try:
            b = self._clip()
            if self._clip_own is None:
                self._clip_own = {str(i.get("cache_id") or ""): [str(p) for p in i.get("paths") or []]
                                  for i in self._clip_cache("list").get("selections") or []}
            for cid, paths in list(self._clip_own.items()):
                rev = self._clip_call(b.revision)
                sel = [norm(p) for p in self._clip_call(b.capture).get("files") or []]
                root = os.path.dirname(norm(paths[0])) if paths else ""
                used = any(p == root or p.startswith(root + os.sep) or root.startswith(p.rstrip(os.sep) + os.sep) for p in sel)
                if root and not used and rev == self._clip_call(b.revision):
                    self._clip_cache("release", cid)
                    self._clip_own.pop(cid, None)
        except Exception:
            pass
        finally:
            self._clip_lock.release()
