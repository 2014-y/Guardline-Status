# -*- coding: utf-8 -*-
"""
Universal2 (Apple Silicon arm64 + Intel x86_64) macOS DMG Builder for Guardline Status.
- Encrypts ui.html -> ui.dat (GLUI1\0 AES-256-CBC + HMAC-SHA256)
- Optionally embeds deployer-supplied private assets (not part of this repository)
- Compiles router_panel.py + local_monitor.py + audit_client.py into stripped Universal2 Cython .so binaries
  and removes their .pyc bytecode from PyInstaller PYZ
- Patches pywebview Cocoa delegate for macOS 10.15-15+ full WKWebView compatibility
- Builds 'Guardline Status.app', ad-hoc signs, and packages Universal2 .dmg.
"""
import hashlib
import hmac
import importlib.metadata as im
import inspect
import os
import platform
import secrets
import shutil
import subprocess
import sys
import sysconfig
import tempfile
import zipfile
import zlib
from pathlib import Path
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

HERE = Path(__file__).resolve().parent
APP_VERSION = "3.4.10"
APP_NAME = "Guardline Status"

if sys.platform == "darwin" and "SSL_CERT_FILE" not in os.environ:
    if Path("/etc/ssl/cert.pem").is_file():
        os.environ["SSL_CERT_FILE"] = "/etc/ssl/cert.pem"

BUILD_ONLY_PKGS = {
    "cython", "pyinstaller", "pyinstaller-hooks-contrib",
    "pip", "setuptools", "wheel", "altgraph", "macholib", "packaging",
}

EXCLUDES = [
    "numpy", "PIL", "tornado", "psutil", "matplotlib",
    "scipy", "pandas", "pytest", "tkinter", "pygments",
]


def get_archs(bin_path: Path) -> set[str]:
    res = subprocess.run(["lipo", "-archs", str(bin_path)], capture_output=True, text=True)
    if res.returncode != 0:
        return set()
    return set(res.stdout.strip().split())


def find_universal_sdk() -> str | None:
    """Pick newest macOS SDK (11.0+) that contains both x86_64 and arm64 stubs."""
    sdk_dirs = [
        Path("/Library/Developer/CommandLineTools/SDKs"),
        Path("/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs"),
    ]
    cands: list[Path] = []
    for d in sdk_dirs:
        if d.is_dir():
            for s in d.glob("MacOSX*.sdk"):
                if s.name != "MacOSX.sdk" and not s.name.startswith("MacOSX10."):
                    cands.append(s)
    if cands:
        cands.sort(key=lambda p: p.name)
        return str(cands[-1])
    res = subprocess.run(["xcrun", "--sdk", "macosx", "--show-sdk-path"], capture_output=True, text=True)
    return res.stdout.strip() if res.returncode == 0 and res.stdout.strip() else None


def patch_pywebview_cocoa():
    """Guard macOS 11.3+ WKNavigationAction.shouldPerformDownload() so WKWebView works on macOS 10.15-11.2 too."""
    try:
        import webview.platforms.cocoa as cocoa
        p = Path(inspect.getfile(cocoa))
        t = p.read_text(encoding="utf-8")
        old = "action.shouldPerformDownload()"
        new = "(hasattr(action, 'shouldPerformDownload') and action.shouldPerformDownload())"
        if new not in t and old in t:
            p.write_text(t.replace(old, new), encoding="utf-8")
            print(f"[Compat] Patched pywebview Cocoa delegate: {p}")
    except Exception as e:
        print(f"[WARN] patch_pywebview_cocoa skipped: {e}")


def ensure_universal2_site_packages() -> bool:
    py_exe = Path(sys.executable).resolve()
    py_archs = get_archs(py_exe)
    if not {"x86_64", "arm64"}.issubset(py_archs):
        print(f"[WARN] Python ({py_exe}) archs={py_archs}, falling back to native arch.")
        return False

    purelib = Path(sysconfig.get_paths()["purelib"]).resolve()
    platlib = Path(sysconfig.get_paths()["platlib"]).resolve()
    roots = list({purelib, platlib})

    file_to_pkg: dict[Path, tuple[str, str]] = {}
    for root in roots:
        for dist in im.distributions(path=[str(root)]):
            name = dist.metadata["Name"]
            ver = dist.version
            for f in (dist.files or []):
                file_to_pkg[(root / f).resolve()] = (name, ver)

    needs_fuse: list[tuple[Path, Path, str, str, str]] = []
    for root in roots:
        for ext in ("*.so", "*.dylib"):
            for bin_p in root.rglob(ext):
                if bin_p.is_symlink():
                    continue
                archs = get_archs(bin_p)
                if not archs or {"x86_64", "arm64"}.issubset(archs):
                    continue
                missing = "arm64" if ("x86_64" in archs and "arm64" not in archs) else ("x86_64" if ("arm64" in archs and "x86_64" not in archs) else "")
                if not missing:
                    continue
                pkg_info = file_to_pkg.get(bin_p.resolve())
                if pkg_info and pkg_info[0].lower() in BUILD_ONLY_PKGS:
                    continue
                if pkg_info:
                    needs_fuse.append((bin_p, bin_p.relative_to(root), pkg_info[0], pkg_info[1], missing))

    if not needs_fuse:
        print("[Universal2] All runtime C/Rust extensions already contain arm64 + x86_64!")
        return True

    pkgs = sorted({(n, v, m) for _, _, n, v, m in needs_fuse})
    print(f"[Universal2] Fusing missing slices into {len(pkgs)} runtime packages: {pkgs}")

    plat_candidates = {
        "arm64": ("macosx_11_0_arm64", "macosx_12_0_arm64", "macosx_13_0_arm64", "macosx_14_0_arm64"),
        "x86_64": ("macosx_10_9_x86_64", "macosx_10_12_x86_64", "macosx_10_13_x86_64", "macosx_10_15_x86_64", "macosx_11_0_x86_64", "macosx_12_0_x86_64"),
    }

    with tempfile.TemporaryDirectory(prefix="u2_wheels_") as tmp:
        tmp_p = Path(tmp)
        whl_dir = tmp_p / "wheels"
        ext_dir = tmp_p / "extracted"
        whl_dir.mkdir()
        ext_dir.mkdir()

        pkg_extract_map: dict[tuple[str, str, str], Path] = {}
        for name, ver, missing in pkgs:
            downloaded = False
            for plat_tag in plat_candidates[missing]:
                sub_w = whl_dir / f"{name}_{plat_tag}"
                sub_w.mkdir(exist_ok=True)
                r = subprocess.run(
                    [
                        sys.executable, "-m", "pip", "download",
                        "--no-deps", "--only-binary=:all:",
                        "--platform", plat_tag,
                        f"{name}=={ver}", "-d", str(sub_w),
                    ],
                    capture_output=True, text=True,
                )
                whls = list(sub_w.glob("*.whl"))
                if r.returncode == 0 and whls:
                    dst_e = ext_dir / f"{name}-{ver}-{missing}"
                    with zipfile.ZipFile(whls[0]) as zf:
                        zf.extractall(dst_e)
                    pkg_extract_map[(name, ver, missing)] = dst_e
                    downloaded = True
                    break
            if not downloaded:
                print(f"[WARN] No {missing} wheel found for {name}=={ver}; falling back to single arch.")
                return False

        for cur_bin, rel_p, name, ver, missing in needs_fuse:
            other_root = pkg_extract_map[(name, ver, missing)]
            other_bin = other_root / rel_p
            if not other_bin.is_file():
                matches = list(other_root.rglob(cur_bin.name))
                if not matches:
                    print(f"[WARN] Missing {rel_p} inside {missing} wheel for {name}")
                    return False
                other_bin = matches[0]
            if missing in get_archs(other_bin):
                fused = tmp_p / f"fused_{cur_bin.name}"
                # If other_bin is already universal2, copy it directly; otherwise lipo -create
                if {"x86_64", "arm64"}.issubset(get_archs(other_bin)):
                    shutil.copy2(other_bin, fused)
                else:
                    subprocess.run(["lipo", "-create", str(cur_bin), str(other_bin), "-output", str(fused)], check=True)
                shutil.copy2(fused, cur_bin)
                subprocess.run(["codesign", "--force", "--sign", "-", str(cur_bin)], capture_output=True)
                print(f"  [OK] Fused universal2 -> {rel_p} ({get_archs(cur_bin)})")
            else:
                return False

    return True


def encrypt_ui_html(src_html: Path, dst_dat: Path):
    raw = src_html.read_bytes()
    comp = zlib.compress(raw, level=9)
    seed = bytes(((i * 37 + 0x5A) & 0xFF) for i in range(64))
    ek = hashlib.sha256(b"GL-RP-UI-AES|" + seed).digest()
    mk = hashlib.sha256(b"GL-RP-UI-MAC|" + seed).digest()
    iv = secrets.token_bytes(16)
    padder = padding.PKCS7(128).padder()
    padded = padder.update(comp) + padder.finalize()
    ct = Cipher(algorithms.AES(ek), modes.CBC(iv)).encryptor()
    body = b"GLUI1\x00" + iv + (ct.update(padded) + ct.finalize())
    mac = hmac.new(mk, body, hashlib.sha256).digest()
    dst_dat.write_bytes(body + mac)


def prepare_admin_key_dat(dst_dat: Path) -> bool:
    for cand in (HERE / ".admin_key.dat", HERE / "admin_key.dat"):
        if cand.is_file():
            shutil.copy2(cand, dst_dat)
            return True
    return False


def prepare_rpc_capsule_dat(dst_dat: Path) -> bool:
    for cand in (HERE / ".rpc_capsule.dat", HERE / "rpc_capsule.dat"):
        if cand.is_file():
            shutil.copy2(cand, dst_dat)
            return True
    return False


def prepare_portal_capsule(dst_dat: Path) -> bool:
    """公共网络认证组件的签名包，由部署者自备，不随源码提供。"""
    src, sha = HERE / ".portal_capsule.dat", HERE / ".portal_capsule.sha"
    if not src.is_file():
        print("[Assets] 没有 .portal_capsule.dat：不附带设备端认证组件")
        return False
    from net_portal_dev import INSTALL
    assert sha.is_file() and sha.read_text("ascii").strip() == hashlib.sha256(INSTALL.encode("utf-8")).hexdigest(), "认证组件签名包已过期，请重新签名"
    shutil.copy2(src, dst_dat)
    return True


def make_icns(src_png: Path, out_icns: Path) -> Path | None:
    if not src_png.is_file() or not shutil.which("sips") or not shutil.which("iconutil"):
        return None
    iconset = out_icns.parent / "AppIcon.iconset"
    iconset.mkdir(parents=True, exist_ok=True)
    sizes = [
        (16, "icon_16x16.png"), (32, "icon_16x16@2x.png"),
        (32, "icon_32x32.png"), (64, "icon_32x32@2x.png"),
        (128, "icon_128x128.png"), (256, "icon_128x128@2x.png"),
        (256, "icon_256x256.png"), (512, "icon_256x256@2x.png"),
        (512, "icon_512x512.png"), (1024, "icon_512x512@2x.png"),
    ]
    for px, fname in sizes:
        subprocess.run(
            ["sips", "-z", str(px), str(px), str(src_png), "--out", str(iconset / fname)],
            capture_output=True, check=True,
        )
    subprocess.run(["iconutil", "-c", "icns", str(iconset), "-o", str(out_icns)], check=True)
    return out_icns if out_icns.is_file() else None


def compile_native_macos_so(build_dir: Path, modules: list[tuple[str, Path]], universal2: bool) -> dict[str, Path]:
    py_inc = sysconfig.get_path("include")
    ext_suf = sysconfig.get_config_var("EXT_SUFFIX") or ".so"
    cc = shutil.which("clang") or "clang"
    sdk = find_universal_sdk() if universal2 else None
    out_dir = build_dir / "native_so"
    out_dir.mkdir(parents=True, exist_ok=True)
    so_cache_dir = HERE.parent / ".cython-u2-cache"
    so_cache_dir.mkdir(parents=True, exist_ok=True)
    arch_flags = ["-arch", "x86_64", "-arch", "arm64"] if universal2 else []
    sdk_flags = ["-isysroot", sdk] if sdk else []
    if sdk:
        print(f"[Universal2] Using SDK: {sdk}", flush=True)

    compiled: dict[str, Path] = {}
    for mod_name, py_path in modules:
        if not py_path.is_file():
            continue
        so_file = out_dir / f"{mod_name}{ext_suf}"
        src_hash = hashlib.sha256(py_path.read_bytes()).hexdigest()[:16]
        cache_key = f"{mod_name}-{'u2' if universal2 else 'nat'}-{src_hash}{ext_suf}"
        cached_so = so_cache_dir / cache_key
        if cached_so.is_file():
            c_archs = get_archs(cached_so)
            if (not universal2 and c_archs) or (universal2 and {"x86_64", "arm64"}.issubset(c_archs)):
                shutil.copy2(cached_so, so_file)
                print(f"  [Cache HIT] {so_file.name} architectures: {c_archs}", flush=True)
                compiled[mod_name] = so_file
                continue
        c_file = out_dir / f"{mod_name}.c"
        print(f"[macOS Native] Cythonizing {py_path.name} -> {so_file.name} (universal2={universal2}) ...", flush=True)
        subprocess.run(
            [
                sys.executable, "-m", "cython", "-3",
                "-X", "annotation_typing=False",
                "-X", "binding=True",
                str(py_path), "-o", str(c_file),
            ],
            check=True,
        )
        subprocess.run(
            [
                cc, *sdk_flags, *arch_flags,
                "-mmacosx-version-min=10.13",
                "-bundle", "-undefined", "dynamic_lookup",
                "-O2", "-Wl,-x",
                "-Wno-unused-function", "-Wno-deprecated-declarations",
                f"-I{py_inc}",
                str(c_file), "-o", str(so_file),
            ],
            check=True,
        )
        subprocess.run(["strip", "-x", str(so_file)], check=False)
        c_file.unlink(missing_ok=True)
        archs = get_archs(so_file)
        print(f"  [OK] {so_file.name} architectures: {archs}", flush=True)
        if universal2 and not {"x86_64", "arm64"}.issubset(archs):
            raise RuntimeError(f"{so_file.name} missing universal2 slice: {archs}")
        shutil.copy2(so_file, cached_so)
        compiled[mod_name] = so_file
    return compiled


def prepare_universal2_mihomo(out_dir: Path) -> Path | None:
    """Prepare cached Universal2 (arm64 + x86_64) mihomo kernel + geodata so local proxy works out-of-the-box."""
    import gzip
    import urllib.request

    cache_dir = HERE.parent / ".mihomo-mac-cache"
    cache_dir.mkdir(parents=True, exist_ok=True)
    fused_cache = cache_dir / "mihomo-universal2"
    stage_dir = out_dir / "tools_mihomo"
    stage_dir.mkdir(parents=True, exist_ok=True)
    dst_bin = stage_dir / "mihomo"

    if not fused_cache.is_file() or not {"x86_64", "arm64"}.issubset(get_archs(fused_cache)):
        tag = "v1.19.10"
        mirrors = ["", "https://ghfast.top/", "https://gh-proxy.com/"]
        bins = {}
        for arch_key, asset_arch in (("x86_64", "amd64-compatible"), ("arm64", "arm64")):
            raw_url = f"https://github.com/MetaCubeX/mihomo/releases/download/{tag}/mihomo-darwin-{asset_arch}-{tag}.gz"
            arch_p = cache_dir / f"mihomo-{arch_key}"
            if not arch_p.is_file():
                for m in mirrors:
                    try:
                        u = (m + raw_url) if m else raw_url
                        print(f"[Mihomo] Downloading {u} ...")
                        req = urllib.request.Request(u, headers={"User-Agent": "Guardline-Packager"})
                        with urllib.request.urlopen(req, timeout=45) as resp:
                            gz_data = resp.read()
                        arch_p.write_bytes(gzip.decompress(gz_data))
                        os.chmod(arch_p, 0o755)
                        break
                    except Exception as e:
                        print(f"[Mihomo] Mirror failed ({m or 'direct'}): {e}")
            if arch_p.is_file():
                bins[arch_key] = arch_p
        if "x86_64" in bins and "arm64" in bins:
            subprocess.run(["lipo", "-create", str(bins["x86_64"]), str(bins["arm64"]), "-output", str(fused_cache)], check=True)
            os.chmod(fused_cache, 0o755)
            print(f"[Mihomo] Fused Universal2 mihomo kernel: {get_archs(fused_cache)}")
        elif bins:
            only_p = next(iter(bins.values()))
            shutil.copy2(only_p, fused_cache)
            os.chmod(fused_cache, 0o755)

    if fused_cache.is_file():
        shutil.copy2(fused_cache, dst_bin)
        os.chmod(dst_bin, 0o755)
        subprocess.run(["codesign", "--force", "--sign", "-", str(dst_bin)], capture_output=True)
        geo_urls = {
            "geoip.metadb": "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geoip.metadb",
            "GeoSite.dat": "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geosite.dat",
        }
        for gname, gurl in geo_urls.items():
            gp = cache_dir / gname
            if not gp.is_file() or gp.stat().st_size < 4096:
                for m in ("", "https://ghfast.top/", "https://gh-proxy.com/"):
                    try:
                        req = urllib.request.Request((m + gurl) if m else gurl, headers={"User-Agent": "Guardline-Packager"})
                        with urllib.request.urlopen(req, timeout=35) as resp:
                            gp.write_bytes(resp.read())
                        break
                    except Exception:
                        pass
            if gp.is_file() and gp.stat().st_size > 4096:
                shutil.copy2(gp, stage_dir / gname)
        return stage_dir
    return None


def prepare_bundled_mac_engines(out_dir: Path) -> Path:
    """Download & cache Universal2 Mozilla Firefox + Google Chrome for Testing (arm64 + x64) for macOS offline dual-kernel bundle."""
    import json
    import ssl
    import urllib.request

    cache_dir = HERE.parent / ".browser-mac-cache"
    cache_dir.mkdir(parents=True, exist_ok=True)
    stage_dir = out_dir / "bundled_engines"
    stage_dir.mkdir(parents=True, exist_ok=True)
    ctx = ssl.create_default_context()

    def _dl(url: str, dst: Path, label: str):
        print(f"[MacEngines] Downloading {label}: {url} ...", flush=True)
        req = urllib.request.Request(url, headers={"User-Agent": f"Mozilla/5.0 Guardline-MacBuilder/{APP_VERSION}"})
        tmp = dst.with_suffix(dst.suffix + ".part")
        with urllib.request.urlopen(req, timeout=180, context=ctx) as resp, tmp.open("wb") as fp:
            while True:
                chunk = resp.read(524288)
                if not chunk:
                    break
                fp.write(chunk)
        os.replace(tmp, dst)
        print(f"[MacEngines] Ready {dst.name} ({dst.stat().st_size / 1048576:.1f} MB)", flush=True)

    # 0. Prefer pre-staged offline cache in ~/.browser-mac-cache/versions.json (for air-gapped Hyper-V build VM)
    local_meta_p = cache_dir / "versions.json"
    local_meta = {}
    if local_meta_p.is_file():
        try:
            local_meta = json.loads(local_meta_p.read_text(encoding="utf-8"))
        except Exception:
            local_meta = {}

    # 1. Mozilla Firefox Universal2 (arm64 + x86_64 in one official Firefox.app)
    fx_ver = str(local_meta.get("firefox_version") or "").strip()
    if not fx_ver:
        fx_ver_req = urllib.request.Request("https://product-details.mozilla.org/1.0/firefox_versions.json", headers={"User-Agent": "Mozilla/5.0"})
        fx_ver = str(json.loads(urllib.request.urlopen(fx_ver_req, timeout=20, context=ctx).read().decode("utf-8")).get("LATEST_FIREFOX_VERSION") or "136.0").strip()
    fx_zip_cache = cache_dir / f"firefox-mac-u2-{fx_ver}.zip"
    if not fx_zip_cache.is_file() or fx_zip_cache.stat().st_size < 60 * 1048576:
        with tempfile.TemporaryDirectory(prefix="gl_fx_mac_") as tmpd:
            tmp_p = Path(tmpd)
            staged_dmg = cache_dir / f"firefox-{fx_ver}.dmg"
            if staged_dmg.is_file() and staged_dmg.stat().st_size > 60 * 1048576:
                fx_dmg = staged_dmg
                print(f"[MacEngines] Using pre-staged {fx_dmg.name} ({fx_dmg.stat().st_size / 1048576:.1f} MB)", flush=True)
            else:
                fx_dmg = tmp_p / "firefox.dmg"
                _dl("https://download.mozilla.org/?product=firefox-latest-ssl&os=osx&lang=zh-CN", fx_dmg, f"Firefox {fx_ver} Universal2")
            mnt = tmp_p / "mnt"
            mnt.mkdir()
            subprocess.run(["hdiutil", "attach", "-nobrowse", "-readonly", "-mountpoint", str(mnt), str(fx_dmg)], check=True)
            try:
                app_src = mnt / "Firefox.app"
                app_work = tmp_p / "Firefox.app"
                subprocess.run(["ditto", str(app_src), str(app_work)], check=True)
            finally:
                subprocess.run(["hdiutil", "detach", str(mnt), "-force"], capture_output=True)
            dist_d = app_work / "Contents" / "Resources" / "distribution"
            dist_d.mkdir(parents=True, exist_ok=True)
            (dist_d / "policies.json").write_text(json.dumps({
                "policies": {
                    "DisableAppUpdate": True,
                    "DontCheckDefaultBrowser": True,
                    "DisableTelemetry": True,
                    "DisableFirefoxStudies": True,
                    "DisablePocket": True,
                    "OverrideFirstRunPage": "",
                    "OverridePostUpdatePage": "",
                }
            }, indent=2), encoding="utf-8")
            (app_work / "Contents" / "MacOS" / "version.txt").write_text(fx_ver + "\n", encoding="utf-8")
            tmp_z = fx_zip_cache.with_suffix(".zip.part")
            subprocess.run(["ditto", "-c", "-k", "--sequesterRsrc", "--keepParent", str(app_work), str(tmp_z)], check=True)
            os.replace(tmp_z, fx_zip_cache)
            if staged_dmg.is_file():
                staged_dmg.unlink(missing_ok=True)
            print(f"[MacEngines] Packed Universal2 Firefox -> {fx_zip_cache.name} ({fx_zip_cache.stat().st_size / 1048576:.1f} MB)", flush=True)

    # 2. Chrome for Testing (mac-arm64 + mac-x64 so both Apple Silicon and Intel Mac work 100% natively offline)
    cft_ver = str(local_meta.get("cft_version") or "").strip()
    cft_stable = None
    if not cft_ver:
        cft_req = urllib.request.Request(
            "https://googlechromelabs.github.io/chrome-for-testing/last-known-good-versions-with-downloads.json",
            headers={"User-Agent": "Mozilla/5.0"},
        )
        cft_meta = json.loads(urllib.request.urlopen(cft_req, timeout=25, context=ctx).read().decode("utf-8"))
        cft_stable = cft_meta["channels"]["Stable"]
        cft_ver = str(cft_stable["version"]).strip()
    cft_files = {}
    for plat_key, out_name in (("mac-arm64", "cft-mac-arm64.zip"), ("mac-x64", "cft-mac-x64.zip")):
        cached_z = cache_dir / f"cft-{cft_ver}-{plat_key}.zip"
        if not cached_z.is_file() or cached_z.stat().st_size < 80 * 1048576:
            if cft_stable is None:
                cft_req = urllib.request.Request(
                    "https://googlechromelabs.github.io/chrome-for-testing/last-known-good-versions-with-downloads.json",
                    headers={"User-Agent": "Mozilla/5.0"},
                )
                cft_stable = json.loads(urllib.request.urlopen(cft_req, timeout=25, context=ctx).read().decode("utf-8"))["channels"]["Stable"]
            dl_url = next(x["url"] for x in cft_stable["downloads"]["chrome"] if x["platform"] == plat_key)
            _dl(dl_url, cached_z, f"Chrome for Testing {cft_ver} ({plat_key})")
        else:
            print(f"[MacEngines] Cache HIT {cached_z.name} ({cached_z.stat().st_size / 1048576:.1f} MB)", flush=True)
        shutil.copy2(cached_z, stage_dir / out_name)
        cft_files[plat_key] = out_name

    shutil.copy2(fx_zip_cache, stage_dir / "firefox-mac-u2.zip")
    manifest_doc = {
        "firefox": {"version": fx_ver, "zip": "firefox-mac-u2.zip"},
        "fp_chromium": {"version": cft_ver, "arm64_zip": cft_files["mac-arm64"], "x64_zip": cft_files["mac-x64"]},
    }
    cage_zip_cands = [
        HERE.parent / ".cage-mac-cache" / "claude_cage_mac.zip",
        HERE / "vendor" / "engines" / "claude_cage_mac.zip",
    ]
    cage_zip = next((p for p in cage_zip_cands if p.is_file() and p.stat().st_size > 5 * 1048576), None)
    if cage_zip is not None:
        shutil.copy2(cage_zip, stage_dir / "claude_cage_mac.zip")
        manifest_doc["claude_cage"] = {"version": "0.2.8-gl5", "zip": "claude_cage_mac.zip"}
        print(f"[MacEngines] Bundled Universal2 Cage 0.2.8-gl5 -> claude_cage_mac.zip ({cage_zip.stat().st_size / 1048576:.1f} MB)", flush=True)
    else:
        raise FileNotFoundError("Missing Universal2 claude_cage_mac.zip in ~/.cage-mac-cache or vendor/engines!")
    (stage_dir / "manifest.json").write_text(json.dumps(manifest_doc, indent=2), encoding="utf-8")
    return stage_dir


def main():
    if sys.platform != "darwin":
        raise SystemExit("Must be executed on macOS!")

    patch_pywebview_cocoa()
    universal2 = ensure_universal2_site_packages()
    arch_tag = "Universal2" if universal2 else platform.machine()
    dmg_name = f"Guardline-Status-macOS-v{APP_VERSION}-{arch_tag}.dmg"
    mihomo_src = HERE / "mihomo_core.py"
    if not mihomo_src.is_file():
        mihomo_src = HERE.parent / "mihomo-core" / "mihomo_core.py"
    if not mihomo_src.is_file():
        raise FileNotFoundError(f"缺少本机代理模块 {mihomo_src}，请从完整仓库构建")

    build_dir = Path(tempfile.mkdtemp(prefix="rp_mac_u2_"))
    try:
        ui_dat = build_dir / "ui.dat"
        encrypt_ui_html(HERE / "ui.html", ui_dat)
        ct_ui_dat = build_dir / "ct_ui.dat"
        has_ct_ui = False
        if (HERE / "claude_tools" / "ui.html").is_file():
            encrypt_ui_html(HERE / "claude_tools" / "ui.html", ct_ui_dat)
            has_ct_ui = True
        iso_dat = build_dir / "iso_start.dat"
        has_iso_dat = False
        if (HERE / "isolation_browser_start.html").is_file():
            encrypt_ui_html(HERE / "isolation_browser_start.html", iso_dat)
            has_iso_dat = True
        adm_dat = build_dir / "admin_key.dat"
        has_adm = prepare_admin_key_dat(adm_dat)
        cap_dat = build_dir / "rpc_capsule.dat"
        has_cap = prepare_rpc_capsule_dat(cap_dat)
        portal_dat = build_dir / "portal_capsule.dat"
        has_portal = prepare_portal_capsule(portal_dat)
        mihomo_stage = prepare_universal2_mihomo(build_dir)
        mac_engines_stage = prepare_bundled_mac_engines(build_dir)
        print(f"[Assets] ui.dat=OK | ct_ui.dat={has_ct_ui} | iso_start.dat={has_iso_dat} | admin_key.dat={has_adm} | rpc_capsule.dat={has_cap} | mihomo={mihomo_stage is not None} | dual_engines=OK")
        icns_p = make_icns(HERE / "icon_mac.png" if (HERE / "icon_mac.png").is_file() else HERE / "icon.png", build_dir / "icon.icns")

        native_sos = compile_native_macos_so(
            build_dir,
            [
                ("router_panel", HERE / "router_panel.py"),
                ("local_monitor", HERE / "local_monitor.py"),
                ("audit_client", HERE / "audit_client.py"),
                ("isolation_data", HERE / "isolation_data.py"),
                ("isolation_hub", HERE / "isolation_hub.py"),
                ("claude_tools_mac", HERE / "claude_tools_mac.py"),
                ("claude_tools_bridge", HERE / "claude_tools_bridge.py"),
                ("guardline_vm", HERE / "guardline_vm.py"),
                ("guardline_vm_common", HERE / "guardline_vm_common.py"),
                ("guardline_vm_theme", HERE / "guardline_vm_theme.py"),
                ("guardline_vm_net", HERE / "guardline_vm_net.py"),
                ("guardline_vm_host", HERE / "guardline_vm_host.py"),
                ("guardline_vm_clip", HERE / "guardline_vm_clip.py"),
                ("guardline_vm_float", HERE / "guardline_vm_float.py"),
                ("guardline_vm_view", HERE / "guardline_vm_view.py"),
                ("guardline_vm_skin", HERE / "guardline_vm_skin.py"),
                ("repair_sys", HERE / "repair_sys.py"),
                ("repair_center", HERE / "repair_center.py"),
                ("net_portal", HERE / "net_portal.py"),
                ("net_portal_dev", HERE / "net_portal_dev.py"),
                ("guardline_vm_ctl", HERE / "guardline_vm_ctl.py"),
                ("float_hud", HERE / "float_hud.py"),
                ("mihomo_core", mihomo_src),
            ],
            universal2=universal2,
        )
        entry_py = build_dir / "rp_entry.py"
        entry_py.write_text("import router_panel\nrouter_panel.entry()\n", encoding="utf-8")

        spec_dir = build_dir / "spec"
        dist_dir = build_dir / "dist"
        work_dir = build_dir / "work"
        spec_dir.mkdir(parents=True, exist_ok=True)

        ca_bundle = build_dir / "cacert.pem"
        has_ca = False
        try:
            import certifi
            if Path(certifi.where()).is_file():
                shutil.copy2(certifi.where(), ca_bundle)
                has_ca = True
        except Exception:
            pass
        if not has_ca and Path("/etc/ssl/cert.pem").is_file():
            shutil.copy2("/etc/ssl/cert.pem", ca_bundle)
            has_ca = True
        datas = [
            f"{ui_dat}:.",
            *([f"{ct_ui_dat}:."] if has_ct_ui else []),
            *([f"{iso_dat}:."] if has_iso_dat else []),
            *([f"{adm_dat}:."] if has_adm else []),
            *([f"{cap_dat}:."] if has_cap else []),
            *([f"{portal_dat}:."] if has_portal else []),
            *([f"{ca_bundle}:."] if has_ca else []),
            f"{HERE / 'icon.png'}:.",
            f"{HERE / 'InterVariable-Latin.woff2'}:.",
            f"{HERE / 'JetBrainsMono-Latin.woff2'}:.",
            f"{HERE / 'JetBrainsMono-Medium.woff2'}:.",
            f"{HERE.parent / 'THIRD-PARTY-NOTICES.md'}:.",
            f"{HERE / 'mihomo-LICENSE.txt'}:.",
            f"{HERE.parent / 'licenses'}:licenses",
        ]
        if (HERE / "claude_tools" / "icon-256.png").is_file():
            datas.append(f"{HERE / 'claude_tools' / 'icon-256.png'}:claude_tools")
        if (HERE / "claude_tools" / "app.ico").is_file():
            datas.append(f"{HERE / 'claude_tools' / 'app.ico'}:claude_tools")
        if (HERE / "claude_tools" / "fonts" / "zcool-kuaile.woff2").is_file():
            datas.append(f"{HERE / 'claude_tools' / 'fonts' / 'zcool-kuaile.woff2'}:claude_tools/fonts")
        if (HERE / "claude_env_guide.html").is_file():
            datas.append(f"{HERE / 'claude_env_guide.html'}:.")
        if (HERE / "claude_env_extension").is_dir():
            for root, dirs, files in os.walk(HERE / "claude_env_extension"):
                dirs[:] = [d for d in dirs if d != "_metadata" and not d.startswith(".")]
                rel = Path(root).relative_to(HERE).as_posix()
                for fn in files:
                    datas.append(f"{Path(root) / fn}:{rel}")
        if mihomo_stage is not None:
            for mp in mihomo_stage.iterdir():
                if mp.is_file():
                    datas.append(f"{mp}:tools/mihomo")
        cmd_spec = [
            sys.executable, "-m", "PyInstaller.utils.cliutils.makespec",
            "--windowed", "--onedir",
            "--name", APP_NAME,
            "--osx-bundle-identifier", "com.guardline.status",
            "--specpath", str(spec_dir),
            "--paths", str(mihomo_src.parent),
        ]
        # python.org 的 macOS 发行版可能放在非默认目录。显式收集 _ssl 和
        # _hashlib 依赖的库，避免 PyInstaller 只去 /Library/Frameworks 里找。
        ssl_libs = [Path(sys.base_prefix) / "lib" / name
                    for name in ("libssl.3.dylib", "libcrypto.3.dylib")]
        for lib in ssl_libs:
            if lib.is_file():
                cmd_spec += ["--add-binary", f"{lib}:."]
        if universal2:
            cmd_spec += ["--target-arch", "universal2"]
        if icns_p:
            cmd_spec += ["--icon", str(icns_p)]
        for d in datas:
            cmd_spec += ["--add-data", d]
        for ex in EXCLUDES:
            cmd_spec += ["--exclude-module", ex]
        for cm_pkg in ("paramiko", "cryptography", "pywebview"):
            try:
                im.distribution(cm_pkg)
                cmd_spec += ["--copy-metadata", cm_pkg]
            except Exception:
                pass
        for hi in (
            "webview", "paramiko", "yaml", "sqlite3", "gzip", "tarfile", "zipfile", "csv",
            "http.cookiejar", "uuid", "guardline_vm", "guardline_vm_common", "guardline_vm_theme", "guardline_vm_net", "guardline_vm_host", "guardline_vm_view", "guardline_vm_clip", "guardline_vm_float", "guardline_vm_skin", "guardline_vm_ctl", "float_hud", "repair_sys", "repair_center", "net_portal", "net_portal_dev", "plistlib", "http.client", "zoneinfo",
            "AppKit", "Foundation", "WebKit", "PyObjCTools.AppHelper",
            "cryptography.hazmat.primitives.ciphers",
            "cryptography.hazmat.primitives.ciphers.aead",
            "cryptography.hazmat.primitives.kdf.pbkdf2",
            "cryptography.hazmat.primitives.padding",
            "cryptography.hazmat.primitives.asymmetric.ed25519",
        ):
            cmd_spec += ["--hidden-import", hi]
        cmd_spec.append(str(HERE / "router_panel.py"))
        subprocess.run(cmd_spec, cwd=str(HERE), check=True)

        spec_file = spec_dir / f"{APP_NAME}.spec"
        spec_txt = spec_file.read_text(encoding="utf-8")
        filter_lines = [
            f"_NATIVE_MODS = {repr(set(native_sos.keys()))}",
            "a.pure = [_m for _m in a.pure if _m[0] not in _NATIVE_MODS]",
        ]
        for _m, so_p in sorted(native_sos.items()):
            filter_lines.append(f"a.binaries.append(({so_p.name!r}, {str(so_p)!r}, 'EXTENSION'))")
        filter_lines += [
            "a.scripts = [",
            f"    ('rp_entry', {str(entry_py)!r}, 'PYSOURCE') if _s[0] == 'router_panel' else _s",
            "    for _s in a.scripts",
            "]",
            "pyz = PYZ(a.pure)",
        ]
        spec_file.write_text(spec_txt.replace("pyz = PYZ(a.pure)", "\n".join(filter_lines), 1), encoding="utf-8")

        subprocess.run(
            [
                sys.executable, "-m", "PyInstaller",
                "--noconfirm", "--clean",
                "--distpath", str(dist_dir),
                "--workpath", str(work_dir),
                str(spec_file),
            ],
            cwd=str(HERE),
            check=True,
        )

        app_bundle = dist_dir / f"{APP_NAME}.app"
        info_plist = app_bundle / "Contents" / "Info.plist"
        if info_plist.is_file():
            import plistlib
            pl = plistlib.loads(info_plist.read_bytes())
            pl["CFBundleShortVersionString"] = APP_VERSION
            pl["CFBundleVersion"] = APP_VERSION
            # 公共 Wi‑Fi 的认证页几乎都是 http；不声明的话，系统会拦下认证窗口里的网页
            pl["NSAppTransportSecurity"] = {"NSAllowsArbitraryLoads": True, "NSAllowsLocalNetworking": True}
            pl.setdefault("NSLocalNetworkUsageDescription", "用于连接局域网内的 Guardline 设备。")
            info_plist.write_bytes(plistlib.dumps(pl))
        main_bin = app_bundle / "Contents" / "MacOS" / APP_NAME
        print(f"[VERIFY] Main executable archs: {get_archs(main_bin)}")
        frameworks = app_bundle / "Contents" / "Frameworks"
        for lib in ssl_libs:
            if lib.is_file() and not (frameworks / lib.name).is_file():
                raise RuntimeError(f"安装包缺少 {lib.name}")
        if universal2:
            for item in (main_bin, *frameworks.rglob("*.so"), *frameworks.rglob("*.dylib")):
                if not {"x86_64", "arm64"}.issubset(get_archs(item)):
                    raise RuntimeError(f"缺少 Universal2 架构：{item.name}")

        if mac_engines_stage and mac_engines_stage.is_dir():
            dst_be = app_bundle / "Contents" / "Resources" / "bundled_engines"
            dst_be.mkdir(parents=True, exist_ok=True)
            for ep in list(mac_engines_stage.iterdir()):
                if ep.is_file():
                    os.replace(ep, dst_be / ep.name)

        subprocess.run(["xattr", "-cr", str(app_bundle)], check=False)
        subprocess.run(["codesign", "--force", "--deep", "--sign", "-", str(app_bundle)], check=True)
        subprocess.run(["codesign", "--verify", "--deep", "--strict", "--all-architectures",
                        str(app_bundle)], check=True)

        dmg_stage = build_dir / "dmg_stage"
        dmg_stage.mkdir(parents=True, exist_ok=True)
        shutil.move(str(app_bundle), str(dmg_stage / f"{APP_NAME}.app"))
        os.symlink("/Applications", dmg_stage / "Applications")
        (dmg_stage / "首次打开说明.txt").write_text(
            "【Guardline Status 苹果 Mac 安装与首次打开说明】\n\n"
            "1. 将左侧『Guardline Status』图标拖入右侧『Applications (应用程序)』文件夹。\n"
            f"2. 版本 v{APP_VERSION}，架构 {arch_tag}。此安装包采用本地签名，未经 Apple 公证。\n"
            "3. 若 macOS 无法验证开发者，请先核对下载来源和发布页上的 SHA-256。\n"
            "   确认可信后，可到『系统设置 → 隐私与安全性』中为 Guardline Status 选择『仍要打开』。\n"
            "   如果文件损坏或校验值不符，请停止安装，重新下载。\n",
            encoding="utf-8",
        )

        out_dmg = HERE / dmg_name
        out_dmg.unlink(missing_ok=True)
        subprocess.run(
            [
                "hdiutil", "create",
                "-volname", APP_NAME,
                "-srcfolder", str(dmg_stage),
                "-ov", "-format", "UDZO",
                str(out_dmg),
            ],
            check=True,
        )
        print(f"\n[DONE] Built {out_dmg} ({out_dmg.stat().st_size / 1048576:.2f} MB | Arch: {arch_tag})")
    finally:
        shutil.rmtree(build_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
