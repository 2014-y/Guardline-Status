# -*- coding: utf-8 -*-
"""使用 Cython + Zig 原生编译核心模块为 x86_64 机器码 (.pyd)，加密界面资源为 ui.dat，
再经 PyInstaller 打包生成独立版 RouterPanel.exe 与单文件安装器「Guardline Status-安装包.exe」。"""
import hashlib
import hmac
import os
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
# 内置 mihomo 代理内核：共享模块 mihomo_core.py + panel.html，以及预下载的 mihomo.exe
MIHOMO_CORE_DIR = HERE.parent / "mihomo-core"
MIHOMO_EXE = HERE.parent / "tools" / "mihomo" / "mihomo.exe"

EXCLUDES = [
    "numpy", "PIL", "tornado", "psutil", "matplotlib",
    "scipy", "pandas", "pytest", "tkinter", "pygments",
]


def _find_zig_exe() -> str:
    env_z = os.environ.get("ZIG_EXE", "").strip()
    if env_z and Path(env_z).is_file():
        return env_z
    for cand in (
        Path(sys.executable).resolve().parent / "Lib" / "site-packages" / "ziglang" / "zig.exe",
        HERE.parent / "tools" / "zig" / "zig.exe",
    ):
        if cand.is_file():
            return str(cand)
    w = shutil.which("zig")
    if w:
        return w
    raise FileNotFoundError("未找到便携版 Zig 编译器 (zig.exe)")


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


def copy_private_asset(name: str, dst_dat: Path) -> bool:
    """部署者自备的私有文件（不随源码提供）：项目目录中存在时一并打包，没有则跳过。"""
    src = HERE / name
    if not src.is_file():
        return False
    shutil.copy2(src, dst_dat)
    return True


def compile_native_pyds(build_dir: Path, modules: list[tuple[str, Path]]) -> dict[str, Path]:
    zig = _find_zig_exe()
    py_inc = sysconfig.get_path("include")
    py_base = Path(py_inc).parent
    py_ver = f"{sys.version_info.major}{sys.version_info.minor}"
    py_lib = py_base / "libs" / f"python{py_ver}.lib"
    ext_suf = sysconfig.get_config_var("EXT_SUFFIX") or f".cp{py_ver}-win_amd64.pyd"
    if not py_lib.is_file():
        raise FileNotFoundError(f"缺少 Python 链接库：{py_lib}")

    cache_dir = HERE / ".native_pyd_cache"
    cache_dir.mkdir(parents=True, exist_ok=True)
    out_dir = build_dir / "native_pyds"
    out_dir.mkdir(parents=True, exist_ok=True)
    compiled: dict[str, Path] = {}
    for mod_name, py_path in modules:
        if not py_path.is_file():
            continue
        pyd_name = f"{mod_name}{ext_suf}"
        pyd_file = out_dir / pyd_name
        cached_pyd = cache_dir / pyd_name
        cached_sha = cache_dir / f"{mod_name}.sha256"
        src_sha = hashlib.sha256(py_path.read_bytes()).hexdigest()
        if cached_pyd.is_file() and cached_sha.is_file() and cached_sha.read_text("ascii").strip() == src_sha:
            print(f"[Native] Reusing cached {pyd_name}")
            shutil.copy2(cached_pyd, pyd_file)
            compiled[mod_name] = pyd_file
            continue
        c_file = out_dir / f"{mod_name}.c"
        print(f"[Native] Cythonizing {py_path.name} -> {pyd_file.name} ...")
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
                zig, "cc", "-target", "x86_64-windows-gnu",
                "-shared", "-O2", "-s",
                "-Wno-unused-function", "-Wno-deprecated-declarations",
                f"-I{py_inc}",
                str(c_file), str(py_lib),
                "-o", str(pyd_file),
            ],
            check=True,
        )
        c_file.unlink(missing_ok=True)
        shutil.copy2(pyd_file, cached_pyd)
        cached_sha.write_text(src_sha, encoding="ascii")
        compiled[mod_name] = pyd_file
    return compiled


def embed_big_files(exe: Path, files: list[Path]):
    """把大文件（不压缩的 zip）插到 exe 的程序头和 PyInstaller 归档之间：
    引导程序从文件末尾找归档，位置按长度倒推，所以不受影响；安装器直接从 exe 里读，双击即出窗口。"""
    raw = exe.read_bytes()
    pos = raw.rfind(b"MEI\014\013\012\013\016")
    assert pos > 0, "没有找到 PyInstaller 归档标记"
    pkg_start = pos + 88 - int.from_bytes(raw[pos + 8:pos + 12], "big")
    assert 0 < pkg_start < pos
    tmp = exe.with_suffix(".tmp")
    tmp.write_bytes(raw[:pkg_start])
    with zipfile.ZipFile(tmp, "a", compression=zipfile.ZIP_STORED) as zf:
        for p in files:
            zf.write(p, p.name)
    with open(tmp, "ab") as f:
        f.write(raw[pkg_start:])
    os.replace(tmp, exe)


def build_filtered(spec_dir: Path, dist_dir: Path, work_dir: Path, name: str, script: Path, onefile: bool, datas: list[str],
                   extra_args: list[str] | None = None,
                   native_pyds: dict[str, Path] | None = None,
                   entry_override: Path | None = None):
    """先生成 .spec，剔除系统兼容桩并将业务模块替换为原生机器码 .pyd（剥离 PYZ 字节码），再执行 PyInstaller 编译。"""
    cmd_spec = [
        sys.executable, "-m", "PyInstaller.utils.cliutils.makespec",
        "--noconsole",
        "--onefile" if onefile else "--onedir",
        "--name", name,
        "--icon", str(HERE / "icon.ico"),
        "--specpath", str(spec_dir),
    ]
    for d in datas:
        cmd_spec += ["--add-data", d]
    for ex in EXCLUDES:
        cmd_spec += ["--exclude-module", ex]
    cmd_spec += extra_args or []
    cmd_spec.append(str(script))
    print(">>", " ".join(cmd_spec))
    subprocess.run(cmd_spec, cwd=str(HERE), check=True)

    spec_file = spec_dir / f"{name}.spec"
    spec_txt = spec_file.read_text(encoding="utf-8")
    assert "pyz = PYZ(a.pure)" in spec_txt, f"Unexpected spec format in {spec_file}"

    native_lines = [
        "import os as _os",
        "_BAD_PFX = ('api-ms-win-', 'ext-ms-win-')",
        "a.binaries = [",
        "    _b for _b in a.binaries",
        "    if _os.path.basename(_b[0]).lower() != 'ucrtbase.dll'",
        "    and not _os.path.basename(_b[0]).lower().startswith(_BAD_PFX)",
        "]",
    ]
    if native_pyds:
        mod_set_repr = repr(set(native_pyds.keys()))
        native_lines += [
            f"_NATIVE_MODS = {mod_set_repr}",
            "a.pure = [_m for _m in a.pure if _m[0] not in _NATIVE_MODS]",
        ]
        for mname, pyd_p in sorted(native_pyds.items()):
            native_lines.append(f"a.binaries.append(({pyd_p.name!r}, {str(pyd_p)!r}, 'EXTENSION'))")
    if entry_override is not None:
        native_lines += [
            "a.scripts = [",
            f"    ('rp_entry', {str(entry_override)!r}, 'PYSOURCE') if _s[0] == {script.stem!r} else _s",
            "    for _s in a.scripts",
            "]",
        ]
    native_lines.append("pyz = PYZ(a.pure)")
    filter_block = "\n".join(native_lines)
    spec_file.write_text(spec_txt.replace("pyz = PYZ(a.pure)", filter_block, 1), encoding="utf-8")

    cmd_build = [
        sys.executable, "-m", "PyInstaller",
        "--noconfirm", "--clean",
        "--distpath", str(dist_dir),
        "--workpath", str(work_dir),
        str(spec_file),
    ]
    print(">>", " ".join(cmd_build))
    subprocess.run(cmd_build, cwd=str(HERE), check=True)


def main():
    BUILD = Path(tempfile.mkdtemp(prefix="rp_pyinst_"))
    try:
        _build_in(BUILD)
    finally:
        shutil.rmtree(BUILD, ignore_errors=True)


def _build_in(BUILD: Path):
    dist_app = BUILD / "dist_app"
    work_app = BUILD / "work_app"
    spec_dir = BUILD / "spec"
    spec_dir.mkdir(parents=True, exist_ok=True)

    # 0. 编译内嵌版多账号工作区后台宿主 WorkspaceHost.exe 与零弹窗 AI 时区启动器 GuardlineAiLauncher.exe
    from claude_tools.build_host import build_claude_host
    claude_host_exe = build_claude_host(HERE / "WorkspaceHost.exe")
    zig_bin = _find_zig_exe()
    ai_launcher_exe = HERE / "GuardlineAiLauncher.exe"
    tz_hook_dll = HERE / "GuardlineTzHook.dll"
    subprocess.run(
        [
            zig_bin, "cc", "-target", "x86_64-windows-gnu", "-O2", "-s", "-municode",
            "-Wl,--subsystem,windows", str(HERE / "ai_launcher.c"),
            "-luser32", "-lshell32", "-o", str(ai_launcher_exe),
        ],
        check=True,
    )
    subprocess.run(
        [
            zig_bin, "cc", "-target", "x86_64-windows-gnu", "-shared", "-O2", "-s",
            str(HERE / "tz_hook.c"), "-ladvapi32", "-lshell32", "-o", str(tz_hook_dll),
        ],
        check=True,
    )
    subprocess.run(
        [
            zig_bin, "cc", "-target", "x86_64-windows-gnu", "-shared", "-O2", "-s",
            str(HERE / "rp_drag.c"), "-luser32", "-o", str(HERE / "rp_drag.dll"),
        ],
        check=True,
    )

    # 0.5 加密界面模板 ui.html -> ui.dat，并将核心 Python 模块编译为原生 x64 .pyd 机器码
    for f in (MIHOMO_CORE_DIR / "mihomo_core.py", MIHOMO_CORE_DIR / "panel.html", MIHOMO_EXE, claude_host_exe):
        if not f.is_file():
            raise FileNotFoundError(f"缺少内置组件：{f}")

    # 界面内容（连同图标和字体）太大时 WebView2 会显示空白窗口：超过安全线直接不让打包
    ui_total = len((HERE / "ui.html").read_bytes()) + sum(
        (HERE / f).stat().st_size * 4 // 3
        for f in ("icon.png", "InterVariable-Latin.woff2", "JetBrainsMono-Latin.woff2", "JetBrainsMono-Medium.woff2")
    )
    assert ui_total < 1_400_000, f"界面内容太大（{ui_total} 字节），WebView2 会白屏"

    ui_dat = BUILD / "ui.dat"
    encrypt_ui_html(HERE / "ui.html", ui_dat)
    admin_key_dat = BUILD / "admin_key.dat"
    has_adm_dat = copy_private_asset(".admin_key.dat", admin_key_dat)
    rpc_cap_dat = BUILD / "rpc_capsule.dat"
    has_rpc_cap = copy_private_asset(".rpc_capsule.dat", rpc_cap_dat)
    portal_dat = BUILD / "portal_capsule.dat"
    has_portal = copy_private_asset(".portal_capsule.dat", portal_dat)
    import certifi                                      # 根证书：新装的 Windows 缺很多，见 local_monitor.bundle_ca
    ca_pem = BUILD / "cacert.pem"
    shutil.copy2(certifi.where(), ca_pem)

    native_pyds = compile_native_pyds(
        BUILD,
        [
            ("router_panel", HERE / "router_panel.py"),
            ("audit_client", HERE / "audit_client.py"),
            ("local_monitor", HERE / "local_monitor.py"),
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
            ("guardline_vm_ctl", HERE / "guardline_vm_ctl.py"),
            ("float_hud", HERE / "float_hud.py"),
            ("webview_guard", HERE / "webview_guard.py"),
            ("repair_sys", HERE / "repair_sys.py"),
            ("repair_center", HERE / "repair_center.py"),
            ("net_portal", HERE / "net_portal.py"),
            ("net_portal_dev", HERE / "net_portal_dev.py"),
            ("isolation_hub", HERE / "isolation_hub.py"),
            ("isolation_data", HERE / "isolation_data.py"),
            ("mihomo_core", MIHOMO_CORE_DIR / "mihomo_core.py"),
        ],
    )
    entry_py = BUILD / "rp_entry.py"
    entry_py.write_text("import router_panel\nrouter_panel.entry()\n", encoding="utf-8")

    # 1. 编译主程序 RouterPanel.exe（--onedir 保证安装后秒开 0.3s 启动）
    build_filtered(
        spec_dir=spec_dir,
        dist_dir=dist_app,
        work_dir=work_app,
        name="RouterPanel",
        script=HERE / "router_panel.py",
        onefile=False,
        datas=[
            f"{ui_dat};.",
            *([f"{admin_key_dat};."] if has_adm_dat else []),
            *([f"{rpc_cap_dat};."] if has_rpc_cap else []),
            *([f"{portal_dat};."] if has_portal else []),
            f"{ca_pem};.",
            f"{HERE / 'isolation_browser_start.html'};.",
            f"{HERE / 'claude_env_guide.html'};.",
            *[
                f"{Path(r) / fn};{Path(r).relative_to(HERE).as_posix()}"
                for r, ds, fs in os.walk(HERE / "claude_env_extension")
                if not ds.__setitem__(slice(None), [d for d in ds if d != "_metadata" and not d.startswith(".")])
                for fn in fs
            ],
            f"{HERE / 'WorkspaceHost.exe'};.",
            f"{HERE / 'GuardlineAiLauncher.exe'};.",
            f"{HERE / 'GuardlineTzHook.dll'};.",
            f"{HERE / 'claude_tools' / 'fonts' / 'OFL.txt'};claude_tools/fonts",
            f"{HERE / 'icon.ico'};.",
            f"{HERE / 'rp_drag.dll'};.",   # 窗口拖动原生循环（不占 GIL，后台忙也跟手）
            f"{HERE / 'icon.png'};.",
            f"{HERE / 'InterVariable-Latin.woff2'};.",
            f"{HERE / 'JetBrainsMono-Latin.woff2'};.",
            f"{HERE / 'JetBrainsMono-Medium.woff2'};.",
            f"{MIHOMO_CORE_DIR / 'panel.html'};.",
            f"{MIHOMO_EXE};mihomo",
            f"{HERE / 'mihomo-LICENSE.txt'};.",
            f"{HERE.parent / 'THIRD-PARTY-NOTICES.md'};.",
            f"{HERE.parent / 'licenses'};licenses",
        ],
        extra_args=[
            "--paths", str(MIHOMO_CORE_DIR),
            "--copy-metadata", "paramiko",
            "--copy-metadata", "cryptography",
            "--copy-metadata", "pywebview",
            "--hidden-import", "audit_client",
            "--hidden-import", "mihomo_core",
            "--hidden-import", "guardline_vm",
            "--hidden-import", "guardline_vm_common",
            "--hidden-import", "guardline_vm_theme",
            "--hidden-import", "guardline_vm_net",
            "--hidden-import", "guardline_vm_host",
            "--hidden-import", "guardline_vm_clip",
            "--hidden-import", "guardline_vm_float",
            "--hidden-import", "guardline_vm_view",
            "--hidden-import", "guardline_vm_skin",
            "--hidden-import", "guardline_vm_ctl",
            "--hidden-import", "float_hud",
            "--hidden-import", "webview_guard",
            "--hidden-import", "repair_sys",
            "--hidden-import", "repair_center",
            "--hidden-import", "net_portal",
            "--hidden-import", "net_portal_dev",
            "--hidden-import", "plistlib",
            "--hidden-import", "http.client",
            "--hidden-import", "http.cookiejar",
            "--hidden-import", "uuid",
            "--hidden-import", "yaml",
            "--hidden-import", "cryptography.hazmat.primitives.asymmetric.ed25519",
            "--hidden-import", "cryptography.hazmat.primitives.padding",
        ],
        native_pyds=native_pyds,
        entry_override=entry_py,
    )

    app_bundle = dist_app / "RouterPanel"
    # 构建后强校验：确保无明文 ui.html，且 6 个核心模块均以原生 .pyd 存在、未残留于 PYZ
    assert not (app_bundle / "_internal" / "ui.html").exists(), "明文 ui.html 不应打入发布包!"
    assert (app_bundle / "_internal" / "ui.dat").is_file(), "缺少加密界面资源 ui.dat!"
    for mname in native_pyds:
        assert list((app_bundle / "_internal").glob(f"{mname}*.pyd")), f"缺少原生编译模块 {mname}.pyd!"
    payload_zip = BUILD / "payload.zip"
    print("Compressing payload.zip ...")
    with zipfile.ZipFile(payload_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for f in app_bundle.rglob("*"):
            if f.is_file():
                zf.write(f, f.relative_to(app_bundle))

    # 2. 编译单文件图形安装器「Guardline Status-安装包.exe」
    bundled_eng_dir = HERE / "vendor" / "engines"
    for req_eng in ("fp_chromium_win64.zip", "firefox_win64.zip", "claude_cage_win64.zip", "manifest.json"):
        if not (bundled_eng_dir / req_eng).is_file():
            raise FileNotFoundError(f"缺少内置离线引擎包：{bundled_eng_dir / req_eng}")
    dist_inst = BUILD / "dist_inst"
    work_inst = BUILD / "work_inst"
    build_filtered(
        spec_dir=spec_dir,
        dist_dir=dist_inst,
        work_dir=work_inst,
        name="Guardline Status-安装包",
        script=HERE / "installer_main.py",
        onefile=True,
        datas=[
            f"{bundled_eng_dir / 'manifest.json'};bundled_engines",
            f"{HERE / 'installer_ui.html'};.",
            f"{HERE / 'rp_drag.dll'};.",   # 安装向导窗口拖动也用原生循环（锚点跟随，后台忙也跟手）
            # 大文件不走这里（会拖慢启动），见下方 embed_big_files；微软 WebView2 离线安装包（官方签名）：目标电脑没有 WebView2 时由安装向导静默安装，装上即用、无需联网
            f"{HERE / 'icon.ico'};.",
            f"{HERE / 'icon.png'};.",
            f"{HERE / 'InterVariable-Latin.woff2'};.",
            f"{HERE / 'JetBrainsMono-Latin.woff2'};.",
        ],
    )

    installer_exe = dist_inst / "Guardline Status-安装包.exe"
    embed_big_files(installer_exe, [
        payload_zip,
        bundled_eng_dir / "fp_chromium_win64.zip",
        bundled_eng_dir / "firefox_win64.zip",
        bundled_eng_dir / "claude_cage_win64.zip",
        HERE / "vendor" / "webview2" / "MicrosoftEdgeWebView2RuntimeInstallerX64.exe",
    ])
    out_installer = HERE / "Guardline Status-安装包.exe"
    shutil.copy2(installer_exe, out_installer)
    print(f"SUCCESS: {out_installer} ({out_installer.stat().st_size / 1048576:.1f} MB)")


if __name__ == "__main__":
    main()
