"""macOS 一次迁移，后续覆盖安装沿用已核验的本机组件。"""
from __future__ import annotations

import hashlib
import importlib.util
import os
from pathlib import Path
import stat
import sys
import tempfile
from types import SimpleNamespace


MODULES = ("router_panel", "audit_client", "net_portal_dev")
FILES = tuple(name + ".cpython-312-darwin.so" for name in MODULES) + (
    "admin_key.dat", "rpc_capsule.dat", "portal_capsule.dat",
)
# 仅接受已发布的 macOS v3.4.8 原版整组文件。校验基准不从用户配置或下载地址读取。
TRUSTED_DIGEST = "25f7faaf7e928eef6da1be953c1d83b1b3733b406161d4c5051c18e0c26fb3e9"


class DeploymentError(RuntimeError):
    pass


def _root() -> Path:
    return Path.home() / "Library/Application Support/Guardline Status/Deployment-v1"


def _verify(files: dict[str, bytes]) -> None:
    digest = hashlib.sha256()
    for name in FILES:
        digest.update(hashlib.sha256(files[name]).digest())
    if digest.hexdigest() != TRUSTED_DIGEST:
        raise DeploymentError("专用组件不完整或版本不匹配")


def _verified_files(root: Path) -> dict[str, bytes]:
    files = {}
    try:
        info = root.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid()
                or info.st_mode & 0o077 or root.parent.is_symlink()):
            raise DeploymentError("专用组件目录权限异常")
        for name in FILES:
            fd = os.open(root / name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as fp:
                info = os.fstat(fp.fileno())
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                        or info.st_mode & 0o077 or info.st_nlink != 1 or info.st_size > 16 * 1024**2):
                    raise DeploymentError("专用组件类型或权限异常")
                files[name] = fp.read(16 * 1024**2 + 1)
    except OSError as exc:
        raise DeploymentError("无法读取专用组件") from exc
    _verify(files)
    return files


def _load_native(name: str, path: Path):
    spec = importlib.util.spec_from_file_location("guardline_deployment." + name, path)
    if spec is None or spec.loader is None:
        raise DeploymentError("本机不支持此专用组件")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def load_deployment():
    """在初始化账号之前调用。普通安装没有该目录，继续使用包内实现。"""
    root = _root()
    try:
        root.lstat()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise DeploymentError("无法访问本机专用组件") from exc
    files = _verified_files(root)
    if sys.implementation.cache_tag != "cpython-312":
        raise DeploymentError("专用组件需要兼容的 Python 3.12 运行库")
    try:
        # 仅加载刚刚校验过的字节，不修改 sys.path，不从可写目录搜索其他模块。
        modules = {}
        with tempfile.TemporaryDirectory(prefix="guardline-components-") as tmp:
            for name, filename in zip(MODULES, FILES):
                path = Path(tmp) / filename
                path.write_bytes(files[filename])
                modules[name] = _load_native(name, path)
        panel = modules["router_panel"]
        panel.HERE = root
        if (panel._embedded_admin_key_file() != root / "admin_key.dat"
                or panel._embedded_rpc_capsule_file() != root / "rpc_capsule.dat"):
            raise DeploymentError("专用组件未能定位原始资源")
        return SimpleNamespace(root=root, **modules)
    except Exception as exc:
        raise DeploymentError("本机专用组件加载失败") from exc


def migrate_from_app(app: Path) -> Path:
    """仅供首次迁移使用。验证旧安装包后一次性写入，不替换已有部署。"""
    root = _root()
    if root.exists() or root.is_symlink():
        _verified_files(root)
        return root
    fw = app / "Contents/Frameworks"
    resources = app / "Contents/Resources"
    files = {}
    for name in FILES:
        src = (fw if name.endswith(".so") else resources) / name
        if name == FILES[0] and (fw / "guardline_deployment" / name).is_file():
            src = fw / "guardline_deployment" / name
        if not src.is_file() or src.is_symlink() or src.stat().st_size > 16 * 1024**2:
            raise DeploymentError("旧安装中没有完整的专用组件")
        files[name] = src.read_bytes()
    _verify(files)
    root.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if root.parent.is_symlink():
        raise DeploymentError("专用组件父目录不可使用链接")
    with tempfile.TemporaryDirectory(dir=root.parent) as tmp:
        stage = Path(tmp) / root.name
        stage.mkdir(mode=0o700)
        for name, content in files.items():
            with (stage / name).open("xb") as fp:
                os.fchmod(fp.fileno(), 0o600)
                fp.write(content)
        _verified_files(stage)
        stage.rename(root)
    return root


if __name__ == "__main__":
    if sys.platform != "darwin":
        raise SystemExit("仅支持 macOS")
    try:
        migrate_from_app(Path("/Applications/Guardline Status.app"))
    except (OSError, DeploymentError):
        raise SystemExit("无法迁移专用组件，请保留原安装并检查版本及目录权限。")
    print("本机专用组件已核验并保留。")
