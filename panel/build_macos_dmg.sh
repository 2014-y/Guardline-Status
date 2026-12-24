#!/bin/bash
# Guardline Status macOS 一键原生编译 + DMG 打包脚本
# 用法：将 router-panel 目录拷到任意 Mac 电脑，终端运行：bash build_macos_dmg.sh
set -euo pipefail
export COPYFILE_DISABLE=1

HERE="$(cd "$(dirname "$0")" && pwd)"
cd "$HERE"

if [ "$(uname -s)" != "Darwin" ]; then
    echo "请在苹果 macOS 电脑（或 GitHub Actions macos-latest）中运行此脚本。"
    exit 1
fi

PY_BIN="${PYTHON_BIN:-python3}"
if ! command -v "$PY_BIN" >/dev/null 2>&1; then
    echo "未检测到 python3，请先执行 xcode-select --install 或从 python.org 安装 Python 3.11+。"
    exit 1
fi

VENV_DIR="$HERE/.venv-mac"
if [ ! -x "$VENV_DIR/bin/python" ]; then
    echo "[1/3] 创建独立虚拟环境 .venv-mac ..."
    "$PY_BIN" -m venv "$VENV_DIR"
fi

echo "[2/3] 安装/核对打包依赖 (pywebview / paramiko / cryptography / cython / pyinstaller) ..."
"$VENV_DIR/bin/python" -m pip install --upgrade pip wheel >/dev/null
"$VENV_DIR/bin/python" -m pip install "pywebview>=5.0" paramiko pyyaml cryptography cython pyinstaller

echo "[3/3] 编译 Cython 原生扩展、加密 UI 与管理员密钥仓并打包 DMG ..."
"$VENV_DIR/bin/python" "$HERE/build_macos.py"

ls -lh "$HERE"/Guardline\ Status-macOS-*.dmg
echo "🎉 打包完成！可直接将生成的 .dmg 发给客户或自己安装使用。"
