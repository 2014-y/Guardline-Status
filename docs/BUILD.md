# 从源码运行与编译

[返回首页](../README.md)

## 目录结构

| 目录 | 内容 |
| :--- | :--- |
| `panel/` | 面板主程序：后端（Python）、界面（`ui.html`）、安装向导与打包脚本 |
| `panel/claude_tools/` | 账号与用量组件（C#，由系统自带的 .NET Framework 4 编译器编译） |
| `panel/claude_env_extension/` | 浏览器区域环境插件 |
| `mihomo-core/` | 本机代理的管理模块 |
| `docs/` | 文档与界面截图 |

主要模块：

| 文件 | 作用 |
| :--- | :--- |
| `router_panel.py` | 主程序入口，设备连接、流量统计与出口保护 |
| `local_monitor.py` | 本机网络环境检测 |
| `isolation_hub.py`、`isolation_data.py` | 本机环境与独立浏览器 |
| `guardline_vm*.py` | Guardline 虚拟机的启动、显示、网络与剪贴板 |
| `net_portal.py` | 公共网络的网页认证 |
| `repair_center.py`、`repair_sys.py` | 修复中心：检测、修复、备份与还原 |
| `webview_guard.py` | 界面组件异常后的自动重建 |
| `installer_main.py`、`installer_ui.html` | Windows 安装向导 |

## 从源码运行（Windows）

需要 64 位 Python 3.12。

```powershell
cd panel
python -m pip install -r requirements.txt
python router_panel.py
```

也可以双击 `panel` 目录中的 `启动源码版.bat`。源码版与安装版共用同一份设置，运行前请先退出已安装的面板。

独立浏览器、代理程序与虚拟机引擎不随源码提供；未放入时，对应功能不可用，其余功能不受影响。

公共网络认证的设备端组件源码为 `net_portal_dev.py`。以管理员身份登录设备时，面板可直接安装该组件；以普通账户登录时，需要部署者签名的组件包 `.portal_capsule.dat`，该文件不随源码提供。设备上已安装该组件，或电脑直接连接公共 Wi‑Fi 时，不受影响。

## 编译 Windows 安装包

1. 安装编译工具：

   ```powershell
   python -m pip install cython ziglang certifi
   ```

2. 准备下列组件。体积较大或另有许可条款，因此不随源码提供。已安装 Guardline Status 时，三个引擎可从 `%LOCALAPPDATA%\Programs\RouterPanel\engines` 的同名文件夹取得，将文件夹**内的文件**直接压缩为对应的 zip 即可。

   | 放置位置 | 内容 |
   | :--- | :--- |
   | `tools/mihomo/mihomo.exe` | [mihomo](https://github.com/MetaCubeX/mihomo/releases) 官方构建 |
   | `panel/vendor/engines/fp_chromium_win64.zip` | 独立浏览器（Chromium） |
   | `panel/vendor/engines/firefox_win64.zip` | 独立浏览器（Firefox） |
   | `panel/vendor/engines/claude_cage_win64.zip` | Guardline 虚拟机引擎 |
   | `panel/vendor/engines/manifest.json` | 引擎版本清单，格式见下 |
   | `panel/vendor/webview2/MicrosoftEdgeWebView2RuntimeInstallerX64.exe` | [WebView2 离线安装包](https://developer.microsoft.com/microsoft-edge/webview2/)（x64） |

   ```json
   {
     "fp_chromium": { "version": "148.0.7778.215", "zip": "fp_chromium_win64.zip", "size": 0 },
     "firefox": { "version": "162.0.1", "zip": "firefox_win64.zip", "size": 0 },
     "claude_cage": { "version": "0.2.8-gl5", "zip": "claude_cage_win64.zip", "size": 0 },
     "built_at": 0
   }
   ```

   `size` 填写对应 zip 的字节数，`built_at` 填写当前的 Unix 时间戳。

3. 编译：

   ```powershell
   cd panel
   python build_package.py
   ```

   完成后，`Guardline Status-安装包.exe` 位于 `panel` 目录。

## macOS 专用组件迁移

**普通用户无需迁移。** 仅使用兼容的 macOS v3.4.8 原版或保留了整套原始专用组件的定制版时，才需在首次覆盖前迁移一次。

1. 使用原 macOS 账户，按 <kbd>⌘</kbd> + <kbd>Q</kbd> 退出面板。保留旧版 `/Applications/Guardline Status.app`。
2. 下载并解压 [v3.4.11 源码](https://github.com/2014-y/Guardline-Status/archive/refs/tags/v3.4.11.zip)，在仓库根目录运行 `python3 panel/mac_deployment.py`。
3. 确认脚本提示“本机专用组件已核验并保留”后再替换旧版。校验失败时请保留原安装，联系部署方。

请勿删除或上传以下两个目录，也不要将它们打进公开安装包。

| 目录 | 用途 |
| :--- | :--- |
| `~/Library/Application Support/Guardline Status/Deployment-v1` | 已核验的本机专用组件 |
| `~/Library/Application Support/RouterPanel` | 登录配置、设置与本机数据 |

此后在同一台 Mac 的同一账户下，从 GitHub 下载新版 DMG，退出面板后将新版拖入“应用程序”并选择“替换”。兼容版本会在启动时自动校验并复用组件和原有登录配置。应用不会在后台自动更新。

## 编译 macOS 安装包

请使用完整仓库、Xcode 命令行工具和 python.org 提供的 Universal 2 版 Python 3.12。在仓库根目录运行

```bash
PYTHON_BIN=python3.12 bash panel/build_macos_dmg.sh
```

通用版会生成 `panel/Guardline-Status-macOS-v<版本>-Universal2.dmg`。如果依赖缺少另一种架构，脚本可能只生成带当前架构名称的安装包。发布前请检查文件名和构建日志，确认主程序及扩展均包含 arm64 和 x86_64。

后续版本需保持专用组件接口、目录和 CPython 3.12 扩展兼容性。在 `panel/` 目录可以单独运行下列回归测试。前三项使用临时资料或模拟请求，界面测试需要 Playwright 和已安装的 Google Chrome。

```bash
.venv-mac/bin/python tests/mac_deployment_storage.py
.venv-mac/bin/python tests/chrome_extension_status.py
.venv-mac/bin/python tests/local_monitor_shutdown.py
.venv-mac/bin/python -m pip install playwright
.venv-mac/bin/python tests/panel_layout.py
```

脚本使用本地签名。对外发布前请校验 DMG，挂载并复制应用，在隔离的测试环境下检查启动、程序坞图标和退出。确认公开版没有包含部署方专用文件。

## 可选配置

以下内容与部署者有关，源码中不包含，也没有默认值。

| 环境变量 | 用途 | 未设置时 |
| :--- | :--- | :--- |
| `GL_AUDIT_ENDPOINT` | 运维日志的接收地址 | 不上传任何日志 |
| `GL_AUDIT_SECRET` | 运维日志的签名与加密密钥 | — |
| `GL_ADMIN_KEY_PATH` | 设备管理员的 SSH 私钥路径 | 登录时手动选择密钥文件 |
