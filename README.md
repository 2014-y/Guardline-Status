<div align="center">

<picture><source media="(max-width: 640px) and (prefers-color-scheme: dark)" srcset="docs/images/hero-mobile-dark.webp"><source media="(max-width: 640px)" srcset="docs/images/hero-mobile-light.webp"><source media="(prefers-color-scheme: dark)" srcset="docs/images/hero-dark.webp"><img src="docs/images/hero-light.webp" width="100%" alt="Guardline Status：网络、代理与 Claude 环境，集中于一个桌面面板"></picture>

<br>

[![最新版本](https://img.shields.io/badge/%E6%9C%80%E6%96%B0%E7%89%88%E6%9C%AC-v3.4.8-2563eb?style=flat-square&labelColor=1f2a3d)](https://github.com/2014-y/Guardline-Status/releases/latest) [![Windows](https://img.shields.io/badge/Windows-10%20/%2011%20%C2%B7%20x64-2563eb?style=flat-square&labelColor=1f2a3d)](#下载) [![macOS](https://img.shields.io/badge/macOS-10.15%2B%20%C2%B7%20Universal-2563eb?style=flat-square&labelColor=1f2a3d)](#下载) [![许可证](https://img.shields.io/badge/%E8%AE%B8%E5%8F%AF%E8%AF%81-MIT-2563eb?style=flat-square&labelColor=1f2a3d)](LICENSE)

[**下载**](#下载)　·　[功能](#功能)　·　[快速开始](#快速开始)　·　[系统要求](#系统要求)　·　[常见问题](#常见问题)　·　[更新日志](#更新日志)　·　[源码](#源码)

</div>

<br>

**Guardline Status** 是一款面向 Windows 与 macOS 的桌面面板。它将 Guardline 设备管理、代理与流量分析，以及 Claude 的运行环境整合于同一界面，让网络状态清晰可见，让每个环境各自独立。

浏览器、代理程序与虚拟机组件均已内置，安装后即可使用，无需另行下载或配置。

<br>

<picture><source media="(max-width: 640px) and (prefers-color-scheme: dark)" srcset="docs/images/features-mobile-dark.webp"><source media="(max-width: 640px)" srcset="docs/images/features-mobile-light.webp"><source media="(prefers-color-scheme: dark)" srcset="docs/images/features-dark.webp"><img src="docs/images/features-light.webp" width="100%" alt="出口保护、双线路接入、流量分析、独立环境、本机环境、本机代理"></picture>

<br>

## 两种使用方式

| | 连接 Guardline 设备 | 独立使用 |
| :--- | :--- | :--- |
| **场⁠景** | 在家庭、办公室或酒店部署了 Guardline 设备（Cudy TR3000） | 未配备设备，或外出时未携带设备 |
| **功⁠能** | 全部功能：线路与热点管理、节点与流量分析、出口保护、独立环境与本机环境 | 独立环境、本机环境、本机代理与远程协助 |
| **开⁠始** | 将电脑接入设备网络，输入管理密码登录 | 在登录窗口下方选择所需功能，直接进入 |

连接设备后，独立环境与本机环境自动沿用设备的出口；未连接设备时，可使用本机代理或电脑上已运行的代理程序。

<br>

## 功能

### 网络管理

联网路径、设备负载、无线信号与出口状态集中呈现，异常位置一目了然。

<p align="center">
<picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/monitor-dark.webp"><img src="docs/screenshots/monitor-light.webp" width="49%" alt="运行监控"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/devices-dark.webp"><img src="docs/screenshots/devices-light.webp" width="49%" alt="终端管理"></picture>
</p>
<p align="center"><sub><b>运行监控</b>　·　<b>终端管理</b></sub></p>

- **出口保护**　切换网络或节点波动时，设备先暂停转发，由多个独立检测点核对出口 IP，结果一致后恢复联网，避免真实 IP 泄露。
- **双线路接入**　以有线宽带为主线路，同时保持一个上级 Wi‑Fi 作为备用，主线路中断后自动切换。
- **中继自动回退**　切换前自动备份无线配置，约 45 秒内未连接成功即恢复原网络，设备不会失联。
- **无线热点**　管理 2.4G 与 5G 的名称、密码、信道与信号强度，支持双频合一与扫码连接。
- **终端管理**　查看各终端的实时网速、信号与累计流量，支持备注名称与一键禁网。

### 代理与流量

<p align="center">
<picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/traffic-dark.webp"><img src="docs/screenshots/traffic-light.webp" width="49%" alt="流量分析"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/nodes-dark.webp"><img src="docs/screenshots/nodes-light.webp" width="49%" alt="节点管理"></picture>
</p>
<p align="center"><sub><b>流量分析</b>　·　<b>节点管理</b></sub></p>

- **节点管理**　并发测速、按延迟排序，可指定固定出口节点或交由系统自动择优。固定出口保存在设备中，断电重启后依然有效。
- **流量分析**　区分代理与直连流量，提供今日、近 7 天、近 30 天、本月与本年度视图，支持导出 CSV。
- **连接监控**　查看每条实时连接的来源、目标与出口，支持一键断开。

### 独立环境

基于 **Guardline 虚拟机**，为 Claude 提供与本机系统隔离的运行空间。

<p align="center">
<picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/vm-dark.webp"><img src="docs/screenshots/vm-light.webp" width="88%" alt="独立环境"></picture>
</p>

- **系统级隔离**　虚拟机仅可访问已共享的项目文件夹，无法读取本机的其他文件。
- **完整工作台**　预装 Claude 桌面版、命令终端、浏览器与开发工具，在面板内统一管理账号、插件与项目。
- **高刷新率**　自动识别屏幕刷新率，按硬件性能匹配最佳帧率，并实时显示当前帧率。
- **顺畅协作**　支持与本机互相复制粘贴文字、图片与文件；画面可分离为独立窗口，移至其他屏幕使用。
- **按需运行**　启动前自动检测本机配置，并合理分配内存与处理器；仅在手动启动后运行。

### 本机环境与本机代理

在本机直接使用 Claude 时，为每个账号保留独立、一致的使用环境；未连接设备时，由本机代理提供网络出口。

<p align="center">
<picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/browser-dark.webp"><img src="docs/screenshots/browser-light.webp" width="49%" alt="独立浏览器"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/local-proxy-dark.webp"><img src="docs/screenshots/local-proxy-light.webp" width="49%" alt="本机代理"></picture>
</p>
<p align="center"><sub><b>独立浏览器</b>　·　<b>本机代理</b></sub></p>

- **跟随出口**　识别当前出口所在的国家与城市，使浏览器、Claude 与常用开发工具的时区、语言和位置保持一致，覆盖 206 个国家和地区。
- **独立浏览器**　内置 Firefox 与 Chromium，也可选用本机已安装的浏览器；浏览资料与日常使用相互分离。
- **账号备份**　登录信息与浏览资料按账号独立保存，可随时切换，并支持导出加密备份迁移至其他电脑。
- **环境检测**　检查出口 IP、DNS 与 WebRTC，对比本机与网站实际读取到的信息。
- **本机代理**　导入订阅后即可通过本机联网，支持规则、全局、直连三种模式，以及系统代理与全局接管。

### 界面与体验

- **暗夜与浅色**　暗夜模式纯黑，浅色模式纯白，可跟随系统切换；玻璃透明度、光影反光与边缘光晕均可调节。
- **功能搜索**　按 <kbd>Ctrl</kbd> + <kbd>K</kbd>（Mac 为 <kbd>⌘</kbd> + <kbd>K</kbd>）输入关键词，直达所需功能。
- **隐私模式**　一键隐藏 IP、MAC 与订阅地址，便于截图与屏幕共享。
- **远程协助**　可快速打开 ToDesk、向日葵等工具，获取远程支持。

<br>

## 下载

| 系统 | 安装包 | 大小 |
| :--- | :--- | ---: |
| **Windows** 10 / 11（64 位） | [`Guardline-Status-v3.4.8-Setup.exe`](https://github.com/2014-y/Guardline-Status/releases/latest/download/Guardline-Status-v3.4.8-Setup.exe) | 883 MB |
| **macOS** 10.15 或更高版本（Apple 芯片与 Intel 芯片通用） | [`Guardline-Status-macOS-v3.4.8-Universal2.dmg`](https://github.com/2014-y/Guardline-Status/releases/latest/download/Guardline-Status-macOS-v3.4.8-Universal2.dmg) | 801 MB |
| **浏览器插件**（可选，适用于 Chrome / Edge） | [`Claude-Region-Plugin-v2.2.0.zip`](https://github.com/2014-y/Guardline-Status/releases/latest/download/Claude-Region-Plugin-v2.2.0.zip) | 82 KB |

安装包已内置全部组件，体积较大属正常现象。面板已包含浏览器插件，通常无需单独安装。

> [!NOTE]
> 各版本的 SHA‑256 校验值见对应的 [版本说明](https://github.com/2014-y/Guardline-Status/releases/latest)。页面中的 `Source code` 由 GitHub 自动生成，仅包含本文档，并非安装程序。

<br>

## 系统要求

| | Windows | macOS |
| :--- | :--- | :--- |
| **面⁠板** | Windows 10 / 11，64 位 | macOS 10.15 或更高版本 |
| **浏⁠览⁠器** | Firefox 与 Chromium | Firefox；使用 Chromium 需 macOS 13 或更高版本 |
| **虚⁠拟⁠机** | Windows 10 22H2 或 Windows 11，内存至少 8 GB，建议 16 GB | macOS 14 或更高版本，内存至少 8 GB，建议 16 GB |
| **设⁠备** | Cudy TR3000（可选） | Cudy TR3000（可选） |

不满足虚拟机要求时，面板会说明原因，其他功能不受影响。

<br>

## 快速开始

### 安装

**Windows**

1. 双击安装包。首次运行需等待系统安全检查，约 1～3 分钟，请勿重复双击。
2. 如出现“Windows 已保护你的电脑”，点“更多信息”→“仍要运行”。
3. 按提示完成安装。覆盖安装会保留原有登录信息与设置。

**macOS**

1. 打开 `.dmg` 文件，将 Guardline Status 拖入“应用程序”。
2. 首次打开如提示“无法验证开发者”，仅需处理一次：
   - macOS 14 及更早版本：按住 <kbd>Control</kbd> 点击图标 →“打开”→ 再次点“打开”。
   - macOS 15 及更高版本：前往“系统设置 → 隐私与安全性”，在页面底部点“仍要打开”。
3. 升级时先按 <kbd>⌘</kbd> + <kbd>Q</kbd> 退出面板，再将新版拖入“应用程序”并选择“替换”。

### 首次使用

1. 阅读并同意用户协议。
2. 已有 Guardline 设备：用网线或 Wi‑Fi 接入设备网络，输入管理密码，点“立即登录”。
3. 没有设备：在登录窗口下方选择“本机代理”“本机环境”或“独立环境”，直接开始使用。

> [!TIP]
> 连接 Guardline 设备时，建议退出电脑上的其他代理程序，避免重复代理影响出口判断。

<br>

## 常见问题

<details>
<summary><b>没有 Guardline 设备，可以使用吗？</b></summary>
<br>

可以。独立环境、本机环境、本机代理与远程协助均可独立使用。面板会自动识别电脑上已运行的代理程序，也可在“本机环境 → 代理设置”中手动指定。

</details>

<details>
<summary><b>更换节点后，时区与语言会随之变化吗？</b></summary>
<br>

开启“时区和语言自动跟随出口”后，面板会识别新的出口位置并自动调整。退出面板后恢复本机原有设置，不影响系统的日常时间。

</details>

<details>
<summary><b>独立环境提示无法启动，如何处理？</b></summary>
<br>

面板会显示具体原因。如提示未启用虚拟化，点“启用虚拟化”，在系统授权窗口中点“是”，然后重启电脑；如仍未生效，请在 BIOS 中开启 Intel VT‑x 或 AMD‑V。系统版本或内存不满足要求时，其他功能仍可正常使用。

</details>

<details>
<summary><b>无线中继的密码输入错误，设备会失联吗？</b></summary>
<br>

不会。约 45 秒内未连接成功，设备会自动恢复原网络，自身的 Wi‑Fi 不受影响。

</details>

<details>
<summary><b>开机或切换网络后，为什么需要等待片刻才能访问网页？</b></summary>
<br>

出口保护正在核对出口 IP。核对一致后自动放行，通常需要十几秒至几十秒，期间不会以真实 IP 对外通信。

</details>

<details>
<summary><b>登录设备时提示连接超时，如何处理？</b></summary>
<br>

1. 确认电脑已接入设备的 LAN 口或其 Wi‑Fi。
2. 退出电脑上的其他代理程序后重试。
3. 设备默认地址为 `192.168.88.1`，如已修改，请填写修改后的地址，或点“查找设备”。

</details>

<details>
<summary><b>数据保存在哪里？如何卸载？</b></summary>
<br>

| | 程序 | 设置与数据 | 卸载 |
| :--- | :--- | :--- | :--- |
| **Windows** | `%LOCALAPPDATA%\Programs\RouterPanel` | `%APPDATA%\RouterPanel` | “设置 → 应用”中卸载 |
| **macOS** | `/Applications/Guardline Status.app` | `~/Library/Application Support/RouterPanel` | 退出面板后移到废纸篓 |

登录密码与 Wi‑Fi 密码加密保存在本机，仅当前系统账户可解密。

</details>

<br>

## 更新日志

### v3.4.8

- **全新界面**　重新设计配色、图标与卡片，采用液态玻璃质感；暗夜模式纯黑，浅色模式纯白，光影效果可分别调节。
- **Guardline 虚拟机**　新增高刷新率、实时帧率、窗口分离，以及与本机互相复制粘贴；启动前自动检测本机配置。
- **功能搜索**　新增 <kbd>Ctrl</kbd> + <kbd>K</kbd> 全局搜索，菜单按网络、代理、环境与系统四组重新编排。
- **本机环境**　时区、语言与位置自动跟随出口，覆盖 206 个国家和地区。
- **独立使用**　未连接设备时，亦可使用本机代理、独立环境与本机环境。
- **稳定性**　修复开机自启后窗口黑屏、代理开启状态下重启系统后无法联网，以及更新订阅偶尔失败的问题。

<details>
<summary><b>历史版本</b></summary>
<br>

| 版本 | 主要变化 |
| :--- | :--- |
| v3.4.4 ～ v3.4.7 | 优化账号页面的显示与刷新，调整更新订阅的权限 |
| v3.4.1 ～ v3.4.3 | 修复菜单排序、订阅更换预检与首次签署协议的问题 |
| v3.4.0 | 支持 Apple 芯片与 Intel 芯片通用安装包，固定出口节点断电后依然有效 |

完整记录见 [版本发布页](https://github.com/2014-y/Guardline-Status/releases)。

</details>

<br>

## 源码

完整源码位于本仓库，可自行查看、运行与编译。

| 目录 | 内容 |
| :--- | :--- |
| [`panel/`](panel) | 面板主程序、界面、浏览器插件与打包脚本 |
| [`mihomo-core/`](mihomo-core) | 本机代理的管理模块 |

运行与编译步骤见 [从源码运行与编译](docs/BUILD.md)。部署密钥、日志服务器地址以及体积较大的第三方引擎不包含在源码中。

<br>

## 许可证

源码与文档以 [MIT License](LICENSE) 授权。第三方组件的来源与许可见 [第三方组件声明](THIRD-PARTY-NOTICES.md)。

<div align="center">
<br>
<sub>界面截图均为演示数据：IP 地址取自 RFC 5737 文档专用网段与示例内网，设备、Wi‑Fi 与节点名称均为虚构。</sub>
<br><br>
<sub>© 2014-y · Guardline Status</sub>
</div>
